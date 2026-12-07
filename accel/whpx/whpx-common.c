/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * QEMU Windows Hypervisor Platform accelerator (WHPX)
 *
 * Copyright Microsoft Corp. 2017
 */

#include "qemu/osdep.h"
#include "cpu.h"
#include "system/address-spaces.h"
#include "system/ioport.h"
#include "gdbstub/helpers.h"
#include "qemu/accel.h"
#include "accel/accel-ops.h"
#include "system/memory.h"
#include "system/whpx.h"
#include "system/cpus.h"
#include "system/runstate.h"
#include "qemu/main-loop.h"
#include "qemu/queue.h"
#include "qemu/thread.h"
#include "hw/core/boards.h"
#include "hw/intc/ioapic.h"
#include "qemu/error-report.h"
#include "qemu/target-info.h"
#include "qapi/error.h"
#include "qapi/qapi-types-common.h"
#include "qapi/qapi-type-infos-common.h"
#include "qapi/qapi-visit-common.h"
#include "migration/blocker.h"
#include "accel/accel-cpu-target.h"
#include <winerror.h>

#include "system/whpx-internal.h"
#include "system/whpx-accel-ops.h"
#include "system/whpx-common.h"
#include "system/whpx-all.h"

#include <winhvplatform.h>
#include <winhvplatformdefs.h>

bool whpx_allowed;
bool whpx_irqchip_in_kernel;
static bool whp_dispatch_initialized;
static HMODULE hWinHvPlatform;

struct whpx_state whpx_global;
struct WHPDispatch whp_dispatch;

void whpx_flush_cpu_state(CPUState *cpu)
{
    if (cpu->vcpu_dirty) {
        WHPXStateLevel level = (cpu->accel && cpu->accel->loadvm_pending)
            ? WHPX_LEVEL_FULL_STATE
            : WHPX_LEVEL_RUNTIME_STATE;
        whpx_set_registers(cpu, level);
        cpu->vcpu_dirty = false;
        if (cpu->accel) {
            cpu->accel->loadvm_pending = false;
        }
    }
}

void whpx_get_reg(CPUState *cpu, WHV_REGISTER_NAME reg, WHV_REGISTER_VALUE* val)
{
    struct whpx_state *whpx = &whpx_global;
    HRESULT hr;

    whpx_flush_cpu_state(cpu);

    hr = whp_dispatch.WHvGetVirtualProcessorRegisters(whpx->partition, cpu->cpu_index,
         &reg, 1, val);

    if (FAILED(hr)) {
        error_report("WHPX: Failed to get register %08x, hr=%08lx", reg, hr);
    }
}

void whpx_set_reg(CPUState *cpu, WHV_REGISTER_NAME reg, WHV_REGISTER_VALUE val)
{
    struct whpx_state *whpx = &whpx_global;
    HRESULT hr;
    hr = whp_dispatch.WHvSetVirtualProcessorRegisters(whpx->partition, cpu->cpu_index,
         &reg, 1, &val);

    if (FAILED(hr)) {
        error_report("WHPX: Failed to set register %08x, hr=%08lx", reg, hr);
    }
}

/* Tries to find a breakpoint at the specified address. */
struct whpx_breakpoint *whpx_lookup_breakpoint_by_addr(uint64_t address)
{
    struct whpx_state *whpx = &whpx_global;
    int i;

    if (whpx->breakpoints.breakpoints) {
        for (i = 0; i < whpx->breakpoints.breakpoints->used; i++) {
            if (address == whpx->breakpoints.breakpoints->data[i].address) {
                return &whpx->breakpoints.breakpoints->data[i];
            }
        }
    }

    return NULL;
}

/*
 * This function is called when the a VCPU is about to start and no other
 * VCPUs have been started so far. Since the VCPU start order could be
 * arbitrary, it doesn't have to be VCPU#0.
 *
 * It is used to commit the breakpoints into memory, and configure WHPX
 * to intercept debug exceptions.
 *
 * Note that whpx_set_exception_exit_bitmap() cannot be called if one or
 * more VCPUs are already running, so this is the best place to do it.
 */
int whpx_first_vcpu_starting(CPUState *cpu)
{
    struct whpx_state *whpx = &whpx_global;

    g_assert(bql_locked());

    if (!QTAILQ_EMPTY(&cpu->breakpoints) ||
            (whpx->breakpoints.breakpoints &&
             whpx->breakpoints.breakpoints->used)) {
        CPUBreakpoint *bp;
        int i = 0;
        bool update_pending = false;

        QTAILQ_FOREACH(bp, &cpu->breakpoints, entry) {
            if (i >= whpx->breakpoints.original_address_count ||
                bp->pc != whpx->breakpoints.original_addresses[i]) {
                update_pending = true;
            }

            i++;
        }

        if (i != whpx->breakpoints.original_address_count) {
            update_pending = true;
        }

        if (update_pending) {
            /*
             * The CPU breakpoints have changed since the last call to
             * whpx_translate_cpu_breakpoints(). WHPX breakpoints must
             * now be recomputed.
             */
            whpx_translate_cpu_breakpoints(&whpx->breakpoints, cpu, i);
        }
        /* Actually insert the breakpoints into the memory. */
        whpx_apply_breakpoints(whpx->breakpoints.breakpoints, cpu, true);
    }
    HRESULT hr;
    uint64_t exception_mask;
    if (whpx->step_pending ||
        (whpx->breakpoints.breakpoints &&
         whpx->breakpoints.breakpoints->used)) {
        /*
         * We are either attempting to single-step one or more CPUs, or
         * have one or more breakpoints enabled. Both require intercepting
         * the WHvX64ExceptionTypeBreakpointTrap exception.
         */
        exception_mask = 1UL << WHPX_INTERCEPT_DEBUG_TRAPS;
    } else {
        /* Let the guest handle all exceptions. */
        exception_mask = 0;
    }
    hr = whpx_set_exception_exit_bitmap(exception_mask);
    if (!SUCCEEDED(hr)) {
        error_report("WHPX: Failed to update exception exit mask,"
                     "hr=%08lx.", hr);
        return 1;
    }
    return 0;
}

static void whpx_print_stats(void)
{
    const char *env = getenv("REIMS_WHPX_STATS");
    CPUState *c;
    uint64_t fast_w = 0, fast_r = 0, slow = 0;
    uint64_t pio = 0, msr = 0, cpuid = 0, eoi = 0, halt = 0, canceled = 0;
    uint64_t hv_runtime = 0, hv_io = 0, hv_cpuid = 0, hv_msr = 0;
    uint64_t hv_other = 0, hv_emul = 0, hv_npf = 0;
    bool have_hv_counters = false;

    if (!env || env[0] != '1') {
        return;
    }

    CPU_FOREACH(c) {
        AccelCPUState *vc = c->accel;
        if (!vc) {
            continue;
        }
        fast_w += vc->stats.mmio_fast_write;
        fast_r += vc->stats.mmio_fast_read;
        slow += vc->stats.mmio_slow;
        pio += vc->stats.pio;
        msr += vc->stats.msr;
        cpuid += vc->stats.cpuid;
        eoi += vc->stats.apic_eoi;
        halt += vc->stats.halt;
        canceled += vc->stats.canceled;

        if (whp_dispatch.WHvGetVirtualProcessorCounters && whpx_global.partition) {
            WHV_PROCESSOR_RUNTIME_COUNTERS rt = {};
            WHV_PROCESSOR_ACTIVITY_COUNTERS act = {};
            if (SUCCEEDED(whp_dispatch.WHvGetVirtualProcessorCounters(
                    whpx_global.partition, c->cpu_index,
                    WHvProcessorCounterSetRuntime, &rt, sizeof(rt), NULL))) {
                hv_runtime += rt.TotalRuntime100ns;
                have_hv_counters = true;
            }
            if (SUCCEEDED(whp_dispatch.WHvGetVirtualProcessorCounters(
                    whpx_global.partition, c->cpu_index,
                    WHvProcessorCounterSetIntercepts, &act, sizeof(act), NULL))) {
                hv_io += act.IoInstructions.Count;
                hv_cpuid += act.CpuidInstructions.Count;
                hv_msr += act.MsrAccesses.Count;
                hv_other += act.OtherIntercepts.Count;
                hv_emul += act.EmulatedInstructions.Count;
                hv_npf += act.NestedPageFaultIntercepts.Count;
                have_hv_counters = true;
            }
        }
    }

    fprintf(stderr,
            "[whpx-stats] mmio_fast_w=%" PRIu64 " mmio_fast_r=%" PRIu64
            " mmio_slow=%" PRIu64 " pio=%" PRIu64 " msr=%" PRIu64
            " cpuid=%" PRIu64 " apic_eoi=%" PRIu64 " halt=%" PRIu64
            " canceled=%" PRIu64,
            fast_w, fast_r, slow, pio, msr, cpuid, eoi, halt, canceled);
    if (have_hv_counters) {
        fprintf(stderr,
                " hv_rt_ms=%" PRIu64 " hv_io=%" PRIu64 " hv_cpuid=%" PRIu64
                " hv_msr=%" PRIu64 " hv_other=%" PRIu64 " hv_emul=%" PRIu64
                " hv_npf=%" PRIu64,
                hv_runtime / 10000, hv_io, hv_cpuid, hv_msr,
                hv_other, hv_emul, hv_npf);
    }
    fprintf(stderr, "\n");
}

/*
 * This function is called when the last VCPU has finished running.
 * It is used to remove any previously set breakpoints from memory.
 */
int whpx_last_vcpu_stopping(CPUState *cpu)
{
    whpx_apply_breakpoints(whpx_global.breakpoints.breakpoints, cpu, false);
    whpx_print_stats();
    return 0;
}

static void do_whpx_cpu_synchronize_state(CPUState *cpu, run_on_cpu_data arg)
{
    if (!cpu->vcpu_dirty) {
        whpx_get_registers(cpu, WHPX_LEVEL_FULL_STATE);
        cpu->vcpu_dirty = true;
    }
}

static void do_whpx_cpu_synchronize_post_reset(CPUState *cpu,
                                               run_on_cpu_data arg)
{
    whpx_set_registers(cpu, WHPX_LEVEL_RESET_STATE);
    cpu->vcpu_dirty = false;
}

static void do_whpx_cpu_synchronize_post_init(CPUState *cpu,
                                              run_on_cpu_data arg)
{
    whpx_set_registers(cpu, WHPX_LEVEL_FULL_STATE);
    cpu->vcpu_dirty = false;
}

static void do_whpx_cpu_synchronize_pre_loadvm(CPUState *cpu,
                                               run_on_cpu_data arg)
{
    cpu->vcpu_dirty = true;
    if (cpu->accel) {
        cpu->accel->loadvm_pending = true;
    }
}

static void do_whpx_cpu_synchronize_post_loadvm(CPUState *cpu,
                                                run_on_cpu_data arg)
{
    if (cpu->accel && cpu->accel->loadvm_pending) {
        whpx_set_registers(cpu, WHPX_LEVEL_FULL_STATE);
        cpu->vcpu_dirty = false;
        cpu->accel->loadvm_pending = false;
    }
}

/*
 * CPU support.
 */

void whpx_cpu_synchronize_state(CPUState *cpu)
{
    if (!cpu->vcpu_dirty) {
        run_on_cpu(cpu, do_whpx_cpu_synchronize_state, RUN_ON_CPU_NULL);
    }
}

void whpx_cpu_synchronize_post_reset(CPUState *cpu)
{
    run_on_cpu(cpu, do_whpx_cpu_synchronize_post_reset, RUN_ON_CPU_NULL);
}

void whpx_cpu_synchronize_post_init(CPUState *cpu)
{
    run_on_cpu(cpu, do_whpx_cpu_synchronize_post_init, RUN_ON_CPU_NULL);
}

void whpx_cpu_synchronize_pre_loadvm(CPUState *cpu)
{
    run_on_cpu(cpu, do_whpx_cpu_synchronize_pre_loadvm, RUN_ON_CPU_NULL);
}

static void whpx_pre_resume_vm(AccelState *as, bool step_pending)
{
    CPUState *cpu;
    bool any_loadvm = false;

    whpx_global.step_pending = step_pending;

    CPU_FOREACH(cpu) {
        if (cpu->accel && cpu->accel->loadvm_pending) {
            any_loadvm = true;
            break;
        }
    }
    if (any_loadvm) {
        uint64_t max_tsc = 0;
        CPU_FOREACH(cpu) {
            uint64_t t = cpu_env(cpu)->tsc;
            if (t > max_tsc) {
                max_tsc = t;
            }
        }
        if (whp_dispatch.WHvSuspendPartitionTime) {
            whp_dispatch.WHvSuspendPartitionTime(whpx_global.partition);
        }
        CPU_FOREACH(cpu) {
            if (cpu->accel && cpu->accel->loadvm_pending) {
                cpu_env(cpu)->tsc = max_tsc;
                run_on_cpu(cpu, do_whpx_cpu_synchronize_post_loadvm,
                           RUN_ON_CPU_NULL);
            }
        }
    }
}

/*
 * Vcpu support.
 */

int whpx_vcpu_exec(CPUState *cpu)
{
    int ret;
    int fatal;

    for (;;) {
        if (cpu->exception_index >= EXCP_INTERRUPT) {
            ret = cpu->exception_index;
            cpu->exception_index = -1;
            break;
        }

        fatal = whpx_vcpu_run(cpu);

        if (fatal) {
            error_report("WHPX: Failed to exec a virtual processor");
            abort();
        }
    }

    return ret;
}

void whpx_destroy_vcpu(CPUState *cpu)
{
    struct whpx_state *whpx = &whpx_global;

    whp_dispatch.WHvDeleteVirtualProcessor(whpx->partition, cpu->cpu_index);
    whpx_arch_destroy_vcpu(cpu);
    g_free(cpu->accel);
}


void whpx_vcpu_kick(CPUState *cpu)
{
    struct whpx_state *whpx = &whpx_global;
    whp_dispatch.WHvCancelRunVirtualProcessor(
        whpx->partition, cpu->cpu_index, 0);
}

/*
 * Memory support.
 */

/*
 * The ranges a device mapped ahead of their RAM region's add
 * (whpx_map_ahead), each until the listener meets its add; and those it
 * unmapped ahead of their RAM region's removal (whpx_unmap_before_del), each
 * until the listener meets the removal.
 */
typedef struct WhpxMappedAhead {
    uint64_t gpa;
    uint64_t size;
    void *host;
    QSLIST_ENTRY(WhpxMappedAhead) next;
} WhpxMappedAhead;

static QSLIST_HEAD(, WhpxMappedAhead) whpx_mapped_ahead =
    QSLIST_HEAD_INITIALIZER(whpx_mapped_ahead);
static QSLIST_HEAD(, WhpxMappedAhead) whpx_unmapped_ahead =
    QSLIST_HEAD_INITIALIZER(whpx_unmapped_ahead);
static QemuMutex whpx_mapped_ahead_lock;

static void __attribute__((__constructor__)) whpx_mapped_ahead_init(void)
{
    qemu_mutex_init(&whpx_mapped_ahead_lock);
}

/*
 * Takes the entry a device mapped ahead for exactly @gpa, @size and @host, if
 * any: true where the listener's map of that section is already done.
 */
static bool whpx_take_mapped_ahead(uint64_t gpa, uint64_t size, void *host)
{
    WhpxMappedAhead *m;
    bool found = false;

    qemu_mutex_lock(&whpx_mapped_ahead_lock);
    QSLIST_FOREACH(m, &whpx_mapped_ahead, next) {
        if (m->gpa == gpa && m->size == size && m->host == host) {
            QSLIST_REMOVE(&whpx_mapped_ahead, m, WhpxMappedAhead, next);
            g_free(m);
            found = true;
            break;
        }
    }
    qemu_mutex_unlock(&whpx_mapped_ahead_lock);
    return found;
}

bool whpx_map_ahead(void *host, uint64_t gpa, uint64_t size)
{
    struct whpx_state *whpx = &whpx_global;
    WhpxMappedAhead *m;
    HRESULT hr;

    hr = whp_dispatch.WHvMapGpaRange(whpx->partition, host, gpa, size,
                                     WHvMapGpaRangeFlagRead |
                                     WHvMapGpaRangeFlagWrite |
                                     WHvMapGpaRangeFlagExecute);
    if (FAILED(hr)) {
        return false;
    }
    m = g_new0(WhpxMappedAhead, 1);
    m->gpa = gpa;
    m->size = size;
    m->host = host;
    qemu_mutex_lock(&whpx_mapped_ahead_lock);
    QSLIST_INSERT_HEAD(&whpx_mapped_ahead, m, next);
    qemu_mutex_unlock(&whpx_mapped_ahead_lock);
    return true;
}

void whpx_unmap_ahead(uint64_t gpa, uint64_t size, void *host)
{
    struct whpx_state *whpx = &whpx_global;

    if (whpx_take_mapped_ahead(gpa, size, host)) {
        whp_dispatch.WHvUnmapGpaRange(whpx->partition, gpa, size);
    }
}

/*
 * Takes the entry a device unmapped ahead for exactly @gpa and @size, if any:
 * true where the listener's unmap of that section is already done.
 */
static bool whpx_take_unmapped_ahead(uint64_t gpa, uint64_t size)
{
    WhpxMappedAhead *m;
    bool found = false;

    qemu_mutex_lock(&whpx_mapped_ahead_lock);
    QSLIST_FOREACH(m, &whpx_unmapped_ahead, next) {
        if (m->gpa == gpa && m->size == size) {
            QSLIST_REMOVE(&whpx_unmapped_ahead, m, WhpxMappedAhead, next);
            g_free(m);
            found = true;
            break;
        }
    }
    qemu_mutex_unlock(&whpx_mapped_ahead_lock);
    return found;
}

bool whpx_unmap_before_del(uint64_t gpa, uint64_t size)
{
    struct whpx_state *whpx = &whpx_global;
    WhpxMappedAhead *m, *a;
    HRESULT hr;

    m = g_new0(WhpxMappedAhead, 1);
    m->gpa = gpa;
    m->size = size;
    qemu_mutex_lock(&whpx_mapped_ahead_lock);
    QSLIST_FOREACH(a, &whpx_mapped_ahead, next) {
        if (a->gpa == gpa) {
            /* Its add is still to come: the listener unmaps it as usual. */
            qemu_mutex_unlock(&whpx_mapped_ahead_lock);
            g_free(m);
            return false;
        }
    }
    /* Recorded first: a removal the listener meets meanwhile unmaps nothing. */
    QSLIST_INSERT_HEAD(&whpx_unmapped_ahead, m, next);
    qemu_mutex_unlock(&whpx_mapped_ahead_lock);
    hr = whp_dispatch.WHvUnmapGpaRange(whpx->partition, gpa, size);
    if (FAILED(hr)) {
        whpx_take_unmapped_ahead(gpa, size);
        return false;
    }
    return true;
}

bool whpx_can_populate(void)
{
    return whp_dispatch.WHvAdviseGpaRange != NULL;
}

int whpx_populate(uint64_t gpa, uint64_t size)
{
    struct whpx_state *whpx = &whpx_global;
    WHV_MEMORY_RANGE_ENTRY range = {
        .GuestAddress = gpa,
        .SizeInBytes = size,
    };
    WHV_ADVISE_GPA_RANGE_POPULATE populate = {
        .AccessType = WHvMemoryAccessWrite,
    };
    HRESULT hr;

    if (!whp_dispatch.WHvAdviseGpaRange) {
        return -ENOTSUP;
    }
    hr = whp_dispatch.WHvAdviseGpaRange(whpx->partition, &range, 1,
                                        WHvAdviseGpaRangeCodePopulate,
                                        &populate, sizeof(populate));
    return FAILED(hr) ? -EIO : 0;
}

static void whpx_set_phys_mem(MemoryRegionSection *section, bool add)
{
    struct whpx_state *whpx = &whpx_global;
    MemoryRegion *area = section->mr;
    bool writable = !area->readonly && !area->rom_device;
    WHV_MAP_GPA_RANGE_FLAGS flags;
    uint64_t page_size = qemu_real_host_page_size();
    uint64_t gva = section->offset_within_address_space;
    uint64_t size = int128_get64(section->size);
    HRESULT hr;
    void *mem;

    if (!memory_region_is_ram(area)) {
        if (writable) {
            return;
        } else if (!memory_region_is_romd(area)) {
            add = false;
        }
    }

    if (!QEMU_IS_ALIGNED(size, page_size) ||
        !QEMU_IS_ALIGNED(gva, page_size)) {
        /* Not page aligned, so we can not map as RAM */
        add = false;
    }

    if (!add) {
        /* A device unmapped it ahead, outside the BQL: the unmap is done. */
        if (whpx_take_unmapped_ahead(gva, size)) {
            return;
        }
        hr = whp_dispatch.WHvUnmapGpaRange(whpx->partition,
                gva, size);
        if (FAILED(hr)) {
            error_report("WHPX: failed to unmap GPA range");
            abort();
        }
        return;
    }

    flags = WHvMapGpaRangeFlagRead | WHvMapGpaRangeFlagExecute
     | (writable ? WHvMapGpaRangeFlagWrite : 0);
    mem = memory_region_get_ram_ptr(area) + section->offset_within_region;

    /* A device mapped it ahead, outside the BQL: the map is done. */
    if (writable && whpx_take_mapped_ahead(gva, size, mem)) {
        return;
    }

    hr = whp_dispatch.WHvMapGpaRange(whpx->partition,
         mem, gva, size, flags);
    if (FAILED(hr)) {
        error_report("WHPX: failed to map GPA range");
        abort();
    }
}

static void whpx_region_add(MemoryListener *listener,
                           MemoryRegionSection *section)
{
    whpx_set_phys_mem(section, true);
}

static void whpx_region_del(MemoryListener *listener,
                           MemoryRegionSection *section)
{
    whpx_set_phys_mem(section, false);
}

static void whpx_transaction_begin(MemoryListener *listener)
{
}

static void whpx_transaction_commit(MemoryListener *listener)
{
}

static void whpx_log_sync(MemoryListener *listener,
                         MemoryRegionSection *section)
{
    MemoryRegion *mr = section->mr;

    if (!memory_region_is_ram(mr) || !runstate_is_running()) {
        return;
    }

    memory_region_set_dirty(mr, 0, int128_get64(section->size));
}

static void whpx_build_doorbell_match(MemoryRegionSection *section,
                                      bool match_data, uint64_t data,
                                      WHV_DOORBELL_MATCH_DATA *match,
                                      bool *valid)
{
    uint64_t size = int128_get64(section->size);

    memset(match, 0, sizeof(*match));
    if (size > 8) {
        *valid = false;
        return;
    }

    match->GuestAddress = section->offset_within_address_space;
    match->Value = match_data ? data : 0;
    match->Length = (UINT32)size;
    match->MatchOnValue = match_data ? 1 : 0;
    match->MatchOnLength = (size > 0 && size <= 8) ? 1 : 0;
    *valid = true;
}

static bool whpx_doorbell_same_match(const WHV_DOORBELL_MATCH_DATA *a,
                                     const WHV_DOORBELL_MATCH_DATA *b)
{
    return a->Value == b->Value &&
           a->Length == b->Length &&
           a->MatchOnValue == b->MatchOnValue &&
           a->MatchOnLength == b->MatchOnLength;
}

static bool whpx_doorbell_equal(const WHV_DOORBELL_MATCH_DATA *a,
                                const WHV_DOORBELL_MATCH_DATA *b)
{
    return a->GuestAddress == b->GuestAddress &&
           whpx_doorbell_same_match(a, b);
}

static void whpx_mem_ioeventfd_add(MemoryListener *listener,
                                   MemoryRegionSection *section,
                                   bool match_data, uint64_t data,
                                   EventNotifier *e)
{
    struct whpx_state *whpx = &whpx_global;
    WHV_DOORBELL_MATCH_DATA match;
    bool valid = false;
    HRESULT hr;

    if (!whpx->partition || !whp_dispatch.WHvRegisterPartitionDoorbellEvent) {
        return;
    }

    whpx_build_doorbell_match(section, match_data, data, &match, &valid);
    if (!valid) {
        return;
    }

    for (unsigned i = 0; i < whpx->nr_doorbells; i++) {
        if (whpx_doorbell_equal(&whpx->doorbells[i], &match)) {
            return;
        }
        /*
         * Win10 1904x WinHvPlatform.dll keys its doorbell map without
         * GuestAddress and FailFasts (0xc0000409) on duplicate match tuples.
         * Keep userspace dispatch active for secondary queues.
         */
        if (whpx->doorbell_unique_match_bug &&
            whpx_doorbell_same_match(&whpx->doorbells[i], &match)) {
            return;
        }
    }

    hr = whp_dispatch.WHvRegisterPartitionDoorbellEvent(
        whpx->partition, &match, event_notifier_get_handle(e));
    if (FAILED(hr)) {
        /* Userspace memory_region_dispatch_write_eventfds remains active. */
        return;
    }

    if (whpx->nr_doorbells == whpx->cap_doorbells) {
        whpx->cap_doorbells = whpx->cap_doorbells ? whpx->cap_doorbells * 2 : 16;
        whpx->doorbells = g_renew(WHV_DOORBELL_MATCH_DATA, whpx->doorbells,
                                  whpx->cap_doorbells);
    }
    whpx->doorbells[whpx->nr_doorbells++] = match;
}

static void whpx_mem_ioeventfd_del(MemoryListener *listener,
                                   MemoryRegionSection *section,
                                   bool match_data, uint64_t data,
                                   EventNotifier *e)
{
    struct whpx_state *whpx = &whpx_global;
    WHV_DOORBELL_MATCH_DATA match;
    bool valid = false;

    if (!whpx->partition || !whp_dispatch.WHvUnregisterPartitionDoorbellEvent) {
        return;
    }

    whpx_build_doorbell_match(section, match_data, data, &match, &valid);
    if (!valid) {
        return;
    }

    for (unsigned i = 0; i < whpx->nr_doorbells; i++) {
        if (whpx_doorbell_equal(&whpx->doorbells[i], &match)) {
            whpx->doorbells[i] = whpx->doorbells[--whpx->nr_doorbells];
            whp_dispatch.WHvUnregisterPartitionDoorbellEvent(whpx->partition, &match);
            return;
        }
    }
}

static MemoryListener whpx_memory_listener = {
    .name = "whpx",
    .begin = whpx_transaction_begin,
    .commit = whpx_transaction_commit,
    .region_add = whpx_region_add,
    .region_del = whpx_region_del,
    .log_sync = whpx_log_sync,
    .eventfd_add = whpx_mem_ioeventfd_add,
    .eventfd_del = whpx_mem_ioeventfd_del,
    .priority = MEMORY_LISTENER_PRIORITY_ACCEL,
};

void whpx_memory_init(void)
{
    memory_listener_register(&whpx_memory_listener, &address_space_memory);
}

/*
 * Load the functions from the given library, using the given handle. If a
 * handle is provided, it is used, otherwise the library is opened. The
 * handle will be updated on return with the opened one.
 */
static bool load_whp_dispatch_fns(HMODULE *handle,
    WHPFunctionList function_list)
{
    HMODULE hLib = *handle;

    #define WINHV_PLATFORM_DLL "WinHvPlatform.dll"
    #define WHP_LOAD_FIELD_OPTIONAL(return_type, function_name, signature) \
        whp_dispatch.function_name = \
            (function_name ## _t)GetProcAddress(hLib, #function_name); \

    #define WHP_LOAD_FIELD(return_type, function_name, signature) \
        whp_dispatch.function_name = \
            (function_name ## _t)GetProcAddress(hLib, #function_name); \
        if (!whp_dispatch.function_name) { \
            error_report("Could not load function %s", #function_name); \
            goto error; \
        } \

    #define WHP_LOAD_LIB(lib_name, handle_lib) \
    if (!handle_lib) { \
        handle_lib = LoadLibrary(lib_name); \
        if (!handle_lib) { \
            error_report("Could not load library %s.", lib_name); \
            goto error; \
        } \
    } \

    switch (function_list) {
    case WINHV_PLATFORM_FNS_DEFAULT:
        WHP_LOAD_LIB(WINHV_PLATFORM_DLL, hLib)
        LIST_WINHVPLATFORM_FUNCTIONS(WHP_LOAD_FIELD)
        break;
    case WINHV_PLATFORM_FNS_SUPPLEMENTAL:
        WHP_LOAD_LIB(WINHV_PLATFORM_DLL, hLib)
        LIST_WINHVPLATFORM_FUNCTIONS_SUPPLEMENTAL(WHP_LOAD_FIELD_OPTIONAL)
        whpx_global.doorbell_unique_match_bug =
            (GetProcAddress(hLib, "WHvCreateNotificationPort") == NULL);
        break;
    }

    *handle = hLib;
    return true;

error:
    if (hLib) {
        FreeLibrary(hLib);
    }

    return false;
}

static void whpx_set_kernel_irqchip(Object *obj, int value,
                                    Error **errp)
{
    struct whpx_state *whpx = &whpx_global;

    switch (value) {
    case ON_OFF_SPLIT_ON:
        whpx->kernel_irqchip_allowed = true;
        whpx->kernel_irqchip_required = true;
        break;

    case ON_OFF_SPLIT_OFF:
        whpx->kernel_irqchip_allowed = false;
        whpx->kernel_irqchip_required = false;
        break;

    case ON_OFF_SPLIT_SPLIT:
        error_setg(errp, "WHPX: split irqchip currently not supported");
        error_append_hint(errp,
            "Try without kernel-irqchip or with kernel-irqchip=on|off");
        break;

    default:
        g_assert_not_reached();
    }
}

static void whpx_set_hyperv(Object *obj, int value, Error **errp)
{
    struct whpx_state *whpx = &whpx_global;

    switch (value) {
    case ON_OFF_AUTO_ON:
        whpx->hyperv_enlightenments_allowed = true;
        whpx->hyperv_enlightenments_required = true;
        break;

    case ON_OFF_AUTO_OFF:
        whpx->hyperv_enlightenments_allowed = false;
        whpx->hyperv_enlightenments_required = false;
        break;

    case ON_OFF_AUTO_AUTO:
        whpx->hyperv_enlightenments_allowed = true;
        whpx->hyperv_enlightenments_required = false;
        break;
    default:
        g_assert_not_reached();
    }
}

static void whpx_cpu_accel_class_init(ObjectClass *oc, const void *data)
{
    AccelCPUClass *acc = ACCEL_CPU_CLASS(oc);

    acc->cpu_instance_init = whpx_cpu_instance_init;
}

/* TYPE_ACCEL_CPU is only registered for current target cpu type */
static bool whpx_cpu_accel_is_available(void)
{
    return !strcmp(target_cpu_type(), CPU_RESOLVING_TYPE);
}

static const TypeInfo whpx_cpu_accel_type = {
    .name = ACCEL_CPU_NAME("whpx"),

    .parent = TYPE_ACCEL_CPU,
    .class_init = whpx_cpu_accel_class_init,
    .is_available = whpx_cpu_accel_is_available,
    .abstract = true,
};

static void whpx_accel_class_init(ObjectClass *oc, const void *data)
{
    AccelClass *ac = ACCEL_CLASS(oc);
    ac->name = "WHPX";
    ac->init_machine = whpx_accel_init;
    ac->pre_resume_vm = whpx_pre_resume_vm;
    ac->allowed = &whpx_allowed;

    object_class_property_add_enum(oc, "kernel-irqchip", "on|off|split",
                                   &OnOffSplit_type_info, NULL,
                                   whpx_set_kernel_irqchip);
    object_class_property_set_description(oc, "kernel-irqchip",
        "Configure WHPX in-kernel irqchip");
    object_class_property_add_enum(oc, "hyperv", "OnOffAuto",
                                   &OnOffAuto_type_info, NULL,
                                   whpx_set_hyperv);
    object_class_property_set_description(oc, "hyperv",
        "Configure Hyper-V enlightenments");

    whpx_arch_accel_class_init(oc);
}

static void whpx_accel_instance_init(Object *obj)
{
    struct whpx_state *whpx = &whpx_global;

    memset(whpx, 0, sizeof(struct whpx_state));
    /* Turn on kernel-irqchip, by default */
    whpx->kernel_irqchip_allowed = true;

    whpx->hyperv_enlightenments_allowed = true;
    whpx->hyperv_enlightenments_required = false;
    /* Value determined at whpx_accel_init */
    whpx->hyperv_enlightenments_enabled = false;
    whpx->ignore_unknown_msr = true;
    whpx->intercept_msr_gp = false;
    whpx->separate_security_domain = true;
    whpx->nested_virt_allowed = true;
}

static const TypeInfo whpx_accel_type = {
    .name = ACCEL_CLASS_NAME("whpx"),
    .parent = TYPE_ACCEL,
    .instance_init = whpx_accel_instance_init,
    .class_init = whpx_accel_class_init,
};

static void whpx_type_init(void)
{
    type_register_static(&whpx_accel_type);
    type_register_static(&whpx_cpu_accel_type);
}

bool init_whp_dispatch(void)
{
    if (whp_dispatch_initialized) {
        return true;
    }

    if (!load_whp_dispatch_fns(&hWinHvPlatform, WINHV_PLATFORM_FNS_DEFAULT)) {
        goto error;
    }
    assert(load_whp_dispatch_fns(&hWinHvPlatform,
        WINHV_PLATFORM_FNS_SUPPLEMENTAL));
    whp_dispatch_initialized = true;

    return true;
error:
    if (hWinHvPlatform) {
        FreeLibrary(hWinHvPlatform);
    }
    return false;
}

type_init(whpx_type_init);
