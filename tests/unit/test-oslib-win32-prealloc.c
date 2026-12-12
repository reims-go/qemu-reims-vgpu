/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "qemu/osdep.h"
#include "qapi/error.h"
#include "qemu/units.h"
#include <psapi.h>

static size_t resident_pages(char *area, size_t pages, size_t pagesize)
{
    g_autofree PSAPI_WORKING_SET_EX_INFORMATION *ws =
        g_new0(PSAPI_WORKING_SET_EX_INFORMATION, pages);
    size_t count = 0;

    for (size_t i = 0; i < pages; i++) {
        ws[i].VirtualAddress = area + i * pagesize;
    }
    g_assert_true(QueryWorkingSetEx(GetCurrentProcess(), ws,
                                    pages * sizeof(*ws)));
    for (size_t i = 0; i < pages; i++) {
        count += ws[i].VirtualAttributes.Valid;
    }
    return count;
}

static void assert_written_pages(char *base, size_t region_size,
                                 char *expected_first, size_t expected_pages,
                                 size_t pagesize)
{
    size_t max_pages = region_size / pagesize;
    ULONG_PTR count = max_pages;
    DWORD granularity = 0;
    g_autofree PVOID *addrs = g_new0(PVOID, max_pages);
    g_autofree bool *seen = g_new0(bool, expected_pages ? expected_pages : 1);

    g_assert_cmpuint(GetWriteWatch(WRITE_WATCH_FLAG_RESET, base, region_size,
                                   addrs, &count, &granularity), ==, 0);
    g_assert_cmpuint(granularity, ==, pagesize);
    g_assert_cmpuint(count, ==, expected_pages);

    for (ULONG_PTR i = 0; i < count; i++) {
        uintptr_t addr = (uintptr_t)addrs[i];
        uintptr_t first = (uintptr_t)expected_first;
        size_t idx;

        g_assert_cmpuint(addr, >=, first);
        g_assert_cmpuint((addr - first) % pagesize, ==, 0);
        idx = (addr - first) / pagesize;
        g_assert_cmpuint(idx, <, expected_pages);
        g_assert_false(seen[idx]);
        seen[idx] = true;
    }
}

static void check_prealloc(char *area, int threads, bool write_watch)
{
    const size_t size = 16 * MiB;
    size_t pagesize = qemu_real_host_page_size();
    size_t pages = size / pagesize;
    size_t changed = 0, zero_heads = 0;
    size_t before = resident_pages(area, pages, pagesize);
    size_t after;

    g_assert_true(qemu_prealloc_mem(-1, area, size, threads, NULL, false,
                                    &error_abort));
    after = resident_pages(area, pages, pagesize);
    g_test_message("resident pages: %zu -> %zu/%zu", before, after, pages);
    g_assert_cmpuint(before, ==, 0);

    for (size_t i = 0; i < size; i++) {
        area[i] = 1 + i % 127;
    }
    if (write_watch) {
        g_assert_cmpuint(ResetWriteWatch(area, size), ==, 0);
    }
    g_assert_true(qemu_prealloc_mem(-1, area, size, threads, NULL, false,
                                    &error_abort));
    if (write_watch) {
        assert_written_pages(area, size, area, pages, pagesize);
    }
    for (size_t i = 0; i < size; i++) {
        changed += area[i] != 1 + i % 127;
    }
    for (size_t i = 0; i < size; i += pagesize) {
        zero_heads += area[i] == 0;
    }
    g_test_message("changed bytes: %zu, zero page heads: %zu/%zu",
                   changed, zero_heads, pages);
    g_assert_cmpuint(changed, ==, 0);
}

static void test_private(gconstpointer data)
{
    char *area = VirtualAlloc(NULL, 16 * MiB,
                              MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH,
                              PAGE_READWRITE);

    g_assert_nonnull(area);
    check_prealloc(area, GPOINTER_TO_INT(data), true);
    g_assert_true(VirtualFree(area, 0, MEM_RELEASE));
}

static void test_shared(gconstpointer data)
{
    HANDLE mapping = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL,
                                        PAGE_READWRITE, 0, 16 * MiB, NULL);
    char *area;

    g_assert_nonnull(mapping);
    area = MapViewOfFile(mapping, FILE_MAP_WRITE, 0, 0, 16 * MiB);
    g_assert_nonnull(area);
    check_prealloc(area, GPOINTER_TO_INT(data), false);
    g_assert_true(UnmapViewOfFile(area));
    g_assert_true(CloseHandle(mapping));
}

static void test_boundaries(void)
{
    size_t pagesize = qemu_real_host_page_size();
    size_t committed = 65 * pagesize;
    const struct {
        size_t size;
        int threads;
        size_t expected_first_idx;
        size_t expected_pages;
    } cases[] = {
        { 0, 4, 0, 0 },
        { 1, -1, 64, 1 },
        { 2, 0, 64, 1 },
        { 3, 1, 64, 1 },
        { pagesize + 1, 4, 63, 2 },
        { pagesize + 2, 4, 63, 2 },
        { pagesize + 3, 4, 63, 2 },
    };
    char *area = VirtualAlloc(NULL, 66 * pagesize,
                              MEM_RESERVE | MEM_WRITE_WATCH, PAGE_NOACCESS);

    g_assert_nonnull(area);
    g_assert_true(VirtualAlloc(area, committed, MEM_COMMIT,
                               PAGE_READWRITE) == area);
    memset(area, 0x5a, committed);

    g_assert_cmpuint(ResetWriteWatch(area, committed), ==, 0);
    g_assert_true(qemu_prealloc_mem(-1, area, 64 * pagesize + 1, 65,
                                    NULL, false, &error_abort));
    assert_written_pages(area, committed, area, 65, pagesize);

    /* End each range immediately before the inaccessible page. */
    for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
        char *start = area + committed - cases[i].size;

        g_assert_cmpuint(ResetWriteWatch(area, committed), ==, 0);
        g_assert_true(qemu_prealloc_mem(-1, start, cases[i].size,
                                        cases[i].threads,
                                        NULL, false, &error_abort));
        assert_written_pages(area, committed,
                             area + cases[i].expected_first_idx * pagesize,
                             cases[i].expected_pages, pagesize);
    }
    for (size_t i = 0; i < committed; i++) {
        g_assert_cmpuint((unsigned char)area[i], ==, 0x5a);
    }
    g_assert_true(VirtualFree(area, 0, MEM_RELEASE));
}

int main(int argc, char **argv)
{
    g_test_init(&argc, &argv, NULL);
    g_test_add_data_func("/prealloc/private/1", GINT_TO_POINTER(1),
                         test_private);
    g_test_add_data_func("/prealloc/private/4", GINT_TO_POINTER(4),
                         test_private);
    g_test_add_data_func("/prealloc/shared/1", GINT_TO_POINTER(1),
                         test_shared);
    g_test_add_data_func("/prealloc/shared/4", GINT_TO_POINTER(4),
                         test_shared);
    g_test_add_func("/prealloc/boundaries", test_boundaries);
    return g_test_run();
}
