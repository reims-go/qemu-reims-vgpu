/*
 * Block driver for RAW files (win32)
 *
 * Copyright (c) 2006 Fabrice Bellard
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL
 * THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */

#include "qemu/osdep.h"
#include "block/block-io.h"
#include "block/block_int.h"
#include "qemu/aio.h"
#include "block/raw-aio.h"
#include "qemu/error-report.h"
#include "qemu/iov.h"
#include "qemu/lockable.h"
#include "qemu/memalign.h"
#include "qemu/thread.h"
#include "qemu/units.h"
#include <windows.h>

enum {
    WIN32_AIO_KEY_IO = 1,
    WIN32_AIO_KEY_STOP,
};

#define WIN32_AIO_BOUNCE_MAX_CACHED 64

static const struct {
    size_t size;
    unsigned int capacity;
} bounce_buckets[] = {
    { 4 * KiB, 64 },
    { 16 * KiB, 32 },
    { 64 * KiB, 32 },
    { 128 * KiB, 32 },
    { 256 * KiB, 24 },
    { 512 * KiB, 24 },
    { 1 * MiB, 12 },
    { 2 * MiB, 8 },
};

typedef struct Win32AioBounceBucket {
    void *buffers[WIN32_AIO_BOUNCE_MAX_CACHED];
    unsigned int count;
} Win32AioBounceBucket;

struct QEMUWin32AIOState {
    HANDLE hIOCP;
    QemuThread waiter_thread;
    AioContext *aio_ctx;
    bool skip_iocp_on_success;
    bool sg_disabled;
    QemuMutex pool_lock;
    size_t pool_align;
    Win32AioBounceBucket pool[ARRAY_SIZE(bounce_buckets)];
};

typedef struct Win32AioCoReq {
    OVERLAPPED ov;
    HANDLE hfile;
    Coroutine *co;
    AioContext *req_ctx;
    DWORD win32_err;
    DWORD transferred;
} Win32AioCoReq;

static int win32_error_to_errno(DWORD err)
{
    switch (err) {
    case ERROR_DISK_FULL:
    case ERROR_HANDLE_DISK_FULL:
        return -ENOSPC;
    case ERROR_ACCESS_DENIED:
        return -EACCES;
    case ERROR_INVALID_PARAMETER:
        return -EINVAL;
    case ERROR_OPERATION_ABORTED:
        return -ECANCELED;
    case ERROR_NOT_ENOUGH_MEMORY:
    case ERROR_OUTOFMEMORY:
        return -ENOMEM;
    default:
        return -EIO;
    }
}

static void *win32_aio_bounce_alloc(QEMUWin32AIOState *aio,
                                    BlockDriverState *bs, size_t bytes,
                                    int *bucket_out)
{
    int bucket = 0;
    void *buf;

    while (bucket < ARRAY_SIZE(bounce_buckets) &&
           bytes > bounce_buckets[bucket].size) {
        bucket++;
    }
    if (bucket == ARRAY_SIZE(bounce_buckets) ||
        bdrv_min_mem_align(bs) > aio->pool_align) {
        *bucket_out = -1;
        return qemu_try_blockalign(bs, bytes);
    }

    WITH_QEMU_LOCK_GUARD(&aio->pool_lock) {
        Win32AioBounceBucket *pool = &aio->pool[bucket];

        if (pool->count) {
            *bucket_out = bucket;
            return pool->buffers[--pool->count];
        }
    }
    buf = qemu_try_memalign(aio->pool_align, bounce_buckets[bucket].size);
    if (buf) {
        *bucket_out = bucket;
    }
    return buf;
}

static void win32_aio_bounce_free(QEMUWin32AIOState *aio, void *buf, int bucket)
{
    if (!buf) {
        return;
    }
    if (bucket >= 0) {
        Win32AioBounceBucket *pool = &aio->pool[bucket];
        QEMU_LOCK_GUARD(&aio->pool_lock);

        if (pool->count < bounce_buckets[bucket].capacity) {
            pool->buffers[pool->count++] = buf;
            return;
        }
    }
    qemu_vfree(buf);
}

static void *win32_aio_waiter(void *opaque)
{
    QEMUWin32AIOState *s = opaque;
    OVERLAPPED_ENTRY entries[64];

    for (;;) {
        ULONG removed = 0;
        bool saw_stop = false;
        BOOL ok = GetQueuedCompletionStatusEx(s->hIOCP, entries,
                                              ARRAY_SIZE(entries),
                                              &removed, INFINITE, FALSE);
        if (!ok) {
            DWORD err = GetLastError();
            error_report("GetQueuedCompletionStatusEx failed: %lu", err);
            abort();
        }

        for (ULONG i = 0; i < removed; i++) {
            OVERLAPPED *ov = entries[i].lpOverlapped;
            ULONG_PTR key = entries[i].lpCompletionKey;
            Win32AioCoReq *req;
            DWORD count = 0;
            DWORD err = ERROR_SUCCESS;

            if (!ov) {
                assert(key == WIN32_AIO_KEY_STOP);
                saw_stop = true;
                continue;
            }

            assert(key == WIN32_AIO_KEY_IO);
            req = container_of(ov, Win32AioCoReq, ov);
            if (ov->Internal == 0) {
                count = (DWORD)ov->InternalHigh;
            } else if (!GetOverlappedResult(req->hfile, ov, &count, FALSE)) {
                err = GetLastError();
            }
            req->win32_err = err;
            req->transferred = err == ERROR_HANDLE_EOF ? 0 : count;
            aio_co_schedule(req->req_ctx, req->co);
        }

        if (saw_stop) {
            break;
        }
    }
    return NULL;
}

static void *win32_aio_qiov_contiguous_base(const QEMUIOVector *qiov)
{
    uint8_t *first = NULL;
    uint8_t *expected = NULL;

    for (int i = 0; i < qiov->niov; i++) {
        size_t len = qiov->iov[i].iov_len;
        uint8_t *base = qiov->iov[i].iov_base;

        if (len == 0) {
            continue;
        }
        if (!first) {
            first = base;
        } else if (base != expected) {
            return NULL;
        }
        expected = base + len;
    }
    return first;
}

static bool win32_aio_build_sg_list(const QEMUIOVector *qiov, uint64_t bytes,
                                    size_t page_size,
                                    FILE_SEGMENT_ELEMENT *stack_segs,
                                    size_t stack_cap,
                                    FILE_SEGMENT_ELEMENT **segs_out,
                                    bool *heap_alloc_out)
{
    size_t npages;
    size_t seg_idx = 0;
    FILE_SEGMENT_ELEMENT *segs;

    if (page_size != 4096 || bytes == 0 || (bytes & 4095) != 0) {
        return false;
    }

    for (int i = 0; i < qiov->niov; i++) {
        size_t len = qiov->iov[i].iov_len;
        uintptr_t base = (uintptr_t)qiov->iov[i].iov_base;

        if (len == 0) {
            continue;
        }
        if ((base & 4095) != 0 || (len & 4095) != 0) {
            return false;
        }
    }

    npages = (size_t)(bytes / 4096);
    if (npages + 1 <= stack_cap) {
        segs = stack_segs;
        *heap_alloc_out = false;
    } else {
        segs = g_try_new(FILE_SEGMENT_ELEMENT, npages + 1);
        if (!segs) {
            return false;
        }
        *heap_alloc_out = true;
    }

    for (int i = 0; i < qiov->niov; i++) {
        size_t len = qiov->iov[i].iov_len;
        uint8_t *base = qiov->iov[i].iov_base;

        for (size_t off = 0; off < len; off += 4096) {
            segs[seg_idx++].Alignment = (ULONGLONG)(uintptr_t)(base + off);
        }
    }
    assert(seg_idx == npages);
    segs[npages].Alignment = 0;
    *segs_out = segs;
    return true;
}

int coroutine_fn win32_aio_co_submit(BlockDriverState *bs,
        QEMUWin32AIOState *aio, HANDLE hfile,
        uint64_t offset, uint64_t bytes, QEMUIOVector *qiov, int type)
{
    Win32AioCoReq req;
    void *bounce_buf = NULL;
    int bucket = -1;
    void *contiguous_buf;
    void *buf = NULL;
    FILE_SEGMENT_ELEMENT stack_segs[65];
    FILE_SEGMENT_ELEMENT *sg_segs = NULL;
    bool sg_heap = false;
    BOOL ok;
    DWORD sync_transferred = 0;
    DWORD transferred = 0;
    DWORD win32_err;
    int ret = 0;
    bool direct = bs->open_flags & BDRV_O_NOCACHE;
    bool is_read = (type & QEMU_AIO_TYPE_MASK) == QEMU_AIO_READ;

    assert(aio->aio_ctx);
    if (bytes != qiov->size || bytes > BDRV_REQUEST_MAX_BYTES ||
        bytes > UINT32_MAX) {
        return -EINVAL;
    }
    if (bytes == 0) {
        return 0;
    }
    if (direct && (!QEMU_IS_ALIGNED(offset, bs->bl.request_alignment) ||
                   !QEMU_IS_ALIGNED(bytes, bs->bl.request_alignment))) {
        return -EINVAL;
    }

    contiguous_buf = win32_aio_qiov_contiguous_base(qiov);
    if (contiguous_buf &&
        (!direct || QEMU_PTR_IS_ALIGNED(contiguous_buf, bdrv_min_mem_align(bs)))) {
        buf = contiguous_buf;
    } else if (!qatomic_read(&aio->sg_disabled) &&
               direct &&
               bytes <= 2 * MiB &&
               bdrv_min_mem_align(bs) <= 4096 &&
               win32_aio_build_sg_list(qiov, bytes, aio->pool_align,
                                       stack_segs, ARRAY_SIZE(stack_segs),
                                       &sg_segs, &sg_heap)) {
        /* Zero-copy scatter/gather directly across guest 4 KiB pages. */
    } else {
        bounce_buf = win32_aio_bounce_alloc(aio, bs, bytes, &bucket);
        if (!bounce_buf) {
            return -ENOMEM;
        }
        if (!is_read) {
            iov_to_buf(qiov->iov, qiov->niov, 0, bounce_buf, bytes);
        }
        buf = bounce_buf;
    }

    if (sg_segs) {
        req = (Win32AioCoReq) {
            .ov = {
                .Offset = (DWORD)offset,
                .OffsetHigh = (DWORD)(offset >> 32),
                .hEvent = NULL,
            },
            .hfile = hfile,
            .co = qemu_coroutine_self(),
            .req_ctx = qemu_get_current_aio_context(),
        };
        if (is_read) {
            ok = ReadFileScatter(hfile, sg_segs, (DWORD)bytes, NULL, &req.ov);
        } else {
            ok = WriteFileGather(hfile, sg_segs, (DWORD)bytes, NULL, &req.ov);
        }
        win32_err = ok ? ERROR_SUCCESS : GetLastError();
        if (!ok && (win32_err == ERROR_INVALID_PARAMETER ||
                    win32_err == ERROR_INVALID_FUNCTION ||
                    win32_err == ERROR_NOT_SUPPORTED)) {
            qatomic_set(&aio->sg_disabled, true);
            if (sg_heap) {
                g_free(sg_segs);
            }
            sg_segs = NULL;
            sg_heap = false;
            bounce_buf = win32_aio_bounce_alloc(aio, bs, bytes, &bucket);
            if (!bounce_buf) {
                return -ENOMEM;
            }
            if (!is_read) {
                iov_to_buf(qiov->iov, qiov->niov, 0, bounce_buf, bytes);
            }
            buf = bounce_buf;
        } else if (win32_err == ERROR_IO_PENDING ||
                   (ok && !aio->skip_iocp_on_success)) {
            qemu_coroutine_yield();
            win32_err = req.win32_err;
            transferred = req.transferred;
            goto complete;
        } else {
            transferred = ok ? (DWORD)req.ov.InternalHigh : 0;
            goto complete;
        }
    }

    /* The waiter can queue the coroutine before the system call returns. */
    req = (Win32AioCoReq) {
        .ov = {
            .Offset = (DWORD)offset,
            .OffsetHigh = (DWORD)(offset >> 32),
            .hEvent = NULL,
        },
        .hfile = hfile,
        .co = qemu_coroutine_self(),
        .req_ctx = qemu_get_current_aio_context(),
    };
    if (is_read) {
        ok = ReadFile(hfile, buf, (DWORD)bytes,
                      aio->skip_iocp_on_success ? &sync_transferred : NULL,
                      &req.ov);
    } else {
        ok = WriteFile(hfile, buf, (DWORD)bytes,
                       aio->skip_iocp_on_success ? &sync_transferred : NULL,
                       &req.ov);
    }
    win32_err = ok ? ERROR_SUCCESS : GetLastError();
    if (win32_err == ERROR_IO_PENDING || (ok && !aio->skip_iocp_on_success)) {
        qemu_coroutine_yield();
        win32_err = req.win32_err;
        transferred = req.transferred;
    } else {
        transferred = ok ? sync_transferred : 0;
    }

complete:
    if (sg_heap) {
        g_free(sg_segs);
    }
    if (win32_err != ERROR_SUCCESS &&
        !(is_read && win32_err == ERROR_HANDLE_EOF)) {
        ret = win32_error_to_errno(win32_err);
    } else if (transferred > bytes || (!is_read && transferred < bytes)) {
        ret = -EIO;
    } else if (is_read) {
        if (bounce_buf && transferred) {
            iov_from_buf(qiov->iov, qiov->niov, 0, bounce_buf, transferred);
        }
        if (transferred < bytes) {
            qemu_iovec_memset(qiov, transferred, 0, bytes - transferred);
        }
    }

    win32_aio_bounce_free(aio, bounce_buf, bucket);
    return ret;
}

int win32_aio_attach(QEMUWin32AIOState *aio, HANDLE hfile)
{
    UCHAR modes = FILE_SKIP_COMPLETION_PORT_ON_SUCCESS |
                  FILE_SKIP_SET_EVENT_ON_HANDLE;

    if (!CreateIoCompletionPort(hfile, aio->hIOCP, WIN32_AIO_KEY_IO, 0)) {
        return win32_error_to_errno(GetLastError());
    }
    if (!aio->aio_ctx) {
        aio->skip_iocp_on_success =
            SetFileCompletionNotificationModes(hfile, modes) != 0;
    } else if (aio->skip_iocp_on_success) {
        if (!SetFileCompletionNotificationModes(hfile, modes)) {
            return win32_error_to_errno(GetLastError());
        }
    } else {
        SetFileCompletionNotificationModes(hfile,
                                           FILE_SKIP_SET_EVENT_ON_HANDLE);
    }
    return 0;
}

void win32_aio_detach_aio_context(QEMUWin32AIOState *aio,
                                  AioContext *old_context)
{
    assert(aio->aio_ctx == old_context);
    /* Block layer drain has waited for all requests to finish. */
    if (!PostQueuedCompletionStatus(aio->hIOCP, 0, WIN32_AIO_KEY_STOP, NULL)) {
        error_report("PostQueuedCompletionStatus failed: %lu", GetLastError());
        abort();
    }
    qemu_thread_join(&aio->waiter_thread);
    aio->aio_ctx = NULL;
}

void win32_aio_attach_aio_context(QEMUWin32AIOState *aio,
                                  AioContext *new_context)
{
    assert(!aio->aio_ctx);
    aio->aio_ctx = new_context;
    qemu_thread_create(&aio->waiter_thread, "win32-aio", win32_aio_waiter, aio,
                       QEMU_THREAD_JOINABLE);
}

QEMUWin32AIOState *win32_aio_init(void)
{
    HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    QEMUWin32AIOState *s;

    if (!port) {
        return NULL;
    }
    s = g_new0(QEMUWin32AIOState, 1);
    s->hIOCP = port;
    qemu_mutex_init(&s->pool_lock);
    s->pool_align = qemu_real_host_page_size();
    return s;
}

void win32_aio_cleanup(QEMUWin32AIOState *aio)
{
    assert(!aio->aio_ctx);
    for (int i = 0; i < ARRAY_SIZE(aio->pool); i++) {
        Win32AioBounceBucket *pool = &aio->pool[i];

        for (unsigned int j = 0; j < pool->count; j++) {
            qemu_vfree(pool->buffers[j]);
        }
    }
    qemu_mutex_destroy(&aio->pool_lock);
    CloseHandle(aio->hIOCP);
    g_free(aio);
}
