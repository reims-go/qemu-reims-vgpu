/*
 * QEMU aio implementation
 *
 * Copyright IBM Corp., 2008
 * Copyright Red Hat Inc., 2012
 *
 * Authors:
 *  Anthony Liguori   <aliguori@us.ibm.com>
 *  Paolo Bonzini     <pbonzini@redhat.com>
 *
 * This work is licensed under the terms of the GNU GPL, version 2.  See
 * the COPYING file in the top-level directory.
 *
 * Contributions after 2012-01-13 are licensed under the terms of the
 * GNU GPL, version 2 or (at your option) any later version.
 */

#include "qemu/osdep.h"
#include "block/block.h"
#include "qemu/main-loop.h"
#include "qemu/lockcnt.h"
#include "qemu/queue.h"
#include "qemu/sockets.h"
#include "qapi/error.h"
#include "qemu/rcu.h"
#include "qemu/rcu_queue.h"
#include "qemu/error-report.h"
#include "system/iothread.h"

struct AioHandler {
    EventNotifier *e;
    IOHandler *io_read;
    IOHandler *io_write;
    EventNotifierHandler *io_notify;
    AioPollFn *io_poll;
    EventNotifierHandler *io_poll_ready;
    EventNotifierHandler *io_poll_begin;
    EventNotifierHandler *io_poll_end;
    GPollFD pfd;
    int deleted;
    bool poll_ready;
    void *opaque;
    AioPolledEvent poll;
    int64_t last_dispatch_timestamp;
    QLIST_ENTRY(AioHandler) node;
    QLIST_ENTRY(AioHandler) node_poll;
};

bool aio_poll_disabled(AioContext *ctx)
{
    return qatomic_read(&ctx->poll_disable_cnt);
}

static void aio_remove_fd_handler(AioContext *ctx, AioHandler *node)
{
    /*
     * If the GSource is in the process of being destroyed then
     * g_source_remove_poll() causes an assertion failure.  Skip
     * removal in that case, because glib cleans up its state during
     * destruction anyway.
     */
    if (!g_source_is_destroyed(&ctx->source)) {
        g_source_remove_poll(&ctx->source, &node->pfd);
    }

    /* If aio_poll is in progress, just mark the node as deleted */
    if (qemu_lockcnt_count(&ctx->list_lock)) {
        node->deleted = 1;
        node->pfd.revents = 0;
    } else {
        /* Otherwise, delete it for real.  We can't just mark it as
         * deleted because deleted nodes are only cleaned up after
         * releasing the list_lock.
         */
        QLIST_REMOVE(node, node);
        QLIST_SAFE_REMOVE(node, node_poll);
        g_free(node);
    }
}

void aio_set_fd_handler(AioContext *ctx,
                        int fd,
                        IOHandler *io_read,
                        IOHandler *io_write,
                        AioPollFn *io_poll,
                        IOHandler *io_poll_ready,
                        void *opaque)
{
    AioHandler *old_node;
    AioHandler *node = NULL;
    SOCKET s;
    int poll_disable_change = 0;

    if (!fd_is_socket(fd)) {
        error_report("fd=%d is not a socket, AIO implementation is missing", fd);
        return;
    }

    s = _get_osfhandle(fd);

    qemu_lockcnt_lock(&ctx->list_lock);
    QLIST_FOREACH(old_node, &ctx->aio_handlers, node) {
        if (old_node->pfd.fd == s && !old_node->deleted) {
            break;
        }
    }

    if (io_read || io_write) {
        HANDLE event;
        long bitmask = 0;

        /* Alloc and insert if it's not already there */
        node = g_new0(AioHandler, 1);
        node->pfd.fd = s;

        node->pfd.events = 0;
        if (io_read) {
            node->pfd.events |= G_IO_IN;
        }
        if (io_write) {
            node->pfd.events |= G_IO_OUT;
        }

        node->e = &ctx->notifier;

        /* Update handler with latest information */
        node->opaque = opaque;
        node->io_read = io_read;
        node->io_write = io_write;

        if (io_read) {
            bitmask |= FD_READ | FD_ACCEPT | FD_CLOSE;
        }

        if (io_write) {
            bitmask |= FD_WRITE | FD_CONNECT;
        }

        QLIST_INSERT_HEAD_RCU(&ctx->aio_handlers, node, node);
        if (!old_node) {
            poll_disable_change = 1;
        }
        event = event_notifier_get_handle(&ctx->notifier);
        qemu_socket_select_nofail(fd, event, bitmask);
    } else if (old_node) {
        poll_disable_change = -1;
    }
    if (poll_disable_change) {
        qatomic_set(&ctx->poll_disable_cnt,
                   qatomic_read(&ctx->poll_disable_cnt) + poll_disable_change);
    }
    if (old_node) {
        aio_remove_fd_handler(ctx, old_node);
    }

    qemu_lockcnt_unlock(&ctx->list_lock);
    aio_notify(ctx);
}

void aio_set_event_notifier(AioContext *ctx,
                            EventNotifier *e,
                            EventNotifierHandler *io_notify,
                            AioPollFn *io_poll,
                            EventNotifierHandler *io_poll_ready)
{
    AioHandler *node;
    int poll_disable_change = 0;

    if (io_poll && !io_poll_ready) {
        io_poll = NULL;
    }

    qemu_lockcnt_lock(&ctx->list_lock);
    QLIST_FOREACH(node, &ctx->aio_handlers, node) {
        if (node->e == e && !node->io_read && !node->io_write && !node->deleted) {
            break;
        }
    }

    /* Are we deleting the fd handler? */
    if (!io_notify) {
        if (node) {
            poll_disable_change = -!node->io_poll;
            aio_remove_fd_handler(ctx, node);
        }
    } else {
        if (node == NULL) {
            /* Alloc and insert if it's not already there */
            node = g_new0(AioHandler, 1);
            node->e = e;
            node->pfd.fd = (uintptr_t)event_notifier_get_handle(e);
            node->pfd.events = G_IO_IN;
            QLIST_INSERT_HEAD_RCU(&ctx->aio_handlers, node, node);

            g_source_add_poll(&ctx->source, &node->pfd);
            if (!io_poll) {
                poll_disable_change = 1;
            } else {
                QLIST_INSERT_HEAD(&ctx->poll_aio_handlers, node, node_poll);
            }
        } else {
            bool had_poll = node->io_poll != NULL;
            bool has_poll = io_poll != NULL;
            poll_disable_change = !has_poll - !had_poll;
            if (has_poll && !had_poll) {
                QLIST_INSERT_HEAD(&ctx->poll_aio_handlers, node, node_poll);
            } else if (!has_poll && had_poll) {
                QLIST_SAFE_REMOVE(node, node_poll);
            }
        }
        /* Update handler with latest information */
        node->io_notify = io_notify;
        node->io_poll = io_poll;
        node->io_poll_ready = io_poll_ready;
    }

    if (poll_disable_change) {
        qatomic_set(&ctx->poll_disable_cnt,
                   qatomic_read(&ctx->poll_disable_cnt) + poll_disable_change);
    }

    qemu_lockcnt_unlock(&ctx->list_lock);
    aio_notify(ctx);
}

void aio_set_event_notifier_poll(AioContext *ctx,
                                 EventNotifier *notifier,
                                 EventNotifierHandler *io_poll_begin,
                                 EventNotifierHandler *io_poll_end)
{
    AioHandler *node;

    qemu_lockcnt_lock(&ctx->list_lock);
    QLIST_FOREACH(node, &ctx->aio_handlers, node) {
        if (node->e == notifier && !node->io_read && !node->io_write &&
            !node->deleted) {
            node->io_poll_begin = io_poll_begin;
            node->io_poll_end = io_poll_end;
            break;
        }
    }
    qemu_lockcnt_unlock(&ctx->list_lock);
}

static bool win32_poll_set_started(AioContext *ctx, bool started)
{
    AioHandler *node;
    bool any_ready = false;

    if (started == ctx->poll_started) {
        return false;
    }
    ctx->poll_started = started;

    QLIST_FOREACH(node, &ctx->poll_aio_handlers, node_poll) {
        EventNotifierHandler *fn;

        if (node->deleted) {
            continue;
        }
        fn = started ? node->io_poll_begin : node->io_poll_end;
        if (fn) {
            fn(node->e);
        }
        if (!started && node->io_poll && node->io_poll(node->e)) {
            node->poll_ready = true;
            any_ready = true;
        }
    }
    return any_ready;
}

/* Caller must hold ctx->list_lock. */
static bool aio_prepare_select(AioContext *ctx)
{
    static struct timeval tv0;
    AioHandler *node;
    bool have_sockets = false;
    bool have_select_revents = false;
    fd_set rfds, wfds;

    /* Fill fd sets lazily so IOThreads without sockets skip Winsock select(). */
    QLIST_FOREACH_RCU(node, &ctx->aio_handlers, node) {
        if (node->deleted) {
            continue;
        }
        if (node->io_read || node->io_write) {
            if (!have_sockets) {
                FD_ZERO(&rfds);
                FD_ZERO(&wfds);
                have_sockets = true;
            }
            if (node->io_read) {
                FD_SET((SOCKET)node->pfd.fd, &rfds);
            }
            if (node->io_write) {
                FD_SET((SOCKET)node->pfd.fd, &wfds);
            }
        }
    }

    if (have_sockets && select(0, &rfds, &wfds, NULL, &tv0) > 0) {
        QLIST_FOREACH_RCU(node, &ctx->aio_handlers, node) {
            if (node->deleted || (!node->io_read && !node->io_write)) {
                continue;
            }
            node->pfd.revents = 0;
            if (node->io_read && FD_ISSET(node->pfd.fd, &rfds)) {
                node->pfd.revents |= G_IO_IN;
                have_select_revents = true;
            }

            if (node->io_write && FD_ISSET(node->pfd.fd, &wfds)) {
                node->pfd.revents |= G_IO_OUT;
                have_select_revents = true;
            }
        }
    }

    return have_select_revents;
}

bool aio_prepare(AioContext *ctx)
{
    bool poll_ready;
    bool select_ready;

    /*
     * We have to walk very carefully in case aio_set_fd_handler is
     * called while we're walking.
     */
    qemu_lockcnt_inc(&ctx->list_lock);
    poll_ready = win32_poll_set_started(ctx, false);
    select_ready = aio_prepare_select(ctx);
    qemu_lockcnt_dec(&ctx->list_lock);
    return poll_ready || select_ready;
}

bool aio_pending(AioContext *ctx)
{
    AioHandler *node;
    bool result = false;

    /*
     * We have to walk very carefully in case aio_set_fd_handler is
     * called while we're walking.
     */
    qemu_lockcnt_inc(&ctx->list_lock);
    QLIST_FOREACH_RCU(node, &ctx->aio_handlers, node) {
        if (node->poll_ready && node->io_poll_ready) {
            result = true;
            break;
        }
        if (node->pfd.revents && node->io_notify) {
            result = true;
            break;
        }

        if ((node->pfd.revents & G_IO_IN) && node->io_read) {
            result = true;
            break;
        }
        if ((node->pfd.revents & G_IO_OUT) && node->io_write) {
            result = true;
            break;
        }
    }

    qemu_lockcnt_dec(&ctx->list_lock);
    return result;
}

static bool aio_dispatch_handlers(AioContext *ctx, HANDLE event,
                                  int64_t dispatch_ns)
{
    AioHandler *node;
    bool progress = false;
    AioHandler *tmp;

    /*
     * We have to walk very carefully in case aio_set_fd_handler is
     * called while we're walking.
     */
    QLIST_FOREACH_SAFE_RCU(node, &ctx->aio_handlers, node, tmp) {
        int revents = node->pfd.revents;
        bool poll_ready = node->poll_ready;

        node->poll_ready = false;

        if (!node->deleted && poll_ready && revents == 0 &&
            event_notifier_get_handle(node->e) != event &&
            node->io_poll_ready) {
            /*
             * Remove temporarily to avoid infinite loops if ->io_poll_ready()
             * invokes nested aio_poll().
             */
            QLIST_SAFE_REMOVE(node, node_poll);
            node->io_poll_ready(node->e);
            if (!node->deleted && node->io_poll &&
                !QLIST_IS_INSERTED(node, node_poll)) {
                QLIST_INSERT_HEAD(&ctx->poll_aio_handlers, node, node_poll);
            }
            if (ctx->poll_max_ns && QLIST_IS_INSERTED(node, node_poll)) {
                node->last_dispatch_timestamp = dispatch_ns;
            }
            if (node->e != &ctx->notifier) {
                progress = true;
            }
        }

        if (!node->deleted &&
            (revents || event_notifier_get_handle(node->e) == event) &&
            node->io_notify) {
            node->pfd.revents = 0;
            node->io_notify(node->e);

            if (ctx->poll_max_ns && QLIST_IS_INSERTED(node, node_poll)) {
                node->last_dispatch_timestamp = dispatch_ns;
            }

            /* aio_notify() does not count as progress */
            if (node->e != &ctx->notifier) {
                progress = true;
            }
        }

        if (!node->deleted &&
            (node->io_read || node->io_write)) {
            node->pfd.revents = 0;
            if ((revents & G_IO_IN) && node->io_read) {
                node->io_read(node->opaque);
                progress = true;
            }
            if ((revents & G_IO_OUT) && node->io_write) {
                node->io_write(node->opaque);
                progress = true;
            }

            /* if the next select() will return an event, we have progressed */
            if (event == event_notifier_get_handle(&ctx->notifier)) {
                WSANETWORKEVENTS ev;
                WSAEnumNetworkEvents(node->pfd.fd, event, &ev);
                if (ev.lNetworkEvents) {
                    progress = true;
                }
            }
        }

        if (node->deleted) {
            if (qemu_lockcnt_dec_if_lock(&ctx->list_lock)) {
                QLIST_REMOVE(node, node);
                QLIST_SAFE_REMOVE(node, node_poll);
                g_free(node);
                qemu_lockcnt_inc_and_unlock(&ctx->list_lock);
            }
        }
    }

    return progress;
}

void aio_dispatch(AioContext *ctx)
{
    qemu_lockcnt_inc(&ctx->list_lock);
    aio_bh_poll(ctx);
    aio_dispatch_handlers(ctx, INVALID_HANDLE_VALUE, 0);
    qemu_lockcnt_dec(&ctx->list_lock);
    timerlistgroup_run_timers(&ctx->tlg);
}

static bool win32_run_poll_handlers_once(AioContext *ctx, int64_t *timeout_ns)
{
    AioHandler *node;
    AioHandler *tmp;
    bool progress = false;

    QLIST_FOREACH_SAFE(node, &ctx->poll_aio_handlers, node_poll, tmp) {
        if (!node->deleted && node->io_poll && node->io_poll(node->e)) {
            node->poll_ready = true;
            *timeout_ns = 0;
            if (node->e != &ctx->notifier) {
                progress = true;
            }
        }
    }

    return progress;
}

static bool win32_try_poll_mode(AioContext *ctx, int64_t *timeout_ns)
{
    int64_t max_ns;
    int64_t start_time;
    int64_t elapsed_time;
    bool progress = false;

    if (qatomic_read(&ctx->poll_disable_cnt) ||
        QLIST_EMPTY(&ctx->poll_aio_handlers)) {
        return false;
    }

    max_ns = qemu_soonest_timeout(*timeout_ns, ctx->poll_ns);
    if (!max_ns) {
        return false;
    }

    win32_poll_set_started(ctx, true);

    RCU_READ_LOCK_GUARD();

    start_time = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
    do {
        if (win32_run_poll_handlers_once(ctx, timeout_ns)) {
            progress = true;
            break;
        }
        elapsed_time = qemu_clock_get_ns(QEMU_CLOCK_REALTIME) - start_time;
        if (qatomic_read(&ctx->poll_disable_cnt)) {
            break;
        }
        max_ns = qemu_soonest_timeout(*timeout_ns, max_ns);
    } while (elapsed_time < max_ns);

    if (!progress && *timeout_ns != -1) {
        *timeout_ns -= MIN(*timeout_ns, elapsed_time);
    }

    return progress;
}

static void win32_adjust_polling_time(AioContext *ctx, int64_t block_ns)
{
    if (block_ns > ctx->poll_ns) {
        int64_t grow = ctx->poll_grow;

        if (block_ns > ctx->poll_ns * grow) {
            ctx->poll_ns = block_ns;
        } else {
            ctx->poll_ns *= grow;
        }

        if (ctx->poll_ns > ctx->poll_max_ns) {
            ctx->poll_ns = ctx->poll_max_ns;
        }
    } else if (block_ns < (ctx->poll_ns / ctx->poll_shrink)) {
        ctx->poll_ns /= ctx->poll_shrink;
    }
}

static void win32_update_handler_poll_times(AioContext *ctx, int64_t block_ns,
                                            int64_t dispatch_time)
{
    AioHandler *node;
    int64_t max_poll_ns = -1;

    QLIST_FOREACH(node, &ctx->poll_aio_handlers, node_poll) {
        if (node->deleted) {
            continue;
        }
        if (node->last_dispatch_timestamp == dispatch_time) {
            node->poll.ns = node->poll.ns
                ? (node->poll.ns - (node->poll.ns >> ctx->poll_weight))
                + (block_ns >> ctx->poll_weight) : block_ns;

            if (node->poll.ns > ctx->poll_max_ns) {
                node->poll.ns = 0;
            }
            max_poll_ns = MAX(max_poll_ns, node->poll.ns);
        } else {
            if (node->poll.ns != 0) {
                node->poll.ns += block_ns;
                if (node->poll.ns > ctx->poll_max_ns) {
                    node->poll.ns = 0;
                }
            }
        }
    }
    if (max_poll_ns >= 0) {
        win32_adjust_polling_time(ctx, max_poll_ns);
    }
}

bool aio_poll(AioContext *ctx, bool blocking)
{
    AioHandler *node;
    HANDLE events[MAXIMUM_WAIT_OBJECTS];
    bool progress, have_select_revents, poll_hit, first;
    bool use_notify_me;
    unsigned count;
    int64_t timeout_ns;
    int64_t start = 0;
    int64_t dispatch_ns = 0;
    int64_t block_ns = 0;

    /*
     * There cannot be two concurrent aio_poll calls for the same AioContext (or
     * an aio_poll concurrent with a GSource prepare/check/dispatch callback).
     * We rely on this below to avoid slow locked accesses to ctx->notify_me.
     *
     * aio_poll() may only be called in the AioContext's thread. iohandler_ctx
     * is special in that it runs in the main thread, but that thread's context
     * is qemu_aio_context.
     */
    assert(in_aio_context_home_thread(ctx == iohandler_get_aio_context() ?
                                      qemu_get_aio_context() : ctx));
    progress = false;

    qemu_lockcnt_inc(&ctx->list_lock);
    if (ctx->poll_max_ns) {
        start = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
    }

    have_select_revents = aio_prepare_select(ctx);
    timeout_ns = (blocking && !have_select_revents)
        ? aio_compute_timeout(ctx) : 0;

    poll_hit = (ctx->poll_max_ns && timeout_ns != 0)
        ? win32_try_poll_mode(ctx, &timeout_ns) : false;

    if (poll_hit && !qatomic_read(&ctx->poll_disable_cnt) &&
        !have_select_revents) {
        aio_notify_accept(ctx);
        dispatch_ns = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
        block_ns = dispatch_ns - start;
        progress |= aio_bh_poll(ctx);
        progress |= aio_dispatch_handlers(ctx, INVALID_HANDLE_VALUE, dispatch_ns);
        win32_update_handler_poll_times(ctx, block_ns, dispatch_ns);
        qemu_lockcnt_dec(&ctx->list_lock);
        progress |= timerlistgroup_run_timers(&ctx->tlg);
        return progress;
    }

    /* Disable poll mode before entering WaitForMultipleObjects (and on non-blocking calls). */
    if (ctx->poll_started && (timeout_ns != 0 || !blocking)) {
        if (win32_poll_set_started(ctx, false)) {
            timeout_ns = 0;
            poll_hit = true;
        }
    }

    use_notify_me = timeout_ns != 0;
    if (use_notify_me) {
        qatomic_set(&ctx->notify_me, qatomic_read(&ctx->notify_me) + 2);
        /*
         * Write ctx->notify_me before reading ctx->notified.  Pairs with
         * smp_mb in aio_notify().
         */
        smp_mb();

        if (qatomic_read(&ctx->notified)) {
            timeout_ns = 0;
        }
    }

    /* fill fd sets */
    count = 0;
    QLIST_FOREACH_RCU(node, &ctx->aio_handlers, node) {
        if (!node->deleted && node->io_notify) {
            assert(count < MAXIMUM_WAIT_OBJECTS);
            events[count++] = event_notifier_get_handle(node->e);
        }
    }

    first = true;

    /* ctx->notifier is always registered.  */
    assert(count > 0);

    /* Multiple iterations, all of them non-blocking except the first,
     * may be necessary to process all pending events.  After the first
     * WaitForMultipleObjects call ctx->notify_me will be decremented.
     */
    do {
        HANDLE event;
        int ret;
        int timeout_ms = (first && timeout_ns != 0 && !have_select_revents && !poll_hit)
            ? qemu_timeout_ns_to_ms(timeout_ns) : 0;

        ret = WaitForMultipleObjects(count, events, FALSE, timeout_ms);
        if (first && use_notify_me) {
            qatomic_store_release(&ctx->notify_me,
                                  qatomic_read(&ctx->notify_me) - 2);
        }
        if (first) {
            aio_notify_accept(ctx);
            if (ctx->poll_max_ns) {
                dispatch_ns = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
                block_ns = dispatch_ns - start;
            }
            progress |= aio_bh_poll(ctx);
        }

        /* if we have any signaled events, dispatch event */
        event = NULL;
        if ((DWORD) (ret - WAIT_OBJECT_0) < count) {
            event = events[ret - WAIT_OBJECT_0];
            events[ret - WAIT_OBJECT_0] = events[--count];
        } else if (!have_select_revents && !(first && poll_hit)) {
            first = false;
            break;
        }

        have_select_revents = false;
        first = false;

        progress |= aio_dispatch_handlers(ctx, event, dispatch_ns);
    } while (count > 0);

    if (ctx->poll_max_ns) {
        win32_update_handler_poll_times(ctx, block_ns, dispatch_ns);
    }

    qemu_lockcnt_dec(&ctx->list_lock);

    progress |= timerlistgroup_run_timers(&ctx->tlg);
    return progress;
}

bool aio_context_setup(AioContext *ctx, Error **errp)
{
    return true;
}

void aio_context_destroy(AioContext *ctx)
{
}

void aio_context_set_poll_params(AioContext *ctx, int64_t max_ns,
                                 int64_t grow, int64_t shrink,
                                 int64_t weight, Error **errp)
{
    AioHandler *node;

    qemu_lockcnt_inc(&ctx->list_lock);
    QLIST_FOREACH(node, &ctx->aio_handlers, node) {
        node->poll.ns = 0;
    }
    qemu_lockcnt_dec(&ctx->list_lock);

    ctx->poll_max_ns = max_ns;
    ctx->poll_grow = (grow ? grow : IOTHREAD_POLL_GROW_DEFAULT);
    ctx->poll_shrink = (shrink ? shrink : IOTHREAD_POLL_SHRINK_DEFAULT);
    ctx->poll_weight = (weight ? weight : IOTHREAD_POLL_WEIGHT_DEFAULT);
    ctx->poll_ns = 0;

    aio_notify(ctx);
}

void aio_context_set_aio_params(AioContext *ctx, int64_t max_batch)
{
    ctx->aio_max_batch = max_batch;
    aio_notify(ctx);
}
