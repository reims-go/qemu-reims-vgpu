#include "qemu/osdep.h"
#include "qemu/win32-fdset.h"

/*
 * Exercise raw Winsock SOCKET handles directly (matching libslirp's
 * slirp_os_socket), bypassing os-win32.h's POSIX/CRT fd wrapper macros.
 */
#undef socket
#undef bind
#undef getsockname
#undef sendto
#undef recv

static void test_duplicate_and_empty(void)
{
    QemuWin32FdSet *set = qemu_win32_fdset_new(2);
    SOCKET first = (SOCKET)UINT64_C(0x100000041);

    g_assert_cmpuint(set->fd_count, ==, 0);
    g_assert_false(qemu_win32_fdset_contains(set, first));
    qemu_win32_fdset_add(set, first);
    qemu_win32_fdset_add(set, first);
    qemu_win32_fdset_add(set, first + 1);
    g_assert_cmpuint(set->fd_count, ==, 2);
    g_assert_true(qemu_win32_fdset_contains(set, first));
    g_assert_true(qemu_win32_fdset_contains(set, first + 1));
    g_free(set);
}

static void test_many_ready_sockets(gconstpointer opaque)
{
    guint count = GPOINTER_TO_UINT(opaque);
    SOCKET *receivers = g_new(SOCKET, count);
    QemuWin32FdSet *set = qemu_win32_fdset_new(count);
    struct timeval timeout = { .tv_sec = 5 };
    SOCKET sender = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    char value = 'x';
    int ready;

    g_assert_true(sender != INVALID_SOCKET);
    for (guint i = 0; i < count; i++) {
        struct sockaddr_in addr = {
            .sin_family = AF_INET,
            .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
        };
        int length = sizeof(addr);

        receivers[i] = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        g_assert_true(receivers[i] != INVALID_SOCKET);
        g_assert_cmpint(bind(receivers[i], (struct sockaddr *)&addr,
                             sizeof(addr)), ==, 0);
        g_assert_cmpint(getsockname(receivers[i], (struct sockaddr *)&addr,
                                    &length), ==, 0);
        g_assert_cmpint(sendto(sender, &value, 1, 0,
                               (struct sockaddr *)&addr, length), ==, 1);
        qemu_win32_fdset_add(set, receivers[i]);
        qemu_win32_fdset_add(set, receivers[i]);
    }
    g_assert_cmpuint(set->fd_count, ==, count);

    ready = select(0, qemu_win32_fdset_native(set), NULL, NULL, &timeout);
    g_assert_cmpint(ready, ==, count);
    for (guint i = 0; i < count; i++) {
        g_assert_true(qemu_win32_fdset_contains(set, receivers[i]));
        g_assert_cmpint(recv(receivers[i], &value, 1, 0), ==, 1);
        closesocket(receivers[i]);
    }
    closesocket(sender);
    g_free(receivers);
    g_free(set);
}

int main(int argc, char **argv)
{
    WSADATA data;
    int result;

    g_assert_cmpint(WSAStartup(MAKEWORD(2, 2), &data), ==, 0);
    g_test_init(&argc, &argv, NULL);
    g_test_add_func("/win32-fdset/duplicate-empty", test_duplicate_and_empty);
    g_test_add_data_func("/win32-fdset/63", GUINT_TO_POINTER(63),
                         test_many_ready_sockets);
    g_test_add_data_func("/win32-fdset/64", GUINT_TO_POINTER(64),
                         test_many_ready_sockets);
    g_test_add_data_func("/win32-fdset/65", GUINT_TO_POINTER(65),
                         test_many_ready_sockets);
    g_test_add_data_func("/win32-fdset/128", GUINT_TO_POINTER(128),
                         test_many_ready_sockets);
    g_test_add_data_func("/win32-fdset/1024", GUINT_TO_POINTER(1024),
                         test_many_ready_sockets);
    result = g_test_run();
    WSACleanup();
    return result;
}
