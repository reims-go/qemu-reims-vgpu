/*
 * Dynamically sized Winsock fd_set helpers to avoid the default
 * FD_SETSIZE=64 truncation in Win32 main-loop select().
 */
#ifndef QEMU_WIN32_FDSET_H
#define QEMU_WIN32_FDSET_H

typedef struct QemuWin32FdSet {
    u_int fd_count;
    SOCKET fd_array[];
} QemuWin32FdSet;

G_STATIC_ASSERT(offsetof(QemuWin32FdSet, fd_array) == offsetof(fd_set, fd_array));
G_STATIC_ASSERT(sizeof(QemuWin32FdSet) == sizeof(SOCKET));

static inline QemuWin32FdSet *qemu_win32_fdset_new(guint capacity)
{
    return g_malloc0_n((size_t)capacity + 1, sizeof(SOCKET));
}

static inline bool qemu_win32_fdset_contains(const QemuWin32FdSet *set,
                                            SOCKET fd)
{
    for (u_int i = 0; i < set->fd_count; i++) {
        if (set->fd_array[i] == fd) {
            return true;
        }
    }
    return false;
}

static inline void qemu_win32_fdset_add(QemuWin32FdSet *set, SOCKET fd)
{
    if (!qemu_win32_fdset_contains(set, fd)) {
        set->fd_array[set->fd_count++] = fd;
    }
}

static inline fd_set *qemu_win32_fdset_native(QemuWin32FdSet *set)
{
    return (fd_set *)set;
}

#endif
