#ifndef CLAMD_SOCKET_H
#define CLAMD_SOCKET_H

#include <stddef.h>

/// Connects to a clamd local (Unix domain) socket. Returns the socket
/// descriptor, or -1 with errno set. The receive timeout applies to replies.
int clamd_connect(const char *socket_path, int receive_timeout_seconds);

/// Sends `fd` over `sock` using SCM_RIGHTS, as clamd's FILDES command expects.
/// Returns 0 on success, or -1 with errno set.
int clamd_send_fd(int sock, int fd);

/// Writes all `length` bytes. Returns 0 on success, or -1 with errno set.
int clamd_write_all(int sock, const void *bytes, size_t length);

#endif
