#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int main(void)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd == -1) {
        perror("socket");
        return 1;
    }

    struct sockaddr_in target = {
        .sin_family = AF_INET,
        .sin_port = htons(80),
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
    };

    int result = connect(fd, (const struct sockaddr *)&target, sizeof(target));
    int connect_errno = errno;
    close(fd);

    if (result == -1 && connect_errno == EACCES) {
        puts("PASS: connect(127.0.0.1) was denied with EACCES");
        return 0;
    }

    if (result == 0) {
        puts("FAIL: connection to 127.0.0.1 unexpectedly succeeded");
        return 1;
    }

    fprintf(stderr, "FAIL: expected EACCES, got %s (%d)\n",
            strerror(connect_errno), connect_errno);
    return 1;
}
