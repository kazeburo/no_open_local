#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    const char *ip = argc > 1 ? argv[1] : "127.0.0.1";
    struct sockaddr_in target4;
    struct sockaddr_in6 target6;
    const struct sockaddr *target;
    socklen_t target_len;

    memset(&target4, 0, sizeof(target4));
    memset(&target6, 0, sizeof(target6));
    if (inet_pton(AF_INET, ip, &target4.sin_addr) == 1) {
        target4.sin_family = AF_INET;
        target4.sin_port = htons(80);
        target = (const struct sockaddr *)&target4;
        target_len = sizeof(target4);
    } else if (inet_pton(AF_INET6, ip, &target6.sin6_addr) == 1) {
        target6.sin6_family = AF_INET6;
        target6.sin6_port = htons(80);
        target = (const struct sockaddr *)&target6;
        target_len = sizeof(target6);
    } else {
        fprintf(stderr, "invalid test IP address: %s\n", ip);
        return 2;
    }

    int family = target->sa_family;
    int fd = socket(family, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (fd == -1) {
        perror("socket");
        return 1;
    }

    int result = connect(fd, target, target_len);
    int connect_errno = errno;
    close(fd);

    if (result == -1 && connect_errno == EACCES) {
        printf("PASS: connect(%s) was denied with EACCES\n", ip);
        return 0;
    }

    if (result == 0) {
        fprintf(stderr, "FAIL: connection to %s unexpectedly succeeded\n", ip);
        return 1;
    }

    fprintf(stderr, "FAIL: expected EACCES, got %s (%d)\n",
            strerror(connect_errno), connect_errno);
    return 1;
}
