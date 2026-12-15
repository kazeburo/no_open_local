#define _GNU_SOURCE
#if !defined(__linux__)
#error "no-open-local requires Linux with glibc"
#endif
#include <features.h>
#if !defined(__GLIBC__)
#error "no-open-local requires Linux with glibc"
#endif
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

/*
 * Best-effort LD_PRELOAD guard for dynamically linked glibc applications.
 * It rejects non-public IPv4/IPv6 destinations and addresses assigned to a
 * local interface before connect/sendto/sendmsg/sendmmsg reaches libc.
 */

typedef int (*connect_fn)(int, const struct sockaddr *, socklen_t);
typedef ssize_t (*sendto_fn)(int, const void *, size_t, int,
                             const struct sockaddr *, socklen_t);
typedef ssize_t (*send_fn)(int, const void *, size_t, int);
typedef ssize_t (*sendmsg_fn)(int, const struct msghdr *, int);
typedef int (*sendmmsg_fn)(int, struct mmsghdr *, unsigned int, int);

static connect_fn next_connect;
static sendto_fn next_sendto;
static send_fn next_send;
static sendmsg_fn next_sendmsg;
static sendmmsg_fn next_sendmmsg;

#define MAX_DNS_SERVERS 16
static struct sockaddr_storage dns_servers[MAX_DNS_SERVERS];
static size_t dns_server_count;

#define MAX_EXTRA_BLOCKED_NETWORKS 64
struct blocked_network {
    sa_family_t family;
    unsigned int prefix;
    unsigned char address[16];
};
static struct blocked_network extra_blocked_networks[MAX_EXTRA_BLOCKED_NETWORKS];
static size_t extra_blocked_network_count;
static bool invalid_extra_blocked_networks;

static void load_dns_servers(void);
static void load_extra_blocked_networks(void);
static bool v6_is_v4_mapped(const struct in6_addr *a);
static bool matches_extra_blocked_network(const struct sockaddr *addr);

static void resolve_symbols(void) __attribute__((constructor));

static void resolve_symbols(void)
{
    next_connect = (connect_fn)dlsym(RTLD_NEXT, "connect");
    next_sendto = (sendto_fn)dlsym(RTLD_NEXT, "sendto");
    next_send = (send_fn)dlsym(RTLD_NEXT, "send");
    next_sendmsg = (sendmsg_fn)dlsym(RTLD_NEXT, "sendmsg");
    next_sendmmsg = (sendmmsg_fn)dlsym(RTLD_NEXT, "sendmmsg");
    load_dns_servers();
    load_extra_blocked_networks();
}

static bool parse_extra_blocked_network(char *entry)
{
    char *slash = strchr(entry, '/');
    char *prefix_text = NULL;
    if (slash != NULL) {
        if (strchr(slash + 1, '/') != NULL || slash == entry || slash[1] == '\0')
            return false;
        *slash = '\0';
        prefix_text = slash + 1;
    }

    struct blocked_network network;
    memset(&network, 0, sizeof(network));
    unsigned int max_prefix;
    if (inet_pton(AF_INET, entry, network.address) == 1) {
        network.family = AF_INET;
        max_prefix = 32;
    } else if (inet_pton(AF_INET6, entry, network.address) == 1) {
        network.family = AF_INET6;
        max_prefix = 128;
    } else {
        return false;
    }

    network.prefix = max_prefix;
    if (prefix_text != NULL) {
        char *end = NULL;
        errno = 0;
        unsigned long prefix = strtoul(prefix_text, &end, 10);
        if (errno != 0 || end == prefix_text || *end != '\0' || prefix > max_prefix)
            return false;
        network.prefix = (unsigned int)prefix;
    }

    if (extra_blocked_network_count >= MAX_EXTRA_BLOCKED_NETWORKS)
        return false;
    extra_blocked_networks[extra_blocked_network_count++] = network;
    return true;
}

static void load_extra_blocked_networks(void)
{
    const char *setting = getenv("NO_OPEN_LOCAL_DENY_CIDRS");
    if (setting == NULL || *setting == '\0')
        return;

    char *copy = strdup(setting);
    if (copy == NULL) {
        invalid_extra_blocked_networks = true;
        fprintf(stderr, "no-open-local: unable to read NO_OPEN_LOCAL_DENY_CIDRS; denying all IPv4/IPv6 destinations\n");
        return;
    }

    char *save = NULL;
    for (char *entry = strtok_r(copy, ", \t\r\n", &save);
         entry != NULL;
         entry = strtok_r(NULL, ", \t\r\n", &save)) {
        if (!parse_extra_blocked_network(entry)) {
            invalid_extra_blocked_networks = true;
            break;
        }
    }
    free(copy);

    if (invalid_extra_blocked_networks)
        fprintf(stderr, "no-open-local: invalid NO_OPEN_LOCAL_DENY_CIDRS; denying all IPv4/IPv6 destinations\n");
}

static void load_dns_servers(void)
{
    FILE *fp = fopen("/etc/resolv.conf", "r");
    if (fp == NULL)
        return;

    char line[512];
    while (dns_server_count < MAX_DNS_SERVERS &&
           fgets(line, sizeof(line), fp) != NULL) {
        char *save = NULL;
        char *directive = strtok_r(line, " \t\r\n", &save);
        char *address = strtok_r(NULL, " \t\r\n", &save);
        if (directive == NULL || address == NULL ||
            strcmp(directive, "nameserver") != 0 ||
            address[0] == '#' || address[0] == ';')
            continue;

        struct sockaddr_in *v4 = (struct sockaddr_in *)&dns_servers[dns_server_count];
        struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)&dns_servers[dns_server_count];
        memset(&dns_servers[dns_server_count], 0, sizeof(dns_servers[dns_server_count]));

        char *scope = strchr(address, '%');
        unsigned int scope_id = 0;
        if (scope != NULL) {
            *scope++ = '\0';
            scope_id = if_nametoindex(scope);
            if (scope_id == 0) {
                char *end = NULL;
                unsigned long numeric_scope = strtoul(scope, &end, 10);
                if (end != scope && *end == '\0' && numeric_scope <= UINT32_MAX)
                    scope_id = (unsigned int)numeric_scope;
            }
        }

        if (inet_pton(AF_INET, address, &v4->sin_addr) == 1) {
            v4->sin_family = AF_INET;
            dns_server_count++;
        } else if (inet_pton(AF_INET6, address, &v6->sin6_addr) == 1) {
            v6->sin6_family = AF_INET6;
            v6->sin6_scope_id = scope_id;
            dns_server_count++;
        }
    }
    fclose(fp);
}

static bool is_allowed_dns_destination(const struct sockaddr *addr, socklen_t len)
{
    if (addr == NULL)
        return false;

    if (addr->sa_family == AF_INET && len >= sizeof(struct sockaddr_in)) {
        const struct sockaddr_in *dst = (const struct sockaddr_in *)addr;
        if (dst->sin_port != htons(53))
            return false;
        for (size_t i = 0; i < dns_server_count; i++) {
            if (dns_servers[i].ss_family == AF_INET &&
                ((const struct sockaddr_in *)&dns_servers[i])->sin_addr.s_addr ==
                    dst->sin_addr.s_addr)
                return true;
        }
    } else if (addr->sa_family == AF_INET6 && len >= sizeof(struct sockaddr_in6)) {
        const struct sockaddr_in6 *dst = (const struct sockaddr_in6 *)addr;
        if (dst->sin6_port != htons(53))
            return false;
        if (v6_is_v4_mapped(&dst->sin6_addr)) {
            uint32_t mapped_v4;
            memcpy(&mapped_v4, &dst->sin6_addr.s6_addr[12], sizeof(mapped_v4));
            for (size_t i = 0; i < dns_server_count; i++) {
                if (dns_servers[i].ss_family == AF_INET &&
                    ((const struct sockaddr_in *)&dns_servers[i])->sin_addr.s_addr == mapped_v4)
                    return true;
            }
        }
        for (size_t i = 0; i < dns_server_count; i++) {
            if (dns_servers[i].ss_family != AF_INET6)
                continue;
            const struct sockaddr_in6 *server = (const struct sockaddr_in6 *)&dns_servers[i];
            if (memcmp(&server->sin6_addr, &dst->sin6_addr,
                       sizeof(dst->sin6_addr)) == 0 &&
                (server->sin6_scope_id == 0 ||
                 server->sin6_scope_id == dst->sin6_scope_id))
                return true;
        }
    }
    return false;
}

static bool v4_in(uint32_t ip, uint32_t network, unsigned int prefix)
{
    uint32_t mask = prefix == 0 ? 0 : UINT32_MAX << (32 - prefix);
    return (ip & mask) == (network & mask);
}

static bool blocked_v4(uint32_t ip)
{
    /* ip is in host byte order. These are private, loopback, link-local,
       shared, special-purpose, multicast, or reserved address ranges. */
    return v4_in(ip, 0x00000000u, 8)  || /* this network */
           v4_in(ip, 0x0a000000u, 8)  || /* RFC1918 */
           v4_in(ip, 0x64400000u, 10) || /* shared address space */
           v4_in(ip, 0x7f000000u, 8)  || /* loopback */
           v4_in(ip, 0xa9fe0000u, 16) || /* link-local / metadata */
           v4_in(ip, 0xac100000u, 12) || /* RFC1918 */
           v4_in(ip, 0xc0000000u, 24) || /* IETF protocol assignments */
           v4_in(ip, 0xc0a80000u, 16) || /* RFC1918 */
           v4_in(ip, 0xc6120000u, 15) || /* benchmarking */
           v4_in(ip, 0xe0000000u, 4)  || /* multicast */
           v4_in(ip, 0xf0000000u, 4);     /* reserved / limited broadcast */
}

static bool v6_is_v4_mapped(const struct in6_addr *a)
{
    static const unsigned char prefix[12] = {
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff
    };
    return memcmp(a->s6_addr, prefix, sizeof(prefix)) == 0;
}

static bool address_matches_network(const unsigned char *address,
                                    const struct blocked_network *network,
                                    unsigned int address_size)
{
    if (network->prefix > address_size * 8)
        return false;
    unsigned int whole_bytes = network->prefix / 8;
    unsigned int remaining_bits = network->prefix % 8;
    if (whole_bytes > 0 && memcmp(address, network->address, whole_bytes) != 0)
        return false;
    if (remaining_bits > 0) {
        unsigned char mask = (unsigned char)(0xffu << (8 - remaining_bits));
        if ((address[whole_bytes] & mask) != (network->address[whole_bytes] & mask))
            return false;
    }
    return true;
}

static bool matches_extra_blocked_network(const struct sockaddr *addr)
{
    if (addr->sa_family == AF_INET) {
        const struct sockaddr_in *in = (const struct sockaddr_in *)addr;
        const unsigned char *address = (const unsigned char *)&in->sin_addr;
        for (size_t i = 0; i < extra_blocked_network_count; i++) {
            const struct blocked_network *network = &extra_blocked_networks[i];
            if (network->family == AF_INET &&
                address_matches_network(address, network, sizeof(in->sin_addr)))
                return true;
        }
    } else if (addr->sa_family == AF_INET6) {
        const struct sockaddr_in6 *in6 = (const struct sockaddr_in6 *)addr;
        const unsigned char *address = in6->sin6_addr.s6_addr;
        for (size_t i = 0; i < extra_blocked_network_count; i++) {
            const struct blocked_network *network = &extra_blocked_networks[i];
            if (network->family == AF_INET6 &&
                address_matches_network(address, network, sizeof(in6->sin6_addr)))
                return true;
            if (network->family == AF_INET && v6_is_v4_mapped(&in6->sin6_addr) &&
                address_matches_network(&in6->sin6_addr.s6_addr[12], network, 4))
                return true;
        }
    }
    return false;
}

static bool blocked_v6(const struct in6_addr *a)
{
    static const struct in6_addr zero = IN6ADDR_ANY_INIT;
    static const struct in6_addr loopback = IN6ADDR_LOOPBACK_INIT;

    if (IN6_IS_ADDR_UNSPECIFIED(a) || IN6_IS_ADDR_LOOPBACK(a) ||
        IN6_IS_ADDR_LINKLOCAL(a) || IN6_IS_ADDR_SITELOCAL(a) ||
        IN6_IS_ADDR_MULTICAST(a))
        return true;

    /* Unique-local fc00::/7 and documentation 2001:db8::/32. */
    if ((a->s6_addr[0] & 0xfeu) == 0xfcu ||
        (a->s6_addr[0] == 0x20 && a->s6_addr[1] == 0x01 &&
         a->s6_addr[2] == 0x0d && a->s6_addr[3] == 0xb8))
        return true;

    /* Deprecated IPv4-compatible ::/96 (excluding :: and ::1 above). */
    if (memcmp(a->s6_addr, zero.s6_addr, 12) == 0 &&
        memcmp(a->s6_addr, loopback.s6_addr, 16) != 0)
        return true;
    return false;
}

static bool same_v4(const struct sockaddr_in *a, const struct sockaddr_in *b)
{
    return a->sin_addr.s_addr == b->sin_addr.s_addr;
}

static bool same_v6(const struct sockaddr_in6 *a, const struct sockaddr_in6 *b)
{
    return memcmp(&a->sin6_addr, &b->sin6_addr, sizeof(a->sin6_addr)) == 0;
}

static bool is_interface_address(const struct sockaddr *dst)
{
    struct ifaddrs *interfaces = NULL;
    if (getifaddrs(&interfaces) != 0)
        return true; /* fail closed if local addresses cannot be enumerated */

    bool found = false;
    for (struct ifaddrs *it = interfaces; it != NULL; it = it->ifa_next) {
        if (it->ifa_addr == NULL)
            continue;
        if (dst->sa_family == AF_INET && it->ifa_addr->sa_family == AF_INET) {
            if (same_v4((const struct sockaddr_in *)dst,
                        (const struct sockaddr_in *)it->ifa_addr)) {
                found = true;
                break;
            }
            /* Also block the directed broadcast for each configured subnet. */
            if (it->ifa_netmask != NULL &&
                it->ifa_netmask->sa_family == AF_INET) {
                uint32_t ip = ntohl(((const struct sockaddr_in *)dst)->sin_addr.s_addr);
                uint32_t local = ntohl(((const struct sockaddr_in *)it->ifa_addr)->sin_addr.s_addr);
                uint32_t mask = ntohl(((const struct sockaddr_in *)it->ifa_netmask)->sin_addr.s_addr);
                if (ip == (local | ~mask)) {
                    found = true;
                    break;
                }
            }
        } else if (dst->sa_family == AF_INET6 &&
                   it->ifa_addr->sa_family == AF_INET6 &&
                   same_v6((const struct sockaddr_in6 *)dst,
                           (const struct sockaddr_in6 *)it->ifa_addr)) {
            found = true;
            break;
        }
    }
    freeifaddrs(interfaces);
    return found;
}

static bool is_blocked_destination(const struct sockaddr *addr, socklen_t len)
{
    if (addr == NULL)
        return false; /* connected datagram socket: connect() vetted its peer */
    if (len < sizeof(sa_family_t))
        return true;

    switch (addr->sa_family) {
    case AF_UNIX:
        return true; /* local IPC endpoints are local services too */
    case AF_INET: {
        if (len < sizeof(struct sockaddr_in))
            return true;
        if (invalid_extra_blocked_networks || matches_extra_blocked_network(addr))
            return true;
        if (is_allowed_dns_destination(addr, len))
            return false;
        const struct sockaddr_in *in = (const struct sockaddr_in *)addr;
        return blocked_v4(ntohl(in->sin_addr.s_addr)) ||
               is_interface_address(addr);
    }
    case AF_INET6: {
        if (len < sizeof(struct sockaddr_in6))
            return true;
        if (invalid_extra_blocked_networks || matches_extra_blocked_network(addr))
            return true;
        if (is_allowed_dns_destination(addr, len))
            return false;
        const struct sockaddr_in6 *in6 = (const struct sockaddr_in6 *)addr;
        if (blocked_v6(&in6->sin6_addr))
            return true;
        if (v6_is_v4_mapped(&in6->sin6_addr)) {
            uint32_t ip;
            memcpy(&ip, &in6->sin6_addr.s6_addr[12], sizeof(ip));
            struct sockaddr_in mapped = { .sin_family = AF_INET,
                                          .sin_addr.s_addr = ip };
            if (blocked_v4(ntohl(ip)) ||
                is_interface_address((const struct sockaddr *)&mapped))
                return true;
            return false;
        }
        return is_interface_address(addr);
    }
    default:
        return false;
    }
}

static int deny(void)
{
    errno = EACCES;
    return -1;
}

static bool connected_peer_is_blocked(int fd)
{
    struct sockaddr_storage peer;
    socklen_t len = sizeof(peer);
    if (syscall(SYS_getpeername, fd, &peer, &len) != 0)
        return false; /* unconnected socket or non-socket */
    return is_blocked_destination((const struct sockaddr *)&peer, len);
}

int connect(int fd, const struct sockaddr *addr, socklen_t len)
{
    if (is_blocked_destination(addr, len))
        return deny();
    if (next_connect == NULL)
        return deny();
    return next_connect(fd, addr, len);
}

ssize_t sendto(int fd, const void *buf, size_t len, int flags,
               const struct sockaddr *addr, socklen_t addrlen)
{
    if (is_blocked_destination(addr, addrlen))
        return deny();
    if (addr == NULL && connected_peer_is_blocked(fd))
        return deny();
    if (next_sendto == NULL)
        return deny();
    return next_sendto(fd, buf, len, flags, addr, addrlen);
}

ssize_t send(int fd, const void *buf, size_t len, int flags)
{
    if (connected_peer_is_blocked(fd))
        return deny();
    if (next_send == NULL)
        return deny();
    return next_send(fd, buf, len, flags);
}

ssize_t sendmsg(int fd, const struct msghdr *msg, int flags)
{
    if (msg != NULL && is_blocked_destination(msg->msg_name,
                                               (socklen_t)msg->msg_namelen))
        return deny();
    if (msg != NULL && msg->msg_name == NULL && connected_peer_is_blocked(fd))
        return deny();
    if (next_sendmsg == NULL)
        return deny();
    return next_sendmsg(fd, msg, flags);
}

int sendmmsg(int fd, struct mmsghdr *messages, unsigned int count, int flags)
{
    if (messages != NULL) {
        for (unsigned int i = 0; i < count; i++) {
            if (is_blocked_destination(messages[i].msg_hdr.msg_name,
                    (socklen_t)messages[i].msg_hdr.msg_namelen))
                return deny();
            if (messages[i].msg_hdr.msg_name == NULL &&
                connected_peer_is_blocked(fd))
                return deny();
        }
    }
    if (next_sendmmsg == NULL)
        return deny();
    return next_sendmmsg(fd, messages, count, flags);
}
