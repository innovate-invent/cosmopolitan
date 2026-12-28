#ifndef COSMOPOLITAN_LIBC_SOCK_IFADDRS_INTERNAL_H_
#define COSMOPOLITAN_LIBC_SOCK_IFADDRS_INTERNAL_H_
#include "libc/sock/ifaddrs.h"
#include "libc/sock/struct/ifreq.h"
#include "libc/sock/struct/sockaddr6.h"
#include "libc/sock/struct/sockaddr_ll.h"
COSMOPOLITAN_C_START_

/* ifa_data of IPv6 addresses, numbered as in Linux's /proc/net/if_inet6 */
struct IfAddr6Info {
  int addr_scope;
  int addr_flags;
};

union IfSockaddr {
  struct sockaddr sa;
  struct sockaddr_in in;
  struct sockaddr_in6 in6;
  struct sockaddr_ll ll;
};

struct IfAddr {
  struct ifaddrs ifaddrs; /* must be first */
  char name[IFNAMSIZ];
  union IfSockaddr addr;
  union IfSockaddr netmask;
  union IfSockaddr dstaddr; /* or broadcast address */
  union {
    struct cosmo_ifdata link;
    struct IfAddr6Info ip6;
  } data;
  char fullname[];
};

struct IfAddrList {
  struct ifaddrs *head;
  struct ifaddrs **tail; /* or null while empty */
};

struct IfAddr *__ifaddrs_add(struct IfAddrList *, const char *, unsigned);
struct IfAddr *__ifaddrs_add_link(struct IfAddrList *, const char *,
                                  const char *, unsigned, int, int,
                                  const void *, size_t);
void __ifaddrs_set_ip(union IfSockaddr *, int, const void *);
void __ifaddrs_set_netmask(struct IfAddr *, unsigned);
void __ifaddrs_set_ip6(struct IfAddr *, unsigned, unsigned);

int __getifaddrs_linux(struct IfAddrList *);
int __getifaddrs_bsd(struct IfAddrList *);
int __getifaddrs_nt(struct IfAddrList *);

int __iftype2arphrd(int);

COSMOPOLITAN_C_END_
#endif /* COSMOPOLITAN_LIBC_SOCK_IFADDRS_INTERNAL_H_ */
