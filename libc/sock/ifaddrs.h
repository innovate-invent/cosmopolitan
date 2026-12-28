#ifndef COSMOPOLITAN_LIBC_SOCK_IFADDRS_H_
#define COSMOPOLITAN_LIBC_SOCK_IFADDRS_H_
#include "libc/sock/struct/sockaddr.h"
COSMOPOLITAN_C_START_

struct ifaddrs {
  struct ifaddrs *ifa_next;
  char *ifa_name;
  unsigned ifa_flags;
  struct sockaddr *ifa_addr;
  struct sockaddr *ifa_netmask;
  union {
    struct sockaddr *ifa_broadaddr;
    struct sockaddr *ifa_dstaddr;
  };
  void *ifa_data;
};

/**
 * Details of a network interface, on every system.
 *
 * This is the `ifa_data` of the entries getifaddrs() gives for interfaces
 * themselves, whose `ifa_addr` is a `struct sockaddr_ll` of the AF_PACKET
 * family. Counters a system doesn't keep are zero.
 */
struct cosmo_ifdata {
  uint32_t ifd_mtu;       /* bytes */
  uint8_t ifd_operstate;  /* IF_OPER_xxx */
  uint64_t ifd_rx_bytes;
  uint64_t ifd_rx_packets;
  uint64_t ifd_rx_errors;
  uint64_t ifd_rx_dropped;
  uint64_t ifd_tx_bytes;
  uint64_t ifd_tx_packets;
  uint64_t ifd_tx_errors;
  uint64_t ifd_tx_dropped;
  const char *ifd_fullname; /* utf-8, may be longer than IFNAMSIZ */
};

/* Interface states of RFC 2863, with the numbers Linux gives them. */
#define IF_OPER_UNKNOWN        0
#define IF_OPER_NOTPRESENT     1
#define IF_OPER_DOWN           2
#define IF_OPER_LOWERLAYERDOWN 3
#define IF_OPER_TESTING        4
#define IF_OPER_DORMANT        5
#define IF_OPER_UP             6

void freeifaddrs(struct ifaddrs *) libcesque;
int getifaddrs(struct ifaddrs **) libcesque;

COSMOPOLITAN_C_END_
#endif /* COSMOPOLITAN_LIBC_SOCK_IFADDRS_H_ */
