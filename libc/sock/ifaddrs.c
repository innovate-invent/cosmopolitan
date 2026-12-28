/*-*- mode:c;indent-tabs-mode:nil;c-basic-offset:2;tab-width:8;coding:utf-8 -*-│
│ vi: set et ft=c ts=2 sts=2 sw=2 fenc=utf-8                               :vi │
╞══════════════════════════════════════════════════════════════════════════════╡
│ Copyright 2023 Justine Alexandra Roberts Tunney                              │
│                                                                              │
│ Permission to use, copy, modify, and/or distribute this software for         │
│ any purpose with or without fee is hereby granted, provided that the         │
│ above copyright notice and this permission notice appear in all copies.      │
│                                                                              │
│ THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL                │
│ WARRANTIES WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED                │
│ WARRANTIES OF MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE             │
│ AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL         │
│ DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR        │
│ PROFITS, WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER               │
│ TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR             │
│ PERFORMANCE OF THIS SOFTWARE.                                                │
╚─────────────────────────────────────────────────────────────────────────────*/
#include "libc/sock/ifaddrs.h"
#include "libc/calls/calls.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/limits.h"
#include "libc/mem/mem.h"
#include "libc/sock/ifaddrs.internal.h"
#include "libc/sock/sock.h"
#include "libc/sock/struct/ifconf.h"
#include "libc/sock/struct/ifreq.h"
#include "libc/sock/struct/sockaddr6.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/af.h"
#include "libc/sysv/consts/iff.h"
#include "libc/sysv/consts/o.h"
#include "libc/sysv/consts/sio.h"
#include "libc/sysv/consts/sock.h"

/**
 * Frees network interface address list.
 */
void freeifaddrs(struct ifaddrs *ifp) {
  struct ifaddrs *next;
  while (ifp) {
    next = ifp->ifa_next;
    free(ifp);
    ifp = next;
  }
}

// hex repr to network order int
static uint128_t hex2no(const char *str) {
  uint128_t res = 0;
  const int max_quads = sizeof(uint128_t) * 2;
  int i = 0;
  while ((i < max_quads) && str[i]) {
    uint8_t acc = (((str[i] & 0xF) + (str[i] >> 6)) | ((str[i] >> 3) & 0x8));
    acc = acc << 4;
    i += 1;
    if (str[i]) {
      acc = acc | (((str[i] & 0xF) + (str[i] >> 6)) | ((str[i] >> 3) & 0x8));
      i += 1;
    }
    res = (res >> 8) | (((uint128_t)acc) << ((sizeof(uint128_t) - 1) * 8));
  }
  res = res >> ((max_quads - i) * 4);
  return res;
}

/**
 * Gets network interface IPv6 address list on linux.
 *
 * @return 0 on success, or -1 w/ errno
 */
static int getifaddrs_linux_ip6(struct ifconf *conf) {
  int fd;
  int n = 0;
  struct ifreq *ifreq = conf->ifc_req;
  const int bufsz = 44 + IFNAMSIZ + 1;
  char buf[bufsz + 1];  // one line max size
  if ((fd = sys_openat(0, "/proc/net/if_inet6", O_RDONLY, 0)) == -1) {
    return -1;
  }

  while ((n = sys_read(fd, &buf[n], bufsz - n)) &&
         ((char *)ifreq < (conf->ifc_buf + conf->ifc_len))) {
    // flags linux include/uapi/linux/if_addr.h:44
    // scope linux include/net/ipv6.h:L99

    //           *addr,   *index,   *plen,    *scope,   *flags,   *ifname
    char *s[] = {&buf[0], &buf[33], &buf[36], &buf[39], &buf[42], &buf[45]};
    int ifnamelen = 0;
    while (*s[5] == ' ') {
      ++s[5];
    }
    while (s[5][ifnamelen] > '\n') {
      ++ifnamelen;
    }
    buf[32] = buf[35] = buf[38] = buf[41] = buf[44] = s[5][ifnamelen] = '\0';
    bzero(ifreq, sizeof(*ifreq));
    ifreq->ifr_addr.sa_family = AF_INET6;
    memcpy(&ifreq->ifr_name, s[5], ifnamelen);
    *((uint128_t *)&ifreq->ifr6_addr) = hex2no(s[0]);
    ifreq->ifr6_ifindex = hex2no(s[1]);
    ifreq->ifr6_prefixlen = hex2no(s[2]);
    ifreq->ifr6_scope = hex2no(s[3]);
    ifreq->ifr6_flags = hex2no(s[4]);
    ++ifreq;
    int tlen = &s[5][ifnamelen] - &buf[0] + 1;
    n = bufsz - tlen;
    memcpy(&buf, &buf[tlen], n);
  }

  conf->ifc_len = (char *)ifreq - conf->ifc_buf;
  return sys_close(fd);
}

/**
 * Lists addresses using ioctl(), which leaves out interfaces themselves,
 * and any IPv6 addresses on systems other than Linux.
 */
static int getifaddrs_ioctl(struct IfAddrList *list) {
  int fd;
  int rc = -1;
  char *data;
  size_t size = 16384;
  if ((fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0)) == -1)
    return -1;
  if ((data = malloc(size))) {
    struct ifconf conf;
    conf.ifc_buf = data;
    conf.ifc_len = size;
    if (!(rc = ioctl(fd, SIOCGIFCONF, &conf))) {
      if (IsLinux()) {
        int e = errno;
        struct ifconf confl6;
        confl6.ifc_buf = data + conf.ifc_len;
        confl6.ifc_len = size - conf.ifc_len;
        if (!getifaddrs_linux_ip6(&confl6)) {
          conf.ifc_len += confl6.ifc_len;
        } else {
          errno = e;  // ipv6 is disabled
        }
      }
      for (struct ifreq *ifr = (struct ifreq *)data;
           (char *)ifr < data + conf.ifc_len; ++ifr) {
        struct IfAddr *ifa;
        struct ifreq req = *ifr;
        int family = ifr->ifr_addr.sa_family;
        unsigned flags = 0;
        if (family != AF_INET && family != AF_INET6)
          continue;
        if (!ioctl(fd, SIOCGIFFLAGS, &req))
          flags = (uint16_t)req.ifr_flags;
        if (!(ifa = __ifaddrs_add(list, ifr->ifr_name, flags))) {
          rc = -1;
          break;
        }
        if (family == AF_INET6) {
          __ifaddrs_set_ip(&ifa->addr, AF_INET6, &ifr->ifr6_addr);
          __ifaddrs_set_netmask(ifa, ifr->ifr6_prefixlen);
          __ifaddrs_set_ip6(ifa, ifr->ifr6_ifindex, ifr->ifr6_flags);
          continue;
        }
        memcpy(&ifa->addr.in, &ifr->ifr_addr, sizeof(struct sockaddr_in));
        req = *ifr;
        if (!ioctl(fd, SIOCGIFNETMASK, &req)) {
          memcpy(&ifa->netmask.in, &req.ifr_addr, sizeof(struct sockaddr_in));
          ifa->ifaddrs.ifa_netmask = &ifa->netmask.sa;
        }
        unsigned long op = 0;
        if (flags & IFF_BROADCAST) {
          op = SIOCGIFBRDADDR;
        } else if (flags & IFF_POINTOPOINT) {
          op = SIOCGIFDSTADDR;
        }
        req = *ifr;
        if (op && !ioctl(fd, op, &req)) {
          memcpy(&ifa->dstaddr.in, &req.ifr_addr, sizeof(struct sockaddr_in));
          ifa->ifaddrs.ifa_broadaddr = &ifa->dstaddr.sa;
        }
      }
    }
    free(data);
  }
  close(fd);
  return rc;
}

/**
 * Gets network interface address list.
 *
 * On Linux, XNU, FreeBSD, and Windows, there's an entry for each interface,
 * whose `ifa_addr` is a `struct sockaddr_ll` with the AF_PACKET family, and
 * whose `ifa_data` is a `struct cosmo_ifdata`. Entries for addresses come
 * after the one for their interface, though not always right after it, and
 * have the same name unless they were given a label. A Linux system that forbids netlink,
 * such as Android, has the addresses alone.
 *
 * On Windows, `ifa_name` is a short version of the adapter's name, because
 * it's limited to `IFNAMSIZ`; see `cosmo_ifdata::ifd_fullname`.
 *
 * @param out_ifpp receives list to be passed to freeifaddrs()
 * @return 0 on success, or -1 w/ errno
 * @see tool/viz/getifaddrs.c for example code
 */
int getifaddrs(struct ifaddrs **out_ifpp) {
  int rc;
  int e = errno;
  struct IfAddrList list = {0};
  if (IsLinux()) {
    rc = __getifaddrs_linux(&list);
  } else if (IsXnu() || IsFreebsd()) {
    rc = __getifaddrs_bsd(&list);
#ifdef __x86_64__
  } else if (IsWindows()) {
    rc = __getifaddrs_nt(&list);
#endif
  } else {
    rc = getifaddrs_ioctl(&list);
  }
  // android and seccomp filters may forbid netlink
  if (rc == -1 && IsLinux() && errno != ENOMEM) {
    freeifaddrs(list.head);
    bzero(&list, sizeof(list));
    errno = e;
    rc = getifaddrs_ioctl(&list);
  }
  if (rc == -1) {
    freeifaddrs(list.head);
    return -1;
  }
  *out_ifpp = list.head;
  return 0;
}
