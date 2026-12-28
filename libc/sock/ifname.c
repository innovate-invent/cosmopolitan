/*-*- mode:c;indent-tabs-mode:nil;c-basic-offset:2;tab-width:8;coding:utf-8 -*-│
│ vi: set et ft=c ts=2 sts=2 sw=2 fenc=utf-8                               :vi │
╞══════════════════════════════════════════════════════════════════════════════╡
│ Copyright 2026 Justin Alexander Roberts Tunney                               │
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
#include "libc/dce.h"
#include "libc/sock/ifname.h"
#include "libc/calls/calls.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/mem/mem.h"
#include "libc/sock/ifaddrs.h"
#include "libc/sock/sock.h"
#include "libc/sock/struct/ifreq.h"
#include "libc/sock/struct/sockaddr_ll.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/af.h"
#include "libc/sysv/consts/sio.h"
#include "libc/sysv/consts/sock.h"
#include "libc/sysv/errfuns.h"

static int ifreq_ioctl(unsigned long op, struct ifreq *ifr) {
  int fd, rc;
  if ((fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0)) == -1)
    return -1;
  rc = ioctl(fd, op, ifr);
  close(fd);
  return rc;
}

/**
 * Returns index of network interface.
 *
 * @return index, or 0 w/ errno
 * @raise ENXIO if there's no such interface
 */
unsigned if_nametoindex(const char *name) {
  unsigned index = 0;
  struct ifaddrs *list, *ifa;
  if (IsLinux()) {
    struct ifreq ifr = {0};
    if (strlcpy(ifr.ifr_name, name, IFNAMSIZ) >= IFNAMSIZ) {
      errno = ENXIO;
      return 0;
    }
    if (!ifreq_ioctl(SIOCGIFINDEX, &ifr))
      return ifr.ifr_ifindex;
    if (errno == ENODEV)
      errno = ENXIO;
    return 0;
  }
  if (getifaddrs(&list) == -1)
    return 0;
  for (ifa = list; ifa && !index; ifa = ifa->ifa_next)
    if (ifa->ifa_addr->sa_family == AF_PACKET && !strcmp(ifa->ifa_name, name))
      index = ((struct sockaddr_ll *)ifa->ifa_addr)->sll_ifindex;
  freeifaddrs(list);
  if (!index)
    errno = ENXIO;
  return index;
}

/**
 * Returns name of network interface.
 *
 * @param name must have room for `IF_NAMESIZE` bytes
 * @return name, or NULL w/ errno
 * @raise ENXIO if there's no such interface
 */
char *if_indextoname(unsigned index, char *name) {
  bool found = false;
  struct ifaddrs *list, *ifa;
  if (IsLinux()) {
    struct ifreq ifr = {.ifr_ifindex = index};
    if (!ifreq_ioctl(SIOCGIFNAME, &ifr)) {
      strlcpy(name, ifr.ifr_name, IF_NAMESIZE);
      return name;
    }
    if (errno == ENODEV)
      errno = ENXIO;
    return 0;
  }
  if (getifaddrs(&list) == -1)
    return 0;
  for (ifa = list; ifa && !found; ifa = ifa->ifa_next)
    if (ifa->ifa_addr->sa_family == AF_PACKET &&
        ((struct sockaddr_ll *)ifa->ifa_addr)->sll_ifindex == index) {
      strlcpy(name, ifa->ifa_name, IF_NAMESIZE);
      found = true;
    }
  freeifaddrs(list);
  if (!found) {
    errno = ENXIO;
    return 0;
  }
  return name;
}

/**
 * Lists names and indexes of network interfaces.
 *
 * @return array ending with a zero index and a NULL name, which should be
 *     passed to if_freenameindex(), or NULL w/ errno
 */
struct if_nameindex *if_nameindex(void) {
  char *names;
  size_t n = 0;
  struct if_nameindex *res;
  struct ifaddrs *list, *ifa;
  if (getifaddrs(&list) == -1)
    return 0;
  for (ifa = list; ifa; ifa = ifa->ifa_next)
    n += ifa->ifa_addr->sa_family == AF_PACKET;
  // a single allocation holds the array followed by the names
  if ((res = calloc(1, (n + 1) * sizeof(*res) + n * IF_NAMESIZE))) {
    names = (char *)(res + n + 1);
    n = 0;
    for (ifa = list; ifa; ifa = ifa->ifa_next) {
      if (ifa->ifa_addr->sa_family != AF_PACKET)
        continue;
      res[n].if_index = ((struct sockaddr_ll *)ifa->ifa_addr)->sll_ifindex;
      res[n].if_name = strcpy(names + n * IF_NAMESIZE, ifa->ifa_name);
      ++n;
    }
  }
  freeifaddrs(list);
  return res;
}

/**
 * Frees list returned by if_nameindex().
 */
void if_freenameindex(struct if_nameindex *list) {
  free(list);
}
