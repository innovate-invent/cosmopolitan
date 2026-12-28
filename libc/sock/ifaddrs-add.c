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
#include "libc/assert.h"
#include "libc/mem/mem.h"
#include "libc/sock/ifaddrs.internal.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/af.h"
#include "libc/sysv/consts/arp.h"

static struct IfAddr *__ifaddrs_append(struct IfAddrList *list,
                                       const char *name, unsigned flags,
                                       size_t extra) {
  struct IfAddr *ifa;
  if (!(ifa = calloc(1, sizeof(struct IfAddr) + extra)))
    return 0;
  strlcpy(ifa->name, name, sizeof(ifa->name));
  ifa->ifaddrs.ifa_name = ifa->name;
  ifa->ifaddrs.ifa_flags = flags;
  if (list->tail) {
    *list->tail = &ifa->ifaddrs;
  } else {
    list->head = &ifa->ifaddrs;
  }
  list->tail = &ifa->ifaddrs.ifa_next;
  return ifa;
}

/**
 * Appends entry for an address, which the caller fills in.
 */
struct IfAddr *__ifaddrs_add(struct IfAddrList *list, const char *name,
                             unsigned flags) {
  struct IfAddr *ifa;
  if ((ifa = __ifaddrs_append(list, name, flags, 0)))
    ifa->ifaddrs.ifa_addr = &ifa->addr.sa;
  return ifa;
}

/**
 * Appends entry for an interface itself.
 */
struct IfAddr *__ifaddrs_add_link(struct IfAddrList *list, const char *name,
                                  const char *fullname, unsigned flags,
                                  int index, int hatype, const void *hwaddr,
                                  size_t hwlen) {
  struct IfAddr *ifa;
  size_t n = strlen(fullname) + 1;
  if (!(ifa = __ifaddrs_append(list, name, flags, n)))
    return 0;
  ifa->ifaddrs.ifa_addr = &ifa->addr.sa;
  ifa->addr.ll.sll_family = AF_PACKET;
  ifa->addr.ll.sll_ifindex = index;
  ifa->addr.ll.sll_hatype = hatype;
  // infiniband addresses are longer than the structure can hold
  if (hwlen <= sizeof(ifa->addr.ll.sll_addr)) {
    ifa->addr.ll.sll_halen = hwlen;
    memcpy(ifa->addr.ll.sll_addr, hwaddr, hwlen);
  }
  memcpy(ifa->fullname, fullname, n);
  ifa->data.link.ifd_fullname = ifa->fullname;
  ifa->ifaddrs.ifa_data = &ifa->data.link;
  return ifa;
}

/**
 * Sets socket address to raw IPv4 or IPv6 address.
 */
void __ifaddrs_set_ip(union IfSockaddr *sa, int family, const void *ip) {
  sa->sa.sa_family = family;
  if (family == AF_INET) {
    memcpy(&sa->in.sin_addr, ip, 4);
  } else {
    memcpy(&sa->in6.sin6_addr, ip, 16);
  }
}

/**
 * Sets netmask having `prefix` leading bits.
 */
void __ifaddrs_set_netmask(struct IfAddr *ifa, unsigned prefix) {
  unsigned i;
  uint8_t mask[16] = {0};
  for (i = 0; i < prefix && i < 128; ++i)
    mask[i / 8] |= 128 >> (i % 8);
  __ifaddrs_set_ip(&ifa->netmask, ifa->addr.sa.sa_family, mask);
  ifa->ifaddrs.ifa_netmask = &ifa->netmask.sa;
}

/**
 * Fills in what's particular to IPv6 once the address is set.
 */
void __ifaddrs_set_ip6(struct IfAddr *ifa, unsigned index, unsigned flags) {
  int scope = 0;
  struct in6_addr *ip = &ifa->addr.in6.sin6_addr;
  if (!memcmp(ip, &in6addr_loopback, 16)) {
    scope = 0x10;
  } else if (ip->s6_addr[0] == 0xfe && (ip->s6_addr[1] & 0xc0) == 0x80) {
    scope = 0x20;
    ifa->addr.in6.sin6_scope_id = index;
  } else if (ip->s6_addr[0] == 0xfe && (ip->s6_addr[1] & 0xc0) == 0xc0) {
    scope = 0x40;
  }
  ifa->data.ip6.addr_scope = scope;
  ifa->data.ip6.addr_flags = flags;
  ifa->ifaddrs.ifa_data = &ifa->data.ip6;
}

/**
 * Translates IANA interface type to what Linux calls the hardware type.
 */
int __iftype2arphrd(int type) {
  switch (type) {
    case 6:    // ethernetCsmacd
    case 71:   // ieee80211, which systems present as ethernet
    case 209:  // bridge
      return ARPHRD_ETHER;
    case 23:
      return ARPHRD_PPP;
    case 24:
      return ARPHRD_LOOPBACK;
    case 131:  // tunnel
      return ARPHRD_TUNNEL;
    case 144:
      return ARPHRD_IEEE1394;
    case 199:
      return ARPHRD_INFINIBAND;
    default:
      return ARPHRD_VOID;
  }
}
