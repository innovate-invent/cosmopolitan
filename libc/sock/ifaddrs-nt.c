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
#include "libc/calls/ifname-nt.internal.h"
#include "libc/errno.h"
#include "libc/mem/mem.h"
#include "libc/nt/errors.h"
#include "libc/nt/iphlpapi.h"
#include "libc/sock/ifaddrs.internal.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/af.h"
#include "libc/sysv/consts/iff.h"
#include "libc/sysv/errno.h"
#ifdef __x86_64__

#define FULLNAME_MAX (256 * 3 + 1)  // utf-8 bytes in 256 utf-16 units

static textwindows int operstate(uint32_t status) {
  switch (status) {
    case kNtIfOperStatusUp:
      return IF_OPER_UP;
    case kNtIfOperStatusDown:
      return IF_OPER_DOWN;
    case kNtIfOperStatusTesting:
      return IF_OPER_TESTING;
    case kNtIfOperStatusDormant:
      return IF_OPER_DORMANT;
    case kNtIfOperStatusNotPresent:
      return IF_OPER_NOTPRESENT;
    case kNtIfOperStatusLowerLayerDown:
      return IF_OPER_LOWERLAYERDOWN;
    default:
      return IF_OPER_UNKNOWN;
  }
}

static textwindows struct NtIpAdapterAddresses *read_adapters(void) {
  uint32_t rc, size = 16384;
  struct NtIpAdapterAddresses *aa = 0, *aa2;
  do {
    if (!(aa2 = realloc(aa, size)))
      break;
    aa = aa2;
    rc = GetAdaptersAddresses(AF_UNSPEC,
                              kNtGaaFlagSkipAnycast | kNtGaaFlagSkipMulticast |
                                  kNtGaaFlagSkipDnsServer |
                                  kNtGaaFlagIncludePrefix,
                              0, aa, &size);
    if (rc == kNtErrorSuccess)
      return aa;
  } while (rc == kNtErrorBufferOverflow);
  free(aa);
  if (aa2) {
    errno = __errno_windows2linux(rc);
  }
  return 0;
}

static textwindows int add_link(struct IfAddrList *list, const char *name,
                                unsigned flags,
                                const struct NtIpAdapterAddresses *aa) {
  struct IfAddr *ifa;
  struct cosmo_ifdata *ifd;
  char fullname[FULLNAME_MAX];
  struct NtMibIfRow2 row = {.InterfaceLuid = aa->Luid};
  tprecode16to8(fullname, sizeof(fullname), aa->FriendlyName);
  if (!(ifa = __ifaddrs_add_link(list, name, fullname, flags, __ifindex_nt(aa),
                                 __iftype2arphrd(aa->IfType),
                                 aa->PhysicalAddress,
                                 aa->PhysicalAddressLength)))
    return -1;
  ifd = &ifa->data.link;
  ifd->ifd_mtu = aa->Mtu;
  ifd->ifd_operstate = operstate(aa->OperStatus);
  if (GetIfEntry2(&row) == kNtErrorSuccess) {
    ifd->ifd_rx_bytes = row.InOctets;
    ifd->ifd_rx_packets = row.InUcastPkts + row.InNUcastPkts;
    ifd->ifd_rx_errors = row.InErrors;
    ifd->ifd_rx_dropped = row.InDiscards;
    ifd->ifd_tx_bytes = row.OutOctets;
    ifd->ifd_tx_packets = row.OutUcastPkts + row.OutNUcastPkts;
    ifd->ifd_tx_errors = row.OutErrors;
    ifd->ifd_tx_dropped = row.OutDiscards;
  }
  return 0;
}

static textwindows int add_addr(struct IfAddrList *list, const char *name,
                                unsigned flags,
                                const struct NtIpAdapterAddresses *aa,
                                const struct NtIpAdapterUnicastAddress *ua) {
  struct IfAddr *ifa;
  const struct sockaddr *sa = ua->Address.lpSockaddr;
  if (sa->sa_family != AF_INET && sa->sa_family != AF_INET6)
    return 0;
  if (!(ifa = __ifaddrs_add(list, name, flags)))
    return -1;
  if (sa->sa_family == AF_INET) {
    const struct in_addr *ip = &((const struct sockaddr_in *)sa)->sin_addr;
    __ifaddrs_set_ip(&ifa->addr, AF_INET, ip);
    __ifaddrs_set_netmask(ifa, ua->OnLinkPrefixLength);
    if (flags & IFF_BROADCAST) {
      uint32_t brd = ip->s_addr | ~ifa->netmask.in.sin_addr.s_addr;
      __ifaddrs_set_ip(&ifa->dstaddr, AF_INET, &brd);
      ifa->ifaddrs.ifa_broadaddr = &ifa->dstaddr.sa;
    }
  } else {
    __ifaddrs_set_ip(&ifa->addr, AF_INET6,
                     &((const struct sockaddr_in6 *)sa)->sin6_addr);
    __ifaddrs_set_netmask(ifa, ua->OnLinkPrefixLength);
    __ifaddrs_set_ip6(ifa, __ifindex_nt(aa), 0);
  }
  return 0;
}

/**
 * Lists interfaces and addresses on Windows.
 */
textwindows int __getifaddrs_nt(struct IfAddrList *list) {
  int rc = 0;
  char name[IFNAMSIZ];
  struct NtIpAdapterUnicastAddress *ua;
  struct NtIpAdapterAddresses *first, *aa;
  if (!(first = read_adapters()))
    return -1;
  for (aa = first; aa && !rc; aa = aa->Next) {
    unsigned flags = __ifflags_nt(aa);
    __ifname_nt(name, first, aa);
    rc = add_link(list, name, flags, aa);
    for (ua = aa->FirstUnicastAddress; ua && !rc; ua = ua->Next)
      rc = add_addr(list, name, flags, aa, ua);
  }
  free(first);
  return rc;
}

#endif /* __x86_64__ */
