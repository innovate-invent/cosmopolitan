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
#include "libc/calls/calls.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/mem/mem.h"
#include "libc/serialize.h"
#include "libc/sock/ifaddrs.internal.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/af.h"
#include "libc/sysv/consts/iff.h"

// Lists interfaces using the routing table's sysctl(), as getifaddrs() does
// in XNU's and FreeBSD's own C libraries. The layouts are those of a 64-bit
// caller, from net/if.h, net/if_var.h, net/if_dl.h and net/route.h.

#define CTL_NET             4
#define PF_ROUTE_BSD        17
#define NET_RT_IFLIST       3
#define NET_RT_IFLIST2_XNU  6
#define RTM_NEWADDR_BSD     0x0c
#define RTM_IFINFO_FREEBSD  0x0e
#define RTM_IFINFO2_XNU     0x12
#define RTAX_NETMASK_BSD    2
#define RTAX_IFP_BSD        4
#define RTAX_IFA_BSD        5
#define RTAX_BRD_BSD        7
#define RTAX_MAX_BSD        8

// common start of if_msghdr, if_msghdr2, and ifa_msghdr
struct rt_msghdr_bsd {
  uint16_t msglen;
  uint8_t version;
  uint8_t type;
  int32_t addrs;  // bit set of the RTAX_xxx addresses that follow
  int32_t flags;
  uint16_t index;
};

#define IFA_MSGHDR_SIZE 20

// offsets of what we need in the message about an interface
static const struct IfMsgLayout {
  uint8_t type;       // ifi_type
  uint8_t linkstate;  // ifi_link_state, or 0 if there's none
  uint8_t mtu;
  uint8_t ipackets, ierrors, opackets, oerrors, ibytes, obytes, iqdrops;
  uint8_t oqdrops;  // or 0 if there's none
  uint8_t addrs;    // socket addresses
} kXnu = {
    .type = 32,
    .mtu = 40,
    .ipackets = 56,
    .ierrors = 64,
    .opackets = 72,
    .oerrors = 80,
    .ibytes = 96,
    .obytes = 104,
    .iqdrops = 128,
    .addrs = 160,
}, kFreebsd = {
    .type = 16,
    .linkstate = 20,
    .mtu = 24,
    .ipackets = 40,
    .ierrors = 48,
    .opackets = 56,
    .oerrors = 64,
    .ibytes = 80,
    .obytes = 88,
    .iqdrops = 112,
    .oqdrops = 120,
    .addrs = 168,
};

static char *read_iflist(size_t *size) {
  char *buf = 0, *buf2;
  int name[6] = {CTL_NET, PF_ROUTE_BSD, 0, 0,
                 IsXnu() ? NET_RT_IFLIST2_XNU : NET_RT_IFLIST, 0};
  for (;;) {
    if (sysctl(name, 6, 0, size, 0, 0))
      break;
    *size += *size / 4 + 1024;  // for what's added in the meantime
    if (!(buf2 = realloc(buf, *size)))
      break;
    buf = buf2;
    if (!sysctl(name, 6, buf, size, 0, 0))
      return buf;
    if (errno != ENOMEM)
      break;
  }
  free(buf);
  return 0;
}

static void parse_addrs(const uint8_t *sa[RTAX_MAX_BSD], unsigned bits,
                        const uint8_t *p, const uint8_t *end) {
  int i;
  size_t align = IsXnu() ? 4 : 8;
  for (i = 0; i < RTAX_MAX_BSD; ++i) {
    sa[i] = 0;
    // each address starts with its length, which zero stands for an empty one
    if ((bits & (1u << i)) && p < end && p + p[0] <= end) {
      sa[i] = p;
      p += p[0] ? (p[0] + align - 1) & -align : align;
    }
  }
}

// copies ip address out of bsd socket address, whose zero tail may be missing
static void get_ip(uint8_t ip[16], int family, const uint8_t *sa) {
  size_t off = family == AF_INET ? 4 : 8;
  size_t len = family == AF_INET ? 4 : 16;
  bzero(ip, 16);
  if (sa[0] > off)
    memcpy(ip, sa + off, sa[0] - off < len ? sa[0] - off : len);
}

static int add_link(struct IfAddrList *list, const struct IfMsgLayout *lay,
                    const uint8_t *msg, const uint8_t *sdl,
                    char name[IFNAMSIZ]) {
  struct IfAddr *ifa;
  struct cosmo_ifdata *ifd;
  const struct rt_msghdr_bsd *hdr = (const struct rt_msghdr_bsd *)msg;
  size_t namelen = sdl[5];
  size_t hwlen = sdl[6];
  if (8 + namelen + hwlen > sdl[0] || namelen >= IFNAMSIZ)
    return 0;
  memcpy(name, sdl + 8, namelen);
  name[namelen] = 0;
  if (!(ifa = __ifaddrs_add_link(list, name, name, hdr->flags, hdr->index,
                                 __iftype2arphrd(msg[lay->type]),
                                 sdl + 8 + namelen, hwlen)))
    return -1;
  ifd = &ifa->data.link;
  ifd->ifd_mtu = READ32LE(msg + lay->mtu);
  ifd->ifd_rx_bytes = READ64LE(msg + lay->ibytes);
  ifd->ifd_rx_packets = READ64LE(msg + lay->ipackets);
  ifd->ifd_rx_errors = READ64LE(msg + lay->ierrors);
  ifd->ifd_rx_dropped = READ64LE(msg + lay->iqdrops);
  ifd->ifd_tx_bytes = READ64LE(msg + lay->obytes);
  ifd->ifd_tx_packets = READ64LE(msg + lay->opackets);
  ifd->ifd_tx_errors = READ64LE(msg + lay->oerrors);
  if (lay->oqdrops)
    ifd->ifd_tx_dropped = READ64LE(msg + lay->oqdrops);
  if (!(hdr->flags & IFF_UP)) {
    ifd->ifd_operstate = IF_OPER_DOWN;
  } else if (lay->linkstate && msg[lay->linkstate]) {
    ifd->ifd_operstate =
        msg[lay->linkstate] == 2 ? IF_OPER_UP : IF_OPER_LOWERLAYERDOWN;
  }
  return 0;
}

static int add_addr(struct IfAddrList *list, const char *name, unsigned flags,
                    unsigned index, const uint8_t *sa[RTAX_MAX_BSD]) {
  uint8_t ip[16];
  struct IfAddr *ifa;
  const uint8_t *addr = sa[RTAX_IFA_BSD];
  if (!addr || addr[0] < 2)
    return 0;
  int family = addr[1];
  if (family != AF_INET && family != AF_INET6)
    return 0;
  if (!(ifa = __ifaddrs_add(list, name, flags)))
    return -1;
  get_ip(ip, family, addr);
  // the kernel may keep the interface index inside link-local addresses
  if (family == AF_INET6 && ip[0] == 0xfe && (ip[1] & 0xc0) == 0x80)
    ip[2] = ip[3] = 0;
  __ifaddrs_set_ip(&ifa->addr, family, ip);
  if (sa[RTAX_NETMASK_BSD]) {
    get_ip(ip, family, sa[RTAX_NETMASK_BSD]);
    __ifaddrs_set_ip(&ifa->netmask, family, ip);
    ifa->ifaddrs.ifa_netmask = &ifa->netmask.sa;
  }
  // the family is missing when there's no such address
  if (sa[RTAX_BRD_BSD] && sa[RTAX_BRD_BSD][0] > 2 &&
      sa[RTAX_BRD_BSD][1] == family) {
    get_ip(ip, family, sa[RTAX_BRD_BSD]);
    __ifaddrs_set_ip(&ifa->dstaddr, family, ip);
    ifa->ifaddrs.ifa_broadaddr = &ifa->dstaddr.sa;
  }
  if (family == AF_INET6)
    __ifaddrs_set_ip6(ifa, index, 0);
  return 0;
}

/**
 * Lists interfaces and addresses on XNU and FreeBSD.
 */
int __getifaddrs_bsd(struct IfAddrList *list) {
  size_t size;
  char *buf, *p, *end;
  int rc = 0;
  unsigned index = 0;
  unsigned flags = 0;
  char name[IFNAMSIZ];
  const uint8_t *sa[RTAX_MAX_BSD];
  const struct IfMsgLayout *lay = IsXnu() ? &kXnu : &kFreebsd;
  int linktype = IsXnu() ? RTM_IFINFO2_XNU : RTM_IFINFO_FREEBSD;
  if (!(buf = read_iflist(&size)))
    return -1;
  // each interface is followed by its addresses
  for (p = buf, end = buf + size; !rc && p + IFA_MSGHDR_SIZE <= end;) {
    const struct rt_msghdr_bsd *hdr = (const struct rt_msghdr_bsd *)p;
    if (hdr->msglen < IFA_MSGHDR_SIZE || p + hdr->msglen > end)
      break;
    const uint8_t *msg = (const uint8_t *)p;
    const uint8_t *msgend = msg + hdr->msglen;
    if (hdr->type == linktype && hdr->msglen >= lay->addrs) {
      index = 0;
      parse_addrs(sa, hdr->addrs, msg + lay->addrs, msgend);
      if (sa[RTAX_IFP_BSD] && sa[RTAX_IFP_BSD][0] >= 8) {
        index = hdr->index;
        flags = hdr->flags;
        rc = add_link(list, lay, msg, sa[RTAX_IFP_BSD], name);
      }
    } else if (hdr->type == RTM_NEWADDR_BSD && index && index == hdr->index) {
      parse_addrs(sa, hdr->addrs, msg + IFA_MSGHDR_SIZE, msgend);
      rc = add_addr(list, name, flags, index, sa);
    }
    p += hdr->msglen;
  }
  free(buf);
  return rc;
}
