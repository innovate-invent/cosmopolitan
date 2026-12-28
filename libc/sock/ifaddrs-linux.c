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
#include "libc/errno.h"
#include "libc/mem/mem.h"
#include "libc/sock/ifaddrs.internal.h"
#include "libc/sock/sock.h"
#include "libc/sock/struct/rtnetlink.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/af.h"
#include "libc/sysv/consts/iff.h"
#include "libc/sysv/consts/sock.h"
#include "libc/sysv/errfuns.h"

#define NETLINK_BUFSIZE 32768  // bytes; what the kernel sends at most

static void parse_attrs(struct rtattr **attrs, int max, struct rtattr *rta,
                        int len) {
  for (; RTA_OK(rta, len); rta = RTA_NEXT(rta, len))
    if (rta->rta_type <= max)
      attrs[rta->rta_type] = rta;
}

static int add_link(struct IfAddrList *list, struct nlmsghdr *nlh) {
  struct IfAddr *ifa;
  struct cosmo_ifdata *ifd;
  struct ifinfomsg *msg = NLMSG_DATA(nlh);
  struct rtattr *rta[IFLA_MAX + 1] = {0};
  parse_attrs(rta, IFLA_MAX, IFLA_RTA(msg), IFLA_PAYLOAD(nlh));
  if (!rta[IFLA_IFNAME])
    return 0;
  const char *name = RTA_DATA(rta[IFLA_IFNAME]);
  if (!(ifa = __ifaddrs_add_link(
            list, name,
            rta[IFLA_IFALIAS] ? (const char *)RTA_DATA(rta[IFLA_IFALIAS])
                              : name,
            msg->ifi_flags, msg->ifi_index, msg->ifi_type,
            rta[IFLA_ADDRESS] ? RTA_DATA(rta[IFLA_ADDRESS]) : "",
            rta[IFLA_ADDRESS] ? RTA_PAYLOAD(rta[IFLA_ADDRESS]) : 0)))
    return -1;
  ifd = &ifa->data.link;
  if (rta[IFLA_MTU])
    ifd->ifd_mtu = *(uint32_t *)RTA_DATA(rta[IFLA_MTU]);
  if (rta[IFLA_OPERSTATE])
    ifd->ifd_operstate = *(uint8_t *)RTA_DATA(rta[IFLA_OPERSTATE]);
  if (rta[IFLA_STATS64]) {
    // netlink only aligns to four bytes
    struct rtnl_link_stats64 st = {0};
    size_t n = RTA_PAYLOAD(rta[IFLA_STATS64]);
    memcpy(&st, RTA_DATA(rta[IFLA_STATS64]), n < sizeof(st) ? n : sizeof(st));
    ifd->ifd_rx_bytes = st.rx_bytes;
    ifd->ifd_rx_packets = st.rx_packets;
    ifd->ifd_rx_errors = st.rx_errors;
    ifd->ifd_rx_dropped = st.rx_dropped;
    ifd->ifd_tx_bytes = st.tx_bytes;
    ifd->ifd_tx_packets = st.tx_packets;
    ifd->ifd_tx_errors = st.tx_errors;
    ifd->ifd_tx_dropped = st.tx_dropped;
  }
  return 0;
}

static struct IfAddr *find_link(struct IfAddrList *list, int index) {
  struct ifaddrs *p;
  for (p = list->head; p; p = p->ifa_next) {
    struct IfAddr *ifa = (struct IfAddr *)p;
    if (ifa->addr.sa.sa_family == AF_PACKET && ifa->addr.ll.sll_ifindex == index)
      return ifa;
  }
  return 0;
}

static int add_addr(struct IfAddrList *list, struct nlmsghdr *nlh) {
  struct IfAddr *ifa, *link;
  struct ifaddrmsg *msg = NLMSG_DATA(nlh);
  struct rtattr *local, *peer, *rta[IFA_MAX + 1] = {0};
  parse_attrs(rta, IFA_MAX, IFA_RTA(msg), IFA_PAYLOAD(nlh));
  if (msg->ifa_family != AF_INET && msg->ifa_family != AF_INET6)
    return 0;
  peer = rta[IFA_ADDRESS];
  local = rta[IFA_LOCAL] ? rta[IFA_LOCAL] : peer;
  if (!local)
    return 0;
  // the interface may have come up between the two requests
  if (!(link = find_link(list, msg->ifa_index)))
    return 0;
  if (!(ifa = __ifaddrs_add(list,
                            rta[IFA_LABEL]
                                ? (const char *)RTA_DATA(rta[IFA_LABEL])
                                : link->name,
                            link->ifaddrs.ifa_flags)))
    return -1;
  __ifaddrs_set_ip(&ifa->addr, msg->ifa_family, RTA_DATA(local));
  __ifaddrs_set_netmask(ifa, msg->ifa_prefixlen);
  if (ifa->ifaddrs.ifa_flags & IFF_POINTOPOINT) {
    if (peer) {
      __ifaddrs_set_ip(&ifa->dstaddr, msg->ifa_family, RTA_DATA(peer));
      ifa->ifaddrs.ifa_dstaddr = &ifa->dstaddr.sa;
    }
  } else if (rta[IFA_BROADCAST]) {
    __ifaddrs_set_ip(&ifa->dstaddr, msg->ifa_family,
                     RTA_DATA(rta[IFA_BROADCAST]));
    ifa->ifaddrs.ifa_broadaddr = &ifa->dstaddr.sa;
  }
  if (msg->ifa_family == AF_INET6)
    __ifaddrs_set_ip6(ifa, msg->ifa_index,
                      rta[IFA_FLAGS] ? *(uint32_t *)RTA_DATA(rta[IFA_FLAGS])
                                     : msg->ifa_flags);
  return 0;
}

static int dump(int fd, char *buf, int type, struct IfAddrList *list,
                int add(struct IfAddrList *, struct nlmsghdr *)) {
  int len;
  struct nlmsghdr *nlh;
  struct {
    struct nlmsghdr nlh;
    struct rtgenmsg gen;
  } req = {
      .nlh.nlmsg_len = sizeof(req),
      .nlh.nlmsg_type = type,
      .nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP,
      .nlh.nlmsg_seq = type,
  };
  if (send(fd, &req, sizeof(req), 0) == -1)
    return -1;
  for (;;) {
    if ((len = recv(fd, buf, NETLINK_BUFSIZE, 0)) == -1) {
      if (errno == EINTR)
        continue;
      return -1;
    }
    if (!len)
      return eio();
    for (nlh = (struct nlmsghdr *)buf; NLMSG_OK(nlh, len);
         nlh = NLMSG_NEXT(nlh, len)) {
      if (nlh->nlmsg_type == NLMSG_DONE)
        return 0;
      if (nlh->nlmsg_type == NLMSG_ERROR) {
        errno = -((struct nlmsgerr *)NLMSG_DATA(nlh))->error;
        return -1;
      }
      if (nlh->nlmsg_type == type - 2 && add(list, nlh) == -1)  // RTM_NEWxxx
        return -1;
    }
  }
}

/**
 * Lists interfaces and addresses using rtnetlink.
 */
int __getifaddrs_linux(struct IfAddrList *list) {
  int fd;
  char *buf;
  int rc = -1;
  if ((fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE)) == -1)
    return -1;
  if ((buf = malloc(NETLINK_BUFSIZE))) {
    if (!dump(fd, buf, RTM_GETLINK, list, add_link))
      rc = dump(fd, buf, RTM_GETADDR, list, add_addr);
    free(buf);
  }
  close(fd);
  return rc;
}
