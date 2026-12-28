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
#include "libc/calls/calls.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/runtime/runtime.h"
#include "libc/sock/ifaddrs.h"
#include "libc/sock/ifname.h"
#include "libc/sock/sock.h"
#include "libc/sock/struct/ifreq.h"
#include "libc/sock/struct/sockaddr6.h"
#include "libc/sock/struct/sockaddr_ll.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/af.h"
#include "libc/sysv/consts/arp.h"
#include "libc/sysv/consts/iff.h"
#include "libc/sysv/consts/sio.h"
#include "libc/sysv/consts/sock.h"
#include "libc/testlib/testlib.h"

struct ifaddrs *list;

void SetUpOnce(void) {
  // these only have addresses, through ioctl()
  if (IsOpenbsd() || IsNetbsd())
    exit(0);
}

void SetUp(void) {
  ASSERT_SYS(0, 0, getifaddrs(&list));
}

void TearDown(void) {
  freeifaddrs(list);
}

static struct ifaddrs *find_loopback(int family) {
  for (struct ifaddrs *p = list; p; p = p->ifa_next)
    if (p->ifa_addr->sa_family == family && (p->ifa_flags & IFF_LOOPBACK))
      return p;
  return 0;
}

TEST(getifaddrs, loopbackLink) {
  struct ifaddrs *ifa;
  ASSERT_NE(NULL, (ifa = find_loopback(AF_PACKET)));
  struct sockaddr_ll *ll = (struct sockaddr_ll *)ifa->ifa_addr;
  EXPECT_EQ(ARPHRD_LOOPBACK, ll->sll_hatype);
  EXPECT_GT(ll->sll_ifindex, 0);
  struct cosmo_ifdata *ifd = ifa->ifa_data;
  ASSERT_NE(NULL, ifd);
  EXPECT_GE(ifd->ifd_mtu, 1280);
  EXPECT_NE(0, ifd->ifd_fullname[0]);
}

TEST(getifaddrs, loopbackIpv4) {
  struct ifaddrs *ifa;
  ASSERT_NE(NULL, (ifa = find_loopback(AF_INET)));
  EXPECT_STREQ("127.0.0.1",
               inet_ntoa(((struct sockaddr_in *)ifa->ifa_addr)->sin_addr));
  EXPECT_STREQ("255.0.0.0",
               inet_ntoa(((struct sockaddr_in *)ifa->ifa_netmask)->sin_addr));
}

TEST(getifaddrs, loopbackIpv6_netmaskIsPrefix) {
  for (struct ifaddrs *p = list; p; p = p->ifa_next) {
    if (p->ifa_addr->sa_family != AF_INET6 ||
        memcmp(&((struct sockaddr_in6 *)p->ifa_addr)->sin6_addr,
               &in6addr_loopback, 16))
      continue;
    char buf[46];
    EXPECT_STREQ("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
                 inet_ntop(AF_INET6,
                           &((struct sockaddr_in6 *)p->ifa_netmask)->sin6_addr,
                           buf, sizeof(buf)));
  }
}

TEST(getifaddrs, addressesFollowTheirInterface) {
  const char *name = 0;
  for (struct ifaddrs *p = list; p; p = p->ifa_next) {
    ASSERT_NE(NULL, p->ifa_addr);
    if (p->ifa_addr->sa_family == AF_PACKET) {
      name = p->ifa_name;
      for (struct ifaddrs *q = p->ifa_next; q; q = q->ifa_next)
        if (q->ifa_addr->sa_family == AF_PACKET)
          EXPECT_STRNE(name, q->ifa_name);
    } else {
      EXPECT_NE(NULL, name);
    }
  }
}

TEST(getifaddrs, mtuIsWhatIoctlSays) {
  int fd;
  struct ifreq ifr = {0};
  struct ifaddrs *ifa;
  ASSERT_NE(NULL, (ifa = find_loopback(AF_PACKET)));
  strlcpy(ifr.ifr_name, ifa->ifa_name, IFNAMSIZ);
  ASSERT_NE(-1, (fd = socket(AF_INET, SOCK_DGRAM, 0)));
  EXPECT_SYS(0, 0, ioctl(fd, SIOCGIFMTU, &ifr));
  EXPECT_EQ(((struct cosmo_ifdata *)ifa->ifa_data)->ifd_mtu,
            (uint32_t)ifr.ifr_mtu);
  EXPECT_SYS(0, 0, close(fd));
}

TEST(if_nametoindex, roundTrips) {
  char name[IF_NAMESIZE];
  struct if_nameindex *names, *p;
  ASSERT_NE(NULL, (names = if_nameindex()));
  EXPECT_NE(0, names[0].if_index);
  for (p = names; p->if_index; ++p) {
    EXPECT_EQ(p->if_index, if_nametoindex(p->if_name));
    EXPECT_STREQ(p->if_name, if_indextoname(p->if_index, name));
  }
  EXPECT_EQ(NULL, p->if_name);
  if_freenameindex(names);
}

TEST(if_nametoindex, missing_failsWithEnxio) {
  char name[IF_NAMESIZE];
  EXPECT_SYS(ENXIO, 0, if_nametoindex("nosuchif"));
  EXPECT_SYS(ENXIO, 0, if_nametoindex("longer_than_a_name_can_be"));
  EXPECT_SYS(ENXIO, 0, (intptr_t)if_indextoname(0x7ffffff0, name));
}
