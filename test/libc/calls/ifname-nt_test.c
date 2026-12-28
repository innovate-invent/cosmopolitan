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
#include "libc/str/str.h"
#include "libc/sysv/consts/iff.h"
#include "libc/testlib/testlib.h"

static char name[IFNAMSIZ];

static const char *name_of(const struct NtIpAdapterAddresses *list,
                           const struct NtIpAdapterAddresses *aa) {
  __ifname_nt(name, list, aa);
  return name;
}

TEST(ifname_nt, spacesBecomeUnderscores) {
  struct NtIpAdapterAddresses a = {.FriendlyName = u"Ethernet 2",
                                   .IfIndex = 7};
  EXPECT_STREQ("Ethernet_2", name_of(&a, &a));
}

TEST(ifname_nt, longNameIsCut) {
  struct NtIpAdapterAddresses a = {
      .FriendlyName = u"Loopback Pseudo-Interface 1", .IfIndex = 1};
  EXPECT_STREQ("Loopback_Pseudo", name_of(&a, &a));
}

TEST(ifname_nt, sameAfterCutting_getIndexInAnyOrder) {
  struct NtIpAdapterAddresses a = {
      .FriendlyName = u"Local Area Connection* 1", .IfIndex = 12};
  struct NtIpAdapterAddresses b = {
      .FriendlyName = u"Local Area Connection* 2", .IfIndex = 1234567890};
  a.Next = &b;
  EXPECT_STREQ("Local_Area_C_12", name_of(&a, &a));
  EXPECT_STREQ("Loca_1234567890", name_of(&a, &b));
  a.Next = 0;
  b.Next = &a;
  EXPECT_STREQ("Local_Area_C_12", name_of(&b, &a));
  EXPECT_STREQ("Loca_1234567890", name_of(&b, &b));
}

TEST(ifname_nt, sameAfterCutting_keepsUtf8Whole) {
  struct NtIpAdapterAddresses a = {.FriendlyName = u"ééééééééé 1",
                                   .IfIndex = 12};
  struct NtIpAdapterAddresses b = {.FriendlyName = u"ééééééééé 2",
                                   .IfIndex = 13};
  a.Next = &b;
  EXPECT_STREQ("éééééé_12", name_of(&a, &a));
}

TEST(ifflags_nt, onlyOrdinaryAdaptersBroadcast) {
  struct NtIpAdapterPrefix prefix = {0};
  struct NtIpAdapterAddresses a = {.FirstPrefix = &prefix,
                                   .OperStatus = kNtIfOperStatusUp,
                                   .IfType = kNtIfTypeEthernetCsmacd};
  EXPECT_TRUE(!!(__ifflags_nt(&a) & IFF_BROADCAST));
  EXPECT_TRUE(!!(__ifflags_nt(&a) & IFF_UP));
  a.IfType = kNtIfTypeSoftwareLoopback;
  EXPECT_FALSE(!!(__ifflags_nt(&a) & IFF_BROADCAST));
  EXPECT_TRUE(!!(__ifflags_nt(&a) & IFF_LOOPBACK));
  a.IfType = kNtIfTypePpp;
  EXPECT_FALSE(!!(__ifflags_nt(&a) & IFF_BROADCAST));
}
