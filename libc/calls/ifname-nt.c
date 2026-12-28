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
#include "libc/fmt/itoa.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/iff.h"

static textwindows void __ifname_nt_base(char name[IFNAMSIZ],
                                         const struct NtIpAdapterAddresses *aa) {
  int i;
  tprecode16to8(name, IFNAMSIZ, aa->FriendlyName);
  for (i = 0; name[i]; ++i)
    if (name[i] == ' ')
      name[i] = '_';
}

/**
 * Returns interface index of adapter, which may have IPv6 alone.
 */
textwindows uint32_t __ifindex_nt(const struct NtIpAdapterAddresses *aa) {
  return aa->IfIndex ? aa->IfIndex : aa->Ipv6IfIndex;
}

/**
 * Returns `IFF_xxx` flags of adapter.
 */
textwindows unsigned __ifflags_nt(const struct NtIpAdapterAddresses *aa) {
  unsigned flags = 0;
  if (aa->OperStatus == kNtIfOperStatusUp)
    flags |= IFF_UP | IFF_RUNNING;
  if (!(aa->Flags & kNtIpAdapterNoMulticast))
    flags |= IFF_MULTICAST;
  if (aa->IfType == kNtIfTypeSoftwareLoopback) {
    flags |= IFF_LOOPBACK;
  } else if (aa->IfType == kNtIfTypePpp) {
    flags |= IFF_POINTOPOINT;
  } else if (aa->FirstPrefix) {
    flags |= IFF_BROADCAST;
  }
  return flags;
}

/**
 * Gives adapter a short name that's unique among those in the list.
 *
 * That's its friendly name with underscores for spaces. When it's too long
 * and that makes it the same as another's, e.g. "Local Area Connection* 1"
 * and "Local Area Connection* 2", the interface index replaces the end, so
 * the name doesn't depend on the order of the list.
 */
textwindows void __ifname_nt(char name[IFNAMSIZ],
                             const struct NtIpAdapterAddresses *list,
                             const struct NtIpAdapterAddresses *aa) {
  size_t i, j;
  char other[IFNAMSIZ];
  char suffix[1 + 12] = "_";
  __ifname_nt_base(name, aa);
  for (; list; list = list->Next) {
    if (list == aa)
      continue;
    __ifname_nt_base(other, list);
    if (!strcmp(name, other)) {
      FormatUint32(suffix + 1, __ifindex_nt(aa));
      i = strlen(name);
      j = strlen(suffix);
      if (i > IFNAMSIZ - 1 - j)
        i = IFNAMSIZ - 1 - j;
      // don't leave half a utf-8 character
      while (i && (name[i] & 0xc0) == 0x80)
        --i;
      strcpy(name + i, suffix);
      return;
    }
  }
}
