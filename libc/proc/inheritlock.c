/*-*- mode:c;indent-tabs-mode:nil;c-basic-offset:2;tab-width:8;coding:utf-8 -*-│
│ vi: set et ft=c ts=2 sts=2 sw=2 fenc=utf-8                               :vi │
╞══════════════════════════════════════════════════════════════════════════════╡
│ Copyright 2026 innovate-invent                                                │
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
#include "libc/fmt/itoa.h"
#include "libc/nt/runtime.h"
#include "libc/nt/synchronization.h"
#include "libc/proc/inheritlock.internal.h"
#if SupportsWindows()

// Serializes putting inheritable handles in a process with creating a
// process that inherits all of them.
//
// execve() creates the new program as a child of its parent, so it first
// copies the program's handles into the parent, inheritable, and closes
// them there afterwards. fork() lets its child inherit every inheritable
// handle. A fork() in the parent during that window gives its child copies
// that nothing closes, such as a write end of a pipe, whose reader then
// never sees end of file.
//
// The lock is a mutex named after the process whose handles are inherited.
// If its holder dies, Windows gives the abandoned mutex to the next waiter.
//
// @return handle to pass to __inherit_unlock(), or 0 if it couldn't be
//     created, in which case nothing is locked
textwindows int64_t __inherit_lock(uint32_t pid) {
  char digits[12];
  char16_t name[32] = u"Local\\cosmo-inherit-";
  char16_t *p = name;
  while (*p)
    ++p;
  FormatUint32(digits, pid);
  for (char *d = digits; *d; ++d)
    *p++ = *d;
  *p = 0;
  int64_t mutex = CreateMutex(0, false, name);
  if (mutex)
    WaitForSingleObject(mutex, -1u);
  return mutex;
}

textwindows void __inherit_unlock(int64_t mutex) {
  if (mutex) {
    ReleaseMutex(mutex);
    CloseHandle(mutex);
  }
}

#endif /* SupportsWindows() */
