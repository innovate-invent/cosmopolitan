/*-*- mode:c;indent-tabs-mode:nil;c-basic-offset:2;tab-width:8;coding:utf-8 -*-│
│ vi: set et ft=c ts=2 sts=2 sw=2 fenc=utf-8                               :vi │
╞══════════════════════════════════════════════════════════════════════════════╡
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
#include "libc/calls/struct/statvfs.h"
#include "libc/dce.h"
#include "libc/stdio/stdio.h"
#include "libc/str/str.h"
#include "libc/testlib/testlib.h"
#include "third_party/musl/mntent.h"

// Linux keeps its mount table in /proc/mounts; on other systems
// setmntent() builds one, so the same code lists mounts everywhere.
// getmntent_r() with a buffer of the test's own, as getmntent() keeps
// its line buffer for the life of the program.

static char line[4096];

TEST(setmntent, listsMounts) {
  FILE *f;
  int n = 0;
  struct mntent me, *m;
  ASSERT_NE(NULL, (f = setmntent("/proc/mounts", "r")));
  while ((m = getmntent_r(f, &me, line, sizeof(line)))) {
    ASSERT_NE(NULL, m->mnt_fsname);
    ASSERT_EQ('/', m->mnt_dir[0]);
    ASSERT_NE(0, strlen(m->mnt_type));
    ASSERT_TRUE(!strcmp(m->mnt_opts, "ro") || !strcmp(m->mnt_opts, "rw") ||
                IsLinux());
    ++n;
  }
  ASSERT_EQ(1, endmntent(f));
  ASSERT_GT(n, 0);
}

TEST(setmntent, rootOrSystemDriveIsListed) {
  FILE *f;
  int found = 0;
  struct mntent me, *m;
  struct statvfs sv;
  ASSERT_NE(NULL, (f = setmntent("/etc/mtab", "r")));
  while ((m = getmntent_r(f, &me, line, sizeof(line)))) {
    if (!strcmp(m->mnt_dir, "/") || !strcmp(m->mnt_dir, "/c")) {
      ASSERT_EQ(0, statvfs(m->mnt_dir, &sv));
      ASSERT_GT(sv.f_blocks, 0);
      found = 1;
    }
  }
  endmntent(f);
  ASSERT_TRUE(found);
}

TEST(setmntent, otherFilesAreOpenedAsTheyAre) {
  ASSERT_EQ(NULL, setmntent("/nonexistent/fstab", "r"));
}
