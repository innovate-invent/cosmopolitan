/*-*- mode:c;indent-tabs-mode:t;c-basic-offset:8;tab-width:8;coding:utf-8   -*-│
│ vi: set noet ft=c ts=8 sw=8 fenc=utf-8                                   :vi │
╚──────────────────────────────────────────────────────────────────────────────╝
│                                                                              │
│  Musl Libc                                                                   │
│  Copyright © 2005-2014 Rich Felker, et al.                                   │
│                                                                              │
│  Permission is hereby granted, free of charge, to any person obtaining       │
│  a copy of this software and associated documentation files (the             │
│  "Software"), to deal in the Software without restriction, including         │
│  without limitation the rights to use, copy, modify, merge, publish,         │
│  distribute, sublicense, and/or sell copies of the Software, and to          │
│  permit persons to whom the Software is furnished to do so, subject to       │
│  the following conditions:                                                   │
│                                                                              │
│  The above copyright notice and this permission notice shall be              │
│  included in all copies or substantial portions of the Software.             │
│                                                                              │
│  THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,             │
│  EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF          │
│  MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.      │
│  IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY        │
│  CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,        │
│  TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE           │
│  SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.                      │
│                                                                              │
╚─────────────────────────────────────────────────────────────────────────────*/
#include "libc/calls/calls.h"
#include "libc/calls/struct/statfs-meta.internal.h"
#include "libc/calls/struct/statfs.h"
#include "libc/ctype.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/limits.h"
#include "libc/mem/mem.h"
#include "libc/stdio/append.h"
#include "libc/stdio/stdio.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/st.h"
#include "third_party/musl/mntent.h"
__static_yoink("musl_libc_notice");

int sys_getfsstat(void *, int, int);

static char *internal_buf;
static size_t internal_bufsize;

#define SENTINEL (char *)&internal_buf

// appends s to *res as one mount table field, escaping as getmntent()
// unescapes: space, tab, newline and backslash as octal
static void
append_mtab_field(char **res, const char *s)
{
	for (; *s; ++s) {
		if (*s == ' ' || *s == '\t' || *s == '\n' || *s == '\\')
			appendf(res, "\\%03o", (unsigned char)*s);
		else
			appendf(res, "%c", *s);
	}
}

static void
append_mtab_line(char **res, const char *fsname, const char *dir,
		 const char *type, int rdonly)
{
	append_mtab_field(res, fsname);
	appendf(res, " ");
	append_mtab_field(res, dir);
	appendf(res, " ");
	append_mtab_field(res, *type ? type : "unknown");
	appendf(res, " %s 0 0\n", rdonly ? "ro" : "rw");
}

// lists mounts from getfsstat() on XNU and the BSDs whose structures we
// know: each system fills an array of its own struct statfs
static char *
__create_synthetic_mtab_bsd(void)
{
	int i, n, size;
	char *buf, *res = 0;
	struct statfs st;
	const union statfs_meta *m;
	const char *dir, *fsname;
	if (IsXnu())
		size = sizeof(struct statfs_xnu);
	else if (IsFreebsd())
		size = sizeof(struct statfs_freebsd);
	else if (IsOpenbsd())
		size = sizeof(struct statfs_openbsd);
	else
		return 0;
	// mounts can come and go between the two calls, so ask for room
	// for a few more than counted
	if ((n = sys_getfsstat(0, 0, 2 /* MNT_NOWAIT */)) < 0)
		return 0;
	n += 8;
	if (!(buf = calloc(n, size)))
		return 0;
	if ((n = sys_getfsstat(buf, n * size, 2 /* MNT_NOWAIT */)) < 0) {
		free(buf);
		return 0;
	}
	appendf(&res, "");
	for (i = 0; i < n; ++i) {
		m = (const union statfs_meta *)(buf + i * size);
		statfs2cosmo(&st, m);
		if (IsXnu()) {
			dir = m->xnu.f_mntonname;
			fsname = m->xnu.f_mntfromname;
		} else if (IsFreebsd()) {
			dir = m->freebsd.f_mntonname;
			fsname = m->freebsd.f_mntfromname;
		} else {
			dir = m->openbsd.f_mntonname;
			fsname = m->openbsd.f_mntfromname;
		}
		append_mtab_line(&res, fsname, dir, st.f_fstypename,
				 !!(st.f_flags & ST_RDONLY));
	}
	free(buf);
	return res;
}

// lists one mount per drive letter on Windows, as Cosmopolitan names
// them (/c), skipping drives statfs() can't read, such as empty ones
static char *
__create_synthetic_mtab_nt(void)
{
	int i;
	struct statfs st;
	char *res = 0, fsname[3], dir[3], type[sizeof(st.f_fstypename)];
	appendf(&res, "");
	for (i = 0; i < 26; ++i) {
		fsname[0] = 'A' + i, fsname[1] = ':', fsname[2] = 0;
		dir[0] = '/', dir[1] = 'a' + i, dir[2] = 0;
		if (statfs(dir, &st))
			continue;
		strlcpy(type, st.f_fstypename, sizeof(type));
		for (char *p = type; *p; ++p)
			*p = tolower(*p);
		append_mtab_line(&res, fsname, dir, type,
				 !!(st.f_flags & ST_RDONLY));
	}
	return res;
}

// builds the mount table that Linux keeps in /proc/mounts, for systems
// without one, as __create_synthetic_passwd_file() builds /etc/passwd
static char *
__create_synthetic_mtab_file(void)
{
	if (IsWindows())
		return __create_synthetic_mtab_nt();
	return __create_synthetic_mtab_bsd();
}

static int
is_mount_table(const char *name)
{
	return !strcmp(name, "/proc/mounts") ||
	       !strcmp(name, "/proc/self/mounts") ||
	       !strcmp(name, "/etc/mtab");
}

FILE *setmntent(const char *name, const char *mode)
{
	FILE *f;
	char *s;
	size_t n;
	// Linux keeps its mount table in these files; elsewhere build one
	if (IsLinux() || !is_mount_table(name) ||
	    !(s = __create_synthetic_mtab_file()))
		return fopen(name, mode);
	n = strlen(s);
	if ((f = fmemopen(0, n + 1, "w+e"))) {
		fwrite(s, 1, n, f);
		rewind(f);
	}
	free(s);
	return f;
}

int endmntent(FILE *f)
{
	if (f) fclose(f);
	return 1;
}

static char *unescape_ent(char *beg)
{
	char *dest = beg;
	const char *src = beg;
	while (*src) {
		const char *val;
		unsigned char cval = 0;
		if (*src != '\\') {
			*dest++ = *src++;
			continue;
		}
		if (src[1] == '\\') {
			++src;
			*dest++ = *src++;
			continue;
		}
		val = src + 1;
		for (int i = 0; i < 3; ++i) {
			if (*val >= '0' && *val <= '7') {
				cval <<= 3;
				cval += *val++ - '0';
			} else {
				break;
			}
		}
		if (cval) {
			*dest++ = cval;
			src = val;
		} else {
			*dest++ = *src++;
		}
	}
	*dest = 0;
	return beg;
}

struct mntent *getmntent_r(FILE *f, struct mntent *mnt, char *linebuf, int buflen)
{
	int n[8], use_internal = (linebuf == SENTINEL);
	size_t len, i;

	mnt->mnt_freq = 0;
	mnt->mnt_passno = 0;

	do {
		if (use_internal) {
			getline(&internal_buf, &internal_bufsize, f);
			linebuf = internal_buf;
		} else {
			fgets(linebuf, buflen, f);
		}
		if (feof(f) || ferror(f)) return 0;
		if (!strchr(linebuf, '\n')) {
			fscanf(f, "%*[^\n]%*[\n]");
			errno = ERANGE;
			return 0;
		}

		len = strlen(linebuf);
		if (len > INT_MAX) continue;
		for (i = 0; i < sizeof n / sizeof *n; i++) n[i] = len;
		sscanf(linebuf, " %n%*[^ \t\n]%n %n%*[^ \t\n]%n %n%*[^ \t\n]%n %n%*[^ \t\n]%n %d %d",
			n, n+1, n+2, n+3, n+4, n+5, n+6, n+7,
			&mnt->mnt_freq, &mnt->mnt_passno);
	} while (linebuf[n[0]] == '#' || n[1]==len);

	linebuf[n[1]] = 0;
	linebuf[n[3]] = 0;
	linebuf[n[5]] = 0;
	linebuf[n[7]] = 0;

	mnt->mnt_fsname = unescape_ent(linebuf+n[0]);
	mnt->mnt_dir = unescape_ent(linebuf+n[2]);
	mnt->mnt_type = unescape_ent(linebuf+n[4]);
	mnt->mnt_opts = unescape_ent(linebuf+n[6]);

	return mnt;
}

struct mntent *getmntent(FILE *f)
{
	static struct mntent mnt;
	return getmntent_r(f, &mnt, SENTINEL, 0);
}

int addmntent(FILE *f, const struct mntent *mnt)
{
	if (fseek(f, 0, SEEK_END)) return 1;
	return fprintf(f, "%s\t%s\t%s\t%s\t%d\t%d\n",
		mnt->mnt_fsname, mnt->mnt_dir, mnt->mnt_type, mnt->mnt_opts,
		mnt->mnt_freq, mnt->mnt_passno) < 0;
}

char *hasmntopt(const struct mntent *mnt, const char *opt)
{
	return strstr(mnt->mnt_opts, opt);
}
