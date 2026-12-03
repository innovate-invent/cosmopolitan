/*-*- mode:c;indent-tabs-mode:nil;c-basic-offset:2;tab-width:8;coding:utf-8 -*-│
│ vi: set et ft=c ts=2 sts=2 sw=2 fenc=utf-8                               :vi │
╞══════════════════════════════════════════════════════════════════════════════╡
│ Copyright 2023 Justine Alexandra Roberts Tunney                              │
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
#include "libc/calls/internal.h"
#include "libc/calls/sig.internal.h"
#include "libc/calls/struct/rlimit.h"
#include "libc/calls/struct/sigset.h"
#include "libc/calls/syscall_support-nt.internal.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/intrin/fds.h"
#include "libc/intrin/weaken.h"
#include "libc/macros.h"
#include "libc/nt/enum/filetype.h"
#include "libc/nt/errors.h"
#include "libc/nt/events.h"
#include "libc/nt/files.h"
#include "libc/nt/ipc.h"
#include "libc/nt/process.h"
#include "libc/nt/runtime.h"
#include "libc/nt/struct/byhandlefileinformation.h"
#include "libc/nt/struct/overlapped.h"
#include "libc/nt/synchronization.h"
#include "libc/nt/thread.h"
#include "libc/nt/thunk/msabi.h"
#include "libc/sock/internal.h"
#include "libc/stdio/sysparam.h"
#include "libc/sysv/consts/o.h"
#include "libc/sysv/consts/sicode.h"
#include "libc/sysv/consts/sig.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/errno.h"
#include "libc/sysv/pib.h"
#include "libc/thread/tls.h"
#if SupportsWindows()

__msabi extern typeof(WaitForMultipleObjects)
    *const __imp_WaitForMultipleObjects;

static inline void RaiseSignal(int sig) {
  if (_weaken(__sig_raise)) {
    _weaken(__sig_raise)(sig, SI_KERNEL);
  } else {
    TerminateThisProcess(sig);
  }
}

// most bytes a write to a pipe must send whole or not at all; PIPE_BUF on linux
#define kPipeAtomic 4096

// Writes as much to a pipe as fits without waiting.
//
// Cancelling an overlapped write does not undo it. A reader may already have
// taken part of the data, which the caller would then send again. So ask the
// pipe not to wait instead. A byte pipe then writes less than requested.
//
// @return bytes written, or -1 w/ errno, or -2 if operation failed, or -3 if
//     handle can't be put in this mode
textwindows static ssize_t sys_write_nt_nowait(void *data, size_t size,
                                               int64_t handle, intptr_t event) {
  ssize_t rc;
  uint32_t err, type = 0;
  uint32_t mode, nowait;

  // the mode holds how a duplex handle reads too, so keep that as it was.
  // this fails for a handle that can only write, where it doesn't matter.
  mode = kNtPipeReadmodeByte;
  if (GetNamedPipeInfo(handle, &type, 0, 0, 0) && (type & kNtPipeTypeMessage))
    mode = kNtPipeReadmodeMessage;
  nowait = mode | kNtPipeNowait;
  if (!SetNamedPipeHandleState(handle, &nowait, 0, 0))
    return -3;

  for (size_t n = size;;) {
    uint32_t wrote = 0;
    struct NtOverlapped overlap = {.hEvent = event};
    bool32 ok = WriteFile(handle, data, n, 0, &overlap);
    if (ok || GetLastError() == kNtErrorIoPending)
      ok = GetOverlappedResult(handle, &overlap, &wrote, true);
    err = GetLastError();
    if (!ok) {
      rc = -2;
      break;
    }
    if (wrote || !size) {
      rc = wrote;
      break;
    }
    // if all of it doesn't fit then windows may write none of it. writes of
    // up to kPipeAtomic are atomic, so only try less when there's more.
    if (n <= kPipeAtomic || (type & kNtPipeTypeMessage)) {
      rc = -1;
      break;
    }
    n = n / 2 < kPipeAtomic ? kPipeAtomic : n / 2;
  }

  SetNamedPipeHandleState(handle, &mode, 0, 0);
  if (rc == -1)
    return eagain();
  if (rc == -2)
    SetLastError(err);
  return rc;
}

/**
 * Runs code that's common to read/write/pread/pwrite/etc on Windows.
 *
 * @return bytes exchanged, or -1 w/ errno, or -2 if operation failed
 *     and caller needs to do more work, examining the GetLastError()
 */
textwindows ssize_t
sys_readwrite_nt(int fd, void *data, size_t size, ssize_t offset,
                 int64_t handle, sigset_t waitmask,
                 bool32 ReadOrWriteFile(int64_t, void *, uint32_t, uint32_t *,
                                        struct NtOverlapped *)) {

  // note: caller is responsible for size not exceeding 0x7ffff000
  struct Fd *f = __get_pib()->fds.p + fd;

  // pread() and pwrite() perform an implicit lseek() operation, so
  // similar to the lseek() system call, they too raise ESPIPE when
  // operating on a non-seekable file.
  bool isdisk = f->kind == kFdFile && GetFileType(handle) == kNtFileTypeDisk;
  bool appending = isdisk && ReadOrWriteFile == (void *)WriteFile &&
                   (f->flags & O_APPEND) && f->cursor;
  bool pwriting = offset != -1;
  bool seekable = isdisk || f->kind == kFdDevNull || f->kind == kFdDevRandom;
  if (pwriting && !seekable)
    return espipe();

  // determine if we need to lock file descriptor
  bool locked = isdisk && !pwriting && f->cursor;

  for (;;) {
    int got_sig = 0;
    bool got_eagain = false;
    uint32_t other_error = 0;

    // create event handle for overlapped i/o
    intptr_t event;
    if (!(event = CreateEventTls()))
      return __winerr();

    // ensure iops are ordered across threads and processes if seeking
    if (locked)
      __cursor_lock(f->cursor);

    // "If the O_APPEND flag of the file status flags is set, the file
    //  offset shall be set to the end of the file prior to each write
    //  and no intervening file modification operation shall occur
    //  between changing the file offset and the write operation."
    //                             ──Quoth POSIX.1-2024
    if (appending && !pwriting) {
      struct NtByHandleFileInformation wst;
      if (GetFileInformationByHandle(f->handle, &wst))
        offset = (wst.nFileSizeHigh + 0ull) << 32 | wst.nFileSizeLow;
    }

    // when a file is opened in overlapped mode win32 requires that we
    // take over full responsibility for managing our own file pointer
    // which is fine, because the one win32 has was never very good in
    // the sense that it behaves so differently from linux, that using
    // win32 i/o required more compatibilty toil than doing it by hand
    if (!pwriting && !appending) {
      if (seekable && f->cursor) {
        offset = f->cursor->shared->pointer;
      } else {
        offset = 0;
      }
    }

    // check file size limit
    if (isdisk && ReadOrWriteFile == (void *)WriteFile &&
        offset + size > ~__get_pib()->rlimit[RLIMIT_FSIZE].rlim_cur) {
      if (locked)
        __cursor_unlock(f->cursor);
      CloseEventTls(event);
      RaiseSignal(SIGXFSZ);
      return efbig();
    }

    // writing to a pipe without blocking must not be cancelled halfway
    if ((f->flags & O_NONBLOCK) && ReadOrWriteFile == (void *)WriteFile &&
        GetFileType(handle) == kNtFileTypePipe) {
      ssize_t rc = sys_write_nt_nowait(data, size, handle, event);
      if (rc != -3) {
        CloseEventTls(event);
        return rc;
      }
    }

    // initiate asynchronous i/o operation with win32
    struct NtOverlapped overlap = {.hEvent = event, .Pointer = offset};
    bool32 ok = ReadOrWriteFile(handle, data, size, 0, &overlap);
    if (!ok && GetLastError() == kNtErrorIoPending) {
      if (f->flags & O_NONBLOCK) {
        // immediately back out of blocking i/o if non-blocking
        CancelIoEx(handle, &overlap);
        got_eagain = true;
      } else {
        // atomic block on i/o completion, signal, or cancel
        // it's not safe to acknowledge cancelation from here
        // it's not safe to call any signal handlers from here
        intptr_t sigev;
        if ((sigev = __interruptible_start(waitmask))) {
          if (_is_canceled()) {
            CancelIoEx(handle, &overlap);
          } else if (_weaken(__sig_get) &&
                     (got_sig = _weaken(__sig_get)(waitmask))) {
            CancelIoEx(handle, &overlap);
          } else {
            intptr_t hands[] = {event, sigev};
            uint32_t wi = __imp_WaitForMultipleObjects(2, hands, 0, -1u);
            if (wi == 1) {  // event was signaled by signal enqueue
              CancelIoEx(handle, &overlap);
              if (_weaken(__sig_get))
                got_sig = _weaken(__sig_get)(waitmask);
            } else if (wi == -1u) {
              other_error = GetLastError();
              CancelIoEx(handle, &overlap);
            }
          }
          __interruptible_end();
        } else {
          other_error = GetLastError();
          CancelIoEx(handle, &overlap);
        }
      }
      ok = true;
    }
    uint32_t exchanged = 0;
    if (ok)
      ok = GetOverlappedResult(handle, &overlap, &exchanged, true);
    uint32_t io_error = GetLastError();
    CloseEventTls(event);

    // check if i/o completed
    // this could forseeably happen even if CancelIoEx was called
    if (ok) {
      // "The pwrite() function shall be equivalent to write(), except
      //  that it writes into a given position and does not change the
      //  file offset (regardless of whether O_APPEND is set). The first
      //  three arguments to pwrite() are the same as write() with the
      //  addition of a fourth argument offset for the desired position
      //  inside the file. An attempt to perform a pwrite() on a file
      //  that is incapable of seeking shall result in an error."
      //                             ──Quoth POSIX.1-2018
      if (locked && seekable)
        f->cursor->shared->pointer = offset + exchanged;
      if (locked)
        __cursor_unlock(f->cursor);
      if (got_sig)  // swallow dequeued signal
        _weaken(__sig_relay)(got_sig, SI_KERNEL, waitmask);
      return exchanged;
    }

    // it's now safe to unlock cursor
    if (locked)
      __cursor_unlock(f->cursor);

    // check if i/o failed
    if (io_error != kNtErrorOperationAborted) {
      if (got_sig)  // swallow dequeued signal
        _weaken(__sig_relay)(got_sig, SI_KERNEL, waitmask);
      // read() and write() have different error paths
      SetLastError(io_error);
      return -2;
    }

    // the i/o operation was successfully canceled
    if (got_eagain)
      return eagain();

    // it's now reasonable to report semaphore creation error
    if (other_error) {
      errno = __errno_windows2linux(other_error);
      return -1;
    }

    // check for thread cancelation and acknowledge
    if (_check_cancel() == -1)
      return -1;

    // if signal module has been linked, then
    if (_weaken(__sig_get)) {

      // gobble up all unmasked pending signals
      // it's now safe to recurse into signal handlers
      int handler_was_called = 0;
      do {
        if (got_sig)
          handler_was_called |=
              _weaken(__sig_relay)(got_sig, SI_KERNEL, waitmask);
      } while ((got_sig = _weaken(__sig_get)(waitmask)));

      // check if SIGTHR handler was called
      if (_check_cancel() == -1)
        return -1;

      // check if signal handler without SA_RESTART was called
      if (handler_was_called & SIG_HANDLED_NO_RESTART)
        return eintr();
    }

    // otherwise try the i/o operation again
  }
}

#endif /* __x86_64__ */
