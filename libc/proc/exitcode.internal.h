#ifndef COSMOPOLITAN_LIBC_PROC_EXITCODE_H_
#define COSMOPOLITAN_LIBC_PROC_EXITCODE_H_
COSMOPOLITAN_C_START_

// Win32 exit codes of Cosmopolitan processes.
//
// A process that called exit(n) has the exit code n, the same as a native
// one, so that each can read the other's. Death by signal, which has no
// native counterpart, is the wait status with these high bits set. 0x23 is
// already taken by execve().
#define kNtExitSignaled     0x24000000u
#define kNtExitSignaledMask 0xFF000000u

// Turns a POSIX wait status into a win32 exit code.
static inline uint32_t __waitstatus2ntexit(uint32_t ws) {
  if (ws > 0xFFFF)
    return ws;  // win32 status of a crash
  if (ws & 0x7F)
    return kNtExitSignaled | ws;
  return ws >> 8;
}

// Turns a win32 exit code into a POSIX wait status, leaving the status
// codes of crashes for wait4() to turn into signals.
static inline uint32_t __ntexit2waitstatus(uint32_t code) {
  if ((code & kNtExitSignaledMask) == kNtExitSignaled)
    return code & 0xFFFF;
  if ((code & 0xF0000000u) == 0xC0000000u ||
      (code & 0xF0000000u) == 0x80000000u)
    return code;
  // exit codes from older versions are wait statuses
  if (code < 0x10000 && !(code & 0xFF))
    return code;
  // keep failures from becoming success when truncated to 8 bits
  return ((code & 0xFF) ? (code & 0xFF) : 1) << 8;
}

COSMOPOLITAN_C_END_
#endif /* COSMOPOLITAN_LIBC_PROC_EXITCODE_H_ */
