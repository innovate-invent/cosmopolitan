#ifndef COSMOPOLITAN_LIBC_CALLS_IFNAME_NT_INTERNAL_H_
#define COSMOPOLITAN_LIBC_CALLS_IFNAME_NT_INTERNAL_H_
#include "libc/nt/struct/ipadapteraddresses.h"
#include "libc/sock/struct/ifreq.h"
COSMOPOLITAN_C_START_

uint32_t __ifindex_nt(const struct NtIpAdapterAddresses *);
unsigned __ifflags_nt(const struct NtIpAdapterAddresses *);
void __ifname_nt(char[IFNAMSIZ], const struct NtIpAdapterAddresses *,
                 const struct NtIpAdapterAddresses *);

COSMOPOLITAN_C_END_
#endif /* COSMOPOLITAN_LIBC_CALLS_IFNAME_NT_INTERNAL_H_ */
