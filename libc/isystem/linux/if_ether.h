#ifndef _LINUX_IF_ETHER_H
#define _LINUX_IF_ETHER_H
#include "libc/sysv/consts/ethernet.h"

#ifndef ETH_ALEN
#define ETH_ALEN 6 /* bytes in an address */
#endif

#ifndef ETH_P_8021Q
#define ETH_P_8021Q 0x8100
#endif

#endif /* _LINUX_IF_ETHER_H */
