#ifndef COSMOPOLITAN_LIBC_NT_STRUCT_MIBIFROW2_H_
#define COSMOPOLITAN_LIBC_NT_STRUCT_MIBIFROW2_H_
#include "libc/nt/struct/guid.h"
COSMOPOLITAN_C_START_

struct NtMibIfRow2 { /* MIB_IF_ROW2 */
  uint64_t InterfaceLuid;
  uint32_t InterfaceIndex;
  struct NtGuid InterfaceGuid;
  char16_t Alias[257];
  char16_t Description[257];
  uint32_t PhysicalAddressLength;
  uint8_t PhysicalAddress[32];
  uint8_t PermanentPhysicalAddress[32];
  uint32_t Mtu;
  uint32_t Type;
  uint32_t TunnelType;
  uint32_t MediaType;
  uint32_t PhysicalMediumType;
  uint32_t AccessType;
  uint32_t DirectionType;
  uint8_t InterfaceAndOperStatusFlags;
  uint32_t OperStatus;
  uint32_t AdminStatus;
  uint32_t MediaConnectState;
  struct NtGuid NetworkGuid;
  uint32_t ConnectionType;
  uint64_t TransmitLinkSpeed;
  uint64_t ReceiveLinkSpeed;
  uint64_t InOctets;
  uint64_t InUcastPkts;
  uint64_t InNUcastPkts;
  uint64_t InDiscards;
  uint64_t InErrors;
  uint64_t InUnknownProtos;
  uint64_t InUcastOctets;
  uint64_t InMulticastOctets;
  uint64_t InBroadcastOctets;
  uint64_t OutOctets;
  uint64_t OutUcastPkts;
  uint64_t OutNUcastPkts;
  uint64_t OutDiscards;
  uint64_t OutErrors;
  uint64_t OutUcastOctets;
  uint64_t OutMulticastOctets;
  uint64_t OutBroadcastOctets;
  uint64_t OutQLen;
};

COSMOPOLITAN_C_END_
#endif /* COSMOPOLITAN_LIBC_NT_STRUCT_MIBIFROW2_H_ */
