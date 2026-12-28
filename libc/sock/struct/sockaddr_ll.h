#ifndef COSMOPOLITAN_LIBC_SOCK_STRUCT_SOCKADDR_LL_H_
#define COSMOPOLITAN_LIBC_SOCK_STRUCT_SOCKADDR_LL_H_
COSMOPOLITAN_C_START_

/* Link layer address, whose sll_family is AF_PACKET. */
struct sockaddr_ll {
  uint16_t sll_family;
  uint16_t sll_protocol; /* ETH_P_xxx in network byte order */
  int32_t sll_ifindex;   /* interface index */
  uint16_t sll_hatype;   /* ARPHRD_xxx */
  uint8_t sll_pkttype;   /* PACKET_xxx */
  uint8_t sll_halen;     /* bytes used in sll_addr */
  uint8_t sll_addr[8];
};

COSMOPOLITAN_C_END_
#endif /* COSMOPOLITAN_LIBC_SOCK_STRUCT_SOCKADDR_LL_H_ */
