#ifndef _LINUX_IF_TUNNEL_H
#define _LINUX_IF_TUNNEL_H
#include <net/if.h>
#include <netinet/ip.h>

#define SIOCGETTUNNEL (SIOCDEVPRIVATE + 0)
#define SIOCADDTUNNEL (SIOCDEVPRIVATE + 1)
#define SIOCDELTUNNEL (SIOCDEVPRIVATE + 2)
#define SIOCCHGTUNNEL (SIOCDEVPRIVATE + 3)

/* GRE header flags in network byte order */
#define GRE_CSUM htons(0x8000)
#define GRE_KEY  htons(0x2000)
#define GRE_SEQ  htons(0x1000)

struct ip_tunnel_parm {
  char name[IFNAMSIZ];
  int link;
  uint16_t i_flags;
  uint16_t o_flags;
  uint32_t i_key;
  uint32_t o_key;
  struct iphdr iph;
};
#endif /* _LINUX_IF_TUNNEL_H */
