#ifndef COSMOPOLITAN_LIBC_SOCK_STRUCT_RTNETLINK_H_
#define COSMOPOLITAN_LIBC_SOCK_STRUCT_RTNETLINK_H_
#include "libc/sock/struct/netlink.h"
COSMOPOLITAN_C_START_

/*
 * NETLINK_ROUTE messages. The numbers are the same on Linux and FreeBSD.
 */

#define RTM_NEWLINK  16
#define RTM_DELLINK  17
#define RTM_GETLINK  18
#define RTM_SETLINK  19
#define RTM_NEWADDR  20
#define RTM_DELADDR  21
#define RTM_GETADDR  22
#define RTM_NEWROUTE 24
#define RTM_DELROUTE 25
#define RTM_GETROUTE 26
#define RTM_NEWNEIGH 28
#define RTM_DELNEIGH 29
#define RTM_GETNEIGH 30
#define RTM_NEWRULE  32
#define RTM_DELRULE  33
#define RTM_GETRULE  34

struct rtattr {
  uint16_t rta_len; /* bytes, including this header */
  uint16_t rta_type;
};

#define RTA_ALIGNTO     4U
#define RTA_ALIGN(len)  (((len) + RTA_ALIGNTO - 1) & ~(RTA_ALIGNTO - 1))
#define RTA_LENGTH(len) (RTA_ALIGN(sizeof(struct rtattr)) + (len))
#define RTA_SPACE(len)  RTA_ALIGN(RTA_LENGTH(len))
#define RTA_DATA(rta)   ((void *)((char *)(rta) + RTA_LENGTH(0)))
#define RTA_PAYLOAD(rta) ((int)((rta)->rta_len) - RTA_LENGTH(0))
#define RTA_NEXT(rta, len)                \
  ((len) -= RTA_ALIGN((rta)->rta_len),    \
   (struct rtattr *)((char *)(rta) + RTA_ALIGN((rta)->rta_len)))
#define RTA_OK(rta, len)                  \
  ((len) >= (int)sizeof(struct rtattr) && \
   (rta)->rta_len >= sizeof(struct rtattr) && (rta)->rta_len <= (len))

struct rtgenmsg {
  uint8_t rtgen_family;
};

/* Links */

struct ifinfomsg {
  uint8_t ifi_family;
  uint8_t __ifi_pad;
  uint16_t ifi_type; /* ARPHRD_xxx */
  int32_t ifi_index;
  uint32_t ifi_flags; /* IFF_xxx */
  uint32_t ifi_change;
};

#define IFLA_UNSPEC      0
#define IFLA_ADDRESS     1
#define IFLA_BROADCAST   2
#define IFLA_IFNAME      3
#define IFLA_MTU         4
#define IFLA_LINK        5
#define IFLA_QDISC       6
#define IFLA_STATS       7
#define IFLA_COST        8
#define IFLA_PRIORITY    9
#define IFLA_MASTER      10
#define IFLA_WIRELESS    11
#define IFLA_PROTINFO    12
#define IFLA_TXQLEN      13
#define IFLA_MAP         14
#define IFLA_WEIGHT      15
#define IFLA_OPERSTATE   16
#define IFLA_LINKMODE    17
#define IFLA_LINKINFO    18
#define IFLA_NET_NS_PID  19
#define IFLA_IFALIAS     20
#define IFLA_NUM_VF      21
#define IFLA_VFINFO_LIST 22
#define IFLA_STATS64     23
#define IFLA_LINK_NETNSID 37
#define IFLA_MAX       IFLA_STATS64

#define IFLA_INFO_KIND 1
#define IFLA_INFO_DATA 2

#define IFLA_VLAN_ID    1
#define IFLA_VLAN_FLAGS 2

#define IFLA_RTA(r) \
  ((struct rtattr *)((char *)(r) + NLMSG_ALIGN(sizeof(struct ifinfomsg))))
#define IFLA_PAYLOAD(n) NLMSG_PAYLOAD(n, sizeof(struct ifinfomsg))

struct ifla_vlan_flags {
  uint32_t flags;
  uint32_t mask;
};

struct rtnl_link_stats {
  uint32_t rx_packets;
  uint32_t tx_packets;
  uint32_t rx_bytes;
  uint32_t tx_bytes;
  uint32_t rx_errors;
  uint32_t tx_errors;
  uint32_t rx_dropped;
  uint32_t tx_dropped;
  uint32_t multicast;
  uint32_t collisions;
  uint32_t rx_length_errors;
  uint32_t rx_over_errors;
  uint32_t rx_crc_errors;
  uint32_t rx_frame_errors;
  uint32_t rx_fifo_errors;
  uint32_t rx_missed_errors;
  uint32_t tx_aborted_errors;
  uint32_t tx_carrier_errors;
  uint32_t tx_fifo_errors;
  uint32_t tx_heartbeat_errors;
  uint32_t tx_window_errors;
  uint32_t rx_compressed;
  uint32_t tx_compressed;
  uint32_t rx_nohandler;
};

struct rtnl_link_stats64 {
  uint64_t rx_packets;
  uint64_t tx_packets;
  uint64_t rx_bytes;
  uint64_t tx_bytes;
  uint64_t rx_errors;
  uint64_t tx_errors;
  uint64_t rx_dropped;
  uint64_t tx_dropped;
  uint64_t multicast;
  uint64_t collisions;
  uint64_t rx_length_errors;
  uint64_t rx_over_errors;
  uint64_t rx_crc_errors;
  uint64_t rx_frame_errors;
  uint64_t rx_fifo_errors;
  uint64_t rx_missed_errors;
  uint64_t tx_aborted_errors;
  uint64_t tx_carrier_errors;
  uint64_t tx_fifo_errors;
  uint64_t tx_heartbeat_errors;
  uint64_t tx_window_errors;
  uint64_t rx_compressed;
  uint64_t tx_compressed;
  uint64_t rx_nohandler;
};

/* Addresses */

struct ifaddrmsg {
  uint8_t ifa_family;
  uint8_t ifa_prefixlen;
  uint8_t ifa_flags; /* IFA_F_xxx */
  uint8_t ifa_scope; /* RT_SCOPE_xxx */
  uint32_t ifa_index;
};

#define IFA_UNSPEC    0
#define IFA_ADDRESS   1
#define IFA_LOCAL     2
#define IFA_LABEL     3
#define IFA_BROADCAST 4
#define IFA_ANYCAST   5
#define IFA_CACHEINFO 6
#define IFA_MULTICAST 7
#define IFA_FLAGS     8
#define IFA_MAX       IFA_FLAGS

#define IFA_F_TEMPORARY  0x01
#define IFA_F_NODAD      0x02
#define IFA_F_OPTIMISTIC 0x04
#define IFA_F_DADFAILED  0x08
#define IFA_F_DEPRECATED 0x20
#define IFA_F_TENTATIVE  0x40
#define IFA_F_PERMANENT  0x80

#define IFA_RTA(r) \
  ((struct rtattr *)((char *)(r) + NLMSG_ALIGN(sizeof(struct ifaddrmsg))))
#define IFA_PAYLOAD(n) NLMSG_PAYLOAD(n, sizeof(struct ifaddrmsg))

struct ifa_cacheinfo {
  uint32_t ifa_prefered; /* seconds */
  uint32_t ifa_valid;    /* seconds */
  uint32_t cstamp;
  uint32_t tstamp;
};

/* Routes */

struct rtmsg {
  uint8_t rtm_family;
  uint8_t rtm_dst_len;
  uint8_t rtm_src_len;
  uint8_t rtm_tos;
  uint8_t rtm_table;    /* RT_TABLE_xxx */
  uint8_t rtm_protocol; /* RTPROT_xxx */
  uint8_t rtm_scope;    /* RT_SCOPE_xxx */
  uint8_t rtm_type;     /* RTN_xxx */
  uint32_t rtm_flags;   /* RTM_F_xxx */
};

#define RTN_UNSPEC      0
#define RTN_UNICAST     1
#define RTN_LOCAL       2
#define RTN_BROADCAST   3
#define RTN_ANYCAST     4
#define RTN_MULTICAST   5
#define RTN_BLACKHOLE   6
#define RTN_UNREACHABLE 7
#define RTN_PROHIBIT    8
#define RTN_THROW       9
#define RTN_NAT         10
#define RTN_XRESOLVE    11
#define RTN_MAX         RTN_XRESOLVE

#define RTPROT_UNSPEC   0
#define RTPROT_REDIRECT 1
#define RTPROT_KERNEL   2
#define RTPROT_BOOT     3
#define RTPROT_STATIC   4
#define RTPROT_RA       9
#define RTPROT_DHCP     16

#define RT_SCOPE_UNIVERSE 0
#define RT_SCOPE_SITE     200
#define RT_SCOPE_LINK     253
#define RT_SCOPE_HOST     254
#define RT_SCOPE_NOWHERE  255

#define RT_TABLE_UNSPEC  0
#define RT_TABLE_DEFAULT 253
#define RT_TABLE_MAIN    254
#define RT_TABLE_LOCAL   255

#define RTM_F_NOTIFY   0x100
#define RTM_F_CLONED   0x200
#define RTM_F_EQUALIZE 0x400
#define RTM_F_PREFIX   0x800

#define RTA_UNSPEC    0
#define RTA_DST       1
#define RTA_SRC       2
#define RTA_IIF       3
#define RTA_OIF       4
#define RTA_GATEWAY   5
#define RTA_PRIORITY  6
#define RTA_PREFSRC   7
#define RTA_METRICS   8
#define RTA_MULTIPATH 9
#define RTA_PROTOINFO 10
#define RTA_FLOW      11
#define RTA_CACHEINFO 12
#define RTA_SESSION   13
#define RTA_MP_ALGO   14
#define RTA_TABLE     15
#define RTA_MAX       RTA_TABLE

#define RTM_RTA(r) \
  ((struct rtattr *)((char *)(r) + NLMSG_ALIGN(sizeof(struct rtmsg))))
#define RTM_PAYLOAD(n) NLMSG_PAYLOAD(n, sizeof(struct rtmsg))

#define RTAX_UNSPEC             0
#define RTAX_LOCK               1
#define RTAX_MTU                2
#define RTAX_WINDOW             3
#define RTAX_RTT                4
#define RTAX_RTTVAR             5
#define RTAX_SSTHRESH           6
#define RTAX_CWND               7
#define RTAX_ADVMSS             8
#define RTAX_REORDERING         9
#define RTAX_HOPLIMIT           10
#define RTAX_INITCWND           11
#define RTAX_FEATURES           12
#define RTAX_RTO_MIN            13
#define RTAX_INITRWND           14
#define RTAX_QUICKACK           15
#define RTAX_CC_ALGO            16
#define RTAX_FASTOPEN_NO_COOKIE 17
#define RTAX_MAX                RTAX_FASTOPEN_NO_COOKIE

/* One way of a route with several, in RTA_MULTIPATH. */
struct rtnexthop {
  uint16_t rtnh_len;
  uint8_t rtnh_flags; /* RTNH_F_xxx */
  uint8_t rtnh_hops;  /* weight, less one */
  int32_t rtnh_ifindex;
};

#define RTNH_ALIGNTO     4
#define RTNH_ALIGN(len)  (((len) + RTNH_ALIGNTO - 1) & ~(RTNH_ALIGNTO - 1))
#define RTNH_LENGTH(len) (RTNH_ALIGN(sizeof(struct rtnexthop)) + (len))
#define RTNH_DATA(rtnh)  ((struct rtattr *)(((char *)(rtnh)) + RTNH_LENGTH(0)))
#define RTNH_NEXT(rtnh) \
  ((struct rtnexthop *)(((char *)(rtnh)) + RTNH_ALIGN((rtnh)->rtnh_len)))
#define RTNH_OK(rtnh, len)                                  \
  ((len) >= (int)sizeof(struct rtnexthop) &&                \
   (rtnh)->rtnh_len >= sizeof(struct rtnexthop) &&          \
   (int)(rtnh)->rtnh_len <= (len))

struct rta_cacheinfo {
  uint32_t rta_clntref;
  uint32_t rta_lastuse;
  int32_t rta_expires;
  uint32_t rta_error;
  uint32_t rta_used;
  uint32_t rta_id;
  uint32_t rta_ts;
  uint32_t rta_tsage;
};

COSMOPOLITAN_C_END_
#endif /* COSMOPOLITAN_LIBC_SOCK_STRUCT_RTNETLINK_H_ */
