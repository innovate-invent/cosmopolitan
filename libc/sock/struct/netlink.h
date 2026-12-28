#ifndef COSMOPOLITAN_LIBC_SOCK_STRUCT_NETLINK_H_
#define COSMOPOLITAN_LIBC_SOCK_STRUCT_NETLINK_H_
COSMOPOLITAN_C_START_

/*
 * Netlink messages, as Linux and FreeBSD 13.2+ exchange them on AF_NETLINK
 * sockets. Address families inside messages are the host system's, i.e.
 * the values of the AF_xxx constants at runtime.
 */

#define NETLINK_ROUTE     0
#define NETLINK_SOCK_DIAG 4
#define NETLINK_GENERIC   16

#define NLM_F_REQUEST 0x001
#define NLM_F_MULTI   0x002
#define NLM_F_ACK     0x004
#define NLM_F_ECHO    0x008
#define NLM_F_ROOT    0x100
#define NLM_F_MATCH   0x200
#define NLM_F_ATOMIC  0x400
#define NLM_F_DUMP    (NLM_F_ROOT | NLM_F_MATCH)
#define NLM_F_REPLACE 0x100
#define NLM_F_EXCL    0x200
#define NLM_F_CREATE  0x400
#define NLM_F_APPEND  0x800

#define NLMSG_NOOP     1
#define NLMSG_ERROR    2
#define NLMSG_DONE     3
#define NLMSG_OVERRUN  4
#define NLMSG_MIN_TYPE 0x10

struct sockaddr_nl { /* Linux ABI */
  uint16_t nl_family;
  uint16_t nl_pad;
  uint32_t nl_pid;
  uint32_t nl_groups;
};

struct nlmsghdr {
  uint32_t nlmsg_len; /* bytes, including this header */
  uint16_t nlmsg_type;
  uint16_t nlmsg_flags;
  uint32_t nlmsg_seq;
  uint32_t nlmsg_pid;
};

struct nlmsgerr {
  int error; /* negative errno, or 0 to acknowledge */
  struct nlmsghdr msg;
};

struct nlattr {
  uint16_t nla_len; /* bytes, including this header */
  uint16_t nla_type;
};

#define NLMSG_ALIGNTO      4U
#define NLMSG_ALIGN(len)   (((len) + NLMSG_ALIGNTO - 1) & ~(NLMSG_ALIGNTO - 1))
#define NLMSG_HDRLEN       ((int)NLMSG_ALIGN(sizeof(struct nlmsghdr)))
#define NLMSG_LENGTH(len)  ((len) + NLMSG_HDRLEN)
#define NLMSG_SPACE(len)   NLMSG_ALIGN(NLMSG_LENGTH(len))
#define NLMSG_DATA(nlh)    ((void *)((char *)(nlh) + NLMSG_HDRLEN))
#define NLMSG_PAYLOAD(nlh, len) ((nlh)->nlmsg_len - NLMSG_SPACE(len))
#define NLMSG_NEXT(nlh, len)                  \
  ((len) -= NLMSG_ALIGN((nlh)->nlmsg_len),    \
   (struct nlmsghdr *)((char *)(nlh) + NLMSG_ALIGN((nlh)->nlmsg_len)))
#define NLMSG_OK(nlh, len)                    \
  ((len) >= (int)sizeof(struct nlmsghdr) &&   \
   (nlh)->nlmsg_len >= sizeof(struct nlmsghdr) && \
   (int)(nlh)->nlmsg_len <= (len))

#define NLA_F_NESTED  (1 << 15)
#define NLA_ALIGNTO   4
#define NLA_ALIGN(len) (((len) + NLA_ALIGNTO - 1) & ~(NLA_ALIGNTO - 1))
#define NLA_HDRLEN    ((int)NLA_ALIGN(sizeof(struct nlattr)))

COSMOPOLITAN_C_END_
#endif /* COSMOPOLITAN_LIBC_SOCK_STRUCT_NETLINK_H_ */
