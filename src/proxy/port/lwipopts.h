// lwIP configuration for the proxy mode: a raw-API (NO_SYS) IP stack that
// only ever acts as a TCP/UDP client behind one point-to-point interface.
#pragma once

#define NO_SYS 1
#define SYS_LIGHTWEIGHT_PROT 0
#define LWIP_SOCKET 0
#define LWIP_NETCONN 0
#define LWIP_NETIF_API 0
#define LWIP_TIMERS 1

#define LWIP_IPV4 1
#define LWIP_IPV6 1
#define LWIP_ARP 0
#define LWIP_ETHERNET 0
#define LWIP_ICMP 1
#define LWIP_ICMP6 1
#define LWIP_IPV6_MLD 0
#define LWIP_IPV6_DHCP6 0
#define LWIP_IPV6_AUTOCONFIG 0
#define LWIP_IPV4_SRC_ROUTING 0
#define IP_FORWARD 0
#define IP_REASSEMBLY 1
#define IP_FRAG 1
#define LWIP_DHCP 0
#define LWIP_AUTOIP 0
#define LWIP_IGMP 0
#define LWIP_RAW 0
#define LWIP_UDP 1
#define LWIP_TCP 1
#define LWIP_DNS 1
#define LWIP_STATS 0
#define LWIP_NETIF_LOOPBACK 0
#define LWIP_HAVE_LOOPIF 0
#define LWIP_SINGLE_NETIF 1

// Memory comes from malloc, so the limits below are policy rather than the
// size of static pools.
#define MEM_LIBC_MALLOC 1
#define MEMP_MEM_MALLOC 1
#define MEM_ALIGNMENT 8
#define MEMP_NUM_TCP_PCB 4096
#define MEMP_NUM_UDP_PCB 512
#define MEMP_NUM_TCP_SEG 16384
#define MEMP_NUM_PBUF 4096
#define MEMP_NUM_REASSDATA 32
#define MEMP_NUM_FRAG_PBUF 64

// Allow 1 Gbit/s downloads across a ~100 ms path. Storage is allocated only
// for actual data, not reserved per connection. Socket-drain acknowledgments
// preserve receive back-pressure even with the larger advertised window.
#define TCP_MSS 1460
#define LWIP_WND_SCALE 1
#define TCP_RCV_SCALE 9
#define TCP_WND (16 * 1024 * 1024)
#define TCP_SND_BUF (4 * 1024 * 1024)
#define TCP_SND_QUEUELEN ((4 * TCP_SND_BUF + (TCP_MSS - 1)) / TCP_MSS)
#define TCP_SNDLOWAT (4 * TCP_MSS)
#define TCP_QUEUE_OOSEQ 1
// Bound retained out-of-order data independently from the large window.
#define TCP_OOSEQ_MAX_BYTES (1024 * 1024)
#define TCP_OOSEQ_MAX_PBUFS 1024
#define LWIP_TCP_SACK_OUT 1
#define TCP_OVERSIZE TCP_MSS
#define TCP_SYNMAXRTX 5
// lwIP counts its retransmission timeout in slow-timer ticks of
// 2 * TCP_TMR_INTERVAL, 500 ms by default. That makes every lost segment a
// stall of at least that long, which dominates throughput on a link with
// even a little loss. The ticks are driven by NetStack's timer.
#define TCP_TMR_INTERVAL 50
#define LWIP_TCP_RTO_TIME 1000
#define TCP_MAXRTX 12
#define LWIP_TCP_KEEPALIVE 0
#define TCP_LISTEN_BACKLOG 0
#define LWIP_TCP_TIMESTAMPS 1

#define DNS_MAX_SERVERS 4
#define DNS_TABLE_SIZE 32
#define DNS_MAX_RETRIES 3
#define DNS_MAX_NAME_LENGTH 256
#define LWIP_DNS_SUPPORT_MDNS_QUERIES 0
#define DNS_LOCAL_HOSTLIST 0

#define PBUF_POOL_SIZE 64
#define PBUF_POOL_BUFSIZE 1600
#define LWIP_CHKSUM_ALGORITHM 3

#define LWIP_NOASSERT 1
#define LWIP_DEBUG 0
#ifdef __APPLE__
#define LWIP_RAND() ((u32_t) arc4random())
#else
#include <stdint.h>
uint32_t nulproxy_rand32(void);
#define LWIP_RAND() nulproxy_rand32()
#endif
