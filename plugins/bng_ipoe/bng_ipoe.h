/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * bng_ipoe: the IPoE session dataplane (ADR 0036, ADR 0042): per-session
 * counters both ways (TR-459 4.5.46) and the anti-spoof filter of an
 * access circuit (TR-459 6.8.1.5; up-contract.md: the session is the
 * neighbour entry, nothing is learnt from the wire), for both address
 * families.
 *
 * A session is one pool entry: found upstream by a bihash on (circuit,
 * IPv4 source) from a feature node on the ip4-unicast arc, or by a
 * lookup of the IPv6 source in the circuit's FIB from a feature node on
 * the ip6-unicast arc (one lookup covers the /128 and the delegated
 * prefix at whatever length it has), and downstream by a DPO of this
 * plugin's type on the client's host routes and the delegated prefix
 * route. There is no interface per session and no neighbour entry (ADR
 * 0034's shape, ADR 0036 point 1).
 *
 * WORKER AFFINITY (required per-plugin statement, see
 * plugins/CLAUDE.md): a packet is handled by whichever worker RSS
 * delivered it to; the data path reads session state the main thread
 * writes only inside binapi handlers (under the API barrier) and writes
 * nothing shared. Per-session counters are per thread. The
 * per-interface MTU vectors are read by workers and written by the main
 * thread in place on an MTU change; they grow only at a session add,
 * under the barrier. The one exception is a policed session (ADR 0060
 * point 3): its two bng_qos policers are written by one worker, the
 * owner bng_qos_owner chose at the add and the entry records, and a
 * packet of such a session that arrives on another worker is handed to
 * the owner through the receiving node's own frame queue, where the
 * node runs again and polices. A shaped session's queues and
 * scheduler (ADR 0060 point 4) are written by that same owner alone:
 * the enqueue in the encap nodes after the rewrite and the dequeue in
 * bng_qos's bng-qos-dequeue, both on that thread, and a packet off
 * the owner is handed to it as a policed session's is. A shaped
 * session on a port with a tree (ADR 0060 point 5) is written
 * downstream by the port's owner instead, where bng-qos-dequeue walks
 * the tree: the encap nodes read that owner from bng_qos's port owner
 * table, and a tree appearing moves the session's scheduler there
 * under the barrier. A session without a policer or a scheduler takes
 * no hop, whatever worker it lands on.
 *
 * A session's BFD (osvbng ADR 0109) is the main thread's: the state
 * machine, the timers and the transmit run there, and a worker that
 * receives a BFD Control packet either absorbs it (the steady state,
 * a store into a line that worker alone writes) or hands it to the
 * main thread on a frame queue. bng_ipoe_bfd.h states what the two
 * share.
 */

#ifndef __BNG_IPOE_H__
#define __BNG_IPOE_H__

#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vnet/udp/udp_packet.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/dpo/dpo.h>
#include <vnet/fib/fib_source.h>
/* 24_8 before 8_8: bihash_template.c instantiates the template last
 * defined, and bng_ipoe.c is the 8_8 unit (bng_ipoe_table6.c the 24_8). */
#include <vppinfra/bihash_24_8.h>
#include <vppinfra/bihash_8_8.h>
#include <vppinfra/bitmap.h>
#include <vlib/log.h>
#include <bng_qos/bng_qos.h>
#include <bng_ipoe/bng_ipoe_bfd.h>

#define BNG_IPOE_API_MAJOR 1
#define BNG_IPOE_API_MINOR 12

/* A session's group, named by the control plane (bng_ipoe.api, 1.10):
 * the unit the BFD gate works on, as bng_pppoe's echo gate does
 * (TR-459 4.4.3; osvbng ADR 0109 point 4). Names are interned to a u16
 * index on the session; BNG_IPOE_NO_GROUP is a session in none, which
 * the gate never holds. */
#define BNG_IPOE_GROUP_NAME_LEN 64
#define BNG_IPOE_NO_GROUP	0xffff

/* bng_ipoe_session_t.flags. */
#define BNG_IPOE_F_BFD	0x01
/* The circuit matches any inner tag, so the session's frames are held
 * to its own C-VLAN (bng_line.h; osvbng ADR 0129). Read beside the MAC
 * on every packet, on the first line. */
#define BNG_IPOE_F_LINE 0x02

#define BNG_IPOE_NO_BFD (~0)

/* Framed routes per session (bng_ipoe.api): a bound on the main
 * thread's work per add, not a data path limit. */
#define BNG_IPOE_MAX_FRAMED_ROUTES 16

/* Ethernet 14 with two tags 8: the downstream frame up to the IP. */
#define BNG_IPOE_REWRITE_MAX 24

/*
 * One session as the data path reads it: the first cache line is all
 * a worker touches (the rewrite, the tables, the circuit, the port, the
 * IPv4 address the bihash key was built from); the second holds the
 * IPv6 identity for the control plane's benefit only (the delete, the
 * dump, the routes), never for a lookup, since the FIB does the IPv6
 * matching (ADR 0042 point 1). The client and local MACs are the
 * rewrite's first twelve bytes; the input nodes compare the source MAC
 * against the first six and the dump reads both from there. The IPv4
 * rewrite ends in 0x0800; the IPv6 encap writes 0x86dd over those two
 * bytes after the copy. The QoS of ADR 0060 sits on the first line too:
 * the owner worker, the bng_qos policer per direction and the
 * downstream scheduler, read by every packet of a policed or shaped
 * session. BFD (osvbng ADR 0109) costs the first line one flag, read
 * only by a packet to UDP 3784; the address such a packet must be for,
 * the index of the session's BFD state and the session's group are in
 * the second line's padding, loaded by that packet alone.
 */
typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  u8 rewrite[BNG_IPOE_REWRITE_MAX];
  u8 rewrite_len;
  u8 flags; /* BNG_IPOE_F_* */
  /* The TCP MSS clamp per family (ADR 0043 point 1), host order, 0 for
   * none: a SYN's option above it is lowered to it, both directions. */
  u16 mss4;
  u16 mss6;
  u16 owner;		   /* the thread that polices this session, both ways */
  u32 client_ip4;	   /* network order; 0 for a v6-only session */
  u32 fib_index;	   /* the IPv4 table: upstream lookups and the host route */
  u32 fib_index6;	   /* the IPv6 table: the /128 and the delegated prefix */
  u32 encap_sw_if_index;   /* the circuit: the upstream key, the MTU, the dump */
  u32 tx_sw_if_index;	   /* the port the downstream frame leaves on */
  u32 policer[2];	   /* bng_qos indices, BNG_QOS_UP and _DOWN; ~0 for none */
  u32 scheduler;	   /* the bng_qos scheduler downstream; ~0 for none */

  CLIB_CACHE_LINE_ALIGN_MARK (cacheline1);
  ip6_address_t client_ip6;	 /* the IA_NA address; :: for none */
  ip6_address_t delegated_prefix; /* the IA_PD prefix; length 0 for none */
  ip6_address_t client_ll;	 /* the client's link-local: the dump, ll_route */
  u8 delegated_len;
  u8 _pad1;
  u16 group;	      /* the BFD gate's key; BNG_IPOE_NO_GROUP for none */
  u32 bfd_local_ip4;  /* network order: the address BFD is answered from */
  u32 bfd_index;      /* in bng_ipoe_main_t.bfds; BNG_IPOE_NO_BFD for none */
  /* The circuit's link-local table while this session holds the route
   * to client_ll there (ll_route); ~0 while it holds none. Linked
   * state, not the session line: an upsert keeps it. */
  u32 ll_fib_index;
} bng_ipoe_session_t;

STATIC_ASSERT_SIZEOF (bng_ipoe_session_t, 2 * CLIB_CACHE_LINE_BYTES);

typedef struct
{
  bng_ipoe_session_t *sessions; /* pool, main thread writes under the barrier */
  clib_bihash_8_8_t session_table;
  /*
   * The IPv6 identity index, main thread only: (circuit, the IA_NA
   * address or, for a PD-only session, the delegated prefix's first
   * address) to session. The data path never reads it; the FIB holds
   * the routes it needs (ADR 0042 point 3).
   */
  clib_bihash_24_8_t session_table6;

  /*
   * The framed routes of each session, a vec per session index, and
   * their owner by (table, prefix): main thread only, never read by a
   * worker, since the FIB holds the routes the data path needs (the
   * entries resolve to the session's DPO like the delegated prefix)
   * and the filters find a framed source by lookup. The owner hash is
   * what refuses a prefix two sessions claim (bng_ipoe.api, framed
   * routes): one FIB source per entry means a second add would move
   * the route and the first session's removal would take it.
   */
  fib_prefix_t **framed_by_session;
  uword *framed_owner;
  /* The session that holds the route to a client's link-local in a
   * circuit's link-local table (ll_route), by table and address: two
   * clients of one circuit may speak from the same link-local, and one
   * FIB source per entry means the second would take the first's. */
  uword *ll_owner;

  /* Interfaces the input nodes run on, for the dump and the CLI. */
  clib_bitmap_t *enabled_by_sw_if_index;

  /*
   * The IPv4 and IPv6 MTU of every interface a session was learnt on,
   * indexed by sw_if_index: the bound the encap nodes check a
   * downstream packet against, as ip4-rewrite and ip6-rewrite check the
   * adjacency's (ADR 0036 point 3, ADR 0042 point 2). Zero means no
   * session on that interface yet.
   */
  u16 *mtu_by_sw_if_index;
  u16 *mtu6_by_sw_if_index;

  /* Per-session, per-thread counters, indexed by session index. */
  vlib_combined_counter_main_t rx_counters;
  vlib_combined_counter_main_t tx_counters;
  vlib_combined_counter_main_t rx6_counters;
  vlib_combined_counter_main_t tx6_counters;

  dpo_type_t dpo_type;
  fib_source_t fib_src;

  /*
   * The QoS library (ADR 0060): resolved at init, NULL when bng_qos is
   * not loaded, and then a session add naming a policer is refused.
   * The frame queue of each node that polices, registered at main loop
   * entry, carries a packet off its session's owner to the owner, where
   * the same node runs again (bng_qos.h, the affinity statement).
   */
  bng_qos_main_t *qos;
  u32 fq_input;
  u32 fq_input6;
  u32 fq_encap4;
  u32 fq_encap6;

  /* bng-ipoe-input's arc to bng_punt's DHCPv4 node, set at main loop
   * entry; ~0 when bng_punt is not loaded. */
  u32 punt_dhcp_next;
  /* bng-ipoe-input6's arc to bng_punt's DHCPv6 node, the same. */
  u32 punt_dhcp6_next;

  /*
   * The groups the control plane has named (1.10), interned once each
   * and never freed, as bng_pppoe's: the name by index, the index by
   * name, the backup gate the BFD node reads per packet (grown and
   * flipped under the barrier) and the sessions naming each.
   */
  uword *group_by_name;
  u8 **group_names;
  clib_bitmap_t *backup_by_group;
  u32 *sessions_by_group;
  /* How many times each group has left backup, and when it last did:
   * what a session's BFD is caught up against (bng_ipoe_bfd.c). Main
   * thread only. */
  u32 *activations_by_group;
  f64 *activated_by_group;

  /*
   * BFD (osvbng ADR 0109; bng_ipoe_bfd.h). The pool grows and shrinks
   * in the session add and delete, under the barrier; an entry's
   * fields have the writers its header names. The wheel, the stints
   * and everything below them are the main thread's alone.
   */
  bng_ipoe_bfd_t *bfds;
  uword *bfd_by_discr;
  /* Per thread, indexed by the pool above: the packets accepted and
   * the packets discarded, whichever thread decided. */
  vlib_simple_counter_main_t bfd_rx_counters;
  vlib_simple_counter_main_t bfd_drop_counters;
  /* Per thread, indexed by session: packets to UDP 3785 a subscriber
   * sent to its own address, counted on their way to the lookup
   * (rfc9747; ADR 0109 point 9). */
  vlib_simple_counter_main_t probe_counters;
  tw_timer_wheel_1t_3w_1024sl_ov_t bfd_tw;
  u32 bfd_timers; /* running on the wheel; none lets the process idle */
  u32 bfd_up;	  /* sessions whose bfd.SessionState is Up */
  u32 *bfd_expired;
  bng_ipoe_bfd_stint_t *bfd_stints;
  uword *bfd_stint_by_key; /* (circuit, client address) of a running stint */
  u32 bfd_max_stints;
  u32 bfd_seed;
  u32 bfd_fq; /* the workers' queue to bng-ipoe-bfd-main */
  u32 intf_output_node_idx;
  u64 bfd_events_sent;
  u64 bfd_events_unconsumed;
  u64 bfd_stints_started;
  u64 bfd_stints_refused;
  u64 bfd_no_buffer;
  struct bng_ipoe_event_client *bfd_event_clients;

  u32 max_sessions;
  u16 msg_id_base;
  vlib_log_class_t log_class;
  vlib_main_t *vlib_main;
  vnet_main_t *vnet_main;
} bng_ipoe_main_t;

extern bng_ipoe_main_t bng_ipoe_main;
extern vlib_node_registration_t bng_ipoe_input_node;
extern vlib_node_registration_t bng_ipoe_input6_node;
extern vlib_node_registration_t bng_ipoe_encap4_node;
extern vlib_node_registration_t bng_ipoe_encap6_node;
extern vlib_node_registration_t bng_ipoe_bfd_node;
extern vlib_node_registration_t bng_ipoe_bfd_main_node;
extern vlib_node_registration_t bng_ipoe_bfd_process_node;

typedef struct bng_ipoe_event_client
{
  u32 client_index;
  u32 client_pid;
} bng_ipoe_event_client_t;

typedef struct
{
  u8 client_mac[6];
  u8 local_mac[6];
  u32 encap_sw_if_index;
  u16 outer_vlan;
  u16 inner_vlan;
  u16 outer_tpid;
  ip4_address_t client_ip4;
  ip6_address_t client_ip6;
  ip6_address_t delegated_prefix;
  ip6_address_t client_ll;
  u8 delegated_len;
  u32 vrf_id;
  u16 mss4;		   /* the TCP MSS clamp per family; 0 for none */
  u16 mss6;
  /* The framed routes, a vec the caller owns, host bits clear, of
   * either family; NULL for none. */
  fib_prefix_t *framed_routes;
  /* The policer per direction (ADR 0060 point 2); type NONE for an
   * unpoliced direction. */
  bng_qos_policer_cfg_t policer[2];
  /* The downstream scheduler (ADR 0060 point 4); mode NONE for an
   * unshaped session. */
  bng_qos_sched_cfg_t scheduler;
  /* The session's group, NUL terminated; empty for none. */
  u8 group[BNG_IPOE_GROUP_NAME_LEN];
  bng_ipoe_bfd_args_t bfd;
} bng_ipoe_session_args_t;

int bng_ipoe_session_add (bng_ipoe_session_args_t *a, u32 *session_index);
/* Delete by whichever identity the session has: the IPv4 address, else
 * the IPv6 one derived from the address and the prefix as at the add. */
int bng_ipoe_session_del (u32 encap_sw_if_index, ip4_address_t client_ip4,
			  const ip6_address_t *client_ip6,
			  const ip6_address_t *delegated_prefix,
			  u8 delegated_len);
int bng_ipoe_session_lookup (u32 encap_sw_if_index, u32 client_ip4_net,
			     u32 *session_index);
/* The framed routes as stored (a vec, NULL for none); the prefix as
 * the FIB keys it, refused past the family's length. */
const fib_prefix_t *bng_ipoe_session_framed_routes (u32 session_index);
int bng_ipoe_framed_normalize (fib_prefix_t *pfx);
int bng_ipoe_interface_enable_disable (u32 sw_if_index, u8 enable);

/* Mark a group backup or active, creating it active on first mention;
 * an empty name is refused. */
int bng_ipoe_group_set_backup (const u8 *name, u8 backup);
/* The index of a group name, interned on first mention; NO_GROUP for an
 * empty one. The name of an index, "" for NO_GROUP. */
u16 bng_ipoe_group_index (const u8 *name);
const u8 *bng_ipoe_group_name (u16 group);

/*
 * BFD, main thread (bng_ipoe_bfd.c). The check refuses what the add
 * must refuse before it changes anything; the set makes the session's
 * BFD what the add describes, in place; the del is the session's
 * delete, which starts the AdminDown notice.
 */
int bng_ipoe_bfd_args_check (const bng_ipoe_session_args_t *a,
			     u32 session_index);
void bng_ipoe_bfd_set (u32 session_index, const bng_ipoe_bfd_args_t *a);
void bng_ipoe_bfd_del (u32 session_index);
void bng_ipoe_bfd_stint_end (u32 encap_sw_if_index, u32 client_ip4);
void bng_ipoe_bfd_info (u32 session_index, bng_ipoe_bfd_info_t *info);
void bng_ipoe_bfd_send_event (u32 session_index, u8 previous_state);
void bng_ipoe_bfd_init (vlib_main_t *vm);
format_function_t format_bng_ipoe_bfd;

/* A NUL terminated copy of an API string field that may fill its
 * buffer without one. */
static_always_inline void
bng_ipoe_name_terminate (u8 *dst, const u8 *src, u32 max_len)
{
  u32 len = clib_min (max_len - 1, strnlen ((const char *) src, max_len));
  clib_memcpy (dst, src, len);
  dst[len] = 0;
}

/*
 * What ip4-local checks of a UDP datagram on its way to the port
 * demux, for a packet this plugin takes off the arc ahead of it (a
 * DHCPv4 client message, a BFD Control packet): the UDP length against
 * the datagram's, and the checksum unless it is zero or the driver
 * vouched for it (rfc768). The buffer is at the IPv4 header with the
 * UDP header in it.
 */
static_always_inline int
bng_ipoe_udp4_valid (vlib_main_t *vm, vlib_buffer_t *b, ip4_header_t *ip)
{
  u32 hl = ip4_header_bytes (ip);
  udp_header_t *udp = (udp_header_t *) ((u8 *) ip + hl);
  u32 flags = b->flags;
  u32 udp_len = clib_net_to_host_u16 (udp->length);
  int offloaded = (flags & VNET_BUFFER_F_OFFLOAD) &&
		  (vnet_buffer (b)->oflags & VNET_BUFFER_OFFLOAD_F_UDP_CKSUM);

  if (udp_len < sizeof (*udp) || clib_net_to_host_u16 (ip->length) < hl + udp_len)
    return 0;
  if (!offloaded)
    {
      if (udp->checksum == 0)
	flags |= VNET_BUFFER_F_L4_CHECKSUM_CORRECT;
      else if (!(flags & VNET_BUFFER_F_L4_CHECKSUM_COMPUTED))
	flags = ip4_tcp_udp_validate_checksum (vm, b);
      if (!(flags & VNET_BUFFER_F_L4_CHECKSUM_CORRECT))
	return 0;
    }
  return 1;
}

static_always_inline int
bng_ipoe_group_is_backup (u16 group)
{
  return group != BNG_IPOE_NO_GROUP &&
	 clib_bitmap_get (bng_ipoe_main.backup_by_group, group);
}

/*
 * The IPv4 bihash key: the interface the packet arrived on in the high
 * 32 bits, the source address (network order, as it sits in the header)
 * in the low 32. A circuit is the subscriber's attachment, so the same
 * address on two circuits is two sessions in two VRFs.
 */
static_always_inline u64
bng_ipoe_make_key (u32 sw_if_index, u32 ip4_net)
{
  return ((u64) sw_if_index << 32) | ip4_net;
}

/* The IPv6 identity key: the circuit and the address, 24 bytes. */
static_always_inline void
bng_ipoe_make_key6 (clib_bihash_kv_24_8_t *kv, u32 sw_if_index,
		    const ip6_address_t *a)
{
  kv->key[0] = a->as_u64[0];
  kv->key[1] = a->as_u64[1];
  kv->key[2] = sw_if_index;
}

#endif /* __BNG_IPOE_H__ */
