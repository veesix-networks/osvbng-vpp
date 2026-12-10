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
 */

#ifndef __BNG_IPOE_H__
#define __BNG_IPOE_H__

#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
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

#define BNG_IPOE_API_MAJOR 1
#define BNG_IPOE_API_MINOR 9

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
 * session.
 */
typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  u8 rewrite[BNG_IPOE_REWRITE_MAX];
  u8 rewrite_len;
  u8 _pad;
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
  ip6_address_t client_ll;	 /* the client's link-local, for the dump */
  u8 delegated_len;
  u8 _pad1[15];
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
