/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * bng_pppoe: the PPPoE session dataplane (rfc2516 section 4) with the
 * LCP echo offload of TR-459 R-106 to R-108 (ADR 0032 points 7 and 8;
 * ADR 0034 for the shape of everything below).
 *
 * A session is one pool entry: found upstream by a bihash on (client
 * MAC, session id), the key rfc2516 defines a session by, and
 * downstream by a DPO of this plugin's type on the client's host
 * route. There is no interface per session.
 *
 * WORKER AFFINITY (required per-plugin statement, see
 * plugins/CLAUDE.md): a session frame is handled by whichever worker
 * RSS delivered it to; the data path reads session state the main
 * thread writes only inside binapi handlers (under the API barrier)
 * and writes nothing shared. The one cross-thread write is the echo
 * liveness flag, one store per received echo per session
 * (control-plane rate), on a cache line the data path never touches.
 * Per-session counters are per thread. The one exception is a policed
 * session (ADR 0060 point 3): its two bng_qos policers are written by
 * one worker, the owner bng_qos_owner chose at the add and the entry
 * records, and an IP packet of such a session that arrives on another
 * worker is handed to the owner through the receiving node's own frame
 * queue, where the node runs again and polices. A shaped session's
 * queues and scheduler (ADR 0060 point 4) are written by that same
 * owner alone: the enqueue in the encap nodes after the rewrite and
 * the dequeue in bng_qos's bng-qos-dequeue, both on that thread, and
 * a packet off the owner is handed to it as a policed session's is. A
 * shaped session on a port with a tree (ADR 0060 point 5) is written
 * downstream by the port's owner instead, where bng-qos-dequeue walks
 * the tree: the encap nodes read that owner from bng_qos's port owner
 * table, and a tree appearing moves the session's scheduler there
 * under the barrier. A session without a policer or a scheduler takes
 * no hop, whatever worker it lands on.
 *
 * A session handed off to an L2TP tunnel (2.2; osvbng ADR 0079 points 5
 * and 14) follows the same rules: its upstream policer runs in the
 * input node on the owner before the frame takes the arc to bng_l2tp,
 * and its downstream policer and scheduler run in
 * bng-pppoe-bridge-encap on the downstream owner, which that node
 * hands off to through its own frame queue. The arc carries the
 * session's owner beside bng_l2tp's handle, so a tunnel that sequences
 * its data writes the session's Ns on that one thread too.
 */

#ifndef __BNG_PPPOE_H__
#define __BNG_PPPOE_H__

#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/dpo/dpo.h>
#include <vnet/fib/fib_source.h>
#include <vppinfra/bihash_8_8.h>
#include <vppinfra/bitmap.h>
#include <vppinfra/tw_timer_1t_3w_1024sl_ov.h>
#include <vlib/log.h>
#include <bng_qos/bng_qos.h>
#include <bng_punt/bng_ppp.h>

#define BNG_PPPOE_API_MAJOR 2
#define BNG_PPPOE_API_MINOR 4

/* A session's group, named by the control plane (bng_pppoe.api): the
 * unit the echo gate and the activation announce work on (TR-459
 * 4.4.3, R-108; osvbng ADR 0065 point 4). Names are interned to a u16
 * index on the session; BNG_PPPOE_NO_GROUP is a session in none, which
 * the gate never holds. */
#define BNG_PPPOE_GROUP_NAME_LEN 64
#define BNG_PPPOE_NO_GROUP 0xffff

/* Framed routes per session (bng_pppoe.api): a bound on the main
 * thread's work per add, not a data path limit. */
#define BNG_PPPOE_MAX_FRAMED_ROUTES 16

/* rfc2516 section 4: VER 1, TYPE 1; CODE 0 for every session frame. */
#define BNG_PPPOE_VER_TYPE 0x11

/* The PPP protocol numbers, the LCP echo and the bridge arc's buffer
 * slots are bng_ppp.h's, shared with bng_l2tp. */

/* Ethernet 14, two tags 8, PPPoE header 6, PPP protocol 2. */
#define BNG_PPPOE_REWRITE_MAX 32

/* The echo process's event: a group left backup, announce its sessions
 * (ADR 0035); the event data is the group index. */
#define BNG_PPPOE_ECHO_EVENT_ACTIVATE 1

/* The activation budget's floor: one frame per tick, the batch the tick
 * flushes at; above it the group's steady-state echo rate (ADR 0035
 * point 2). */
#define BNG_PPPOE_ACTIVATION_FLOOR VLIB_FRAME_SIZE

typedef struct
{
  u8 ver_type;
  u8 code;
  u16 session_id;
  u16 length;
  u16 ppp_proto;
} __clib_packed bng_pppoe_header_t;

/*
 * One session as the data path reads it. The first cache line is all
 * an IPv4 frame touches (as before); the second holds the IPv6
 * identity, read on the IPv6 upstream path for the anti-spoof compare
 * (rfc5072 sec 5: a SLAAC peer forms addresses of its own inside the
 * /64, so the prefix is the filter unit) and otherwise for the control
 * plane's benefit (the routes, the dump). The client and local MACs
 * are the rewrite's first twelve bytes; the dump reads them from there.
 *
 * A session holds IPv4, IPv6, both, or neither yet: the PPP link
 * exists before any address is bound, the RA being what starts the
 * CPE's DHCPv6 (ADR 0042 amendment point 1); the echo offload runs on
 * an addressless session.
 *
 * The QoS of ADR 0060 (the owner worker and the bng_qos policer per
 * direction) sits on the first line, read by every IP packet of a
 * policed session; the circuit and the peer's link-local, which only
 * the control plane reads (the dump, the show, the RA), moved to a
 * third line to make room. The first line was full after that, so the
 * downstream scheduler's index (point 4) sits on the second line with
 * a presence bit in flags on the first: an unshaped session's IPv4
 * path touches one line as before, a shaped one reads the second. The
 * session's group (ADR 0065 point 4), read on the echo path alone, sits
 * in the second line's padding: the group of a session is an index on
 * the session, never a lookup per packet.
 *
 * A handed-off session (2.2) keeps to the first line as well: it has
 * no address, no table and no MSS clamp (osvbng ADR 0079 point 14: the
 * services with nothing to act on at a LAC are not applied), so
 * bng_l2tp's handle of its other half sits where the two clamps would.
 * Every path that reads a clamp is an IP path, which a handed-off
 * session's frames leave before.
 */
#define BNG_PPPOE_F_ECHO   (1 << 0) /* the echo offload runs */
#define BNG_PPPOE_F_SCHED  (1 << 1) /* scheduler holds a bng_qos index */
#define BNG_PPPOE_F_BRIDGE (1 << 2) /* handed off: bridge holds a handle */
/* The circuit matches any inner tag, so the session's frames are held to
 * its own C-VLAN (bng_line.h; osvbng ADR 0129). */
#define BNG_PPPOE_F_LINE   (1 << 3)

typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  u8 rewrite[BNG_PPPOE_REWRITE_MAX];
  u8 rewrite_len;
  u8 flags;		   /* BNG_PPPOE_F_* */
  u16 session_id;	   /* host order */
  u16 ppp_mtu;		   /* the peer's MRU, the IP packet bound downstream */
  u16 owner;		   /* the thread that polices this session, both ways */
  /* Four octets at a four octet boundary, which the handle needs. */
  union
  {
    struct
    {
      /* The TCP MSS clamp per family (ADR 0043 point 1), host order, 0
       * for none: a SYN's option above it is lowered to it, both
       * directions. */
      u16 mss4;
      u16 mss6;
    };
    /* With F_BRIDGE: bng_l2tp's index of the session's other half, the
     * metadata of every frame sent up the bridge arc. */
    u32 bridge;
  };
  u32 client_ip4;	   /* network order; 0 for a session with no IPv4 */
  u32 decap_fib_index;	   /* upstream IPv4 lookups happen here */
  u32 tx_sw_if_index;	   /* the port the frame leaves on */
  u32 policer[2];	   /* bng_qos indices, BNG_QOS_UP and _DOWN; ~0 for none */

  CLIB_CACHE_LINE_ALIGN_MARK (cacheline1);
  ip6_address_t client_ip6;	   /* the IA_NA /128; :: for none */
  ip6_address_t delegated_prefix; /* the IA_PD prefix; length 0 for none */
  /*
   * The SLAAC /64 as its high 64 bits in network order (the low 64 are
   * zero for a /64, rfc4291 2.5.6): 0 means none. The upstream filter
   * compares a global source's first 8 bytes against it (ADR 0042
   * amendment point 3), and the route and the dump rebuild the address.
   */
  u64 slaac_prefix;
  u32 decap_fib_index6;	   /* upstream IPv6 enters ip6-input with this table */
  u32 scheduler;	   /* the bng_qos scheduler downstream, with F_SCHED */
  u8 delegated_len;	   /* 0 for none */
  u8 _pad1[1];
  u16 group;		   /* the backup gate's key; BNG_PPPOE_NO_GROUP for none */
  u8 _pad2[12];

  CLIB_CACHE_LINE_ALIGN_MARK (cacheline2);
  ip6_address_t client_ll;	   /* the peer's link-local: dump, RA, ll_route */
  u32 encap_sw_if_index;   /* the circuit: the dump, and ll_route's table */
  /* The circuit's link-local table while this session holds the route
   * to client_ll there (ll_route); ~0 while it holds none. Linked
   * state, not the session line: an upsert keeps it. */
  u32 ll_fib_index;
} bng_pppoe_session_t;

STATIC_ASSERT_SIZEOF (bng_pppoe_session_t, 3 * CLIB_CACHE_LINE_BYTES);

/*
 * The echo offload state of one session, its own cache line so the
 * flag the workers set never shares a line with the data path. Every
 * field but peer_seen belongs to the main thread's timer.
 */
typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  u32 peer_seen;	   /* workers store 1 on a valid echo, the timer swaps 0 */
  u32 interval;		   /* seconds */
  u32 max_missed;
  u32 tx_magic;		   /* ours, in every echo we send; zero when rejected */
  u32 rx_magic;		   /* the peer's; zero verifies nothing (TR-459 6.9.8) */
  u32 missed;
  u32 timer_handle;
  u8 timed_out;
  u8 outstanding;	   /* a request left since the last tick */
  u8 identifier;
  u8 announce;		   /* the timer is an activation slot (ADR 0035) */
  u64 requests_sent;
  u64 timeouts_reported;
} bng_pppoe_echo_t;

typedef struct
{
  u32 client_index;
  u32 client_pid;
} bng_pppoe_event_client_t;

/* A client MAC on a port and the card's rule for it, if the card gave
 * one: its frames to one receive queue, held by every session of that
 * MAC there. The key is the port's hardware index over the MAC. */
typedef struct
{
  u64 key;
  u32 flow_index; /* ~0 while the card holds no rule */
  u32 queue;
  u32 refs;
} bng_pppoe_steer_t;

/* What a session add or delete wants of the card, served in order off
 * the barrier (bng_pppoe_steer.c). */
typedef struct
{
  u64 key;
  u16 owner;
  u8 is_add;
} bng_pppoe_steer_request_t;

typedef struct
{
  bng_pppoe_session_t *sessions; /* pool, main thread writes under the barrier */
  bng_pppoe_echo_t *echoes;	 /* vec parallel to the pool */
  clib_bihash_8_8_t session_table;

  /*
   * The framed routes of each session, a vec per session index, and
   * their owner by (table, prefix): main thread only, never read by a
   * worker, since the FIB holds the routes the data path needs (the
   * entries resolve to the session's DPO like the delegated prefix)
   * and the input node finds a framed source by lookup. The owner hash
   * is what refuses a prefix two sessions claim (bng_pppoe.api, framed
   * routes): one FIB source per entry means a second add would move
   * the route and the first session's removal would take it.
   */
  fib_prefix_t **framed_by_session;
  uword *framed_owner;
  /* The session that holds the route to a peer's link-local in a
   * circuit's link-local table (ll_route), by table and address: two
   * peers of one circuit may form the same link-local, and one FIB
   * source per entry means the second would take the first's. */
  uword *ll_owner;

  /*
   * The groups the control plane has named, interned once each for the
   * life of this VPP (a few thousand at most, never freed): the index
   * a session carries, the name by index, and per group the backup
   * gate (sessions of a backup group generate and answer no echo,
   * R-108) and the session count, the N of an activation's budget (ADR
   * 0035). Workers read the bitmap per echo; it changes under the
   * barrier.
   */
  uword *group_by_name;
  u8 **group_names;
  clib_bitmap_t *backup_by_group;
  u32 *sessions_by_group;
  u64 activation_echoes;

  /* Per-session, per-thread counters, indexed by session index. */
  vlib_combined_counter_main_t rx_counters;
  vlib_combined_counter_main_t tx_counters;
  vlib_combined_counter_main_t rx6_counters;
  vlib_combined_counter_main_t tx6_counters;

  dpo_type_t dpo_type;
  fib_source_t fib_src;

  /* Resolved by name at main loop entry; ~0 when bng_punt is absent. */
  u32 punt_shm_tx_next_arc;
  u32 intf_output_node_idx;
  /* bng_l2tp's bng-l2tp-bridge-encap, resolved the same way: where the
   * PPP frames of a handed-off session go (osvbng ADR 0079 point 5). ~0
   * when bng_l2tp is absent, and then an add naming a bridge is
   * refused and the capability is false. */
  u32 l2tp_bridge_next_arc;

  /*
   * The QoS library (ADR 0060): resolved at init, NULL when bng_qos is
   * not loaded, and then a session add naming a policer is refused.
   * The frame queue of each node that polices, registered at main loop
   * entry, carries a packet off its session's owner to the owner, where
   * the same node runs again (bng_qos.h, the affinity statement).
   */
  bng_qos_main_t *qos;
  u32 fq_input;
  u32 fq_encap4;
  u32 fq_encap6;
  u32 fq_bridge;

  tw_timer_wheel_1t_3w_1024sl_ov_t tw;

  bng_pppoe_event_client_t *event_clients;
  u64 events_sent;
  u64 events_unconsumed;

  u32 max_sessions;
  u16 msg_id_base;
  vlib_log_class_t log_class;
  vlib_main_t *vlib_main;
  vnet_main_t *vnet_main;

  /*
   * The cards' rules that steer a session's frames to its owner's
   * queue (bng_pppoe_steer.c; osvbng ADR 0119): a pool, found by port
   * and client MAC, the requests not yet put to a card, and the ports
   * whose card refused one. Main thread only.
   */
  bng_pppoe_steer_t *steers;
  uword *steer_by_mac;
  bng_pppoe_steer_request_t *steer_requests;
  clib_bitmap_t *steer_refused;
  u64 steer_failed;
  u64 steer_adds;
  u64 steer_dels;
  f64 steer_add_seconds;
  f64 steer_del_seconds;
  u8 steer_software; /* no card is asked (bng_pppoe steering software) */

  /* The ports whose receive arc runs bng-pppoe-spread
   * (bng_pppoe_spread.c), by sw_if_index, and the frame queue of its
   * hand-off. */
  clib_bitmap_t *spread_enabled;
  u32 fq_spread;
} bng_pppoe_main_t;

extern bng_pppoe_main_t bng_pppoe_main;
extern vlib_node_registration_t bng_pppoe_input_node;
extern vlib_node_registration_t bng_pppoe_encap4_node;
extern vlib_node_registration_t bng_pppoe_encap6_node;
extern vlib_node_registration_t bng_pppoe_bridge_encap_node;
extern vlib_node_registration_t bng_pppoe_echo_process_node;

typedef struct
{
  u16 session_id;
  u8 client_mac[6];
  u8 local_mac[6];
  u32 encap_sw_if_index;
  u16 outer_vlan;
  u16 inner_vlan;
  u16 outer_tpid;
  ip4_address_t client_ip4;
  ip6_address_t slaac_prefix;	   /* the advertised /64; :: for none */
  ip6_address_t delegated_prefix;
  u8 delegated_len;
  ip6_address_t client_ip6;	   /* the IA_NA /128; :: for none */
  ip6_address_t client_ll;
  u32 vrf_id;
  u16 ppp_mtu;
  u16 mss4;		   /* the TCP MSS clamp per family; 0 for none */
  u16 mss6;
  u8 echo_enabled;
  u32 echo_interval;
  u32 echo_max_missed;
  u32 tx_magic;
  u32 rx_magic;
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
  u8 group[BNG_PPPOE_GROUP_NAME_LEN];
  /* Handed off to an L2TP tunnel (2.2): bridge is bng_l2tp's index of
   * the bridged session, read only when bridged is set. */
  u8 bridged;
  u32 bridge;
} bng_pppoe_session_args_t;

int bng_pppoe_session_add (bng_pppoe_session_args_t *a, u32 *session_index);
/* The framed routes as stored (a vec, NULL for none); the prefix as
 * the FIB keys it, refused past the family's length. */
const fib_prefix_t *bng_pppoe_session_framed_routes (u32 session_index);
int bng_pppoe_framed_normalize (fib_prefix_t *pfx);
int bng_pppoe_session_del (u16 session_id, const u8 *client_mac);
int bng_pppoe_session_lookup (u16 session_id, const u8 *client_mac,
			      u32 *session_index);
int bng_pppoe_group_set_backup (const u8 *name, u8 backup);
/* Announce an active group's sessions again (2.1); nothing for a
 * group marked backup. */
int bng_pppoe_group_announce (const u8 *name);
/* The index of a group name, interned on first mention; NO_GROUP for an
 * empty name. */
u16 bng_pppoe_group_index (const u8 *name);
/* The name of a group index, "" for NO_GROUP. */
const u8 *bng_pppoe_group_name (u16 group);
/* The card's rule for a session's frames (bng_pppoe_steer.c): asked for
 * once the session's line is written, given back before it goes. */
void bng_pppoe_steer_add (const bng_pppoe_session_t *sess);
void bng_pppoe_steer_del (const bng_pppoe_session_t *sess);
extern vlib_node_registration_t bng_pppoe_steer_process_node;
/* The software spread at receive for a port whose card steers nothing
 * (bng_pppoe_spread.c). Off the barrier: it takes it. */
void bng_pppoe_spread_enable (u32 hw_if_index);
extern vlib_node_registration_t bng_pppoe_spread_handoff_node;
format_function_t format_bng_pppoe_steer;

void bng_pppoe_send_keepalive_event (u32 session_index);
void bng_pppoe_echo_tick (vlib_main_t *vm, u32 *expired);

/*
 * The bihash key rfc2516 section 4 defines a session by: the client
 * MAC in the low 48 bits, the session id (network order, as it sits
 * in the frame) in the high 16.
 */
static_always_inline u64
bng_pppoe_make_key (const u8 *mac, u16 session_id_net)
{
  u64 k = 0;
  clib_memcpy_fast (&k, mac, 6);
  return k | ((u64) session_id_net << 48);
}

/* A session table entry's value: the session's index in the low half,
 * which every lookup reads, and its owner in the high half, which
 * bng-pppoe-spread reads so that it touches no session line. Written
 * at the add and again when the owner moves. */
static_always_inline u64
bng_pppoe_entry (u32 session_index, u16 owner)
{
  return session_index | ((u64) owner << 32);
}

static_always_inline u16
bng_pppoe_entry_owner (u64 value)
{
  return value >> 32;
}

static_always_inline int
bng_pppoe_group_is_backup (u16 group)
{
  return group != BNG_PPPOE_NO_GROUP &&
	 clib_bitmap_get (bng_pppoe_main.backup_by_group, group);
}

/* API strings are length-prefixed and not NUL terminated. */
static inline void
bng_pppoe_name_terminate (u8 *dst, const u8 *src, u32 max_len)
{
  u32 len = clib_min (max_len - 1, strnlen ((const char *) src, max_len));
  clib_memcpy (dst, src, len);
  dst[len] = 0;
}

#endif /* __BNG_PPPOE_H__ */
