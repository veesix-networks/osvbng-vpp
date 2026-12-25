/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * bng_l2tp: the L2TPv2 data plane (rfc2661) for both roles, over an
 * IPv4 or an IPv6 underlay (osvbng ADR 0079, ADR 0080).
 *
 * A tunnel is one pool entry and a session another; neither has an
 * interface. Everything addressed to UDP 1701 arrives at one input
 * node per underlay family and is found by one bihash: a data message
 * by its session, a control message by its tunnel. What the lookup
 * does not find is dropped there, so the port registration enables
 * nothing by itself.
 *
 *   LNS session      PPP terminated here. Decapsulated IPv4 and IPv6
 *                    go to ip4-input and ip6-input in the session's
 *                    table; its routes resolve through a DPO of this
 *                    plugin to bng-l2tp-encap4 and bng-l2tp-encap6.
 *                    Its LCP echo may be offloaded; any other PPP is
 *                    punted to the control plane.
 *   bridged session  the tunnel half of a LAC's session, whose access
 *                    half another plugin holds (bng_pppoe). PPP frames
 *                    cross between the two by next arcs resolved by
 *                    node name, each naming the other's session by the
 *                    index its add returned.
 *   control          a message with the T bit for a tunnel held here,
 *                    or with tunnel id zero for a circuit's address
 *                    from one of its peers, is punted through bng_punt
 *                    with the tunnel's or circuit's index; everything
 *                    else with the T bit is dropped and counted.
 *
 * The outer packet goes to a forwarding object stacked on the route to
 * the tunnel's peer in the tunnel's table, so no lookup is made per
 * packet and a route change or ECMP is followed.
 *
 * WORKER AFFINITY (required per-plugin statement, see
 * plugins/CLAUDE.md): an L2TPv2 tunnel is one outer 5-tuple, so a card
 * that reads addresses and ports gives one worker everything a peer
 * sends. What differs between two calls is the session id, which is
 * ours in every message we receive (rfc2661 3.1), and its top four
 * bits are the call's bucket, 1 to 15 (osvbng ADR 0131). A data
 * message is worked on its bucket's worker: a card that reads the
 * bucket delivers it there (the dpdk plugin's rules, osvbng-vpp patch
 * 0021) and nothing is handed off; from a card that cannot, the worker
 * the tunnel arrives on hands the message on at receive, ahead of
 * ethernet-input, and is given none of the port's calls itself
 * (bng_l2tp_spread.c). Until that is on, the input node hands it on
 * before any lookup. Control, and a session id with no bucket, are
 * worked where they arrive. On its bucket's worker a packet is worked
 * with lookups into state the main thread writes only under the
 * barrier, and is handed off again only when its session or tunnel
 * holds state written per packet, each with one writer:
 *
 *   a session's policers, scheduler and transmit Ns: the session's
 *     owner, chosen by bng_qos's rule at the add (every worker is a
 *     candidate: a session inside a tunnel has no access port). A
 *     bridged session's owner is its access half's, carried with each
 *     frame on the bridge arc.
 *   a tunnel's or a circuit's control bucket: its control owner, a
 *     worker picked at the add.
 *
 * The handoff is the node's own frame queue, so the packet re-enters
 * the same node on the owner. A session with no policer, no scheduler
 * and no sequencing takes no hop, and a tunnel with no control rate
 * limit punts on the arriving worker. The one cross-thread store is a
 * bridged session's record of whether the LNS's last data message
 * carried Ns: one octet written when it changes by the worker the
 * tunnel arrives on, read by the worker that sends upstream. The
 * offloaded echo's liveness flag is the other, on a line of its own.
 * Counters are per thread.
 *
 * bng_qos is a library this plugin resolves at init (bng_qos.h);
 * absent, a session add naming a policer or a scheduler is refused and
 * the capability says so. bng_punt and bng_pppoe are reached by node
 * name alone; absent, control and unoffloaded PPP are dropped and
 * counted, and a bridged session is refused.
 */

#ifndef __BNG_L2TP_H__
#define __BNG_L2TP_H__

#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vnet/udp/udp_packet.h>
#include <vnet/dpo/dpo.h>
#include <vnet/dpo/load_balance.h>
#include <vnet/fib/fib_node.h>
#include <vnet/fib/fib_source.h>
#include <vnet/ip/ip_frag.h>
#include <vppinfra/bihash_32_8.h>
#include <vppinfra/bihash_24_8.h>
#include <vppinfra/bitmap.h>
#include <vppinfra/tw_timer_1t_3w_1024sl_ov.h>
#include <vlib/log.h>
#include <bng_qos/bng_qos.h>
#include <bng_punt/bng_ppp.h>

#define BNG_L2TP_API_MAJOR 1
#define BNG_L2TP_API_MINOR 1

/* rfc2661 8.1: the registered port. Ours is always this one, as
 * initiator and as responder, so no other source port is ever chosen
 * (rfc3193 4.2.4 lets a responder move; we do not). */
#define BNG_L2TP_UDP_PORT 1701

/*
 * rfc2661 3.1, the first two octets of every message, here in host
 * order: T, L, S, O and P among reserved bits, and Ver in the low
 * nibble. Ver is 2; 1 is L2F's and anything else is discarded.
 */
#define BNG_L2TP_F_T	   0x8000
/* A session id's bucket (osvbng ADR 0131): its top four bits, 1 to 15,
 * and 0 for an id given no bucket. A tunnel id's top four bits are 0,
 * which is how a card's rule tells the two layouts of rfc2661 3.1
 * apart without reading the L bit. */
#define BNG_L2TP_BUCKET_SHIFT 12
#define BNG_L2TP_N_BUCKETS    16
#define BNG_L2TP_F_L	   0x4000
#define BNG_L2TP_F_S	   0x0800
#define BNG_L2TP_F_O	   0x0200
#define BNG_L2TP_F_P	   0x0100
#define BNG_L2TP_VER_MASK  0x000f
#define BNG_L2TP_VER	   2

/* The data header as we send it: the flags, the two ids, and Ns and Nr
 * when the session sequences. Never the Length or an offset (3.1 makes
 * both optional on data; no peer read needs either). */
typedef struct
{
  u16 flags;
  u16 tunnel_id;
  u16 session_id;
} __clib_packed bng_l2tp_data_header_t;

typedef struct
{
  u16 ns;
  u16 nr;
} __clib_packed bng_l2tp_seq_t;

/* The largest we prepend to a PPP frame: IPv6 40, UDP 8, the data
 * header 6, Ns and Nr 4, the address and control octets 2. */
#define BNG_L2TP_ENCAP_MAX 60

/* Hop limit and TTL of every outer packet (osvbng ADR 0079 point 8). */
#define BNG_L2TP_TTL 64

#define BNG_L2TP_GROUP_NAME_LEN 64
#define BNG_L2TP_NO_GROUP 0xffff

/* Bounds on the main thread's work per call, not data path limits. */
#define BNG_L2TP_MAX_FRAMED_ROUTES 16
#define BNG_L2TP_MAX_PEERS	   64

/* The plugin's process's events: a group left backup, the data its
 * index; and an interface's MTU changed, so every tunnel's path is
 * read again. */
#define BNG_L2TP_ECHO_EVENT_ACTIVATE 1
#define BNG_L2TP_ECHO_EVENT_PATHS    2
#define BNG_L2TP_ECHO_EVENT_SPREAD   3 /* calls arrive off their worker */

/* A tunnel's flags. */
#define BNG_L2TP_T_IP6	       (1 << 0) /* the underlay family */
#define BNG_L2TP_T_DATA_CKSUM  (1 << 1) /* rfc2661 8.1, IPv4 data only */
#define BNG_L2TP_T_DF	       (1 << 2) /* outer IPv4 DF */
#define BNG_L2TP_T_UNREACHABLE (1 << 3) /* the peer has no route */
#define BNG_L2TP_T_CKSUM_OFFLOAD (1 << 4) /* the output port computes UDP's */
#define BNG_L2TP_T_BUCKET      (1 << 5) /* a control rate limit is set */

/*
 * One tunnel. The first line is all a data packet reads of it in
 * either direction: the two endpoints (the input's source check, the
 * transmit nodes' outer addresses), the ports and ids, where the outer
 * packet goes next and the path's MTU. Nothing on it is written per
 * packet. The second is the control owner's bucket, written per
 * control message by that one thread. The rest is the main thread's,
 * read by the control path.
 */
typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  ip46_address_t peer;
  ip46_address_t local;
  /* Stacked on the route to the peer: the index and the next node, one
   * 8 octet store, so a restack is atomic to a worker mid-frame. */
  dpo_id_t next_dpo;
  u32 fib_index;
  u16 peer_port;	   /* network order; 0 until learned (rfc2661 8.1) */
  u16 tx_port;		   /* network order: the peer's port, 1701 until learned */
  u16 peer_tunnel_id;	   /* network order; 0 until learned */
  u16 local_tunnel_id;	   /* host order */
  u16 mtu;		   /* the largest outer packet the path takes */
  /* The outer IPv4 header's checksum over everything that is the same
   * for every packet of the tunnel, unfolded no further than 16 bits:
   * a packet adds its ToS, length and identification (rfc1071). */
  u16 ip4_sum;
  u16 control_owner;
  u8 flags;		   /* BNG_L2TP_T_* */

  CLIB_CACHE_LINE_ALIGN_MARK (cacheline1);
  /* Packets per second and packets, as the control plane gave them
   * (osvbng ADR 0080 point 3); tokens and last_update are the owner's. */
  f64 rate;
  f64 burst;
  f64 tokens;
  f64 last_update;

  CLIB_CACHE_LINE_ALIGN_MARK (cacheline2);
  /* The route's load balance, where a scheduler's release re-enters
   * the routed path (bng_qos.h, BNG_QOS_RELEASE_IP4). */
  u32 lbi;
  /* The first word of the outer IPv6 header of a control message:
   * version, the control DSCP and the tunnel's flow label (osvbng ADR
   * 0079 point 10), network order. */
  u32 control_vtf;
  fib_node_t node;
  fib_node_index_t fib_entry_index;
  u32 sibling;
  u32 n_sessions;
  u32 control_rate;
  u32 control_burst;
  u8 has_control_dscp;
  u8 control_dscp;
  u8 control_tos;	   /* the control DSCP, in the ToS octet's place */
} bng_l2tp_tunnel_t;

STATIC_ASSERT (STRUCT_OFFSET_OF (bng_l2tp_tunnel_t, cacheline1) ==
		 CLIB_CACHE_LINE_BYTES &&
		 STRUCT_OFFSET_OF (bng_l2tp_tunnel_t, cacheline2) ==
		   2 * CLIB_CACHE_LINE_BYTES,
	       "the tunnel's data line and its bucket are one line each");

/* A session's flags. */
#define BNG_L2TP_S_BRIDGE (1 << 0) /* bridged: the tunnel half of a LAC's */
#define BNG_L2TP_S_ECHO	  (1 << 1) /* the echo offload runs (LNS) */
#define BNG_L2TP_S_SCHED  (1 << 2) /* scheduler holds a bng_qos index */
#define BNG_L2TP_S_SEQ	  (1 << 3) /* the control plane's: send Ns (LNS) */

/*
 * One session as the data path reads it, laid out as bng_pppoe's is.
 * The first line is all an IPv4 packet touches in either direction;
 * the second holds the IPv6 identity and the scheduler; the third is
 * the owner's alone, the Ns it writes per packet sent.
 *
 * A bridged session uses the first line's tunnel, ids, flags, DSCP and
 * flow label and nothing else of it: it has no address, no table and
 * no QoS of its own (its access half carries them).
 */
typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  u32 tunnel_index;
  u16 peer_session_id;	   /* network order */
  u16 local_session_id;	   /* host order */
  u8 flags;		   /* BNG_L2TP_S_* */
  /*
   * A bridged session: whether the LNS's last data message carried Ns
   * (rfc2661 5.4: the LAC MUST begin, and MUST stop, by what it
   * receives). Written by the input when it changes and by nothing
   * else; read by the upstream bridge node.
   */
  u8 peer_sequences;
  u8 tos;		   /* the session DSCP, in the ToS octet's place */
  u8 has_dscp;		   /* a DSCP was given; the dump's, never the path's */
  u16 ppp_mtu;		   /* the peer's MRU, the IP packet bound downstream */
  u16 owner;		   /* the thread that polices, shapes and sequences */
  u16 mss4;		   /* the TCP MSS clamps (bng_tcp_mss.h), 0 for none */
  u16 mss6;
  u32 client_ip4;	   /* network order; 0 for a session with no IPv4 */
  u32 decap_fib_index;	   /* upstream IPv4 lookups happen here */
  u32 policer[2];	   /* bng_qos indices, BNG_QOS_UP and _DOWN */
  /* The first word of the outer IPv6 header of a data message:
   * version, the session DSCP and the session's flow label (osvbng ADR
   * 0079 point 10), network order. */
  u32 data_vtf;
  u32 bridge;		   /* with S_BRIDGE: the access half's index */

  CLIB_CACHE_LINE_ALIGN_MARK (cacheline1);
  ip6_address_t client_ip6;	   /* the IA_NA /128; :: for none */
  ip6_address_t delegated_prefix; /* the IA_PD prefix; length 0 for none */
  u64 slaac_prefix;	   /* the /64's high 64 bits, network order; 0 none */
  u32 decap_fib_index6;
  u32 scheduler;	   /* the bng_qos scheduler downstream, with S_SCHED */
  u8 delegated_len;
  u8 _pad1[1];
  u16 group;		   /* the echo gate's key; BNG_L2TP_NO_GROUP for none */

  CLIB_CACHE_LINE_ALIGN_MARK (cacheline2);
  /*
   * The next Ns (rfc2661 3.1: from zero, plus one modulo 2**16 per
   * message sent; 5.4: each session has its own). The owner writes it
   * while the session sequences and leaves it alone while it does not,
   * so sequencing that resumes "picks up where it left off" (5.4).
   */
  u16 ns;
} bng_l2tp_session_t;

STATIC_ASSERT_SIZEOF (bng_l2tp_session_t, 3 * CLIB_CACHE_LINE_BYTES);

/*
 * The echo offload state of one LNS session, bng_pppoe's shape: a line
 * of its own so the flag the workers set never shares one with the
 * data path. Every field but peer_seen is the main thread's timer's.
 */
typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  u32 peer_seen;	   /* workers store 1 on a valid echo, the timer swaps 0 */
  u32 interval;		   /* seconds */
  u32 max_missed;
  u32 tx_magic;
  u32 rx_magic;		   /* zero verifies nothing (TR-459 6.9.8) */
  u32 missed;
  u32 timer_handle;
  u8 timed_out;
  u8 outstanding;
  u8 identifier;
  u64 requests_sent;
  u64 timeouts_reported;
} bng_l2tp_echo_t;

/* A prefix a circuit accepts a first message from. */
typedef struct
{
  ip46_address_t address; /* host bits clear */
  u8 len;
} bng_l2tp_peer_t;

/*
 * One circuit: a local address in a table at which messages with
 * tunnel id zero are accepted from a list of peers (osvbng ADR 0080
 * point 1; rfc2661 5.3: the id is zero until the peer has been given
 * ours, which is an LNS's first SCCRQ and a StopCCN from a peer that
 * gives up before our reply). The first line is the input's, the
 * second the control owner's bucket, as a tunnel's.
 */
typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  bng_l2tp_peer_t *peers; /* vec, scanned in order: a handful of LACs */
  ip46_address_t local;
  u32 fib_index;
  u16 control_owner;
  u8 is_ip6;
  u8 has_bucket;

  CLIB_CACHE_LINE_ALIGN_MARK (cacheline1);
  f64 rate;
  f64 burst;
  f64 tokens;
  f64 last_update;
  u32 setup_rate;
  u32 setup_burst;
} bng_l2tp_circuit_t;

/* Per tunnel counters, one simple counter main each, per thread. */
#define foreach_bng_l2tp_tunnel_counter                                       \
  _ (CONTROL_RX, "control-rx", "control messages redirected")                 \
  _ (CONTROL_TX, "control-tx", "control messages sent")                       \
  _ (CONTROL_LIMITED, "control-limited",                                      \
     "control messages dropped by the tunnel's rate limit")                   \
  _ (PEER_MISMATCH, "peer-mismatch",                                          \
     "dropped, not from the tunnel's peer address and port")                  \
  _ (UNREACHABLE, "unreachable", "not sent, the peer has no route")           \
  _ (FRAGMENTED, "fragmented", "sent as fragments, over the path MTU")        \
  _ (DF_DROP, "df-drop", "not sent, over the path MTU with DF set")

typedef enum
{
#define _(f, n, d) BNG_L2TP_TUNNEL_COUNTER_##f,
  foreach_bng_l2tp_tunnel_counter
#undef _
    BNG_L2TP_TUNNEL_N_COUNTERS,
} bng_l2tp_tunnel_counter_t;

#define foreach_bng_l2tp_circuit_counter                                      \
  _ (SETUP_RX, "setup-rx", "tunnel id zero messages redirected")              \
  _ (SETUP_LIMITED, "setup-limited",                                          \
     "tunnel id zero messages dropped by the circuit's rate limit")           \
  _ (PEER_REFUSED, "peer-refused",                                            \
     "tunnel id zero messages dropped, source outside the peers")

typedef enum
{
#define _(f, n, d) BNG_L2TP_CIRCUIT_COUNTER_##f,
  foreach_bng_l2tp_circuit_counter
#undef _
    BNG_L2TP_CIRCUIT_N_COUNTERS,
} bng_l2tp_circuit_counter_t;

typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  /* The outer IPv4 identification (rfc791): one counter per thread, so
   * a fragmented packet's fragments share a value no other packet of
   * this thread has. */
  u16 ip4_id;
  /* Data messages that reached this thread though it is not their
   * call's by any card's rule, a receiving port (bng_l2tp_spread.c); and what the
   * main thread read last. Sized as interfaces are added. */
  u32 *off_worker;
  u32 *off_worker_was;
  /* The same for those a card delivered, counted where a port's spread
   * is on, and so could be off. */
  u32 *delivered;
  u32 *delivered_was;
  /* Where the session id was in the last such frame over IPv4 that was
   * off its worker, from the frame's start. */
  u16 *sid_offset;
} bng_l2tp_per_thread_t;

/* A local address tunnels end at, and how many tunnels and circuits. */
typedef struct
{
  ip46_address_t address;
  u32 n_users;
} bng_l2tp_local_t;

/* What the spread at receive keeps of an interface, by sw_if_index
 * (bng_l2tp_spread.c). Written under the barrier. */
typedef struct
{
  u32 port;		  /* the interface it is a sub-interface of, or itself */
  u8 spread;		  /* its calls are spread at receive */
  u8 on_arc; /* the node is on this device's arc: a port, or a member */
  u32 said;  /* the statistics entry that says so, 0 for none yet */
  clib_bitmap_t *arrives_on; /* threads its tunnels arrive on */
  clib_bitmap_t *spared;     /* those of them given none of its calls */
  u8 *idle; /* by thread: seconds since a tunnel arrived there */
  u16 sid_offset; /* what its card was last told */
  u8 delivered_secs; /* seconds the card alone has delivered */
  /* The worker of a call by its session id's top octet, the bucket and
   * four of the random bits below it: fifteen buckets do not divide
   * over seven workers and 240 slots nearly do. 0 with no bucket. */
  u16 slot_thread[256];
} bng_l2tp_port_t;

typedef struct
{
  u32 client_index;
  u32 client_pid;
} bng_l2tp_event_client_t;

typedef struct
{
  bng_l2tp_tunnel_t *tunnels;	 /* pools, main thread under the barrier */
  bng_l2tp_session_t *sessions;
  bng_l2tp_circuit_t *circuits;
  bng_l2tp_echo_t *echoes;	 /* vec parallel to sessions */
  /* Tunnels and sessions (bng_l2tp_make_key), circuits by their local
   * address. Written by binapi handlers alone, read by every worker. */
  clib_bihash_32_8_t table;
  clib_bihash_24_8_t circuit_table;

  /* Framed routes and groups, as bng_pppoe keeps them: main thread
   * only, but for the backup bitmap the echo path reads. */
  fib_prefix_t **framed_by_session;
  uword *framed_owner;
  uword *group_by_name;
  u8 **group_names;
  clib_bitmap_t *backup_by_group;
  u32 *sessions_by_group;

  vlib_combined_counter_main_t rx_counters;
  vlib_combined_counter_main_t tx_counters;
  vlib_combined_counter_main_t rx6_counters;
  vlib_combined_counter_main_t tx6_counters;
  vlib_simple_counter_main_t tunnel_counters[BNG_L2TP_TUNNEL_N_COUNTERS];
  vlib_simple_counter_main_t circuit_counters[BNG_L2TP_CIRCUIT_N_COUNTERS];

  bng_l2tp_per_thread_t *per_thread;

  dpo_type_t dpo_type;
  fib_source_t fib_src;
  fib_node_type_t fib_node_type;

  /* Arcs out of the input nodes, resolved by name at main loop entry;
   * ~0 when the plugin that owns the node is absent. */
  u32 punt_next_arc;
  u32 pppoe_bridge_next_arc;
  /* To bng_srg's bng-srg-l2tp-rs: a terminated session's Router
   * Solicitation (osvbng ADR 0087 point 24). */
  u32 rs_next_arc;
  u32 cp_encap_node_index;

  bng_qos_main_t *qos;
  /* The thread a call's data is worked on, by the top octet of its
   * session id: the bucket and four of the random bits below it, so any
   * worker count has an even share and more than fifteen have one. 1 +
   * octet % workers, the rule of whatever delivers by octet (a
   * ConnectX's tables, af_packet's program). 0 for bucket 0 and with no
   * workers. Written once at main loop entry, read per packet. */
  u16 slot_thread[256];
  /* The same by the bucket alone, 1 + (bucket - 1) % workers, which is
   * where a card that can match no more than four bits (an X710)
   * delivers a call. */
  u16 bucket_thread[BNG_L2TP_N_BUCKETS];
  /* The entries of the dpdk and af_packet plugins for a local address
   * tunnels end at, so a card's rules and the kernel's choice of queue
   * name it (osvbng-vpp patches 0021 and 0022); 0 for a plugin that is
   * not loaded, and then it is told nothing. */
  void (*card_address[2]) (const ip46_address_t *address, u8 is_ip6,
			   u8 is_add);
  /* The dpdk plugin's entries for a card that takes a rule a call and
   * has to be told where in the frame the session id is; 0 as above. */
  void (*card_call) (const ip46_address_t *address, u8 is_ip6,
		     u16 session_id, u8 is_add);
  void (*card_offset) (u32 sw_if_index, u32 offset);
  /* The same addresses, for the spread at receive, and what it keeps of
   * each interface (bng_l2tp_spread.c). */
  bng_l2tp_local_t *locals;
  bng_l2tp_port_t *ports;
  u32 fq_spread;
  u32 fq_input4;
  u32 fq_input6;
  u32 fq_encap4;
  u32 fq_encap6;
  u32 fq_bridge;
  u32 fq_cp;

  tw_timer_wheel_1t_3w_1024sl_ov_t tw;
  bng_l2tp_event_client_t *event_clients;
  u64 events_sent;
  u64 events_unconsumed;

  u32 max_tunnels;
  u32 max_sessions;
  u16 msg_id_base;
  vlib_log_class_t log_class;
  vlib_main_t *vlib_main;
  vnet_main_t *vnet_main;
} bng_l2tp_main_t;

extern bng_l2tp_main_t bng_l2tp_main;
extern vlib_node_registration_t bng_l2tp_input4_node;
extern vlib_node_registration_t bng_l2tp_input6_node;
extern vlib_node_registration_t bng_l2tp_encap4_node;
extern vlib_node_registration_t bng_l2tp_encap6_node;
extern vlib_node_registration_t bng_l2tp_bridge_encap_node;
extern vlib_node_registration_t bng_l2tp_cp_encap_node;
extern vlib_node_registration_t bng_l2tp_echo_process_node;

/*
 * The next nodes of every node that sends into a tunnel. The four are
 * siblings (bng-l2tp-encap4 is the head), so the arc a tunnel's
 * forwarding object adds for one exists at the same index for all,
 * and the index in next_dpo is valid in each of them.
 */
typedef enum
{
  BNG_L2TP_TX_NEXT_DROP,
  BNG_L2TP_TX_NEXT_IP4_FRAG,
  BNG_L2TP_TX_NEXT_IP6_FRAG,
  BNG_L2TP_TX_NEXT_IP4_ICMP_ERROR,
  BNG_L2TP_TX_NEXT_IP6_ICMP_ERROR,
  BNG_L2TP_TX_N_NEXT,
} bng_l2tp_tx_next_t;

typedef struct
{
  u32 vrf_id;
  ip46_address_t local;
  ip46_address_t peer;
  u8 is_ip6;
  u16 local_tunnel_id;
  u16 peer_tunnel_id;
  u16 peer_port;
  u8 df;
  u8 data_checksum;
  u8 has_control_dscp;
  u8 control_dscp;
  u32 control_rate;
  u32 control_burst;
} bng_l2tp_tunnel_args_t;

typedef struct
{
  u32 tunnel_index;
  u16 local_session_id;
  u16 peer_session_id;
  u8 has_dscp;
  u8 dscp;
  /* A bridged session: the access half's index and nothing below. */
  u8 bridged;
  u32 bridge;
  /* An LNS session, bng_pppoe's vocabulary for the same things. */
  ip4_address_t client_ip4;
  ip6_address_t slaac_prefix;
  ip6_address_t delegated_prefix;
  u8 delegated_len;
  ip6_address_t client_ip6;
  u32 vrf_id;
  u16 ppp_mtu;
  u16 mss4;
  u16 mss6;
  u8 send_sequence;
  u8 echo_enabled;
  u32 echo_interval;
  u32 echo_max_missed;
  u32 tx_magic;
  u32 rx_magic;
  fib_prefix_t *framed_routes; /* a vec the caller owns */
  bng_qos_policer_cfg_t policer[2];
  bng_qos_sched_cfg_t scheduler;
  u8 group[BNG_L2TP_GROUP_NAME_LEN];
} bng_l2tp_session_args_t;

typedef struct
{
  u32 vrf_id;
  ip46_address_t local;
  u8 is_ip6;
  bng_l2tp_peer_t *peers; /* a vec the caller owns */
  u32 setup_rate;
  u32 setup_burst;
} bng_l2tp_circuit_args_t;

int bng_l2tp_tunnel_add (const bng_l2tp_tunnel_args_t *a, u32 *tunnel_index);
int bng_l2tp_tunnel_del (u32 vrf_id, const ip46_address_t *local, u8 is_ip6,
			 u16 local_tunnel_id);
int bng_l2tp_session_add (bng_l2tp_session_args_t *a, u32 *session_index);
int bng_l2tp_session_del (u32 tunnel_index, u16 local_session_id);
int bng_l2tp_circuit_add (const bng_l2tp_circuit_args_t *a, u32 *circuit_index);
int bng_l2tp_circuit_del (u32 vrf_id, const ip46_address_t *local, u8 is_ip6);
int bng_l2tp_group_set_backup (const u8 *name, u8 backup);
u16 bng_l2tp_group_index (const u8 *name);
const u8 *bng_l2tp_group_name (u16 group);
const fib_prefix_t *bng_l2tp_session_framed_routes (u32 session_index);
int bng_l2tp_framed_normalize (fib_prefix_t *pfx);
void bng_l2tp_send_keepalive_event (u32 session_index);
void bng_l2tp_echo_tick (vlib_main_t *vm, u32 *expired);
/* Messages off their worker for a tunnel to be said to arrive there. */
#define BNG_L2TP_SPREAD_ON 1024
void bng_l2tp_spread_tick (int is_second);
void bng_l2tp_spread_enter (void);
extern vlib_node_registration_t bng_l2tp_spread_handoff_node;
extern vlib_node_registration_t bng_l2tp_spread_node;
/* Restacks the tunnels at n pool indices from first. */
void bng_l2tp_tunnels_restack (u32 first, u32 n);
u32 bng_l2tp_table_id (u32 fib_index, int is_ip6);
format_function_t format_bng_l2tp_tunnel;
format_function_t format_bng_l2tp_session;

/*
 * The lookup key: the local address, then the table, the family and
 * the two ids as they sit in the header (network order). Session id
 * zero is the tunnel's own entry, which is what a control message
 * finds; rfc2661 5.3 never assigns zero to a session. The family is in
 * the key because a table index names an IPv4 table and an IPv6 table
 * independently.
 */
static_always_inline void
bng_l2tp_make_key (clib_bihash_kv_32_8_t *kv, const ip46_address_t *local,
		   u32 fib_index, int is_ip6, u16 tunnel_id_net,
		   u16 session_id_net)
{
  kv->key[0] = local->as_u64[0];
  kv->key[1] = local->as_u64[1];
  kv->key[2] = ((u64) fib_index << 32) | ((u64) tunnel_id_net << 16) |
	       session_id_net;
  kv->key[3] = is_ip6 != 0;
}

static_always_inline void
bng_l2tp_make_circuit_key (clib_bihash_kv_24_8_t *kv,
			   const ip46_address_t *local, u32 fib_index,
			   int is_ip6)
{
  kv->key[0] = local->as_u64[0];
  kv->key[1] = local->as_u64[1];
  kv->key[2] = ((u64) fib_index << 32) | (is_ip6 != 0);
}

static_always_inline int
bng_l2tp_group_is_backup (u16 group)
{
  return group != BNG_L2TP_NO_GROUP &&
	 clib_bitmap_get (bng_l2tp_main.backup_by_group, group);
}

static_always_inline void
bng_l2tp_tunnel_count (bng_l2tp_main_t *lm, bng_l2tp_tunnel_counter_t c,
		       clib_thread_index_t thread_index, u32 tunnel_index)
{
  vlib_increment_simple_counter (&lm->tunnel_counters[c], thread_index,
				 tunnel_index, 1);
}

/*
 * A token bucket in packets, bng_punt's arithmetic on a bucket with
 * one writer (osvbng ADR 0080 point 4): the caller is the bucket's
 * control owner.
 */
static_always_inline int
bng_l2tp_bucket_allow (f64 *tokens, f64 *last_update, f64 rate, f64 burst,
		       f64 now)
{
  f64 t = *tokens + (now - *last_update) * rate;
  *last_update = now;
  if (t > burst)
    t = burst;
  if (PREDICT_TRUE (t >= 1.0))
    {
      *tokens = t - 1.0;
      return 1;
    }
  *tokens = t;
  return 0;
}

/* API strings are length-prefixed and not NUL terminated. */
static inline void
bng_l2tp_name_terminate (u8 *dst, const u8 *src, u32 max_len)
{
  u32 len = clib_min (max_len - 1, strnlen ((const char *) src, max_len));
  clib_memcpy (dst, src, len);
  dst[len] = 0;
}

#endif /* __BNG_L2TP_H__ */
