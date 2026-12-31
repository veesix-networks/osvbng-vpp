/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * bng_srg: subscriber resilience groups in the dataplane (TR-459 4.4)
 * and the access circuit's Neighbor Discovery (osvbng ADR 0041).
 *
 * A group is a virtual MAC, the circuits it spans and the gateway
 * addresses it answers for, IPv4 and IPv6. The control plane sets it
 * active or backup. Active: the virtual MAC is a secondary hardware
 * address on the circuits' ports, so frames to it are accepted, the
 * gateway ARP and NA responders answer with it, and the circuits' RAs
 * are sent. Backup: the MAC is gone, the responders drop (TR-459
 * 6.2.2) and no RA leaves (rfc4861 6.2.4, rfc9568 6.4.2). On
 * activation the control plane hands over the list of encapsulations
 * to announce and the plugin sends an rfc5227 ARP Announcement of each
 * IPv4 gateway and an unsolicited NA of each IPv6 gateway on each,
 * paced at one vlib frame per tick per group (ADR 0037), so the
 * access network learns the new port without a burst.
 *
 * A circuit may belong to several groups (TR-459 4.4.8: the sessions
 * of one logical port grouped into different SGRPs; osvbng ADR 0065).
 * The groups of one circuit differ in virtual MAC and share no gateway
 * address, so a gateway ARP or NS on a circuit resolves to one group
 * by (circuit, target address), and that group's state decides the
 * answer. Each group's link-local (the EUI-64 of its virtual MAC) is a
 * receive entry on every member circuit; the circuit's own link-local
 * stays VPP's. A frame this plugin sources carries its group's
 * identity: the responders the resolved group's, the RA sender the
 * listener's or the link's group, or every active group of the circuit
 * when nothing names one.
 *
 * The ND half is per circuit rather than per group: the ND node on the
 * ip6-local arc (RS, NS, NA, the RA guard) runs on every access
 * circuit the control plane enables it on, and the RA sender keeps
 * the circuit's RA parameters and its listeners (the sessions the
 * control plane counted), sending while a group of the circuit is
 * active or it has none.
 *
 * A group may also own addresses in a FIB table (bng_srg_local.c): a
 * receive entry for each on every member whatever the group's state,
 * so a tunnel endpoint is the same address on all of them. The routing
 * stack's advertisement, not this plugin, says which member attracts
 * it. The entries are the FIB's; no node here reads them.
 *
 * WORKER AFFINITY (required per-plugin statement, see plugins/CLAUDE.md):
 * none needed. The responders answer on whichever worker RSS delivered
 * the request; they read group and circuit state that the main thread
 * writes only under the worker barrier on one-shot configuration
 * calls, and count on their own thread's counters. A Router
 * Solicitation is handed to the main thread through a frame queue,
 * because its answer is delayed and rate limited (rfc4861 6.2.6) and
 * the RA sender's state is the main thread's alone. Announcements and
 * RAs are built and transmitted by main-thread process nodes, one
 * frame per wake, from state only the main thread touches.
 *
 * bng_l2tp is reached by node name alone: the RA of a session that
 * plugin terminates is handed to bng-l2tp-cp-encap, which frames it
 * (bng_srg_ra.c). Absent, such a link is refused and the capability
 * says so. The other way, bng_l2tp finds bng-srg-l2tp-rs by name and
 * hands it such a session's Router Solicitation (bng_srg_nd.c).
 */

#ifndef __BNG_SRG_H__
#define __BNG_SRG_H__

#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/fib/fib_source.h>
#include <vppinfra/mhash.h>
#include <vlib/log.h>

#define BNG_SRG_NAME_LEN 64
#define BNG_SRG_API_MAJOR 1
#define BNG_SRG_API_MINOR 11

/* Prefix Information options an RA may carry (rfc4861 4.6.2): a PPP
 * link advertises its SLAAC /64 (ADR 0041 amendment point 2); an IPoE
 * circuit carries none. */
#define BNG_SRG_RA_MAX_PREFIXES 4

/*
 * The announce rate (ADR 0037 point 3): one vlib frame of
 * announcements per one-second tick per group, the floor of ADR 0035
 * point 2 and the whole rate here, since an IPoE session recurs
 * nothing to take as a ceiling. A mechanism constant, not a knob. The
 * RA process sends at most the same per wake.
 */
#define BNG_SRG_ANNOUNCE_FLOOR VLIB_FRAME_SIZE
#define BNG_SRG_EVENT_ANNOUNCE 1
#define BNG_SRG_EVENT_RA 2

/* rfc4861 10's router constants, in seconds. */
#define BNG_SRG_MAX_INITIAL_RTR_ADVERT_INTERVAL 16.0
#define BNG_SRG_MAX_INITIAL_RTR_ADVERTISEMENTS 3
#define BNG_SRG_MAX_RA_DELAY_TIME 0.5
#define BNG_SRG_MIN_DELAY_BETWEEN_RAS 3.0

/* The RA parameters' bounds as the API accepts them. */
#define BNG_SRG_RA_MAX_DNS 8
#define BNG_SRG_RA_MAX_DNSSL 240
/*
 * A circuit's Router Solicitations (osvbng ADR 0089). rfc4861 6.2.6
 * states its limits per interface and assumes the interface is one
 * link; a circuit may hold thousands of subscribers, each its own link,
 * so every limit here is one subscriber's and nothing wider shares it.
 *
 * One subscriber hands over one solicitation per BNG_SRG_RS_MIN_INTERVAL:
 * with MAX_RA_DELAY_TIME of jitter on each answer, two answers to one
 * subscriber are then MIN_DELAY_BETWEEN_RAS apart or more, which is
 * 6.2.6's floor on RAs to all-nodes kept per subscriber with no record
 * of the solicitor on the main thread. A host's retries are 4 s apart
 * (6.3.7) and all pass. The worker remembers a subscriber in one slot
 * of a table of BNG_SRG_RS_INTAKE_SLOTS per thread. The count is the
 * thread's: one subscriber's solicitations reach one worker as long as
 * the NIC hashes them alike (the same source and destination, as a
 * host's retries are), and a subscriber spread over W workers is held
 * to W per interval. The limit is asked before the message is
 * validated, so a flood costs one checksum per interval and an invalid
 * solicitation spends its sender's interval as a valid one does.
 *
 * The main thread holds at most BNG_SRG_RA_MAX_PENDING answers, in a
 * ring of BNG_SRG_RA_RING_SLOTS slots of BNG_SRG_RA_TICK seconds (the
 * ring spans more than the latest due time there is, a link's floor
 * plus the delay), and the RA process visits at most
 * BNG_SRG_RA_VISITS_PER_WAKE RA states a wake. Mechanism constants,
 * measured in docs/PERF.md.
 */
#define BNG_SRG_RA_TICK 0.01
/* Two ticks more than the sum: an answer leaves in the tick after its
 * due time, so the first of two may be that much later than its delay. */
#define BNG_SRG_RS_MIN_INTERVAL                                               \
  (BNG_SRG_MIN_DELAY_BETWEEN_RAS + BNG_SRG_MAX_RA_DELAY_TIME +                \
   2 * BNG_SRG_RA_TICK)
#define BNG_SRG_RS_INTAKE_SLOTS	   8192
#define BNG_SRG_RA_RING_SLOTS	   1024
#define BNG_SRG_RA_MAX_PENDING	   16384
#define BNG_SRG_RA_VISITS_PER_WAKE 4096
/* The RA process's sleep: on its event alone (no RA state), until the
 * next pass (a second at most), or one tick. */
#define BNG_SRG_RA_WAIT_EVENT 0
#define BNG_SRG_RA_WAIT_PASS  1
#define BNG_SRG_RA_WAIT_TICK  2
/* The RS intake of an L2TP link per second per thread (osvbng ADR 0087
 * point 25): the link is one subscriber, so the limit is that one
 * subscriber's and nothing wider shares it. */
#define BNG_SRG_L2TP_RS_PER_SECOND 1
/* The Echo Requests and Neighbor Solicitations of an L2TP link the
 * link's router answers per second per thread (osvbng #1044). They are
 * answered on the main thread, as the link's Router Solicitation is
 * recorded there, so a link may spend this much of it and no more: a
 * ping a second and a host's reachability probes fit it many times
 * over, and a flood is dropped on the worker it arrives on. */
#define BNG_SRG_L2TP_LINK_PER_SECOND 10
/* The session indices an L2TP link's RA may name: the per-thread
 * intake arrays are indexed by it, and the index is another plugin's
 * that nothing here can check, so one past this is refused rather than
 * sized for. Sixteen times bng_l2tp's default session limit. */
#define BNG_SRG_L2TP_MAX_SESSIONS (1 << 20)

/* One announcement: the gateway to announce and the exact access
 * encapsulation to send it on, from the control plane. */
typedef struct
{
  u32 sw_if_index;
  u16 outer_vlan;
  u16 inner_vlan;
  u16 outer_tpid;
  u8 is_ip6;
  ip4_address_t ip4;
  ip6_address_t ip6;
} bng_srg_announce_entry_arg_t;

/*
 * Key for the virtual MAC refcount: several groups, or several circuits
 * of one group, may share a hardware port; the MAC is added once and
 * removed when the last active user goes.
 */
typedef struct
{
  u32 hw_if_index;
  u8 mac[6];
  u8 _pad[2];
} bng_srg_hw_mac_key_t;
STATIC_ASSERT_SIZEOF (bng_srg_hw_mac_key_t, 12);

/*
 * The key of a PPP link's RA state: the advertising interface is the
 * session, not the circuit (ADR 0041 amendment point 1), so one circuit
 * holds many link RA states, found by (circuit, client MAC, session
 * id). The inner tag is part of it: on a circuit that matches any inner
 * tag each C-VLAN is another line, and one MAC on two of them is two
 * subscribers (osvbng ADR 0129). Packed to 16 bytes for the main-thread
 * hash beside ra_by_sw_if_index.
 */
typedef struct
{
  u32 sw_if_index;
  u8 client_mac[6];
  u16 session_id;
  u16 inner_vlan;
  u8 _pad[2];
} bng_srg_ra_link_key_t;
STATIC_ASSERT_SIZEOF (bng_srg_ra_link_key_t, 16);

/*
 * A circuit's RA listener, a session the control plane counted (ADR
 * 0041 point 2): the circuit, the subscriber's MAC and link-local. The
 * listeners are a set of these, so a repeated add is one listener and
 * a delete of one never added removes nothing (osvbng ADR 0047).
 */
typedef struct
{
  u32 sw_if_index;
  u8 client_mac[6];
  u8 _pad[2];
  ip6_address_t client_ll;
} bng_srg_ra_listener_key_t;
STATIC_ASSERT_SIZEOF (bng_srg_ra_listener_key_t, 28);

/* One advertised Prefix Information option (rfc4861 4.6.2). */
typedef struct
{
  ip6_address_t prefix;
  u32 valid_lifetime;
  u32 preferred_lifetime;
  u8 prefix_len;
  u8 flags; /* 0x80 L on-link, 0x40 A autonomous, as the 4.6.2 byte */
} bng_srg_ra_prefix_t;

/* An address a group owns in a FIB table (1.6): a receive entry there
 * whatever the group's state. Main thread only. */
typedef struct
{
  ip46_address_t address;
  u32 table_id;
  u32 fib_index;
  u8 is_ip6;
} bng_srg_local_address_t;

/*
 * One group. Pool allocated on the main thread. The responders read
 * is_active, gateways4, gateways6 and ll6 on workers; all change only
 * under the barrier (hot fields first, same cache line).
 */
typedef struct
{
  u8 is_active;
  u8 _pad[3];
  u32 n_gateways4;
  ip4_address_t *gateways4;
  u32 n_gateways6;
  ip6_address_t *gateways6;
  /* The gateway link-local: the EUI-64 of the virtual MAC (rfc4862
   * 5.3, rfc2464 4), identical on every member by construction (ADR
   * 0041 point 4); set as each member circuit's link-local. */
  ip6_address_t ll6;
  mac_address_t virtual_mac;
  u8 name[BNG_SRG_NAME_LEN];
  u32 *sw_if_indices;
  /* The announce waiting its turn (ADR 0037 point 4): main thread
   * only, replaced by a new announce, freed at backup and delete. */
  bng_srg_announce_entry_arg_t *pending;
  u32 pending_cursor;
  /* The addresses the group owns (bng_srg_local.c): main thread only. */
  bng_srg_local_address_t *local_addresses;
} bng_srg_t;

/*
 * One pending answer to a Router Solicitation, an entry of the main
 * thread's ring (bng_srg_ra.c). A circuit's is everything the RA needs
 * that the solicitation's frame gave; the circuit's RA state is looked
 * up when the answer is sent, so one that left meanwhile costs a
 * counted drop. A link's (sw_if_index ~0) names the link's RA state,
 * whose own mcast_due says whether the answer is still owed.
 */
typedef struct
{
  u32 sw_if_index;
  u32 ra_index; /* a link's RA state; unused for a circuit */
  /* The group that answers a circuit's solicitor: its listener's, or
   * ~0 for every active group of the circuit (an RS before the
   * session). */
  u32 srg_index;
  u16 outer_vlan; /* the RS's tags: the reply's, since an inner-any
		     circuit has no rewrite to answer with */
  u16 inner_vlan;
  u16 outer_tpid;
  u8 mac[6];
  /* The solicitor's address, or all-nodes when it gave none: sent to
   * its MAC either way (rfc6085). */
  ip6_address_t addr;
} bng_srg_ra_answer_t;

/*
 * What a worker remembers of one subscriber's solicitations: the
 * subscriber (bng_srg_nd.c, rs_subscriber) and when it last handed one
 * over. A slot of a per-thread table indexed by the key's hash; another
 * subscriber on the slot replaces the entry, so no two share a budget.
 */
typedef struct
{
  u64 key[2];
  f64 last;
} bng_srg_rs_intake_t;

/*
 * A circuit's RA parameters and the sender's state, a pool entry
 * indexed from ra_by_sw_if_index. Main thread only, except the fields
 * the ND node reads to know whether the circuit advertises (the index
 * itself, read through ra_by_sw_if_index under the barrier's rules).
 */
typedef struct
{
  u32 sw_if_index;
  /*
   * The link identity (ADR 0041 amendment point 1): a PPP session when
   * pppoe_session_id is non-zero, else the circuit itself (session id 0,
   * the IPoE case, unchanged). A link frames its RA in the session to
   * client_mac with these tags; a circuit uses its own rewrite.
   */
  u16 pppoe_session_id;
  u8 client_mac[6];
  u16 outer_vlan;
  u16 inner_vlan;
  u16 outer_tpid;
  /*
   * An L2TP link (1.7, osvbng ADR 0087 point 6): a session bng_l2tp
   * terminates, named by that plugin's index. It has no circuit
   * (sw_if_index is ~0), no peer MAC and no tags, and its group is
   * found by name alone, so it always has one: a tunnel has no port to
   * speak from.
   */
  u8 is_l2tp;
  u32 l2tp_session_index;
  /*
   * An Ethernet link (1.9, rfc8273): one IPoE subscriber of a circuit
   * with a prefix of its own, or one line of a circuit that matches any
   * inner tag, whose multicast RA has no one tag to leave with (osvbng
   * ADR 0129 point 4), named by the circuit, its MAC and its inner tag
   * with pppoe_session_id zero. Its RA is the circuit's frame, not a PPP
   * one: Ethernet to the subscriber's MAC with the link's tags, the
   * Source Link-Layer Address option present, to the all-nodes address
   * (rfc8273 section 4, rfc6085), so no other host of the circuit is
   * taught the prefix.
   */
  u8 is_ether;
  /* A link's group (osvbng ADR 0065 point 4): the identity its RAs are
   * sourced from and the state that gates them; ~0 on a link of an
   * ungrouped circuit, which speaks from the port, and on an L2TP link
   * whose group was deleted, which sends nothing. A circuit RA has no
   * one group: every active group of the circuit sends it. */
  u32 srg_index;
  /* The configuration (rfc4861 6.2.1's variables as ADR 0041 point 3
   * narrows them; design/dhcpv6-ipoe.md "The RA sender"). */
  u16 max_interval;
  u16 min_interval;
  u16 router_lifetime;
  u8 hop_limit;
  u8 managed;
  u8 other;
  u8 n_dns;
  u8 dnssl_len;
  u32 mtu; /* 0: the interface's IPv6 MTU at build time */
  ip6_address_t dns[BNG_SRG_RA_MAX_DNS];
  u8 dnssl[BNG_SRG_RA_MAX_DNSSL];
  /* The Prefix Information options (rfc4861 4.6.2): a link's SLAAC /64
   * (ADR 0041 amendment point 2); empty on an IPoE circuit. */
  u8 n_prefixes;
  bng_srg_ra_prefix_t prefixes[BNG_SRG_RA_MAX_PREFIXES];

  /* The sender's state. listeners is the size of the circuit's set in
   * ra_listener_by_key, never a count of calls. */
  u32 listeners;
  u32 seed;
  u8 initial_left;
  f64 next_unsolicited; /* 0 while not advertising */
  f64 last_multicast;
  /* A link's multicast reply to an RS, 0 for none; the ring holds an
   * entry for it. A circuit's answers are the ring's alone. */
  f64 mcast_due;

  /* Counters. */
  u64 ra_multicast;
  u64 ra_unicast;
  u64 rs_unicast_answered;
  u64 rs_dropped_backup;
  u64 finals;

  /*
   * The neighbour probe of an Ethernet link (1.10, osvbng ADR 0105):
   * every probe_interval seconds a Neighbor Solicitation for
   * probe_target, the subscriber's link-local, unicast to its MAC
   * (rfc4861 7.2.2, the form of 7.3.3's probe). An interval that ends
   * with no Neighbor Advertisement and no Router Solicitation from the
   * subscriber is a miss; at probe_max_missed in a row the link is
   * reported unreachable, and again every interval until it answers or
   * is deleted. The plugin deletes nothing: what the report ends is
   * the control plane's to say. Zero interval: no probe. Main thread.
   */
  u16 probe_interval;
  u8 probe_max_missed;
  u8 probe_missed;
  u8 probe_seen;	/* something arrived from it since the last probe */
  u8 probe_outstanding; /* a probe has gone and its interval not ended */
  ip6_address_t probe_target;
  f64 probe_next;
  u64 probes_sent;
  u64 probes_missed;
} bng_srg_ra_t;

/* An API client registered for unreachable events (1.10). */
typedef struct bng_srg_event_client
{
  u32 client_index;
  u32 client_pid;
} bng_srg_event_client_t;

/*
 * Per-thread state: the responders' counters per group, the RS intake
 * per subscriber of a circuit and per L2TP link. The counters and the
 * L2TP arrays are sized under the barrier when a group is added or an
 * L2TP link's RA names an index past their end; the circuits' intake
 * table is sized once at main loop entry. One writer per line.
 */
typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  u64 *arp_replied;
  u64 *arp_dropped_backup;
  u64 *na_replied;
  u64 *na_dropped_backup;
  /* The RS intake limit per subscriber of a circuit (osvbng ADR 0089):
   * BNG_SRG_RS_INTAKE_SLOTS entries. */
  bng_srg_rs_intake_t *rs_intake;
  /* The RS intake limit per L2TP link: the count in the current second
   * and which second it is, indexed by bng_l2tp's session index. */
  u32 *l2tp_rs_count;
  u32 *l2tp_rs_second;
  /* The same for the link's Echo Requests and Neighbor Solicitations
   * (BNG_SRG_L2TP_LINK_PER_SECOND), a budget of their own so that a
   * ping spends nothing of the solicitation's one a second. */
  u32 *l2tp_link_count;
  u32 *l2tp_link_second;
  /* The generation of l2tp_ra_present the four above were counted
   * under: another one is another session on the index. */
  u8 *l2tp_rs_gen;
} bng_srg_per_thread_t;

typedef struct
{
  bng_srg_t *srgs;
  uword *srg_by_name;
  /* sw_if_index to the pool indices of the groups the circuit is in, a
   * vec per circuit (NULL or empty when in none). Workers read it per
   * gateway ARP or NS; the main thread changes it under the barrier. A
   * circuit in several groups is TR-459 4.4.8 (osvbng ADR 0065). */
  u32 **if_to_srgs;
  mhash_t hw_mac_refcount;
  /* The virtual MACs a port's device would not take as a hardware
   * filter entry, which the port accepts in software instead
   * (vmac_ref): the same key as hw_mac_refcount, and per hw_if_index
   * how many, the port being promiscuous while it holds one. */
  mhash_t hw_mac_soft;
  u32 *hw_soft_macs;
  /* The backup gate (bng_srg_gate.c): per sw_if_index, the virtual
   * MACs no frame may leave that interface from, each six bytes in a
   * u64. Workers load an interface's vector per packet while the gate's
   * feature is on it; the main thread replaces it under the barrier. */
  u64 **gate_macs;

  /* The ND node's per-circuit enable and the RA state per circuit,
   * indexed by sw_if_index (~0 for no RA parameters); workers read
   * both, the main thread grows and writes them under the barrier. */
  u8 *nd_enabled;
  u32 *ra_by_sw_if_index;
  bng_srg_ra_t *ras;
  /* PPP link RA states in the same pool, found by (circuit, client
   * MAC, session id); main thread only (ADR 0041 amendment point 1). */
  mhash_t ra_link_by_key;
  /* L2TP link RA states in the same pool, found by bng_l2tp's session
   * index; main thread only. */
  uword *ra_l2tp_by_session;
  /* Whether an L2TP session has RA state, indexed by bng_l2tp's session
   * index: what bng-srg-l2tp-rs reads on a worker, where the hash above
   * may not be. Grown under the barrier with the per-thread intake
   * arrays; an entry is one octet the main thread stores without it (a
   * session's add and delete churn), so a worker may read the value
   * from before a change for the length of a frame, which costs one
   * solicitation dropped early or one the main thread drops instead. */
  u8 *l2tp_ra_present;
  /* The value an add stores there: zero is absent, anything else names
   * the add, so a worker tells a session from the one that held the
   * index before it. Main thread only. */
  u8 l2tp_ra_generation;
  /* A solicitation inside a session to a unicast address that is not
   * the group's link-local; main thread. */
  u64 rs_dropped_not_ours;
  /* Every circuit's RA listeners, keyed by bng_srg_ra_listener_key_t,
   * the value the listener's group index (~0 for the port's identity
   * on an ungrouped circuit); a circuit's ra->listeners is how many of
   * these name it. Main thread only. */
  mhash_t ra_listener_by_key;
  /* An RS with no RA state to answer it, main thread: a link's, or a
   * circuit's whose parameters were cleared while its answer waited. */
  u64 rs_dropped_no_link_ra;
  /*
   * The pending answers to Router Solicitations (osvbng ADR 0089 point
   * 4), main thread only: a ring of vecs, one per BNG_SRG_RA_TICK,
   * indexed by the due time's tick. ra_ring_tick is the oldest tick not
   * served whole and ra_ring_cursor how far into its vec the process
   * got when its budget ran out. ra_pending counts every entry.
   * ra_pending_circuits counts the circuits' and is what the cap is
   * held against, with one refused counted: a link has one entry at a
   * time, so the links' share is bounded by their number and never
   * takes a circuit's place.
   */
  bng_srg_ra_answer_t *ra_ring[BNG_SRG_RA_RING_SLOTS];
  u64 ra_ring_tick;
  u32 ra_ring_cursor;
  u32 ra_pending;
  u32 ra_pending_circuits;
  u64 rs_dropped_pending;
  /* A circuit's answer at its turn that sent nothing: no buffer, or no
   * identity to speak from. */
  u64 rs_answers_unsent;
  /* How the RA process sleeps, so that only work it would come to too
   * late signals it: BNG_SRG_RA_WAIT_*. */
  u8 ra_wait;

  /* Main-thread counters per group. */
  u64 *garp_sent;
  u64 *na_sent;
  u64 *mac_adds;
  u64 *mac_removes;
  u64 *announce_skipped;
  /* Entries pending when the group went backup, was deleted or was
   * announced again before its turn came. */
  u64 *announce_dropped;

  bng_srg_per_thread_t *per_thread;

  u16 msg_id_base;
  vlib_main_t *vlib_main;
  vnet_main_t *vnet_main;
  u32 intf_output_node_idx;
  /* bng-l2tp-cp-encap, resolved by name at main loop entry; ~0 when
   * bng_l2tp is not loaded. */
  u32 l2tp_cp_encap_node_idx;
  u32 announce_process_node_idx;
  u32 ra_process_node_idx;
  /* The frame queue that carries a Router Solicitation from the worker
   * that received it to the main thread's bng-srg-rs node. */
  u32 rs_fq_index;
  /* bng-srg-nd's arc to bng-punt-shm-tx, ~0 without bng_punt: where
   * the copy of a Router Solicitation goes (1.10, osvbng ADR 0105). */
  u32 rs_punt_next;
  /* Links with a neighbour probe: while zero a subscriber's Neighbor
   * Advertisement is dropped by the worker as before. Written on the
   * main thread, read by workers a packet at a time. */
  u32 n_probing;
  /* The API clients that asked for unreachable events. */
  struct bng_srg_event_client *event_clients;
  u64 unreachable_events;
  u64 unreachable_unconsumed;
  vlib_log_class_t log_class;
  /* The FIB source of every group's local address entries. */
  fib_source_t fib_source;
} bng_srg_main_t;

extern bng_srg_main_t bng_srg_main;
extern vlib_node_registration_t bng_srg_arp_node;
extern vlib_node_registration_t bng_srg_nd_node;
extern vlib_node_registration_t bng_srg_rs_node;
extern vlib_node_registration_t bng_srg_l2tp_rs_node;
extern vlib_node_registration_t bng_srg_announce_process_node;
extern vlib_node_registration_t bng_srg_ra_process_node;

int bng_srg_add_del (u8 *name, mac_address_t *mac, u32 *sw_if_indices,
		     u32 count, u8 is_add);
int bng_srg_set_state (u8 *name, u8 is_active);
int bng_srg_gateway_add_del (u8 *name, const ip46_address_t *addr, u8 is_ip6,
			     u8 is_add);
/*
 * An address the group owns in the FIB table of table_id (1.6): a
 * receive entry for the host prefix, held whatever the group's state.
 * Idempotent both ways. VNET_API_ERROR_NO_SUCH_FIB for a table VPP does
 * not hold, VNET_API_ERROR_VALUE_EXIST for an address another group
 * owns in the same table.
 */
int bng_srg_local_address_add_del (u8 *name, u32 table_id,
				   const ip46_address_t *addr, u8 is_ip6,
				   u8 is_add);
/* A deleted group's entries leave the FIB with it. */
void bng_srg_local_addresses_free (bng_srg_t *srg);
int bng_srg_lookup (u8 *name, u32 *srg_index);
/*
 * The backup gate brought in line with the groups, for the ports of
 * the circuits named: called after a group's state, MAC or membership
 * changed, with every circuit the change touched, those that left
 * included. Idempotent.
 */
void bng_srg_gate_sync (const u32 *sw_if_indices, u32 count);
/*
 * The group a name means on a circuit (osvbng ADR 0065 point 4): the
 * named group, which must be one of the circuit's, else
 * VNET_API_ERROR_NO_SUCH_ENTRY; an empty name is the circuit's one
 * group, ~0 on an ungrouped circuit, and VNET_API_ERROR_INVALID_VALUE
 * on a circuit in several groups, where the caller must say which.
 */
int bng_srg_circuit_group_of_name (u32 sw_if_index, const u8 *name,
				   u32 *srg_index);
/* Every group's link-local as a receive entry on the circuit, added or
 * removed with the circuit's ip6 link (bng_srg_nd_enable_disable). */
void bng_srg_ll_entries (u32 sw_if_index, u8 is_add);
/* Responder counters summed across threads, for dump and CLI. */
u64 bng_srg_arp_replied (u32 srg_index);
u64 bng_srg_arp_dropped_backup (u32 srg_index);
u64 bng_srg_na_replied (u32 srg_index);
u64 bng_srg_na_dropped_backup (u32 srg_index);

/* Queue a group's announce for the process to pace; refused for a
 * backup group. Replaces whatever the group had pending. */
int bng_srg_announce (u32 srg_index, bng_srg_announce_entry_arg_t *entries,
		      u32 count);
/* Drop what the group has pending, counted (backup, delete). */
void bng_srg_announce_cancel (u32 srg_index);
/* Drop the pending entries of a circuit leaving the group, counted. */
void bng_srg_announce_forget (u32 srg_index, u32 sw_if_index);

/* The ND node on a circuit (bng_srg_nd.c). */
int bng_srg_nd_enable_disable (u32 sw_if_index, u8 enable);
/* An L2TP link's RA state came or went: what bng-srg-l2tp-rs reads to
 * know the session advertises, and the intake arrays sized for its
 * index. VNET_API_ERROR_INVALID_VALUE for an index at or past
 * BNG_SRG_L2TP_MAX_SESSIONS. */
int bng_srg_l2tp_rs_set (u32 session_index, u8 present);

/* The RA sender (bng_srg_ra.c). */
typedef struct
{
  u32 sw_if_index;
  /* A PPP link when pppoe_session_id is non-zero (ADR 0041 amendment
   * point 1); the circuit itself when zero. */
  u16 pppoe_session_id;
  u8 client_mac[6];
  u16 outer_vlan;
  u16 inner_vlan;
  u16 outer_tpid;
  /* An L2TP link (1.7) when is_l2tp: the session by bng_l2tp's index,
   * and nothing above this line is read. */
  u8 is_l2tp;
  u32 l2tp_session_index;
  /* An Ethernet link (1.9) when is_ether: sw_if_index, client_mac and
   * the tags name it and pppoe_session_id is zero. */
  u8 is_ether;
  /* An Ethernet link's neighbour probe (1.10): zero interval for none,
   * else a link-local target and at least one miss. */
  u16 probe_interval;
  u8 probe_max_missed;
  ip6_address_t probe_target;
  u16 max_interval;
  u16 router_lifetime;
  u8 hop_limit;
  u8 managed;
  u8 other;
  u8 n_dns;
  u8 dnssl_len;
  u32 mtu;
  ip6_address_t dns[BNG_SRG_RA_MAX_DNS];
  u8 dnssl[BNG_SRG_RA_MAX_DNSSL];
  u8 n_prefixes;
  bng_srg_ra_prefix_t prefixes[BNG_SRG_RA_MAX_PREFIXES];
  /* A link's group: a PPP link's resolved on its circuit
   * (bng_srg_circuit_group_of_name), an L2TP link's by name alone and
   * never empty; ignored on a circuit, whose RA every active group of
   * the circuit sends. */
  u8 srg_name[BNG_SRG_NAME_LEN];
} bng_srg_ra_config_t;

int bng_srg_ra_config (const bng_srg_ra_config_t *c, u8 is_add);
/* srg_name is the listener's group (bng_srg_circuit_group_of_name):
 * the identity its unicast RA and its RS answers are sourced from. */
int bng_srg_ra_listener_add_del (u32 sw_if_index, const u8 *client_mac,
				 const ip6_address_t *client_ll, u16 outer_vlan,
				 u16 inner_vlan, u16 outer_tpid,
				 const u8 *srg_name, u8 is_add);
/* An RS the ND node validated, recorded on the main thread; a non-zero
 * pppoe_session_id names a PPP link whose RA state is found by (circuit,
 * src_mac, session id). */
void bng_srg_ra_solicited (u32 sw_if_index, const u8 *src_mac,
			   const ip6_address_t *src, u16 outer_vlan,
			   u16 inner_vlan, u16 outer_tpid,
			   u16 pppoe_session_id);
/* An RS bng-srg-l2tp-rs validated, recorded on the main thread: the
 * link is the session bng_l2tp names by its index. */
void bng_srg_ra_l2tp_solicited (u32 session_index, const ip6_address_t *dst);
/* An Echo Request or a Neighbor Solicitation bng-srg-l2tp-rs validated,
 * answered on the main thread in its own buffer bi, at the IPv6 header.
 * Returns 1 when the answer left with the buffer, 0 when the message
 * is not this link's router's and the buffer is still the caller's. */
int bng_srg_ra_l2tp_answer (vlib_main_t *vm, u32 session_index, u32 bi);
/* The group's state changed: start the burst or stop the circuits. */
void bng_srg_ra_group_state (bng_srg_t *srg, u8 is_active);
/* A circuit joined or left a group in place: its RAs follow. */
void bng_srg_ra_circuit_regrouped (u32 sw_if_index);
/* The group is being deleted while active: the final RAs. */
void bng_srg_ra_group_deleted (bng_srg_t *srg);
bng_srg_ra_t *bng_srg_ra_get (u32 sw_if_index);

/*
 * Frame builders shared by the responder, the announce and the RA
 * sender (bng_srg_nd.c). The L2 header is the entry's exact tags from
 * the virtual MAC or the port MAC; the NA is rfc4861 4.4 with the
 * checksum computed; the RA is 4.2 with the circuit's options.
 */
u32 bng_srg_l2_header (u8 *p, const u8 *dst_mac, const u8 *src_mac,
		       u16 outer_vlan, u16 inner_vlan, u16 outer_tpid,
		       u16 ethertype);
/*
 * The L2 header of a PPP session frame (rfc2516 section 6): Ethernet to
 * the peer from the circuit MAC with the link's tags and ethertype
 * 0x8864, the PPPoE header (VER/TYPE 0x11, CODE 0, the session id, a
 * zero LENGTH the caller patches after the payload) and PPP protocol
 * 0x0057 (IPv6, rfc5072 sec 2). Returns the total length; the LENGTH
 * field is at (returned length - 4).
 */
u32 bng_srg_pppoe_l2_header (u8 *p, const u8 *dst_mac, const u8 *src_mac,
			     u16 outer_vlan, u16 inner_vlan, u16 outer_tpid,
			     u16 session_id);
/* A Neighbor Solicitation for target with the Source Link-Layer Address
 * option, built as bng_srg_build_na builds its message. */
void bng_srg_build_ns (vlib_main_t *vm, vlib_buffer_t *b,
		       const ip6_address_t *target, const ip6_address_t *src,
		       const ip6_address_t *dst, const u8 *sll_mac);
/* Something arrived from the subscriber of an Ethernet link: its
 * Neighbor Advertisement, handed over by the worker. Main thread. */
void bng_srg_ra_probe_answered (u32 sw_if_index, const u8 *src_mac,
				u16 inner_vlan);
/* The report of a link that missed probe_max_missed probes. */
void bng_srg_send_unreachable_event (const bng_srg_ra_t *ra);
void bng_srg_build_na (vlib_main_t *vm, vlib_buffer_t *b,
		       const ip6_address_t *target, const ip6_address_t *src,
		       const ip6_address_t *dst, const u8 *tll_mac,
		       u32 flags);
/* include_sll adds the Source Link-Layer Address option (rfc4861
 * 4.6.1); a PPP link passes 0, having no link-layer address (ADR 0041
 * amendment point 3). The Prefix Information options come from the ra. */
void bng_srg_build_ra (vlib_main_t *vm, vlib_buffer_t *b,
		       const bng_srg_ra_t *ra, const ip6_address_t *src,
		       const ip6_address_t *dst, const u8 *sll_mac,
		       u16 router_lifetime, u32 mtu, int include_sll);

/*
 * The circuit's groups as the workers read them: the vec of pool
 * indices, NULL or empty for an ungrouped circuit. The resolution by
 * target address below is what makes several groups on one circuit
 * answerable (TR-459 4.4.8, osvbng ADR 0065 point 4): the groups of a
 * circuit share no gateway and differ in virtual MAC (bng_srg.c
 * refuses otherwise), so at most one matches.
 */
static_always_inline u32 *
bng_srg_circuit_groups (u32 sw_if_index)
{
  bng_srg_main_t *sm = &bng_srg_main;
  if (PREDICT_FALSE (sw_if_index >= vec_len (sm->if_to_srgs)))
    return 0;
  return sm->if_to_srgs[sw_if_index];
}

static_always_inline int
bng_srg_circuit_in_group (u32 sw_if_index, u32 srg_index)
{
  u32 *groups = bng_srg_circuit_groups (sw_if_index);
  for (u32 i = 0; i < vec_len (groups); i++)
    if (groups[i] == srg_index)
      return 1;
  return 0;
}

static_always_inline int
bng_srg_is_gateway4 (const bng_srg_t *srg, u32 ip)
{
  for (u32 i = 0; i < srg->n_gateways4; i++)
    if (srg->gateways4[i].as_u32 == ip)
      return 1;
  return 0;
}

/* The group's link-local counts as a gateway: the RA source and the
 * default router the subscriber resolves (ADR 0041 point 4). */
static_always_inline int
bng_srg_is_gateway6 (const bng_srg_t *srg, const ip6_address_t *a)
{
  if (ip6_address_is_equal (a, &srg->ll6))
    return 1;
  for (u32 i = 0; i < srg->n_gateways6; i++)
    if (ip6_address_is_equal (a, &srg->gateways6[i]))
      return 1;
  return 0;
}

/* The group of the circuit that answers for an IPv4 target, with its
 * index, or NULL when none does. */
static_always_inline bng_srg_t *
bng_srg_group_for4 (u32 sw_if_index, u32 ip, u32 *srg_index)
{
  bng_srg_main_t *sm = &bng_srg_main;
  u32 *groups = bng_srg_circuit_groups (sw_if_index);
  for (u32 i = 0; i < vec_len (groups); i++)
    {
      bng_srg_t *srg = pool_elt_at_index (sm->srgs, groups[i]);
      if (bng_srg_is_gateway4 (srg, ip))
	{
	  *srg_index = groups[i];
	  return srg;
	}
    }
  return 0;
}

static_always_inline bng_srg_t *
bng_srg_group_for6 (u32 sw_if_index, const ip6_address_t *a, u32 *srg_index)
{
  bng_srg_main_t *sm = &bng_srg_main;
  u32 *groups = bng_srg_circuit_groups (sw_if_index);
  for (u32 i = 0; i < vec_len (groups); i++)
    {
      bng_srg_t *srg = pool_elt_at_index (sm->srgs, groups[i]);
      if (bng_srg_is_gateway6 (srg, a))
	{
	  *srg_index = groups[i];
	  return srg;
	}
    }
  return 0;
}

/* A frame sourced from a virtual MAC of the circuit's groups is another
 * member's own announcement (ADR 0037 point 7), never a subscriber's. */
static_always_inline int
bng_srg_circuit_owns_mac (u32 sw_if_index, const u8 *mac)
{
  bng_srg_main_t *sm = &bng_srg_main;
  u32 *groups = bng_srg_circuit_groups (sw_if_index);
  for (u32 i = 0; i < vec_len (groups); i++)
    if (ethernet_mac_address_equal (
	  mac, pool_elt_at_index (sm->srgs, groups[i])->virtual_mac.bytes))
      return 1;
  return 0;
}

/* A circuit may source an RA: ungrouped (from the port), or a group of
 * it is active here (from that group). */
static_always_inline int
bng_srg_circuit_may_send (u32 sw_if_index)
{
  bng_srg_main_t *sm = &bng_srg_main;
  u32 *groups = bng_srg_circuit_groups (sw_if_index);
  if (!vec_len (groups))
    return 1;
  for (u32 i = 0; i < vec_len (groups); i++)
    if (pool_elt_at_index (sm->srgs, groups[i])->is_active)
      return 1;
  return 0;
}

/* The modified EUI-64 link-local of a MAC (rfc4291 2.5.1, rfc2464 4). */
static inline void
bng_srg_link_local_of (ip6_address_t *a, const u8 *mac)
{
  clib_memset (a, 0, sizeof (*a));
  a->as_u8[0] = 0xfe;
  a->as_u8[1] = 0x80;
  a->as_u8[8] = mac[0] ^ 0x02;
  a->as_u8[9] = mac[1];
  a->as_u8[10] = mac[2];
  a->as_u8[11] = 0xff;
  a->as_u8[12] = 0xfe;
  a->as_u8[13] = mac[3];
  a->as_u8[14] = mac[4];
  a->as_u8[15] = mac[5];
}

/* API strings are length-prefixed and not NUL terminated. */
static inline void
bng_srg_name_terminate (u8 *dst, const u8 *src, u32 max_len)
{
  u32 len = clib_min (max_len - 1, strnlen ((const char *) src, max_len));
  clib_memcpy (dst, src, len);
  dst[len] = 0;
}

#endif /* __BNG_SRG_H__ */
