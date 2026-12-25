/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * cgnat: NAT44 for a BNG in TR-459.2's CP-centric model (osvbng ADR 0062;
 * context/design/cgnat.md). The control plane allocates every block of
 * outside ports and programs one mapping per inside address; this
 * plugin translates on those blocks, tracks the per-flow sessions and
 * allocates nothing. It is a peer of the session plugins: its tables
 * are keyed by (table, inside address), never by a session, and its
 * nodes sit on the ip4-unicast arc behind the session plugins' input
 * nodes (in2out) and behind a DPO on the outside prefixes (out2in). A
 * user plane without bng_ipoe or bng_pppoe runs it unchanged (ADR 0062
 * point 13, vbng #458).
 *
 * WORKER AFFINITY (required per-plugin statement, see
 * plugins/CLAUDE.md): every mapping and every translation session lives
 * on one worker, the owner bng_qos chose at the mapping's add from the
 * access port's NUMA node, seeded by bng_qos_owner_seed of the inside
 * table and address (bng_qos.h), so a NAT subscriber's QoS and NAT run
 * on one worker once the session plugins seed the same way (osvbng
 * #456). The owner alone writes the mapping, its bitmaps, its rest
 * ring, its sessions, its LRU lists and its counters; nothing of them
 * is read by another worker. Two shared structures only, both
 * read-mostly and written by the owner when the interrupt delivers its
 * mapping: the in2out owner table (a bihash keyed by table and inside
 * address) and the per-prefix block owner table (two bytes per block).
 * A packet on its owner takes no hop; one off it is enqueued once to
 * the owner's copy of the node through the node's frame queue; a
 * reader racing a stale owner entry drops the packet as unmapped. The
 * main thread writes a pool under the API barrier (a pool appearing,
 * changing or leaving, the one-shot change the barrier is for) and
 * never a mapping or a session: a mapping add or delete is a command
 * on the owner's ring and an interrupt on cgnat-mapping-apply, which
 * runs on the owner (plugins/CLAUDE.md, the per-worker interrupt
 * pattern). Expiry is lazy, one look at the protocol's oldest session
 * per create on the owner; there is no walker. Nothing here asserts
 * the thread index.
 */

#ifndef __CGNAT_H__
#define __CGNAT_H__

#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vnet/ip/ip4_packet.h>
#include <vnet/dpo/dpo.h>
#include <vnet/fib/fib_source.h>
#include <vppinfra/bihash_8_8.h>
#include <vppinfra/bitmap.h>
#include <vppinfra/xxhash.h>
#include <vlib/log.h>
#include <bng_qos/bng_qos.h>
#include <cgnat/cgnat_table.h>
#include <cgnat/cgnat_ref.h>

#define CGNAT_API_MAJOR 1
#define CGNAT_API_MINOR 5

/* The arrays of cgnat.api. */
#define CGNAT_MAX_INSIDE_VRFS	   16
#define CGNAT_MAX_OUTSIDE_PREFIXES 16
#define CGNAT_MAX_BLOCKS	   16
#define CGNAT_MAX_DESTINATIONS	   32

/* No owner in the block owner table. */
#define CGNAT_NO_OWNER ((u16) ~0)

/* The remote addresses an EIM entry keeps for address-dependent
 * filtering: enough for the few servers one inside port talks to. */
#define CGNAT_ADF_REMOTES 4

/* The protocols a session table distinguishes; the LRU list per
 * protocol, TCP split by state for its two timeouts. */
typedef enum
{
  CGNAT_PROTO_UDP = 0,
  CGNAT_PROTO_TCP,
  CGNAT_PROTO_ICMP,
  CGNAT_N_PROTO,
} cgnat_proto_t;

typedef enum
{
  CGNAT_LRU_UDP = 0,
  CGNAT_LRU_TCP_ESTABLISHED,
  CGNAT_LRU_TCP_TRANSITORY,
  CGNAT_LRU_ICMP,
  CGNAT_N_LRU,
} cgnat_lru_t;

/*
 * The TCP state machine of rfc7857 section 2 (rfc6146 3.5.2's Figure
 * 1, with a non-SYN outbound segment opening ESTABLISHED: the mid-stream
 * pickup a switchover and a resize need, ADR 0062 points 7 and 11).
 * Every state but ESTABLISHED runs on the transitory timeout.
 */
typedef enum
{
  CGNAT_TCP_CLOSED = 0,
  CGNAT_TCP_TRANS_OUT,	/* an outbound SYN seen */
  CGNAT_TCP_TRANS_IN,	/* an inbound SYN seen (EIF) */
  CGNAT_TCP_ESTABLISHED,
  CGNAT_TCP_FIN_OUT,	/* the inside sent FIN */
  CGNAT_TCP_FIN_IN,	/* the outside sent FIN */
  CGNAT_TCP_CLOSING,	/* both FINs, or a RST: rests the transitory time */
} cgnat_tcp_state_t;

/*
 * One block of a mapping: block_size ports, or (1.2) a range of several
 * whole block sizes aligned to the pool's block grid. A range is what
 * a deterministic pool gives a subscriber (rfc7422 2 step 2: the
 * control plane's allocator, osvbng ADR 0062 point 2): one entry here,
 * one bitmap and one rest ring over n_ports, the keyed slot taken over
 * the whole range (step 3's random choice within the subscriber's
 * range), and n_ports / block_size entries in the block owner table so
 * out2in's one-load lookup is unchanged.
 */
typedef struct
{
  ip4_address_t outside;
  u16 port_start;
  u16 n_ports;
  /* Index into the pool's prefix vector and the address's offset in
   * it, for the block owner table. */
  u16 prefix_index;
  u16 _pad;
  u32 address_offset;
  u32 block_index; /* within the address: (port_start - range start) / block_size */
} cgnat_block_t;

/*
 * One no-translate destination (rfc6888 REQ-6; osvbng ADR 0062 point
 * 9), compact for the match on the owner's miss path: the masked
 * address in network order and the destination port range in host
 * order, 0-0 for any port (and so for a protocol without ports).
 */
typedef struct
{
  u32 addr;
  u32 mask;
  u16 port_start;
  u16 port_end;
} cgnat_destination_t;

/*
 * A doubly linked list threaded through the sessions of one per-pool
 * session pool by index (the LRU lists and a mapping's session list):
 * the links live in the session itself, so a create writes no list
 * element of its own and the expiry's look at the oldest session is
 * one load of the head and one of the session. CGNAT_LIST_END is
 * empty.
 */
typedef struct
{
  u32 head;
  u32 tail;
} cgnat_list_t;

#define CGNAT_LIST_END (~0u)

/*
 * One mapping as the owner holds it. The first line is what every
 * packet of the subscriber touches; the bitmaps and the rest ring hang
 * off it as vectors the owner allocates at install.
 */
typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  u32 fib_index;
  ip4_address_t inside;
  u32 pool_index;
  u32 n_sessions;
  u32 max_sessions;	 /* the pool's per-subscriber limit, copied */
  u32 rate_limit;	 /* new sessions per second, 0 none */
  u32 rate_tokens;	 /* the bucket, refilled per second */
  u16 owner;
  u8 n_blocks;
  u8 installed;
  f64 rate_refill_at;
  f64 last_icmp_at;	 /* the code 1 reply's clock, one per second */
  f64 last_event_at;	 /* the exhaustion event's clock */
  cgnat_list_t sessions; /* the mapping's sessions, for the sweep */

  CLIB_CACHE_LINE_ALIGN_MARK (cacheline1);
  u64 in2out_packets;
  u64 in2out_bytes;
  u64 out2in_packets;
  u64 out2in_bytes;
  u64 port_exhaustion_drops;
  u64 session_limit_drops;
  u64 rate_limit_drops;
  u32 ports_in_use;
  u32 _pad1;
  /* The second counter line: the refusals of vbng #456. */
  u64 portless_drops;
  cgnat_block_t blocks[CGNAT_MAX_BLOCKS];
  /* Per block and per protocol: one bit per port, set while a session
   * holds it; and the rest ring, the second from which a freed port
   * may be handed out again (rfc6888 REQ-8), 0 for at once. A UDP
   * port, a TCP port and an ICMP identifier of one number are three
   * ports (rfc4787 and rfc5382 name a mapping by its protocol), so a
   * block serves its range once per protocol and two flows of
   * different protocols never contend for a slot (ADR 0062 point 7,
   * amended 2026-12-06: with one bitmap a subscriber's UDP and TCP
   * flow whose keyed slots coincided took their ports in arrival
   * order, and swapped them on the member that saw the other order).
   * Vectors of CGNAT_N_PROTO * n_ports each, indexed by
   * cgnat_port_index. */
  uword *in_use[CGNAT_MAX_BLOCKS];
  u32 *rest_until[CGNAT_MAX_BLOCKS];
} cgnat_mapping_t;

static_always_inline u32
cgnat_port_index (u32 n_ports, u8 proto, u32 slot)
{
  return proto * n_ports + slot;
}

/* The rest ring's clock is whole seconds of the worker's time: a port
 * rests until the second after its timeout has passed, never less. */
static_always_inline u32
cgnat_rest_deadline (f64 now, u32 timeout)
{
  return timeout ? (u32) now + timeout + 1 : 0;
}

/*
 * An endpoint-independent mapping entry (rfc4787 REQ-1): the outside
 * port a (table, protocol, inside address, inside port) was given,
 * shared by every session of that inside endpoint whatever the remote
 * (rfc7857 5), freed when its last session goes. The remotes are for
 * address-dependent filtering (rfc4787 REQ-8; rfc7857 6).
 */
typedef struct
{
  u32 fib_index;
  ip4_address_t inside;
  ip4_address_t outside;
  u16 inside_port;
  u16 outside_port;
  u8 proto; /* cgnat_proto_t */
  u8 block;
  u8 n_remotes;
  u8 _pad;
  u32 mapping_index;
  u32 n_sessions;
  ip4_address_t remotes[CGNAT_ADF_REMOTES];
} cgnat_eim_t;

/*
 * One translation session, the owner's. The in2out key is the 6-tuple
 * of the inside flow, the out2in key the 5-tuple of the outside one;
 * both table entries point here. Two cache lines: the first is the
 * fast path's, the second the control plane's and the lists'.
 */
typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  u32 fib_index;
  ip4_address_t inside;
  ip4_address_t outside;
  ip4_address_t remote;
  u16 inside_port;
  u16 outside_port;
  u16 remote_port;
  u8 proto;	 /* cgnat_proto_t */
  u8 tcp_state; /* cgnat_tcp_state_t */
  u8 lru;	 /* cgnat_lru_t it is listed on */
  u8 flags;	 /* CGNAT_SESSION_F_* */
  u8 hairpin_prefix; /* with F_HAIRPIN: the pool prefix the destination is in */
  u8 _pad;
  f64 last_heard;
  u64 packets_in2out;
  u64 packets_out2in;
  u32 eim_index;
  u32 mapping_index;

  CLIB_CACHE_LINE_ALIGN_MARK (cacheline1);
  u32 pool_index;
  /* The links of the two lists this session is on (cgnat_list_t):
   * the protocol class's LRU list and its mapping's session list. */
  u32 lru_next, lru_prev;
  u32 map_next, map_prev;
  u64 bytes_in2out;
  u64 bytes_out2in;
} cgnat_session_t;

STATIC_ASSERT_SIZEOF (cgnat_session_t, 2 * CLIB_CACHE_LINE_BYTES);

/* The flow's destination lies in a pool's outside prefixes (rfc4787
 * REQ-9, rfc5382 REQ-8): decided once at create, read on every hit,
 * so the hit path never compares prefixes. */
#define CGNAT_SESSION_F_HAIRPIN (1 << 0)
/* Created by an inbound packet (endpoint-independent filtering) and
 * nothing sent outbound on it yet: the remote is not on the mapping's
 * address-dependent filtering list until the subscriber sends to it
 * (rfc4787 REQ-8 b: "the internal endpoint has previously sent
 * packets to the external IP address"). Cleared on the first outbound
 * packet, which notes the remote. tests/40 found an inbound create
 * under EIF admitting its address under ADF afterwards. */
#define CGNAT_SESSION_F_INBOUND (1 << 1)

/* A command from the main thread to an owner (cgnat-mapping-apply). */
typedef struct
{
  u32 fib_index;
  ip4_address_t inside;
  u32 pool_index;
  u8 is_add;
  u8 n_blocks;
  u8 rest_ports; /* the blocks' ports rest from the install (cgnat.api) */
  u8 _pad;
  u16 owner;
  cgnat_block_t blocks[CGNAT_MAX_BLOCKS];
} cgnat_command_t;

/* Why a mapping refused a flow, as the event names it (cgnat.api
 * cgnat_event_reason, 1.3). */
typedef enum
{
  CGNAT_EVENT_PORTS_EXHAUSTED = 0,
  CGNAT_EVENT_SESSION_LIMIT = 1,
} cgnat_event_reason_t;

/* A refusal event from an owner to the main thread: the mapping, the
 * reason and the refused flow's IP protocol (1.3). */
typedef struct
{
  u32 fib_index;
  ip4_address_t inside;
  u32 pool_id;
  u8 reason; /* cgnat_event_reason_t */
  u8 ip_proto;
} cgnat_event_t;

/*
 * One pool's per-worker session state: the pool is sized at upsert
 * from max_sessions divided across the workers and never grows on the
 * data path (plugins/CLAUDE.md: never pool_get past a fixed pool from
 * a worker; here the capacity check comes first and a full pool is a
 * counted refusal).
 */
typedef struct
{
  cgnat_session_t *sessions;
  u32 capacity;
  u32 n_sessions;
  /* The endpoint entries, never more than the sessions, by the inside
   * endpoint (table, protocol, inside address, inside port) and by the
   * outside one: an inbound packet with no session finds its mapping by
   * the second. All of it made with the pool (cgnat_memory.c). */
  cgnat_eim_t *eims;
  cgnat_refs_t eim_refs;
  cgnat_refs_t outside_refs;
  clib_mem_heap_t *heap; /* the two pools' own; 0 for no pool here */
} cgnat_pool_per_thread_t;

typedef struct
{
  u64 in2out_packets;
  u64 out2in_packets;
  u64 sessions_created;
  u64 sessions_expired;
  u64 port_exhaustion_drops;
  u64 session_limit_drops;
  u64 rate_limit_drops;
  u64 capacity_drops;
  u64 no_mapping_drops;
  u64 filtered_drops;
  u64 portless_drops;
  u64 handoffs;
  u64 handoff_congestion_drops;
  u64 icmp_errors_sent;
  u64 events_sent;
  /* vbng #456: the ICMP, hairpin and fragment paths. */
  u64 icmp_unsupported_drops;
  u64 icmp_error_no_mapping_drops;
  u64 icmp_errors_translated;
  u64 hairpinned;
  u64 fragments;
  /* vbng #457: inside packets to a no-translate destination, passed. */
  u64 bypassed;
} cgnat_pool_counters_t;

typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  /* The mappings this worker owns, fixed at main loop entry. */
  cgnat_mapping_t *mappings;
  u32 mapping_capacity;
  u32 n_mappings;
  /* (fib, inside addr) to mapping index, this worker's own view; the
   * shared owner table carries the same with the owner packed in. */
  clib_bihash_8_8_t mapping_table;
  /* The inside 6-tuple to session; the outside 5-tuple to session. The
   * value packs the pool index (high 32) and the session index. This
   * worker's own open-addressing tables (cgnat_table.h, ADR 0064),
   * sized to the sum of its pool shares and remade when a pool changes
   * (cgnat_memory.c). */
  cgnat_table_t in2out_table;
  cgnat_table_t out2in_table;
  /* Per pool index, this worker's session pool. */
  cgnat_pool_per_thread_t *pools;
  /* The LRU lists, one per (pool, protocol class): pool_index *
   * CGNAT_N_LRU + lru, threaded through that pool's sessions. */
  cgnat_list_t *lru;
  /* The commands from the main thread: a ring the main thread writes
   * at the tail and this worker reads at the head, each side its own
   * index on its own line. */
  cgnat_command_t *ring;
  u32 ring_size;
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline1);
  volatile u32 ring_tail; /* main thread writes */
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline2);
  volatile u32 ring_head; /* this worker writes */
  u32 ring_full_drops;
  /* The events to the main thread, the same shape the other way. */
  cgnat_event_t *events;
  u32 events_size;
  volatile u32 events_tail; /* this worker writes */
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline3);
  volatile u32 events_head; /* main thread writes */
  u32 events_full_drops;
  /* Per pool index, this worker's counters. */
  cgnat_pool_counters_t *counters;
  /* Mappings whose sessions are being swept, in slices (a withdrawn
   * mapping, a left block): the sweep node's work list. */
  u32 *sweep;
  u32 *sweep_blocks; /* parallel: the block mask to sweep, ~0 for all */
  /* The IPv4 Identification this owner gives a DF-clear unfragmented
   * datagram it translates (rfc6864 5.3.1, rfc7857 10): the thread
   * index in the high bits, so two owners never share a sequence. */
  u16 ip_id_seq;
} cgnat_per_thread_t;

typedef struct
{
  fib_prefix_t prefix;
  u32 fib_entry_index;
  /* The block owner table: per address of the prefix, per block of the
   * range, the owner thread or CGNAT_NO_OWNER. Written by owners with
   * one aligned store at install and at the end of a sweep, read by
   * out2in with one load. */
  u16 *owner_by_block;
  u32 n_addresses;
} cgnat_prefix_t;

typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  /* The data path's view, read per packet. */
  u32 pool_id;
  u32 outside_fib_index;
  u16 port_range_start;
  u16 port_range_end;
  u16 block_size;
  u8 filtering;
  u8 max_blocks;
  /* ceil(2^32 / block_size): the block of a port is ((port - start) *
   * mul) >> 32, exact over a 16-bit range, one multiply where a
   * division would be (context/design/cgnat.md, the pool). */
  u64 block_mul; /* ceil (2^32 / block_size), cgnat_block_of_port */
  u32 blocks_per_address;
  u32 max_sessions_per_subscriber;
  u32 session_rate_limit;
  f64 timeout[CGNAT_N_LRU];
  f64 port_reuse_timeout;
  u64 port_key;
  cgnat_prefix_t *prefixes;

  CLIB_CACHE_LINE_ALIGN_MARK (cacheline1);
  /* The control plane's view. */
  u32 max_sessions; /* as asked, 0 for as many as there is room for */
  u32 capacity;	    /* what the pool was made for (cgnat_store_fit) */
  u32 inside_fib_indices[CGNAT_MAX_INSIDE_VRFS];
  u8 n_inside;
  u8 valid;
  u16 _pad;
  u32 n_mappings; /* over every owner, the main thread's tally */
  /* The no-translate destinations (rfc6888 REQ-6), at most
   * CGNAT_MAX_DESTINATIONS, read by in2out on a session miss; written
   * by the main thread under the barrier (a configuration change, the
   * one kind the barrier is for), since a worker may be reading the
   * vector it would otherwise reallocate under. */
  cgnat_destination_t *destinations;
} cgnat_pool_t;

/* The interface addresses of one table, for the question in2out asks
 * of every packet it would hand to another worker: could this node be
 * its destination. A packet to this node is passed where it arrived,
 * because a frame queue that is full drops and a DHCPRELEASE is sent
 * once. The answer for a transit packet is one word: a bit of `filter`
 * chosen by the destination. A set bit is checked against `addrs`, and
 * a match is confirmed by the FIB (cgnat_dst_is_local), so the set can
 * only save a lookup, never pass what the FIB would forward. A receive
 * route that is not an interface address is not in the set and reaches
 * the owner as before. */
typedef struct
{
  u64 filter;
  u32 *addrs;
} cgnat_local_t;

static_always_inline u64
cgnat_local_bit (u32 addr)
{
  return 1ULL << ((addr * 0x9e3779b1u) >> 26);
}

typedef struct
{
  /* The pools, main thread under the barrier; a pool index names one
   * for the life of the pool. */
  cgnat_pool_t *pools;
  uword *pool_by_id;
  /* Which inside tables any pool translates: the first test of in2out,
   * one bit per fib index. */
  uword *inside_fib_bitmap;
  /* The in2out owner table: (fib << 32 | inside addr) to (owner << 32 |
   * mapping index on that owner). Owners write their own entries. */
  clib_bihash_8_8_t owner_table;
  /* The mappings' memory, 0 before the first pool (cgnat_mappings_make). */
  clib_mem_heap_t *mapping_heap;
  cgnat_per_thread_t *per_thread;

  /* The interfaces cgnat-in2out is enabled on, for the dump. */
  clib_bitmap_t *enabled_by_sw_if_index;
  /* The interfaces whose unmapped sources are dropped rather than
   * passed (cgnat_interface_enable_disable drop_unmapped, 1.3): read on
   * the owner table's miss, never on the hit path. */
  clib_bitmap_t *drop_unmapped_by_sw_if_index;
  /* This node's own interface addresses by fib index, kept from ip4's
   * address callbacks under the barrier: what in2out asks before a
   * handoff (cgnat_local_t). */
  cgnat_local_t *local_by_fib;

  dpo_type_t dpo_type;
  fib_source_t fib_src;

  /* The owner rule (bng_qos.h); NULL when bng_qos is not loaded, and
   * then nothing can be programmed. */
  bng_qos_main_t *qos;
  u32 fq_in2out;
  u32 fq_out2in;
  /* The continuation of a fragment after ip4-sv-reassembly-custom-next
   * (ip4_sv_reass_custom_register_next_node): back into the node that
   * sent it, with the datagram's ports in the buffer metadata. */
  u32 sv_reass_next_in2out;
  u32 sv_reass_next_out2in;
  u32 apply_node_index;
  u32 sweep_node_index;
  u32 event_process_index;

  /* Barriers taken by this plugin (the pool paths), for the lab. */
  u64 barriers;
  /* API event subscribers (want_cgnat_events). */
  uword *event_clients;
  /* The owner of every mapping the main thread has queued, by key: an
   * upsert of a programmed mapping goes to the same owner before the
   * owner has installed the first command (the shared owner table is
   * the owner's to write), and the per-thread mapping tally has one
   * writer. Main thread only. */
  uword *owner_pending;

  u32 max_pools;
  u32 max_mappings;
  /* What the mappings' port bitmaps and rest rings take of VPP's heap,
   * and what they may (cgnat_mapping_upsert). */
  u64 port_bytes;
  u64 max_port_bytes;
  u32 ring_size;
  u16 msg_id_base;
  vlib_log_class_t log_class;
  vlib_main_t *vlib_main;
  vnet_main_t *vnet_main;
} cgnat_main_t;

extern cgnat_main_t cgnat_main;
extern vlib_node_registration_t cgnat_in2out_node;
extern vlib_node_registration_t cgnat_out2in_node;
extern vlib_node_registration_t cgnat_out2in_owner_node;
extern vlib_node_registration_t cgnat_mapping_apply_node;
extern vlib_node_registration_t cgnat_sweep_node;

/* The pool shape as the API and the CLI state it (cgnat.c). */
typedef struct
{
  u32 pool_id;
  u8 filtering;
  u32 outside_vrf_id;
  u8 n_inside;
  u32 inside_vrf_ids[CGNAT_MAX_INSIDE_VRFS];
  u8 n_prefixes;
  fib_prefix_t prefixes[CGNAT_MAX_OUTSIDE_PREFIXES];
  u16 port_range_start;
  u16 port_range_end;
  u16 block_size;
  u8 max_blocks;
  u32 max_sessions_per_subscriber;
  u32 session_rate_limit;
  u32 max_sessions;
  u32 port_reuse_timeout;
  u32 udp_timeout;
  u32 tcp_established_timeout;
  u32 tcp_transitory_timeout;
  u32 icmp_timeout;
  u64 port_key;
} cgnat_pool_args_t;

int cgnat_pool_upsert (const cgnat_pool_args_t *a);
int cgnat_pool_del (u32 pool_id);
cgnat_pool_t *cgnat_pool_by_id (u32 pool_id);
u32 cgnat_pool_vrf_id (u32 fib_index);
int cgnat_destinations_set (u32 pool_id, const cgnat_destination_t *dests,
			    u32 n);
cgnat_destination_t cgnat_destination_of (const fib_prefix_t *pfx,
					  u16 port_start, u16 port_end);
int cgnat_interface_enable_disable (u32 sw_if_index, int enable,
				    int drop_unmapped);

/* The mapping shape as the API and the CLI state it (cgnat_mapping.c). */
typedef struct
{
  u32 pool_id;
  u32 vrf_id;
  ip4_address_t inside;
  u32 sw_if_index;
  u8 n_blocks;
  u8 rest_ports;
  struct
  {
    ip4_address_t outside;
    u16 port_start;
    u16 port_end;
  } blocks[CGNAT_MAX_BLOCKS];
} cgnat_mapping_args_t;

int cgnat_mapping_upsert (const cgnat_mapping_args_t *a);
int cgnat_mapping_del (u32 vrf_id, ip4_address_t inside);
/* The owner and its mapping index for (fib, inside), or 0. */
int cgnat_mapping_find (u32 fib_index, ip4_address_t inside, u16 *owner,
			u32 *index);
void cgnat_pool_counters_sum (u32 pool_index, cgnat_pool_counters_t *out,
			      u64 *sessions);
void cgnat_pool_block_owners_rebuild (u32 pool_index);
int cgnat_pool_holds (u32 pool_index, u32 max_sessions);
void cgnat_mapping_init_thread (cgnat_per_thread_t *pt, u32 thread_index);

/* What a pool's change gives a worker, and once it is made what the worker
 * had (cgnat_memory.c): made beside the traffic, swapped under the barrier,
 * freed beside the traffic. */
typedef struct
{
  cgnat_pool_per_thread_t pool;
  cgnat_table_t in2out, out2in;
  u64 capacity; /* the worker's, over all its pools */
  u32 thread;
  u8 remake; /* with new session tables */
} cgnat_store_t;

u32 cgnat_store_fit (u32 pool_index, u32 asked, u64 outside_ports, int *again);
int cgnat_mappings_make (void);
int cgnat_store_make (u32 pool_index, u32 max_sessions, cgnat_store_t **out);
void cgnat_store_swap (u32 pool_index, cgnat_store_t *st, f64 now);
void cgnat_store_free (cgnat_store_t *st);
void cgnat_pool_free_thread (cgnat_per_thread_t *pt, u32 pool_index);
void cgnat_events_drain (void);
void cgnat_rings_drain_under_barrier (void);
void cgnat_event_send (u32 fib_index, ip4_address_t inside, u32 pool_id,
		       u8 reason, u8 ip_proto);
format_function_t format_cgnat_mapping;
format_function_t format_cgnat_session;

/* The keys. */
static_always_inline u64
cgnat_owner_key (u32 fib_index, u32 inside_net)
{
  return ((u64) fib_index << 32) | inside_net;
}

static_always_inline void
cgnat_eim_key (u64 key[2], u32 fib_index, u8 proto, u32 inside_net,
	       u16 inside_port)
{
  key[0] = ((u64) fib_index << 8) | proto;
  key[1] = ((u64) inside_net << 16) | inside_port;
}

static_always_inline u64
cgnat_reverse_key (u32 outside_net, u16 outside_port, u8 proto)
{
  return ((u64) outside_net << 32) | ((u64) outside_port << 8) | proto;
}

/* The session tables' keys (cgnat_table.h): unique across a worker's
 * pools without a pool index, since a mapping belongs to one pool and
 * a pool's outside prefixes are its own through the DPO (ADR 0064). */
static_always_inline void
cgnat_in2out_key (u64 key[2], u32 fib_index, u8 proto, u32 inside_net,
		  u16 inside_port, u32 remote_net, u16 remote_port)
{
  key[0] = ((u64) inside_net << 32) | remote_net;
  key[1] = ((u64) fib_index << 40) | ((u64) proto << 32) |
	   ((u64) inside_port << 16) | remote_port;
}

static_always_inline void
cgnat_out2in_key (u64 key[2], u8 proto, u32 outside_net, u16 outside_port,
		  u32 remote_net, u16 remote_port)
{
  key[0] = ((u64) outside_net << 32) | remote_net;
  key[1] = ((u64) proto << 32) | ((u64) outside_port << 16) | remote_port;
}

/* The block a port falls in, the pool's reciprocal (exact, 16-bit
 * range). */
static_always_inline u32
cgnat_block_of_port (const cgnat_pool_t *p, u16 port)
{
  return (u32) (((u64) (port - p->port_range_start) * p->block_mul) >> 32);
}

/* The keyed slot of a flow within a block (ADR 0062 point 7): the same
 * on every instance that holds the pool's key, hard to guess without
 * it (rfc7857 9; rfc6888 REQ-15). */
static_always_inline u32
cgnat_keyed_slot (u64 port_key, u8 proto, u16 inside_port, u16 n_ports)
{
  u64 h = clib_xxhash (port_key ^ ((u64) proto << 32) ^ inside_port);
  return (u32) (h % n_ports);
}

static_always_inline cgnat_proto_t
cgnat_proto_of (u8 ip_proto)
{
  switch (ip_proto)
    {
    case IP_PROTOCOL_UDP:
      return CGNAT_PROTO_UDP;
    case IP_PROTOCOL_TCP:
      return CGNAT_PROTO_TCP;
    case IP_PROTOCOL_ICMP:
      return CGNAT_PROTO_ICMP;
    default:
      return CGNAT_N_PROTO;
    }
}

/* What a worker stores in the buffer across the handoff, so the
 * owner's copy of the node skips the owner table: the mapping index
 * (in2out) or the block (out2in). Lives in opaque2's unused tail, as
 * bng_qos_buffer_t does for the encap side; in2out is upstream and
 * out2in runs before encap, so neither clashes with it. */
typedef struct
{
  u32 index;
  u32 pool_index;
} cgnat_buffer_t;

#define cgnat_buffer(b) ((cgnat_buffer_t *) vnet_buffer2 (b)->unused)
STATIC_ASSERT (sizeof (cgnat_buffer_t) <=
		 sizeof (((vnet_buffer_opaque2_t *) 0)->unused),
	       "cgnat_buffer_t does not fit the buffer's opaque2 tail");
/* The origin record of bng_qos.h sits behind it in the same tail. */
STATIC_ASSERT (sizeof (cgnat_buffer_t) == 2 * sizeof (u32),
	       "cgnat_buffer_t overlaps the origin record");

/* A fragment has visited ip4-sv-reassembly-custom-next: its datagram's
 * ports are in vnet_buffer (b)->ip.reass. Set by this plugin alone
 * before the visit, read when the fragment comes back. */
#define CGNAT_BUFFER_F_REASSEMBLED VNET_BUFFER_F_AVAIL2

/* The packet was handed to its owner by cgnat-in2out on another thread
 * and carries the mapping index in cgnat_buffer: the owner's pass of
 * the same node skips the owner table and clears the flag. The
 * handoff lands in the feature node itself (nat44-ed's shape), never
 * in a copy of it: a copy is not on the arc, and the arc's next index
 * that vnet_feature_next returns means nothing to it (the first build
 * had such a copy, whose nexts happened to line up until they did
 * not). */
#define CGNAT_BUFFER_F_HANDED_OFF VNET_BUFFER_F_AVAIL3

/* The outside prefix of the pool that holds an address, or ~0: at most
 * sixteen compares, asked once per flow (the hairpin flag at create)
 * and on the error paths, never on a hit. */
static_always_inline u32
cgnat_pool_prefix_of (const cgnat_pool_t *p, u32 addr_net)
{
  for (u32 i = 0; i < vec_len (p->prefixes); i++)
    {
      const fib_prefix_t *fp = &p->prefixes[i].prefix;
      u32 mask = fp->fp_len ? clib_host_to_net_u32 (~0u << (32 - fp->fp_len)) : 0;
      if ((addr_net & mask) == fp->fp_addr.ip4.as_u32)
	return i;
    }
  return ~0;
}

/* The owner of the block an outside (address, port) falls in, read
 * from the prefix's block owner table (ADR 0062 point 5), or
 * CGNAT_NO_OWNER for a port outside the range or a block nobody holds. */
static_always_inline u16
cgnat_block_owner (const cgnat_pool_t *p, u32 prefix_index, u32 addr_net,
		   u16 port_host)
{
  const cgnat_prefix_t *pf = &p->prefixes[prefix_index];
  u32 off, i;
  if (PREDICT_FALSE (port_host < p->port_range_start ||
		     port_host > p->port_range_end))
    return CGNAT_NO_OWNER;
  off = clib_net_to_host_u32 (addr_net) -
	clib_net_to_host_u32 (pf->prefix.fp_addr.ip4.as_u32);
  i = off * p->blocks_per_address + cgnat_block_of_port (p, port_host);
  return i < vec_len (pf->owner_by_block) ? pf->owner_by_block[i] :
					    CGNAT_NO_OWNER;
}

/*
 * Whether an inside packet's destination is one the pool does not
 * translate (rfc6888 REQ-6; design/cgnat.md "The destination bypass").
 * Asked on the owner for a flow the session table misses, and for the
 * ICMP and portless kinds, never on the hit path: a bypassed flow has
 * no session and pays this compare per packet, a translated flow never
 * does. An entry without a port range matches any packet to its
 * prefix; one with a range matches a TCP or UDP datagram whose
 * destination port lies in it (has_port says the port is a transport
 * port and not an ICMP identifier).
 */
static_always_inline int
cgnat_bypass_match (const cgnat_pool_t *p, u32 dst_net, u16 dst_port_host,
		    int has_port)
{
  const cgnat_destination_t *d;
  vec_foreach (d, p->destinations)
    {
      if ((dst_net & d->mask) != d->addr)
	continue;
      if ((d->port_start == 0 && d->port_end == 0) ||
	  (has_port && dst_port_host >= d->port_start &&
	   dst_port_host <= d->port_end))
	return 1;
    }
  return 0;
}

#endif /* __CGNAT_H__ */
