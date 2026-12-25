/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * bng_qos: the per-subscriber QoS library of the session plugins (osvbng
 * ADR 0060 points 1 to 4; context/design/qos.md). It owns a pool of
 * VPP policer_t objects (the policer plugin's struct and its
 * vnet_police_packet inline, configured through that plugin's
 * pol_logical_2_physical resolved at init), a pool of class schedulers
 * (a token-bucket shaper at the session's rate over four
 * strict-priority queues selected by DSCP, CoDel per queue, rfc8289),
 * the counters of both, and the owner rule: which worker a
 * subscriber's stateful QoS lives on. It has no session of its own.
 * bng_ipoe and bng_pppoe carry a policer index per direction and a
 * scheduler index on their session entries, call bng_qos_police from
 * their input and encap nodes and bng_qos_enqueue from their encap
 * nodes after the rewrite; the one node here, bng-qos-dequeue, sends
 * what the schedulers release to interface-output.
 *
 * A session plugin reaches this plugin's main through
 * vlib_get_plugin_symbol at init (bng_qos_get_main below; VPP's own
 * policer.h offers policer_get_main the same way), includes this header
 * for the layout and the inlines, and reads the pools through that
 * pointer on the packet path. Nothing is resolved per packet and no
 * graph arc crosses the plugins on the way in; the dequeue node's arc
 * to interface-output is VPP's. Absent bng_qos, a session plugin
 * polices and shapes nothing and refuses a session add that names a
 * policer or a scheduler.
 *
 * WORKER AFFINITY (required per-plugin statement, see
 * plugins/CLAUDE.md): a policer_t has one writer (vnet_police_packet
 * stores its buckets and last_update_time with plain stores), and a
 * scheduler's queues, tokens and CoDel state have one writer too, so a
 * subscriber's policers and scheduler are written only by the worker
 * bng_qos_owner chose for it at session add, which the session plugin
 * records on the session entry and hands off to from its own nodes'
 * frame queues; the enqueue runs in the session plugin's encap node on
 * that worker and the dequeue in bng-qos-dequeue on that same worker,
 * which polls while the worker owns at least one scheduler. The main
 * thread writes a policer's or a scheduler's configuration under the
 * API barrier; the buckets, the tokens and the queues it leaves alone
 * on a change, and it frees a scheduler's queued buffers only when the
 * scheduler goes. Counters are per thread, or inline on an object one
 * thread writes.
 */

#ifndef __BNG_QOS_H__
#define __BNG_QOS_H__

#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vnet/ip/icmp46_packet.h>
#include <vnet/udp/udp_packet.h>
#include <vnet/tcp/tcp_packet.h>
#include <vlib/log.h>
#include <vlib/unix/plugin.h>
#include <vlib/buffer_node.h>
#include <vppinfra/xxhash.h>
#include <policer/policer.h>

#define BNG_QOS_API_MAJOR 1
#define BNG_QOS_API_MINOR 4

/* The two directions of a session, the index into its policer pair. */
#define BNG_QOS_UP   0
#define BNG_QOS_DOWN 1

/* No policer in a direction, on a session entry and as a set index. */
#define BNG_QOS_NO_POLICER ((u32) ~0)

/* No scheduler on a session entry and as a set index. */
#define BNG_QOS_NO_SCHED ((u32) ~0)

/* A port without a tree in the port owner table, and a scheduler on
 * such a port (ADR 0060 point 5). */
#define BNG_QOS_NO_OWNER ((u16) ~0)
#define BNG_QOS_NO_PORT	 ((u32) ~0)
#define BNG_QOS_NO_GROUP ((u32) ~0)
#define BNG_QOS_NO_GROUP16 ((u16) ~0)

/* A subscriber with no access circuit (1.4), as the sw_if_index of the
 * owner rule and of a scheduler set: a session inside a routed tunnel.
 * Its owner is picked among every worker and its scheduler is on no
 * port, so no tree attaches it. */
#define BNG_QOS_NO_CIRCUIT ((u32) ~0)

/* Where the dequeue sends a released buffer (1.4): out of the port its
 * sw_if_index[VLIB_TX] names, the frame complete, or into the routed
 * path as an IP packet whose ip.adj_index[VLIB_TX] names a load
 * balance, for a session whose frames leave through a tunnel. */
#define BNG_QOS_RELEASE_PORT 0
#define BNG_QOS_RELEASE_IP4  1
#define BNG_QOS_RELEASE_IP6  2

/* The S-VID ranges one group may list (bng_qos.api's fixed array,
 * advertised as max_svlan_ranges). */
#define BNG_QOS_MAX_RANGES 16

/* A child of the port tier is a group or a scheduler attached to the
 * port directly: the ring holds the index with this bit for a group. */
#define BNG_QOS_CHILD_GROUP (1u << 31)

/* The policer types of bng_qos_types.api (ADR 0060 point 1; rfc2698
 * for the two-rate one). */
typedef enum
{
  BNG_QOS_POLICER_NONE = 0,
  BNG_QOS_POLICER_ONE_RATE_TWO_COLOR = 1,
  BNG_QOS_POLICER_TWO_RATE_THREE_COLOR = 2,
} bng_qos_policer_type_t;

/* The actions of bng_qos_types.api, by color. */
typedef enum
{
  BNG_QOS_ACTION_TRANSMIT = 0,
  BNG_QOS_ACTION_DROP = 1,
  BNG_QOS_ACTION_MARK_DSCP = 2,
} bng_qos_action_t;

/*
 * One policer as the control plane states it (the wire's units: kbps
 * and bytes, VPP's xlate.c vocabulary). Kept beside each pool entry so
 * an identical re-add compares equal and changes nothing, and so a
 * dump answers what was asked, not the hardware form.
 */
typedef struct
{
  u8 type;		/* bng_qos_policer_type_t */
  u8 action[NUM_POLICE_RESULTS]; /* bng_qos_action_t per color */
  u8 dscp[NUM_POLICE_RESULTS];
  u8 _pad;
  u32 cir_kbps;
  u32 pir_kbps;
  u32 cb_bytes;
  u32 eb_bytes;
} bng_qos_policer_cfg_t;

/* The class modes of bng_qos_types.api (ADR 0060 point 4), named apart
 * from the generated enum as the policer types are. */
typedef enum
{
  BNG_QOS_MODE_NONE = 0,
  BNG_QOS_MODE_BEST_EFFORT = 1,
  BNG_QOS_MODE_DIFFSERV3 = 2,
  BNG_QOS_MODE_DIFFSERV4 = 3,
} bng_qos_mode_t;

/* The four queues in priority order; the dequeue serves the lowest
 * non-empty index first (TR-178 R-321: a minimum guarantee of zero). */
#define BNG_QOS_N_CLASSES 4
#define BNG_QOS_CLASS_VOICE 0
#define BNG_QOS_CLASS_VIDEO 1
#define BNG_QOS_CLASS_BE    2
#define BNG_QOS_CLASS_BULK  3

/*
 * One scheduler as the control plane states it (the wire's units: kbps,
 * bytes, microseconds), kept beside each pool entry for the compare and
 * the dumps as the policer's is.
 */
typedef struct
{
  u8 mode;	 /* bng_qos_mode_t */
  u8 atm;
  i16 overhead;	 /* bytes added to the L2 length, may be negative */
  u16 mpu;	 /* the least length charged per packet, 0 for none */
  u16 _pad;
  u32 rate_kbps;
  u32 burst_bytes;
  u32 queue_limit_bytes;
  u32 codel_target_us;
  u32 codel_interval_us;
} bng_qos_sched_cfg_t;

/* One class's counters, packets and IP bytes, written by the owner
 * alone (bng_qos_types.api bng_qos_class_counters). */
typedef struct
{
  u64 enqueued_packets;
  u64 enqueued_bytes;
  u64 dequeued_packets;
  u64 dequeued_bytes;
  u64 overflow_packets;
  u64 overflow_bytes;
  u64 codel_packets;
  u64 codel_bytes;
} bng_qos_class_counters_t;

STATIC_ASSERT_SIZEOF (bng_qos_class_counters_t, CLIB_CACHE_LINE_BYTES);

/* One class queue: a singly linked list through the buffers' metadata
 * (bng_qos_buffer_t), head to tail, and what it holds. */
typedef struct
{
  u32 head;	/* ~0 when empty */
  u32 tail;
  u32 bytes;	/* L2 bytes queued, the queue limit's unit */
  u32 packets;
} bng_qos_queue_t;

/* rfc8289 5.2: the per-queue state of one CoDel instance, times in
 * TSC ticks (5.7: an integer time at a resolution finer than a
 * millisecond; 0 is "no time set"). */
typedef struct
{
  u64 first_above_time;
  u64 drop_next;
  u32 count;
  u32 lastcount;
  u8 dropping;
  u8 _pad[7];
} bng_qos_codel_t;

/*
 * The token bucket of a scheduler, a group or a port, in 32.32
 * fixed-point bytes throughout: tokens refilled from the ticks since
 * last at bytes_per_tick, never above burst. The fraction is kept
 * because the owner visits an idle scheduler every main-loop
 * iteration, a few hundred ticks apart, where a slow rate earns well
 * under a byte per visit and a bucket kept in whole bytes would lose
 * most of its rate to rounding (the first rig run released a third of
 * a 100 Mbit/s rate). fill_ticks is how long an empty bucket takes to
 * fill, the bound past which the refill arithmetic is skipped (and
 * could overflow).
 */
typedef struct
{
  u64 last;
  i64 tokens;
  u64 bytes_per_tick_q32;
  u64 fill_ticks;
  u64 burst; /* q32 */
} bng_qos_shaper_t;

/*
 * One scheduler: the shaper and the queues on the first line (every
 * enqueue and dequeue touches it), the four queues on the second, the
 * CoDel instances on the third and fourth, the counter hooks and the
 * place in the port tree on the fifth (touched per sent packet), the
 * class counters on four more, the configuration as given on a last
 * line the main thread alone reads. Per packet it is written by the
 * owner alone; the main thread writes the configuration fields under
 * the barrier (sched_set), and the counters only when it frees the
 * entry.
 */
typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  bng_qos_shaper_t shaper;
  u32 queue_limit;   /* per class, L2 bytes */
  /* The ring the scheduler is active in (a packet queued): the owner's
   * flat ring on a port without a tree, else its group's ring or the
   * port tier's; ~0 when idle. */
  u32 next_active;
  u32 prev_active;
  u16 maxpacket;	   /* the largest frame: rfc8289 4.1's occupancy floor */
  u16 mpu;
  u16 owner;	   /* the worker that enqueues and dequeues here */
  i16 overhead;
  u8 mode;	   /* bng_qos_mode_t, the class map */
  u8 atm;
  u8 _pad0[2];

  CLIB_CACHE_LINE_ALIGN_MARK (cacheline1);
  bng_qos_queue_t q[BNG_QOS_N_CLASSES];

  CLIB_CACHE_LINE_ALIGN_MARK (cacheline2);
  bng_qos_codel_t codel[BNG_QOS_N_CLASSES];

  CLIB_CACHE_LINE_ALIGN_MARK (cacheline4);
  u64 target;	   /* rfc8289 TARGET in ticks */
  u64 interval;	   /* rfc8289 INTERVAL in ticks */
  /* The session plugin's tx counters per family and the session's
   * index in them, so what the dequeue sends is counted on the session
   * and what the queues drop is not (the policer's rule for tx). */
  vlib_combined_counter_main_t *tx[2];
  u32 counter_index;
  /* The place in the port tree (ADR 0060 point 5): the DRR quantum in
   * whichever tier the scheduler hangs from (a millisecond of its
   * rate), the deficit the owner writes, the tree and the group
   * (BNG_QOS_NO_PORT and BNG_QOS_NO_GROUP: the flat ring or the port
   * tier), the port the session's frames leave on and the circuit's
   * outer tag, kept so a tree set later attaches the scheduler, and
   * the owner the session plugin chose, where it lives without a
   * tree. */
  u32 quantum;
  i64 deficit;
  u32 port;
  u32 group;
  u32 port_sw_if_index;
  u16 svid;	   /* 0: the circuit has no fixed outer tag */
  u16 home;

  CLIB_CACHE_LINE_ALIGN_MARK (cacheline5);
  bng_qos_class_counters_t counters[BNG_QOS_N_CLASSES];

  CLIB_CACHE_LINE_ALIGN_MARK (cacheline9);
  bng_qos_sched_cfg_t cfg;
} bng_qos_sched_t;

STATIC_ASSERT_SIZEOF (bng_qos_sched_t, 10 * CLIB_CACHE_LINE_BYTES);

typedef struct
{
  u16 low;
  u16 high;
} bng_qos_vlan_range_t;

/* One S-VLAN group as the control plane states it (bng_qos.api
 * bng_qos_svlan_group): kept on the group for the compare and the
 * dump. A rate of zero is a group with no shaper of its own. */
typedef struct
{
  u32 rate_kbps;
  u32 burst_bytes;
  u32 weight;
  u8 n_ranges;
  u8 _pad[3];
  bng_qos_vlan_range_t ranges[BNG_QOS_MAX_RANGES];
} bng_qos_group_cfg_t;

/*
 * One S-VLAN group of a port tree (TR-101 R-200; ADR 0060 point 5):
 * the middle tier. Its shaper, its DRR record in the port tier and the
 * ring of its active schedulers on the first line (written by the
 * port's owner per packet), its counters and configuration on the
 * rest. The groups of a port are a vec on the port, rebuilt under the
 * barrier when the tree's configuration changes.
 */
typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  bng_qos_shaper_t shaper;
  u32 next;	   /* the port tier's ring; ~0 when no scheduler is active */
  u32 prev;
  i64 deficit;
  u32 quantum;	   /* weight over the port's smallest, in largest frames */
  u32 active_head;   /* the subscriber tier's ring; its head is the cursor */

  CLIB_CACHE_LINE_ALIGN_MARK (cacheline1);
  u64 dequeued_packets;
  u64 dequeued_bytes;
  u32 attached;	   /* schedulers in this group, active or not */
  u8 credited;	   /* the cursor's scheduler holds this turn's quantum */
  u8 shaped;	   /* the group has a rate */
  u8 _pad[2];
  bng_qos_group_cfg_t cfg;
} bng_qos_group_t;

STATIC_ASSERT_SIZEOF (bng_qos_group_t, 3 * CLIB_CACHE_LINE_BYTES);

typedef struct
{
  u32 rate_kbps;
  u32 burst_bytes;
  u32 n_groups;
} bng_qos_port_cfg_t;

/*
 * One port tree (TR-101 R-198; ADR 0060 point 5), keyed by the port's
 * hardware sw_if_index: the root shaper, the port tier's DRR ring of
 * groups and directly attached schedulers (tagged indices,
 * BNG_QOS_CHILD_GROUP), the owner worker that walks it, and the
 * groups. The first line is the owner's per packet; the rest is the
 * main thread's under the barrier and the owner's counters.
 */
typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  bng_qos_shaper_t shaper;
  u32 next_active;   /* the owner's ring of ports; ~0 when nothing is queued */
  u32 prev_active;
  u32 active_head;   /* the port tier's ring; its head is the cursor */
  u32 maxpacket;	   /* the DRR unit: the largest frame the port carries */
  u16 owner;
  u8 credited;	   /* the cursor's child holds this turn's quantum */
  u8 _pad0;
  u32 sw_if_index;

  CLIB_CACHE_LINE_ALIGN_MARK (cacheline1);
  bng_qos_group_t *groups;	 /* vec, cache-line aligned */
  u16 *group_by_svid;	 /* 4096 entries, BNG_QOS_NO_GROUP16 for none */
  u64 dequeued_packets;
  u64 dequeued_bytes;
  u32 attached;	   /* schedulers on this port, in a group or not */
  u32 weight_min;	   /* the quantum's normalizer */
  bng_qos_port_cfg_t cfg;
} bng_qos_port_t;

STATIC_ASSERT_SIZEOF (bng_qos_port_t, 2 * CLIB_CACHE_LINE_BYTES);

/* A worker's view of its schedulers: the flat ring of its tree-less
 * schedulers with a packet queued and the ring of its port trees with
 * one, walked by the dequeue node from their heads, and how many
 * schedulers it owns, which is what keeps the node polling. Written by
 * the owner on the packet path and by the main thread under the
 * barrier. */
typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  u32 active_head;	 /* ~0 when no tree-less scheduler has a packet queued */
  u32 active_port_head; /* ~0 when no port tree has a packet queued */
  u32 n_owned;
} bng_qos_per_thread_t;

/*
 * What a queued buffer carries for the dequeue (rfc8289 5.4: the
 * enqueue timestamp; the queue's link; what the shaper is charged and
 * what the counters count). It lives in the tail of the buffer's
 * opaque2, which nothing between the encap node and the device reads.
 */
typedef struct
{
  u32 next;	/* the next buffer in the class queue, ~0 at the tail */
  u32 wire;	/* the charged length, bytes */
  u64 tstamp;	/* TSC at enqueue */
  u16 ip_len;	/* the IP packet, what the counters count */
  u16 l2_len;	/* the frame as sent, the queue limit's unit */
  u8 class;
  u8 is_ip6;
  u8 release;	/* BNG_QOS_RELEASE_*; the enqueue writes PORT */
  u8 _pad;
} bng_qos_buffer_t;

#define bng_qos_buffer(b) ((bng_qos_buffer_t *) vnet_buffer2 (b)->unused)
STATIC_ASSERT (sizeof (bng_qos_buffer_t) <=
		 sizeof (((vnet_buffer_opaque2_t *) 0)->unused),
	       "bng_qos_buffer_t does not fit the buffer's opaque2 tail");
STATIC_ASSERT (STRUCT_OFFSET_OF (vlib_buffer_t, opaque2) % 8 == 0 &&
		 STRUCT_OFFSET_OF (vnet_buffer_opaque2_t, unused) % 8 == 0,
	       "bng_qos_buffer_t would be misaligned");

/*
 * The destination as the sender addressed it (rfc5508 7.1.1; osvbng
 * ADR 0062 issue 2, context/design/cgnat.md "The errors the UP
 * generates"): a translating peer that rewrote a packet's destination
 * on its way to a subscriber (cgnat-out2in) records the address and
 * port the remote sent to and sets BNG_QOS_ORIGIN_FLAG, and an encap
 * node that answers the packet with an ICMP error (Fragmentation
 * Needed with DF set, Time Exceeded) restores them first, so the
 * error quotes the packet the remote can match to its socket. The
 * record lives in the second eight bytes of the opaque2 tail: the
 * first eight are the translator's own handoff slot and the whole
 * tail becomes bng_qos_buffer_t only when the encap node queues the
 * frame, after its ICMP paths. A port of 0 restores the address alone
 * (a non-first fragment carries no transport header). The flag is set
 * by a translator alone, so a packet that was not translated never
 * carries a stale record. There is no runtime dependency in either
 * direction: the shape is this header's.
 */
typedef struct
{
  ip4_address_t addr;
  u16 port; /* network order; 0 for the address alone */
  u16 _pad;
} bng_qos_origin_t;

#define BNG_QOS_ORIGIN_FLAG VNET_BUFFER_F_AVAIL1
#define bng_qos_origin(b) ((bng_qos_origin_t *) (vnet_buffer2 (b)->unused + 2))
STATIC_ASSERT (sizeof (bng_qos_origin_t) == 8 &&
		 2 * sizeof (u32) + sizeof (bng_qos_origin_t) <=
		   sizeof (((vnet_buffer_opaque2_t *) 0)->unused),
	       "bng_qos_origin_t does not fit beside the translator's slot");

/*
 * Restores a packet's destination from the origin record before an
 * ICMP error is generated about it: the IP header's checksum and the
 * transport's (TCP, UDP with a checksum, an ICMP query's identifier)
 * updated incrementally (rfc1624). The packet is whole and at its IP
 * header; the ICMP paths of the encap nodes are the only callers.
 */
static inline void
bng_qos_origin_restore (vlib_buffer_t *b, ip4_header_t *ip)
{
  bng_qos_origin_t *o = bng_qos_origin (b);
  ip4_address_t old = ip->dst_address;
  ip_csum_t sum = ip->checksum;
  void *l4 = ip4_next_header (ip);

  if (!(b->flags & BNG_QOS_ORIGIN_FLAG))
    return;
  sum = ip_csum_update (sum, old.as_u32, o->addr.as_u32, ip4_header_t,
			dst_address);
  ip->checksum = ip_csum_fold (sum);
  ip->dst_address = o->addr;
  if (o->port == 0 || ip4_get_fragment_offset (ip))
    return;
  if (ip->protocol == IP_PROTOCOL_TCP)
    {
      tcp_header_t *tcp = l4;
      sum = tcp->checksum;
      sum = ip_csum_update (sum, old.as_u32, o->addr.as_u32, ip4_header_t,
			    dst_address);
      sum = ip_csum_update (sum, tcp->dst_port, o->port, tcp_header_t, dst_port);
      tcp->checksum = ip_csum_fold (sum);
      tcp->dst_port = o->port;
    }
  else if (ip->protocol == IP_PROTOCOL_UDP)
    {
      udp_header_t *udp = l4;
      if (udp->checksum)
	{
	  sum = udp->checksum;
	  sum = ip_csum_update (sum, old.as_u32, o->addr.as_u32, ip4_header_t,
				dst_address);
	  sum = ip_csum_update (sum, udp->dst_port, o->port, udp_header_t,
				dst_port);
	  udp->checksum = ip_csum_fold (sum);
	  if (udp->checksum == 0)
	    udp->checksum = 0xffff;
	}
      udp->dst_port = o->port;
    }
  else if (ip->protocol == IP_PROTOCOL_ICMP)
    {
      icmp46_header_t *icmp = l4;
      u16 *id = (u16 *) (icmp + 1);
      sum = icmp->checksum;
      sum = ip_csum_update (sum, *id, o->port, icmp46_header_t, checksum);
      icmp->checksum = ip_csum_fold (sum);
      *id = o->port;
    }
}

typedef int (bng_qos_logical_2_physical_fn_t) (const qos_pol_cfg_params_st *,
					       policer_t *);

/*
 * The control-plane entry points, as a table on the main: a plugin is
 * loaded with its symbols hidden and without RTLD_GLOBAL, so another
 * plugin reaches these through the one pointer it resolved at init
 * (bng_qos_get_main), never by name. Context A, under the barrier.
 */
typedef struct
{
  /* What a set of cfg would answer before anything is touched, so a
   * caller with two policers refuses both or changes both. A type of
   * NONE is 0: nothing to set. */
  int (*policer_check) (const bng_qos_policer_cfg_t *cfg);
  /* The index is BNG_QOS_NO_POLICER for a new object, else the object
   * rewritten in place with its buckets and last update time kept
   * (rule 12; ADR 0060 point 2). A configuration equal to the current
   * one changes nothing. Refused with VNET_API_ERROR_FEATURE_DISABLED
   * without the conversion, INVALID_VALUE for a shape the type does
   * not take, LIMIT_EXCEEDED at the pool's bound. */
  int (*policer_set) (u32 *index, const bng_qos_policer_cfg_t *cfg);
  /* Returns the object and zeroes its counters on every thread (the
   * index is reused). BNG_QOS_NO_POLICER is a no-op. */
  void (*policer_free) (u32 index);
  /* The configuration an index was given; 0 for BNG_QOS_NO_POLICER. */
  const bng_qos_policer_cfg_t *(*policer_config) (u32 index);
  /* The three colors' counters, every thread summed. */
  void (*policer_counters) (u32 index, vlib_counter_t c[NUM_POLICE_RESULTS]);
  /*
   * The owner rule (ADR 0060 point 3), shared by every per-subscriber
   * stateful service: the worker a subscriber's state lives on for
   * both directions, chosen once at session add. The candidates are
   * the workers that serve an RX queue of the hardware interface
   * under sw_if_index (the access circuit's port) on that port's NUMA
   * node; empty, every worker on the node; empty, every worker;
   * without workers, the main thread. The pick is the candidate at
   * seed modulo their count in ascending thread order, the seed being
   * the session's index, so sessions spread round robin over the set.
   * BNG_QOS_NO_CIRCUIT (1.4) is a subscriber with no port: every
   * worker is a candidate.
   */
  u16 (*owner) (u32 sw_if_index, u32 seed);

  /* The scheduler's (ADR 0060 point 4), the policer's shape. A mode of
   * NONE is 0: nothing to set. INVALID_VALUE for a zero rate, burst,
   * limit or target, a target at or above the interval, an overhead
   * or MPU outside the wire's range. */
  int (*sched_check) (const bng_qos_sched_cfg_t *cfg);
  /*
   * BNG_QOS_NO_SCHED in: an entry allocated on the owner with its
   * tokens at the burst and empty queues, and the dequeue node set
   * polling on the owner if this is its first. An index in: the
   * configuration rewritten in place, the tokens clamped to the new
   * burst, the queues and their packets kept, so a rate or shape
   * change loses nothing and no worker sees the scheduler absent
   * (rule 12); an equal configuration changes nothing. The tx counter
   * mains (per family) and the index into them are the session
   * plugin's, incremented on the owner for every packet the dequeue
   * sends; maxpacket is the largest frame the session can queue
   * (rfc8289 5.3: the interface MTU), read once here. The owner is
   * the session's own (ADR 0060 point 3), the scheduler's home; the
   * circuit names the port the session's frames leave on and its
   * outer tag, and when that port carries a tree (point 5) the
   * scheduler is owned by the tree's owner and attached to the group
   * the tag names, or to the port tier, from here with no further
   * call. The session plugin reads the owner that resulted from the
   * port owner table on its packet path (bng_qos_port_owner). A circuit
   * of BNG_QOS_NO_CIRCUIT (1.4) is a session with no port: the
   * scheduler stays on the owner given and shapes the subscriber
   * alone, and its caller marks each queued buffer's release.
   */
  int (*sched_set) (u32 *index, const bng_qos_sched_cfg_t *cfg, u16 owner,
		    vlib_combined_counter_main_t *tx4,
		    vlib_combined_counter_main_t *tx6, u32 counter_index,
		    u32 maxpacket, u32 circuit_sw_if_index);
  /* Unlinks the entry from its owner's ring, frees its queued buffers
   * (counted on the plugin's flushed counter), returns it, and stops
   * the dequeue node on the owner when it was the owner's last.
   * BNG_QOS_NO_SCHED is a no-op. */
  void (*sched_free) (u32 index);
  /* (1.3) Moves a scheduler to another owner (osvbng ADR 0062 point 5:
   * a session whose IPv4 address lands after its add is re-seeded by
   * the address and moves with its policer's writer). One on a port
   * tree stays on the tree's owner (ADR 0060 point 5) and the call
   * changes nothing; one on no tree leaves its old owner's flat ring
   * with its queued packets and joins the new owner's. Under the
   * barrier, as every session change. */
  void (*sched_move) (u32 index, u16 owner);
  /* The configuration an index was given; 0 for BNG_QOS_NO_SCHED. */
  const bng_qos_sched_cfg_t *(*sched_config) (u32 index);
  /* The four classes' counters as the owner wrote them. */
  void (*sched_counters) (u32 index,
			  bng_qos_class_counters_t c[BNG_QOS_N_CLASSES]);
  /* The scheduler's show line (configuration, occupancy, counters),
   * a format function taking the index; through the table because a
   * data symbol of this plugin is as hidden as a function's. */
  format_function_t *format_sched;
} bng_qos_fns_t;

typedef struct
{
  /* The policer objects, one cache line each, main thread writes
   * under the barrier; the owner worker writes the three bucket
   * fields per packet. */
  policer_t *policers;
  /* What each policer was configured as, parallel to the pool; main
   * thread only. */
  bng_qos_policer_cfg_t *configs;
  /* Per policer, per thread, one per color. */
  vlib_combined_counter_main_t counters[NUM_POLICE_RESULTS];

  /* The schedulers, main thread allocates and configures under the
   * barrier, the owner worker writes everything else. */
  bng_qos_sched_t *scheds;
  /* The port trees (ADR 0060 point 5), the same split; found by the
   * port's hardware sw_if_index, main thread only. */
  bng_qos_port_t *ports;
  u32 *port_by_sw_if_index;
  /* The owner of the tree on each port, BNG_QOS_NO_OWNER without one:
   * written under the barrier when a tree is set or deleted, read per
   * shaped packet by the session plugins' encap nodes to find where
   * the session's downstream runs (bng_qos_port_owner). */
  u16 *port_owner_by_sw_if_index;
  /* One per thread, sized at main loop entry. */
  bng_qos_per_thread_t *per_thread;
  /* Buffers freed with the scheduler that held them (sched_free): the
   * entry's own counters go with it, so this is where they show. Main
   * thread only. */
  u64 flushed;

  /* The policer plugin's conversion from kbps and bytes to tokens per
   * period and limits with the scale, resolved at init; NULL when that
   * plugin is not loaded, and then nothing can be configured. */
  bng_qos_logical_2_physical_fn_t *logical_2_physical;

  bng_qos_fns_t fn;

  u32 max_policers;
  u32 max_schedulers;
  u32 max_groups_per_port;
  u32 dequeue_node_index;
  u16 msg_id_base;
  vlib_log_class_t log_class;
  vlib_main_t *vlib_main;
  vnet_main_t *vnet_main;
} bng_qos_main_t;

extern bng_qos_main_t bng_qos_main;
extern vlib_node_registration_t bng_qos_dequeue_node;

/* bng_qos_sched.c: the scheduler's entries in the function table, for
 * bng_qos.c's init; the token bucket arithmetic the groups and ports
 * share; the dequeue node's state following a thread's count. */
void bng_qos_sched_init (bng_qos_main_t *qm);
void bng_qos_shaper_configure (vlib_main_t *vm, bng_qos_shaper_t *sh,
			       u32 rate_kbps, u32 burst_bytes);
void bng_qos_shaper_start (bng_qos_shaper_t *sh, u32 burst_bytes);
void bng_qos_dequeue_state_follow (bng_qos_main_t *qm, u16 owner);

/* bng_qos_port.c: the port trees, this plugin's own binapi (Context
 * A). port_set is the policer's shape (rule 12): a port without a
 * tree gets one and every scheduler on the port moves to its owner
 * with its queued packets; an equal configuration changes nothing; a
 * changed one is rewritten in place with the port's schedulers
 * re-attached. port_del moves them home. Both idempotent. */
int bng_qos_port_set (u32 sw_if_index, const bng_qos_port_cfg_t *cfg,
		      const bng_qos_group_cfg_t *groups);
int bng_qos_port_del (u32 sw_if_index);
/* The tree of a port, 0 for none. */
bng_qos_port_t *bng_qos_port_of (u32 sw_if_index);
/* A scheduler attached to, or detached from, the tree its port holds
 * (bng_qos_sched.c calls these at set and free). */
void bng_qos_sched_attach (bng_qos_main_t *qm, bng_qos_sched_t *s, u32 index,
			   bng_qos_port_t *p);
void bng_qos_sched_detach (bng_qos_main_t *qm, bng_qos_sched_t *s, u32 index);
/* Moves a scheduler to another owner's count, the flat ring and the
 * node states following; the caller detaches it first. */
void bng_qos_sched_move (bng_qos_main_t *qm, bng_qos_sched_t *s, u32 index,
			 u16 owner);
/* The table's sched_move: a tree-less scheduler to another owner's
 * flat ring with its packets, one on a tree left where it is. */
void bng_qos_sched_rehome (u32 index, u16 owner);
void bng_qos_port_init (bng_qos_main_t *qm);

/* The main of a loaded bng_qos, for a session plugin's init; NULL when
 * the plugin is not loaded. Its fn table is the control-plane
 * interface. */
static inline bng_qos_main_t *
bng_qos_get_main (void)
{
  bng_qos_main_t *(*fn) (void) =
    vlib_get_plugin_symbol ("bng_qos_plugin.so", "bng_qos_get_main_fn");
  return fn ? fn () : 0;
}

/*
 * The owner seed of a subscriber with an IPv4 address (osvbng ADR 0062
 * point 5, amending ADR 0060 point 3): a hash of its table and
 * address, so the cgnat plugin's mapping and the session plugins' QoS
 * choose the same worker from the same candidate set and the upstream
 * takes one hop at most. cgnat uses it from its first commit; the
 * session plugins adopt it in vbng #456.
 */
static inline u32
bng_qos_owner_seed (u32 fib_index, u32 ip4_net)
{
  return (u32) clib_xxhash (((u64) fib_index << 32) | ip4_net);
}

/* The places in a queue that hands packets to their owner: 64, VPP's
 * default, for each worker that may write it. With one such share between
 * them all eight workers filled it in a burst, and a box of rate limited
 * subscribers began to lose packets at a third of what it carries. */
static inline u32
bng_qos_handoff_nelts (void)
{
  return clib_min (1024, max_pow2 (64 * clib_max (1, vlib_num_workers ())));
}

/* A session plugin's reads of a policer it may not have (qm NULL when
 * bng_qos is absent, the index BNG_QOS_NO_POLICER for none). */
static inline const bng_qos_policer_cfg_t *
bng_qos_config_of (bng_qos_main_t *qm, u32 index)
{
  return qm ? qm->fn.policer_config (index) : 0;
}

static inline void
bng_qos_counters_of (bng_qos_main_t *qm, u32 index,
		     vlib_counter_t c[NUM_POLICE_RESULTS])
{
  if (qm)
    qm->fn.policer_counters (index, c);
  else
    clib_memset (c, 0, NUM_POLICE_RESULTS * sizeof (c[0]));
}

static inline void
bng_qos_free_of (bng_qos_main_t *qm, u32 index)
{
  if (qm)
    qm->fn.policer_free (index);
}

/* The same for a scheduler the session may not have. */
static inline const bng_qos_sched_cfg_t *
bng_qos_sched_config_of (bng_qos_main_t *qm, u32 index)
{
  return qm ? qm->fn.sched_config (index) : 0;
}

static inline void
bng_qos_sched_counters_of (bng_qos_main_t *qm, u32 index,
			   bng_qos_class_counters_t c[BNG_QOS_N_CLASSES])
{
  if (qm && index != BNG_QOS_NO_SCHED)
    qm->fn.sched_counters (index, c);
  else
    clib_memset (c, 0, BNG_QOS_N_CLASSES * sizeof (c[0]));
}

static inline void
bng_qos_sched_free_of (bng_qos_main_t *qm, u32 index)
{
  if (qm)
    qm->fn.sched_free (index);
}

static inline void
bng_qos_sched_move_of (bng_qos_main_t *qm, u32 index, u16 owner)
{
  if (qm && index != BNG_QOS_NO_SCHED)
    qm->fn.sched_move (index, owner);
}

/* The policer's clock, read once per frame by the caller: TSC ticks in
 * POLICER_TICKS_PER_PERIOD_SHIFT periods (policer.h). */
static_always_inline u64
bng_qos_time_now (void)
{
  return clib_cpu_time_now () >> POLICER_TICKS_PER_PERIOD_SHIFT;
}

typedef enum
{
  BNG_QOS_VERDICT_PASS = 0,
  BNG_QOS_VERDICT_DROP,
  /* The scheduler holds the buffer: not sent, not counted as tx. */
  BNG_QOS_VERDICT_QUEUED,
} bng_qos_verdict_t;

/*
 * The packets a node found off their session's owner, collected
 * through its loop and flushed once to the node's own frame queue
 * (registered for that node at main loop entry), so each re-enters the
 * same node on the owner with its buffer opaque intact. Congestion
 * drops the packet (the caller counts them from the flush's return).
 */
typedef struct
{
  u32 bi[VLIB_FRAME_SIZE];
  u16 ti[VLIB_FRAME_SIZE];
  u32 n;
} bng_qos_handoff_t;

static_always_inline u32
bng_qos_handoff_flush (vlib_main_t *vm, vlib_node_runtime_t *node,
		       u32 fq_index, bng_qos_handoff_t *h)
{
  if (PREDICT_TRUE (h->n == 0))
    return 0;
  return vlib_buffer_enqueue_to_thread (vm, node, fq_index, h->bi, h->ti, h->n,
					1);
}

/* Warm a policer's line beside the session's; the caller prefetches
 * the next packet's. */
static_always_inline void
bng_qos_prefetch_policer (bng_qos_main_t *qm, u32 policer_index)
{
  if (policer_index != BNG_QOS_NO_POLICER)
    CLIB_PREFETCH (qm->policers + policer_index, CLIB_CACHE_LINE_BYTES, STORE);
}

/*
 * Context B, on the policer's owner. Meters ip_len (the IP packet,
 * header included, link headers excluded: rfc2697 and rfc2698 section
 * 2) color-blind (POLICE_CONFORM as the input color, the color-blind
 * branches of rfc2697 and rfc2698 section 3), counts the result's color
 * for this thread, and applies the color's action: TRANSMIT leaves the
 * packet, DROP is the verdict the caller turns into its drop next,
 * MARK_DSCP rewrites the DSCP (rfc2698 section 4: the color in the DS
 * field) in the IPv4 header with the one-word incremental checksum
 * update (rfc1624) or in the IPv6 traffic class, and passes.
 */
static_always_inline bng_qos_verdict_t
bng_qos_police (bng_qos_main_t *qm, u32 policer_index, void *ip, u32 ip_len,
		u64 time, int is_ip6, clib_thread_index_t thread_index)
{
  policer_t *pol = qm->policers + policer_index;
  policer_result_e col = vnet_police_packet (pol, ip_len, POLICE_CONFORM, time);
  qos_action_type_en act = pol->action[col];

  vlib_increment_combined_counter (&qm->counters[col], thread_index,
				   policer_index, 1, ip_len);
  if (PREDICT_TRUE (act == QOS_ACTION_TRANSMIT))
    return BNG_QOS_VERDICT_PASS;
  if (act == QOS_ACTION_DROP)
    return BNG_QOS_VERDICT_DROP;
  if (is_ip6)
    {
      ip6_header_t *ip6 = ip;
      u32 v = clib_net_to_host_u32 (ip6->ip_version_traffic_class_and_flow_label);
      v = (v & ~IP6_PACKET_DSCP_MASK) | ((u32) pol->mark_dscp[col] << 22);
      ip6->ip_version_traffic_class_and_flow_label = clib_host_to_net_u32 (v);
    }
  else
    {
      ip4_header_t *ip4 = ip;
      u8 old = ip4->tos;
      u8 new = (old & ~0xfc) | (pol->mark_dscp[col] << 2);
      ip_csum_t sum = ip_csum_update (ip4->checksum, old, new, ip4_header_t, tos);
      ip4->checksum = ip_csum_fold (sum);
      ip4->tos = new;
    }
  return BNG_QOS_VERDICT_PASS;
}

/*
 * The class map (ADR 0060 point 4; rfc4594 section 2.3, Figure 3), a
 * queue per DSCP per mode. Static in this header so each session
 * plugin's .so carries its own copy: a plugin sees none of another's
 * data symbols. The codepoints are the RFC's: EF 46, CS5 40, AF41 to
 * AF43 34, 36, 38, CS4 32, AF31 to AF33 26, 28, 30, CS3 24, CS1 8;
 * everything else, DF 0, CS6 48, CS2 16, AF2x and AF1x among them, is
 * best effort.
 */
static_always_inline u8
bng_qos_class_of (u8 mode, u8 dscp)
{
  static const u8 diffserv4[64] = {
    [46] = BNG_QOS_CLASS_VOICE, [40] = BNG_QOS_CLASS_VOICE,
    [34] = BNG_QOS_CLASS_VIDEO, [36] = BNG_QOS_CLASS_VIDEO,
    [38] = BNG_QOS_CLASS_VIDEO, [32] = BNG_QOS_CLASS_VIDEO,
    [26] = BNG_QOS_CLASS_VIDEO, [28] = BNG_QOS_CLASS_VIDEO,
    [30] = BNG_QOS_CLASS_VIDEO, [24] = BNG_QOS_CLASS_VIDEO,
    [8] = BNG_QOS_CLASS_BULK,
    /* Every other codepoint. */
    [0] = BNG_QOS_CLASS_BE,	[1] = BNG_QOS_CLASS_BE,	 [2] = BNG_QOS_CLASS_BE,
    [3] = BNG_QOS_CLASS_BE,	[4] = BNG_QOS_CLASS_BE,	 [5] = BNG_QOS_CLASS_BE,
    [6] = BNG_QOS_CLASS_BE,	[7] = BNG_QOS_CLASS_BE,	 [9] = BNG_QOS_CLASS_BE,
    [10] = BNG_QOS_CLASS_BE,	[11] = BNG_QOS_CLASS_BE, [12] = BNG_QOS_CLASS_BE,
    [13] = BNG_QOS_CLASS_BE,	[14] = BNG_QOS_CLASS_BE, [15] = BNG_QOS_CLASS_BE,
    [16] = BNG_QOS_CLASS_BE,	[17] = BNG_QOS_CLASS_BE, [18] = BNG_QOS_CLASS_BE,
    [19] = BNG_QOS_CLASS_BE,	[20] = BNG_QOS_CLASS_BE, [21] = BNG_QOS_CLASS_BE,
    [22] = BNG_QOS_CLASS_BE,	[23] = BNG_QOS_CLASS_BE, [25] = BNG_QOS_CLASS_BE,
    [27] = BNG_QOS_CLASS_BE,	[29] = BNG_QOS_CLASS_BE, [31] = BNG_QOS_CLASS_BE,
    [33] = BNG_QOS_CLASS_BE,	[35] = BNG_QOS_CLASS_BE, [37] = BNG_QOS_CLASS_BE,
    [39] = BNG_QOS_CLASS_BE,	[41] = BNG_QOS_CLASS_BE, [42] = BNG_QOS_CLASS_BE,
    [43] = BNG_QOS_CLASS_BE,	[44] = BNG_QOS_CLASS_BE, [45] = BNG_QOS_CLASS_BE,
    [47] = BNG_QOS_CLASS_BE,	[48] = BNG_QOS_CLASS_BE, [49] = BNG_QOS_CLASS_BE,
    [50] = BNG_QOS_CLASS_BE,	[51] = BNG_QOS_CLASS_BE, [52] = BNG_QOS_CLASS_BE,
    [53] = BNG_QOS_CLASS_BE,	[54] = BNG_QOS_CLASS_BE, [55] = BNG_QOS_CLASS_BE,
    [56] = BNG_QOS_CLASS_BE,	[57] = BNG_QOS_CLASS_BE, [58] = BNG_QOS_CLASS_BE,
    [59] = BNG_QOS_CLASS_BE,	[60] = BNG_QOS_CLASS_BE, [61] = BNG_QOS_CLASS_BE,
    [62] = BNG_QOS_CLASS_BE,	[63] = BNG_QOS_CLASS_BE,
  };
  u8 c = diffserv4[dscp & 63];
  if (mode == BNG_QOS_MODE_DIFFSERV4)
    return c;
  if (mode == BNG_QOS_MODE_DIFFSERV3)
    /* Video folds into voice; best effort and bulk stay. */
    return c == BNG_QOS_CLASS_VIDEO ? BNG_QOS_CLASS_VOICE : c;
  return BNG_QOS_CLASS_BE;
}

/*
 * The owner of the tree on a port, BNG_QOS_NO_OWNER when the port has
 * none: what a session plugin's encap node compares the thread against
 * for a shaped session (ADR 0060 point 5: every scheduler on a port
 * with a tree is the tree owner's). One load from a read-mostly line.
 */
static_always_inline u16
bng_qos_port_owner (bng_qos_main_t *qm, u32 sw_if_index)
{
  if (PREDICT_TRUE (sw_if_index < vec_len (qm->port_owner_by_sw_if_index)))
    return qm->port_owner_by_sw_if_index[sw_if_index];
  return BNG_QOS_NO_OWNER;
}

/*
 * The rings: a doubly linked circle through the entries' own link
 * pair (next at l[0], prev at l[1]), the head being the entry whose
 * turn it is. An entry joins at the tail, behind the head, so it is
 * served after the round in progress; the head moves on by rotation.
 * The three kinds of entry (scheduler, group, port) each carry such a
 * pair, resolved by the ring's own accessor below.
 */
static_always_inline void
bng_qos_ring_insert (u32 *head, u32 idx, u32 *l, u32 *lh, u32 *lt)
{
  if (*head == ~0)
    {
      *head = idx;
      l[0] = l[1] = idx;
      return;
    }
  l[0] = *head;
  l[1] = lh[1];
  lt[0] = idx;
  lh[1] = idx;
}

static_always_inline void
bng_qos_ring_unlink (u32 *head, u32 idx, u32 *l, u32 *ln, u32 *lp)
{
  if (l[0] == idx)
    *head = ~0;
  else
    {
      ln[1] = l[1];
      lp[0] = l[0];
      if (*head == idx)
	*head = l[0];
    }
  l[0] = l[1] = ~0;
}

/* The link pair of a scheduler (the flat ring and a group's ring hold
 * schedulers), of a port tier's child (a group or a scheduler, by the
 * tag), and of a port in its owner's ring. */
static_always_inline u32 *
bng_qos_sched_links (bng_qos_main_t *qm, u32 index)
{
  return &pool_elt_at_index (qm->scheds, index)->next_active;
}

static_always_inline u32 *
bng_qos_child_links (bng_qos_main_t *qm, bng_qos_port_t *p, u32 child)
{
  if (child & BNG_QOS_CHILD_GROUP)
    return &p->groups[child & ~BNG_QOS_CHILD_GROUP].next;
  return bng_qos_sched_links (qm, child);
}

static_always_inline u32 *
bng_qos_port_links (bng_qos_main_t *qm, u32 index)
{
  return &pool_elt_at_index (qm->ports, index)->next_active;
}

/* A scheduler onto a ring of schedulers (the flat ring, a group's). */
static_always_inline void
bng_qos_sched_ring_insert (bng_qos_main_t *qm, u32 *head, u32 index)
{
  u32 *l = bng_qos_sched_links (qm, index);
  if (*head == ~0)
    bng_qos_ring_insert (head, index, l, 0, 0);
  else
    {
      u32 *lh = bng_qos_sched_links (qm, *head);
      bng_qos_ring_insert (head, index, l, lh, bng_qos_sched_links (qm, lh[1]));
    }
}

static_always_inline void
bng_qos_sched_ring_unlink (bng_qos_main_t *qm, u32 *head, u32 index)
{
  u32 *l = bng_qos_sched_links (qm, index);
  bng_qos_ring_unlink (head, index, l, bng_qos_sched_links (qm, l[0]),
		       bng_qos_sched_links (qm, l[1]));
}

static_always_inline void
bng_qos_child_ring_insert (bng_qos_main_t *qm, bng_qos_port_t *p, u32 child)
{
  u32 *l = bng_qos_child_links (qm, p, child);
  if (p->active_head == ~0)
    bng_qos_ring_insert (&p->active_head, child, l, 0, 0);
  else
    {
      u32 *lh = bng_qos_child_links (qm, p, p->active_head);
      bng_qos_ring_insert (&p->active_head, child, l, lh,
			   bng_qos_child_links (qm, p, lh[1]));
    }
}

static_always_inline void
bng_qos_child_ring_unlink (bng_qos_main_t *qm, bng_qos_port_t *p, u32 child)
{
  u32 *l = bng_qos_child_links (qm, p, child);
  bng_qos_ring_unlink (&p->active_head, child, l,
		       bng_qos_child_links (qm, p, l[0]),
		       bng_qos_child_links (qm, p, l[1]));
}

static_always_inline void
bng_qos_port_ring_insert (bng_qos_main_t *qm, u32 *head, u32 index)
{
  u32 *l = bng_qos_port_links (qm, index);
  if (*head == ~0)
    bng_qos_ring_insert (head, index, l, 0, 0);
  else
    {
      u32 *lh = bng_qos_port_links (qm, *head);
      bng_qos_ring_insert (head, index, l, lh, bng_qos_port_links (qm, lh[1]));
    }
}

static_always_inline void
bng_qos_port_ring_unlink (bng_qos_main_t *qm, u32 *head, u32 index)
{
  u32 *l = bng_qos_port_links (qm, index);
  bng_qos_ring_unlink (head, index, l, bng_qos_port_links (qm, l[0]),
		       bng_qos_port_links (qm, l[1]));
}

/*
 * A scheduler with its first queued packet joins the rings up its
 * tree (ADR 0060 point 5): its group's ring or the port tier's, the
 * group into the port tier if the group was idle, the port into the
 * owner's ring of ports if the port was. Runs on the owner (the
 * enqueue's idle-to-active edge) and on the main thread under the
 * barrier (an attach of a scheduler that holds packets).
 */
static_always_inline void
bng_qos_tree_activate (bng_qos_main_t *qm, bng_qos_sched_t *s, u32 index,
		       u16 owner)
{
  bng_qos_port_t *p = pool_elt_at_index (qm->ports, s->port);
  u32 child = index;

  if (s->group != BNG_QOS_NO_GROUP)
    {
      bng_qos_group_t *g = &p->groups[s->group];
      int was_idle = g->active_head == ~0;
      bng_qos_sched_ring_insert (qm, &g->active_head, index);
      if (!was_idle)
	return;
      child = s->group | BNG_QOS_CHILD_GROUP;
    }
  {
    int was_idle = p->active_head == ~0;
    bng_qos_child_ring_insert (qm, p, child);
    if (!was_idle)
      return;
  }
  bng_qos_port_ring_insert (qm, &qm->per_thread[owner].active_port_head,
			    s->port);
}

/* The L2 bytes a scheduler holds over its four queues: rfc8289 4.4's
 * occupancy of the queues sharing one link, and the show's figure. */
static_always_inline u32
bng_qos_sched_bytes (const bng_qos_sched_t *s)
{
  return s->q[0].bytes + s->q[1].bytes + s->q[2].bytes + s->q[3].bytes;
}

/* The length the shaper is charged for a frame (ADR 0060 point 4,
 * overhead compensation): the L2 frame plus the profile's overhead,
 * raised to the MPU, and in whole ATM cells when the line is cells. */
static_always_inline u32
bng_qos_wire_len (const bng_qos_sched_t *s, u32 l2_len)
{
  i32 wire = (i32) l2_len + s->overhead;
  if (wire < (i32) s->mpu)
    wire = s->mpu;
  if (wire < 1)
    wire = 1;
  if (s->atm)
    wire = ((wire + 47) / 48) * 53;
  return (u32) wire;
}

/*
 * Context B, on the scheduler's owner, from the encap node after the
 * rewrite (the buffer's current data is the frame as it will leave;
 * ip points at its IP header). The class from the DSCP; the class's
 * limit refuses the packet as the caller's drop (rfc8289 5.4: a drop
 * at a full buffer is not CoDel's), counted as overflow; else the
 * metadata is written, the buffer linked at the class's tail, the
 * scheduler put on this thread's active ring if it was idle, and the
 * verdict says the buffer is the scheduler's now. The buffer is
 * released to the port; a caller whose frame leaves through the routed
 * path instead writes bng_qos_buffer (b)->release after a QUEUED
 * verdict (the dequeue runs on this same thread, later).
 */
static_always_inline bng_qos_verdict_t
bng_qos_enqueue (bng_qos_main_t *qm, u32 sched_index, vlib_buffer_t *b,
		 u32 bi, const void *ip, u32 ip_len, u32 l2_len, int is_ip6,
		 u64 now, clib_thread_index_t thread_index)
{
  bng_qos_sched_t *s = pool_elt_at_index (qm->scheds, sched_index);
  u8 dscp;
  u8 class;
  bng_qos_queue_t *q;
  bng_qos_buffer_t *m;

  if (is_ip6)
    dscp = ip6_traffic_class_network_order ((const ip6_header_t *) ip) >> 2;
  else
    dscp = ((const ip4_header_t *) ip)->tos >> 2;
  class = bng_qos_class_of (s->mode, dscp);
  q = &s->q[class];
  if (PREDICT_FALSE (q->bytes + l2_len > s->queue_limit))
    {
      s->counters[class].overflow_packets += 1;
      s->counters[class].overflow_bytes += ip_len;
      return BNG_QOS_VERDICT_DROP;
    }
  m = bng_qos_buffer (b);
  m->next = ~0;
  m->wire = bng_qos_wire_len (s, l2_len);
  m->tstamp = now;
  m->ip_len = ip_len;
  m->l2_len = l2_len;
  m->class = class;
  m->is_ip6 = is_ip6;
  m->release = BNG_QOS_RELEASE_PORT;
  if (q->head == ~0)
    q->head = bi;
  else
    bng_qos_buffer (vlib_get_buffer (qm->vlib_main, q->tail))->next = bi;
  q->tail = bi;
  q->bytes += l2_len;
  q->packets += 1;
  s->counters[class].enqueued_packets += 1;
  s->counters[class].enqueued_bytes += ip_len;
  if (s->next_active == ~0)
    {
      /* Idle until now: onto the owner's flat ring, behind the head,
       * or up the port tree when the port has one. */
      if (PREDICT_TRUE (s->port == BNG_QOS_NO_PORT))
	bng_qos_sched_ring_insert (qm, &qm->per_thread[thread_index].active_head,
				   sched_index);
      else
	bng_qos_tree_activate (qm, s, sched_index, thread_index);
    }
  return BNG_QOS_VERDICT_QUEUED;
}

#endif /* __BNG_QOS_H__ */
