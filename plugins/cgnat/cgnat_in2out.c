/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * cgnat-in2out: the inside to outside translation, a feature on the
 * ip4-unicast arc behind the session plugins' input nodes (ADR 0062
 * point 13). The buffer arrives as ip4-input left it, at the IPv4
 * header, with sw_if_index[VLIB_TX] holding the session's table when a
 * session plugin set it (ip4-lookup's own convention), else the
 * interface's table applies. For a PPPoE session the decapsulator
 * leaves the payload to ip4-input, which starts this arc on the
 * circuit's interface: the node is the same for both access protocols.
 *
 * Per packet:
 *
 *   table in no pool               passed uncounted (the NAT-less row)
 *   a fragment                     to ip4-sv-reassembly-custom-next and
 *                                  back here with its datagram's ports
 *                                  in the buffer metadata (rfc4787
 *                                  REQ-14); the visit is on the thread
 *                                  it arrived on, before the owner
 *   (table, source) in no mapping  passed and counted: a subscriber
 *                                  without a pool in a translated table
 *   TTL of 1 or less               passed untranslated and counted: the
 *                                  next hop's rewrite discards it with
 *                                  a Time Exceeded that quotes the
 *                                  packet as the subscriber sent it
 *                                  (rfc5508 7.2; design/cgnat.md
 *                                  reading 3); no session for a probe
 *   mapping on another worker,     passed and counted on the worker it
 *   destination this node's        arrived on: nothing of it is
 *                                  translated, so it needs no owner
 *                                  and must not wait on, or be
 *                                  dropped at, the owner's frame queue
 *                                  (a DHCP RELEASE is sent once)
 *   mapping on another worker      handed to this same node on the
 *                                  owner through the frame queue, the
 *                                  mapping index in the buffer opaque
 *                                  and CGNAT_BUFFER_F_HANDED_OFF set
 *                                  (cgnat.h: why the feature node and
 *                                  not a copy of it)
 *   destination in the pool's      passed untranslated and counted
 *   no-translate set               (rfc6888 REQ-6, 1.2): asked for a
 *                                  flow the session table misses and
 *                                  ahead of the three kinds below,
 *                                  never on the hit path, so a
 *                                  bypassed flow has no session and
 *                                  pays the compare per packet
 *   a protocol without ports       dropped and counted, per pool and
 *                                  per mapping, and answered with ICMP
 *                                  Protocol Unreachable (3, 2) at the
 *                                  mapping's one-per-second bound (ADR
 *                                  0062 point 4)
 *   an ICMP type that is neither   dropped and counted (rfc5508 REQ-10
 *   a query nor an error           b and c, REQ-11)
 *   an ICMP error                  the inner header reverted with the
 *                                  mapping and the outer source
 *                                  translated (rfc5508 4.2.2 REQ-5),
 *                                  nothing refreshed (4.3 REQ-6); a
 *                                  failing checksum or no mapping for
 *                                  the inner packet dropped and counted
 *                                  (REQ-3, REQ-5)
 *   session hit                    source rewritten to the outside
 *                                  address and port, refreshed, counted
 *   none of a flow's kinds (a      passed and counted, before the three
 *   protocol without ports, an     rows above act on it: this node
 *   ICMP type or error),           answers for its own address
 *   destination this node's
 *   session miss, destination this node's (a receive route in the
 *                                  inside table: the gateway, the DHCP
 *                                  server address), the all-ones
 *                                  broadcast or multicast
 *                                  passed and counted: the packet is
 *                                  delivered here, not forwarded, so
 *                                  nothing of it is translated (a DHCP
 *                                  RENEW or RELEASE from the outside
 *                                  address would never match its
 *                                  session; found by tests/36)
 *   session miss                   the limits, the EIM entry (the keyed
 *                                  port), the lazy expiry, the session
 *                                  created; blocks exhausted: dropped,
 *                                  ICMP destination unreachable code 1
 *                                  once a second, the event once a
 *                                  second (rfc6888 REQ-11), nothing
 *                                  evicted
 *   a translated packet whose destination lies in the pool's outside
 *   prefixes (decided at create, flagged on the session)
 *                                  hairpinned (rfc4787 REQ-9, rfc5382
 *                                  REQ-8): with the external source
 *                                  already written it goes to
 *                                  cgnat-out2in-owner on the
 *                                  destination block's owner, here by
 *                                  the named next or elsewhere by the
 *                                  out2in frame queue
 *
 * Context B. Single loop with the next packet's header and the owner
 * table's bucket prefetched, and the session bucket. A handed-off
 * packet skips the table checks and the owner table: the sender
 * resolved them, and the flag is cleared here so nothing downstream
 * reads it.
 */

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/feature/feature.h>
#include <vnet/ip/ip4_packet.h>
#include <vnet/ip/icmp46_packet.h>
#include <vnet/ip/icmp4.h>
#include <vnet/fib/ip4_fib.h>
#include <vnet/dpo/load_balance.h>

#include <cgnat/cgnat.h>
#include <cgnat/cgnat_session.h>
#include <cgnat/cgnat_icmp.h>

typedef struct
{
  u32 fib_index;
  ip4_address_t src, outside;
  u16 src_port, outside_port;
  u8 action;
} cgnat_in2out_trace_t;

typedef enum
{
  ACTION_TRANSLATED,
  ACTION_CREATED,
  ACTION_NATLESS_TABLE,
  ACTION_NO_MAPPING,
  ACTION_HANDOFF,
  ACTION_PORTLESS,
  ACTION_EXHAUSTED,
  ACTION_LIMIT,
  ACTION_RATE,
  ACTION_CAPACITY,
  ACTION_LOCAL,
  ACTION_TTL,
  ACTION_FRAGMENT,
  ACTION_ICMP_OTHER,
  ACTION_ICMP_ERROR,
  ACTION_ICMP_ERROR_INVALID,
  ACTION_ICMP_ERROR_NO_MAPPING,
  ACTION_HAIRPIN,
  ACTION_HAIRPIN_UNMAPPED,
  ACTION_BYPASSED,
  ACTION_UNMAPPED_DROP,
} cgnat_in2out_action_t;

static const char *action_names[] = {
  "translated",
  "translated, session created",
  "passed, table in no pool",
  "passed, no mapping for the source",
  "handed to the owner",
  "dropped, protocol without ports",
  "dropped, ports exhausted",
  "dropped, session limit",
  "dropped, rate limit",
  "dropped, worker capacity",
  "passed, destined to this node",
  "passed untranslated, TTL 1 or less",
  "to the shallow reassembly",
  "dropped, ICMP type not translated",
  "ICMP error translated",
  "dropped, ICMP error not usable",
  "dropped, ICMP error about no mapping",
  "hairpinned to the destination's owner",
  "dropped, hairpin destination unmapped",
  "passed untranslated, no-translate destination",
  "dropped, no mapping for the source, drop-unmapped interface",
};

/* A destination this node delivers to itself rather than forwards: a
 * receive route in the inside table (the subscriber's gateway, the
 * DHCP server address, a loopback), the all-ones broadcast, multicast.
 * Asked only for a flow the session tables miss, so the FIB walk is
 * off the hit path; a flow to this node never gets a session and pays
 * it per packet, which DHCP's few packets a lease can afford. */
static_always_inline int
cgnat_dst_is_local (u32 fib_index, const ip4_address_t *dst)
{
  const load_balance_t *lb;
  const dpo_id_t *dpo;
  if (PREDICT_FALSE (dst->as_u32 == 0xffffffff ||
		     ip4_address_is_multicast (dst)))
    return 1;
  lb = load_balance_get (ip4_fib_forwarding_lookup (fib_index, dst));
  dpo = load_balance_get_bucket_i (lb, 0);
  return lb->lb_n_buckets == 1 && dpo->dpoi_type == DPO_RECEIVE;
}

/* Whether cgnat_dst_is_local is worth asking before a handoff: the
 * broadcast, multicast, or one of the table's interface addresses
 * (cgnat.h cgnat_local_t). A transit packet answers no from one word. */
static_always_inline int
cgnat_dst_may_be_local (cgnat_main_t *cm, u32 fib_index,
			const ip4_address_t *dst)
{
  const cgnat_local_t *l;
  if (PREDICT_FALSE (dst->as_u32 == 0xffffffff ||
		     ip4_address_is_multicast (dst)))
    return 1;
  if (PREDICT_FALSE (fib_index >= vec_len (cm->local_by_fib)))
    return 0;
  l = &cm->local_by_fib[fib_index];
  if (PREDICT_TRUE (!(l->filter & cgnat_local_bit (dst->as_u32))))
    return 0;
  for (u32 i = 0; i < vec_len (l->addrs); i++)
    if (l->addrs[i] == dst->as_u32)
      return 1;
  return 0;
}

static u8 *
format_cgnat_in2out_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  cgnat_in2out_trace_t *t = va_arg (*args, cgnat_in2out_trace_t *);
  s = format (s, "cgnat-in2out table %u %U:%u", t->fib_index,
	      format_ip4_address, &t->src, clib_net_to_host_u16 (t->src_port));
  if (t->action <= ACTION_CREATED || t->action == ACTION_HAIRPIN)
    s = format (s, " as %U:%u", format_ip4_address, &t->outside,
		clib_net_to_host_u16 (t->outside_port));
  return format (s, ": %s", action_names[t->action]);
}

#define foreach_cgnat_in2out_error                                            \
  _ (TRANSLATED, translated, INFO, "translated")                              \
  _ (CREATED, created, INFO, "session created")                               \
  _ (NATLESS, natless, INFO, "passed, table in no pool")                      \
  _ (NO_MAPPING, no_mapping, INFO, "passed, no mapping for the source")       \
  _ (HANDOFF, handoff, INFO, "handed to the owner")                           \
  _ (HANDOFF_CONGESTION, handoff_congestion, ERROR,                           \
     "dropped, the owner's frame queue is full")                              \
  _ (PORTLESS, portless, ERROR, "dropped, protocol without ports")            \
  _ (PORTLESS_ICMP, portless_icmp, INFO,                                      \
     "ICMP protocol unreachable sent for a protocol without ports")           \
  _ (EXHAUSTED, exhausted, ERROR, "dropped, the mapping's ports exhausted")   \
  _ (ICMP_SENT, icmp_sent, INFO, "ICMP destination unreachable code 1 sent") \
  _ (LIMIT, session_limit, ERROR, "dropped, sessions per subscriber")         \
  _ (RATE, rate_limit, ERROR, "dropped, session rate per subscriber")         \
  _ (CAPACITY, capacity, ERROR, "dropped, the worker's session pool is full") \
  _ (LOCAL, local, INFO, "passed, destined to this node")                     \
  _ (TTL, ttl_passed, INFO, "passed untranslated, TTL 1 or less")             \
  _ (FRAGMENT, fragment, INFO, "fragment to the shallow reassembly")          \
  _ (ICMP_OTHER, icmp_unsupported, ERROR,                                     \
     "dropped, ICMP type neither query nor error")                            \
  _ (ICMP_ERROR, icmp_error, INFO, "ICMP error translated")                   \
  _ (ICMP_ERROR_INVALID, icmp_error_invalid, ERROR,                           \
     "dropped, ICMP error with a bad checksum or no usable inner packet")     \
  _ (ICMP_ERROR_NO_MAPPING, icmp_error_no_mapping, ERROR,                     \
     "dropped, ICMP error about a packet with no mapping")                    \
  _ (HAIRPIN, hairpin, INFO, "hairpinned on this worker")                     \
  _ (HAIRPIN_HANDOFF, hairpin_handoff, INFO,                                  \
     "hairpinned to the destination's owner")                                 \
  _ (HAIRPIN_UNMAPPED, hairpin_unmapped, ERROR,                               \
     "dropped, hairpin destination block has no mapping")                     \
  _ (BYPASSED, bypassed, INFO, "passed untranslated, no-translate destination") \
  _ (UNMAPPED_DROP, unmapped_drop, ERROR,                                      \
     "dropped, no mapping for the source, drop-unmapped interface")

typedef enum
{
#define _(f, n, s, d) CGNAT_IN2OUT_ERROR_##f,
  foreach_cgnat_in2out_error
#undef _
    CGNAT_IN2OUT_N_ERROR,
} cgnat_in2out_error_t;

static vlib_error_desc_t cgnat_in2out_error_counters[] = {
#define _(f, n, s, d) { #n, d, VL_COUNTER_SEVERITY_##s },
  foreach_cgnat_in2out_error
#undef _
};

typedef enum
{
  CGNAT_IN2OUT_NEXT_DROP,
  CGNAT_IN2OUT_NEXT_ICMP_ERROR,
  CGNAT_IN2OUT_NEXT_SV_REASS,
  CGNAT_IN2OUT_NEXT_OUT2IN_OWNER,
  CGNAT_IN2OUT_N_NEXT,
} cgnat_in2out_next_t;

static_always_inline u32
fib_of (vlib_buffer_t *b)
{
  u32 fib = vnet_buffer (b)->sw_if_index[VLIB_TX];
  if (fib != ~0)
    return fib;
  return vec_elt (ip4_main.fib_index_by_sw_if_index,
		  vnet_buffer (b)->sw_if_index[VLIB_RX]);
}

static_always_inline void
prefetch_owner (cgnat_main_t *cm, vlib_buffer_t *b)
{
  ip4_header_t *ip = vlib_buffer_get_current (b);
  clib_bihash_kv_8_8_t kv;
  kv.key = cgnat_owner_key (fib_of (b), ip->src_address.as_u32);
  clib_bihash_prefetch_bucket_8_8 (&cm->owner_table,
				   clib_bihash_hash_8_8 (&kv));
}

/* The next packet's session slot. The EIM bucket is not prefetched
 * for a miss: measured, it moved the create row by 3 percent and the
 * hit row by 10 (the create is the two table adds, not the lookup). */
static_always_inline void
prefetch_session (cgnat_per_thread_t *pt, vlib_buffer_t *b)
{
  ip4_header_t *ip = vlib_buffer_get_current (b);
  cgnat_ports_t *ports = ip4_next_header (ip);
  u64 key[2];
  cgnat_in2out_key (key, fib_of (b), cgnat_proto_of (ip->protocol),
		    ip->src_address.as_u32, ports->src_port,
		    ip->dst_address.as_u32, ports->dst_port);
  cgnat_table_prefetch (&pt->in2out_table, cgnat_table_hash (key));
}

/* One ICMP error to the subscriber at the mapping's bound (one per
 * second, Brandon 2026-11-21: the exhaustion reply's, shared by the
 * portless refusal). Returns whether it is sent. */
static_always_inline int
icmp_to_subscriber (cgnat_mapping_t *m, vlib_buffer_t *b, u8 type, u8 code,
		    f64 now)
{
  if (now - m->last_icmp_at < 1.0)
    return 0;
  m->last_icmp_at = now;
  vnet_buffer (b)->sw_if_index[VLIB_TX] = ~0;
  icmp4_error_set_vnet_buffer (b, type, code, 0);
  return 1;
}

/* The slow path on the owner: a session for a flow the tables miss.
 * Returns the session or 0 with the action set. */
static_always_inline cgnat_session_t *
in2out_slow (cgnat_main_t *cm, cgnat_per_thread_t *pt, cgnat_pool_t *p,
	     u32 pool_index, cgnat_mapping_t *m, u32 mapping_index,
	     ip4_header_t *ip, u8 proto, u16 src_port, u16 dst_port, f64 now,
	     u8 *action)
{
  cgnat_pool_counters_t *c = &pt->counters[pool_index];
  cgnat_session_t *s, *old0, *old1 = 0;
  cgnat_eim_t *e;
  u32 eim_index, lru, hairpin_prefix;
  u8 tcp_state = 0;

  if (m->n_sessions >= m->max_sessions)
    {
      m->session_limit_drops++;
      c->session_limit_drops++;
      *action = ACTION_LIMIT;
      return 0;
    }
  if (m->rate_limit)
    {
      /* A token bucket of one second's new sessions, refilled whole
       * each second (rfc6888 REQ-4 c, REQ-5). */
      if (now >= m->rate_refill_at)
	{
	  m->rate_tokens = m->rate_limit;
	  m->rate_refill_at = now + 1;
	}
      if (m->rate_tokens == 0)
	{
	  m->rate_limit_drops++;
	  c->rate_limit_drops++;
	  *action = ACTION_RATE;
	  return 0;
	}
      m->rate_tokens--;
    }
  /* The create's order (ADR 0064; design/cgnat.md, the fifth section):
   * the expired sessions are named and their lines asked for, the
   * flow's endpoint is looked up and the new session's out2in slot
   * asked for, and the frees run with their lines on the way. The
   * frees come before the port take as before: an expired session's
   * port is the one its flow's successor is given, and an entry the
   * free empties is found again or taken fresh below. */
  lru = cgnat_lru_of (proto, CGNAT_TCP_ESTABLISHED);
  old0 = cgnat_lru_expired (pt, p, pool_index, lru, now);
  if (proto == CGNAT_PROTO_TCP)
    old1 = cgnat_lru_expired (pt, p, pool_index, CGNAT_LRU_TCP_TRANSITORY, now);
  e = cgnat_eim_find (pt, m, proto, src_port, &eim_index);
  if (e)
    {
      u64 key[2];
      cgnat_out2in_key (key, proto, e->outside.as_u32, e->outside_port,
			ip->dst_address.as_u32, dst_port);
      cgnat_table_prefetch (&pt->out2in_table, cgnat_table_hash (key));
    }
  if (old0)
    cgnat_session_free (pt, p, old0, now, 1);
  if (old1)
    cgnat_session_free (pt, p, old1, now, 1);
  e = cgnat_eim_get (pt, p, m, mapping_index, proto, src_port, now, &eim_index);
  if (!e)
    {
      m->port_exhaustion_drops++;
      c->port_exhaustion_drops++;
      *action = ACTION_EXHAUSTED;
      return 0;
    }
  if (proto == CGNAT_PROTO_TCP && cgnat_has_l4 (ip))
    {
      tcp_header_t *tcp = ip4_next_header (ip);
      /* An outbound SYN opens; any other outbound segment is the
       * mid-stream pickup (rfc7857 2, ADR 0062 points 7 and 11). */
      tcp_state = tcp_syn (tcp) && !tcp_ack (tcp) ? CGNAT_TCP_TRANS_OUT :
						    CGNAT_TCP_ESTABLISHED;
    }
  else if (proto == CGNAT_PROTO_TCP)
    tcp_state = CGNAT_TCP_ESTABLISHED;
  s = cgnat_session_create (pt, p, pool_index, m, mapping_index, e, eim_index,
			    ip->dst_address, dst_port, proto, tcp_state,
			    0 /* outbound */, now);
  if (!s)
    {
      if (e->n_sessions == 0)
	cgnat_eim_free (pt, p, m, e, 1, now);
      c->capacity_drops++;
      *action = ACTION_CAPACITY;
      return 0;
    }
  /* The hairpin decision once per flow (rfc4787 REQ-9): a destination
   * inside the pool's outside prefixes is another subscriber's
   * translated address, and the hit path reads the flag alone. */
  hairpin_prefix = cgnat_pool_prefix_of (p, ip->dst_address.as_u32);
  if (PREDICT_FALSE (hairpin_prefix != ~0))
    {
      s->flags |= CGNAT_SESSION_F_HAIRPIN;
      s->hairpin_prefix = hairpin_prefix;
    }
  *action = ACTION_CREATED;
  return s;
}

/*
 * An ICMP error from the subscriber (rfc5508 4.2.2 REQ-5), on the
 * owner: the inner packet is one the subscriber received, so its
 * destination is this mapping's inside endpoint and the EIM entry of
 * (table, inner protocol, inside address, inner destination port)
 * gives the outside endpoint to revert it to; the outer source becomes
 * the mapping's outside address. Nothing is refreshed (4.3 REQ-6).
 * Returns the action; the caller routes a hairpinned error on.
 */
static_always_inline u8
in2out_error (cgnat_main_t *cm, cgnat_per_thread_t *pt, cgnat_pool_t *p,
	      u32 pool_index, cgnat_mapping_t *m, vlib_buffer_t *b,
	      ip4_header_t *ip, void *l4, u16 *outside_port)
{
  cgnat_pool_counters_t *c = &pt->counters[pool_index];
  cgnat_icmp_error_t err;
  clib_bihash_kv_16_8_t kv;
  cgnat_eim_t *e;
  u8 proto;

  if (!cgnat_icmp_error_parse (b, ip, l4, &err))
    {
      c->icmp_unsupported_drops++;
      return ACTION_ICMP_ERROR_INVALID;
    }
  proto = cgnat_proto_of (err.inner_proto);
  if (err.inner->dst_address.as_u32 != m->inside.as_u32 ||
      proto == CGNAT_N_PROTO)
    {
      c->icmp_error_no_mapping_drops++;
      return ACTION_ICMP_ERROR_NO_MAPPING;
    }
  cgnat_eim_key (&kv, m->fib_index, proto, m->inside.as_u32,
		 err.inner_dst_port);
  if (clib_bihash_search_inline_16_8 (&pt->eim_table, &kv))
    {
      c->icmp_error_no_mapping_drops++;
      return ACTION_ICMP_ERROR_NO_MAPPING;
    }
  e = pool_elt_at_index (pt->eims, (u32) kv.value);
  cgnat_icmp_error_revert_inside (ip, &err, e->outside, e->outside_port);
  *outside_port = err.inner_src_port;
  c->icmp_errors_translated++;
  return ACTION_ICMP_ERROR;
}

/* A refusal's event to the control plane (cgnat.api cgnat_event, 1.3),
 * on the mapping's one-per-second clock whichever reason last used it.
 * Off the node body on purpose: with the second raise written inline
 * the node's code layout moved and the pass rows (ttl-pass, bypass)
 * paid 10 to 20 clocks on both hardware hosts with nothing on their
 * path changed (docs/PERF.md, 1.3), so both raises are one cold call. */
static void __attribute__ ((noinline))
refusal_event (cgnat_per_thread_t *pt, u32 pool_index, cgnat_mapping_t *m,
	       cgnat_pool_t *p, u8 reason, u8 ip_proto, f64 now)
{
  if (now - m->last_event_at < 1.0)
    return;
  m->last_event_at = now;
  pt->counters[pool_index].events_sent++;
  cgnat_event_send (m->fib_index, m->inside, p->pool_id, reason, ip_proto);
}

VLIB_NODE_FN (cgnat_in2out_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  cgnat_main_t *cm = &cgnat_main;
  clib_thread_index_t thread_index = vm->thread_index;
  cgnat_per_thread_t *pt = &cm->per_thread[thread_index];
  u32 n_left_from, *from, *to_next, next_index;
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b = bufs;
  u32 counts[CGNAT_IN2OUT_N_ERROR] = { 0 };
  bng_qos_handoff_t ho = { .n = 0 }, ho_o2i = { .n = 0 };
  f64 now = vlib_time_now (vm);

  from = vlib_frame_vector_args (frame);
  n_left_from = frame->n_vectors;
  vlib_get_buffers (vm, from, bufs, n_left_from);
  next_index = node->cached_next_index;

  while (n_left_from > 0)
    {
      u32 n_left_to_next;
      vlib_get_next_frame (vm, node, next_index, to_next, n_left_to_next);

      while (n_left_from > 0 && n_left_to_next > 0)
	{
	  vlib_buffer_t *b0 = b[0];
	  u32 bi0 = from[0];
	  u32 next0 = CGNAT_IN2OUT_NEXT_DROP;
	  ip4_header_t *ip0 = vlib_buffer_get_current (b0);
	  void *l40 = ip4_next_header (ip0);
	  u32 fib0, mapping_index0 = ~0, pool_index0 = ~0;
	  u16 owner0 = ~0, o2i_owner0 = ~0, src_port0 = 0, dst_port0 = 0;
	  u8 action0, error0, proto0;
	  cgnat_mapping_t *m0 = 0;
	  cgnat_pool_t *p0 = 0;
	  cgnat_session_t *s0 = 0;
	  cgnat_kind_t kind0;
	  u64 key0[2], value0;

	  if (PREDICT_TRUE (n_left_from >= 3))
	    {
	      vlib_prefetch_buffer_header (b[2], LOAD);
	      CLIB_PREFETCH (b[2]->data, CLIB_CACHE_LINE_BYTES, LOAD);
	    }
	  if (PREDICT_TRUE (n_left_from >= 2))
	    {
	      /* The header was prefetched a packet ago, so the flag
	       * read is free; a handed-off packet needs no owner bucket. */
	      if (PREDICT_TRUE (!(b[1]->flags & CGNAT_BUFFER_F_HANDED_OFF)))
		prefetch_owner (cm, b[1]);
	      prefetch_session (pt, b[1]);
	    }

	  from += 1;
	  b += 1;
	  n_left_from -= 1;
	  to_next[0] = bi0;
	  to_next += 1;
	  n_left_to_next -= 1;

	  fib0 = fib_of (b0);
	  if (PREDICT_TRUE (!(b0->flags & CGNAT_BUFFER_F_HANDED_OFF)))
	    {
	      clib_bihash_kv_8_8_t okv0;
	      if (!clib_bitmap_get (cm->inside_fib_bitmap, fib0))
		{
		  vnet_feature_next (&next0, b0);
		  action0 = ACTION_NATLESS_TABLE;
		  error0 = CGNAT_IN2OUT_ERROR_NATLESS;
		  goto done;
		}
	      /* A fragment visits the shallow reassembly on the thread
	       * it arrived on, before anything keys on its ports; it
	       * comes back here flagged, with the datagram's ports in
	       * the metadata (rfc4787 REQ-14). */
	      if (PREDICT_FALSE (ip4_is_fragment (ip0) &&
				 !(b0->flags & CGNAT_BUFFER_F_REASSEMBLED)))
		{
		  b0->flags |= CGNAT_BUFFER_F_REASSEMBLED;
		  vnet_buffer (b0)->ip.reass.next_index = cm->sv_reass_next_in2out;
		  next0 = CGNAT_IN2OUT_NEXT_SV_REASS;
		  action0 = ACTION_FRAGMENT;
		  error0 = CGNAT_IN2OUT_ERROR_FRAGMENT;
		  goto done;
		}
	      okv0.key = cgnat_owner_key (fib0, ip0->src_address.as_u32);
	      if (clib_bihash_search_inline_8_8 (&cm->owner_table, &okv0))
		{
		  /* The routed inside interface of a translator without
		   * session plugins drops a source with no mapping (osvbng
		   * design/cgnat.md, the fourth section): an untranslated
		   * private source must not reach the core. An access
		   * circuit passes it, the NAT-less subscriber of an N:1
		   * circuit. Read on the miss alone. */
		  if (PREDICT_FALSE (clib_bitmap_get (
			cm->drop_unmapped_by_sw_if_index,
			vnet_buffer (b0)->sw_if_index[VLIB_RX])))
		    {
		      /* What the node itself receives passes: the router
		       * on the inside link talks BGP to this address, the
		       * hosts ping their gateway. */
		      if (cgnat_dst_is_local (fib0, &ip0->dst_address))
			{
			  vnet_feature_next (&next0, b0);
			  action0 = ACTION_LOCAL;
			  error0 = CGNAT_IN2OUT_ERROR_LOCAL;
			  goto done;
			}
		      next0 = CGNAT_IN2OUT_NEXT_DROP;
		      action0 = ACTION_UNMAPPED_DROP;
		      error0 = CGNAT_IN2OUT_ERROR_UNMAPPED_DROP;
		      goto done;
		    }
		  vnet_feature_next (&next0, b0);
		  action0 = ACTION_NO_MAPPING;
		  error0 = CGNAT_IN2OUT_ERROR_NO_MAPPING;
		  goto done;
		}
	      /* A packet that expires at the next hop is passed as the
	       * subscriber sent it (rfc5508 7.2; design/cgnat.md
	       * reading 3): the Time Exceeded then quotes that packet
	       * and no session is made for a probe. */
	      if (PREDICT_FALSE (ip0->ttl <= 1))
		{
		  vnet_feature_next (&next0, b0);
		  action0 = ACTION_TTL;
		  error0 = CGNAT_IN2OUT_ERROR_TTL;
		  goto done;
		}
	      mapping_index0 = (u32) okv0.value;
	      if (PREDICT_FALSE ((okv0.value >> 32) != thread_index))
		{
		  /* What this node delivers to itself needs nothing of
		   * the owner, so it does not cross to it: a frame queue
		   * drops when it is full, and a stop of 50,000
		   * subscribers put half their DHCPRELEASEs through one,
		   * which left the sessions of the 31 to 48 it dropped
		   * to their leases (osvbng tests/55-scale-mlx5). The
		   * FIB is asked only for an address that is one of the
		   * table's own (cgnat.h cgnat_local_t). */
		  if (PREDICT_FALSE (
			cgnat_dst_may_be_local (cm, fib0, &ip0->dst_address) &&
			cgnat_dst_is_local (fib0, &ip0->dst_address)))
		    {
		      vnet_feature_next (&next0, b0);
		      action0 = ACTION_LOCAL;
		      error0 = CGNAT_IN2OUT_ERROR_LOCAL;
		      goto done;
		    }
		  owner0 = okv0.value >> 32;
		  cgnat_buffer (b0)->index = mapping_index0;
		  b0->flags |= CGNAT_BUFFER_F_HANDED_OFF;
		  action0 = ACTION_HANDOFF;
		  error0 = CGNAT_IN2OUT_ERROR_HANDOFF;
		  goto done;
		}
	    }
	  else
	    {
	      b0->flags &= ~CGNAT_BUFFER_F_HANDED_OFF;
	      mapping_index0 = cgnat_buffer (b0)->index;
	    }

	  m0 = pool_elt_at_index (pt->mappings, mapping_index0);
	  pool_index0 = m0->pool_index;
	  p0 = pool_elt_at_index (cm->pools, pool_index0);
	  kind0 = cgnat_classify (b0, ip0, l40, &src_port0, &dst_port0);
	  if (PREDICT_FALSE (kind0 != CGNAT_KIND_FLOW))
	    {
	      /* To this node itself: passed, as it is on a worker that
	       * is not the owner (above), so what happens to a packet
	       * does not depend on the worker it arrived on. The node
	       * answers for its own address: a port unreachable a
	       * subscriber returns to this node's traceroute was
	       * dropped here for want of a mapping of the inner
	       * packet, which is this node's own. */
	      if (PREDICT_FALSE (cgnat_dst_is_local (fib0, &ip0->dst_address)))
		{
		  vnet_feature_next (&next0, b0);
		  action0 = ACTION_LOCAL;
		  error0 = CGNAT_IN2OUT_ERROR_LOCAL;
		  goto done;
		}
	      /* The no-translate set first (rfc6888 REQ-6): a traceroute
	       * probe's error, a GRE tunnel or an ICMP type this node
	       * does not translate, to the ISP's own server, is passed as
	       * sent, not refused; an entry with a port range matches no
	       * packet without a transport port. */
	      if (PREDICT_FALSE (vec_len (p0->destinations) &&
				 cgnat_bypass_match (p0, ip0->dst_address.as_u32,
						     0, 0)))
		{
		  vnet_feature_next (&next0, b0);
		  pt->counters[pool_index0].bypassed++;
		  action0 = ACTION_BYPASSED;
		  error0 = CGNAT_IN2OUT_ERROR_BYPASSED;
		  goto done;
		}
	      switch (kind0)
		{
		case CGNAT_KIND_PORTLESS:
		  /* The portless refusal (ADR 0062 point 4; rfc6888
		   * REQ-1's list): dropped, counted per pool and per
		   * mapping, ICMP Protocol Unreachable at the bound. */
		  pt->counters[pool_index0].portless_drops++;
		  m0->portless_drops++;
		  action0 = ACTION_PORTLESS;
		  error0 = CGNAT_IN2OUT_ERROR_PORTLESS;
		  if (icmp_to_subscriber (
			m0, b0, ICMP4_destination_unreachable,
			ICMP4_destination_unreachable_protocol_unreachable, now))
		    {
		      next0 = CGNAT_IN2OUT_NEXT_ICMP_ERROR;
		      error0 = CGNAT_IN2OUT_ERROR_PORTLESS_ICMP;
		      pt->counters[pool_index0].icmp_errors_sent++;
		    }
		  goto done;
		case CGNAT_KIND_ICMP_OTHER:
		  pt->counters[pool_index0].icmp_unsupported_drops++;
		  action0 = ACTION_ICMP_OTHER;
		  error0 = CGNAT_IN2OUT_ERROR_ICMP_OTHER;
		  goto done;
		case CGNAT_KIND_ERROR:
		  {
		    u16 inner_src_port0 = 0;
		    action0 = in2out_error (cm, pt, p0, pool_index0, m0, b0, ip0,
					    l40, &inner_src_port0);
		    if (action0 != ACTION_ICMP_ERROR)
		      {
			error0 = action0 == ACTION_ICMP_ERROR_INVALID ?
				   CGNAT_IN2OUT_ERROR_ICMP_ERROR_INVALID :
				   CGNAT_IN2OUT_ERROR_ICMP_ERROR_NO_MAPPING;
			goto done;
		      }
		    error0 = CGNAT_IN2OUT_ERROR_ICMP_ERROR;
		    /* A hairpinned error (rfc5508 5 REQ-7): the outer
		     * destination is another subscriber's outside
		     * address, whose owner is the block of the inner
		     * source port, and out2in's error path there sets
		     * the outer destination to that subscriber. */
		    {
		      u32 pfx0 = cgnat_pool_prefix_of (p0, ip0->dst_address.as_u32);
		      if (PREDICT_TRUE (pfx0 == ~0))
			{
			  vnet_feature_next (&next0, b0);
			  goto done;
			}
		      o2i_owner0 = cgnat_block_owner (
			p0, pfx0, ip0->dst_address.as_u32,
			clib_net_to_host_u16 (inner_src_port0));
		      goto hairpin;
		    }
		  }
		default:
		  /* CGNAT_KIND_FRAGMENT: unreachable, the fragment
		   * visited the reassembly before the owner table. */
		  action0 = ACTION_PORTLESS;
		  error0 = CGNAT_IN2OUT_ERROR_PORTLESS;
		  goto done;
		}
	    }
	  proto0 = cgnat_proto_of (ip0->protocol);
	  cgnat_in2out_key (key0, fib0, proto0, ip0->src_address.as_u32,
			    src_port0, ip0->dst_address.as_u32, dst_port0);
	  value0 =
	    cgnat_table_get (&pt->in2out_table, key0, cgnat_table_hash (key0));
	  if (PREDICT_TRUE (value0 != ~0ULL))
	    {
	      s0 = cgnat_session_of_value (pt, value0);
	      action0 = ACTION_TRANSLATED;
	      error0 = CGNAT_IN2OUT_ERROR_TRANSLATED;
	    }
	  else if (PREDICT_FALSE (
		     vec_len (p0->destinations) &&
		     cgnat_bypass_match (p0, ip0->dst_address.as_u32,
					 clib_net_to_host_u16 (dst_port0),
					 proto0 != CGNAT_PROTO_ICMP)))
	    {
	      /* rfc6888 REQ-6: the ISP's own servers reached by routing
	       * in the inside table, no session made, so the match is
	       * this flow's cost per packet and no translated flow's. */
	      vnet_feature_next (&next0, b0);
	      pt->counters[pool_index0].bypassed++;
	      action0 = ACTION_BYPASSED;
	      error0 = CGNAT_IN2OUT_ERROR_BYPASSED;
	      goto done;
	    }
	  else if (PREDICT_FALSE (cgnat_dst_is_local (fib0, &ip0->dst_address)))
	    {
	      vnet_feature_next (&next0, b0);
	      action0 = ACTION_LOCAL;
	      error0 = CGNAT_IN2OUT_ERROR_LOCAL;
	      goto done;
	    }
	  else
	    {
	      s0 = in2out_slow (cm, pt, p0, pool_index0, m0, mapping_index0, ip0,
				proto0, src_port0, dst_port0, now, &action0);
	      error0 = CGNAT_IN2OUT_ERROR_CREATED;
	      if (!s0)
		{
		  switch (action0)
		    {
		    case ACTION_EXHAUSTED:
		      error0 = CGNAT_IN2OUT_ERROR_EXHAUSTED;
		      /* rfc6888 REQ-11: ICMP destination unreachable code
		       * 1 to the sender, one per mapping per second
		       * (Brandon 2026-11-21), the event the same. */
		      if (icmp_to_subscriber (
			    m0, b0, ICMP4_destination_unreachable,
			    ICMP4_destination_unreachable_destination_unreachable_host,
			    now))
			{
			  next0 = CGNAT_IN2OUT_NEXT_ICMP_ERROR;
			  counts[CGNAT_IN2OUT_ERROR_ICMP_SENT]++;
			  pt->counters[pool_index0].icmp_errors_sent++;
			}
		      refusal_event (pt, pool_index0, m0, p0,
				     CGNAT_EVENT_PORTS_EXHAUSTED, ip0->protocol,
				     now);
		      break;
		    case ACTION_LIMIT:
		      error0 = CGNAT_IN2OUT_ERROR_LIMIT;
		      /* The per-user quota (rfc6888 REQ-4 a): the same event
		       * with its reason, on the mapping's one-per-second
		       * clock whichever reason last used it (1.3), so the
		       * control plane's rfc8158 4.6.7.3 record has a source.
		       * No ICMP: the subscriber's own flows hold the limit. */
		      refusal_event (pt, pool_index0, m0, p0,
				     CGNAT_EVENT_SESSION_LIMIT, ip0->protocol,
				     now);
		      break;
		    case ACTION_RATE:
		      error0 = CGNAT_IN2OUT_ERROR_RATE;
		      break;
		    default:
		      error0 = CGNAT_IN2OUT_ERROR_CAPACITY;
		      break;
		    }
		  goto done;
		}
	    }

	  /* The rewrite, the refresh (rfc4787 REQ-6: outbound refreshes;
	   * rfc7857 7.1: not a RST), the TCP state, the counters. A
	   * non-first fragment has no transport header: the address and
	   * the ID alone. */
	  {
	    int refresh = 1, has_l4 = cgnat_has_l4 (ip0);
	    u32 len0 = vlib_buffer_length_in_chain (vm, b0);
	    if (proto0 == CGNAT_PROTO_TCP && has_l4)
	      refresh = cgnat_tcp_advance (s0, ((tcp_header_t *) l40)->flags, 1);
	    cgnat_rewrite_source (ip0, l40, has_l4 ? ip0->protocol : 0,
				  s0->outside, s0->outside_port);
	    cgnat_ip_id_rewrite (pt, ip0, thread_index);
	    if (refresh)
	      cgnat_session_touch (pt, s0, cgnat_lru_of (proto0, s0->tcp_state),
				   now);
	    else if (s0->lru != cgnat_lru_of (proto0, s0->tcp_state))
	      /* A RST moves the session to the transitory list without
	       * refreshing it: it rests out the transitory time. */
	      cgnat_session_relist (pt, s0, cgnat_lru_of (proto0, s0->tcp_state));
	    s0->packets_in2out++;
	    s0->bytes_in2out += len0;
	    m0->in2out_packets++;
	    m0->in2out_bytes += len0;
	    pt->counters[pool_index0].in2out_packets++;
	    if (PREDICT_FALSE (ip4_is_fragment (ip0)))
	      pt->counters[pool_index0].fragments++;
	    /* The first outbound packet of a session an inbound packet
	     * opened: the subscriber has now sent to the remote, which
	     * joins the address-dependent filtering list (cgnat.h
	     * CGNAT_SESSION_F_INBOUND); once per such session. */
	    if (PREDICT_FALSE (s0->flags & CGNAT_SESSION_F_INBOUND))
	      {
		cgnat_eim_note_remote (pool_elt_at_index (pt->eims, s0->eim_index),
				       s0->remote);
		s0->flags &= ~CGNAT_SESSION_F_INBOUND;
	      }
	    if (PREDICT_FALSE (s0->flags & CGNAT_SESSION_F_HAIRPIN))
	      {
		/* The external source is written; the destination
		 * block's owner runs out2in on it (rfc4787 REQ-9 a). */
		o2i_owner0 = cgnat_block_owner (p0, s0->hairpin_prefix,
						ip0->dst_address.as_u32,
						clib_net_to_host_u16 (dst_port0));
		goto hairpin;
	      }
	    vnet_feature_next (&next0, b0);
	    goto done;
	  }

	hairpin:
	  cgnat_buffer (b0)->pool_index = pool_index0;
	  pt->counters[pool_index0].hairpinned++;
	  if (PREDICT_FALSE (o2i_owner0 == CGNAT_NO_OWNER))
	    {
	      action0 = ACTION_HAIRPIN_UNMAPPED;
	      error0 = CGNAT_IN2OUT_ERROR_HAIRPIN_UNMAPPED;
	      o2i_owner0 = ~0;
	      goto done;
	    }
	  action0 = ACTION_HAIRPIN;
	  if (o2i_owner0 == thread_index)
	    {
	      next0 = CGNAT_IN2OUT_NEXT_OUT2IN_OWNER;
	      error0 = CGNAT_IN2OUT_ERROR_HAIRPIN;
	      o2i_owner0 = ~0;
	    }
	  else
	    error0 = CGNAT_IN2OUT_ERROR_HAIRPIN_HANDOFF;

	done:
	  if (PREDICT_FALSE ((node->flags & VLIB_NODE_FLAG_TRACE) &&
			     (b0->flags & VLIB_BUFFER_IS_TRACED)))
	    {
	      cgnat_in2out_trace_t *t = vlib_add_trace (vm, node, b0, sizeof (*t));
	      t->fib_index = fib0;
	      t->src = ip0->src_address;
	      t->src_port = src_port0;
	      t->action = action0;
	      if (s0)
		{
		  t->outside = s0->outside;
		  t->outside_port = s0->outside_port;
		  t->src = s0->inside;
		  t->src_port = s0->inside_port;
		}
	    }

	  if (PREDICT_FALSE (owner0 != (u16) ~0))
	    {
	      to_next -= 1;
	      n_left_to_next += 1;
	      ho.bi[ho.n] = bi0;
	      ho.ti[ho.n] = owner0;
	      ho.n++;
	      continue; /* counted at the flush */
	    }
	  if (PREDICT_FALSE (o2i_owner0 != (u16) ~0))
	    {
	      to_next -= 1;
	      n_left_to_next += 1;
	      ho_o2i.bi[ho_o2i.n] = bi0;
	      ho_o2i.ti[ho_o2i.n] = o2i_owner0;
	      ho_o2i.n++;
	      continue;
	    }
	  /* A dropped packet is counted by error-drop from b->error; the
	   * others are counted here, so each packet is counted once. */
	  if (next0 == CGNAT_IN2OUT_NEXT_DROP)
	    b0->error = node->errors[error0];
	  else
	    counts[error0]++;
	  vlib_validate_buffer_enqueue_x1 (vm, node, next_index, to_next,
					   n_left_to_next, bi0, next0);
	}
      vlib_put_next_frame (vm, node, next_index, n_left_to_next);
    }

  if (PREDICT_FALSE (ho.n))
    {
      u32 n_enq = bng_qos_handoff_flush (vm, node, cm->fq_in2out, &ho);
      counts[CGNAT_IN2OUT_ERROR_HANDOFF] += n_enq;
      counts[CGNAT_IN2OUT_ERROR_HANDOFF_CONGESTION] += ho.n - n_enq;
      /* The pool counters of a handoff are the sender's; the first
       * pool is a fair home when the sender touched none (the counter
       * is per thread and summed, the attribution is the node's). */
      if (vec_len (pt->counters))
	{
	  pt->counters[0].handoffs += n_enq;
	  pt->counters[0].handoff_congestion_drops += ho.n - n_enq;
	}
    }
  if (PREDICT_FALSE (ho_o2i.n))
    {
      u32 n_enq = bng_qos_handoff_flush (vm, node, cm->fq_out2in, &ho_o2i);
      counts[CGNAT_IN2OUT_ERROR_HAIRPIN_HANDOFF] += n_enq;
      counts[CGNAT_IN2OUT_ERROR_HANDOFF_CONGESTION] += ho_o2i.n - n_enq;
      if (vec_len (pt->counters))
	{
	  pt->counters[0].handoffs += n_enq;
	  pt->counters[0].handoff_congestion_drops += ho_o2i.n - n_enq;
	}
    }
  for (u32 i = 0; i < CGNAT_IN2OUT_N_ERROR; i++)
    if (counts[i])
      vlib_node_increment_counter (vm, node->node_index, i, counts[i]);
  return frame->n_vectors;
}

/* One node for both passes: the frame queue of cgnat.c hands off into
 * this node on the owner, where the handed-off packet leaves through
 * the arc like any other (cgnat.h CGNAT_BUFFER_F_HANDED_OFF). */
VLIB_REGISTER_NODE (cgnat_in2out_node) = {
  .name = "cgnat-in2out",
  .vector_size = sizeof (u32),
  .format_trace = format_cgnat_in2out_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = CGNAT_IN2OUT_N_ERROR,
  .error_counters = cgnat_in2out_error_counters,
  .n_next_nodes = CGNAT_IN2OUT_N_NEXT,
  .next_nodes = {
    [CGNAT_IN2OUT_NEXT_DROP] = "error-drop",
    [CGNAT_IN2OUT_NEXT_ICMP_ERROR] = "ip4-icmp-error",
    [CGNAT_IN2OUT_NEXT_SV_REASS] = "ip4-sv-reassembly-custom-next",
    [CGNAT_IN2OUT_NEXT_OUT2IN_OWNER] = "cgnat-out2in-owner",
  },
};

/* Behind the session plugins' filters, so the packet is a session's
 * (its table set), and ahead of the classify and the lookup. The
 * constraint names bng-ipoe-input alone: bng-pppoe-input is the
 * decapsulator ahead of ip4-input, not a feature on this arc, and a
 * user plane without bng_ipoe (vbng #458) has nothing to order against
 * and VPP resolves the missing name with a warning, not a failure. */
VNET_FEATURE_INIT (cgnat_in2out_feat, static) = {
  .arc_name = "ip4-unicast",
  .node_name = "cgnat-in2out",
  .runs_after = VNET_FEATURES ("bng-ipoe-input"),
  .runs_before = VNET_FEATURES ("ip4-flow-classify"),
};
