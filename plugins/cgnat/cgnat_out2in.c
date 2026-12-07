/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * cgnat-out2in: the outside to inside translation, the node behind the
 * cgnat-outside DPO on a pool's outside prefixes in the outside table
 * (ADR 0062 points 9 and 13). ip4-lookup resolved the destination to
 * the DPO, whose index names the pool and the prefix; the buffer is at
 * the IPv4 header. The owner copy is also where a hairpinned packet
 * arrives from cgnat-in2out with the sender's outside endpoint already
 * written (rfc4787 REQ-9).
 *
 * Per packet:
 *
 *   a fragment                     to ip4-sv-reassembly-custom-next and
 *                                  back here with its datagram's ports
 *                                  in the metadata (rfc4787 REQ-14)
 *   a protocol without ports       dropped and counted (no mapping can
 *                                  hold it)
 *   an ICMP type that is neither   dropped and counted (rfc5508 REQ-10
 *   a query nor an error           b and c, REQ-11)
 *   an ICMP error                  the owner is the block of the inner
 *                                  source port; there the reverse EIM
 *                                  entry of the inner source endpoint
 *                                  reverts the inner header and sets
 *                                  the outer destination (rfc5508
 *                                  4.2.1 REQ-4), nothing refreshed
 *                                  (4.3 REQ-6), the filtering not
 *                                  applied (rfc4787 REQ-12 a); a
 *                                  failing checksum or no mapping
 *                                  dropped and counted
 *   port outside the range         dropped: nothing is mapped there
 *   block with no owner            dropped: no mapping holds the block
 *                                  (or its owner has not installed it)
 *   owner on another worker        handed to the owner's copy of this
 *                                  node through the frame queue
 *   session hit                    destination rewritten to the inside
 *                                  address and port, not refreshed
 *                                  (rfc4787 REQ-6: inbound does not
 *                                  refresh), counted, the origin record
 *                                  written for an error the encap node
 *                                  may generate (rfc5508 7.1.1), into
 *                                  the inside table's lookup
 *   session miss, mapping open     under endpoint-independent
 *                                  filtering the session is created on
 *                                  the owner (rfc4787 REQ-8, rfc7857
 *                                  6); under address-dependent
 *                                  filtering only from a remote the
 *                                  mapping has talked to, else dropped
 *   session miss, port not open    dropped: no inside flow holds the
 *                                  port (an unsolicited SYN is dropped
 *                                  silently for ever, rfc5382 REQ-4 a;
 *                                  design/cgnat.md reading 2)
 *
 * Context B. The owner is read from the block owner table with one
 * load after one multiply; no shared lookup on this path (CGN-97).
 */

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/ip/ip4_packet.h>
#include <vnet/dpo/dpo.h>

#include <cgnat/cgnat.h>
#include <cgnat/cgnat_session.h>
#include <cgnat/cgnat_icmp.h>

typedef struct
{
  ip4_address_t dst, inside;
  u16 dst_port, inside_port;
  u8 action;
} cgnat_out2in_trace_t;

typedef enum
{
  ACTION_TRANSLATED,
  ACTION_CREATED,
  ACTION_PORTLESS,
  ACTION_OUT_OF_RANGE,
  ACTION_NO_MAPPING,
  ACTION_NO_PORT,
  ACTION_HANDOFF,
  ACTION_FILTERED,
  ACTION_LIMIT,
  ACTION_RATE,
  ACTION_CAPACITY,
  ACTION_FRAGMENT,
  ACTION_ICMP_OTHER,
  ACTION_ICMP_ERROR,
  ACTION_ICMP_ERROR_INVALID,
  ACTION_ICMP_ERROR_NO_MAPPING,
} cgnat_out2in_action_t;

static const char *action_names[] = {
  "translated",
  "translated, session created",
  "dropped, protocol without ports",
  "dropped, port outside the range",
  "dropped, no mapping",
  "dropped, port not open",
  "handed to the owner",
  "dropped, filtered",
  "dropped, session limit",
  "dropped, rate limit",
  "dropped, worker capacity",
  "to the shallow reassembly",
  "dropped, ICMP type not translated",
  "ICMP error translated",
  "dropped, ICMP error not usable",
  "dropped, ICMP error about no mapping",
};

static u8 *
format_cgnat_out2in_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  cgnat_out2in_trace_t *t = va_arg (*args, cgnat_out2in_trace_t *);
  s = format (s, "cgnat-out2in to %U:%u", format_ip4_address, &t->dst,
	      clib_net_to_host_u16 (t->dst_port));
  if (t->action <= ACTION_CREATED || t->action == ACTION_ICMP_ERROR)
    s = format (s, " as %U:%u", format_ip4_address, &t->inside,
		clib_net_to_host_u16 (t->inside_port));
  return format (s, ": %s", action_names[t->action]);
}

#define foreach_cgnat_out2in_error                                            \
  _ (TRANSLATED, translated, INFO, "translated")                              \
  _ (CREATED, created, INFO, "session created under the filtering")           \
  _ (PORTLESS, portless, ERROR, "dropped, protocol without ports")            \
  _ (OUT_OF_RANGE, out_of_range, ERROR, "dropped, port outside the range")    \
  _ (NO_MAPPING, no_mapping, ERROR, "dropped, no mapping for the block")      \
  _ (NO_PORT, no_port, ERROR, "dropped, no inside flow holds the port")       \
  _ (HANDOFF, handoff, INFO, "handed to the owner")                           \
  _ (HANDOFF_CONGESTION, handoff_congestion, ERROR,                           \
     "dropped, the owner's frame queue is full")                              \
  _ (FILTERED, filtered, ERROR, "dropped by the filtering")                   \
  _ (LIMIT, session_limit, ERROR, "dropped, sessions per subscriber")         \
  _ (RATE, rate_limit, ERROR, "dropped, session rate per subscriber")         \
  _ (CAPACITY, capacity, ERROR, "dropped, the worker's session pool is full") \
  _ (FRAGMENT, fragment, INFO, "fragment to the shallow reassembly")          \
  _ (ICMP_OTHER, icmp_unsupported, ERROR,                                     \
     "dropped, ICMP type neither query nor error")                            \
  _ (ICMP_ERROR, icmp_error, INFO, "ICMP error translated")                   \
  _ (ICMP_ERROR_INVALID, icmp_error_invalid, ERROR,                           \
     "dropped, ICMP error with a bad checksum or no usable inner packet")     \
  _ (ICMP_ERROR_NO_MAPPING, icmp_error_no_mapping, ERROR,                     \
     "dropped, ICMP error about a packet with no mapping")

typedef enum
{
#define _(f, n, s, d) CGNAT_OUT2IN_ERROR_##f,
  foreach_cgnat_out2in_error
#undef _
    CGNAT_OUT2IN_N_ERROR,
} cgnat_out2in_error_t;

static vlib_error_desc_t cgnat_out2in_error_counters[] = {
#define _(f, n, s, d) { #n, d, VL_COUNTER_SEVERITY_##s },
  foreach_cgnat_out2in_error
#undef _
};

typedef enum
{
  CGNAT_OUT2IN_NEXT_DROP,
  CGNAT_OUT2IN_NEXT_LOOKUP,
  CGNAT_OUT2IN_NEXT_SV_REASS,
  CGNAT_OUT2IN_N_NEXT,
} cgnat_out2in_next_t;

static_always_inline void
prefetch_session (cgnat_per_thread_t *pt, vlib_buffer_t *b)
{
  ip4_header_t *ip = vlib_buffer_get_current (b);
  cgnat_ports_t *ports = ip4_next_header (ip);
  u64 key[2];
  cgnat_out2in_key (key, cgnat_proto_of (ip->protocol), ip->dst_address.as_u32,
		    ports->dst_port, ip->src_address.as_u32, ports->src_port);
  cgnat_table_prefetch (&pt->out2in_table, cgnat_table_hash (key));
}

/* An inbound packet to an open mapping with no session: the filtering
 * decides, then the session is created on the owner. */
static_always_inline cgnat_session_t *
out2in_slow (cgnat_main_t *cm, cgnat_per_thread_t *pt, cgnat_pool_t *p,
	     u32 pool_index, ip4_header_t *ip, u8 proto, u16 dst_port,
	     u16 src_port, f64 now, u8 *action)
{
  cgnat_pool_counters_t *c = &pt->counters[pool_index];
  clib_bihash_kv_8_8_t rkv = {
    .key = cgnat_reverse_key (ip->dst_address.as_u32, dst_port, proto),
  };
  cgnat_eim_t *e;
  cgnat_mapping_t *m;
  cgnat_session_t *s, *old;
  u64 key[2];
  u8 tcp_state = 0;

  if (clib_bihash_search_inline_8_8 (&pt->reverse_table, &rkv))
    {
      c->no_mapping_drops++;
      *action = ACTION_NO_PORT;
      return 0;
    }
  e = pool_elt_at_index (pt->eims, (u32) rkv.value);
  if (p->filtering == 2 && !cgnat_eim_knows_remote (e, ip->src_address))
    {
      c->filtered_drops++;
      *action = ACTION_FILTERED;
      return 0;
    }
  m = pool_elt_at_index (pt->mappings, e->mapping_index);
  if (m->n_sessions >= m->max_sessions)
    {
      m->session_limit_drops++;
      c->session_limit_drops++;
      *action = ACTION_LIMIT;
      return 0;
    }
  if (m->rate_limit)
    {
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
  /* The create's order (ADR 0064): the expired session's lines and the
   * new session's in2out slot asked for first, then the free with its
   * lines on the way; the out2in slot was asked for a packet ahead by
   * the node. */
  old = cgnat_lru_expired (pt, p, pool_index,
			   cgnat_lru_of (proto, CGNAT_TCP_ESTABLISHED), now);
  cgnat_in2out_key (key, e->fib_index, proto, e->inside.as_u32, e->inside_port,
		    ip->src_address.as_u32, src_port);
  cgnat_table_prefetch (&pt->in2out_table, cgnat_table_hash (key));
  if (old)
    {
      cgnat_session_free (pt, p, old, now, 1);
      /* The free may have emptied the entry and freed it (its last
       * session was the expired one): then the port is no longer open
       * and the packet is dropped as such. */
      if (clib_bihash_search_inline_8_8 (&pt->reverse_table, &rkv))
	{
	  c->no_mapping_drops++;
	  *action = ACTION_NO_PORT;
	  return 0;
	}
      e = pool_elt_at_index (pt->eims, (u32) rkv.value);
      m = pool_elt_at_index (pt->mappings, e->mapping_index);
    }
  if (proto == CGNAT_PROTO_TCP && cgnat_has_l4 (ip))
    {
      tcp_header_t *tcp = ip4_next_header (ip);
      /* An inbound SYN opens from the outside (the simultaneous open
       * shape, rfc5382 REQ-2); any other inbound segment to an open
       * mapping is a flow picked up mid-stream on a new member. */
      tcp_state = tcp_syn (tcp) && !tcp_ack (tcp) ? CGNAT_TCP_TRANS_IN :
						    CGNAT_TCP_ESTABLISHED;
    }
  else if (proto == CGNAT_PROTO_TCP)
    tcp_state = CGNAT_TCP_ESTABLISHED;
  s = cgnat_session_create (pt, p, pool_index, m, e->mapping_index, e,
			    (u32) rkv.value, ip->src_address, src_port, proto,
			    tcp_state, 1 /* inbound */, now);
  if (!s)
    {
      c->capacity_drops++;
      *action = ACTION_CAPACITY;
      return 0;
    }
  *action = ACTION_CREATED;
  return s;
}

/*
 * An ICMP error from outside (rfc5508 4.2.1 REQ-4), on the owner of
 * the inner source port's block: the inner packet is the subscriber's
 * as translated, so the reverse EIM entry of (inner source address,
 * inner source port, inner protocol) gives the inside endpoint; the
 * mapping, not a session, is the lookup, so an error about a flow
 * whose session expired is still delivered. Nothing is refreshed.
 */
static_always_inline u8
out2in_error (cgnat_main_t *cm, cgnat_per_thread_t *pt, cgnat_pool_t *p,
	      u32 pool_index, vlib_buffer_t *b, ip4_header_t *ip,
	      cgnat_icmp_error_t *err, u32 *fib_index, cgnat_out2in_trace_t *tr)
{
  cgnat_pool_counters_t *c = &pt->counters[pool_index];
  u8 proto = cgnat_proto_of (err->inner_proto);
  clib_bihash_kv_8_8_t rkv = {
    .key = cgnat_reverse_key (err->inner->src_address.as_u32,
			      err->inner_src_port, proto),
  };
  cgnat_eim_t *e;

  if (clib_bihash_search_inline_8_8 (&pt->reverse_table, &rkv))
    {
      c->icmp_error_no_mapping_drops++;
      return ACTION_ICMP_ERROR_NO_MAPPING;
    }
  e = pool_elt_at_index (pt->eims, (u32) rkv.value);
  cgnat_icmp_error_revert_outside (ip, err, e->inside, e->inside_port);
  *fib_index = e->fib_index;
  if (tr)
    {
      tr->inside = e->inside;
      tr->inside_port = e->inside_port;
    }
  c->icmp_errors_translated++;
  return ACTION_ICMP_ERROR;
}

static_always_inline uword
cgnat_out2in_inline (vlib_main_t *vm, vlib_node_runtime_t *node,
		     vlib_frame_t *frame, int is_owner_pass)
{
  cgnat_main_t *cm = &cgnat_main;
  clib_thread_index_t thread_index = vm->thread_index;
  cgnat_per_thread_t *pt = &cm->per_thread[thread_index];
  u32 n_left_from, *from, *to_next, next_index;
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b = bufs;
  u32 counts[CGNAT_OUT2IN_N_ERROR] = { 0 };
  bng_qos_handoff_t ho = { .n = 0 };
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
	  u32 next0 = CGNAT_OUT2IN_NEXT_DROP;
	  ip4_header_t *ip0 = vlib_buffer_get_current (b0);
	  void *l40 = ip4_next_header (ip0);
	  u32 pool_index0;
	  u16 owner0 = ~0, src_port0 = 0, dst_port0 = 0;
	  u8 action0, error0, proto0;
	  cgnat_pool_t *p0;
	  cgnat_session_t *s0 = 0;
	  cgnat_kind_t kind0;
	  cgnat_icmp_error_t err0;
	  cgnat_out2in_trace_t tr0 = { 0 };
	  u64 key0[2], value0;

	  if (PREDICT_TRUE (n_left_from >= 3))
	    {
	      vlib_prefetch_buffer_header (b[2], LOAD);
	      CLIB_PREFETCH (b[2]->data, CLIB_CACHE_LINE_BYTES, LOAD);
	    }
	  if (PREDICT_TRUE (n_left_from >= 2))
	    prefetch_session (pt, b[1]);

	  from += 1;
	  b += 1;
	  n_left_from -= 1;
	  to_next[0] = bi0;
	  to_next += 1;
	  n_left_to_next -= 1;

	  if (!is_owner_pass)
	    {
	      u32 dpo0 = vnet_buffer (b0)->ip.adj_index[VLIB_TX];
	      pool_index0 = dpo0 >> 16;
	      cgnat_buffer (b0)->pool_index = pool_index0;
	      /* A fragment visits the shallow reassembly first, on the
	       * thread it arrived on: without a port there is no block
	       * to find the owner by (rfc4787 REQ-14). */
	      if (PREDICT_FALSE (ip4_is_fragment (ip0) &&
				 !(b0->flags & CGNAT_BUFFER_F_REASSEMBLED)))
		{
		  b0->flags |= CGNAT_BUFFER_F_REASSEMBLED;
		  vnet_buffer (b0)->ip.reass.next_index = cm->sv_reass_next_out2in;
		  next0 = CGNAT_OUT2IN_NEXT_SV_REASS;
		  action0 = ACTION_FRAGMENT;
		  error0 = CGNAT_OUT2IN_ERROR_FRAGMENT;
		  goto done;
		}
	    }
	  else
	    pool_index0 = cgnat_buffer (b0)->pool_index;
	  p0 = pool_elt_at_index (cm->pools, pool_index0);

	  kind0 = cgnat_classify (b0, ip0, l40, &src_port0, &dst_port0);
	  if (PREDICT_FALSE (kind0 != CGNAT_KIND_FLOW))
	    {
	      switch (kind0)
		{
		case CGNAT_KIND_PORTLESS:
		  pt->counters[pool_index0].portless_drops++;
		  action0 = ACTION_PORTLESS;
		  error0 = CGNAT_OUT2IN_ERROR_PORTLESS;
		  goto done;
		case CGNAT_KIND_ICMP_OTHER:
		  pt->counters[pool_index0].icmp_unsupported_drops++;
		  action0 = ACTION_ICMP_OTHER;
		  error0 = CGNAT_OUT2IN_ERROR_ICMP_OTHER;
		  goto done;
		case CGNAT_KIND_ERROR:
		  if (!cgnat_icmp_error_parse (b0, ip0, l40, &err0))
		    {
		      pt->counters[pool_index0].icmp_unsupported_drops++;
		      action0 = ACTION_ICMP_ERROR_INVALID;
		      error0 = CGNAT_OUT2IN_ERROR_ICMP_ERROR_INVALID;
		      goto done;
		    }
		  if (!is_owner_pass)
		    {
		      /* The owner is the block of the inner source
		       * endpoint, the subscriber's translated one
		       * (v0 routed errors by a content hash to the wrong
		       * worker, AUDIT.md finding 2). */
		      u32 pfx0 =
			cgnat_pool_prefix_of (p0, err0.inner->src_address.as_u32);
		      u16 own0 = pfx0 == ~0 ? CGNAT_NO_OWNER :
					      cgnat_block_owner (
						p0, pfx0, err0.inner->src_address.as_u32,
						clib_net_to_host_u16 (err0.inner_src_port));
		      if (PREDICT_FALSE (own0 == CGNAT_NO_OWNER))
			{
			  pt->counters[pool_index0].icmp_error_no_mapping_drops++;
			  action0 = ACTION_ICMP_ERROR_NO_MAPPING;
			  error0 = CGNAT_OUT2IN_ERROR_ICMP_ERROR_NO_MAPPING;
			  goto done;
			}
		      if (PREDICT_FALSE (own0 != thread_index))
			{
			  owner0 = own0;
			  action0 = ACTION_HANDOFF;
			  error0 = CGNAT_OUT2IN_ERROR_HANDOFF;
			  goto done;
			}
		    }
		  {
		    u32 fib0 = ~0;
		    action0 = out2in_error (cm, pt, p0, pool_index0, b0, ip0, &err0,
					    &fib0, &tr0);
		    if (action0 != ACTION_ICMP_ERROR)
		      {
			error0 = CGNAT_OUT2IN_ERROR_ICMP_ERROR_NO_MAPPING;
			goto done;
		      }
		    error0 = CGNAT_OUT2IN_ERROR_ICMP_ERROR;
		    vnet_buffer (b0)->sw_if_index[VLIB_TX] = fib0;
		    next0 = CGNAT_OUT2IN_NEXT_LOOKUP;
		    goto done;
		  }
		default:
		  action0 = ACTION_PORTLESS;
		  error0 = CGNAT_OUT2IN_ERROR_PORTLESS;
		  goto done;
		}
	    }
	  proto0 = cgnat_proto_of (ip0->protocol);
	  if (!is_owner_pass)
	    {
	      u32 dpo0 = vnet_buffer (b0)->ip.adj_index[VLIB_TX];
	      u16 port0 = clib_net_to_host_u16 (dst_port0);
	      u16 own0;
	      if (PREDICT_FALSE (port0 < p0->port_range_start ||
				 port0 > p0->port_range_end))
		{
		  pt->counters[pool_index0].no_mapping_drops++;
		  action0 = ACTION_OUT_OF_RANGE;
		  error0 = CGNAT_OUT2IN_ERROR_OUT_OF_RANGE;
		  goto done;
		}
	      own0 = cgnat_block_owner (p0, dpo0 & 0xffff, ip0->dst_address.as_u32,
					port0);
	      if (PREDICT_FALSE (own0 == CGNAT_NO_OWNER))
		{
		  pt->counters[pool_index0].no_mapping_drops++;
		  action0 = ACTION_NO_MAPPING;
		  error0 = CGNAT_OUT2IN_ERROR_NO_MAPPING;
		  goto done;
		}
	      if (PREDICT_FALSE (own0 != thread_index))
		{
		  owner0 = own0;
		  action0 = ACTION_HANDOFF;
		  error0 = CGNAT_OUT2IN_ERROR_HANDOFF;
		  goto done;
		}
	    }

	  cgnat_out2in_key (key0, proto0, ip0->dst_address.as_u32, dst_port0,
			    ip0->src_address.as_u32, src_port0);
	  value0 =
	    cgnat_table_get (&pt->out2in_table, key0, cgnat_table_hash (key0));
	  if (PREDICT_TRUE (value0 != ~0ULL))
	    {
	      s0 = cgnat_session_of_value (pt, value0);
	      action0 = ACTION_TRANSLATED;
	      error0 = CGNAT_OUT2IN_ERROR_TRANSLATED;
	    }
	  else
	    {
	      s0 = out2in_slow (cm, pt, p0, pool_index0, ip0, proto0, dst_port0,
				src_port0, now, &action0);
	      error0 = CGNAT_OUT2IN_ERROR_CREATED;
	      if (!s0)
		{
		  static const u8 errs[] = {
		    [ACTION_NO_PORT] = CGNAT_OUT2IN_ERROR_NO_PORT,
		    [ACTION_FILTERED] = CGNAT_OUT2IN_ERROR_FILTERED,
		    [ACTION_LIMIT] = CGNAT_OUT2IN_ERROR_LIMIT,
		    [ACTION_RATE] = CGNAT_OUT2IN_ERROR_RATE,
		    [ACTION_CAPACITY] = CGNAT_OUT2IN_ERROR_CAPACITY,
		  };
		  error0 = errs[action0];
		  goto done;
		}
	    }

	  {
	    u32 len0 = vlib_buffer_length_in_chain (vm, b0);
	    int has_l4 = cgnat_has_l4 (ip0);
	    cgnat_mapping_t *m0 = pool_elt_at_index (pt->mappings, s0->mapping_index);
	    bng_qos_origin_t *o0 = bng_qos_origin (b0);
	    if (proto0 == CGNAT_PROTO_TCP && has_l4)
	      {
		u8 before = s0->tcp_state;
		cgnat_tcp_advance (s0, ((tcp_header_t *) l40)->flags, 0);
		/* The state may move the session between timeouts; its
		 * timer is not refreshed (rfc4787 REQ-6, rfc7857 7). */
		if (cgnat_lru_of (proto0, s0->tcp_state) != cgnat_lru_of (proto0, before))
		  cgnat_session_relist (pt, s0, cgnat_lru_of (proto0, s0->tcp_state));
	      }
	    /* The destination as the remote sent it, for an ICMP error
	     * the encap node may answer with (bng_qos.h, rfc5508 7.1.1). */
	    o0->addr = s0->outside;
	    o0->port = has_l4 ? s0->outside_port : 0;
	    b0->flags |= BNG_QOS_ORIGIN_FLAG;
	    cgnat_rewrite_destination (ip0, l40, has_l4 ? ip0->protocol : 0,
				       s0->inside, s0->inside_port);
	    s0->packets_out2in++;
	    s0->bytes_out2in += len0;
	    m0->out2in_packets++;
	    m0->out2in_bytes += len0;
	    pt->counters[pool_index0].out2in_packets++;
	    if (PREDICT_FALSE (ip4_is_fragment (ip0)))
	      pt->counters[pool_index0].fragments++;
	    /* Into the inside table's lookup. */
	    vnet_buffer (b0)->sw_if_index[VLIB_TX] = s0->fib_index;
	    next0 = CGNAT_OUT2IN_NEXT_LOOKUP;
	  }

	done:
	  if (PREDICT_FALSE ((node->flags & VLIB_NODE_FLAG_TRACE) &&
			     (b0->flags & VLIB_BUFFER_IS_TRACED)))
	    {
	      cgnat_out2in_trace_t *t = vlib_add_trace (vm, node, b0, sizeof (*t));
	      t->dst = s0 ? s0->outside : ip0->dst_address;
	      t->dst_port = s0 ? s0->outside_port : dst_port0;
	      t->action = action0;
	      t->inside = tr0.inside;
	      t->inside_port = tr0.inside_port;
	      if (s0)
		{
		  t->inside = s0->inside;
		  t->inside_port = s0->inside_port;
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
	  /* A dropped packet is counted by error-drop from b->error; the
	   * others are counted here, so each packet is counted once. */
	  if (next0 == CGNAT_OUT2IN_NEXT_DROP)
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
      u32 n_enq = bng_qos_handoff_flush (vm, node, cm->fq_out2in, &ho);
      counts[CGNAT_OUT2IN_ERROR_HANDOFF] += n_enq;
      counts[CGNAT_OUT2IN_ERROR_HANDOFF_CONGESTION] += ho.n - n_enq;
      if (vec_len (pt->counters))
	{
	  pt->counters[0].handoffs += n_enq;
	  pt->counters[0].handoff_congestion_drops += ho.n - n_enq;
	}
    }
  for (u32 i = 0; i < CGNAT_OUT2IN_N_ERROR; i++)
    if (counts[i])
      vlib_node_increment_counter (vm, node->node_index, i, counts[i]);
  return frame->n_vectors;
}

VLIB_NODE_FN (cgnat_out2in_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return cgnat_out2in_inline (vm, node, frame, 0);
}

VLIB_NODE_FN (cgnat_out2in_owner_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return cgnat_out2in_inline (vm, node, frame, 1);
}

#define CGNAT_OUT2IN_NEXTS                                                    \
  {                                                                           \
    [CGNAT_OUT2IN_NEXT_DROP] = "error-drop",                                  \
    [CGNAT_OUT2IN_NEXT_LOOKUP] = "ip4-lookup",                                \
    [CGNAT_OUT2IN_NEXT_SV_REASS] = "ip4-sv-reassembly-custom-next",           \
  }

VLIB_REGISTER_NODE (cgnat_out2in_node) = {
  .name = "cgnat-out2in",
  .vector_size = sizeof (u32),
  .format_trace = format_cgnat_out2in_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = CGNAT_OUT2IN_N_ERROR,
  .error_counters = cgnat_out2in_error_counters,
  .n_next_nodes = CGNAT_OUT2IN_N_NEXT,
  .next_nodes = CGNAT_OUT2IN_NEXTS,
};

/* The owner's copy: fed by the frame queue, and by cgnat-in2out's
 * named next for a hairpinned packet whose destination's owner is the
 * sending thread (the pool index in the buffer either way). */
VLIB_REGISTER_NODE (cgnat_out2in_owner_node) = {
  .name = "cgnat-out2in-owner",
  .vector_size = sizeof (u32),
  .format_trace = format_cgnat_out2in_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = CGNAT_OUT2IN_N_ERROR,
  .error_counters = cgnat_out2in_error_counters,
  .n_next_nodes = CGNAT_OUT2IN_N_NEXT,
  .next_nodes = CGNAT_OUT2IN_NEXTS,
};
