/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * bng-pppoe-encap4: the DPO node downstream. ip4-lookup resolves the
 * client's host route to this plugin's DPO and hands the packet here at
 * the IP header with the session index in the adjacency slot. Without
 * an interface per session there is no ip4-rewrite or midchain ahead
 * of the wire, so this node does what they would: the TTL check and
 * decrement with the incremental checksum, the MRU check against the
 * peer's MRU (ICMP Fragmentation Needed when DF is set, fragmentation
 * when it is not: rfc791, rfc1812 4.2.2.7; the first build dropped
 * and counted, with the MSS clamp as TCP's mitigation, until osvbng
 * ADR 0062 issue 2 brought NAT subscribers whose DF-clear datagrams
 * from the internet must arrive, rfc4787 REQ-13 a), then the session's
 * rewrite prepended with the PPPoE LENGTH written (rfc2516 section 4).
 * The frame leaves on the port with the rewrite's tags.
 *
 * Fragmentation is ip4-frag's with the fragments re-entering ip4-lookup
 * in the session's table: each resolves to the same host route and is
 * encapsulated here on its own, so the MRU is checked before the TTL
 * is touched and a fragment is decremented exactly once.
 *
 * An ICMP error about a packet a translating peer rewrote on its way
 * here (cgnat-out2in) first restores the destination the remote sent
 * to from the buffer's origin record (bng_qos.h, rfc5508 7.1.1), so
 * the error quotes the packet the remote can match to its socket.
 *
 * Context B. Single loop with the next buffers prefetched and the
 * session line the only load besides the packet; per-session counters
 * per thread.
 */

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/ip/ip4_packet.h>
#include <vnet/ip/icmp46_packet.h>
#include <vnet/ip/icmp4.h>
#include <vnet/ip/ip_frag.h>

#include <bng_pppoe/bng_pppoe.h>
#include <bng_punt/bng_tcp_mss.h>

typedef struct
{
  u32 session_index;
  u16 session_id;
  u16 length;
  u8 action; /* 0 encapsulated, 1 ttl exceeded, 2 too big with DF, 3
		policed, 4 handed off, 5 queued, 6 dropped at the
		scheduler's limit, 7 fragmented */
} bng_pppoe_encap_trace_t;

static u8 *
format_bng_pppoe_encap_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  bng_pppoe_encap_trace_t *t = va_arg (*args, bng_pppoe_encap_trace_t *);
  static const char *actions[] = { "encapsulated", "ttl exceeded",
				   "too big with DF, ICMP sent",
				   "dropped by the policer",
				   "handed to the session's owner",
				   "queued by the scheduler",
				   "dropped at the scheduler's limit",
				   "fragmented" };
  s = format (s, "pppoe-encap4 session %u id %u %u bytes: %s",
	      t->session_index, t->session_id, t->length, actions[t->action]);
  return s;
}

#define foreach_bng_pppoe_encap_error                                         \
  _ (ENCAP, encapsulated, INFO, "IPv4 encapsulated")                          \
  _ (TTL, ttl_exceeded, INFO, "IPv4 TTL expired, ICMP sent")                  \
  _ (DF_TOO_BIG, df_too_big, INFO, "IPv4 over the MRU with DF, ICMP sent")    \
  _ (FRAGMENTED, fragmented, INFO, "IPv4 over the MRU, fragmented")           \
  _ (MSS_CLAMPED, mss_clamped, INFO, "TCP SYN MSS clamped")                   \
  _ (POLICED, policed, ERROR, "IPv4 dropped by the session's policer")        \
  _ (HANDOFF, handoff, INFO, "IPv4 handed to the session's owner")            \
  _ (HANDOFF_CONGESTION, handoff_congestion, ERROR,                           \
     "IPv4 dropped, the owner's frame queue is full")                         \
  _ (QUEUED, queued, INFO, "IPv4 queued by the session's scheduler")          \
  _ (SCHED_LIMIT, sched_limit, ERROR,                                         \
     "IPv4 dropped at the scheduler's class limit")

typedef enum
{
#define _(f, n, s, d) BNG_PPPOE_ENCAP_ERROR_##f,
  foreach_bng_pppoe_encap_error
#undef _
    BNG_PPPOE_ENCAP_N_ERROR,
} bng_pppoe_encap_error_t;

static vlib_error_desc_t bng_pppoe_encap_error_counters[] = {
#define _(f, n, s, d) { #n, d, VL_COUNTER_SEVERITY_##s },
  foreach_bng_pppoe_encap_error
#undef _
};

typedef enum
{
  BNG_PPPOE_ENCAP_NEXT_DROP,
  BNG_PPPOE_ENCAP_NEXT_TX,
  BNG_PPPOE_ENCAP_NEXT_ICMP_ERROR,
  BNG_PPPOE_ENCAP_NEXT_FRAG,
  BNG_PPPOE_ENCAP_N_NEXT,
} bng_pppoe_encap_next_t;

VLIB_NODE_FN (bng_pppoe_encap4_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;
  clib_thread_index_t thread_index = vm->thread_index;
  u32 n_left_from, *from, *to_next, next_index;
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b = bufs;
  u32 counts[BNG_PPPOE_ENCAP_N_ERROR] = { 0 };
  bng_qos_handoff_t ho = { .n = 0 };
  u64 tsc0 = clib_cpu_time_now ();
  u64 time0 = tsc0 >> POLICER_TICKS_PER_PERIOD_SHIFT;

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
	  u32 next0 = BNG_PPPOE_ENCAP_NEXT_TX;
	  u32 session_index0 = vnet_buffer (b0)->ip.adj_index[VLIB_TX];
	  bng_pppoe_session_t *sess0 =
	    pool_elt_at_index (pm->sessions, session_index0);
	  ip4_header_t *ip0 = vlib_buffer_get_current (b0);
	  u32 len0 = vlib_buffer_length_in_chain (vm, b0);
	  u16 owner0 = ~0;
	  u8 queued0 = 0;
	  u8 action0 = 0, error0 = BNG_PPPOE_ENCAP_ERROR_ENCAP;

	  if (PREDICT_TRUE (n_left_from >= 3))
	    {
	      vlib_prefetch_buffer_header (b[2], LOAD);
	      CLIB_PREFETCH (b[2]->data - BNG_PPPOE_REWRITE_MAX,
			     2 * CLIB_CACHE_LINE_BYTES, STORE);
	    }
	  if (PREDICT_TRUE (n_left_from >= 2))
	    CLIB_PREFETCH (pool_elt_at_index (
			     pm->sessions, vnet_buffer (b[1])->ip.adj_index[VLIB_TX]),
			   CLIB_CACHE_LINE_BYTES, LOAD);

	  from += 1;
	  b += 1;
	  n_left_from -= 1;
	  to_next[0] = bi0;
	  to_next += 1;
	  n_left_to_next -= 1;

	  /* ip4-rewrite's rules, done here (ip4_forward.h). The two ICMP
	   * errors quote the packet as the remote sent it: a translated
	   * destination is restored first (bng_qos_origin_restore). */
	  if (PREDICT_FALSE (ip0->ttl <= 1))
	    {
	      bng_qos_origin_restore (b0, ip0);
	      icmp4_error_set_vnet_buffer (
		b0, ICMP4_time_exceeded,
		ICMP4_time_exceeded_ttl_exceeded_in_transit, 0);
	      next0 = BNG_PPPOE_ENCAP_NEXT_ICMP_ERROR;
	      action0 = 1;
	      error0 = BNG_PPPOE_ENCAP_ERROR_TTL;
	      goto done;
	    }
	  if (PREDICT_FALSE (len0 > sess0->ppp_mtu))
	    {
	      if (ip0->flags_and_fragment_offset &
		  clib_host_to_net_u16 (IP4_HEADER_FLAG_DONT_FRAGMENT))
		{
		  bng_qos_origin_restore (b0, ip0);
		  icmp4_error_set_vnet_buffer (
		    b0, ICMP4_destination_unreachable,
		    ICMP4_destination_unreachable_fragmentation_needed_and_dont_fragment_set,
		    sess0->ppp_mtu);
		  next0 = BNG_PPPOE_ENCAP_NEXT_ICMP_ERROR;
		  action0 = 2;
		  error0 = BNG_PPPOE_ENCAP_ERROR_DF_TOO_BIG;
		}
	      else
		{
		  /* The fragments look the route up again in the
		   * session's table and come back here one by one. */
		  vnet_buffer (b0)->sw_if_index[VLIB_TX] = sess0->decap_fib_index;
		  ip_frag_set_vnet_buffer (b0, sess0->ppp_mtu,
					   IP_FRAG_NEXT_IP4_LOOKUP, 0);
		  next0 = BNG_PPPOE_ENCAP_NEXT_FRAG;
		  action0 = 7;
		  error0 = BNG_PPPOE_ENCAP_ERROR_FRAGMENTED;
		}
	      goto done;
	    }

	  /* The MSS clamp on a SYN toward the peer (ADR 0043 point 1;
	   * rfc9293 3.2, 3.7.1): the far end's announcement is bounded by
	   * this link too (PP-113). */
	  if (sess0->mss4)
	    {
	      tcp_header_t *tcp0 = bng_tcp_syn_ip4 (ip0, b0->current_length);
	      if (PREDICT_FALSE (tcp0 != 0) &&
		  bng_tcp_mss_clamp (tcp0, sess0->mss4))
		counts[BNG_PPPOE_ENCAP_ERROR_MSS_CLAMPED]++;
	    }

	  /* The downstream QoS (ADR 0060 points 2 and 4; TR-459 Table 5:
	   * QoS before encapsulation) runs on the session's owner: a
	   * packet off it is handed to the owner's copy of this node,
	   * which finds the session in the adjacency slot again. The
	   * policer meters after the checks that answer with an ICMP and
	   * before the header is touched; the scheduler queues after the
	   * rewrite, below. A shaped session on a port with a tree runs
	   * on the tree's owner (ADR 0060 point 5), read from bng_qos's
	   * port owner table. */
	  if (sess0->policer[BNG_QOS_DOWN] != BNG_QOS_NO_POLICER ||
	      (sess0->flags & BNG_PPPOE_F_SCHED))
	    {
	      u16 down0 = sess0->owner;
	      if (sess0->flags & BNG_PPPOE_F_SCHED)
		{
		  u16 port0 = bng_qos_port_owner (pm->qos, sess0->tx_sw_if_index);
		  if (port0 != BNG_QOS_NO_OWNER)
		    down0 = port0;
		}
	      if (PREDICT_FALSE (down0 != thread_index))
		{
		  owner0 = down0;
		  action0 = 4;
		  error0 = BNG_PPPOE_ENCAP_ERROR_HANDOFF;
		  goto done;
		}
	      if (sess0->policer[BNG_QOS_DOWN] != BNG_QOS_NO_POLICER &&
		  bng_qos_police (pm->qos, sess0->policer[BNG_QOS_DOWN], ip0,
				  len0, time0, 0, thread_index) ==
		    BNG_QOS_VERDICT_DROP)
		{
		  next0 = BNG_PPPOE_ENCAP_NEXT_DROP;
		  action0 = 3;
		  error0 = BNG_PPPOE_ENCAP_ERROR_POLICED;
		  goto done;
		}
	    }

	  {
	    u32 checksum0 = ip0->checksum + clib_host_to_net_u16 (0x0100);
	    checksum0 += checksum0 >= 0xffff;
	    ip0->checksum = checksum0;
	    ip0->ttl -= 1;
	  }

	  /* Exactly the rewrite: a fixed-size copy would run two to ten
	   * bytes into the IP header, which the first lab run found as a
	   * downstream flow that never verified. */
	  vlib_buffer_advance (b0, -(word) sess0->rewrite_len);
	  clib_memcpy_fast (vlib_buffer_get_current (b0), sess0->rewrite,
			    sess0->rewrite_len);
	  {
	    bng_pppoe_header_t *h0 =
	      (bng_pppoe_header_t *) ((u8 *) vlib_buffer_get_current (b0) +
				      sess0->rewrite_len - sizeof (*h0));
	    /* LENGTH covers the PPP protocol and the payload. */
	    h0->length = clib_host_to_net_u16 (len0 + 2);
	  }
	  vnet_buffer (b0)->sw_if_index[VLIB_TX] = sess0->tx_sw_if_index;

	  /* The scheduler takes the finished frame (ADR 0060 point 4):
	   * queued, it is the scheduler's, sent and counted as tx by
	   * bng-qos-dequeue on this thread; refused at its class limit,
	   * dropped here. The second line is read here alone. */
	  if (PREDICT_FALSE (sess0->flags & BNG_PPPOE_F_SCHED))
	    {
	      if (bng_qos_enqueue (pm->qos, sess0->scheduler, b0, bi0, ip0,
				   len0, len0 + sess0->rewrite_len, 0, tsc0,
				   thread_index) == BNG_QOS_VERDICT_QUEUED)
		{
		  queued0 = 1;
		  action0 = 5;
		  error0 = BNG_PPPOE_ENCAP_ERROR_QUEUED;
		}
	      else
		{
		  next0 = BNG_PPPOE_ENCAP_NEXT_DROP;
		  action0 = 6;
		  error0 = BNG_PPPOE_ENCAP_ERROR_SCHED_LIMIT;
		}
	      goto done;
	    }
	  vlib_increment_combined_counter (&pm->tx_counters, thread_index,
					   session_index0, 1, len0);

	done:
	  if (next0 == BNG_PPPOE_ENCAP_NEXT_DROP)
	    b0->error = node->errors[error0];

	  if (PREDICT_FALSE ((node->flags & VLIB_NODE_FLAG_TRACE) &&
			     (b0->flags & VLIB_BUFFER_IS_TRACED)))
	    {
	      bng_pppoe_encap_trace_t *t =
		vlib_add_trace (vm, node, b0, sizeof (*t));
	      t->session_index = session_index0;
	      t->session_id = sess0->session_id;
	      t->length = len0;
	      t->action = action0;
	    }

	  if (PREDICT_FALSE (queued0))
	    {
	      /* The scheduler's now, out of this frame. */
	      to_next -= 1;
	      n_left_to_next += 1;
	      counts[error0]++;
	      continue;
	    }
	  if (PREDICT_FALSE (owner0 != (u16) ~0))
	    {
	      to_next -= 1;
	      n_left_to_next += 1;
	      ho.bi[ho.n] = bi0;
	      ho.ti[ho.n] = owner0;
	      ho.n++;
	      continue;
	    }
	  /* A dropped packet is counted by error-drop, from the error
	   * set above: counting it here too would show it twice. */
	  if (next0 != BNG_PPPOE_ENCAP_NEXT_DROP)
	    counts[error0]++;
	  vlib_validate_buffer_enqueue_x1 (vm, node, next_index, to_next,
					   n_left_to_next, bi0, next0);
	}
      vlib_put_next_frame (vm, node, next_index, n_left_to_next);
    }

  if (PREDICT_FALSE (ho.n))
    {
      u32 n_enq = bng_qos_handoff_flush (vm, node, pm->fq_encap4, &ho);
      counts[BNG_PPPOE_ENCAP_ERROR_HANDOFF] += n_enq;
      counts[BNG_PPPOE_ENCAP_ERROR_HANDOFF_CONGESTION] += ho.n - n_enq;
    }
  for (u32 i = 0; i < BNG_PPPOE_ENCAP_N_ERROR; i++)
    if (counts[i])
      vlib_node_increment_counter (vm, node->node_index, i, counts[i]);
  return frame->n_vectors;
}

VLIB_REGISTER_NODE (bng_pppoe_encap4_node) = {
  .name = "bng-pppoe-encap4",
  .vector_size = sizeof (u32),
  .format_trace = format_bng_pppoe_encap_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = BNG_PPPOE_ENCAP_N_ERROR,
  .error_counters = bng_pppoe_encap_error_counters,
  .n_next_nodes = BNG_PPPOE_ENCAP_N_NEXT,
  .next_nodes = {
    [BNG_PPPOE_ENCAP_NEXT_DROP] = "error-drop",
    [BNG_PPPOE_ENCAP_NEXT_TX] = "interface-output",
    [BNG_PPPOE_ENCAP_NEXT_ICMP_ERROR] = "ip4-icmp-error",
    [BNG_PPPOE_ENCAP_NEXT_FRAG] = "ip4-frag",
  },
};
