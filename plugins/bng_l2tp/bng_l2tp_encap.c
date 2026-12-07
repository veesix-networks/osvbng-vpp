/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * bng-l2tp-encap4 and bng-l2tp-encap6: an LNS session's downstream,
 * by the family of the subscriber's packet (osvbng ADR 0079 point 3).
 * ip4-lookup or ip6-lookup resolves a route of the session to this
 * plugin's DPO and hands the packet here at its IP header with the
 * session index in the adjacency slot. Without an interface per
 * session there is no rewrite node ahead, so these nodes do what one
 * would, exactly as bng_pppoe's encap nodes do for a PPPoE session:
 *
 *   IPv4   the TTL check and decrement with the incremental checksum;
 *          the peer's MRU (ICMP Fragmentation Needed with DF, rfc1812
 *          4.2.2.7 fragmentation without, the fragments returning here
 *          one by one through the session's table); the MSS clamp.
 *   IPv6   the hop limit check and decrement; Packet Too Big against
 *          the peer's MRU, never a fragment of the subscriber's packet
 *          (rfc8200 section 5); the MSS clamp.
 *
 * Then the session's QoS on its owner (osvbng ADR 0079 point 6): the
 * downstream policer before anything is written, and the scheduler's
 * enqueue of the finished packet. A session that sequences its data
 * (rfc2661 5.4, when the LAC's ICCN carried Sequencing Required) is
 * the owner's too: Ns has one writer. A packet off the owner is handed
 * to it through this node's own frame queue and worked again there.
 *
 * Then the frame: the PPP protocol field, the data header and the
 * outer headers (bng_l2tp_tx.h), toward the tunnel's peer.
 *
 * A session's scheduler has no port to release to: what it queues is
 * the whole outer packet, released into the routed path through the
 * load balance of the route to the peer (bng_qos.h). A packet that
 * must be fragmented is not queued, since its fragments are made by
 * another node: it leaves unshaped, policed all the same. Sizing the
 * core's MTU for the tunnel's overhead is what keeps it off that
 * path.
 *
 * Context B. Single loop; the next packet's session line and this
 * packet's tunnel line are prefetched.
 */

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/ip/ip4_packet.h>
#include <vnet/ip/ip6_packet.h>
#include <vnet/ip/icmp46_packet.h>
#include <vnet/ip/icmp4.h>
#include <vnet/ip/icmp6.h>

#include <bng_l2tp/bng_l2tp.h>
#include <bng_l2tp/bng_l2tp_tx.h>
#include <bng_punt/bng_tcp_mss.h>
/* After the IP and UDP headers it uses without including. */
#include <vnet/interface_output.h>

typedef struct
{
  u32 session_index;
  u16 length;
  u8 is_ip6;
  u8 action; /* encap_action_t */
} bng_l2tp_encap_trace_t;

typedef enum
{
  ENCAP_SENT,
  ENCAP_TTL,
  ENCAP_TOO_BIG,
  ENCAP_INNER_FRAG,
  ENCAP_POLICED,
  ENCAP_HANDOFF,
  ENCAP_QUEUED,
  ENCAP_SCHED_LIMIT,
  ENCAP_OUTER_FRAG,
  ENCAP_UNREACHABLE,
  ENCAP_DF_DROP,
} encap_action_t;

/* The node functions are built once per CPU variant (CMakeLists.txt);
 * everything that is not a node function is built once. */
#ifndef CLIB_MARCH_VARIANT
static u8 *
format_bng_l2tp_encap_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  bng_l2tp_encap_trace_t *t = va_arg (*args, bng_l2tp_encap_trace_t *);
  static const char *actions[] = {
    "encapsulated",
    "ttl or hop limit exceeded, ICMP sent",
    "over the peer's MRU, ICMP sent",
    "over the peer's MRU, fragmented",
    "dropped by the policer",
    "handed to the session's owner",
    "queued by the scheduler",
    "dropped at the scheduler's limit",
    "encapsulated, outer packet fragmented",
    "dropped, the tunnel's peer has no route",
    "dropped, outer packet over the path MTU with DF",
  };
  s = format (s, "l2tp-encap%s session %u %u bytes: %s", t->is_ip6 ? "6" : "4",
	      t->session_index, t->length, actions[t->action]);
  return s;
}
#endif

#define foreach_bng_l2tp_encap_error                                          \
  _ (ENCAP, encapsulated, INFO, "packets encapsulated")                       \
  _ (TTL, ttl_exceeded, INFO, "TTL or hop limit expired, ICMP sent")          \
  _ (TOO_BIG, too_big, INFO, "over the peer's MRU, ICMP sent")                \
  _ (INNER_FRAG, inner_fragmented, INFO,                                      \
     "IPv4 over the peer's MRU, fragmented")                                  \
  _ (MSS_CLAMPED, mss_clamped, INFO, "TCP SYN MSS clamped")                   \
  _ (MSS_EXT_HDR, mss_ext_hdr, INFO,                                          \
     "IPv6 with an extension header, MSS not inspected")                      \
  _ (POLICED, policed, ERROR, "dropped by the session's policer")             \
  _ (HANDOFF, handoff, INFO, "handed to the session's owner")                 \
  _ (HANDOFF_CONGESTION, handoff_congestion, ERROR,                           \
     "dropped, the owner's frame queue is full")                              \
  _ (QUEUED, queued, INFO, "queued by the session's scheduler")               \
  _ (SCHED_LIMIT, sched_limit, ERROR,                                         \
     "dropped at the scheduler's class limit")                                \
  _ (OUTER_FRAG, outer_fragmented, INFO,                                      \
     "outer packet over the path MTU, fragmented")                            \
  _ (UNREACHABLE, unreachable, ERROR,                                         \
     "dropped, the tunnel's peer has no route")                               \
  _ (DF_DROP, df_drop, ERROR,                                                 \
     "dropped, outer packet over the path MTU with DF")

typedef enum
{
#define _(f, n, s, d) BNG_L2TP_ENCAP_ERROR_##f,
  foreach_bng_l2tp_encap_error
#undef _
    BNG_L2TP_ENCAP_N_ERROR,
} bng_l2tp_encap_error_t;

#ifndef CLIB_MARCH_VARIANT
static vlib_error_desc_t bng_l2tp_encap_error_counters[] = {
#define _(f, n, s, d) { #n, d, VL_COUNTER_SEVERITY_##s },
  foreach_bng_l2tp_encap_error
#undef _
};
#endif

static_always_inline uword
bng_l2tp_encap_inline (vlib_main_t *vm, vlib_node_runtime_t *node,
		       vlib_frame_t *frame, int is_ip6)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  clib_thread_index_t thread_index = vm->thread_index;
  u32 n_left_from, *from, *to_next, next_index;
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b = bufs;
  u32 counts[BNG_L2TP_ENCAP_N_ERROR] = { 0 };
  bng_qos_handoff_t ho = { .n = 0 };
  u64 tsc0 = clib_cpu_time_now ();
  u64 time0 = tsc0 >> POLICER_TICKS_PER_PERIOD_SHIFT;
  u16 ip4_id = bng_l2tp_ip4_id_get (lm, thread_index);
  vlib_combined_counter_main_t *txc = is_ip6 ? &lm->tx6_counters :
					       &lm->tx_counters;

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
	  u32 next0 = BNG_L2TP_TX_NEXT_DROP;
	  u32 session_index0 = vnet_buffer (b0)->ip.adj_index[VLIB_TX];
	  bng_l2tp_session_t *sess0 =
	    pool_elt_at_index (lm->sessions, session_index0);
	  bng_l2tp_tunnel_t *t0 =
	    pool_elt_at_index (lm->tunnels, sess0->tunnel_index);
	  void *ip0 = vlib_buffer_get_current (b0);
	  u32 len0 = vlib_buffer_length_in_chain (vm, b0);
	  u16 owner0 = ~0;
	  u8 queued0 = 0;
	  u8 action0 = ENCAP_SENT, error0 = BNG_L2TP_ENCAP_ERROR_ENCAP;
	  int seq0;
	  bng_l2tp_tx_result_t result0;

	  if (PREDICT_TRUE (n_left_from >= 3))
	    {
	      vlib_prefetch_buffer_header (b[2], LOAD);
	      CLIB_PREFETCH (b[2]->data - BNG_L2TP_ENCAP_MAX,
			     2 * CLIB_CACHE_LINE_BYTES, STORE);
	    }
	  if (PREDICT_TRUE (n_left_from >= 2))
	    CLIB_PREFETCH (pool_elt_at_index (
			     lm->sessions, vnet_buffer (b[1])->ip.adj_index[VLIB_TX]),
			   CLIB_CACHE_LINE_BYTES, LOAD);
	  /* This packet's tunnel, read after the checks below. */
	  CLIB_PREFETCH (t0, CLIB_CACHE_LINE_BYTES, LOAD);

	  from += 1;
	  b += 1;
	  n_left_from -= 1;
	  to_next[0] = bi0;
	  to_next += 1;
	  n_left_to_next -= 1;

	  /* The rewrite node's rules, done here (ip4_forward.h,
	   * ip6_forward.c): a packet this node itself originated is
	   * neither checked nor decremented. */
	  if (is_ip6)
	    {
	      ip6_header_t *ip60 = ip0;
	      if (PREDICT_FALSE (ip60->hop_limit <= 1 &&
				 !(b0->flags & VNET_BUFFER_F_LOCALLY_ORIGINATED)))
		{
		  icmp6_error_set_vnet_buffer (
		    b0, ICMP6_time_exceeded,
		    ICMP6_time_exceeded_ttl_exceeded_in_transit, 0);
		  next0 = BNG_L2TP_TX_NEXT_IP6_ICMP_ERROR;
		  action0 = ENCAP_TTL;
		  error0 = BNG_L2TP_ENCAP_ERROR_TTL;
		  goto done;
		}
	      /* rfc8200 section 5: a router never fragments; the source
	       * learns the MRU from the Packet Too Big (rfc4443 3.2). */
	      if (PREDICT_FALSE (len0 > sess0->ppp_mtu))
		{
		  icmp6_error_set_vnet_buffer (b0, ICMP6_packet_too_big, 0,
					       sess0->ppp_mtu);
		  next0 = BNG_L2TP_TX_NEXT_IP6_ICMP_ERROR;
		  action0 = ENCAP_TOO_BIG;
		  error0 = BNG_L2TP_ENCAP_ERROR_TOO_BIG;
		  goto done;
		}
	      if (sess0->mss6)
		{
		  tcp_header_t *tcp0 = bng_tcp_syn_ip6 (ip60, b0->current_length);
		  if (PREDICT_FALSE (tcp0 != 0) &&
		      bng_tcp_mss_clamp (tcp0, sess0->mss6))
		    counts[BNG_L2TP_ENCAP_ERROR_MSS_CLAMPED]++;
		  else if (PREDICT_FALSE (ip6_ext_hdr (ip60->protocol)))
		    counts[BNG_L2TP_ENCAP_ERROR_MSS_EXT_HDR]++;
		}
	    }
	  else
	    {
	      ip4_header_t *ip40 = ip0;
	      /* The two ICMP errors quote the packet as the remote sent
	       * it: a translated destination is restored first
	       * (bng_qos_origin_restore, rfc5508 7.1.1). */
	      if (PREDICT_FALSE (ip40->ttl <= 1))
		{
		  bng_qos_origin_restore (b0, ip40);
		  icmp4_error_set_vnet_buffer (
		    b0, ICMP4_time_exceeded,
		    ICMP4_time_exceeded_ttl_exceeded_in_transit, 0);
		  next0 = BNG_L2TP_TX_NEXT_IP4_ICMP_ERROR;
		  action0 = ENCAP_TTL;
		  error0 = BNG_L2TP_ENCAP_ERROR_TTL;
		  goto done;
		}
	      if (PREDICT_FALSE (len0 > sess0->ppp_mtu))
		{
		  if (ip40->flags_and_fragment_offset &
		      clib_host_to_net_u16 (IP4_HEADER_FLAG_DONT_FRAGMENT))
		    {
		      bng_qos_origin_restore (b0, ip40);
		      icmp4_error_set_vnet_buffer (
			b0, ICMP4_destination_unreachable,
			ICMP4_destination_unreachable_fragmentation_needed_and_dont_fragment_set,
			sess0->ppp_mtu);
		      next0 = BNG_L2TP_TX_NEXT_IP4_ICMP_ERROR;
		      action0 = ENCAP_TOO_BIG;
		      error0 = BNG_L2TP_ENCAP_ERROR_TOO_BIG;
		    }
		  else
		    {
		      /* The fragments look the route up again in the
		       * session's table and come back here one by one. */
		      vnet_buffer (b0)->sw_if_index[VLIB_TX] =
			sess0->decap_fib_index;
		      ip_frag_set_vnet_buffer (b0, sess0->ppp_mtu,
					       IP_FRAG_NEXT_IP4_LOOKUP, 0);
		      next0 = BNG_L2TP_TX_NEXT_IP4_FRAG;
		      action0 = ENCAP_INNER_FRAG;
		      error0 = BNG_L2TP_ENCAP_ERROR_INNER_FRAG;
		    }
		  goto done;
		}
	      if (sess0->mss4)
		{
		  tcp_header_t *tcp0 = bng_tcp_syn_ip4 (ip40, b0->current_length);
		  if (PREDICT_FALSE (tcp0 != 0) &&
		      bng_tcp_mss_clamp (tcp0, sess0->mss4))
		    counts[BNG_L2TP_ENCAP_ERROR_MSS_CLAMPED]++;
		}
	    }

	  /* Everything written per packet on its owner: the policer's
	   * buckets, the scheduler's queues and the session's Ns. A
	   * session with none of the three stays where it arrived. */
	  seq0 = (sess0->flags & BNG_L2TP_S_SEQ) != 0;
	  if (sess0->policer[BNG_QOS_DOWN] != BNG_QOS_NO_POLICER ||
	      (sess0->flags & (BNG_L2TP_S_SCHED | BNG_L2TP_S_SEQ)))
	    {
	      if (PREDICT_FALSE (sess0->owner != thread_index))
		{
		  owner0 = sess0->owner;
		  action0 = ENCAP_HANDOFF;
		  error0 = BNG_L2TP_ENCAP_ERROR_HANDOFF;
		  goto done;
		}
	      if (sess0->policer[BNG_QOS_DOWN] != BNG_QOS_NO_POLICER &&
		  bng_qos_police (lm->qos, sess0->policer[BNG_QOS_DOWN], ip0,
				  len0, time0, is_ip6, thread_index) ==
		    BNG_QOS_VERDICT_DROP)
		{
		  action0 = ENCAP_POLICED;
		  error0 = BNG_L2TP_ENCAP_ERROR_POLICED;
		  goto done;
		}
	    }

	  if (is_ip6)
	    {
	      ip6_header_t *ip60 = ip0;
	      if (PREDICT_TRUE (!(b0->flags & VNET_BUFFER_F_LOCALLY_ORIGINATED)))
		ip60->hop_limit -= 1;
	    }
	  else
	    {
	      ip4_header_t *ip40 = ip0;
	      u32 checksum0 = ip40->checksum + clib_host_to_net_u16 (0x0100);
	      checksum0 += checksum0 >= 0xffff;
	      ip40->checksum = checksum0;
	      ip40->ttl -= 1;
	    }
	  /* A checksum of the subscriber's packet that was left for an
	   * output port to make is made now: once the packet is inside
	   * the tunnel no port will look for it. */
	  if (PREDICT_FALSE (b0->flags & VNET_BUFFER_F_OFFLOAD))
	    vnet_calc_checksums_inline (vm, b0, !is_ip6, is_ip6);

	  /* The PPP protocol field, the data header and the outer
	   * headers, in one write (bng_l2tp_tx.h). */
	  {
	    bng_l2tp_tx_t x0 = {
	      .session = sess0,
	      .ppp_protocol = is_ip6 ? BNG_PPP_PROTO_IP6 : BNG_PPP_PROTO_IP4,
	      .sequence = seq0,
	      .tos = sess0->tos,
	      .vtf = sess0->data_vtf,
	      .length = len0,
	    };
	    next0 = bng_l2tp_send (vm, lm, b0, t0, sess0->tunnel_index, &x0,
				   thread_index, &ip4_id, &result0);
	  }
	  if (PREDICT_FALSE (result0 != BNG_L2TP_TX_SENT))
	    {
	      if (result0 == BNG_L2TP_TX_UNREACHABLE)
		{
		  action0 = ENCAP_UNREACHABLE;
		  error0 = BNG_L2TP_ENCAP_ERROR_UNREACHABLE;
		  goto done;
		}
	      if (result0 == BNG_L2TP_TX_DF_DROP)
		{
		  action0 = ENCAP_DF_DROP;
		  error0 = BNG_L2TP_ENCAP_ERROR_DF_DROP;
		  goto done;
		}
	      /* Fragmented: sent, counted as the session's, not queued
	       * (the header comment says why). */
	      action0 = ENCAP_OUTER_FRAG;
	      error0 = BNG_L2TP_ENCAP_ERROR_OUTER_FRAG;
	    }
	  else if (PREDICT_FALSE (sess0->flags & BNG_L2TP_S_SCHED))
	    {
	      /* The scheduler takes the finished outer packet and
	       * releases it into the routed path through the peer
	       * route's load balance. A tunnel whose route has none
	       * cannot reach here: it is unreachable. */
	      if (bng_qos_enqueue (lm->qos, sess0->scheduler, b0, bi0, ip0, len0,
				   vlib_buffer_length_in_chain (vm, b0), is_ip6,
				   tsc0, thread_index) == BNG_QOS_VERDICT_QUEUED)
		{
		  bng_qos_buffer (b0)->release =
		    (t0->flags & BNG_L2TP_T_IP6) ? BNG_QOS_RELEASE_IP6 :
						   BNG_QOS_RELEASE_IP4;
		  vnet_buffer (b0)->ip.adj_index[VLIB_TX] = t0->lbi;
		  queued0 = 1;
		  action0 = ENCAP_QUEUED;
		  error0 = BNG_L2TP_ENCAP_ERROR_QUEUED;
		}
	      else
		{
		  next0 = BNG_L2TP_TX_NEXT_DROP;
		  action0 = ENCAP_SCHED_LIMIT;
		  error0 = BNG_L2TP_ENCAP_ERROR_SCHED_LIMIT;
		}
	      goto done;
	    }
	  vlib_increment_combined_counter (txc, thread_index, session_index0, 1,
					   len0);

	done:
	  if (next0 == BNG_L2TP_TX_NEXT_DROP)
	    b0->error = node->errors[error0];

	  if (PREDICT_FALSE ((node->flags & VLIB_NODE_FLAG_TRACE) &&
			     (b0->flags & VLIB_BUFFER_IS_TRACED)))
	    {
	      bng_l2tp_encap_trace_t *t =
		vlib_add_trace (vm, node, b0, sizeof (*t));
	      t->session_index = session_index0;
	      t->length = len0;
	      t->is_ip6 = is_ip6;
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
	  if (next0 != BNG_L2TP_TX_NEXT_DROP)
	    counts[error0]++;
	  vlib_validate_buffer_enqueue_x1 (vm, node, next_index, to_next,
					   n_left_to_next, bi0, next0);
	}
      vlib_put_next_frame (vm, node, next_index, n_left_to_next);
    }

  bng_l2tp_ip4_id_put (lm, thread_index, ip4_id);
  if (PREDICT_FALSE (ho.n))
    {
      u32 n_enq = bng_qos_handoff_flush (
	vm, node, is_ip6 ? lm->fq_encap6 : lm->fq_encap4, &ho);
      counts[BNG_L2TP_ENCAP_ERROR_HANDOFF] += n_enq;
      counts[BNG_L2TP_ENCAP_ERROR_HANDOFF_CONGESTION] += ho.n - n_enq;
    }
  for (u32 i = 0; i < BNG_L2TP_ENCAP_N_ERROR; i++)
    if (counts[i])
      vlib_node_increment_counter (vm, node->node_index, i, counts[i]);
  return frame->n_vectors;
}

VLIB_NODE_FN (bng_l2tp_encap4_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return bng_l2tp_encap_inline (vm, node, frame, 0);
}

VLIB_NODE_FN (bng_l2tp_encap6_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return bng_l2tp_encap_inline (vm, node, frame, 1);
}

/* The head of the four nodes that send into a tunnel (bng_l2tp.h,
 * bng_l2tp_tx_next_t): the arc a tunnel's forwarding object adds here
 * exists in its siblings at the same index. */
#ifndef CLIB_MARCH_VARIANT
VLIB_REGISTER_NODE (bng_l2tp_encap4_node) = {
  .name = "bng-l2tp-encap4",
  .vector_size = sizeof (u32),
  .format_trace = format_bng_l2tp_encap_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = BNG_L2TP_ENCAP_N_ERROR,
  .error_counters = bng_l2tp_encap_error_counters,
  .n_next_nodes = BNG_L2TP_TX_N_NEXT,
  .next_nodes = {
    [BNG_L2TP_TX_NEXT_DROP] = "error-drop",
    [BNG_L2TP_TX_NEXT_IP4_FRAG] = "ip4-frag",
    [BNG_L2TP_TX_NEXT_IP6_FRAG] = "ip6-frag",
    [BNG_L2TP_TX_NEXT_IP4_ICMP_ERROR] = "ip4-icmp-error",
    [BNG_L2TP_TX_NEXT_IP6_ICMP_ERROR] = "ip6-icmp-error",
  },
};

VLIB_REGISTER_NODE (bng_l2tp_encap6_node) = {
  .name = "bng-l2tp-encap6",
  .vector_size = sizeof (u32),
  .format_trace = format_bng_l2tp_encap_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = BNG_L2TP_ENCAP_N_ERROR,
  .error_counters = bng_l2tp_encap_error_counters,
  .sibling_of = "bng-l2tp-encap4",
};
#endif
