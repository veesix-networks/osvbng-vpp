/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * bng-pppoe-bridge-encap: the downstream half of a session handed off
 * to an L2TP tunnel (osvbng ADR 0079 points 5 and 14; rfc2661 5.3: the
 * LAC forwards what the tunnel delivers to the remote system).
 * bng_l2tp's input node sends each PPP frame of a bridged session here
 * by a next arc it resolves by name, the buffer at the PPP protocol
 * field with the frame's length, and this plugin's index of the
 * session in the bridge slot (bng_ppp.h). The index was given to
 * bng_l2tp by a control plane in another call than the one that made
 * the session, so it is checked before anything is read through it.
 *
 * Per frame: the session must be programmed and handed off; the PPP
 * payload must fit the peer's MRU (a PPP frame cannot be fragmented
 * here and no ICMP can answer for it: the LNS negotiated the MRU with
 * the peer, so an oversize frame is the LNS's error, dropped and
 * counted); the protocol field is read by its low bit (rfc1661 6.5)
 * to find an IPv4 or IPv6 packet for the policer and the scheduler's
 * class; then the session's rewrite up to the PPPoE LENGTH is written
 * in front of the frame as it came, the protocol field included and
 * unchanged (rfc2516 section 4).
 *
 * The session's QoS is a terminated session's (point 14): the
 * downstream policer meters the IP packet before the rewrite, the
 * scheduler queues the finished frame, both on the downstream owner,
 * which is the session's owner or its port tree's. A frame that is not
 * IP is never metered and is queued in the best effort class, so the
 * LNS's LCP and NCP frames are not dropped by the subscriber's rate
 * and stay in order with its data. A packet off the owner is handed to
 * it through this node's own frame queue.
 *
 * Context B. Single loop with the next session's line prefetched; the
 * session line is the only load besides the packet.
 */

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/ip/ip4_packet.h>
#include <vnet/ip/ip6_packet.h>

#include <bng_pppoe/bng_pppoe.h>

typedef struct
{
  u32 session_index;
  u16 session_id;
  u16 ppp_proto;
  u16 length;
  u8 action; /* bridge_action_t */
} bng_pppoe_bridge_trace_t;

typedef enum
{
  BRIDGE_SENT,
  BRIDGE_NO_SESSION,
  BRIDGE_TOO_BIG,
  BRIDGE_POLICED,
  BRIDGE_HANDOFF,
  BRIDGE_QUEUED,
  BRIDGE_SCHED_LIMIT,
} bridge_action_t;

static u8 *
format_bng_pppoe_bridge_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  bng_pppoe_bridge_trace_t *t = va_arg (*args, bng_pppoe_bridge_trace_t *);
  static const char *actions[] = { "sent",
				   "no handed-off session",
				   "over the peer's MRU",
				   "dropped by the policer",
				   "handed to the session's owner",
				   "queued by the scheduler",
				   "dropped at the scheduler's limit" };
  s = format (s, "pppoe-bridge-encap session %d id %u proto 0x%04x %u bytes: %s",
	      (i32) t->session_index, t->session_id, t->ppp_proto, t->length,
	      actions[t->action]);
  return s;
}

#define foreach_bng_pppoe_bridge_error                                        \
  _ (SENT, sent, INFO, "PPP frames from the tunnel sent to the peer")         \
  _ (NO_SESSION, no_session, ERROR,                                           \
     "dropped, the index names no handed-off session")                        \
  _ (SHORT, truncated, ERROR, "dropped, no PPP protocol field")               \
  _ (TOO_BIG, too_big, ERROR, "dropped, over the peer's MRU")                 \
  _ (POLICED, policed, ERROR, "IP dropped by the session's policer")          \
  _ (HANDOFF, handoff, INFO, "handed to the session's owner")                 \
  _ (HANDOFF_CONGESTION, handoff_congestion, ERROR,                           \
     "dropped, the owner's frame queue is full")                              \
  _ (QUEUED, queued, INFO, "queued by the session's scheduler")               \
  _ (SCHED_LIMIT, sched_limit, ERROR,                                         \
     "dropped at the scheduler's class limit")

typedef enum
{
#define _(f, n, s, d) BNG_PPPOE_BRIDGE_ERROR_##f,
  foreach_bng_pppoe_bridge_error
#undef _
    BNG_PPPOE_BRIDGE_N_ERROR,
} bng_pppoe_bridge_error_t;

static vlib_error_desc_t bng_pppoe_bridge_error_counters[] = {
#define _(f, n, s, d) { #n, d, VL_COUNTER_SEVERITY_##s },
  foreach_bng_pppoe_bridge_error
#undef _
};

typedef enum
{
  BNG_PPPOE_BRIDGE_NEXT_DROP,
  BNG_PPPOE_BRIDGE_NEXT_TX,
  BNG_PPPOE_BRIDGE_N_NEXT,
} bng_pppoe_bridge_next_t;

/* What the scheduler reads its class from for a frame that carries no
 * IP: the default codepoint, best effort in every class mode. */
static const ip4_header_t bridge_best_effort;

VLIB_NODE_FN (bng_pppoe_bridge_encap_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;
  clib_thread_index_t thread_index = vm->thread_index;
  u32 n_left_from, *from, *to_next, next_index;
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b = bufs;
  u32 counts[BNG_PPPOE_BRIDGE_N_ERROR] = { 0 };
  bng_qos_handoff_t ho = { .n = 0 };
  u64 tsc0 = clib_cpu_time_now ();
  u64 time0 = tsc0 >> POLICER_TICKS_PER_PERIOD_SHIFT;
  /* The rewrite less the PPP protocol it ends with: the frame brings
   * its own. */
  const u32 proto_len = sizeof (((bng_pppoe_header_t *) 0)->ppp_proto);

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
	  u32 next0 = BNG_PPPOE_BRIDGE_NEXT_TX;
	  u32 session_index0 = bng_bridge_handle (b0);
	  u32 len0 = vlib_buffer_length_in_chain (vm, b0);
	  u32 hdr0 = 0, ip_len0 = 0, rw0;
	  bng_pppoe_session_t *sess0 = 0;
	  u8 *ppp0 = vlib_buffer_get_current (b0);
	  u16 pp0 = 0, owner0 = ~0;
	  u8 queued0 = 0, is_ip60 = 0;
	  u8 action0 = BRIDGE_SENT, error0 = BNG_PPPOE_BRIDGE_ERROR_SENT;

	  if (PREDICT_TRUE (n_left_from >= 3))
	    {
	      vlib_prefetch_buffer_header (b[2], LOAD);
	      CLIB_PREFETCH (b[2]->data - BNG_PPPOE_REWRITE_MAX,
			     2 * CLIB_CACHE_LINE_BYTES, STORE);
	    }
	  /* An index is prefetched by its bound alone; whether it is live
	   * is checked when the frame's turn comes. */
	  if (PREDICT_TRUE (n_left_from >= 2 &&
			    bng_bridge_handle (b[1]) < vec_len (pm->sessions)))
	    CLIB_PREFETCH (pm->sessions + bng_bridge_handle (b[1]),
			   CLIB_CACHE_LINE_BYTES, LOAD);

	  from += 1;
	  b += 1;
	  n_left_from -= 1;
	  to_next[0] = bi0;
	  to_next += 1;
	  n_left_to_next -= 1;

	  /* A slot's flags are cleared when its session is deleted, so an
	   * index that outlived its session fails here, as does one that
	   * names a session that is not handed off. */
	  if (PREDICT_FALSE (session_index0 >= vec_len (pm->sessions) ||
			     !(pm->sessions[session_index0].flags &
			       BNG_PPPOE_F_BRIDGE)))
	    {
	      session_index0 = ~0;
	      next0 = BNG_PPPOE_BRIDGE_NEXT_DROP;
	      action0 = BRIDGE_NO_SESSION;
	      error0 = BNG_PPPOE_BRIDGE_ERROR_NO_SESSION;
	      goto done;
	    }
	  sess0 = pm->sessions + session_index0;

	  pp0 = bng_ppp_protocol (ppp0, b0->current_length, &hdr0);
	  if (PREDICT_FALSE (hdr0 == 0))
	    {
	      next0 = BNG_PPPOE_BRIDGE_NEXT_DROP;
	      action0 = BRIDGE_NO_SESSION;
	      error0 = BNG_PPPOE_BRIDGE_ERROR_SHORT;
	      goto done;
	    }
	  /* The MRU bounds the Information field (rfc1661 6.1), what
	   * follows the protocol. */
	  if (PREDICT_FALSE (len0 - hdr0 > sess0->ppp_mtu))
	    {
	      next0 = BNG_PPPOE_BRIDGE_NEXT_DROP;
	      action0 = BRIDGE_TOO_BIG;
	      error0 = BNG_PPPOE_BRIDGE_ERROR_TOO_BIG;
	      goto done;
	    }
	  /* The IP the frame carries, when its header is whole in this
	   * buffer: what the policer meters and may mark, and where the
	   * scheduler reads the class. */
	  if (pp0 == BNG_PPP_PROTO_IP4 &&
	      b0->current_length >= hdr0 + sizeof (ip4_header_t))
	    ip_len0 = len0 - hdr0;
	  else if (pp0 == BNG_PPP_PROTO_IP6 &&
		   b0->current_length >= hdr0 + sizeof (ip6_header_t))
	    {
	      ip_len0 = len0 - hdr0;
	      is_ip60 = 1;
	    }

	  /* The downstream QoS on its owner, as the encap nodes have it:
	   * the session's owner, or the owner of the tree on its port for
	   * a shaped session (ADR 0060 point 5). */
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
		  action0 = BRIDGE_HANDOFF;
		  error0 = BNG_PPPOE_BRIDGE_ERROR_HANDOFF;
		  goto done;
		}
	      if (ip_len0 && sess0->policer[BNG_QOS_DOWN] != BNG_QOS_NO_POLICER &&
		  bng_qos_police (pm->qos, sess0->policer[BNG_QOS_DOWN],
				  ppp0 + hdr0, ip_len0, time0, is_ip60,
				  thread_index) == BNG_QOS_VERDICT_DROP)
		{
		  next0 = BNG_PPPOE_BRIDGE_NEXT_DROP;
		  action0 = BRIDGE_POLICED;
		  error0 = BNG_PPPOE_BRIDGE_ERROR_POLICED;
		  goto done;
		}
	    }

	  rw0 = sess0->rewrite_len - proto_len;
	  vlib_buffer_advance (b0, -(word) rw0);
	  clib_memcpy_fast (vlib_buffer_get_current (b0), sess0->rewrite, rw0);
	  {
	    /* LENGTH covers the PPP protocol and the payload (rfc2516
	     * section 4): the frame as it came. */
	    bng_pppoe_header_t *h0 =
	      (bng_pppoe_header_t *) (ppp0 - STRUCT_OFFSET_OF (bng_pppoe_header_t,
								ppp_proto));
	    h0->length = clib_host_to_net_u16 (len0);
	  }
	  vnet_buffer (b0)->sw_if_index[VLIB_TX] = sess0->tx_sw_if_index;

	  if (PREDICT_FALSE (sess0->flags & BNG_PPPOE_F_SCHED))
	    {
	      if (bng_qos_enqueue (pm->qos, sess0->scheduler, b0, bi0,
				   ip_len0 ? (void *) (ppp0 + hdr0) :
					     (void *) &bridge_best_effort,
				   ip_len0, len0 + rw0, is_ip60, tsc0,
				   thread_index) == BNG_QOS_VERDICT_QUEUED)
		{
		  queued0 = 1;
		  action0 = BRIDGE_QUEUED;
		  error0 = BNG_PPPOE_BRIDGE_ERROR_QUEUED;
		}
	      else
		{
		  next0 = BNG_PPPOE_BRIDGE_NEXT_DROP;
		  action0 = BRIDGE_SCHED_LIMIT;
		  error0 = BNG_PPPOE_BRIDGE_ERROR_SCHED_LIMIT;
		}
	      goto done;
	    }
	  /* Counted as the PPPoE session it is, by the IP it carries: a
	   * frame that is not IP is neither a packet nor octets of it
	   * (bng_pppoe_input.c says why). */
	  vlib_increment_combined_counter (is_ip60 ? &pm->tx6_counters :
						     &pm->tx_counters,
					   thread_index, session_index0,
					   ip_len0 != 0, ip_len0);

	done:
	  if (next0 == BNG_PPPOE_BRIDGE_NEXT_DROP)
	    b0->error = node->errors[error0];

	  if (PREDICT_FALSE ((node->flags & VLIB_NODE_FLAG_TRACE) &&
			     (b0->flags & VLIB_BUFFER_IS_TRACED)))
	    {
	      bng_pppoe_bridge_trace_t *t =
		vlib_add_trace (vm, node, b0, sizeof (*t));
	      t->session_index = session_index0;
	      t->session_id = sess0 ? sess0->session_id : 0;
	      t->ppp_proto = pp0;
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
	  /* A dropped frame is counted by error-drop, from the error set
	   * above: counting it here too would show it twice. */
	  if (next0 != BNG_PPPOE_BRIDGE_NEXT_DROP)
	    counts[error0]++;
	  vlib_validate_buffer_enqueue_x1 (vm, node, next_index, to_next,
					   n_left_to_next, bi0, next0);
	}
      vlib_put_next_frame (vm, node, next_index, n_left_to_next);
    }

  if (PREDICT_FALSE (ho.n))
    {
      u32 n_enq = bng_qos_handoff_flush (vm, node, pm->fq_bridge, &ho);
      counts[BNG_PPPOE_BRIDGE_ERROR_HANDOFF] += n_enq;
      counts[BNG_PPPOE_BRIDGE_ERROR_HANDOFF_CONGESTION] += ho.n - n_enq;
    }
  for (u32 i = 0; i < BNG_PPPOE_BRIDGE_N_ERROR; i++)
    if (counts[i])
      vlib_node_increment_counter (vm, node->node_index, i, counts[i]);
  return frame->n_vectors;
}

VLIB_REGISTER_NODE (bng_pppoe_bridge_encap_node) = {
  .name = "bng-pppoe-bridge-encap",
  .vector_size = sizeof (u32),
  .format_trace = format_bng_pppoe_bridge_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = BNG_PPPOE_BRIDGE_N_ERROR,
  .error_counters = bng_pppoe_bridge_error_counters,
  .n_next_nodes = BNG_PPPOE_BRIDGE_N_NEXT,
  .next_nodes = {
    [BNG_PPPOE_BRIDGE_NEXT_DROP] = "error-drop",
    [BNG_PPPOE_BRIDGE_NEXT_TX] = "interface-output",
  },
};
