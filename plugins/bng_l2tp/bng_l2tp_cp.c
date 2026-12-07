/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * bng-l2tp-cp-encap: what this node's own side originates into a
 * tunnel (osvbng ADR 0080 point 6, ADR 0073 point 6). Four senders, all
 * with the kind and the index of the target in the punt slots
 * (bng_punt.h):
 *
 *   bng-punt-egress   a control plane's inject addressed to a tunnel
 *                     (a control message from its L2TP header) or to
 *                     a session (a PPP frame from its protocol field)
 *   the input nodes   an Echo-Reply to a session's Echo-Request, a
 *                     PPP frame like the control plane's
 *   the echo process  a session's own Echo-Request, the same
 *   bng_srg           a session's Router Advertisement (osvbng ADR 0087
 *                     point 6), the same: that plugin's process finds
 *                     this node by name and gates on its own group
 *
 * A control message is the control plane's whole: this node adds the
 * outer headers and nothing else, always with the UDP checksum
 * (rfc2661 8.1: "It is recommended that UDP checksums always be
 * enabled on control packets"), the tunnel's control DSCP and its flow
 * label.
 *
 * A PPP frame gets the data header with the Priority bit (3.1: "LCP
 * echo requests used as a keepalive for the link, for instance, should
 * generally be sent with this bit set to 1"; every frame sent here is
 * link or network control, none is subscriber data), Ns on the
 * session's owner when the session sequences, and the session's outer
 * headers. It takes no part in the session's QoS: control is neither
 * policed nor queued behind the subscriber's data.
 *
 * The index is checked before it is used: the control plane may name
 * what it has just deleted. Context B at control rate; the main thread
 * for an inject and the echo process, a worker for an Echo-Reply.
 */

#include <vlib/vlib.h>
#include <vnet/vnet.h>

#include <bng_l2tp/bng_l2tp.h>
#include <bng_l2tp/bng_l2tp_tx.h>
#include <bng_punt/bng_punt.h>

typedef struct
{
  u32 handle;
  u16 length;
  u8 kind;
  u8 action; /* cp_action_t */
} bng_l2tp_cp_trace_t;

typedef enum
{
  CP_SENT,
  CP_NO_TARGET,
  CP_HANDOFF,
  CP_FRAGMENTED,
  CP_UNREACHABLE,
  CP_DF_DROP,
} cp_action_t;

/* The node function is built once per CPU variant (CMakeLists.txt);
 * everything that is not a node function is built once. */
#ifndef CLIB_MARCH_VARIANT
static u8 *
format_bng_l2tp_cp_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  bng_l2tp_cp_trace_t *t = va_arg (*args, bng_l2tp_cp_trace_t *);
  static const char *actions[] = {
    "sent",
    "no such tunnel or session",
    "handed to the session's owner",
    "sent, outer packet fragmented",
    "dropped, the tunnel's peer has no route",
    "dropped, outer packet over the path MTU with DF",
  };
  s = format (s, "l2tp-cp-encap %s %u, %u bytes: %s",
	      t->kind == BNG_PUNT_KIND_L2TP_TUNNEL ? "control for tunnel" :
						     "PPP for session",
	      t->handle, t->length, actions[t->action]);
  return s;
}
#endif

#define foreach_bng_l2tp_cp_error                                             \
  _ (CONTROL, control_sent, INFO, "control messages sent")                    \
  _ (PPP, ppp_sent, INFO, "PPP frames sent")                                  \
  _ (NO_TARGET, no_target, ERROR,                                             \
     "dropped, the index names no tunnel or terminated session")              \
  _ (HANDOFF, handoff, INFO, "handed to the session's owner")                 \
  _ (HANDOFF_CONGESTION, handoff_congestion, ERROR,                           \
     "dropped, the owner's frame queue is full")                              \
  _ (OUTER_FRAG, outer_fragmented, INFO,                                      \
     "outer packet over the path MTU, fragmented")                            \
  _ (UNREACHABLE, unreachable, ERROR,                                         \
     "dropped, the tunnel's peer has no route")                               \
  _ (DF_DROP, df_drop, ERROR,                                                 \
     "dropped, outer packet over the path MTU with DF")

typedef enum
{
#define _(f, n, s, d) BNG_L2TP_CP_ERROR_##f,
  foreach_bng_l2tp_cp_error
#undef _
    BNG_L2TP_CP_N_ERROR,
} bng_l2tp_cp_error_t;

#ifndef CLIB_MARCH_VARIANT
static vlib_error_desc_t bng_l2tp_cp_error_counters[] = {
#define _(f, n, s, d) { #n, d, VL_COUNTER_SEVERITY_##s },
  foreach_bng_l2tp_cp_error
#undef _
};
#endif

VLIB_NODE_FN (bng_l2tp_cp_encap_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  clib_thread_index_t thread_index = vm->thread_index;
  u32 n_left_from, *from, *to_next, next_index;
  u32 counts[BNG_L2TP_CP_N_ERROR] = { 0 };
  bng_qos_handoff_t ho = { .n = 0 };
  u16 ip4_id = bng_l2tp_ip4_id_get (lm, thread_index);

  from = vlib_frame_vector_args (frame);
  n_left_from = frame->n_vectors;
  next_index = node->cached_next_index;

  while (n_left_from > 0)
    {
      u32 n_left_to_next;
      vlib_get_next_frame (vm, node, next_index, to_next, n_left_to_next);

      while (n_left_from > 0 && n_left_to_next > 0)
	{
	  u32 bi0 = from[0];
	  vlib_buffer_t *b0 = vlib_get_buffer (vm, bi0);
	  u32 next0 = BNG_L2TP_TX_NEXT_DROP;
	  u32 kind0 = vnet_buffer_punt_kind (b0);
	  u32 handle0 = vnet_buffer_punt_handle (b0);
	  u32 len0 = vlib_buffer_length_in_chain (vm, b0);
	  u32 tunnel_index0;
	  bng_l2tp_tunnel_t *t0;
	  u16 owner0 = ~0;
	  u8 action0 = CP_SENT, error0;
	  bng_l2tp_tx_result_t result0 = BNG_L2TP_TX_SENT;

	  from += 1;
	  n_left_from -= 1;
	  to_next[0] = bi0;
	  to_next += 1;
	  n_left_to_next -= 1;

	  if (kind0 == BNG_PUNT_KIND_L2TP_TUNNEL)
	    {
	      if (PREDICT_FALSE (pool_is_free_index (lm->tunnels, handle0)))
		goto no_target;
	      tunnel_index0 = handle0;
	      t0 = pool_elt_at_index (lm->tunnels, tunnel_index0);
	      {
		bng_l2tp_tx_t x0 = { .tos = t0->control_tos,
				     .vtf = t0->control_vtf,
				     .length = len0 };
		next0 = bng_l2tp_send (vm, lm, b0, t0, tunnel_index0, &x0,
				       thread_index, &ip4_id, &result0);
	      }
	      error0 = BNG_L2TP_CP_ERROR_CONTROL;
	      if (PREDICT_TRUE (result0 == BNG_L2TP_TX_SENT ||
				result0 == BNG_L2TP_TX_FRAGMENTED))
		bng_l2tp_tunnel_count (lm, BNG_L2TP_TUNNEL_COUNTER_CONTROL_TX,
				       thread_index, tunnel_index0);
	    }
	  else if (kind0 == BNG_PUNT_KIND_L2TP_SESSION)
	    {
	      bng_l2tp_session_t *sess0;
	      int seq0;
	      /* A bridged session's PPP is its two ends' own: nothing is
	       * originated into it here. */
	      if (PREDICT_FALSE (
		    pool_is_free_index (lm->sessions, handle0) ||
		    (lm->sessions[handle0].flags & BNG_L2TP_S_BRIDGE)))
		goto no_target;
	      sess0 = pool_elt_at_index (lm->sessions, handle0);
	      tunnel_index0 = sess0->tunnel_index;
	      t0 = pool_elt_at_index (lm->tunnels, tunnel_index0);
	      seq0 = (sess0->flags & BNG_L2TP_S_SEQ) != 0;
	      /* Ns has one writer (osvbng ADR 0080 point 6). */
	      if (PREDICT_FALSE (seq0 && sess0->owner != thread_index))
		{
		  owner0 = sess0->owner;
		  action0 = CP_HANDOFF;
		  error0 = BNG_L2TP_CP_ERROR_HANDOFF;
		  goto done;
		}
	      {
		bng_l2tp_tx_t x0 = {
		  .session = sess0,
		  .priority = 1,
		  .sequence = seq0,
		  .tos = sess0->tos,
		  .vtf = sess0->data_vtf,
		  .length = len0,
		};
		next0 = bng_l2tp_send (vm, lm, b0, t0, tunnel_index0, &x0,
				       thread_index, &ip4_id, &result0);
	      }
	      error0 = BNG_L2TP_CP_ERROR_PPP;
	    }
	  else
	    {
	    no_target:
	      action0 = CP_NO_TARGET;
	      error0 = BNG_L2TP_CP_ERROR_NO_TARGET;
	      goto done;
	    }

	  if (PREDICT_FALSE (result0 != BNG_L2TP_TX_SENT))
	    {
	      if (result0 == BNG_L2TP_TX_UNREACHABLE)
		{
		  action0 = CP_UNREACHABLE;
		  error0 = BNG_L2TP_CP_ERROR_UNREACHABLE;
		}
	      else if (result0 == BNG_L2TP_TX_DF_DROP)
		{
		  action0 = CP_DF_DROP;
		  error0 = BNG_L2TP_CP_ERROR_DF_DROP;
		}
	      else
		{
		  /* Sent, as fragments: counted as both. */
		  action0 = CP_FRAGMENTED;
		  counts[BNG_L2TP_CP_ERROR_OUTER_FRAG]++;
		}
	    }

	done:
	  if (next0 == BNG_L2TP_TX_NEXT_DROP)
	    b0->error = node->errors[error0];

	  if (PREDICT_FALSE ((node->flags & VLIB_NODE_FLAG_TRACE) &&
			     (b0->flags & VLIB_BUFFER_IS_TRACED)))
	    {
	      bng_l2tp_cp_trace_t *t = vlib_add_trace (vm, node, b0, sizeof (*t));
	      t->handle = handle0;
	      t->length = len0;
	      t->kind = kind0;
	      t->action = action0;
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
      u32 n_enq = bng_qos_handoff_flush (vm, node, lm->fq_cp, &ho);
      counts[BNG_L2TP_CP_ERROR_HANDOFF] += n_enq;
      counts[BNG_L2TP_CP_ERROR_HANDOFF_CONGESTION] += ho.n - n_enq;
    }
  for (u32 i = 0; i < BNG_L2TP_CP_N_ERROR; i++)
    if (counts[i])
      vlib_node_increment_counter (vm, node->node_index, i, counts[i]);
  return frame->n_vectors;
}

/* A sibling of bng-l2tp-encap4 (bng_l2tp.h, bng_l2tp_tx_next_t). */
#ifndef CLIB_MARCH_VARIANT
VLIB_REGISTER_NODE (bng_l2tp_cp_encap_node) = {
  .name = "bng-l2tp-cp-encap",
  .vector_size = sizeof (u32),
  .format_trace = format_bng_l2tp_cp_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = BNG_L2TP_CP_N_ERROR,
  .error_counters = bng_l2tp_cp_error_counters,
  .sibling_of = "bng-l2tp-encap4",
};
#endif
