/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * bng-l2tp-bridge-encap: the upstream half of a LAC's session (osvbng
 * ADR 0079 point 5; rfc2661 5.3: PPP frames from the remote system are
 * "encapsulated in L2TP, and forwarded over the appropriate tunnel").
 * The plugin that holds the session's access side (bng_pppoe) sends
 * each of its PPP frames here by a next arc it resolves by name, LCP
 * and the NCPs included, the buffer at the PPP protocol field with the
 * frame's length, this plugin's index of the bridged session in the
 * bridge slot and the access side's owner thread beside it
 * (bng_ppp.h). The index came from a control plane in another call
 * than the one that made the session, so it is checked before anything
 * is read through it.
 *
 * The frame is sent as it came behind 0xFF 0x03 and the data header
 * (bng_l2tp_tx.h): nothing of it is parsed, and its QoS was applied by
 * the access side before the arc (point 14).
 *
 * Sequencing (rfc2661 5.4). A LAC never asks for it; the LNS turns it
 * on and off by what it sends, and the input node records which on the
 * session. While it is on, each frame carries the session's next Ns,
 * and Ns has one writer: the access side's owner, where a frame that
 * arrived elsewhere is handed through this node's own frame queue.
 * While it is off the counter is left alone, so sequencing that
 * resumes continues from where it stopped (5.4: "the sequence number
 * state picks up where it left off"). A session that never sequences
 * takes no hop.
 *
 * Context B. Single loop; the next frame's session line is prefetched.
 */

#include <vlib/vlib.h>
#include <vnet/vnet.h>

#include <bng_l2tp/bng_l2tp.h>
#include <bng_l2tp/bng_l2tp_tx.h>

typedef struct
{
  u32 session_index;
  u16 length;
  u8 action; /* bridge_action_t */
} bng_l2tp_bridge_trace_t;

typedef enum
{
  BRIDGE_SENT,
  BRIDGE_NO_SESSION,
  BRIDGE_HANDOFF,
  BRIDGE_FRAGMENTED,
  BRIDGE_UNREACHABLE,
  BRIDGE_DF_DROP,
} bridge_action_t;

/* The node function is built once per CPU variant (CMakeLists.txt);
 * everything that is not a node function is built once. */
#ifndef CLIB_MARCH_VARIANT
static u8 *
format_bng_l2tp_bridge_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  bng_l2tp_bridge_trace_t *t = va_arg (*args, bng_l2tp_bridge_trace_t *);
  static const char *actions[] = {
    "encapsulated",
    "no bridged session",
    "handed to the session's owner",
    "encapsulated, outer packet fragmented",
    "dropped, the tunnel's peer has no route",
    "dropped, outer packet over the path MTU with DF",
  };
  s = format (s, "l2tp-bridge-encap session %d %u bytes: %s",
	      (i32) t->session_index, t->length, actions[t->action]);
  return s;
}
#endif

#define foreach_bng_l2tp_bridge_error                                         \
  _ (ENCAP, encapsulated, INFO, "PPP frames sent into the tunnel")            \
  _ (NO_SESSION, no_session, ERROR,                                           \
     "dropped, the index names no bridged session")                           \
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
#define _(f, n, s, d) BNG_L2TP_BRIDGE_ERROR_##f,
  foreach_bng_l2tp_bridge_error
#undef _
    BNG_L2TP_BRIDGE_N_ERROR,
} bng_l2tp_bridge_error_t;

#ifndef CLIB_MARCH_VARIANT
static vlib_error_desc_t bng_l2tp_bridge_error_counters[] = {
#define _(f, n, s, d) { #n, d, VL_COUNTER_SEVERITY_##s },
  foreach_bng_l2tp_bridge_error
#undef _
};
#endif

VLIB_NODE_FN (bng_l2tp_bridge_encap_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  clib_thread_index_t thread_index = vm->thread_index;
  const u32 n_threads = vlib_get_n_threads ();
  u32 n_left_from, *from, *to_next, next_index;
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b = bufs;
  u32 counts[BNG_L2TP_BRIDGE_N_ERROR] = { 0 };
  bng_qos_handoff_t ho = { .n = 0 };
  u16 ip4_id = bng_l2tp_ip4_id_get (lm, thread_index);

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
	  u32 session_index0 = bng_bridge_handle (b0);
	  u32 len0 = vlib_buffer_length_in_chain (vm, b0);
	  bng_l2tp_session_t *sess0;
	  bng_l2tp_tunnel_t *t0;
	  u16 owner0 = ~0;
	  u8 action0 = BRIDGE_SENT, error0 = BNG_L2TP_BRIDGE_ERROR_ENCAP;
	  bng_l2tp_tx_result_t result0;
	  int seq0;

	  if (PREDICT_TRUE (n_left_from >= 3))
	    {
	      vlib_prefetch_buffer_header (b[2], LOAD);
	      CLIB_PREFETCH (b[2]->data - BNG_L2TP_ENCAP_MAX,
			     2 * CLIB_CACHE_LINE_BYTES, STORE);
	    }
	  /* An index is prefetched by its bound alone; whether it names
	   * a bridged session is checked when the frame's turn comes. */
	  if (PREDICT_TRUE (n_left_from >= 2 &&
			    bng_bridge_handle (b[1]) < vec_len (lm->sessions)))
	    CLIB_PREFETCH (lm->sessions + bng_bridge_handle (b[1]),
			   CLIB_CACHE_LINE_BYTES, LOAD);

	  from += 1;
	  b += 1;
	  n_left_from -= 1;
	  to_next[0] = bi0;
	  to_next += 1;
	  n_left_to_next -= 1;

	  /* A slot's flags are cleared when its session is deleted, so
	   * an index that outlived its session fails here, as does one
	   * that now names a terminated session. */
	  if (PREDICT_FALSE (session_index0 >= vec_len (lm->sessions) ||
			     !(lm->sessions[session_index0].flags &
			       BNG_L2TP_S_BRIDGE)))
	    {
	      session_index0 = ~0;
	      action0 = BRIDGE_NO_SESSION;
	      error0 = BNG_L2TP_BRIDGE_ERROR_NO_SESSION;
	      goto done;
	    }
	  sess0 = lm->sessions + session_index0;
	  t0 = pool_elt_at_index (lm->tunnels, sess0->tunnel_index);
	  CLIB_PREFETCH (t0, CLIB_CACHE_LINE_BYTES, LOAD);

	  seq0 = sess0->peer_sequences;
	  if (PREDICT_FALSE (seq0))
	    {
	      /* Ns on its one writer. An owner this VPP does not have is
	       * the sender's error; the frame is sequenced here instead
	       * of being lost. */
	      u32 o0 = bng_bridge_owner (b0);
	      if (o0 != thread_index && o0 < n_threads)
		{
		  owner0 = o0;
		  action0 = BRIDGE_HANDOFF;
		  error0 = BNG_L2TP_BRIDGE_ERROR_HANDOFF;
		  goto done;
		}
	    }

	  {
	    /* The frame brings its own protocol field. */
	    bng_l2tp_tx_t x0 = {
	      .session = sess0,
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
		  action0 = BRIDGE_UNREACHABLE;
		  error0 = BNG_L2TP_BRIDGE_ERROR_UNREACHABLE;
		}
	      else if (result0 == BNG_L2TP_TX_DF_DROP)
		{
		  action0 = BRIDGE_DF_DROP;
		  error0 = BNG_L2TP_BRIDGE_ERROR_DF_DROP;
		}
	      else
		{
		  action0 = BRIDGE_FRAGMENTED;
		  error0 = BNG_L2TP_BRIDGE_ERROR_OUTER_FRAG;
		}
	    }

	done:
	  if (next0 == BNG_L2TP_TX_NEXT_DROP)
	    b0->error = node->errors[error0];

	  if (PREDICT_FALSE ((node->flags & VLIB_NODE_FLAG_TRACE) &&
			     (b0->flags & VLIB_BUFFER_IS_TRACED)))
	    {
	      bng_l2tp_bridge_trace_t *t =
		vlib_add_trace (vm, node, b0, sizeof (*t));
	      t->session_index = session_index0;
	      t->length = len0;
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
      u32 n_enq = bng_qos_handoff_flush (vm, node, lm->fq_bridge, &ho);
      counts[BNG_L2TP_BRIDGE_ERROR_HANDOFF] += n_enq;
      counts[BNG_L2TP_BRIDGE_ERROR_HANDOFF_CONGESTION] += ho.n - n_enq;
    }
  for (u32 i = 0; i < BNG_L2TP_BRIDGE_N_ERROR; i++)
    if (counts[i])
      vlib_node_increment_counter (vm, node->node_index, i, counts[i]);
  return frame->n_vectors;
}

/* A sibling of bng-l2tp-encap4: its next nodes, the tunnels' arcs
 * included (bng_l2tp.h, bng_l2tp_tx_next_t). */
#ifndef CLIB_MARCH_VARIANT
VLIB_REGISTER_NODE (bng_l2tp_bridge_encap_node) = {
  .name = "bng-l2tp-bridge-encap",
  .vector_size = sizeof (u32),
  .format_trace = format_bng_l2tp_bridge_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = BNG_L2TP_BRIDGE_N_ERROR,
  .error_counters = bng_l2tp_bridge_error_counters,
  .sibling_of = "bng-l2tp-encap4",
};
#endif
