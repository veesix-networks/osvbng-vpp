/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * bng-punt-shm-tx: the punt entry point for other plugins. A sibling
 * plugin (bng_pppoe on non-IP control frames, bng_l2gw on a trigger)
 * enqueues to this node by a next-arc it resolves by name, with the
 * protocol in vnet_buffer_punt_protocol(b) and the buffer already
 * rewound to the full L2 frame. bng_l2tp punts what arrives inside a
 * tunnel the same way, with the buffer where that protocol's data
 * starts and the kind and handle of what it belongs to beside the
 * protocol (bng_punt.h, the buffer slots).
 *
 * Going through a graph node rather than a direct call is deliberate:
 * VPP plugins are separate .so files loaded independently, so a direct
 * symbol reference between them is a dlopen-time resolution problem and
 * a hard load-order dependency. A node name is neither.
 */

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/ethernet/ethernet.h>

#include <bng_punt/bng_punt.h>

typedef struct
{
  u32 sw_if_index;
  u8 protocol;
  u8 punted;
} bng_punt_shm_tx_trace_t;

static u8 *
format_bng_punt_shm_tx_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  bng_punt_shm_tx_trace_t *t = va_arg (*args, bng_punt_shm_tx_trace_t *);

  s = format (s, "shm-tx sw_if_index %d protocol %U %s", t->sw_if_index,
	      format_bng_punt_protocol, (u32) t->protocol,
	      t->punted ? "punted" : "dropped");
  return s;
}

#define foreach_bng_punt_shm_tx_error                                         \
  _ (PUNTED, punted, INFO, "frames punted")                                   \
  _ (BAD_PROTOCOL, bad_protocol, ERROR, "frames dropped, caller set an "      \
					"unknown punt protocol")              \
  _ (RS_NOT_ENABLED, rs_not_enabled, INFO,                                    \
     "not enabled here: router solicitations")                               \
  foreach_bng_punt_drop_error ("frames")

typedef enum
{
#define _(f, n, s, d) BNG_PUNT_SHM_TX_ERROR_##f,
  foreach_bng_punt_shm_tx_error
#undef _
    BNG_PUNT_SHM_TX_N_ERROR,
} bng_punt_shm_tx_error_t;

static vlib_error_desc_t bng_punt_shm_tx_error_counters[] = {
#define _(f, n, s, d) { #n, d, VL_COUNTER_SEVERITY_##s },
  foreach_bng_punt_shm_tx_error
#undef _
};

typedef enum
{
  BNG_PUNT_SHM_TX_NEXT_DROP,
  BNG_PUNT_SHM_TX_N_NEXT,
} bng_punt_shm_tx_next_t;

VLIB_NODE_FN (bng_punt_shm_tx_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  u32 n_left_from, *from, *to_next;
  u32 next_index = BNG_PUNT_SHM_TX_NEXT_DROP;
  u32 n_bad_protocol = 0, n_rs_not_enabled = 0;
  u32 n_result[BNG_PUNT_N_RESULT] = { 0 };

  from = vlib_frame_vector_args (frame);
  n_left_from = frame->n_vectors;

  while (n_left_from > 0)
    {
      u32 n_left_to_next;

      vlib_get_next_frame (vm, node, next_index, to_next, n_left_to_next);

      while (n_left_from > 0 && n_left_to_next > 0)
	{
	  u32 bi0 = from[0];
	  vlib_buffer_t *b0 = vlib_get_buffer (vm, bi0);
	  u32 sw_if_index0 = vnet_buffer (b0)->sw_if_index[VLIB_RX];
	  u32 proto0 = vnet_buffer_punt_protocol (b0);
	  u8 punted0 = 0;

	  to_next[0] = bi0;
	  from += 1;
	  to_next += 1;
	  n_left_from -= 1;
	  n_left_to_next -= 1;

	  u32 kind0 = BNG_PUNT_KIND_INTERFACE, handle0 = 0;
	  bng_punt_class_t class0 = BNG_PUNT_CLASS_CONTINUING;

	  /* The two protocols of a tunnel carry what they belong to; the
	   * slots of any other sender were never written. */
	  if (proto0 == BNG_PUNT_PROTO_L2TP || proto0 == BNG_PUNT_PROTO_PPP)
	    {
	      kind0 = vnet_buffer_punt_kind (b0);
	      handle0 = vnet_buffer_punt_handle (b0);
	    }

	  /* What a sender punts through here is the control of a session
	   * or a tunnel the dataplane holds, so continuing, but for the
	   * two that start something: a data trigger, and an L2TP message
	   * that matched a circuit and no tunnel, a first SCCRQ (osvbng
	   * ADR 0099 point 1). Read from what the sender already says, so
	   * no sender passes a class. */
	  if (proto0 == BNG_PUNT_PROTO_L2GW_TRIGGER ||
	      proto0 == BNG_PUNT_PROTO_ND_RS ||
	      (proto0 == BNG_PUNT_PROTO_L2TP &&
	       kind0 == BNG_PUNT_KIND_L2TP_CIRCUIT))
	    class0 = BNG_PUNT_CLASS_NEW;

	  if (PREDICT_FALSE (proto0 >= BNG_PUNT_N_PROTO))
	    n_bad_protocol++;
	  /* A Router Solicitation's sender, bng_srg, copies every one it
	   * answers and does not know where this punt is enabled: the
	   * interface's bit is read here (osvbng ADR 0105). */
	  else if (proto0 == BNG_PUNT_PROTO_ND_RS &&
		   !bng_punt_enabled (proto0, sw_if_index0))
	    n_rs_not_enabled++;
	  else
	    {
	      bng_punt_result_t result0 = bng_punt_entity_to_shm (
		vm, b0, sw_if_index0, proto0, kind0, handle0, class0);

	      n_result[result0]++;
	      punted0 = result0 == BNG_PUNT_OK;
	    }

	  if (PREDICT_FALSE ((node->flags & VLIB_NODE_FLAG_TRACE) &&
			     (b0->flags & VLIB_BUFFER_IS_TRACED)))
	    {
	      bng_punt_shm_tx_trace_t *t =
		vlib_add_trace (vm, node, b0, sizeof (*t));
	      t->sw_if_index = sw_if_index0;
	      t->protocol = (u8) proto0;
	      t->punted = punted0;
	    }

	  vlib_validate_buffer_enqueue_x1 (vm, node, next_index, to_next,
					   n_left_to_next, bi0,
					   BNG_PUNT_SHM_TX_NEXT_DROP);
	}

      vlib_put_next_frame (vm, node, next_index, n_left_to_next);
    }

  vlib_node_increment_counter (vm, node->node_index,
			       BNG_PUNT_SHM_TX_ERROR_PUNTED,
			       n_result[BNG_PUNT_OK]);
  vlib_node_increment_counter (vm, node->node_index,
			       BNG_PUNT_SHM_TX_ERROR_BAD_PROTOCOL,
			       n_bad_protocol);
  vlib_node_increment_counter (vm, node->node_index,
			       BNG_PUNT_SHM_TX_ERROR_RS_NOT_ENABLED,
			       n_rs_not_enabled);
  bng_punt_count_drops (vm, node->node_index,
			BNG_PUNT_SHM_TX_ERROR_POLICED_CONTINUING, n_result);

  return frame->n_vectors;
}

VLIB_REGISTER_NODE (bng_punt_shm_tx_node) = {
  .name = "bng-punt-shm-tx",
  .vector_size = sizeof (u32),
  .format_trace = format_bng_punt_shm_tx_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = BNG_PUNT_SHM_TX_N_ERROR,
  .error_counters = bng_punt_shm_tx_error_counters,
  .n_next_nodes = BNG_PUNT_SHM_TX_N_NEXT,
  .next_nodes = {
    [BNG_PUNT_SHM_TX_NEXT_DROP] = "error-drop",
  },
};
