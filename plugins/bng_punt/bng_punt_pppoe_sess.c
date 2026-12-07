/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * PPPoE Session (ethertype 0x8864) classifier. This node forwards whole
 * session frames to bng_pppoe, which owns the session table and decides
 * per frame whether it is subscriber data or control to be punted; no
 * session lookup happens here, because reaching into another plugin's
 * pool from the datapath is exactly the coupling the plugin split
 * exists to prevent.
 *
 * The next-arc is resolved by name at startup instead of being a static
 * next node, so bng_punt loads and runs on a box that has no bng_pppoe
 * (a standalone CGNAT deployment, ADR 0005). Without it, session frames
 * drop and say so in the counters.
 */

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/ethernet/ethernet.h>

#include <bng_punt/bng_punt.h>

typedef struct
{
  u32 sw_if_index;
  u8 forwarded;
} bng_punt_pppoe_sess_trace_t;

static u8 *
format_bng_punt_pppoe_sess_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  bng_punt_pppoe_sess_trace_t *t =
    va_arg (*args, bng_punt_pppoe_sess_trace_t *);

  s = format (s, "pppoe-sess sw_if_index %d %s", t->sw_if_index,
	      t->forwarded ? "-> bng-pppoe-input" : "dropped, no bng_pppoe");
  return s;
}

#define foreach_bng_punt_pppoe_sess_error                                     \
  _ (FORWARDED, forwarded, INFO, "PPPoE session frames forwarded to "         \
				 "bng_pppoe")                                 \
  _ (NO_PPPOE, no_pppoe, ERROR, "PPPoE session frames dropped, bng_pppoe "    \
				"not loaded")

typedef enum
{
#define _(f, n, s, d) BNG_PUNT_PPPOE_SESS_ERROR_##f,
  foreach_bng_punt_pppoe_sess_error
#undef _
    BNG_PUNT_PPPOE_SESS_N_ERROR,
} bng_punt_pppoe_sess_error_t;

static vlib_error_desc_t bng_punt_pppoe_sess_error_counters[] = {
#define _(f, n, s, d) { #n, d, VL_COUNTER_SEVERITY_##s },
  foreach_bng_punt_pppoe_sess_error
#undef _
};

typedef enum
{
  BNG_PUNT_PPPOE_SESS_NEXT_DROP,
  BNG_PUNT_PPPOE_SESS_N_NEXT,
} bng_punt_pppoe_sess_next_t;

VLIB_NODE_FN (bng_punt_pppoe_sess_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  bng_punt_main_t *pm = &bng_punt_main;
  const u32 pppoe_next = pm->pppoe_input_next_arc;
  u32 n_left_from, *from, *to_next;
  u32 next_index;
  u32 n_forwarded = 0, n_no_pppoe = 0;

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
	  u32 next0;
	  u8 forwarded0 = 0;

	  to_next[0] = bi0;
	  from += 1;
	  to_next += 1;
	  n_left_from -= 1;
	  n_left_to_next -= 1;

	  if (PREDICT_TRUE (pppoe_next != ~0u))
	    {
	      next0 = pppoe_next;
	      forwarded0 = 1;
	      n_forwarded++;
	    }
	  else
	    {
	      next0 = BNG_PUNT_PPPOE_SESS_NEXT_DROP;
	      n_no_pppoe++;
	    }

	  if (PREDICT_FALSE ((node->flags & VLIB_NODE_FLAG_TRACE) &&
			     (b0->flags & VLIB_BUFFER_IS_TRACED)))
	    {
	      bng_punt_pppoe_sess_trace_t *t =
		vlib_add_trace (vm, node, b0, sizeof (*t));
	      t->sw_if_index = vnet_buffer (b0)->sw_if_index[VLIB_RX];
	      t->forwarded = forwarded0;
	    }

	  vlib_validate_buffer_enqueue_x1 (vm, node, next_index, to_next,
					   n_left_to_next, bi0, next0);
	}

      vlib_put_next_frame (vm, node, next_index, n_left_to_next);
    }

  vlib_node_increment_counter (vm, node->node_index,
			       BNG_PUNT_PPPOE_SESS_ERROR_FORWARDED,
			       n_forwarded);
  vlib_node_increment_counter (vm, node->node_index,
			       BNG_PUNT_PPPOE_SESS_ERROR_NO_PPPOE, n_no_pppoe);

  return frame->n_vectors;
}

VLIB_REGISTER_NODE (bng_punt_pppoe_sess_node) = {
  .name = "bng-punt-pppoe-sess",
  .vector_size = sizeof (u32),
  .format_trace = format_bng_punt_pppoe_sess_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = BNG_PUNT_PPPOE_SESS_N_ERROR,
  .error_counters = bng_punt_pppoe_sess_error_counters,
  .n_next_nodes = BNG_PUNT_PPPOE_SESS_N_NEXT,
  .next_nodes = {
    [BNG_PUNT_PPPOE_SESS_NEXT_DROP] = "error-drop",
  },
};

/* Idempotent; called once every plugin has registered its nodes. */
void
bng_punt_pppoe_resolve_next_arc (vlib_main_t *vm)
{
  bng_punt_main_t *pm = &bng_punt_main;
  vlib_node_t *n;

  if (pm->pppoe_input_next_arc != ~0u)
    return;

  n = vlib_get_node_by_name (vm, (u8 *) "bng-pppoe-input");
  if (n)
    pm->pppoe_input_next_arc =
      vlib_node_add_next (vm, bng_punt_pppoe_sess_node.index, n->index);
}
