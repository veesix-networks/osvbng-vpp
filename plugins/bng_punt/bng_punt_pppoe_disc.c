/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * PPPoE Discovery (ethertype 0x8863). Every PADI/PADO/PADR/PADS/PADT is
 * control plane by definition, so this node exists only to punt the
 * whole frame and drop the buffer; there is no forwarding fallback.
 *
 * ethernet-input delivers the buffer advanced past the Ethernet and
 * VLAN headers, so the rewind is back to l2_hdr_offset rather than to
 * the start of the buffer: on a tunnel path the inner frame sits deep
 * in the buffer and a plain reset would punt the outer encapsulation
 * (v0 fix 137bb54, kept).
 */

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/ethernet/packet.h>

#include <bng_punt/bng_punt.h>

typedef struct
{
  u32 sw_if_index;
  u8 punted;
  u8 not_enabled;
} bng_punt_pppoe_disc_trace_t;

static u8 *
format_bng_punt_pppoe_disc_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  bng_punt_pppoe_disc_trace_t *t =
    va_arg (*args, bng_punt_pppoe_disc_trace_t *);

  s = format (s, "pppoe-disc sw_if_index %d %s", t->sw_if_index,
	      t->not_enabled ? "not-enabled"
			     : (t->punted ? "punted" : "dropped"));
  return s;
}

#define foreach_bng_punt_pppoe_disc_error                                     \
  _ (PUNTED, punted, INFO, "PPPoE discovery frames punted")                   \
  _ (NOT_ENABLED, not_enabled, INFO, "PPPoE discovery frames dropped, punt "  \
				     "not enabled on interface")              \
  foreach_bng_punt_drop_error ("PPPoE discovery frames")

typedef enum
{
#define _(f, n, s, d) BNG_PUNT_PPPOE_DISC_ERROR_##f,
  foreach_bng_punt_pppoe_disc_error
#undef _
    BNG_PUNT_PPPOE_DISC_N_ERROR,
} bng_punt_pppoe_disc_error_t;

static vlib_error_desc_t bng_punt_pppoe_disc_error_counters[] = {
#define _(f, n, s, d) { #n, d, VL_COUNTER_SEVERITY_##s },
  foreach_bng_punt_pppoe_disc_error
#undef _
};

typedef enum
{
  BNG_PUNT_PPPOE_DISC_NEXT_DROP,
  BNG_PUNT_PPPOE_DISC_N_NEXT,
} bng_punt_pppoe_disc_next_t;

VLIB_NODE_FN (bng_punt_pppoe_disc_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  u32 n_left_from, *from, *to_next;
  u32 next_index = BNG_PUNT_PPPOE_DISC_NEXT_DROP;
  u32 n_not_enabled = 0, n_result[BNG_PUNT_N_RESULT] = { 0 };

  from = vlib_frame_vector_args (frame);
  n_left_from = frame->n_vectors;

  while (n_left_from > 0)
    {
      u32 n_left_to_next;

      vlib_get_next_frame (vm, node, next_index, to_next, n_left_to_next);

      while (n_left_from >= 4 && n_left_to_next >= 2)
	{
	  u32 bi0, bi1;
	  vlib_buffer_t *b0, *b1;
	  u32 sw_if_index0, sw_if_index1;
	  u8 punted0 = 0, punted1 = 0;
	  u8 not_enabled0 = 0, not_enabled1 = 0;

	  {
	    vlib_buffer_t *p2, *p3;
	    p2 = vlib_get_buffer (vm, from[2]);
	    p3 = vlib_get_buffer (vm, from[3]);
	    vlib_prefetch_buffer_header (p2, LOAD);
	    vlib_prefetch_buffer_header (p3, LOAD);
	    CLIB_PREFETCH (p2->data, CLIB_CACHE_LINE_BYTES, LOAD);
	    CLIB_PREFETCH (p3->data, CLIB_CACHE_LINE_BYTES, LOAD);
	  }

	  bi0 = from[0];
	  bi1 = from[1];
	  to_next[0] = bi0;
	  to_next[1] = bi1;
	  from += 2;
	  to_next += 2;
	  n_left_from -= 2;
	  n_left_to_next -= 2;

	  b0 = vlib_get_buffer (vm, bi0);
	  b1 = vlib_get_buffer (vm, bi1);
	  sw_if_index0 = vnet_buffer (b0)->sw_if_index[VLIB_RX];
	  sw_if_index1 = vnet_buffer (b1)->sw_if_index[VLIB_RX];

	  if (PREDICT_TRUE (bng_punt_enabled (BNG_PUNT_PROTO_PPPOE_DISCOVERY,
					      sw_if_index0)))
	    {
	      /* The class is read here, where the buffer is still at
	       * the PPPoE header. */
	      bng_punt_class_t class0 = bng_punt_pppoe_disc_class (
		vlib_buffer_get_current (b0), b0->current_length);
	      bng_punt_result_t result0;

	      bng_punt_rewind_to_l2 (b0);
	      result0 = bng_punt_to_shm (vm, b0, sw_if_index0,
					 BNG_PUNT_PROTO_PPPOE_DISCOVERY, class0);
	      n_result[result0]++;
	      punted0 = result0 == BNG_PUNT_OK;
	    }
	  else
	    {
	      n_not_enabled++;
	      not_enabled0 = 1;
	    }

	  if (PREDICT_TRUE (bng_punt_enabled (BNG_PUNT_PROTO_PPPOE_DISCOVERY,
					      sw_if_index1)))
	    {
	      bng_punt_class_t class1 = bng_punt_pppoe_disc_class (
		vlib_buffer_get_current (b1), b1->current_length);
	      bng_punt_result_t result1;

	      bng_punt_rewind_to_l2 (b1);
	      result1 = bng_punt_to_shm (vm, b1, sw_if_index1,
					 BNG_PUNT_PROTO_PPPOE_DISCOVERY, class1);
	      n_result[result1]++;
	      punted1 = result1 == BNG_PUNT_OK;
	    }
	  else
	    {
	      n_not_enabled++;
	      not_enabled1 = 1;
	    }

	  if (PREDICT_FALSE (node->flags & VLIB_NODE_FLAG_TRACE))
	    {
	      if (b0->flags & VLIB_BUFFER_IS_TRACED)
		{
		  bng_punt_pppoe_disc_trace_t *t =
		    vlib_add_trace (vm, node, b0, sizeof (*t));
		  t->sw_if_index = sw_if_index0;
		  t->punted = punted0;
		  t->not_enabled = not_enabled0;
		}
	      if (b1->flags & VLIB_BUFFER_IS_TRACED)
		{
		  bng_punt_pppoe_disc_trace_t *t =
		    vlib_add_trace (vm, node, b1, sizeof (*t));
		  t->sw_if_index = sw_if_index1;
		  t->punted = punted1;
		  t->not_enabled = not_enabled1;
		}
	    }

	  vlib_validate_buffer_enqueue_x2 (vm, node, next_index, to_next,
					   n_left_to_next, bi0, bi1,
					   BNG_PUNT_PPPOE_DISC_NEXT_DROP,
					   BNG_PUNT_PPPOE_DISC_NEXT_DROP);
	}

      while (n_left_from > 0 && n_left_to_next > 0)
	{
	  u32 bi0 = from[0];
	  vlib_buffer_t *b0 = vlib_get_buffer (vm, bi0);
	  u32 sw_if_index0 = vnet_buffer (b0)->sw_if_index[VLIB_RX];
	  u8 punted0 = 0, not_enabled0 = 0;

	  to_next[0] = bi0;
	  from += 1;
	  to_next += 1;
	  n_left_from -= 1;
	  n_left_to_next -= 1;

	  if (PREDICT_TRUE (bng_punt_enabled (BNG_PUNT_PROTO_PPPOE_DISCOVERY,
					      sw_if_index0)))
	    {
	      /* The class is read here, where the buffer is still at
	       * the PPPoE header. */
	      bng_punt_class_t class0 = bng_punt_pppoe_disc_class (
		vlib_buffer_get_current (b0), b0->current_length);
	      bng_punt_result_t result0;

	      bng_punt_rewind_to_l2 (b0);
	      result0 = bng_punt_to_shm (vm, b0, sw_if_index0,
					 BNG_PUNT_PROTO_PPPOE_DISCOVERY, class0);
	      n_result[result0]++;
	      punted0 = result0 == BNG_PUNT_OK;
	    }
	  else
	    {
	      n_not_enabled++;
	      not_enabled0 = 1;
	    }

	  if (PREDICT_FALSE ((node->flags & VLIB_NODE_FLAG_TRACE) &&
			     (b0->flags & VLIB_BUFFER_IS_TRACED)))
	    {
	      bng_punt_pppoe_disc_trace_t *t =
		vlib_add_trace (vm, node, b0, sizeof (*t));
	      t->sw_if_index = sw_if_index0;
	      t->punted = punted0;
	      t->not_enabled = not_enabled0;
	    }

	  vlib_validate_buffer_enqueue_x1 (vm, node, next_index, to_next,
					   n_left_to_next, bi0,
					   BNG_PUNT_PPPOE_DISC_NEXT_DROP);
	}

      vlib_put_next_frame (vm, node, next_index, n_left_to_next);
    }

  vlib_node_increment_counter (vm, node->node_index,
			       BNG_PUNT_PPPOE_DISC_ERROR_PUNTED,
			       n_result[BNG_PUNT_OK]);
  vlib_node_increment_counter (vm, node->node_index,
			       BNG_PUNT_PPPOE_DISC_ERROR_NOT_ENABLED,
			       n_not_enabled);
  bng_punt_count_drops (vm, node->node_index,
			BNG_PUNT_PPPOE_DISC_ERROR_POLICED_CONTINUING,
			n_result);

  return frame->n_vectors;
}

VLIB_REGISTER_NODE (bng_punt_pppoe_disc_node) = {
  .name = "bng-punt-pppoe-disc",
  .vector_size = sizeof (u32),
  .format_trace = format_bng_punt_pppoe_disc_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = BNG_PUNT_PPPOE_DISC_N_ERROR,
  .error_counters = bng_punt_pppoe_disc_error_counters,
  .n_next_nodes = BNG_PUNT_PPPOE_DISC_N_NEXT,
  .next_nodes = {
    [BNG_PUNT_PPPOE_DISC_NEXT_DROP] = "error-drop",
  },
};
