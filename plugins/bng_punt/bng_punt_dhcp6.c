/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * DHCPv6 punt. Same UDP demux shape as DHCPv4: the buffer arrives at
 * the UDP payload and is rewound to the frame's L2 header
 * (bng_punt_rewind_to_l2; plugins/CLAUDE.md, punt dispatch buffer
 * positions).
 */

#include <vnet/vnet.h>
#include <vnet/plugin/plugin.h>
#include <vnet/udp/udp.h>
#include <vnet/udp/udp_local.h>

#include <bng_punt/bng_punt.h>

typedef struct
{
  u32 sw_if_index;
  u8 punted;
} bng_punt_dhcp6_trace_t;

static u8 *
format_bng_punt_dhcp6_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  bng_punt_dhcp6_trace_t *t = va_arg (*args, bng_punt_dhcp6_trace_t *);

  s = format (s, "dhcpv6 sw_if_index %d %s", t->sw_if_index,
	      t->punted ? "punted" : "dropped");
  return s;
}

#define foreach_bng_punt_dhcp6_error                                          \
  _ (PUNTED, punted, INFO, "DHCPv6 frames punted")                            \
  _ (NOT_ENABLED, not_enabled, INFO, "DHCPv6 frames dropped, punt not "       \
				     "enabled on interface")                  \
  foreach_bng_punt_drop_error ("DHCPv6 frames")

typedef enum
{
#define _(f, n, s, d) BNG_PUNT_DHCP6_ERROR_##f,
  foreach_bng_punt_dhcp6_error
#undef _
    BNG_PUNT_DHCP6_N_ERROR,
} bng_punt_dhcp6_error_t;

static vlib_error_desc_t bng_punt_dhcp6_error_counters[] = {
#define _(f, n, s, d) { #n, d, VL_COUNTER_SEVERITY_##s },
  foreach_bng_punt_dhcp6_error
#undef _
};

typedef enum
{
  BNG_PUNT_DHCP6_NEXT_DROP,
  BNG_PUNT_DHCP6_N_NEXT,
} bng_punt_dhcp6_next_t;

VLIB_NODE_FN (bng_punt_dhcp6_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  u32 n_left_from, *from, *to_next;
  u32 next_index = BNG_PUNT_DHCP6_NEXT_DROP;
  u32 n_not_enabled = 0, n_result[BNG_PUNT_N_RESULT] = { 0 };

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
	  bng_punt_class_t class0;
	  bng_punt_result_t result0;
	  u8 punted0 = 0;

	  to_next[0] = bi0;
	  from += 1;
	  to_next += 1;
	  n_left_from -= 1;
	  n_left_to_next -= 1;

	  if (PREDICT_FALSE (
		!bng_punt_enabled (BNG_PUNT_PROTO_DHCPV6, sw_if_index0)))
	    {
	      n_not_enabled++;
	      goto trace0;
	    }

	  /* The class is read here, where the buffer is still at the
	   * DHCPv6 message. */
	  class0 = bng_punt_dhcp6_class (vlib_buffer_get_current (b0),
					 b0->current_length);
	  bng_punt_rewind_to_l2 (b0);

	  result0 = bng_punt_to_shm (vm, b0, sw_if_index0,
				     BNG_PUNT_PROTO_DHCPV6, class0);
	  n_result[result0]++;
	  punted0 = result0 == BNG_PUNT_OK;

	trace0:
	  if (PREDICT_FALSE ((node->flags & VLIB_NODE_FLAG_TRACE) &&
			     (b0->flags & VLIB_BUFFER_IS_TRACED)))
	    {
	      bng_punt_dhcp6_trace_t *t =
		vlib_add_trace (vm, node, b0, sizeof (*t));
	      t->sw_if_index = sw_if_index0;
	      t->punted = punted0;
	    }

	  vlib_validate_buffer_enqueue_x1 (vm, node, next_index, to_next,
					   n_left_to_next, bi0,
					   BNG_PUNT_DHCP6_NEXT_DROP);
	}

      vlib_put_next_frame (vm, node, next_index, n_left_to_next);
    }

  vlib_node_increment_counter (vm, node->node_index,
			       BNG_PUNT_DHCP6_ERROR_PUNTED,
			       n_result[BNG_PUNT_OK]);
  vlib_node_increment_counter (vm, node->node_index,
			       BNG_PUNT_DHCP6_ERROR_NOT_ENABLED, n_not_enabled);
  bng_punt_count_drops (vm, node->node_index,
			BNG_PUNT_DHCP6_ERROR_POLICED_CONTINUING, n_result);

  return frame->n_vectors;
}

VLIB_REGISTER_NODE (bng_punt_dhcp6_node) = {
  .name = "bng-punt-dhcp6",
  .vector_size = sizeof (u32),
  .format_trace = format_bng_punt_dhcp6_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = BNG_PUNT_DHCP6_N_ERROR,
  .error_counters = bng_punt_dhcp6_error_counters,
  .n_next_nodes = BNG_PUNT_DHCP6_N_NEXT,
  .next_nodes = {
    [BNG_PUNT_DHCP6_NEXT_DROP] = "error-drop",
  },
};

void
bng_punt_dhcp6_register (vlib_main_t *vm, int enable)
{
  u32 node_index = bng_punt_dhcp6_node.index;

  /* The trailing 0 selects the IPv6 UDP table. */
  if (enable)
    {
      udp_register_dst_port (vm, UDP_DST_PORT_dhcpv6_to_server, node_index, 0);
      udp_register_dst_port (vm, UDP_DST_PORT_dhcpv6_to_client, node_index, 0);
    }
  else
    {
      udp_unregister_dst_port (vm, UDP_DST_PORT_dhcpv6_to_server, 0);
      udp_unregister_dst_port (vm, UDP_DST_PORT_dhcpv6_to_client, 0);
    }
}
