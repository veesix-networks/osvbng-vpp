/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * bng-l2gw-input: a device-input feature (before ethernet-input) on
 * every interface a line or an arming names (bng_l2gw.h).
 *
 * Per frame: its outer and inner tag, then at most three bihash
 * lookups, each of which ends the search when it hits: the exact tuple
 * (a dynamic line, either side), the S-VLAN (a transparent line, either
 * side), the S-VLAN's arming (access side). A line's frame is gated by
 * its group's state, counted, retagged and sent out the other side's
 * interface. An armed tuple with no line is punted once per hold and
 * otherwise dropped: nothing of it crosses until its line is added
 * (TR-459 4.5.11 steps 2 to 4; L2GW-19). Anything else goes on to
 * ethernet-input untouched.
 *
 * Context B. No writes to shared state: counters are per-thread, the
 * hold table is the worker's own.
 */

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/feature/feature.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/ip/ip4_packet.h>
#include <vnet/ip/ip6_packet.h>
#include <vnet/udp/udp_packet.h>

#include <bng_l2gw/bng_l2gw.h>
#include <bng_punt/bng_punt.h>

#define foreach_bng_l2gw_input_error                                          \
  _ (SWITCHED, switched, INFO, "frames switched by a line")                   \
  _ (BACKUP, backup, INFO, "frames dropped, the line's group is backup here") \
  _ (PUNTED, punted, INFO, "first frames of a tuple punted")                  \
  _ (HELD, held, INFO, "frames dropped, the tuple's punt is held")            \
  _ (NOT_TRIGGER, not_trigger, INFO,                                          \
     "frames dropped, an armed tuple with no line and not a DHCP message")   \
  _ (SHAPE, shape, INFO,                                                      \
     "frames dropped, an armed S-VLAN's frame not of its line's tag shape")  \
  _ (NO_PUNT, no_punt, ERROR, "frames dropped, bng_punt is not loaded")

typedef enum
{
#define _(f, n, s, d) BNG_L2GW_INPUT_ERROR_##f,
  foreach_bng_l2gw_input_error
#undef _
    BNG_L2GW_INPUT_N_ERROR,
} bng_l2gw_input_error_t;

static vlib_error_desc_t bng_l2gw_input_error_counters[] = {
#define _(f, n, s, d) { #n, d, VL_COUNTER_SEVERITY_##s },
  foreach_bng_l2gw_input_error
#undef _
};

typedef enum
{
  BNG_L2GW_INPUT_NEXT_DROP,
  BNG_L2GW_INPUT_NEXT_OUTPUT,
  BNG_L2GW_INPUT_NEXT_ETHERNET,
  BNG_L2GW_INPUT_N_NEXT,
} bng_l2gw_input_next_t;

typedef struct
{
  u32 sw_if_index;
  u32 line;
  u16 outer;
  u16 inner;
  u8 n_tags;
  u8 from_handoff;
  u8 error;
} bng_l2gw_input_trace_t;

static u8 *
format_bng_l2gw_input_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  bng_l2gw_input_trace_t *t = va_arg (*args, bng_l2gw_input_trace_t *);
  s = format (s, "bng-l2gw-input sw_if_index %u tags %u outer %u inner %u",
	      t->sw_if_index, t->n_tags, t->outer, t->inner);
  if (t->line != ~0)
    s = format (s, " line %u from %s", t->line,
		t->from_handoff ? "handoff" : "access");
  if (t->error != (u8) ~0)
    s = format (s, " %s", bng_l2gw_input_error_counters[t->error].name);
  return s;
}

/* 0x8100, 0x88a8, 0x9100 or 0x9200. */
static_always_inline int
is_tpid (u16 t)
{
  return ethernet_frame_is_tagged (t);
}

/* Rewrites the frame's n_in tags into n_out, keeping each kept
 * position's priority and DEI bits as received. */
static_always_inline void
bng_l2gw_retag (vlib_buffer_t *b, u32 n_in, u32 n_out, u16 tpid0, u16 vid0,
		u16 vid1)
{
  u8 *old = vlib_buffer_get_current (b);
  u16 tci0 = n_in >= 1 ? clib_net_to_host_u16 (*(u16 *) (old + 14)) : 0;
  u16 tci1 = n_in == 2 ? clib_net_to_host_u16 (*(u16 *) (old + 18)) : 0;
  i32 delta = 4 * ((i32) n_out - (i32) n_in);
  if (delta)
    {
      vlib_buffer_advance (b, -delta);
      memmove (vlib_buffer_get_current (b), old, 12);
    }
  u8 *p = (u8 *) vlib_buffer_get_current (b) + 12;
  if (n_out >= 1)
    {
      *(u16 *) p = clib_host_to_net_u16 (tpid0);
      *(u16 *) (p + 2) = clib_host_to_net_u16 ((tci0 & 0xf000) | vid0);
    }
  if (n_out == 2)
    {
      *(u16 *) (p + 4) = clib_host_to_net_u16 (ETHERNET_TYPE_VLAN);
      *(u16 *) (p + 6) = clib_host_to_net_u16 ((tci1 & 0xf000) | vid1);
    }
}

/* A DHCPv4 or DHCPv6 message toward a server (rfc2131 4.1: client to
 * port 67; rfc8415 7.2: client to port 547), the only trigger of a
 * DHCP arming. An IPv6 frame with extension headers before UDP is not
 * one: a client's Solicit and Request carry none. */
static_always_inline int
is_dhcp_to_server (u8 *l3, u16 type, u32 room)
{
  if (type == ETHERNET_TYPE_IP4 && room >= sizeof (ip4_header_t) + 8)
    {
      ip4_header_t *ip = (ip4_header_t *) l3;
      u32 hl = ip4_header_bytes (ip);
      if (ip->protocol != IP_PROTOCOL_UDP || room < hl + 8)
	return 0;
      udp_header_t *u = (udp_header_t *) (l3 + hl);
      return u->dst_port == clib_host_to_net_u16 (67);
    }
  if (type == ETHERNET_TYPE_IP6 && room >= sizeof (ip6_header_t) + 8)
    {
      ip6_header_t *ip = (ip6_header_t *) l3;
      if (ip->protocol != IP_PROTOCOL_UDP)
	return 0;
      udp_header_t *u = (udp_header_t *) (ip + 1);
      return u->dst_port == clib_host_to_net_u16 (547);
    }
  return 0;
}

/* is_handed: the frame came from the worker that receives its port's
 * lines and is on no feature arc, so one of no line goes to
 * ethernet-input, which is what is left of the arc behind this node. */
static_always_inline uword
bng_l2gw_input_inline (vlib_main_t *vm, vlib_node_runtime_t *node,
		       vlib_frame_t *frame, int is_handed)
{
  bng_l2gw_main_t *gm = &bng_l2gw_main;
  bng_l2gw_per_thread_t *pt = vec_elt_at_index (gm->per_thread,
						 vm->thread_index);
  u32 *from = vlib_frame_vector_args (frame);
  u32 n_left = frame->n_vectors;
  u16 nexts[VLIB_FRAME_SIZE], *next = nexts;
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b = bufs;
  f64 now = vlib_time_now (vm);
  u32 n_switched = 0;

  vlib_get_buffers (vm, from, bufs, n_left);

  while (n_left > 0)
    {
      if (n_left > 1)
	vlib_prefetch_buffer_header (b[1], LOAD);

      vlib_buffer_t *b0 = b[0];
      u32 sw0 = vnet_buffer (b0)->sw_if_index[VLIB_RX];
      u8 *e = vlib_buffer_get_current (b0);
      u32 len0 = vlib_buffer_length_in_chain (vm, b0);
      u32 room = b0->current_length;
      u32 line = ~0, error = ~0, n_tags = 0, outer = 0, inner = 0, from_h = 0;
      u32 next0;
      u16 type;
      clib_bihash_kv_8_8_t kv;

      type = room >= 18 ? clib_net_to_host_u16 (*(u16 *) (e + 12)) : 0;
      if (PREDICT_FALSE (!is_tpid (type)))
	{
	  /* Untagged: no line or arming names an untagged tuple. */
	  if (is_handed)
	    next0 = BNG_L2GW_INPUT_NEXT_ETHERNET;
	  else
	    vnet_feature_next (&next0, b0);
	  goto enqueue;
	}
      outer = clib_net_to_host_u16 (*(u16 *) (e + 14)) & 0xfff;
      type = clib_net_to_host_u16 (*(u16 *) (e + 16));
      n_tags = 1;
      if (is_tpid (type) && room >= 22)
	{
	  inner = clib_net_to_host_u16 (*(u16 *) (e + 18)) & 0xfff;
	  type = clib_net_to_host_u16 (*(u16 *) (e + 20));
	  n_tags = 2;
	}

      kv.key = bng_l2gw_key (sw0, BNG_L2GW_KEY_EXACT, outer, inner);
      if (clib_bihash_search_8_8 (&gm->table, &kv, &kv) < 0)
	{
	  kv.key = bng_l2gw_key (sw0, BNG_L2GW_KEY_WILDCARD, outer, 0);
	  if (clib_bihash_search_8_8 (&gm->table, &kv, &kv) < 0)
	    {
	      kv.key = bng_l2gw_key (sw0, BNG_L2GW_KEY_ARM, outer, 0);
	      if (clib_bihash_search_8_8 (&gm->table, &kv, &kv) < 0)
		{
		  if (is_handed)
		    next0 = BNG_L2GW_INPUT_NEXT_ETHERNET;
		  else
		    vnet_feature_next (&next0, b0);
		  goto enqueue;
		}
	      goto trigger;
	    }
	}

      /* A line. */
      line = kv.value >> 1;
      from_h = kv.value & 1;
      bng_l2gw_line_t *l = pool_elt_at_index (gm->lines, line);
      if (l->group_index != ~0 &&
	  PREDICT_FALSE (!gm->groups[l->group_index].is_active))
	{
	  error = BNG_L2GW_INPUT_ERROR_BACKUP;
	  next0 = BNG_L2GW_INPUT_NEXT_DROP;
	  goto enqueue;
	}
      vlib_increment_combined_counter (from_h ? &gm->down : &gm->up,
				       vm->thread_index, line, 1, len0);
      if (l->transparent)
	{
	  /* The inner tag and every S-VLAN pass as received, unless the
	   * line translates its one S-VLAN's outer (TR-101 2.5.1). */
	  if (l->handoff_n_tags == 1)
	    {
	      if (from_h)
		bng_l2gw_retag (b0, n_tags, n_tags, l->access_outer_tpid,
				l->access_outer_first, inner);
	      else
		bng_l2gw_retag (b0, n_tags, n_tags, l->handoff_outer_tpid,
				l->handoff_outer, inner);
	    }
	}
      else if (from_h)
	bng_l2gw_retag (b0, n_tags, l->access_inner ? 2 : 1,
			l->access_outer_tpid, l->access_outer_first,
			l->access_inner);
      else
	bng_l2gw_retag (b0, n_tags, l->handoff_n_tags, l->handoff_outer_tpid,
			l->handoff_outer, l->handoff_inner);
      vnet_buffer (b0)->sw_if_index[VLIB_TX] =
	from_h ? l->access_sw_if_index : l->handoff_sw_if_index;
      next0 = BNG_L2GW_INPUT_NEXT_OUTPUT;
      n_switched++;
      goto enqueue;

    trigger:
      {
	bng_l2gw_arm_t *a = pool_elt_at_index (gm->arms, kv.value);
	next0 = BNG_L2GW_INPUT_NEXT_DROP;
	if (PREDICT_FALSE ((n_tags == 2) != a->two_tags))
	  {
	    error = BNG_L2GW_INPUT_ERROR_SHAPE;
	    goto enqueue;
	  }
	if (a->mode == BNG_L2GW_MODE_DHCP &&
	    !is_dhcp_to_server (e + 14 + 4 * n_tags, type,
				room - 14 - 4 * n_tags))
	  {
	    error = BNG_L2GW_INPUT_ERROR_NOT_TRIGGER;
	    goto enqueue;
	  }
	/* One punt per tuple per hold (L2GW-5, L2GW-18). */
	u64 tuple = bng_l2gw_key (sw0, BNG_L2GW_KEY_EXACT, outer, inner);
	u32 slot = (tuple * 0x9e3779b97f4a7c15ULL) >> 52;
	if (pt->hold_key[slot] == tuple && now < pt->hold_until[slot])
	  {
	    error = BNG_L2GW_INPUT_ERROR_HELD;
	    goto enqueue;
	  }
	if (PREDICT_FALSE (gm->punt_next_arc == ~0))
	  {
	    error = BNG_L2GW_INPUT_ERROR_NO_PUNT;
	    goto enqueue;
	  }
	pt->hold_key[slot] = tuple;
	pt->hold_until[slot] = now + BNG_L2GW_HOLD_SECONDS;
	/* The frame as received, Ethernet header first, on the interface
	 * it arrived on: the driver names the circuit from the two. */
	vnet_buffer_punt_protocol (b0) = BNG_PUNT_PROTO_L2GW_TRIGGER;
	vnet_buffer_punt_kind (b0) = BNG_PUNT_KIND_INTERFACE;
	vnet_buffer_punt_handle (b0) = 0;
	error = BNG_L2GW_INPUT_ERROR_PUNTED;
	next0 = gm->punt_next_arc;
      }

    enqueue:
      if (error != ~0)
	b0->error = node->errors[error];
      if (PREDICT_FALSE (b0->flags & VLIB_BUFFER_IS_TRACED))
	{
	  bng_l2gw_input_trace_t *t = vlib_add_trace (vm, node, b0, sizeof (*t));
	  t->sw_if_index = sw0;
	  t->line = line;
	  t->outer = outer;
	  t->inner = inner;
	  t->n_tags = n_tags;
	  t->from_handoff = from_h;
	  t->error = error;
	}
      if (error == BNG_L2GW_INPUT_ERROR_PUNTED)
	vlib_node_increment_counter (vm, node->node_index, error, 1);
      next[0] = next0;
      next++;
      b++;
      n_left--;
    }

  vlib_buffer_enqueue_to_next (vm, node, from, nexts, frame->n_vectors);
  vlib_node_increment_counter (vm, node->node_index,
			       BNG_L2GW_INPUT_ERROR_SWITCHED, n_switched);
  return frame->n_vectors;
}

VLIB_NODE_FN (bng_l2gw_input_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return bng_l2gw_input_inline (vm, node, frame, 0);
}

/* A line's frames shared out over the workers by dpdk-spread, where the
 * port's device hashes none of them (osvbng #909). */
VLIB_NODE_FN (bng_l2gw_input_handed_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return bng_l2gw_input_inline (vm, node, frame, 1);
}

VLIB_REGISTER_NODE (bng_l2gw_input_node) = {
  .name = "bng-l2gw-input",
  .vector_size = sizeof (u32),
  .format_trace = format_bng_l2gw_input_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .flags = VLIB_NODE_FLAG_TRACE_SUPPORTED,
  .n_errors = BNG_L2GW_INPUT_N_ERROR,
  .error_counters = bng_l2gw_input_error_counters,
  .n_next_nodes = BNG_L2GW_INPUT_N_NEXT,
  .next_nodes = {
    [BNG_L2GW_INPUT_NEXT_DROP] = "error-drop",
    [BNG_L2GW_INPUT_NEXT_OUTPUT] = "interface-output",
    [BNG_L2GW_INPUT_NEXT_ETHERNET] = "ethernet-input",
  },
};

VLIB_REGISTER_NODE (bng_l2gw_input_handed_node) = {
  .name = "bng-l2gw-input-handed",
  .vector_size = sizeof (u32),
  .format_trace = format_bng_l2gw_input_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = BNG_L2GW_INPUT_N_ERROR,
  .error_counters = bng_l2gw_input_error_counters,
  .sibling_of = "bng-l2gw-input",
};

VNET_FEATURE_INIT (bng_l2gw_input_feature, static) = {
  .arc_name = "device-input",
  .node_name = "bng-l2gw-input",
  /* Behind bond-input on a bond's member, so the frame carries the
   * bond's index by the time its line is looked up. */
  .runs_after = VNET_FEATURES ("bond-input"),
  .runs_before = VNET_FEATURES ("ethernet-input"),
};
