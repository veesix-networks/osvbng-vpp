/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * A port's PPPoE sessions spread over the workers at receive (osvbng
 * ADR 0119), for a port whose card does not steer them
 * (bng_pppoe_steer.c): no card hashes inside PPPoE, so the whole of a
 * port's PPPoE arrives on one queue.
 *
 * bng-pppoe-spread is a feature of the port's receive arc, ahead of
 * ethernet-input, so the worker that polls the queue pays the receive,
 * this node and the hand-off for a frame, and its owner pays the rest.
 * The node reads the Ethernet header, up to two tags and the PPPoE
 * session id, finds the session's owner in the session table (the
 * owner rides in the high half of the entry, so no session line is
 * read here) and hands the frame to it; bng-pppoe-spread-handoff
 * gives it to ethernet-input there. Every frame of a session takes the same path
 * to the same worker, so a session's frames stay in order.
 *
 * What is not a session's (another ethertype, a PPPoE frame of no
 * known session, a session with no owner chosen) and what arrived on
 * its owner goes on along the arc untouched. A frame the owner's queue
 * has no room for is dropped and counted here, never worked off its
 * owner.
 *
 * The feature is enabled on a port the first time its card refuses a
 * session's rule, and on the members an aggregate has then; a port
 * that never carries PPPoE, or whose card steers, never runs it.
 */

#include <vlib/vlib.h>
#include <vlib/stats/stats.h>
#include <vnet/vnet.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/feature/feature.h>
#include <vnet/bonding/node.h>

#include <bng_pppoe/bng_pppoe.h>

typedef struct
{
  u16 session_id;
  u16 owner;
} bng_pppoe_spread_trace_t;

static u8 *
format_bng_pppoe_spread_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  bng_pppoe_spread_trace_t *t = va_arg (*args, bng_pppoe_spread_trace_t *);
  return format (s, "pppoe-spread id %u to thread %u", t->session_id, t->owner);
}

#define foreach_bng_pppoe_spread_error                                        \
  _ (SPREAD, spread, INFO, "frames handed to the session's owner")            \
  _ (CONGESTION, congestion, ERROR,                                           \
     "frames dropped, the owner's frame queue is full")

typedef enum
{
#define _(sym, name, sev, str) BNG_PPPOE_SPREAD_ERROR_##sym,
  foreach_bng_pppoe_spread_error
#undef _
    BNG_PPPOE_SPREAD_N_ERROR,
} bng_pppoe_spread_error_t;

static vlib_error_desc_t bng_pppoe_spread_error_counters[] = {
#define _(sym, name, sev, str) { #name, str, VL_COUNTER_SEVERITY_##sev },
  foreach_bng_pppoe_spread_error
#undef _
};

/* The owner of the session a frame is of, 0 when it is of none. d is
 * the Ethernet header and len what the buffer holds of the frame. */
static_always_inline u16
spread_owner (bng_pppoe_main_t *pm, const u8 *d, u32 len, u16 *session_id)
{
  const ethernet_header_t *e = (const ethernet_header_t *) d;
  const u16 *type = &e->type;
  const bng_pppoe_header_t *h;
  clib_bihash_kv_8_8_t kv;

  /* Two tags at most, as a circuit has (the plugin guide's transport
   * rule); a third is not a subscriber's frame. */
  for (int tags = 0; tags < 2; tags++)
    {
      if (*type != clib_host_to_net_u16 (ETHERNET_TYPE_VLAN) &&
	  *type != clib_host_to_net_u16 (ETHERNET_TYPE_DOT1AD) &&
	  *type != clib_host_to_net_u16 (ETHERNET_TYPE_VLAN_9100) &&
	  *type != clib_host_to_net_u16 (ETHERNET_TYPE_VLAN_9200))
	break;
      type += 2;
    }
  if (PREDICT_TRUE (*type != clib_host_to_net_u16 (ETHERNET_TYPE_PPPOE_SESSION)))
    return 0;
  h = (const bng_pppoe_header_t *) (type + 1);
  if (PREDICT_FALSE ((const u8 *) (h + 1) > d + len))
    return 0;
  kv.key = bng_pppoe_make_key (e->src_address, h->session_id);
  if (clib_bihash_search_inline_8_8 (&pm->session_table, &kv))
    return 0;
  *session_id = clib_net_to_host_u16 (h->session_id);
  return bng_pppoe_entry_owner (kv.value);
}

VLIB_NODE_FN (bng_pppoe_spread_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;
  clib_thread_index_t thread_index = vm->thread_index;
  u32 *from = vlib_frame_vector_args (frame);
  u32 n_left = frame->n_vectors;
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b = bufs;
  u32 stay[VLIB_FRAME_SIZE], n_stay = 0;
  u16 nexts[VLIB_FRAME_SIZE];
  bng_qos_handoff_t ho = { .n = 0 };

  vlib_get_buffers (vm, from, bufs, n_left);

  while (n_left > 0)
    {
      vlib_buffer_t *b0 = b[0];
      u16 sid0 = 0, owner0;

      if (PREDICT_TRUE (n_left >= 3))
	{
	  vlib_prefetch_buffer_header (b[2], LOAD);
	  CLIB_PREFETCH (b[2]->data, CLIB_CACHE_LINE_BYTES, LOAD);
	}

      owner0 = spread_owner (pm, vlib_buffer_get_current (b0),
			     b0->current_length, &sid0);
      if (owner0 != 0 && owner0 != thread_index)
	{
	  ho.bi[ho.n] = from[0];
	  ho.ti[ho.n] = owner0;
	  ho.n++;
	  if (PREDICT_FALSE (b0->flags & VLIB_BUFFER_IS_TRACED))
	    {
	      bng_pppoe_spread_trace_t *t =
		vlib_add_trace (vm, node, b0, sizeof (*t));
	      t->session_id = sid0;
	      t->owner = owner0;
	    }
	}
      else
	{
	  vnet_feature_next_u16 (&nexts[n_stay], b0);
	  stay[n_stay++] = from[0];
	}
      from += 1;
      b += 1;
      n_left -= 1;
    }

  if (n_stay)
    vlib_buffer_enqueue_to_next (vm, node, stay, nexts, n_stay);
  if (ho.n)
    {
      u32 n_enq = bng_qos_handoff_flush (vm, node, pm->fq_spread, &ho);
      vlib_node_increment_counter (vm, node->node_index,
				   BNG_PPPOE_SPREAD_ERROR_SPREAD, n_enq);
      if (PREDICT_FALSE (n_enq < ho.n))
	vlib_node_increment_counter (vm, node->node_index,
				     BNG_PPPOE_SPREAD_ERROR_CONGESTION,
				     ho.n - n_enq);
    }
  return frame->n_vectors;
}

VLIB_REGISTER_NODE (bng_pppoe_spread_node) = {
  .name = "bng-pppoe-spread",
  .vector_size = sizeof (u32),
  .format_trace = format_bng_pppoe_spread_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = BNG_PPPOE_SPREAD_N_ERROR,
  .error_counters = bng_pppoe_spread_error_counters,
};

/* The owner's end of the hand-off: to ethernet-input, and not along the
 * arc the frame was taken off. Its place there is an index of the port's
 * feature configuration, which any change of the port's features frees
 * while the frame is in the ring, and bng_l2tp's spread comes onto a
 * port and leaves it with subscribers up: a worker that resumed from an
 * index so freed ends VPP. Nothing on the arc behind this node has a
 * PPPoE session frame to work on. */
VLIB_NODE_FN (bng_pppoe_spread_handoff_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  u32 *from = vlib_frame_vector_args (frame);
  u32 n = frame->n_vectors;
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b = bufs;

  /* The Ethernet header is on the core that received it. */
  vlib_get_buffers (vm, from, bufs, n);
  for (u32 i = 0; i < n; i++)
    {
      vlib_prefetch_buffer_header (b[i], LOAD);
      CLIB_PREFETCH (b[i]->data, CLIB_CACHE_LINE_BYTES, LOAD);
    }
  vlib_buffer_enqueue_to_single_next (vm, node, from, 0, n);
  return n;
}

VLIB_REGISTER_NODE (bng_pppoe_spread_handoff_node) = {
  .name = "bng-pppoe-spread-handoff",
  .vector_size = sizeof (u32),
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_next_nodes = 1,
  .next_nodes = { [0] = "ethernet-input" },
};

VNET_FEATURE_INIT (bng_pppoe_spread_feature, static) = {
  .arc_name = "device-input",
  .node_name = "bng-pppoe-spread",
  /* Behind bond-input, which makes a member's frame the aggregate's. */
  .runs_after = VNET_FEATURES ("bond-input"),
  .runs_before = VNET_FEATURES ("ethernet-input"),
};

static void
spread_enable_one (u32 sw_if_index)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;
  u32 said;

  if (clib_bitmap_get (pm->spread_enabled, sw_if_index))
    return;
  if (vnet_feature_enable_disable ("device-input", "bng-pppoe-spread",
				   sw_if_index, 1, 0, 0))
    return;
  pm->spread_enabled = clib_bitmap_set (pm->spread_enabled, sw_if_index, 1);
  /* a value in the statistics segment, as dpdk's are (patch 0028); the node
   * stays on the arc, and so does this */
  said = vlib_stats_add_gauge ("/receive-spread/%u/software-pppoe", sw_if_index);
  if (said != CLIB_U32_MAX)
    vlib_stats_set_gauge (said, 1);
  vlib_log_notice (pm->log_class,
		   "%U spreads its PPPoE sessions over the workers at receive",
		   format_vnet_sw_if_index_name, pm->vnet_main, sw_if_index);
}

/* The port's receive arc gains the node: the port's own, or each
 * member's when the port is an aggregate, whose frames are received on
 * its members. The arc is the workers' to read, so the barrier is
 * taken; once a port, never per session. */
void
bng_pppoe_spread_enable (u32 hw_if_index)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;
  vnet_hw_interface_t *hw =
    vnet_get_hw_interface (pm->vnet_main, hw_if_index);
  bond_if_t *bif = bond_get_bond_if_by_sw_if_index (hw->sw_if_index);
  u32 *member;

  vlib_worker_thread_barrier_sync (pm->vlib_main);
  if (bif)
    vec_foreach (member, bif->members)
      spread_enable_one (*member);
  else
    spread_enable_one (hw->sw_if_index);
  vlib_worker_thread_barrier_release (pm->vlib_main);
}
