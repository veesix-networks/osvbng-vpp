/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * The gateway ARP responder (TR-459 6.2.2): on a circuit that belongs
 * to a group, an ARP request for one of the group's gateway addresses
 * is answered with the virtual MAC when the group is active and
 * dropped when it is backup. A circuit in several groups (4.4.8)
 * resolves the request to the group whose gateway the target is; the
 * groups of a circuit share no gateway, so one matches at most.
 * Everything else continues down the arp feature arc to VPP's own
 * arp-reply. This node exists because arp-reply sources its reply from
 * the port's hardware address and knows nothing of groups, and because
 * ARP never punts in osvbng, so the control plane cannot answer in its
 * place (up-contract.md).
 *
 * Context B (workers), control-plane rate: a request per subscriber
 * per cache timeout. Single loop on purpose; the reads are the group
 * fields the main thread writes under the barrier, the writes are this
 * thread's own counters.
 */

#include <vnet/vnet.h>
#include <vnet/feature/feature.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/ethernet/arp_packet.h>
#include <bng_srg/bng_srg.h>

typedef enum
{
  BNG_SRG_ARP_NEXT_DROP,
  BNG_SRG_ARP_NEXT_TX,
  BNG_SRG_ARP_N_NEXT,
} bng_srg_arp_next_t;

#define foreach_bng_srg_arp_error                                             \
  _ (REPLIED, "gateway ARP answered with the virtual MAC")                    \
  _ (DROPPED_BACKUP, "gateway ARP dropped, group is backup")                  \
  _ (OWN_ANNOUNCE, "the group's own announcement, not answered")

typedef enum
{
#define _(sym, str) BNG_SRG_ARP_ERROR_##sym,
  foreach_bng_srg_arp_error
#undef _
    BNG_SRG_ARP_N_ERROR,
} bng_srg_arp_error_t;

static char *bng_srg_arp_error_strings[] = {
#define _(sym, str) str,
  foreach_bng_srg_arp_error
#undef _
};

typedef struct
{
  u32 sw_if_index;
  u32 srg_index;
  ip4_address_t target;
  u8 action; /* 0 passed on, 1 replied, 2 dropped backup, 3 own announce */
} bng_srg_arp_trace_t;

static u8 *
format_bng_srg_arp_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  bng_srg_arp_trace_t *t = va_arg (*args, bng_srg_arp_trace_t *);
  static const char *actions[] = { "passed on", "replied", "dropped backup",
				   "own announcement" };
  s = format (s, "bng-srg-arp: sw_if_index %u group %u target %U: %s",
	      t->sw_if_index, t->srg_index, format_ip4_address, &t->target,
	      actions[t->action]);
  return s;
}

/*
 * Turn the request into the reply in place. The received frame's
 * Ethernet header and tags are reused as the reply's: the tags are
 * exactly what the requester is reachable on, which matters because a
 * circuit matching any inner tag has no rewrite of its own. The frame
 * then leaves on the port, not the sub-interface, so nothing adds tags
 * twice.
 */
static_always_inline void
make_reply (vnet_main_t *vnm, vlib_buffer_t *b, ethernet_arp_header_t *arp,
	    mac_address_t *vmac, u32 sw_if_index)
{
  ethernet_header_t *eth = ethernet_buffer_get_header (b);
  vnet_hw_interface_t *hw = vnet_get_sup_hw_interface (vnm, sw_if_index);
  ip4_address_t gateway = arp->ip4_over_ethernet[1].ip4;

  clib_memcpy_fast (eth->dst_address, eth->src_address, 6);
  clib_memcpy_fast (eth->src_address, vmac->bytes, 6);

  arp->opcode = clib_host_to_net_u16 (ETHERNET_ARP_OPCODE_reply);
  arp->ip4_over_ethernet[1] = arp->ip4_over_ethernet[0];
  arp->ip4_over_ethernet[0].mac = *vmac;
  arp->ip4_over_ethernet[0].ip4 = gateway;

  vlib_buffer_advance (b, -(word) (b->current_data -
				   vnet_buffer (b)->l2_hdr_offset));
  vnet_buffer (b)->sw_if_index[VLIB_TX] = hw->sw_if_index;
  b->flags |= VNET_BUFFER_F_LOCALLY_ORIGINATED;
}

VLIB_NODE_FN (bng_srg_arp_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  bng_srg_main_t *sm = &bng_srg_main;
  vnet_main_t *vnm = sm->vnet_main;
  bng_srg_per_thread_t *pt = &sm->per_thread[vm->thread_index];
  u32 n_left_from, *from, *to_next, next_index;
  u32 replied = 0, dropped = 0, own = 0;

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
	  ethernet_arp_header_t *arp0 = vlib_buffer_get_current (b0);
	  u32 sw_if_index0 = vnet_buffer (b0)->sw_if_index[VLIB_RX];
	  u32 next0 = BNG_SRG_ARP_NEXT_DROP;
	  u32 srg_index0 = ~0;
	  u8 action0 = 0;
	  bng_srg_t *srg0 = 0;

	  from += 1;
	  n_left_from -= 1;
	  to_next[0] = bi0;
	  to_next += 1;
	  n_left_to_next -= 1;

	  /* The group of the circuit whose gateway is asked for; a
	   * request for anything else, and a circuit in no group, go on
	   * to VPP's arp-reply. */
	  if (arp0->opcode == clib_host_to_net_u16 (ETHERNET_ARP_OPCODE_request))
	    srg0 = bng_srg_group_for4 (
	      sw_if_index0, arp0->ip4_over_ethernet[1].ip4.as_u32, &srg_index0);

	  if (PREDICT_FALSE (!srg0))
	    {
	      vnet_feature_next (&next0, b0);
	    }
	  else
	    {
	      /*
	       * A request for the gateway whose sender is the virtual MAC
	       * is another member's ARP Announcement (ADR 0037), flooded
	       * here by the access network, never a subscriber's query.
	       * Answering it from this port would move the MAC straight
	       * back during the 4.5.47.2 overlap in which both members
	       * are active; rfc826 asks nothing of a request from one's
	       * own hardware address. Dropped and counted.
	       */
	      if (PREDICT_FALSE (
		    ethernet_mac_address_equal (
		      arp0->ip4_over_ethernet[0].mac.bytes,
		      srg0->virtual_mac.bytes)))
		{
		  b0->error = node->errors[BNG_SRG_ARP_ERROR_OWN_ANNOUNCE];
		  next0 = BNG_SRG_ARP_NEXT_DROP;
		  own++;
		  action0 = 3;
		}
	      else if (PREDICT_TRUE (srg0->is_active))
		{
		  make_reply (vnm, b0, arp0, &srg0->virtual_mac, sw_if_index0);
		  next0 = BNG_SRG_ARP_NEXT_TX;
		  pt->arp_replied[srg_index0]++;
		  replied++;
		  action0 = 1;
		}
	      else
		{
		  b0->error = node->errors[BNG_SRG_ARP_ERROR_DROPPED_BACKUP];
		  next0 = BNG_SRG_ARP_NEXT_DROP;
		  pt->arp_dropped_backup[srg_index0]++;
		  dropped++;
		  action0 = 2;
		}
	    }

	  if (PREDICT_FALSE ((node->flags & VLIB_NODE_FLAG_TRACE) &&
			     (b0->flags & VLIB_BUFFER_IS_TRACED)))
	    {
	      bng_srg_arp_trace_t *t =
		vlib_add_trace (vm, node, b0, sizeof (*t));
	      t->sw_if_index = sw_if_index0;
	      t->srg_index = srg_index0;
	      t->target = arp0->ip4_over_ethernet[action0 == 1 ? 0 : 1].ip4;
	      t->action = action0;
	    }

	  vlib_validate_buffer_enqueue_x1 (vm, node, next_index, to_next,
					   n_left_to_next, bi0, next0);
	}
      vlib_put_next_frame (vm, node, next_index, n_left_to_next);
    }

  vlib_node_increment_counter (vm, node->node_index,
			       BNG_SRG_ARP_ERROR_REPLIED, replied);
  vlib_node_increment_counter (vm, node->node_index,
			       BNG_SRG_ARP_ERROR_DROPPED_BACKUP, dropped);
  vlib_node_increment_counter (vm, node->node_index,
			       BNG_SRG_ARP_ERROR_OWN_ANNOUNCE, own);
  return frame->n_vectors;
}

VLIB_REGISTER_NODE (bng_srg_arp_node) = {
  .name = "bng-srg-arp",
  .vector_size = sizeof (u32),
  .format_trace = format_bng_srg_arp_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = BNG_SRG_ARP_N_ERROR,
  .error_strings = bng_srg_arp_error_strings,
  .n_next_nodes = BNG_SRG_ARP_N_NEXT,
  .next_nodes = {
    [BNG_SRG_ARP_NEXT_DROP] = "error-drop",
    [BNG_SRG_ARP_NEXT_TX] = "interface-output",
  },
};

/* Ahead of arp-reply on the arp arc, enabled per circuit by the plugin. */
VNET_FEATURE_INIT (bng_srg_arp_feat, static) = {
  .arc_name = "arp",
  .node_name = "bng-srg-arp",
  .runs_before = VNET_FEATURES ("arp-reply"),
};
