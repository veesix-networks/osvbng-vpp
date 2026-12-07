/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * The activation announce (ADR 0037, amending ADR 0028 decision 5): an
 * ARP Announcement of a gateway address the group owns, once per
 * access encapsulation its subscribers use, sourced from the virtual
 * MAC, so the access network's forwarding tables move the MAC to this
 * port (TR-459 4.5.47.2). rfc5227 1.1 defines the frame: an ARP
 * Request, broadcast, sender hardware address the sender's own, sender
 * and target protocol address both the address announced, target
 * hardware address zero; section 3 says why a Request and not a Reply
 * (every host accepts a broadcast Request, some ignore an unsolicited
 * Reply). The subscriber's address is never in the frame: a packet
 * whose sender IP is the subscriber's own with another MAC is, by
 * rfc5227 2.4, a conflicting ARP packet the subscriber MUST act on.
 *
 * The control plane hands the list over in one call; this file paces
 * it. The entries wait on the group's pending vector and a process
 * node sends one vlib frame of them per one-second tick per group, the
 * first the instant the call arrives (the process wakes on the event
 * and drains only the groups the event names; a clock wake drains them
 * all, so no group ever sees two frames closer than a tick). Never a
 * burst toward this thread, which builds the frames, or toward an OLT
 * that polices ARP. The floor of ADR 0035 point 2 is the whole rate
 * here: an IPoE session recurs nothing to take as a ceiling. A group
 * set backup drops what it had pending (nothing is ever sourced from
 * the virtual MAC by a backup, TR-459 6.2.2) and a new announce
 * replaces it.
 */

#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/ethernet/arp_packet.h>
#include <vnet/ip/icmp46_packet.h>
#include <bng_srg/bng_srg.h>

static const u8 broadcast_mac[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
static const u8 zero_mac[6] = { 0, 0, 0, 0, 0, 0 };

/*
 * The Ethernet header with the entry's tags. A circuit that matches
 * any inner tag has no rewrite of its own, so the exact encapsulation
 * comes from the caller, which knows each subscriber's.
 */
static u32
announce_l2_header (u8 *p, const mac_address_t *vmac,
		    const bng_srg_announce_entry_arg_t *e)
{
  ethernet_header_t *eth = (ethernet_header_t *) p;
  u8 *cur = p + sizeof (*eth);
  u16 outer_tpid = e->outer_tpid ? e->outer_tpid : ETHERNET_TYPE_VLAN;

  clib_memcpy (eth->dst_address, broadcast_mac, 6);
  clib_memcpy (eth->src_address, vmac->bytes, 6);
  if (e->outer_vlan && e->inner_vlan)
    {
      eth->type = clib_host_to_net_u16 (outer_tpid);
      ethernet_vlan_header_t *svlan = (ethernet_vlan_header_t *) cur;
      svlan->priority_cfi_and_id = clib_host_to_net_u16 (e->outer_vlan & 0xfff);
      svlan->type = clib_host_to_net_u16 (ETHERNET_TYPE_VLAN);
      cur += sizeof (*svlan);
      ethernet_vlan_header_t *cvlan = (ethernet_vlan_header_t *) cur;
      cvlan->priority_cfi_and_id = clib_host_to_net_u16 (e->inner_vlan & 0xfff);
      cvlan->type = clib_host_to_net_u16 (ETHERNET_TYPE_ARP);
      cur += sizeof (*cvlan);
    }
  else if (e->outer_vlan || e->inner_vlan)
    {
      u16 vid = e->outer_vlan ? e->outer_vlan : e->inner_vlan;
      eth->type =
	clib_host_to_net_u16 (e->outer_vlan ? outer_tpid : ETHERNET_TYPE_VLAN);
      ethernet_vlan_header_t *tag = (ethernet_vlan_header_t *) cur;
      tag->priority_cfi_and_id = clib_host_to_net_u16 (vid & 0xfff);
      tag->type = clib_host_to_net_u16 (ETHERNET_TYPE_ARP);
      cur += sizeof (*tag);
    }
  else
    eth->type = clib_host_to_net_u16 (ETHERNET_TYPE_ARP);
  return cur - p;
}

/*
 * The ARP Announcement of rfc5227 1.1: opcode Request, sender hardware
 * address the virtual MAC, sender and target protocol address the
 * gateway, target hardware address all zeroes ("ignored and SHOULD be
 * set to all zeroes"). rfc826's packet reception merges the sender
 * pair into any cache that holds the address, so a host that knows
 * the gateway keeps the virtual MAC, which never changed; what moves
 * is the bridge's or OLT's port for that MAC.
 */
/*
 * The IPv6 entry (ADR 0041 point 6): an unsolicited Neighbor
 * Advertisement of the gateway's address (rfc4861 7.2.6), R=1 (a
 * router), S=0 (unsolicited, 4.4's MUST NOT), O=1 (7.2.6: so a
 * neighbor installs the address), the target the gateway, the Target
 * Link-Layer Address option the virtual MAC, sourced from the target
 * address, to all-nodes (33:33:00:00:00:01, rfc2464 7). Once per
 * address: the address and the MAC did not change, only the port
 * behind the MAC (ADR 0037 point 1 for the subscriber's address,
 * never in the frame).
 */
static const u8 all_nodes_mac[6] = { 0x33, 0x33, 0, 0, 0, 1 };
static const ip6_address_t all_nodes_addr = {
  .as_u8 = { 0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 },
};

static void
announcement6_build (vlib_main_t *vm, vlib_buffer_t *b,
		     const bng_srg_announce_entry_arg_t *e,
		     const mac_address_t *vmac)
{
  u32 l2_len = bng_srg_l2_header (vlib_buffer_get_current (b), all_nodes_mac,
				  vmac->bytes, e->outer_vlan, e->inner_vlan,
				  e->outer_tpid, ETHERNET_TYPE_IP6);
  b->current_length += l2_len;
  vlib_buffer_advance (b, l2_len);
  bng_srg_build_na (vm, b, &e->ip6, &e->ip6, &all_nodes_addr, vmac->bytes,
		    ICMP6_NEIGHBOR_ADVERTISEMENT_FLAG_ROUTER |
		      ICMP6_NEIGHBOR_ADVERTISEMENT_FLAG_OVERRIDE);
}

static void
announcement_build (vlib_buffer_t *b, const bng_srg_announce_entry_arg_t *e,
		    const mac_address_t *vmac)
{
  u32 l2_len = announce_l2_header (vlib_buffer_get_current (b), vmac, e);
  b->current_length += l2_len;
  vlib_buffer_advance (b, l2_len);
  ethernet_arp_header_t *arp = vlib_buffer_get_current (b);
  b->current_length += sizeof (*arp);
  clib_memset (arp, 0, sizeof (*arp));
  arp->l2_type = clib_host_to_net_u16 (ETHERNET_ARP_HARDWARE_TYPE_ethernet);
  arp->l3_type = clib_host_to_net_u16 (ETHERNET_TYPE_IP4);
  arp->n_l2_address_bytes = 6;
  arp->n_l3_address_bytes = 4;
  arp->opcode = clib_host_to_net_u16 (ETHERNET_ARP_OPCODE_request);
  arp->ip4_over_ethernet[0].mac = *vmac;
  arp->ip4_over_ethernet[0].ip4 = e->ip4;
  clib_memcpy (arp->ip4_over_ethernet[1].mac.bytes, zero_mac, 6);
  arp->ip4_over_ethernet[1].ip4 = e->ip4;
}

/*
 * The frame transmits on the circuit's port. An interface without a
 * device output path (a per-session virtual interface) would send the
 * frame to local0-output where it dies silently; refuse it instead.
 */
static u32
tx_sw_if_index (vnet_main_t *vnm, u32 sw_if_index)
{
  if (!vnet_sw_interface_is_valid (vnm, sw_if_index))
    return ~0;
  vnet_hw_interface_t *hw = vnet_get_sup_hw_interface (vnm, sw_if_index);
  if (!hw || hw->output_node_index == 0)
    return ~0;
  return hw->sw_if_index;
}

void
bng_srg_announce_cancel (u32 srg_index)
{
  bng_srg_main_t *sm = &bng_srg_main;
  bng_srg_t *srg = pool_elt_at_index (sm->srgs, srg_index);
  u32 left = vec_len (srg->pending) - srg->pending_cursor;
  if (left)
    {
      sm->announce_dropped[srg_index] += left;
      vlib_log_notice (sm->log_class,
		       "group %s: %u pending announcements dropped",
		       srg->name, left);
    }
  vec_free (srg->pending);
  srg->pending_cursor = 0;
}

/* A circuit left the group: its entries still waiting are dropped,
 * counted, and the rest keep their order (the frame would carry the
 * virtual MAC onto a port the group no longer spans there). */
void
bng_srg_announce_forget (u32 srg_index, u32 sw_if_index)
{
  bng_srg_main_t *sm = &bng_srg_main;
  bng_srg_t *srg = pool_elt_at_index (sm->srgs, srg_index);
  u32 kept = 0, left = vec_len (srg->pending);

  /* Nothing pending is a NULL vector, whose length cannot be set. */
  if (srg->pending_cursor >= left)
    return;
  for (u32 i = srg->pending_cursor; i < left; i++)
    {
      if (srg->pending[i].sw_if_index == sw_if_index)
	{
	  sm->announce_dropped[srg_index]++;
	  continue;
	}
      srg->pending[kept++] = srg->pending[i];
    }
  vec_set_len (srg->pending, kept);
  srg->pending_cursor = 0;
  if (!kept)
    vec_free (srg->pending);
}

/* Field by field: the argument struct has padding the callers do not
 * promise to zero. */
static int
announce_entry_equal (const bng_srg_announce_entry_arg_t *a,
		      const bng_srg_announce_entry_arg_t *b)
{
  if (a->sw_if_index != b->sw_if_index || a->outer_vlan != b->outer_vlan ||
      a->inner_vlan != b->inner_vlan || a->outer_tpid != b->outer_tpid ||
      a->is_ip6 != b->is_ip6)
    return 0;
  return a->is_ip6 ? ip6_address_is_equal (&a->ip6, &b->ip6) :
		     a->ip4.as_u32 == b->ip4.as_u32;
}

/* The list the group is still pacing is exactly this one. */
static int
announce_pending_is (const bng_srg_t *srg,
		     const bng_srg_announce_entry_arg_t *entries, u32 count)
{
  if (srg->pending_cursor >= vec_len (srg->pending) ||
      vec_len (srg->pending) != count)
    return 0;
  for (u32 i = 0; i < count; i++)
    if (!announce_entry_equal (&srg->pending[i], &entries[i]))
      return 0;
  return 1;
}

int
bng_srg_announce (u32 srg_index, bng_srg_announce_entry_arg_t *entries,
		  u32 count)
{
  bng_srg_main_t *sm = &bng_srg_main;
  bng_srg_t *srg = pool_elt_at_index (sm->srgs, srg_index);

  /* A backup sources nothing from the virtual MAC (TR-459 6.2.2): an
   * announce from here would move the MAC to the wrong port. */
  if (!srg->is_active)
    return VNET_API_ERROR_FEATURE_DISABLED;

  /* Idempotent (osvbng ADR 0047): the list still pacing, asked again,
   * keeps its place rather than starting over at the first entry. A
   * list fully sent is no longer pending, so the same call afterwards
   * is a new announce, the operator's re-announce (ADR 0044 point 8). */
  if (announce_pending_is (srg, entries, count))
    return 0;
  bng_srg_announce_cancel (srg_index);
  if (count == 0)
    return 0;
  vec_add (srg->pending, entries, count);
  vlib_process_signal_event (sm->vlib_main, sm->announce_process_node_idx,
			     BNG_SRG_EVENT_ANNOUNCE, srg_index);
  return 0;
}

/* One tick of one group: a frame's worth of its pending entries. */
static void
announce_drain (vlib_main_t *vm, u32 srg_index)
{
  bng_srg_main_t *sm = &bng_srg_main;
  vnet_main_t *vnm = sm->vnet_main;
  bng_srg_t *srg = pool_elt_at_index (sm->srgs, srg_index);
  u32 left = vec_len (srg->pending) - srg->pending_cursor;
  u32 batch = clib_min (left, BNG_SRG_ANNOUNCE_FLOOR);
  u32 bi[VLIB_FRAME_SIZE];
  u32 skipped = 0;

  if (batch == 0)
    return;
  u32 n_alloc = vlib_buffer_alloc (vm, bi, batch);
  if (PREDICT_FALSE (n_alloc == 0))
    {
      /* Buffers come back; the entries wait for the next tick. */
      vlib_log_warn (sm->log_class, "group %s: buffer alloc failed",
		     srg->name);
      return;
    }
  batch = n_alloc;
  vlib_frame_t *f = vlib_get_frame_to_node (vm, sm->intf_output_node_idx);
  u32 *to_next = vlib_frame_vector_args (f);
  f->n_vectors = 0;
  for (u32 i = 0; i < batch; i++)
    {
      bng_srg_announce_entry_arg_t *e =
	&srg->pending[srg->pending_cursor + i];
      vlib_buffer_t *b = vlib_get_buffer (vm, bi[i]);
      u32 tx = tx_sw_if_index (vnm, e->sw_if_index);
      if (PREDICT_FALSE (tx == ~0))
	{
	  vlib_buffer_free_one (vm, bi[i]);
	  skipped++;
	  continue;
	}
      b->flags |= VNET_BUFFER_F_LOCALLY_ORIGINATED;
      vnet_buffer (b)->sw_if_index[VLIB_RX] = 0;
      vnet_buffer (b)->sw_if_index[VLIB_TX] = tx;
      if (e->is_ip6)
	{
	  announcement6_build (vm, b, e, &srg->virtual_mac);
	  sm->na_sent[srg_index]++;
	}
      else
	{
	  announcement_build (b, e, &srg->virtual_mac);
	  vlib_buffer_reset (b);
	  sm->garp_sent[srg_index]++;
	}
      to_next[f->n_vectors++] = bi[i];
    }
  vlib_put_frame_to_node (vm, sm->intf_output_node_idx, f);
  srg->pending_cursor += batch;
  if (srg->pending_cursor == vec_len (srg->pending))
    {
      vec_free (srg->pending);
      srg->pending_cursor = 0;
    }
  sm->announce_skipped[srg_index] += skipped;
  if (PREDICT_FALSE (skipped))
    vlib_log_warn (sm->log_class, "group %s: %u of %u announcements skipped",
		   srg->name, skipped, batch);
}

static int
any_pending (bng_srg_main_t *sm)
{
  bng_srg_t *srg;
  pool_foreach (srg, sm->srgs)
    if (vec_len (srg->pending))
      return 1;
  return 0;
}

/*
 * Context A, but a process, not a handler: the handler copies the list
 * and signals, this builds at most one frame per wake. It sleeps on
 * the event alone while nothing is pending (no idle tick, plugins/
 * CLAUDE.md) and on the event or the one-second clock while something
 * is.
 */
static uword
bng_srg_announce_process (vlib_main_t *vm, vlib_node_runtime_t *rt,
			  vlib_frame_t *f)
{
  bng_srg_main_t *sm = &bng_srg_main;
  while (1)
    {
      uword event_type, *event_data = 0;

      if (any_pending (sm))
	vlib_process_wait_for_event_or_clock (vm, 1.0);
      else
	vlib_process_wait_for_event (vm);
      event_type = vlib_process_get_events (vm, &event_data);
      if (event_type == BNG_SRG_EVENT_ANNOUNCE)
	{
	  /* Two signals for one group in one wake (a re-announce on
	   * the heels of the first) are one tick, not two frames. */
	  uword *d, *seen = 0;
	  vec_foreach (d, event_data)
	    {
	      if (pool_is_free_index (sm->srgs, *d) ||
		  clib_bitmap_get (seen, *d))
		continue;
	      seen = clib_bitmap_set (seen, *d, 1);
	      announce_drain (vm, (u32) *d);
	    }
	  clib_bitmap_free (seen);
	}
      else
	{
	  bng_srg_t *srg;
	  pool_foreach (srg, sm->srgs)
	    if (vec_len (srg->pending))
	      announce_drain (vm, srg - sm->srgs);
	}
      vec_free (event_data);
    }
  return 0;
}

VLIB_REGISTER_NODE (bng_srg_announce_process_node) = {
  .function = bng_srg_announce_process,
  .type = VLIB_NODE_TYPE_PROCESS,
  .name = "bng-srg-announce-process",
};
