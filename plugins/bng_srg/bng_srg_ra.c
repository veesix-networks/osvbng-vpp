/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * The Router Advertisement sender per circuit (osvbng ADR 0041 points 1
 * to 3; design/dhcpv6-ipoe.md "The RA sender"). rfc4861 6.2 binds the
 * router on the link, and on a resilience group the link's router is
 * whichever member is active, with the same link-local source and the
 * same MAC on every member (6.2.8: a changed source is a new router to
 * every host). The control plane programs each circuit's parameters;
 * the plugin keeps the timer, answers the Router Solicitations the ND
 * node hands it and gates everything on the circuit's groups.
 *
 * The identity an RA is sourced from is a group's: its link-local and
 * its virtual MAC (osvbng ADR 0065 point 4). A circuit in several groups
 * (TR-459 4.4.8) is several routers on one link, each advertised by the
 * member active for it: a listener's unicast RA and the answer to a
 * solicitor whose session is known come from that session's group
 * alone, the unsolicited RA and the answer to an unknown solicitor from
 * every group active on this member, and a PPP link's RA from the
 * link's group. An ungrouped circuit speaks from the port.
 *
 * A link is a PPPoE session on a circuit, framed here, or a session
 * bng_l2tp terminates (osvbng ADR 0087 point 6), which has no circuit:
 * its RA is the PPP frame from the protocol field, handed to
 * bng-l2tp-cp-encap by node name with the session's index as a control
 * plane's inject is, and that node writes the data header and the
 * outer headers on the thread that may. Its group is found by name and
 * need hold no circuit. Its Router Solicitation comes from bng_l2tp's
 * decap through bng-srg-l2tp-rs (bng_srg_nd.c) and is answered as a
 * PPPoE link's is, by multicast into the session after the delay and
 * not before MIN_DELAY_BETWEEN_RAS after the session's last (osvbng ADR
 * 0087 points 24 and 25): the link is one subscriber, so that limit is
 * one subscriber's and no session waits on another's.
 *
 * Context A: a process node, bng-srg-ra-process, owns every field of
 * the RA state and the ring of pending answers. Its work a wake is
 * bounded whatever the number of RA states and whatever is due (osvbng
 * ADR 0089 point 4): at most one vlib frame of RAs, the answers to
 * solicitations first, and at most BNG_SRG_RA_VISITS_PER_WAKE states
 * of the pass that looks for due unsolicited RAs. A pass starts once a
 * second and goes on from where the last wake stopped, so no state
 * waits behind another's pool index for longer than a pass takes, and
 * nothing but the clock starts one: a solicitation or a session's
 * install never costs a walk of the states. While answers are pending
 * or a pass is under way the process wakes every BNG_SRG_RA_TICK.
 *
 * Per circuit (6.2.4, 6.2.6):
 *   - unsolicited multicast RAs while the circuit has a listener and
 *     its group is active or absent, the timer reset after each to a
 *     uniform random value in [MinRtrAdvInterval, MaxRtrAdvInterval],
 *     the first MAX_INITIAL_RTR_ADVERTISEMENTS after it becomes
 *     advertising at most MAX_INITIAL_RTR_ADVERT_INTERVAL apart, each
 *     sent up to a pass later than it is due and never earlier;
 *   - every RS the ND node handed over answered by its own RA after a
 *     random 0 to MAX_RA_DELAY_TIME, at the solicitor's MAC with its
 *     frame's tags: to its address when it gave one (6.2.6's MAY, and
 *     its "either" for a solicitor with no Source Link-Layer Address
 *     option, since no cache is kept), to all-nodes when its source is
 *     the unspecified address (rfc6085). A circuit holds one
 *     subscriber or thousands and the plugin cannot tell, so no answer
 *     is folded into the circuit's multicast and none waits on another
 *     subscriber's (osvbng ADR 0089 point 2); the floor on RAs to
 *     all-nodes is kept per subscriber by the ND node's intake limit;
 *   - a listener's add sends one unicast RA at once (the session's
 *     install: a CPE that Solicited before any RS gets its router);
 *   - nothing while the group is backup, pending answers dropped
 *     (6.2.4: a host MUST NOT send one; rfc9568 6.4.2; TR-459 R-108);
 *   - one final RA with Router Lifetime 0 when the parameters are
 *     cleared or an active group is deleted (6.2.5), never on a
 *     session's end or a group going backup.
 */

#include <vnet/vnet.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/ip/ip6_link.h>
#include <vppinfra/random.h>
#include <bng_srg/bng_srg.h>
#include <bng_punt/bng_punt.h>
#include <bng_punt/bng_ppp.h>

static const u8 all_nodes_mac[6] = { 0x33, 0x33, 0, 0, 0, 1 };
static const ip6_address_t all_nodes_addr = {
  .as_u8 = { 0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 },
};

bng_srg_ra_t *
bng_srg_ra_get (u32 sw_if_index)
{
  bng_srg_main_t *sm = &bng_srg_main;
  if (sw_if_index >= vec_len (sm->ra_by_sw_if_index) ||
      sm->ra_by_sw_if_index[sw_if_index] == ~0)
    return 0;
  return pool_elt_at_index (sm->ras, sm->ra_by_sw_if_index[sw_if_index]);
}

/* A PPP link's RA state (ADR 0041 amendment point 1), found by
 * (circuit, client MAC, session id, inner tag) through the main-thread
 * hash. An
 * Ethernet link's is found the same way with session id zero, which no
 * PPPoE session has (rfc2516 section 5.4). */
static void
ra_link_key (bng_srg_ra_link_key_t *k, u32 sw_if_index, const u8 *client_mac,
	     u16 session_id, u16 inner_vlan)
{
  clib_memset (k, 0, sizeof (*k));
  k->sw_if_index = sw_if_index;
  clib_memcpy (k->client_mac, client_mac, 6);
  k->session_id = session_id;
  k->inner_vlan = inner_vlan;
}

static bng_srg_ra_t *
ra_link_get (u32 sw_if_index, const u8 *client_mac, u16 session_id,
	     u16 inner_vlan)
{
  bng_srg_main_t *sm = &bng_srg_main;
  bng_srg_ra_link_key_t k;
  ra_link_key (&k, sw_if_index, client_mac, session_id, inner_vlan);
  uword *p = mhash_get (&sm->ra_link_by_key, &k);
  if (!p)
    return 0;
  return pool_elt_at_index (sm->ras, p[0]);
}

/* An L2TP link's RA state, found by bng_l2tp's session index. */
static bng_srg_ra_t *
ra_l2tp_get (u32 session_index)
{
  bng_srg_main_t *sm = &bng_srg_main;
  uword *p = hash_get (sm->ra_l2tp_by_session, session_index);
  if (!p)
    return 0;
  return pool_elt_at_index (sm->ras, p[0]);
}

/* A link advertises as long as it exists (its one peer is its
 * listener); a circuit advertises while a session listens. */
static int
ra_is_link (const bng_srg_ra_t *ra)
{
  return ra->pppoe_session_id != 0 || ra->is_l2tp || ra->is_ether;
}

static int
ra_advertises (const bng_srg_ra_t *ra)
{
  return ra_is_link (ra) || ra->listeners != 0;
}

/*
 * The RA state may send: a circuit's when the circuit is ungrouped or
 * a group of it is active here; a link's when its group is active
 * here, or the circuit is ungrouped and the link names no group. A
 * link that names no group on a grouped circuit sends nothing until
 * its re-add names one (the control plane's ordering puts the group
 * before the session, so this is a circuit grouped under its links).
 * An L2TP link has no port to speak from: without its group (deleted
 * under it) it sends nothing until its re-add names one.
 */
static int
ra_may_send (const bng_srg_ra_t *ra)
{
  bng_srg_main_t *sm = &bng_srg_main;
  if (ra_is_link (ra))
    {
      if (ra->srg_index != ~0)
	return pool_elt_at_index (sm->srgs, ra->srg_index)->is_active;
      if (ra->is_l2tp)
	return 0;
      return !vec_len (bng_srg_circuit_groups (ra->sw_if_index));
    }
  return bng_srg_circuit_may_send (ra->sw_if_index);
}

/* One source identity of an RA: a group's link-local and virtual MAC,
 * or the port's own. */
typedef struct
{
  ip6_address_t ll;
  const u8 *mac;
} ra_identity_t;

/*
 * The identities a frame of this RA state is sourced from, a vec the
 * caller frees: a link's group; a circuit's named group (a listener's
 * unicast, a known solicitor), or with ~0 every group active on this
 * member; the port's when the circuit is ungrouped. Empty when nothing
 * may send (the group backup here).
 */
static ra_identity_t *
ra_identities (const bng_srg_ra_t *ra, u32 srg_index)
{
  bng_srg_main_t *sm = &bng_srg_main;
  ra_identity_t *v = 0, *id;
  u32 *groups = bng_srg_circuit_groups (ra->sw_if_index);

  if (ra_is_link (ra))
    srg_index = ra->srg_index;
  if (srg_index != ~0)
    {
      bng_srg_t *srg = pool_elt_at_index (sm->srgs, srg_index);
      if (!srg->is_active)
	return 0;
      vec_add2 (v, id, 1);
      id->ll = srg->ll6;
      id->mac = srg->virtual_mac.bytes;
      return v;
    }
  /* No circuit, so no port's identity either. */
  if (ra->is_l2tp)
    return 0;
  if (!vec_len (groups))
    {
      const ip6_address_t *ll = ip6_get_link_local_address (ra->sw_if_index);
      vnet_hw_interface_t *hw =
	vnet_get_sup_hw_interface (sm->vnet_main, ra->sw_if_index);
      if (!ll || !hw)
	return 0;
      vec_add2 (v, id, 1);
      id->ll = *ll;
      id->mac = hw->hw_address;
      return v;
    }
  if (ra_is_link (ra))
    return 0;
  for (u32 i = 0; i < vec_len (groups); i++)
    {
      bng_srg_t *srg = pool_elt_at_index (sm->srgs, groups[i]);
      if (!srg->is_active)
	continue;
      vec_add2 (v, id, 1);
      id->ll = srg->ll6;
      id->mac = srg->virtual_mac.bytes;
    }
  return v;
}

/* 6.2.1: MinRtrAdvInterval defaults to 0.33 x Max when Max >= 9 and to
 * Max otherwise, never below 3. */
static u16
min_interval_of (u16 max_interval)
{
  if (max_interval >= 9)
    return clib_max ((u16) (max_interval * 0.33), 3);
  return max_interval;
}

static f64
ra_random (bng_srg_ra_t *ra, f64 lo, f64 hi)
{
  return lo + (hi - lo) * random_f64 (&ra->seed);
}

/* 6.2.4: the timer after a multicast RA, capped during the initial
 * advertisements. */
static void
ra_schedule_unsolicited (bng_srg_ra_t *ra, f64 now)
{
  f64 next = ra_random (ra, ra->min_interval, ra->max_interval);
  if (ra->initial_left && next > BNG_SRG_MAX_INITIAL_RTR_ADVERT_INTERVAL)
    next = BNG_SRG_MAX_INITIAL_RTR_ADVERT_INTERVAL;
  ra->next_unsolicited = now + next;
}

/* The circuit becomes an advertising interface (6.2.4): the burst. */
static void
ra_start (bng_srg_ra_t *ra, f64 now)
{
  ra->initial_left = BNG_SRG_MAX_INITIAL_RTR_ADVERTISEMENTS;
  ra->next_unsolicited = now;
}

static void
ra_stop (bng_srg_ra_t *ra, int count_dropped)
{
  /* A link's pending answer; a circuit's are dropped and counted at
   * their turn in the ring. */
  if (count_dropped)
    ra->rs_dropped_backup += ra->mcast_due != 0;
  ra->next_unsolicited = 0;
  ra->mcast_due = 0;
}

/*
 * The process learns of new work, and is signalled only when it would
 * not come to it in time by itself (ra_wait is how it sleeps): an RA
 * state that starts advertising needs it within a pass, so only a
 * process asleep on its event alone is woken; a pending answer needs it
 * within a tick, so one asleep until the next pass is woken too. A
 * storm of session installs or of solicitations costs one event.
 */
static void
ra_wake_within (u8 wait)
{
  bng_srg_main_t *sm = &bng_srg_main;
  if (sm->ra_wait >= wait)
    return;
  sm->ra_wait = wait;
  vlib_process_signal_event (sm->vlib_main, sm->ra_process_node_idx,
			     BNG_SRG_EVENT_RA, 0);
}

static void
ra_wake (void)
{
  ra_wake_within (BNG_SRG_RA_WAIT_PASS);
}

/*
 * A pending answer due at the given time: a new entry of the ring, in
 * the slot of the first tick that is not before it, so nothing is sent
 * early. The process serves the slots in time order from ra_ring_tick;
 * with nothing pending that is wherever it stopped, so it is moved up
 * to now. A due time is at most MIN_DELAY_BETWEEN_RAS plus
 * MAX_RA_DELAY_TIME ahead and the ring spans more than twice that; an
 * entry past its end, which takes the process being seconds behind, is
 * put in the last slot and sent early before it is lost.
 */
static bng_srg_ra_answer_t *
ra_ring_add (f64 now, f64 due)
{
  bng_srg_main_t *sm = &bng_srg_main;
  u64 now_tick = (u64) (now / BNG_SRG_RA_TICK);
  u64 tick = (u64) (due / BNG_SRG_RA_TICK) + 1;
  bng_srg_ra_answer_t *a;

  if (!sm->ra_pending)
    sm->ra_ring_tick = now_tick;
  if (tick < sm->ra_ring_tick)
    tick = sm->ra_ring_tick;
  if (tick >= sm->ra_ring_tick + BNG_SRG_RA_RING_SLOTS)
    tick = sm->ra_ring_tick + BNG_SRG_RA_RING_SLOTS - 1;
  vec_add2 (sm->ra_ring[tick & (BNG_SRG_RA_RING_SLOTS - 1)], a, 1);
  sm->ra_pending++;
  ra_wake_within (BNG_SRG_RA_WAIT_TICK);
  return a;
}

/*
 * The L2 header of a multicast RA on the circuit: VPP's own rewrite
 * for the sub-interface (its tags) with the source rewritten to the
 * MAC the RA speaks from; NULL on a circuit with no rewrite of its own
 * (inner-any), which sends no unsolicited RA: each of its lines is an
 * Ethernet link with its own (osvbng ADR 0129 point 4).
 */
static u32
multicast_l2 (bng_srg_ra_t *ra, const u8 *src_mac, u8 *p)
{
  bng_srg_main_t *sm = &bng_srg_main;
  u8 *rw = ethernet_build_rewrite (sm->vnet_main, ra->sw_if_index,
				   VNET_LINK_IP6, all_nodes_mac);
  if (!rw)
    return 0;
  u32 len = vec_len (rw);
  clib_memcpy (p, rw, len);
  clib_memcpy (((ethernet_header_t *) p)->src_address, src_mac, 6);
  vec_free (rw);
  return len;
}

/*
 * An L2TP link's RA from one identity: the PPP protocol 0x0057 (rfc5072
 * section 2) and the IPv6 packet, with no Source Link-Layer Address
 * option as on any PPP link (rfc4861 4.6.1), handed to
 * bng-l2tp-cp-encap with the session's index in the punt slots. That
 * node checks the index, so a session deleted under its RA state costs
 * a counted drop there and nothing here, and it writes its headers
 * into the buffer's headroom. Returns 0 when no buffer could be had.
 */
static int
ra_send_l2tp (vlib_main_t *vm, bng_srg_ra_t *ra, const ra_identity_t *id,
	      const ip6_address_t *dst, u16 router_lifetime)
{
  bng_srg_main_t *sm = &bng_srg_main;
  vlib_buffer_t *b;
  vlib_frame_t *f;
  u32 bi, *to_next;
  u8 *p;

  if (vlib_buffer_alloc (vm, &bi, 1) != 1)
    return 0;
  b = vlib_get_buffer (vm, bi);
  p = vlib_buffer_get_current (b);
  p[0] = BNG_PPP_PROTO_IP6 >> 8;
  p[1] = BNG_PPP_PROTO_IP6 & 0xff;
  b->current_length += 2;
  vlib_buffer_advance (b, 2);
  bng_srg_build_ra (vm, b, ra, &id->ll, dst, id->mac, router_lifetime,
		    ra->mtu, 0);
  /* RX is local0, never ~0: a drop on the way is charged to an
   * interface that exists (plugins/CLAUDE.md, anti-patterns). */
  vnet_buffer (b)->sw_if_index[VLIB_RX] = 0;
  vnet_buffer (b)->sw_if_index[VLIB_TX] = ~0;
  vnet_buffer_punt_kind (b) = BNG_PUNT_KIND_L2TP_SESSION;
  vnet_buffer_punt_handle (b) = ra->l2tp_session_index;

  f = vlib_get_frame_to_node (vm, sm->l2tp_cp_encap_node_idx);
  to_next = vlib_frame_vector_args (f);
  to_next[0] = bi;
  f->n_vectors = 1;
  vlib_put_frame_to_node (vm, sm->l2tp_cp_encap_node_idx, f);
  return 1;
}

/*
 * One RA on the wire from one identity: multicast to all-nodes, or
 * unicast to a solicitor or a listener with the exact tags given. The
 * source is the identity's link-local (4.2: MUST be a link-local), a
 * group's virtual MAC EUI-64 or the port's. Returns 0 when the frame
 * could not be built (no rewrite, no buffer).
 */
static int
ra_send (vlib_main_t *vm, bng_srg_ra_t *ra, const ra_identity_t *id,
	 const u8 *dst_mac, const ip6_address_t *dst, u16 outer_vlan,
	 u16 inner_vlan, u16 outer_tpid, int tagged_from_caller,
	 u16 router_lifetime)
{
  bng_srg_main_t *sm = &bng_srg_main;
  vnet_main_t *vnm = sm->vnet_main;
  const ip6_address_t *src = &id->ll;
  vnet_hw_interface_t *hw;
  u32 bi, l2_len, mtu;
  vlib_buffer_t *b;

  /* The link has only its peer: the L2 destination and tags passed
   * are not its own, as for a PPPoE link below. */
  if (ra->is_l2tp)
    return ra_send_l2tp (vm, ra, id, dst, router_lifetime);
  if (!vnet_sw_interface_is_valid (vnm, ra->sw_if_index))
    return 0;
  hw = vnet_get_sup_hw_interface (vnm, ra->sw_if_index);
  if (!hw || hw->output_node_index == 0)
    return 0;
  if (vlib_buffer_alloc (vm, &bi, 1) != 1)
    return 0;
  b = vlib_get_buffer (vm, bi);
  b->flags |= VNET_BUFFER_F_LOCALLY_ORIGINATED;
  vnet_buffer (b)->sw_if_index[VLIB_RX] = 0;
  vnet_buffer (b)->sw_if_index[VLIB_TX] = hw->sw_if_index;

  if (ra->is_ether)
    /*
     * An Ethernet link's RA is the circuit's frame to its one
     * subscriber (rfc8273 section 4: the link-layer unicast address
     * of the subscriber that was assigned the prefix MUST be the
     * link-layer destination, rfc6085), with the link's own tags; the
     * L2 destination and tags passed are ignored, as for a PPP link.
     */
    l2_len =
      bng_srg_l2_header (vlib_buffer_get_current (b), ra->client_mac, id->mac,
			 ra->outer_vlan, ra->inner_vlan, ra->outer_tpid,
			 ETHERNET_TYPE_IP6);
  else if (ra_is_link (ra))
    /*
     * A PPP link's RA is framed in the session to its one peer (ADR
     * 0041 amendment point 1): Ethernet to client_mac from the circuit
     * MAC with the link's tags, 0x8864, the PPPoE header and PPP
     * protocol 0x0057. The L2 dst and tags passed are ignored; the
     * link has only its peer.
     */
    l2_len = bng_srg_pppoe_l2_header (
      vlib_buffer_get_current (b), ra->client_mac, id->mac, ra->outer_vlan,
      ra->inner_vlan, ra->outer_tpid, ra->pppoe_session_id);
  else if (tagged_from_caller)
    l2_len = bng_srg_l2_header (vlib_buffer_get_current (b), dst_mac, id->mac,
				outer_vlan, inner_vlan, outer_tpid,
				ETHERNET_TYPE_IP6);
  else
    l2_len = multicast_l2 (ra, id->mac, vlib_buffer_get_current (b));
  if (!l2_len)
    {
      vlib_buffer_free_one (vm, bi);
      return 0;
    }
  b->current_length += l2_len;
  vlib_buffer_advance (b, l2_len);
  /* The MTU option: the leaf's value, else the circuit's IPv6 payload
   * MTU, which the UP knows and the control plane does not. */
  mtu = ra->mtu ? ra->mtu :
		  vnet_sw_interface_get_mtu (vnm, ra->sw_if_index, VNET_MTU_IP6);
  /* No Source Link-Layer Address option on a PPP link (rfc4861 4.6.1;
   * ADR 0041 amendment point 3). */
  bng_srg_build_ra (vm, b, ra, src, dst, id->mac, router_lifetime, mtu,
		    !ra_is_link (ra) || ra->is_ether);

  if (ra_is_link (ra) && !ra->is_ether)
    {
      /* The PPPoE LENGTH, now that the IPv6 payload is built: PPP
       * protocol plus the IPv6 packet (rfc2516 section 4). The frame's
       * current data is the L2 header; the LENGTH field is 4 bytes into
       * the PPPoE header, which ends the l2_len block. */
      u8 *frame = vlib_buffer_get_current (b);
      *(u16 *) (frame + l2_len - 4) =
	clib_host_to_net_u16 (2 + (b->current_length - l2_len));
    }

  vlib_frame_t *f = vlib_get_frame_to_node (vm, sm->intf_output_node_idx);
  u32 *to_next = vlib_frame_vector_args (f);
  to_next[0] = bi;
  f->n_vectors = 1;
  vlib_put_frame_to_node (vm, sm->intf_output_node_idx, f);
  return 1;
}

/* The RA from every identity the state names (ra_identities): one
 * frame per identity, the number sent returned. */
static u32
ra_send_all (vlib_main_t *vm, bng_srg_ra_t *ra, u32 srg_index,
	     const u8 *dst_mac, const ip6_address_t *dst, u16 outer_vlan,
	     u16 inner_vlan, u16 outer_tpid, int tagged_from_caller,
	     u16 router_lifetime)
{
  ra_identity_t *ids = ra_identities (ra, srg_index), *id;
  u32 sent = 0;
  vec_foreach (id, ids)
    sent += ra_send (vm, ra, id, dst_mac, dst, outer_vlan, inner_vlan,
		     outer_tpid, tagged_from_caller, router_lifetime);
  vec_free (ids);
  return sent;
}

static void
ra_send_multicast (vlib_main_t *vm, bng_srg_ra_t *ra, f64 now)
{
  ra->ra_multicast += ra_send_all (vm, ra, ~0, all_nodes_mac, &all_nodes_addr,
				   0, 0, 0, 0, ra->router_lifetime);
  ra->last_multicast = now;
  ra->mcast_due = 0;
  if (ra->initial_left)
    ra->initial_left--;
  if (ra_advertises (ra))
    ra_schedule_unsolicited (ra, now);
  else
    ra->next_unsolicited = 0;
}

/* The circuit's listeners leave with its RA parameters; a circuit set
 * again later starts with none, as its new pool entry does. A config
 * change, not a churning path, so the walk is acceptable. */
static void
ra_listeners_forget (u32 sw_if_index)
{
  bng_srg_main_t *sm = &bng_srg_main;
  bng_srg_ra_listener_key_t *gone = 0, *k;
  uword *v;
  mhash_foreach (k, v, &sm->ra_listener_by_key, ({
		   if (k->sw_if_index == sw_if_index)
		     vec_add1 (gone, *k);
		 }));
  (void) v;
  vec_foreach (k, gone)
    mhash_unset (&sm->ra_listener_by_key, k, 0);
  vec_free (gone);
}

/*
 * The link's neighbour probe as the call names it (1.10, osvbng ADR
 * 0105), apart from the RA's parameters: a change of the probe restarts
 * no burst of advertisements. The same probe again changes nothing; a
 * new one starts its first interval now, with no miss carried over.
 * n_probing is what a worker reads to hand a subscriber's Neighbor
 * Advertisement over at all, one aligned word.
 */
static void
ra_probe_set (bng_srg_ra_t *ra, const bng_srg_ra_config_t *c, f64 now)
{
  bng_srg_main_t *sm = &bng_srg_main;

  if (ra->probe_interval == c->probe_interval &&
      ra->probe_max_missed == c->probe_max_missed &&
      (!c->probe_interval ||
       ip6_address_is_equal (&ra->probe_target, &c->probe_target)))
    return;
  if (c->probe_interval && !ra->probe_interval)
    sm->n_probing++;
  else if (!c->probe_interval && ra->probe_interval)
    sm->n_probing--;
  ra->probe_interval = c->probe_interval;
  ra->probe_max_missed = c->probe_max_missed;
  ra->probe_target = c->probe_target;
  ra->probe_missed = ra->probe_seen = ra->probe_outstanding = 0;
  ra->probe_next = c->probe_interval ? now + c->probe_interval : 0;
  if (c->probe_interval)
    ra_wake ();
}

/*
 * One pass's visit of a link's probe: nothing until its interval ends.
 * Then the interval that ended is judged (a miss when a probe went and
 * nothing came back; the count cleared by anything that came), the
 * link reported when the misses reach probe_max_missed, and the next
 * probe sent. A link whose group is backup here sends nothing and
 * counts nothing: the active member probes (TR-459 R-108). Returns
 * the frames sent.
 */
static u32
ra_probe_service (vlib_main_t *vm, bng_srg_ra_t *ra, f64 now)
{
  bng_srg_main_t *sm = &bng_srg_main;
  vnet_main_t *vnm = sm->vnet_main;
  ra_identity_t *ids;
  vnet_hw_interface_t *hw;
  vlib_buffer_t *b;
  u32 bi, l2_len;

  if (!ra->probe_interval || ra->probe_next > now)
    return 0;
  ra->probe_next = now + ra->probe_interval;
  if (!ra_may_send (ra))
    {
      ra->probe_missed = ra->probe_seen = ra->probe_outstanding = 0;
      return 0;
    }
  if (ra->probe_seen)
    ra->probe_missed = 0;
  else if (ra->probe_outstanding)
    {
      ra->probes_missed++;
      if (ra->probe_missed < 255)
	ra->probe_missed++;
    }
  ra->probe_seen = ra->probe_outstanding = 0;
  if (ra->probe_missed >= ra->probe_max_missed)
    bng_srg_send_unreachable_event (ra);

  if (!vnet_sw_interface_is_valid (vnm, ra->sw_if_index))
    return 0;
  hw = vnet_get_sup_hw_interface (vnm, ra->sw_if_index);
  if (!hw || hw->output_node_index == 0)
    return 0;
  ids = ra_identities (ra, ~0);
  if (!vec_len (ids) || vlib_buffer_alloc (vm, &bi, 1) != 1)
    {
      vec_free (ids);
      return 0;
    }
  b = vlib_get_buffer (vm, bi);
  b->flags |= VNET_BUFFER_F_LOCALLY_ORIGINATED;
  vnet_buffer (b)->sw_if_index[VLIB_RX] = 0;
  vnet_buffer (b)->sw_if_index[VLIB_TX] = hw->sw_if_index;
  l2_len =
    bng_srg_l2_header (vlib_buffer_get_current (b), ra->client_mac,
		       ids[0].mac, ra->outer_vlan, ra->inner_vlan,
		       ra->outer_tpid, ETHERNET_TYPE_IP6);
  b->current_length += l2_len;
  vlib_buffer_advance (b, l2_len);
  bng_srg_build_ns (vm, b, &ra->probe_target, &ids[0].ll, &ra->probe_target,
		    ids[0].mac);
  vec_free (ids);

  vlib_frame_t *f = vlib_get_frame_to_node (vm, sm->intf_output_node_idx);
  u32 *to_next = vlib_frame_vector_args (f);
  to_next[0] = bi;
  f->n_vectors = 1;
  vlib_put_frame_to_node (vm, sm->intf_output_node_idx, f);
  ra->probe_outstanding = 1;
  ra->probes_sent++;
  return 1;
}

void
bng_srg_ra_probe_answered (u32 sw_if_index, const u8 *src_mac, u16 inner_vlan)
{
  bng_srg_ra_t *ra = ra_link_get (sw_if_index, src_mac, 0, inner_vlan);
  if (ra)
    ra->probe_seen = 1;
}

/* The parameters are the ones held: a repeat of what the circuit or the
 * link already advertises changes nothing and restarts no burst (osvbng
 * ADR 0047). Only the members in use are compared; a link's group is
 * one of them. */
static int
ra_config_equal (const bng_srg_ra_t *ra, const bng_srg_ra_config_t *c,
		 u32 link_srg)
{
  if (ra->max_interval != c->max_interval ||
      ra->router_lifetime != c->router_lifetime ||
      ra->hop_limit != c->hop_limit || ra->managed != c->managed ||
      ra->other != c->other || ra->mtu != c->mtu || ra->n_dns != c->n_dns ||
      ra->dnssl_len != c->dnssl_len || ra->n_prefixes != c->n_prefixes)
    return 0;
  if (ra_is_link (ra) && ra->srg_index != link_srg)
    return 0;
  if ((ra->pppoe_session_id || ra->is_ether) &&
      (ra->outer_vlan != c->outer_vlan || ra->inner_vlan != c->inner_vlan ||
       ra->outer_tpid != c->outer_tpid))
    return 0;
  for (u32 i = 0; i < c->n_dns; i++)
    if (!ip6_address_is_equal (&ra->dns[i], &c->dns[i]))
      return 0;
  if (memcmp (ra->dnssl, c->dnssl, c->dnssl_len))
    return 0;
  for (u32 i = 0; i < c->n_prefixes; i++)
    {
      const bng_srg_ra_prefix_t *a = &ra->prefixes[i], *b = &c->prefixes[i];
      if (!ip6_address_is_equal (&a->prefix, &b->prefix) ||
	  a->prefix_len != b->prefix_len ||
	  a->valid_lifetime != b->valid_lifetime ||
	  a->preferred_lifetime != b->preferred_lifetime ||
	  a->flags != b->flags)
	return 0;
    }
  return 1;
}

int
bng_srg_ra_config (const bng_srg_ra_config_t *c, u8 is_add)
{
  bng_srg_main_t *sm = &bng_srg_main;
  vlib_main_t *vm = sm->vlib_main;
  int is_l2tp = c->is_l2tp != 0;
  int is_ether = c->is_ether != 0;
  int is_link = is_l2tp || is_ether || c->pppoe_session_id != 0;
  bng_srg_ra_t *ra;
  f64 now = vlib_time_now (vm);
  u32 link_srg = ~0;

  /* One call names one kind of link. */
  if ((is_l2tp && c->pppoe_session_id) ||
      (is_ether && (is_l2tp || c->pppoe_session_id)))
    return VNET_API_ERROR_INVALID_VALUE;
  if (is_l2tp)
    ra = ra_l2tp_get (c->l2tp_session_index);
  else if (is_link)
    ra = ra_link_get (c->sw_if_index, c->client_mac, c->pppoe_session_id,
		      c->inner_vlan);
  else
    ra = bng_srg_ra_get (c->sw_if_index);

  if (!is_l2tp && !vnet_sw_interface_is_valid (sm->vnet_main, c->sw_if_index))
    return VNET_API_ERROR_INVALID_SW_IF_INDEX;
  if (is_add && is_l2tp)
    {
      int rv;
      if (sm->l2tp_cp_encap_node_idx == ~0)
	return VNET_API_ERROR_FEATURE_DISABLED;
      /* A session inside a tunnel has no port: no identity to fall back
       * to without a group, and no interface whose IPv6 MTU a zero
       * could mean. The group is found by name; it need hold no
       * circuit (a group of tunnels alone). */
      if (!c->srg_name[0] || !c->mtu)
	return VNET_API_ERROR_INVALID_VALUE;
      rv = bng_srg_lookup ((u8 *) c->srg_name, &link_srg);
      if (rv)
	return rv;
    }
  else if (is_add && is_link)
    {
      /* A PPPoE link's group is resolved on the circuit before anything
       * changes (bng_srg_circuit_group_of_name); a circuit RA names
       * none. */
      int rv =
	bng_srg_circuit_group_of_name (c->sw_if_index, c->srg_name, &link_srg);
      if (rv)
	return rv;
    }
  if (!is_add)
    {
      /* Clearing what is not set leaves what was asked. */
      if (!ra)
	return 0;
      if (is_link)
	{
	  /* A PPP link sends no final RA: the session's address is what
	   * ends and on a PPP link the router ends with the link (ADR
	   * 0041 amendment point 1). Workers never read the link hashes
	   * or the pool, so no barrier; what they read of an L2TP link is
	   * one octet (l2tp_ra_present). */
	  if (is_l2tp)
	    {
	      hash_unset (sm->ra_l2tp_by_session, c->l2tp_session_index);
	      bng_srg_l2tp_rs_set (c->l2tp_session_index, 0);
	    }
	  else
	    {
	      bng_srg_ra_link_key_t k;
	      /*
	       * An Ethernet link's subscriber stays on the circuit when
	       * its session ends, still holding addresses it formed in
	       * the prefix: one last RA deprecates it (Preferred and
	       * Valid Lifetime zero; rfc4862 5.5.3 e has the host keep
	       * the addresses no longer than two hours whatever is
	       * advertised, and prefer none of them from now).
	       */
	      if (ra->is_ether && ra->n_prefixes && ra_may_send (ra))
		{
		  for (u32 i = 0; i < ra->n_prefixes; i++)
		    ra->prefixes[i].valid_lifetime =
		      ra->prefixes[i].preferred_lifetime = 0;
		  ra->finals += ra_send_all (vm, ra, ~0, all_nodes_mac,
					     &all_nodes_addr, 0, 0, 0, 0,
					     ra->router_lifetime);
		}
	      ra_link_key (&k, c->sw_if_index, c->client_mac,
			   c->pppoe_session_id, c->inner_vlan);
	      mhash_unset (&sm->ra_link_by_key, &k, 0);
	    }
	  if (ra->probe_interval)
	    sm->n_probing--;
	  pool_put (sm->ras, ra);
	  return 0;
	}
      /* 6.2.5: the circuit's final RA with Router Lifetime 0, once per
       * identity it was advertising. */
      if (ra->next_unsolicited && ra_may_send (ra))
	ra->finals +=
	  ra_send_all (vm, ra, ~0, all_nodes_mac, &all_nodes_addr, 0, 0, 0, 0, 0);
      vlib_worker_thread_barrier_sync (vm);
      sm->ra_by_sw_if_index[c->sw_if_index] = ~0;
      vlib_worker_thread_barrier_release (vm);
      pool_put (sm->ras, ra);
      ra_listeners_forget (c->sw_if_index);
      return 0;
    }
  /* 6.2.1's bounds (DH6-337, DH6-344); the control plane's verifier
   * holds them too, this is the last line. */
  if (c->max_interval < 4 || c->max_interval > 1800)
    return VNET_API_ERROR_INVALID_VALUE;
  if (c->router_lifetime &&
      (c->router_lifetime < c->max_interval || c->router_lifetime > 9000))
    return VNET_API_ERROR_INVALID_VALUE;
  if (c->n_dns > BNG_SRG_RA_MAX_DNS || c->dnssl_len > BNG_SRG_RA_MAX_DNSSL ||
      c->n_prefixes > BNG_SRG_RA_MAX_PREFIXES)
    return VNET_API_ERROR_INVALID_VALUE;
  /* The ND node must be on the circuit, or no RS ever reaches us and no
   * gateway NS is answered (both the circuit's and the link's). An
   * L2TP link has no circuit for it to be on. */
  if (!is_l2tp && (c->sw_if_index >= vec_len (sm->nd_enabled) ||
		   !sm->nd_enabled[c->sw_if_index]))
    return VNET_API_ERROR_FEATURE_DISABLED;

  /* A probe is an Ethernet link's, of a link-local target, with a
   * count of misses to report at (1.10). */
  if (c->probe_interval &&
      (!is_ether || !c->probe_max_missed ||
       !ip6_address_is_link_local_unicast (&c->probe_target)))
    return VNET_API_ERROR_INVALID_VALUE;

  if (ra && ra_config_equal (ra, c, link_srg))
    {
      ra_probe_set (ra, c, now);
      return 0;
    }
  if (!ra)
    {
      u32 index;
      /* Before anything is held: the session's Router Solicitations
       * are taken from here on, and an index the intake arrays will
       * not be sized for is refused whole. */
      if (is_l2tp)
	{
	  int rv = bng_srg_l2tp_rs_set (c->l2tp_session_index, 1);
	  if (rv)
	    return rv;
	}
      pool_get_zero (sm->ras, ra);
      index = ra - sm->ras;
      ra->sw_if_index = is_l2tp ? ~0 : c->sw_if_index;
      ra->srg_index = ~0;
      ra->seed = (u32) clib_cpu_time_now () ^ c->sw_if_index ^
		 c->pppoe_session_id ^ c->l2tp_session_index;
      random_u32 (&ra->seed);
      if (is_l2tp)
	{
	  ra->is_l2tp = 1;
	  ra->l2tp_session_index = c->l2tp_session_index;
	  hash_set (sm->ra_l2tp_by_session, c->l2tp_session_index, index);
	}
      else if (is_link)
	{
	  bng_srg_ra_link_key_t k;
	  uword iw = index;
	  ra->pppoe_session_id = c->pppoe_session_id;
	  ra->is_ether = is_ether;
	  clib_memcpy (ra->client_mac, c->client_mac, 6);
	  ra_link_key (&k, c->sw_if_index, c->client_mac, c->pppoe_session_id,
		       c->inner_vlan);
	  mhash_set (&sm->ra_link_by_key, &k, iw, 0);
	}
      else
	{
	  vlib_worker_thread_barrier_sync (vm);
	  sm->ra_by_sw_if_index[c->sw_if_index] = index;
	  vlib_worker_thread_barrier_release (vm);
	}
    }
  if (is_link)
    ra->srg_index = link_srg;
  if (is_link && !is_l2tp)
    {
      ra->outer_vlan = c->outer_vlan;
      ra->inner_vlan = c->inner_vlan;
      ra->outer_tpid = c->outer_tpid;
    }
  ra->max_interval = c->max_interval;
  ra->min_interval = min_interval_of (c->max_interval);
  ra->router_lifetime = c->router_lifetime;
  ra->hop_limit = c->hop_limit;
  ra->managed = c->managed;
  ra->other = c->other;
  ra->mtu = c->mtu;
  ra->n_dns = c->n_dns;
  clib_memcpy (ra->dns, c->dns, sizeof (ra->dns));
  ra->dnssl_len = c->dnssl_len;
  clib_memcpy (ra->dnssl, c->dnssl, sizeof (ra->dnssl));
  ra->n_prefixes = c->n_prefixes;
  clib_memcpy (ra->prefixes, c->prefixes, sizeof (ra->prefixes));
  ra_probe_set (ra, c, now);
  /*
   * A link sends its first RA to the peer at once (the install's RA,
   * ADR 0041 amendment point 1), and that RA is the first of its
   * initial advertisements (6.2.4; osvbng ADR 0089 point 5): one RA at
   * the add, not two back to back, and the link's last multicast time
   * set, so a solicitation that follows is floored against it. A
   * changed link inside MIN_DELAY_BETWEEN_RAS of its last RA restarts
   * its burst at that floor (6.2.6), except to say that the router is
   * going: a Router Lifetime of zero is the final RA of 6.2.5, sent at
   * once as a circuit's is, since the link's delete follows it. A
   * circuit restarts its burst when it has a listener. All gated on the group being active or absent.
   */
  if (ra_may_send (ra))
    {
      if (is_link)
	{
	  ra->initial_left = BNG_SRG_MAX_INITIAL_RTR_ADVERTISEMENTS;
	  if (ra->last_multicast && ra->router_lifetime &&
	      now < ra->last_multicast + BNG_SRG_MIN_DELAY_BETWEEN_RAS)
	    ra->next_unsolicited =
	      ra->last_multicast + BNG_SRG_MIN_DELAY_BETWEEN_RAS;
	  else
	    ra_send_multicast (vm, ra, now);
	  ra_wake ();
	}
      else if (ra->listeners)
	{
	  ra_start (ra, now);
	  ra_wake ();
	}
    }
  return 0;
}

static void
listener_key (bng_srg_ra_listener_key_t *k, u32 sw_if_index,
	      const u8 *client_mac, const ip6_address_t *client_ll)
{
  clib_memset (k, 0, sizeof (*k));
  k->sw_if_index = sw_if_index;
  clib_memcpy (k->client_mac, client_mac, 6);
  k->client_ll = *client_ll;
}

int
bng_srg_ra_listener_add_del (u32 sw_if_index, const u8 *client_mac,
			     const ip6_address_t *client_ll, u16 outer_vlan,
			     u16 inner_vlan, u16 outer_tpid,
			     const u8 *srg_name, u8 is_add)
{
  bng_srg_main_t *sm = &bng_srg_main;
  vlib_main_t *vm = sm->vlib_main;
  bng_srg_ra_t *ra = bng_srg_ra_get (sw_if_index);
  f64 now = vlib_time_now (vm);
  bng_srg_ra_listener_key_t k;
  u32 srg_index = ~0;
  uword *p;

  listener_key (&k, sw_if_index, client_mac, client_ll);
  p = mhash_get (&sm->ra_listener_by_key, &k);

  /* The listeners are a set (osvbng ADR 0047): removing one that is not
   * there, or from a circuit without RA parameters, leaves what was
   * asked; adding one already there changes nothing and sends no
   * second RA. */
  if (!is_add)
    {
      if (!p)
	return 0;
      mhash_unset (&sm->ra_listener_by_key, &k, 0);
      if (ra && ra->listeners && !--ra->listeners)
	ra->next_unsolicited = 0;
      return 0;
    }
  if (!ra)
    return VNET_API_ERROR_NO_SUCH_ENTRY;
  /* The listener's group (osvbng ADR 0065 point 4): the identity its
   * unicast RA and its RS answers come from. */
  {
    int rv = bng_srg_circuit_group_of_name (sw_if_index, srg_name, &srg_index);
    if (rv)
      return rv;
  }
  if (p)
    return 0;
  {
    uword v = srg_index;
    mhash_set (&sm->ra_listener_by_key, &k, v, 0);
  }
  ra->listeners++;
  /* The session's install: one RA unicast to the subscriber at once
   * (ADR 0041 point 2), with its exact tags, from its group when that
   * is active here and from the port on an ungrouped circuit. */
  ra->ra_unicast += ra_send_all (vm, ra, srg_index, client_mac, client_ll,
				 outer_vlan, inner_vlan, outer_tpid, 1,
				 ra->router_lifetime);
  if (ra->listeners == 1 && ra_may_send (ra))
    {
      ra_start (ra, now);
      ra_wake ();
    }
  return 0;
}

/*
 * The multicast answer to a solicitation of a link (rfc4861 6.2.6):
 * due after a random 0 to MAX_RA_DELAY_TIME, relative to the first
 * solicitation it answers (one already pending is kept); inside
 * MIN_DELAY_BETWEEN_RAS of the link's last multicast RA, due at that
 * floor plus the random value, as the section's procedure has it; and
 * sent at the unsolicited timer when that is sooner. Sending it resets
 * that timer (ra_send_multicast). Every time read here is one PPPoE or
 * L2TP session's own.
 */
static void
ra_solicited_multicast (bng_srg_ra_t *ra, f64 now)
{
  bng_srg_main_t *sm = &bng_srg_main;
  bng_srg_ra_answer_t *a;
  f64 delay, due, floor;

  if (ra->mcast_due)
    return;
  delay = ra_random (ra, 0, BNG_SRG_MAX_RA_DELAY_TIME);
  due = now + delay;
  floor = ra->last_multicast + BNG_SRG_MIN_DELAY_BETWEEN_RAS;
  if (ra->last_multicast && now < floor)
    due = floor + delay;
  if (ra->next_unsolicited && ra->next_unsolicited < due)
    due = ra->next_unsolicited;
  ra->mcast_due = due;
  a = ra_ring_add (now, due);
  a->sw_if_index = ~0;
  a->ra_index = ra - sm->ras;
}

/*
 * An RS the ND node validated and its subscriber's intake limit let
 * through (rfc4861 6.2.6, osvbng ADR 0089). A circuit's becomes one
 * pending answer of its own, due after the random delay, whatever else
 * is pending: nothing of the circuit's RA state is written, so a
 * thousand solicitors of one circuit are a thousand entries and no
 * queue of the circuit's. A PPP link's schedules the link's multicast.
 */
void
bng_srg_ra_solicited (u32 sw_if_index, const u8 *src_mac,
		      const ip6_address_t *src, u16 outer_vlan, u16 inner_vlan,
		      u16 outer_tpid, u16 pppoe_session_id)
{
  bng_srg_main_t *sm = &bng_srg_main;
  /* A PPP link's RA is keyed by the session; its one peer is src_mac
   * (ADR 0041 amendment point 1). */
  bng_srg_ra_t *ra = pppoe_session_id ?
		       ra_link_get (sw_if_index, src_mac, pppoe_session_id,
				    inner_vlan) :
		       bng_srg_ra_get (sw_if_index);
  f64 now = vlib_time_now (sm->vlib_main);
  bng_srg_ra_answer_t *a;
  u32 srg_index = ~0;

  if (!ra)
    {
      /* No RA state: nothing advertises it (the same end as the ND
       * node's "rs, no ra"; a circuit's parameters were cleared while
       * the solicitation was in the queue). */
      sm->rs_dropped_no_link_ra++;
      return;
    }
  if (!ra_may_send (ra))
    {
      ra->rs_dropped_backup++;
      return;
    }
  if (pppoe_session_id)
    {
      ra_solicited_multicast (ra, now);
      return;
    }
  /* A solicitor that is an Ethernet link of the circuit is answered
   * with its own RA, the one that carries its prefix, on the link's
   * schedule (rfc8273 section 4: a solicited RA to the all-nodes group
   * at the subscriber's link-layer address). Without a link it is the
   * circuit's solicitor below, as before. */
  {
    bng_srg_ra_t *link = ra_link_get (sw_if_index, src_mac, 0, inner_vlan);
    if (link)
      {
	/* A solicitation is the subscriber speaking: its probe's
	 * interval is answered. */
	link->probe_seen = 1;
	if (!ra_may_send (link))
	  link->rs_dropped_backup++;
	else
	  ra_solicited_multicast (link, now);
	return;
      }
  }
  /* A solicitor whose session is a listener of the circuit is answered
   * by that session's group alone (osvbng ADR 0065 point 4), and not at
   * all while that group is backup here; one unknown (an RS before
   * the session) by every group active here. */
  if (!ip6_address_is_unspecified (src))
    {
      bng_srg_ra_listener_key_t k;
      uword *p;
      listener_key (&k, sw_if_index, src_mac, src);
      p = mhash_get (&sm->ra_listener_by_key, &k);
      if (p)
	{
	  srg_index = p[0];
	  if (srg_index != ~0 &&
	      !pool_elt_at_index (sm->srgs, srg_index)->is_active)
	    {
	      ra->rs_dropped_backup++;
	      return;
	    }
	}
    }
  /* The bound on what solicitations may hold of the main thread (osvbng
   * ADR 0089 point 4). The host's retry is its recovery. */
  if (sm->ra_pending_circuits >= BNG_SRG_RA_MAX_PENDING)
    {
      sm->rs_dropped_pending++;
      return;
    }
  sm->ra_pending_circuits++;
  a = ra_ring_add (now, now + ra_random (ra, 0, BNG_SRG_MAX_RA_DELAY_TIME));
  a->sw_if_index = sw_if_index;
  a->srg_index = srg_index;
  a->outer_vlan = outer_vlan;
  a->inner_vlan = inner_vlan;
  a->outer_tpid = outer_tpid;
  clib_memcpy (a->mac, src_mac, 6);
  /* 6.2.6: a solicitor with no address is answered at all-nodes; here
   * at its own MAC, since the frame names the one receiver (rfc6085). */
  a->addr = ip6_address_is_unspecified (src) ? all_nodes_addr : *src;
}

/*
 * An RS bng-srg-l2tp-rs validated, from inside the session bng_l2tp
 * names (osvbng ADR 0087 point 24). The answer is the multicast one on
 * this session's own state: 6.2.6's "usual case", and on a link with
 * one peer it reaches the host a unicast would, so the solicitation's
 * source is not needed and one from the unspecified address is answered
 * like any other. A Source Link-Layer Address option was not read: a
 * PPP link has no link-layer address (rfc4861 4.1, 4.6.1) and the
 * plugin keeps no neighbour cache for it to update (6.2.6).
 *
 * The index is the solicitation's, not checked against bng_l2tp: one
 * in flight when its session went finds no state here, or the state of
 * the session that took the index, which then advertises once early to
 * its own peer with its own content.
 */
void
bng_srg_ra_l2tp_solicited (u32 session_index, const ip6_address_t *dst)
{
  bng_srg_main_t *sm = &bng_srg_main;
  bng_srg_ra_t *ra = ra_l2tp_get (session_index);

  if (!ra)
    {
      sm->rs_dropped_no_link_ra++;
      return;
    }
  /* rfc4861 6.2.2, TR-459 R-108: a backup member advertises on no link
   * of the group, so it answers no solicitation either. */
  if (!ra_may_send (ra))
    {
      ra->rs_dropped_backup++;
      return;
    }
  /* A unicast solicitation is ours only at the address the link's RA
   * is sent from, the group's link-local (4.2); the worker let any
   * link-local through, since the group is not its to read. */
  if (!ip6_address_is_multicast (dst) &&
      !ip6_address_is_equal (
	dst, &pool_elt_at_index (sm->srgs, ra->srg_index)->ll6))
    {
      sm->rs_dropped_not_ours++;
      return;
    }
  ra_solicited_multicast (ra, vlib_time_now (sm->vlib_main));
}

/*
 * What the router of an L2TP link answers beside its Router
 * Solicitation (osvbng #1044): an Echo Request to the link's
 * link-local and a Neighbor Solicitation for it. A session bng_l2tp
 * terminates has no interface, so that address is no address of this
 * node's and nothing of VPP's answers for it; the link's router is this
 * RA state, and its address the group's link-local its RAs are sent
 * from. The answer is written over the request and goes back into the
 * session it came out of, so it needs no route to the peer and two
 * peers with one link-local never meet.
 *
 * An Echo Reply (rfc4443 4.2): the request's data unchanged, from the
 * address the request was sent to ("The source address of an Echo
 * Reply sent in response to a unicast Echo Request message MUST be the
 * same as the destination address of that Echo Request message"), to
 * the request's source, which may be any address of the peer's.
 *
 * A Neighbor Advertisement (rfc4861 7.2.4): the target the solicited
 * one, R set as a router's, O set, S set and the destination the
 * solicitation's source, or S clear and all-nodes for a solicitation
 * from the unspecified address; hop limit 255; no Target Link-Layer
 * Address option, a PPP link having no link-layer address (4.6.1, as
 * for a PPPoE link, ADR 0041 amendment point 3).
 *
 * A backup member answers neither, as it answers no solicitation
 * (TR-459 R-108). Main thread, at the worker's intake limit.
 */
int
bng_srg_ra_l2tp_answer (vlib_main_t *vm, u32 session_index, u32 bi)
{
  static const ip6_address_t all_nodes = {
    .as_u8 = { 0xff, 0x02, [15] = 0x01 },
  };
  bng_srg_main_t *sm = &bng_srg_main;
  bng_srg_ra_t *ra = ra_l2tp_get (session_index);
  vlib_buffer_t *b = vlib_get_buffer (vm, bi);
  ip6_header_t *ip = vlib_buffer_get_current (b);
  icmp46_header_t *icmp = (icmp46_header_t *) (ip + 1);
  const ip6_address_t *ll;
  vlib_frame_t *f;
  u32 *to_next;
  int bogus = 0;
  u8 *p;

  if (!ra || sm->l2tp_cp_encap_node_idx == ~0)
    {
      sm->rs_dropped_no_link_ra++;
      return 0;
    }
  if (!ra_may_send (ra))
    {
      ra->rs_dropped_backup++;
      return 0;
    }
  ll = &pool_elt_at_index (sm->srgs, ra->srg_index)->ll6;
  if (icmp->type == ICMP6_echo_request)
    {
      if (!ip6_address_is_equal (&ip->dst_address, ll))
	{
	  sm->rs_dropped_not_ours++;
	  return 0;
	}
      ip->dst_address = ip->src_address;
      ip->src_address = *ll;
      ip->hop_limit = ra->hop_limit ? ra->hop_limit : 64;
      icmp->type = ICMP6_echo_reply;
      b->current_length =
	sizeof (*ip) + clib_net_to_host_u16 (ip->payload_length);
    }
  else
    {
      icmp6_neighbor_solicitation_or_advertisement_header_t *na =
	(void *) icmp;
      u32 flags = ICMP6_NEIGHBOR_ADVERTISEMENT_FLAG_ROUTER |
		  ICMP6_NEIGHBOR_ADVERTISEMENT_FLAG_OVERRIDE;
      if (!ip6_address_is_equal (&na->target_address, ll))
	{
	  sm->rs_dropped_not_ours++;
	  return 0;
	}
      if (ip6_address_is_unspecified (&ip->src_address))
	ip->dst_address = all_nodes;
      else
	{
	  flags |= ICMP6_NEIGHBOR_ADVERTISEMENT_FLAG_SOLICITED;
	  ip->dst_address = ip->src_address;
	}
      ip->src_address = *ll;
      ip->hop_limit = 255;
      ip->payload_length = clib_host_to_net_u16 (sizeof (*na));
      na->icmp.type = ICMP6_neighbor_advertisement;
      na->icmp.code = 0;
      na->advertisement_flags = clib_host_to_net_u32 (flags);
      b->current_length = sizeof (*ip) + sizeof (*na);
    }
  icmp->checksum = 0;
  icmp->checksum = ip6_tcp_udp_icmp_compute_checksum (vm, b, ip, &bogus);

  /* The frame bng-l2tp-cp-encap takes, as an RA's (ra_send_l2tp): the
   * PPP protocol before the packet, the session in the punt slots,
   * where the decap put it. RX is local0, never the port the request's
   * tunnel arrived on: the answer is this node's own. */
  vlib_buffer_advance (b, -2);
  p = vlib_buffer_get_current (b);
  p[0] = BNG_PPP_PROTO_IP6 >> 8;
  p[1] = BNG_PPP_PROTO_IP6 & 0xff;
  b->flags &=
    ~(VNET_BUFFER_F_L4_CHECKSUM_COMPUTED | VNET_BUFFER_F_L4_CHECKSUM_CORRECT);
  vnet_buffer (b)->sw_if_index[VLIB_RX] = 0;
  vnet_buffer (b)->sw_if_index[VLIB_TX] = ~0;
  vnet_buffer_punt_kind (b) = BNG_PUNT_KIND_L2TP_SESSION;
  vnet_buffer_punt_handle (b) = session_index;

  f = vlib_get_frame_to_node (vm, sm->l2tp_cp_encap_node_idx);
  to_next = vlib_frame_vector_args (f);
  to_next[0] = bi;
  f->n_vectors = 1;
  vlib_put_frame_to_node (vm, sm->l2tp_cp_encap_node_idx, f);
  return 1;
}

/* The RA states a group's change touches: the links of the group and
 * the circuit RAs of its circuits (ADR 0041 amendment point 1: both
 * live in one pool). */
static int
ra_in_group (const bng_srg_ra_t *ra, u32 srg_index)
{
  if (ra_is_link (ra))
    return ra->srg_index == srg_index;
  return bng_srg_circuit_in_group (ra->sw_if_index, srg_index);
}

/*
 * A group's state changed. Active: its links and its circuits start
 * advertising where they were not. Backup: a state stops only when
 * nothing of it may send any more (a circuit in another group that is
 * active here keeps its timer, and the identities it sends from are
 * read at each send); a solicitor of the backup group still queued is
 * dropped and counted at its turn (ra_answer).
 */
void
bng_srg_ra_group_state (bng_srg_t *srg, u8 is_active)
{
  bng_srg_main_t *sm = &bng_srg_main;
  f64 now = vlib_time_now (sm->vlib_main);
  u32 srg_index = srg - sm->srgs;
  bng_srg_ra_t *ra;
  int any = 0;
  pool_foreach (ra, sm->ras)
    {
      if (!ra_in_group (ra, srg_index))
	continue;
      if (is_active)
	{
	  if (ra_advertises (ra) && !ra->next_unsolicited)
	    {
	      ra_start (ra, now);
	      any = 1;
	    }
	}
      else if (!ra_may_send (ra))
	ra_stop (ra, 1);
    }
  if (any)
    ra_wake ();
}

/*
 * A circuit joined or left a group in place (a group add over an
 * existing group, osvbng ADR 0047): its RAs, the circuit's and its PPP
 * links', follow the state they now answer to. Joining a backup group
 * stops them (rfc4861 6.2.4, TR-459 R-108); leaving one, or joining an
 * active group from none, starts a stopped one that advertises. One
 * already sending under its new gate keeps its timer. A link that
 * named no group takes the circuit's one group, as it did when the
 * link's group was the circuit's.
 */
void
bng_srg_ra_circuit_regrouped (u32 sw_if_index)
{
  bng_srg_main_t *sm = &bng_srg_main;
  f64 now = vlib_time_now (sm->vlib_main);
  bng_srg_ra_t *ra;
  int any = 0;
  pool_foreach (ra, sm->ras)
    {
      if (ra->sw_if_index != sw_if_index)
	continue;
      if (ra_is_link (ra) && ra->srg_index == ~0)
	bng_srg_circuit_group_of_name (sw_if_index, 0, &ra->srg_index);
      if (!ra_may_send (ra))
	ra_stop (ra, 1);
      else if (ra_advertises (ra) && !ra->next_unsolicited)
	{
	  ra_start (ra, now);
	  any = 1;
	}
    }
  if (any)
    ra_wake ();
}

/*
 * An active group is deleted: its circuits that were advertising send
 * the final RA from its identity (6.2.5), and so do its Ethernet links,
 * each to its one subscriber; a PPP link sends none (the router ends
 * with the link, ADR 0041 amendment point 1). A link forgets the group,
 * so it names none until re-added. What stops is the
 * following set_state's, since the group is backup first.
 */
void
bng_srg_ra_group_deleted (bng_srg_t *srg)
{
  bng_srg_main_t *sm = &bng_srg_main;
  vlib_main_t *vm = sm->vlib_main;
  u32 srg_index = srg - sm->srgs;
  bng_srg_ra_t *ra;
  pool_foreach (ra, sm->ras)
    {
      if (!ra_in_group (ra, srg_index))
	continue;
      if (ra_is_link (ra))
	{
	  if (ra->is_ether && ra->next_unsolicited)
	    ra->finals += ra_send_all (vm, ra, srg_index, all_nodes_mac,
				       &all_nodes_addr, 0, 0, 0, 0, 0);
	  ra->srg_index = ~0;
	  continue;
	}
      if (ra->next_unsolicited)
	ra->finals += ra_send_all (vm, ra, srg_index, all_nodes_mac,
				   &all_nodes_addr, 0, 0, 0, 0, 0);
    }
}

/* One RA state's unsolicited RA when it is due; returns whether one
 * was sent. */
static u32
ra_service (vlib_main_t *vm, bng_srg_ra_t *ra, f64 now)
{
  u32 probes = ra->probe_interval ? ra_probe_service (vm, ra, now) : 0;
  /* The one field a state that is not due costs the pass. */
  if (!ra->next_unsolicited || ra->next_unsolicited > now)
    return probes;
  if (!ra_may_send (ra))
    {
      ra_stop (ra, 1);
      return 0;
    }
  ra_send_multicast (vm, ra, now);
  return 1;
}

/* One pending answer at its turn. */
static void
ra_answer (vlib_main_t *vm, const bng_srg_ra_answer_t *a, f64 now)
{
  bng_srg_main_t *sm = &bng_srg_main;
  bng_srg_ra_t *ra;
  u32 n;

  if (a->sw_if_index == ~0)
    {
      /* A link's multicast. The link may have gone and its pool entry
       * been given to another state since: only a state that still owes
       * an answer now sends one, and a link owes at most one, so an
       * entry left behind by a link that went answers nothing. */
      if (pool_is_free_index (sm->ras, a->ra_index))
	return;
      ra = pool_elt_at_index (sm->ras, a->ra_index);
      if (!ra->mcast_due)
	return;
      if (ra->mcast_due > now)
	{
	  /* Not yet owed: the entry of a link that went, come up on the
	   * state that took its index, or one the ring's end put in an
	   * early slot. The answer keeps an entry at its own time, so
	   * mcast_due never outlives every entry and blocks the link's
	   * next solicitation. Another slot than the one being served,
	   * since the time is ahead of now. */
	  u32 ra_index = a->ra_index;
	  bng_srg_ra_answer_t *again = ra_ring_add (now, ra->mcast_due);
	  again->sw_if_index = ~0;
	  again->ra_index = ra_index;
	  return;
	}
      if (!ra_may_send (ra))
	ra_stop (ra, 1);
      else
	ra_send_multicast (vm, ra, now);
      return;
    }
  sm->ra_pending_circuits--;
  /* The state is the one the circuit has now: an interface index given
   * to another circuit, with RA parameters, inside the delay would be
   * answered from that one, with the solicitor's own tags and MAC. */
  ra = bng_srg_ra_get (a->sw_if_index);
  if (!ra)
    {
      sm->rs_dropped_no_link_ra++;
      return;
    }
  /* rfc4861 6.2.4, TR-459 R-108: nothing of the circuit is active here
   * since the solicitor asked, or its own group is not: backup, taken
   * from the circuit, or deleted, in which case its pool index may be
   * another group's by now and is only trusted while the circuit still
   * lists it. The solicitor's retry reaches the member that is active. */
  if (!ra_may_send (ra) ||
      (a->srg_index != ~0 &&
       (!bng_srg_circuit_in_group (a->sw_if_index, a->srg_index) ||
	!pool_elt_at_index (sm->srgs, a->srg_index)->is_active)))
    {
      ra->rs_dropped_backup++;
      return;
    }
  n = ra_send_all (vm, ra, a->srg_index, a->mac, &a->addr, a->outer_vlan,
		   a->inner_vlan, a->outer_tpid, 1, ra->router_lifetime);
  if (n)
    {
      ra->ra_unicast += n;
      ra->rs_unicast_answered++;
    }
  else
    /* No buffer, or no identity to speak from. */
    sm->rs_answers_unsent++;
}

/*
 * The pending answers that are due, oldest tick first, at most budget
 * of them; returns how many were taken. A slot the budget cut short is
 * gone on from at the next wake (ra_ring_cursor), so answers leave in
 * the order they came due and none is lost to a busy tick.
 */
static u32
ra_ring_service (vlib_main_t *vm, f64 now, u32 budget)
{
  bng_srg_main_t *sm = &bng_srg_main;
  u64 now_tick = (u64) (now / BNG_SRG_RA_TICK);
  u32 taken = 0;

  while (sm->ra_pending && sm->ra_ring_tick <= now_tick)
    {
      bng_srg_ra_answer_t **slot =
	&sm->ra_ring[sm->ra_ring_tick & (BNG_SRG_RA_RING_SLOTS - 1)];
      while (sm->ra_ring_cursor < vec_len (*slot) && taken < budget)
	{
	  ra_answer (vm, &(*slot)[sm->ra_ring_cursor++], now);
	  sm->ra_pending--;
	  taken++;
	}
      if (sm->ra_ring_cursor < vec_len (*slot))
	break;
      /* A slot keeps its memory for the next lap unless a storm made
       * it large: the ring's memory at rest stays small. */
      if (vec_len (*slot) > VLIB_FRAME_SIZE)
	vec_free (*slot);
      else
	vec_reset_length (*slot);
      sm->ra_ring_cursor = 0;
      sm->ra_ring_tick++;
    }
  return taken;
}

static uword
bng_srg_ra_process (vlib_main_t *vm, vlib_node_runtime_t *rt, vlib_frame_t *f)
{
  bng_srg_main_t *sm = &bng_srg_main;
  /* The pass over the RA states: when the next starts, whether one is
   * under way and the pool index it goes on from. */
  f64 next_pass = 0;
  u32 pass_at = 0;
  int in_pass = 0;

  while (1)
    {
      uword *event_data = 0;
      f64 now = vlib_time_now (vm);
      u32 budget = BNG_SRG_ANNOUNCE_FLOOR, visits = BNG_SRG_RA_VISITS_PER_WAKE;

      /* ra_wait is read by ra_wake_within until this process next runs:
       * nothing between its store and the wait yields. */
      if (sm->ra_pending || in_pass)
	{
	  sm->ra_wait = BNG_SRG_RA_WAIT_TICK;
	  vlib_process_wait_for_event_or_clock (vm, BNG_SRG_RA_TICK);
	}
      else if (pool_elts (sm->ras))
	{
	  sm->ra_wait = BNG_SRG_RA_WAIT_PASS;
	  vlib_process_wait_for_event_or_clock (
	    vm, clib_max (next_pass - now, BNG_SRG_RA_TICK));
	}
      else
	{
	  sm->ra_wait = BNG_SRG_RA_WAIT_EVENT;
	  vlib_process_wait_for_event (vm);
	}
      (void) vlib_process_get_events (vm, &event_data);
      vec_free (event_data);

      now = vlib_time_now (vm);
      /* The answers first: they are owed within MAX_RA_DELAY_TIME, an
       * unsolicited RA within its interval. A quarter of the frame is
       * kept for the pass, so a storm of solicitations that fills every
       * wake slows the unsolicited RAs and never stops them. */
      budget -= ra_ring_service (vm, now, budget - budget / 4);

      if (!in_pass && now >= next_pass)
	{
	  in_pass = 1;
	  pass_at = 0;
	  next_pass = now + 1.0;
	}
      if (!in_pass)
	continue;
      /* pool_len, not pool_elts: the pass walks indices, free ones
       * included, and each costs a visit, so a wake's walk is bounded
       * whatever the pool holds. */
      while (pass_at < pool_len (sm->ras) && visits && budget)
	{
	  if (!pool_is_free_index (sm->ras, pass_at))
	    budget -=
	      ra_service (vm, pool_elt_at_index (sm->ras, pass_at), now);
	  pass_at++;
	  visits--;
	}
      if (pass_at >= pool_len (sm->ras))
	in_pass = 0;
    }
  return 0;
}

VLIB_REGISTER_NODE (bng_srg_ra_process_node) = {
  .function = bng_srg_ra_process,
  .type = VLIB_NODE_TYPE_PROCESS,
  .name = "bng-srg-ra-process",
};
