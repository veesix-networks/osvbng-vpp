/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Group lifecycle, state, the virtual MAC on hardware ports, the
 * gateway lists and the group's link-local on its circuits. All of
 * this is Context A (main thread); the few fields workers read change
 * under the barrier because each call is one-shot configuration, never
 * per packet.
 */

#include <vnet/vnet.h>
#include <vnet/plugin/plugin.h>
#include <vpp/app/version.h>
#include <vnet/interface_funcs.h>
#include <vnet/feature/feature.h>
#include <vnet/ip/ip6_link.h>
#include <vnet/ip/ip6_ll_table.h>
#include <vlib/threads.h>
#include <bng_srg/bng_srg.h>

bng_srg_main_t bng_srg_main;

static inline void
if_to_srgs_validate (u32 sw_if_index)
{
  vec_validate_init_empty (bng_srg_main.if_to_srgs, sw_if_index, 0);
}

/* The circuit's group list changes under the barrier: workers walk it
 * per gateway ARP or NS. */
static void
circuit_group_add_del (u32 sw_if_index, u32 srg_index, int is_add)
{
  bng_srg_main_t *sm = &bng_srg_main;
  if_to_srgs_validate (sw_if_index);
  u32 **groups = &sm->if_to_srgs[sw_if_index];
  if (is_add)
    {
      if (!bng_srg_circuit_in_group (sw_if_index, srg_index))
	vec_add1 (*groups, srg_index);
      return;
    }
  for (u32 i = 0; i < vec_len (*groups); i++)
    if ((*groups)[i] == srg_index)
      {
	vec_del1 (*groups, i);
	break;
      }
}

int
bng_srg_lookup (u8 *name, u32 *srg_index)
{
  uword *p = hash_get_mem (bng_srg_main.srg_by_name, name);
  if (!p)
    return VNET_API_ERROR_NO_SUCH_ENTRY;
  *srg_index = p[0];
  return 0;
}

/* Per-thread counter vectors must cover the new group index. */
static void
per_thread_validate (u32 srg_index)
{
  bng_srg_main_t *sm = &bng_srg_main;
  bng_srg_per_thread_t *pt;
  vec_foreach (pt, sm->per_thread)
    {
      vec_validate_init_empty (pt->arp_replied, srg_index, 0);
      vec_validate_init_empty (pt->arp_dropped_backup, srg_index, 0);
      vec_validate_init_empty (pt->na_replied, srg_index, 0);
      vec_validate_init_empty (pt->na_dropped_backup, srg_index, 0);
    }
}

static void
responder_enable_disable (u32 sw_if_index, u8 enable)
{
  vnet_feature_enable_disable ("arp", "bng-srg-arp", sw_if_index, enable, 0,
			       0);
}

/*
 * The gateway link-local on a member circuit (ADR 0041 point 4): the
 * virtual MAC's EUI-64, identical on every member by construction. It
 * is a receive entry in the circuit's link-local table beside the
 * circuit's own address (VPP's, from the port MAC), one per group of
 * the circuit, so a circuit in several groups holds every group's and
 * a unicast NS or echo to any of them is delivered to ip6-local, where
 * the ND node answers. Two groups of a circuit never share a link-local
 * (their virtual MACs differ, group_collision), so a group's entry is
 * its own to add and remove. A circuit whose ip6 link is not enabled
 * has no table yet and is skipped: the ND enable owns the link and adds
 * the entries when it comes (bng_srg_nd_enable_disable).
 */
static void
ll_entry_add_del (bng_srg_main_t *sm, const bng_srg_t *srg, u32 sw_if_index,
		  int is_add)
{
  ip6_ll_prefix_t ilp = { .ilp_sw_if_index = sw_if_index, .ilp_addr = srg->ll6 };
  if (!ip6_link_is_enabled (sw_if_index))
    return;
  if (is_add)
    ip6_ll_table_entry_update (&ilp, FIB_ROUTE_PATH_LOCAL);
  else
    ip6_ll_table_entry_delete (&ilp);
}

void
bng_srg_ll_entries (u32 sw_if_index, u8 is_add)
{
  bng_srg_main_t *sm = &bng_srg_main;
  u32 *groups = bng_srg_circuit_groups (sw_if_index);
  for (u32 i = 0; i < vec_len (groups); i++)
    ll_entry_add_del (sm, pool_elt_at_index (sm->srgs, groups[i]),
		      sw_if_index, is_add);
}

static int vmac_ref (bng_srg_main_t *sm, u32 srg_index,
		     const mac_address_t *mac, u32 sw_if_index, u8 is_add);
static int vmac_ref_all (bng_srg_main_t *sm, u32 srg_index,
			 const mac_address_t *mac, const u32 *v, u32 n);

static int
in_list (const u32 *v, u32 n, u32 x)
{
  for (u32 i = 0; i < n; i++)
    if (v[i] == x)
      return 1;
  return 0;
}

static int
gateways_overlap (const bng_srg_t *a, const bng_srg_t *b)
{
  for (u32 i = 0; i < vec_len (a->gateways4); i++)
    if (bng_srg_is_gateway4 (b, a->gateways4[i].as_u32))
      return 1;
  for (u32 i = 0; i < vec_len (a->gateways6); i++)
    if (bng_srg_is_gateway6 (b, &a->gateways6[i]))
      return 1;
  return 0;
}

/*
 * What makes several groups on one circuit resolvable (bng_srg.h, the
 * resolution by target): the groups of a circuit differ in virtual MAC
 * and share no gateway address. A group joining a circuit, taking a new
 * MAC, or gaining a gateway that another group of one of its circuits
 * already answers for is refused with VNET_API_ERROR_VALUE_EXIST before
 * anything changes; the control plane allocates one virtual MAC and one
 * gateway set per group (osvbng ADR 0065 point 5), so this is its error
 * made visible, never a tie broken here.
 */
static int
group_collision (bng_srg_main_t *sm, u32 srg_index, const mac_address_t *mac,
		 u32 sw_if_index)
{
  const bng_srg_t *srg = pool_elt_at_index (sm->srgs, srg_index);
  u32 *groups = bng_srg_circuit_groups (sw_if_index);
  for (u32 i = 0; i < vec_len (groups); i++)
    {
      const bng_srg_t *other;
      if (groups[i] == srg_index)
	continue;
      other = pool_elt_at_index (sm->srgs, groups[i]);
      if (mac_address_equal (mac, &other->virtual_mac) ||
	  gateways_overlap (srg, other))
	{
	  vlib_log_err (sm->log_class,
			"group %s cannot share %U with group %s: same virtual "
			"MAC or a common gateway",
			srg->name, format_vnet_sw_if_index_name, sm->vnet_main,
			sw_if_index, other->name);
	  return VNET_API_ERROR_VALUE_EXIST;
	}
    }
  return 0;
}

/*
 * An add naming an existing group is the group's new shape (osvbng ADR
 * 0047, plugins/CLAUDE.md "Binapi is idempotent"): identical, nothing
 * changes; otherwise the circuits that leave and join, and a new
 * virtual MAC, are applied here in the one call. A circuit that stays
 * keeps the virtual MAC on its port, its responder and its link-local
 * throughout, so an active group loses nothing where it stays, and
 * what it still has pending to announce stays queued, less the entries
 * of a circuit that left. The control plane that recreated the group
 * to change its circuits dropped the MAC from every port of an active
 * group for a round trip and cancelled its announce.
 */
static int
group_update (bng_srg_main_t *sm, u32 srg_index, mac_address_t *mac,
	      u32 *sw_if_indices, u32 count)
{
  vnet_main_t *vnm = sm->vnet_main;
  vlib_main_t *vm = sm->vlib_main;
  bng_srg_t *srg = pool_elt_at_index (sm->srgs, srg_index);
  int mac_changed = !mac_address_equal (mac, &srg->virtual_mac);
  u32 *old = vec_dup (srg->sw_if_indices), n_old = vec_len (old);
  u32 *leaving = 0, *joining = 0;

  for (u32 i = 0; i < count; i++)
    {
      int rv = 0;
      if (!vnet_sw_interface_is_valid (vnm, sw_if_indices[i]))
	rv = VNET_API_ERROR_INVALID_SW_IF_INDEX;
      /* A joining circuit, or every circuit under a new MAC, must not
       * collide with the circuit's other groups. */
      else if (mac_changed || !in_list (old, n_old, sw_if_indices[i]))
	rv = group_collision (sm, srg_index, mac, sw_if_indices[i]);
      if (rv)
	{
	  vec_free (old);
	  vec_free (joining);
	  return rv;
	}
      if (!in_list (old, n_old, sw_if_indices[i]))
	vec_add1 (joining, sw_if_indices[i]);
    }
  for (u32 i = 0; i < n_old; i++)
    if (!in_list (sw_if_indices, count, old[i]))
      vec_add1 (leaving, old[i]);
  if (!mac_changed && !vec_len (leaving) && !vec_len (joining))
    {
      vec_free (old);
      return 0;
    }

  /* On an active group the MAC reaches the ports that gain it before
   * anything changes, so a port that refuses it refuses the update
   * with the group as it was (vmac_ref). A new MAC is added before the
   * old one leaves; a port with one filter left refuses the change it
   * could have taken as a swap, which is the cost of never dropping
   * frames for the circuits that stay. */
  if (srg->is_active)
    {
      int rv = mac_changed ?
		 vmac_ref_all (sm, srg_index, mac, sw_if_indices, count) :
		 vmac_ref_all (sm, srg_index, mac, joining, vec_len (joining));
      if (rv)
	{
	  vec_free (old);
	  vec_free (leaving);
	  vec_free (joining);
	  return rv;
	}
    }

  /* The MAC leaves the ports that lose it while srg still names it
   * (the refcount key is the port and the MAC). */
  if (srg->is_active)
    {
      u32 *v = mac_changed ? old : leaving;
      for (u32 i = 0; i < vec_len (v); i++)
	if (vnet_sw_interface_is_valid (vnm, v[i]))
	  vmac_ref (sm, srg_index, &srg->virtual_mac, v[i], 0);
    }
  /* The old link-local leaves every member under a new MAC, else the
   * leaving circuits alone; the responder leaves a circuit only when
   * no group of it remains (the feature is the circuit's, not a
   * group's). */
  {
    u32 *v = mac_changed ? old : leaving;
    for (u32 i = 0; i < vec_len (v); i++)
      if (vnet_sw_interface_is_valid (vnm, v[i]))
	ll_entry_add_del (sm, srg, v[i], 0);
  }
  for (u32 i = 0; i < vec_len (leaving); i++)
    {
      if (vnet_sw_interface_is_valid (vnm, leaving[i]) &&
	  vec_len (bng_srg_circuit_groups (leaving[i])) == 1)
	responder_enable_disable (leaving[i], 0);
      bng_srg_announce_forget (srg_index, leaving[i]);
    }
  for (u32 i = 0; i < vec_len (joining); i++)
    if (!vec_len (bng_srg_circuit_groups (joining[i])))
      responder_enable_disable (joining[i], 1);

  /* Workers read the circuits' group lists, the member list and the
   * MAC per packet. */
  vlib_worker_thread_barrier_sync (vm);
  for (u32 i = 0; i < vec_len (leaving); i++)
    circuit_group_add_del (leaving[i], srg_index, 0);
  for (u32 i = 0; i < vec_len (joining); i++)
    circuit_group_add_del (joining[i], srg_index, 1);
  vec_reset_length (srg->sw_if_indices);
  vec_add (srg->sw_if_indices, sw_if_indices, count);
  if (mac_changed)
    {
      srg->virtual_mac = *mac;
      bng_srg_link_local_of (&srg->ll6, mac->bytes);
    }
  vlib_worker_thread_barrier_release (vm);

  /* A new MAC is a new gateway link-local on every member; otherwise
   * only the joining circuits take the group's. */
  {
    u32 *v = mac_changed ? srg->sw_if_indices : joining;
    for (u32 i = 0; i < vec_len (v); i++)
      ll_entry_add_del (sm, srg, v[i], 1);
  }
  for (u32 i = 0; i < vec_len (leaving); i++)
    if (vnet_sw_interface_is_valid (vnm, leaving[i]))
      bng_srg_ra_circuit_regrouped (leaving[i]);
  for (u32 i = 0; i < vec_len (joining); i++)
    bng_srg_ra_circuit_regrouped (joining[i]);
  /* The gate of every port the group was on and is on now; a circuit
   * that left is ungated unless another group of it is backup. */
  bng_srg_gate_sync (old, n_old);
  bng_srg_gate_sync (srg->sw_if_indices, vec_len (srg->sw_if_indices));

  vlib_log_notice (sm->log_class,
		   "group %s changed in place, %u circuits (%u joined, %u "
		   "left), vmac %U",
		   srg->name, count, vec_len (joining), vec_len (leaving),
		   format_mac_address_t, &srg->virtual_mac);
  vec_free (old);
  vec_free (leaving);
  vec_free (joining);
  return 0;
}

/*
 * A member circuit deleted from VPP leaves every group of its first,
 * while the interface is still valid: its port's virtual MAC
 * references are released, its responder and link-locals undone and
 * its pending announce entries dropped, as a group add without it
 * would. A control plane that deletes the sub-interface before it
 * changes the group otherwise left the MAC referenced on the port
 * after the group went backup (the backup then accepted frames for
 * it), and left the index grouped for whatever interface VPP gives it
 * next.
 */
static clib_error_t *
bng_srg_sw_interface_add_del (vnet_main_t *vnm, u32 sw_if_index, u32 is_add)
{
  bng_srg_main_t *sm = &bng_srg_main;
  u32 *groups;

  if (is_add)
    return 0;
  /* group_update edits the circuit's list; walk a copy. */
  groups = vec_dup (bng_srg_circuit_groups (sw_if_index));
  for (u32 g = 0; g < vec_len (groups); g++)
    {
      bng_srg_t *srg = pool_elt_at_index (sm->srgs, groups[g]);
      u32 *members = 0;
      for (u32 i = 0; i < vec_len (srg->sw_if_indices); i++)
	if (srg->sw_if_indices[i] != sw_if_index)
	  vec_add1 (members, srg->sw_if_indices[i]);
      group_update (sm, groups[g], &srg->virtual_mac, members,
		    vec_len (members));
      vec_free (members);
    }
  vec_free (groups);
  return 0;
}

VNET_SW_INTERFACE_ADD_DEL_FUNCTION (bng_srg_sw_interface_add_del);

int
bng_srg_add_del (u8 *name, mac_address_t *mac, u32 *sw_if_indices,
		 u32 count, u8 is_add)
{
  bng_srg_main_t *sm = &bng_srg_main;
  vnet_main_t *vnm = sm->vnet_main;
  vlib_main_t *vm = sm->vlib_main;
  uword *p = hash_get_mem (sm->srg_by_name, name);

  if (is_add)
    {
      if (p)
	return group_update (sm, p[0], mac, sw_if_indices, count);
      for (u32 i = 0; i < count; i++)
	{
	  if (!vnet_sw_interface_is_valid (vnm, sw_if_indices[i]))
	    return VNET_API_ERROR_INVALID_SW_IF_INDEX;
	  /* A new group has no gateways yet: the collision a circuit's
	   * other groups can have with it is the virtual MAC. */
	  u32 *groups = bng_srg_circuit_groups (sw_if_indices[i]);
	  for (u32 g = 0; g < vec_len (groups); g++)
	    if (mac_address_equal (
		  mac, &pool_elt_at_index (sm->srgs, groups[g])->virtual_mac))
	      return VNET_API_ERROR_VALUE_EXIST;
	}

      bng_srg_t *srg;
      u32 srg_index;
      /*
       * Workers read the circuits' group lists, the pool and the
       * per-thread vectors; growing any of them can realloc, so the
       * whole insert happens under the barrier.
       */
      vlib_worker_thread_barrier_sync (vm);
      pool_get_zero (sm->srgs, srg);
      srg_index = srg - sm->srgs;
      bng_srg_name_terminate (srg->name, name, sizeof (srg->name));
      srg->virtual_mac = *mac;
      srg->is_active = 0;
      bng_srg_link_local_of (&srg->ll6, mac->bytes);
      for (u32 i = 0; i < count; i++)
	{
	  vec_add1 (srg->sw_if_indices, sw_if_indices[i]);
	  /* The responder is the circuit's: enabled on its first group. */
	  if (!vec_len (bng_srg_circuit_groups (sw_if_indices[i])))
	    responder_enable_disable (sw_if_indices[i], 1);
	  circuit_group_add_del (sw_if_indices[i], srg_index, 1);
	}
      per_thread_validate (srg_index);
      vlib_worker_thread_barrier_release (vm);

      /* The key is its own allocation, freed at the delete: the name in
       * the pool element moves when the pool grows, and a key pointing
       * there left every earlier group unfindable once a later one was
       * added (a re-add of the first group then took this path and was
       * refused for its own virtual MAC). */
      hash_set_mem (sm->srg_by_name, format (0, "%s%c", srg->name, 0),
		    srg_index);
      vec_validate_init_empty (sm->garp_sent, srg_index, 0);
      vec_validate_init_empty (sm->na_sent, srg_index, 0);
      vec_validate_init_empty (sm->mac_adds, srg_index, 0);
      vec_validate_init_empty (sm->mac_removes, srg_index, 0);
      vec_validate_init_empty (sm->announce_skipped, srg_index, 0);
      vec_validate_init_empty (sm->announce_dropped, srg_index, 0);
      sm->garp_sent[srg_index] = sm->na_sent[srg_index] = 0;
      sm->mac_adds[srg_index] = sm->mac_removes[srg_index] = 0;
      sm->announce_skipped[srg_index] = sm->announce_dropped[srg_index] = 0;

      for (u32 i = 0; i < count; i++)
	ll_entry_add_del (sm, srg, sw_if_indices[i], 1);
      /* A group is backup until it is set active. */
      bng_srg_gate_sync (sw_if_indices, count);

      vlib_log_notice (sm->log_class,
		       "group %s added, %u circuits, vmac %U, link-local %U",
		       srg->name, count, format_mac_address_t,
		       &srg->virtual_mac, format_ip6_address, &srg->ll6);
      return 0;
    }

  /* Idempotent like the add: deleting what is not there leaves what
   * the caller asked for. */
  if (!p)
    return 0;
  u32 srg_index = p[0];
  bng_srg_t *srg = pool_elt_at_index (sm->srgs, srg_index);
  if (srg->is_active)
    {
      /* The final RAs (rfc4861 6.2.5) leave while the group still
       * sources from the virtual MAC, then the state flips. */
      bng_srg_ra_group_deleted (srg);
      bng_srg_set_state (name, 0);
    }
  else
    bng_srg_announce_cancel (srg_index);
  for (u32 i = 0; i < vec_len (srg->sw_if_indices); i++)
    {
      u32 sw = srg->sw_if_indices[i];
      if (!vnet_sw_interface_is_valid (vnm, sw))
	continue;
      /* The responder stays while another group of the circuit needs
       * it; the link-local is this group's alone. */
      if (vec_len (bng_srg_circuit_groups (sw)) == 1)
	responder_enable_disable (sw, 0);
      ll_entry_add_del (sm, srg, sw, 0);
    }
  /* The group's addresses leave the FIB with it; the FIB takes its
   * own care of the workers. */
  bng_srg_local_addresses_free (srg);

  vlib_worker_thread_barrier_sync (vm);
  for (u32 i = 0; i < vec_len (srg->sw_if_indices); i++)
    circuit_group_add_del (srg->sw_if_indices[i], srg_index, 0);
  hash_pair_t *named = hash_get_pair_mem (sm->srg_by_name, srg->name);
  u8 *key = named ? uword_to_pointer (named->key, u8 *) : 0;
  hash_unset_mem (sm->srg_by_name, srg->name);
  vec_free (key);
  u32 *were = srg->sw_if_indices;
  vec_free (srg->gateways4);
  vec_free (srg->gateways6);
  pool_put (sm->srgs, srg);
  vlib_worker_thread_barrier_release (vm);
  /* The group's MAC is gated nowhere once the group is gone. */
  bng_srg_gate_sync (were, vec_len (were));
  vec_free (were);

  /* A circuit that stays in another group keeps its RAs under that
   * group's gate; one left ungrouped speaks from the port again. */
  vlib_log_notice (sm->log_class, "group %s deleted", name);
  return 0;
}

int
bng_srg_circuit_group_of_name (u32 sw_if_index, const u8 *name,
			       u32 *srg_index)
{
  u32 *groups = bng_srg_circuit_groups (sw_if_index);
  if (!name || !name[0])
    {
      if (vec_len (groups) > 1)
	return VNET_API_ERROR_INVALID_VALUE;
      *srg_index = vec_len (groups) ? groups[0] : ~0;
      return 0;
    }
  int rv = bng_srg_lookup ((u8 *) name, srg_index);
  if (rv)
    return rv;
  return bng_srg_circuit_in_group (sw_if_index, *srg_index) ?
	   0 :
	   VNET_API_ERROR_NO_SUCH_ENTRY;
}

/*
 * The virtual MAC is a secondary hardware address on each circuit's
 * port while the group is active: that is what makes frames addressed
 * to it accepted on an L3 interface (ethernet-input checks the
 * secondary list). Refcounted per (port, MAC) because circuits of one
 * group, and groups with one MAC, share ports.
 *
 * A device can refuse the add: a DPDK port takes the MAC as a hardware
 * filter entry (rte_eth_dev_mac_addr_add) and skips the software DMAC
 * check, and an Intel VF with its 16 filters used, or a PMD with no
 * filter operation (net_af_packet, some virtio hosts), has none to
 * give. The card's filter is always tried first, since it costs the
 * workers nothing. Where the device has none, the port is made
 * promiscuous and ethernet-input checks the destination against the
 * interface's addresses in software (vmac_soft_add): every circuit is
 * in a group (osvbng ADR 0149), so a port must be able to hold one.
 * Where the device will not go promiscuous either, the add fails with
 * VNET_API_ERROR_UNSUPPORTED and the caller undoes what it added, so a
 * refused MAC is a refused activation, never an active group whose
 * frames the NIC drops (osvbng ADR 0052 point 10 as amended by ADR
 * 0150, DPP-20).
 */

/*
 * The virtual MAC accepted in software on a port whose device refused
 * it as a filter entry. ACCEPT_ALL has the device deliver every frame
 * and clears the interface's L3 status, which is what makes
 * ethernet-input check each unicast destination against the primary
 * and the secondary addresses (ethernet/node.c), so the port still
 * takes only its own. It costs that port the card's filtering and one
 * compare a frame, and it is said: a notice the first time, counted
 * per port, shown by `show bng srg ports`. err is why the device
 * refused, for the log.
 */
static int
vmac_soft_add (bng_srg_main_t *sm, vnet_hw_interface_t *hw,
	       const bng_srg_hw_mac_key_t *key, const mac_address_t *mac,
	       clib_error_t *err)
{
  vnet_main_t *vnm = sm->vnet_main;

  vec_validate_init_empty (sm->hw_soft_macs, hw->hw_if_index, 0);
  if (sm->hw_soft_macs[hw->hw_if_index] == 0 &&
      ethernet_set_flags (vnm, hw->hw_if_index,
			  ETHERNET_INTERFACE_FLAG_ACCEPT_ALL) == ~0)
    {
      ethernet_set_flags (vnm, hw->hw_if_index,
			  ETHERNET_INTERFACE_FLAG_DEFAULT_L3);
      vlib_log_err (sm->log_class,
		    "add vmac %U on %v refused: %U, and the device will not "
		    "go promiscuous for a software filter",
		    format_mac_address_t, mac, hw->name, format_clib_error,
		    err);
      return VNET_API_ERROR_UNSUPPORTED;
    }
  ethernet_interface_add_del_address (&ethernet_main, hw->hw_if_index,
				      mac->bytes, 1);
  if (sm->hw_soft_macs[hw->hw_if_index]++ == 0)
    vlib_log_notice (sm->log_class,
		     "%v has no hardware filter for vmac %U (%U): the port "
		     "is promiscuous and filters in software",
		     hw->name, format_mac_address_t, mac, format_clib_error,
		     err);
  uword one = 1;
  mhash_set (&sm->hw_mac_soft, (void *) key, one, NULL);
  return 0;
}

static void
vmac_soft_del (bng_srg_main_t *sm, vnet_hw_interface_t *hw,
	       const bng_srg_hw_mac_key_t *key, const mac_address_t *mac)
{
  vnet_main_t *vnm = sm->vnet_main;

  ethernet_interface_add_del_address (&ethernet_main, hw->hw_if_index,
				      mac->bytes, 0);
  mhash_unset (&sm->hw_mac_soft, (void *) key, NULL);
  if (--sm->hw_soft_macs[hw->hw_if_index] == 0)
    {
      ethernet_set_flags (vnm, hw->hw_if_index,
			  ETHERNET_INTERFACE_FLAG_DEFAULT_L3);
      vlib_log_notice (sm->log_class,
		       "%v holds no vmac in software any more: the device "
		       "filters again",
		       hw->name);
    }
}

static int
vmac_ref (bng_srg_main_t *sm, u32 srg_index, const mac_address_t *mac,
	  u32 sw_if_index, u8 is_add)
{
  vnet_main_t *vnm = sm->vnet_main;
  vnet_hw_interface_t *hw = vnet_get_sup_hw_interface (vnm, sw_if_index);
  bng_srg_hw_mac_key_t key;
  clib_memset (&key, 0, sizeof (key));
  key.hw_if_index = hw->hw_if_index;
  clib_memcpy (key.mac, mac->bytes, 6);
  uword *refp = mhash_get (&sm->hw_mac_refcount, &key);

  if (is_add)
    {
      if (refp)
	{
	  (*refp)++;
	  return 0;
	}
      clib_error_t *err =
	vnet_hw_interface_add_del_mac_address (vnm, hw->hw_if_index, mac->bytes, 1);
      if (err)
	{
	  int rv = vmac_soft_add (sm, hw, &key, mac, err);
	  clib_error_free (err);
	  if (rv)
	    return rv;
	}
      uword one = 1;
      mhash_set (&sm->hw_mac_refcount, &key, one, NULL);
      sm->mac_adds[srg_index]++;
      return 0;
    }

  if (!refp)
    return 0;
  if (*refp > 1)
    {
      (*refp)--;
      return 0;
    }
  if (mhash_get (&sm->hw_mac_soft, &key))
    vmac_soft_del (sm, hw, &key, mac);
  else
    {
      clib_error_t *err = vnet_hw_interface_add_del_mac_address (
	vnm, hw->hw_if_index, mac->bytes, 0);
      if (err)
	{
	  vlib_log_err (sm->log_class, "remove vmac %U on %v: %U",
			format_mac_address_t, mac, hw->name,
			format_clib_error, err);
	  clib_error_free (err);
	  return 0;
	}
    }
  mhash_unset (&sm->hw_mac_refcount, &key, NULL);
  sm->mac_removes[srg_index]++;
  return 0;
}

/*
 * The MAC added on every valid circuit of the n in v, all or none: on
 * a refusal the references this call took are released again and the
 * error is returned.
 */
static int
vmac_ref_all (bng_srg_main_t *sm, u32 srg_index, const mac_address_t *mac,
	      const u32 *v, u32 n)
{
  for (u32 i = 0; i < n; i++)
    {
      if (!vnet_sw_interface_is_valid (sm->vnet_main, v[i]))
	continue;
      int rv = vmac_ref (sm, srg_index, mac, v[i], 1);
      if (rv)
	{
	  for (u32 j = 0; j < i; j++)
	    if (vnet_sw_interface_is_valid (sm->vnet_main, v[j]))
	      vmac_ref (sm, srg_index, mac, v[j], 0);
	  return rv;
	}
    }
  return 0;
}

int
bng_srg_set_state (u8 *name, u8 is_active)
{
  bng_srg_main_t *sm = &bng_srg_main;
  u32 srg_index;
  int rv = bng_srg_lookup (name, &srg_index);
  if (rv)
    return rv;
  bng_srg_t *srg = pool_elt_at_index (sm->srgs, srg_index);
  if (!!is_active == !!srg->is_active)
    return 0;

  /* A port refusing the MAC refuses the activation and the group
   * stays backup with nothing changed (vmac_ref). */
  if (is_active)
    {
      rv = vmac_ref_all (sm, srg_index, &srg->virtual_mac, srg->sw_if_indices,
			 vec_len (srg->sw_if_indices));
      if (rv)
	return rv;
    }
  else
    for (u32 i = 0; i < vec_len (srg->sw_if_indices); i++)
      {
	u32 sw = srg->sw_if_indices[i];
	if (vnet_sw_interface_is_valid (sm->vnet_main, sw))
	  vmac_ref (sm, srg_index, &srg->virtual_mac, sw, 0);
      }

  /*
   * The responders read is_active per packet; the flip is a single
   * byte, but it is ordered after the MAC change under the barrier so
   * no worker answers with a MAC the port does not yet accept.
   */
  vlib_worker_thread_barrier_sync (sm->vlib_main);
  srg->is_active = is_active ? 1 : 0;
  vlib_worker_thread_barrier_release (sm->vlib_main);
  /* The gate follows the state before anything is announced: a backup
   * sends no frame from the MAC, an active member every one. */
  bng_srg_gate_sync (srg->sw_if_indices, vec_len (srg->sw_if_indices));

  /* A backup sources nothing from the virtual MAC (TR-459 6.2.2, ADR
   * 0037 point 5): an announce still pacing stops here, and so do
   * the circuits' RAs (rfc4861 6.2.4); an activation starts their
   * initial burst (ADR 0041 point 1). */
  if (!is_active)
    bng_srg_announce_cancel (srg_index);
  bng_srg_ra_group_state (srg, is_active);

  vlib_log_notice (sm->log_class, "group %s %s", srg->name,
		   is_active ? "active" : "backup");
  return 0;
}

int
bng_srg_gateway_add_del (u8 *name, const ip46_address_t *addr, u8 is_ip6,
			 u8 is_add)
{
  bng_srg_main_t *sm = &bng_srg_main;
  u32 srg_index;
  int rv = bng_srg_lookup (name, &srg_index);
  /* A gateway of a group that does not exist is absent already. */
  if (rv)
    return is_add ? rv : 0;
  bng_srg_t *srg = pool_elt_at_index (sm->srgs, srg_index);
  int found = -1;
  if (is_ip6)
    {
      for (u32 i = 0; i < vec_len (srg->gateways6); i++)
	if (ip6_address_is_equal (&srg->gateways6[i], &addr->ip6))
	  found = i;
    }
  else
    {
      for (u32 i = 0; i < vec_len (srg->gateways4); i++)
	if (srg->gateways4[i].as_u32 == addr->ip4.as_u32)
	  found = i;
    }
  /* Set, not counted: an address present is added once and an absent
   * one is already removed (osvbng ADR 0047). */
  if (is_add == (found >= 0))
    return 0;
  /* A gateway another group of one of this group's circuits answers
   * for would leave the resolution by target ambiguous there
   * (group_collision): refused, nothing changed. */
  if (is_add)
    for (u32 i = 0; i < vec_len (srg->sw_if_indices); i++)
      {
	u32 other_index;
	bng_srg_t *other =
	  is_ip6 ? bng_srg_group_for6 (srg->sw_if_indices[i], &addr->ip6,
				       &other_index) :
		   bng_srg_group_for4 (srg->sw_if_indices[i], addr->ip4.as_u32,
				       &other_index);
	if (other && other != srg)
	  {
	    vlib_log_err (sm->log_class,
			  "group %s: gateway %U is group %s's on %U", srg->name,
			  format_ip46_address, addr, IP46_TYPE_ANY, other->name,
			  format_vnet_sw_if_index_name, sm->vnet_main,
			  srg->sw_if_indices[i]);
	    return VNET_API_ERROR_VALUE_EXIST;
	  }
      }

  vlib_worker_thread_barrier_sync (sm->vlib_main);
  if (is_ip6)
    {
      if (is_add)
	vec_add1 (srg->gateways6, addr->ip6);
      else
	vec_del1 (srg->gateways6, found);
      srg->n_gateways6 = vec_len (srg->gateways6);
    }
  else
    {
      if (is_add)
	vec_add1 (srg->gateways4, addr->ip4);
      else
	vec_del1 (srg->gateways4, found);
      srg->n_gateways4 = vec_len (srg->gateways4);
    }
  vlib_worker_thread_barrier_release (sm->vlib_main);
  return 0;
}

static u64
per_thread_sum (bng_srg_main_t *sm, u32 srg_index, int which)
{
  u64 total = 0;
  bng_srg_per_thread_t *pt;
  vec_foreach (pt, sm->per_thread)
    {
      u64 *v = which == 0 ? pt->arp_replied :
	       which == 1 ? pt->arp_dropped_backup :
	       which == 2 ? pt->na_replied :
			    pt->na_dropped_backup;
      if (srg_index < vec_len (v))
	total += v[srg_index];
    }
  return total;
}

u64
bng_srg_arp_replied (u32 srg_index)
{
  return per_thread_sum (&bng_srg_main, srg_index, 0);
}

u64
bng_srg_arp_dropped_backup (u32 srg_index)
{
  return per_thread_sum (&bng_srg_main, srg_index, 1);
}

u64
bng_srg_na_replied (u32 srg_index)
{
  return per_thread_sum (&bng_srg_main, srg_index, 2);
}

u64
bng_srg_na_dropped_backup (u32 srg_index)
{
  return per_thread_sum (&bng_srg_main, srg_index, 3);
}

static clib_error_t *
show_bng_srg_command_fn (vlib_main_t *vm, unformat_input_t *input,
			 vlib_cli_command_t *cmd)
{
  bng_srg_main_t *sm = &bng_srg_main;
  bng_srg_t *srg;
  vlib_cli_output (vm,
		   "%-20s %-18s %-7s %-4s %-4s %-11s %-10s %-10s %-9s %-10s "
		   "%-8s %-8s %-8s %-8s",
		   "Name", "Virtual MAC", "State", "IFs", "GWs", "ARP replied",
		   "ARP backup", "NA replied", "NA backup", "Announced",
		   "NA sent", "Pending", "Skipped", "Dropped");
  pool_foreach (srg, sm->srgs)
    {
      u32 i = srg - sm->srgs;
      vlib_cli_output (
	vm,
	"%-20s %-18U %-7s %-4u %-4u %-11llu %-10llu %-10llu %-9llu %-10llu "
	"%-8llu %-8u %-8llu %-8llu",
	srg->name, format_mac_address_t, &srg->virtual_mac,
	srg->is_active ? "active" : "backup", vec_len (srg->sw_if_indices),
	vec_len (srg->gateways4) + vec_len (srg->gateways6),
	bng_srg_arp_replied (i), bng_srg_arp_dropped_backup (i),
	bng_srg_na_replied (i), bng_srg_na_dropped_backup (i),
	sm->garp_sent[i], sm->na_sent[i],
	vec_len (srg->pending) - srg->pending_cursor, sm->announce_skipped[i],
	sm->announce_dropped[i]);
    }
  return 0;
}

VLIB_CLI_COMMAND (show_bng_srg_command, static) = {
  .path = "show bng srg",
  .short_help = "show bng srg",
  .function = show_bng_srg_command_fn,
};

/* Where each port's virtual MACs are filtered: by the device, or in
 * software where the device had no filter to give (vmac_soft_add).
 * Main thread state only. */
static clib_error_t *
show_bng_srg_ports_command_fn (vlib_main_t *vm, unformat_input_t *input,
			       vlib_cli_command_t *cmd)
{
  bng_srg_main_t *sm = &bng_srg_main;
  vnet_main_t *vnm = sm->vnet_main;
  bng_srg_hw_mac_key_t *key;
  uword *refs;

  vlib_cli_output (vm, "%-32s %-18s %-9s %s", "Port", "Virtual MAC",
		   "Circuits", "Filter");
  mhash_foreach (key, refs, &sm->hw_mac_refcount, ({
		   vnet_hw_interface_t *hw =
		     vnet_get_hw_interface (vnm, key->hw_if_index);
		   vlib_cli_output (
		     vm, "%-32v %-18U %-9u %s", hw->name, format_mac_address,
		     key->mac, (u32) refs[0],
		     mhash_get (&sm->hw_mac_soft, key) ? "software" :
							 "device");
		 }));
  return 0;
}

VLIB_CLI_COMMAND (show_bng_srg_ports_command, static) = {
  .path = "show bng srg ports",
  .short_help = "show bng srg ports",
  .function = show_bng_srg_ports_command_fn,
  .is_mp_safe = 1,
};

static clib_error_t *
show_bng_srg_ra_command_fn (vlib_main_t *vm, unformat_input_t *input,
			    vlib_cli_command_t *cmd)
{
  bng_srg_main_t *sm = &bng_srg_main;
  bng_srg_ra_t *ra;
  f64 now = vlib_time_now (vm);
  vlib_cli_output (vm, "%-24s %-38s %-6s %-6s %-9s %-10s %-8s %-8s %-8s "
		       "%-6s %-8s",
		   "Circuit", "Link", "Max", "Min", "Lifetime", "Listeners",
		   "RA mcast", "RA ucast", "RS ucast", "Backup", "Finals");
  pool_foreach (ra, sm->ras)
    {
      /* A PPP link names its session id and client MAC; a circuit's
       * link column reads "circuit" (ADR 0041 amendment point 1). An
       * L2TP link names bng_l2tp's session index and has no circuit. */
      u8 *link = 0, *circuit = 0;
      if (ra->is_l2tp)
	{
	  link = format (0, "l2tp %u", ra->l2tp_session_index);
	  circuit = format (0, "-");
	}
      else
	{
	  if (ra->pppoe_session_id)
	    link = format (0, "sess %u %U", ra->pppoe_session_id,
			   format_mac_address, ra->client_mac);
	  else if (ra->is_ether)
	    link = format (0, "ether %U c-vlan %u", format_mac_address,
			   ra->client_mac, ra->inner_vlan);
	  else
	    link = format (0, "circuit");
	  circuit = format (0, "%U", format_vnet_sw_if_index_name,
			    sm->vnet_main, ra->sw_if_index);
	}
      vlib_cli_output (
	vm, "%-24v %-38v %-6u %-6u %-9u %-10u %-8llu %-8llu %-8llu "
	    "%-6llu %-8llu  next %.1fs",
	circuit, link, ra->max_interval, ra->min_interval, ra->router_lifetime,
	ra->pppoe_session_id || ra->is_l2tp || ra->is_ether ? 1 : ra->listeners,
	ra->ra_multicast, ra->ra_unicast, ra->rs_unicast_answered,
	ra->rs_dropped_backup, ra->finals,
	ra->next_unsolicited ? ra->next_unsolicited - now : 0.0);
      if (ra->probe_interval)
	vlib_cli_output (vm,
			 "    probe %U every %us, %llu sent, %llu missed, "
			 "%u of %u in a row",
			 format_ip6_address, &ra->probe_target,
			 ra->probe_interval, ra->probes_sent, ra->probes_missed,
			 ra->probe_missed, ra->probe_max_missed);
      vec_free (link);
      vec_free (circuit);
    }
  vlib_cli_output (vm, "%u RS answers pending", sm->ra_pending);
  if (sm->rs_dropped_pending)
    vlib_cli_output (vm, "%llu RS dropped, answers pending at the limit",
		     sm->rs_dropped_pending);
  if (sm->rs_answers_unsent)
    vlib_cli_output (vm, "%llu RS answers not sent", sm->rs_answers_unsent);
  if (sm->rs_dropped_no_link_ra)
    vlib_cli_output (vm, "%llu RS dropped, no RA state",
		     sm->rs_dropped_no_link_ra);
  if (sm->rs_dropped_not_ours)
    vlib_cli_output (vm, "%llu RS dropped, to another link-local",
		     sm->rs_dropped_not_ours);
  return 0;
}

VLIB_CLI_COMMAND (show_bng_srg_ra_command, static) = {
  .path = "show bng srg ra",
  .short_help = "show bng srg ra",
  .function = show_bng_srg_ra_command_fn,
};

static clib_error_t *
show_bng_srg_nd_command_fn (vlib_main_t *vm, unformat_input_t *input,
			    vlib_cli_command_t *cmd)
{
  bng_srg_main_t *sm = &bng_srg_main;
  int any = 0;
  for (u32 i = 0; i < vec_len (sm->nd_enabled); i++)
    if (sm->nd_enabled[i])
      {
	vlib_cli_output (vm, "%U%s", format_vnet_sw_if_index_name,
			 sm->vnet_main, i,
			 bng_srg_ra_get (i) ? " (ra configured)" : "");
	any = 1;
      }
  if (!any)
    vlib_cli_output (vm, "no circuit enabled");
  return 0;
}

VLIB_CLI_COMMAND (show_bng_srg_nd_command, static) = {
  .path = "show bng srg nd",
  .short_help = "show bng srg nd",
  .function = show_bng_srg_nd_command_fn,
};

/*
 * The CLI mirrors the binapi so the perf rig can drive the responders
 * and the RA sender with no control plane (perf/srg-nd-baseline.sh)
 * and the lab can stage a listener ahead of the control plane's
 * DHCPv6. The handlers' barrier is taken where the functions need it.
 */
static clib_error_t *
bng_srg_group_command_fn (vlib_main_t *vm, unformat_input_t *input,
			  vlib_cli_command_t *cmd)
{
  bng_srg_main_t *sm = &bng_srg_main;
  u8 *name = 0;
  mac_address_t mac = { 0 };
  u32 *ifs = 0, sw_if_index;
  int is_add = 1, rv;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "del"))
	is_add = 0;
      else if (unformat (input, "vmac %U", unformat_mac_address_t, &mac))
	;
      else if (unformat (input, "interface %U", unformat_vnet_sw_interface,
			 sm->vnet_main, &sw_if_index))
	vec_add1 (ifs, sw_if_index);
      else if (unformat (input, "%s", &name))
	;
      else
	return clib_error_return (0, "parse error: '%U'",
				  format_unformat_error, input);
    }
  if (!name)
    return clib_error_return (0, "group name required");
  rv = bng_srg_add_del (name, &mac, ifs, vec_len (ifs), is_add);
  vec_free (ifs);
  vec_free (name);
  if (rv)
    return clib_error_return (0, "bng_srg: %U", format_vnet_api_errno, rv);
  return 0;
}

VLIB_CLI_COMMAND (bng_srg_group_command, static) = {
  .path = "bng srg group",
  .short_help = "bng srg group <name> [del] vmac <mac> interface <if>...",
  .function = bng_srg_group_command_fn,
};

static clib_error_t *
bng_srg_state_command_fn (vlib_main_t *vm, unformat_input_t *input,
			  vlib_cli_command_t *cmd)
{
  u8 *name = 0;
  int active = -1, rv;
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "active"))
	active = 1;
      else if (unformat (input, "backup"))
	active = 0;
      else if (unformat (input, "%s", &name))
	;
      else
	return clib_error_return (0, "parse error: '%U'",
				  format_unformat_error, input);
    }
  if (!name || active < 0)
    return clib_error_return (0, "usage: bng srg state <name> active|backup");
  rv = bng_srg_set_state (name, active);
  vec_free (name);
  if (rv)
    return clib_error_return (0, "bng_srg: %U", format_vnet_api_errno, rv);
  return 0;
}

VLIB_CLI_COMMAND (bng_srg_state_command, static) = {
  .path = "bng srg state",
  .short_help = "bng srg state <name> active|backup",
  .function = bng_srg_state_command_fn,
};

static clib_error_t *
bng_srg_gateway_command_fn (vlib_main_t *vm, unformat_input_t *input,
			    vlib_cli_command_t *cmd)
{
  u8 *name = 0;
  ip46_address_t addr = { 0 };
  int is_add = 1, is_ip6 = -1, rv;
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "del"))
	is_add = 0;
      else if (unformat (input, "%U", unformat_ip6_address, &addr.ip6))
	is_ip6 = 1;
      else if (unformat (input, "%U", unformat_ip4_address, &addr.ip4))
	is_ip6 = 0;
      else if (unformat (input, "%s", &name))
	;
      else
	return clib_error_return (0, "parse error: '%U'",
				  format_unformat_error, input);
    }
  if (!name || is_ip6 < 0)
    return clib_error_return (0, "usage: bng srg gateway <name> [del] <addr>");
  rv = bng_srg_gateway_add_del (name, &addr, is_ip6, is_add);
  vec_free (name);
  if (rv)
    return clib_error_return (0, "bng_srg: %U", format_vnet_api_errno, rv);
  return 0;
}

VLIB_CLI_COMMAND (bng_srg_gateway_command, static) = {
  .path = "bng srg gateway",
  .short_help = "bng srg gateway <name> [del] <address>",
  .function = bng_srg_gateway_command_fn,
};

static clib_error_t *
bng_srg_nd_command_fn (vlib_main_t *vm, unformat_input_t *input,
		       vlib_cli_command_t *cmd)
{
  bng_srg_main_t *sm = &bng_srg_main;
  u32 sw_if_index = ~0;
  int enable = 1, rv;
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "%U", unformat_vnet_sw_interface, sm->vnet_main,
		    &sw_if_index))
	;
      else if (unformat (input, "enable"))
	enable = 1;
      else if (unformat (input, "disable"))
	enable = 0;
      else
	return clib_error_return (0, "parse error: '%U'",
				  format_unformat_error, input);
    }
  rv = bng_srg_nd_enable_disable (sw_if_index, enable);
  if (rv)
    return clib_error_return (0, "bng_srg: %U", format_vnet_api_errno, rv);
  return 0;
}

VLIB_CLI_COMMAND (bng_srg_nd_command, static) = {
  .path = "bng srg nd",
  .short_help = "bng srg nd <if> [enable|disable]",
  .function = bng_srg_nd_command_fn,
};

static clib_error_t *
bng_srg_ra_command_fn (vlib_main_t *vm, unformat_input_t *input,
		       vlib_cli_command_t *cmd)
{
  bng_srg_main_t *sm = &bng_srg_main;
  bng_srg_ra_config_t c = { .sw_if_index = ~0, .max_interval = 600,
			    .hop_limit = 64, .managed = 1, .other = 1 };
  u32 tmp;
  u8 *group = 0;
  int is_add = 1, rv;
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "del"))
	is_add = 0;
      else if (unformat (input, "%U", unformat_vnet_sw_interface, sm->vnet_main,
			 &c.sw_if_index))
	;
      else if (unformat (input, "interval %u", &tmp))
	c.max_interval = tmp;
      else if (unformat (input, "lifetime %u", &tmp))
	c.router_lifetime = tmp;
      else if (unformat (input, "hop-limit %u", &tmp))
	c.hop_limit = tmp;
      else if (unformat (input, "mtu %u", &c.mtu))
	;
      else if (unformat (input, "dns %U", unformat_ip6_address,
			 &c.dns[c.n_dns]) &&
	       c.n_dns < BNG_SRG_RA_MAX_DNS)
	c.n_dns++;
      else if (unformat (input, "pppoe-session %u", &tmp))
	c.pppoe_session_id = tmp;
      else if (unformat (input, "l2tp-session %u", &c.l2tp_session_index))
	c.is_l2tp = 1;
      else if (unformat (input, "ether-link"))
	c.is_ether = 1;
      else if (unformat (input, "client-mac %U", unformat_ethernet_address,
			 c.client_mac))
	;
      else if (unformat (input, "outer-vlan %u", &tmp))
	c.outer_vlan = tmp;
      else if (unformat (input, "inner-vlan %u", &tmp))
	c.inner_vlan = tmp;
      else if (unformat (input, "group %s", &group))
	{
	  bng_srg_name_terminate (c.srg_name, group, sizeof (c.srg_name));
	  vec_free (group);
	}
      /* "prefix P/L" starts a new Prefix Information option; the
       * sub-options below modify the one most recently added. */
      else if (c.n_prefixes < BNG_SRG_RA_MAX_PREFIXES &&
	       unformat (input, "prefix %U/%u", unformat_ip6_address,
			 &c.prefixes[c.n_prefixes].prefix, &tmp))
	{
	  c.prefixes[c.n_prefixes].prefix_len = tmp;
	  c.n_prefixes++;
	}
      else if (c.n_prefixes && unformat (input, "valid %u", &tmp))
	c.prefixes[c.n_prefixes - 1].valid_lifetime = tmp;
      else if (c.n_prefixes && unformat (input, "preferred %u", &tmp))
	c.prefixes[c.n_prefixes - 1].preferred_lifetime = tmp;
      else if (c.n_prefixes && unformat (input, "on-link"))
	c.prefixes[c.n_prefixes - 1].flags |= 0x80;
      else if (c.n_prefixes && unformat (input, "autonomous"))
	c.prefixes[c.n_prefixes - 1].flags |= 0x40;
      else
	return clib_error_return (0, "parse error: '%U'",
				  format_unformat_error, input);
    }
  if (c.sw_if_index == ~0 && !c.is_l2tp)
    return clib_error_return (0, "interface or l2tp-session required");
  if (is_add && !c.router_lifetime)
    c.router_lifetime = 3 * c.max_interval;
  rv = bng_srg_ra_config (&c, is_add);
  if (rv)
    return clib_error_return (0, "bng_srg: %U", format_vnet_api_errno, rv);
  return 0;
}

VLIB_CLI_COMMAND (bng_srg_ra_command, static) = {
  .path = "bng srg ra",
  .short_help = "bng srg ra <if> | l2tp-session <index> [del] "
		"[pppoe-session <id> client-mac <mac> | ether-link client-mac <mac> "
		"[outer-vlan <n> [inner-vlan <n>]]] [group <name>] "
		"[interval <s>] [lifetime <s>] [hop-limit <n>] [mtu <n>] "
		"[dns <addr>]... [prefix <p>/<len> [valid <n>] "
		"[preferred <n>] [on-link] [autonomous]]...",
  .function = bng_srg_ra_command_fn,
};

static clib_error_t *
bng_srg_ra_listener_command_fn (vlib_main_t *vm, unformat_input_t *input,
				vlib_cli_command_t *cmd)
{
  bng_srg_main_t *sm = &bng_srg_main;
  u32 sw_if_index = ~0, tmp;
  u8 mac[6] = { 0 };
  u8 group[BNG_SRG_NAME_LEN] = { 0 }, *name = 0;
  ip6_address_t ll = { 0 };
  u16 outer = 0, inner = 0;
  int is_add = 1, rv;
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "del"))
	is_add = 0;
      else if (unformat (input, "%U", unformat_vnet_sw_interface, sm->vnet_main,
			 &sw_if_index))
	;
      else if (unformat (input, "mac %U", unformat_ethernet_address, mac))
	;
      else if (unformat (input, "ll %U", unformat_ip6_address, &ll))
	;
      else if (unformat (input, "outer-vlan %u", &tmp))
	outer = tmp;
      else if (unformat (input, "inner-vlan %u", &tmp))
	inner = tmp;
      else if (unformat (input, "group %s", &name))
	{
	  bng_srg_name_terminate (group, name, sizeof (group));
	  vec_free (name);
	}
      else
	return clib_error_return (0, "parse error: '%U'",
				  format_unformat_error, input);
    }
  if (sw_if_index == ~0)
    return clib_error_return (0, "interface required");
  rv = bng_srg_ra_listener_add_del (sw_if_index, mac, &ll, outer, inner, 0,
				    group, is_add);
  if (rv)
    return clib_error_return (0, "bng_srg: %U", format_vnet_api_errno, rv);
  return 0;
}

VLIB_CLI_COMMAND (bng_srg_ra_listener_command, static) = {
  .path = "bng srg ra-listener",
  .short_help = "bng srg ra-listener <if> [del] mac <mac> ll <addr> "
		"[outer-vlan <n> [inner-vlan <n>]] [group <name>]",
  .function = bng_srg_ra_listener_command_fn,
};

static clib_error_t *
bng_srg_init (vlib_main_t *vm)
{
  bng_srg_main_t *sm = &bng_srg_main;
  sm->vlib_main = vm;
  sm->vnet_main = vnet_get_main ();
  sm->log_class = vlib_log_register_class ("bng_srg", 0);
  sm->srg_by_name = hash_create_string (0, sizeof (uword));
  /* Above the routing sources, as an interface's own address is: a
   * route a stack learns for an address the group owns never takes it
   * from this VPP. */
  sm->fib_source = fib_source_allocate ("bng-srg", FIB_SOURCE_PRIORITY_HI,
					FIB_SOURCE_BH_SIMPLE);
  mhash_init (&sm->hw_mac_refcount, sizeof (uword),
	      sizeof (bng_srg_hw_mac_key_t));
  mhash_init (&sm->hw_mac_soft, sizeof (uword),
	      sizeof (bng_srg_hw_mac_key_t));
  mhash_init (&sm->ra_link_by_key, sizeof (uword),
	      sizeof (bng_srg_ra_link_key_t));
  mhash_init (&sm->ra_listener_by_key, sizeof (uword),
	      sizeof (bng_srg_ra_listener_key_t));
  sm->ra_l2tp_by_session = hash_create (0, sizeof (uword));
  sm->l2tp_cp_encap_node_idx = ~0;
  sm->intf_output_node_idx =
    vlib_get_node_by_name (vm, (u8 *) "interface-output")->index;
  sm->announce_process_node_idx = bng_srg_announce_process_node.index;
  sm->ra_process_node_idx = bng_srg_ra_process_node.index;
  return 0;
}

VLIB_INIT_FUNCTION (bng_srg_init);

/* Workers exist only now: size the per-thread counter set and the
 * frame queue that carries Router Solicitations to the main thread.
 * Every plugin has registered its nodes by now, so this is also where
 * bng_l2tp's node is found, by name and never by symbol
 * (plugins/CLAUDE.md); without that plugin an L2TP link's RA is
 * refused. */
static clib_error_t *
bng_srg_main_loop_enter (vlib_main_t *vm)
{
  bng_srg_main_t *sm = &bng_srg_main;
  vlib_thread_main_t *tm = vlib_get_thread_main ();
  vlib_node_t *n = vlib_get_node_by_name (vm, (u8 *) "bng-l2tp-cp-encap");
  if (n)
    sm->l2tp_cp_encap_node_idx = n->index;
  bng_srg_per_thread_t *pt;
  vec_validate_aligned (sm->per_thread, tm->n_vlib_mains - 1,
			CLIB_CACHE_LINE_BYTES);
  /* Before any worker runs: a fixed size, never grown. */
  vec_foreach (pt, sm->per_thread)
    vec_validate_aligned (pt->rs_intake, BNG_SRG_RS_INTAKE_SLOTS - 1,
			  CLIB_CACHE_LINE_BYTES);
  sm->rs_fq_index = vlib_frame_queue_main_init (bng_srg_rs_node.index, 0);
  /* bng_punt has registered its nodes by now, if it is loaded: where
   * the copy of a Router Solicitation goes, to be a session's start
   * on an interface enabled for it (1.10, osvbng ADR 0105). */
  sm->rs_punt_next = ~0;
  n = vlib_get_node_by_name (vm, (u8 *) "bng-punt-shm-tx");
  if (n)
    sm->rs_punt_next = vlib_node_add_next (vm, bng_srg_nd_node.index, n->index);
  return 0;
}

VLIB_MAIN_LOOP_ENTER_FUNCTION (bng_srg_main_loop_enter);

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "bng_srg: subscriber resilience groups and access ND",
};
