/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Context A: the line, arming and group tables, the device-input
 * feature's enablement, and the announce process. Every change workers
 * read (the bihash, the pools, a group's state, the counters' vectors)
 * is made under the barrier; each call is one-shot configuration.
 */

#include <vnet/vnet.h>
#include <vnet/plugin/plugin.h>
#include <vnet/feature/feature.h>
#include <vnet/bonding/node.h>
#include <vpp/app/version.h>

#include <bng_l2gw/bng_l2gw.h>

bng_l2gw_main_t bng_l2gw_main;

/*
 * The feature on an interface, or on what receives for it. No device
 * receives as a bond: its members do, and bond-input on each member's
 * arc rewrites the receive interface to the bond's and passes the
 * frame on down that arc (vnet/bonding/node.c). So for a bond the
 * feature goes on every member, behind bond-input, and the node sees
 * the bond's index and finds its lines as on any interface (osvbng
 * ADR 0111 point 9). The members are those the bond has when its
 * first user arrives and when its last leaves; a control plane that
 * changes a bond's members under an armed line re-arms it.
 */
static void
bng_l2gw_feature (u32 sw_if_index, int is_enable)
{
  bond_if_t *bif = bond_get_bond_if_by_sw_if_index (sw_if_index);
  u32 *member;

  if (!bif)
    {
      vnet_feature_enable_disable ("device-input", "bng-l2gw-input",
				   sw_if_index, is_enable, 0, 0);
      return;
    }
  vec_foreach (member, bif->members)
    vnet_feature_enable_disable ("device-input", "bng-l2gw-input", *member,
				 is_enable, 0, 0);
}

/* The interface's users: the feature is on while any line or arming
 * names it, so an interface no line names pays nothing. */
static void
bng_l2gw_use (u32 sw_if_index, int delta)
{
  bng_l2gw_main_t *gm = &bng_l2gw_main;
  vec_validate_init_empty (gm->users_by_sw_if_index, sw_if_index, 0);
  u32 before = gm->users_by_sw_if_index[sw_if_index];
  u32 after = before + delta;
  gm->users_by_sw_if_index[sw_if_index] = after;
  if ((before == 0) == (after == 0))
    return;
  bng_l2gw_feature (sw_if_index, after > 0);
  if (gm->device_lines)
    gm->device_lines (sw_if_index, bng_l2gw_input_handed_node.index,
		      after > 0);
}

static int
bng_l2gw_lookup (u64 key, u64 *value)
{
  clib_bihash_kv_8_8_t kv = { .key = key };
  if (clib_bihash_search_8_8 (&bng_l2gw_main.table, &kv, &kv) < 0)
    return 0;
  *value = kv.value;
  return 1;
}

static void
bng_l2gw_set (u64 key, u64 value, int is_add)
{
  clib_bihash_kv_8_8_t kv = { .key = key, .value = value };
  clib_bihash_add_del_8_8 (&bng_l2gw_main.table, &kv, is_add);
}

/* The keys a line owns: its access tuple's and its handoff's. Each
 * value names the line and the side the frame arrived on. */
static u64 *
bng_l2gw_line_keys (bng_l2gw_line_t *l, u64 **handoff)
{
  u64 *access = 0;
  *handoff = 0;
  if (l->transparent)
    {
      for (u32 s = l->access_outer_first; s <= l->access_outer_last; s++)
	{
	  vec_add1 (access, bng_l2gw_key (l->access_sw_if_index,
					  BNG_L2GW_KEY_WILDCARD, s, 0));
	  /* Kept as received: the handoff sees the same S-VLANs. */
	  if (l->handoff_n_tags == 0)
	    vec_add1 (*handoff, bng_l2gw_key (l->handoff_sw_if_index,
					      BNG_L2GW_KEY_WILDCARD, s, 0));
	}
      if (l->handoff_n_tags == 1)
	vec_add1 (*handoff,
		  bng_l2gw_key (l->handoff_sw_if_index, BNG_L2GW_KEY_WILDCARD,
				l->handoff_outer, 0));
      return access;
    }
  vec_add1 (access, bng_l2gw_key (l->access_sw_if_index, BNG_L2GW_KEY_EXACT,
				  l->access_outer_first, l->access_inner));
  vec_add1 (*handoff,
	    bng_l2gw_key (l->handoff_sw_if_index, BNG_L2GW_KEY_EXACT,
			  l->handoff_outer,
			  l->handoff_n_tags == 2 ? l->handoff_inner : 0));
  return access;
}

static int
bng_l2gw_line_shape_ok (bng_l2gw_line_t *l)
{
  if (l->access_outer_first < 1 || l->access_outer_last > 4094 ||
      l->access_outer_first > l->access_outer_last)
    return 0;
  if (!l->transparent && l->access_outer_first != l->access_outer_last)
    return 0;
  if (l->access_inner > 4094 || l->handoff_outer > 4094 ||
      l->handoff_inner > 4094)
    return 0;
  if (l->transparent)
    {
      /* One handoff S for many access S-VLANs would name them all from
       * the handoff side (design/l2gw.md, decision 1). */
      if (l->handoff_n_tags > 1 ||
	  (l->handoff_n_tags == 1 &&
	   l->access_outer_first != l->access_outer_last))
	return 0;
      return 1;
    }
  return l->handoff_n_tags == 1 || l->handoff_n_tags == 2;
}

static u32
bng_l2gw_group_index (u8 *name, int create)
{
  bng_l2gw_main_t *gm = &bng_l2gw_main;
  if (!name[0])
    return ~0;
  uword *p = hash_get_mem (gm->group_by_name, name);
  if (p)
    return p[0];
  if (!create)
    return ~0;
  bng_l2gw_group_t *g;
  pool_get_zero (gm->groups, g);
  clib_memcpy (g->name, name, BNG_L2GW_NAME_LEN);
  hash_set_mem (gm->group_by_name, g->name, g - gm->groups);
  return g - gm->groups;
}

/* Context A. Add the line, or give the line already keyed by its access
 * tuple its new shape, in one barrier (rule 12): its index, counters
 * and announce entry stay. */
int
bng_l2gw_line_add (bng_l2gw_line_t *in, u8 *group, u32 *line_index)
{
  bng_l2gw_main_t *gm = &bng_l2gw_main;
  vlib_main_t *vm = vlib_get_main ();
  u64 *access, *handoff, *old_access = 0, *old_handoff = 0, v;
  bng_l2gw_line_t *l = 0;
  u32 index = ~0;
  int rv = 0;

  if (!bng_l2gw_line_shape_ok (in))
    return VNET_API_ERROR_INVALID_VALUE;
  access = bng_l2gw_line_keys (in, &handoff);
  /* The line this add reshapes is the one whose ACCESS key it is: a
   * handoff key that happens to equal the new access tuple is another
   * line's, refused below. */
  if (bng_l2gw_lookup (access[0], &v) && !(v & 1))
    index = v >> 1;

  /* A key the line would take that another line holds: two lines would
   * answer one frame (L2GW-15). */
  for (u32 i = 0; i < vec_len (access); i++)
    if (bng_l2gw_lookup (access[i], &v) && (v != ((u64) index << 1)))
      rv = VNET_API_ERROR_VALUE_EXIST;
  for (u32 i = 0; i < vec_len (handoff); i++)
    if (bng_l2gw_lookup (handoff[i], &v) && (v != (((u64) index << 1) | 1)))
      rv = VNET_API_ERROR_VALUE_EXIST;
  if (rv)
    goto done;

  vlib_worker_thread_barrier_sync (vm);
  if (index != ~0)
    {
      l = pool_elt_at_index (gm->lines, index);
      old_access = bng_l2gw_line_keys (l, &old_handoff);
      for (u32 i = 0; i < vec_len (old_access); i++)
	bng_l2gw_set (old_access[i], 0, 0);
      for (u32 i = 0; i < vec_len (old_handoff); i++)
	bng_l2gw_set (old_handoff[i], 0, 0);
      bng_l2gw_use (l->access_sw_if_index, -1);
      bng_l2gw_use (l->handoff_sw_if_index, -1);
    }
  else
    {
      pool_get_zero (gm->lines, l);
      index = l - gm->lines;
      vlib_validate_combined_counter (&gm->up, index);
      vlib_validate_combined_counter (&gm->down, index);
      vlib_zero_combined_counter (&gm->up, index);
      vlib_zero_combined_counter (&gm->down, index);
    }
  *l = *in;
  l->group_index = bng_l2gw_group_index (group, 1);
  for (u32 i = 0; i < vec_len (access); i++)
    bng_l2gw_set (access[i], (u64) index << 1, 1);
  for (u32 i = 0; i < vec_len (handoff); i++)
    bng_l2gw_set (handoff[i], ((u64) index << 1) | 1, 1);
  bng_l2gw_use (l->access_sw_if_index, 1);
  bng_l2gw_use (l->handoff_sw_if_index, 1);
  vlib_worker_thread_barrier_release (vm);
  *line_index = index;

done:
  vec_free (access);
  vec_free (handoff);
  vec_free (old_access);
  vec_free (old_handoff);
  return rv;
}

/* Context A. The line an access tuple names as its add gave it, ~0
 * for none. */
u32
bng_l2gw_line_find (u32 sw_if_index, u16 outer, u16 inner, u8 transparent)
{
  u64 v;
  u64 key = transparent ?
	      bng_l2gw_key (sw_if_index, BNG_L2GW_KEY_WILDCARD, outer, 0) :
	      bng_l2gw_key (sw_if_index, BNG_L2GW_KEY_EXACT, outer, inner);
  if (!bng_l2gw_lookup (key, &v) || (v & 1))
    return ~0;
  return v >> 1;
}

/* Context A. A delete of a line that is not there succeeds. */
int
bng_l2gw_line_del (u32 sw_if_index, u16 outer, u16 inner, u8 transparent)
{
  bng_l2gw_main_t *gm = &bng_l2gw_main;
  vlib_main_t *vm = vlib_get_main ();
  u64 *access, *handoff;
  u32 index = bng_l2gw_line_find (sw_if_index, outer, inner, transparent);
  if (index == ~0)
    return 0;
  bng_l2gw_line_t *l = pool_elt_at_index (gm->lines, index);
  access = bng_l2gw_line_keys (l, &handoff);
  vlib_worker_thread_barrier_sync (vm);
  for (u32 i = 0; i < vec_len (access); i++)
    bng_l2gw_set (access[i], 0, 0);
  for (u32 i = 0; i < vec_len (handoff); i++)
    bng_l2gw_set (handoff[i], 0, 0);
  bng_l2gw_use (l->access_sw_if_index, -1);
  bng_l2gw_use (l->handoff_sw_if_index, -1);
  pool_put (gm->lines, l);
  vlib_worker_thread_barrier_release (vm);
  vec_free (access);
  vec_free (handoff);
  return 0;
}

/* Context A. An arming is keyed by its interface and first S-VLAN; an
 * add of one that exists is its new shape. */
int
bng_l2gw_arm_add_del (bng_l2gw_arm_t *in, u8 is_add)
{
  bng_l2gw_main_t *gm = &bng_l2gw_main;
  vlib_main_t *vm = vlib_get_main ();
  bng_l2gw_arm_t *a = 0;
  u32 index = ~0;
  u64 v;

  if (in->outer_first < 1 || in->outer_last > 4094 ||
      in->outer_first > in->outer_last)
    return VNET_API_ERROR_INVALID_VALUE;
  if (is_add && in->mode != BNG_L2GW_MODE_DHCP &&
      in->mode != BNG_L2GW_MODE_PACKET)
    return VNET_API_ERROR_INVALID_VALUE;
  if (bng_l2gw_lookup (bng_l2gw_key (in->sw_if_index, BNG_L2GW_KEY_ARM,
				     in->outer_first, 0),
		       &v))
    {
      index = v;
      a = pool_elt_at_index (gm->arms, index);
      if (a->outer_first != in->outer_first)
	{
	  /* Another arming holds this S-VLAN: a delete of the one keyed
	   * here finds nothing to delete, which succeeds (rule 12). */
	  if (!is_add)
	    return 0;
	  return VNET_API_ERROR_VALUE_EXIST;
	}
    }
  if (!is_add && !a)
    return 0;
  if (is_add)
    for (u32 s = in->outer_first; s <= in->outer_last; s++)
      if (bng_l2gw_lookup (bng_l2gw_key (in->sw_if_index, BNG_L2GW_KEY_ARM,
					 s, 0),
			   &v) &&
	  v != index)
	return VNET_API_ERROR_VALUE_EXIST;

  vlib_worker_thread_barrier_sync (vm);
  if (a)
    {
      for (u32 s = a->outer_first; s <= a->outer_last; s++)
	bng_l2gw_set (bng_l2gw_key (a->sw_if_index, BNG_L2GW_KEY_ARM, s, 0),
		      0, 0);
      bng_l2gw_use (a->sw_if_index, -1);
      if (!is_add)
	pool_put (gm->arms, a);
    }
  if (is_add)
    {
      if (!a)
	{
	  pool_get_zero (gm->arms, a);
	  index = a - gm->arms;
	}
      *a = *in;
      for (u32 s = a->outer_first; s <= a->outer_last; s++)
	bng_l2gw_set (bng_l2gw_key (a->sw_if_index, BNG_L2GW_KEY_ARM, s, 0),
		      index, 1);
      bng_l2gw_use (a->sw_if_index, 1);
    }
  vlib_worker_thread_barrier_release (vm);
  return 0;
}

/* Context A. The group's state as the control plane decided it; its
 * lines with a client MAC are queued for the announce when it becomes
 * active here (design/l2gw.md, decision 2). */
int
bng_l2gw_group_set (u8 *name, u8 is_active)
{
  bng_l2gw_main_t *gm = &bng_l2gw_main;
  vlib_main_t *vm = vlib_get_main ();
  if (!name[0])
    return VNET_API_ERROR_INVALID_VALUE;
  u32 gi = bng_l2gw_group_index (name, 0);
  if (gi == ~0)
    {
      vlib_worker_thread_barrier_sync (vm);
      gi = bng_l2gw_group_index (name, 1);
      vlib_worker_thread_barrier_release (vm);
    }
  bng_l2gw_group_t *g = pool_elt_at_index (gm->groups, gi);
  if (g->is_active == is_active)
    return 0;
  vlib_worker_thread_barrier_sync (vm);
  g->is_active = is_active;
  vlib_worker_thread_barrier_release (vm);
  if (!is_active)
    return 0;
  bng_l2gw_line_t *l;
  pool_foreach (l, gm->lines)
    {
      if (l->group_index == gi && l->has_client_mac)
	vec_add1 (gm->announce, l - gm->lines);
    }
  if (vec_len (gm->announce))
    vlib_process_signal_event (vm, gm->announce_process_node_index, 1, 0);
  return 0;
}

/* One RARP request (rfc903: hardware type 1, protocol 0x0800, opcode 3
 * "request reverse") from the client's MAC to the broadcast address,
 * with the line's handoff tags: what a learning switch moves the MAC
 * on, and what a host ignores. */
static u32
bng_l2gw_announce_buffer (vlib_main_t *vm, bng_l2gw_line_t *l)
{
  u32 bi;
  if (vlib_buffer_alloc (vm, &bi, 1) != 1)
    return ~0;
  vlib_buffer_t *b = vlib_get_buffer (vm, bi);
  u8 *p = vlib_buffer_get_current (b);
  clib_memset (p, 0xff, 6);
  clib_memcpy (p + 6, l->client_mac.bytes, 6);
  u8 *t = p + 12;
  if (l->handoff_n_tags >= 1)
    {
      *(u16 *) t = clib_host_to_net_u16 (l->handoff_outer_tpid);
      *(u16 *) (t + 2) = clib_host_to_net_u16 (l->handoff_outer);
      t += 4;
    }
  if (l->handoff_n_tags == 2)
    {
      *(u16 *) t = clib_host_to_net_u16 (ETHERNET_TYPE_VLAN);
      *(u16 *) (t + 2) = clib_host_to_net_u16 (l->handoff_inner);
      t += 4;
    }
  *(u16 *) t = clib_host_to_net_u16 (ETHERNET_TYPE_REVERSE_ARP);
  t += 2;
  *(u16 *) t = clib_host_to_net_u16 (1);
  *(u16 *) (t + 2) = clib_host_to_net_u16 (ETHERNET_TYPE_IP4);
  t[4] = 6;
  t[5] = 4;
  *(u16 *) (t + 6) = clib_host_to_net_u16 (3);
  clib_memcpy (t + 8, l->client_mac.bytes, 6);
  clib_memset (t + 14, 0, 4);
  clib_memcpy (t + 18, l->client_mac.bytes, 6);
  clib_memset (t + 24, 0, 4);
  b->current_length = (t + 28) - p;
  b->flags |= VLIB_BUFFER_TOTAL_LENGTH_VALID;
  /* RX is the interface it leaves through (plugins/CLAUDE.md: never ~0). */
  vnet_buffer (b)->sw_if_index[VLIB_RX] = l->handoff_sw_if_index;
  vnet_buffer (b)->sw_if_index[VLIB_TX] = l->handoff_sw_if_index;
  return bi;
}

static uword
bng_l2gw_announce_process (vlib_main_t *vm, vlib_node_runtime_t *rt,
			   vlib_frame_t *f)
{
  bng_l2gw_main_t *gm = &bng_l2gw_main;
  uword *event_data = 0;

  while (1)
    {
      if (vec_len (gm->announce) == 0)
	vlib_process_wait_for_event (vm);
      else
	vlib_process_wait_for_event_or_clock (vm, BNG_L2GW_ANNOUNCE_INTERVAL);
      vlib_process_get_events (vm, &event_data);
      vec_reset_length (event_data);

      u32 n = clib_min (vec_len (gm->announce), BNG_L2GW_ANNOUNCE_BATCH);
      if (n == 0)
	continue;
      vlib_frame_t *of =
	vlib_get_frame_to_node (vm, gm->interface_output_node_index);
      u32 *to = vlib_frame_vector_args (of);
      u32 i;
      for (i = 0; i < n; i++)
	{
	  u32 index = gm->announce[i];
	  /* Deleted, or its group gone backup, while it waited. */
	  if (pool_is_free_index (gm->lines, index))
	    continue;
	  bng_l2gw_line_t *l = pool_elt_at_index (gm->lines, index);
	  if (!l->has_client_mac || l->group_index == ~0 ||
	      !gm->groups[l->group_index].is_active)
	    continue;
	  u32 bi = bng_l2gw_announce_buffer (vm, l);
	  if (bi == ~0)
	    break; /* no buffer: this line and the rest wait for the next wake */
	  to[of->n_vectors++] = bi;
	}
      vec_delete (gm->announce, i, 0);
      if (of->n_vectors)
	vlib_put_frame_to_node (vm, gm->interface_output_node_index, of);
      else
	vlib_frame_free (vm, of);
    }
  return 0;
}

VLIB_REGISTER_NODE (bng_l2gw_announce_process_node) = {
  .function = bng_l2gw_announce_process,
  .type = VLIB_NODE_TYPE_PROCESS,
  .name = "bng-l2gw-announce-process",
};

static clib_error_t *
bng_l2gw_init (vlib_main_t *vm)
{
  bng_l2gw_main_t *gm = &bng_l2gw_main;
  gm->log_class = vlib_log_register_class ("bng_l2gw", 0);
  gm->group_by_name = hash_create_string (0, sizeof (uword));
  clib_bihash_init_8_8 (&gm->table, "bng-l2gw", 64 << 10, 64 << 20);
  gm->up.name = "bng-l2gw-up";
  gm->up.stat_segment_name = "/bng/l2gw/up";
  gm->down.name = "bng-l2gw-down";
  gm->down.stat_segment_name = "/bng/l2gw/down";
  gm->punt_next_arc = ~0;
  gm->announce_process_node_index = bng_l2gw_announce_process_node.index;
  return 0;
}

VLIB_INIT_FUNCTION (bng_l2gw_init);

/* The workers exist and the sibling plugins' nodes are registered. */
static clib_error_t *
bng_l2gw_main_loop_enter (vlib_main_t *vm)
{
  bng_l2gw_main_t *gm = &bng_l2gw_main;
  vlib_node_t *n;
  vec_validate_aligned (gm->per_thread, vlib_num_workers (),
			CLIB_CACHE_LINE_BYTES);
  n = vlib_get_node_by_name (vm, (u8 *) "bng-punt-shm-tx");
  if (n)
    gm->punt_next_arc = vlib_node_add_next (vm, bng_l2gw_input_node.index,
					    n->index);
  else
    vlib_log_warn (gm->log_class,
		   "bng_punt is not loaded: an armed tuple's frames drop");
  n = vlib_get_node_by_name (vm, (u8 *) "interface-output");
  gm->interface_output_node_index = n->index;
  gm->device_lines =
    vlib_get_plugin_symbol ("dpdk_plugin.so", "dpdk_spread_lines");
  return 0;
}

VLIB_MAIN_LOOP_ENTER_FUNCTION (bng_l2gw_main_loop_enter);

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "bng_l2gw: layer 2 wholesale lines",
};
