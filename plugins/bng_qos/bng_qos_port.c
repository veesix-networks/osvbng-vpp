/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * The port trees (osvbng ADR 0060 point 5; context/design/qos.md, "The
 * port tree"; TR-101 5.2 R-196 to R-203): a tree per access port with
 * the port as the root, S-VLAN groups as the middle tier and the
 * subscribers' schedulers as the leaves, one owner worker per tree.
 * Everything here is Context A under the barrier: the trees are set
 * and deleted by this plugin's own binapi and read by the owner from
 * the dequeue node (bng_qos_sched.c), which walks them.
 *
 * A tree appearing on a port with schedulers moves them to the tree's
 * owner with their queued packets, and a tree going moves them home:
 * every worker is stopped while the rings are relinked, so nothing is
 * lost and no session is touched (the design doc's deviation from the
 * issue's entity-disruptive classification). The walks over the
 * scheduler pool are bounded by max-schedulers and run once per tree
 * change, the one-shot configuration change plugins/CLAUDE.md allows.
 */

#include <vnet/vnet.h>
#include <vnet/plugin/plugin.h>
#include <vlib/threads.h>

#include <bng_qos/bng_qos.h>

#define BNG_QOS_N_VLANS 4096

bng_qos_port_t *
bng_qos_port_of (u32 sw_if_index)
{
  bng_qos_main_t *qm = &bng_qos_main;
  u32 pi;
  if (sw_if_index >= vec_len (qm->port_by_sw_if_index))
    return 0;
  pi = qm->port_by_sw_if_index[sw_if_index];
  if (pi == BNG_QOS_NO_PORT)
    return 0;
  return pool_elt_at_index (qm->ports, pi);
}

/* Whether a scheduler holds any packet: what decides if an attach or
 * a detach touches the rings. */
static int
sched_has_packets (const bng_qos_sched_t *s)
{
  return s->q[0].head != ~0 || s->q[1].head != ~0 || s->q[2].head != ~0 ||
	 s->q[3].head != ~0;
}

void
bng_qos_sched_attach (bng_qos_main_t *qm, bng_qos_sched_t *s, u32 index,
		      bng_qos_port_t *p)
{
  u16 gi = s->svid ? p->group_by_svid[s->svid] : BNG_QOS_NO_GROUP16;

  s->port = p - qm->ports;
  s->group = gi == BNG_QOS_NO_GROUP16 ? BNG_QOS_NO_GROUP : gi;
  s->deficit = 0;
  s->next_active = s->prev_active = ~0;
  p->attached++;
  if (s->group != BNG_QOS_NO_GROUP)
    p->groups[s->group].attached++;
  if (sched_has_packets (s))
    bng_qos_tree_activate (qm, s, index, p->owner);
}

void
bng_qos_sched_detach (bng_qos_main_t *qm, bng_qos_sched_t *s, u32 index)
{
  bng_qos_port_t *p = pool_elt_at_index (qm->ports, s->port);
  u32 child = index;

  if (s->next_active != ~0)
    {
      /* Off its ring, and the rings above it when they empty: the
       * reverse of the enqueue's cascade. */
      if (s->group != BNG_QOS_NO_GROUP)
	{
	  bng_qos_group_t *g = &p->groups[s->group];
	  bng_qos_sched_ring_unlink (qm, &g->active_head, index);
	  if (g->active_head != ~0)
	    goto detached;
	  g->deficit = 0;
	  g->credited = 0;
	  child = s->group | BNG_QOS_CHILD_GROUP;
	}
      bng_qos_child_ring_unlink (qm, p, child);
      p->credited = 0;
      if (p->active_head == ~0)
	bng_qos_port_ring_unlink (
	  qm, &qm->per_thread[p->owner].active_port_head, s->port);
    }
detached:
  if (s->group != BNG_QOS_NO_GROUP)
    p->groups[s->group].attached--;
  p->attached--;
  s->port = BNG_QOS_NO_PORT;
  s->group = BNG_QOS_NO_GROUP;
  s->deficit = 0;
}

void
bng_qos_sched_move (bng_qos_main_t *qm, bng_qos_sched_t *s, u32 index,
		    u16 owner)
{
  u16 old = s->owner;
  ASSERT (s->port == BNG_QOS_NO_PORT);
  /* Off the flat ring first, whether or not the owner changes: the
   * caller attaches it to a tree or re-inserts it, and the link pair
   * is about to be reused (the first rig run left the flat ring's
   * head pointing into a group's ring). */
  if (s->next_active != ~0)
    bng_qos_sched_ring_unlink (qm, &qm->per_thread[old].active_head, index);
  if (old == owner)
    return;
  s->owner = owner;
  qm->per_thread[old].n_owned--;
  qm->per_thread[owner].n_owned++;
  bng_qos_dequeue_state_follow (qm, old);
  bng_qos_dequeue_state_follow (qm, owner);
}

/*
 * A session's owner moved (osvbng ADR 0062 point 5: its IPv4 address
 * landed after the add and re-seeded the choice): its scheduler
 * follows when it runs on the session's owner, which is a scheduler
 * on no port tree; one on a tree is the tree's owner's already (ADR
 * 0060 point 5) and stays. The home follows too, so a tree leaving
 * the port later releases the scheduler to the new owner, not the
 * old. Under the barrier, like the session change that calls it.
 */
void
bng_qos_sched_rehome (u32 index, u16 owner)
{
  bng_qos_main_t *qm = &bng_qos_main;
  bng_qos_sched_t *s;
  if (index == BNG_QOS_NO_SCHED || pool_is_free_index (qm->scheds, index) ||
      owner >= vec_len (qm->per_thread))
    return;
  s = pool_elt_at_index (qm->scheds, index);
  s->home = owner;
  if (s->port != BNG_QOS_NO_PORT || s->owner == owner)
    return;
  bng_qos_sched_move (qm, s, index, owner);
  if (sched_has_packets (s))
    bng_qos_sched_ring_insert (qm, &qm->per_thread[owner].active_head, index);
}

/* Every scheduler of a port onto the tree's owner and into the tree,
 * or back home and onto the home's flat ring. */
static void
port_gather (bng_qos_main_t *qm, bng_qos_port_t *p)
{
  bng_qos_sched_t *s;
  pool_foreach (s, qm->scheds)
    {
      if (s->port_sw_if_index != p->sw_if_index)
	continue;
      bng_qos_sched_move (qm, s, s - qm->scheds, p->owner);
      bng_qos_sched_attach (qm, s, s - qm->scheds, p);
    }
}

static void
port_release (bng_qos_main_t *qm, bng_qos_port_t *p)
{
  bng_qos_sched_t *s;
  pool_foreach (s, qm->scheds)
    {
      u32 index = s - qm->scheds;
      if (s->port_sw_if_index != p->sw_if_index)
	continue;
      if (s->port != BNG_QOS_NO_PORT)
	bng_qos_sched_detach (qm, s, index);
      bng_qos_sched_move (qm, s, index, s->home);
      if (sched_has_packets (s))
	bng_qos_sched_ring_insert (qm, &qm->per_thread[s->home].active_head,
				   index);
    }
}

/*
 * The shape a tree takes: a rate and a burst above zero, groups within
 * the advertised bound, each with one to BNG_QOS_MAX_RANGES ranges of
 * 1 to 4094 in order, a rate at or below the port's with a burst or
 * neither, a weight above zero, and no S-VID in two groups. The map of
 * S-VID to group is built on the way and kept by the caller.
 */
static int
port_cfg_valid (bng_qos_main_t *qm, const bng_qos_port_cfg_t *cfg,
		const bng_qos_group_cfg_t *groups, u16 *map)
{
  if (cfg->rate_kbps == 0 || cfg->burst_bytes == 0 ||
      cfg->burst_bytes > 0x7fffffff)
    return VNET_API_ERROR_INVALID_VALUE;
  if (cfg->n_groups > qm->max_groups_per_port)
    return VNET_API_ERROR_LIMIT_EXCEEDED;
  for (u32 v = 0; v < BNG_QOS_N_VLANS; v++)
    map[v] = BNG_QOS_NO_GROUP16;
  for (u32 gi = 0; gi < cfg->n_groups; gi++)
    {
      const bng_qos_group_cfg_t *g = &groups[gi];
      if (g->n_ranges == 0 || g->n_ranges > BNG_QOS_MAX_RANGES || g->weight == 0)
	return VNET_API_ERROR_INVALID_VALUE;
      if ((g->rate_kbps == 0) != (g->burst_bytes == 0))
	return VNET_API_ERROR_INVALID_VALUE;
      if (g->rate_kbps > cfg->rate_kbps || g->burst_bytes > 0x7fffffff)
	return VNET_API_ERROR_INVALID_VALUE;
      for (u32 r = 0; r < g->n_ranges; r++)
	{
	  if (g->ranges[r].low == 0 || g->ranges[r].low > g->ranges[r].high ||
	      g->ranges[r].high >= BNG_QOS_N_VLANS)
	    return VNET_API_ERROR_INVALID_VALUE;
	  for (u32 v = g->ranges[r].low; v <= g->ranges[r].high; v++)
	    {
	      if (map[v] != BNG_QOS_NO_GROUP16)
		return VNET_API_ERROR_VALUE_EXIST;
	      map[v] = gi;
	    }
	}
    }
  return 0;
}

static int
port_cfg_equal (const bng_qos_port_t *p, const bng_qos_port_cfg_t *cfg,
		const bng_qos_group_cfg_t *groups)
{
  if (memcmp (&p->cfg, cfg, sizeof (*cfg)))
    return 0;
  for (u32 gi = 0; gi < cfg->n_groups; gi++)
    if (memcmp (&p->groups[gi].cfg, &groups[gi], sizeof (groups[gi])))
      return 0;
  return 1;
}

/* The groups from the message, fresh: each bucket full, the deficits
 * at zero, the quantum its weight over the port's smallest (the
 * weights are ratios, design/qos.md) in units of a millisecond of the
 * port's rate, at least the port's largest frame: a weight-1 group's
 * turn is a millisecond of the port, the subscriber tier's rule, so
 * the per-turn cost of re-entering the group's tier is paid once per
 * millisecond of a fast port (a single frame per turn made it a third
 * of the dequeue's clocks on the rig), and a slow port's turn stays
 * short enough for a group's own bucket to fill it (eight 9 kB frames
 * per unit on an 8 Mbit/s rig port made a 162 ms turn a 16 kB bucket
 * could not cover, and the shares followed the buckets, 55/22/22 for
 * weights 2/1/1). */
static void
port_build_groups (bng_qos_main_t *qm, bng_qos_port_t *p,
		   const bng_qos_port_cfg_t *cfg,
		   const bng_qos_group_cfg_t *groups)
{
  vlib_main_t *vm = qm->vlib_main;
  u32 weight_min = ~0;
  u32 unit = clib_max (cfg->rate_kbps / 8, p->maxpacket);

  vec_free (p->groups);
  for (u32 gi = 0; gi < cfg->n_groups; gi++)
    weight_min = clib_min (weight_min, groups[gi].weight);
  p->weight_min = cfg->n_groups ? weight_min : 1;
  if (cfg->n_groups)
    vec_validate_aligned (p->groups, cfg->n_groups - 1, CLIB_CACHE_LINE_BYTES);
  for (u32 gi = 0; gi < cfg->n_groups; gi++)
    {
      bng_qos_group_t *g = &p->groups[gi];
      clib_memset (g, 0, sizeof (*g));
      g->cfg = groups[gi];
      g->next = g->prev = ~0;
      g->active_head = ~0;
      g->shaped = groups[gi].rate_kbps != 0;
      g->quantum = (u64) unit * groups[gi].weight / p->weight_min;
      if (g->shaped)
	{
	  bng_qos_shaper_start (&g->shaper, groups[gi].burst_bytes);
	  bng_qos_shaper_configure (vm, &g->shaper, groups[gi].rate_kbps,
				    groups[gi].burst_bytes);
	}
    }
}

/* The largest frame the port carries, the DRR unit: the hardware
 * interface's, or an untagged 1500 byte frame with two tags when the
 * driver states none. */
static u32
port_maxpacket (vnet_main_t *vnm, u32 sw_if_index)
{
  vnet_hw_interface_t *hw = vnet_get_sup_hw_interface (vnm, sw_if_index);
  return hw->max_frame_size ? hw->max_frame_size : 1522;
}

int
bng_qos_port_set (u32 sw_if_index, const bng_qos_port_cfg_t *cfg,
		  const bng_qos_group_cfg_t *groups)
{
  bng_qos_main_t *qm = &bng_qos_main;
  vlib_main_t *vm = qm->vlib_main;
  vnet_main_t *vnm = qm->vnet_main;
  vnet_sw_interface_t *sw = vnet_get_sw_interface_or_null (vnm, sw_if_index);
  bng_qos_port_t *p;
  u16 *map;
  int rv;

  /* The tree is keyed by the port the frames leave on: the hardware
   * interface, never a sub-interface (the circuit's rewrite carries
   * the tags, bng_ipoe and bng_pppoe). */
  if (!sw || sw->type != VNET_SW_INTERFACE_TYPE_HARDWARE)
    return VNET_API_ERROR_INVALID_SW_IF_INDEX;
  map = clib_mem_alloc (BNG_QOS_N_VLANS * sizeof (map[0]));
  if ((rv = port_cfg_valid (qm, cfg, groups, map)))
    {
      clib_mem_free (map);
      return rv;
    }
  p = bng_qos_port_of (sw_if_index);
  if (p && port_cfg_equal (p, cfg, groups))
    {
      clib_mem_free (map);
      return 0;
    }
  if (p)
    {
      /* The new shape in place (rule 12): the port's bucket keeps its
       * tokens, clamped; the groups are rebuilt and the port's
       * schedulers re-attached by S-VID, their queues untouched. */
      port_release (qm, p);
      clib_mem_free (p->group_by_svid);
      p->group_by_svid = map;
      p->cfg = *cfg;
      bng_qos_shaper_configure (vm, &p->shaper, cfg->rate_kbps, cfg->burst_bytes);
      port_build_groups (qm, p, cfg, groups);
      p->active_head = ~0;
      p->credited = 0;
      port_gather (qm, p);
      return 0;
    }
  pool_get_aligned_zero (qm->ports, p, CLIB_CACHE_LINE_BYTES);
  p->sw_if_index = sw_if_index;
  p->next_active = p->prev_active = ~0;
  p->active_head = ~0;
  p->group_by_svid = map;
  p->cfg = *cfg;
  p->maxpacket = port_maxpacket (vnm, sw_if_index);
  /* The owner (ADR 0060 point 5): the owner rule of point 3 on the
   * port, the tree's index as the seed so several ports' trees spread
   * over the port's candidate workers. */
  p->owner = qm->fn.owner (sw_if_index, p - qm->ports);
  bng_qos_shaper_start (&p->shaper, cfg->burst_bytes);
  bng_qos_shaper_configure (vm, &p->shaper, cfg->rate_kbps, cfg->burst_bytes);
  port_build_groups (qm, p, cfg, groups);
  vec_validate_init_empty (qm->port_by_sw_if_index, sw_if_index, BNG_QOS_NO_PORT);
  qm->port_by_sw_if_index[sw_if_index] = p - qm->ports;
  vec_validate_init_empty (qm->port_owner_by_sw_if_index, sw_if_index,
			   BNG_QOS_NO_OWNER);
  qm->port_owner_by_sw_if_index[sw_if_index] = p->owner;
  port_gather (qm, p);
  return 0;
}

int
bng_qos_port_del (u32 sw_if_index)
{
  bng_qos_main_t *qm = &bng_qos_main;
  bng_qos_port_t *p = bng_qos_port_of (sw_if_index);

  if (!p)
    return 0;
  /* The owner table first: no encap node sends a packet toward a tree
   * that is going (every worker is stopped anyway, under the barrier;
   * the order is for the reader). */
  qm->port_owner_by_sw_if_index[sw_if_index] = BNG_QOS_NO_OWNER;
  port_release (qm, p);
  ASSERT (p->attached == 0 && p->active_head == ~0 && p->next_active == ~0);
  qm->port_by_sw_if_index[sw_if_index] = BNG_QOS_NO_PORT;
  vec_free (p->groups);
  clib_mem_free (p->group_by_svid);
  clib_memset (p, 0, sizeof (*p));
  pool_put (qm->ports, p);
  return 0;
}

static u8 *
format_bng_qos_port (u8 *s, va_list *args)
{
  bng_qos_main_t *qm = &bng_qos_main;
  u32 index = va_arg (*args, u32);
  bng_qos_port_t *p = pool_elt_at_index (qm->ports, index);

  s = format (s,
	      "[%u] %U rate %u kbps burst %u bytes, owner thread %u, tokens %ld, "
	      "%u scheduler(s) attached%s, dequeued %lu/%lu",
	      index, format_vnet_sw_if_index_name, qm->vnet_main, p->sw_if_index,
	      p->cfg.rate_kbps, p->cfg.burst_bytes, p->owner,
	      (i64) (p->shaper.tokens >> 32), p->attached,
	      p->active_head != ~0 ? ", active" : "", p->dequeued_packets,
	      p->dequeued_bytes);
  for (u32 gi = 0; gi < vec_len (p->groups); gi++)
    {
      bng_qos_group_t *g = &p->groups[gi];
      s = format (s, "\n    group %u: svids", gi);
      for (u32 r = 0; r < g->cfg.n_ranges; r++)
	{
	  if (g->cfg.ranges[r].low == g->cfg.ranges[r].high)
	    s = format (s, " %u", g->cfg.ranges[r].low);
	  else
	    s = format (s, " %u-%u", g->cfg.ranges[r].low, g->cfg.ranges[r].high);
	}
      if (g->shaped)
	s = format (s, ", rate %u kbps burst %u bytes, tokens %ld", g->cfg.rate_kbps,
		    g->cfg.burst_bytes, (i64) (g->shaper.tokens >> 32));
      else
	s = format (s, ", no rate");
      s = format (s,
		  ", weight %u (quantum %u bytes), deficit %ld, %u attached%s, "
		  "dequeued %lu/%lu",
		  g->cfg.weight, g->quantum, g->deficit, g->attached,
		  g->next != ~0 ? ", active" : "", g->dequeued_packets,
		  g->dequeued_bytes);
    }
  return s;
}

static clib_error_t *
show_bng_qos_ports_fn (vlib_main_t *vm, unformat_input_t *input,
		       vlib_cli_command_t *cmd)
{
  bng_qos_main_t *qm = &bng_qos_main;
  bng_qos_port_t *p;

  vlib_cli_output (vm, "%u port tree(s)", pool_elts (qm->ports));
  pool_foreach (p, qm->ports)
    vlib_cli_output (vm, "%U", format_bng_qos_port, p - qm->ports);
  return 0;
}

VLIB_CLI_COMMAND (show_bng_qos_ports_command, static) = {
  .path = "show bng_qos ports",
  .short_help = "show bng_qos ports",
  .function = show_bng_qos_ports_fn,
};

/* The CLI form of a tree, for the perf rig and a hand on a lab:
 * bng_qos port <if> rate <kbps> burst <bytes> [group <lo>[-<hi>] ...
 * weight <w> [rate <kbps> burst <bytes>]] ..., or bng_qos port <if> del.
 * One group per "group" word, its ranges before its weight. */
static clib_error_t *
bng_qos_port_command_fn (vlib_main_t *vm, unformat_input_t *input,
			 vlib_cli_command_t *cmd)
{
  bng_qos_main_t *qm = &bng_qos_main;
  bng_qos_port_cfg_t cfg = { 0 };
  bng_qos_group_cfg_t *groups = 0, *g = 0;
  u32 sw_if_index = ~0, lo, hi;
  int del = 0, rv;

  if (!unformat (input, "%U", unformat_vnet_sw_interface, qm->vnet_main,
		 &sw_if_index))
    return clib_error_return (0, "interface expected");
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "del"))
	del = 1;
      else if (unformat (input, "group"))
	{
	  vec_add2 (groups, g, 1);
	  clib_memset (g, 0, sizeof (*g));
	}
      else if (g && unformat (input, "weight %u", &g->weight))
	;
      else if (g && unformat (input, "rate %u", &g->rate_kbps))
	;
      else if (g && unformat (input, "burst %u", &g->burst_bytes))
	;
      else if (g && unformat (input, "%u-%u", &lo, &hi))
	{
	  if (g->n_ranges >= BNG_QOS_MAX_RANGES)
	    return clib_error_return (0, "too many ranges");
	  g->ranges[g->n_ranges].low = lo;
	  g->ranges[g->n_ranges].high = hi;
	  g->n_ranges++;
	}
      else if (g && unformat (input, "%u", &lo))
	{
	  if (g->n_ranges >= BNG_QOS_MAX_RANGES)
	    return clib_error_return (0, "too many ranges");
	  g->ranges[g->n_ranges].low = g->ranges[g->n_ranges].high = lo;
	  g->n_ranges++;
	}
      else if (unformat (input, "rate %u", &cfg.rate_kbps))
	;
      else if (unformat (input, "burst %u", &cfg.burst_bytes))
	;
      else
	return clib_error_return (0, "unknown input '%U'",
				  format_unformat_error, input);
    }
  cfg.n_groups = vec_len (groups);
  /* The binapi handlers run under the barrier; the CLI takes it here
   * (the trees and the rings are the owner workers' per packet). */
  vlib_worker_thread_barrier_sync (vm);
  rv = del ? bng_qos_port_del (sw_if_index) :
	     bng_qos_port_set (sw_if_index, &cfg, groups);
  vlib_worker_thread_barrier_release (vm);
  vec_free (groups);
  if (rv)
    return clib_error_return (0, "refused: %d", rv);
  return 0;
}

VLIB_CLI_COMMAND (bng_qos_port_command, static) = {
  .path = "bng_qos port",
  .short_help = "bng_qos port <interface> rate <kbps> burst <bytes> "
		"[group <svid>|<lo>-<hi> ... weight <w> [rate <kbps> burst "
		"<bytes>]] ... | del",
  .function = bng_qos_port_command_fn,
};

void
bng_qos_port_init (bng_qos_main_t *qm)
{
  if (qm->max_groups_per_port == 0)
    qm->max_groups_per_port = 256;
}
