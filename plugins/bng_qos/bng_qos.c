/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * The policer pool, the owner rule, the CLI and init; the scheduler is
 * bng_qos_sched.c and the port trees are bng_qos_port.c. Everything
 * here is Context A: the pool and the
 * configs are written by the session plugins' binapi handlers, which
 * VPP runs under the worker barrier, and by the CLI, which takes it
 * (plugins/CLAUDE.md, context intersections).
 */

#include <vnet/vnet.h>
#include <vnet/plugin/plugin.h>
#include <vpp/app/version.h>
#include <vnet/interface/rx_queue_funcs.h>
#include <vnet/bonding/node.h>
#include <vlib/threads.h>

#include <bng_qos/bng_qos.h>

bng_qos_main_t bng_qos_main;

static int bng_qos_policer_check (const bng_qos_policer_cfg_t *cfg);
static int bng_qos_policer_set (u32 *index, const bng_qos_policer_cfg_t *cfg);
static void bng_qos_policer_free (u32 index);
static const bng_qos_policer_cfg_t *bng_qos_policer_config (u32 index);
static void bng_qos_policer_counters (u32 index,
				      vlib_counter_t c[NUM_POLICE_RESULTS]);
static u16 bng_qos_owner (u32 sw_if_index, u32 seed);

/* The one symbol a session plugin resolves (bng_qos.h,
 * bng_qos_get_main): exported past the plugin's hidden visibility,
 * as VPP's policer_get_main is. */
__clib_export bng_qos_main_t *
bng_qos_get_main_fn (void)
{
  return &bng_qos_main;
}

/* The policer plugin's action codes from ours (xlate.h's enum is not
 * the wire's order). */
static qos_action_type_en
vpp_action (u8 a)
{
  switch (a)
    {
    case BNG_QOS_ACTION_DROP:
      return QOS_ACTION_DROP;
    case BNG_QOS_ACTION_MARK_DSCP:
      return QOS_ACTION_MARK_AND_TRANSMIT;
    default:
      return QOS_ACTION_TRANSMIT;
    }
}

/*
 * The shape the type takes (ADR 0060 point 1; rfc2698 section 2: PIR at
 * or above CIR, both bursts above zero; the one-rate policer has one
 * rate and one burst). A field the type does not read must be zero, so
 * a caller never states a value that is silently ignored.
 */
static int
cfg_valid (const bng_qos_policer_cfg_t *cfg)
{
  for (int i = 0; i < NUM_POLICE_RESULTS; i++)
    {
      if (cfg->action[i] > BNG_QOS_ACTION_MARK_DSCP || cfg->dscp[i] > 63)
	return 0;
      if (cfg->action[i] != BNG_QOS_ACTION_MARK_DSCP && cfg->dscp[i] != 0)
	return 0;
    }
  if (cfg->cir_kbps == 0 || cfg->cb_bytes == 0)
    return 0;
  switch (cfg->type)
    {
    case BNG_QOS_POLICER_ONE_RATE_TWO_COLOR:
      return cfg->pir_kbps == 0 && cfg->eb_bytes == 0 &&
	     cfg->action[POLICE_EXCEED] == BNG_QOS_ACTION_TRANSMIT &&
	     cfg->dscp[POLICE_EXCEED] == 0;
    case BNG_QOS_POLICER_TWO_RATE_THREE_COLOR:
      return cfg->pir_kbps >= cfg->cir_kbps && cfg->eb_bytes != 0;
    default:
      return 0;
    }
}

static int
bng_qos_policer_check (const bng_qos_policer_cfg_t *cfg)
{
  bng_qos_main_t *qm = &bng_qos_main;
  if (cfg->type == BNG_QOS_POLICER_NONE)
    return 0;
  if (!qm->logical_2_physical)
    return VNET_API_ERROR_FEATURE_DISABLED;
  if (!cfg_valid (cfg))
    return VNET_API_ERROR_INVALID_VALUE;
  return 0;
}

static int
bng_qos_policer_set (u32 *index, const bng_qos_policer_cfg_t *cfg)
{
  bng_qos_main_t *qm = &bng_qos_main;
  qos_pol_cfg_params_st vpp_cfg;
  policer_t phys, *pol;
  u32 i = *index;
  int rv = bng_qos_policer_check (cfg);

  if (rv)
    return rv;
  if (cfg->type == BNG_QOS_POLICER_NONE)
    return VNET_API_ERROR_INVALID_VALUE;
  if (i != BNG_QOS_NO_POLICER)
    {
      if (pool_is_free_index (qm->policers, i))
	return VNET_API_ERROR_NO_SUCH_ENTRY;
      if (!memcmp (&qm->configs[i], cfg, sizeof (*cfg)))
	return 0;
    }
  else if (pool_elts (qm->policers) >= qm->max_policers)
    return VNET_API_ERROR_LIMIT_EXCEEDED;

  /* xlate.c's conversion (research/qos.md option 1): kbps and bytes,
   * 1r2c or 2r3c rfc2698, color-blind (QOS-30 and QOS-32's color-blind
   * branch; nothing precolors a subscriber's traffic). */
  clib_memset (&vpp_cfg, 0, sizeof (vpp_cfg));
  vpp_cfg.rate_type = QOS_RATE_KBPS;
  vpp_cfg.rnd_type = QOS_ROUND_TO_CLOSEST;
  vpp_cfg.rfc = cfg->type == BNG_QOS_POLICER_ONE_RATE_TWO_COLOR ?
		  QOS_POLICER_TYPE_1R2C :
		  QOS_POLICER_TYPE_2R3C_RFC_2698;
  vpp_cfg.color_aware = 0;
  vpp_cfg.rb.kbps.cir_kbps = cfg->cir_kbps;
  vpp_cfg.rb.kbps.eir_kbps = cfg->pir_kbps;
  vpp_cfg.rb.kbps.cb_bytes = cfg->cb_bytes;
  vpp_cfg.rb.kbps.eb_bytes = cfg->eb_bytes;
  vpp_cfg.conform_action.action_type = vpp_action (cfg->action[POLICE_CONFORM]);
  vpp_cfg.conform_action.dscp = cfg->dscp[POLICE_CONFORM];
  vpp_cfg.exceed_action.action_type = vpp_action (cfg->action[POLICE_EXCEED]);
  vpp_cfg.exceed_action.dscp = cfg->dscp[POLICE_EXCEED];
  vpp_cfg.violate_action.action_type = vpp_action (cfg->action[POLICE_VIOLATE]);
  vpp_cfg.violate_action.dscp = cfg->dscp[POLICE_VIOLATE];
  if (qm->logical_2_physical (&vpp_cfg, &phys))
    return VNET_API_ERROR_INVALID_VALUE;

  if (i == BNG_QOS_NO_POLICER)
    {
      pool_get_aligned_zero (qm->policers, pol, CLIB_CACHE_LINE_BYTES);
      i = pol - qm->policers;
      vec_validate (qm->configs, i);
      for (int c = 0; c < NUM_POLICE_RESULTS; c++)
	{
	  vlib_validate_combined_counter (&qm->counters[c], i);
	  vlib_zero_combined_counter (&qm->counters[c], i);
	}
      /* A new object starts full, so a session's first burst is its
       * burst (rfc2698 section 3: the buckets are initialized to the
       * burst sizes). */
      phys.current_bucket = phys.current_limit;
      phys.extended_bucket = phys.extended_limit;
      phys.last_update_time = bng_qos_time_now ();
      clib_memcpy_fast (pol, &phys, sizeof (*pol));
    }
  else
    {
      /*
       * The new shape in place (rule 12): the rate, scale, limits and
       * actions move to the live object; the buckets are kept, clamped
       * to the new limits, and last_update_time stays, so the owner's
       * next packet continues from the state it had and no worker sees
       * the object absent. The configuration fields are written one at
       * a time; the owner reads them per packet and any interleaving
       * meters one packet with a mix of the old and the new rate, which
       * the barrier the caller holds rules out anyway.
       */
      pol = pool_elt_at_index (qm->policers, i);
      pol->single_rate = phys.single_rate;
      pol->color_aware = phys.color_aware;
      pol->scale = phys.scale;
      for (int c = 0; c < NUM_POLICE_RESULTS; c++)
	{
	  pol->action[c] = phys.action[c];
	  pol->mark_dscp[c] = phys.mark_dscp[c];
	}
      pol->cir_tokens_per_period = phys.cir_tokens_per_period;
      pol->pir_tokens_per_period = phys.pir_tokens_per_period;
      pol->current_limit = phys.current_limit;
      pol->extended_limit = phys.extended_limit;
      pol->current_bucket = clib_min (pol->current_bucket, phys.current_limit);
      pol->extended_bucket = clib_min (pol->extended_bucket, phys.extended_limit);
    }
  qm->configs[i] = *cfg;
  *index = i;
  return 0;
}

static void
bng_qos_policer_free (u32 index)
{
  bng_qos_main_t *qm = &bng_qos_main;
  if (index == BNG_QOS_NO_POLICER || pool_is_free_index (qm->policers, index))
    return;
  for (int c = 0; c < NUM_POLICE_RESULTS; c++)
    vlib_zero_combined_counter (&qm->counters[c], index);
  clib_memset (&qm->configs[index], 0, sizeof (qm->configs[index]));
  pool_put_index (qm->policers, index);
}

static const bng_qos_policer_cfg_t *
bng_qos_policer_config (u32 index)
{
  bng_qos_main_t *qm = &bng_qos_main;
  if (index == BNG_QOS_NO_POLICER || pool_is_free_index (qm->policers, index))
    return 0;
  return &qm->configs[index];
}

static void
bng_qos_policer_counters (u32 index, vlib_counter_t c[NUM_POLICE_RESULTS])
{
  bng_qos_main_t *qm = &bng_qos_main;
  for (int i = 0; i < NUM_POLICE_RESULTS; i++)
    {
      c[i].packets = c[i].bytes = 0;
      if (index != BNG_QOS_NO_POLICER && !pool_is_free_index (qm->policers, index))
	vlib_get_combined_counter (&qm->counters[i], index, &c[i]);
    }
}

static int
serves_queues (vnet_main_t *vnm, const vnet_hw_interface_t *hw, u32 ti)
{
  u32 *qi;
  vec_foreach (qi, hw->rx_queue_indices)
    {
      vnet_hw_if_rx_queue_t *rxq = vnet_hw_if_get_rx_queue (vnm, *qi);
      if (rxq && rxq->thread_index == ti)
	return 1;
    }
  return 0;
}

/* Whether worker thread ti serves an RX queue of hw. A bond has no
 * queues of its own: its frames arrive on its members', so a worker
 * serves the bond when it serves one of them (osvbng ADR 0111 point
 * 9). Without this every owner on a bonded port fell to the second
 * candidate set, any worker of the node, and paid a handoff a worker
 * of the port would not. */
static int
serves_port (vnet_main_t *vnm, const vnet_hw_interface_t *hw, u32 ti)
{
  bond_if_t *bif = bond_get_bond_if_by_sw_if_index (hw->sw_if_index);
  u32 *member;

  if (!bif)
    return serves_queues (vnm, hw, ti);
  vec_foreach (member, bif->members)
    if (serves_queues (vnm, vnet_get_sup_hw_interface (vnm, *member), ti))
      return 1;
  return 0;
}

/* The NUMA node of the port: a bond is no device and has none of its
 * own, so its first member's stands for it. */
static u8
port_numa (vnet_main_t *vnm, const vnet_hw_interface_t *hw)
{
  bond_if_t *bif = bond_get_bond_if_by_sw_if_index (hw->sw_if_index);

  if (bif && vec_len (bif->members))
    return vnet_get_sup_hw_interface (vnm, bif->members[0])->numa_node;
  return hw->numa_node;
}

static u16
bng_qos_owner (u32 sw_if_index, u32 seed)
{
  bng_qos_main_t *qm = &bng_qos_main;
  vnet_main_t *vnm = qm->vnet_main;
  const vnet_hw_interface_t *hw;
  u32 n_workers = vlib_num_workers ();
  u32 n, k, ti;
  u8 numa;

  if (n_workers == 0)
    return 0;
  /* A subscriber with no access port (1.4: a session inside a tunnel
   * that is routed, bng_l2tp's LNS session) has no port to name the
   * candidates and no NUMA node to prefer: every worker, by the seed. */
  if (sw_if_index == BNG_QOS_NO_CIRCUIT)
    return 1 + seed % n_workers;
  hw = vnet_get_sup_hw_interface (vnm, sw_if_index);
  numa = port_numa (vnm, hw);
  /* Three candidate sets, the first that is not empty; a pass counts
   * and a pass picks, so nothing is allocated. */
  for (int set = 0; set < 3; set++)
    {
      n = 0;
      for (ti = 1; ti <= n_workers; ti++)
	{
	  int on_node = vlib_get_main_by_index (ti)->numa_node == numa;
	  if (set == 0 ? (on_node && serves_port (vnm, hw, ti)) :
	      set == 1 ? on_node :
			 1)
	    n++;
	}
      if (n == 0)
	continue;
      k = seed % n;
      for (ti = 1; ti <= n_workers; ti++)
	{
	  int on_node = vlib_get_main_by_index (ti)->numa_node == numa;
	  if (set == 0 ? (on_node && serves_port (vnm, hw, ti)) :
	      set == 1 ? on_node :
			 1)
	    {
	      if (k == 0)
		return ti;
	      k--;
	    }
	}
    }
  return 1; /* unreachable: set 2 holds every worker */
}

static u8 *
format_bng_qos_policer (u8 *s, va_list *args)
{
  u32 index = va_arg (*args, u32);
  const bng_qos_policer_cfg_t *c = bng_qos_policer_config (index);
  vlib_counter_t cnt[NUM_POLICE_RESULTS];
  static const char *types[] = { "none", "1r2c", "2r3c" };
  static const char *actions[] = { "transmit", "drop", "mark" };

  if (!c)
    return format (s, "[%u] free", index);
  bng_qos_policer_counters (index, cnt);
  s = format (s, "[%u] %s cir %u kbps cb %u bytes", index, types[c->type],
	      c->cir_kbps, c->cb_bytes);
  if (c->type == BNG_QOS_POLICER_TWO_RATE_THREE_COLOR)
    s = format (s, " pir %u kbps eb %u bytes", c->pir_kbps, c->eb_bytes);
  for (int i = 0; i < NUM_POLICE_RESULTS; i++)
    {
      s = format (s, "\n    %s: %s", i == 0 ? "conform" : i == 1 ? "exceed" : "violate",
		  actions[c->action[i]]);
      if (c->action[i] == BNG_QOS_ACTION_MARK_DSCP)
	s = format (s, " dscp %u", c->dscp[i]);
      s = format (s, ", %lu packets %lu bytes", cnt[i].packets, cnt[i].bytes);
    }
  return s;
}

static clib_error_t *
show_bng_qos_policers_fn (vlib_main_t *vm, unformat_input_t *input,
			  vlib_cli_command_t *cmd)
{
  bng_qos_main_t *qm = &bng_qos_main;
  policer_t *pol;

  vlib_cli_output (vm, "%u policer(s), conversion %s", pool_elts (qm->policers),
		   qm->logical_2_physical ? "loaded" : "absent");
  pool_foreach (pol, qm->policers)
    vlib_cli_output (vm, "%U", format_bng_qos_policer, pol - qm->policers);
  return 0;
}

VLIB_CLI_COMMAND (show_bng_qos_policers_command, static) = {
  .path = "show bng_qos policers",
  .short_help = "show bng_qos policers",
  .function = show_bng_qos_policers_fn,
};

static clib_error_t *
bng_qos_config (vlib_main_t *vm, unformat_input_t *input)
{
  bng_qos_main_t *qm = &bng_qos_main;
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "max-policers %u", &qm->max_policers))
	;
      else if (unformat (input, "max-schedulers %u", &qm->max_schedulers))
	;
      else if (unformat (input, "max-groups-per-port %u",
			 &qm->max_groups_per_port))
	;
      else
	return clib_error_return (0, "unknown input '%U'",
				  format_unformat_error, input);
    }
  return 0;
}

VLIB_CONFIG_FUNCTION (bng_qos_config, "bng_qos");

static clib_error_t *
bng_qos_init (vlib_main_t *vm)
{
  bng_qos_main_t *qm = &bng_qos_main;

  qm->vlib_main = vm;
  qm->vnet_main = vnet_get_main ();
  qm->log_class = vlib_log_register_class ("bng_qos", 0);
  if (qm->max_policers == 0)
    qm->max_policers = 2 * 65536;
  qm->counters[POLICE_CONFORM].name = "bng-qos-conform";
  qm->counters[POLICE_EXCEED].name = "bng-qos-exceed";
  qm->counters[POLICE_VIOLATE].name = "bng-qos-violate";
  qm->fn = (bng_qos_fns_t){
    .policer_check = bng_qos_policer_check,
    .policer_set = bng_qos_policer_set,
    .policer_free = bng_qos_policer_free,
    .policer_config = bng_qos_policer_config,
    .policer_counters = bng_qos_policer_counters,
    .owner = bng_qos_owner,
  };
  bng_qos_sched_init (qm);
  bng_qos_port_init (qm);
  /* The policer plugin's conversion is the one place the kbps-and-bytes
   * vocabulary becomes tokens per period (research/qos.md option 1);
   * without that plugin this one advertises nothing and refuses every
   * set, rather than carrying a copy of the arithmetic. */
  qm->logical_2_physical =
    vlib_get_plugin_symbol ("policer_plugin.so", "pol_logical_2_physical");
  if (!qm->logical_2_physical)
    vlib_log_warn (qm->log_class,
		   "policer_plugin.so is not loaded: no policer can be set");
  else
    vlib_log_notice (qm->log_class, "ready: up to %u policers, %u schedulers",
		     qm->max_policers, qm->max_schedulers);
  return 0;
}

VLIB_INIT_FUNCTION (bng_qos_init);

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description =
    "bng_qos: per-subscriber policers, class schedulers, port trees and the "
    "owner worker rule",
};
