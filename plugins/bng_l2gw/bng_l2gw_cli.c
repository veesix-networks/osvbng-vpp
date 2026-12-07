/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * The CLI: the same calls the binapi makes (lines, armings, a group's
 * state), for the perf rig and an operator by hand, and the lines with
 * their counters. Context A.
 */

#include <vnet/vnet.h>
#include <vnet/ethernet/ethernet.h>

#include <bng_l2gw/bng_l2gw.h>

static clib_error_t *
bng_l2gw_line_command_fn (vlib_main_t *vm, unformat_input_t *input,
			  vlib_cli_command_t *cmd)
{
  vnet_main_t *vnm = vnet_get_main ();
  bng_l2gw_line_t l = { .access_sw_if_index = ~0, .handoff_sw_if_index = ~0,
			.access_outer_tpid = ETHERNET_TYPE_VLAN,
			.handoff_outer_tpid = ETHERNET_TYPE_VLAN };
  u8 group[BNG_L2GW_NAME_LEN] = {};
  u8 *g = 0;
  u32 outer = 0, last = 0, inner = 0, hout = 0, hin = 0, index;
  int is_del = 0, rv;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "del"))
	is_del = 1;
      else if (unformat (input, "%U", unformat_vnet_sw_interface, vnm,
			 &l.access_sw_if_index))
	;
      else if (unformat (input, "outer %u", &outer))
	;
      else if (unformat (input, "last %u", &last))
	;
      else if (unformat (input, "inner %u", &inner))
	;
      else if (unformat (input, "transparent"))
	l.transparent = 1;
      else if (unformat (input, "handoff %U", unformat_vnet_sw_interface,
			 vnm, &l.handoff_sw_if_index))
	;
      else if (unformat (input, "handoff-outer %u", &hout))
	l.handoff_n_tags = l.handoff_n_tags ? l.handoff_n_tags : 1;
      else if (unformat (input, "handoff-inner %u", &hin))
	l.handoff_n_tags = 2;
      else if (unformat (input, "group %s", &g))
	;
      else if (unformat (input, "client-mac %U", unformat_mac_address_t,
			 &l.client_mac))
	l.has_client_mac = 1;
      else
	return clib_error_return (0, "unknown input '%U'",
				  format_unformat_error, input);
    }
  if (l.access_sw_if_index == ~0 || outer == 0)
    return clib_error_return (0, "an access interface and an outer VLAN");
  if (is_del)
    {
      rv = bng_l2gw_line_del (l.access_sw_if_index, outer,
			      l.transparent ? 0 : inner, l.transparent);
      vec_free (g);
      return rv ? clib_error_return (0, "line delete: %d", rv) : 0;
    }
  if (l.handoff_sw_if_index == ~0)
    return clib_error_return (0, "a handoff interface");
  if (g)
    clib_memcpy (group, g, clib_min (vec_len (g), BNG_L2GW_NAME_LEN - 1));
  vec_free (g);
  l.access_outer_first = outer;
  l.access_outer_last = last ? last : outer;
  l.access_inner = l.transparent ? 0 : inner;
  l.handoff_outer = hout;
  l.handoff_inner = hin;
  rv = bng_l2gw_line_add (&l, group, &index);
  if (rv)
    return clib_error_return (0, "line add: %d", rv);
  vlib_cli_output (vm, "line %u", index);
  return 0;
}

VLIB_CLI_COMMAND (bng_l2gw_line_command, static) = {
  .path = "bng_l2gw line",
  .short_help = "bng_l2gw line [del] <access-if> outer <n> [last <n>] "
		"[inner <n>] [transparent] handoff <if> [handoff-outer <n>] "
		"[handoff-inner <n>] [group <name>] [client-mac <mac>]",
  .function = bng_l2gw_line_command_fn,
};

static clib_error_t *
bng_l2gw_arm_command_fn (vlib_main_t *vm, unformat_input_t *input,
			 vlib_cli_command_t *cmd)
{
  vnet_main_t *vnm = vnet_get_main ();
  bng_l2gw_arm_t a = { .sw_if_index = ~0 };
  u32 first = 0, last = 0;
  int is_del = 0, rv;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "del"))
	is_del = 1;
      else if (unformat (input, "%U", unformat_vnet_sw_interface, vnm,
			 &a.sw_if_index))
	;
      else if (unformat (input, "outer %u", &first))
	;
      else if (unformat (input, "last %u", &last))
	;
      else if (unformat (input, "two-tags"))
	a.two_tags = 1;
      else if (unformat (input, "dhcp"))
	a.mode = BNG_L2GW_MODE_DHCP;
      else if (unformat (input, "packet"))
	a.mode = BNG_L2GW_MODE_PACKET;
      else
	return clib_error_return (0, "unknown input '%U'",
				  format_unformat_error, input);
    }
  if (a.sw_if_index == ~0 || first == 0)
    return clib_error_return (0, "an interface and an outer VLAN");
  a.outer_first = first;
  a.outer_last = last ? last : first;
  rv = bng_l2gw_arm_add_del (&a, !is_del);
  return rv ? clib_error_return (0, "arm: %d", rv) : 0;
}

VLIB_CLI_COMMAND (bng_l2gw_arm_command, static) = {
  .path = "bng_l2gw arm",
  .short_help = "bng_l2gw arm [del] <if> outer <n> [last <n>] [two-tags] "
		"dhcp|packet",
  .function = bng_l2gw_arm_command_fn,
};

static clib_error_t *
bng_l2gw_group_command_fn (vlib_main_t *vm, unformat_input_t *input,
			   vlib_cli_command_t *cmd)
{
  u8 name[BNG_L2GW_NAME_LEN] = {};
  u8 *n = 0;
  int active = -1, rv;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "active"))
	active = 1;
      else if (unformat (input, "backup"))
	active = 0;
      else if (!n && unformat (input, "%s", &n))
	;
      else
	return clib_error_return (0, "unknown input '%U'",
				  format_unformat_error, input);
    }
  if (!n || active < 0)
    return clib_error_return (0, "a group name and active or backup");
  clib_memcpy (name, n, clib_min (vec_len (n), BNG_L2GW_NAME_LEN - 1));
  vec_free (n);
  rv = bng_l2gw_group_set (name, active);
  return rv ? clib_error_return (0, "group: %d", rv) : 0;
}

VLIB_CLI_COMMAND (bng_l2gw_group_command, static) = {
  .path = "bng_l2gw group",
  .short_help = "bng_l2gw group <name> active|backup",
  .function = bng_l2gw_group_command_fn,
};

static clib_error_t *
show_bng_l2gw_command_fn (vlib_main_t *vm, unformat_input_t *input,
			  vlib_cli_command_t *cmd)
{
  bng_l2gw_main_t *gm = &bng_l2gw_main;
  vnet_main_t *vnm = vnet_get_main ();
  bng_l2gw_line_t *l;
  bng_l2gw_arm_t *a;
  vlib_counter_t up, down;

  vlib_cli_output (vm, "%u line(s), %u arming(s)", pool_elts (gm->lines),
		   pool_elts (gm->arms));
  pool_foreach (l, gm->lines)
    {
      u32 i = l - gm->lines;
      vlib_get_combined_counter (&gm->up, i, &up);
      vlib_get_combined_counter (&gm->down, i, &down);
      vlib_cli_output (
	vm,
	"[%u] %U %u-%u.%u%s -> %U %u tag(s) %u.%u group %s%s up %llu/%llu "
	"down %llu/%llu",
	i, format_vnet_sw_if_index_name, vnm, l->access_sw_if_index,
	l->access_outer_first, l->access_outer_last, l->access_inner,
	l->transparent ? " transparent" : "", format_vnet_sw_if_index_name,
	vnm, l->handoff_sw_if_index, l->handoff_n_tags, l->handoff_outer,
	l->handoff_inner,
	l->group_index == ~0 ? (u8 *) "-" :
			       gm->groups[l->group_index].name,
	l->group_index != ~0 && !gm->groups[l->group_index].is_active ?
	  " (backup)" :
	  "",
	up.packets, up.bytes, down.packets, down.bytes);
    }
  pool_foreach (a, gm->arms)
    {
      vlib_cli_output (vm, "arm %U %u-%u %s%s", format_vnet_sw_if_index_name,
		       vnm, a->sw_if_index, a->outer_first, a->outer_last,
		       a->mode == BNG_L2GW_MODE_DHCP ? "dhcp" : "packet",
		       a->two_tags ? " two-tags" : "");
    }
  return 0;
}

VLIB_CLI_COMMAND (show_bng_l2gw_command, static) = {
  .path = "show bng_l2gw",
  .short_help = "show bng_l2gw",
  .function = show_bng_l2gw_command_fn,
};
