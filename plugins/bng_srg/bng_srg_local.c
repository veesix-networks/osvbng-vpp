/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * A group's local addresses (1.6): addresses the group owns in a FIB
 * table whatever its state. Each is a receive entry for the host
 * prefix in that table, from this plugin's own FIB source, so the
 * member accepts packets addressed to it and VPP's own responders and
 * any plugin that terminates on it source from it. Nothing here reads
 * the group's state: which member attracts the traffic is the routing
 * stack's advertisement, a decision above this API (TR-459 4.4 leaves
 * tunnel endpoints for further study; osvbng ADR 0069 point 2).
 *
 * Context A only. The FIB serialises its own updates against the
 * workers; the list on the group is read by the main thread alone.
 */

#include <vnet/vnet.h>
#include <vnet/fib/fib_table.h>
#include <vnet/fib/fib_source.h>
#include <bng_srg/bng_srg.h>

static void
local_prefix (const bng_srg_local_address_t *la, fib_prefix_t *pfx)
{
  clib_memset (pfx, 0, sizeof (*pfx));
  pfx->fp_proto = la->is_ip6 ? FIB_PROTOCOL_IP6 : FIB_PROTOCOL_IP4;
  pfx->fp_len = la->is_ip6 ? 128 : 32;
  pfx->fp_addr = la->address;
}

static void
local_entry_del (bng_srg_main_t *sm, const bng_srg_local_address_t *la)
{
  fib_prefix_t pfx;
  local_prefix (la, &pfx);
  fib_table_entry_delete (la->fib_index, &pfx, sm->fib_source);
  fib_table_unlock (la->fib_index, pfx.fp_proto, sm->fib_source);
}

static int
local_same (const bng_srg_local_address_t *la, u32 table_id,
	    const ip46_address_t *addr, u8 is_ip6)
{
  return la->table_id == table_id && la->is_ip6 == is_ip6 &&
	 ip46_address_is_equal (&la->address, addr);
}

int
bng_srg_local_address_add_del (u8 *name, u32 table_id,
			       const ip46_address_t *addr, u8 is_ip6,
			       u8 is_add)
{
  bng_srg_main_t *sm = &bng_srg_main;
  u32 srg_index;
  int rv = bng_srg_lookup (name, &srg_index);
  /* An address of a group that does not exist is absent already. */
  if (rv)
    return is_add ? rv : 0;
  bng_srg_t *srg = pool_elt_at_index (sm->srgs, srg_index);
  int found = -1;
  for (u32 i = 0; i < vec_len (srg->local_addresses); i++)
    if (local_same (&srg->local_addresses[i], table_id, addr, is_ip6))
      found = i;
  /* Set, not counted: an address held is added once and an absent one
   * is already removed. */
  if (is_add == (found >= 0))
    return 0;
  if (!is_add)
    {
      local_entry_del (sm, &srg->local_addresses[found]);
      vec_del1 (srg->local_addresses, found);
      return 0;
    }

  /* One FIB source holds every group's entries, so an address two
   * groups named in one table would be one entry the first delete
   * removes from under the other: refused, nothing changed. */
  bng_srg_t *other;
  pool_foreach (other, sm->srgs)
    for (u32 i = 0; i < vec_len (other->local_addresses); i++)
      if (local_same (&other->local_addresses[i], table_id, addr, is_ip6))
	{
	  vlib_log_err (sm->log_class,
			"group %s: local address %U in table %u is group %s's",
			srg->name, format_ip46_address, addr, IP46_TYPE_ANY,
			table_id, other->name);
	  return VNET_API_ERROR_VALUE_EXIST;
	}

  bng_srg_local_address_t la = { .table_id = table_id, .is_ip6 = is_ip6 };
  la.address = *addr;
  fib_protocol_t proto = is_ip6 ? FIB_PROTOCOL_IP6 : FIB_PROTOCOL_IP4;
  la.fib_index = fib_table_find (proto, table_id);
  if (la.fib_index == ~0)
    return VNET_API_ERROR_NO_SUCH_FIB;
  /* The lock keeps the table while the entry is in it: a table
   * deleted above this API would otherwise take the fib_index with
   * it and leave the delete here with a stale one. */
  fib_table_lock (la.fib_index, proto, sm->fib_source);

  fib_prefix_t pfx;
  local_prefix (&la, &pfx);
  /* The path names no address and no interface, as VPP's own "via
   * local" does: a next hop equal to the prefix with no interface is
   * read by fib_table_route_path_fixup as a prefix that recurses via
   * itself and forced to drop. */
  fib_route_path_t *rpaths = 0, rpath = {
    .frp_flags = FIB_ROUTE_PATH_LOCAL,
    .frp_sw_if_index = ~0,
    .frp_proto = is_ip6 ? DPO_PROTO_IP6 : DPO_PROTO_IP4,
    .frp_fib_index = ~0,
    .frp_weight = 1,
  };
  vec_add1 (rpaths, rpath);
  fib_table_entry_update (la.fib_index, &pfx, sm->fib_source,
			  FIB_ENTRY_FLAG_LOCAL, rpaths);
  vec_free (rpaths);
  vec_add1 (srg->local_addresses, la);
  vlib_log_notice (sm->log_class, "group %s: local address %U in table %u",
		   srg->name, format_ip46_address, addr, IP46_TYPE_ANY,
		   table_id);
  return 0;
}

void
bng_srg_local_addresses_free (bng_srg_t *srg)
{
  bng_srg_main_t *sm = &bng_srg_main;
  for (u32 i = 0; i < vec_len (srg->local_addresses); i++)
    local_entry_del (sm, &srg->local_addresses[i]);
  vec_free (srg->local_addresses);
}

static clib_error_t *
bng_srg_local_address_command_fn (vlib_main_t *vm, unformat_input_t *input,
				  vlib_cli_command_t *cmd)
{
  u8 *name = 0;
  ip46_address_t addr = { 0 };
  u32 table_id = 0;
  int is_add = 1, is_ip6 = -1, rv;
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "del"))
	is_add = 0;
      else if (unformat (input, "table %u", &table_id))
	;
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
    return clib_error_return (
      0, "usage: bng srg local-address <name> [del] [table <id>] <addr>");
  rv = bng_srg_local_address_add_del (name, table_id, &addr, is_ip6, is_add);
  vec_free (name);
  if (rv)
    return clib_error_return (0, "bng_srg: %U", format_vnet_api_errno, rv);
  return 0;
}

VLIB_CLI_COMMAND (bng_srg_local_address_command, static) = {
  .path = "bng srg local-address",
  .short_help = "bng srg local-address <name> [del] [table <id>] <address>",
  .function = bng_srg_local_address_command_fn,
};

static clib_error_t *
show_bng_srg_local_command_fn (vlib_main_t *vm, unformat_input_t *input,
			       vlib_cli_command_t *cmd)
{
  bng_srg_main_t *sm = &bng_srg_main;
  bng_srg_t *srg;
  vlib_cli_output (vm, "%-20s %-8s %s", "Name", "Table", "Address");
  pool_foreach (srg, sm->srgs)
    for (u32 i = 0; i < vec_len (srg->local_addresses); i++)
      vlib_cli_output (vm, "%-20s %-8u %U", srg->name,
		       srg->local_addresses[i].table_id, format_ip46_address,
		       &srg->local_addresses[i].address, IP46_TYPE_ANY);
  return 0;
}

VLIB_CLI_COMMAND (show_bng_srg_local_command, static) = {
  .path = "show bng srg local-address",
  .short_help = "show bng srg local-address",
  .function = show_bng_srg_local_command_fn,
};
