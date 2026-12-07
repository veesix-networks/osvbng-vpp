/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * The shows an operator reads, and a CLI that mirrors the binapi so a
 * tunnel and its sessions can be programmed by hand on the perf rig,
 * where no control plane runs (perf/README.md). Context A. The CLI
 * does not hold the worker barrier a binapi handler does: it is for a
 * VPP that forwards nothing yet, or runs no workers.
 */

#include <vnet/vnet.h>
#include <vnet/ip/ip_types.h>
#include <vnet/fib/fib_table.h>

#include <bng_l2tp/bng_l2tp.h>
#include <bng_punt/bng_punt.h>

u8 *
format_bng_l2tp_tunnel (u8 *s, va_list *args)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  u32 index = va_arg (*args, u32);
  bng_l2tp_tunnel_t *t = pool_elt_at_index (lm->tunnels, index);
  int is_ip6 = (t->flags & BNG_L2TP_T_IP6) != 0;

  s = format (s, "[%u] %U id %u to %U port %u id %u vrf %u, %u session(s)\n",
	      index, format_ip46_address, &t->local, IP46_TYPE_ANY,
	      t->local_tunnel_id, format_ip46_address, &t->peer, IP46_TYPE_ANY,
	      clib_net_to_host_u16 (t->peer_port),
	      clib_net_to_host_u16 (t->peer_tunnel_id),
	      bng_l2tp_table_id (t->fib_index, is_ip6), t->n_sessions);
  s = format (s, "    %s, path mtu %u, udp checksum %s%s%s",
	      (t->flags & BNG_L2TP_T_UNREACHABLE) ? "UNREACHABLE" : "reachable",
	      t->mtu,
	      is_ip6 ? "always" :
	      (t->flags & BNG_L2TP_T_DATA_CKSUM) ? "on data and control" :
						   "on control only",
	      (t->flags & BNG_L2TP_T_CKSUM_OFFLOAD) ? " (by the port)" : "",
	      (t->flags & BNG_L2TP_T_DF) ? ", DF" : "");
  if (t->has_control_dscp)
    s = format (s, ", control dscp %u", t->control_dscp);
  if (t->flags & BNG_L2TP_T_BUCKET)
    s = format (s, ", control rate %u pps burst %u on thread %u",
		t->control_rate, t->control_burst, t->control_owner);
  s = format (s, "\n    via %U\n   ", format_dpo_id, &t->next_dpo, 4);
#define _(f, n, d)                                                            \
  s = format (s, " %s %lu", n,                                                \
	      vlib_get_simple_counter (                                       \
		&lm->tunnel_counters[BNG_L2TP_TUNNEL_COUNTER_##f], index));
  foreach_bng_l2tp_tunnel_counter
#undef _
  return s;
}

u8 *
format_bng_l2tp_session (u8 *s, va_list *args)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  u32 index = va_arg (*args, u32);
  bng_l2tp_session_t *sess = pool_elt_at_index (lm->sessions, index);
  bng_l2tp_echo_t *echo = &lm->echoes[index];
  vlib_counter_t rx, tx, rx6, tx6;

  s = format (s, "[%u] tunnel %u id %u peer-id %u", index, sess->tunnel_index,
	      sess->local_session_id,
	      clib_net_to_host_u16 (sess->peer_session_id));
  if (sess->has_dscp)
    s = format (s, " dscp %u", sess->tos >> 2);
  if (sess->flags & BNG_L2TP_S_BRIDGE)
    return format (s, " bridged to access session %u, %s, next Ns %u",
		   sess->bridge,
		   sess->peer_sequences ? "sequencing" : "not sequencing",
		   sess->ns);
  s = format (s, " %U vrf %u mtu %u mss %u %u group %s%s%s\n",
	      format_ip4_address, &sess->client_ip4,
	      sess->client_ip4 ? bng_l2tp_table_id (sess->decap_fib_index, 0) :
				 bng_l2tp_table_id (sess->decap_fib_index6, 1),
	      sess->ppp_mtu, sess->mss4, sess->mss6,
	      sess->group == BNG_L2TP_NO_GROUP ?
		"-" :
		(char *) bng_l2tp_group_name (sess->group),
	      bng_l2tp_group_is_backup (sess->group) ? " backup" : "",
	      (sess->flags & BNG_L2TP_S_SEQ) ? ", sequencing" : "");
  if (sess->slaac_prefix || sess->delegated_len ||
      !ip6_address_is_unspecified (&sess->client_ip6))
    {
      ip6_address_t slaac = { 0 };
      slaac.as_u64[0] = sess->slaac_prefix;
      s = format (s, "    ipv6");
      if (sess->slaac_prefix)
	s = format (s, " slaac %U/64", format_ip6_address, &slaac);
      if (sess->delegated_len)
	s = format (s, " pd %U/%u", format_ip6_address, &sess->delegated_prefix,
		    sess->delegated_len);
      if (!ip6_address_is_unspecified (&sess->client_ip6))
	s = format (s, " %U", format_ip6_address, &sess->client_ip6);
      s = format (s, "\n");
    }
  if (vec_len (bng_l2tp_session_framed_routes (index)))
    {
      const fib_prefix_t *p;
      s = format (s, "    framed");
      vec_foreach (p, bng_l2tp_session_framed_routes (index))
	s = format (s, " %U", format_fib_prefix, p);
      s = format (s, "\n");
    }
  if (sess->flags & BNG_L2TP_S_ECHO)
    s = format (s,
		"    echo every %us, %u misses allowed, tx-magic 0x%08x "
		"rx-magic 0x%08x, missed %u%s, %lu sent, %lu timeouts\n",
		echo->interval, echo->max_missed, echo->tx_magic, echo->rx_magic,
		echo->missed, echo->timed_out ? " TIMED OUT" : "",
		echo->requests_sent, echo->timeouts_reported);
  else
    s = format (s, "    echo offload disabled, LCP punted\n");
  vlib_get_combined_counter (&lm->rx_counters, index, &rx);
  vlib_get_combined_counter (&lm->tx_counters, index, &tx);
  vlib_get_combined_counter (&lm->rx6_counters, index, &rx6);
  vlib_get_combined_counter (&lm->tx6_counters, index, &tx6);
  s = format (s, "    rx %lu packets %lu bytes, tx %lu packets %lu bytes",
	      rx.packets, rx.bytes, tx.packets, tx.bytes);
  s = format (s, "\n    rx6 %lu packets %lu bytes, tx6 %lu packets %lu bytes",
	      rx6.packets, rx6.bytes, tx6.packets, tx6.bytes);
  s = format (s, "\n    owner thread %u, next Ns %u", sess->owner, sess->ns);
  for (int d = 0; d < 2; d++)
    {
      const bng_qos_policer_cfg_t *c =
	bng_qos_config_of (lm->qos, sess->policer[d]);
      vlib_counter_t cnt[NUM_POLICE_RESULTS];
      if (!c)
	continue;
      bng_qos_counters_of (lm->qos, sess->policer[d], cnt);
      s = format (s, "\n    %s policer [%u] %s cir %u kbps cb %u bytes",
		  d == BNG_QOS_UP ? "up" : "down", sess->policer[d],
		  c->type == BNG_QOS_POLICER_ONE_RATE_TWO_COLOR ? "1r2c" : "2r3c",
		  c->cir_kbps, c->cb_bytes);
      if (c->type == BNG_QOS_POLICER_TWO_RATE_THREE_COLOR)
	s = format (s, " pir %u kbps eb %u bytes", c->pir_kbps, c->eb_bytes);
      s = format (s, ": conform %lu/%lu exceed %lu/%lu violate %lu/%lu",
		  cnt[0].packets, cnt[0].bytes, cnt[1].packets, cnt[1].bytes,
		  cnt[2].packets, cnt[2].bytes);
    }
  if ((sess->flags & BNG_L2TP_S_SCHED) && lm->qos)
    s = format (s, "\n    down scheduler %U", lm->qos->fn.format_sched,
		sess->scheduler);
  return s;
}

static clib_error_t *
show_bng_l2tp_tunnels_fn (vlib_main_t *vm, unformat_input_t *input,
			  vlib_cli_command_t *cmd)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  bng_l2tp_tunnel_t *t;
  vlib_cli_output (vm, "%u tunnel(s)", pool_elts (lm->tunnels));
  pool_foreach (t, lm->tunnels)
    vlib_cli_output (vm, "%U", format_bng_l2tp_tunnel, t - lm->tunnels);
  return 0;
}

VLIB_CLI_COMMAND (show_bng_l2tp_tunnels_command, static) = {
  .path = "show bng_l2tp tunnels",
  .short_help = "show bng_l2tp tunnels",
  .function = show_bng_l2tp_tunnels_fn,
};

static clib_error_t *
show_bng_l2tp_sessions_fn (vlib_main_t *vm, unformat_input_t *input,
			   vlib_cli_command_t *cmd)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  bng_l2tp_session_t *sess;
  vlib_cli_output (vm,
		   "%u session(s), %lu keepalive events sent, %lu with no "
		   "listener",
		   pool_elts (lm->sessions), lm->events_sent,
		   lm->events_unconsumed);
  pool_foreach (sess, lm->sessions)
    vlib_cli_output (vm, "%U", format_bng_l2tp_session, sess - lm->sessions);
  return 0;
}

VLIB_CLI_COMMAND (show_bng_l2tp_sessions_command, static) = {
  .path = "show bng_l2tp sessions",
  .short_help = "show bng_l2tp sessions",
  .function = show_bng_l2tp_sessions_fn,
};

static clib_error_t *
show_bng_l2tp_circuits_fn (vlib_main_t *vm, unformat_input_t *input,
			   vlib_cli_command_t *cmd)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  bng_l2tp_circuit_t *c;
  vlib_cli_output (vm, "%u circuit(s)", pool_elts (lm->circuits));
  pool_foreach (c, lm->circuits)
    {
      u32 index = c - lm->circuits;
      bng_l2tp_peer_t *p;
      u8 *s = format (0, "[%u] %U vrf %u peers", index, format_ip46_address,
		      &c->local, IP46_TYPE_ANY,
		      bng_l2tp_table_id (c->fib_index, c->is_ip6));
      vec_foreach (p, c->peers)
	s = format (s, " %U/%u", format_ip46_address, &p->address,
		    IP46_TYPE_ANY, p->len - (c->is_ip6 ? 0 : 96));
      if (c->has_bucket)
	s = format (s, ", setup rate %u pps burst %u on thread %u",
		    c->setup_rate, c->setup_burst, c->control_owner);
      s = format (s, "\n   ");
#define _(f, n, d)                                                            \
  s = format (s, " %s %lu", n,                                                \
	      vlib_get_simple_counter (                                       \
		&lm->circuit_counters[BNG_L2TP_CIRCUIT_COUNTER_##f], index));
      foreach_bng_l2tp_circuit_counter
#undef _
      vlib_cli_output (vm, "%v", s);
      vec_free (s);
    }
  return 0;
}

VLIB_CLI_COMMAND (show_bng_l2tp_circuits_command, static) = {
  .path = "show bng_l2tp circuits",
  .short_help = "show bng_l2tp circuits",
  .function = show_bng_l2tp_circuits_fn,
};

static clib_error_t *
show_bng_l2tp_groups_fn (vlib_main_t *vm, unformat_input_t *input,
			 vlib_cli_command_t *cmd)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  for (u32 i = 0; i < vec_len (lm->group_names); i++)
    vlib_cli_output (vm, "%s %s, %u sessions", lm->group_names[i],
		     clib_bitmap_get (lm->backup_by_group, i) ? "backup" :
								"active",
		     i < vec_len (lm->sessions_by_group) ?
		       lm->sessions_by_group[i] :
		       0);
  return 0;
}

VLIB_CLI_COMMAND (show_bng_l2tp_groups_command, static) = {
  .path = "show bng_l2tp groups",
  .short_help = "show bng_l2tp groups",
  .function = show_bng_l2tp_groups_fn,
};

static clib_error_t *
bng_l2tp_tunnel_command_fn (vlib_main_t *vm, unformat_input_t *input,
			    vlib_cli_command_t *cmd)
{
  /* rfc2661 8.1: the checksum of data is on unless disabled. */
  bng_l2tp_tunnel_args_t a = { .data_checksum = 1 };
  u32 tmp, tmp2, index;
  int is_del = 0, rv;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "del"))
	is_del = 1;
      else if (unformat (input, "local %U", unformat_ip46_address, &a.local,
			 IP46_TYPE_ANY))
	;
      else if (unformat (input, "peer-id %u", &tmp))
	a.peer_tunnel_id = tmp;
      else if (unformat (input, "peer-port %u", &tmp))
	a.peer_port = tmp;
      else if (unformat (input, "peer %U", unformat_ip46_address, &a.peer,
			 IP46_TYPE_ANY))
	;
      else if (unformat (input, "id %u", &tmp))
	a.local_tunnel_id = tmp;
      else if (unformat (input, "vrf %u", &a.vrf_id))
	;
      else if (unformat (input, "df"))
	a.df = 1;
      else if (unformat (input, "no-checksum"))
	a.data_checksum = 0;
      else if (unformat (input, "control-dscp %u", &tmp))
	{
	  a.has_control_dscp = 1;
	  a.control_dscp = tmp;
	}
      else if (unformat (input, "control-rate %u %u", &tmp, &tmp2))
	{
	  a.control_rate = tmp;
	  a.control_burst = tmp2;
	}
      else
	return clib_error_return (0, "parse error: '%U'", format_unformat_error,
				  input);
    }
  a.is_ip6 = !ip46_address_is_ip4 (&a.local);
  if (is_del)
    rv = bng_l2tp_tunnel_del (a.vrf_id, &a.local, a.is_ip6, a.local_tunnel_id);
  else
    rv = bng_l2tp_tunnel_add (&a, &index);
  if (rv)
    return clib_error_return (0, "bng_l2tp: %U", format_vnet_api_errno, rv);
  if (!is_del)
    vlib_cli_output (vm, "tunnel %u", index);
  return 0;
}

VLIB_CLI_COMMAND (bng_l2tp_tunnel_command, static) = {
  .path = "bng_l2tp tunnel",
  .short_help = "bng_l2tp tunnel [del] local <addr> peer <addr> id <n> "
		"[peer-id <n>] [peer-port <n>] [vrf <n>] [df] [no-checksum] "
		"[control-dscp <n>] [control-rate <pps> <burst>]",
  .function = bng_l2tp_tunnel_command_fn,
};

static clib_error_t *
bng_l2tp_session_command_fn (vlib_main_t *vm, unformat_input_t *input,
			     vlib_cli_command_t *cmd)
{
  bng_l2tp_session_args_t a = { .ppp_mtu = 1460 };
  ip_prefix_t framed_ip;
  fib_prefix_t framed;
  u32 tmp, tmp2, index;
  u8 *group = 0;
  int is_del = 0, rv;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      /* "delegated-prefix" before "del": unformat matches a prefix. */
      if (unformat (input, "delegated-prefix %U/%u", unformat_ip6_address,
		    &a.delegated_prefix, &tmp))
	a.delegated_len = tmp;
      else if (unformat (input, "del"))
	is_del = 1;
      else if (unformat (input, "tunnel %u", &a.tunnel_index))
	;
      else if (unformat (input, "peer-id %u", &tmp))
	a.peer_session_id = tmp;
      else if (unformat (input, "id %u", &tmp))
	a.local_session_id = tmp;
      else if (unformat (input, "access %u", &a.bridge))
	a.bridged = 1;
      else if (unformat (input, "client-ip6 %U", unformat_ip6_address,
			 &a.client_ip6))
	;
      else if (unformat (input, "client-ip %U", unformat_ip4_address,
			 &a.client_ip4))
	;
      else if (unformat (input, "slaac-prefix %U/%u", unformat_ip6_address,
			 &a.slaac_prefix, &tmp))
	;
      else if (unformat (input, "vrf %u", &a.vrf_id))
	;
      else if (unformat (input, "mtu %u", &tmp))
	a.ppp_mtu = tmp;
      else if (unformat (input, "mss %u %u", &tmp, &tmp2))
	{
	  a.mss4 = tmp;
	  a.mss6 = tmp2;
	}
      else if (unformat (input, "sequence"))
	a.send_sequence = 1;
      else if (unformat (input, "dscp %u", &tmp))
	{
	  a.has_dscp = 1;
	  a.dscp = tmp;
	}
      else if (unformat (input, "echo %u misses %u", &a.echo_interval,
			 &a.echo_max_missed))
	a.echo_enabled = 1;
      else if (unformat (input, "tx-magic 0x%x", &a.tx_magic))
	;
      else if (unformat (input, "rx-magic 0x%x", &a.rx_magic))
	;
      else if (unformat (input, "group %s", &group))
	{
	  bng_l2tp_name_terminate (a.group, group, sizeof (a.group));
	  vec_free (group);
	}
      /* The rig's shapes, as bng_pppoe's CLI has them; the binapi takes
       * every form. */
      else if (unformat (input, "up-policer %u %u %u %u",
			 &a.policer[BNG_QOS_UP].cir_kbps,
			 &a.policer[BNG_QOS_UP].pir_kbps,
			 &a.policer[BNG_QOS_UP].cb_bytes,
			 &a.policer[BNG_QOS_UP].eb_bytes))
	{
	  a.policer[BNG_QOS_UP].type = BNG_QOS_POLICER_TWO_RATE_THREE_COLOR;
	  a.policer[BNG_QOS_UP].action[POLICE_VIOLATE] = BNG_QOS_ACTION_DROP;
	}
      else if (unformat (input, "down-policer %u %u %u %u",
			 &a.policer[BNG_QOS_DOWN].cir_kbps,
			 &a.policer[BNG_QOS_DOWN].pir_kbps,
			 &a.policer[BNG_QOS_DOWN].cb_bytes,
			 &a.policer[BNG_QOS_DOWN].eb_bytes))
	{
	  a.policer[BNG_QOS_DOWN].type = BNG_QOS_POLICER_TWO_RATE_THREE_COLOR;
	  a.policer[BNG_QOS_DOWN].action[POLICE_VIOLATE] = BNG_QOS_ACTION_DROP;
	}
      else if (unformat (input, "down-scheduler %u %u %u",
			 &a.scheduler.rate_kbps, &a.scheduler.burst_bytes,
			 &a.scheduler.queue_limit_bytes))
	{
	  a.scheduler.mode = BNG_QOS_MODE_DIFFSERV4;
	  a.scheduler.codel_target_us = 5000;
	  a.scheduler.codel_interval_us = 100000;
	}
      else if (unformat (input, "framed-route %U", unformat_ip_prefix,
			 &framed_ip))
	{
	  ip_prefix_to_fib_prefix (&framed_ip, &framed);
	  if (bng_l2tp_framed_normalize (&framed))
	    {
	      vec_free (a.framed_routes);
	      return clib_error_return (0, "framed-route length");
	    }
	  vec_add1 (a.framed_routes, framed);
	}
      else
	{
	  vec_free (a.framed_routes);
	  return clib_error_return (0, "parse error: '%U'",
				    format_unformat_error, input);
	}
    }
  /* A bridged session has no MRU of its own. */
  if (a.bridged)
    a.ppp_mtu = 0;
  if (is_del)
    rv = bng_l2tp_session_del (a.tunnel_index, a.local_session_id);
  else
    rv = bng_l2tp_session_add (&a, &index);
  vec_free (a.framed_routes);
  if (rv)
    return clib_error_return (0, "bng_l2tp: %U", format_vnet_api_errno, rv);
  if (!is_del)
    vlib_cli_output (vm, "session %u", index);
  return 0;
}

VLIB_CLI_COMMAND (bng_l2tp_session_command, static) = {
  .path = "bng_l2tp session",
  .short_help = "bng_l2tp session [del] tunnel <index> id <n> peer-id <n> "
		"[dscp <n>] [access <index>] | [client-ip <a.b.c.d>] "
		"[slaac-prefix <p>/64] [delegated-prefix <p>/<len>] "
		"[client-ip6 <addr>] [vrf <n>] [mtu <n>] [mss <v4> <v6>] "
		"[sequence] [echo <secs> misses <n> [tx-magic 0x..] "
		"[rx-magic 0x..]] [group <name>] [framed-route <prefix>]... "
		"[up-policer <cir> <pir> <cb> <eb>] "
		"[down-policer <cir> <pir> <cb> <eb>] "
		"[down-scheduler <rate-kbps> <burst> <limit>]",
  .function = bng_l2tp_session_command_fn,
};

static clib_error_t *
bng_l2tp_circuit_command_fn (vlib_main_t *vm, unformat_input_t *input,
			     vlib_cli_command_t *cmd)
{
  bng_l2tp_circuit_args_t a = { 0 };
  ip_prefix_t ipp;
  fib_prefix_t pfx;
  u32 tmp, tmp2, index;
  int is_del = 0, rv;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "del"))
	is_del = 1;
      else if (unformat (input, "local %U", unformat_ip46_address, &a.local,
			 IP46_TYPE_ANY))
	;
      else if (unformat (input, "vrf %u", &a.vrf_id))
	;
      else if (unformat (input, "peer %U", unformat_ip_prefix, &ipp))
	{
	  bng_l2tp_peer_t p = { 0 };
	  ip_prefix_to_fib_prefix (&ipp, &pfx);
	  p.address = pfx.fp_addr;
	  p.len = pfx.fp_len;
	  vec_add1 (a.peers, p);
	}
      else if (unformat (input, "setup-rate %u %u", &tmp, &tmp2))
	{
	  a.setup_rate = tmp;
	  a.setup_burst = tmp2;
	}
      else
	{
	  vec_free (a.peers);
	  return clib_error_return (0, "parse error: '%U'",
				    format_unformat_error, input);
	}
    }
  a.is_ip6 = !ip46_address_is_ip4 (&a.local);
  if (is_del)
    rv = bng_l2tp_circuit_del (a.vrf_id, &a.local, a.is_ip6);
  else
    rv = bng_l2tp_circuit_add (&a, &index);
  vec_free (a.peers);
  if (rv)
    return clib_error_return (0, "bng_l2tp: %U", format_vnet_api_errno, rv);
  if (!is_del)
    vlib_cli_output (vm, "circuit %u", index);
  return 0;
}

VLIB_CLI_COMMAND (bng_l2tp_circuit_command, static) = {
  .path = "bng_l2tp circuit",
  .short_help = "bng_l2tp circuit [del] local <addr> [vrf <n>] "
		"[peer <prefix>/<len>]... [setup-rate <pps> <burst>]",
  .function = bng_l2tp_circuit_command_fn,
};

/*
 * What a control plane's inject does, by hand: a control message for a
 * tunnel from its L2TP header, or a PPP frame for a session from its
 * protocol field, handed to bng-l2tp-cp-encap exactly as
 * bng-punt-egress hands one over. For the perf rig's byte checks,
 * where no driver writes the egress ring.
 */
static clib_error_t *
bng_l2tp_send_command_fn (vlib_main_t *vm, unformat_input_t *input,
			  vlib_cli_command_t *cmd)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  u32 kind = ~0, handle = ~0, bi, *to_next;
  u8 *data = 0;
  vlib_buffer_t *b;
  vlib_frame_t *f;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "tunnel %u", &handle))
	kind = BNG_PUNT_KIND_L2TP_TUNNEL;
      else if (unformat (input, "session %u", &handle))
	kind = BNG_PUNT_KIND_L2TP_SESSION;
      else if (unformat (input, "hex %U", unformat_hex_string, &data))
	;
      else
	{
	  vec_free (data);
	  return clib_error_return (0, "parse error: '%U'",
				    format_unformat_error, input);
	}
    }
  if (kind == ~0 || vec_len (data) == 0 ||
      vec_len (data) > vlib_buffer_get_default_data_size (vm))
    {
      vec_free (data);
      return clib_error_return (0, "tunnel or session, and hex, required");
    }
  if (vlib_buffer_alloc (vm, &bi, 1) != 1)
    {
      vec_free (data);
      return clib_error_return (0, "no buffer");
    }
  b = vlib_get_buffer (vm, bi);
  clib_memcpy_fast (vlib_buffer_get_current (b), data, vec_len (data));
  b->current_length = vec_len (data);
  vec_free (data);
  vnet_buffer (b)->sw_if_index[VLIB_RX] = 0;
  vnet_buffer (b)->sw_if_index[VLIB_TX] = ~0;
  vnet_buffer_punt_kind (b) = kind;
  vnet_buffer_punt_handle (b) = handle;
  f = vlib_get_frame_to_node (vm, lm->cp_encap_node_index);
  to_next = vlib_frame_vector_args (f);
  to_next[0] = bi;
  f->n_vectors = 1;
  vlib_put_frame_to_node (vm, lm->cp_encap_node_index, f);
  return 0;
}

VLIB_CLI_COMMAND (bng_l2tp_send_command, static) = {
  .path = "bng_l2tp send",
  .short_help = "bng_l2tp send tunnel <index> | session <index> hex <octets>",
  .function = bng_l2tp_send_command_fn,
};

static clib_error_t *
bng_l2tp_group_command_fn (vlib_main_t *vm, unformat_input_t *input,
			   vlib_cli_command_t *cmd)
{
  u8 *name = 0;
  int backup = 1, rv;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "active"))
	backup = 0;
      else if (unformat (input, "backup"))
	backup = 1;
      else if (unformat (input, "%s", &name))
	;
      else
	return clib_error_return (0, "parse error: '%U'", format_unformat_error,
				  input);
    }
  if (!name)
    return clib_error_return (0, "group name required");
  rv = bng_l2tp_group_set_backup (name, backup);
  vec_free (name);
  if (rv)
    return clib_error_return (0, "bng_l2tp: %U", format_vnet_api_errno, rv);
  return 0;
}

VLIB_CLI_COMMAND (bng_l2tp_group_command, static) = {
  .path = "bng_l2tp group",
  .short_help = "bng_l2tp group <name> [backup|active]",
  .function = bng_l2tp_group_command_fn,
};
