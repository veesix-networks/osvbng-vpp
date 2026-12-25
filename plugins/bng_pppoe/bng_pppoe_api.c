/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Binapi handlers, Context A. Each call is one-shot configuration and
 * runs under the API barrier, which is what makes the pool and bihash
 * writes in bng_pppoe.c safe against the workers.
 */

#include <vnet/vnet.h>
#include <vlibmemory/api.h>
#include <vnet/format_fns.h>
#include <vnet/ip/ip_types_api.h>
#include <vnet/ethernet/ethernet_types_api.h>
#include <vnet/fib/fib_table.h>

#include <bng_pppoe/bng_pppoe.h>
#include <bng_pppoe/bng_pppoe.api_enum.h>
#include <bng_pppoe/bng_pppoe.api_types.h>
#include <bng_qos/bng_qos_codec.h>

#define REPLY_MSG_ID_BASE pm->msg_id_base
#include <vlibapi/api_helper_macros.h>

static void
vl_api_bng_pppoe_capabilities_get_t_handler (
  vl_api_bng_pppoe_capabilities_get_t *mp)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;
  vl_api_bng_pppoe_capabilities_get_reply_t *rmp;
  int rv = 0;
  REPLY_MACRO2 (VL_API_BNG_PPPOE_CAPABILITIES_GET_REPLY, ({
		  rmp->api_version =
		    htonl ((BNG_PPPOE_API_MAJOR << 16) | BNG_PPPOE_API_MINOR);
		  rmp->lcp_echo_offload = true;
		  rmp->ipv4 = true;
		  rmp->ipv6 = true;
		  rmp->mss_clamp = true;
		  rmp->max_sessions = htonl (pm->max_sessions);
		  rmp->replace = true;
		  rmp->framed_routes = true;
		  /* bng_qos's own answer: loaded, with its conversion. */
		  rmp->qos_policer = pm->qos && pm->qos->logical_2_physical;
		  rmp->qos_scheduler = pm->qos != 0;
		  rmp->qos_hierarchy = pm->qos != 0;
		  rmp->owner_by_address = pm->qos != 0;
		  rmp->fragments = true;
		  rmp->group_gate = true;
		  rmp->l2tp_bridge = pm->l2tp_bridge_next_arc != ~0;
		  rmp->any_inner_vlan = true;
		}));
}

static void
vl_api_bng_pppoe_session_add_t_handler (vl_api_bng_pppoe_session_add_t *mp)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;
  vl_api_bng_pppoe_session_add_reply_t *rmp;
  bng_pppoe_session_args_t a = { 0 };
  u32 index = ~0;
  int rv = 0;

  for (u32 i = 0; i < mp->n_framed_routes && !rv; i++)
    {
      fib_prefix_t pfx;
      ip_prefix_decode (&mp->framed_routes[i], &pfx);
      rv = bng_pppoe_framed_normalize (&pfx);
      vec_add1 (a.framed_routes, pfx);
    }
  if (rv)
    {
      vec_free (a.framed_routes);
      REPLY_MACRO2 (VL_API_BNG_PPPOE_SESSION_ADD_REPLY,
		    ({ rmp->session_index = htonl (index); }));
      return;
    }
  a.session_id = ntohs (mp->session_id);
  clib_memcpy_fast (a.client_mac, mp->client_mac, 6);
  clib_memcpy_fast (a.local_mac, mp->local_mac, 6);
  a.encap_sw_if_index = ntohl (mp->encap_sw_if_index);
  a.outer_vlan = ntohs (mp->outer_vlan);
  a.inner_vlan = ntohs (mp->inner_vlan);
  a.outer_tpid = ntohs (mp->outer_tpid);
  ip4_address_decode (mp->client_ip4, &a.client_ip4);
  ip6_address_decode (mp->slaac_prefix.address, &a.slaac_prefix);
  ip6_address_decode (mp->delegated_prefix.address, &a.delegated_prefix);
  a.delegated_len = mp->delegated_prefix.len;
  ip6_address_decode (mp->client_ip6, &a.client_ip6);
  ip6_address_decode (mp->client_ll, &a.client_ll);
  a.vrf_id = ntohl (mp->vrf_id);
  a.ppp_mtu = ntohs (mp->ppp_mtu);
  a.echo_enabled = mp->echo_enabled;
  a.echo_interval = ntohl (mp->echo_interval);
  a.echo_max_missed = ntohl (mp->echo_max_missed);
  a.tx_magic = ntohl (mp->tx_magic);
  a.rx_magic = ntohl (mp->rx_magic);
  a.mss4 = ntohs (mp->mss4);
  a.mss6 = ntohs (mp->mss6);
  bng_qos_policer_decode (&mp->up_policer, &a.policer[BNG_QOS_UP]);
  bng_qos_policer_decode (&mp->down_policer, &a.policer[BNG_QOS_DOWN]);
  bng_qos_sched_decode (&mp->down_scheduler, &a.scheduler);
  bng_pppoe_name_terminate (a.group, mp->group, sizeof (a.group));
  a.bridged = mp->l2tp_bridged;
  a.bridge = ntohl (mp->l2tp_session_index);

  rv = bng_pppoe_session_add (&a, &index);
  vec_free (a.framed_routes);
  REPLY_MACRO2 (VL_API_BNG_PPPOE_SESSION_ADD_REPLY,
		({ rmp->session_index = htonl (index); }));
}

static void
vl_api_bng_pppoe_session_del_t_handler (vl_api_bng_pppoe_session_del_t *mp)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;
  vl_api_bng_pppoe_session_del_reply_t *rmp;
  int rv = bng_pppoe_session_del (ntohs (mp->session_id), mp->client_mac);
  REPLY_MACRO (VL_API_BNG_PPPOE_SESSION_DEL_REPLY);
}

static void
vl_api_bng_pppoe_group_set_backup_t_handler (
  vl_api_bng_pppoe_group_set_backup_t *mp)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;
  vl_api_bng_pppoe_group_set_backup_reply_t *rmp;
  u8 group[BNG_PPPOE_GROUP_NAME_LEN];
  int rv;
  bng_pppoe_name_terminate (group, mp->group, sizeof (group));
  rv = bng_pppoe_group_set_backup (group, mp->backup);
  REPLY_MACRO (VL_API_BNG_PPPOE_GROUP_SET_BACKUP_REPLY);
}

static void
vl_api_bng_pppoe_group_announce_t_handler (
  vl_api_bng_pppoe_group_announce_t *mp)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;
  vl_api_bng_pppoe_group_announce_reply_t *rmp;
  u8 group[BNG_PPPOE_GROUP_NAME_LEN];
  int rv;
  bng_pppoe_name_terminate (group, mp->group, sizeof (group));
  rv = bng_pppoe_group_announce (group);
  REPLY_MACRO (VL_API_BNG_PPPOE_GROUP_ANNOUNCE_REPLY);
}

/* The tags as the rewrite holds them, read back for the dump. */
static void
rewrite_tags (const bng_pppoe_session_t *sess, u16 *outer, u16 *inner,
	      u16 *tpid)
{
  const u8 *p = sess->rewrite + 12;
  u16 type = clib_net_to_host_u16 (*(u16 *) p);
  *outer = *inner = *tpid = 0;
  if (ethernet_frame_is_tagged (type))
    {
      *tpid = type;
      *outer = clib_net_to_host_u16 (*(u16 *) (p + 2)) & 0xfff;
      type = clib_net_to_host_u16 (*(u16 *) (p + 4));
      if (type == ETHERNET_TYPE_VLAN)
	*inner = clib_net_to_host_u16 (*(u16 *) (p + 6)) & 0xfff;
    }
}

static void
send_session_details (vl_api_registration_t *reg, u32 context, u32 index)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;
  bng_pppoe_session_t *sess = pool_elt_at_index (pm->sessions, index);
  bng_pppoe_echo_t *echo = &pm->echoes[index];
  const fib_prefix_t *framed = bng_pppoe_session_framed_routes (index);
  u32 n_framed = vec_len (framed);
  vl_api_bng_pppoe_session_details_t *rmp =
    vl_msg_api_alloc (sizeof (*rmp) + n_framed * sizeof (vl_api_prefix_t));
  vlib_counter_t rx, tx, rx6, tx6;
  u16 outer, inner, tpid;

  clib_memset (rmp, 0, sizeof (*rmp) + n_framed * sizeof (vl_api_prefix_t));
  rmp->n_framed_routes = n_framed;
  for (u32 i = 0; i < n_framed; i++)
    ip_prefix_encode (&framed[i], &rmp->framed_routes[i]);
  rmp->_vl_msg_id = htons (VL_API_BNG_PPPOE_SESSION_DETAILS + pm->msg_id_base);
  rmp->context = context;
  rmp->session_index = htonl (index);
  rmp->session_id = htons (sess->session_id);
  clib_memcpy_fast (rmp->client_mac, sess->rewrite, 6);
  clib_memcpy_fast (rmp->local_mac, sess->rewrite + 6, 6);
  rmp->encap_sw_if_index = htonl (sess->encap_sw_if_index);
  rewrite_tags (sess, &outer, &inner, &tpid);
  rmp->outer_vlan = htons (outer);
  rmp->inner_vlan = htons (inner);
  rmp->outer_tpid = htons (tpid);
  clib_memcpy_fast (rmp->client_ip4, &sess->client_ip4, 4);
  /* The table the add was given, read from the family that holds one:
   * a session with no IPv4 has no IPv4 table (its index is ~0, which
   * fib_table_get_table_id reads out of bounds), so an IPv6-only link
   * reports its IPv6 table and a link with no address yet, which holds
   * none, reports 0. The show line makes the same choice. */
  {
    u32 fib_index = sess->client_ip4 ? sess->decap_fib_index :
				       sess->decap_fib_index6;
    rmp->vrf_id =
      fib_index == ~0 ?
	0 :
	htonl (fib_table_get_table_id (fib_index, sess->client_ip4 ?
						      FIB_PROTOCOL_IP4 :
						      FIB_PROTOCOL_IP6));
  }
  rmp->ppp_mtu = htons (sess->ppp_mtu);
  /* The clamps and the bridge handle share their place on the line. */
  if (sess->flags & BNG_PPPOE_F_BRIDGE)
    {
      rmp->l2tp_bridged = true;
      rmp->l2tp_session_index = htonl (sess->bridge);
    }
  else
    {
      rmp->mss4 = htons (sess->mss4);
      rmp->mss6 = htons (sess->mss6);
    }
  rmp->echo_enabled = (sess->flags & BNG_PPPOE_F_ECHO) ? true : false;
  rmp->echo_interval = htonl (echo->interval);
  rmp->echo_max_missed = htonl (echo->max_missed);
  rmp->tx_magic = htonl (echo->tx_magic);
  rmp->rx_magic = htonl (echo->rx_magic);
  rmp->echo_missed = htonl (echo->missed);
  rmp->echo_timed_out = echo->timed_out ? true : false;
  rmp->echo_sent = clib_host_to_net_u64 (echo->requests_sent);
  rmp->echo_timeouts_reported = clib_host_to_net_u64 (echo->timeouts_reported);
  {
    /* The SLAAC /64 rebuilt from its stored high 64 bits. */
    ip6_address_t slaac = { 0 };
    slaac.as_u64[0] = sess->slaac_prefix;
    ip6_address_encode (&slaac, rmp->slaac_prefix.address);
    rmp->slaac_prefix.len = sess->slaac_prefix ? 64 : 0;
  }
  ip6_address_encode (&sess->delegated_prefix, rmp->delegated_prefix.address);
  rmp->delegated_prefix.len = sess->delegated_len;
  ip6_address_encode (&sess->client_ip6, rmp->client_ip6);
  ip6_address_encode (&sess->client_ll, rmp->client_ll);
  vlib_get_combined_counter (&pm->rx_counters, index, &rx);
  vlib_get_combined_counter (&pm->tx_counters, index, &tx);
  vlib_get_combined_counter (&pm->rx6_counters, index, &rx6);
  vlib_get_combined_counter (&pm->tx6_counters, index, &tx6);
  rmp->rx_packets = clib_host_to_net_u64 (rx.packets);
  rmp->rx_bytes = clib_host_to_net_u64 (rx.bytes);
  rmp->tx_packets = clib_host_to_net_u64 (tx.packets);
  rmp->tx_bytes = clib_host_to_net_u64 (tx.bytes);
  rmp->rx6_packets = clib_host_to_net_u64 (rx6.packets);
  rmp->rx6_bytes = clib_host_to_net_u64 (rx6.bytes);
  rmp->tx6_packets = clib_host_to_net_u64 (tx6.packets);
  rmp->tx6_bytes = clib_host_to_net_u64 (tx6.bytes);
  bng_qos_policer_encode (pm->qos, sess->policer[BNG_QOS_UP], &rmp->up_policer);
  bng_qos_policer_encode (pm->qos, sess->policer[BNG_QOS_DOWN],
			  &rmp->down_policer);
  bng_qos_counters_encode (pm->qos, sess->policer[BNG_QOS_UP],
			   &rmp->up_counters);
  bng_qos_counters_encode (pm->qos, sess->policer[BNG_QOS_DOWN],
			   &rmp->down_counters);
  rmp->owner_thread = htons (sess->owner);
  {
    u32 sched = (sess->flags & BNG_PPPOE_F_SCHED) ? sess->scheduler :
						       BNG_QOS_NO_SCHED;
    bng_qos_sched_encode (pm->qos, sched, &rmp->down_scheduler);
    bng_qos_sched_counters_encode (pm->qos, sched, &rmp->down_sched_counters);
  }
  clib_strncpy ((char *) rmp->group, (char *) bng_pppoe_group_name (sess->group),
		sizeof (rmp->group) - 1);
  vl_api_send_msg (reg, (u8 *) rmp);
}

/* Every group named so far with its gate as the workers read it and
 * its session count, what `show bng_pppoe groups` prints. */
static void
vl_api_bng_pppoe_group_dump_t_handler (vl_api_bng_pppoe_group_dump_t *mp)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;
  vl_api_registration_t *reg =
    vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;
  for (u32 i = 0; i < vec_len (pm->group_names); i++)
    {
      vl_api_bng_pppoe_group_details_t *rmp = vl_msg_api_alloc (sizeof (*rmp));
      clib_memset (rmp, 0, sizeof (*rmp));
      rmp->_vl_msg_id = htons (VL_API_BNG_PPPOE_GROUP_DETAILS + pm->msg_id_base);
      rmp->context = mp->context;
      clib_strncpy ((char *) rmp->group, (char *) pm->group_names[i],
		    sizeof (rmp->group) - 1);
      rmp->backup = clib_bitmap_get (pm->backup_by_group, i) ? true : false;
      rmp->sessions = htonl (i < vec_len (pm->sessions_by_group) ?
			       pm->sessions_by_group[i] :
			       0);
      vl_api_send_msg (reg, (u8 *) rmp);
    }
}

static void
vl_api_bng_pppoe_session_dump_t_handler (vl_api_bng_pppoe_session_dump_t *mp)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;
  vl_api_registration_t *reg =
    vl_api_client_index_to_registration (mp->client_index);
  bng_pppoe_session_t *sess;
  if (!reg)
    return;
  /* The sessions named, by the indexes their adds returned: a counter
   * read costs those sessions and one call, not every session on the
   * box nor a call per session (osvbng ADR 0097). */
  if (mp->by_index)
    {
      u32 n = ntohl (mp->n_session_indexes);
      for (u32 i = 0; i < n; i++)
	{
	  u32 index = ntohl (mp->session_indexes[i]);
	  if (!pool_is_free_index (pm->sessions, index))
	    send_session_details (reg, mp->context, index);
	}
      return;
    }
  pool_foreach (sess, pm->sessions)
    send_session_details (reg, mp->context, sess - pm->sessions);
}

static void
vl_api_want_bng_pppoe_keepalive_events_t_handler (
  vl_api_want_bng_pppoe_keepalive_events_t *mp)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;
  vl_api_want_bng_pppoe_keepalive_events_reply_t *rmp;
  bng_pppoe_event_client_t *c;
  int rv = 0, found = 0;

  vec_foreach (c, pm->event_clients)
    if (c->client_index == mp->client_index)
      {
	found = 1;
	if (!mp->enable_disable)
	  {
	    vec_del1 (pm->event_clients, c - pm->event_clients);
	    break;
	  }
	c->client_pid = ntohl (mp->pid);
	break;
      }
  if (!found && mp->enable_disable)
    {
      bng_pppoe_event_client_t nc = { .client_index = mp->client_index,
				      .client_pid = ntohl (mp->pid) };
      vec_add1 (pm->event_clients, nc);
    }
  if (!found && !mp->enable_disable)
    rv = VNET_API_ERROR_INVALID_REGISTRATION;
  REPLY_MACRO (VL_API_WANT_BNG_PPPOE_KEEPALIVE_EVENTS_REPLY);
}

/*
 * Called from the echo process, main thread. A client that went away
 * without cancelling is forgotten when its registration is gone; an
 * event with nobody listening is counted so the condition is visible.
 */
void
bng_pppoe_send_keepalive_event (u32 session_index)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;
  bng_pppoe_session_t *sess = pool_elt_at_index (pm->sessions, session_index);
  bng_pppoe_echo_t *echo = &pm->echoes[session_index];
  int i = 0, sent = 0;

  while (i < vec_len (pm->event_clients))
    {
      bng_pppoe_event_client_t *c = &pm->event_clients[i];
      vl_api_registration_t *reg =
	vl_api_client_index_to_registration (c->client_index);
      if (!reg)
	{
	  vec_del1 (pm->event_clients, i);
	  continue;
	}
      vl_api_bng_pppoe_keepalive_event_t *mp = vl_msg_api_alloc (sizeof (*mp));
      clib_memset (mp, 0, sizeof (*mp));
      mp->_vl_msg_id = htons (VL_API_BNG_PPPOE_KEEPALIVE_EVENT + pm->msg_id_base);
      mp->client_index = c->client_index;
      mp->pid = htonl (c->client_pid);
      mp->session_index = htonl (session_index);
      mp->session_id = htons (sess->session_id);
      clib_memcpy_fast (mp->client_mac, sess->rewrite, 6);
      mp->encap_sw_if_index = htonl (sess->encap_sw_if_index);
      mp->missed = htonl (echo->missed);
      vl_api_send_msg (reg, (u8 *) mp);
      sent++;
      i++;
    }
  if (sent)
    pm->events_sent++;
  else
    pm->events_unconsumed++;
}

#include <bng_pppoe/bng_pppoe.api.c>

static clib_error_t *
bng_pppoe_api_init (vlib_main_t *vm)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;
  pm->msg_id_base = setup_message_id_table ();
  /* No read holds a worker (docs, "No read holds a worker"): this thread
   * runs the handlers, and as bng_ipoe's: the pool of sessions and the groups are written only
   * on this thread, and the counters are per thread. */
#define _(id)                                                                 \
  vl_api_set_msg_thread_safe (vlibapi_get_main (),                            \
			      pm->msg_id_base + VL_API_##id, 1);
  _ (BNG_PPPOE_CAPABILITIES_GET)
  _ (BNG_PPPOE_GROUP_DUMP)
  _ (BNG_PPPOE_SESSION_DUMP)
#undef _
  return 0;
}

VLIB_INIT_FUNCTION (bng_pppoe_api_init) = {
  .runs_after = VLIB_INITS ("bng_pppoe_init"),
};
