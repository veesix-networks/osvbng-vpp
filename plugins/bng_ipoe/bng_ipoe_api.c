/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Binapi handlers, Context A. Each call is one-shot configuration and
 * runs under the API barrier, which is what makes the pool and bihash
 * writes in bng_ipoe.c safe against the workers.
 */

#include <vnet/vnet.h>
#include <vlibmemory/api.h>
#include <vnet/format_fns.h>
#include <vnet/ip/ip_types_api.h>
#include <vnet/ethernet/ethernet_types_api.h>
#include <vnet/fib/fib_table.h>

#include <bng_ipoe/bng_ipoe.h>
#include <bng_ipoe/bng_ipoe.api_enum.h>
#include <bng_ipoe/bng_ipoe.api_types.h>
#include <bng_qos/bng_qos_codec.h>

#define REPLY_MSG_ID_BASE pm->msg_id_base
#include <vlibapi/api_helper_macros.h>

static void
vl_api_bng_ipoe_capabilities_get_t_handler (
  vl_api_bng_ipoe_capabilities_get_t *mp)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  vl_api_bng_ipoe_capabilities_get_reply_t *rmp;
  int rv = 0;
  REPLY_MACRO2 (VL_API_BNG_IPOE_CAPABILITIES_GET_REPLY, ({
		  rmp->api_version =
		    htonl ((BNG_IPOE_API_MAJOR << 16) | BNG_IPOE_API_MINOR);
		  rmp->ipv4 = true;
		  rmp->ipv6 = true;
		  rmp->anti_spoof = true;
		  rmp->mss_clamp = true;
		  rmp->replace = true;
		  rmp->max_sessions = htonl (pm->max_sessions);
		  rmp->framed_routes = true;
		  /* bng_qos's own answer: loaded, with its conversion. */
		  rmp->qos_policer = pm->qos && pm->qos->logical_2_physical;
		  rmp->qos_scheduler = pm->qos != 0;
		  rmp->qos_hierarchy = pm->qos != 0;
		  rmp->owner_by_address = pm->qos != 0;
		  rmp->group_gate = true;
		  rmp->bfd = true;
		  rmp->any_inner_vlan = true;
		}));
}

static void
vl_api_bng_ipoe_session_add_t_handler (vl_api_bng_ipoe_session_add_t *mp)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  vl_api_bng_ipoe_session_add_reply_t *rmp;
  bng_ipoe_session_args_t a = { 0 };
  u32 index = ~0;
  int rv = 0;

  for (u32 i = 0; i < mp->n_framed_routes && !rv; i++)
    {
      fib_prefix_t pfx;
      ip_prefix_decode (&mp->framed_routes[i], &pfx);
      rv = bng_ipoe_framed_normalize (&pfx);
      vec_add1 (a.framed_routes, pfx);
    }
  if (rv)
    {
      vec_free (a.framed_routes);
      REPLY_MACRO2 (VL_API_BNG_IPOE_SESSION_ADD_REPLY,
		    ({ rmp->session_index = htonl (index); }));
      return;
    }
  clib_memcpy_fast (a.client_mac, mp->client_mac, 6);
  clib_memcpy_fast (a.local_mac, mp->local_mac, 6);
  a.encap_sw_if_index = ntohl (mp->encap_sw_if_index);
  a.outer_vlan = ntohs (mp->outer_vlan);
  a.inner_vlan = ntohs (mp->inner_vlan);
  a.outer_tpid = ntohs (mp->outer_tpid);
  ip4_address_decode (mp->client_ip4, &a.client_ip4);
  ip6_address_decode (mp->client_ip6, &a.client_ip6);
  ip6_address_decode (mp->delegated_prefix.address, &a.delegated_prefix);
  a.delegated_len = mp->delegated_prefix.len;
  ip6_address_decode (mp->client_ll, &a.client_ll);
  a.vrf_id = ntohl (mp->vrf_id);
  a.mss4 = ntohs (mp->mss4);
  a.mss6 = ntohs (mp->mss6);
  bng_qos_policer_decode (&mp->up_policer, &a.policer[BNG_QOS_UP]);
  bng_qos_policer_decode (&mp->down_policer, &a.policer[BNG_QOS_DOWN]);
  bng_qos_sched_decode (&mp->down_scheduler, &a.scheduler);
  bng_ipoe_name_terminate (a.group, mp->group, sizeof (a.group));
  a.bfd.enabled = mp->bfd_enabled;
  a.bfd.local_discr = ntohl (mp->bfd_local_discriminator);
  ip4_address_decode (mp->bfd_local_ip4, &a.bfd.local_ip4);
  a.bfd.desired_min_tx_ms = ntohl (mp->bfd_desired_min_tx_ms);
  a.bfd.required_min_rx_ms = ntohl (mp->bfd_required_min_rx_ms);
  a.bfd.detect_mult = mp->bfd_detect_mult;
  a.bfd.forwarding_reset = mp->bfd_forwarding_reset;

  rv = bng_ipoe_session_add (&a, &index);
  vec_free (a.framed_routes);
  REPLY_MACRO2 (VL_API_BNG_IPOE_SESSION_ADD_REPLY,
		({ rmp->session_index = htonl (index); }));
}

static void
vl_api_bng_ipoe_session_del_t_handler (vl_api_bng_ipoe_session_del_t *mp)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  vl_api_bng_ipoe_session_del_reply_t *rmp;
  ip4_address_t ip;
  ip6_address_t ip6, pd;
  int rv;

  ip4_address_decode (mp->client_ip4, &ip);
  ip6_address_decode (mp->client_ip6, &ip6);
  ip6_address_decode (mp->delegated_prefix.address, &pd);
  rv = bng_ipoe_session_del (ntohl (mp->encap_sw_if_index), ip, &ip6, &pd,
			     mp->delegated_prefix.len);
  REPLY_MACRO (VL_API_BNG_IPOE_SESSION_DEL_REPLY);
}

static void
vl_api_bng_ipoe_interface_enable_disable_t_handler (
  vl_api_bng_ipoe_interface_enable_disable_t *mp)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  vl_api_bng_ipoe_interface_enable_disable_reply_t *rmp;
  int rv =
    bng_ipoe_interface_enable_disable (ntohl (mp->sw_if_index), mp->enable);
  REPLY_MACRO (VL_API_BNG_IPOE_INTERFACE_ENABLE_DISABLE_REPLY);
}

static void
vl_api_bng_ipoe_interface_dump_t_handler (vl_api_bng_ipoe_interface_dump_t *mp)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  vl_api_registration_t *reg =
    vl_api_client_index_to_registration (mp->client_index);
  uword i;
  if (!reg)
    return;
  clib_bitmap_foreach (i, pm->enabled_by_sw_if_index)
    {
      vl_api_bng_ipoe_interface_details_t *rmp =
	vl_msg_api_alloc (sizeof (*rmp));
      clib_memset (rmp, 0, sizeof (*rmp));
      rmp->_vl_msg_id =
	htons (VL_API_BNG_IPOE_INTERFACE_DETAILS + pm->msg_id_base);
      rmp->context = mp->context;
      rmp->sw_if_index = htonl ((u32) i);
      vl_api_send_msg (reg, (u8 *) rmp);
    }
}

/* The tags as the rewrite holds them, read back for the dump. */
static void
rewrite_tags (const bng_ipoe_session_t *sess, u16 *outer, u16 *inner,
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
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  bng_ipoe_session_t *sess = pool_elt_at_index (pm->sessions, index);
  const fib_prefix_t *framed = bng_ipoe_session_framed_routes (index);
  u32 n_framed = vec_len (framed);
  vl_api_bng_ipoe_session_details_t *rmp =
    vl_msg_api_alloc (sizeof (*rmp) + n_framed * sizeof (vl_api_prefix_t));
  vlib_counter_t rx, tx, rx6, tx6;
  bng_ipoe_bfd_info_t bfd;
  u16 outer, inner, tpid;
  fib_protocol_t proto = sess->client_ip4 ? FIB_PROTOCOL_IP4 : FIB_PROTOCOL_IP6;
  u32 fib_index = sess->client_ip4 ? sess->fib_index : sess->fib_index6;

  clib_memset (rmp, 0, sizeof (*rmp) + n_framed * sizeof (vl_api_prefix_t));
  rmp->n_framed_routes = n_framed;
  for (u32 i = 0; i < n_framed; i++)
    ip_prefix_encode (&framed[i], &rmp->framed_routes[i]);
  rmp->_vl_msg_id = htons (VL_API_BNG_IPOE_SESSION_DETAILS + pm->msg_id_base);
  rmp->context = context;
  rmp->session_index = htonl (index);
  clib_memcpy_fast (rmp->client_mac, sess->rewrite, 6);
  clib_memcpy_fast (rmp->local_mac, sess->rewrite + 6, 6);
  rmp->encap_sw_if_index = htonl (sess->encap_sw_if_index);
  rewrite_tags (sess, &outer, &inner, &tpid);
  rmp->outer_vlan = htons (outer);
  rmp->inner_vlan = htons (inner);
  rmp->outer_tpid = htons (tpid);
  clib_memcpy_fast (rmp->client_ip4, &sess->client_ip4, 4);
  ip6_address_encode (&sess->client_ip6, rmp->client_ip6);
  ip6_address_encode (&sess->delegated_prefix, rmp->delegated_prefix.address);
  rmp->delegated_prefix.len = sess->delegated_len;
  ip6_address_encode (&sess->client_ll, rmp->client_ll);
  rmp->vrf_id = htonl (fib_table_get_table_id (fib_index, proto));
  rmp->mss4 = htons (sess->mss4);
  rmp->mss6 = htons (sess->mss6);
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
  bng_qos_sched_encode (pm->qos, sess->scheduler, &rmp->down_scheduler);
  bng_qos_sched_counters_encode (pm->qos, sess->scheduler,
				 &rmp->down_sched_counters);
  clib_strncpy ((char *) rmp->group, (char *) bng_ipoe_group_name (sess->group),
		sizeof (rmp->group) - 1);
  bng_ipoe_bfd_info (index, &bfd);
  rmp->bfd_enabled = bfd.enabled;
  rmp->bfd_local_discriminator = htonl (bfd.local_discr);
  rmp->bfd_remote_discriminator = htonl (bfd.remote_discr);
  clib_memcpy_fast (rmp->bfd_local_ip4, &sess->bfd_local_ip4, 4);
  rmp->bfd_state = bfd.state;
  rmp->bfd_remote_state = bfd.remote_state;
  rmp->bfd_local_diag = bfd.local_diag;
  rmp->bfd_remote_diag = bfd.remote_diag;
  rmp->bfd_desired_min_tx_ms = htonl (bfd.desired_min_tx_ms);
  rmp->bfd_required_min_rx_ms = htonl (bfd.required_min_rx_ms);
  rmp->bfd_detect_mult = bfd.detect_mult;
  rmp->bfd_remote_detect_mult = bfd.remote_detect_mult;
  rmp->bfd_tx_interval_us = htonl (bfd.tx_interval_us);
  rmp->bfd_detection_time_us = htonl (bfd.detection_time_us);
  rmp->bfd_last_change_seconds_ago = htonl (bfd.last_change_seconds_ago);
  rmp->bfd_rx_packets = clib_host_to_net_u64 (bfd.rx_packets);
  rmp->bfd_tx_packets = clib_host_to_net_u64 (bfd.tx_packets);
  rmp->bfd_rx_dropped = clib_host_to_net_u64 (bfd.rx_dropped);
  rmp->bfd_down_count = htonl (bfd.down_count);
  rmp->probe_reflected_packets = clib_host_to_net_u64 (
    vlib_get_simple_counter (&pm->probe_counters, index));
  vl_api_send_msg (reg, (u8 *) rmp);
}

static void
vl_api_bng_ipoe_group_set_backup_t_handler (
  vl_api_bng_ipoe_group_set_backup_t *mp)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  vl_api_bng_ipoe_group_set_backup_reply_t *rmp;
  u8 group[BNG_IPOE_GROUP_NAME_LEN];
  int rv;

  bng_ipoe_name_terminate (group, mp->group, sizeof (group));
  rv = bng_ipoe_group_set_backup (group, mp->backup);
  REPLY_MACRO (VL_API_BNG_IPOE_GROUP_SET_BACKUP_REPLY);
}

/* Every group named so far with its gate as the workers read it and
 * its session count, what `show bng_ipoe groups` prints. */
static void
vl_api_bng_ipoe_group_dump_t_handler (vl_api_bng_ipoe_group_dump_t *mp)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  vl_api_registration_t *reg =
    vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;
  for (u32 i = 0; i < vec_len (pm->group_names); i++)
    {
      vl_api_bng_ipoe_group_details_t *rmp = vl_msg_api_alloc (sizeof (*rmp));
      clib_memset (rmp, 0, sizeof (*rmp));
      rmp->_vl_msg_id = htons (VL_API_BNG_IPOE_GROUP_DETAILS + pm->msg_id_base);
      rmp->context = mp->context;
      clib_strncpy ((char *) rmp->group, (char *) pm->group_names[i],
		    sizeof (rmp->group) - 1);
      rmp->backup = clib_bitmap_get (pm->backup_by_group, i) ? true : false;
      rmp->sessions = htonl (pm->sessions_by_group[i]);
      vl_api_send_msg (reg, (u8 *) rmp);
    }
}

static void
vl_api_want_bng_ipoe_bfd_events_t_handler (vl_api_want_bng_ipoe_bfd_events_t *mp)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  vl_api_want_bng_ipoe_bfd_events_reply_t *rmp;
  bng_ipoe_event_client_t *c;
  int rv = 0, found = 0;

  vec_foreach (c, pm->bfd_event_clients)
    if (c->client_index == mp->client_index)
      {
	found = 1;
	if (!mp->enable_disable)
	  {
	    vec_del1 (pm->bfd_event_clients, c - pm->bfd_event_clients);
	    break;
	  }
	c->client_pid = ntohl (mp->pid);
	break;
      }
  if (!found && mp->enable_disable)
    {
      bng_ipoe_event_client_t nc = { .client_index = mp->client_index,
				     .client_pid = ntohl (mp->pid) };
      vec_add1 (pm->bfd_event_clients, nc);
    }
  if (!found && !mp->enable_disable)
    rv = VNET_API_ERROR_INVALID_REGISTRATION;
  REPLY_MACRO (VL_API_WANT_BNG_IPOE_BFD_EVENTS_REPLY);
}

/*
 * A change of a session's BFD state, from the state machine on the
 * main thread, which never calls this for a session of a backup group.
 * The UP reports the fact and the control plane decides what a Down
 * means (osvbng ADR 0109 point 7). A client that went away without
 * cancelling is forgotten when its registration is gone; an event with
 * nobody listening is counted so the condition is visible.
 */
void
bng_ipoe_bfd_send_event (u32 session_index, u8 previous_state)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  bng_ipoe_session_t *sess = pool_elt_at_index (pm->sessions, session_index);
  bng_ipoe_bfd_info_t bfd;
  int i = 0, sent = 0;

  bng_ipoe_bfd_info (session_index, &bfd);
  while (i < vec_len (pm->bfd_event_clients))
    {
      bng_ipoe_event_client_t *c = &pm->bfd_event_clients[i];
      vl_api_registration_t *reg =
	vl_api_client_index_to_registration (c->client_index);
      if (!reg)
	{
	  vec_del1 (pm->bfd_event_clients, i);
	  continue;
	}
      vl_api_bng_ipoe_bfd_event_t *mp = vl_msg_api_alloc (sizeof (*mp));
      clib_memset (mp, 0, sizeof (*mp));
      mp->_vl_msg_id = htons (VL_API_BNG_IPOE_BFD_EVENT + pm->msg_id_base);
      mp->client_index = c->client_index;
      mp->pid = htonl (c->client_pid);
      mp->session_index = htonl (session_index);
      mp->encap_sw_if_index = htonl (sess->encap_sw_if_index);
      clib_memcpy_fast (mp->client_ip4, &sess->client_ip4, 4);
      clib_memcpy_fast (mp->client_mac, sess->rewrite, 6);
      mp->state = bfd.state;
      mp->previous_state = previous_state;
      mp->local_diag = bfd.local_diag;
      mp->remote_diag = bfd.remote_diag;
      mp->remote_state = bfd.remote_state;
      vl_api_send_msg (reg, (u8 *) mp);
      sent++;
      i++;
    }
  if (sent)
    pm->bfd_events_sent++;
  else
    pm->bfd_events_unconsumed++;
}

static void
vl_api_bng_ipoe_session_dump_t_handler (vl_api_bng_ipoe_session_dump_t *mp)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  vl_api_registration_t *reg =
    vl_api_client_index_to_registration (mp->client_index);
  bng_ipoe_session_t *sess;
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

#include <bng_ipoe/bng_ipoe.api.c>

static clib_error_t *
bng_ipoe_api_init (vlib_main_t *vm)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  pm->msg_id_base = setup_message_id_table ();
  /* No read holds a worker (docs, "No read holds a worker"): this thread
   * runs the handlers, and the pool of sessions, the groups and the interfaces are written
   * only on this thread, and the counters are per thread. Under the barrier
   * the control plane's counter poll held every worker for the length of a
   * dump of every session; at 50,000 that was long enough for the access
   * port's 8,192 receive descriptors to overflow, and a DHCPRELEASE lost
   * there is never sent again (osvbng tests/55-scale-mlx5). */
#define _(id)                                                                 \
  vl_api_set_msg_thread_safe (vlibapi_get_main (),                            \
			      pm->msg_id_base + VL_API_##id, 1);
  _ (BNG_IPOE_CAPABILITIES_GET)
  _ (BNG_IPOE_GROUP_DUMP)
  _ (BNG_IPOE_INTERFACE_DUMP)
  _ (BNG_IPOE_SESSION_DUMP)
#undef _
  return 0;
}

VLIB_INIT_FUNCTION (bng_ipoe_api_init) = {
  .runs_after = VLIB_INITS ("bng_ipoe_init"),
};
