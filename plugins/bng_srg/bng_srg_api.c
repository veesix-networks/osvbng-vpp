/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Binapi handlers, Context A. Each call is one-shot configuration; the
 * worker-visible writes happen under the barrier in bng_srg.c,
 * bng_srg_nd.c and bng_srg_ra.c.
 */

#include <vnet/vnet.h>
#include <vlibmemory/api.h>
#include <vnet/format_fns.h>
#include <vnet/ip/ip_types_api.h>
#include <vnet/ethernet/ethernet_types_api.h>
#include <bng_srg/bng_srg.h>
#include <bng_srg/bng_srg.api_enum.h>
#include <bng_srg/bng_srg.api_types.h>

#define REPLY_MSG_ID_BASE sm->msg_id_base
#include <vlibapi/api_helper_macros.h>

static void
vl_api_bng_srg_capabilities_get_t_handler (
  vl_api_bng_srg_capabilities_get_t *mp)
{
  bng_srg_main_t *sm = &bng_srg_main;
  vl_api_bng_srg_capabilities_get_reply_t *rmp;
  int rv = 0;
  REPLY_MACRO2 (VL_API_BNG_SRG_CAPABILITIES_GET_REPLY, ({
		  rmp->api_version =
		    htonl ((BNG_SRG_API_MAJOR << 16) | BNG_SRG_API_MINOR);
		  rmp->arp_responder = true;
		  rmp->na_responder = true;
		  rmp->ra_sender = true;
		  rmp->max_groups = htonl (4096);
		  rmp->replace = true;
		  rmp->multi_group = true;
		  rmp->local_address = true;
		  rmp->ra_l2tp_link = sm->l2tp_cp_encap_node_idx != ~0;
		  rmp->rs_l2tp_link = sm->l2tp_cp_encap_node_idx != ~0;
		  rmp->ra_ether_link = true;
		  rmp->rs_punt = sm->rs_punt_next != ~0;
		  rmp->nd_probe = true;
		  rmp->ra_link_inner_vlan = true;
		}));
}

static void
vl_api_bng_srg_add_del_t_handler (vl_api_bng_srg_add_del_t *mp)
{
  bng_srg_main_t *sm = &bng_srg_main;
  vl_api_bng_srg_add_del_reply_t *rmp;
  u8 name[BNG_SRG_NAME_LEN];
  mac_address_t mac;
  u32 count = ntohl (mp->sw_if_count);
  u32 *sw_ifs = 0;
  int rv;

  bng_srg_name_terminate (name, mp->name, sizeof (name));
  mac_address_decode (mp->virtual_mac, &mac);
  for (u32 i = 0; i < count; i++)
    vec_add1 (sw_ifs, ntohl (mp->sw_if_indices[i]));
  rv = bng_srg_add_del (name, &mac, sw_ifs, count, mp->is_add);
  vec_free (sw_ifs);
  REPLY_MACRO (VL_API_BNG_SRG_ADD_DEL_REPLY);
}

static void
vl_api_bng_srg_set_state_t_handler (vl_api_bng_srg_set_state_t *mp)
{
  bng_srg_main_t *sm = &bng_srg_main;
  vl_api_bng_srg_set_state_reply_t *rmp;
  u8 name[BNG_SRG_NAME_LEN];
  int rv;
  bng_srg_name_terminate (name, mp->name, sizeof (name));
  rv = bng_srg_set_state (name, mp->is_active);
  REPLY_MACRO (VL_API_BNG_SRG_SET_STATE_REPLY);
}

static void
vl_api_bng_srg_gateway_add_del_t_handler (vl_api_bng_srg_gateway_add_del_t *mp)
{
  bng_srg_main_t *sm = &bng_srg_main;
  vl_api_bng_srg_gateway_add_del_reply_t *rmp;
  u8 name[BNG_SRG_NAME_LEN];
  ip46_address_t addr;
  int rv;
  bng_srg_name_terminate (name, mp->name, sizeof (name));
  u8 is_ip6 = ip_address_decode (&mp->address, &addr) == IP46_TYPE_IP6;
  rv = bng_srg_gateway_add_del (name, &addr, is_ip6, mp->is_add);
  REPLY_MACRO (VL_API_BNG_SRG_GATEWAY_ADD_DEL_REPLY);
}

static void
vl_api_bng_srg_announce_t_handler (vl_api_bng_srg_announce_t *mp)
{
  bng_srg_main_t *sm = &bng_srg_main;
  vl_api_bng_srg_announce_reply_t *rmp;
  u8 name[BNG_SRG_NAME_LEN];
  u32 srg_index, count = ntohl (mp->count);
  bng_srg_announce_entry_arg_t *entries = 0;
  int rv;

  bng_srg_name_terminate (name, mp->name, sizeof (name));
  rv = bng_srg_lookup (name, &srg_index);
  if (rv)
    goto reply;
  for (u32 i = 0; i < count; i++)
    {
      vl_api_bng_srg_announce_entry_t *e = &mp->entries[i];
      bng_srg_announce_entry_arg_t arg = { 0 };
      ip46_address_t ip;
      arg.sw_if_index = ntohl (e->sw_if_index);
      arg.outer_vlan = ntohs (e->outer_vlan);
      arg.inner_vlan = ntohs (e->inner_vlan);
      arg.outer_tpid = ntohs (e->outer_tpid);
      /* An IPv4 entry is an ARP Announcement, an IPv6 one an
       * unsolicited NA (ADR 0041 point 6), in the one paced list. */
      if (ip_address_decode (&e->ip_address, &ip) == IP46_TYPE_IP6)
	{
	  arg.is_ip6 = 1;
	  arg.ip6 = ip.ip6;
	}
      else
	arg.ip4 = ip.ip4;
      vec_add1 (entries, arg);
    }
  rv = bng_srg_announce (srg_index, entries, count);
  vec_free (entries);
reply:
  REPLY_MACRO (VL_API_BNG_SRG_ANNOUNCE_REPLY);
}

static void
vl_api_bng_srg_nd_enable_disable_t_handler (
  vl_api_bng_srg_nd_enable_disable_t *mp)
{
  bng_srg_main_t *sm = &bng_srg_main;
  vl_api_bng_srg_nd_enable_disable_reply_t *rmp;
  int rv = bng_srg_nd_enable_disable (ntohl (mp->sw_if_index), mp->enable);
  REPLY_MACRO (VL_API_BNG_SRG_ND_ENABLE_DISABLE_REPLY);
}

static void
vl_api_bng_srg_ra_config_t_handler (vl_api_bng_srg_ra_config_t *mp)
{
  bng_srg_main_t *sm = &bng_srg_main;
  vl_api_bng_srg_ra_config_reply_t *rmp;
  bng_srg_ra_config_t c = { 0 };
  int rv;

  c.sw_if_index = ntohl (mp->sw_if_index);
  c.max_interval = ntohs (mp->max_interval);
  c.router_lifetime = ntohs (mp->router_lifetime);
  c.hop_limit = mp->hop_limit;
  c.mtu = ntohl (mp->mtu);
  c.managed = mp->managed;
  c.other = mp->other;
  c.n_dns = clib_min (mp->n_dns, BNG_SRG_RA_MAX_DNS);
  for (u32 i = 0; i < c.n_dns; i++)
    ip6_address_decode (mp->dns[i], &c.dns[i]);
  c.dnssl_len = clib_min (mp->dnssl_len, BNG_SRG_RA_MAX_DNSSL);
  clib_memcpy (c.dnssl, mp->dnssl, c.dnssl_len);
  c.pppoe_session_id = ntohs (mp->pppoe_session_id);
  clib_memcpy (c.client_mac, mp->client_mac, 6);
  c.outer_vlan = ntohs (mp->outer_vlan);
  c.inner_vlan = ntohs (mp->inner_vlan);
  c.outer_tpid = ntohs (mp->outer_tpid);
  c.n_prefixes = clib_min (mp->n_prefixes, BNG_SRG_RA_MAX_PREFIXES);
  for (u32 i = 0; i < c.n_prefixes; i++)
    {
      ip6_address_decode (mp->prefix[i].address, &c.prefixes[i].prefix);
      c.prefixes[i].prefix_len = mp->prefix[i].len;
      c.prefixes[i].valid_lifetime = ntohl (mp->prefix_valid[i]);
      c.prefixes[i].preferred_lifetime = ntohl (mp->prefix_preferred[i]);
      c.prefixes[i].flags = mp->prefix_flags[i];
    }
  bng_srg_name_terminate (c.srg_name, mp->srg_name, sizeof (c.srg_name));
  c.is_l2tp = mp->l2tp_link;
  c.l2tp_session_index = ntohl (mp->l2tp_session_index);
  c.is_ether = mp->ether_link;
  c.probe_interval = ntohs (mp->probe_interval);
  c.probe_max_missed = mp->probe_max_missed;
  ip6_address_decode (mp->probe_target, &c.probe_target);
  rv = bng_srg_ra_config (&c, mp->is_add);
  REPLY_MACRO (VL_API_BNG_SRG_RA_CONFIG_REPLY);
}

static void
vl_api_want_bng_srg_unreachable_events_t_handler (
  vl_api_want_bng_srg_unreachable_events_t *mp)
{
  bng_srg_main_t *sm = &bng_srg_main;
  vl_api_want_bng_srg_unreachable_events_reply_t *rmp;
  bng_srg_event_client_t *c;
  int rv = 0, found = 0;

  vec_foreach (c, sm->event_clients)
    if (c->client_index == mp->client_index)
      {
	found = 1;
	if (!mp->enable_disable)
	  {
	    vec_del1 (sm->event_clients, c - sm->event_clients);
	    break;
	  }
	c->client_pid = ntohl (mp->pid);
	break;
      }
  if (!found && mp->enable_disable)
    {
      bng_srg_event_client_t nc = { .client_index = mp->client_index,
				    .client_pid = ntohl (mp->pid) };
      vec_add1 (sm->event_clients, nc);
    }
  if (!found && !mp->enable_disable)
    rv = VNET_API_ERROR_INVALID_REGISTRATION;
  REPLY_MACRO (VL_API_WANT_BNG_SRG_UNREACHABLE_EVENTS_REPLY);
}

/*
 * Called from the RA process, main thread, for a link whose subscriber
 * missed its probes. A client that went away without cancelling is
 * forgotten when its registration is gone; a report with nobody
 * listening is counted, so the condition is visible.
 */
void
bng_srg_send_unreachable_event (const bng_srg_ra_t *ra)
{
  bng_srg_main_t *sm = &bng_srg_main;
  int i = 0, sent = 0;

  while (i < vec_len (sm->event_clients))
    {
      bng_srg_event_client_t *c = &sm->event_clients[i];
      vl_api_registration_t *reg =
	vl_api_client_index_to_registration (c->client_index);
      if (!reg)
	{
	  vec_del1 (sm->event_clients, i);
	  continue;
	}
      vl_api_bng_srg_unreachable_event_t *mp =
	vl_msg_api_alloc (sizeof (*mp));
      clib_memset (mp, 0, sizeof (*mp));
      mp->_vl_msg_id =
	htons (VL_API_BNG_SRG_UNREACHABLE_EVENT + sm->msg_id_base);
      mp->client_index = c->client_index;
      mp->pid = htonl (c->client_pid);
      mp->sw_if_index = htonl (ra->sw_if_index);
      clib_memcpy_fast (mp->client_mac, ra->client_mac, 6);
      mp->missed = htonl (ra->probe_missed);
      mp->inner_vlan = htons (ra->inner_vlan);
      vl_api_send_msg (reg, (u8 *) mp);
      sent++;
      i++;
    }
  if (sent)
    sm->unreachable_events++;
  else
    sm->unreachable_unconsumed++;
}

static void
vl_api_bng_srg_ra_listener_add_del_t_handler (
  vl_api_bng_srg_ra_listener_add_del_t *mp)
{
  bng_srg_main_t *sm = &bng_srg_main;
  vl_api_bng_srg_ra_listener_add_del_reply_t *rmp;
  ip6_address_t ll;
  int rv;
  u8 srg_name[BNG_SRG_NAME_LEN];
  ip6_address_decode (mp->client_ll, &ll);
  bng_srg_name_terminate (srg_name, mp->srg_name, sizeof (srg_name));
  rv = bng_srg_ra_listener_add_del (ntohl (mp->sw_if_index), mp->client_mac,
				    &ll, ntohs (mp->outer_vlan),
				    ntohs (mp->inner_vlan),
				    ntohs (mp->outer_tpid), srg_name,
				    mp->is_add);
  REPLY_MACRO (VL_API_BNG_SRG_RA_LISTENER_ADD_DEL_REPLY);
}

static void
vl_api_bng_srg_nd_dump_t_handler (vl_api_bng_srg_nd_dump_t *mp)
{
  bng_srg_main_t *sm = &bng_srg_main;
  vl_api_registration_t *reg =
    vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;
  for (u32 i = 0; i < vec_len (sm->nd_enabled); i++)
    {
      if (!sm->nd_enabled[i])
	continue;
      vl_api_bng_srg_nd_details_t *rmp = vl_msg_api_alloc (sizeof (*rmp));
      bng_srg_ra_t *ra = bng_srg_ra_get (i);
      clib_memset (rmp, 0, sizeof (*rmp));
      rmp->_vl_msg_id = htons (VL_API_BNG_SRG_ND_DETAILS + sm->msg_id_base);
      rmp->context = mp->context;
      rmp->sw_if_index = htonl (i);
      if (ra)
	{
	  rmp->ra_configured = true;
	  rmp->max_interval = htons (ra->max_interval);
	  rmp->router_lifetime = htons (ra->router_lifetime);
	  rmp->hop_limit = ra->hop_limit;
	  rmp->mtu = htonl (ra->mtu);
	  rmp->managed = ra->managed != 0;
	  rmp->other = ra->other != 0;
	  rmp->n_dns = ra->n_dns;
	  for (u32 j = 0; j < ra->n_dns; j++)
	    ip6_address_encode (&ra->dns[j], rmp->dns[j]);
	  rmp->dnssl_len = ra->dnssl_len;
	  clib_memcpy (rmp->dnssl, ra->dnssl, ra->dnssl_len);
	  rmp->listeners = htonl (ra->listeners);
	}
      vl_api_send_msg (reg, (u8 *) rmp);
    }
}

static void
send_details (vl_api_registration_t *reg, u32 context, u32 srg_index)
{
  bng_srg_main_t *sm = &bng_srg_main;
  bng_srg_t *srg = pool_elt_at_index (sm->srgs, srg_index);
  vl_api_bng_srg_details_t *rmp = vl_msg_api_alloc (sizeof (*rmp));
  clib_memset (rmp, 0, sizeof (*rmp));
  rmp->_vl_msg_id = htons (VL_API_BNG_SRG_DETAILS + sm->msg_id_base);
  rmp->context = context;
  clib_strncpy ((char *) rmp->name, (char *) srg->name, sizeof (rmp->name) - 1);
  mac_address_encode (&srg->virtual_mac, rmp->virtual_mac);
  rmp->is_active = srg->is_active ? true : false;
  rmp->n_interfaces = htonl (vec_len (srg->sw_if_indices));
  rmp->n_gateways = htonl (vec_len (srg->gateways4) + vec_len (srg->gateways6));
  rmp->arp_replied = clib_host_to_net_u64 (bng_srg_arp_replied (srg_index));
  rmp->arp_dropped_backup =
    clib_host_to_net_u64 (bng_srg_arp_dropped_backup (srg_index));
  rmp->na_replied = clib_host_to_net_u64 (bng_srg_na_replied (srg_index));
  rmp->na_dropped_backup =
    clib_host_to_net_u64 (bng_srg_na_dropped_backup (srg_index));
  rmp->garp_sent = clib_host_to_net_u64 (sm->garp_sent[srg_index]);
  rmp->na_sent = clib_host_to_net_u64 (sm->na_sent[srg_index]);
  rmp->announce_skipped =
    clib_host_to_net_u64 (sm->announce_skipped[srg_index]);
  rmp->mac_adds = clib_host_to_net_u64 (sm->mac_adds[srg_index]);
  rmp->mac_removes = clib_host_to_net_u64 (sm->mac_removes[srg_index]);
  vl_api_send_msg (reg, (u8 *) rmp);
}

static void
vl_api_bng_srg_dump_t_handler (vl_api_bng_srg_dump_t *mp)
{
  bng_srg_main_t *sm = &bng_srg_main;
  vl_api_registration_t *reg =
    vl_api_client_index_to_registration (mp->client_index);
  u8 name[BNG_SRG_NAME_LEN];
  if (!reg)
    return;
  bng_srg_name_terminate (name, mp->name, sizeof (name));
  if (name[0])
    {
      u32 srg_index;
      if (bng_srg_lookup (name, &srg_index) == 0)
	send_details (reg, mp->context, srg_index);
      return;
    }
  bng_srg_t *srg;
  pool_foreach (srg, sm->srgs)
    send_details (reg, mp->context, srg - sm->srgs);
}

/* Members and gateways are separate dumps because a VPP API message
 * carries at most one variable-length array; adoption after a control
 * plane restart needs both lists exactly. */
static void
vl_api_bng_srg_member_dump_t_handler (vl_api_bng_srg_member_dump_t *mp)
{
  bng_srg_main_t *sm = &bng_srg_main;
  vl_api_registration_t *reg =
    vl_api_client_index_to_registration (mp->client_index);
  u8 name[BNG_SRG_NAME_LEN];
  u32 srg_index;
  if (!reg)
    return;
  bng_srg_name_terminate (name, mp->name, sizeof (name));
  if (bng_srg_lookup (name, &srg_index) != 0)
    return;
  bng_srg_t *srg = pool_elt_at_index (sm->srgs, srg_index);
  for (u32 i = 0; i < vec_len (srg->sw_if_indices); i++)
    {
      vl_api_bng_srg_member_details_t *rmp = vl_msg_api_alloc (sizeof (*rmp));
      clib_memset (rmp, 0, sizeof (*rmp));
      rmp->_vl_msg_id = htons (VL_API_BNG_SRG_MEMBER_DETAILS + sm->msg_id_base);
      rmp->context = mp->context;
      clib_strncpy ((char *) rmp->name, (char *) srg->name, sizeof (rmp->name) - 1);
      rmp->sw_if_index = htonl (srg->sw_if_indices[i]);
      vl_api_send_msg (reg, (u8 *) rmp);
    }
}

static void
send_gateway (vl_api_registration_t *reg, u32 context, const bng_srg_t *srg,
	      const ip46_address_t *a, ip46_type_t type)
{
  bng_srg_main_t *sm = &bng_srg_main;
  vl_api_bng_srg_gateway_details_t *rmp = vl_msg_api_alloc (sizeof (*rmp));
  clib_memset (rmp, 0, sizeof (*rmp));
  rmp->_vl_msg_id = htons (VL_API_BNG_SRG_GATEWAY_DETAILS + sm->msg_id_base);
  rmp->context = context;
  clib_strncpy ((char *) rmp->name, (char *) srg->name, sizeof (rmp->name) - 1);
  ip_address_encode (a, type, &rmp->address);
  vl_api_send_msg (reg, (u8 *) rmp);
}

static void
vl_api_bng_srg_gateway_dump_t_handler (vl_api_bng_srg_gateway_dump_t *mp)
{
  bng_srg_main_t *sm = &bng_srg_main;
  vl_api_registration_t *reg =
    vl_api_client_index_to_registration (mp->client_index);
  u8 name[BNG_SRG_NAME_LEN];
  u32 srg_index;
  if (!reg)
    return;
  bng_srg_name_terminate (name, mp->name, sizeof (name));
  if (bng_srg_lookup (name, &srg_index) != 0)
    return;
  bng_srg_t *srg = pool_elt_at_index (sm->srgs, srg_index);
  for (u32 i = 0; i < vec_len (srg->gateways4); i++)
    {
      ip46_address_t a = { 0 };
      a.ip4 = srg->gateways4[i];
      send_gateway (reg, mp->context, srg, &a, IP46_TYPE_IP4);
    }
  for (u32 i = 0; i < vec_len (srg->gateways6); i++)
    {
      ip46_address_t a = { 0 };
      a.ip6 = srg->gateways6[i];
      send_gateway (reg, mp->context, srg, &a, IP46_TYPE_IP6);
    }
}

static void
vl_api_bng_srg_local_address_add_del_t_handler (
  vl_api_bng_srg_local_address_add_del_t *mp)
{
  bng_srg_main_t *sm = &bng_srg_main;
  vl_api_bng_srg_local_address_add_del_reply_t *rmp;
  u8 name[BNG_SRG_NAME_LEN];
  ip46_address_t addr;
  int rv;
  bng_srg_name_terminate (name, mp->name, sizeof (name));
  u8 is_ip6 = ip_address_decode (&mp->address, &addr) == IP46_TYPE_IP6;
  rv = bng_srg_local_address_add_del (name, ntohl (mp->table_id), &addr,
				      is_ip6, mp->is_add);
  REPLY_MACRO (VL_API_BNG_SRG_LOCAL_ADDRESS_ADD_DEL_REPLY);
}

static void
vl_api_bng_srg_local_address_dump_t_handler (
  vl_api_bng_srg_local_address_dump_t *mp)
{
  bng_srg_main_t *sm = &bng_srg_main;
  vl_api_registration_t *reg =
    vl_api_client_index_to_registration (mp->client_index);
  u8 name[BNG_SRG_NAME_LEN];
  u32 srg_index;
  if (!reg)
    return;
  bng_srg_name_terminate (name, mp->name, sizeof (name));
  if (bng_srg_lookup (name, &srg_index) != 0)
    return;
  bng_srg_t *srg = pool_elt_at_index (sm->srgs, srg_index);
  for (u32 i = 0; i < vec_len (srg->local_addresses); i++)
    {
      bng_srg_local_address_t *la = &srg->local_addresses[i];
      vl_api_bng_srg_local_address_details_t *rmp =
	vl_msg_api_alloc (sizeof (*rmp));
      clib_memset (rmp, 0, sizeof (*rmp));
      rmp->_vl_msg_id =
	htons (VL_API_BNG_SRG_LOCAL_ADDRESS_DETAILS + sm->msg_id_base);
      rmp->context = mp->context;
      clib_strncpy ((char *) rmp->name, (char *) srg->name,
		    sizeof (rmp->name) - 1);
      rmp->table_id = htonl (la->table_id);
      ip_address_encode (&la->address,
			 la->is_ip6 ? IP46_TYPE_IP6 : IP46_TYPE_IP4,
			 &rmp->address);
      vl_api_send_msg (reg, (u8 *) rmp);
    }
}

#include <bng_srg/bng_srg.api.c>

static clib_error_t *
bng_srg_api_init (vlib_main_t *vm)
{
  bng_srg_main_t *sm = &bng_srg_main;
  sm->msg_id_base = setup_message_id_table ();
  /* No read holds a worker (docs, "No read holds a worker"): this thread
   * runs the handlers, and the groups, their members and addresses and the links are written
   * only by this file's handlers and the processes on this thread. */
#define _(id)                                                                 \
  vl_api_set_msg_thread_safe (vlibapi_get_main (),                            \
			      sm->msg_id_base + VL_API_##id, 1);
  _ (BNG_SRG_CAPABILITIES_GET)
  _ (BNG_SRG_ND_DUMP)
  _ (BNG_SRG_DUMP)
  _ (BNG_SRG_MEMBER_DUMP)
  _ (BNG_SRG_GATEWAY_DUMP)
  _ (BNG_SRG_LOCAL_ADDRESS_DUMP)
#undef _
  return 0;
}

VLIB_INIT_FUNCTION (bng_srg_api_init) = {
  .runs_after = VLIB_INITS ("bng_srg_init"),
};
