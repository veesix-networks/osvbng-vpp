/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Binapi handlers, Context A. Each call is one-shot configuration and
 * runs under the API barrier, which is what makes the pool and bihash
 * writes in bng_l2tp.c safe against the workers.
 */

#include <vnet/vnet.h>
#include <vlibmemory/api.h>
#include <vnet/format_fns.h>
#include <vnet/ip/ip_types_api.h>

#include <bng_l2tp/bng_l2tp.h>
#include <bng_l2tp/bng_l2tp.api_enum.h>
#include <bng_l2tp/bng_l2tp.api_types.h>
#include <bng_qos/bng_qos_codec.h>

#define REPLY_MSG_ID_BASE lm->msg_id_base
#include <vlibapi/api_helper_macros.h>

static void
vl_api_bng_l2tp_capabilities_get_t_handler (
  vl_api_bng_l2tp_capabilities_get_t *mp)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  vl_api_bng_l2tp_capabilities_get_reply_t *rmp;
  int rv = 0;
  REPLY_MACRO2 (VL_API_BNG_L2TP_CAPABILITIES_GET_REPLY, ({
		  rmp->api_version =
		    htonl ((BNG_L2TP_API_MAJOR << 16) | BNG_L2TP_API_MINOR);
		  rmp->lns = true;
		  rmp->lac_bridge = lm->pppoe_bridge_next_arc != ~0;
		  rmp->underlay_ip4 = true;
		  rmp->underlay_ip6 = true;
		  rmp->data_sequencing = true;
		  rmp->control_rate_limit = true;
		  rmp->dscp_marking = true;
		  rmp->lcp_echo_offload = true;
		  rmp->control_punt = lm->punt_next_arc != ~0;
		  /* bng_qos's own answer: loaded, with its conversion. */
		  rmp->qos_policer = lm->qos && lm->qos->logical_2_physical;
		  rmp->qos_scheduler = lm->qos != 0;
		  rmp->max_tunnels = htonl (lm->max_tunnels);
		  rmp->max_sessions = htonl (lm->max_sessions);
		}));
}

static void
vl_api_bng_l2tp_tunnel_add_t_handler (vl_api_bng_l2tp_tunnel_add_t *mp)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  vl_api_bng_l2tp_tunnel_add_reply_t *rmp;
  bng_l2tp_tunnel_args_t a = { 0 };
  u32 index = ~0;
  int rv;
  ip46_type_t lt = ip_address_decode (&mp->local_address, &a.local);
  ip46_type_t pt = ip_address_decode (&mp->peer_address, &a.peer);

  a.is_ip6 = lt == IP46_TYPE_IP6;
  a.vrf_id = ntohl (mp->vrf_id);
  a.local_tunnel_id = ntohs (mp->local_tunnel_id);
  a.peer_tunnel_id = ntohs (mp->peer_tunnel_id);
  a.peer_port = ntohs (mp->peer_port);
  a.df = mp->df;
  a.data_checksum = mp->data_checksum;
  a.has_control_dscp = mp->has_control_dscp;
  a.control_dscp = mp->control_dscp;
  a.control_rate = ntohl (mp->control_rate);
  a.control_burst = ntohl (mp->control_burst);
  /* Both ends of one family: a tunnel has one underlay. */
  rv = lt != pt ? VNET_API_ERROR_INVALID_VALUE :
		  bng_l2tp_tunnel_add (&a, &index);
  REPLY_MACRO2 (VL_API_BNG_L2TP_TUNNEL_ADD_REPLY,
		({ rmp->tunnel_index = htonl (index); }));
}

static void
vl_api_bng_l2tp_tunnel_del_t_handler (vl_api_bng_l2tp_tunnel_del_t *mp)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  vl_api_bng_l2tp_tunnel_del_reply_t *rmp;
  ip46_address_t local;
  ip46_type_t lt = ip_address_decode (&mp->local_address, &local);
  int rv = bng_l2tp_tunnel_del (ntohl (mp->vrf_id), &local,
				lt == IP46_TYPE_IP6,
				ntohs (mp->local_tunnel_id));
  REPLY_MACRO (VL_API_BNG_L2TP_TUNNEL_DEL_REPLY);
}

static u64
tunnel_counter (bng_l2tp_tunnel_counter_t c, u32 index)
{
  return vlib_get_simple_counter (&bng_l2tp_main.tunnel_counters[c], index);
}

static void
vl_api_bng_l2tp_tunnel_dump_t_handler (vl_api_bng_l2tp_tunnel_dump_t *mp)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  vl_api_registration_t *reg =
    vl_api_client_index_to_registration (mp->client_index);
  bng_l2tp_tunnel_t *t;
  if (!reg)
    return;
  pool_foreach (t, lm->tunnels)
    {
      vl_api_bng_l2tp_tunnel_details_t *rmp = vl_msg_api_alloc (sizeof (*rmp));
      u32 index = t - lm->tunnels;
      int is_ip6 = (t->flags & BNG_L2TP_T_IP6) != 0;
      ip46_type_t type = is_ip6 ? IP46_TYPE_IP6 : IP46_TYPE_IP4;

      clib_memset (rmp, 0, sizeof (*rmp));
      rmp->_vl_msg_id = htons (VL_API_BNG_L2TP_TUNNEL_DETAILS + lm->msg_id_base);
      rmp->context = mp->context;
      rmp->tunnel_index = htonl (index);
      rmp->vrf_id = htonl (bng_l2tp_table_id (t->fib_index, is_ip6));
      ip_address_encode (&t->local, type, &rmp->local_address);
      ip_address_encode (&t->peer, type, &rmp->peer_address);
      rmp->local_tunnel_id = htons (t->local_tunnel_id);
      rmp->peer_tunnel_id = t->peer_tunnel_id; /* held in network order */
      rmp->peer_port = t->peer_port;
      rmp->df = (t->flags & BNG_L2TP_T_DF) != 0;
      rmp->data_checksum = (t->flags & BNG_L2TP_T_DATA_CKSUM) != 0;
      rmp->has_control_dscp = t->has_control_dscp;
      rmp->control_dscp = t->control_dscp;
      rmp->control_rate = htonl (t->control_rate);
      rmp->control_burst = htonl (t->control_burst);
      rmp->sessions = htonl (t->n_sessions);
      rmp->reachable = !(t->flags & BNG_L2TP_T_UNREACHABLE);
      rmp->path_mtu = htons (t->mtu);
      rmp->checksum_offload = (t->flags & BNG_L2TP_T_CKSUM_OFFLOAD) != 0;
      rmp->control_owner_thread = htons (t->control_owner);
#define _(f, n)                                                               \
  rmp->f = clib_host_to_net_u64 (                                             \
    tunnel_counter (BNG_L2TP_TUNNEL_COUNTER_##n, index));
      _ (control_rx, CONTROL_RX)
      _ (control_tx, CONTROL_TX)
      _ (control_limited, CONTROL_LIMITED)
      _ (peer_mismatch, PEER_MISMATCH)
      _ (unreachable, UNREACHABLE)
      _ (fragmented, FRAGMENTED)
      _ (df_drop, DF_DROP)
#undef _
      vl_api_send_msg (reg, (u8 *) rmp);
    }
}

static void
vl_api_bng_l2tp_session_add_t_handler (vl_api_bng_l2tp_session_add_t *mp)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  vl_api_bng_l2tp_session_add_reply_t *rmp;
  bng_l2tp_session_args_t a = { 0 };
  u32 index = ~0;
  int rv = 0;

  for (u32 i = 0; i < mp->n_framed_routes && !rv; i++)
    {
      fib_prefix_t pfx;
      ip_prefix_decode (&mp->framed_routes[i], &pfx);
      rv = bng_l2tp_framed_normalize (&pfx);
      vec_add1 (a.framed_routes, pfx);
    }
  if (!rv)
    {
      a.tunnel_index = ntohl (mp->tunnel_index);
      a.local_session_id = ntohs (mp->local_session_id);
      a.peer_session_id = ntohs (mp->peer_session_id);
      ip4_address_decode (mp->client_ip4, &a.client_ip4);
      ip6_address_decode (mp->slaac_prefix.address, &a.slaac_prefix);
      ip6_address_decode (mp->delegated_prefix.address, &a.delegated_prefix);
      a.delegated_len = mp->delegated_prefix.len;
      ip6_address_decode (mp->client_ip6, &a.client_ip6);
      a.vrf_id = ntohl (mp->vrf_id);
      a.ppp_mtu = ntohs (mp->ppp_mtu);
      a.mss4 = ntohs (mp->mss4);
      a.mss6 = ntohs (mp->mss6);
      a.send_sequence = mp->send_sequence;
      a.has_dscp = mp->has_session_dscp;
      a.dscp = mp->session_dscp;
      a.echo_enabled = mp->echo_enabled;
      a.echo_interval = ntohl (mp->echo_interval);
      a.echo_max_missed = ntohl (mp->echo_max_missed);
      a.tx_magic = ntohl (mp->tx_magic);
      a.rx_magic = ntohl (mp->rx_magic);
      bng_qos_policer_decode (&mp->up_policer, &a.policer[BNG_QOS_UP]);
      bng_qos_policer_decode (&mp->down_policer, &a.policer[BNG_QOS_DOWN]);
      bng_qos_sched_decode (&mp->down_scheduler, &a.scheduler);
      bng_l2tp_name_terminate (a.group, mp->group, sizeof (a.group));
      rv = bng_l2tp_session_add (&a, &index);
    }
  vec_free (a.framed_routes);
  REPLY_MACRO2 (VL_API_BNG_L2TP_SESSION_ADD_REPLY,
		({ rmp->session_index = htonl (index); }));
}

static void
vl_api_bng_l2tp_bridge_add_t_handler (vl_api_bng_l2tp_bridge_add_t *mp)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  vl_api_bng_l2tp_bridge_add_reply_t *rmp;
  bng_l2tp_session_args_t a = { 0 };
  u32 index = ~0;
  int rv;

  a.tunnel_index = ntohl (mp->tunnel_index);
  a.local_session_id = ntohs (mp->local_session_id);
  a.peer_session_id = ntohs (mp->peer_session_id);
  a.bridged = 1;
  a.bridge = ntohl (mp->access_session_index);
  a.has_dscp = mp->has_session_dscp;
  a.dscp = mp->session_dscp;
  rv = bng_l2tp_session_add (&a, &index);
  REPLY_MACRO2 (VL_API_BNG_L2TP_BRIDGE_ADD_REPLY,
		({ rmp->session_index = htonl (index); }));
}

static void
vl_api_bng_l2tp_session_del_t_handler (vl_api_bng_l2tp_session_del_t *mp)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  vl_api_bng_l2tp_session_del_reply_t *rmp;
  int rv = bng_l2tp_session_del (ntohl (mp->tunnel_index),
				 ntohs (mp->local_session_id));
  REPLY_MACRO (VL_API_BNG_L2TP_SESSION_DEL_REPLY);
}

static void
send_session_details (vl_api_registration_t *reg, u32 context, u32 index)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  bng_l2tp_session_t *sess = pool_elt_at_index (lm->sessions, index);
  bng_l2tp_echo_t *echo = &lm->echoes[index];
  const fib_prefix_t *framed = bng_l2tp_session_framed_routes (index);
  u32 n_framed = vec_len (framed);
  vl_api_bng_l2tp_session_details_t *rmp =
    vl_msg_api_alloc (sizeof (*rmp) + n_framed * sizeof (vl_api_prefix_t));
  vlib_counter_t rx, tx, rx6, tx6;
  ip6_address_t slaac = { 0 };
  u32 sched;

  clib_memset (rmp, 0, sizeof (*rmp) + n_framed * sizeof (vl_api_prefix_t));
  rmp->_vl_msg_id = htons (VL_API_BNG_L2TP_SESSION_DETAILS + lm->msg_id_base);
  rmp->context = context;
  rmp->session_index = htonl (index);
  rmp->tunnel_index = htonl (sess->tunnel_index);
  rmp->local_session_id = htons (sess->local_session_id);
  rmp->peer_session_id = sess->peer_session_id; /* held in network order */
  rmp->next_ns = htons (sess->ns);
  rmp->has_session_dscp = sess->has_dscp;
  rmp->session_dscp = sess->tos >> 2;
  if (sess->flags & BNG_L2TP_S_BRIDGE)
    {
      rmp->bridged = true;
      rmp->access_session_index = htonl (sess->bridge);
      rmp->peer_sequences = sess->peer_sequences != 0;
      vl_api_send_msg (reg, (u8 *) rmp);
      return;
    }
  rmp->n_framed_routes = n_framed;
  for (u32 i = 0; i < n_framed; i++)
    ip_prefix_encode (&framed[i], &rmp->framed_routes[i]);
  clib_memcpy_fast (rmp->client_ip4, &sess->client_ip4, 4);
  slaac.as_u64[0] = sess->slaac_prefix;
  ip6_address_encode (&slaac, rmp->slaac_prefix.address);
  rmp->slaac_prefix.len = sess->slaac_prefix ? 64 : 0;
  ip6_address_encode (&sess->delegated_prefix, rmp->delegated_prefix.address);
  rmp->delegated_prefix.len = sess->delegated_len;
  ip6_address_encode (&sess->client_ip6, rmp->client_ip6);
  /* The table the add was given, read from the family that holds one. */
  rmp->vrf_id = htonl (sess->client_ip4 ?
			 bng_l2tp_table_id (sess->decap_fib_index, 0) :
			 bng_l2tp_table_id (sess->decap_fib_index6, 1));
  rmp->ppp_mtu = htons (sess->ppp_mtu);
  rmp->mss4 = htons (sess->mss4);
  rmp->mss6 = htons (sess->mss6);
  rmp->send_sequence = (sess->flags & BNG_L2TP_S_SEQ) != 0;
  rmp->echo_enabled = (sess->flags & BNG_L2TP_S_ECHO) != 0;
  rmp->echo_interval = htonl (echo->interval);
  rmp->echo_max_missed = htonl (echo->max_missed);
  rmp->tx_magic = htonl (echo->tx_magic);
  rmp->rx_magic = htonl (echo->rx_magic);
  rmp->echo_missed = htonl (echo->missed);
  rmp->echo_timed_out = echo->timed_out ? true : false;
  rmp->echo_sent = clib_host_to_net_u64 (echo->requests_sent);
  rmp->echo_timeouts_reported = clib_host_to_net_u64 (echo->timeouts_reported);
  vlib_get_combined_counter (&lm->rx_counters, index, &rx);
  vlib_get_combined_counter (&lm->tx_counters, index, &tx);
  vlib_get_combined_counter (&lm->rx6_counters, index, &rx6);
  vlib_get_combined_counter (&lm->tx6_counters, index, &tx6);
  rmp->rx_packets = clib_host_to_net_u64 (rx.packets);
  rmp->rx_bytes = clib_host_to_net_u64 (rx.bytes);
  rmp->tx_packets = clib_host_to_net_u64 (tx.packets);
  rmp->tx_bytes = clib_host_to_net_u64 (tx.bytes);
  rmp->rx6_packets = clib_host_to_net_u64 (rx6.packets);
  rmp->rx6_bytes = clib_host_to_net_u64 (rx6.bytes);
  rmp->tx6_packets = clib_host_to_net_u64 (tx6.packets);
  rmp->tx6_bytes = clib_host_to_net_u64 (tx6.bytes);
  bng_qos_policer_encode (lm->qos, sess->policer[BNG_QOS_UP], &rmp->up_policer);
  bng_qos_policer_encode (lm->qos, sess->policer[BNG_QOS_DOWN],
			  &rmp->down_policer);
  bng_qos_counters_encode (lm->qos, sess->policer[BNG_QOS_UP],
			   &rmp->up_counters);
  bng_qos_counters_encode (lm->qos, sess->policer[BNG_QOS_DOWN],
			   &rmp->down_counters);
  rmp->owner_thread = htons (sess->owner);
  sched = (sess->flags & BNG_L2TP_S_SCHED) ? sess->scheduler : BNG_QOS_NO_SCHED;
  bng_qos_sched_encode (lm->qos, sched, &rmp->down_scheduler);
  bng_qos_sched_counters_encode (lm->qos, sched, &rmp->down_sched_counters);
  clib_strncpy ((char *) rmp->group, (char *) bng_l2tp_group_name (sess->group),
		sizeof (rmp->group) - 1);
  vl_api_send_msg (reg, (u8 *) rmp);
}

static void
vl_api_bng_l2tp_session_dump_t_handler (vl_api_bng_l2tp_session_dump_t *mp)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  vl_api_registration_t *reg =
    vl_api_client_index_to_registration (mp->client_index);
  bng_l2tp_session_t *sess;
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
	  if (!pool_is_free_index (lm->sessions, index))
	    send_session_details (reg, mp->context, index);
	}
      return;
    }
  pool_foreach (sess, lm->sessions)
    send_session_details (reg, mp->context, sess - lm->sessions);
}

static void
vl_api_bng_l2tp_circuit_add_t_handler (vl_api_bng_l2tp_circuit_add_t *mp)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  vl_api_bng_l2tp_circuit_add_reply_t *rmp;
  bng_l2tp_circuit_args_t a = { 0 };
  u32 index = ~0;
  int rv = 0;
  ip46_type_t lt = ip_address_decode (&mp->local_address, &a.local);

  a.is_ip6 = lt == IP46_TYPE_IP6;
  a.vrf_id = ntohl (mp->vrf_id);
  a.setup_rate = ntohl (mp->setup_rate);
  a.setup_burst = ntohl (mp->setup_burst);
  for (u32 i = 0; i < mp->n_peers && !rv; i++)
    {
      fib_prefix_t pfx;
      bng_l2tp_peer_t p = { 0 };
      ip_prefix_decode (&mp->peers[i], &pfx);
      /* A peer of the other family could never match. */
      if ((pfx.fp_proto == FIB_PROTOCOL_IP6) != a.is_ip6)
	rv = VNET_API_ERROR_INVALID_VALUE;
      p.address = pfx.fp_addr;
      p.len = pfx.fp_len;
      vec_add1 (a.peers, p);
    }
  if (!rv)
    rv = bng_l2tp_circuit_add (&a, &index);
  vec_free (a.peers);
  REPLY_MACRO2 (VL_API_BNG_L2TP_CIRCUIT_ADD_REPLY,
		({ rmp->circuit_index = htonl (index); }));
}

static void
vl_api_bng_l2tp_circuit_del_t_handler (vl_api_bng_l2tp_circuit_del_t *mp)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  vl_api_bng_l2tp_circuit_del_reply_t *rmp;
  ip46_address_t local;
  ip46_type_t lt = ip_address_decode (&mp->local_address, &local);
  int rv = bng_l2tp_circuit_del (ntohl (mp->vrf_id), &local,
				 lt == IP46_TYPE_IP6);
  REPLY_MACRO (VL_API_BNG_L2TP_CIRCUIT_DEL_REPLY);
}

static void
vl_api_bng_l2tp_circuit_dump_t_handler (vl_api_bng_l2tp_circuit_dump_t *mp)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  vl_api_registration_t *reg =
    vl_api_client_index_to_registration (mp->client_index);
  bng_l2tp_circuit_t *c;
  if (!reg)
    return;
  pool_foreach (c, lm->circuits)
    {
      u32 n = vec_len (c->peers), index = c - lm->circuits;
      vl_api_bng_l2tp_circuit_details_t *rmp =
	vl_msg_api_alloc (sizeof (*rmp) + n * sizeof (vl_api_prefix_t));
      clib_memset (rmp, 0, sizeof (*rmp) + n * sizeof (vl_api_prefix_t));
      rmp->_vl_msg_id =
	htons (VL_API_BNG_L2TP_CIRCUIT_DETAILS + lm->msg_id_base);
      rmp->context = mp->context;
      rmp->circuit_index = htonl (index);
      rmp->vrf_id = htonl (bng_l2tp_table_id (c->fib_index, c->is_ip6));
      ip_address_encode (&c->local, c->is_ip6 ? IP46_TYPE_IP6 : IP46_TYPE_IP4,
			 &rmp->local_address);
      rmp->setup_rate = htonl (c->setup_rate);
      rmp->setup_burst = htonl (c->setup_burst);
      rmp->control_owner_thread = htons (c->control_owner);
#define _(f, k)                                                               \
  rmp->f = clib_host_to_net_u64 (vlib_get_simple_counter (                    \
    &lm->circuit_counters[BNG_L2TP_CIRCUIT_COUNTER_##k], index));
      _ (setup_rx, SETUP_RX)
      _ (setup_limited, SETUP_LIMITED)
      _ (peer_refused, PEER_REFUSED)
#undef _
      rmp->n_peers = n;
      for (u32 i = 0; i < n; i++)
	{
	  /* Held in the IPv6 form of the address, 96 bits ahead for an
	   * IPv4 prefix (bng_l2tp_circuit_add). */
	  fib_prefix_t pfx = { 0 };
	  pfx.fp_proto = c->is_ip6 ? FIB_PROTOCOL_IP6 : FIB_PROTOCOL_IP4;
	  pfx.fp_len = c->peers[i].len - (c->is_ip6 ? 0 : 96);
	  pfx.fp_addr = c->peers[i].address;
	  ip_prefix_encode (&pfx, &rmp->peers[i]);
	}
      vl_api_send_msg (reg, (u8 *) rmp);
    }
}

static void
vl_api_bng_l2tp_group_set_backup_t_handler (
  vl_api_bng_l2tp_group_set_backup_t *mp)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  vl_api_bng_l2tp_group_set_backup_reply_t *rmp;
  u8 group[BNG_L2TP_GROUP_NAME_LEN];
  int rv;
  bng_l2tp_name_terminate (group, mp->group, sizeof (group));
  rv = bng_l2tp_group_set_backup (group, mp->backup);
  REPLY_MACRO (VL_API_BNG_L2TP_GROUP_SET_BACKUP_REPLY);
}

static void
vl_api_bng_l2tp_group_dump_t_handler (vl_api_bng_l2tp_group_dump_t *mp)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  vl_api_registration_t *reg =
    vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;
  for (u32 i = 0; i < vec_len (lm->group_names); i++)
    {
      vl_api_bng_l2tp_group_details_t *rmp = vl_msg_api_alloc (sizeof (*rmp));
      clib_memset (rmp, 0, sizeof (*rmp));
      rmp->_vl_msg_id = htons (VL_API_BNG_L2TP_GROUP_DETAILS + lm->msg_id_base);
      rmp->context = mp->context;
      clib_strncpy ((char *) rmp->group, (char *) lm->group_names[i],
		    sizeof (rmp->group) - 1);
      rmp->backup = clib_bitmap_get (lm->backup_by_group, i) ? true : false;
      rmp->sessions = htonl (i < vec_len (lm->sessions_by_group) ?
			       lm->sessions_by_group[i] :
			       0);
      vl_api_send_msg (reg, (u8 *) rmp);
    }
}

static void
vl_api_want_bng_l2tp_keepalive_events_t_handler (
  vl_api_want_bng_l2tp_keepalive_events_t *mp)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  vl_api_want_bng_l2tp_keepalive_events_reply_t *rmp;
  bng_l2tp_event_client_t *c;
  int rv = 0, found = 0;

  vec_foreach (c, lm->event_clients)
    if (c->client_index == mp->client_index)
      {
	found = 1;
	if (!mp->enable_disable)
	  {
	    vec_del1 (lm->event_clients, c - lm->event_clients);
	    break;
	  }
	c->client_pid = ntohl (mp->pid);
	break;
      }
  if (!found && mp->enable_disable)
    {
      bng_l2tp_event_client_t nc = { .client_index = mp->client_index,
				     .client_pid = ntohl (mp->pid) };
      vec_add1 (lm->event_clients, nc);
    }
  if (!found && !mp->enable_disable)
    rv = VNET_API_ERROR_INVALID_REGISTRATION;
  REPLY_MACRO (VL_API_WANT_BNG_L2TP_KEEPALIVE_EVENTS_REPLY);
}

/*
 * Called from the echo process, main thread. A client that went away
 * without cancelling is forgotten when its registration is gone; an
 * event with nobody listening is counted so the condition is visible.
 */
void
bng_l2tp_send_keepalive_event (u32 session_index)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  bng_l2tp_session_t *sess = pool_elt_at_index (lm->sessions, session_index);
  bng_l2tp_echo_t *echo = &lm->echoes[session_index];
  int i = 0, sent = 0;

  while (i < vec_len (lm->event_clients))
    {
      bng_l2tp_event_client_t *c = &lm->event_clients[i];
      vl_api_registration_t *reg =
	vl_api_client_index_to_registration (c->client_index);
      if (!reg)
	{
	  vec_del1 (lm->event_clients, i);
	  continue;
	}
      vl_api_bng_l2tp_keepalive_event_t *mp = vl_msg_api_alloc (sizeof (*mp));
      clib_memset (mp, 0, sizeof (*mp));
      mp->_vl_msg_id = htons (VL_API_BNG_L2TP_KEEPALIVE_EVENT + lm->msg_id_base);
      mp->client_index = c->client_index;
      mp->pid = htonl (c->client_pid);
      mp->session_index = htonl (session_index);
      mp->tunnel_index = htonl (sess->tunnel_index);
      mp->local_session_id = htons (sess->local_session_id);
      mp->missed = htonl (echo->missed);
      vl_api_send_msg (reg, (u8 *) mp);
      sent++;
      i++;
    }
  if (sent)
    lm->events_sent++;
  else
    lm->events_unconsumed++;
}

#include <bng_l2tp/bng_l2tp.api.c>

static clib_error_t *
bng_l2tp_api_init (vlib_main_t *vm)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  lm->msg_id_base = setup_message_id_table ();
  /* No read holds a worker (docs, "No read holds a worker"): this thread
   * runs the handlers, and as bng_ipoe's: the tunnels, circuits, groups and sessions, their
   * echoes and framed routes, are written only on this thread, and the
   * counters are per thread. */
#define _(id)                                                                 \
  vl_api_set_msg_thread_safe (vlibapi_get_main (),                            \
			      lm->msg_id_base + VL_API_##id, 1);
  _ (BNG_L2TP_CAPABILITIES_GET)
  _ (BNG_L2TP_TUNNEL_DUMP)
  _ (BNG_L2TP_SESSION_DUMP)
  _ (BNG_L2TP_CIRCUIT_DUMP)
  _ (BNG_L2TP_GROUP_DUMP)
#undef _
  return 0;
}

VLIB_INIT_FUNCTION (bng_l2tp_api_init) = {
  .runs_after = VLIB_INITS ("bng_l2tp_init"),
};
