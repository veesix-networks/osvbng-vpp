/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/* Binapi handlers, Context A: the capability query and the port trees
 * (ADR 0060 point 5); the policers and the schedulers are set and read
 * through the session plugins' messages. */

#include <vnet/vnet.h>
#include <vlibmemory/api.h>
#include <vnet/format_fns.h>

#include <bng_qos/bng_qos.h>
#include <bng_qos/bng_qos.api_enum.h>
#include <bng_qos/bng_qos.api_types.h>

#define REPLY_MSG_ID_BASE qm->msg_id_base
#include <vlibapi/api_helper_macros.h>

static void
vl_api_bng_qos_capabilities_get_t_handler (vl_api_bng_qos_capabilities_get_t *mp)
{
  bng_qos_main_t *qm = &bng_qos_main;
  vl_api_bng_qos_capabilities_get_reply_t *rmp;
  int rv = 0;
  REPLY_MACRO2 (VL_API_BNG_QOS_CAPABILITIES_GET_REPLY, ({
		  rmp->api_version =
		    htonl ((BNG_QOS_API_MAJOR << 16) | BNG_QOS_API_MINOR);
		  rmp->policer = qm->logical_2_physical != 0;
		  rmp->max_policers = htonl (qm->max_policers);
		  rmp->scheduler = true;
		  rmp->max_schedulers = htonl (qm->max_schedulers);
		  rmp->hierarchy = true;
		  rmp->max_svlan_groups = htonl (qm->max_groups_per_port);
		  rmp->max_svlan_ranges = htonl (BNG_QOS_MAX_RANGES);
		  rmp->owner_by_address = true;
		  rmp->portless = true;
		}));
}

/* The wire form of a group to the library's and back; one place, so
 * the set and the dump cannot disagree on a field. */
static void
group_decode (const vl_api_bng_qos_svlan_group_t *in, bng_qos_group_cfg_t *out)
{
  clib_memset (out, 0, sizeof (*out));
  out->rate_kbps = clib_net_to_host_u32 (in->rate_kbps);
  out->burst_bytes = clib_net_to_host_u32 (in->burst_bytes);
  out->weight = clib_net_to_host_u32 (in->weight);
  out->n_ranges = clib_min (in->n_ranges, BNG_QOS_MAX_RANGES);
  for (u32 r = 0; r < out->n_ranges; r++)
    {
      out->ranges[r].low = clib_net_to_host_u16 (in->ranges[r].low);
      out->ranges[r].high = clib_net_to_host_u16 (in->ranges[r].high);
    }
  if (in->n_ranges > BNG_QOS_MAX_RANGES)
    out->n_ranges = BNG_QOS_MAX_RANGES + 1; /* refused by the check */
}

static void
group_encode (const bng_qos_group_cfg_t *in, vl_api_bng_qos_svlan_group_t *out)
{
  clib_memset (out, 0, sizeof (*out));
  out->rate_kbps = clib_host_to_net_u32 (in->rate_kbps);
  out->burst_bytes = clib_host_to_net_u32 (in->burst_bytes);
  out->weight = clib_host_to_net_u32 (in->weight);
  out->n_ranges = in->n_ranges;
  for (u32 r = 0; r < in->n_ranges; r++)
    {
      out->ranges[r].low = clib_host_to_net_u16 (in->ranges[r].low);
      out->ranges[r].high = clib_host_to_net_u16 (in->ranges[r].high);
    }
}

static void
vl_api_bng_qos_port_set_t_handler (vl_api_bng_qos_port_set_t *mp)
{
  bng_qos_main_t *qm = &bng_qos_main;
  vl_api_bng_qos_port_set_reply_t *rmp;
  bng_qos_port_cfg_t cfg;
  bng_qos_group_cfg_t *groups = 0;
  int rv;

  cfg.rate_kbps = clib_net_to_host_u32 (mp->rate_kbps);
  cfg.burst_bytes = clib_net_to_host_u32 (mp->burst_bytes);
  cfg.n_groups = clib_net_to_host_u32 (mp->n_groups);
  if (cfg.n_groups > qm->max_groups_per_port)
    {
      rv = VNET_API_ERROR_LIMIT_EXCEEDED;
      goto reply;
    }
  if (cfg.n_groups)
    vec_validate (groups, cfg.n_groups - 1);
  for (u32 gi = 0; gi < cfg.n_groups; gi++)
    group_decode (&mp->groups[gi], &groups[gi]);
  rv = bng_qos_port_set (clib_net_to_host_u32 (mp->sw_if_index), &cfg, groups);
  vec_free (groups);
reply:
  REPLY_MACRO (VL_API_BNG_QOS_PORT_SET_REPLY);
}

static void
vl_api_bng_qos_port_del_t_handler (vl_api_bng_qos_port_del_t *mp)
{
  bng_qos_main_t *qm = &bng_qos_main;
  vl_api_bng_qos_port_del_reply_t *rmp;
  int rv = bng_qos_port_del (clib_net_to_host_u32 (mp->sw_if_index));
  REPLY_MACRO (VL_API_BNG_QOS_PORT_DEL_REPLY);
}

static void
vl_api_bng_qos_port_dump_t_handler (vl_api_bng_qos_port_dump_t *mp)
{
  bng_qos_main_t *qm = &bng_qos_main;
  vl_api_registration_t *reg = vl_api_client_index_to_registration (mp->client_index);
  bng_qos_port_t *p;

  if (!reg)
    return;
  pool_foreach (p, qm->ports)
    {
      u32 n = vec_len (p->groups);
      vl_api_bng_qos_port_details_t *rmp =
	vl_msg_api_alloc (sizeof (*rmp) + n * sizeof (rmp->groups[0]));
      clib_memset (rmp, 0, sizeof (*rmp) + n * sizeof (rmp->groups[0]));
      rmp->_vl_msg_id = htons (VL_API_BNG_QOS_PORT_DETAILS + qm->msg_id_base);
      rmp->context = mp->context;
      rmp->sw_if_index = clib_host_to_net_u32 (p->sw_if_index);
      rmp->owner_thread = clib_host_to_net_u16 (p->owner);
      rmp->rate_kbps = clib_host_to_net_u32 (p->cfg.rate_kbps);
      rmp->burst_bytes = clib_host_to_net_u32 (p->cfg.burst_bytes);
      rmp->attached = clib_host_to_net_u32 (p->attached);
      rmp->dequeued_packets = clib_host_to_net_u64 (p->dequeued_packets);
      rmp->dequeued_bytes = clib_host_to_net_u64 (p->dequeued_bytes);
      rmp->n_groups = clib_host_to_net_u32 (n);
      for (u32 gi = 0; gi < n; gi++)
	{
	  const bng_qos_group_t *g = &p->groups[gi];
	  group_encode (&g->cfg, &rmp->groups[gi].config);
	  rmp->groups[gi].attached = clib_host_to_net_u32 (g->attached);
	  rmp->groups[gi].dequeued_packets =
	    clib_host_to_net_u64 (g->dequeued_packets);
	  rmp->groups[gi].dequeued_bytes = clib_host_to_net_u64 (g->dequeued_bytes);
	}
      vl_api_send_msg (reg, (u8 *) rmp);
    }
}

#include <bng_qos/bng_qos.api.c>

static clib_error_t *
bng_qos_api_init (vlib_main_t *vm)
{
  bng_qos_main_t *qm = &bng_qos_main;
  qm->msg_id_base = setup_message_id_table ();
  /* No read holds a worker (docs, "No read holds a worker"): this thread
   * runs the handlers, and the ports and their groups are made only on this thread, and what a
   * worker writes is their counters. */
#define _(id)                                                                 \
  vl_api_set_msg_thread_safe (vlibapi_get_main (),                            \
			      qm->msg_id_base + VL_API_##id, 1);
  _ (BNG_QOS_CAPABILITIES_GET)
  _ (BNG_QOS_PORT_DUMP)
#undef _
  return 0;
}

VLIB_INIT_FUNCTION (bng_qos_api_init) = {
  .runs_after = VLIB_INITS ("bng_qos_init"),
};
