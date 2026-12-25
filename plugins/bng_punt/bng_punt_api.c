/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Binapi handlers. Everything here is Context A (main thread): no
 * formatting on a busy path, no unbounded walks, and no touching a
 * worker's state without a barrier (the two config paths that need one
 * take it in bng_punt.c).
 */

#include <vnet/vnet.h>
#include <vlibmemory/api.h>
#include <vnet/format_fns.h>

#include <bng_punt/bng_punt.h>

#include <bng_punt/bng_punt.api_enum.h>
#include <bng_punt/bng_punt.api_types.h>

#define REPLY_MSG_ID_BASE pm->msg_id_base
#include <vlibapi/api_helper_macros.h>

static void
vl_api_bng_punt_capabilities_get_t_handler (
  vl_api_bng_punt_capabilities_get_t *mp)
{
  bng_punt_main_t *pm = &bng_punt_main;
  vl_api_bng_punt_capabilities_get_reply_t *rmp;
  u32 supported = 0;
  int rv = 0;

  for (int i = 0; i < BNG_PUNT_N_PROTO; i++)
    supported |= 1 << i;

  REPLY_MACRO2 (
    VL_API_BNG_PUNT_CAPABILITIES_GET_REPLY, ({
      rmp->api_version =
	htonl ((BNG_PUNT_API_MAJOR << 16) | BNG_PUNT_API_MINOR);
      rmp->shm_version = htonl (BNG_PUNT_SHM_VERSION);
      rmp->supported_protocols = htonl (supported);
      rmp->n_punt_rings = htonl (pm->n_punt_rings);
      rmp->punt_ring_size = htonl (pm->punt_ring_size);
      rmp->egress_ring_size = htonl (pm->egress_ring_size);
      rmp->slot_size = htonl (pm->slot_size);
      rmp->ready = pm->shm_initialized ? true : false;
      rmp->attached = pm->client_connected ? true : false;
      /* Fixed-width fields in the .api, so plain bounded copies. */
      clib_strncpy ((char *) rmp->shm_path, pm->shm_path,
		    sizeof (rmp->shm_path) - 1);
      clib_strncpy ((char *) rmp->event_socket, pm->event_socket_path,
		    sizeof (rmp->event_socket) - 1);
    }));
}

static void
vl_api_bng_punt_enable_disable_t_handler (vl_api_bng_punt_enable_disable_t *mp)
{
  bng_punt_main_t *pm = &bng_punt_main;
  vl_api_bng_punt_enable_disable_reply_t *rmp;
  u32 sw_if_index = ntohl (mp->sw_if_index);
  int rv;

  VALIDATE_SW_IF_INDEX (mp);

  rv = bng_punt_enable_disable (sw_if_index, mp->protocol, mp->enable);

  BAD_SW_IF_INDEX_LABEL;
  REPLY_MACRO (VL_API_BNG_PUNT_ENABLE_DISABLE_REPLY);
}

static void
vl_api_bng_punt_stats_dump_t_handler (vl_api_bng_punt_stats_dump_t *mp)
{
  bng_punt_main_t *pm = &bng_punt_main;
  vl_api_bng_punt_stats_details_t *rmp;
  vl_api_registration_t *reg;

  reg = vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;

  for (int i = 0; i < BNG_PUNT_N_PROTO; i++)
    {
      bng_punt_per_thread_t *pt;
      u64 punted = 0, dropped = 0, policed = 0;

      /* Summing per-thread counters here is what pays for keeping them
       * per-thread on the punt path. */
      vec_foreach (pt, pm->per_thread)
	{
	  punted += pt->punted[i];
	  dropped += pt->dropped[i];
	  for (int c = 0; c < BNG_PUNT_N_CLASS; c++)
	    policed += pt->policed[i][c];
	}

      rmp = vl_msg_api_alloc (sizeof (*rmp));
      clib_memset (rmp, 0, sizeof (*rmp));
      rmp->_vl_msg_id =
	ntohs (VL_API_BNG_PUNT_STATS_DETAILS + pm->msg_id_base);
      rmp->context = mp->context;
      rmp->protocol = i;
      rmp->packets_punted = clib_host_to_net_u64 (punted);
      rmp->packets_dropped = clib_host_to_net_u64 (dropped);
      rmp->packets_policed = clib_host_to_net_u64 (policed);
      rmp->policer_rate = pm->policer_rate[i];
      rmp->policer_burst = htonl (pm->policer_burst[i]);

      vl_api_send_msg (reg, (u8 *) rmp);
    }
}

static void
vl_api_bng_punt_policer_configure_t_handler (
  vl_api_bng_punt_policer_configure_t *mp)
{
  bng_punt_main_t *pm = &bng_punt_main;
  vl_api_bng_punt_policer_configure_reply_t *rmp;
  int rv;

  rv = bng_punt_policer_configure (mp->protocol, mp->rate, ntohl (mp->burst));

  REPLY_MACRO (VL_API_BNG_PUNT_POLICER_CONFIGURE_REPLY);
}

static void
vl_api_bng_punt_registration_dump_t_handler (
  vl_api_bng_punt_registration_dump_t *mp)
{
  bng_punt_main_t *pm = &bng_punt_main;
  vl_api_bng_punt_registration_details_t *rmp;
  vl_api_registration_t *reg;
  u32 filter = ntohl (mp->sw_if_index);

  reg = vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;

  for (int proto = 0; proto < BNG_PUNT_N_PROTO; proto++)
    {
      u32 sw_if_index;

      clib_bitmap_foreach (sw_if_index, pm->enabled[proto])
	{
	  if (filter != ~0u && filter != sw_if_index)
	    continue;

	  rmp = vl_msg_api_alloc (sizeof (*rmp));
	  clib_memset (rmp, 0, sizeof (*rmp));
	  rmp->_vl_msg_id =
	    ntohs (VL_API_BNG_PUNT_REGISTRATION_DETAILS + pm->msg_id_base);
	  rmp->context = mp->context;
	  rmp->sw_if_index = htonl (sw_if_index);
	  rmp->protocol = proto;

	  vl_api_send_msg (reg, (u8 *) rmp);
	}
    }
}

#include <bng_punt/bng_punt.api.c>

static clib_error_t *
bng_punt_api_init (vlib_main_t *vm)
{
  bng_punt_main_t *pm = &bng_punt_main;

  pm->msg_id_base = setup_message_id_table ();
  /* No read holds a worker (docs, "No read holds a worker"): this thread
   * runs the handlers, and the registrations are written only by this file's handlers, and the
   * counters are per thread. */
#define _(id)                                                                 \
  vl_api_set_msg_thread_safe (vlibapi_get_main (),                            \
			      pm->msg_id_base + VL_API_##id, 1);
  _ (BNG_PUNT_CAPABILITIES_GET)
  _ (BNG_PUNT_STATS_DUMP)
  _ (BNG_PUNT_REGISTRATION_DUMP)
#undef _
  return 0;
}

VLIB_INIT_FUNCTION (bng_punt_api_init);
