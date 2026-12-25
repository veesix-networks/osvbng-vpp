/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Binapi handlers, Context A. Each call is one-shot configuration; the
 * worker-visible writes are made under the barrier in bng_l2gw.c.
 */

#include <vnet/vnet.h>
#include <vlibmemory/api.h>
#include <vnet/format_fns.h>
#include <vnet/ethernet/ethernet_types_api.h>
#include <bng_l2gw/bng_l2gw.h>
#include <bng_l2gw/bng_l2gw.api_enum.h>
#include <bng_l2gw/bng_l2gw.api_types.h>

#define REPLY_MSG_ID_BASE gm->msg_id_base
#include <vlibapi/api_helper_macros.h>

/* A fixed-size API string terminated, whatever the sender wrote. */
static void
bng_l2gw_name (u8 *dst, const u8 *src)
{
  clib_memset (dst, 0, BNG_L2GW_NAME_LEN);
  clib_memcpy (dst, src, BNG_L2GW_NAME_LEN - 1);
}

static int
bng_l2gw_sw_if_index_ok (u32 sw_if_index)
{
  return vnet_sw_interface_is_api_valid (vnet_get_main (), sw_if_index);
}

static void
vl_api_bng_l2gw_capabilities_get_t_handler (
  vl_api_bng_l2gw_capabilities_get_t *mp)
{
  bng_l2gw_main_t *gm = &bng_l2gw_main;
  vl_api_bng_l2gw_capabilities_get_reply_t *rmp;
  int rv = 0;
  REPLY_MACRO2 (VL_API_BNG_L2GW_CAPABILITIES_GET_REPLY, ({
		  rmp->api_version =
		    htonl ((BNG_L2GW_API_MAJOR << 16) | BNG_L2GW_API_MINOR);
		  rmp->punt = gm->punt_next_arc != ~0;
		}));
}

static void
vl_api_bng_l2gw_line_add_t_handler (vl_api_bng_l2gw_line_add_t *mp)
{
  bng_l2gw_main_t *gm = &bng_l2gw_main;
  vl_api_bng_l2gw_line_add_reply_t *rmp;
  bng_l2gw_line_t l = {};
  u8 group[BNG_L2GW_NAME_LEN];
  u32 index = ~0;
  int rv;

  l.access_sw_if_index = ntohl (mp->sw_if_index);
  l.handoff_sw_if_index = ntohl (mp->handoff_sw_if_index);
  if (!bng_l2gw_sw_if_index_ok (l.access_sw_if_index) ||
      !bng_l2gw_sw_if_index_ok (l.handoff_sw_if_index))
    {
      rv = VNET_API_ERROR_INVALID_SW_IF_INDEX;
      goto reply;
    }
  l.access_outer_first = ntohs (mp->outer_first);
  l.access_outer_last = ntohs (mp->outer_last);
  l.transparent = mp->transparent;
  l.access_inner = l.transparent ? 0 : ntohs (mp->inner);
  l.access_outer_tpid = ntohs (mp->outer_tpid);
  l.handoff_n_tags = mp->handoff_n_tags;
  l.handoff_outer = ntohs (mp->handoff_outer);
  l.handoff_inner = ntohs (mp->handoff_inner);
  l.handoff_outer_tpid = ntohs (mp->handoff_outer_tpid);
  if (!ethernet_frame_is_tagged (l.access_outer_tpid) ||
      (l.handoff_n_tags && !ethernet_frame_is_tagged (l.handoff_outer_tpid)))
    {
      rv = VNET_API_ERROR_INVALID_VALUE;
      goto reply;
    }
  l.has_client_mac = mp->has_client_mac;
  mac_address_decode (mp->client_mac, &l.client_mac);
  bng_l2gw_name (group, (u8 *) mp->group);
  rv = bng_l2gw_line_add (&l, group, &index);

reply:
  REPLY_MACRO2 (VL_API_BNG_L2GW_LINE_ADD_REPLY,
		({ rmp->line_index = htonl (index); }));
}

static void
vl_api_bng_l2gw_line_del_t_handler (vl_api_bng_l2gw_line_del_t *mp)
{
  bng_l2gw_main_t *gm = &bng_l2gw_main;
  vl_api_bng_l2gw_line_del_reply_t *rmp;
  int rv = bng_l2gw_line_del (ntohl (mp->sw_if_index), ntohs (mp->outer),
			      ntohs (mp->inner), mp->transparent);
  REPLY_MACRO (VL_API_BNG_L2GW_LINE_DEL_REPLY);
}

static void
vl_api_bng_l2gw_arm_add_del_t_handler (vl_api_bng_l2gw_arm_add_del_t *mp)
{
  bng_l2gw_main_t *gm = &bng_l2gw_main;
  vl_api_bng_l2gw_arm_add_del_reply_t *rmp;
  bng_l2gw_arm_t a = {
    .sw_if_index = ntohl (mp->sw_if_index),
    .outer_first = ntohs (mp->outer_first),
    .outer_last = ntohs (mp->outer_last),
    .two_tags = mp->two_tags,
    .mode = mp->mode,
  };
  int rv;
  if (!bng_l2gw_sw_if_index_ok (a.sw_if_index))
    rv = VNET_API_ERROR_INVALID_SW_IF_INDEX;
  else
    rv = bng_l2gw_arm_add_del (&a, mp->is_add);
  REPLY_MACRO (VL_API_BNG_L2GW_ARM_ADD_DEL_REPLY);
}

static void
vl_api_bng_l2gw_group_set_t_handler (vl_api_bng_l2gw_group_set_t *mp)
{
  bng_l2gw_main_t *gm = &bng_l2gw_main;
  vl_api_bng_l2gw_group_set_reply_t *rmp;
  u8 name[BNG_L2GW_NAME_LEN];
  bng_l2gw_name (name, (u8 *) mp->name);
  int rv = bng_l2gw_group_set (name, mp->is_active);
  REPLY_MACRO (VL_API_BNG_L2GW_GROUP_SET_REPLY);
}

static void
send_line_counters (vl_api_registration_t *reg, u32 context, u32 index)
{
  bng_l2gw_main_t *gm = &bng_l2gw_main;
  bng_l2gw_line_t *l = pool_elt_at_index (gm->lines, index);
  vl_api_bng_l2gw_line_counters_details_t *rmp;
  vlib_counter_t up, down;

  vlib_get_combined_counter (&gm->up, index, &up);
  vlib_get_combined_counter (&gm->down, index, &down);
  rmp = vl_msg_api_alloc (sizeof (*rmp));
  clib_memset (rmp, 0, sizeof (*rmp));
  rmp->_vl_msg_id =
    htons (VL_API_BNG_L2GW_LINE_COUNTERS_DETAILS + gm->msg_id_base);
  rmp->context = context;
  rmp->sw_if_index = htonl (l->access_sw_if_index);
  rmp->outer = htons (l->access_outer_first);
  rmp->inner = htons (l->access_inner);
  rmp->transparent = l->transparent;
  rmp->up_packets = clib_host_to_net_u64 (up.packets);
  rmp->up_bytes = clib_host_to_net_u64 (up.bytes);
  rmp->down_packets = clib_host_to_net_u64 (down.packets);
  rmp->down_bytes = clib_host_to_net_u64 (down.bytes);
  vl_api_send_msg (reg, (u8 *) rmp);
}

static void
vl_api_bng_l2gw_line_counters_dump_t_handler (
  vl_api_bng_l2gw_line_counters_dump_t *mp)
{
  bng_l2gw_main_t *gm = &bng_l2gw_main;
  vl_api_registration_t *reg = vl_api_client_index_to_registration (
    mp->client_index);
  bng_l2gw_line_t *l;
  if (!reg)
    return;
  /* One line by the tuple its add gave it: a counter read costs that
   * line, not every line on the box (osvbng ADR 0097). */
  if (mp->by_line)
    {
      u32 index =
	bng_l2gw_line_find (ntohl (mp->sw_if_index), ntohs (mp->outer),
			    ntohs (mp->inner), mp->transparent);
      if (index != ~0)
	send_line_counters (reg, mp->context, index);
      return;
    }
  pool_foreach (l, gm->lines)
    send_line_counters (reg, mp->context, l - gm->lines);
}

#include <bng_l2gw/bng_l2gw.api.c>

static clib_error_t *
bng_l2gw_api_init (vlib_main_t *vm)
{
  bng_l2gw_main_t *gm = &bng_l2gw_main;
  gm->msg_id_base = setup_message_id_table ();
  /* No read holds a worker (docs, "No read holds a worker"): this thread
   * runs the handlers, and the lines and the table they are found by are written only on this
   * thread, and the counters are per thread. */
#define _(id)                                                                 \
  vl_api_set_msg_thread_safe (vlibapi_get_main (),                            \
			      gm->msg_id_base + VL_API_##id, 1);
  _ (BNG_L2GW_CAPABILITIES_GET)
  _ (BNG_L2GW_LINE_COUNTERS_DUMP)
#undef _
  return 0;
}

VLIB_INIT_FUNCTION (bng_l2gw_api_init) = {
  .runs_after = VLIB_INITS ("bng_l2gw_init"),
};
