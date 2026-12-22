/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * A circuit that matches any inner tag of an S-VLAN is one access line
 * per C-VLAN (osvbng ADR 0129; TR-101 2.5.1: with a VLAN a user port,
 * the S-Tag and C-Tag pair is what is unique to the access loop). The
 * interface a frame arrived on no longer says which line sent it, so a
 * session on such a circuit carries its line's C-VLAN and its frames
 * are held to it. A circuit with exact tags needs none of this: the
 * sub-interface matched both tags already.
 */

#ifndef __BNG_LINE_H__
#define __BNG_LINE_H__

#include <vnet/vnet.h>
#include <vnet/ethernet/ethernet.h>

/* Where the inner tag's TCI is in a frame with two tags: the two MACs,
 * the outer tag, the inner TPID. A session's rewrite is the same frame
 * header going the other way, so it is there in both. */
#define BNG_LINE_INNER_TCI (12 + 4 + 2)

static_always_inline int
bng_line_is_any_inner (vnet_main_t *vnm, u32 sw_if_index)
{
  const vnet_sw_interface_t *si = vnet_get_sw_interface (vnm, sw_if_index);
  return si->type == VNET_SW_INTERFACE_TYPE_SUB &&
	 si->sub.eth.flags.inner_vlan_id_any;
}

/* Whether a frame came on another C-VLAN than the session's. Only for a
 * session on an any-inner circuit, whose frames all have two tags. The
 * priority bits are the subscriber's to set and are not compared. */
static_always_inline int
bng_line_is_other (const u8 *l2, const u8 *rewrite)
{
  return ((*(const u16 *) (l2 + BNG_LINE_INNER_TCI) ^
	   *(const u16 *) (rewrite + BNG_LINE_INNER_TCI)) &
	  clib_host_to_net_u16 (0x0fff)) != 0;
}

/* The C-VLAN of a rewrite with two tags, for the shows. */
static_always_inline u16
bng_line_of (const u8 *rewrite)
{
  return clib_net_to_host_u16 (*(const u16 *) (rewrite + BNG_LINE_INNER_TCI)) &
	 0x0fff;
}

#endif /* __BNG_LINE_H__ */
