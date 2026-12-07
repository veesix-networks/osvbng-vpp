/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * What a node must know of a PPP frame it does not terminate: where the
 * protocol field ends and whether IP follows. Shared by the plugins
 * that carry PPP (bng_pppoe's bridge, bng_l2tp), as static inlines so
 * each .so has its own copy and no symbol crosses plugins
 * (plugins/CLAUDE.md, context intersections).
 */

#ifndef __BNG_PPP_H__
#define __BNG_PPP_H__

#include <vppinfra/clib.h>
#include <vnet/buffer.h>

/*
 * The metadata of a PPP frame crossing between the plugin that holds a
 * session's access side and the plugin that holds its tunnel side (the
 * LAC bridge, osvbng ADR 0079 point 5), in the slots a DPO's index and
 * its sibling occupy on the buffer's first line. The handle is the
 * receiving plugin's own index of the session, which the sending
 * plugin was given at its add; the owner, set toward the tunnel only,
 * is the thread that writes the session's per-packet state on the
 * access side. A receiver validates the index before it reads through
 * it: the two halves are programmed by two calls. The buffer is at the
 * PPP protocol field and its length is the frame's.
 */
#define bng_bridge_handle(b) (vnet_buffer (b)->ip.adj_index[VLIB_TX])
#define bng_bridge_owner(b)  (vnet_buffer (b)->ip.adj_index[VLIB_RX])

/* PPP protocol numbers the data paths test for (rfc1661 section 2). */
#define BNG_PPP_PROTO_IP4 0x0021
#define BNG_PPP_PROTO_IP6 0x0057
#define BNG_PPP_PROTO_LCP 0xc021

/* LCP codes of rfc1661 5.8. */
#define BNG_LCP_ECHO_REQUEST 9
#define BNG_LCP_ECHO_REPLY   10

/* Echo-Request and Echo-Reply (rfc1661 5.8): Data follows. */
typedef struct
{
  u8 code;
  u8 identifier;
  u16 length;
  u32 magic;
} __clib_packed bng_lcp_echo_t;

/* rfc1662 3.1: the All-Stations address and the Unnumbered Information
 * control octet, the two octets of HDLC-like framing that precede the
 * protocol field unless Address-and-Control-Field-Compression removed
 * them. */
#define BNG_PPP_ADDRESS 0xff
#define BNG_PPP_CONTROL 0x03

/*
 * The protocol field of the frame at p, of which n octets are present,
 * and through hdr the octets it occupies. rfc1661 section 2: the field
 * is two octets, its first even and its second odd; rfc1661 6.5
 * (Protocol-Field-Compression): a protocol below 0x0100 may be sent as
 * its one odd octet, and a receiver tells the forms apart by the low
 * bit of the first octet. A sender that compresses without having
 * agreed it is still understood, so nothing here depends on what LCP
 * negotiated. Returns 0 with *hdr 0 for a frame too short to carry the
 * field; 0 is not an assigned protocol.
 */
static_always_inline u16
bng_ppp_protocol (const u8 *p, u32 n, u32 *hdr)
{
  if (PREDICT_FALSE (n < 1))
    {
      *hdr = 0;
      return 0;
    }
  if (PREDICT_FALSE (p[0] & 1))
    {
      *hdr = 1;
      return p[0];
    }
  if (PREDICT_FALSE (n < 2))
    {
      *hdr = 0;
      return 0;
    }
  *hdr = 2;
  return ((u16) p[0] << 8) | p[1];
}

#endif /* __BNG_PPP_H__ */
