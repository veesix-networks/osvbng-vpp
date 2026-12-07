/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * ICMP error translation (rfc5508 section 4; osvbng ADR 0062 point 4,
 * context/design/cgnat.md "ICMP errors"): an error is translated by
 * the packet embedded in it, in both directions, on the owner of that
 * packet's mapping. This header is the parse with REQ-3's validation
 * and the two rewrites; the nodes find the owner and the mapping.
 *
 * The inner transport checksum is never touched (REQ-3 c: an error
 * carries the inner header and eight bytes, the checksum of which may
 * not even be present); the inner IP checksum and the outer ICMP
 * checksum are updated incrementally for the words the rewrite
 * changes (rfc1624), so an ICMP extension past the inner eight bytes
 * (rfc4884) is carried as it came and never summed (REQ-3 d). The
 * type and code are left as they are (REQ-4 b, REQ-5 b).
 */

#ifndef __CGNAT_ICMP_H__
#define __CGNAT_ICMP_H__

#include <cgnat/cgnat_session.h>

/* An ICMP error at most 576 bytes (rfc1812 4.3.2.3) with an inner
 * header and eight bytes of its payload: what a parse needs in the
 * first buffer. */
#define CGNAT_ICMP_ERROR_MAX 576

typedef struct
{
  icmp46_header_t *icmp;
  ip4_header_t *inner;
  void *inner_l4;
  u16 inner_src_port; /* wire order: the Echo identifier for ICMP */
  u16 inner_dst_port;
  u8 inner_proto;     /* IP protocol of the inner packet */
} cgnat_icmp_error_t;

/*
 * The parse (REQ-3): the ICMP checksum over the whole message must
 * verify (a failure drops the error), the inner IP header's must
 * verify (a), the inner transport header is found past the inner
 * header's options (b), and the inner protocol must be one a flow of
 * this plugin carries: TCP, UDP or an ICMP Echo whose identifier is
 * the port. Returns 0 when the error is not usable, which the caller
 * drops and counts. The outer header is whole in this buffer (a
 * chained error is refused: longer than any router sends).
 */
static_always_inline int
cgnat_icmp_error_parse (vlib_buffer_t *b, ip4_header_t *ip, void *l4,
			cgnat_icmp_error_t *e)
{
  u16 ip_len = clib_net_to_host_u16 (ip->length);
  u32 ip_hdr = ip4_header_bytes (ip);
  u32 icmp_len, inner_hdr;
  ip4_header_t *inner;

  if (PREDICT_FALSE ((b->flags & VLIB_BUFFER_NEXT_PRESENT) ||
		     ip_len > b->current_length || ip_len < ip_hdr))
    return 0;
  icmp_len = ip_len - ip_hdr;
  /* The inner header and its first eight bytes: the port fields of
   * TCP and UDP, the identifier of an Echo. */
  if (icmp_len < sizeof (icmp46_header_t) + 4 + sizeof (ip4_header_t) + 8)
    return 0;
  e->icmp = l4;
  if (PREDICT_FALSE (ip_csum_fold (ip_incremental_checksum (0, l4, icmp_len)) !=
		     0xffff))
    return 0;
  inner = (ip4_header_t *) ((u8 *) l4 + sizeof (icmp46_header_t) + 4);
  if ((inner->ip_version_and_header_length >> 4) != 4)
    return 0;
  inner_hdr = ip4_header_bytes (inner);
  if (inner_hdr < sizeof (ip4_header_t) ||
      icmp_len < sizeof (icmp46_header_t) + 4 + inner_hdr + 8)
    return 0;
  if (PREDICT_FALSE (ip4_header_checksum_is_valid (inner) == 0))
    return 0;
  e->inner = inner;
  e->inner_l4 = (u8 *) inner + inner_hdr;
  e->inner_proto = inner->protocol;
  /* An inner packet that is itself a non-first fragment has no
   * transport header to find the mapping by. */
  if (ip4_get_fragment_offset (inner))
    return 0;
  switch (inner->protocol)
    {
    case IP_PROTOCOL_TCP:
    case IP_PROTOCOL_UDP:
      {
	cgnat_ports_t *p = e->inner_l4;
	e->inner_src_port = p->src_port;
	e->inner_dst_port = p->dst_port;
	return 1;
      }
    case IP_PROTOCOL_ICMP:
      {
	icmp46_header_t *q = e->inner_l4;
	if (q->type != ICMP4_echo_request && q->type != ICMP4_echo_reply)
	  return 0;
	e->inner_src_port = e->inner_dst_port = *(u16 *) (q + 1);
	return 1;
      }
    default:
      return 0;
    }
}

/* The outer ICMP checksum follows every word the rewrite changed in
 * the payload: the inner address, the inner port (or identifier) and
 * the inner IP checksum itself. */
static_always_inline void
icmp_outer_update (icmp46_header_t *icmp, u32 old_addr, u32 new_addr,
		   u16 old_port, u16 new_port, u16 old_ipsum, u16 new_ipsum)
{
  ip_csum_t sum = icmp->checksum;
  sum = ip_csum_update (sum, old_addr, new_addr, ip4_header_t, src_address);
  sum = ip_csum_update (sum, old_port, new_port, udp_header_t, src_port);
  sum = ip_csum_update (sum, old_ipsum, new_ipsum, ip4_header_t, checksum);
  icmp->checksum = ip_csum_fold (sum);
}

/* An inner port, or an inner Echo identifier, as a transport field
 * at the same offset for the incremental sum above. */
static_always_inline u16 *
inner_port_field (const cgnat_icmp_error_t *e, int src)
{
  if (e->inner_proto == IP_PROTOCOL_ICMP)
    return (u16 *) ((icmp46_header_t *) e->inner_l4 + 1);
  return src ? &((cgnat_ports_t *) e->inner_l4)->src_port :
	       &((cgnat_ports_t *) e->inner_l4)->dst_port;
}

/*
 * An error from outside (4.2.1 REQ-4): the inner packet is the
 * subscriber's as translated, so its source is reverted to the inside
 * endpoint (a), the type and code stay (b), and the outer destination
 * becomes the inner's translated source (c).
 */
static_always_inline void
cgnat_icmp_error_revert_outside (ip4_header_t *ip, cgnat_icmp_error_t *e,
				 ip4_address_t inside, u16 inside_port)
{
  u16 *port = inner_port_field (e, 1);
  u32 old_addr = e->inner->src_address.as_u32;
  u16 old_port = *port, old_ipsum = e->inner->checksum;
  ip_csum_t sum;

  sum = e->inner->checksum;
  sum = ip_csum_update (sum, old_addr, inside.as_u32, ip4_header_t,
			src_address);
  e->inner->checksum = ip_csum_fold (sum);
  e->inner->src_address = inside;
  *port = inside_port;
  icmp_outer_update (e->icmp, old_addr, inside.as_u32, old_port, inside_port,
		     old_ipsum, e->inner->checksum);

  sum = ip->checksum;
  sum = ip_csum_update (sum, ip->dst_address.as_u32, inside.as_u32,
			ip4_header_t, dst_address);
  ip->checksum = ip_csum_fold (sum);
  ip->dst_address = inside;
}

/*
 * An error from inside (4.2.2 REQ-5): the inner packet is the
 * inbound one as delivered, so its destination is reverted to the
 * outside endpoint (a), the type and code stay (b), and the outer
 * source becomes the mapping's outside address (c, the address the
 * subscriber is known by outside).
 */
static_always_inline void
cgnat_icmp_error_revert_inside (ip4_header_t *ip, cgnat_icmp_error_t *e,
				ip4_address_t outside, u16 outside_port)
{
  u16 *port = inner_port_field (e, 0);
  u32 old_addr = e->inner->dst_address.as_u32;
  u16 old_port = *port, old_ipsum = e->inner->checksum;
  ip_csum_t sum;

  sum = e->inner->checksum;
  sum = ip_csum_update (sum, old_addr, outside.as_u32, ip4_header_t,
			dst_address);
  e->inner->checksum = ip_csum_fold (sum);
  e->inner->dst_address = outside;
  *port = outside_port;
  icmp_outer_update (e->icmp, old_addr, outside.as_u32, old_port,
		     outside_port, old_ipsum, e->inner->checksum);

  sum = ip->checksum;
  sum = ip_csum_update (sum, ip->src_address.as_u32, outside.as_u32,
			ip4_header_t, src_address);
  ip->checksum = ip_csum_fold (sum);
  ip->src_address = outside;
}

#endif /* __CGNAT_ICMP_H__ */
