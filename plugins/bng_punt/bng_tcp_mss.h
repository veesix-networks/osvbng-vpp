/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * The TCP MSS clamp shared by the session plugins (ADR 0043 point 1):
 * header only, no symbol, so each plugin's .so carries its own copy and
 * nothing crosses the plugin boundary but this file. It lives with
 * bng_punt because that is the base plugin every session plugin already
 * builds beside.
 *
 * A session plugin calls bng_tcp_mss_clamp on a TCP segment with SYN set
 * (rfc9293 3.2: the MSS option is only ever in a SYN, MUST-65) whose
 * TCP header lies whole inside the packet, with the clamp the control
 * plane programmed for the session and family. The option walk is
 * rfc9293 3.2's: End of Option List ends it, No-Operation is one octet,
 * every other option carries its length in its second octet (MUST-68),
 * and a length under two or past the data offset is a malformed list
 * that leaves the segment untouched. An MSS above the clamp is lowered
 * to it and the checksum, which covers the options (3.1), is updated
 * incrementally; an MSS at or below it is the receiver's own bound and
 * is left alone (rfc879 sec 3); a SYN without the option is not given
 * one, the default send MSS applies (3.7.1, MUST-15). Returns 1 when
 * the option was rewritten.
 *
 * Context B, SYNs only: the callers test the protocol and the SYN flag
 * in the headers they already read and reach this on the rare path.
 */

#ifndef __BNG_TCP_MSS_H__
#define __BNG_TCP_MSS_H__

#include <vnet/ip/ip_packet.h>
#include <vnet/tcp/tcp_packet.h>

static_always_inline int
bng_tcp_mss_clamp (tcp_header_t *tcp, u16 max_mss)
{
  u8 *data = (u8 *) (tcp + 1);
  int opts_len = (tcp_doff (tcp) << 2) - (int) sizeof (tcp_header_t);

  while (opts_len > 0)
    {
      u8 kind = data[0], len;

      if (kind == TCP_OPTION_EOL)
	return 0;
      if (kind == TCP_OPTION_NOOP)
	len = 1;
      else
	{
	  if (opts_len < 2)
	    return 0;
	  len = data[1];
	  if (len < 2 || len > opts_len)
	    return 0;
	  if (kind == TCP_OPTION_MSS)
	    {
	      u16 old, new;
	      if (len != TCP_OPTION_LEN_MSS)
		return 0;
	      old = clib_mem_unaligned (data + 2, u16);
	      if (clib_net_to_host_u16 (old) <= max_mss)
		return 0;
	      new = clib_host_to_net_u16 (max_mss);
	      clib_mem_unaligned (data + 2, u16) = new;
	      tcp->checksum = ip_csum_fold (
		ip_csum_update (tcp->checksum, old, new, tcp_header_t, checksum));
	      return 1;
	    }
	}
      opts_len -= len;
      data += len;
    }
  return 0;
}

/*
 * The TCP header of an IPv4 packet when the packet is a SYN whose
 * header lies whole inside the first len octets at ip, else 0. The
 * header length steps over IPv4 options (rfc9293 3.7.1 counts them on
 * the sender's side, not in the MSS).
 */
static_always_inline tcp_header_t *
bng_tcp_syn_ip4 (ip4_header_t *ip, u32 len)
{
  u32 ihl = ip4_header_bytes (ip);
  tcp_header_t *tcp;
  /* TCP is most of a subscriber's traffic, so the protocol test gets no
   * hint; the SYN is the rare segment. */
  if (ip->protocol != IP_PROTOCOL_TCP)
    return 0;
  if (ihl < sizeof (*ip) || len < ihl + sizeof (*tcp))
    return 0;
  tcp = (tcp_header_t *) ((u8 *) ip + ihl);
  if (PREDICT_TRUE (!tcp_syn (tcp)))
    return 0;
  if (len < ihl + (u32) (tcp_doff (tcp) << 2))
    return 0;
  return tcp;
}

/*
 * The same for IPv6 with the TCP header right after the fixed header: a
 * SYN behind an extension header is not walked (ADR 0043 point 1) and
 * the caller counts it by ip6_ext_hdr on the Next Header.
 */
static_always_inline tcp_header_t *
bng_tcp_syn_ip6 (ip6_header_t *ip, u32 len)
{
  tcp_header_t *tcp;
  if (ip->protocol != IP_PROTOCOL_TCP)
    return 0;
  if (len < sizeof (*ip) + sizeof (*tcp))
    return 0;
  tcp = (tcp_header_t *) (ip + 1);
  if (PREDICT_TRUE (!tcp_syn (tcp)))
    return 0;
  if (len < sizeof (*ip) + (u32) (tcp_doff (tcp) << 2))
    return 0;
  return tcp;
}

#endif /* __BNG_TCP_MSS_H__ */
