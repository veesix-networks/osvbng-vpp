/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * What every node that sends into a tunnel shares (Context B): one
 * inline that writes everything in front of the payload, the data
 * header and the outer UDP and IP headers, and says where the packet
 * goes. Static, one copy per node.
 *
 * How it is written matters as much as what (docs/PERF.md, "The
 * transmit path"). The buffer is advanced once, by everything that is
 * prepended. Every header field is stored from a register and none is
 * read back: the outer IPv4 header's checksum is made by arithmetic
 * from a sum the tunnel holds, not by summing the header just written.
 * A buffer advance, or a wide load of bytes a narrower store has just
 * written, waits for that store to retire, and the first build of
 * this path did four of the one and two of the other per packet: 90
 * clocks where the stores themselves cost under ten.
 */

#ifndef __BNG_L2TP_TX_H__
#define __BNG_L2TP_TX_H__

#include <vnet/ip/ip4.h>
#include <vnet/ip/ip6.h>
#include <vppinfra/vector/ip_csum.h>
#include <bng_l2tp/bng_l2tp.h>

/* What became of a message handed to bng_l2tp_send. */
typedef enum
{
  BNG_L2TP_TX_SENT,
  BNG_L2TP_TX_FRAGMENTED,
  BNG_L2TP_TX_UNREACHABLE,
  BNG_L2TP_TX_DF_DROP,
} bng_l2tp_tx_result_t;

/* What the caller hands over, beside the tunnel. */
typedef struct
{
  /*
   * NULL for a control message: the buffer is at its L2TP header and
   * only the outer headers are written. Otherwise a data message for
   * this session: the buffer is at the PPP frame and the data header
   * is written too.
   */
  bng_l2tp_session_t *session;
  /* The PPP protocol to write in front of the buffer, host order; 0
   * when the frame already starts with its own protocol field. */
  u16 ppp_protocol;
  /* The frame is link control that must not wait behind data: the
   * Priority bit (rfc2661 3.1). */
  u8 priority;
  /* Write Ns. The caller is the session's owner: Ns is the session's
   * counter and this is its only writer. */
  u8 sequence;
  /* The outer DSCP as the IPv4 ToS octet, and the first word of an
   * outer IPv6 header (version, traffic class, flow label; network
   * order): the session's for data, the tunnel's for control. */
  u8 tos;
  u32 vtf;
  /* What the buffer holds now, every buffer of a chain: the caller has
   * it already. */
  u32 length;
} bng_l2tp_tx_t;

/*
 * The headers as the words they are stored in. A header written field
 * by field is a store per field; composed in a register and stored
 * whole it is one or two. The unions say which octets each field is,
 * so nothing here depends on the byte order of the machine.
 */
typedef union
{
  struct
  {
    u16 flags;
    u16 tunnel_id;
    u16 session_id;
    u8 address;
    u8 control;
  } __clib_packed;
  u64 w;
} bng_l2tp_data_word_t;

typedef union
{
  udp_header_t h;
  u64 w;
} bng_l2tp_udp_word_t;

typedef union
{
  ip4_header_t h;
  struct
  {
    u64 w0; /* version to fragment offset */
    u64 w1; /* TTL to source address */
    u32 w2; /* destination address */
  } __clib_packed;
} bng_l2tp_ip4_words_t;

STATIC_ASSERT_SIZEOF (bng_l2tp_data_word_t, 8);
STATIC_ASSERT_SIZEOF (bng_l2tp_udp_word_t, 8);
STATIC_ASSERT_SIZEOF (bng_l2tp_ip4_words_t, 20);

/*
 * The UDP checksum made in the node (rfc768; rfc8200 8.1 for the IPv6
 * pseudo-header): the two addresses, the protocol and the UDP length,
 * then the datagram, whose checksum field is zero. A packet in one
 * buffer, which is every packet but a reassembled or a jumbo one, is
 * summed with VPP's vector checksum; a chain is left to the stack's
 * own function. A computed zero is sent as all ones in both families
 * (rfc768: zero says no checksum was made).
 */
static_always_inline u16
bng_l2tp_udp_checksum (vlib_main_t *vm, vlib_buffer_t *b, void *ip,
		       udp_header_t *udp, u32 udp_len, int is_ip6)
{
  u16 sum;
  if (PREDICT_TRUE (!(b->flags & VLIB_BUFFER_NEXT_PRESENT)))
    {
      clib_ip_csum_t c = {};
      if (is_ip6)
	clib_ip_csum_chunk (&c, (u8 *) &((ip6_header_t *) ip)->src_address,
			    2 * sizeof (ip6_address_t));
      else
	clib_ip_csum_chunk (&c, (u8 *) &((ip4_header_t *) ip)->src_address,
			    2 * sizeof (ip4_address_t));
      /* Each as its two octets sit on the wire, as the chunks are. */
      c.sum += udp->length;
      c.sum += clib_host_to_net_u16 (IP_PROTOCOL_UDP);
      clib_ip_csum_chunk (&c, (u8 *) udp, udp_len);
      sum = clib_ip_csum_fold (&c);
    }
  else if (is_ip6)
    {
      int bogus;
      sum = ip6_tcp_udp_icmp_compute_checksum (vm, b, ip, &bogus);
    }
  else
    sum = ip4_tcp_udp_compute_checksum (vm, b, ip);
  return sum ? sum : 0xffff;
}

/*
 * The outer IPv4 identification is one counter per thread (rfc791:
 * unique for the pair and protocol while a datagram may be in flight).
 * A node reads it once per frame, hands bng_l2tp_send a local and
 * writes it back when the frame is done: the thread is its only
 * writer and no other node of the thread runs in between.
 */
static_always_inline u16
bng_l2tp_ip4_id_get (bng_l2tp_main_t *lm, clib_thread_index_t thread_index)
{
  return lm->per_thread[thread_index].ip4_id;
}

static_always_inline void
bng_l2tp_ip4_id_put (bng_l2tp_main_t *lm, clib_thread_index_t thread_index,
		     u16 id)
{
  lm->per_thread[thread_index].ip4_id = id;
}

/* The checksum is the output port's to compute: the offsets it needs
 * and the flag. The field is left zero, as VPP's own UDP does. */
static_always_inline void
bng_l2tp_offload_udp (vlib_buffer_t *b, int is_ip6, u32 ip_hdr_len)
{
  b->flags = (b->flags & ~(VNET_BUFFER_F_IS_IP4 | VNET_BUFFER_F_IS_IP6)) |
	     (is_ip6 ? VNET_BUFFER_F_IS_IP6 : VNET_BUFFER_F_IS_IP4) |
	     VNET_BUFFER_F_L3_HDR_OFFSET_VALID |
	     VNET_BUFFER_F_L4_HDR_OFFSET_VALID |
	     VNET_BUFFER_F_LOCALLY_ORIGINATED;
  vnet_buffer (b)->l3_hdr_offset = b->current_data;
  vnet_buffer (b)->l4_hdr_offset = b->current_data + ip_hdr_len;
  vnet_buffer_offload_flags_set (b, VNET_BUFFER_OFFLOAD_F_UDP_CKSUM);
}

/*
 * Everything in front of the payload at the buffer's current data,
 * and where the packet goes. Returns the next index of the calling
 * node (the four transmit nodes are siblings, bng_l2tp.h) and through
 * result what became of the message, with the tunnel's counter for
 * anything but a plain send already incremented. A message that is
 * not sent leaves the buffer untouched.
 *
 * The data header (rfc2661 3.1), for a session: the flags and the
 * peer's two ids (5.3: the ids the peer assigned), Ver 2 and every
 * reserved bit zero, never L or O; S with Ns and a zero Nr when the
 * session sequences (5.4; 3.1: Nr is reserved in a data message); P
 * when the caller says so. Then the address and control octets 0xFF
 * 0x03 (rfc1662 3.1), always: the one form every peer read accepts,
 * and a receiver that agreed their compression still takes them
 * (rfc1662 3.2). Then the PPP protocol, both octets (rfc1661 section
 * 2), when the caller's frame does not carry its own.
 *
 * The outer headers: the tunnel's two addresses, port 1701 to the
 * peer's port (rfc2661 8.1), TTL or hop limit 64, the DSCP the
 * exchange agreed (rfc3308) and over IPv6 the flow label of the
 * session or the tunnel (rfc6437 section 3), over IPv4 the tunnel's DF
 * bit and an identification from this thread's counter (rfc791:
 * unique for the pair and protocol while the datagram may be in
 * flight, which is what a fragmented packet's reassembly keys on).
 *
 * The UDP checksum. rfc2661 8.1: enabled by default for control and
 * data, with an option to disable it for data, which is the tunnel's
 * flag; a control message always carries one. Over IPv6 it is always
 * computed, a zero result sent as 0xFFFF (rfc8200 8.1), and the flag
 * has no say. Where the output port computes UDP checksums the buffer
 * is marked for it; otherwise the sum is made here.
 *
 * A packet above the path's MTU (osvbng ADR 0079 point 11): over IPv4
 * with DF it is dropped and counted; otherwise it is fragmented, by
 * ip4-frag, or over IPv6 by ip6-frag as its source (rfc8200 section
 * 5: only the source fragments, and we are the outer packet's), and
 * the fragments are looked up in the tunnel's table. Its checksum is
 * always made here: no port sums across fragments. The fragments are
 * new buffers that are forwarded as transit packets and lose one hop
 * on the way out, so the packet is written with one more.
 */
static_always_inline u32
bng_l2tp_send (vlib_main_t *vm, bng_l2tp_main_t *lm, vlib_buffer_t *b,
	       const bng_l2tp_tunnel_t *t, u32 tunnel_index,
	       const bng_l2tp_tx_t *x, clib_thread_index_t thread_index,
	       u16 *ip4_id, bng_l2tp_tx_result_t *result)
{
  const u8 f = t->flags;
  const int is_ip6 = (f & BNG_L2TP_T_IP6) != 0;
  bng_l2tp_session_t *s = x->session;
  const u32 l2 =
    s ? sizeof (bng_l2tp_data_header_t) + 2 +
	  (x->sequence ? sizeof (bng_l2tp_seq_t) : 0) + (x->ppp_protocol ? 2 : 0) :
	0;
  const u32 ip_len = is_ip6 ? sizeof (ip6_header_t) : sizeof (ip4_header_t);
  const u32 udp_len = x->length + l2 + sizeof (udp_header_t);
  const u32 outer_len = udp_len + ip_len;
  const int over = outer_len > t->mtu;
  /* A control message, and every message over IPv6, carries a
   * checksum; data over IPv4 by the tunnel's flag. */
  const int want_sum = is_ip6 || !s || (f & BNG_L2TP_T_DATA_CKSUM);
  udp_header_t *udp;
  u8 *p;

  *result = BNG_L2TP_TX_SENT;
  if (PREDICT_FALSE (f & BNG_L2TP_T_UNREACHABLE))
    {
      bng_l2tp_tunnel_count (lm, BNG_L2TP_TUNNEL_COUNTER_UNREACHABLE,
			     thread_index, tunnel_index);
      *result = BNG_L2TP_TX_UNREACHABLE;
      return BNG_L2TP_TX_NEXT_DROP;
    }
  if (PREDICT_FALSE (over && !is_ip6 && (f & BNG_L2TP_T_DF)))
    {
      bng_l2tp_tunnel_count (lm, BNG_L2TP_TUNNEL_COUNTER_DF_DROP, thread_index,
			     tunnel_index);
      *result = BNG_L2TP_TX_DF_DROP;
      return BNG_L2TP_TX_NEXT_DROP;
    }

  vlib_buffer_advance (b, -(word) (ip_len + sizeof (udp_header_t) + l2));
  p = vlib_buffer_get_current (b);
  udp = (udp_header_t *) (p + ip_len);

  if (s)
    {
      u8 *h = (u8 *) (udp + 1);
      bng_l2tp_data_word_t d = { .address = BNG_PPP_ADDRESS,
				 .control = BNG_PPP_CONTROL };
      d.flags = clib_host_to_net_u16 (BNG_L2TP_VER |
				      (x->priority ? BNG_L2TP_F_P : 0) |
				      (x->sequence ? BNG_L2TP_F_S : 0));
      d.tunnel_id = t->peer_tunnel_id;
      d.session_id = s->peer_session_id;
      if (PREDICT_FALSE (x->sequence))
	{
	  /* Ns and Nr sit between the ids and the address octet: the
	   * word's last two octets become Ns, and Nr and the two
	   * octets follow. */
	  d.address = s->ns >> 8;
	  d.control = s->ns & 0xff;
	  s->ns += 1;
	  clib_mem_unaligned (h, u64) = d.w;
	  h[8] = 0;
	  h[9] = 0;
	  h[10] = BNG_PPP_ADDRESS;
	  h[11] = BNG_PPP_CONTROL;
	  h += sizeof (bng_l2tp_seq_t);
	}
      else
	clib_mem_unaligned (h, u64) = d.w;
      if (x->ppp_protocol)
	clib_mem_unaligned (h + 8, u16) = clib_host_to_net_u16 (x->ppp_protocol);
    }

  {
    bng_l2tp_udp_word_t u = { .h = {
				.src_port = clib_host_to_net_u16 (BNG_L2TP_UDP_PORT),
				.dst_port = t->tx_port,
				.length = clib_host_to_net_u16 (udp_len),
			      } };
    clib_mem_unaligned (udp, u64) = u.w;
  }

  if (is_ip6)
    {
      ip6_header_t *ip6 = (ip6_header_t *) p;
      ip6->ip_version_traffic_class_and_flow_label = x->vtf;
      ip6->payload_length = clib_host_to_net_u16 (udp_len);
      ip6->protocol = IP_PROTOCOL_UDP;
      ip6->hop_limit = over ? BNG_L2TP_TTL + 1 : BNG_L2TP_TTL;
      ip6->src_address = t->local.ip6;
      ip6->dst_address = t->peer.ip6;
      if (PREDICT_TRUE (!over && (f & BNG_L2TP_T_CKSUM_OFFLOAD)))
	bng_l2tp_offload_udp (b, 1, sizeof (*ip6));
      else
	udp->checksum = bng_l2tp_udp_checksum (vm, b, ip6, udp, udp_len, 1);
    }
  else
    {
      ip4_header_t *ip4 = (ip4_header_t *) p;
      /* The thread's counter, which the caller holds in a local for the
       * frame (bng_l2tp_ip4_id_get) so that a packet costs an add. */
      u16 id = clib_host_to_net_u16 ((*ip4_id)++);
      u16 len = clib_host_to_net_u16 (outer_len);
      /* The words that differ per packet, each as it sits in the
       * header, onto the tunnel's sum of the rest (rfc1071: the sum is
       * the same whichever way the words are read, as long as it is
       * one way). */
      u32 sum = (u32) t->ip4_sum + clib_host_to_net_u16 (x->tos) + len + id;
      sum = (sum & 0xffff) + (sum >> 16);
      sum = (sum & 0xffff) + (sum >> 16);
      {
	bng_l2tp_ip4_words_t w = { .h = {
				     .ip_version_and_header_length = 0x45,
				     .tos = x->tos,
				     .length = len,
				     .fragment_id = id,
				     .flags_and_fragment_offset =
				       (f & BNG_L2TP_T_DF) ?
					 clib_host_to_net_u16 (
					   IP4_HEADER_FLAG_DONT_FRAGMENT) :
					 0,
				     .ttl = BNG_L2TP_TTL,
				     .protocol = IP_PROTOCOL_UDP,
				     .checksum = ~sum,
				     .src_address = t->local.ip4,
				     .dst_address = t->peer.ip4,
				   } };
	clib_mem_unaligned (p, u64) = w.w0;
	clib_mem_unaligned (p + 8, u64) = w.w1;
	clib_mem_unaligned (p + 16, u32) = w.w2;
      }
      if (PREDICT_FALSE (over))
	{
	  /* The rare path may read the header back. */
	  ip4->ttl = BNG_L2TP_TTL + 1;
	  ip4->checksum = ip4_header_checksum (ip4);
	}
      if (want_sum)
	{
	  if (PREDICT_TRUE (!over && (f & BNG_L2TP_T_CKSUM_OFFLOAD)))
	    bng_l2tp_offload_udp (b, 0, sizeof (*ip4));
	  else
	    udp->checksum =
	      bng_l2tp_udp_checksum (vm, b, ip4, udp, udp_len, 0);
	}
    }

  if (PREDICT_FALSE (over))
    {
      vnet_buffer (b)->sw_if_index[VLIB_TX] = t->fib_index;
      ip_frag_set_vnet_buffer (b, t->mtu,
			       is_ip6 ? IP_FRAG_NEXT_IP6_LOOKUP :
					IP_FRAG_NEXT_IP4_LOOKUP,
			       0);
      bng_l2tp_tunnel_count (lm, BNG_L2TP_TUNNEL_COUNTER_FRAGMENTED,
			     thread_index, tunnel_index);
      *result = BNG_L2TP_TX_FRAGMENTED;
      return is_ip6 ? BNG_L2TP_TX_NEXT_IP6_FRAG : BNG_L2TP_TX_NEXT_IP4_FRAG;
    }

  /* Ours, at the TTL written: the rewrite node neither decrements nor
   * checks a packet marked so. The flow hash is left for the next node
   * to make from the outer header, so a tunnel is one flow on an ECMP
   * core (and over IPv6 a session is, by its label). The forwarding
   * object is read once: a restack replaces it in one store. */
  {
    const dpo_id_t next = t->next_dpo;
    b->flags |= VNET_BUFFER_F_LOCALLY_ORIGINATED;
    vnet_buffer (b)->ip.flow_hash = 0;
    vnet_buffer (b)->ip.adj_index[VLIB_TX] = next.dpoi_index;
    return next.dpoi_next_node;
  }
}

#endif /* __BNG_L2TP_TX_H__ */
