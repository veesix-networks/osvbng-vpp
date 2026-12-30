/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * bng-l2tp-input4 and bng-l2tp-input6: everything addressed to UDP
 * 1701 over IPv4 and over IPv6 (osvbng ADR 0079 point 1), from VPP's UDP
 * demultiplexer. The buffer arrives at the L2TP header; the UDP header
 * is the eight octets before it and the IP header is where ip4-local
 * or ip6-local recorded it (l3_hdr_offset), so neither IPv4 options
 * nor IPv6 extension headers are assumed away. A fragmented datagram
 * was reassembled before it got here.
 *
 * Per packet, in this order (rfc2661 3.1 for the header):
 *
 *   Ver        anything but 2 is dropped and counted before any
 *              lookup: 3.1 "Packets received with an unknown Ver field
 *              MUST be discarded", and 8.1 for L2F's 1.
 *   the ids    read by the L bit: the Length field, when present,
 *              sits before them.
 *   T set      control. With a tunnel id, the tunnel must be held
 *              here and the packet must be from its peer; with tunnel
 *              id zero (5.3: the sender has not been given our id), the
 *              destination must be a circuit's address and the source
 *              one of its peers. Then the rate limit of the tunnel or
 *              circuit on its control owner, and the punt through
 *              bng_punt with the index of what matched and, in front of
 *              the message, who sent it (osvbng ADR 0080 points 1, 2, 4
 *              and 5). Everything else is dropped and counted, never
 *              answered.
 *   T clear    data. The session is found by one lookup; the packet
 *              must be from the tunnel's peer address, and from its
 *              port once that is learned (8.1: "MUST remain static for
 *              the life of the tunnel"). Then the optional fields by
 *              their bits: Ns and Nr skipped (5.4: sequence numbers
 *              are not used to retransmit, and nothing here reorders;
 *              3.1: Nr "MUST be ignored" in a data message), an offset
 *              pad skipped (3.1), and the Priority bit ignored.
 *
 * Over IPv6 a UDP checksum of zero is dropped and counted here once
 * the packet's tunnel or circuit is known: rfc8200 8.1 "IPv6 receivers
 * must discard UDP packets containing a zero checksum, and should log
 * the error", and ip6-local lets one through. A non-zero checksum was
 * verified before this node in both families.
 *
 * The PPP frame behind the data header is read per packet (rfc1662
 * 3.2): a leading 0xFF 0x03 is skipped when present, whatever the link
 * negotiated, because a peer on a pty changes form when LCP opens. A
 * bridged session's frame then goes to the access half's node as it
 * is. A terminated session's is taken by its protocol (rfc1661 section
 * 2, either form of the field), with bng_pppoe's rules for the same
 * packets: IPv4 and IPv6 after the source checks, the MSS clamp and
 * the upstream policer into ip4-input and ip6-input in the session's
 * table; a Router Solicitation handed to bng_srg, which advertises on
 * the session (osvbng ADR 0087 point 24); an LCP echo of a session whose
 * offload runs answered or consumed; anything else punted as PPP with
 * the session's index, the buffer at the protocol field.
 *
 * Context B. Single loop with the next buffer's bihash bucket
 * prefetched. The lookup is the only one; the session line and its
 * tunnel's first line are the loads. A packet whose session polices
 * upstream, or whose tunnel or circuit limits its control rate, is
 * handed to the owner of that state through this node's own frame
 * queue when it arrived elsewhere, untouched, and is worked there.
 */

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/ip/ip4_packet.h>
#include <vnet/ip/ip6_packet.h>
#include <vnet/ip/icmp46_packet.h>
#include <vnet/udp/udp_packet.h>
#include <vnet/fib/ip4_fib.h>
#include <vnet/fib/ip6_fib.h>
#include <vnet/dpo/load_balance.h>

#include <bng_l2tp/bng_l2tp.h>
#include <bng_punt/bng_punt.h>
#include <bng_punt/bng_tcp_mss.h>

typedef struct
{
  u32 index; /* the session's, or the tunnel's or circuit's for control */
  u16 flags;
  u16 tunnel_id;
  u16 session_id;
  u8 action; /* input_action_t */
} bng_l2tp_input_trace_t;

typedef enum
{
  ACTION_DROP,
  ACTION_DECAP,
  ACTION_DECAP6,
  ACTION_BRIDGED,
  ACTION_ECHO_REPLIED,
  ACTION_ECHO_CONSUMED,
  ACTION_PUNT_PPP,
  ACTION_PUNT_CONTROL,
  ACTION_PUNT_SETUP,
  ACTION_POLICED,
  ACTION_HANDOFF,
  ACTION_RS,
} input_action_t;

/* The node functions are built once per CPU variant (CMakeLists.txt);
 * everything that is not a node function is built once. */
#ifndef CLIB_MARCH_VARIANT
static const char *action_names[] = {
  "dropped",
  "decapsulated",
  "decapsulated6",
  "bridged to the access half",
  "echo answered",
  "echo consumed",
  "PPP punted",
  "control punted",
  "tunnel id zero control punted",
  "dropped by the policer",
  "handed to the owner",
  "Router Solicitation handed to bng_srg",
};

static u8 *
format_bng_l2tp_input_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  bng_l2tp_input_trace_t *t = va_arg (*args, bng_l2tp_input_trace_t *);
  s = format (s, "l2tp-input flags 0x%04x tunnel %u session %u index %d: %s",
	      t->flags, t->tunnel_id, t->session_id, (i32) t->index,
	      action_names[t->action]);
  return s;
}
#endif

#define foreach_bng_l2tp_input_error                                          \
  _ (DECAP, decapsulated, INFO, "IPv4 decapsulated")                          \
  _ (DECAP6, decapsulated6, INFO, "IPv6 decapsulated")                        \
  _ (BRIDGED, bridged, INFO, "PPP frames bridged to the access half")         \
  _ (ECHO_REPLIED, echo_replied, INFO, "Echo-Requests answered")              \
  _ (ECHO_CONSUMED, echo_consumed, INFO, "Echo-Replies consumed")             \
  _ (PUNTED_PPP, punted_ppp, INFO, "PPP frames punted")                       \
  _ (PUNTED_CONTROL, punted_control, INFO, "control messages punted")         \
  _ (PUNTED_SETUP, punted_setup, INFO,                                        \
     "tunnel id zero control messages punted")                                \
  _ (SHORT, truncated, ERROR, "dropped, truncated L2TP header")               \
  _ (BAD_VERSION, bad_version, ERROR, "dropped, Ver is not 2")                \
  _ (BAD_LENGTH, bad_length, ERROR, "dropped, Length exceeds the datagram")   \
  _ (NO_SESSION, no_session, ERROR, "data dropped, no session")               \
  _ (NO_TUNNEL, no_tunnel, ERROR, "control dropped, no tunnel")               \
  _ (NO_CIRCUIT, no_circuit, ERROR,                                           \
     "tunnel id zero control dropped, no circuit at the address")             \
  _ (PEER_REFUSED, peer_refused, ERROR,                                       \
     "tunnel id zero control dropped, source outside the circuit's peers")    \
  _ (PEER_MISMATCH, peer_mismatch, ERROR,                                     \
     "dropped, not from the tunnel's peer address and port")                  \
  _ (ZERO_CHECKSUM6, zero_checksum6, ERROR,                                   \
     "dropped, zero UDP checksum over IPv6")                                  \
  _ (CONTROL_LIMITED, control_limited, ERROR,                                 \
     "control dropped by the tunnel's or the circuit's rate limit")           \
  _ (NO_PUNT, no_punt, ERROR, "control and PPP dropped, bng_punt absent")     \
  _ (NO_BRIDGE, no_bridge, ERROR,                                             \
     "bridged frames dropped, the access half's plugin is absent")            \
  _ (PPP_SHORT, ppp_short, ERROR, "dropped, no PPP protocol field")           \
  _ (SPOOFED, spoofed, ERROR, "IPv4 dropped, source is not the session's")    \
  _ (FRAMED, framed, INFO, "IPv4 from a framed route decapsulated")           \
  _ (IP4_NO_ADDRESS, ip4_no_address, ERROR,                                   \
     "IPv4 dropped, session has no address")                                  \
  _ (IP6_SHORT, ip6_short, ERROR, "IPv6 dropped, truncated")                  \
  _ (IP6_OFF_LINK, ip6_off_link, ERROR, "IPv6 dropped, source off link")      \
  _ (IP6_SPOOFED, ip6_spoofed, ERROR,                                         \
     "IPv6 dropped, source is not the session's")                            \
  _ (IP6_FRAMED, ip6_framed, INFO, "IPv6 from a framed route decapsulated")   \
  _ (ECHO_BACKUP, echo_backup, INFO, "echoes dropped, group is backup")       \
  _ (ECHO_BAD_MAGIC, echo_bad_magic, ERROR, "echoes dropped, magic mismatch") \
  _ (ECHO_SHORT, echo_short, ERROR, "echoes dropped, truncated")              \
  _ (MSS_CLAMPED, mss_clamped, INFO, "TCP SYN MSS clamped")                   \
  _ (MSS_EXT_HDR, mss_ext_hdr, INFO,                                          \
     "IPv6 with an extension header, MSS not inspected")                      \
  _ (POLICED, policed, ERROR, "IP dropped by the session's policer")          \
  _ (HANDOFF, handoff, INFO, "handed to the owner")                           \
  _ (HANDOFF_CONGESTION, handoff_congestion, ERROR,                           \
     "dropped, the owner's frame queue is full")                              \
  _ (RS_HANDED, rs_handed, INFO,                                              \
     "solicitations and link-local packets handed to bng_srg")                \
  _ (RS_NO_SRG, rs_no_srg, ERROR,                                             \
     "solicitations and link-local packets dropped, bng_srg absent")

typedef enum
{
#define _(f, n, s, d) BNG_L2TP_INPUT_ERROR_##f,
  foreach_bng_l2tp_input_error
#undef _
    BNG_L2TP_INPUT_N_ERROR,
} bng_l2tp_input_error_t;

#ifndef CLIB_MARCH_VARIANT
static vlib_error_desc_t bng_l2tp_input_error_counters[] = {
#define _(f, n, s, d) { #n, d, VL_COUNTER_SEVERITY_##s },
  foreach_bng_l2tp_input_error
#undef _
};
#endif

typedef enum
{
  BNG_L2TP_INPUT_NEXT_DROP,
  BNG_L2TP_INPUT_NEXT_IP4_INPUT,
  BNG_L2TP_INPUT_NEXT_IP6_INPUT,
  BNG_L2TP_INPUT_NEXT_CP_ENCAP,
  BNG_L2TP_INPUT_N_NEXT,
} bng_l2tp_input_next_t;

/* A source that is none of the session's own addresses is admitted
 * when it resolves in the session's table to this session's DPO: a
 * framed route. Off the common path, as in bng_pppoe. */
static_always_inline int
framed_source4 (bng_l2tp_main_t *lm, u32 fib_index, const ip4_address_t *src,
		u32 session_index)
{
  index_t lbi = ip4_fib_forwarding_lookup (fib_index, src);
  const load_balance_t *lb = load_balance_get (lbi);
  const dpo_id_t *dpo = load_balance_get_bucket_i (lb, 0);
  return lb->lb_n_buckets == 1 && dpo->dpoi_type == lm->dpo_type &&
	 dpo->dpoi_index == session_index;
}

static_always_inline int
framed_source6 (bng_l2tp_main_t *lm, u32 fib_index, const ip6_address_t *src,
		u32 session_index)
{
  index_t lbi;
  const load_balance_t *lb;
  const dpo_id_t *dpo;
  if (fib_index == ~0)
    return 0;
  lbi = ip6_fib_table_fwding_lookup (fib_index, src);
  lb = load_balance_get (lbi);
  dpo = load_balance_get_bucket_i (lb, 0);
  return lb->lb_n_buckets == 1 && dpo->dpoi_type == lm->dpo_type &&
	 dpo->dpoi_index == session_index;
}

/* Whether addr lies in pfx/len, the prefix's host bits already zero;
 * masks in network order, a shift of 64 avoided. */
static_always_inline int
ip6_prefix_match (const ip6_address_t *addr, const ip6_address_t *pfx, u8 len)
{
  if (len == 0)
    return 1;
  if (len <= 64)
    {
      u64 m = len == 64 ? ~0ULL : clib_host_to_net_u64 (~0ULL << (64 - len));
      return (addr->as_u64[0] & m) == pfx->as_u64[0];
    }
  if (addr->as_u64[0] != pfx->as_u64[0])
    return 0;
  {
    u64 m = len == 128 ? ~0ULL : clib_host_to_net_u64 (~0ULL << (128 - len));
    return (addr->as_u64[1] & m) == pfx->as_u64[1];
  }
}

/*
 * Whether the packet is a Router Solicitation or a Neighbor
 * Solicitation (rfc4861 4.1, 4.3: ICMPv6 types 133 and 135) with the
 * eight octets either has at least, in this buffer; len is the
 * packet's octets here. Both are the link's router's to answer and
 * both may be sent to a multicast group, where the destination does
 * not tell them from traffic. No extension header is walked, as for
 * in-band DHCPv6: a solicitation behind one, or a shorter one, is
 * decapsulated like any other packet. Whether it is valid is
 * bng_srg's to judge, which owns the answer.
 */
static_always_inline int
inner_is_solicitation (const ip6_header_t *ip, u32 len)
{
  u8 type;
  if (ip->protocol != IP_PROTOCOL_ICMP6 || len < sizeof (*ip) + 8)
    return 0;
  type = ((const icmp46_header_t *) (ip + 1))->type;
  return type == ICMP6_router_solicitation ||
	 type == ICMP6_neighbor_solicitation;
}

/* The local and the remote address of the datagram as the tables key
 * them: an IPv4 address in the union's last four octets. */
static_always_inline void
outer_addresses (vlib_buffer_t *b, int is_ip6, ip46_address_t *local,
		 ip46_address_t *remote)
{
  void *l3 = b->data + vnet_buffer (b)->l3_hdr_offset;
  if (is_ip6)
    {
      ip6_header_t *ip6 = l3;
      local->ip6 = ip6->dst_address;
      remote->ip6 = ip6->src_address;
    }
  else
    {
      ip4_header_t *ip4 = l3;
      ip46_address_set_ip4 (local, &ip4->dst_address);
      ip46_address_set_ip4 (remote, &ip4->src_address);
    }
}

/* Where the two ids sit: after the flags, and after the Length when
 * the L bit says it is there (rfc2661 3.1). The flags' first octet
 * holds T and L, so this reads them without a byte swap. */
static_always_inline u32
ids_offset (const u8 *h)
{
  return (h[0] & (BNG_L2TP_F_L >> 8)) ? 4 : 2;
}

/* Warm the bucket of a later packet's key. Its header is read, which
 * the UDP demultiplexer already did on its way here. */
static_always_inline void
prefetch_bucket (bng_l2tp_main_t *lm, vlib_buffer_t *b, int is_ip6)
{
  const u8 *h = vlib_buffer_get_current (b);
  ip46_address_t local, remote;
  clib_bihash_kv_32_8_t kv;
  const u16 *ids;

  if (PREDICT_FALSE (b->current_length < 8))
    return;
  ids = (const u16 *) (h + ids_offset (h));
  outer_addresses (b, is_ip6, &local, &remote);
  /* A control message is found by its tunnel alone. */
  bng_l2tp_make_key (&kv, &local, vnet_buffer (b)->ip.fib_index, is_ip6,
		     ids[0], (h[0] & (BNG_L2TP_F_T >> 8)) ? 0 : ids[1]);
  clib_bihash_prefetch_bucket_32_8 (&lm->table, clib_bihash_hash_32_8 (&kv));
}

/* rfc2661 8.1: the peer's address always, its port once learned. */
static_always_inline int
from_peer (const bng_l2tp_tunnel_t *t, const ip46_address_t *remote,
	   u16 src_port_net)
{
  return ((t->peer.as_u64[0] ^ remote->as_u64[0]) |
	  (t->peer.as_u64[1] ^ remote->as_u64[1])) == 0 &&
	 (t->peer_port == 0 || t->peer_port == src_port_net);
}

/* Whether the source is within one of the circuit's peers: a handful,
 * scanned in order. The list holds every prefix in its IPv6 form. */
static_always_inline int
circuit_admits (const bng_l2tp_circuit_t *c, const ip46_address_t *remote)
{
  const bng_l2tp_peer_t *p;
  vec_foreach (p, c->peers)
    if (ip6_prefix_match (&remote->ip6, &p->address.ip6, p->len))
      return 1;
  return 0;
}

static_always_inline uword
bng_l2tp_input_inline (vlib_main_t *vm, vlib_node_runtime_t *node,
		       vlib_frame_t *frame, int is_ip6)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  clib_thread_index_t thread_index = vm->thread_index;
  const u32 punt_next = lm->punt_next_arc;
  const u32 bridge_next = lm->pppoe_bridge_next_arc;
  const u32 rs_next = lm->rs_next_arc;
  u32 n_left_from, *from, *to_next, next_index;
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b = bufs;
  u32 counts[BNG_L2TP_INPUT_N_ERROR] = { 0 };
  bng_qos_handoff_t ho = { .n = 0 };
  u64 time0 = bng_qos_time_now ();
  f64 now = 0;

  from = vlib_frame_vector_args (frame);
  n_left_from = frame->n_vectors;
  vlib_get_buffers (vm, from, bufs, n_left_from);
  next_index = node->cached_next_index;

  while (n_left_from > 0)
    {
      u32 n_left_to_next;
      vlib_get_next_frame (vm, node, next_index, to_next, n_left_to_next);

      while (n_left_from > 0 && n_left_to_next > 0)
	{
	  vlib_buffer_t *b0 = b[0];
	  u32 bi0 = from[0];
	  u32 next0 = BNG_L2TP_INPUT_NEXT_DROP;
	  u32 index0 = ~0, off0, len0, plen0;
	  u16 flags0 = 0, tid0 = 0, sid0 = 0, owner0 = ~0;
	  u8 action0 = ACTION_DROP, error0;
	  u8 *h0, *pp0;
	  const u16 *ids0;
	  udp_header_t *udp0;
	  ip46_address_t local0, remote0;
	  bng_l2tp_session_t *sess0;
	  bng_l2tp_tunnel_t *t0;
	  clib_bihash_kv_32_8_t kv0;

	  if (PREDICT_TRUE (n_left_from >= 3))
	    {
	      vlib_prefetch_buffer_header (b[2], LOAD);
	      CLIB_PREFETCH (b[2]->data, CLIB_CACHE_LINE_BYTES, LOAD);
	    }
	  if (PREDICT_TRUE (n_left_from >= 2))
	    prefetch_bucket (lm, b[1], is_ip6);

	  from += 1;
	  b += 1;
	  n_left_from -= 1;
	  to_next[0] = bi0;
	  to_next += 1;
	  n_left_to_next -= 1;

	  h0 = vlib_buffer_get_current (b0);
	  len0 = b0->current_length;
	  /* The flags and the two ids, the least any message has. */
	  if (PREDICT_FALSE (len0 < sizeof (bng_l2tp_data_header_t)))
	    {
	      error0 = BNG_L2TP_INPUT_ERROR_SHORT;
	      goto done;
	    }
	  flags0 = clib_net_to_host_u16 (*(u16 *) h0);
	  /* rfc2661 3.1: Ver MUST be 2; 8.1: an L2F packet (Ver 1) MUST
	   * be silently discarded. Before any lookup. */
	  if (PREDICT_FALSE ((flags0 & BNG_L2TP_VER_MASK) != BNG_L2TP_VER))
	    {
	      error0 = BNG_L2TP_INPUT_ERROR_BAD_VERSION;
	      goto done;
	    }
	  off0 = ids_offset (h0);
	  if (PREDICT_FALSE (len0 < off0 + 4))
	    {
	      error0 = BNG_L2TP_INPUT_ERROR_SHORT;
	      goto done;
	    }
	  ids0 = (const u16 *) (h0 + off0);
	  tid0 = clib_net_to_host_u16 (ids0[0]);
	  sid0 = clib_net_to_host_u16 (ids0[1]);
	  off0 += 4;
	  udp0 = (udp_header_t *) (h0 - sizeof (*udp0));
	  outer_addresses (b0, is_ip6, &local0, &remote0);

	  if (PREDICT_FALSE (flags0 & BNG_L2TP_F_T))
	    goto control;

	  /* A call's data is worked on its bucket's worker (bng_l2tp.h,
	   * the affinity statement). A card that reads the bucket put the
	   * packet there and this is not taken; from one that cannot, the
	   * packet leaves before the lookup, until the port's spread at
	   * receive is on. */
	  {
	    u16 w0 = lm->slot_thread[sid0 >> 8];
	    if (PREDICT_FALSE (
		  w0 != thread_index && w0 != 0 &&
		  lm->bucket_thread[sid0 >> BNG_L2TP_BUCKET_SHIFT] !=
		    thread_index))
	      {
		u32 port0 =
		  lm->ports[vnet_buffer (b0)->sw_if_index[VLIB_RX]].port;
		/* Spread at receive already (bng_l2tp_spread.c): it is
		 * where the port's own map puts it. */
		if (PREDICT_FALSE (!lm->ports[port0].spread))
		  {
		    /* The spread is turned on at once and not at the next
		     * second: this is what a member of a group receives
		     * when the calls move to it. */
		    if (PREDICT_FALSE (
			  ++lm->per_thread[thread_index].off_worker[port0] %
			    BNG_L2TP_SPREAD_ON ==
			  0))
		      vlib_process_signal_event_mt (
			vm, bng_l2tp_echo_process_node.index,
			BNG_L2TP_ECHO_EVENT_SPREAD, 0);
		    owner0 = w0;
		    goto handoff;
		  }
	      }
	  }

	  bng_l2tp_make_key (&kv0, &local0, vnet_buffer (b0)->ip.fib_index,
			     is_ip6, ids0[0], ids0[1]);
	  if (PREDICT_FALSE (clib_bihash_search_inline_32_8 (&lm->table, &kv0) ||
			     ids0[1] == 0))
	    {
	      /* A data message for no session we hold. Session id zero
	       * names a tunnel's own entry, which carries no data. */
	      error0 = BNG_L2TP_INPUT_ERROR_NO_SESSION;
	      goto done;
	    }
	  index0 = (u32) kv0.value;
	  sess0 = pool_elt_at_index (lm->sessions, index0);
	  t0 = pool_elt_at_index (lm->tunnels, sess0->tunnel_index);
	  if (PREDICT_FALSE (!from_peer (t0, &remote0, udp0->src_port)))
	    {
	      bng_l2tp_tunnel_count (lm, BNG_L2TP_TUNNEL_COUNTER_PEER_MISMATCH,
				     thread_index, sess0->tunnel_index);
	      error0 = BNG_L2TP_INPUT_ERROR_PEER_MISMATCH;
	      goto done;
	    }
	  /* rfc8200 8.1: discarded, and counted where an operator reads
	   * it. */
	  if (is_ip6 && PREDICT_FALSE (udp0->checksum == 0))
	    {
	      error0 = BNG_L2TP_INPUT_ERROR_ZERO_CHECKSUM6;
	      goto done;
	    }
	  /* The optional fields by their bits (rfc2661 3.1). Length bounds
	   * the message inside the datagram; Ns and Nr are stepped over
	   * (5.4, 3.1); the offset pad's content is undefined and the
	   * header "ends after the last octet of the offset padding". */
	  if (PREDICT_FALSE (flags0 & (BNG_L2TP_F_L | BNG_L2TP_F_S | BNG_L2TP_F_O)))
	    {
	      if (flags0 & BNG_L2TP_F_S)
		off0 += sizeof (bng_l2tp_seq_t);
	      if (flags0 & BNG_L2TP_F_O)
		{
		  if (PREDICT_FALSE (len0 < off0 + 2))
		    {
		      error0 = BNG_L2TP_INPUT_ERROR_SHORT;
		      goto done;
		    }
		  off0 += 2 + clib_net_to_host_u16 (*(u16 *) (h0 + off0));
		}
	      if (flags0 & BNG_L2TP_F_L)
		{
		  u32 msg0 = clib_net_to_host_u16 (*(u16 *) (h0 + 2));
		  if (PREDICT_FALSE (msg0 < off0 ||
				     msg0 > vlib_buffer_length_in_chain (vm, b0)))
		    {
		      error0 = BNG_L2TP_INPUT_ERROR_BAD_LENGTH;
		      goto done;
		    }
		  /* Octets of the datagram behind the message are not
		   * the frame's; a message that ends in this buffer is
		   * cut there. */
		  if (msg0 <= len0)
		    {
		      len0 = msg0;
		      if (PREDICT_TRUE (!(b0->flags & VLIB_BUFFER_NEXT_PRESENT)))
			b0->current_length = msg0;
		    }
		}
	    }
	  if (PREDICT_FALSE (len0 < off0))
	    {
	      error0 = BNG_L2TP_INPUT_ERROR_SHORT;
	      goto done;
	    }
	  pp0 = h0 + off0;
	  plen0 = len0 - off0;
	  /* rfc1662 3.2: "If they contain the values 0xff and 0x03, they
	   * are assumed to be the Address and Control fields"; a protocol
	   * field never starts with 0xff. */
	  if (plen0 >= 2 && pp0[0] == BNG_PPP_ADDRESS && pp0[1] == BNG_PPP_CONTROL)
	    {
	      pp0 += 2;
	      plen0 -= 2;
	    }

	  if (sess0->flags & BNG_L2TP_S_BRIDGE)
	    {
	      /* rfc2661 5.4: the LNS turns sequencing on and off by
	       * sending data with or without Ns, and the LAC follows.
	       * One store, only when the bit changes. */
	      u8 seq0 = (flags0 & BNG_L2TP_F_S) != 0;
	      if (PREDICT_FALSE (sess0->peer_sequences != seq0))
		sess0->peer_sequences = seq0;
	      if (PREDICT_FALSE (bridge_next == ~0u))
		{
		  error0 = BNG_L2TP_INPUT_ERROR_NO_BRIDGE;
		  goto done;
		}
	      /* The frame as the LNS sent it, from its protocol field
	       * (rfc2661 5.3). */
	      vlib_buffer_advance (b0, pp0 - h0);
	      bng_bridge_handle (b0) = sess0->bridge;
	      next0 = bridge_next;
	      action0 = ACTION_BRIDGED;
	      error0 = BNG_L2TP_INPUT_ERROR_BRIDGED;
	      goto done;
	    }

	  {
	    u32 hdr0, ip_len0;
	    u16 proto0 = bng_ppp_protocol (pp0, plen0, &hdr0);

	    if (PREDICT_FALSE (hdr0 == 0))
	      {
		error0 = BNG_L2TP_INPUT_ERROR_PPP_SHORT;
		goto done;
	      }
	    /* The packet behind the protocol field, to the end of the
	     * message, later buffers of a reassembled datagram
	     * included. */
	    ip_len0 = plen0 - hdr0;
	    if (PREDICT_FALSE (b0->flags & VLIB_BUFFER_NEXT_PRESENT))
	      ip_len0 += b0->total_length_not_including_first_buffer;

	    if (PREDICT_TRUE (proto0 == BNG_PPP_PROTO_IP4))
	      {
		ip4_header_t *ip0 = (ip4_header_t *) (pp0 + hdr0);
		if (PREDICT_FALSE (sess0->client_ip4 == 0))
		  {
		    error0 = BNG_L2TP_INPUT_ERROR_IP4_NO_ADDRESS;
		    goto done;
		  }
		if (PREDICT_FALSE (plen0 < hdr0 + sizeof (*ip0)))
		  {
		    error0 = BNG_L2TP_INPUT_ERROR_SPOOFED;
		    goto done;
		  }
		error0 = BNG_L2TP_INPUT_ERROR_DECAP;
		if (PREDICT_FALSE (ip0->src_address.as_u32 != sess0->client_ip4))
		  {
		    if (!framed_source4 (lm, sess0->decap_fib_index,
					 &ip0->src_address, index0))
		      {
			error0 = BNG_L2TP_INPUT_ERROR_SPOOFED;
			goto done;
		      }
		    error0 = BNG_L2TP_INPUT_ERROR_FRAMED;
		  }
		/* The MSS clamp on the peer's SYN (rfc9293 3.7.1). */
		if (sess0->mss4)
		  {
		    tcp_header_t *tcp0 = bng_tcp_syn_ip4 (ip0, plen0 - hdr0);
		    if (PREDICT_FALSE (tcp0 != 0) &&
			bng_tcp_mss_clamp (tcp0, sess0->mss4))
		      counts[BNG_L2TP_INPUT_ERROR_MSS_CLAMPED]++;
		  }
		/* The upstream policer on the session's owner; off it the
		 * packet goes there untouched and is worked again. */
		if (sess0->policer[BNG_QOS_UP] != BNG_QOS_NO_POLICER)
		  {
		    if (PREDICT_FALSE (sess0->owner != thread_index))
		      {
			owner0 = sess0->owner;
			goto handoff;
		      }
		    if (bng_qos_police (lm->qos, sess0->policer[BNG_QOS_UP], ip0,
					ip_len0, time0, 0, thread_index) ==
			BNG_QOS_VERDICT_DROP)
		      {
			action0 = ACTION_POLICED;
			error0 = BNG_L2TP_INPUT_ERROR_POLICED;
			goto done;
		      }
		  }
		vlib_buffer_advance (b0, (u8 *) ip0 - h0);
		/* What ip4-local said of the outer datagram's checksum
		 * says nothing of the packet inside. */
		b0->flags &= ~(VNET_BUFFER_F_L4_CHECKSUM_COMPUTED |
			       VNET_BUFFER_F_L4_CHECKSUM_CORRECT);
		/* The lookup table is the session's. */
		vnet_buffer (b0)->sw_if_index[VLIB_TX] = sess0->decap_fib_index;
		vlib_increment_combined_counter (&lm->rx_counters, thread_index,
						 index0, 1, ip_len0);
		next0 = BNG_L2TP_INPUT_NEXT_IP4_INPUT;
		action0 = ACTION_DECAP;
		goto done;
	      }

	    if (proto0 == BNG_PPP_PROTO_IP6)
	      {
		ip6_header_t *ip60 = (ip6_header_t *) (pp0 + hdr0);
		u8 s0;
		/* rfc5072 section 2: one whole IPv6 packet. */
		if (PREDICT_FALSE (plen0 < hdr0 + sizeof (*ip60)))
		  {
		    error0 = BNG_L2TP_INPUT_ERROR_IP6_SHORT;
		    goto done;
		  }
		/* In-band DHCPv6 is the control plane's whatever the
		 * session's address state (bng_pppoe's rule): a UDP
		 * datagram to port 547, no extension headers walked. */
		if (ip60->protocol == IP_PROTOCOL_UDP &&
		    plen0 >= hdr0 + sizeof (*ip60) + sizeof (udp_header_t) &&
		    ((udp_header_t *) (ip60 + 1))->dst_port ==
		      clib_host_to_net_u16 (547))
		  goto punt_ppp;
		error0 = BNG_L2TP_INPUT_ERROR_DECAP6;
		s0 = ip60->src_address.as_u8[0];
		/* rfc4291 2.5.6: a link-local source reaches only a
		 * link-local or multicast destination. A Router Solicitation
		 * is looked for here and under the unspecified source alone,
		 * so a packet with a global source never pays for the test
		 * (osvbng ADR 0087 point 24). rfc4861 4.1 lets the source be
		 * any "IP address assigned to the sending interface": one
		 * sent from a global address is forwarded like any other
		 * packet and gets no answer from here. */
		if (s0 == 0xfe && (ip60->src_address.as_u8[1] & 0xc0) == 0x80)
		  {
		    /* A link-local unicast destination is this link's
		     * router or nobody (osvbng #1044, the rs label). */
		    if (ip6_address_is_link_local_unicast (&ip60->dst_address))
		      goto rs;
		    if (ip6_address_is_multicast (&ip60->dst_address))
		      {
			if (PREDICT_FALSE (
			      inner_is_solicitation (ip60, plen0 - hdr0)))
			  goto rs;
			goto decap6;
		      }
		    error0 = BNG_L2TP_INPUT_ERROR_IP6_OFF_LINK;
		    goto done;
		  }
		/* An unspecified source is a DAD probe (rfc4862 5.4.2), or
		 * a Router Solicitation from an interface with no address
		 * assigned (rfc4861 4.1). */
		if (ip6_address_is_unspecified (&ip60->src_address))
		  {
		    if (ip6_address_is_multicast (&ip60->dst_address))
		      {
			if (PREDICT_FALSE (
			      inner_is_solicitation (ip60, plen0 - hdr0)))
			  goto rs;
			goto decap6;
		      }
		    error0 = BNG_L2TP_INPUT_ERROR_IP6_OFF_LINK;
		    goto done;
		  }
		/* A multicast source is never valid (rfc4291 2.7). */
		if (PREDICT_FALSE (s0 == 0xff))
		  {
		    error0 = BNG_L2TP_INPUT_ERROR_IP6_OFF_LINK;
		    goto done;
		  }
		/* A global source lies in one of the session's own
		 * prefixes (rfc5072 section 5), or in a framed route. */
		if (PREDICT_FALSE (
		      !(sess0->slaac_prefix &&
			ip60->src_address.as_u64[0] == sess0->slaac_prefix) &&
		      !(sess0->delegated_len &&
			ip6_prefix_match (&ip60->src_address,
					  &sess0->delegated_prefix,
					  sess0->delegated_len)) &&
		      !(!ip6_address_is_unspecified (&sess0->client_ip6) &&
			ip6_address_is_equal (&ip60->src_address,
					      &sess0->client_ip6))))
		  {
		    if (!framed_source6 (lm, sess0->decap_fib_index6,
					 &ip60->src_address, index0))
		      {
			error0 = BNG_L2TP_INPUT_ERROR_IP6_SPOOFED;
			goto done;
		      }
		    error0 = BNG_L2TP_INPUT_ERROR_IP6_FRAMED;
		  }
		/* From one of the session's own addresses to a link-local:
		 * the link's router again, never the routed path (the rs
		 * label). The one test a forwarded packet pays for it, on
		 * the header line the source checks above have read. */
		if (PREDICT_FALSE (
		      ip6_address_is_link_local_unicast (&ip60->dst_address)))
		  goto rs;
	      decap6:
		if (sess0->mss6)
		  {
		    tcp_header_t *tcp0 = bng_tcp_syn_ip6 (ip60, plen0 - hdr0);
		    if (PREDICT_FALSE (tcp0 != 0) &&
			bng_tcp_mss_clamp (tcp0, sess0->mss6))
		      counts[BNG_L2TP_INPUT_ERROR_MSS_CLAMPED]++;
		    else if (PREDICT_FALSE (ip6_ext_hdr (ip60->protocol)))
		      counts[BNG_L2TP_INPUT_ERROR_MSS_EXT_HDR]++;
		  }
		if (sess0->policer[BNG_QOS_UP] != BNG_QOS_NO_POLICER)
		  {
		    if (PREDICT_FALSE (sess0->owner != thread_index))
		      {
			owner0 = sess0->owner;
			goto handoff;
		      }
		    if (bng_qos_police (lm->qos, sess0->policer[BNG_QOS_UP], ip60,
					ip_len0, time0, 1, thread_index) ==
			BNG_QOS_VERDICT_DROP)
		      {
			action0 = ACTION_POLICED;
			error0 = BNG_L2TP_INPUT_ERROR_POLICED;
			goto done;
		      }
		  }
		vlib_buffer_advance (b0, (u8 *) ip60 - h0);
		b0->flags &= ~(VNET_BUFFER_F_L4_CHECKSUM_COMPUTED |
			       VNET_BUFFER_F_L4_CHECKSUM_CORRECT);
		vnet_buffer (b0)->sw_if_index[VLIB_TX] = sess0->decap_fib_index6;
		vlib_increment_combined_counter (&lm->rx6_counters, thread_index,
						 index0, 1, ip_len0);
		next0 = BNG_L2TP_INPUT_NEXT_IP6_INPUT;
		action0 = ACTION_DECAP6;
		goto done;

	      rs:
		/*
		 * A Router Solicitation is the link's router's (rfc4861
		 * 6.2.6), and the router of this link is bng_srg's RA state
		 * for the session: the packet goes there from its IPv6
		 * header, named by the session as a punt is, and is never
		 * forwarded. So it is no traffic of the session's: not
		 * policed, not handed to the session's owner and not in the
		 * session's counters. With bng_srg absent nothing answers.
		 *
		 * So is a Neighbor Solicitation, and every packet for a
		 * link-local unicast address (osvbng #1044). A session has
		 * no interface, so the link's link-local is no address of
		 * this node's: a packet for it that went on to ip6-input
		 * was looked up in the link-local table of the port its
		 * tunnel arrived on, a glean, and this node solicited on
		 * the core link for a subscriber's address while the
		 * subscriber's ping of its default router went unanswered.
		 * The other end of a PPP link is its router or nobody.
		 */
		if (PREDICT_FALSE (rs_next == ~0u))
		  {
		    error0 = BNG_L2TP_INPUT_ERROR_RS_NO_SRG;
		    goto done;
		  }
		vlib_buffer_advance (b0, (u8 *) ip60 - h0);
		/* As for a decapsulated packet: the outer datagram's
		 * checksum verdict is not the ICMPv6 message's. */
		b0->flags &= ~(VNET_BUFFER_F_L4_CHECKSUM_COMPUTED |
			       VNET_BUFFER_F_L4_CHECKSUM_CORRECT);
		vnet_buffer_punt_kind (b0) = BNG_PUNT_KIND_L2TP_SESSION;
		vnet_buffer_punt_handle (b0) = index0;
		next0 = rs_next;
		action0 = ACTION_RS;
		error0 = BNG_L2TP_INPUT_ERROR_RS_HANDED;
		goto done;
	      }

	    if (proto0 == BNG_PPP_PROTO_LCP && (sess0->flags & BNG_L2TP_S_ECHO))
	      {
		bng_lcp_echo_t *echo0 = (bng_lcp_echo_t *) (pp0 + hdr0);
		bng_l2tp_echo_t *es0;
		u8 code0;
		/* Only the echoes are this node's (rfc1661 5.8); the Code
		 * is read first and every other LCP packet, a short one
		 * included, goes to the control plane. */
		if (PREDICT_FALSE (plen0 < hdr0 + 1))
		  goto punt_ppp;
		code0 = echo0->code;
		if (code0 != BNG_LCP_ECHO_REQUEST && code0 != BNG_LCP_ECHO_REPLY)
		  goto punt_ppp;
		if (PREDICT_FALSE (plen0 < hdr0 + sizeof (*echo0)))
		  {
		    error0 = BNG_L2TP_INPUT_ERROR_ECHO_SHORT;
		    goto done;
		  }
		es0 = &lm->echoes[index0];
		/* TR-459 R-108: a backup neither generates nor answers. */
		if (PREDICT_FALSE (bng_l2tp_group_is_backup (sess0->group)))
		  {
		    error0 = BNG_L2TP_INPUT_ERROR_ECHO_BACKUP;
		    goto done;
		  }
		if (es0->rx_magic &&
		    PREDICT_FALSE (clib_net_to_host_u32 (echo0->magic) !=
				   es0->rx_magic))
		  {
		    error0 = BNG_L2TP_INPUT_ERROR_ECHO_BAD_MAGIC;
		    goto done;
		  }
		__atomic_store_n (&es0->peer_seen, 1, __ATOMIC_RELEASE);
		if (code0 == BNG_LCP_ECHO_REPLY)
		  {
		    action0 = ACTION_ECHO_CONSUMED;
		    error0 = BNG_L2TP_INPUT_ERROR_ECHO_CONSUMED;
		    goto done;
		  }
		/* The reply is the request turned around in place (5.8:
		 * the Identifier and the Data kept, the Magic-Number
		 * ours), sent as any PPP frame of ours for the session:
		 * the node that builds a control plane's frame builds
		 * this one, with the Priority bit (rfc2661 3.1). */
		echo0->code = BNG_LCP_ECHO_REPLY;
		echo0->magic = clib_host_to_net_u32 (es0->tx_magic);
		vlib_buffer_advance (b0, pp0 - h0);
		vnet_buffer_punt_kind (b0) = BNG_PUNT_KIND_L2TP_SESSION;
		vnet_buffer_punt_handle (b0) = index0;
		next0 = BNG_L2TP_INPUT_NEXT_CP_ENCAP;
		action0 = ACTION_ECHO_REPLIED;
		error0 = BNG_L2TP_INPUT_ERROR_ECHO_REPLIED;
		goto done;
	      }

	  punt_ppp:
	    /* LCP, authentication, the NCPs, in-band DHCPv6 and anything
	     * unknown: the control plane's, named by the session (osvbng
	     * ADR 0080 point 5), from the protocol field. */
	    if (PREDICT_FALSE (punt_next == ~0u))
	      {
		error0 = BNG_L2TP_INPUT_ERROR_NO_PUNT;
		goto done;
	      }
	    vlib_buffer_advance (b0, pp0 - h0);
	    vnet_buffer_punt_protocol (b0) = BNG_PUNT_PROTO_PPP;
	    vnet_buffer_punt_kind (b0) = BNG_PUNT_KIND_L2TP_SESSION;
	    vnet_buffer_punt_handle (b0) = index0;
	    next0 = punt_next;
	    action0 = ACTION_PUNT_PPP;
	    error0 = BNG_L2TP_INPUT_ERROR_PUNTED_PPP;
	    goto done;
	  }

	control:
	  /*
	   * The redirect filter (osvbng ADR 0080 point 1). Nothing here
	   * reads past the tunnel id: whether the rest of a control
	   * header is well formed is the control plane's to judge.
	   *
	   * What it is handed is the datagram and nothing behind it. A
	   * card pads a frame under 60 octets, and a ZLB is 54: the
	   * control plane holds a message to its own Length (rfc2661
	   * 3.1) and discarded every padded acknowledgement, so a tunnel
	   * stood still as soon as its peer had only ZLBs to
	   * acknowledge with (osvbng #715). The UDP length says where
	   * the datagram ends; one longer than what arrived never
	   * reaches this node.
	   */
	  {
	    u32 dgram0 = clib_net_to_host_u16 (udp0->length);
	    if (PREDICT_TRUE (dgram0 >= sizeof (*udp0)) &&
		dgram0 - sizeof (*udp0) < len0 &&
		!(b0->flags & VLIB_BUFFER_NEXT_PRESENT))
	      b0->current_length = dgram0 - sizeof (*udp0);
	  }
	  if (PREDICT_TRUE (tid0 != 0))
	    {
	      bng_l2tp_make_key (&kv0, &local0, vnet_buffer (b0)->ip.fib_index,
				 is_ip6, ids0[0], 0);
	      if (PREDICT_FALSE (
		    clib_bihash_search_inline_32_8 (&lm->table, &kv0)))
		{
		  error0 = BNG_L2TP_INPUT_ERROR_NO_TUNNEL;
		  goto done;
		}
	      index0 = (u32) kv0.value;
	      t0 = pool_elt_at_index (lm->tunnels, index0);
	      if (PREDICT_FALSE (!from_peer (t0, &remote0, udp0->src_port)))
		{
		  bng_l2tp_tunnel_count (lm,
					 BNG_L2TP_TUNNEL_COUNTER_PEER_MISMATCH,
					 thread_index, index0);
		  error0 = BNG_L2TP_INPUT_ERROR_PEER_MISMATCH;
		  goto done;
		}
	      if (is_ip6 && PREDICT_FALSE (udp0->checksum == 0))
		{
		  error0 = BNG_L2TP_INPUT_ERROR_ZERO_CHECKSUM6;
		  goto done;
		}
	      /* The tunnel's own bucket first, on its one writer (ADR
	       * 0080 points 2 and 4); bng_punt's aggregate after it, so a
	       * peer that floods spends its own allowance. A tunnel with
	       * no rate set has no bucket and takes no hop. */
	      if (t0->flags & BNG_L2TP_T_BUCKET)
		{
		  if (PREDICT_FALSE (t0->control_owner != thread_index))
		    {
		      owner0 = t0->control_owner;
		      goto handoff;
		    }
		  if (now == 0)
		    now = vlib_time_now (vm);
		  if (PREDICT_FALSE (
			!bng_l2tp_bucket_allow (&t0->tokens, &t0->last_update,
						t0->rate, t0->burst, now)))
		    {
		      bng_l2tp_tunnel_count (
			lm, BNG_L2TP_TUNNEL_COUNTER_CONTROL_LIMITED, thread_index,
			index0);
		      error0 = BNG_L2TP_INPUT_ERROR_CONTROL_LIMITED;
		      goto done;
		    }
		}
	      if (PREDICT_FALSE (punt_next == ~0u))
		{
		  error0 = BNG_L2TP_INPUT_ERROR_NO_PUNT;
		  goto done;
		}
	      bng_l2tp_tunnel_count (lm, BNG_L2TP_TUNNEL_COUNTER_CONTROL_RX,
				     thread_index, index0);
	      vnet_buffer_punt_kind (b0) = BNG_PUNT_KIND_L2TP_TUNNEL;
	      action0 = ACTION_PUNT_CONTROL;
	      error0 = BNG_L2TP_INPUT_ERROR_PUNTED_CONTROL;
	    }
	  else
	    {
	      /* Tunnel id zero (rfc2661 5.3): accepted at a circuit's
	       * address from one of its peers, by the id, the destination
	       * and the source alone, never the message type. */
	      clib_bihash_kv_24_8_t ckv0;
	      bng_l2tp_circuit_t *c0;

	      bng_l2tp_make_circuit_key (&ckv0, &local0,
					 vnet_buffer (b0)->ip.fib_index, is_ip6);
	      if (clib_bihash_search_inline_24_8 (&lm->circuit_table, &ckv0))
		{
		  error0 = BNG_L2TP_INPUT_ERROR_NO_CIRCUIT;
		  goto done;
		}
	      index0 = (u32) ckv0.value;
	      c0 = pool_elt_at_index (lm->circuits, index0);
	      if (!circuit_admits (c0, &remote0))
		{
		  vlib_increment_simple_counter (
		    &lm->circuit_counters[BNG_L2TP_CIRCUIT_COUNTER_PEER_REFUSED],
		    thread_index, index0, 1);
		  error0 = BNG_L2TP_INPUT_ERROR_PEER_REFUSED;
		  goto done;
		}
	      if (is_ip6 && PREDICT_FALSE (udp0->checksum == 0))
		{
		  error0 = BNG_L2TP_INPUT_ERROR_ZERO_CHECKSUM6;
		  goto done;
		}
	      if (c0->has_bucket)
		{
		  if (PREDICT_FALSE (c0->control_owner != thread_index))
		    {
		      owner0 = c0->control_owner;
		      goto handoff;
		    }
		  if (now == 0)
		    now = vlib_time_now (vm);
		  if (!bng_l2tp_bucket_allow (&c0->tokens, &c0->last_update,
					      c0->rate, c0->burst, now))
		    {
		      vlib_increment_simple_counter (
			&lm->circuit_counters
			   [BNG_L2TP_CIRCUIT_COUNTER_SETUP_LIMITED],
			thread_index, index0, 1);
		      error0 = BNG_L2TP_INPUT_ERROR_CONTROL_LIMITED;
		      goto done;
		    }
		}
	      if (PREDICT_FALSE (punt_next == ~0u))
		{
		  error0 = BNG_L2TP_INPUT_ERROR_NO_PUNT;
		  goto done;
		}
	      vlib_increment_simple_counter (
		&lm->circuit_counters[BNG_L2TP_CIRCUIT_COUNTER_SETUP_RX],
		thread_index, index0, 1);
	      vnet_buffer_punt_kind (b0) = BNG_PUNT_KIND_L2TP_CIRCUIT;
	      action0 = ACTION_PUNT_SETUP;
	      error0 = BNG_L2TP_INPUT_ERROR_PUNTED_SETUP;
	    }
	  {
	    /* Who sent it, in front of the message (bng_punt_shared.h,
	     * version 4), for a tunnel as for a circuit. No tunnel exists
	     * yet to say it of a tunnel id zero message; a tunnel's peer
	     * answers an SCCRQ from a port of its choosing (rfc2661 8.1:
	     * "which may or may not be 1701"), a message from its address
	     * is accepted on any port until that one is programmed (osvbng
	     * ADR 0079 point 2), and the source port of this datagram is
	     * the only place a control plane can learn it. Every control
	     * message carries it, learned or not, so a reader never has to
	     * know what the tunnel held when the message was punted.
	     * Written over the UDP header, whose port is read first. */
	    bng_punt_l2tp_peer_t *peer0;
	    u16 src_port0 = udp0->src_port;

	    vlib_buffer_advance (b0, -(word) sizeof (*peer0));
	    peer0 = vlib_buffer_get_current (b0);
	    if (is_ip6)
	      clib_memcpy_fast (peer0->address, &remote0.ip6, 16);
	    else
	      {
		clib_memset (peer0->address, 0, 16);
		clib_memcpy_fast (peer0->address, &remote0.ip4, 4);
	      }
	    peer0->port = src_port0;
	    peer0->is_ip6 = is_ip6;
	    peer0->reserved = 0;
	  }
	  vnet_buffer_punt_protocol (b0) = BNG_PUNT_PROTO_L2TP;
	  vnet_buffer_punt_handle (b0) = index0;
	  next0 = punt_next;
	  goto done;

	handoff:
	  action0 = ACTION_HANDOFF;
	  error0 = BNG_L2TP_INPUT_ERROR_HANDOFF;

	done:
	  if (next0 == BNG_L2TP_INPUT_NEXT_DROP)
	    b0->error = node->errors[error0];

	  if (PREDICT_FALSE ((node->flags & VLIB_NODE_FLAG_TRACE) &&
			     (b0->flags & VLIB_BUFFER_IS_TRACED)))
	    {
	      bng_l2tp_input_trace_t *t =
		vlib_add_trace (vm, node, b0, sizeof (*t));
	      t->index = index0;
	      t->flags = flags0;
	      t->tunnel_id = tid0;
	      t->session_id = sid0;
	      t->action = action0;
	    }

	  if (PREDICT_FALSE (owner0 != (u16) ~0))
	    {
	      /* Collected for the owner; counted at the flush, which
	       * says how many got through. */
	      to_next -= 1;
	      n_left_to_next += 1;
	      ho.bi[ho.n] = bi0;
	      ho.ti[ho.n] = owner0;
	      ho.n++;
	      continue;
	    }
	  /* A dropped packet is counted by error-drop, from the error
	   * set above: counting it here too would show it twice. */
	  if (next0 != BNG_L2TP_INPUT_NEXT_DROP)
	    counts[error0]++;
	  vlib_validate_buffer_enqueue_x1 (vm, node, next_index, to_next,
					   n_left_to_next, bi0, next0);
	}
      vlib_put_next_frame (vm, node, next_index, n_left_to_next);
    }

  if (PREDICT_FALSE (ho.n))
    {
      u32 n_enq = bng_qos_handoff_flush (
	vm, node, is_ip6 ? lm->fq_input6 : lm->fq_input4, &ho);
      counts[BNG_L2TP_INPUT_ERROR_HANDOFF] += n_enq;
      counts[BNG_L2TP_INPUT_ERROR_HANDOFF_CONGESTION] += ho.n - n_enq;
    }
  for (u32 i = 0; i < BNG_L2TP_INPUT_N_ERROR; i++)
    if (counts[i])
      vlib_node_increment_counter (vm, node->node_index, i, counts[i]);
  return frame->n_vectors;
}

VLIB_NODE_FN (bng_l2tp_input4_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return bng_l2tp_input_inline (vm, node, frame, 0);
}

VLIB_NODE_FN (bng_l2tp_input6_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return bng_l2tp_input_inline (vm, node, frame, 1);
}

#ifndef CLIB_MARCH_VARIANT
VLIB_REGISTER_NODE (bng_l2tp_input4_node) = {
  .name = "bng-l2tp-input4",
  .vector_size = sizeof (u32),
  .format_trace = format_bng_l2tp_input_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = BNG_L2TP_INPUT_N_ERROR,
  .error_counters = bng_l2tp_input_error_counters,
  .n_next_nodes = BNG_L2TP_INPUT_N_NEXT,
  .next_nodes = {
    [BNG_L2TP_INPUT_NEXT_DROP] = "error-drop",
    [BNG_L2TP_INPUT_NEXT_IP4_INPUT] = "ip4-input",
    [BNG_L2TP_INPUT_NEXT_IP6_INPUT] = "ip6-input",
    [BNG_L2TP_INPUT_NEXT_CP_ENCAP] = "bng-l2tp-cp-encap",
  },
};

/* A sibling: the same next nodes at the same indices, the arcs to
 * bng_punt, bng_pppoe and bng_srg included, which are added once to the
 * head. */
VLIB_REGISTER_NODE (bng_l2tp_input6_node) = {
  .name = "bng-l2tp-input6",
  .vector_size = sizeof (u32),
  .format_trace = format_bng_l2tp_input_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = BNG_L2TP_INPUT_N_ERROR,
  .error_counters = bng_l2tp_input_error_counters,
  .sibling_of = "bng-l2tp-input4",
};
#endif
