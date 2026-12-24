/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * bng-pppoe-input: every 0x8864 frame, from bng-punt-pppoe-sess by
 * next-arc. The buffer arrives as ethernet-input left it, past the
 * Ethernet header and the tags, at the PPPoE header; the client MAC is
 * read from the L2 header through l2_hdr_offset, never by a reset
 * (plugins/CLAUDE.md, punt dispatch buffer positions).
 *
 * Per frame, in this order: the PPPoE header is checked (rfc2516
 * section 4: VER 1, TYPE 1, CODE 0, LENGTH within the frame), the
 * session is looked up by (source MAC, SESSION_ID). Every frame of a
 * session handed off to an L2TP tunnel then goes to
 * bng-l2tp-bridge-encap, whatever its protocol (the branch says why);
 * for any other session, by PPP protocol:
 *
 *   IPv4 of a programmed session   decapsulated into the session's
 *                                  FIB after the source address check:
 *                                  the session's own address, or on a
 *                                  mismatch a source that resolves in
 *                                  the session's table to this session
 *                                  (a framed route, rfc2865 5.22; osvbng
 *                                  ADR 0038 point 4), counted apart;
 *                                  without a session it drops (data
 *                                  must never reach the control plane)
 *   LCP echo of a session with     answered or consumed here and never
 *   the offload enabled            punted (TR-459 6.8.5, ADR 0032
 *                                  point 7); dropped for a session of
 *                                  a backup group (R-108, point 8) or
 *                                  on a magic that fails rx_magic
 *                                  (6.9.8)
 *   anything else                  punted to the control plane through
 *                                  bng-punt-shm-tx: discovery is not
 *                                  here, so this is LCP, PAP, CHAP,
 *                                  IPCP, IP6CP and the echoes of a
 *                                  session the plugin does not hold or
 *                                  whose offload is off
 *   IPv6 (0x0057)                  a UDP datagram to port 547 punted as
 *                                  PPPOE_SESSION whatever the session's
 *                                  state and even without one (the
 *                                  in-band DHCPv6 the CP owns, ADR 0042
 *                                  amendment point 4); otherwise
 *                                  decapsulated into ip6-input after the
 *                                  source scope and anti-spoof checks
 *                                  (rfc4291 2.5.6, rfc5072 sec 5; a
 *                                  framed route's source by the same
 *                                  lookup as IPv4), or dropped and
 *                                  counted with no session
 *
 * Context B. Single loop with the next buffers' headers and the bihash
 * bucket prefetched; the bihash is the only lookup, the session line
 * the only other load. The FIB lookup of a source runs on the mismatch
 * alone, so a peer sourcing its own addresses pays nothing for the
 * framed routes. Counters are per thread (node counters and the
 * per-session combined counters).
 */

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/ip/ip4_packet.h>
#include <vnet/ip/ip6_packet.h>
#include <vnet/udp/udp_packet.h>
#include <vnet/fib/ip4_fib.h>
#include <vnet/fib/ip6_fib.h>
#include <vnet/dpo/load_balance.h>

#include <bng_pppoe/bng_pppoe.h>
#include <bng_punt/bng_line.h>
#include <bng_punt/bng_punt.h>
#include <bng_punt/bng_tcp_mss.h>

typedef struct
{
  u32 session_index;
  u16 session_id;
  u16 ppp_proto;
  u8 action; /* bng_pppoe_input_action_t */
} bng_pppoe_input_trace_t;

typedef enum
{
  ACTION_DECAP,
  ACTION_DECAP6,
  ACTION_ECHO_REPLIED,
  ACTION_ECHO_CONSUMED,
  ACTION_PUNT,
  ACTION_DROP,
  ACTION_POLICED,
  ACTION_HANDOFF,
  ACTION_BRIDGED,
} bng_pppoe_input_action_t;

static const char *action_names[] = { "decapsulated", "decapsulated6",
				      "echo answered", "echo consumed",
				      "punted", "dropped",
				      "dropped by the policer",
				      "handed to the session's owner",
				      "bridged to the tunnel" };

static u8 *
format_bng_pppoe_input_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  bng_pppoe_input_trace_t *t = va_arg (*args, bng_pppoe_input_trace_t *);
  s = format (s, "pppoe-input id %u proto 0x%04x session %d: %s",
	      t->session_id, t->ppp_proto, (i32) t->session_index,
	      action_names[t->action]);
  return s;
}

#define foreach_bng_pppoe_input_error                                         \
  _ (DECAP, decapsulated, INFO, "IPv4 decapsulated")                          \
  _ (DECAP6, decapsulated6, INFO, "IPv6 decapsulated")                        \
  _ (ECHO_REPLIED, echo_replied, INFO, "Echo-Requests answered")              \
  _ (ECHO_CONSUMED, echo_consumed, INFO, "Echo-Replies consumed")             \
  _ (PUNTED, punted, INFO, "control frames punted")                           \
  _ (BAD_HEADER, bad_header, ERROR, "dropped, bad PPPoE header")              \
  _ (BAD_LENGTH, bad_length, ERROR, "dropped, LENGTH exceeds the frame")      \
  _ (NO_SESSION, no_session, ERROR, "IPv4 dropped, no session")               \
  _ (SPOOFED, spoofed, ERROR, "IPv4 dropped, source is not the session's")    \
  _ (FRAMED, framed, INFO, "IPv4 from a framed route decapsulated")           \
  _ (IP6_FRAMED, ip6_framed, INFO, "IPv6 from a framed route decapsulated")   \
  _ (IP4_NO_ADDRESS, ip4_no_address, ERROR,                                   \
     "IPv4 dropped, session has no address")                                  \
  _ (IP6_SHORT, ip6_short, ERROR, "IPv6 dropped, truncated")                  \
  _ (IP6_NO_SESSION, ip6_no_session, ERROR, "IPv6 dropped, no session")       \
  _ (IP6_OFF_LINK, ip6_off_link, ERROR, "IPv6 dropped, source off link")      \
  _ (IP6_SPOOFED, ip6_spoofed, ERROR,                                         \
     "IPv6 dropped, source is not the session's")                            \
  _ (ECHO_BACKUP, echo_backup, INFO, "echoes dropped, group is backup")       \
  _ (ECHO_BAD_MAGIC, echo_bad_magic, ERROR, "echoes dropped, magic mismatch") \
  _ (ECHO_SHORT, echo_short, ERROR, "echoes dropped, truncated")              \
  _ (NO_PUNT, no_punt, ERROR, "control frames dropped, bng_punt absent")     \
  _ (MSS_CLAMPED, mss_clamped, INFO, "TCP SYN MSS clamped")                   \
  _ (MSS_EXT_HDR, mss_ext_hdr, INFO,                                          \
     "IPv6 with an extension header, MSS not inspected")                      \
  _ (POLICED, policed, ERROR, "IP dropped by the session's policer")          \
  _ (HANDOFF, handoff, INFO, "IP handed to the session's owner")              \
  _ (HANDOFF_CONGESTION, handoff_congestion, ERROR,                           \
     "IP dropped, the owner's frame queue is full")                          \
  _ (BRIDGED, bridged, INFO, "PPP frames bridged to an L2TP tunnel")          \
  _ (NO_BRIDGE, no_bridge, ERROR,                                             \
     "PPP frames of a handed-off session dropped, bng_l2tp absent")          \
  _ (WRONG_LINE, wrong_line, ERROR,                                           \
     "session frames dropped, C-VLAN is not the session's")

typedef enum
{
#define _(f, n, s, d) BNG_PPPOE_INPUT_ERROR_##f,
  foreach_bng_pppoe_input_error
#undef _
    BNG_PPPOE_INPUT_N_ERROR,
} bng_pppoe_input_error_t;

static vlib_error_desc_t bng_pppoe_input_error_counters[] = {
#define _(f, n, s, d) { #n, d, VL_COUNTER_SEVERITY_##s },
  foreach_bng_pppoe_input_error
#undef _
};

typedef enum
{
  BNG_PPPOE_INPUT_NEXT_DROP,
  BNG_PPPOE_INPUT_NEXT_IP4_INPUT,
  BNG_PPPOE_INPUT_NEXT_IP6_INPUT,
  BNG_PPPOE_INPUT_NEXT_TX,
  BNG_PPPOE_INPUT_N_NEXT,
} bng_pppoe_input_next_t;

/* The buffer ends where the payload does. Only a frame of 60 octets has
 * padding behind it (IEEE 802.3 4.2.3.3), and that is one buffer: in a
 * longer one the first buffer's length is the first buffer's. */
static_always_inline void
leave_off_padding (vlib_buffer_t *b, u32 len)
{
  if (PREDICT_TRUE (!(b->flags & VLIB_BUFFER_NEXT_PRESENT)))
    b->current_length = len;
}

/*
 * A source that is none of the session's own addresses is admitted
 * when it resolves in the session's table to this session's DPO: a
 * framed route (bng_pppoe.c framed_route), whose entry is the same
 * shape as the delegated prefix's. Off the common path: a peer
 * sourcing its own address never gets here.
 */
static_always_inline int
framed_source4 (bng_pppoe_main_t *pm, u32 fib_index,
		const ip4_address_t *src, u32 session_index)
{
  index_t lbi = ip4_fib_forwarding_lookup (fib_index, src);
  const load_balance_t *lb = load_balance_get (lbi);
  const dpo_id_t *dpo = load_balance_get_bucket_i (lb, 0);
  return lb->lb_n_buckets == 1 && dpo->dpoi_type == pm->dpo_type &&
	 dpo->dpoi_index == session_index;
}

static_always_inline int
framed_source6 (bng_pppoe_main_t *pm, u32 fib_index,
		const ip6_address_t *src, u32 session_index)
{
  index_t lbi;
  const load_balance_t *lb;
  const dpo_id_t *dpo;
  if (fib_index == ~0)
    return 0;
  lbi = ip6_fib_table_fwding_lookup (fib_index, src);
  lb = load_balance_get (lbi);
  dpo = load_balance_get_bucket_i (lb, 0);
  return lb->lb_n_buckets == 1 && dpo->dpoi_type == pm->dpo_type &&
	 dpo->dpoi_index == session_index;
}

/*
 * A global IPv6 source matches a prefix of the session (the prefix's
 * host bits are already zero): the whole /64 for SLAAC, the delegated
 * prefix at its length, the /128 for the IA_NA (ADR 0042 amendment
 * point 3, rfc5072 sec 5). Masks are built in network byte order to
 * compare against the address as it sits in the header; a length of 0
 * or 64 or 128 avoids an undefined 64-bit shift.
 */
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

static_always_inline ethernet_header_t *
l2_header (vlib_buffer_t *b)
{
  return (ethernet_header_t *) (b->data + vnet_buffer (b)->l2_hdr_offset);
}

static_always_inline void
rewind_to_l2 (vlib_buffer_t *b)
{
  vlib_buffer_advance (b, vnet_buffer (b)->l2_hdr_offset - b->current_data);
}

/* Warm the bucket of a later frame's key without touching its buffer. */
static_always_inline void
prefetch_session (bng_pppoe_main_t *pm, vlib_buffer_t *b)
{
  if (PREDICT_FALSE (!(b->flags & VNET_BUFFER_F_L2_HDR_OFFSET_VALID)))
    return;
  bng_pppoe_header_t *h = vlib_buffer_get_current (b);
  clib_bihash_kv_8_8_t kv;
  kv.key = bng_pppoe_make_key (l2_header (b)->src_address, h->session_id);
  clib_bihash_prefetch_bucket_8_8 (&pm->session_table,
				   clib_bihash_hash_8_8 (&kv));
}

/*
 * The reply is the request turned around in place (rfc1661 5.8: the
 * Identifier and the Data are kept, the Magic-Number becomes ours).
 * The received destination MAC is the identity the peer addressed,
 * virtual or port MAC, so it becomes the source without a lookup. The
 * frame leaves on the port with its own tags, as every frame of the
 * session does.
 */
static_always_inline void
make_echo_reply (vlib_buffer_t *b, bng_lcp_echo_t *echo, u32 tx_magic,
		 u32 tx_sw_if_index)
{
  ethernet_header_t *eth = l2_header (b);
  u8 peer[6];
  clib_memcpy_fast (peer, eth->src_address, 6);
  clib_memcpy_fast (eth->src_address, eth->dst_address, 6);
  clib_memcpy_fast (eth->dst_address, peer, 6);
  echo->code = BNG_LCP_ECHO_REPLY;
  echo->magic = clib_host_to_net_u32 (tx_magic);
  rewind_to_l2 (b);
  vnet_buffer (b)->sw_if_index[VLIB_TX] = tx_sw_if_index;
  b->flags |= VNET_BUFFER_F_LOCALLY_ORIGINATED;
}

/* A session's owner is another worker. Owner 0 is the main thread's:
 * nothing chose one (no workers, or bng_qos absent), and the session is
 * worked where its frames arrive. Reads the line the lookup loaded. */
static_always_inline int
bng_pppoe_off_owner (const bng_pppoe_session_t *sess,
		     clib_thread_index_t thread_index)
{
  return sess->owner != thread_index && sess->owner != 0;
}

/*
 * Out of line on purpose: inlined into the bridge branch, the counter's
 * code moved the terminated IPv4 decap from 47 to 57 clocks a packet
 * (docs/PERF.md), a path that never runs it.
 */
static __clib_noinline void
count_bridged (bng_pppoe_main_t *pm, clib_thread_index_t thread_index,
	       u32 session_index, int is_ip6, u32 ip_len)
{
  vlib_increment_combined_counter (is_ip6 ? &pm->rx6_counters :
					    &pm->rx_counters,
				   thread_index, session_index, 1, ip_len);
}

VLIB_NODE_FN (bng_pppoe_input_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;
  clib_thread_index_t thread_index = vm->thread_index;
  const u32 punt_next = pm->punt_shm_tx_next_arc;
  const u32 bridge_next = pm->l2tp_bridge_next_arc;
  u32 n_left_from, *from, *to_next, next_index;
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b = bufs;
  u32 counts[BNG_PPPOE_INPUT_N_ERROR] = { 0 };
  bng_qos_handoff_t ho = { .n = 0 };
  u64 time0 = bng_qos_time_now ();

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
	  u32 next0 = BNG_PPPOE_INPUT_NEXT_DROP;
	  u32 session_index0 = ~0;
	  u16 proto0 = 0, sid0 = 0, len0;
	  u16 owner0 = ~0;
	  u8 action0 = ACTION_DROP, error0;
	  bng_pppoe_header_t *h0;
	  bng_pppoe_session_t *sess0 = 0;
	  clib_bihash_kv_8_8_t kv0;

	  if (PREDICT_TRUE (n_left_from >= 3))
	    {
	      vlib_prefetch_buffer_header (b[2], LOAD);
	      CLIB_PREFETCH (b[2]->data, CLIB_CACHE_LINE_BYTES, LOAD);
	    }
	  if (PREDICT_TRUE (n_left_from >= 2))
	    prefetch_session (pm, b[1]);

	  from += 1;
	  b += 1;
	  n_left_from -= 1;
	  to_next[0] = bi0;
	  to_next += 1;
	  n_left_to_next -= 1;

	  if (PREDICT_FALSE (!(b0->flags & VNET_BUFFER_F_L2_HDR_OFFSET_VALID) ||
			     b0->current_length < sizeof (*h0)))
	    {
	      error0 = BNG_PPPOE_INPUT_ERROR_BAD_HEADER;
	      goto done;
	    }
	  h0 = vlib_buffer_get_current (b0);
	  if (PREDICT_FALSE (h0->ver_type != BNG_PPPOE_VER_TYPE || h0->code != 0))
	    {
	      error0 = BNG_PPPOE_INPUT_ERROR_BAD_HEADER;
	      goto done;
	    }
	  len0 = clib_net_to_host_u16 (h0->length);
	  sid0 = clib_net_to_host_u16 (h0->session_id);
	  proto0 = clib_net_to_host_u16 (h0->ppp_proto);
	  /* LENGTH counts from the PPP protocol; padding past it is fine. A
	   * frame over one buffer has the rest of it in the next. */
	  if (PREDICT_FALSE (len0 < 2 ||
			     (len0 + 6 > b0->current_length &&
			      len0 + 6 > vlib_buffer_length_in_chain (vm, b0))))
	    {
	      error0 = BNG_PPPOE_INPUT_ERROR_BAD_LENGTH;
	      goto done;
	    }

	  kv0.key = bng_pppoe_make_key (l2_header (b0)->src_address, h0->session_id);
	  if (!clib_bihash_search_inline_8_8 (&pm->session_table, &kv0))
	    {
	      session_index0 = (u32) kv0.value;
	      sess0 = pool_elt_at_index (pm->sessions, session_index0);
	      /* The IPv6 checks read the second line; warm it alongside
	       * the first (ADR 0042 amendment point 3). */
	      if (PREDICT_FALSE (proto0 == BNG_PPP_PROTO_IP6))
		CLIB_PREFETCH ((u8 *) sess0 + CLIB_CACHE_LINE_BYTES,
			       CLIB_CACHE_LINE_BYTES, LOAD);
	      /* On a circuit of many lines the MAC and the SESSION_ID are
	       * the session's on its own C-VLAN alone (osvbng ADR 0129
	       * point 3), whatever the frame carries: its PPP control
	       * included, which would otherwise reach the control plane
	       * from another line. */
	      if (PREDICT_FALSE (
		    (sess0->flags & BNG_PPPOE_F_LINE) &&
		    bng_line_is_other ((const u8 *) l2_header (b0),
				       sess0->rewrite)))
		{
		  error0 = BNG_PPPOE_INPUT_ERROR_WRONG_LINE;
		  goto done;
		}
	    }

	  /*
	   * A handed-off session (osvbng ADR 0079 point 5; rfc2661 5.3: the
	   * LAC forwards the PPP frames it receives over the tunnel):
	   * every frame goes to bng_l2tp as it came, LCP and the NCPs
	   * included, so nothing of it is decapsulated, answered or
	   * punted here. The frame is the PPPoE payload, LENGTH octets
	   * from the protocol field, whose form is the peer's and the
	   * LNS's to agree (rfc1661 6.5), so it is read by its low bit
	   * and passed on untouched. Only the upstream policer acts, on
	   * the IP the frame carries and on the session's owner (point
	   * 14): a frame that is not IP is never metered, so the
	   * subscriber's LCP is not dropped by its own rate. The session
	   * is counted as the PPPoE session it is, by the IP it carries:
	   * a frame that is not IP is neither a packet nor octets of it,
	   * as the LCP and NCP of a terminated session are not. Counted
	   * as a packet with no octets, a subscriber that negotiated and
	   * sent nothing was accounted five packets and no octets
	   * (osvbng #664's capture).
	   */
	  if (PREDICT_FALSE (sess0 && (sess0->flags & BNG_PPPOE_F_BRIDGE)))
	    {
	      u8 *ppp0 = (u8 *) &h0->ppp_proto;
	      u32 hdr0, ip_len0 = 0;
	      u16 pp0 = bng_ppp_protocol (ppp0, len0, &hdr0);
	      int is_ip60 = 0;

	      if (PREDICT_FALSE (bridge_next == ~0u))
		{
		  error0 = BNG_PPPOE_INPUT_ERROR_NO_BRIDGE;
		  goto done;
		}
	      if (pp0 == BNG_PPP_PROTO_IP4 && len0 >= hdr0 + sizeof (ip4_header_t))
		ip_len0 = len0 - hdr0;
	      else if (pp0 == BNG_PPP_PROTO_IP6 &&
		       len0 >= hdr0 + sizeof (ip6_header_t))
		{
		  ip_len0 = len0 - hdr0;
		  is_ip60 = 1;
		}
	      /* The IP a bridged session carries is its owner's to work
	       * as a terminated session's is (ADR 0119). */
	      if (ip_len0 && bng_pppoe_off_owner (sess0, thread_index))
		{
		  owner0 = sess0->owner;
		  action0 = ACTION_HANDOFF;
		  error0 = BNG_PPPOE_INPUT_ERROR_HANDOFF;
		  goto done;
		}
	      if (ip_len0 && sess0->policer[BNG_QOS_UP] != BNG_QOS_NO_POLICER &&
		  bng_qos_police (pm->qos, sess0->policer[BNG_QOS_UP],
				  ppp0 + hdr0, ip_len0, time0, is_ip60,
				  thread_index) == BNG_QOS_VERDICT_DROP)
		{
		  action0 = ACTION_POLICED;
		  error0 = BNG_PPPOE_INPUT_ERROR_POLICED;
		  goto done;
		}
	      /* Past VER, TYPE, CODE, SESSION_ID and LENGTH, to the PPP
	       * protocol field; padding behind LENGTH is left off. */
	      vlib_buffer_advance (b0, STRUCT_OFFSET_OF (bng_pppoe_header_t,
							 ppp_proto));
	      leave_off_padding (b0, len0);
	      bng_bridge_handle (b0) = sess0->bridge;
	      bng_bridge_owner (b0) = sess0->owner;
	      if (ip_len0)
		count_bridged (pm, thread_index, session_index0, is_ip60,
			       ip_len0);
	      next0 = bridge_next;
	      action0 = ACTION_BRIDGED;
	      error0 = BNG_PPPOE_INPUT_ERROR_BRIDGED;
	      goto done;
	    }

	  if (PREDICT_TRUE (proto0 == BNG_PPP_PROTO_IP4))
	    {
	      ip4_header_t *ip0;
	      if (PREDICT_FALSE (!sess0))
		{
		  error0 = BNG_PPPOE_INPUT_ERROR_NO_SESSION;
		  goto done;
		}
	      if (PREDICT_FALSE (sess0->client_ip4 == 0))
		{
		  /* The link has no IPv4 (IPv6-only or not yet bound):
		   * nothing is a valid source. */
		  error0 = BNG_PPPOE_INPUT_ERROR_IP4_NO_ADDRESS;
		  goto done;
		}
	      ip0 = (ip4_header_t *) (h0 + 1);
	      if (PREDICT_FALSE (len0 < 2 + sizeof (*ip0)))
		{
		  error0 = BNG_PPPOE_INPUT_ERROR_SPOOFED;
		  goto done;
		}
	      error0 = BNG_PPPOE_INPUT_ERROR_DECAP;
	      if (PREDICT_FALSE (ip0->src_address.as_u32 != sess0->client_ip4))
		{
		  if (!framed_source4 (pm, sess0->decap_fib_index,
				       &ip0->src_address, session_index0))
		    {
		      error0 = BNG_PPPOE_INPUT_ERROR_SPOOFED;
		      goto done;
		    }
		  error0 = BNG_PPPOE_INPUT_ERROR_FRAMED;
		}
	      /* The MSS clamp on the peer's SYN (ADR 0043 point 1; rfc9293
	       * 3.2, 3.7.1): what the peer announces is bounded by its own
	       * link (PP-113). The packet is the PPPoE LENGTH less the
	       * protocol. */
	      if (sess0->mss4)
		{
		  tcp_header_t *tcp0 = bng_tcp_syn_ip4 (ip0, len0 - 2);
		  if (PREDICT_FALSE (tcp0 != 0) &&
		      bng_tcp_mss_clamp (tcp0, sess0->mss4))
		    counts[BNG_PPPOE_INPUT_ERROR_MSS_CLAMPED]++;
		}
	      /* A session's IP is worked on its owner (ADR 0119): no card
	       * hashes inside PPPoE, so a port's sessions all arrive on
	       * one queue, and off the owner the frame goes to the
	       * owner's copy of this node by the frame queue, where it is
	       * looked up and checked again (ADR 0060 point 3). The
	       * workers then share the upstream as the owners share the
	       * sessions. */
	      if (bng_pppoe_off_owner (sess0, thread_index))
		{
		  owner0 = sess0->owner;
		  action0 = ACTION_HANDOFF;
		  error0 = BNG_PPPOE_INPUT_ERROR_HANDOFF;
		  goto done;
		}
	      /* The upstream policer (ADR 0060 point 2; TR-459 Table 5: QoS
	       * after decapsulation): the IP packet is metered here, on
	       * the owner, before the buffer moves. */
	      if (sess0->policer[BNG_QOS_UP] != BNG_QOS_NO_POLICER &&
		  bng_qos_police (pm->qos, sess0->policer[BNG_QOS_UP], ip0,
				  len0 - 2, time0, 0, thread_index) ==
		    BNG_QOS_VERDICT_DROP)
		{
		  action0 = ACTION_POLICED;
		  error0 = BNG_PPPOE_INPUT_ERROR_POLICED;
		  goto done;
		}
	      vlib_buffer_advance (b0, sizeof (*h0));
	      leave_off_padding (b0, len0 - 2);
	      /* The lookup table is the session's, not the circuit's. */
	      vnet_buffer (b0)->sw_if_index[VLIB_TX] = sess0->decap_fib_index;
	      vlib_increment_combined_counter (&pm->rx_counters, thread_index,
					       session_index0, 1, len0 - 2);
	      next0 = BNG_PPPOE_INPUT_NEXT_IP4_INPUT;
	      action0 = ACTION_DECAP;
	      /* error0 is DECAP, or FRAMED for a framed route's source. */
	      goto done;
	    }

	  if (PREDICT_FALSE (proto0 == BNG_PPP_PROTO_IP6))
	    {
	      ip6_header_t *ip60 = (ip6_header_t *) (h0 + 1);
	      /* rfc5072 sec 2: the frame carries one whole IPv6 packet. */
	      if (PREDICT_FALSE (len0 < 2 + sizeof (*ip60)))
		{
		  error0 = BNG_PPPOE_INPUT_ERROR_IP6_SHORT;
		  goto done;
		}
	      /*
	       * The in-band DHCPv6 rule (ADR 0042 amendment point 4): a
	       * UDP datagram to port 547 is the CP's whatever the
	       * session's address state and even without a session, since
	       * a link between the PADS and the install has no entry yet.
	       * No extension headers: the UDP header is at a fixed offset.
	       */
	      if (ip60->protocol == IP_PROTOCOL_UDP &&
		  len0 >= 2 + sizeof (*ip60) + sizeof (udp_header_t))
		{
		  udp_header_t *udp0 = (udp_header_t *) (ip60 + 1);
		  if (udp0->dst_port == clib_host_to_net_u16 (547))
		    goto punt;
		}
	      if (PREDICT_FALSE (!sess0))
		{
		  error0 = BNG_PPPOE_INPUT_ERROR_IP6_NO_SESSION;
		  goto done;
		}
	      error0 = BNG_PPPOE_INPUT_ERROR_DECAP6;
	      {
		u8 s0 = ip60->src_address.as_u8[0];
		/* rfc4291 2.5.6: a link-local source reaches only a
		 * link-local or multicast destination; it is never
		 * forwarded off the link. */
		if (s0 == 0xfe && (ip60->src_address.as_u8[1] & 0xc0) == 0x80)
		  {
		    if (ip6_address_is_link_local_unicast (&ip60->dst_address) ||
			ip6_address_is_multicast (&ip60->dst_address))
		      goto decap6;
		    error0 = BNG_PPPOE_INPUT_ERROR_IP6_OFF_LINK;
		    goto done;
		  }
		/* An unspecified source is a DAD probe: only to a
		 * multicast destination (rfc4862 5.4.2). */
		if (ip6_address_is_unspecified (&ip60->src_address))
		  {
		    if (ip6_address_is_multicast (&ip60->dst_address))
		      goto decap6;
		    error0 = BNG_PPPOE_INPUT_ERROR_IP6_OFF_LINK;
		    goto done;
		  }
		/* A multicast source is never valid (rfc4291 2.7). */
		if (PREDICT_FALSE (s0 == 0xff))
		  {
		    error0 = BNG_PPPOE_INPUT_ERROR_IP6_OFF_LINK;
		    goto done;
		  }
		/* A global source must lie in one of the session's own
		 * prefixes (ADR 0042 amendment point 3). */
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
		    if (!framed_source6 (pm, sess0->decap_fib_index6,
					 &ip60->src_address, session_index0))
		      {
			error0 = BNG_PPPOE_INPUT_ERROR_IP6_SPOOFED;
			goto done;
		      }
		    error0 = BNG_PPPOE_INPUT_ERROR_IP6_FRAMED;
		  }
	      }
	    decap6:
	      /* The MSS clamp on the peer's SYN (ADR 0043 point 1); a SYN
	       * behind an extension header is not walked, only counted. */
	      if (sess0->mss6)
		{
		  tcp_header_t *tcp0 = bng_tcp_syn_ip6 (ip60, len0 - 2);
		  if (PREDICT_FALSE (tcp0 != 0) &&
		      bng_tcp_mss_clamp (tcp0, sess0->mss6))
		    counts[BNG_PPPOE_INPUT_ERROR_MSS_CLAMPED]++;
		  else if (PREDICT_FALSE (ip6_ext_hdr (ip60->protocol)))
		    counts[BNG_PPPOE_INPUT_ERROR_MSS_EXT_HDR]++;
		}
	      /* The handoff to the owner and the upstream policer on it
	       * (the IPv4 branch says why). The link-scoped and DAD
	       * frames that reach decap6 are a session's and are metered
	       * like the rest of its IP. */
	      if (bng_pppoe_off_owner (sess0, thread_index))
		{
		  owner0 = sess0->owner;
		  action0 = ACTION_HANDOFF;
		  error0 = BNG_PPPOE_INPUT_ERROR_HANDOFF;
		  goto done;
		}
	      if (sess0->policer[BNG_QOS_UP] != BNG_QOS_NO_POLICER &&
		  bng_qos_police (pm->qos, sess0->policer[BNG_QOS_UP], ip60,
				  len0 - 2, time0, 1, thread_index) ==
		    BNG_QOS_VERDICT_DROP)
		{
		  action0 = ACTION_POLICED;
		  error0 = BNG_PPPOE_INPUT_ERROR_POLICED;
		  goto done;
		}
	      vlib_buffer_advance (b0, sizeof (*h0));
	      leave_off_padding (b0, len0 - 2);
	      /* ip6-input on the circuit with the session's IPv6 table. */
	      vnet_buffer (b0)->sw_if_index[VLIB_TX] = sess0->decap_fib_index6;
	      vlib_increment_combined_counter (&pm->rx6_counters, thread_index,
					       session_index0, 1, len0 - 2);
	      next0 = BNG_PPPOE_INPUT_NEXT_IP6_INPUT;
	      action0 = ACTION_DECAP6;
	      /* error0 is DECAP6, or IP6_FRAMED for a framed route's source. */
	      goto done;
	    }

	  if (proto0 == BNG_PPP_PROTO_LCP && sess0 &&
	      (sess0->flags & BNG_PPPOE_F_ECHO))
	    {
	      bng_lcp_echo_t *echo0 = (bng_lcp_echo_t *) (h0 + 1);
	      bng_pppoe_echo_t *es0;
	      u8 code0;
	      /* Only the echoes are this node's: the Code is read first
	       * (rfc1661 sec 5, the first octet after the protocol) and
	       * every other code, and a frame too short to carry a code,
	       * goes to the control plane with the rest of LCP. A bare
	       * Terminate-Request is 4 octets, shorter than an echo, and
	       * was dropped here as truncated before the code was read
	       * (found by the osvbng lab, suite 08). The length an echo
	       * needs is code, identifier, length and the magic (5.8). */
	      if (PREDICT_FALSE (len0 < 2 + 1))
		goto punt;
	      code0 = echo0->code;
	      if (code0 != BNG_LCP_ECHO_REQUEST && code0 != BNG_LCP_ECHO_REPLY)
		goto punt;
	      if (PREDICT_FALSE (len0 < 2 + sizeof (*echo0)))
		{
		  error0 = BNG_PPPOE_INPUT_ERROR_ECHO_SHORT;
		  goto done;
		}
	      es0 = &pm->echoes[session_index0];
	      if (PREDICT_FALSE (bng_pppoe_group_is_backup (sess0->group)))
		{
		  error0 = BNG_PPPOE_INPUT_ERROR_ECHO_BACKUP;
		  goto done;
		}
	      if (es0->rx_magic &&
		  PREDICT_FALSE (clib_net_to_host_u32 (echo0->magic) !=
				 es0->rx_magic))
		{
		  error0 = BNG_PPPOE_INPUT_ERROR_ECHO_BAD_MAGIC;
		  goto done;
		}
	      /* The peer is alive: the timer reads this on its next tick. */
	      __atomic_store_n (&es0->peer_seen, 1, __ATOMIC_RELEASE);
	      if (code0 == BNG_LCP_ECHO_REQUEST)
		{
		  make_echo_reply (b0, echo0, es0->tx_magic, sess0->tx_sw_if_index);
		  next0 = BNG_PPPOE_INPUT_NEXT_TX;
		  action0 = ACTION_ECHO_REPLIED;
		  error0 = BNG_PPPOE_INPUT_ERROR_ECHO_REPLIED;
		}
	      else
		{
		  action0 = ACTION_ECHO_CONSUMED;
		  error0 = BNG_PPPOE_INPUT_ERROR_ECHO_CONSUMED;
		}
	      goto done;
	    }

	punt:
	  if (PREDICT_FALSE (punt_next == ~0u))
	    {
	      error0 = BNG_PPPOE_INPUT_ERROR_NO_PUNT;
	      goto done;
	    }
	  rewind_to_l2 (b0);
	  vnet_buffer_punt_protocol (b0) = BNG_PUNT_PROTO_PPPOE_SESSION;
	  next0 = punt_next;
	  action0 = ACTION_PUNT;
	  error0 = BNG_PPPOE_INPUT_ERROR_PUNTED;

	done:
	  if (next0 == BNG_PPPOE_INPUT_NEXT_DROP)
	    b0->error = node->errors[error0];

	  if (PREDICT_FALSE ((node->flags & VLIB_NODE_FLAG_TRACE) &&
			     (b0->flags & VLIB_BUFFER_IS_TRACED)))
	    {
	      bng_pppoe_input_trace_t *t =
		vlib_add_trace (vm, node, b0, sizeof (*t));
	      t->session_index = session_index0;
	      t->session_id = sid0;
	      t->ppp_proto = proto0;
	      t->action = action0;
	    }

	  if (PREDICT_FALSE (owner0 != (u16) ~0))
	    {
	      /* Collected for the owner, not enqueued here; counted at
	       * the flush, which says how many got through. */
	      to_next -= 1;
	      n_left_to_next += 1;
	      ho.bi[ho.n] = bi0;
	      ho.ti[ho.n] = owner0;
	      ho.n++;
	      continue;
	    }
	  /* A dropped packet is counted by error-drop, from the error
	   * set above: counting it here too would show it twice. */
	  if (next0 != BNG_PPPOE_INPUT_NEXT_DROP)
	    counts[error0]++;
	  vlib_validate_buffer_enqueue_x1 (vm, node, next_index, to_next,
					   n_left_to_next, bi0, next0);
	}
      vlib_put_next_frame (vm, node, next_index, n_left_to_next);
    }

  if (PREDICT_FALSE (ho.n))
    {
      u32 n_enq = bng_qos_handoff_flush (vm, node, pm->fq_input, &ho);
      counts[BNG_PPPOE_INPUT_ERROR_HANDOFF] += n_enq;
      counts[BNG_PPPOE_INPUT_ERROR_HANDOFF_CONGESTION] += ho.n - n_enq;
    }
  for (u32 i = 0; i < BNG_PPPOE_INPUT_N_ERROR; i++)
    if (counts[i])
      vlib_node_increment_counter (vm, node->node_index, i, counts[i]);
  return frame->n_vectors;
}

VLIB_REGISTER_NODE (bng_pppoe_input_node) = {
  .name = "bng-pppoe-input",
  .vector_size = sizeof (u32),
  .format_trace = format_bng_pppoe_input_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = BNG_PPPOE_INPUT_N_ERROR,
  .error_counters = bng_pppoe_input_error_counters,
  .n_next_nodes = BNG_PPPOE_INPUT_N_NEXT,
  .next_nodes = {
    [BNG_PPPOE_INPUT_NEXT_DROP] = "error-drop",
    [BNG_PPPOE_INPUT_NEXT_IP4_INPUT] = "ip4-input",
    [BNG_PPPOE_INPUT_NEXT_IP6_INPUT] = "ip6-input",
    [BNG_PPPOE_INPUT_NEXT_TX] = "interface-output",
  },
};
