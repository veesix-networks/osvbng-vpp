/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * bng-ipoe-input: the anti-spoof filter and the upstream counter of an
 * access circuit, a feature on the ip4-unicast arc ahead of ip4-lookup
 * on every interface the control plane enabled (ADR 0036 point 2;
 * TR-459 6.8.1.5: the source MAC is the subscriber's identity and the
 * broadband anti-spoof filter). The buffer arrives as ip4-input left
 * it, at the IPv4 header; the source MAC is read from the Ethernet
 * header through l2_hdr_offset, never by a reset (plugins/CLAUDE.md,
 * buffer positions).
 *
 * Per packet:
 *
 *   source 0.0.0.0                 passed uncounted: DHCP DISCOVER,
 *                                  REQUEST and DECLINE have no address
 *                                  yet and must reach the punt
 *                                  (rfc2131 4.1)
 *   a PPPoE session frame          passed uncounted: bng_pppoe
 *                                  decapsulated it into ip4-input on
 *                                  this circuit after checking the
 *                                  source against its own session, and
 *                                  counts it there (found by the osvbng
 *                                  lab, suite 07: the filter dropped
 *                                  every PPPoE subscriber's upstream)
 *   (interface, source) names a    counted and passed into the
 *   session with this source MAC   session's FIB
 *   the source resolves in the     a framed route's source (rfc2865
 *   circuit's FIB to this plugin's 5.22; osvbng ADR 0038 point 4): the
 *   DPO for a session on this      IPv6 filter's shape, taken only on
 *   circuit with this source MAC   the bihash miss, counted apart
 *   a DHCPv4 client message (UDP   handed to bng_punt's DHCPv4 node
 *   68 to 67) from a session with  whatever its destination, counted
 *   its MAC, or from an address    apart for each: a RENEWING
 *   without a session              DHCPREQUEST and a DHCPRELEASE are
 *                                  unicast from the client's address
 *                                  to the server that leased it
 *                                  (rfc2131 4.4.5, 4.4.6), and behind
 *                                  a relay that server is not this
 *                                  node: left to the FIB they reached
 *                                  it past the control plane, which
 *                                  then cut the subscriber's address
 *                                  at the first expiry of a lease the
 *                                  client had renewed and never saw a
 *                                  release (osvbng tests/55-scale-mlx5,
 *                                  the relay wave). Only the control
 *                                  plane can judge them. Without a
 *                                  session too: its ACK can precede
 *                                  the session's install here, and a
 *                                  client that released in that window
 *                                  was held until its lease ran out
 *                                  (78 of 50,000 released in a storm).
 *                                  The UDP checksum and length are
 *                                  checked here as ip4-local checks
 *                                  them (rfc768), since the packet no
 *                                  longer passes it. The punt's DHCPv4
 *                                  policer bounds them. Without
 *                                  bng_punt they pass to the lookup
 *                                  as any packet does.
 *   anything else                  dropped and counted: no session for
 *                                  the source, or the session's MAC is
 *                                  another
 *
 *   a policed session's packet    metered on the session's owner
 *                                  thread (ADR 0060 points 2 and 3),
 *                                  dropped and counted when its color's
 *                                  action says so; on any other thread
 *                                  handed to the owner through this
 *                                  node's frame queue, where it is
 *                                  looked up again and metered
 *
 * Context B. Single loop with the next buffer's header and the bihash
 * bucket prefetched; the bihash is the only lookup of a session's own
 * address, the session line the only other load, the policer line a
 * third for a policed session. The FIB lookup runs on the miss alone,
 * so a subscriber sourcing its assigned address pays nothing for the
 * framed routes. Counters are per thread (node counters, the
 * per-session combined counters, bng_qos's per-color counters).
 */

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/feature/feature.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/ip/ip4_packet.h>
#include <vnet/ip/ip4.h>
#include <vnet/udp/udp_packet.h>
#include <vnet/fib/ip4_fib.h>
#include <vnet/dpo/load_balance.h>

#include <bng_ipoe/bng_ipoe.h>
#include <bng_punt/bng_tcp_mss.h>

typedef struct
{
  u32 sw_if_index;
  u32 session_index;
  ip4_address_t src;
  u8 action; /* bng_ipoe_input_action_t */
} bng_ipoe_input_trace_t;

typedef enum
{
  ACTION_FORWARD,
  ACTION_UNADDRESSED,
  ACTION_DHCP_NO_SESSION,
  ACTION_PPPOE,
  ACTION_NO_SESSION,
  ACTION_WRONG_MAC,
  ACTION_FRAMED,
  ACTION_POLICED,
  ACTION_HANDOFF,
  ACTION_DHCP_PUNT,
  ACTION_DHCP_BAD,
} bng_ipoe_input_action_t;

static const char *action_names[] = { "forwarded", "passed, no source address",
				      "to the punt, dhcpv4 without a session",
				      "passed, pppoe session frame",
				      "dropped, no session",
				      "dropped, source MAC is not the session's",
				      "forwarded, framed route source",
				      "dropped by the policer",
				      "handed to the session's owner",
				      "to the punt, dhcpv4 of a session",
				      "dropped, dhcpv4 with a wrong UDP checksum or length" };

static u8 *
format_bng_ipoe_input_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  bng_ipoe_input_trace_t *t = va_arg (*args, bng_ipoe_input_trace_t *);
  s = format (s, "ipoe-input sw_if_index %u src %U session %d: %s",
	      t->sw_if_index, format_ip4_address, &t->src,
	      (i32) t->session_index, action_names[t->action]);
  return s;
}

#define foreach_bng_ipoe_input_error                                          \
  _ (FORWARDED, forwarded, INFO, "IPv4 of a session forwarded")               \
  _ (UNADDRESSED, unaddressed, INFO, "IPv4 from 0.0.0.0 passed (DHCP)")       \
  _ (PPPOE, pppoe, INFO, "IPv4 of a PPPoE session frame passed")              \
  _ (DHCP_NO_SESSION, dhcp_no_session, INFO,                                 \
     "DHCPv4 from an address without a session handed to the punt")           \
  _ (DHCP_PUNT, dhcp_punt, INFO, "DHCPv4 of a session handed to the punt")    \
  _ (DHCP_BAD, dhcp_bad, ERROR,                                               \
     "DHCPv4 dropped, wrong UDP checksum or length")                          \
  _ (NO_SESSION, no_session, ERROR, "IPv4 dropped, no session for the source") \
  _ (WRONG_MAC, wrong_mac, ERROR,                                             \
     "IPv4 dropped, source MAC is not the session's")                         \
  _ (NO_L2, no_l2, ERROR, "IPv4 dropped, no Ethernet header to check")       \
  _ (MSS_CLAMPED, mss_clamped, INFO, "TCP SYN MSS clamped")                   \
  _ (FRAMED, framed, INFO, "IPv4 from a framed route forwarded")              \
  _ (POLICED, policed, ERROR, "IPv4 dropped by the session's policer")        \
  _ (HANDOFF, handoff, INFO, "IPv4 handed to the session's owner")            \
  _ (HANDOFF_CONGESTION, handoff_congestion, ERROR,                           \
     "IPv4 dropped, the owner's frame queue is full")

typedef enum
{
#define _(f, n, s, d) BNG_IPOE_INPUT_ERROR_##f,
  foreach_bng_ipoe_input_error
#undef _
    BNG_IPOE_INPUT_N_ERROR,
} bng_ipoe_input_error_t;

static vlib_error_desc_t bng_ipoe_input_error_counters[] = {
#define _(f, n, s, d) { #n, d, VL_COUNTER_SEVERITY_##s },
  foreach_bng_ipoe_input_error
#undef _
};

typedef enum
{
  BNG_IPOE_INPUT_NEXT_DROP,
  BNG_IPOE_INPUT_N_NEXT,
} bng_ipoe_input_next_t;

/* The gate every packet of a session passes ahead of the test below:
 * one compare for a packet that is not UDP, and for UDP behind a
 * header without options one load of both ports, on the line the
 * header is on. A header with options is left to the test. The load
 * may read past a datagram shorter than its headers, into the
 * buffer's own data, and decides nothing by itself. */
static_always_inline int
bng_ipoe_may_be_dhcp4_client (ip4_header_t *ip)
{
  if (ip->protocol != IP_PROTOCOL_UDP)
    return 0;
  if (PREDICT_FALSE (ip->ip_version_and_header_length != 0x45))
    return 1;
  return *(u32 *) (ip + 1) == clib_host_to_net_u32 ((68 << 16) | 67);
}

/* A DHCPv4 client message: UDP from port 68 to port 67, the whole UDP
 * header in the buffer. Read on the miss path, and on a session's
 * packet the gate above let through. */
static_always_inline int
bng_ipoe_is_dhcp4_client (ip4_header_t *ip, u32 len)
{
  udp_header_t *udp;
  u32 hl = ip4_header_bytes (ip);

  if (ip->protocol != IP_PROTOCOL_UDP || len < hl + sizeof (udp_header_t) ||
      ip4_is_fragment (ip))
    return 0;
  udp = (udp_header_t *) ((u8 *) ip + hl);
  return udp->src_port == clib_host_to_net_u16 (68) &&
	 udp->dst_port == clib_host_to_net_u16 (67);
}

/* Put a DHCPv4 client message where bng-punt-dhcp expects one, at the
 * UDP payload as the UDP port demux leaves it (plugins/CLAUDE.md, punt
 * dispatch buffer positions). What ip4-local checks on the way to that
 * demux is checked here, the packet not passing it: the UDP checksum
 * unless it is zero or the driver vouched for it (rfc768), and the UDP
 * length against the datagram's. Returns 0 for a packet that fails
 * either, left where it was. */
static_always_inline int
bng_ipoe_dhcp4_to_punt (vlib_main_t *vm, vlib_buffer_t *b, ip4_header_t *ip)
{
  u32 hl = ip4_header_bytes (ip);
  udp_header_t *udp = (udp_header_t *) ((u8 *) ip + hl);
  u32 flags = b->flags;
  int offloaded =
    (flags & VNET_BUFFER_F_OFFLOAD) &&
    (vnet_buffer (b)->oflags & VNET_BUFFER_OFFLOAD_F_UDP_CKSUM);

  if (clib_net_to_host_u16 (ip->length) <
      hl + clib_net_to_host_u16 (udp->length))
    return 0;
  if (!offloaded)
    {
      if (udp->checksum == 0)
	flags |= VNET_BUFFER_F_L4_CHECKSUM_CORRECT;
      else if (!(flags & VNET_BUFFER_F_L4_CHECKSUM_COMPUTED))
	flags = ip4_tcp_udp_validate_checksum (vm, b);
      if (!(flags & VNET_BUFFER_F_L4_CHECKSUM_CORRECT))
	return 0;
    }
  vlib_buffer_advance (b, hl + sizeof (udp_header_t));
  return 1;
}

/* Warm the bucket of a later packet's key without touching its line. */
static_always_inline void
prefetch_session (bng_ipoe_main_t *pm, vlib_buffer_t *b)
{
  ip4_header_t *ip = vlib_buffer_get_current (b);
  clib_bihash_kv_8_8_t kv;
  kv.key = bng_ipoe_make_key (vnet_buffer (b)->sw_if_index[VLIB_RX],
			      ip->src_address.as_u32);
  clib_bihash_prefetch_bucket_8_8 (&pm->session_table,
				   clib_bihash_hash_8_8 (&kv));
}

VLIB_NODE_FN (bng_ipoe_input_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  clib_thread_index_t thread_index = vm->thread_index;
  u32 n_left_from, *from, *to_next, next_index;
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b = bufs;
  u32 counts[BNG_IPOE_INPUT_N_ERROR] = { 0 };
  bng_qos_handoff_t ho = { .n = 0 };
  u64 time0 = bng_qos_time_now ();
  u32 punt_dhcp_next = pm->punt_dhcp_next;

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
	  u32 next0 = BNG_IPOE_INPUT_NEXT_DROP;
	  u32 sw_if_index0 = vnet_buffer (b0)->sw_if_index[VLIB_RX];
	  u32 session_index0 = ~0;
	  ip4_header_t *ip0 = vlib_buffer_get_current (b0);
	  u16 owner0 = ~0;
	  u8 action0, error0;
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

	  if (PREDICT_FALSE (ip0->src_address.as_u32 == 0))
	    {
	      vnet_feature_next (&next0, b0);
	      action0 = ACTION_UNADDRESSED;
	      error0 = BNG_IPOE_INPUT_ERROR_UNADDRESSED;
	      goto done;
	    }
	  /* The frame's ethertype sits just before the L3 header
	   * ethernet-input recorded; a PPPoE session frame is bng_pppoe's
	   * packet, decapsulated past that header. */
	  if (PREDICT_FALSE ((b0->flags & VNET_BUFFER_F_L3_HDR_OFFSET_VALID) &&
			     *(u16 *) (b0->data + vnet_buffer (b0)->l3_hdr_offset -
				       2) ==
			       clib_host_to_net_u16 (ETHERNET_TYPE_PPPOE_SESSION)))
	    {
	      vnet_feature_next (&next0, b0);
	      action0 = ACTION_PPPOE;
	      error0 = BNG_IPOE_INPUT_ERROR_PPPOE;
	      goto done;
	    }

	  kv0.key = bng_ipoe_make_key (sw_if_index0, ip0->src_address.as_u32);
	  if (PREDICT_TRUE (
		!clib_bihash_search_inline_8_8 (&pm->session_table, &kv0)))
	    {
	      session_index0 = (u32) kv0.value;
	      action0 = ACTION_FORWARD;
	      error0 = BNG_IPOE_INPUT_ERROR_FORWARDED;
	    }
	  else
	    {
	      /* Not an address a session was keyed by: a framed route's
	       * source resolves in the circuit's table to this plugin's
	       * DPO with the session index (bng_ipoe.c framed_route), as
	       * the IPv6 filter resolves every source. The same address in
	       * another VRF on another circuit never resolves here; the
	       * circuit check is for a table two circuits share. */
	      u32 fib_index0 =
		vec_elt (ip4_main.fib_index_by_sw_if_index, sw_if_index0);
	      index_t lbi0 =
		ip4_fib_forwarding_lookup (fib_index0, &ip0->src_address);
	      const load_balance_t *lb0 = load_balance_get (lbi0);
	      const dpo_id_t *dpo0 = load_balance_get_bucket_i (lb0, 0);
	      if (lb0->lb_n_buckets != 1 || dpo0->dpoi_type != pm->dpo_type ||
		  pool_elt_at_index (pm->sessions, dpo0->dpoi_index)
		      ->encap_sw_if_index != sw_if_index0)
		{
		  if (bng_ipoe_is_dhcp4_client (ip0, b0->current_length))
		    {
		      action0 = ACTION_DHCP_NO_SESSION;
		      error0 = BNG_IPOE_INPUT_ERROR_DHCP_NO_SESSION;
		      if (PREDICT_FALSE (punt_dhcp_next == (u32) ~0))
			vnet_feature_next (&next0, b0);
		      else if (bng_ipoe_dhcp4_to_punt (vm, b0, ip0))
			next0 = punt_dhcp_next;
		      else
			{
			  action0 = ACTION_DHCP_BAD;
			  error0 = BNG_IPOE_INPUT_ERROR_DHCP_BAD;
			}
		      goto done;
		    }
		  action0 = ACTION_NO_SESSION;
		  error0 = BNG_IPOE_INPUT_ERROR_NO_SESSION;
		  goto done;
		}
	      session_index0 = dpo0->dpoi_index;
	      action0 = ACTION_FRAMED;
	      error0 = BNG_IPOE_INPUT_ERROR_FRAMED;
	    }
	  {
	    bng_ipoe_session_t *sess0 =
	      pool_elt_at_index (pm->sessions, session_index0);
	    const u8 *src_mac0;

	    if (PREDICT_FALSE (!(b0->flags & VNET_BUFFER_F_L2_HDR_OFFSET_VALID)))
	      {
		action0 = ACTION_WRONG_MAC;
		error0 = BNG_IPOE_INPUT_ERROR_NO_L2;
		goto done;
	      }
	    src_mac0 = ((ethernet_header_t *) (b0->data +
					       vnet_buffer (b0)->l2_hdr_offset))
			 ->src_address;
	    /* The session binds the address to one MAC (TR-459 6.8.1.5);
	     * the rewrite's first six bytes are the client's MAC. */
	    if (PREDICT_FALSE (*(u32 *) src_mac0 != *(u32 *) sess0->rewrite ||
			       *(u16 *) (src_mac0 + 4) !=
				 *(u16 *) (sess0->rewrite + 4)))
	      {
		action0 = ACTION_WRONG_MAC;
		error0 = BNG_IPOE_INPUT_ERROR_WRONG_MAC;
		goto done;
	      }
	    /* The session's own DHCPv4 message is the control plane's
	     * whatever server it names (rfc2131 4.4.5, 4.4.6): not
	     * forwarded, not metered, not counted as the session's
	     * traffic. */
	    if (PREDICT_FALSE (bng_ipoe_may_be_dhcp4_client (ip0)) &&
		bng_ipoe_is_dhcp4_client (ip0, b0->current_length) &&
		PREDICT_TRUE (punt_dhcp_next != (u32) ~0))
	      {
		if (bng_ipoe_dhcp4_to_punt (vm, b0, ip0))
		  {
		    next0 = punt_dhcp_next;
		    action0 = ACTION_DHCP_PUNT;
		    error0 = BNG_IPOE_INPUT_ERROR_DHCP_PUNT;
		  }
		else
		  {
		    action0 = ACTION_DHCP_BAD;
		    error0 = BNG_IPOE_INPUT_ERROR_DHCP_BAD;
		  }
		goto done;
	      }
	    /* The MSS clamp on the subscriber's SYN (ADR 0043 point 1;
	     * rfc9293 3.2, 3.7.1): what it announces is bounded by its own
	     * link (PP-113). */
	    if (sess0->mss4)
	      {
		tcp_header_t *tcp0 = bng_tcp_syn_ip4 (ip0, b0->current_length);
		if (PREDICT_FALSE (tcp0 != 0) &&
		    bng_tcp_mss_clamp (tcp0, sess0->mss4))
		  counts[BNG_IPOE_INPUT_ERROR_MSS_CLAMPED]++;
	      }
	    /* The upstream policer (ADR 0060 point 2; TR-459 Table 5: QoS
	     * after decapsulation, before the lookup): on the session's
	     * owner the packet is metered here; off it, it goes to the
	     * owner's copy of this node by the frame queue and is looked
	     * up again there (ADR 0060 point 3). A session without a
	     * policer pays the compare of a field already loaded. */
	    if (sess0->policer[BNG_QOS_UP] != BNG_QOS_NO_POLICER)
	      {
		if (PREDICT_FALSE (sess0->owner != thread_index))
		  {
		    owner0 = sess0->owner;
		    action0 = ACTION_HANDOFF;
		    error0 = BNG_IPOE_INPUT_ERROR_HANDOFF;
		    goto done;
		  }
		if (bng_qos_police (pm->qos, sess0->policer[BNG_QOS_UP], ip0,
				    vlib_buffer_length_in_chain (vm, b0), time0,
				    0, thread_index) == BNG_QOS_VERDICT_DROP)
		  {
		    action0 = ACTION_POLICED;
		    error0 = BNG_IPOE_INPUT_ERROR_POLICED;
		    goto done;
		  }
	      }
	    /* The lookup table is the session's, not the circuit's. */
	    vnet_buffer (b0)->sw_if_index[VLIB_TX] = sess0->fib_index;
	    vlib_increment_combined_counter (
	      &pm->rx_counters, thread_index, session_index0, 1,
	      vlib_buffer_length_in_chain (vm, b0));
	    vnet_feature_next (&next0, b0);
	    /* action0 and error0 were set where the session was found. */
	  }

	done:
	  if (next0 == BNG_IPOE_INPUT_NEXT_DROP)
	    b0->error = node->errors[error0];

	  if (PREDICT_FALSE ((node->flags & VLIB_NODE_FLAG_TRACE) &&
			     (b0->flags & VLIB_BUFFER_IS_TRACED)))
	    {
	      bng_ipoe_input_trace_t *t =
		vlib_add_trace (vm, node, b0, sizeof (*t));
	      t->sw_if_index = sw_if_index0;
	      t->session_index = session_index0;
	      t->src = ip0->src_address;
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
	  if (next0 != BNG_IPOE_INPUT_NEXT_DROP)
	    counts[error0]++;
	  vlib_validate_buffer_enqueue_x1 (vm, node, next_index, to_next,
					   n_left_to_next, bi0, next0);
	}
      vlib_put_next_frame (vm, node, next_index, n_left_to_next);
    }

  if (PREDICT_FALSE (ho.n))
    {
      u32 n_enq = bng_qos_handoff_flush (vm, node, pm->fq_input, &ho);
      counts[BNG_IPOE_INPUT_ERROR_HANDOFF] += n_enq;
      counts[BNG_IPOE_INPUT_ERROR_HANDOFF_CONGESTION] += ho.n - n_enq;
    }
  for (u32 i = 0; i < BNG_IPOE_INPUT_N_ERROR; i++)
    if (counts[i])
      vlib_node_increment_counter (vm, node->node_index, i, counts[i]);
  return frame->n_vectors;
}

VLIB_REGISTER_NODE (bng_ipoe_input_node) = {
  .name = "bng-ipoe-input",
  .vector_size = sizeof (u32),
  .format_trace = format_bng_ipoe_input_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = BNG_IPOE_INPUT_N_ERROR,
  .error_counters = bng_ipoe_input_error_counters,
  .n_next_nodes = BNG_IPOE_INPUT_N_NEXT,
  .next_nodes = {
    [BNG_IPOE_INPUT_NEXT_DROP] = "error-drop",
  },
};

/* Ahead of every other ip4-unicast feature, so an ACL or a policer
 * downstream of it sees only what belongs to a session. */
VNET_FEATURE_INIT (bng_ipoe_input_feat, static) = {
  .arc_name = "ip4-unicast",
  .node_name = "bng-ipoe-input",
  .runs_before = VNET_FEATURES ("ip4-flow-classify"),
};
