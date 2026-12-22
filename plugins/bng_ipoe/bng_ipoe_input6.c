/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * bng-ipoe-input6: the anti-spoof filter and the upstream counter of an
 * access circuit for IPv6, a feature on the ip6-unicast arc ahead of
 * ip6-lookup on every interface the control plane enabled (ADR 0042
 * points 3 and 4; TR-459 6.8.1.5: the source MAC is the subscriber's
 * identity and the broadband anti-spoof filter; rfc8987 R-3: the
 * ingress filter admits the delegated prefix at its exact length). The
 * buffer arrives as ip6-input left it, at the IPv6 header; the source
 * MAC is read from the Ethernet header through l2_hdr_offset, never by
 * a reset (plugins/CLAUDE.md, buffer positions).
 *
 * Per packet, in order:
 *
 *   a PPPoE session frame          passed uncounted: bng_pppoe's packet,
 *                                  decapsulated into ip6-input on this
 *                                  circuit and counted there (the IPv4
 *                                  node's record, osvbng suite 07)
 *   source fe80::/10               passed uncounted to a link-local or
 *                                  multicast destination (DHCPv6 to
 *                                  ff02::1:2, RS to ff02::2, NS to a
 *                                  solicited-node group, echo to the
 *                                  gateway's link-local); dropped to
 *                                  anything else: a router MUST NOT
 *                                  forward a link-local source off the
 *                                  link (rfc4291 2.5.6)
 *   source ::                      passed uncounted to a multicast
 *                                  destination (a DAD probe, rfc4862
 *                                  5.4.2); dropped otherwise (rfc4291
 *                                  2.5.2: never a destination's source
 *                                  off the link)
 *   source ff00::/8                dropped: a multicast source is never
 *                                  valid (rfc4291 2.7)
 *   any other source               looked up in the circuit's IPv6 FIB;
 *                                  the result is this plugin's DPO for
 *                                  a session on this circuit whose MAC
 *                                  is the frame's source: counted and
 *                                  passed into the session's FIB. A
 *                                  miss, another prefix's DPO, another
 *                                  circuit or another MAC: dropped and
 *                                  counted
 *   a session's UDP datagram to    the control plane's whatever its
 *   port 547                       destination: not forwarded, not
 *                                  metered, not counted as the
 *                                  session's traffic (below)
 *
 * One FIB lookup covers the /128 and the delegated prefix at whatever
 * length each session has, with nothing kept in step with the FIB; its
 * cost is the FIB's own, one hash per distinct prefix length present
 * in the table.
 *
 * Context B. Single loop with the next buffer's header prefetched; the
 * FIB lookup, the load balance and the session line are the loads.
 * Counters are per thread.
 */

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/feature/feature.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/ip/ip6_packet.h>
#include <vnet/ip/ip6.h>
#include <vnet/fib/ip6_fib.h>
#include <vnet/dpo/load_balance.h>

#include <bng_ipoe/bng_ipoe.h>
#include <bng_punt/bng_line.h>
#include <bng_punt/bng_tcp_mss.h>

typedef struct
{
  u32 sw_if_index;
  u32 session_index;
  ip6_address_t src;
  u8 action; /* bng_ipoe_input6_action_t */
} bng_ipoe_input6_trace_t;

typedef enum
{
  ACTION6_FORWARD,
  ACTION6_LINK_LOCAL,
  ACTION6_UNSPECIFIED,
  ACTION6_PPPOE,
  ACTION6_NO_SESSION,
  ACTION6_WRONG_MAC,
  ACTION6_OFF_LINK,
  ACTION6_MCAST_SRC,
  ACTION6_POLICED,
  ACTION6_HANDOFF,
  ACTION6_DHCP_PUNT,
  ACTION6_WRONG_LINE,
} bng_ipoe_input6_action_t;

static const char *action6_names[] = {
  "forwarded",
  "passed, link-local to the link",
  "passed, unspecified source to multicast",
  "passed, pppoe session frame",
  "dropped, no session",
  "dropped, source MAC is not the session's",
  "dropped, link-local or unspecified source off the link",
  "dropped, multicast source",
  "dropped by the policer",
  "handed to the session's owner",
  "handed to the punt, DHCPv6 of a session",
  "dropped, C-VLAN is not the session's",
};

static u8 *
format_bng_ipoe_input6_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  bng_ipoe_input6_trace_t *t = va_arg (*args, bng_ipoe_input6_trace_t *);
  s = format (s, "ipoe-input6 sw_if_index %u src %U session %d: %s",
	      t->sw_if_index, format_ip6_address, &t->src,
	      (i32) t->session_index, action6_names[t->action]);
  return s;
}

#define foreach_bng_ipoe_input6_error                                         \
  _ (FORWARDED, forwarded, INFO, "IPv6 of a session forwarded")               \
  _ (LINK_LOCAL, link_local, INFO, "IPv6 from a link-local source passed")    \
  _ (UNSPECIFIED, unspecified, INFO, "IPv6 from :: passed (DAD)")             \
  _ (PPPOE, pppoe, INFO, "IPv6 of a PPPoE session frame passed")              \
  _ (NO_SESSION, no_session, ERROR, "IPv6 dropped, no session for the source") \
  _ (WRONG_MAC, wrong_mac, ERROR,                                             \
     "IPv6 dropped, source MAC is not the session's")                         \
  _ (OFF_LINK, off_link, ERROR,                                               \
     "IPv6 dropped, link-local or unspecified source off the link")           \
  _ (MCAST_SRC, mcast_src, ERROR, "IPv6 dropped, multicast source")           \
  _ (NO_L2, no_l2, ERROR, "IPv6 dropped, no Ethernet header to check")       \
  _ (MSS_CLAMPED, mss_clamped, INFO, "TCP SYN MSS clamped")                   \
  _ (MSS_EXT_HDR, mss_ext_hdr, INFO,                                          \
     "IPv6 with an extension header, MSS not inspected")                      \
  _ (POLICED, policed, ERROR, "IPv6 dropped by the session's policer")        \
  _ (HANDOFF, handoff, INFO, "IPv6 handed to the session's owner")            \
  _ (HANDOFF_CONGESTION, handoff_congestion, ERROR,                           \
     "IPv6 dropped, the owner's frame queue is full")                         \
  _ (WRONG_LINE, wrong_line, ERROR,                                           \
     "IPv6 dropped, C-VLAN is not the session's")                             \
  _ (DHCP_PUNT, dhcp_punt, INFO, "DHCPv6 of a session handed to the punt")

typedef enum
{
#define _(f, n, s, d) BNG_IPOE_INPUT6_ERROR_##f,
  foreach_bng_ipoe_input6_error
#undef _
    BNG_IPOE_INPUT6_N_ERROR,
} bng_ipoe_input6_error_t;

static vlib_error_desc_t bng_ipoe_input6_error_counters[] = {
#define _(f, n, s, d) { #n, d, VL_COUNTER_SEVERITY_##s },
  foreach_bng_ipoe_input6_error
#undef _
};

typedef enum
{
  BNG_IPOE_INPUT6_NEXT_DROP,
  BNG_IPOE_INPUT6_N_NEXT,
} bng_ipoe_input6_next_t;

/*
 * A session's DHCPv6 message: UDP to port 547 straight behind the IPv6
 * header, extension headers not walked (bng_pppoe's in-band rule has
 * the same reach). It is the control plane's whatever its destination.
 * A client that was once sent a Server Unicast option sends its
 * Request, Renew, Release and Decline to the server's own address
 * (rfc8415 18.2), and behind a relay that server is not this node:
 * left to the FIB the Renew reached it past the control plane, the
 * server answered, and the control plane ended the session at the
 * expiry of a lease its client had renewed (the osvbng lab,
 * tests/14-dhcp-relay-proxy). rfc9915 obsoletes the option and has a
 * relay and a server not accept a client's unicast message (16), which
 * only the control plane can count and refuse; the client then rebinds
 * by multicast. The IPv4 node takes a DHCPv4 client message for the
 * same reason.
 *
 * Two compares on the forward path for a UDP packet, one for anything
 * else. The port is read where the IPv6 header ends: past a datagram
 * shorter than its headers that is the buffer's own data, and the
 * length is checked before the packet is taken.
 */
static_always_inline int
bng_ipoe_is_dhcp6 (ip6_header_t *ip)
{
  return ip->protocol == IP_PROTOCOL_UDP &&
	 ((udp_header_t *) (ip + 1))->dst_port == clib_host_to_net_u16 (547);
}

VLIB_NODE_FN (bng_ipoe_input6_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  ip6_main_t *im = &ip6_main;
  clib_thread_index_t thread_index = vm->thread_index;
  u32 n_left_from, *from, *to_next, next_index;
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b = bufs;
  u32 counts[BNG_IPOE_INPUT6_N_ERROR] = { 0 };
  bng_qos_handoff_t ho = { .n = 0 };
  u64 time0 = bng_qos_time_now ();
  u32 punt_dhcp6_next = pm->punt_dhcp6_next;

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
	  u32 next0 = BNG_IPOE_INPUT6_NEXT_DROP;
	  u32 sw_if_index0 = vnet_buffer (b0)->sw_if_index[VLIB_RX];
	  u32 session_index0 = ~0;
	  ip6_header_t *ip0 = vlib_buffer_get_current (b0);
	  u16 owner0 = ~0;
	  u8 action0, error0;
	  u8 src0 = ip0->src_address.as_u8[0];

	  if (PREDICT_TRUE (n_left_from >= 3))
	    {
	      vlib_prefetch_buffer_header (b[2], LOAD);
	      CLIB_PREFETCH (b[2]->data, CLIB_CACHE_LINE_BYTES, LOAD);
	    }

	  from += 1;
	  b += 1;
	  n_left_from -= 1;
	  to_next[0] = bi0;
	  to_next += 1;
	  n_left_to_next -= 1;

	  /* The frame's ethertype sits just before the L3 header
	   * ethernet-input recorded; a PPPoE session frame is bng_pppoe's
	   * packet, decapsulated past that header. */
	  if (PREDICT_FALSE ((b0->flags & VNET_BUFFER_F_L3_HDR_OFFSET_VALID) &&
			     *(u16 *) (b0->data + vnet_buffer (b0)->l3_hdr_offset -
				       2) ==
			       clib_host_to_net_u16 (ETHERNET_TYPE_PPPOE_SESSION)))
	    {
	      vnet_feature_next (&next0, b0);
	      action0 = ACTION6_PPPOE;
	      error0 = BNG_IPOE_INPUT6_ERROR_PPPOE;
	      goto done;
	    }
	  /* The link-scoped sources: ND and DHCPv6 speak from them and
	   * must reach bng_srg's responder and bng_punt's dhcp6 node;
	   * nothing from them leaves the link (rfc4291 2.5.6). */
	  if (PREDICT_FALSE (src0 == 0xfe &&
			     (ip0->src_address.as_u8[1] & 0xc0) == 0x80))
	    {
	      if (ip6_address_is_link_local_unicast (&ip0->dst_address) ||
		  ip6_address_is_multicast (&ip0->dst_address))
		{
		  vnet_feature_next (&next0, b0);
		  action0 = ACTION6_LINK_LOCAL;
		  error0 = BNG_IPOE_INPUT6_ERROR_LINK_LOCAL;
		}
	      else
		{
		  action0 = ACTION6_OFF_LINK;
		  error0 = BNG_IPOE_INPUT6_ERROR_OFF_LINK;
		}
	      goto done;
	    }
	  if (PREDICT_FALSE (ip6_address_is_unspecified (&ip0->src_address)))
	    {
	      if (ip6_address_is_multicast (&ip0->dst_address))
		{
		  vnet_feature_next (&next0, b0);
		  action0 = ACTION6_UNSPECIFIED;
		  error0 = BNG_IPOE_INPUT6_ERROR_UNSPECIFIED;
		}
	      else
		{
		  action0 = ACTION6_OFF_LINK;
		  error0 = BNG_IPOE_INPUT6_ERROR_OFF_LINK;
		}
	      goto done;
	    }
	  if (PREDICT_FALSE (src0 == 0xff))
	    {
	      action0 = ACTION6_MCAST_SRC;
	      error0 = BNG_IPOE_INPUT6_ERROR_MCAST_SRC;
	      goto done;
	    }

	  {
	    /* The circuit's table (its unnumbered lender's VRF): the
	     * /128 and the delegated prefix of a session on it resolve to
	     * this plugin's DPO with the session index, the uRPF shape
	     * VPP itself uses. */
	    u32 fib_index0 = vec_elt (im->fib_index_by_sw_if_index, sw_if_index0);
	    index_t lbi0 =
	      ip6_fib_table_fwding_lookup (fib_index0, &ip0->src_address);
	    const load_balance_t *lb0 = load_balance_get (lbi0);
	    const dpo_id_t *dpo0 = load_balance_get_bucket_i (lb0, 0);
	    bng_ipoe_session_t *sess0;
	    const u8 *src_mac0;

	    if (PREDICT_FALSE (lb0->lb_n_buckets != 1 ||
			       dpo0->dpoi_type != pm->dpo_type))
	      {
		action0 = ACTION6_NO_SESSION;
		error0 = BNG_IPOE_INPUT6_ERROR_NO_SESSION;
		goto done;
	      }
	    session_index0 = dpo0->dpoi_index;
	    sess0 = pool_elt_at_index (pm->sessions, session_index0);
	    /* The same address in another VRF on another circuit never
	     * resolves here, since the lookup was in this circuit's
	     * table; the check is for a table two circuits share. */
	    if (PREDICT_FALSE (sess0->encap_sw_if_index != sw_if_index0))
	      {
		action0 = ACTION6_NO_SESSION;
		error0 = BNG_IPOE_INPUT6_ERROR_NO_SESSION;
		goto done;
	      }
	    if (PREDICT_FALSE (!(b0->flags & VNET_BUFFER_F_L2_HDR_OFFSET_VALID)))
	      {
		action0 = ACTION6_WRONG_MAC;
		error0 = BNG_IPOE_INPUT6_ERROR_NO_L2;
		goto done;
	      }
	    src_mac0 = ((ethernet_header_t *) (b0->data +
					       vnet_buffer (b0)->l2_hdr_offset))
			 ->src_address;
	    /* The session binds the addresses to one MAC (TR-459
	     * 6.8.1.5); the rewrite's first six bytes are the client's. */
	    if (PREDICT_FALSE (*(u32 *) src_mac0 != *(u32 *) sess0->rewrite ||
			       *(u16 *) (src_mac0 + 4) !=
				 *(u16 *) (sess0->rewrite + 4)))
	      {
		action0 = ACTION6_WRONG_MAC;
		error0 = BNG_IPOE_INPUT6_ERROR_WRONG_MAC;
		goto done;
	      }
	    /* On a circuit of many lines the session is its own line's as
	     * well (osvbng ADR 0129 point 3). */
	    if (PREDICT_FALSE ((sess0->flags & BNG_IPOE_F_LINE) &&
			       bng_line_is_other (src_mac0 - 6, sess0->rewrite)))
	      {
		action0 = ACTION6_WRONG_LINE;
		error0 = BNG_IPOE_INPUT6_ERROR_WRONG_LINE;
		goto done;
	      }
	    /* Put where bng-punt-dhcp6 expects it, at the UDP payload as
	     * the port demux leaves it (plugins/CLAUDE.md, punt dispatch
	     * buffer positions). The control plane verifies the UDP
	     * checksum ip6-local would have (rfc8200 8.1). Without
	     * bng_punt the packet keeps the path it had. */
	    if (PREDICT_FALSE (bng_ipoe_is_dhcp6 (ip0)) &&
		b0->current_length >=
		  sizeof (ip6_header_t) + sizeof (udp_header_t) &&
		punt_dhcp6_next != (u32) ~0)
	      {
		vlib_buffer_advance (b0, sizeof (ip6_header_t) +
					   sizeof (udp_header_t));
		next0 = punt_dhcp6_next;
		action0 = ACTION6_DHCP_PUNT;
		error0 = BNG_IPOE_INPUT6_ERROR_DHCP_PUNT;
		goto done;
	      }
	    /* The MSS clamp on the subscriber's SYN (ADR 0043 point 1;
	     * rfc9293 3.2, 3.7.1); a SYN behind an extension header is not
	     * walked, only counted. */
	    if (sess0->mss6)
	      {
		tcp_header_t *tcp0 = bng_tcp_syn_ip6 (ip0, b0->current_length);
		if (PREDICT_FALSE (tcp0 != 0) &&
		    bng_tcp_mss_clamp (tcp0, sess0->mss6))
		  counts[BNG_IPOE_INPUT6_ERROR_MSS_CLAMPED]++;
		else if (PREDICT_FALSE (ip6_ext_hdr (ip0->protocol)))
		  counts[BNG_IPOE_INPUT6_ERROR_MSS_EXT_HDR]++;
	      }
	    /* The upstream policer on the owner, the handoff off it
	     * (bng_ipoe_input.c says why; ADR 0060 points 2 and 3). */
	    if (sess0->policer[BNG_QOS_UP] != BNG_QOS_NO_POLICER)
	      {
		if (PREDICT_FALSE (sess0->owner != thread_index))
		  {
		    owner0 = sess0->owner;
		    action0 = ACTION6_HANDOFF;
		    error0 = BNG_IPOE_INPUT6_ERROR_HANDOFF;
		    goto done;
		  }
		if (bng_qos_police (pm->qos, sess0->policer[BNG_QOS_UP], ip0,
				    vlib_buffer_length_in_chain (vm, b0), time0,
				    1, thread_index) == BNG_QOS_VERDICT_DROP)
		  {
		    action0 = ACTION6_POLICED;
		    error0 = BNG_IPOE_INPUT6_ERROR_POLICED;
		    goto done;
		  }
	      }
	    /* The lookup table is the session's, not the circuit's. */
	    vnet_buffer (b0)->sw_if_index[VLIB_TX] = sess0->fib_index6;
	    vlib_increment_combined_counter (
	      &pm->rx6_counters, thread_index, session_index0, 1,
	      vlib_buffer_length_in_chain (vm, b0));
	    vnet_feature_next (&next0, b0);
	    action0 = ACTION6_FORWARD;
	    error0 = BNG_IPOE_INPUT6_ERROR_FORWARDED;
	  }

	done:
	  if (next0 == BNG_IPOE_INPUT6_NEXT_DROP)
	    b0->error = node->errors[error0];

	  if (PREDICT_FALSE ((node->flags & VLIB_NODE_FLAG_TRACE) &&
			     (b0->flags & VLIB_BUFFER_IS_TRACED)))
	    {
	      bng_ipoe_input6_trace_t *t =
		vlib_add_trace (vm, node, b0, sizeof (*t));
	      t->sw_if_index = sw_if_index0;
	      t->session_index = session_index0;
	      t->src = ip0->src_address;
	      t->action = action0;
	    }

	  if (PREDICT_FALSE (owner0 != (u16) ~0))
	    {
	      to_next -= 1;
	      n_left_to_next += 1;
	      ho.bi[ho.n] = bi0;
	      ho.ti[ho.n] = owner0;
	      ho.n++;
	      continue;
	    }
	  /* A dropped packet is counted by error-drop, from the error
	   * set above: counting it here too would show it twice. */
	  if (next0 != BNG_IPOE_INPUT6_NEXT_DROP)
	    counts[error0]++;
	  vlib_validate_buffer_enqueue_x1 (vm, node, next_index, to_next,
					   n_left_to_next, bi0, next0);
	}
      vlib_put_next_frame (vm, node, next_index, n_left_to_next);
    }

  if (PREDICT_FALSE (ho.n))
    {
      u32 n_enq = bng_qos_handoff_flush (vm, node, pm->fq_input6, &ho);
      counts[BNG_IPOE_INPUT6_ERROR_HANDOFF] += n_enq;
      counts[BNG_IPOE_INPUT6_ERROR_HANDOFF_CONGESTION] += ho.n - n_enq;
    }
  for (u32 i = 0; i < BNG_IPOE_INPUT6_N_ERROR; i++)
    if (counts[i])
      vlib_node_increment_counter (vm, node->node_index, i, counts[i]);
  return frame->n_vectors;
}

VLIB_REGISTER_NODE (bng_ipoe_input6_node) = {
  .name = "bng-ipoe-input6",
  .vector_size = sizeof (u32),
  .format_trace = format_bng_ipoe_input6_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = BNG_IPOE_INPUT6_N_ERROR,
  .error_counters = bng_ipoe_input6_error_counters,
  .n_next_nodes = BNG_IPOE_INPUT6_N_NEXT,
  .next_nodes = {
    [BNG_IPOE_INPUT6_NEXT_DROP] = "error-drop",
  },
};

/* Ahead of every other ip6-unicast feature, as the IPv4 node is. */
VNET_FEATURE_INIT (bng_ipoe_input6_feat, static) = {
  .arc_name = "ip6-unicast",
  .node_name = "bng-ipoe-input6",
  .runs_before = VNET_FEATURES ("ip6-flow-classify"),
};
