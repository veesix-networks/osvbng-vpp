/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * bng-ipoe-encap6: the DPO node downstream for IPv6 (ADR 0042 point
 * 2). ip6-lookup resolves the client's /128 or its delegated prefix to
 * this plugin's DPO and hands the packet here at the IPv6 header with
 * the session index in the adjacency slot. Without an adjacency per
 * session there is no ip6-rewrite ahead of the wire, so this node does
 * what it would: the hop limit check with ICMPv6 Time Exceeded
 * (rfc4443 3.3), the decrement (rfc8200 8.2 has no checksum to fix),
 * the MTU check against the circuit's IPv6 MTU with ICMPv6 Packet Too
 * Big carrying that MTU (rfc4443 3.2) and never fragmentation: an
 * IPv6 router does not fragment (rfc8200 5). Then the session's
 * Ethernet rewrite with the ethertype 0x86dd written over the IPv4
 * one. The frame leaves on the port with the rewrite's tags.
 *
 * Context B. Single loop with the next buffers prefetched and the
 * session line the only load besides the packet and the MTU vector;
 * per-session counters per thread.
 */

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/ip/ip6_packet.h>
#include <vnet/ip/icmp46_packet.h>
#include <vnet/ip/icmp6.h>

#include <bng_ipoe/bng_ipoe.h>
#include <bng_punt/bng_tcp_mss.h>

typedef struct
{
  u32 session_index;
  u16 length;
  u16 mtu;
  u8 action; /* 0 encapsulated, 1 hop limit exceeded, 2 too big, 3
		policed, 4 handed off, 5 queued, 6 dropped at the
		scheduler's limit */
} bng_ipoe_encap6_trace_t;

static u8 *
format_bng_ipoe_encap6_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  bng_ipoe_encap6_trace_t *t = va_arg (*args, bng_ipoe_encap6_trace_t *);
  static const char *actions[] = { "encapsulated", "hop limit exceeded",
				   "too big", "dropped by the policer",
				   "handed to the session's owner",
				   "queued by the scheduler",
				   "dropped at the scheduler's limit" };
  s = format (s, "ipoe-encap6 session %u %u bytes mtu %u: %s",
	      t->session_index, t->length, t->mtu, actions[t->action]);
  return s;
}

#define foreach_bng_ipoe_encap6_error                                         \
  _ (ENCAP, encapsulated, INFO, "IPv6 encapsulated")                          \
  _ (HOP_LIMIT, hop_limit_exceeded, INFO,                                     \
     "IPv6 hop limit exceeded, ICMPv6 sent")                                  \
  _ (TOO_BIG, too_big, INFO, "IPv6 over the MTU, ICMPv6 Packet Too Big sent") \
  _ (POLICED, policed, ERROR, "IPv6 dropped by the session's policer")        \
  _ (HANDOFF, handoff, INFO, "IPv6 handed to the session's owner")            \
  _ (HANDOFF_CONGESTION, handoff_congestion, ERROR,                           \
     "IPv6 dropped, the owner's frame queue is full")                         \
  _ (MSS_CLAMPED, mss_clamped, INFO, "TCP SYN MSS clamped")                   \
  _ (MSS_EXT_HDR, mss_ext_hdr, INFO,                                          \
     "IPv6 with an extension header, MSS not inspected")                      \
  _ (QUEUED, queued, INFO, "IPv6 queued by the session's scheduler")          \
  _ (SCHED_LIMIT, sched_limit, ERROR,                                         \
     "IPv6 dropped at the scheduler's class limit")

typedef enum
{
#define _(f, n, s, d) BNG_IPOE_ENCAP6_ERROR_##f,
  foreach_bng_ipoe_encap6_error
#undef _
    BNG_IPOE_ENCAP6_N_ERROR,
} bng_ipoe_encap6_error_t;

static vlib_error_desc_t bng_ipoe_encap6_error_counters[] = {
#define _(f, n, s, d) { #n, d, VL_COUNTER_SEVERITY_##s },
  foreach_bng_ipoe_encap6_error
#undef _
};

typedef enum
{
  BNG_IPOE_ENCAP6_NEXT_DROP,
  BNG_IPOE_ENCAP6_NEXT_TX,
  BNG_IPOE_ENCAP6_NEXT_ICMP_ERROR,
  BNG_IPOE_ENCAP6_N_NEXT,
} bng_ipoe_encap6_next_t;

VLIB_NODE_FN (bng_ipoe_encap6_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  clib_thread_index_t thread_index = vm->thread_index;
  u32 n_left_from, *from, *to_next, next_index;
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b = bufs;
  u32 counts[BNG_IPOE_ENCAP6_N_ERROR] = { 0 };
  bng_qos_handoff_t ho = { .n = 0 };
  u64 tsc0 = clib_cpu_time_now ();
  u64 time0 = tsc0 >> POLICER_TICKS_PER_PERIOD_SHIFT;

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
	  u32 next0 = BNG_IPOE_ENCAP6_NEXT_TX;
	  u32 session_index0 = vnet_buffer (b0)->ip.adj_index[VLIB_TX];
	  bng_ipoe_session_t *sess0 =
	    pool_elt_at_index (pm->sessions, session_index0);
	  ip6_header_t *ip0 = vlib_buffer_get_current (b0);
	  u32 len0 = vlib_buffer_length_in_chain (vm, b0);
	  u16 mtu0 = pm->mtu6_by_sw_if_index[sess0->encap_sw_if_index];
	  u16 owner0 = ~0;
	  u8 queued0 = 0;
	  u8 action0 = 0, error0 = BNG_IPOE_ENCAP6_ERROR_ENCAP;

	  if (PREDICT_TRUE (n_left_from >= 3))
	    {
	      vlib_prefetch_buffer_header (b[2], LOAD);
	      CLIB_PREFETCH (b[2]->data - BNG_IPOE_REWRITE_MAX,
			     2 * CLIB_CACHE_LINE_BYTES, STORE);
	    }
	  if (PREDICT_TRUE (n_left_from >= 2))
	    CLIB_PREFETCH (pool_elt_at_index (
			     pm->sessions, vnet_buffer (b[1])->ip.adj_index[VLIB_TX]),
			   CLIB_CACHE_LINE_BYTES, LOAD);

	  from += 1;
	  b += 1;
	  n_left_from -= 1;
	  to_next[0] = bi0;
	  to_next += 1;
	  n_left_to_next -= 1;

	  /* ip6-rewrite's rules, done here (ip6_forward.c): a packet the
	   * UP itself originated is neither checked nor decremented. */
	  if (PREDICT_FALSE (ip0->hop_limit <= 1 &&
			     !(b0->flags & VNET_BUFFER_F_LOCALLY_ORIGINATED)))
	    {
	      icmp6_error_set_vnet_buffer (
		b0, ICMP6_time_exceeded,
		ICMP6_time_exceeded_ttl_exceeded_in_transit, 0);
	      next0 = BNG_IPOE_ENCAP6_NEXT_ICMP_ERROR;
	      action0 = 1;
	      error0 = BNG_IPOE_ENCAP6_ERROR_HOP_LIMIT;
	      goto done;
	    }
	  /* rfc8200 5: a router never fragments; the source learns the
	   * path MTU from the Packet Too Big (rfc4443 3.2). */
	  if (PREDICT_FALSE (len0 > mtu0))
	    {
	      icmp6_error_set_vnet_buffer (b0, ICMP6_packet_too_big, 0, mtu0);
	      next0 = BNG_IPOE_ENCAP6_NEXT_ICMP_ERROR;
	      action0 = 2;
	      error0 = BNG_IPOE_ENCAP6_ERROR_TOO_BIG;
	      goto done;
	    }

	  /* The MSS clamp on a SYN toward the subscriber (ADR 0043 point 1;
	   * rfc9293 3.2, 3.7.1); a SYN behind an extension header is not
	   * walked, only counted. */
	  if (sess0->mss6)
	    {
	      tcp_header_t *tcp0 = bng_tcp_syn_ip6 (ip0, b0->current_length);
	      if (PREDICT_FALSE (tcp0 != 0) &&
		  bng_tcp_mss_clamp (tcp0, sess0->mss6))
		counts[BNG_IPOE_ENCAP6_ERROR_MSS_CLAMPED]++;
	      else if (PREDICT_FALSE (ip6_ext_hdr (ip0->protocol)))
		counts[BNG_IPOE_ENCAP6_ERROR_MSS_EXT_HDR]++;
	    }

	  /* The downstream QoS on the owner, the handoff off it
	   * (bng_ipoe_encap.c says why; ADR 0060 points 2 to 4). */
	  if (sess0->policer[BNG_QOS_DOWN] != BNG_QOS_NO_POLICER ||
	      sess0->scheduler != BNG_QOS_NO_SCHED)
	    {
	      u16 down0 = sess0->owner;
	      if (sess0->scheduler != BNG_QOS_NO_SCHED)
		{
		  u16 port0 = bng_qos_port_owner (pm->qos, sess0->tx_sw_if_index);
		  if (port0 != BNG_QOS_NO_OWNER)
		    down0 = port0;
		}
	      if (PREDICT_FALSE (down0 != thread_index))
		{
		  owner0 = down0;
		  action0 = 4;
		  error0 = BNG_IPOE_ENCAP6_ERROR_HANDOFF;
		  goto done;
		}
	      if (sess0->policer[BNG_QOS_DOWN] != BNG_QOS_NO_POLICER &&
		  bng_qos_police (pm->qos, sess0->policer[BNG_QOS_DOWN], ip0,
				  len0, time0, 1, thread_index) ==
		    BNG_QOS_VERDICT_DROP)
		{
		  next0 = BNG_IPOE_ENCAP6_NEXT_DROP;
		  action0 = 3;
		  error0 = BNG_IPOE_ENCAP6_ERROR_POLICED;
		  goto done;
		}
	    }

	  if (PREDICT_TRUE (!(b0->flags & VNET_BUFFER_F_LOCALLY_ORIGINATED)))
	    ip0->hop_limit -= 1;

	  /* Exactly the rewrite, then the IPv6 ethertype over the last
	   * two bytes of the IPv4 one (one store, no second rewrite). */
	  vlib_buffer_advance (b0, -(word) sess0->rewrite_len);
	  {
	    u8 *l2 = vlib_buffer_get_current (b0);
	    clib_memcpy_fast (l2, sess0->rewrite, sess0->rewrite_len);
	    *(u16 *) (l2 + sess0->rewrite_len - 2) =
	      clib_host_to_net_u16 (ETHERNET_TYPE_IP6);
	  }
	  vnet_buffer (b0)->sw_if_index[VLIB_TX] = sess0->tx_sw_if_index;

	  /* The scheduler takes the finished frame (bng_ipoe_encap.c). */
	  if (sess0->scheduler != BNG_QOS_NO_SCHED)
	    {
	      if (bng_qos_enqueue (pm->qos, sess0->scheduler, b0, bi0, ip0,
				   len0, len0 + sess0->rewrite_len, 1, tsc0,
				   thread_index) == BNG_QOS_VERDICT_QUEUED)
		{
		  queued0 = 1;
		  action0 = 5;
		  error0 = BNG_IPOE_ENCAP6_ERROR_QUEUED;
		}
	      else
		{
		  next0 = BNG_IPOE_ENCAP6_NEXT_DROP;
		  action0 = 6;
		  error0 = BNG_IPOE_ENCAP6_ERROR_SCHED_LIMIT;
		}
	      goto done;
	    }
	  vlib_increment_combined_counter (&pm->tx6_counters, thread_index,
					   session_index0, 1, len0);

	done:
	  if (next0 == BNG_IPOE_ENCAP6_NEXT_DROP)
	    b0->error = node->errors[error0];

	  if (PREDICT_FALSE ((node->flags & VLIB_NODE_FLAG_TRACE) &&
			     (b0->flags & VLIB_BUFFER_IS_TRACED)))
	    {
	      bng_ipoe_encap6_trace_t *t =
		vlib_add_trace (vm, node, b0, sizeof (*t));
	      t->session_index = session_index0;
	      t->length = len0;
	      t->mtu = mtu0;
	      t->action = action0;
	    }

	  if (PREDICT_FALSE (queued0))
	    {
	      /* The scheduler's now, out of this frame. */
	      to_next -= 1;
	      n_left_to_next += 1;
	      counts[error0]++;
	      continue;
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
	  if (next0 != BNG_IPOE_ENCAP6_NEXT_DROP)
	    counts[error0]++;
	  vlib_validate_buffer_enqueue_x1 (vm, node, next_index, to_next,
					   n_left_to_next, bi0, next0);
	}
      vlib_put_next_frame (vm, node, next_index, n_left_to_next);
    }

  if (PREDICT_FALSE (ho.n))
    {
      u32 n_enq = bng_qos_handoff_flush (vm, node, pm->fq_encap6, &ho);
      counts[BNG_IPOE_ENCAP6_ERROR_HANDOFF] += n_enq;
      counts[BNG_IPOE_ENCAP6_ERROR_HANDOFF_CONGESTION] += ho.n - n_enq;
    }
  for (u32 i = 0; i < BNG_IPOE_ENCAP6_N_ERROR; i++)
    if (counts[i])
      vlib_node_increment_counter (vm, node->node_index, i, counts[i]);
  return frame->n_vectors;
}

VLIB_REGISTER_NODE (bng_ipoe_encap6_node) = {
  .name = "bng-ipoe-encap6",
  .vector_size = sizeof (u32),
  .format_trace = format_bng_ipoe_encap6_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = BNG_IPOE_ENCAP6_N_ERROR,
  .error_counters = bng_ipoe_encap6_error_counters,
  .n_next_nodes = BNG_IPOE_ENCAP6_N_NEXT,
  .next_nodes = {
    [BNG_IPOE_ENCAP6_NEXT_DROP] = "error-drop",
    [BNG_IPOE_ENCAP6_NEXT_TX] = "interface-output",
    [BNG_IPOE_ENCAP6_NEXT_ICMP_ERROR] = "ip6-icmp-error",
  },
};
