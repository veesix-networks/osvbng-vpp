/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * bng-ipoe-bfd: a BFD Control packet of a session with BFD, from
 * bng-ipoe-input, which found the session by circuit and source
 * address, checked the source MAC and matched the destination address
 * and port (osvbng ADR 0109 point 2). Context B. The buffer is at the
 * IPv4 header and the session's BFD index is in the buffer's adjacency
 * slot.
 *
 * Per packet, in this order:
 *
 *   the UDP length and checksum    what ip4-local checks, the packet
 *                                  not passing it (rfc768)
 *   the session's group is backup  dropped and counted: a backup
 *                                  neither hears nor speaks BFD (ADR
 *                                  0109 point 4)
 *   the TTL and rfc5880 6.8.6's    dropped and counted per reason
 *   discards
 *   the packet equals the last     the steady state: when it arrived
 *   one the main thread accepted   is stored for the Detection Time,
 *   for an Up session              the packet is counted and freed
 *   one of the session is with     dropped and counted: the answers to
 *   the main thread already        a Poll are limited to one in flight
 *                                  (rfc5880 6.8.7)
 *   anything else                  to bng-ipoe-bfd-main on the main
 *                                  thread, by the frame queue
 *
 * Single loop: a session sends one of these a second, so a frame holds
 * packets of different sessions and nothing is gained by pairing them.
 * The only stores are into the session's worker-written line and the
 * per-thread counters.
 */

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/ip/ip4.h>
#include <vnet/udp/udp_packet.h>

#include <bng_ipoe/bng_ipoe.h>

typedef struct
{
  u32 bfd_index;
  u8 action; /* a bng_ipoe_bfd_error_t */
} bng_ipoe_bfd_trace_t;

#define foreach_bng_ipoe_bfd_error                                            \
  _ (ABSORBED, absorbed, INFO, "BFD of an Up session, unchanged, absorbed")   \
  _ (HANDED, handed, INFO, "BFD handed to the main thread")

typedef enum
{
#define _(f, n, d) BNG_IPOE_BFD_ERROR_##f,
  foreach_bng_bfd_discard
#undef _
#define _(f, n, s, d) BNG_IPOE_BFD_ERROR_##f,
    foreach_bng_ipoe_bfd_error
#undef _
      BNG_IPOE_BFD_N_ERROR,
} bng_ipoe_bfd_error_t;

static vlib_error_desc_t bng_ipoe_bfd_error_counters[] = {
#define _(f, n, d) { #n, d, VL_COUNTER_SEVERITY_ERROR },
  foreach_bng_bfd_discard
#undef _
#define _(f, n, s, d) { #n, d, VL_COUNTER_SEVERITY_##s },
    foreach_bng_ipoe_bfd_error
#undef _
};

static u8 *
format_bng_ipoe_bfd_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  bng_ipoe_bfd_trace_t *t = va_arg (*args, bng_ipoe_bfd_trace_t *);
  return format (s, "ipoe-bfd [%u]: %s", t->bfd_index,
		 bng_ipoe_bfd_error_counters[t->action].desc);
}

typedef enum
{
  BNG_IPOE_BFD_NEXT_DROP,
  BNG_IPOE_BFD_N_NEXT,
} bng_ipoe_bfd_next_t;

/*
 * Whether the packet is the steady one. The main thread publishes the
 * last packet it accepted for a session with both ends Up and neither
 * Poll nor Final set, and withdraws it on any change (seq odd). A
 * packet equal to it in all 24 bytes carries no state, discriminator,
 * interval, multiplier or bit the session has not seen, so receiving
 * it changes nothing but the Detection Time's clock. seq is read on
 * both sides of the compare, so a packet matched against a line being
 * rewritten is handed over instead.
 */
static_always_inline int
bfd_is_steady (bng_ipoe_bfd_t *e, const bng_bfd_pkt_t *p)
{
  u32 seq = clib_atomic_load_acq_n (&e->seq);
  int same;

  if (seq & 1)
    return 0;
  same = !memcmp (e->steady, p, sizeof (*p));
  CLIB_MEMORY_BARRIER ();
  return same && clib_atomic_load_acq_n (&e->seq) == seq;
}

VLIB_NODE_FN (bng_ipoe_bfd_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  clib_thread_index_t thread_index = vm->thread_index;
  u32 *from = vlib_frame_vector_args (frame);
  u32 n = frame->n_vectors;
  u32 counts[BNG_IPOE_BFD_N_ERROR] = { 0 };
  u32 drops[VLIB_FRAME_SIZE], absorbed[VLIB_FRAME_SIZE];
  u32 handed[VLIB_FRAME_SIZE], handed_bfd[VLIB_FRAME_SIZE];
  u32 n_drop = 0, n_absorbed = 0, n_handed = 0;
  u64 now_us = (u64) (vlib_time_now (vm) * 1e6);

  for (u32 i = 0; i < n; i++)
    {
      vlib_buffer_t *b = vlib_get_buffer (vm, from[i]);
      ip4_header_t *ip = vlib_buffer_get_current (b);
      udp_header_t *udp = (udp_header_t *) ((u8 *) ip + ip4_header_bytes (ip));
      bng_bfd_pkt_t *p = (bng_bfd_pkt_t *) (udp + 1);
      u32 bfd_index = vnet_buffer (b)->ip.adj_index[VLIB_TX];
      bng_ipoe_bfd_t *e = pool_elt_at_index (pm->bfds, bfd_index);
      u32 action;
      u8 discard;

      if (!bng_ipoe_udp4_valid (vm, b, ip))
	discard = BNG_BFD_DISCARD_UDP;
      else if (bng_ipoe_group_is_backup (e->group))
	discard = BNG_BFD_DISCARD_BACKUP;
      else
	discard = bng_bfd_check (
	  ip, p, clib_net_to_host_u16 (udp->length) - sizeof (*udp),
	  e->local_discr);

      if (discard)
	action = discard - 1;
      else if (bfd_is_steady (e, p))
	{
	  /* Received, for the Detection Time (rfc5880 6.8.4). */
	  clib_atomic_store_relax_n (&e->last_rx_us, now_us);
	  action = BNG_IPOE_BFD_ERROR_ABSORBED;
	}
      else if (clib_atomic_swap_acq_n (&e->handed, 1))
	action = BNG_IPOE_BFD_ERROR_LIMITED;
      else
	action = BNG_IPOE_BFD_ERROR_HANDED;

      if (PREDICT_FALSE ((node->flags & VLIB_NODE_FLAG_TRACE) &&
			 (b->flags & VLIB_BUFFER_IS_TRACED)))
	{
	  bng_ipoe_bfd_trace_t *t = vlib_add_trace (vm, node, b, sizeof (*t));
	  t->bfd_index = bfd_index;
	  t->action = action;
	}

      if (action == BNG_IPOE_BFD_ERROR_HANDED)
	{
	  handed_bfd[n_handed] = bfd_index;
	  handed[n_handed++] = from[i];
	  continue;
	}
      if (action == BNG_IPOE_BFD_ERROR_ABSORBED)
	{
	  vlib_increment_simple_counter (&pm->bfd_rx_counters, thread_index,
					 bfd_index, 1);
	  counts[action]++;
	  absorbed[n_absorbed++] = from[i];
	  continue;
	}
      /* A drop is counted once as a node error, by error-drop from
       * b->error, and once for its session. */
      vlib_increment_simple_counter (&pm->bfd_drop_counters, thread_index,
				     bfd_index, 1);
      b->error = node->errors[action];
      drops[n_drop++] = from[i];
    }

  if (n_handed)
    {
      /* Not a graph arc: the queue to the main thread's
       * bng-ipoe-bfd-main. A full queue frees what it could not take
       * (vlib's single-thread enqueue), the tail of what was offered,
       * and those sessions are free to hand over again. */
      u32 n_enq = vlib_buffer_enqueue_to_single_thread (vm, node, pm->bfd_fq,
							handed, 0, n_handed);
      counts[BNG_IPOE_BFD_ERROR_HANDED] += n_enq;
      counts[BNG_IPOE_BFD_ERROR_CONGESTION] += n_handed - n_enq;
      for (u32 i = n_enq; i < n_handed; i++)
	{
	  bng_ipoe_bfd_t *e = pool_elt_at_index (pm->bfds, handed_bfd[i]);
	  clib_atomic_store_rel_n (&e->handed, 0);
	  vlib_increment_simple_counter (&pm->bfd_drop_counters, thread_index,
					 handed_bfd[i], 1);
	}
    }
  if (n_absorbed)
    vlib_buffer_free (vm, absorbed, n_absorbed);
  if (n_drop)
    vlib_buffer_enqueue_to_single_next (vm, node, drops,
					BNG_IPOE_BFD_NEXT_DROP, n_drop);
  for (u32 i = 0; i < BNG_IPOE_BFD_N_ERROR; i++)
    if (counts[i])
      vlib_node_increment_counter (vm, node->node_index, i, counts[i]);
  return n;
}

VLIB_REGISTER_NODE (bng_ipoe_bfd_node) = {
  .name = "bng-ipoe-bfd",
  .vector_size = sizeof (u32),
  .format_trace = format_bng_ipoe_bfd_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = BNG_IPOE_BFD_N_ERROR,
  .error_counters = bng_ipoe_bfd_error_counters,
  .n_next_nodes = BNG_IPOE_BFD_N_NEXT,
  .next_nodes = {
    [BNG_IPOE_BFD_NEXT_DROP] = "error-drop",
  },
};
