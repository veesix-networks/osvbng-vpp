/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * One L2TP tunnel's calls spread over the workers at receive (osvbng
 * ADR 0131), for a port whose card does not deliver each call to its
 * bucket's worker: a card with no rule that reads the session id, a tag
 * stack the card does not read past, a port with no card behind it.
 *
 * bng-l2tp-spread is a feature of the port's receive arc, ahead of
 * ethernet-input, so the worker a tunnel arrives on pays the receive,
 * this node and the hand-off for a frame and the call's worker pays the
 * rest. It reads the Ethernet header, up to two tags, the outer IP
 * header, the UDP port and the session id, and needs no table for the
 * worker: the bucket is in the id.
 *
 * The worker a tunnel arrives on is given none of the port's calls. It
 * is the one that every call depends on, so a call of its own that
 * grows (one subscriber's long download) would take the clocks the
 * others' frames are shared out with, and all of them would lose. That
 * holds while such workers are few, a quarter of them at most: past
 * that, tunnels enough arrive on enough workers for each to front a
 * part, and sparing them would leave the calls to the few others. The
 * port's own map (bng_l2tp_port_t) says which workers its calls are
 * on; bng-l2tp-input works a frame from such a port where it is.
 *
 * Only a frame for a local tunnel address is touched. A UDP flow of a
 * subscriber's own to port 1701 has payload where the ids are, and
 * moving it by that would reorder it.
 *
 * The node costs a port that needs it nothing it was not paying, and
 * one that does not need it a header read a frame, so it runs only
 * where calls arrive off their worker: bng-l2tp-input counts those a
 * port and bng-l2tp-spread-process turns the node on.
 */

#include <vlib/vlib.h>
#include <vlib/stats/stats.h>
#include <vnet/vnet.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/feature/feature.h>
#include <vnet/bonding/node.h>

#include <bng_l2tp/bng_l2tp.h>

typedef struct
{
  u16 session_id;
  u16 thread;
} bng_l2tp_spread_trace_t;

#ifndef CLIB_MARCH_VARIANT
static u8 *
format_bng_l2tp_spread_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  bng_l2tp_spread_trace_t *t = va_arg (*args, bng_l2tp_spread_trace_t *);
  return format (s, "l2tp-spread session id %u to thread %u", t->session_id,
		 t->thread);
}
#endif

#define foreach_bng_l2tp_spread_error                                         \
  _ (SPREAD, spread, INFO, "frames handed to their call's worker")            \
  _ (CONGESTION, congestion, ERROR,                                           \
     "frames dropped, the call's worker's frame queue is full")

typedef enum
{
#define _(sym, name, sev, str) BNG_L2TP_SPREAD_ERROR_##sym,
  foreach_bng_l2tp_spread_error
#undef _
    BNG_L2TP_SPREAD_N_ERROR,
} bng_l2tp_spread_error_t;

#ifndef CLIB_MARCH_VARIANT
static vlib_error_desc_t bng_l2tp_spread_error_counters[] = {
#define _(sym, name, sev, str) { #name, str, VL_COUNTER_SEVERITY_##sev },
  foreach_bng_l2tp_spread_error
#undef _
};
#endif

/* Whether tunnels end at an outer destination address. The last one
 * found is remembered across the vector: a port has a tunnel or a few. */
static_always_inline int
spread_is_local (bng_l2tp_main_t *lm, const ip46_address_t *dst,
		 ip46_address_t *last)
{
  bng_l2tp_local_t *l;

  if (PREDICT_TRUE (ip46_address_is_equal (dst, last)))
    return 1;
  vec_foreach (l, lm->locals)
    if (ip46_address_is_equal (&l->address, dst))
      {
	*last = *dst;
	return 1;
      }
  return 0;
}

/* The session id of a data message for a local tunnel address, 0 for
 * any other frame. d is the Ethernet header, len what the buffer holds;
 * offset is where in the frame it was over IPv4, which is what a card
 * with a rule a call has to be told, and 0 over IPv6. */
static_always_inline u16
spread_session_id (bng_l2tp_main_t *lm, const u8 *d, u32 len,
		   ip46_address_t *last, u16 *offset)
{
  const u16 *type = &((const ethernet_header_t *) d)->type;
  const udp_header_t *udp;
  ip46_address_t dst;
  const u8 *h, *l;

  for (int tags = 0; tags < 2; tags++)
    {
      if (*type != clib_host_to_net_u16 (ETHERNET_TYPE_VLAN) &&
	  *type != clib_host_to_net_u16 (ETHERNET_TYPE_DOT1AD) &&
	  *type != clib_host_to_net_u16 (ETHERNET_TYPE_VLAN_9100) &&
	  *type != clib_host_to_net_u16 (ETHERNET_TYPE_VLAN_9200))
	break;
      type += 2;
    }
  h = (const u8 *) (type + 1);
  if (*type == clib_host_to_net_u16 (ETHERNET_TYPE_IP4))
    {
      const ip4_header_t *ip = (const ip4_header_t *) h;
      /* the UDP header and the longer of the two id layouts */
      if (h + sizeof (*ip) + sizeof (*udp) + 8 > d + len ||
	  ip->ip_version_and_header_length != 0x45 ||
	  ip->protocol != IP_PROTOCOL_UDP || ip4_is_fragment (ip))
	return 0;
      ip46_address_set_ip4 (&dst, &ip->dst_address);
      udp = (const udp_header_t *) (ip + 1);
    }
  else if (*type == clib_host_to_net_u16 (ETHERNET_TYPE_IP6))
    {
      const ip6_header_t *ip = (const ip6_header_t *) h;
      if (h + sizeof (*ip) + sizeof (*udp) + 8 > d + len ||
	  ip->protocol != IP_PROTOCOL_UDP)
	return 0;
      dst.ip6 = ip->dst_address;
      udp = (const udp_header_t *) (ip + 1);
    }
  else
    return 0;
  if (udp->dst_port != clib_host_to_net_u16 (BNG_L2TP_UDP_PORT))
    return 0;
  l = (const u8 *) (udp + 1);
  /* control, and anything that is not version 2, is not spread */
  if ((l[0] & (BNG_L2TP_F_T >> 8)) || (l[1] & BNG_L2TP_VER_MASK) != BNG_L2TP_VER)
    return 0;
  if (!spread_is_local (lm, &dst, last))
    return 0;
  l += (l[0] & (BNG_L2TP_F_L >> 8)) ? 6 : 4;
  *offset = *type == clib_host_to_net_u16 (ETHERNET_TYPE_IP4) ? l - d : 0;
  return clib_net_to_host_u16 (*(const u16 *) l);
}

VLIB_NODE_FN (bng_l2tp_spread_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  clib_thread_index_t thread_index = vm->thread_index;
  u32 *from = vlib_frame_vector_args (frame);
  u32 n_left = frame->n_vectors;
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b = bufs;
  u32 stay[VLIB_FRAME_SIZE], n_stay = 0;
  u16 nexts[VLIB_FRAME_SIZE];
  bng_qos_handoff_t ho = { .n = 0 };
  ip46_address_t last;
  u32 *off = lm->per_thread[thread_index].off_worker;
  u32 *delivered = lm->per_thread[thread_index].delivered;
  u16 *sid_offset = lm->per_thread[thread_index].sid_offset;
  const bng_l2tp_port_t *p = 0;
  u32 port = ~0;
  int spared = 0;

  /* no address a tunnel ends at */
  clib_memset (&last, 0xff, sizeof (last));
  vlib_get_buffers (vm, from, bufs, n_left);

  while (n_left > 0)
    {
      vlib_buffer_t *b0 = b[0];
      u16 sid0, t0 = 0, offset0 = 0;

      if (PREDICT_TRUE (n_left >= 5))
	{
	  vlib_prefetch_buffer_header (b[4], LOAD);
	  CLIB_PREFETCH (b[4]->data, 2 * CLIB_CACHE_LINE_BYTES, LOAD);
	}
      sid0 = spread_session_id (lm, vlib_buffer_get_current (b0),
				b0->current_length, &last, &offset0);
      if (sid0)
	{
	  u32 port0 = vnet_buffer (b0)->sw_if_index[VLIB_RX];
	  int here0;

	  if (PREDICT_FALSE (port0 != port))
	    {
	      port = port0;
	      p = vec_elt_at_index (lm->ports, port);
	      spared = clib_bitmap_get (p->spared, thread_index);
	    }
	  /* Delivered by the card (it reads some tag stacks and not
	   * others): on the call's worker already. A worker that is
	   * spared gives those up too, which says nothing of the card. */
	  here0 = lm->slot_thread[sid0 >> 8] == thread_index ||
		  lm->bucket_thread[sid0 >> BNG_L2TP_BUCKET_SHIFT] ==
		    thread_index;
	  if (!here0 || spared)
	    t0 = p->slot_thread[sid0 >> 8];
	  if (here0)
	    delivered[port] += !spared;
	  else
	    {
	      off[port]++;
	      sid_offset[port] = offset0;
	      /* The port's card is told where the id is at once and not at
	       * the next second: until it has its rules one worker hands
	       * out every call, and loses what is over its rate. */
	      if (PREDICT_FALSE (p->sid_offset == 0 && offset0 &&
				 lm->card_offset &&
				 off[port] % BNG_L2TP_SPREAD_ON == 0))
		vlib_process_signal_event_mt (vm,
					      bng_l2tp_echo_process_node.index,
					      BNG_L2TP_ECHO_EVENT_SPREAD, 0);
	    }
	}
      if (t0 != 0 && t0 != thread_index)
	{
	  ho.bi[ho.n] = from[0];
	  ho.ti[ho.n] = t0;
	  ho.n++;
	  if (PREDICT_FALSE (b0->flags & VLIB_BUFFER_IS_TRACED))
	    {
	      bng_l2tp_spread_trace_t *t =
		vlib_add_trace (vm, node, b0, sizeof (*t));
	      t->session_id = sid0;
	      t->thread = t0;
	    }
	}
      else
	{
	  vnet_feature_next_u16 (&nexts[n_stay], b0);
	  stay[n_stay++] = from[0];
	}
      from += 1;
      b += 1;
      n_left -= 1;
    }

  if (n_stay)
    vlib_buffer_enqueue_to_next (vm, node, stay, nexts, n_stay);
  if (ho.n)
    {
      u32 n_enq = bng_qos_handoff_flush (vm, node, lm->fq_spread, &ho);
      vlib_node_increment_counter (vm, node->node_index,
				   BNG_L2TP_SPREAD_ERROR_SPREAD, n_enq);
      if (PREDICT_FALSE (n_enq < ho.n))
	vlib_node_increment_counter (vm, node->node_index,
				     BNG_L2TP_SPREAD_ERROR_CONGESTION,
				     ho.n - n_enq);
    }
  return frame->n_vectors;
}

/* The call's worker's end of the hand-off: to ethernet-input, and not
 * along the arc the frame was taken off. Its place there is an index of
 * the port's feature configuration, which any change of the port's
 * features frees while the frame is in the ring; a worker that resumed
 * from one so freed ended VPP. Nothing on the arc behind this node has
 * a call's data message to work on. */
VLIB_NODE_FN (bng_l2tp_spread_handoff_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  u32 *from = vlib_frame_vector_args (frame);
  u32 n = frame->n_vectors;
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b = bufs;

  /* The Ethernet header is on the core that received it. */
  vlib_get_buffers (vm, from, bufs, n);
  for (u32 i = 0; i < n; i++)
    {
      vlib_prefetch_buffer_header (b[i], LOAD);
      CLIB_PREFETCH (b[i]->data, CLIB_CACHE_LINE_BYTES, LOAD);
    }
  vlib_buffer_enqueue_to_single_next (vm, node, from, 0, n);
  return n;
}

#ifndef CLIB_MARCH_VARIANT
VLIB_REGISTER_NODE (bng_l2tp_spread_node) = {
  .name = "bng-l2tp-spread",
  .vector_size = sizeof (u32),
  .format_trace = format_bng_l2tp_spread_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = BNG_L2TP_SPREAD_N_ERROR,
  .error_counters = bng_l2tp_spread_error_counters,
};

VLIB_REGISTER_NODE (bng_l2tp_spread_handoff_node) = {
  .name = "bng-l2tp-spread-handoff",
  .vector_size = sizeof (u32),
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_next_nodes = 1,
  .next_nodes = { [0] = "ethernet-input" },
};

VNET_FEATURE_INIT (bng_l2tp_spread_feature, static) = {
  .arc_name = "device-input",
  .node_name = "bng-l2tp-spread",
  /* Behind bond-input, which makes a member's frame the aggregate's: what
   * is handed over from here goes straight to ethernet-input. */
  .runs_after = VNET_FEATURES ("bond-input"),
  .runs_before = VNET_FEATURES ("ethernet-input"),
};

/* A port's calls on every worker but those its tunnels arrive on, while
 * those are no more than a quarter of three or more (one, up to seven
 * workers); otherwise a call keeps its own. 1 when the map changed. */
static int
port_map (bng_l2tp_main_t *lm, bng_l2tp_port_t *p)
{
  u32 n = vlib_num_workers (), n_free = 0;
  u16 free_threads[256], was[256];

  clib_memcpy (was, p->slot_thread, sizeof (was));
  clib_bitmap_free (p->spared);
  if (n >= 3 && clib_bitmap_count_set_bits (p->arrives_on) <=
		  clib_max (1, n / 4))
    p->spared = clib_bitmap_dup (p->arrives_on);
  for (u32 t = 1; t <= n && n_free < ARRAY_LEN (free_threads); t++)
    if (!clib_bitmap_get (p->spared, t))
      free_threads[n_free++] = t;
  for (u32 i = 0; i < ARRAY_LEN (p->slot_thread); i++)
    p->slot_thread[i] = i >> (BNG_L2TP_BUCKET_SHIFT - 8) == 0 ? 0 :
			p->spared ? free_threads[i % n_free] :
				    lm->slot_thread[i];
  return clib_memcmp (was, p->slot_thread, sizeof (was)) != 0;
}

/* The node on the receive arc of a port, or of each member of an
 * aggregate, whose frames are received there; those that have it keep
 * it. The barrier is held. */
static void
spread_arc (bng_l2tp_main_t *lm, u32 sw_if_index, int on)
{
  bond_if_t *bif = bond_get_bond_if_by_sw_if_index (sw_if_index);
  u32 *devices = 0, *device;

  if (bif)
    devices = vec_dup (bif->members);
  else
    vec_add1 (devices, sw_if_index);
  vec_foreach (device, devices)
    if (lm->ports[*device].on_arc != on &&
	vnet_feature_enable_disable ("device-input", "bng-l2tp-spread",
				     *device, on, 0, 0) == 0)
      {
	bng_l2tp_port_t *d = vec_elt_at_index (lm->ports, *device);
	d->on_arc = on;
	/* a value in the statistics segment, as dpdk's are (patch 0028) */
	if (d->said == 0)
	  d->said =
	    vlib_stats_add_gauge ("/receive-spread/%u/software-l2tp", *device);
	if (d->said != CLIB_U32_MAX)
	  vlib_stats_set_gauge (d->said, on);
      }
  vec_free (devices);
}

/* The port's receive arc gains the node, or its map follows the workers
 * its tunnels arrive on. The arc and the map are the workers' to read,
 * so the barrier is held; a port changes once a tunnel's path does, not
 * per packet or session. A call whose worker changes has the frames
 * already queued behind its old one overtaken for the length of that
 * queue, once. */
static void
spread_port (bng_l2tp_main_t *lm, u32 sw_if_index, clib_bitmap_t *on)
{
  bng_l2tp_port_t *p = vec_elt_at_index (lm->ports, sw_if_index);
  int moved, was = p->spread;

  vlib_worker_thread_barrier_sync (lm->vlib_main);
  clib_bitmap_free (p->arrives_on);
  p->arrives_on = clib_bitmap_dup (on);
  moved = port_map (lm, p);
  spread_arc (lm, sw_if_index, 1);
  p->spread = 1;
  vlib_worker_thread_barrier_release (lm->vlib_main);
  if (!was)
    vlib_log_notice (lm->log_class,
		     "%U: an L2TP tunnel arrives on one worker (thread %U); "
		     "its calls are spread over the workers at receive",
		     format_vnet_sw_if_index_name, lm->vnet_main, sw_if_index,
		     format_bitmap_list, on);
  else if (moved)
    vlib_log_info (lm->log_class, "%U: L2TP tunnels now arrive on thread %U",
		   format_vnet_sw_if_index_name, lm->vnet_main, sw_if_index,
		   format_bitmap_list, on);
}

/* Every interface has its entries before a frame of it is received. */
static void
spread_interface (bng_l2tp_main_t *lm, u32 sw_if_index)
{
  vec_validate (lm->ports, sw_if_index);
  lm->ports[sw_if_index].port =
    vnet_get_sup_sw_interface (lm->vnet_main, sw_if_index)->sw_if_index;
  for (u32 t = 0; t < vec_len (lm->per_thread); t++)
    {
      vec_validate (lm->per_thread[t].off_worker, sw_if_index);
      vec_validate (lm->per_thread[t].off_worker_was, sw_if_index);
      vec_validate (lm->per_thread[t].delivered, sw_if_index);
      vec_validate (lm->per_thread[t].delivered_was, sw_if_index);
      vec_validate (lm->per_thread[t].sid_offset, sw_if_index);
    }
}

static walk_rc_t
spread_interface_walk (vnet_main_t *vnm, vnet_sw_interface_t *si, void *arg)
{
  spread_interface (&bng_l2tp_main, si->sw_if_index);
  return WALK_CONTINUE;
}

/* At main loop entry, once the per thread data is there. Every worker a
 * tunnel arrives on writes a call's worker's ring, so it is sized by its
 * writers as bng-pppoe-spread's is: 64 a worker, 1024 at most. */
void
bng_l2tp_spread_enter (void)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  lm->fq_spread = vlib_frame_queue_main_init (
    bng_l2tp_spread_handoff_node.index,
    clib_min (1024, max_pow2 (64 * clib_max (1, vlib_num_workers ()))));
  vnet_sw_interface_walk (lm->vnet_main, spread_interface_walk, 0);
}

/* An index given again is another interface: its spread went with the
 * interface that had it. */
static clib_error_t *
spread_interface_add_del (vnet_main_t *vnm, u32 sw_if_index, u32 is_add)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;

  if (vec_len (lm->per_thread) == 0)
    return 0;
  vlib_worker_thread_barrier_sync (lm->vlib_main);
  if (is_add)
    spread_interface (lm, sw_if_index);
  else if (sw_if_index < vec_len (lm->ports))
    {
      clib_bitmap_free (lm->ports[sw_if_index].arrives_on);
      clib_bitmap_free (lm->ports[sw_if_index].spared);
      vec_free (lm->ports[sw_if_index].idle);
      clib_memset (&lm->ports[sw_if_index], 0, sizeof (lm->ports[0]));
    }
  vlib_worker_thread_barrier_release (lm->vlib_main);
  return 0;
}

VNET_SW_INTERFACE_ADD_DEL_FUNCTION (spread_interface_add_del);

/* Seconds without a message off its worker after which a tunnel no longer
 * arrives there, longer than a flow's pause. */
#define SPREAD_IDLE_SECS 30

/* The card delivers every call itself now (its rules were made after the
 * calls came, or the tunnels moved to tags it reads): the node leaves
 * the port's arc. */
static void
spread_port_off (bng_l2tp_main_t *lm, u32 sw_if_index)
{
  bng_l2tp_port_t *p = vec_elt_at_index (lm->ports, sw_if_index);

  vlib_worker_thread_barrier_sync (lm->vlib_main);
  spread_arc (lm, sw_if_index, 0);
  p->spread = 0;
  p->delivered_secs = 0;
  clib_bitmap_free (p->arrives_on);
  clib_bitmap_free (p->spared);
  vec_free (p->idle);
  vlib_worker_thread_barrier_release (lm->vlib_main);
  vlib_log_notice (lm->log_class,
		   "%U: its card delivers every L2TP call to its worker; the "
		   "spread at receive is off",
		   format_vnet_sw_if_index_name, lm->vnet_main, sw_if_index);
}

/* An aggregate already spread whose members changed: bng-l2tp-input takes
 * the aggregate's word for it and hands nothing off, so nothing else
 * would ever say that one that joined has not the node. */
static void
spread_members (bng_l2tp_main_t *lm, u32 sw_if_index)
{
  bond_if_t *bif = bond_get_bond_if_by_sw_if_index (sw_if_index);
  u32 *member;
  int missing = 0;

  if (!bif)
    return;
  vec_foreach (member, bif->members)
    missing |= !lm->ports[*member].on_arc;
  if (!missing)
    return;
  vlib_worker_thread_barrier_sync (lm->vlib_main);
  spread_arc (lm, sw_if_index, 1);
  vlib_worker_thread_barrier_release (lm->vlib_main);
}

/* The cards of a port, or of an aggregate's members, told where in a
 * frame the session id is. The workers run meanwhile: a card may make two
 * thousand rules here, and an 82599 has to see its rings read to make its
 * first (dpdk patch 0029). Its rules are the main thread's alone. */
static void
spread_card_offset (bng_l2tp_main_t *lm, u32 sw_if_index, u32 offset)
{
  bond_if_t *bif = bond_get_bond_if_by_sw_if_index (sw_if_index);
  u32 *member;

  if (bif)
    vec_foreach (member, bif->members)
      lm->card_offset (*member, offset);
  else
    lm->card_offset (sw_if_index, offset);
}

/* From the plugin's process, once a second and when a worker says that
 * calls arrive off theirs. */
void
bng_l2tp_spread_tick (int is_second)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;

  for (u32 i = 0; i < vec_len (lm->ports); i++)
    {
      bng_l2tp_port_t *p = vec_elt_at_index (lm->ports, i);
      clib_bitmap_t *on = 0;
      u32 n_off = 0, n_delivered = 0, n_most = 0, offset = 0;
      int changed = 0;

      for (u32 t = 0; t < vec_len (lm->per_thread); t++)
	{
	  bng_l2tp_per_thread_t *pt = lm->per_thread + t;
	  u32 now, n;
	  int was = clib_bitmap_get (p->arrives_on, t), is;

	  if (i >= vec_len (pt->off_worker))
	    continue;
	  now = clib_atomic_load_relax_n (&pt->off_worker[i]);
	  n = now - pt->off_worker_was[i];
	  pt->off_worker_was[i] = now;
	  n_off += n;
	  if (n > n_most)
	    {
	      n_most = n;
	      offset = pt->sid_offset[i];
	    }
	  now = clib_atomic_load_relax_n (&pt->delivered[i]);
	  n_delivered += now - pt->delivered_was[i];
	  pt->delivered_was[i] = now;
	  if (n == 0 && !was)
	    continue;
	  vec_validate (p->idle, t);
	  if (n >= BNG_L2TP_SPREAD_ON || (was && n))
	    p->idle[t] = 0;
	  else if (is_second && p->idle[t] < SPREAD_IDLE_SECS)
	    p->idle[t]++;
	  is = was ? p->idle[t] < SPREAD_IDLE_SECS : n >= BNG_L2TP_SPREAD_ON;
	  if (is)
	    on = clib_bitmap_set (on, t, 1);
	  changed |= is != was;
	}
      /* A port that has gone quiet keeps what it had: forgotten, its
       * tunnels would come back to a worker that takes calls again, and
       * a second of them at a rate is lost there. */
      if (changed && !clib_bitmap_is_zero (on))
	spread_port (lm, i, on);
      clib_bitmap_free (on);
      /* The port's card may take a rule a call, once it is told where
       * the id is: in the frames of the busiest tunnel, as they were a
       * moment ago. One card has one such place, so what it was told
       * stands while it delivers more than it leaves. */
      if (p->spread && n_most >= BNG_L2TP_SPREAD_ON && offset &&
	  p->sid_offset != offset && lm->card_offset &&
	  (p->sid_offset == 0 || n_delivered < n_off))
	{
	  p->sid_offset = offset;
	  spread_card_offset (lm, i, offset);
	}
      if (!p->spread)
	continue;
      spread_members (lm, i);
      if (n_off)
	p->delivered_secs = 0;
      else if (n_delivered && is_second &&
	       ++p->delivered_secs >= SPREAD_IDLE_SECS)
	spread_port_off (lm, i);
    }
}
#endif
