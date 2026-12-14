/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * The BFD session of an IPoE subscriber, Context A (osvbng ADR 0109):
 * the state machine, the timers, the transmit, the gate, the AdminDown
 * notice of a deleted session and the node that takes what a worker
 * did not absorb. Everything here runs on the main thread, so a
 * session's state has one writer; what the workers share with it is in
 * bng_ipoe_bfd.h.
 *
 * The rules, each where its code is:
 *
 *   Passive (rfc5880 6.1, 6.8.7; ADR 0109 point 1, a recorded deviation
 *   from rfc5881 section 3): nothing is sent for a session while
 *   bfd.RemoteDiscr is zero. A Detection Time without a packet zeroes
 *   it again (6.8.1), so a session that failed is quiet until its
 *   gateway speaks.
 *
 *   Two timers a session, on one wheel: the periodic transmit,
 *   jittered per packet (6.8.7), and the Detection Time (6.8.4), which
 *   runs whenever the remote discriminator is known. A worker that
 *   absorbs a packet stores when; the detection timer reads that when
 *   it fires and runs on for the rest, so the steady state costs this
 *   thread one timer a Detection Time and one frame an interval.
 *
 *   The gate (ADR 0109 point 4; TR-459 4.4.1): for a session of a
 *   backup group nothing is sent, no Detection Time is counted and no
 *   event is raised, and a timer that fires there puts the session
 *   back to its initial values without a word. A group becoming active
 *   resumes its sessions (activation_catch_up).
 *
 *   The notice (ADR 0109 point 6; rfc5880 6.8.16): a deleted session
 *   whose gateway is listening is told AdminDown three times, from a
 *   record that outlives it by those seconds.
 */

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/ip/ip4.h>
#include <vnet/udp/udp_packet.h>
#include <vppinfra/random.h>

#include <bng_ipoe/bng_ipoe.h>

typedef struct
{
  vlib_frame_t *f;
  u32 *to_next;
  u32 n;
} bfd_frame_t;

static void
bfd_frame_flush (vlib_main_t *vm, bfd_frame_t *ef)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  if (!ef->f)
    return;
  ef->f->n_vectors = ef->n;
  vlib_put_frame_to_node (vm, pm->intf_output_node_idx, ef->f);
  ef->f = 0;
  ef->n = 0;
}

static_always_inline u64
bfd_now_us (vlib_main_t *vm)
{
  return (u64) (vlib_time_now (vm) * 1e6);
}

/*
 * The wheel runs only while something is on it. A first timer after
 * an idle stretch brings the wheel to now, so its interval counts from
 * now and not from the process's last look up to ten seconds ago, and
 * wakes the process into its fine tick.
 */
static u32
timer_start (u32 index, u32 kind, u64 ticks)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  vlib_main_t *vm = pm->vlib_main;

  if (pm->bfd_timers++ == 0)
    {
      tw_timer_expire_timers_1t_3w_1024sl_ov (&pm->bfd_tw, vlib_time_now (vm));
      vlib_process_signal_event (vm, bng_ipoe_bfd_process_node.index,
				 BNG_BFD_EVENT_WAKE, 0);
    }
  return tw_timer_start_1t_3w_1024sl_ov (&pm->bfd_tw, (index << 2) | kind, 0,
					 clib_max (ticks, 1));
}

static void
timer_stop (u32 *handle)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  if (*handle == ~0)
    return;
  tw_timer_stop_1t_3w_1024sl_ov (&pm->bfd_tw, *handle);
  *handle = ~0;
  pm->bfd_timers--;
}

/* The steady packet withdrawn: seq left odd, so every packet of the
 * session comes to this thread until one is published again. */
static void
steady_clear (bng_ipoe_bfd_t *e)
{
  if (!(e->seq & 1))
    clib_atomic_store_rel_n (&e->seq, e->seq + 1);
}

static void
steady_set (bng_ipoe_bfd_t *e, const bng_bfd_pkt_t *p)
{
  steady_clear (e);
  clib_memcpy_fast (e->steady, p, sizeof (*p));
  clib_atomic_store_rel_n (&e->seq, e->seq + 1);
}

/* rfc5880 6.8.7: the greater of bfd.DesiredMinTxInterval and
 * bfd.RemoteMinRxInterval. */
static_always_inline u32
tx_interval_us (const bng_ipoe_bfd_t *e)
{
  return clib_max (e->desired_in_use_us, e->remote_min_rx_us);
}

/* rfc5880 6.8.4, Asynchronous mode: the Detect Mult received times the
 * greater of bfd.RequiredMinRxInterval and the last received Desired
 * Min TX Interval. Demand mode of our own is never on (ADR 0109 point
 * 5), so this is the only form. */
static_always_inline u64
detection_time_us (const bng_ipoe_bfd_t *e)
{
  return (u64) e->remote_detect_mult *
	 clib_max (e->required_in_use_us, e->remote_desired_min_tx_us);
}

/*
 * The ticks to the next periodic packet (rfc5880 6.8.7): the interval
 * reduced by a random 0 to 25 percent, or by 10 to 25 percent when
 * bfd.DetectMult is 1. The draw is from the slots that keep the timer
 * inside those bounds whenever it fires. A timer of n ticks started
 * where the last one fired (early 1) is seen between n - 1 and n + 1
 * ticks later: the wheel counts from its own tick, up to one behind,
 * and the process sees the expiry at its next wake, up to one after.
 * One started anywhere else, from a received packet or a binapi call,
 * can be a further tick short (early 2).
 */
static u64
tx_ticks (const bng_ipoe_bfd_t *e, u32 interval_us, u32 early)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  u64 lo =
    ((u64) interval_us * 3 / 4 + BNG_BFD_TICK_US - 1) / BNG_BFD_TICK_US + early;
  u64 hi =
    (u64) interval_us * (e->detect_mult == 1 ? 9 : 10) / 10 / BNG_BFD_TICK_US -
    1;
  if (hi <= lo)
    return lo;
  return lo + random_u32 (&pm->bfd_seed) % (hi - lo + 1);
}

/* A timer that never fires before us microseconds have passed. */
static_always_inline u64
ticks_after (u64 us)
{
  return (us + BNG_BFD_TICK_US - 1) / BNG_BFD_TICK_US + 1;
}

/*
 * One BFD Control packet in its frame: the rewrite the session's
 * frames leave with (the group's virtual MAC as the source on a
 * grouped port, so the backup gate of osvbng ADR 0083 holds it like
 * any other), IPv4 with TTL 255 (rfc5881 section 5), UDP to 3784 from
 * the port the discriminator gives (rfc5881 section 4: one source port
 * for the life of a session, in 49152 to 65535; ADR 0109 point 4: the
 * same on every member). It bypasses the encap node and is no part of
 * the session's traffic counters. Returns 0 when there was no buffer.
 */
static int
bfd_xmit (vlib_main_t *vm, bfd_frame_t *ef, const u8 *rewrite, u8 rewrite_len,
	  u32 tx_sw_if_index, u32 src, u32 dst, u32 local_discr,
	  const bng_bfd_pkt_t *pkt)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  vlib_buffer_t *b;
  ip4_header_t *ip;
  udp_header_t *udp;
  u32 bi;
  u8 *p;

  if (PREDICT_FALSE (vlib_buffer_alloc (vm, &bi, 1) != 1))
    {
      pm->bfd_no_buffer++;
      return 0;
    }
  b = vlib_get_buffer (vm, bi);
  p = vlib_buffer_get_current (b);
  clib_memcpy_fast (p, rewrite, rewrite_len);

  ip = (ip4_header_t *) (p + rewrite_len);
  udp = (udp_header_t *) (ip + 1);
  clib_memset (ip, 0, sizeof (*ip));
  ip->ip_version_and_header_length = 0x45;
  ip->length =
    clib_host_to_net_u16 (sizeof (*ip) + sizeof (*udp) + sizeof (*pkt));
  ip->flags_and_fragment_offset = clib_host_to_net_u16 (IP4_HEADER_FLAG_DONT_FRAGMENT);
  ip->ttl = 255;
  ip->protocol = IP_PROTOCOL_UDP;
  ip->src_address.as_u32 = src;
  ip->dst_address.as_u32 = dst;
  ip->checksum = ip4_header_checksum (ip);

  udp->src_port = clib_host_to_net_u16 (BNG_BFD_SRC_PORT_MIN +
					local_discr % BNG_BFD_SRC_PORTS);
  udp->dst_port = clib_host_to_net_u16 (BNG_BFD_UDP_PORT);
  udp->length = clib_host_to_net_u16 (sizeof (*udp) + sizeof (*pkt));
  udp->checksum = 0;
  clib_memcpy_fast (udp + 1, pkt, sizeof (*pkt));

  b->current_length = rewrite_len + sizeof (*ip) + sizeof (*udp) + sizeof (*pkt);
  udp->checksum = ip4_tcp_udp_compute_checksum (vm, b, ip);
  if (udp->checksum == 0)
    udp->checksum = 0xffff;
  b->flags |= VNET_BUFFER_F_LOCALLY_ORIGINATED;
  /* Never ~0: error-drop indexes its counters by RX (plugins/CLAUDE.md). */
  vnet_buffer (b)->sw_if_index[VLIB_RX] = 0;
  vnet_buffer (b)->sw_if_index[VLIB_TX] = tx_sw_if_index;

  if (!ef->f)
    {
      ef->f = vlib_get_frame_to_node (vm, pm->intf_output_node_idx);
      ef->to_next = vlib_frame_vector_args (ef->f);
      ef->n = 0;
    }
  ef->to_next[ef->n++] = bi;
  if (ef->n == VLIB_FRAME_SIZE)
    bfd_frame_flush (vm, ef);
  return 1;
}

/*
 * The contents of a transmitted packet (rfc5880 6.8.7). Demand is
 * never set: bfd.DemandMode is 0. The C bit is set: the session runs
 * here through a control plane outage (ADR 0109 point 5). Required Min
 * Echo RX Interval is zero: no Echo packet is looped back as an Echo,
 * and the gateway is told not to send any. The intervals advertised
 * are the configured ones, whatever is in use (6.8.3). flags is Poll,
 * Final or neither, never both (6.5).
 */
static void
bfd_send (vlib_main_t *vm, bfd_frame_t *ef, bng_ipoe_bfd_t *e, u8 flags)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  bng_ipoe_session_t *sess = pool_elt_at_index (pm->sessions, e->session_index);
  bng_bfd_pkt_t p = {
    .vers_diag = (1 << 5) | e->local_diag,
    .sta_flags = (e->state << 6) | BNG_BFD_F_CPI | flags,
    .detect_mult = e->detect_mult,
    .length = sizeof (p),
    .my_discr = clib_host_to_net_u32 (e->local_discr),
    .your_discr = clib_host_to_net_u32 (e->remote_discr),
    .desired_min_tx = clib_host_to_net_u32 (e->desired_min_tx_us),
    .required_min_rx = clib_host_to_net_u32 (e->required_min_rx_us),
  };

  if (bfd_xmit (vm, ef, sess->rewrite, sess->rewrite_len, sess->tx_sw_if_index,
		e->local_ip4, sess->client_ip4, e->local_discr, &p))
    {
      e->tx_packets++;
      e->last_tx = vlib_time_now (vm);
    }
}

/* Every write of bfd.SessionState, so the count of sessions Up that
 * `show bng_ipoe groups` prints is right without walking the pool. */
static void
state_write (bng_ipoe_bfd_t *e, u8 state)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  pm->bfd_up += (state == BNG_BFD_STATE_UP) - (e->state == BNG_BFD_STATE_UP);
  e->state = state;
}

/*
 * A change of bfd.SessionState, with its reason, told to the control
 * plane unless the group is backup. bfd.LocalDiag is the reason of the
 * last change (rfc5880 4.1) and tells the gateway why the session
 * before this one failed, so it is kept through Init and cleared on
 * reaching Up.
 */
static void
state_set (bng_ipoe_bfd_t *e, u8 state, u8 diag)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  u8 old = e->state;

  if (old == state)
    return;
  state_write (e, state);
  e->local_diag = diag;
  e->last_change = vlib_time_now (pm->vlib_main);
  if (old == BNG_BFD_STATE_UP)
    e->down_count++;
  if (!bng_ipoe_group_is_backup (e->group))
    bng_ipoe_bfd_send_event (e->session_index, old);
}

/* What the gateway told us and what follows from it, back to rfc5880
 * 6.8.1's initial values; bfd.SessionState is the caller's. */
static void
remote_forget (bng_ipoe_bfd_t *e)
{
  steady_clear (e);
  timer_stop (&e->tx_timer);
  e->remote_discr = 0;
  e->remote_min_rx_us = 1;
  e->remote_demand = 0;
  e->poll = 0;
  e->repoll = 0;
  e->desired_in_use_us = e->desired_min_tx_us;
  e->required_in_use_us = e->required_min_rx_us;
  e->tx_interval_us = 0;
}

/* The session as the add made it, without a word to anyone: what a
 * backup holds, and where an activation starts from. */
static void
session_reset (bng_ipoe_bfd_t *e)
{
  remote_forget (e);
  timer_stop (&e->detect_timer);
  e->remote_state = BNG_BFD_STATE_DOWN;
  e->remote_diag = 0;
  e->remote_detect_mult = 0;
  e->remote_desired_min_tx_us = 0;
  e->resume = 0;
  state_write (e, BNG_BFD_STATE_DOWN);
  e->local_diag = BNG_BFD_DIAG_NONE;
  /* A packet queued for what the session was is not waited for: left
   * set, the flag would have every later packet dropped as limited. */
  clib_atomic_store_rel_n (&e->handed, 0);
}

/*
 * Whether periodic packets are sent (rfc5880 6.8.7): not while
 * bfd.RemoteDiscr is zero (the Passive role), not while
 * bfd.RemoteMinRxInterval is zero, and not while Demand mode is active
 * on the gateway unless a Poll Sequence of ours is running (6.8.6: its
 * D bit with both ends Up; the gateway's Demand mode is honoured
 * though we never ask for our own).
 */
static_always_inline int
periodic_ok (const bng_ipoe_bfd_t *e)
{
  if (!e->remote_discr || !e->remote_min_rx_us)
    return 0;
  if (e->remote_demand && e->state == BNG_BFD_STATE_UP &&
      e->remote_state == BNG_BFD_STATE_UP && !e->poll)
    return 0;
  return 1;
}

/*
 * The transmit timer made to agree with the session. The interval is
 * recalculated whenever either of its two values changes (rfc5880
 * 6.8.7), and a shorter one is honoured at once: the next packet goes
 * now when the new interval has already passed since the last (6.8.3).
 * A Poll Sequence rides these packets and never adds one (6.5).
 */
static void
tx_schedule (vlib_main_t *vm, bfd_frame_t *ef, bng_ipoe_bfd_t *e)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  u32 interval;
  u64 ticks, elapsed;

  if (!periodic_ok (e))
    {
      timer_stop (&e->tx_timer);
      e->tx_interval_us = 0;
      return;
    }
  interval = tx_interval_us (e);
  if (e->tx_timer != ~0 && interval == e->tx_interval_us)
    return;
  timer_stop (&e->tx_timer);
  e->tx_interval_us = interval;
  ticks = tx_ticks (e, interval, 2);
  elapsed = (u64) ((vlib_time_now (vm) - e->last_tx) / BNG_BFD_TICK);
  if (elapsed >= ticks)
    {
      bfd_send (vm, ef, e, e->poll ? BNG_BFD_F_POLL : 0);
      ticks = tx_ticks (e, interval, 2);
    }
  else
    ticks -= elapsed;
  e->tx_timer = timer_start (e - pm->bfds, BNG_BFD_TIMER_TX, ticks);
}

/* Microseconds since a packet last counted as received. The stamp can
 * be a worker's, whose clock is set to this thread's at a barrier and
 * drifts between them, so it may read a little ahead of now: that is
 * no time at all, never a wrapped difference. */
static_always_inline u64
since_rx_us (vlib_main_t *vm, const bng_ipoe_bfd_t *e)
{
  i64 since = bfd_now_us (vm) - clib_atomic_load_relax_n (&e->last_rx_us);
  return since > 0 ? since : 0;
}

/*
 * A group left backup since this session last ran (ADR 0109 point 4;
 * bng_ipoe_group_set_backup counts the activations). The session
 * starts from rfc5880 6.8.1's initial values, so nothing is sent until
 * its gateway is heard, and its first packet may resume it (bfd_rx).
 * This is done where the session is next touched, by a packet or by a
 * timer, and not by a walk of the group when the gate opens: a walk
 * leaves a moment in which a session's packet finds the gate open and
 * the session not yet offered a resume, and the gateway is answered
 * Down. Returns nonzero when it caught the session up.
 */
static int
activation_catch_up (bng_ipoe_bfd_t *e)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;

  if (e->group == BNG_IPOE_NO_GROUP ||
      e->activation == pm->activations_by_group[e->group])
    return 0;
  session_reset (e);
  e->activation = pm->activations_by_group[e->group];
  e->resume = 1;
  return 1;
}

/*
 * Whether a resume is still on offer: for one Detection Time of the
 * session's own after the activation (bfd.DetectMult times
 * bfd.RequiredMinRxInterval, the only figures this member has). After
 * it the session is plainly Down and the state machine is all there
 * is. The bound ADR 0109 gives a switchover is this time less the two
 * intervals a packet can be late by.
 */
static int
resume_offered (vlib_main_t *vm, const bng_ipoe_bfd_t *e)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;

  return e->resume && e->group != BNG_IPOE_NO_GROUP &&
	 (vlib_time_now (vm) - pm->activated_by_group[e->group]) * 1e6 <
	   (f64) e->detect_mult * e->required_min_rx_us;
}

/* The Detection Time counted from the last packet received. */
static void
detect_schedule (vlib_main_t *vm, bng_ipoe_bfd_t *e)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  u64 dt = detection_time_us (e);
  u64 since = since_rx_us (vm, e);

  timer_stop (&e->detect_timer);
  e->detect_timer = timer_start (e - pm->bfds, BNG_BFD_TIMER_DETECT,
				 ticks_after (since < dt ? dt - since : 0));
}

/*
 * Reception past the discards (rfc5880 6.8.6, from "Set bfd.RemoteDiscr"
 * on), for a packet a worker did not absorb. bfd.SessionState is never
 * AdminDown here, that state exists only in the notice of a deleted
 * session, so 6.8.6's discard for it has no case.
 */
static void
bfd_rx (vlib_main_t *vm, bfd_frame_t *ef, bng_ipoe_bfd_t *e,
	const bng_bfd_pkt_t *p)
{
  u8 was = e->state, rstate = bng_bfd_pkt_state (p);
  u8 resume = resume_offered (vm, e);
  u32 had_discr = e->remote_discr;

  e->resume = 0;
  e->remote_discr = clib_net_to_host_u32 (p->my_discr);
  e->remote_state = rstate;
  e->remote_diag = p->vers_diag & 0x1f;
  e->remote_demand = (p->sta_flags & BNG_BFD_F_DEMAND) != 0;
  e->remote_min_rx_us = clib_net_to_host_u32 (p->required_min_rx);
  e->remote_desired_min_tx_us = clib_net_to_host_u32 (p->desired_min_tx);
  e->remote_detect_mult = p->detect_mult;

  /* A Final ends the Poll Sequence we are sending (6.5), and with it
   * 6.8.3's hold on a raised Desired Min TX and a lowered Required Min
   * RX: the gateway has the new values. */
  if (e->poll && (p->sta_flags & BNG_BFD_F_FINAL))
    {
      e->poll = 0;
      /* The intervals changed again while this sequence ran, so this
       * Final may answer a Poll that carried the values before: the
       * hold stays, and a second sequence starts once a packet with
       * Final clear has been received (6.8.3, the third of its three
       * choices). */
      if (e->repoll)
	e->repoll = 2;
      else
	{
	  e->desired_in_use_us = e->desired_min_tx_us;
	  e->required_in_use_us = e->required_min_rx_us;
	}
    }
  else if (e->repoll == 2 && !(p->sta_flags & BNG_BFD_F_FINAL))
    {
      e->repoll = 0;
      e->poll = 1;
    }

  /*
   * ADR 0109 point 4's reading of rfc5880 6.8.1: the session is the
   * group's, and a member becoming active did not create it, so the
   * first packet after an activation that carries the session's own
   * discriminator in Your Discriminator (bng_bfd_check has compared
   * it) with the state Up is the session being Up, here as it was on
   * the member that was active before. The gateway sees no Down. Any
   * other first packet finds the session Down, where the activation
   * left it, and takes the state machine as written.
   */
  if (resume && p->your_discr && rstate == BNG_BFD_STATE_UP)
    state_set (e, BNG_BFD_STATE_UP, BNG_BFD_DIAG_NONE);
  else if (rstate == BNG_BFD_STATE_ADMIN_DOWN)
    {
      if (e->state != BNG_BFD_STATE_DOWN)
	state_set (e, BNG_BFD_STATE_DOWN, BNG_BFD_DIAG_NEIGHBOR_DOWN);
    }
  else if (e->state == BNG_BFD_STATE_DOWN)
    {
      if (rstate == BNG_BFD_STATE_DOWN)
	state_set (e, BNG_BFD_STATE_INIT, e->local_diag);
      else if (rstate == BNG_BFD_STATE_INIT)
	state_set (e, BNG_BFD_STATE_UP, BNG_BFD_DIAG_NONE);
    }
  else if (e->state == BNG_BFD_STATE_INIT)
    {
      if (rstate == BNG_BFD_STATE_INIT || rstate == BNG_BFD_STATE_UP)
	state_set (e, BNG_BFD_STATE_UP, BNG_BFD_DIAG_NONE);
    }
  else if (rstate == BNG_BFD_STATE_DOWN)
    state_set (e, BNG_BFD_STATE_DOWN, BNG_BFD_DIAG_NEIGHBOR_DOWN);

  /* Not discarded, so received for the Detection Time (6.8.4). */
  clib_atomic_store_relax_n (&e->last_rx_us, bfd_now_us (vm));
  detect_schedule (vm, e);

  /* What a worker may absorb from here on: this packet again, while
   * both ends are Up and it asks for nothing. */
  if (e->state == BNG_BFD_STATE_UP && rstate == BNG_BFD_STATE_UP &&
      !(p->sta_flags & (BNG_BFD_F_POLL | BNG_BFD_F_FINAL)) && !e->repoll)
    steady_set (e, p);
  else
    steady_clear (e);

  /* A Poll is answered with a Final as soon as practicable, whatever
   * the timer, the state or Demand mode (6.8.7). Otherwise a packet
   * goes now when what we send has changed: our state, or a gateway we
   * could not answer until this packet named it (6.8.7's SHOULD). */
  if (p->sta_flags & BNG_BFD_F_POLL)
    bfd_send (vm, ef, e, BNG_BFD_F_FINAL);
  else if (e->state != was || !had_discr)
    bfd_send (vm, ef, e, 0);
  tx_schedule (vm, ef, e);
}

static void
tx_expired (vlib_main_t *vm, bfd_frame_t *ef, bng_ipoe_bfd_t *e)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;

  e->tx_interval_us = 0;
  if (bng_ipoe_group_is_backup (e->group) || activation_catch_up (e) ||
      !periodic_ok (e))
    return;
  bfd_send (vm, ef, e, e->poll ? BNG_BFD_F_POLL : 0);
  e->tx_interval_us = tx_interval_us (e);
  e->tx_timer = timer_start (e - pm->bfds, BNG_BFD_TIMER_TX,
			     tx_ticks (e, e->tx_interval_us, 1));
}

static void
detect_expired (vlib_main_t *vm, bng_ipoe_bfd_t *e)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  u64 dt, since;

  if (bng_ipoe_group_is_backup (e->group))
    {
      session_reset (e);
      return;
    }
  if (activation_catch_up (e) || !e->remote_discr)
    return;
  dt = detection_time_us (e);
  since = since_rx_us (vm, e);
  if (since < dt)
    {
      e->detect_timer = timer_start (e - pm->bfds, BNG_BFD_TIMER_DETECT,
				     ticks_after (dt - since));
      return;
    }
  /*
   * A Detection Time without a packet. Init or Up becomes Down with
   * Diag 1 (rfc5880 6.8.4); in any state bfd.RemoteDiscr becomes zero
   * (6.8.1) and bfd.RemoteMinRxInterval its initial 1 (6.8.18), and
   * with no remote discriminator the Passive end sends nothing: the
   * gateway learns of the failure from its own Detection Time. The
   * state stays for as long as the IPoE session does, which 6.8.1
   * allows and which is what shows an operator a Down session.
   */
  if (e->state != BNG_BFD_STATE_DOWN)
    state_set (e, BNG_BFD_STATE_DOWN, BNG_BFD_DIAG_DETECT_EXPIRED);
  remote_forget (e);
}

static void
stint_free (bng_ipoe_bfd_stint_t *st)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  timer_stop (&st->timer);
  hash_unset (pm->bfd_stint_by_key,
	      bng_ipoe_make_key (st->encap_sw_if_index, st->client_ip4));
  pool_put (pm->bfd_stints, st);
}

/* One AdminDown with Diag 7 (rfc5880 6.8.16), then the next a second
 * later or the end. A group gone backup since the delete ends it: a
 * backup sends nothing. */
static void
stint_expired (vlib_main_t *vm, bfd_frame_t *ef, bng_ipoe_bfd_stint_t *st)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  bng_bfd_pkt_t p = {
    .vers_diag = (1 << 5) | BNG_BFD_DIAG_ADMIN_DOWN,
    .sta_flags = (BNG_BFD_STATE_ADMIN_DOWN << 6) | BNG_BFD_F_CPI,
    .detect_mult = st->detect_mult,
    .length = sizeof (p),
    .my_discr = clib_host_to_net_u32 (st->local_discr),
    .your_discr = clib_host_to_net_u32 (st->remote_discr),
    .desired_min_tx = clib_host_to_net_u32 (st->desired_min_tx_us),
    .required_min_rx = clib_host_to_net_u32 (st->required_min_rx_us),
  };

  if (bng_ipoe_group_is_backup (st->group))
    {
      stint_free (st);
      return;
    }
  bfd_xmit (vm, ef, st->rewrite, st->rewrite_len, st->tx_sw_if_index,
	    st->local_ip4, st->client_ip4, st->local_discr, &p);
  if (--st->left == 0)
    stint_free (st);
  else
    st->timer = timer_start (st - pm->bfd_stints, BNG_BFD_TIMER_STINT,
			     BNG_BFD_STINT_TICKS);
}

/*
 * The notice of a deleted session (ADR 0109 point 6). The session is
 * gone when this returns, its address and index free at once; what the
 * three frames need is copied here and sent by the process from its
 * next tick. The pool is bounded (startup.conf bfd-max-stints): past
 * it a deleted session is not told, and that is counted. A session
 * with no remote discriminator has no gateway listening and gets
 * nothing (rfc5880 6.8.7, the Passive role), nor does one of a backup
 * group.
 */
static void
stint_start (const bng_ipoe_session_t *sess, const bng_ipoe_bfd_t *e)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  bng_ipoe_bfd_stint_t *st;

  if (pool_elts (pm->bfd_stints) >= pm->bfd_max_stints)
    {
      pm->bfd_stints_refused++;
      return;
    }
  bng_ipoe_bfd_stint_end (sess->encap_sw_if_index, sess->client_ip4);
  pool_get_zero (pm->bfd_stints, st);
  clib_memcpy_fast (st->rewrite, sess->rewrite, sizeof (st->rewrite));
  st->rewrite_len = sess->rewrite_len;
  st->left = BNG_BFD_STINT_PACKETS;
  st->detect_mult = e->detect_mult;
  st->group = e->group;
  st->tx_sw_if_index = sess->tx_sw_if_index;
  st->encap_sw_if_index = sess->encap_sw_if_index;
  st->client_ip4 = sess->client_ip4;
  st->local_ip4 = e->local_ip4;
  st->local_discr = e->local_discr;
  st->remote_discr = e->remote_discr;
  st->desired_min_tx_us = e->desired_min_tx_us;
  st->required_min_rx_us = e->required_min_rx_us;
  hash_set (pm->bfd_stint_by_key,
	    bng_ipoe_make_key (st->encap_sw_if_index, st->client_ip4),
	    st - pm->bfd_stints);
  st->timer = timer_start (st - pm->bfd_stints, BNG_BFD_TIMER_STINT, 1);
  pm->bfd_stints_started++;
}

/* A re-add of the subscriber ends the notice of its last session: the
 * new one speaks for it now. */
void
bng_ipoe_bfd_stint_end (u32 encap_sw_if_index, u32 client_ip4)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  uword *p;

  if (!pool_elts (pm->bfd_stints))
    return;
  p = hash_get (pm->bfd_stint_by_key,
		bng_ipoe_make_key (encap_sw_if_index, client_ip4));
  if (p)
    stint_free (pool_elt_at_index (pm->bfd_stints, p[0]));
}

static void
bfd_free (bng_ipoe_session_t *sess)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  bng_ipoe_bfd_t *e = pool_elt_at_index (pm->bfds, sess->bfd_index);

  steady_clear (e);
  timer_stop (&e->tx_timer);
  timer_stop (&e->detect_timer);
  state_write (e, BNG_BFD_STATE_DOWN);
  hash_unset (pm->bfd_by_discr, e->local_discr);
  pool_put (pm->bfds, e);
  sess->bfd_index = BNG_IPOE_NO_BFD;
}

void
bng_ipoe_bfd_del (u32 session_index)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  bng_ipoe_session_t *sess = pool_elt_at_index (pm->sessions, session_index);
  bng_ipoe_bfd_t *e;

  if (sess->bfd_index == BNG_IPOE_NO_BFD)
    return;
  e = pool_elt_at_index (pm->bfds, sess->bfd_index);
  if (e->remote_discr && !bng_ipoe_group_is_backup (e->group))
    stint_start (sess, e);
  bfd_free (sess);
}

/*
 * What a session add must refuse before it changes anything
 * (bng_ipoe.api): BFD without a discriminator (rfc5880 6.8.1: nonzero),
 * without the address it is answered from, without an IPv4 address of
 * the subscriber (ADR 0109 point 5: IPv4 only), with a zero Detect
 * Mult (6.8.1), with an interval under the floor or over what the
 * packet's microseconds hold, or with a discriminator another session
 * holds (6.8.1: unique across the system). session_index is the
 * session the add names, ~0 for a new one.
 */
int
bng_ipoe_bfd_args_check (const bng_ipoe_session_args_t *a, u32 session_index)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  const bng_ipoe_bfd_args_t *b = &a->bfd;
  uword *p;

  if (!b->enabled)
    return 0;
  if (!b->local_discr || !b->local_ip4.as_u32 || !a->client_ip4.as_u32 ||
      !b->detect_mult)
    return VNET_API_ERROR_INVALID_VALUE;
  if (b->desired_min_tx_ms < BNG_BFD_MIN_INTERVAL_MS ||
      b->desired_min_tx_ms > BNG_BFD_MAX_INTERVAL_MS ||
      b->required_min_rx_ms < BNG_BFD_MIN_INTERVAL_MS ||
      b->required_min_rx_ms > BNG_BFD_MAX_INTERVAL_MS)
    return VNET_API_ERROR_INVALID_VALUE;
  p = hash_get (pm->bfd_by_discr, b->local_discr);
  if (p && pool_elt_at_index (pm->bfds, p[0])->session_index != session_index)
    return VNET_API_ERROR_ENTRY_ALREADY_EXISTS;
  return 0;
}

/*
 * The session's BFD made what the add describes, in the add's own
 * handler (plugins/CLAUDE.md, binapi is idempotent). The caller has
 * written the session's flag, group and answering address.
 *
 *   BFD arriving            from Down, with Diag 4 when the add says the
 *                           forwarding plane was reset (rfc5880 6.8.15)
 *   the same again          nothing, the state runs on
 *   BFD leaving             the state is removed
 *   a new discriminator or  another session to the gateway: from Down,
 *   answering address       with rfc5880 6.8.1's initial values
 *   new intervals           a Poll Sequence (6.8.3), below
 *   a new Detect Mult       in the next packet, no Poll (6.8.12)
 */
void
bng_ipoe_bfd_set (u32 session_index, const bng_ipoe_bfd_args_t *a)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  vlib_main_t *vm = pm->vlib_main;
  bng_ipoe_session_t *sess = pool_elt_at_index (pm->sessions, session_index);
  bng_ipoe_bfd_t *e;
  bfd_frame_t ef = { 0 };
  u32 desired = a->desired_min_tx_ms * 1000;
  u32 required = a->required_min_rx_ms * 1000;
  u32 index;

  if (!a->enabled)
    {
      if (sess->bfd_index != BNG_IPOE_NO_BFD)
	bfd_free (sess);
      return;
    }
  if (sess->bfd_index == BNG_IPOE_NO_BFD)
    {
      pool_get_aligned_zero (pm->bfds, e, CLIB_CACHE_LINE_BYTES);
      index = e - pm->bfds;
      vlib_validate_simple_counter (&pm->bfd_rx_counters, index);
      vlib_validate_simple_counter (&pm->bfd_drop_counters, index);
      vlib_zero_simple_counter (&pm->bfd_rx_counters, index);
      vlib_zero_simple_counter (&pm->bfd_drop_counters, index);
      e->seq = 1;
      e->session_index = session_index;
      e->tx_timer = e->detect_timer = ~0;
      e->last_change = vlib_time_now (vm);
      e->local_discr = a->local_discr;
      e->local_ip4 = a->local_ip4.as_u32;
      e->group = sess->group;
      /* Made here, not resumed here: it is level with its group. */
      if (e->group != BNG_IPOE_NO_GROUP)
	e->activation = pm->activations_by_group[e->group];
      e->detect_mult = a->detect_mult;
      e->desired_min_tx_us = desired;
      e->required_min_rx_us = required;
      session_reset (e);
      /* rfc5880 6.8.15: the forwarding plane was reset and the gateway
       * can no longer rely on what it held, so the session is Down
       * with Diag 4. Down it is already; the diagnostic rides the
       * first packets the gateway is answered with and is cleared on
       * reaching Up (state_set). An activation before the gateway is
       * heard drops it: the session is then the group's, resumed from
       * a member whose forwarding state was not lost (ADR 0109 point
       * 4). */
      if (a->forwarding_reset)
	e->local_diag = BNG_BFD_DIAG_FWD_RESET;
      hash_set (pm->bfd_by_discr, e->local_discr, index);
      sess->bfd_index = index;
      return;
    }

  e = pool_elt_at_index (pm->bfds, sess->bfd_index);
  if (e->group != sess->group)
    {
      e->group = sess->group;
      if (e->group != BNG_IPOE_NO_GROUP)
	e->activation = pm->activations_by_group[e->group];
    }
  e->detect_mult = a->detect_mult;
  if (e->local_discr != a->local_discr || e->local_ip4 != a->local_ip4.as_u32)
    {
      u8 was = e->state;
      hash_unset (pm->bfd_by_discr, e->local_discr);
      e->local_discr = a->local_discr;
      e->local_ip4 = a->local_ip4.as_u32;
      hash_set (pm->bfd_by_discr, e->local_discr, sess->bfd_index);
      e->desired_min_tx_us = desired;
      e->required_min_rx_us = required;
      session_reset (e);
      /* The session that was Up is gone by configuration, and its
       * leaving Up is told as any other is. */
      if (was != BNG_BFD_STATE_DOWN)
	{
	  state_write (e, was);
	  state_set (e, BNG_BFD_STATE_DOWN, BNG_BFD_DIAG_ADMIN_DOWN);
	}
      return;
    }
  if (desired == e->desired_min_tx_us && required == e->required_min_rx_us)
    return;

  /*
   * rfc5880 6.8.3. With no gateway heard there is nobody to poll and
   * nothing in use to protect: the values are the session's from now.
   * Otherwise a Poll Sequence starts on the periodic packets, and
   * while Up a raised Desired Min TX stays out of the transmit
   * interval, and a lowered Required Min RX out of the Detection Time,
   * until its Final; every other change is in use at once.
   */
  if (!e->remote_discr)
    {
      e->desired_min_tx_us = e->desired_in_use_us = desired;
      e->required_min_rx_us = e->required_in_use_us = required;
      return;
    }
  if (!(e->state == BNG_BFD_STATE_UP && desired > e->desired_in_use_us))
    e->desired_in_use_us = desired;
  if (!(e->state == BNG_BFD_STATE_UP && required < e->required_in_use_us))
    e->required_in_use_us = required;
  e->desired_min_tx_us = desired;
  e->required_min_rx_us = required;
  /* A change while a sequence runs waits for it to end (bfd_rx). */
  if (e->poll || e->repoll)
    e->repoll = e->poll ? 1 : 2;
  else
    e->poll = 1;
  if (bng_ipoe_group_is_backup (e->group))
    return;
  detect_schedule (vm, e);
  tx_schedule (vm, &ef, e);
  bfd_frame_flush (vm, &ef);
}

void
bng_ipoe_bfd_info (u32 session_index, bng_ipoe_bfd_info_t *info)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  bng_ipoe_session_t *sess = pool_elt_at_index (pm->sessions, session_index);
  bng_ipoe_bfd_t *e;
  u64 dt;

  clib_memset (info, 0, sizeof (*info));
  if (sess->bfd_index == BNG_IPOE_NO_BFD)
    return;
  e = pool_elt_at_index (pm->bfds, sess->bfd_index);
  info->enabled = 1;
  info->state = e->state;
  info->remote_state = e->remote_state;
  info->local_diag = e->local_diag;
  info->remote_diag = e->remote_diag;
  info->detect_mult = e->detect_mult;
  info->remote_detect_mult = e->remote_detect_mult;
  info->poll = e->poll;
  info->poll |= e->repoll != 0;
  /* Offered, or about to be at the session's next packet or timer. */
  if (e->group != BNG_IPOE_NO_GROUP && !bng_ipoe_group_is_backup (e->group) &&
      (e->resume || e->activation != pm->activations_by_group[e->group]))
    {
      bng_ipoe_bfd_t as_caught_up = *e;
      as_caught_up.resume = 1;
      info->resume = resume_offered (pm->vlib_main, &as_caught_up);
    }
  info->local_discr = e->local_discr;
  info->remote_discr = e->remote_discr;
  info->desired_min_tx_ms = e->desired_min_tx_us / 1000;
  info->required_min_rx_ms = e->required_min_rx_us / 1000;
  if (e->remote_discr)
    {
      dt = detection_time_us (e);
      info->tx_interval_us = tx_interval_us (e);
      info->detection_time_us = clib_min (dt, (u64) ~0u);
    }
  info->last_change_seconds_ago =
    (u32) (vlib_time_now (pm->vlib_main) - e->last_change);
  info->down_count = e->down_count;
  info->rx_packets =
    vlib_get_simple_counter (&pm->bfd_rx_counters, sess->bfd_index);
  info->rx_dropped =
    vlib_get_simple_counter (&pm->bfd_drop_counters, sess->bfd_index);
  info->tx_packets = e->tx_packets;
}

static const char *bfd_state_names[] = { "AdminDown", "Down", "Init", "Up" };

u8 *
format_bng_ipoe_bfd (u8 *s, va_list *args)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  u32 session_index = va_arg (*args, u32);
  bng_ipoe_session_t *sess = pool_elt_at_index (pm->sessions, session_index);
  bng_ipoe_bfd_info_t i;

  bng_ipoe_bfd_info (session_index, &i);
  s = format (s, "bfd %s diag %u, remote %s diag %u, discriminator %u remote %u",
	      bfd_state_names[i.state], i.local_diag,
	      bfd_state_names[i.remote_state], i.remote_diag, i.local_discr,
	      i.remote_discr);
  s = format (s,
	      "\n      local %U tx %u ms rx %u ms mult %u, remote mult %u, "
	      "tx interval %u us, detection %u us%s%s",
	      format_ip4_address, &sess->bfd_local_ip4, i.desired_min_tx_ms,
	      i.required_min_rx_ms, i.detect_mult, i.remote_detect_mult,
	      i.tx_interval_us, i.detection_time_us, i.poll ? ", poll" : "",
	      i.resume ? ", resuming" : "");
  s = format (s,
	      "\n      rx %lu tx %lu dropped %lu, down %u, last change %u s ago",
	      i.rx_packets, i.tx_packets, i.rx_dropped, i.down_count,
	      i.last_change_seconds_ago);
  return s;
}

/*
 * The timers that fired. Every handle is forgotten before any timer is
 * acted on: acting on one can stop another of the same session, and a
 * stop of a handle the wheel has already given back corrupts it.
 */
static void
bfd_expire (vlib_main_t *vm, u32 *expired)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  bfd_frame_t ef = { 0 };
  u32 *h;

  vec_foreach (h, expired)
    {
      u32 index = *h >> 2;
      pm->bfd_timers--;
      switch (*h & 3)
	{
	case BNG_BFD_TIMER_TX:
	  pool_elt_at_index (pm->bfds, index)->tx_timer = ~0;
	  break;
	case BNG_BFD_TIMER_DETECT:
	  pool_elt_at_index (pm->bfds, index)->detect_timer = ~0;
	  break;
	default:
	  pool_elt_at_index (pm->bfd_stints, index)->timer = ~0;
	}
    }
  vec_foreach (h, expired)
    {
      u32 index = *h >> 2;
      switch (*h & 3)
	{
	case BNG_BFD_TIMER_TX:
	  tx_expired (vm, &ef, pool_elt_at_index (pm->bfds, index));
	  break;
	case BNG_BFD_TIMER_DETECT:
	  detect_expired (vm, pool_elt_at_index (pm->bfds, index));
	  break;
	default:
	  stint_expired (vm, &ef, pool_elt_at_index (pm->bfd_stints, index));
	}
    }
  bfd_frame_flush (vm, &ef);
}

static uword
bng_ipoe_bfd_process (vlib_main_t *vm, vlib_node_runtime_t *rt, vlib_frame_t *f)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;

  while (1)
    {
      uword *event_data = 0;

      /* The one event is the wake of a first timer (timer_start). */
      vlib_process_wait_for_event_or_clock (
	vm, pm->bfd_timers ? BNG_BFD_TICK : BNG_BFD_IDLE_PERIOD);
      vlib_process_get_events (vm, &event_data);
      vec_free (event_data);

      vec_reset_length (pm->bfd_expired);
      pm->bfd_expired = tw_timer_expire_timers_vec_1t_3w_1024sl_ov (
	&pm->bfd_tw, vlib_time_now (vm), pm->bfd_expired);
      if (vec_len (pm->bfd_expired))
	bfd_expire (vm, pm->bfd_expired);
    }
  return 0;
}

VLIB_REGISTER_NODE (bng_ipoe_bfd_process_node) = {
  .function = bng_ipoe_bfd_process,
  .type = VLIB_NODE_TYPE_PROCESS,
  .name = "bng-ipoe-bfd-process",
};

/*
 * bng-ipoe-bfd-main: what bng-ipoe-bfd did not absorb, on the main
 * thread by that node's frame queue. The buffer is at the IPv4 header
 * as the worker left it, the UDP header checked there. The session is
 * looked up again, since it may have left or changed while the packet
 * was queued, and the discards are run again against what it is now.
 * Nothing is forwarded from here; every buffer is freed.
 */
typedef struct
{
  u32 session_index;
  u8 discard;
  u8 state;
  u8 previous_state;
} bng_ipoe_bfd_main_trace_t;

#define foreach_bng_ipoe_bfd_main_error                                       \
  _ (ACCEPTED, accepted, INFO, "BFD taken by the state machine")

typedef enum
{
#define _(f, n, d) BNG_IPOE_BFD_MAIN_ERROR_##f,
  foreach_bng_bfd_discard
#undef _
#define _(f, n, s, d) BNG_IPOE_BFD_MAIN_ERROR_##f,
    foreach_bng_ipoe_bfd_main_error
#undef _
      BNG_IPOE_BFD_MAIN_N_ERROR,
} bng_ipoe_bfd_main_error_t;

static vlib_error_desc_t bng_ipoe_bfd_main_error_counters[] = {
#define _(f, n, d) { #n, d, VL_COUNTER_SEVERITY_ERROR },
  foreach_bng_bfd_discard
#undef _
#define _(f, n, s, d) { #n, d, VL_COUNTER_SEVERITY_##s },
    foreach_bng_ipoe_bfd_main_error
#undef _
};

static u8 *
format_bng_ipoe_bfd_main_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  bng_ipoe_bfd_main_trace_t *t = va_arg (*args, bng_ipoe_bfd_main_trace_t *);

  if (t->discard)
    return format (s, "ipoe-bfd-main session %d: %s", (i32) t->session_index,
		   bng_ipoe_bfd_main_error_counters[t->discard - 1].desc);
  return format (s, "ipoe-bfd-main session %u: %s, was %s", t->session_index,
		 bfd_state_names[t->state], bfd_state_names[t->previous_state]);
}

VLIB_NODE_FN (bng_ipoe_bfd_main_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  u32 *from = vlib_frame_vector_args (frame);
  u32 n = frame->n_vectors;
  u32 counts[BNG_IPOE_BFD_MAIN_N_ERROR] = { 0 };
  bfd_frame_t ef = { 0 };

  for (u32 i = 0; i < n; i++)
    {
      vlib_buffer_t *b = vlib_get_buffer (vm, from[i]);
      ip4_header_t *ip = vlib_buffer_get_current (b);
      udp_header_t *udp = (udp_header_t *) ((u8 *) ip + ip4_header_bytes (ip));
      bng_bfd_pkt_t *p = (bng_bfd_pkt_t *) (udp + 1);
      bng_ipoe_session_t *sess = 0;
      bng_ipoe_bfd_t *e = 0;
      u32 session_index = ~0;
      u8 discard = BNG_BFD_OK, was = 0;

      if (bng_ipoe_session_lookup (vnet_buffer (b)->sw_if_index[VLIB_RX],
				   ip->src_address.as_u32, &session_index) == 0)
	sess = pool_elt_at_index (pm->sessions, session_index);
      /* Whatever becomes of the packet, the session it was queued for
       * may hand over its next one. */
      if (sess && (sess->flags & BNG_IPOE_F_BFD))
	{
	  e = pool_elt_at_index (pm->bfds, sess->bfd_index);
	  clib_atomic_store_rel_n (&e->handed, 0);
	  was = e->state;
	}
      if (!e || ip->dst_address.as_u32 != sess->bfd_local_ip4)
	discard = BNG_BFD_DISCARD_GONE;
      else if (bng_ipoe_group_is_backup (e->group))
	discard = BNG_BFD_DISCARD_BACKUP;
      else
	{
	  discard = bng_bfd_check (
	    ip, p, clib_net_to_host_u16 (udp->length) - sizeof (*udp),
	    e->local_discr);
	  if (!discard)
	    {
	      activation_catch_up (e);
	      was = e->state;
	    }
	}
      if (discard)
	{
	  counts[discard - 1]++;
	  if (e)
	    vlib_increment_simple_counter (&pm->bfd_drop_counters,
					   vm->thread_index, sess->bfd_index, 1);
	}
      else
	{
	  counts[BNG_IPOE_BFD_MAIN_ERROR_ACCEPTED]++;
	  vlib_increment_simple_counter (&pm->bfd_rx_counters, vm->thread_index,
					 sess->bfd_index, 1);
	  bfd_rx (vm, &ef, e, p);
	}
      if (PREDICT_FALSE ((node->flags & VLIB_NODE_FLAG_TRACE) &&
			 (b->flags & VLIB_BUFFER_IS_TRACED)))
	{
	  bng_ipoe_bfd_main_trace_t *t = vlib_add_trace (vm, node, b, sizeof (*t));
	  t->session_index = session_index;
	  t->discard = discard;
	  t->state = e ? e->state : 0;
	  t->previous_state = was;
	}
    }
  bfd_frame_flush (vm, &ef);
  vlib_buffer_free (vm, from, n);
  for (u32 i = 0; i < BNG_IPOE_BFD_MAIN_N_ERROR; i++)
    if (counts[i])
      vlib_node_increment_counter (vm, node->node_index, i, counts[i]);
  return n;
}

VLIB_REGISTER_NODE (bng_ipoe_bfd_main_node) = {
  .name = "bng-ipoe-bfd-main",
  .vector_size = sizeof (u32),
  .format_trace = format_bng_ipoe_bfd_main_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = BNG_IPOE_BFD_MAIN_N_ERROR,
  .error_counters = bng_ipoe_bfd_main_error_counters,
};

void
bng_ipoe_bfd_init (vlib_main_t *vm)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;

  pm->bfd_by_discr = hash_create (0, sizeof (uword));
  pm->bfd_stint_by_key = hash_create (0, sizeof (uword));
  pm->bfd_rx_counters.name = "bng-ipoe-bfd-rx";
  pm->bfd_drop_counters.name = "bng-ipoe-bfd-drop";
  pm->probe_counters.name = "bng-ipoe-probe";
  pm->bfd_seed = random_default_seed ();
  if (pm->bfd_max_stints == 0)
    pm->bfd_max_stints = 8192;
  tw_timer_wheel_init_1t_3w_1024sl_ov (&pm->bfd_tw, NULL, BNG_BFD_TICK, ~0);
  pm->intf_output_node_idx =
    vlib_get_node_by_name (vm, (u8 *) "interface-output")->index;
}
