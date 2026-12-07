/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * The echo offload's generator, Context A: a process node drives the
 * timer wheel once a second and applies ADR 0032 point 7 to every
 * session whose timer fired. The only thing a worker and this code
 * share is the session's peer_seen flag, exchanged here with 0 once
 * per interval; the workers never see the timer, the counters below or
 * the frames this builds.
 *
 * The rule per tick, for a session on an active interface:
 *   the peer was seen since the last tick: the miss count and any
 *     timeout clear (the UP reports facts, the CP decides);
 *   not seen, and a request had left: one miss;
 *   the miss count reaches max_missed: the keepalive event, generation
 *     stopped, forwarding and the session kept until the control plane
 *     deletes them (TR-459 4.5.39, 4.5.40); while still silent the
 *     event repeats once per interval (a bounded repeat, no
 *     acknowledgement on the SCi);
 *   otherwise one Echo-Request carrying tx_magic (rfc1661 5.8).
 * For a session of a backup group nothing is sent, nothing is counted
 * and the state is held at zero (R-108, ADR 0032 point 8; the gate is
 * the session's group, TR-459 4.4.3, osvbng ADR 0065 point 4). A group
 * leaving backup announces every session in it with that session's
 * Echo-Request, the one frame a PPPoE session has that moves the
 * group's virtual MAC in the access network's forwarding tables: at
 * once, paced across the first interval, never as a burst (ADR 0035;
 * activate_group below).
 */

#include <vlib/vlib.h>
#include <vnet/vnet.h>

#include <bng_pppoe/bng_pppoe.h>

typedef struct
{
  vlib_frame_t *f;
  u32 *to_next;
  u32 n;
} echo_frame_t;

static void
echo_frame_flush (vlib_main_t *vm, echo_frame_t *ef)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;
  if (!ef->f)
    return;
  ef->f->n_vectors = ef->n;
  vlib_put_frame_to_node (vm, pm->intf_output_node_idx, ef->f);
  ef->f = 0;
  ef->n = 0;
}

/*
 * One Echo-Request: the session's rewrite with the PPP protocol set to
 * LCP, then code 9, a fresh Identifier (rfc1661 5.8: changed whenever
 * a valid reply was received; changing it every send satisfies that),
 * Length 8 and tx_magic, no Data. It leaves on the session's port like
 * every other frame of the session.
 */
static void
send_echo_request (vlib_main_t *vm, echo_frame_t *ef, u32 session_index)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;
  bng_pppoe_session_t *sess = pool_elt_at_index (pm->sessions, session_index);
  bng_pppoe_echo_t *echo = &pm->echoes[session_index];
  vlib_buffer_t *b;
  u32 bi;
  u8 *p;

  if (PREDICT_FALSE (vlib_buffer_alloc (vm, &bi, 1) != 1))
    return;
  b = vlib_get_buffer (vm, bi);
  p = vlib_buffer_get_current (b);
  clib_memcpy_fast (p, sess->rewrite, sess->rewrite_len);

  bng_pppoe_header_t *h =
    (bng_pppoe_header_t *) (p + sess->rewrite_len - sizeof (*h));
  h->length = clib_host_to_net_u16 (sizeof (bng_lcp_echo_t) + 2);
  h->ppp_proto = clib_host_to_net_u16 (BNG_PPP_PROTO_LCP);

  bng_lcp_echo_t *e = (bng_lcp_echo_t *) (p + sess->rewrite_len);
  e->code = BNG_LCP_ECHO_REQUEST;
  e->identifier = echo->identifier++;
  e->length = clib_host_to_net_u16 (sizeof (*e));
  e->magic = clib_host_to_net_u32 (echo->tx_magic);

  b->current_length = sess->rewrite_len + sizeof (*e);
  b->flags |= VNET_BUFFER_F_LOCALLY_ORIGINATED;
  vnet_buffer (b)->sw_if_index[VLIB_RX] = 0;
  vnet_buffer (b)->sw_if_index[VLIB_TX] = sess->tx_sw_if_index;

  if (!ef->f)
    {
      ef->f = vlib_get_frame_to_node (vm, pm->intf_output_node_idx);
      ef->to_next = vlib_frame_vector_args (ef->f);
      ef->n = 0;
    }
  ef->to_next[ef->n++] = bi;
  if (ef->n == VLIB_FRAME_SIZE)
    echo_frame_flush (vm, ef);
  echo->requests_sent++;
}

static void
rearm (u32 session_index)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;
  bng_pppoe_echo_t *echo = &pm->echoes[session_index];
  echo->timer_handle =
    tw_timer_start_1t_3w_1024sl_ov (&pm->tw, session_index, 0, echo->interval);
}

void
bng_pppoe_echo_tick (vlib_main_t *vm, u32 *expired)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;
  echo_frame_t ef = { 0 };
  u32 *si;

  vec_foreach (si, expired)
    {
      bng_pppoe_session_t *sess;
      bng_pppoe_echo_t *echo;
      u32 seen;

      /* The timer was stopped at delete; a free index here is a bug
       * worth seeing, not acting on. */
      if (PREDICT_FALSE (pool_is_free_index (pm->sessions, *si)))
	continue;
      sess = pool_elt_at_index (pm->sessions, *si);
      echo = &pm->echoes[*si];
      echo->timer_handle = ~0;

      if (bng_pppoe_group_is_backup (sess->group))
	{
	  __atomic_exchange_n (&echo->peer_seen, 0, __ATOMIC_ACQ_REL);
	  echo->missed = 0;
	  echo->timed_out = 0;
	  echo->outstanding = 0;
	  echo->announce = 0;
	  if (sess->flags & BNG_PPPOE_F_ECHO)
	    rearm (*si);
	  continue;
	}

      /*
       * An activation slot (ADR 0035): for a session whose offload is
       * off it is the one frame this plugin ever sends it, with no
       * timer after and no miss (ADR 0035 point 5); for the others it
       * is the stint's first request, taken by the rule below.
       */
      if (echo->announce)
	{
	  echo->announce = 0;
	  pm->activation_echoes++;
	  if (!(sess->flags & BNG_PPPOE_F_ECHO))
	    {
	      send_echo_request (vm, &ef, *si);
	      continue;
	    }
	}
      if (!(sess->flags & BNG_PPPOE_F_ECHO))
	continue;

      seen = __atomic_exchange_n (&echo->peer_seen, 0, __ATOMIC_ACQ_REL);
      if (seen)
	{
	  echo->missed = 0;
	  echo->timed_out = 0;
	}
      else if (echo->outstanding)
	echo->missed++;

      if (echo->missed >= echo->max_missed)
	{
	  echo->timed_out = 1;
	  echo->outstanding = 0;
	  echo->timeouts_reported++;
	  bng_pppoe_send_keepalive_event (*si);
	}
      else
	{
	  send_echo_request (vm, &ef, *si);
	  echo->outstanding = 1;
	}
      rearm (*si);
    }
  echo_frame_flush (vm, &ef);
}

/*
 * The activation announce of ADR 0035, per group. The budget per tick
 * is the larger of the group's steady-state echo rate (its sessions
 * over the interval, what the wheel sends every second forever once
 * the stint settles) and one frame (the batch the tick flushes at):
 * session k of the walk goes on tick k / budget and tick 0 is sent
 * here, so a group with one session or a few hundred announces them
 * all in the instant it activates, and a group with ten thousand at a
 * 30 s interval spreads them over the 30 s at the rate it sustains
 * anyway. Never a burst toward this thread or toward an OLT that
 * polices control traffic.
 *
 * The stint starts from zero (ADR 0032 point 8); the announce is its
 * first request, so a reply that never comes is the first miss.
 *
 * This is the process, not the barrier the binapi handler held when it
 * signalled: the pool is walked by index in slices with a yield between
 * them, adds and deletes in between are tolerated by re-checking each
 * index, and a group set backup again mid-walk ends the walk, the
 * sessions already slotted falling into the tick's backup branch.
 */
#define ACTIVATION_SLICE 4096

static void
activate_group (vlib_main_t *vm, u16 group)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;
  echo_frame_t ef = { 0 };
  u32 n_group = group < vec_len (pm->sessions_by_group) ?
		  pm->sessions_by_group[group] :
		  0;
  u32 k = 0, i = 0;

  while (i < pool_len (pm->sessions))
    {
      u32 end = clib_min (i + ACTIVATION_SLICE, pool_len (pm->sessions));
      for (; i < end; i++)
	{
	  bng_pppoe_session_t *sess;
	  bng_pppoe_echo_t *echo;
	  u32 budget, slot;

	  if (pool_is_free_index (pm->sessions, i))
	    continue;
	  sess = pool_elt_at_index (pm->sessions, i);
	  if (sess->group != group)
	    continue;
	  echo = &pm->echoes[i];

	  __atomic_exchange_n (&echo->peer_seen, 0, __ATOMIC_ACQ_REL);
	  echo->missed = 0;
	  echo->timed_out = 0;
	  echo->outstanding = 0;
	  echo->announce = 0;
	  if (echo->timer_handle != ~0)
	    {
	      tw_timer_stop_1t_3w_1024sl_ov (&pm->tw, echo->timer_handle);
	      echo->timer_handle = ~0;
	    }

	  budget = BNG_PPPOE_ACTIVATION_FLOOR;
	  if (sess->flags & BNG_PPPOE_F_ECHO)
	    budget = clib_max (budget, (n_group + echo->interval - 1) /
					 echo->interval);
	  slot = k++ / budget;
	  if (slot == 0)
	    {
	      send_echo_request (vm, &ef, i);
	      pm->activation_echoes++;
	      if (sess->flags & BNG_PPPOE_F_ECHO)
		{
		  echo->outstanding = 1;
		  rearm (i);
		}
	    }
	  else
	    {
	      echo->announce = 1;
	      echo->timer_handle =
		tw_timer_start_1t_3w_1024sl_ov (&pm->tw, i, 0, slot);
	    }
	}
      echo_frame_flush (vm, &ef);
      if (i < pool_len (pm->sessions))
	{
	  vlib_process_suspend (vm, 1e-3);
	  if (bng_pppoe_group_is_backup (group))
	    return;
	}
    }
}

static uword
bng_pppoe_echo_process (vlib_main_t *vm, vlib_node_runtime_t *rt,
			vlib_frame_t *f)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;
  while (1)
    {
      uword event_type, *event_data = 0;

      /* The wheel's tick; the guide's floor for a periodic process. */
      vlib_process_wait_for_event_or_clock (vm, 1.0);
      event_type = vlib_process_get_events (vm, &event_data);
      if (event_type == BNG_PPPOE_ECHO_EVENT_ACTIVATE)
	{
	  uword *d;
	  vec_foreach (d, event_data)
	    activate_group (vm, (u16) *d);
	}
      vec_free (event_data);

      u32 *expired =
	tw_timer_expire_timers_1t_3w_1024sl_ov (&pm->tw, vlib_time_now (vm));
      if (vec_len (expired))
	bng_pppoe_echo_tick (vm, expired);
    }
  return 0;
}

VLIB_REGISTER_NODE (bng_pppoe_echo_process_node) = {
  .function = bng_pppoe_echo_process,
  .type = VLIB_NODE_TYPE_PROCESS,
  .name = "bng-pppoe-echo-process",
};
