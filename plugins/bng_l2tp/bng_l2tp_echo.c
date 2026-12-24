/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * The offloaded LCP echo of a terminated (LNS) session, Context A:
 * bng_pppoe's generator for a session inside a tunnel (TR-459 R-106 to
 * R-108; osvbng ADR 0079 points 3 and 13). A process node drives a timer
 * wheel once a second; the one thing it shares with the workers is the
 * session's peer_seen flag, exchanged here with 0 once per interval.
 *
 * The rule per tick, for a session whose group is active:
 *   the peer was seen since the last tick: the miss count and any
 *     timeout clear;
 *   not seen, and a request had left: one miss;
 *   the miss count reaches max_missed: the keepalive event, generation
 *     stopped, forwarding and the session kept until the control plane
 *     deletes them (TR-459 4.5.39, 4.5.40: the control plane
 *     terminates); while still silent the event repeats once per
 *     interval;
 *   otherwise one Echo-Request carrying tx_magic (rfc1661 5.8).
 * For a session of a backup group nothing is sent, nothing is counted
 * and the state is held at zero (R-108). A group leaving backup starts
 * every session's stint from zero; nothing is announced, since no
 * access network learns where a tunnel's address lives from an echo.
 *
 * The request is a PPP frame of ours for the session: it goes to
 * bng-l2tp-cp-encap as a control plane's frame does and leaves with
 * the Priority bit (rfc2661 3.1). A bridged session has no echo here:
 * its link is kept alive end to end by the LNS.
 */

#include <vlib/vlib.h>
#include <vnet/vnet.h>

#include <bng_l2tp/bng_l2tp.h>
#include <bng_punt/bng_punt.h>

typedef struct
{
  vlib_frame_t *f;
  u32 *to_next;
  u32 n;
} echo_frame_t;

static void
echo_frame_flush (vlib_main_t *vm, echo_frame_t *ef)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  if (!ef->f)
    return;
  ef->f->n_vectors = ef->n;
  vlib_put_frame_to_node (vm, lm->cp_encap_node_index, ef->f);
  ef->f = 0;
  ef->n = 0;
}

/*
 * One Echo-Request from its PPP protocol field: 0xc021, code 9, a
 * fresh Identifier (rfc1661 5.8: changed whenever a valid reply was
 * received; changing it every send satisfies that), Length 8 and
 * tx_magic, no Data. Room is left in front for the headers
 * bng-l2tp-cp-encap writes.
 */
static void
send_echo_request (vlib_main_t *vm, echo_frame_t *ef, u32 session_index)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  bng_l2tp_echo_t *echo = &lm->echoes[session_index];
  bng_lcp_echo_t *e;
  vlib_buffer_t *b;
  u32 bi;
  u8 *p;

  if (PREDICT_FALSE (vlib_buffer_alloc (vm, &bi, 1) != 1))
    return;
  b = vlib_get_buffer (vm, bi);
  p = vlib_buffer_get_current (b);
  p[0] = BNG_PPP_PROTO_LCP >> 8;
  p[1] = BNG_PPP_PROTO_LCP & 0xff;
  e = (bng_lcp_echo_t *) (p + 2);
  e->code = BNG_LCP_ECHO_REQUEST;
  e->identifier = echo->identifier++;
  e->length = clib_host_to_net_u16 (sizeof (*e));
  e->magic = clib_host_to_net_u32 (echo->tx_magic);
  b->current_length = 2 + sizeof (*e);
  /* RX is local0, never ~0: a drop on the way is charged to an
   * interface that exists (plugins/CLAUDE.md, anti-patterns). */
  vnet_buffer (b)->sw_if_index[VLIB_RX] = 0;
  vnet_buffer (b)->sw_if_index[VLIB_TX] = ~0;
  vnet_buffer_punt_kind (b) = BNG_PUNT_KIND_L2TP_SESSION;
  vnet_buffer_punt_handle (b) = session_index;

  if (!ef->f)
    {
      ef->f = vlib_get_frame_to_node (vm, lm->cp_encap_node_index);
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
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  bng_l2tp_echo_t *echo = &lm->echoes[session_index];
  echo->timer_handle =
    tw_timer_start_1t_3w_1024sl_ov (&lm->tw, session_index, 0, echo->interval);
}

void
bng_l2tp_echo_tick (vlib_main_t *vm, u32 *expired)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  echo_frame_t ef = { 0 };
  u32 *si;

  vec_foreach (si, expired)
    {
      bng_l2tp_session_t *sess;
      bng_l2tp_echo_t *echo;
      u32 seen;

      /* The timer was stopped at delete; a free index here is a bug
       * worth seeing, not acting on. */
      if (PREDICT_FALSE (pool_is_free_index (lm->sessions, *si)))
	continue;
      sess = pool_elt_at_index (lm->sessions, *si);
      echo = &lm->echoes[*si];
      echo->timer_handle = ~0;
      if (!(sess->flags & BNG_L2TP_S_ECHO))
	continue;

      if (bng_l2tp_group_is_backup (sess->group))
	{
	  __atomic_exchange_n (&echo->peer_seen, 0, __ATOMIC_ACQ_REL);
	  echo->missed = 0;
	  echo->timed_out = 0;
	  echo->outstanding = 0;
	  rearm (*si);
	  continue;
	}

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
	  bng_l2tp_send_keepalive_event (*si);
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
 * A group left backup: every session of it starts its stint from zero
 * (TR-459 R-108's other half: what was not counted while backup is not
 * held against the peer now). The timers run on as they were, so the
 * first request of the stint leaves within one interval. This is the
 * process, not the barrier the handler held when it signalled: the
 * pool is walked by index in slices with a yield between them, and
 * adds and deletes in between are tolerated by re-checking each index.
 */
#define ACTIVATION_SLICE 4096

static void
activate_group (vlib_main_t *vm, u16 group)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  u32 i = 0;

  while (i < pool_len (lm->sessions))
    {
      u32 end = clib_min (i + ACTIVATION_SLICE, pool_len (lm->sessions));
      for (; i < end; i++)
	{
	  bng_l2tp_echo_t *echo;
	  if (pool_is_free_index (lm->sessions, i) ||
	      pool_elt_at_index (lm->sessions, i)->group != group)
	    continue;
	  echo = &lm->echoes[i];
	  __atomic_exchange_n (&echo->peer_seen, 0, __ATOMIC_ACQ_REL);
	  echo->missed = 0;
	  echo->timed_out = 0;
	  echo->outstanding = 0;
	}
      if (i < pool_len (lm->sessions))
	vlib_process_suspend (vm, 1e-3);
    }
}

static uword
bng_l2tp_echo_process (vlib_main_t *vm, vlib_node_runtime_t *rt,
		       vlib_frame_t *f)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  while (1)
    {
      uword event_type, *event_data = 0;

      /* The wheel's tick; the guide's floor for a periodic process. */
      vlib_process_wait_for_event_or_clock (vm, 1.0);
      event_type = vlib_process_get_events (vm, &event_data);
      if (event_type == BNG_L2TP_ECHO_EVENT_ACTIVATE)
	{
	  uword *d;
	  vec_foreach (d, event_data)
	    activate_group (vm, (u16) *d);
	}
      else if (event_type == BNG_L2TP_ECHO_EVENT_PATHS)
	{
	  /* An interface's MTU changed (bng_l2tp.c): every tunnel reads
	   * its path again, a slice at a time. */
	  for (u32 i = 0; i < pool_len (lm->tunnels); i += ACTIVATION_SLICE)
	    {
	      bng_l2tp_tunnels_restack (i, ACTIVATION_SLICE);
	      vlib_process_suspend (vm, 1e-3);
	    }
	}
      /* BNG_L2TP_ECHO_EVENT_SPREAD asks for no more than the pass. */
      vec_free (event_data);

      bng_l2tp_spread_tick (event_type == ~0);

      u32 *expired =
	tw_timer_expire_timers_1t_3w_1024sl_ov (&lm->tw, vlib_time_now (vm));
      if (vec_len (expired))
	bng_l2tp_echo_tick (vm, expired);
    }
  return 0;
}

VLIB_REGISTER_NODE (bng_l2tp_echo_process_node) = {
  .function = bng_l2tp_echo_process,
  .type = VLIB_NODE_TYPE_PROCESS,
  .name = "bng-l2tp-echo-process",
};
