/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * A session's frames steered to its owner by the card (osvbng ADR 0119).
 *
 * No card hashes inside PPPoE, so everything a port receives from PPPoE
 * subscribers lands on one receive queue, and the worker polling it
 * receives every frame before bng-pppoe-input can hand it to the
 * session's owner: the port's upstream is bounded by what one worker
 * receives. Every card reads the Ethernet header, though, and a card
 * with flow rules takes one that matches a source MAC and names a
 * queue. A session's rule names the queue its owner polls, so its
 * frames arrive where they are worked: no worker receives for another
 * and nothing is handed off.
 *
 * The rule is an aid, never the mechanism. bng-pppoe-input hands a
 * frame that arrived off its owner to the owner whatever put it there,
 * so a session whose rule is not in the card yet, a port whose card
 * refuses the rule (the first refusal is remembered and the port is
 * not asked again), a port that is an aggregate, an owner that polls
 * no queue of the port and a rule naming the queue of an owner that
 * has since moved are all forwarded correctly, one hop slower.
 *
 * A rule is a client MAC's on a port, not a session's: two sessions of
 * one MAC there (a CPE with two sessions, one MAC behind two circuits)
 * share the first one's rule, and the second is handed off when its
 * owner differs.
 *
 * A card takes some 0.2 ms to install or remove a rule (ConnectX-5,
 * measured), and the session add and delete run under the barrier,
 * where that time would be every worker's: a thousand sessions leaving
 * together held frames 16 ms. So the handlers only queue what they
 * want and the process below asks the card, on the main thread with
 * the workers running. The card's rule table is the driver's and no
 * worker reads ours.
 */

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/flow/flow.h>
#include <vnet/interface/rx_queue_funcs.h>

#include <bng_pppoe/bng_pppoe.h>

#define BNG_PPPOE_STEER_NO_FLOW (~0u)
/* Requests served between two yields of the main thread: about 5 ms of
 * the card's time, so a burst of sessions does not hold the binary API
 * behind it. */
#define BNG_PPPOE_STEER_BATCH 16

static u64
steer_key (u32 hw_if_index, const u8 *mac)
{
  u64 k = (u64) hw_if_index << 48;
  for (int i = 0; i < 6; i++)
    k |= (u64) mac[i] << (8 * (5 - i));
  return k;
}

/* The key of a session's rule, 0 for a session that asks for none: one
 * with no owner chosen, or on a port whose index the key cannot hold. */
static u64
steer_key_of (const bng_pppoe_session_t *sess)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;
  vnet_hw_interface_t *hw;

  if (sess->owner == 0)
    return 0;
  hw = vnet_get_sup_hw_interface (pm->vnet_main, sess->encap_sw_if_index);
  if (hw->hw_if_index > 0xffff)
    return 0;
  /* The client's MAC is the downstream rewrite's destination. */
  return steer_key (hw->hw_if_index, sess->rewrite);
}

static void
steer_request (u64 key, u16 owner, u8 is_add)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;
  bng_pppoe_steer_request_t *r;

  if (key == 0)
    return;
  vec_add2 (pm->steer_requests, r, 1);
  r->key = key;
  r->owner = owner;
  r->is_add = is_add;
  vlib_process_signal_event (pm->vlib_main, bng_pppoe_steer_process_node.index,
			     0, 0);
}

void
bng_pppoe_steer_add (const bng_pppoe_session_t *sess)
{
  steer_request (steer_key_of (sess), sess->owner, 1);
}

void
bng_pppoe_steer_del (const bng_pppoe_session_t *sess)
{
  steer_request (steer_key_of (sess), sess->owner, 0);
}

/* The queue of the port that the owner polls. A port has at most one
 * queue a worker; an owner outside the port's queues has none. */
static int
steer_queue (vnet_main_t *vnm, const vnet_hw_interface_t *hw, u16 owner,
	     u32 *queue)
{
  for (u32 i = 0; i < vec_len (hw->rx_queue_indices); i++)
    {
      vnet_hw_if_rx_queue_t *q =
	vnet_hw_if_get_rx_queue (vnm, hw->rx_queue_indices[i]);
      if (q && q->thread_index == owner)
	{
	  *queue = q->queue_id;
	  return 1;
	}
    }
  return 0;
}

/* The card asked for a rule; flow stays NO_FLOW when it has none to
 * give, and the entry still counts the sessions of the MAC. */
static void
steer_install (bng_pppoe_steer_t *st, u16 owner)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;
  vnet_main_t *vnm = pm->vnet_main;
  u32 hw_if_index = st->key >> 48;
  vnet_hw_interface_t *hw;
  vnet_flow_t flow;
  u32 queue, flow_index;
  f64 t0;
  int rv;

  if (!vnet_hw_interface_is_valid (vnm, hw_if_index) ||
      clib_bitmap_get (pm->steer_refused, hw_if_index))
    return;
  if (pm->steer_software)
    {
      /* No card is asked (the CLI below): the port is one that refused. */
      pm->steer_refused = clib_bitmap_set (pm->steer_refused, hw_if_index, 1);
      bng_pppoe_spread_enable (hw_if_index);
      return;
    }
  hw = vnet_get_hw_interface (vnm, hw_if_index);
  if (!steer_queue (vnm, hw, owner, &queue))
    return;

  clib_memset (&flow, 0, sizeof (flow));
  flow.type = VNET_FLOW_TYPE_ETHERNET;
  flow.actions = VNET_FLOW_ACTION_REDIRECT_TO_QUEUE;
  flow.redirect_queue = queue;
  for (int i = 0; i < 6; i++)
    flow.ethernet.eth_hdr.src_address[i] = st->key >> (8 * (5 - i));
  t0 = vlib_time_now (pm->vlib_main);
  if (vnet_flow_add (vnm, &flow, &flow_index))
    {
      pm->steer_failed++;
      return;
    }
  rv = vnet_flow_enable (vnm, flow_index, hw_if_index);
  pm->steer_add_seconds += vlib_time_now (pm->vlib_main) - t0;
  pm->steer_adds++;
  if (rv)
    {
      vnet_flow_del (vnm, flow_index);
      if (rv == VNET_FLOW_ERROR_NOT_SUPPORTED)
	{
	  /* The card, or what stands in for one, takes no such rule:
	   * said once, and the port spreads its sessions in software. */
	  pm->steer_refused = clib_bitmap_set (pm->steer_refused, hw_if_index, 1);
	  vlib_log_notice (pm->log_class,
			   "%U takes no flow rule on a source MAC",
			   format_vnet_hw_if_index_name, vnm, hw_if_index);
	  bng_pppoe_spread_enable (hw_if_index);
	}
      else
	pm->steer_failed++;
      return;
    }
  st->flow_index = flow_index;
  st->queue = queue;
}

static void
steer_serve (const bng_pppoe_steer_request_t *r)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;
  bng_pppoe_steer_t *st;
  uword *p = hash_get (pm->steer_by_mac, r->key);
  f64 t0;

  if (r->is_add)
    {
      if (p)
	{
	  pool_elt_at_index (pm->steers, p[0])->refs++;
	  return;
	}
      pool_get_zero (pm->steers, st);
      st->key = r->key;
      st->refs = 1;
      st->flow_index = BNG_PPPOE_STEER_NO_FLOW;
      hash_set (pm->steer_by_mac, r->key, st - pm->steers);
      steer_install (st, r->owner);
      return;
    }
  /* Every delete follows its add in the queue. */
  if (!p)
    return;
  st = pool_elt_at_index (pm->steers, p[0]);
  if (--st->refs)
    return;
  if (st->flow_index != BNG_PPPOE_STEER_NO_FLOW)
    {
      /* The delete disables the rule on the port first. */
      t0 = vlib_time_now (pm->vlib_main);
      vnet_flow_del (pm->vnet_main, st->flow_index);
      pm->steer_del_seconds += vlib_time_now (pm->vlib_main) - t0;
      pm->steer_dels++;
    }
  hash_unset (pm->steer_by_mac, r->key);
  pool_put (pm->steers, st);
}

static uword
bng_pppoe_steer_process (vlib_main_t *vm, vlib_node_runtime_t *rt,
			 vlib_frame_t *f)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;
  uword *event_data = 0;

  while (1)
    {
      vlib_process_wait_for_event (vm);
      vlib_process_get_events (vm, &event_data);
      vec_reset_length (event_data);
      /* The handlers append while this yields, so the queue is read by
       * index and emptied only once it is served to its end. */
      for (u32 i = 0; i < vec_len (pm->steer_requests); i++)
	{
	  bng_pppoe_steer_request_t r = pm->steer_requests[i];
	  steer_serve (&r);
	  if ((i + 1) % BNG_PPPOE_STEER_BATCH == 0)
	    vlib_process_suspend (vm, 0);
	}
      vec_reset_length (pm->steer_requests);
    }
  return 0;
}

VLIB_REGISTER_NODE (bng_pppoe_steer_process_node) = {
  .function = bng_pppoe_steer_process,
  .type = VLIB_NODE_TYPE_PROCESS,
  .name = "bng-pppoe-steer-process",
  /* A driver builds a rule on the caller's stack, mlx5 in tens of
   * kilobytes: a process's default 32 KiB overflows under it. */
  .process_log2_n_stack_bytes = 20,
};

u8 *
format_bng_pppoe_steer (u8 *s, va_list *args)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;
  const bng_pppoe_session_t *sess = va_arg (*args, const bng_pppoe_session_t *);
  u64 key = steer_key_of (sess);
  uword *p = key ? hash_get (pm->steer_by_mac, key) : 0;
  bng_pppoe_steer_t *st = p ? pool_elt_at_index (pm->steers, p[0]) : 0;

  if (!st || st->flow_index == BNG_PPPOE_STEER_NO_FLOW)
    return format (s, "not steered by the card");
  return format (s, "steered by the card to queue %u", st->queue);
}

/* What the cards hold and what asking them costs. */
static clib_error_t *
show_bng_pppoe_steering_fn (vlib_main_t *vm, unformat_input_t *input,
			    vlib_cli_command_t *cmd)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;
  vnet_main_t *vnm = pm->vnet_main;
  bng_pppoe_steer_t *st;
  uword hw_if_index;
  u32 rules = 0;

  pool_foreach (st, pm->steers)
    rules += st->flow_index != BNG_PPPOE_STEER_NO_FLOW;
  vlib_cli_output (vm, "%u rules for %u client MACs, %u requests waiting, %lu "
		   "not installed", rules, pool_elts (pm->steers),
		   vec_len (pm->steer_requests), pm->steer_failed);
  vlib_cli_output (vm, "%lu installs, %.1f us each", pm->steer_adds,
		   pm->steer_adds ? 1e6 * pm->steer_add_seconds / pm->steer_adds :
				    0.0);
  vlib_cli_output (vm, "%lu removals, %.1f us each", pm->steer_dels,
		   pm->steer_dels ? 1e6 * pm->steer_del_seconds / pm->steer_dels :
				    0.0);
  clib_bitmap_foreach (hw_if_index, pm->steer_refused)
    vlib_cli_output (vm, "%U takes no rule on a source MAC",
		     format_vnet_hw_if_index_name, vnm, (u32) hw_if_index);
  return 0;
}

/*
 * "software" stops asking the cards: from then on a port that has no
 * rule yet spreads its sessions in software, as one whose card refused.
 * For measuring the software path on a card that steers (perf/README.md)
 * and for a card whose rules misbehave; rules a card already holds stay
 * until their sessions go. "card" is the default.
 */
static clib_error_t *
bng_pppoe_steering_fn (vlib_main_t *vm, unformat_input_t *input,
		       vlib_cli_command_t *cmd)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;

  if (unformat (input, "software"))
    pm->steer_software = 1;
  else if (unformat (input, "card"))
    {
      /* Every port is asked again: one that was only told not to ask
       * gets its rules, one whose card refuses says so once more. The
       * spread stays on a port's arc, where a steered frame passes it
       * on its owner. */
      pm->steer_software = 0;
      clib_bitmap_zero (pm->steer_refused);
    }
  else
    return clib_error_return (0, "expected card or software");
  return 0;
}

VLIB_CLI_COMMAND (bng_pppoe_steering_command, static) = {
  .path = "bng_pppoe steering",
  .short_help = "bng_pppoe steering card|software",
  .function = bng_pppoe_steering_fn,
};

VLIB_CLI_COMMAND (show_bng_pppoe_steering_command, static) = {
  .path = "show bng_pppoe steering",
  .short_help = "show bng_pppoe steering",
  .function = show_bng_pppoe_steering_fn,
};
