/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * The class scheduler (osvbng ADR 0060 point 4; context/design/qos.md,
 * "Scheduling") and the walk of the port trees (point 5, "The port
 * tree"): the pool and its control-plane functions (Context A, under
 * the barrier the session plugins' handlers run in), CoDel (rfc8289
 * section 5, annotated per routine below), and the one node of this
 * plugin, bng-qos-dequeue (Context B), an input node that polls on a
 * worker while that worker owns at least one scheduler and sends what
 * the shapers release to interface-output.
 *
 * The enqueue is bng_qos_enqueue in bng_qos.h, run by the session
 * plugins' encap nodes on the scheduler's owner after their rewrite;
 * the dequeue below runs on the same worker, so the queues, the tokens,
 * the CoDel state and the tiers' deficits have one writer and no lock
 * (QOS-40). The trees themselves (the ports, the groups, the
 * attachment) are bng_qos_port.c's.
 */

#include <math.h>
#include <vnet/vnet.h>
#include <vnet/plugin/plugin.h>
#include <vlib/threads.h>

#include <bng_qos/bng_qos.h>

/* The wire's bounds on the overhead and the MPU (bng_qos_types.api). */
#define BNG_QOS_OVERHEAD_MIN -64
#define BNG_QOS_OVERHEAD_MAX 256
#define BNG_QOS_MPU_MAX	     256

static int
bng_qos_sched_check (const bng_qos_sched_cfg_t *cfg)
{
  if (cfg->mode == BNG_QOS_MODE_NONE)
    return 0;
  if (cfg->mode > BNG_QOS_MODE_DIFFSERV4)
    return VNET_API_ERROR_INVALID_VALUE;
  /* The bucket is kept in 32.32 fixed point in a signed 64-bit word:
   * a burst must fit in 31 bits, which every real one does. */
  if (cfg->rate_kbps == 0 || cfg->burst_bytes == 0 ||
      cfg->burst_bytes > 0x7fffffff || cfg->queue_limit_bytes == 0)
    return VNET_API_ERROR_INVALID_VALUE;
  /* rfc8289 3.2, 3.3: the estimator needs a sojourn above TARGET for
   * an INTERVAL; a target at or above the interval never triggers. */
  if (cfg->codel_target_us == 0 ||
      cfg->codel_interval_us <= cfg->codel_target_us)
    return VNET_API_ERROR_INVALID_VALUE;
  if (cfg->overhead < BNG_QOS_OVERHEAD_MIN ||
      cfg->overhead > BNG_QOS_OVERHEAD_MAX || cfg->mpu > BNG_QOS_MPU_MAX)
    return VNET_API_ERROR_INVALID_VALUE;
  return 0;
}

/* The ticks of a microsecond count on this CPU. */
static u64
us_to_ticks (vlib_main_t *vm, u32 us)
{
  return (u64) ((f64) us * 1e-6 * vm->clib_time.clocks_per_second);
}

/* A token bucket's rate and depth from the wire's kbps and bytes,
 * written on a new bucket and rewritten in place on a change with the
 * tokens clamped (the groups' and the ports' buckets take the same). */
void
bng_qos_shaper_configure (vlib_main_t *vm, bng_qos_shaper_t *sh, u32 rate_kbps,
			  u32 burst_bytes)
{
  f64 bytes_per_second = (f64) rate_kbps * 125.0;
  f64 bytes_per_tick = bytes_per_second / vm->clib_time.clocks_per_second;

  sh->burst = (u64) burst_bytes << 32;
  sh->bytes_per_tick_q32 = (u64) (bytes_per_tick * 4294967296.0);
  if (sh->bytes_per_tick_q32 == 0)
    sh->bytes_per_tick_q32 = 1;
  /* How long an empty bucket takes to fill: the refill's bound. */
  sh->fill_ticks = (u64) ((f64) burst_bytes / bytes_per_tick);
  if (sh->tokens > (i64) sh->burst)
    sh->tokens = sh->burst;
}

/* A new bucket starts full, so a session's first visit releases its
 * burst, as a policer's first burst is its burst. */
void
bng_qos_shaper_start (bng_qos_shaper_t *sh, u32 burst_bytes)
{
  sh->last = clib_cpu_time_now ();
  sh->tokens = (i64) burst_bytes << 32;
}

/* The configuration fields a scheduler reads per packet, from the
 * wire's form: written on a new entry and rewritten in place on a
 * change, the queues and the tokens untouched by this. The DRR quantum
 * is a millisecond of the rate (design/qos.md, "The port tree"): a
 * round of a tier whose active subscribers' rates fill it lasts a
 * millisecond and each gets its rate's share. */
static void
sched_configure (vlib_main_t *vm, bng_qos_sched_t *s,
		 const bng_qos_sched_cfg_t *cfg)
{
  s->mode = cfg->mode;
  s->atm = cfg->atm;
  s->overhead = cfg->overhead;
  s->mpu = cfg->mpu;
  s->queue_limit = cfg->queue_limit_bytes;
  s->quantum = clib_max (cfg->rate_kbps / 8, 1);
  bng_qos_shaper_configure (vm, &s->shaper, cfg->rate_kbps, cfg->burst_bytes);
  s->target = us_to_ticks (vm, cfg->codel_target_us);
  s->interval = us_to_ticks (vm, cfg->codel_interval_us);
  s->cfg = *cfg;
}

/* The dequeue node polls on a worker while it owns a scheduler, and
 * not otherwise: the state follows n_owned, set here under the
 * barrier on the worker's own vlib_main (pg's streams do the same). */
void
bng_qos_dequeue_state_follow (bng_qos_main_t *qm, u16 owner)
{
  bng_qos_per_thread_t *pt = &qm->per_thread[owner];
  vlib_main_t *vm = vlib_get_main_by_index (owner);
  vlib_node_set_state (vm, qm->dequeue_node_index,
		       pt->n_owned ? VLIB_NODE_STATE_POLLING :
				     VLIB_NODE_STATE_DISABLED);
}

/* The port a circuit's frames leave on and the circuit's fixed outer
 * tag (0 when it has none: an untagged circuit, or one matching any
 * outer tag), the tree's key and the group's (ADR 0060 point 5: the
 * port is the circuit's parent, the S-VLAN its outer tag). */
static void
circuit_place (vnet_main_t *vnm, u32 circuit_sw_if_index, u32 *port_sw_if_index,
	       u16 *svid)
{
  vnet_sw_interface_t *sw;
  *svid = 0;
  /* No circuit (1.4): no port, so no tree ever attaches the scheduler
   * (bng_qos_port_of answers none for an index no port has). */
  if (circuit_sw_if_index == BNG_QOS_NO_CIRCUIT)
    {
      *port_sw_if_index = ~0;
      return;
    }
  sw = vnet_get_sw_interface (vnm, circuit_sw_if_index);
  *port_sw_if_index =
    vnet_get_sup_hw_interface (vnm, circuit_sw_if_index)->sw_if_index;
  if (sw->type == VNET_SW_INTERFACE_TYPE_SUB && !sw->sub.eth.flags.no_tags &&
      !sw->sub.eth.flags.outer_vlan_id_any && !sw->sub.eth.flags.default_sub)
    *svid = sw->sub.eth.outer_vlan_id;
}

static int
bng_qos_sched_set (u32 *index, const bng_qos_sched_cfg_t *cfg, u16 owner,
		   vlib_combined_counter_main_t *tx4,
		   vlib_combined_counter_main_t *tx6, u32 counter_index,
		   u32 maxpacket, u32 circuit_sw_if_index)
{
  bng_qos_main_t *qm = &bng_qos_main;
  vlib_main_t *vm = qm->vlib_main;
  bng_qos_sched_t *s;
  bng_qos_port_t *p;
  u32 i = *index;
  int rv = bng_qos_sched_check (cfg);

  if (rv)
    return rv;
  if (cfg->mode == BNG_QOS_MODE_NONE)
    return VNET_API_ERROR_INVALID_VALUE;
  if (i != BNG_QOS_NO_SCHED)
    {
      if (pool_is_free_index (qm->scheds, i))
	return VNET_API_ERROR_NO_SUCH_ENTRY;
      s = pool_elt_at_index (qm->scheds, i);
      if (!memcmp (&s->cfg, cfg, sizeof (*cfg)))
	return 0;
      /* The new shape in place (rule 12): the owner keeps its queues
       * and packets and continues from the state it had; the quantum
       * follows the rate and the deficit stays, bounded as ever. */
      sched_configure (vm, s, cfg);
      return 0;
    }
  if (pool_elts (qm->scheds) >= qm->max_schedulers)
    return VNET_API_ERROR_LIMIT_EXCEEDED;
  if (owner >= vec_len (qm->per_thread))
    return VNET_API_ERROR_INVALID_VALUE;

  pool_get_aligned_zero (qm->scheds, s, CLIB_CACHE_LINE_BYTES);
  i = s - qm->scheds;
  s->home = owner;
  s->owner = owner;
  s->next_active = s->prev_active = ~0;
  s->port = BNG_QOS_NO_PORT;
  s->group = BNG_QOS_NO_GROUP;
  for (int c = 0; c < BNG_QOS_N_CLASSES; c++)
    s->q[c].head = s->q[c].tail = ~0;
  s->tx[0] = tx4;
  s->tx[1] = tx6;
  s->counter_index = counter_index;
  s->maxpacket = clib_min (maxpacket, 0xffff);
  bng_qos_shaper_start (&s->shaper, cfg->burst_bytes);
  sched_configure (vm, s, cfg);
  circuit_place (qm->vnet_main, circuit_sw_if_index, &s->port_sw_if_index,
		 &s->svid);
  /* A port with a tree owns every scheduler on it (ADR 0060 point 5);
   * the session plugin's packet path reads the same answer from the
   * port owner table. */
  p = bng_qos_port_of (s->port_sw_if_index);
  if (p)
    s->owner = p->owner;
  qm->per_thread[s->owner].n_owned++;
  bng_qos_dequeue_state_follow (qm, s->owner);
  if (p)
    bng_qos_sched_attach (qm, s, i, p);
  *index = i;
  return 0;
}

static void
bng_qos_sched_free (u32 index)
{
  bng_qos_main_t *qm = &bng_qos_main;
  vlib_main_t *vm = qm->vlib_main;
  bng_qos_sched_t *s;
  u16 owner;

  if (index == BNG_QOS_NO_SCHED || pool_is_free_index (qm->scheds, index))
    return;
  s = pool_elt_at_index (qm->scheds, index);
  owner = s->owner;
  /* Off whichever ring holds it: the tree's, up to the port, or the
   * owner's flat ring. The rings' writer is the owner, so this runs
   * under the barrier alone. */
  if (s->port != BNG_QOS_NO_PORT)
    bng_qos_sched_detach (qm, s, index);
  else if (s->next_active != ~0)
    bng_qos_sched_ring_unlink (qm, &qm->per_thread[owner].active_head, index);
  /* The queued buffers go with the entry (its counters die with it):
   * freed here under the barrier, counted on the plugin. */
  for (int c = 0; c < BNG_QOS_N_CLASSES; c++)
    {
      u32 bi = s->q[c].head;
      while (bi != ~0)
	{
	  u32 next = bng_qos_buffer (vlib_get_buffer (vm, bi))->next;
	  vlib_buffer_free_one (vm, bi);
	  qm->flushed++;
	  bi = next;
	}
    }
  clib_memset (s, 0, sizeof (*s));
  pool_put_index (qm->scheds, index);
  qm->per_thread[owner].n_owned--;
  bng_qos_dequeue_state_follow (qm, owner);
}

static const bng_qos_sched_cfg_t *
bng_qos_sched_config (u32 index)
{
  bng_qos_main_t *qm = &bng_qos_main;
  if (index == BNG_QOS_NO_SCHED || pool_is_free_index (qm->scheds, index))
    return 0;
  return &pool_elt_at_index (qm->scheds, index)->cfg;
}

static void
bng_qos_sched_counters (u32 index, bng_qos_class_counters_t c[BNG_QOS_N_CLASSES])
{
  bng_qos_main_t *qm = &bng_qos_main;
  if (index == BNG_QOS_NO_SCHED || pool_is_free_index (qm->scheds, index))
    {
      clib_memset (c, 0, BNG_QOS_N_CLASSES * sizeof (c[0]));
      return;
    }
  clib_memcpy_fast (c, pool_elt_at_index (qm->scheds, index)->counters,
		    BNG_QOS_N_CLASSES * sizeof (c[0]));
}

/* ------------------------------------------------------------------ */
/* The dequeue node, Context B on the owner.                          */

#define foreach_bng_qos_dequeue_error                                         \
  _ (SENT, sent, INFO, "sent to the port")                                    \
  _ (ROUTED, routed, INFO, "sent to the routed path")                         \
  _ (CODEL, codel_dropped, ERROR, "dropped by CoDel (rfc8289)")

typedef enum
{
#define _(f, n, s, d) BNG_QOS_DEQUEUE_ERROR_##f,
  foreach_bng_qos_dequeue_error
#undef _
    BNG_QOS_DEQUEUE_N_ERROR,
} bng_qos_dequeue_error_t;

static vlib_error_desc_t bng_qos_dequeue_error_counters[] = {
#define _(f, n, s, d) { #n, d, VL_COUNTER_SEVERITY_##s },
  foreach_bng_qos_dequeue_error
#undef _
};

typedef enum
{
  BNG_QOS_DEQUEUE_NEXT_TX,
  /* BNG_QOS_RELEASE_IP4 and _IP6, in that order after the port. */
  BNG_QOS_DEQUEUE_NEXT_IP4,
  BNG_QOS_DEQUEUE_NEXT_IP6,
  BNG_QOS_DEQUEUE_N_NEXT,
} bng_qos_dequeue_next_t;

STATIC_ASSERT (BNG_QOS_DEQUEUE_NEXT_IP4 == BNG_QOS_RELEASE_IP4 &&
		 BNG_QOS_DEQUEUE_NEXT_IP6 == BNG_QOS_RELEASE_IP6,
	       "a buffer's release names the dequeue node's next");

typedef struct
{
  u32 sched_index;
  u32 sojourn_us;
  u16 length;
  u8 class;
} bng_qos_dequeue_trace_t;

static u8 *
format_bng_qos_dequeue_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  bng_qos_dequeue_trace_t *t = va_arg (*args, bng_qos_dequeue_trace_t *);
  static const char *classes[] = { "voice", "video", "best-effort", "bulk" };
  s = format (s, "qos-dequeue scheduler %u class %s %u bytes after %u us",
	      t->sched_index, classes[t->class], t->length, t->sojourn_us);
  return s;
}

/* The queue's head taken off it; the caller owns the buffer. */
static_always_inline u32
queue_pop (vlib_main_t *vm, bng_qos_sched_t *s, u8 class)
{
  bng_qos_queue_t *q = &s->q[class];
  u32 bi = q->head;
  bng_qos_buffer_t *m = bng_qos_buffer (vlib_get_buffer (vm, bi));
  q->head = m->next;
  if (q->head == ~0)
    q->tail = ~0;
  q->bytes -= m->l2_len;
  q->packets -= 1;
  return bi;
}

/*
 * rfc8289 5.6, dodequeue: the queue's head and whether the sojourn
 * time has been above TARGET for an INTERVAL. The occupancy test keeps
 * at least the largest frame in the buffer (4.1) and reads the whole
 * scheduler's bytes, the four queues sharing one link (4.4's SHOULD).
 * ~0 when the queue is empty.
 */
static_always_inline u32
codel_dodequeue (vlib_main_t *vm, bng_qos_sched_t *s, u8 class, u64 now,
		 int *ok_to_drop)
{
  bng_qos_codel_t *cd = &s->codel[class];
  bng_qos_queue_t *q = &s->q[class];
  u32 bi;
  u64 sojourn;

  *ok_to_drop = 0;
  if (q->head == ~0)
    {
      cd->first_above_time = 0;
      return ~0;
    }
  /* The pseudocode pops (queue_t::dequeue) and then reads bytes(), so
   * the occupancy it tests is what remains behind this packet. */
  bi = queue_pop (vm, s, class);
  sojourn = now - bng_qos_buffer (vlib_get_buffer (vm, bi))->tstamp;
  if (sojourn < s->target || bng_qos_sched_bytes (s) <= s->maxpacket)
    cd->first_above_time = 0;
  else if (cd->first_above_time == 0)
    cd->first_above_time = now + s->interval;
  else if (now >= cd->first_above_time)
    *ok_to_drop = 1;
  return bi;
}

/* rfc8289 5.6, control_law: the next drop at t + INTERVAL / sqrt(count),
 * in floating point since it runs once per drop, never per packet. */
static_always_inline u64
codel_control_law (const bng_qos_sched_t *s, u64 t, u32 count)
{
  return t + (u64) ((f64) s->interval / sqrt ((f64) count));
}

/*
 * rfc8289 5.5, the dequeue routine: the controller's two branches, in
 * drop state and not, with the Linux re-entry rule the RFC prints.
 * Returns the packet to send, ~0 when the queue ran dry; the dropped
 * ones are freed here and counted on the class and the node.
 */
static_always_inline u32
codel_dequeue (vlib_main_t *vm, bng_qos_sched_t *s, u8 class, u64 now,
	       u32 *n_codel_dropped)
{
  bng_qos_codel_t *cd = &s->codel[class];
  int ok_to_drop;
  u32 bi = codel_dodequeue (vm, s, class, now, &ok_to_drop);

  if (cd->dropping)
    {
      if (!ok_to_drop)
	cd->dropping = 0;
      while (now >= cd->drop_next && cd->dropping)
	{
	  bng_qos_buffer_t *m = bng_qos_buffer (vlib_get_buffer (vm, bi));
	  s->counters[class].codel_packets += 1;
	  s->counters[class].codel_bytes += m->ip_len;
	  vlib_buffer_free_one (vm, bi);
	  (*n_codel_dropped)++;
	  cd->count++;
	  bi = codel_dodequeue (vm, s, class, now, &ok_to_drop);
	  if (!ok_to_drop)
	    cd->dropping = 0;
	  else
	    cd->drop_next = codel_control_law (s, cd->drop_next, cd->count);
	}
    }
  else if (ok_to_drop)
    {
      bng_qos_buffer_t *m = bng_qos_buffer (vlib_get_buffer (vm, bi));
      u32 delta;
      s->counters[class].codel_packets += 1;
      s->counters[class].codel_bytes += m->ip_len;
      vlib_buffer_free_one (vm, bi);
      (*n_codel_dropped)++;
      bi = codel_dodequeue (vm, s, class, now, &ok_to_drop);
      cd->dropping = 1;
      /* Re-entering drop state soon after leaving it resumes at the
       * drop rate that controlled the queue last time (the RFC's note
       * on the Linux version). */
      delta = cd->count - cd->lastcount;
      cd->count = 1;
      if (delta > 1 && now - cd->drop_next < 16 * s->interval)
	cd->count = delta;
      cd->drop_next = codel_control_law (s, now, cd->count);
      cd->lastcount = cd->count;
    }
  return bi;
}

/* The bucket refilled from the ticks since the last visit, capped at
 * the burst; past fill_ticks the bucket is simply full. */
static_always_inline void
shaper_refill (bng_qos_shaper_t *sh, u64 now)
{
  u64 elapsed = now - sh->last;
  sh->last = now;
  if (elapsed >= sh->fill_ticks)
    sh->tokens = sh->burst;
  else
    {
      sh->tokens += (i64) (elapsed * sh->bytes_per_tick_q32);
      if (sh->tokens > (i64) sh->burst)
	sh->tokens = sh->burst;
    }
}

/*
 * A DRR child's credit at the start of its turn (Shreedhar and
 * Varghese), capped at the quantum plus twice the port's largest
 * frame: a child blocked on its own tokens round after round keeps a
 * bounded deficit and never accumulates the credit v0 refunded, and
 * the cap still clears any one frame as the shaper charges it (the
 * overhead is at most 256 and the ATM rounding at most one cell).
 */
static_always_inline void
drr_credit (i64 *deficit, u32 quantum, u32 maxpacket)
{
  i64 cap = (i64) quantum + 2 * (i64) maxpacket;
  *deficit += quantum;
  if (*deficit > cap)
    *deficit = cap;
}

/* What ended a scheduler's turn, from the innermost constraint out. A
 * deficit short of the head is told apart from tokens short of it: a
 * tier credits a deficit-blocked child again on its next pass within
 * the same call, a token-blocked one waits for time. */
typedef enum
{
  SERVE_DRAINED,	/* nothing left queued */
  SERVE_SCHED_TOKENS,	/* its own tokens are short */
  SERVE_SCHED_DEFICIT,	/* its deficit in its tier is short */
  SERVE_GROUP_TOKENS,	/* its group's tokens are short */
  SERVE_GROUP_DEFICIT,	/* its group's deficit in the port tier is short */
  SERVE_PORT_BLOCKED,	/* the port's tokens are short */
  SERVE_FRAME_FULL,
} serve_result_t;

/* Passes a tier makes over its ring in one call while nothing was
 * sent and a child is waiting on its deficit alone: the rounds a
 * sub-frame quantum needs to reach a frame (a 1 Mbit/s subscriber's
 * 125 byte quantum needs thirteen for a 1500 byte frame), bounded so
 * a tier never spins a call away. */
#define BNG_QOS_MAX_PASSES 64

typedef struct
{
  vlib_main_t *vm;
  vlib_node_runtime_t *node;
  u32 *to_next;
  u32 n_left_to_next;
  u32 n_sent;
  u32 n_codel;
  u64 now;
  clib_thread_index_t thread_index;
  /* What left for the routed path (1.4), by family: collected apart
   * from the port's frame and enqueued once after the walk. */
  u32 n_routed[2];
  u32 routed[2][VLIB_FRAME_SIZE];
} dequeue_ctx_t;

/*
 * One scheduler's turn: packets off its queues in strict priority
 * (TR-178 R-321, R-324: work-conserving, a lower class runs whenever
 * the higher ones are empty and the tokens allow), through rfc8289's
 * dequeue, while every constraint holds for the head's charged length:
 * its own tokens, and under a tree its deficit in its tier, the
 * group's tokens and deficit when it has a group, and the port's
 * tokens. Tokens short of the packet leave it where it is. A sent
 * packet is charged to every bucket and deficit on the way up and
 * counted on the class, the session, the group and the port.
 */
static_always_inline serve_result_t
sched_serve (bng_qos_main_t *qm, dequeue_ctx_t *c, bng_qos_sched_t *s,
	     u32 sched_index, bng_qos_group_t *g, bng_qos_port_t *p)
{
  vlib_main_t *vm = c->vm;

  shaper_refill (&s->shaper, c->now);
  while (1)
    {
      u8 class;
      u32 bi, wire;
      i64 wq;
      vlib_buffer_t *b;
      bng_qos_buffer_t *m;

      if (c->n_left_to_next == 0)
	return SERVE_FRAME_FULL;
      for (class = 0; class < BNG_QOS_N_CLASSES; class++)
	if (s->q[class].head != ~0)
	  break;
      if (class == BNG_QOS_N_CLASSES)
	return SERVE_DRAINED;
      m = bng_qos_buffer (vlib_get_buffer (vm, s->q[class].head));
      wire = m->wire;
      wq = (i64) wire << 32;
      if (s->shaper.tokens < wq)
	return SERVE_SCHED_TOKENS;
      if (p)
	{
	  if (s->deficit < (i64) wire)
	    return SERVE_SCHED_DEFICIT;
	  if (g)
	    {
	      if (g->shaped && g->shaper.tokens < wq)
		return SERVE_GROUP_TOKENS;
	      if (g->deficit < (i64) wire)
		return SERVE_GROUP_DEFICIT;
	    }
	  if (p->shaper.tokens < wq)
	    return SERVE_PORT_BLOCKED;
	}
      bi = codel_dequeue (vm, s, class, c->now, &c->n_codel);
      if (bi == ~0)
	continue;
      b = vlib_get_buffer (vm, bi);
      m = bng_qos_buffer (b);
      /* CoDel may have dropped the head and handed out a later packet:
       * the charge is the packet that leaves. */
      wire = m->wire;
      wq = (i64) wire << 32;
      s->shaper.tokens -= wq;
      if (p)
	{
	  s->deficit -= wire;
	  if (g)
	    {
	      g->shaper.tokens -= wq;
	      g->deficit -= wire;
	      g->dequeued_packets += 1;
	      g->dequeued_bytes += m->ip_len;
	    }
	  p->shaper.tokens -= wq;
	  p->dequeued_packets += 1;
	  p->dequeued_bytes += m->ip_len;
	}
      s->counters[class].dequeued_packets += 1;
      s->counters[class].dequeued_bytes += m->ip_len;
      /* The session's own counter is of the IP it was sent: a frame
       * with none (a bridged session's LCP or NCP, queued in the best
       * effort class) is a packet of the scheduler's above and not of
       * the session's (bng_pppoe_input.c). */
      vlib_increment_combined_counter (s->tx[m->is_ip6], c->thread_index,
				       s->counter_index, m->ip_len != 0,
				       m->ip_len);
      if (PREDICT_FALSE ((c->node->flags & VLIB_NODE_FLAG_TRACE) &&
			 (b->flags & VLIB_BUFFER_IS_TRACED)))
	{
	  bng_qos_dequeue_trace_t *t =
	    vlib_add_trace (vm, c->node, b, sizeof (*t));
	  t->sched_index = sched_index;
	  t->class = class;
	  t->length = m->l2_len;
	  t->sojourn_us = (u32) ((f64) (c->now - m->tstamp) * 1e6 /
				 vm->clib_time.clocks_per_second);
	}
      /* A packet of a session with no port (1.4) leaves as a routed
       * packet does, through the load balance its buffer names; a full
       * side frame ends the call as the port's does. */
      if (PREDICT_FALSE (m->release != BNG_QOS_RELEASE_PORT))
	{
	  u32 f = m->release - BNG_QOS_RELEASE_IP4;
	  c->routed[f][c->n_routed[f]++] = bi;
	  c->n_sent++;
	  if (c->n_routed[f] == VLIB_FRAME_SIZE)
	    return SERVE_FRAME_FULL;
	  continue;
	}
      c->to_next[0] = bi;
      c->to_next += 1;
      c->n_left_to_next -= 1;
      c->n_sent++;
    }
}

/*
 * A group's turn in the port tier: passes of its subscriber tier's
 * ring from the cursor to the tail as it stood at entry, each
 * scheduler credited once per pass. A scheduler that drains leaves
 * the ring with its deficit reset; one blocked on its tokens or its
 * deficit passes the turn on. The group's own tokens or deficit, or
 * the port's, end the group's turn, as does the frame; a pass that
 * sent nothing ends it when every child waited on its tokens (a ring
 * of blocked schedulers must not spin: the first rig run deadlocked
 * the barrier on one) and continues, bounded, when one waited on its
 * deficit alone (a quantum under a frame needs several credits to
 * send one, and those rounds are this call's, not the main loop's:
 * the first lab run tied each round to an iteration and the shares
 * followed the iteration rate instead of the rates). A pass that sent
 * something continues while the group's deficit lasts, which is what
 * makes the port tier's weights hold (one pass per turn gave every
 * group one child's quantum per turn whatever its weight).
 */
static_always_inline serve_result_t
group_serve (bng_qos_main_t *qm, dequeue_ctx_t *c, bng_qos_group_t *g,
	     bng_qos_port_t *p)
{
  u32 last, sent_at_pass, passes = 0;
  int deficit_blocked = 0;

  if (g->active_head == ~0)
    return SERVE_DRAINED;
  if (g->shaped)
    shaper_refill (&g->shaper, c->now);
  last = bng_qos_sched_links (qm, g->active_head)[1];
  sent_at_pass = c->n_sent;
  while (1)
    {
      u32 si = g->active_head;
      bng_qos_sched_t *s = pool_elt_at_index (qm->scheds, si);
      serve_result_t r;

      if (c->n_left_to_next == 0)
	return SERVE_FRAME_FULL;
      if (!g->credited)
	{
	  drr_credit (&s->deficit, s->quantum, p->maxpacket);
	  g->credited = 1;
	}
      r = sched_serve (qm, c, s, si, g, p);
      switch (r)
	{
	case SERVE_DRAINED:
	  s->deficit = 0;
	  bng_qos_sched_ring_unlink (qm, &g->active_head, si);
	  g->credited = 0;
	  if (g->active_head == ~0)
	    return SERVE_DRAINED;
	  break;
	case SERVE_SCHED_DEFICIT:
	  deficit_blocked = 1;
	  /* fall through */
	case SERVE_SCHED_TOKENS:
	  g->active_head = s->next_active;
	  g->credited = 0;
	  break;
	default:
	  return r;
	}
      if (si == last)
	{
	  if (c->n_sent == sent_at_pass && (!deficit_blocked || ++passes >= BNG_QOS_MAX_PASSES))
	    return SERVE_GROUP_TOKENS;
	  last = bng_qos_sched_links (qm, g->active_head)[1];
	  sent_at_pass = c->n_sent;
	  deficit_blocked = 0;
	}
    }
}

/*
 * One port tree's visit: passes of the port tier's ring from its
 * cursor over groups and directly attached schedulers, each child
 * credited once per turn, a pass bounded as the group's and the
 * passes repeated by the group's rule (while something was sent, or
 * while a child waits on its deficit alone, bounded). Returns whether
 * the frame filled; the port leaves the owner's ring when nothing
 * under it is active.
 */
static_always_inline int
port_visit (bng_qos_main_t *qm, dequeue_ctx_t *c, bng_qos_port_t *p,
	    u32 port_index)
{
  u32 last, sent_at_pass, passes = 0;
  int deficit_blocked = 0;

  shaper_refill (&p->shaper, c->now);
  if (p->active_head == ~0)
    goto empty;
  last = bng_qos_child_links (qm, p, p->active_head)[1];
  sent_at_pass = c->n_sent;
  while (1)
    {
      u32 child = p->active_head;
      serve_result_t r;
      i64 *deficit;
      u32 quantum;
      bng_qos_group_t *g = 0;
      bng_qos_sched_t *s = 0;

      if (c->n_left_to_next == 0)
	return 1;
      if (child & BNG_QOS_CHILD_GROUP)
	{
	  g = &p->groups[child & ~BNG_QOS_CHILD_GROUP];
	  deficit = &g->deficit;
	  quantum = g->quantum;
	}
      else
	{
	  s = pool_elt_at_index (qm->scheds, child);
	  deficit = &s->deficit;
	  quantum = s->quantum;
	}
      if (!p->credited)
	{
	  drr_credit (deficit, quantum, p->maxpacket);
	  p->credited = 1;
	}
      r = g ? group_serve (qm, c, g, p) : sched_serve (qm, c, s, child, 0, p);
      switch (r)
	{
	case SERVE_DRAINED:
	  *deficit = 0;
	  bng_qos_child_ring_unlink (qm, p, child);
	  p->credited = 0;
	  if (p->active_head == ~0)
	    goto empty;
	  break;
	case SERVE_SCHED_DEFICIT:
	case SERVE_GROUP_DEFICIT:
	  deficit_blocked = 1;
	  /* fall through */
	case SERVE_SCHED_TOKENS:
	case SERVE_GROUP_TOKENS:
	  p->active_head = bng_qos_child_links (qm, p, child)[0];
	  p->credited = 0;
	  break;
	case SERVE_PORT_BLOCKED:
	  return 0;
	case SERVE_FRAME_FULL:
	  return 1;
	}
      if (child == last)
	{
	  if (c->n_sent == sent_at_pass && (!deficit_blocked || ++passes >= BNG_QOS_MAX_PASSES))
	    return 0;
	  last = bng_qos_child_links (qm, p, p->active_head)[1];
	  sent_at_pass = c->n_sent;
	  deficit_blocked = 0;
	}
    }
empty:
  bng_qos_port_ring_unlink (qm, &qm->per_thread[c->thread_index].active_port_head,
			    port_index);
  return 0;
}

VLIB_NODE_FN (bng_qos_dequeue_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  bng_qos_main_t *qm = &bng_qos_main;
  clib_thread_index_t thread_index = vm->thread_index;
  bng_qos_per_thread_t *pt = &qm->per_thread[thread_index];
  dequeue_ctx_t c;
  u32 last, cur, n_routed;

  /* The idle case, every main loop iteration on a worker that owns
   * schedulers with nothing queued: two loads, two compares. */
  if (PREDICT_TRUE (pt->active_head == ~0 && pt->active_port_head == ~0))
    return 0;

  /* Field by field: the side frames are large and need no zeroing. */
  c.vm = vm;
  c.node = node;
  c.thread_index = thread_index;
  c.n_sent = c.n_codel = 0;
  c.n_routed[0] = c.n_routed[1] = 0;
  c.now = clib_cpu_time_now ();
  vlib_get_next_frame (vm, node, BNG_QOS_DEQUEUE_NEXT_TX, c.to_next,
		       c.n_left_to_next);
  /* One pass over each ring as it stands at entry, head to the entry
   * before it; an entry drained on the way leaves the ring, and its
   * successor was read before it did. Nothing joins a ring in here
   * (the enqueue runs in the encap nodes, on this same thread, between
   * calls). The flat ring first: the tree-less schedulers. */
  if (pt->active_head != ~0)
    {
      cur = pt->active_head;
      last = pool_elt_at_index (qm->scheds, cur)->prev_active;
      while (1)
	{
	  bng_qos_sched_t *s = pool_elt_at_index (qm->scheds, cur);
	  u32 next_cur = s->next_active;
	  serve_result_t r = sched_serve (qm, &c, s, cur, 0, 0);
	  if (r == SERVE_DRAINED)
	    bng_qos_sched_ring_unlink (qm, &pt->active_head, cur);
	  if (r == SERVE_FRAME_FULL || cur == last)
	    break;
	  cur = next_cur;
	}
      /* Rotate, so a full frame never serves the same schedulers first
       * on every call. */
      if (pt->active_head != ~0)
	pt->active_head =
	  pool_elt_at_index (qm->scheds, pt->active_head)->next_active;
    }
  /* Then the port trees (ADR 0060 point 5), the same pass. */
  if (c.n_left_to_next && pt->active_port_head != ~0)
    {
      cur = pt->active_port_head;
      last = pool_elt_at_index (qm->ports, cur)->prev_active;
      while (1)
	{
	  bng_qos_port_t *p = pool_elt_at_index (qm->ports, cur);
	  u32 next_cur = p->next_active;
	  if (port_visit (qm, &c, p, cur) || cur == last)
	    break;
	  cur = next_cur;
	}
      if (pt->active_port_head != ~0)
	pt->active_port_head =
	  pool_elt_at_index (qm->ports, pt->active_port_head)->next_active;
    }
  vlib_put_next_frame (vm, node, BNG_QOS_DEQUEUE_NEXT_TX, c.n_left_to_next);
  for (u32 f = 0; f < 2; f++)
    if (PREDICT_FALSE (c.n_routed[f]))
      vlib_buffer_enqueue_to_single_next (vm, node, c.routed[f],
					  BNG_QOS_DEQUEUE_NEXT_IP4 + f,
					  c.n_routed[f]);

  n_routed = c.n_routed[0] + c.n_routed[1];
  if (c.n_sent - n_routed)
    vlib_node_increment_counter (vm, node->node_index,
				 BNG_QOS_DEQUEUE_ERROR_SENT, c.n_sent - n_routed);
  if (n_routed)
    vlib_node_increment_counter (vm, node->node_index,
				 BNG_QOS_DEQUEUE_ERROR_ROUTED, n_routed);
  if (c.n_codel)
    vlib_node_increment_counter (vm, node->node_index,
				 BNG_QOS_DEQUEUE_ERROR_CODEL, c.n_codel);
  return c.n_sent;
}

/* An input node with no vlib_trace_buffer of its own: a buffer here
 * already crossed the graph and carries its trace from where it
 * entered; the record above joins that trace. */
VLIB_REGISTER_NODE (bng_qos_dequeue_node) = {
  .name = "bng-qos-dequeue",
  .vector_size = sizeof (u32),
  .format_trace = format_bng_qos_dequeue_trace,
  .type = VLIB_NODE_TYPE_INPUT,
  .state = VLIB_NODE_STATE_DISABLED,
  .flags = VLIB_NODE_FLAG_TRACE_SUPPORTED,
  .n_errors = BNG_QOS_DEQUEUE_N_ERROR,
  .error_counters = bng_qos_dequeue_error_counters,
  .n_next_nodes = BNG_QOS_DEQUEUE_N_NEXT,
  .next_nodes = {
    [BNG_QOS_DEQUEUE_NEXT_TX] = "interface-output",
    [BNG_QOS_DEQUEUE_NEXT_IP4] = "ip4-load-balance",
    [BNG_QOS_DEQUEUE_NEXT_IP6] = "ip6-load-balance",
  },
};

/* ------------------------------------------------------------------ */

static u8 *
format_bng_qos_sched (u8 *s, va_list *args)
{
  bng_qos_main_t *qm = &bng_qos_main;
  u32 index = va_arg (*args, u32);
  static const char *modes[] = { "none", "best-effort", "diffserv3", "diffserv4" };
  static const char *classes[] = { "voice", "video", "best-effort", "bulk" };
  bng_qos_sched_t *sc;

  if (index == BNG_QOS_NO_SCHED || pool_is_free_index (qm->scheds, index))
    return format (s, "[%u] free", index);
  sc = pool_elt_at_index (qm->scheds, index);
  s = format (s,
	      "[%u] %s rate %u kbps burst %u bytes limit %u bytes overhead %d "
	      "mpu %u%s codel %u/%u us, owner thread %u, tokens %ld, "
	      "queued %u bytes%s",
	      index, modes[sc->cfg.mode], sc->cfg.rate_kbps, sc->cfg.burst_bytes,
	      sc->cfg.queue_limit_bytes, sc->cfg.overhead, sc->cfg.mpu,
	      sc->cfg.atm ? " atm" : "", sc->cfg.codel_target_us,
	      sc->cfg.codel_interval_us, sc->owner,
	      (i64) (sc->shaper.tokens >> 32), bng_qos_sched_bytes (sc),
	      sc->next_active != ~0 ? " active" : "");
  if (sc->port != BNG_QOS_NO_PORT)
    {
      s = format (s, "\n    tree: port %U", format_vnet_sw_if_index_name,
		  qm->vnet_main, sc->port_sw_if_index);
      if (sc->group != BNG_QOS_NO_GROUP)
	s = format (s, " group %u", sc->group);
      else
	s = format (s, " on the port tier");
      s = format (s, " (svid %u, home thread %u, quantum %u, deficit %ld)",
		  sc->svid, sc->home, sc->quantum, sc->deficit);
    }
  for (int c = 0; c < BNG_QOS_N_CLASSES; c++)
    {
      const bng_qos_class_counters_t *k = &sc->counters[c];
      s = format (s,
		  "\n    %s: queued %u, enqueued %lu/%lu dequeued %lu/%lu "
		  "overflow %lu/%lu codel %lu/%lu%s",
		  classes[c], sc->q[c].packets, k->enqueued_packets,
		  k->enqueued_bytes, k->dequeued_packets, k->dequeued_bytes,
		  k->overflow_packets, k->overflow_bytes, k->codel_packets,
		  k->codel_bytes, sc->codel[c].dropping ? " dropping" : "");
    }
  return s;
}

static clib_error_t *
show_bng_qos_schedulers_fn (vlib_main_t *vm, unformat_input_t *input,
			    vlib_cli_command_t *cmd)
{
  bng_qos_main_t *qm = &bng_qos_main;
  bng_qos_sched_t *sc;

  vlib_cli_output (vm, "%u scheduler(s), %lu buffers flushed with theirs",
		   pool_elts (qm->scheds), qm->flushed);
  for (u32 t = 0; t < vec_len (qm->per_thread); t++)
    if (qm->per_thread[t].n_owned)
      vlib_cli_output (vm, "  thread %u owns %u, dequeue %s", t,
		       qm->per_thread[t].n_owned,
		       qm->per_thread[t].active_head != ~0 ||
			   qm->per_thread[t].active_port_head != ~0 ?
			 "active" :
			 "idle");
  pool_foreach (sc, qm->scheds)
    vlib_cli_output (vm, "%U", format_bng_qos_sched, sc - qm->scheds);
  return 0;
}

VLIB_CLI_COMMAND (show_bng_qos_schedulers_command, static) = {
  .path = "show bng_qos schedulers",
  .short_help = "show bng_qos schedulers",
  .function = show_bng_qos_schedulers_fn,
};

/* The per-thread rings want the workers to exist (plugins/CLAUDE.md,
 * context intersections). */
static clib_error_t *
bng_qos_sched_main_loop_enter (vlib_main_t *vm)
{
  bng_qos_main_t *qm = &bng_qos_main;
  u32 n = vlib_get_n_threads ();
  vec_validate_aligned (qm->per_thread, n - 1, CLIB_CACHE_LINE_BYTES);
  for (u32 t = 0; t < n; t++)
    {
      qm->per_thread[t].active_head = ~0;
      qm->per_thread[t].active_port_head = ~0;
      qm->per_thread[t].n_owned = 0;
    }
  return 0;
}

VLIB_MAIN_LOOP_ENTER_FUNCTION (bng_qos_sched_main_loop_enter);

void
bng_qos_sched_init (bng_qos_main_t *qm)
{
  if (qm->max_schedulers == 0)
    qm->max_schedulers = 65536;
  qm->dequeue_node_index = bng_qos_dequeue_node.index;
  qm->fn.sched_check = bng_qos_sched_check;
  qm->fn.sched_set = bng_qos_sched_set;
  qm->fn.sched_free = bng_qos_sched_free;
  qm->fn.sched_move = bng_qos_sched_rehome;
  qm->fn.sched_config = bng_qos_sched_config;
  qm->fn.sched_counters = bng_qos_sched_counters;
  qm->fn.format_sched = format_bng_qos_sched;
}
