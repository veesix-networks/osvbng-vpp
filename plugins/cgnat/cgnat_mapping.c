/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * The mappings: the main thread's half (the upsert and delete as
 * commands on the owner's ring, the find, the dump's read, the
 * per-worker allocation at pool create and the resize), and the
 * owner's half (cgnat-mapping-apply installing and withdrawing on its
 * own tables, cgnat-sweep ending a withdrawn mapping's sessions in
 * slices), plus the ports-exhausted events the owners raise and the
 * main thread forwards. No barrier is taken on any path here (ADR 0062
 * point 5, CGN-93): a mapping reaches its owner by the ring and an
 * interrupt, the owner writes the two shared owner tables for its own
 * entries, and the main thread reads an owner's mapping for the dump
 * through fields the owner writes once at install.
 */

#include <vnet/vnet.h>
#include <vnet/fib/fib_table.h>
#include <vlibmemory/api.h>
#include <vlib/threads.h>

#include <cgnat/cgnat.h>
#include <cgnat/cgnat_session.h>

/* ---- Context A: the per-worker allocation ---- */

void
cgnat_mapping_init_thread (cgnat_per_thread_t *pt, u32 thread_index)
{
  cgnat_main_t *cm = &cgnat_main;
  u32 n = vlib_get_n_threads ();
  u32 workers = n > 1 ? n - 1 : 1;
  u32 share = cm->max_mappings / workers;

  clib_memset (pt, 0, sizeof (*pt));
  if (n > 1 && thread_index == 0)
    return; /* with workers the main thread owns nothing */
  pt->mapping_capacity = share + (thread_index <= 1 ? cm->max_mappings % workers : 0);
  pool_init_fixed (pt->mappings, pt->mapping_capacity);
  /* A bihash's memory bound is a reservation it grows into page by
   * page, not an allocation (bihash_template.c: the arena is mmap'd
   * and the pages populated on first touch), so the tables are sized
   * for every mapping's and session's worth and cost what they hold.
   * The bucket count is fixed at init: a quarter of the entries keeps
   * the chains short. */
  clib_bihash_init_8_8 (&pt->mapping_table, "cgnat mappings",
			clib_max (pt->mapping_capacity / 4, 256),
			clib_max ((u64) pt->mapping_capacity * 64, 2 << 20));
  u64 sessions = clib_max ((u64) cm->max_sessions, 1 << 16);
  clib_bihash_init_16_8 (&pt->eim_table, "cgnat eim", sessions / 4,
			 sessions * 64);
  clib_bihash_init_8_8 (&pt->reverse_table, "cgnat reverse", sessions / 4,
			sessions * 32);
  /* The session tables follow the pools (ADR 0064): the smallest table
   * here, remade to the worker's pool shares as pools come and go. */
  cgnat_table_init (&pt->in2out_table, 0);
  cgnat_table_init (&pt->out2in_table, 0);
  pt->ring_size = cm->ring_size;
  vec_validate (pt->ring, pt->ring_size - 1);
  pt->events_size = 256;
  vec_validate (pt->events, pt->events_size - 1);
}

/*
 * The worker's two session tables sized to the sum of its pool shares
 * (ADR 0064): called from the three paths that change a worker's pools,
 * each under the barrier the pool path takes. When the sum moved, the
 * tables are made again at the new size and the live sessions of the
 * worker's pools reinserted from their own fields, bounded by the sum,
 * one shot per change.
 */
static void
cgnat_tables_remake_thread (cgnat_per_thread_t *pt)
{
  cgnat_table_t in2out, out2in;
  u64 capacity = 0;
  for (u32 i = 0; i < vec_len (pt->pools); i++)
    capacity += pt->pools[i].capacity;
  capacity = clib_min (capacity, 0xffffffffULL);
  if (capacity == pt->in2out_table.capacity)
    return;
  cgnat_table_init (&in2out, capacity);
  cgnat_table_init (&out2in, capacity);
  for (u32 i = 0; i < vec_len (pt->pools); i++)
    {
      cgnat_session_t *s;
      pool_foreach (s, pt->pools[i].sessions)
	{
	  u64 k_in[2], k_out[2];
	  cgnat_session_keys (s, k_in, k_out);
	  cgnat_table_add (&in2out, k_in, cgnat_table_hash (k_in),
			   cgnat_session_value (i, s - pt->pools[i].sessions));
	  cgnat_table_add (&out2in, k_out, cgnat_table_hash (k_out),
			   cgnat_session_value (i, s - pt->pools[i].sessions));
	}
    }
  cgnat_table_free (&pt->in2out_table);
  cgnat_table_free (&pt->out2in_table);
  pt->in2out_table = in2out;
  pt->out2in_table = out2in;
}

/* A pool's session pool on one worker, fixed at the share. */
void
cgnat_pool_init_thread (cgnat_per_thread_t *pt, u32 pool_index, u32 capacity)
{
  cgnat_pool_per_thread_t *pp;
  vec_validate (pt->pools, pool_index);
  vec_validate (pt->counters, pool_index);
  vec_validate (pt->lru, (pool_index + 1) * CGNAT_N_LRU - 1);
  pp = &pt->pools[pool_index];
  clib_memset (pp, 0, sizeof (*pp));
  clib_memset (&pt->counters[pool_index], 0, sizeof (pt->counters[0]));
  pp->capacity = clib_max (capacity, 1);
  pool_init_fixed (pp->sessions, pp->capacity);
  for (u32 l = 0; l < CGNAT_N_LRU; l++)
    pt->lru[pool_index * CGNAT_N_LRU + l] = CGNAT_LIST_EMPTY;
  cgnat_tables_remake_thread (pt);
}

/* Every session of the pool on one worker gone, the mappings kept with
 * their blocks and their bitmaps cleared: a flow resumes with the same
 * port by the keyed choice (ADR 0062 point 11). Under the barrier. */
static void
pool_sessions_clear_thread (cgnat_per_thread_t *pt, u32 pool_index, f64 now)
{
  cgnat_main_t *cm = &cgnat_main;
  cgnat_pool_t *p = pool_elt_at_index (cm->pools, pool_index);
  cgnat_pool_per_thread_t *pp;
  cgnat_session_t *s;
  cgnat_mapping_t *m;

  if (pool_index >= vec_len (pt->pools))
    return;
  pp = &pt->pools[pool_index];
  pool_foreach (s, pp->sessions)
    cgnat_session_free (pt, p, s, now, 0);
  /* The rest ring starts at the clear for every port (rfc6888 REQ-8's
   * state loss sentence) with the first-choice exception in the take. */
  pool_foreach (m, pt->mappings)
    if (m->pool_index == pool_index)
      for (u32 b = 0; b < m->n_blocks; b++)
	for (u32 i = 0; i < vec_len (m->rest_until[b]); i++)
	  m->rest_until[b][i] = cgnat_rest_deadline (now, p->port_reuse_timeout);
}

void
cgnat_pool_sessions_clear (u32 pool_index)
{
  cgnat_main_t *cm = &cgnat_main;
  f64 now = vlib_time_now (cm->vlib_main);
  for (u32 t = 0; t < vec_len (cm->per_thread); t++)
    pool_sessions_clear_thread (&cm->per_thread[t], pool_index, now);
}

void
cgnat_pool_free_thread (cgnat_per_thread_t *pt, u32 pool_index)
{
  cgnat_main_t *cm = &cgnat_main;
  cgnat_mapping_t *m;
  if (pool_index >= vec_len (pt->pools))
    return;
  /* The pool's mappings go with it (cgnat_pool_del): their owner
   * entries, their tables, their vectors, and their places on the
   * sweep list (a withdrawn mapping still being swept would otherwise
   * be visited after its slot was freed). */
  for (u32 i = 0; i < vec_len (pt->sweep);)
    {
      m = pool_elt_at_index (pt->mappings, pt->sweep[i]);
      if (m->pool_index == pool_index)
	{
	  vec_del1 (pt->sweep, i);
	  vec_del1 (pt->sweep_blocks, i);
	}
      else
	i++;
    }
  pool_foreach (m, pt->mappings)
    if (m->pool_index == pool_index)
      {
	clib_bihash_kv_8_8_t kv = { .key = cgnat_owner_key (m->fib_index,
							  m->inside.as_u32) };
	clib_bihash_add_del_8_8 (&cm->owner_table, &kv, 0);
	clib_bihash_add_del_8_8 (&pt->mapping_table, &kv, 0);
	if (m->installed)
	  {
	    /* A withdrawn mapping's tally and pending entry went with
	     * its delete command. */
	    hash_unset (cm->owner_pending, kv.key);
	    pt->n_mappings--;
	  }
	for (u32 b = 0; b < m->n_blocks; b++)
	  {
	    clib_bitmap_free (m->in_use[b]);
	    vec_free (m->rest_until[b]);
	  }
	pool_put (pt->mappings, m);
      }
  pool_free (pt->pools[pool_index].sessions);
  clib_memset (&pt->pools[pool_index], 0, sizeof (pt->pools[0]));
  for (u32 l = 0; l < CGNAT_N_LRU; l++)
    pt->lru[pool_index * CGNAT_N_LRU + l] = CGNAT_LIST_EMPTY;
  cgnat_tables_remake_thread (pt);
}

/*
 * The resize (ADR 0062 point 11): refused when any worker holds more
 * sessions than its new share, else every worker's pool is cleared
 * and re-made at the share under one barrier; the mappings stay.
 */
int
cgnat_pool_resize (u32 pool_index, u32 max_sessions)
{
  cgnat_main_t *cm = &cgnat_main;
  vlib_main_t *vm = cm->vlib_main;
  u32 n = vlib_get_n_threads ();
  u32 workers = n > 1 ? n - 1 : 1;
  u32 share = max_sessions / workers;
  f64 now = vlib_time_now (vm);

  for (u32 t = (n > 1); t < n; t++)
    {
      cgnat_per_thread_t *pt = &cm->per_thread[t];
      u32 cap = share + (t == (u32) (n > 1) ? max_sessions % workers : 0);
      if (pool_index < vec_len (pt->pools) &&
	  pt->pools[pool_index].n_sessions > cap)
	{
	  vlib_log_warn (cm->log_class,
			 "pool resize refused: worker %u holds %u sessions, max_sessions %u gives it %u",
			 t, pt->pools[pool_index].n_sessions, max_sessions, cap);
	  return VNET_API_ERROR_TABLE_TOO_BIG;
	}
    }
  vlib_worker_thread_barrier_sync (vm);
  cm->barriers++;
  for (u32 t = (n > 1); t < n; t++)
    {
      cgnat_per_thread_t *pt = &cm->per_thread[t];
      u32 cap = share + (t == (u32) (n > 1) ? max_sessions % workers : 0);
      pool_sessions_clear_thread (pt, pool_index, now);
      pool_free (pt->pools[pool_index].sessions);
      pt->pools[pool_index].sessions = 0;
      pt->pools[pool_index].capacity = clib_max (cap, 1);
      pt->pools[pool_index].n_sessions = 0;
      pool_init_fixed (pt->pools[pool_index].sessions,
		       pt->pools[pool_index].capacity);
      cgnat_tables_remake_thread (pt);
    }
  vlib_worker_thread_barrier_release (vm);
  return 0;
}

void
cgnat_pool_counters_sum (u32 pool_index, cgnat_pool_counters_t *out,
			 u64 *sessions)
{
  cgnat_main_t *cm = &cgnat_main;
  clib_memset (out, 0, sizeof (*out));
  *sessions = 0;
  for (u32 t = 0; t < vec_len (cm->per_thread); t++)
    {
      cgnat_per_thread_t *pt = &cm->per_thread[t];
      if (pool_index >= vec_len (pt->counters))
	continue;
      cgnat_pool_counters_t *c = &pt->counters[pool_index];
      u64 *o = (u64 *) out, *i = (u64 *) c;
      for (u32 k = 0; k < sizeof (*out) / sizeof (u64); k++)
	o[k] += i[k];
      *sessions += pt->pools[pool_index].n_sessions;
    }
}

/* ---- Context A: the commands ---- */

/* The owner and the mapping index for (fib, inside) from the shared
 * owner table. */
int
cgnat_mapping_find (u32 fib_index, ip4_address_t inside, u16 *owner,
		    u32 *index)
{
  cgnat_main_t *cm = &cgnat_main;
  clib_bihash_kv_8_8_t kv = { .key = cgnat_owner_key (fib_index,
						      inside.as_u32) };
  if (clib_bihash_search_8_8 (&cm->owner_table, &kv, &kv))
    return 0;
  *owner = kv.value >> 32;
  *index = (u32) kv.value;
  return 1;
}

static int
ring_push (cgnat_per_thread_t *pt, const cgnat_command_t *c)
{
  u32 tail = pt->ring_tail, head = pt->ring_head;
  if (tail - head >= pt->ring_size)
    {
      pt->ring_full_drops++;
      return VNET_API_ERROR_QUEUE_FULL;
    }
  pt->ring[tail % pt->ring_size] = *c;
  /* The slot is complete before the tail moves: the owner reads the
   * tail, then the slot. */
  CLIB_MEMORY_STORE_BARRIER ();
  pt->ring_tail = tail + 1;
  return 0;
}

static void
owner_interrupt (cgnat_main_t *cm, u16 owner)
{
  vlib_node_set_interrupt_pending (vlib_get_main_by_index (owner),
				   cm->apply_node_index);
}

/* The owner of a key the main thread has queued or the owner has
 * installed (cgnat.h owner_pending), else CGNAT_NO_OWNER; the pool
 * index rides in the value so a delete can keep the pool's tally. */
static u16
owner_of_key (cgnat_main_t *cm, u64 key, u32 *pool_index)
{
  uword *p = hash_get (cm->owner_pending, key);
  if (!p)
    return CGNAT_NO_OWNER;
  *pool_index = p[0] >> 16;
  return (u16) p[0];
}

/*
 * The upsert (rule 12, CGN-99): a new mapping is given an owner by
 * bng_qos's rule (ADR 0060 point 3, seeded by the table and address so
 * the session plugins' QoS owner lands on the same worker, osvbng
 * #456) and queued to it; a programmed one is queued to its owner as
 * its new set of blocks. The reply says the command is queued; the
 * owner installs on its next interrupt.
 */
int
cgnat_mapping_upsert (const cgnat_mapping_args_t *a)
{
  cgnat_main_t *cm = &cgnat_main;
  cgnat_pool_t *p = cgnat_pool_by_id (a->pool_id);
  cgnat_command_t c = { .is_add = 1 };
  u32 fib_index;
  u16 owner;
  int rv;

  if (!cm->qos)
    return VNET_API_ERROR_FEATURE_DISABLED;
  if (!p)
    return VNET_API_ERROR_NO_SUCH_ENTRY;
  if (a->n_blocks == 0 || a->n_blocks > p->max_blocks)
    return VNET_API_ERROR_INVALID_VALUE;
  fib_index = fib_table_find (FIB_PROTOCOL_IP4, a->vrf_id);
  if (fib_index == ~0)
    return VNET_API_ERROR_NO_SUCH_FIB;
  {
    int inside = 0;
    for (u32 i = 0; i < p->n_inside; i++)
      inside |= p->inside_fib_indices[i] == fib_index;
    if (!inside)
      return VNET_API_ERROR_NO_SUCH_FIB;
  }
  c.fib_index = fib_index;
  c.inside = a->inside;
  c.pool_index = p - cm->pools;
  c.n_blocks = a->n_blocks;
  c.rest_ports = a->rest_ports != 0;
  for (u32 b = 0; b < a->n_blocks; b++)
    {
      cgnat_block_t *blk = &c.blocks[b];
      u32 n_ports = a->blocks[b].port_end - a->blocks[b].port_start + 1;
      u32 pfx;
      /* One block size, or (1.2) several whole ones on the block grid:
       * a deterministic pool's range (cgnat.h cgnat_block_t). */
      if (a->blocks[b].port_end < a->blocks[b].port_start ||
	  n_ports < p->block_size || n_ports % p->block_size ||
	  a->blocks[b].port_start < p->port_range_start ||
	  a->blocks[b].port_end > p->port_range_end ||
	  (a->blocks[b].port_start - p->port_range_start) % p->block_size)
	return VNET_API_ERROR_INVALID_VALUE;
      for (pfx = 0; pfx < vec_len (p->prefixes); pfx++)
	{
	  const fib_prefix_t *fp = &p->prefixes[pfx].prefix;
	  u32 mask = fp->fp_len ? clib_host_to_net_u32 (~0u << (32 - fp->fp_len)) : 0;
	  if ((a->blocks[b].outside.as_u32 & mask) == fp->fp_addr.ip4.as_u32)
	    break;
	}
      if (pfx == vec_len (p->prefixes))
	return VNET_API_ERROR_INVALID_VALUE;
      blk->outside = a->blocks[b].outside;
      blk->port_start = a->blocks[b].port_start;
      blk->n_ports = n_ports;
      blk->prefix_index = pfx;
      blk->address_offset =
	clib_net_to_host_u32 (a->blocks[b].outside.as_u32) -
	clib_net_to_host_u32 (p->prefixes[pfx].prefix.fp_addr.ip4.as_u32);
      blk->block_index = cgnat_block_of_port (p, a->blocks[b].port_start);
    }
  {
    u32 old_pool;
    owner = owner_of_key (cm, cgnat_owner_key (fib_index, a->inside.as_u32),
			  &old_pool);
    /* A mapping moves pools through a delete and an add (its blocks
     * belong to one pool); the control plane's driver does that, the
     * plugin refuses the shortcut rather than guess. */
    if (owner != CGNAT_NO_OWNER && old_pool != c.pool_index)
      return VNET_API_ERROR_INVALID_VALUE;
  }
  if (owner == CGNAT_NO_OWNER)
    {
      u32 seed = bng_qos_owner_seed (fib_index, a->inside.as_u32);
      owner = a->sw_if_index == ~0 || !vnet_sw_interface_is_valid (cm->vnet_main, a->sw_if_index) ?
		(vlib_num_workers () ? 1 + seed % vlib_num_workers () : 0) :
		cm->qos->fn.owner (a->sw_if_index, seed);
      if (cm->per_thread[owner].n_mappings >= cm->per_thread[owner].mapping_capacity)
	return VNET_API_ERROR_LIMIT_EXCEEDED;
      c.owner = owner;
      rv = ring_push (&cm->per_thread[owner], &c);
      if (rv)
	return rv;
      hash_set (cm->owner_pending, cgnat_owner_key (fib_index, a->inside.as_u32),
		((uword) c.pool_index << 16) | owner);
      cm->per_thread[owner].n_mappings++;
      p->n_mappings++;
    }
  else
    {
      c.owner = owner;
      rv = ring_push (&cm->per_thread[owner], &c);
      if (rv)
	return rv;
    }
  owner_interrupt (cm, owner);
  return 0;
}

int
cgnat_mapping_del (u32 vrf_id, ip4_address_t inside)
{
  cgnat_main_t *cm = &cgnat_main;
  cgnat_command_t c = { .is_add = 0 };
  u32 fib_index = fib_table_find (FIB_PROTOCOL_IP4, vrf_id), pool_index;
  u16 owner;
  int rv;

  if (fib_index == ~0)
    return 0;
  owner = owner_of_key (cm, cgnat_owner_key (fib_index, inside.as_u32),
			&pool_index);
  if (owner == CGNAT_NO_OWNER)
    return 0;
  c.fib_index = fib_index;
  c.inside = inside;
  c.owner = owner;
  rv = ring_push (&cm->per_thread[owner], &c);
  if (rv)
    return rv;
  hash_unset (cm->owner_pending, cgnat_owner_key (fib_index, inside.as_u32));
  cm->per_thread[owner].n_mappings--;
  if (!pool_is_free_index (cm->pools, pool_index))
    pool_elt_at_index (cm->pools, pool_index)->n_mappings--;
  owner_interrupt (cm, owner);
  return 0;
}

/* ---- Context B: the owner installs and withdraws ---- */

/* The owner entries of a block: one per block size it spans (a range
 * of several, 1.2), so out2in's one-load lookup by the destination
 * port's block is unchanged whatever the block's length. */
static void
block_owner_set (cgnat_main_t *cm, cgnat_pool_t *p, const cgnat_block_t *blk,
		 u16 owner)
{
  cgnat_prefix_t *pf = &p->prefixes[blk->prefix_index];
  u64 i = (u64) blk->address_offset * p->blocks_per_address + blk->block_index;
  u32 n = blk->n_ports / p->block_size;
  for (u32 k = 0; k < n && i + k < vec_len (pf->owner_by_block); k++)
    pf->owner_by_block[i + k] = owner;
}

/* After a pool's shape or capacity was rewritten (cgnat_pool_upsert,
 * under the barrier): the prefix tables were re-made empty and the
 * mappings stayed, so every installed block's owner entry is written
 * again, its place recomputed against the new shape. A block the new
 * shape does not hold (a prefix that left, a changed block size or
 * range) stays unowned until the control plane re-asserts the mapping;
 * the first build left every block unowned after a max-sessions raise
 * and inbound packets died at out2in (ADR 0062 point 11 wants the
 * flows resuming). */
void
cgnat_pool_block_owners_rebuild (u32 pool_index)
{
  cgnat_main_t *cm = &cgnat_main;
  cgnat_pool_t *p = pool_elt_at_index (cm->pools, pool_index);
  for (u32 t = 0; t < vec_len (cm->per_thread); t++)
    {
      cgnat_mapping_t *m;
      pool_foreach (m, cm->per_thread[t].mappings)
	{
	  if (m->pool_index != pool_index || !m->installed)
	    continue;
	  for (u32 b = 0; b < m->n_blocks; b++)
	    {
	      cgnat_block_t *blk = &m->blocks[b];
	      u32 pfx;
	      for (pfx = 0; pfx < vec_len (p->prefixes); pfx++)
		{
		  const fib_prefix_t *fp = &p->prefixes[pfx].prefix;
		  u32 mask =
		    fp->fp_len ? clib_host_to_net_u32 (~0u << (32 - fp->fp_len)) : 0;
		  if ((blk->outside.as_u32 & mask) == fp->fp_addr.ip4.as_u32)
		    break;
		}
	      if (pfx == vec_len (p->prefixes) || blk->n_ports < p->block_size ||
		  blk->n_ports % p->block_size ||
		  blk->port_start < p->port_range_start ||
		  blk->port_start + blk->n_ports - 1 > p->port_range_end ||
		  (blk->port_start - p->port_range_start) % p->block_size)
		continue;
	      blk->prefix_index = pfx;
	      blk->address_offset =
		clib_net_to_host_u32 (blk->outside.as_u32) -
		clib_net_to_host_u32 (p->prefixes[pfx].prefix.fp_addr.ip4.as_u32);
	      blk->block_index = cgnat_block_of_port (p, blk->port_start);
	      block_owner_set (cm, p, blk, m->owner);
	    }
	}
    }
}

static void
block_alloc (cgnat_mapping_t *m, u32 b, u32 rest_until)
{
  /* The range once per protocol (cgnat.h, cgnat_port_index). */
  u32 n = CGNAT_N_PROTO * m->blocks[b].n_ports;
  /* The slot may still carry the vectors of a block that left in this
   * reshape (freed from the copy below): fresh vectors, never grown
   * from the stale pointer. */
  m->in_use[b] = 0;
  m->rest_until[b] = 0;
  clib_bitmap_alloc (m->in_use[b], n);
  vec_validate (m->rest_until[b], n - 1);
  for (u32 i = 0; i < n; i++)
    m->rest_until[b][i] = rest_until;
}

static void
block_free (cgnat_mapping_t *m, u32 b)
{
  clib_bitmap_free (m->in_use[b]);
  vec_free (m->rest_until[b]);
}

/* Ends every session of a mapping on the blocks of the mask, in
 * slices: a withdrawn mapping may hold max_sessions_per_subscriber of
 * them, and the interrupt visit is bounded. Returns whether any are
 * left. */
static int
sweep_slice (cgnat_per_thread_t *pt, cgnat_pool_t *p, cgnat_mapping_t *m,
	     u32 block_mask, f64 now)
{
  u32 n = 0, cur = m->sessions.head;
  while (cur != CGNAT_LIST_END && n < 256)
    {
      cgnat_session_t *s =
	pool_elt_at_index (pt->pools[m->pool_index].sessions, cur);
      cgnat_eim_t *e = pool_elt_at_index (pt->eims, s->eim_index);
      u32 next = s->map_next;
      if (block_mask & (1u << e->block))
	{
	  cgnat_session_free (pt, p, s, now, 0);
	  n++;
	}
      cur = next;
    }
  return cur != CGNAT_LIST_END;
}

static void
mapping_install (cgnat_main_t *cm, cgnat_per_thread_t *pt,
		 const cgnat_command_t *c, f64 now)
{
  cgnat_pool_t *p = pool_elt_at_index (cm->pools, c->pool_index);
  clib_bihash_kv_8_8_t kv = { .key = cgnat_owner_key (c->fib_index,
						      c->inside.as_u32) };
  cgnat_mapping_t *m;
  u32 index;
  /* A block new to this instance hands out any free port at once; one
   * re-asserted after a state loss rests (rfc6888 REQ-8; Brandon
   * 2026-11-21: the rest is the deallocation's and the state loss's,
   * never a fresh block's). */
  u32 rest_until =
    c->rest_ports ? cgnat_rest_deadline (now, p->port_reuse_timeout) : 0;

  if (!clib_bihash_search_8_8 (&pt->mapping_table, &kv, &kv))
    {
      /* The new shape of a programmed mapping: a block that stays keeps
       * its bitmap and sessions, one that leaves is swept, one that
       * joins is installed; no moment with the mapping absent. */
      u32 keep = 0, leave = 0;
      index = (u32) kv.value;
      m = pool_elt_at_index (pt->mappings, index);
      cgnat_mapping_t old = *m;
      /* A block is the same block when its address, start and length
       * agree; a range that grew or shrank at the same start (1.2) is a
       * block leaving and another joining, so its bitmap is re-made at
       * the new length and its sessions end with the old. */
      for (u32 ob = 0; ob < old.n_blocks; ob++)
	{
	  int stays = 0;
	  for (u32 nb = 0; nb < c->n_blocks; nb++)
	    if (c->blocks[nb].outside.as_u32 == old.blocks[ob].outside.as_u32 &&
		c->blocks[nb].port_start == old.blocks[ob].port_start &&
		c->blocks[nb].n_ports == old.blocks[ob].n_ports)
	      stays = 1;
	  if (!stays)
	    leave |= 1u << ob;
	}
      if (leave)
	{
	  /* The leaving blocks' owner entries first (no new packet
	   * reaches them), then their sessions, then the vectors. */
	  for (u32 ob = 0; ob < old.n_blocks; ob++)
	    if (leave & (1u << ob))
	      block_owner_set (cm, p, &old.blocks[ob], CGNAT_NO_OWNER);
	  while (sweep_slice (pt, p, m, leave, now))
	    ;
	}
      for (u32 nb = 0; nb < c->n_blocks; nb++)
	{
	  int found = -1;
	  for (u32 ob = 0; ob < old.n_blocks; ob++)
	    if (c->blocks[nb].outside.as_u32 == old.blocks[ob].outside.as_u32 &&
		c->blocks[nb].port_start == old.blocks[ob].port_start &&
		c->blocks[nb].n_ports == old.blocks[ob].n_ports)
	      found = ob;
	  m->blocks[nb] = c->blocks[nb];
	  if (found >= 0)
	    {
	      m->in_use[nb] = old.in_use[found];
	      m->rest_until[nb] = old.rest_until[found];
	      keep |= 1u << found;
	    }
	  else
	    block_alloc (m, nb, rest_until);
	}
      for (u32 ob = 0; ob < old.n_blocks; ob++)
	if (!(keep & (1u << ob)))
	  {
	    cgnat_mapping_t tmp = old;
	    block_free (&tmp, ob);
	  }
      /* The EIM entries that stay point at blocks by index: a stayed
       * block may have moved slot, so they are renumbered. */
      {
	cgnat_eim_t *e;
	pool_foreach (e, pt->eims)
	  if (e->mapping_index == index)
	    {
	      u16 port = clib_net_to_host_u16 (e->outside_port);
	      for (u32 nb = 0; nb < c->n_blocks; nb++)
		if (c->blocks[nb].outside.as_u32 == e->outside.as_u32 &&
		    port >= c->blocks[nb].port_start &&
		    port < c->blocks[nb].port_start + c->blocks[nb].n_ports)
		  e->block = nb;
	    }
      }
      m->n_blocks = c->n_blocks;
      m->ports_in_use = 0;
      for (u32 nb = 0; nb < c->n_blocks; nb++)
	m->ports_in_use += clib_bitmap_count_set_bits (m->in_use[nb]);
      for (u32 nb = 0; nb < c->n_blocks; nb++)
	block_owner_set (cm, p, &m->blocks[nb], c->owner);
      return;
    }

  if (pool_elts (pt->mappings) >= pt->mapping_capacity)
    return; /* the main thread counted the capacity before queuing */
  pool_get_aligned_zero (pt->mappings, m, CLIB_CACHE_LINE_BYTES);
  index = m - pt->mappings;
  m->fib_index = c->fib_index;
  m->inside = c->inside;
  m->pool_index = c->pool_index;
  m->max_sessions = p->max_sessions_per_subscriber;
  m->rate_limit = p->session_rate_limit;
  m->rate_tokens = p->session_rate_limit;
  m->rate_refill_at = now + 1;
  m->owner = c->owner;
  m->n_blocks = c->n_blocks;
  m->sessions = CGNAT_LIST_EMPTY;
  for (u32 b = 0; b < c->n_blocks; b++)
    {
      m->blocks[b] = c->blocks[b];
      block_alloc (m, b, rest_until);
    }
  m->installed = 1;
  kv.value = index;
  clib_bihash_add_del_8_8 (&pt->mapping_table, &kv, 1);
  /* The shared tables last, once everything a packet needs is there:
   * the in2out owner entry and the block owner entries. */
  kv.value = ((u64) c->owner << 32) | index;
  clib_bihash_add_del_8_8 (&cm->owner_table, &kv, 1);
  for (u32 b = 0; b < c->n_blocks; b++)
    block_owner_set (cm, p, &m->blocks[b], c->owner);
}

static void
mapping_withdraw (cgnat_main_t *cm, cgnat_per_thread_t *pt,
		  const cgnat_command_t *c, f64 now)
{
  clib_bihash_kv_8_8_t kv = { .key = cgnat_owner_key (c->fib_index,
						      c->inside.as_u32) };
  cgnat_mapping_t *m;
  cgnat_pool_t *p;
  u32 index;

  if (clib_bihash_search_8_8 (&pt->mapping_table, &kv, &kv))
    return; /* never installed, or withdrawn already: idempotent */
  index = (u32) kv.value;
  m = pool_elt_at_index (pt->mappings, index);
  p = pool_elt_at_index (cm->pools, m->pool_index);
  /* The owner entries first, so no new packet arrives, then the
   * sessions in slices from the sweep node, then the mapping itself
   * (the sweep frees it when the list is empty). */
  clib_bihash_add_del_8_8 (&cm->owner_table, &kv, 0);
  clib_bihash_add_del_8_8 (&pt->mapping_table, &kv, 0);
  for (u32 b = 0; b < m->n_blocks; b++)
    block_owner_set (cm, p, &m->blocks[b], CGNAT_NO_OWNER);
  m->installed = 0;
  vec_add1 (pt->sweep, index);
  vec_add1 (pt->sweep_blocks, ~0u);
  /* The owner's copy of the sweep node: this runs on the owner, or on
   * the main thread for it under the pool delete's barrier. */
  vlib_node_set_interrupt_pending (vlib_get_main_by_index (c->owner),
				   cm->sweep_node_index);
}

/* Up to cap commands of the ring applied to this worker's tables.
 * Returns whether any remain. */
static int
ring_drain (cgnat_main_t *cm, cgnat_per_thread_t *pt, f64 now, u32 cap)
{
  u32 n = 0;
  while (pt->ring_head != pt->ring_tail && n < cap)
    {
      cgnat_command_t *c = &pt->ring[pt->ring_head % pt->ring_size];
      if (c->is_add)
	mapping_install (cm, pt, c, now);
      else
	mapping_withdraw (cm, pt, c, now);
      CLIB_MEMORY_STORE_BARRIER ();
      pt->ring_head++;
      n++;
    }
  return pt->ring_head != pt->ring_tail;
}

/* Every worker's ring emptied by the main thread while the workers
 * stand at the barrier (cgnat_pool_del's): a mapping queued to its
 * owner but not yet installed would otherwise outlive its pool in the
 * ring and be installed against a freed pool index. */
void
cgnat_rings_drain_under_barrier (void)
{
  cgnat_main_t *cm = &cgnat_main;
  f64 now = vlib_time_now (cm->vlib_main);
  for (u32 t = 0; t < vec_len (cm->per_thread); t++)
    ring_drain (cm, &cm->per_thread[t], now, ~0u);
}

/*
 * cgnat-mapping-apply: the owner drains its command ring. Capped per
 * visit and re-armed when commands remain (plugins/CLAUDE.md, the
 * coalescing rule), so a burst of mappings never holds the worker.
 */
static uword
cgnat_mapping_apply_fn (vlib_main_t *vm, vlib_node_runtime_t *node,
			vlib_frame_t *frame)
{
  cgnat_main_t *cm = &cgnat_main;
  cgnat_per_thread_t *pt = &cm->per_thread[vm->thread_index];

  if (ring_drain (cm, pt, vlib_time_now (vm), 64))
    vlib_node_set_interrupt_pending (vm, node->node_index);
  return 0;
}

VLIB_REGISTER_NODE (cgnat_mapping_apply_node) = {
  .function = cgnat_mapping_apply_fn,
  .type = VLIB_NODE_TYPE_INPUT,
  .state = VLIB_NODE_STATE_INTERRUPT,
  .name = "cgnat-mapping-apply",
};

/* cgnat-sweep: ends the sessions of withdrawn mappings in slices and
 * frees the mapping when its list is empty. */
static uword
cgnat_sweep_fn (vlib_main_t *vm, vlib_node_runtime_t *node,
		vlib_frame_t *frame)
{
  cgnat_main_t *cm = &cgnat_main;
  cgnat_per_thread_t *pt = &cm->per_thread[vm->thread_index];
  f64 now = vlib_time_now (vm);
  u32 i = 0;

  while (i < vec_len (pt->sweep))
    {
      cgnat_mapping_t *m = pool_elt_at_index (pt->mappings, pt->sweep[i]);
      cgnat_pool_t *p = pool_elt_at_index (cm->pools, m->pool_index);
      if (sweep_slice (pt, p, m, pt->sweep_blocks[i], now))
	{
	  i++;
	  continue;
	}
      for (u32 b = 0; b < m->n_blocks; b++)
	block_free (m, b);
      pool_put (pt->mappings, m);
      vec_del1 (pt->sweep, i);
      vec_del1 (pt->sweep_blocks, i);
    }
  if (vec_len (pt->sweep))
    vlib_node_set_interrupt_pending (vm, node->node_index);
  return 0;
}

VLIB_REGISTER_NODE (cgnat_sweep_node) = {
  .function = cgnat_sweep_fn,
  .type = VLIB_NODE_TYPE_INPUT,
  .state = VLIB_NODE_STATE_INTERRUPT,
  .name = "cgnat-sweep",
};

/* ---- The refusal events (ports exhausted, the session limit) ---- */

/* On the owner: one slot in this worker's ring and a signal to the
 * process; a full ring drops and counts. */
void
cgnat_event_send (u32 fib_index, ip4_address_t inside, u32 pool_id,
		  u8 reason, u8 ip_proto)
{
  cgnat_main_t *cm = &cgnat_main;
  vlib_main_t *vm = vlib_get_main ();
  cgnat_per_thread_t *pt = &cm->per_thread[vm->thread_index];
  u32 tail = pt->events_tail;
  if (tail - pt->events_head >= pt->events_size)
    {
      pt->events_full_drops++;
      return;
    }
  pt->events[tail % pt->events_size] =
    (cgnat_event_t){ .fib_index = fib_index, .inside = inside, .pool_id = pool_id,
		     .reason = reason, .ip_proto = ip_proto };
  CLIB_MEMORY_STORE_BARRIER ();
  pt->events_tail = tail + 1;
  vlib_process_signal_event_mt (vlib_get_main_by_index (0),
				cm->event_process_index, 1, 0);
}

/* On the main thread: every worker's ring drained to the API clients
 * (cgnat_api.c sends). */
static uword
cgnat_event_process (vlib_main_t *vm, vlib_node_runtime_t *rt,
		     vlib_frame_t *f)
{
  cgnat_main_t *cm = &cgnat_main;
  uword *event_data = 0;
  cm->event_process_index = rt->node_index;
  while (1)
    {
      vlib_process_wait_for_event (vm);
      vlib_process_get_events (vm, &event_data);
      vec_reset_length (event_data);
      cgnat_events_drain ();
    }
  return 0;
}

VLIB_REGISTER_NODE (cgnat_event_process_node, static) = {
  .function = cgnat_event_process,
  .type = VLIB_NODE_TYPE_PROCESS,
  .name = "cgnat-event-process",
};

/* ---- Formatting, for the CLI and the dump ---- */

u8 *
format_cgnat_mapping (u8 *s, va_list *args)
{
  cgnat_mapping_t *m = va_arg (*args, cgnat_mapping_t *);
  cgnat_pool_t *p = pool_elt_at_index (cgnat_main.pools, m->pool_index);
  f64 now = vlib_time_now (vlib_get_main ());
  u32 resting = 0;
  /* A port in the rest ring and held by no session (rfc6888 REQ-8):
   * every port of a block re-asserted after a state loss, until the
   * reuse timeout passes or its first-choice flow takes it. Counted
   * here for the operator and the lab, never on the packet path. */
  for (u32 b = 0; b < m->n_blocks; b++)
    {
      if (!m->rest_until[b] || !m->in_use[b])
	continue;
      for (u32 i = 0; i < vec_len (m->rest_until[b]); i++)
	resting += m->rest_until[b][i] > (u32) now &&
		   !clib_bitmap_get_no_check (m->in_use[b], i);
    }
  s = format (s, "table %u %U pool %u owner thread %u%s: %u sessions, %u ports in use, %u resting,",
	      cgnat_pool_vrf_id (m->fib_index), format_ip4_address, &m->inside,
	      p->pool_id, m->owner, m->installed ? "" : " (withdrawing)",
	      m->n_sessions, m->ports_in_use, resting);
  for (u32 b = 0; b < m->n_blocks; b++)
    s = format (s, " %U:%u-%u", format_ip4_address, &m->blocks[b].outside,
		m->blocks[b].port_start,
		m->blocks[b].port_start + m->blocks[b].n_ports - 1);
  s = format (s, "\n    in2out %llu pkts %llu bytes, out2in %llu pkts %llu bytes, drops: exhausted %llu limit %llu rate %llu portless %llu",
	      m->in2out_packets, m->in2out_bytes, m->out2in_packets,
	      m->out2in_bytes, m->port_exhaustion_drops,
	      m->session_limit_drops, m->rate_limit_drops, m->portless_drops);
  return s;
}

u8 *
format_cgnat_session (u8 *s, va_list *args)
{
  cgnat_session_t *se = va_arg (*args, cgnat_session_t *);
  static const char *protos[] = { "udp", "tcp", "icmp" };
  static const char *tcp[] = { "closed", "trans-out", "trans-in",
			       "established", "fin-out", "fin-in", "closing" };
  s = format (s, "%s %U:%u -> %U:%u as %U:%u", protos[se->proto],
	      format_ip4_address, &se->inside,
	      clib_net_to_host_u16 (se->inside_port), format_ip4_address,
	      &se->remote, clib_net_to_host_u16 (se->remote_port),
	      format_ip4_address, &se->outside,
	      clib_net_to_host_u16 (se->outside_port));
  if (se->proto == CGNAT_PROTO_TCP)
    s = format (s, " %s", tcp[se->tcp_state]);
  s = format (s, " in2out %llu out2in %llu idle %.0fs", se->packets_in2out,
	      se->packets_out2in,
	      vlib_time_now (cgnat_main.vlib_main) - se->last_heard);
  return s;
}

static clib_error_t *
show_cgnat_mappings_fn (vlib_main_t *vm, unformat_input_t *input,
			vlib_cli_command_t *cmd)
{
  cgnat_main_t *cm = &cgnat_main;
  cgnat_mapping_t *m;
  u32 n = 0;
  for (u32 t = 0; t < vec_len (cm->per_thread); t++)
    pool_foreach (m, cm->per_thread[t].mappings)
      {
	vlib_cli_output (vm, "%U", format_cgnat_mapping, m);
	n++;
      }
  vlib_cli_output (vm, "%u mappings", n);
  return 0;
}

/* The CLI, like the API, holds every worker at the barrier for a
 * command not marked mp safe; the mapping and show paths take none
 * (the churn's first run with workers waited its whole deadline on
 * owners that could not run). */
VLIB_CLI_COMMAND (show_cgnat_mappings_command, static) = {
  .path = "show cgnat mappings",
  .short_help = "show cgnat mappings",
  .function = show_cgnat_mappings_fn,
  .is_mp_safe = 1,
};

static clib_error_t *
show_cgnat_sessions_fn (vlib_main_t *vm, unformat_input_t *input,
			vlib_cli_command_t *cmd)
{
  cgnat_main_t *cm = &cgnat_main;
  ip4_address_t filter = { 0 };
  int filtered = 0;
  u32 n = 0;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "%U", unformat_ip4_address, &filter))
	filtered = 1;
      else
	return clib_error_return (0, "parse error: '%U'",
				  format_unformat_error, input);
    }
  for (u32 t = 0; t < vec_len (cm->per_thread); t++)
    {
      cgnat_per_thread_t *pt = &cm->per_thread[t];
      for (u32 pi = 0; pi < vec_len (pt->pools); pi++)
	{
	  cgnat_session_t *s;
	  pool_foreach (s, pt->pools[pi].sessions)
	    {
	      if (filtered && s->inside.as_u32 != filter.as_u32 &&
		  s->outside.as_u32 != filter.as_u32)
		continue;
	      vlib_cli_output (vm, "  thread %u %U", t, format_cgnat_session, s);
	      n++;
	    }
	}
    }
  vlib_cli_output (vm, "%u sessions", n);
  return 0;
}

VLIB_CLI_COMMAND (show_cgnat_sessions_command, static) = {
  .path = "show cgnat sessions",
  .short_help = "show cgnat sessions [<inside or outside address>]",
  .function = show_cgnat_sessions_fn,
  .is_mp_safe = 1,
};

static clib_error_t *
cgnat_mapping_command_fn (vlib_main_t *vm, unformat_input_t *input,
			  vlib_cli_command_t *cmd)
{
  cgnat_mapping_args_t a = { .sw_if_index = ~0 };
  int del = 0, rv;
  u32 start, end;
  ip4_address_t out;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "del"))
	del = 1;
      else if (unformat (input, "pool %u", &a.pool_id))
	;
      else if (unformat (input, "table %u", &a.vrf_id))
	;
      else if (unformat (input, "inside %U", unformat_ip4_address, &a.inside))
	;
      else if (unformat (input, "port %U", unformat_vnet_sw_interface,
			 cgnat_main.vnet_main, &a.sw_if_index))
	;
      else if (unformat (input, "rest"))
	a.rest_ports = 1;
      else if (unformat (input, "block %U %u-%u", unformat_ip4_address, &out,
			 &start, &end) &&
	       a.n_blocks < CGNAT_MAX_BLOCKS)
	{
	  a.blocks[a.n_blocks].outside = out;
	  a.blocks[a.n_blocks].port_start = start;
	  a.blocks[a.n_blocks].port_end = end;
	  a.n_blocks++;
	}
      else
	return clib_error_return (0, "parse error: '%U'",
				  format_unformat_error, input);
    }
  rv = del ? cgnat_mapping_del (a.vrf_id, a.inside) : cgnat_mapping_upsert (&a);
  if (rv)
    return clib_error_return (0, "cgnat: %U", format_vnet_api_errno, rv);
  return 0;
}

/* Every ring empty, or a second gone by. */
static void
rings_wait (vlib_main_t *vm)
{
  cgnat_main_t *cm = &cgnat_main;
  f64 deadline = vlib_time_now (vm) + 1;
  for (;;)
    {
      int pending = 0;
      for (u32 t = 0; t < vec_len (cm->per_thread); t++)
	pending |= cm->per_thread[t].ring_head != cm->per_thread[t].ring_tail;
      if (!pending || vlib_time_now (vm) > deadline)
	return;
      vlib_process_suspend (vm, 1e-3);
    }
}

/*
 * The rig's churn: count mappings added then deleted, rounds times,
 * each a command on its owner's ring and an interrupt; the elapsed
 * time is the price of the interrupt delivery against v0's barrier per
 * mapping (context/design/cgnat.md, the churn scenario). Addresses from
 * base upward, block i of the outside address advancing by the pool's
 * blocks per address. The command yields every 256 commands and waits
 * for the rings at the end of each pass: a CLI process holds the main
 * thread, and without workers the main thread is also every owner, so
 * a pass that never yields fills the ring (the first run did, 4096
 * deep, at the third round).
 */
static clib_error_t *
cgnat_churn_command_fn (vlib_main_t *vm, unformat_input_t *input,
			vlib_cli_command_t *cmd)
{
  cgnat_mapping_args_t a = { .sw_if_index = ~0, .n_blocks = 1 };
  ip4_address_t base = { 0 }, outside = { 0 };
  u32 count = 1000, rounds = 1;
  cgnat_pool_t *p;
  f64 t0;
  int rv;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "pool %u", &a.pool_id))
	;
      else if (unformat (input, "table %u", &a.vrf_id))
	;
      else if (unformat (input, "base %U", unformat_ip4_address, &base))
	;
      else if (unformat (input, "outside %U", unformat_ip4_address, &outside))
	;
      else if (unformat (input, "count %u", &count))
	;
      else if (unformat (input, "rounds %u", &rounds))
	;
      else
	return clib_error_return (0, "parse error: '%U'",
				  format_unformat_error, input);
    }
  p = cgnat_pool_by_id (a.pool_id);
  if (!p)
    return clib_error_return (0, "no pool %u", a.pool_id);
  f64 t_push = 0, t_wait = 0, t;
  t0 = vlib_time_now (vm);
  for (u32 r = 0; r < rounds; r++)
    {
      t = vlib_time_now (vm);
      for (u32 i = 0; i < count; i++)
	{
	  u32 blk = i % p->blocks_per_address, addr = i / p->blocks_per_address;
	  a.inside.as_u32 = clib_host_to_net_u32 (clib_net_to_host_u32 (base.as_u32) + i);
	  a.blocks[0].outside.as_u32 =
	    clib_host_to_net_u32 (clib_net_to_host_u32 (outside.as_u32) + addr);
	  a.blocks[0].port_start = p->port_range_start + blk * p->block_size;
	  a.blocks[0].port_end = a.blocks[0].port_start + p->block_size - 1;
	  if ((rv = cgnat_mapping_upsert (&a)))
	    return clib_error_return (0, "add %u: %U", i, format_vnet_api_errno, rv);
	  if ((i & 255) == 255)
	    vlib_process_suspend (vm, 1e-4);
	}
      t_push += vlib_time_now (vm) - t;
      t = vlib_time_now (vm);
      rings_wait (vm);
      t_wait += vlib_time_now (vm) - t;
      t = vlib_time_now (vm);
      for (u32 i = 0; i < count; i++)
	{
	  a.inside.as_u32 = clib_host_to_net_u32 (clib_net_to_host_u32 (base.as_u32) + i);
	  if ((rv = cgnat_mapping_del (a.vrf_id, a.inside)))
	    return clib_error_return (0, "del %u: %U", i, format_vnet_api_errno, rv);
	  if ((i & 255) == 255)
	    vlib_process_suspend (vm, 1e-4);
	}
      t_push += vlib_time_now (vm) - t;
      t = vlib_time_now (vm);
      rings_wait (vm);
      t_wait += vlib_time_now (vm) - t;
    }
  vlib_cli_output (vm, "%u mappings added and deleted %u times in %.3f s (%.3f s queueing, %.3f s waiting for the owners), barriers taken by cgnat %llu",
		   count, rounds, vlib_time_now (vm) - t0, t_push, t_wait,
		   cgnat_main.barriers);
  return 0;
}

static clib_error_t *
show_cgnat_workers_fn (vlib_main_t *vm, unformat_input_t *input,
		       vlib_cli_command_t *cmd)
{
  cgnat_main_t *cm = &cgnat_main;
  for (u32 t = 0; t < vec_len (cm->per_thread); t++)
    {
      cgnat_per_thread_t *pt = &cm->per_thread[t];
      if (!pt->mapping_capacity)
	continue;
      vlib_cli_output (vm, "thread %u: %u of %u mappings, commands queued %u (ring %u, full refusals %u), sweeping %u, events queued %u (full drops %u), session tables %u entries in %u slots for %u",
		       t, pt->n_mappings, pt->mapping_capacity,
		       pt->ring_tail - pt->ring_head, pt->ring_size,
		       pt->ring_full_drops, vec_len (pt->sweep),
		       pt->events_tail - pt->events_head, pt->events_full_drops,
		       pt->in2out_table.n_entries, pt->in2out_table.mask + 1,
		       pt->in2out_table.capacity);
    }
  return 0;
}

VLIB_CLI_COMMAND (show_cgnat_workers_command, static) = {
  .path = "show cgnat workers",
  .short_help = "show cgnat workers",
  .function = show_cgnat_workers_fn,
  .is_mp_safe = 1,
};

VLIB_CLI_COMMAND (cgnat_churn_command, static) = {
  .path = "cgnat churn",
  .short_help = "cgnat churn pool <id> table <t> base <inside> outside <addr> [count <n>] [rounds <r>]",
  .function = cgnat_churn_command_fn,
  .is_mp_safe = 1,
};

VLIB_CLI_COMMAND (cgnat_mapping_command, static) = {
  .path = "cgnat mapping",
  .short_help = "cgnat mapping pool <id> table <t> inside <addr> [port <if>] [rest] block <outside> <a>-<b> [block ...] | del table <t> inside <addr>",
  .function = cgnat_mapping_command_fn,
  .is_mp_safe = 1,
};
