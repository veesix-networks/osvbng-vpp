/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * What a pool's sessions are kept in (osvbng ADR 0138). Everything its
 * max_sessions can need is mapped and written when the pool is made or
 * resized: the sessions, their endpoint entries, and the tables that find
 * both. So what does not fit is known then, and the pool is made for as
 * many as do (cgnat_store_fit); once it is there no traffic takes memory.
 * None of it is on VPP's main heap: VPP aborts when that is full, and a
 * pool of 40 million sessions, taken from it, ended the dataplane at the
 * commit and at every start after.
 *
 * The work is done before the barrier: gigabytes are written while the
 * workers forward, and what is done with them stopped is to change the
 * pointers, and to enter again the sessions of the worker's other pools
 * in tables they share with this one.
 */

#include <vnet/vnet.h>
#include <vlib/threads.h>

#include <cgnat/cgnat.h>
#include <cgnat/cgnat_session.h>

/* Left for everything else on the machine when a pool is weighed. */
#define CGNAT_MEMORY_SPARE (512ULL << 20)

static int
read_number (const char *path, const char *name, u64 *value)
{
  char line[256], want[64];
  FILE *f = fopen (path, "r");
  int found = 0;
  if (!f)
    return 0;
  snprintf (want, sizeof (want), "%s %%llu", name);
  while (!found && fgets (line, sizeof (line), f))
    found = sscanf (line, name[0] ? want : "%llu", (unsigned long long *) value) == 1;
  fclose (f);
  return found;
}

/* The memory this process can still have: the machine's, or its
 * container's where that has a limit (cgroup v2, the container's own at
 * the root of its view; what the kernel can drop of it counts as free). */
static u64
memory_available (void)
{
  u64 free_kb = 0, limit, used, cache = 0;
  u64 bytes = read_number ("/proc/meminfo", "MemAvailable:", &free_kb) ? free_kb << 10 : ~0ULL;
  if (read_number ("/sys/fs/cgroup/memory.max", "", &limit) &&
      read_number ("/sys/fs/cgroup/memory.current", "", &used))
    {
      read_number ("/sys/fs/cgroup/memory.stat", "inactive_file", &cache);
      used -= clib_min (used, cache);
      bytes = clib_min (bytes, limit - clib_min (limit, used));
    }
  return bytes;
}

static u32
slots_for (u64 capacity)
{
  u32 log2 = CGNAT_TABLE_MIN_LOG2;
  while (((u64) 1 << log2) < 2 * capacity)
    log2++;
  return log2;
}

/* The heap of a pool's sessions and endpoint entries on one worker: the
 * two fixed pools with their free lists, and room for the allocator's own. */
static u64
entries_bytes (u64 capacity)
{
  return (capacity + 1) * (sizeof (cgnat_session_t) + sizeof (cgnat_eim_t) + 2 * sizeof (u32) + 1) +
	 (4 << 20);
}

static u64
store_bytes (const cgnat_store_t *s)
{
  u64 bytes = 0;
  if (s->pool.capacity)
    bytes += entries_bytes (s->pool.capacity) +
	     2 * (sizeof (cgnat_ref_t) << slots_for ((u64) s->pool.capacity + 1));
  if (s->remake)
    bytes += 2 * (sizeof (cgnat_slot_t) << slots_for (s->capacity));
  return bytes;
}

static int
refs_init (cgnat_refs_t *t, u64 capacity)
{
  u64 slots = 1ULL << slots_for (capacity);
  uword bytes = slots * sizeof (cgnat_ref_t);
  t->slots = clib_mem_vm_alloc (bytes);
  if (!t->slots)
    return 0;
  t->mask = slots - 1;
  madvise (t->slots, bytes, MADV_HUGEPAGE);
  clib_memset (t->slots, 0, bytes);
  return 1;
}

static void
refs_free (cgnat_refs_t *t)
{
  if (t->slots)
    clib_mem_vm_free (t->slots, ((uword) t->mask + 1) * sizeof (cgnat_ref_t));
  t->slots = 0;
}

static void
pool_store_free (cgnat_pool_per_thread_t *pp)
{
  refs_free (&pp->eim_refs);
  refs_free (&pp->outside_refs);
  if (pp->heap)
    clib_mem_destroy_heap (pp->heap);
  clib_memset (pp, 0, sizeof (*pp));
}

/* The store of one pool on one worker, every page of it present. */
static int
pool_store_init (cgnat_pool_per_thread_t *pp)
{
  clib_mem_heap_t *old;
  u64 bytes = entries_bytes (pp->capacity);

  pp->heap = clib_mem_create_heap (0, bytes, 1, "cgnat sessions");
  if (!pp->heap)
    return 0;
  old = clib_mem_set_heap (pp->heap);
  pool_init_fixed (pp->sessions, pp->capacity);
  /* One more than the sessions: a flow refused for the capacity has taken
   * its entry before its session and gives it back. */
  pool_init_fixed (pp->eims, pp->capacity + 1);
  clib_mem_set_heap (old);
  madvise (pp->sessions, (uword) pp->capacity * sizeof (*pp->sessions), MADV_HUGEPAGE);
  clib_memset (pp->sessions, 0, (uword) pp->capacity * sizeof (*pp->sessions));
  clib_memset (pp->eims, 0, ((uword) pp->capacity + 1) * sizeof (*pp->eims));
  return refs_init (&pp->eim_refs, (u64) pp->capacity + 1) &&
	 refs_init (&pp->outside_refs, (u64) pp->capacity + 1);
}

void
cgnat_store_free (cgnat_store_t *st)
{
  cgnat_store_t *s;
  vec_foreach (s, st)
    {
      pool_store_free (&s->pool);
      cgnat_table_free (&s->in2out);
      cgnat_table_free (&s->out2in);
    }
  vec_free (st);
}

/* What each worker would be given for a pool of max_sessions, in st when it
 * is not 0, and the memory of it all. */
static u64
store_plan (u32 pool_index, u32 max_sessions, cgnat_store_t *st)
{
  cgnat_main_t *cm = &cgnat_main;
  u32 n = vlib_get_n_threads (), first = n > 1;
  u32 workers = n - first;
  u64 need = 0;

  for (u32 t = first; t < n; t++)
    {
      cgnat_per_thread_t *pt = &cm->per_thread[t];
      cgnat_store_t s = { .thread = t };
      if (max_sessions)
	s.pool.capacity =
	  clib_max (max_sessions / workers + (t == first ? max_sessions % workers : 0), 1);
      s.capacity = s.pool.capacity;
      for (u32 i = 0; i < vec_len (pt->pools); i++)
	if (i != pool_index)
	  s.capacity += pt->pools[i].capacity;
      s.remake = pool_index != ~0 || (u64) pt->in2out_table.mask + 1 < 2 * s.capacity;
      need += store_bytes (&s);
      if (st)
	st[t] = s;
    }
  return need;
}

/* The memory a pool has now, its workers' tables with it: what making it
 * again gives back. */
static u64
store_held (u32 pool_index)
{
  cgnat_main_t *cm = &cgnat_main;
  u64 held = 0;
  for (u32 t = vlib_get_n_threads () > 1; t < vec_len (cm->per_thread); t++)
    {
      cgnat_per_thread_t *pt = &cm->per_thread[t];
      cgnat_store_t s = { .remake = 1, .capacity = pt->in2out_table.capacity };
      if (pool_index < vec_len (pt->pools))
	s.pool.capacity = pt->pools[pool_index].capacity;
      held += store_bytes (&s);
    }
  return held;
}

/*
 * How many sessions a pool is made for (osvbng ADR 0139): what was asked, or
 * as many as there is memory for, so that a machine with less has fewer
 * sessions and never no NAT. With nothing asked (0) it is one for each outside
 * port of the pool, in no more than a quarter of the memory there is, and at
 * most eight million: their memory is written before the pool forwards, a
 * second of a dataplane's start. again is set when the pool's present memory
 * has to be given back first.
 */
u32
cgnat_store_fit (u32 pool_index, u32 asked, u64 outside_ports, int *again)
{
  u64 have = memory_available (), held = pool_index == ~0 ? 0 : store_held (pool_index);
  u64 want = asked ? asked : clib_min (clib_max (outside_ports, 1), 8000000);
  u64 budget;

  have -= clib_min (have, CGNAT_MEMORY_SPARE);
  budget = asked ? have + held : (have + held) / 4;
  while (want > 1 && store_plan (pool_index, want, 0) > budget)
    want -= clib_max (want / 16, 1);
  *again = store_plan (pool_index, want, 0) > have;
  return want;
}

/*
 * What a pool's change needs, beside the traffic: a store of max_sessions
 * for each worker, none for a pool that goes (max_sessions 0), and new
 * session tables for the worker where the ones it has are too small or
 * hold the old sessions. pool_index is ~0 for a pool that is not there yet.
 */
int
cgnat_store_make (u32 pool_index, u32 max_sessions, cgnat_store_t **out)
{
  cgnat_main_t *cm = &cgnat_main;
  u32 n = vlib_get_n_threads (), first = n > 1;
  cgnat_store_t *st = 0, *s;
  u64 need, have;
  int ok = 1;

  vec_validate (st, n - 1);
  need = store_plan (pool_index, max_sessions, st);
  have = memory_available ();
  if (need > have)
    {
      vlib_log_err (cm->log_class, "%u sessions need %U of memory and there is %U", max_sessions,
		    format_memory_size, (uword) need, format_memory_size, (uword) have);
      vec_free (st);
      return VNET_API_ERROR_INVALID_MEMORY_SIZE;
    }
  for (u32 t = first; t < n && ok; t++)
    {
      s = &st[t];
      /* The worker's own NUMA node, where it has the room. */
      clib_mem_set_numa_affinity (vlib_get_main_by_index (t)->numa_node, 0 /* force */);
      if (s->pool.capacity)
	ok = pool_store_init (&s->pool);
      if (ok && s->remake)
	ok = cgnat_table_init (&s->in2out, s->capacity) && cgnat_table_init (&s->out2in, s->capacity);
    }
  clib_mem_set_default_numa_affinity ();
  if (!ok)
    {
      vlib_log_err (cm->log_class, "%u sessions: the kernel refused the memory", max_sessions);
      cgnat_store_free (st);
      return VNET_API_ERROR_INVALID_MEMORY_SIZE;
    }
  *out = st;
  return 0;
}

/* The sessions of a worker's pools but one, in its tables. */
static void
tables_enter (cgnat_per_thread_t *pt, u32 but)
{
  for (u32 i = 0; i < vec_len (pt->pools); i++)
    {
      cgnat_session_t *s;
      if (i == but || pt->pools[i].n_sessions == 0)
	continue;
      pool_foreach (s, pt->pools[i].sessions)
	{
	  u64 k_in[2], k_out[2], value = cgnat_session_value (i, s - pt->pools[i].sessions);
	  cgnat_session_keys (s, k_in, k_out);
	  cgnat_table_add (&pt->in2out_table, k_in, cgnat_table_hash (k_in), value);
	  cgnat_table_add (&pt->out2in_table, k_out, cgnat_table_hash (k_out), value);
	}
    }
}

/* The pool's mappings with no session: kept with their blocks, so a flow
 * resumes with the same port by the keyed choice (ADR 0062 point 11), and
 * the rest of every port from now (rfc6888 REQ-8's state loss sentence)
 * with the first-choice exception in the take. */
static void
mappings_reset (cgnat_per_thread_t *pt, u32 pool_index, u32 rest_until)
{
  cgnat_mapping_t *m;
  pool_foreach (m, pt->mappings)
    {
      if (m->pool_index != pool_index)
	continue;
      m->sessions = CGNAT_LIST_EMPTY;
      m->n_sessions = 0;
      m->ports_in_use = 0;
      for (u32 b = 0; b < m->n_blocks; b++)
	{
	  clib_memset (m->in_use[b], 0, vec_bytes (m->in_use[b]));
	  for (u32 i = 0; i < vec_len (m->rest_until[b]); i++)
	    m->rest_until[b][i] = rest_until;
	}
    }
}

/*
 * The change itself, under the barrier: each worker gets its new store and
 * st is left with the old, for cgnat_store_free once the workers run. The
 * pool's sessions end here, all of them by leaving the tables they were in,
 * not one after the other. A store that was not made (st 0, a pool that
 * goes on a machine with no memory to spare) empties the tables in place.
 */
void
cgnat_store_swap (u32 pool_index, cgnat_store_t *st, f64 now)
{
  cgnat_main_t *cm = &cgnat_main;
  u32 n = vlib_get_n_threads ();

  for (u32 t = n > 1; t < n; t++)
    {
      cgnat_per_thread_t *pt = &cm->per_thread[t];
      cgnat_store_t *s = st ? &st[t] : 0;
      cgnat_pool_per_thread_t old;
      int existed = pool_index < vec_len (pt->pools) && pt->pools[pool_index].heap;

      vec_validate (pt->pools, pool_index);
      vec_validate (pt->counters, pool_index);
      vec_validate (pt->lru, (pool_index + 1) * CGNAT_N_LRU - 1);
      if (existed)
	mappings_reset (pt, pool_index,
			cgnat_rest_deadline (now, pool_elt_at_index (cm->pools, pool_index)->port_reuse_timeout));
      else
	clib_memset (&pt->counters[pool_index], 0, sizeof (pt->counters[0]));
      for (u32 l = 0; l < CGNAT_N_LRU; l++)
	pt->lru[pool_index * CGNAT_N_LRU + l] = CGNAT_LIST_EMPTY;
      old = pt->pools[pool_index];
      if (s)
	{
	  pt->pools[pool_index] = s->pool;
	  s->pool = old;
	  if (s->remake)
	    {
	      cgnat_table_t in2out = pt->in2out_table, out2in = pt->out2in_table;
	      pt->in2out_table = s->in2out;
	      pt->out2in_table = s->out2in;
	      s->in2out = in2out;
	      s->out2in = out2in;
	      tables_enter (pt, pool_index);
	    }
	  else
	    pt->in2out_table.capacity = pt->out2in_table.capacity = s->capacity;
	}
      else
	{
	  clib_memset (&pt->pools[pool_index], 0, sizeof (old));
	  cgnat_table_reset (&pt->in2out_table);
	  cgnat_table_reset (&pt->out2in_table);
	  tables_enter (pt, pool_index);
	  pool_store_free (&old);
	}
    }
}

/*
 * The mappings' own memory, made with the first pool: a user plane with no
 * CGNAT has none of it. It is not of VPP's heap, and takes of the machine what
 * the mappings in it need, page by page, but for its free list. The workers
 * read none of it before a mapping is installed.
 */
int
cgnat_mappings_make (void)
{
  cgnat_main_t *cm = &cgnat_main;
  u32 n = vlib_get_n_threads (), first = n > 1, workers = n - first;
  clib_mem_heap_t *heap, *old;

  if (cm->mapping_heap)
    return 1;
  heap = clib_mem_create_heap (
    0, (u64) (cm->max_mappings + n) * (sizeof (cgnat_mapping_t) + CLIB_CACHE_LINE_BYTES) + (4 << 20), 1,
    "cgnat mappings");
  if (!heap)
    return 0;
  for (u32 t = first; t < n; t++)
    {
      cgnat_per_thread_t *pt = &cm->per_thread[t];
      pt->mapping_capacity =
	cm->max_mappings / workers + (t == first ? cm->max_mappings % workers : 0);
      old = clib_mem_set_heap (heap);
      pool_init_fixed (pt->mappings, pt->mapping_capacity);
      clib_mem_set_heap (old);
      /* The pool is made by writing all of it. Its pages go back, and are
       * zero when a mapping takes one: some 768 bytes each, 200 MB for a
       * list that may never hold more than a few. */
      {
	uword page = clib_mem_get_page_size ();
	uword from = round_pow2 (pointer_to_uword (pt->mappings), page);
	uword to = pointer_to_uword (pt->mappings + pt->mapping_capacity) & ~(page - 1);
	if (to > from)
	  madvise (uword_to_pointer (from, void *), to - from, MADV_DONTNEED);
      }
      /* The bucket count is fixed at init: a quarter of the entries keeps
       * the chains short. */
      clib_bihash_init_8_8 (&pt->mapping_table, "cgnat mappings",
			    clib_max (pt->mapping_capacity / 4, 256),
			    clib_max ((u64) pt->mapping_capacity * 64, 2 << 20));
      vec_validate (pt->ring, pt->ring_size - 1);
    }
  clib_bihash_init_8_8 (&cm->owner_table, "cgnat owners", clib_max (cm->max_mappings / 4, 1024),
			clib_max ((u64) cm->max_mappings * 64, 8 << 20));
  cm->mapping_heap = heap;
  return 1;
}
