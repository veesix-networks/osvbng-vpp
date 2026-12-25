/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * The pools, the DPO type, the per-interface enable, the CLI and init.
 * Everything here is Context A (main thread). A pool is written from
 * binapi handlers under the API barrier, which is the one-shot change
 * the barrier is for (ADR 0062 point 5); nothing here touches a
 * mapping or a session, those are the owner's (cgnat_mapping.c).
 */

#include <vnet/vnet.h>
#include <vnet/plugin/plugin.h>
#include <vpp/app/version.h>
#include <vnet/fib/fib_table.h>
#include <vnet/fib/ip4_fib.h>
#include <vnet/dpo/dpo.h>
#include <vnet/feature/feature.h>
#include <vnet/ip/reass/ip4_sv_reass.h>
#include <vlib/threads.h>

#include <cgnat/cgnat.h>
/* The one translation unit that instantiates the 8_8 bihash. */
#include <vppinfra/bihash_template.c>

cgnat_main_t cgnat_main;

/*
 * The DPO on an outside prefix names the pool's prefix entry (the pool
 * index in the high 16 bits, the prefix's index in the low 16); the
 * FIB locks it as the entry comes and goes and the prefix lives as long
 * as the pool holds it.
 */
static void
cgnat_dpo_lock (dpo_id_t *dpo)
{
}

static void
cgnat_dpo_unlock (dpo_id_t *dpo)
{
}

static u8 *
format_cgnat_dpo (u8 *s, va_list *args)
{
  index_t index = va_arg (*args, index_t);
  CLIB_UNUSED (u32 indent) = va_arg (*args, u32);
  cgnat_main_t *cm = &cgnat_main;
  u32 pi = index >> 16, pfx = index & 0xffff;

  if (pool_is_free_index (cm->pools, pi))
    return format (s, "cgnat-outside:%u (freed)", index);
  cgnat_pool_t *p = pool_elt_at_index (cm->pools, pi);
  s = format (s, "cgnat-outside: pool %u", p->pool_id);
  if (pfx < vec_len (p->prefixes))
    s = format (s, " %U", format_fib_prefix, &p->prefixes[pfx].prefix);
  return s;
}

static const dpo_vft_t cgnat_dpo_vft = {
  .dv_lock = cgnat_dpo_lock,
  .dv_unlock = cgnat_dpo_unlock,
  .dv_format = format_cgnat_dpo,
};

static const char *const cgnat_ip4_nodes[] = { "cgnat-out2in", NULL };
static const char *const *const cgnat_dpo_nodes[DPO_PROTO_NUM] = {
  [DPO_PROTO_IP4] = cgnat_ip4_nodes,
};

cgnat_pool_t *
cgnat_pool_by_id (u32 pool_id)
{
  cgnat_main_t *cm = &cgnat_main;
  uword *p = hash_get (cm->pool_by_id, pool_id);
  return p ? pool_elt_at_index (cm->pools, p[0]) : 0;
}

u32
cgnat_pool_vrf_id (u32 fib_index)
{
  return fib_table_get_table_id (fib_index, FIB_PROTOCOL_IP4);
}

/* Every pool's inside tables as one bitmap, the first test of in2out. */
static void
inside_bitmap_rebuild (cgnat_main_t *cm)
{
  cgnat_pool_t *p;
  uword *bm = 0;
  pool_foreach (p, cm->pools)
    for (u32 i = 0; i < p->n_inside; i++)
      bm = clib_bitmap_set (bm, p->inside_fib_indices[i], 1);
  /* The old bitmap is read by workers until the barrier lifts; the
   * swap happens under it (the callers hold it), so nothing frees a
   * line a worker is on. */
  uword *old = cm->inside_fib_bitmap;
  cm->inside_fib_bitmap = bm;
  clib_bitmap_free (old);
}

static void
prefix_install (cgnat_main_t *cm, cgnat_pool_t *p, u32 pi, u32 pfx)
{
  cgnat_prefix_t *pf = &p->prefixes[pfx];
  dpo_id_t dpo = DPO_INVALID;
  dpo_set (&dpo, cm->dpo_type, DPO_PROTO_IP4, (pi << 16) | pfx);
  pf->fib_entry_index = fib_table_entry_special_dpo_add (
    p->outside_fib_index, &pf->prefix, cm->fib_src, FIB_ENTRY_FLAG_NONE, &dpo);
  dpo_reset (&dpo);
}

static void
prefix_remove (cgnat_main_t *cm, cgnat_pool_t *p, u32 pfx)
{
  cgnat_prefix_t *pf = &p->prefixes[pfx];
  fib_table_entry_special_remove (p->outside_fib_index, &pf->prefix,
				  cm->fib_src);
  vec_free (pf->owner_by_block);
}

/* The block owner table of a prefix: one u16 per (address, block). */
static void
prefix_table_alloc (cgnat_pool_t *p, cgnat_prefix_t *pf)
{
  pf->n_addresses = 1u << (32 - pf->prefix.fp_len);
  vec_validate (pf->owner_by_block,
		(u64) pf->n_addresses * p->blocks_per_address - 1);
  for (u32 i = 0; i < vec_len (pf->owner_by_block); i++)
    pf->owner_by_block[i] = CGNAT_NO_OWNER;
}

/* One more outside prefix, after those the pool has. */
static void
prefix_add (cgnat_main_t *cm, cgnat_pool_t *p, const fib_prefix_t *pfx)
{
  cgnat_prefix_t *pf;
  vec_add2 (p->prefixes, pf, 1);
  clib_memset (pf, 0, sizeof (*pf));
  pf->prefix = *pfx;
  prefix_table_alloc (p, pf);
  prefix_install (cm, p, p - cm->pools, pf - p->prefixes);
}

static int
args_valid (const cgnat_pool_args_t *a)
{
  if (a->n_inside == 0 || a->n_inside > CGNAT_MAX_INSIDE_VRFS)
    return 0;
  if (a->n_prefixes == 0 || a->n_prefixes > CGNAT_MAX_OUTSIDE_PREFIXES)
    return 0;
  if (a->port_range_end < a->port_range_start || a->block_size == 0)
    return 0;
  if ((a->port_range_end - a->port_range_start + 1) % a->block_size)
    return 0;
  if (a->max_blocks == 0 || a->max_blocks > CGNAT_MAX_BLOCKS)
    return 0;
  if (a->max_sessions_per_subscriber == 0)
    return 0;
  /* The floors of rfc4787 REQ-5, rfc5382 REQ-5 and rfc5508 REQ-2 are
   * the control plane's schema's; here only zero is refused, so a lab
   * may set a short timer to see an expiry. */
  if (a->udp_timeout == 0 || a->tcp_established_timeout == 0 ||
      a->tcp_transitory_timeout == 0 || a->icmp_timeout == 0)
    return 0;
  for (u32 i = 0; i < a->n_prefixes; i++)
    if (a->prefixes[i].fp_proto != FIB_PROTOCOL_IP4 ||
	a->prefixes[i].fp_len > 32 || a->prefixes[i].fp_len < 16)
      return 0;
  if (a->filtering != 1 && a->filtering != 2)
    return 0;
  return 1;
}

static int
prefix_known (const cgnat_pool_t *p, const fib_prefix_t *pfx)
{
  for (u32 i = 0; i < vec_len (p->prefixes); i++)
    if (fib_prefix_cmp (&p->prefixes[i].prefix, pfx) == 0)
      return 1;
  return 0;
}

/* Whether a change of shape invalidates the blocks and sessions on the
 * pool: the outside table, the range, the block size, a prefix or an inside
 * table that leaves. One that joins invalidates nothing, in whatever order
 * they are given: an operator adds addresses to a pool that is filling up,
 * and its sessions are the ones that must not end for it. */
static int
shape_moved (const cgnat_pool_t *p, const cgnat_pool_args_t *a,
	     u32 outside_fib_index, const u32 *inside)
{
  u32 kept = 0;
  if (p->outside_fib_index != outside_fib_index ||
      p->port_range_start != a->port_range_start ||
      p->port_range_end != a->port_range_end ||
      p->block_size != a->block_size || p->max_blocks != a->max_blocks)
    return 1;
  for (u32 i = 0; i < a->n_prefixes; i++)
    kept += prefix_known (p, &a->prefixes[i]);
  if (kept < vec_len (p->prefixes))
    return 1;
  for (u32 i = 0; i < p->n_inside; i++)
    {
      u32 j;
      for (j = 0; j < a->n_inside && inside[j] != p->inside_fib_indices[i]; j++)
	;
      if (j == a->n_inside)
	return 1;
    }
  return 0;
}

static void
pool_set_leaves (cgnat_pool_t *p, const cgnat_pool_args_t *a)
{
  p->filtering = a->filtering;
  p->max_sessions_per_subscriber = a->max_sessions_per_subscriber;
  p->session_rate_limit = a->session_rate_limit;
  p->timeout[CGNAT_LRU_UDP] = a->udp_timeout;
  p->timeout[CGNAT_LRU_TCP_ESTABLISHED] = a->tcp_established_timeout;
  p->timeout[CGNAT_LRU_TCP_TRANSITORY] = a->tcp_transitory_timeout;
  p->timeout[CGNAT_LRU_ICMP] = a->icmp_timeout;
  p->port_reuse_timeout = a->port_reuse_timeout;
  p->port_key = a->port_key;
}

static int
leaves_moved (const cgnat_pool_t *p, const cgnat_pool_args_t *a)
{
  return p->filtering != a->filtering ||
	 p->max_sessions_per_subscriber != a->max_sessions_per_subscriber ||
	 p->session_rate_limit != a->session_rate_limit ||
	 p->timeout[CGNAT_LRU_UDP] != a->udp_timeout ||
	 p->timeout[CGNAT_LRU_TCP_ESTABLISHED] != a->tcp_established_timeout ||
	 p->timeout[CGNAT_LRU_TCP_TRANSITORY] != a->tcp_transitory_timeout ||
	 p->timeout[CGNAT_LRU_ICMP] != a->icmp_timeout ||
	 p->port_reuse_timeout != a->port_reuse_timeout || p->port_key != a->port_key;
}

static void
pool_set_shape (cgnat_pool_t *p, const cgnat_pool_args_t *a,
		u32 outside_fib_index)
{
  p->outside_fib_index = outside_fib_index;
  p->port_range_start = a->port_range_start;
  p->port_range_end = a->port_range_end;
  p->block_size = a->block_size;
  p->max_blocks = a->max_blocks;
  /* The reciprocal for cgnat_block_of_port: ceil (2^32 / block_size),
   * exact for a 16-bit range, 2^32 itself for a block of one port (so
   * u64). The first build cast the dividend to u32 before the division
   * and got 0, which put every block of an address in entry 0 of the
   * owner table: one mapping's withdrawal took every other mapping's
   * inbound packets with it (found by tests/36's CoA case). */
  p->block_mul = (((u64) 1 << 32) + a->block_size - 1) / a->block_size;
  p->blocks_per_address =
    (a->port_range_end - a->port_range_start + 1) / a->block_size;
}

/*
 * The upsert (rule 12): an absent pool is created, an equal one changes
 * nothing, a changed one is rewritten in place under the barrier. A
 * changed shape (the tables, the range, the size, the prefixes) or
 * capacity clears the pool's sessions on every worker and re-installs
 * the DPOs; the mappings stay (the control plane's blocks) and their
 * flows resume on their next packet with the same ports (ADR 0062
 * point 11). A capacity below a worker's live sessions is refused.
 */
int
cgnat_pool_upsert (const cgnat_pool_args_t *a)
{
  cgnat_main_t *cm = &cgnat_main;
  vlib_main_t *vm = cm->vlib_main;
  cgnat_pool_t *p;
  u32 outside_fib_index, inside[CGNAT_MAX_INSIDE_VRFS];
  cgnat_store_t *store = 0;
  int rv, created, again;
  u32 capacity;
  u64 outside_ports = 0;

  if (!cm->qos)
    return VNET_API_ERROR_FEATURE_DISABLED;
  if (!args_valid (a))
    return VNET_API_ERROR_INVALID_VALUE;
  outside_fib_index =
    fib_table_find (FIB_PROTOCOL_IP4, a->outside_vrf_id);
  if (outside_fib_index == ~0)
    return VNET_API_ERROR_NO_SUCH_FIB;
  for (u32 i = 0; i < a->n_inside; i++)
    {
      inside[i] = fib_table_find (FIB_PROTOCOL_IP4, a->inside_vrf_ids[i]);
      if (inside[i] == ~0)
	return VNET_API_ERROR_NO_SUCH_FIB;
    }

  p = cgnat_pool_by_id (a->pool_id);
  if (p && !shape_moved (p, a, outside_fib_index, inside) && p->max_sessions == a->max_sessions)
    {
      /* The leaves that apply in place: timeouts, filtering, limits,
       * the key. Workers read them per packet as plain loads; a torn
       * f64 is not possible on a 64-bit store, and the barrier covers
       * the rest. An upsert that changes nothing takes none. */
      if (!leaves_moved (p, a) && vec_len (p->prefixes) == a->n_prefixes &&
	  p->n_inside == a->n_inside)
	return 0;
      vlib_worker_thread_barrier_sync (vm);
      cm->barriers++;
      pool_set_leaves (p, a);
      /* At the end, where no block's index of its prefix moves. */
      for (u32 i = 0; i < a->n_prefixes; i++)
	if (!prefix_known (p, &a->prefixes[i]))
	  prefix_add (cm, p, &a->prefixes[i]);
      p->n_inside = a->n_inside;
      clib_memcpy_fast (p->inside_fib_indices, inside, a->n_inside * sizeof (u32));
      inside_bitmap_rebuild (cm);
      vlib_worker_thread_barrier_release (vm);
      return 0;
    }
  created = p == 0;
  if (created && pool_elts (cm->pools) >= cm->max_pools)
    return VNET_API_ERROR_LIMIT_EXCEEDED;
  if (!created && a->max_sessions && !cgnat_pool_holds (p - cm->pools, a->max_sessions))
    return VNET_API_ERROR_TABLE_TOO_BIG;
  if (!cgnat_mappings_make ())
    return VNET_API_ERROR_INVALID_MEMORY_SIZE;
  for (u32 i = 0; i < a->n_prefixes; i++)
    outside_ports += (1ULL << (32 - a->prefixes[i].fp_len)) * (a->port_range_end - a->port_range_start + 1);
  capacity = cgnat_store_fit (created ? ~0 : p - cm->pools, a->max_sessions, outside_ports, &again);
  if (again)
    {
      /* The pool's sessions end with its change as it is; here they end
       * before their successors' memory is taken, which is the same. */
      rv = cgnat_store_make (p - cm->pools, 1, &store);
      if (rv)
	return rv;
      vlib_worker_thread_barrier_sync (vm);
      cm->barriers++;
      cgnat_store_swap (p - cm->pools, store, vlib_time_now (vm));
      vlib_worker_thread_barrier_release (vm);
      cgnat_store_free (store);
      store = 0;
    }
  /* What it needs of memory is taken and written before the workers are
   * stopped. */
  rv = cgnat_store_make (created ? ~0 : p - cm->pools, capacity, &store);
  if (rv)
    return rv;

  /* Taken here and not by the framework (cgnat_api.c, the CLI's
   * is_mp_safe); vlib_worker_thread_barrier_sync nests, and the count is
   * what the lab reads. */
  vlib_worker_thread_barrier_sync (vm);
  cm->barriers++;
  if (created)
    {
      pool_get_aligned_zero (cm->pools, p, CLIB_CACHE_LINE_BYTES);
      hash_set (cm->pool_by_id, a->pool_id, p - cm->pools);
      p->pool_id = a->pool_id;
    }
  else
    {
      for (u32 i = 0; i < vec_len (p->prefixes); i++)
	prefix_remove (cm, p, i);
      vec_reset_length (p->prefixes);
    }
  /* Every session of a pool that was there goes: the blocks are the
   * control plane's and stay with their mappings. */
  cgnat_store_swap (p - cm->pools, store, vlib_time_now (vm));
  pool_set_shape (p, a, outside_fib_index);
  pool_set_leaves (p, a);
  p->max_sessions = a->max_sessions;
  p->capacity = capacity;
  p->n_inside = a->n_inside;
  clib_memcpy_fast (p->inside_fib_indices, inside, a->n_inside * sizeof (u32));
  for (u32 i = 0; i < a->n_prefixes; i++)
    prefix_add (cm, p, &a->prefixes[i]);
  inside_bitmap_rebuild (cm);
  if (!created)
    /* The mappings stayed through the clear; their blocks' owner
     * entries are written into the re-made prefix tables. */
    cgnat_pool_block_owners_rebuild (p - cm->pools);
  p->valid = 1;
  vlib_worker_thread_barrier_release (vm);
  cgnat_store_free (store);
  vlib_log_notice (cm->log_class, "pool %u %s: %u outside prefixes, blocks of %u, %u sessions",
		   a->pool_id, created ? "created" : "reshaped", a->n_prefixes,
		   a->block_size, capacity);
  if (capacity < a->max_sessions)
    vlib_log_warn (cm->log_class, "pool %u: there is memory for %u of the %u sessions asked for",
		   a->pool_id, capacity, a->max_sessions);
  return 0;
}

int
cgnat_pool_del (u32 pool_id)
{
  cgnat_main_t *cm = &cgnat_main;
  vlib_main_t *vm = cm->vlib_main;
  cgnat_pool_t *p = cgnat_pool_by_id (pool_id);
  u32 n = vlib_get_n_threads ();
  cgnat_store_t *store = 0;

  if (!p)
    return 0;
  /* With no memory for the other pools' tables beside this one's, the
   * tables are emptied where they are: a pool can always be deleted. */
  cgnat_store_make (p - cm->pools, 0, &store);
  vlib_worker_thread_barrier_sync (vm);
  cm->barriers++;
  /* A mapping still on its owner's ring is installed here, so the free
   * below sees every mapping of the pool and the tallies stay whole. */
  cgnat_rings_drain_under_barrier ();
  cgnat_store_swap (p - cm->pools, store, vlib_time_now (vm));
  for (u32 i = 0; i < vec_len (p->prefixes); i++)
    prefix_remove (cm, p, i);
  vec_free (p->prefixes);
  vec_free (p->destinations);
  for (u32 t = (n > 1); t < n; t++)
    cgnat_pool_free_thread (&cm->per_thread[t], p - cm->pools);
  hash_unset (cm->pool_by_id, pool_id);
  p->valid = 0;
  pool_put (cm->pools, p);
  inside_bitmap_rebuild (cm);
  vlib_worker_thread_barrier_release (vm);
  cgnat_store_free (store);
  vlib_log_notice (cm->log_class, "pool %u deleted", pool_id);
  return 0;
}

cgnat_destination_t
cgnat_destination_of (const fib_prefix_t *pfx, u16 port_start, u16 port_end)
{
  cgnat_destination_t d = { .port_start = port_start, .port_end = port_end };
  d.mask = pfx->fp_len ? clib_host_to_net_u32 (~0u << (32 - pfx->fp_len)) : 0;
  d.addr = pfx->fp_addr.ip4.as_u32 & d.mask;
  return d;
}

/* The no-translate set replaced whole (rfc6888 REQ-6). An identical set
 * changes nothing (osvbng rule 12); a changed one is written under the
 * barrier, since in2out reads the vector on every session miss and a
 * reallocation under a reader is a use after free. A destination set
 * is a configuration change, the one kind the barrier is for (ADR 0062
 * point 5), and it is counted with the pool changes. */
int
cgnat_destinations_set (u32 pool_id, const cgnat_destination_t *dests, u32 n)
{
  cgnat_main_t *cm = &cgnat_main;
  cgnat_pool_t *p = cgnat_pool_by_id (pool_id);
  if (!p)
    return VNET_API_ERROR_NO_SUCH_ENTRY;
  if (n > CGNAT_MAX_DESTINATIONS)
    return VNET_API_ERROR_INVALID_VALUE;
  if (vec_len (p->destinations) == n &&
      (n == 0 || !memcmp (p->destinations, dests, n * sizeof (*dests))))
    return 0;
  vlib_worker_thread_barrier_sync (cm->vlib_main);
  cm->barriers++;
  vec_reset_length (p->destinations);
  for (u32 i = 0; i < n; i++)
    vec_add1 (p->destinations, dests[i]);
  vlib_worker_thread_barrier_release (cm->vlib_main);
  return 0;
}

int
cgnat_interface_enable_disable (u32 sw_if_index, int enable,
				int drop_unmapped)
{
  cgnat_main_t *cm = &cgnat_main;
  int was = clib_bitmap_get (cm->enabled_by_sw_if_index, sw_if_index);
  if (!vnet_sw_interface_is_valid (cm->vnet_main, sw_if_index))
    return VNET_API_ERROR_INVALID_SW_IF_INDEX;
  /* The drop rule is the interface's while the feature runs; a repeated
   * enable with a different rule is its new shape (one call, no gap). */
  cm->drop_unmapped_by_sw_if_index = clib_bitmap_set (
    cm->drop_unmapped_by_sw_if_index, sw_if_index, enable && drop_unmapped);
  if (was == (enable != 0))
    return 0;
  vnet_feature_enable_disable ("ip4-unicast", "cgnat-in2out", sw_if_index,
			       enable, 0, 0);
  cm->enabled_by_sw_if_index =
    clib_bitmap_set (cm->enabled_by_sw_if_index, sw_if_index, enable != 0);
  return 0;
}

/* ---- CLI ---- */

static u8 *
format_cgnat_pool (u8 *s, va_list *args)
{
  cgnat_pool_t *p = va_arg (*args, cgnat_pool_t *);
  cgnat_pool_counters_t c;
  u64 sessions;
  static const char *filt[] = { "?", "endpoint-independent", "address-dependent" };

  cgnat_pool_counters_sum (p - cgnat_main.pools, &c, &sessions);
  s = format (s, "pool %u: outside table %u, ports %u-%u in blocks of %u (%u per address), %s filtering\n",
	      p->pool_id, cgnat_pool_vrf_id (p->outside_fib_index),
	      p->port_range_start, p->port_range_end, p->block_size,
	      p->blocks_per_address, filt[p->filtering]);
  s = format (s, "  inside tables:");
  for (u32 i = 0; i < p->n_inside; i++)
    s = format (s, " %u", cgnat_pool_vrf_id (p->inside_fib_indices[i]));
  s = format (s, "\n  outside prefixes:");
  for (u32 i = 0; i < vec_len (p->prefixes); i++)
    s = format (s, " %U", format_fib_prefix, &p->prefixes[i].prefix);
  s = format (s, "\n  no-translate destinations:");
  for (u32 i = 0; i < vec_len (p->destinations); i++)
    {
      const cgnat_destination_t *d = &p->destinations[i];
      s = format (s, " %U/%u", format_ip4_address, &d->addr,
		  count_set_bits (d->mask));
      if (d->port_start || d->port_end)
	s = format (s, ":%u-%u", d->port_start, d->port_end);
    }
  if (!vec_len (p->destinations))
    s = format (s, " none");
  s = format (s, "\n  limits: %u sessions per subscriber, %u blocks, rate %u/s, capacity %u; timeouts udp %.0f tcp %.0f/%.0f icmp %.0f, port rest %.0f\n",
	      p->max_sessions_per_subscriber, p->max_blocks,
	      p->session_rate_limit, p->capacity, p->timeout[CGNAT_LRU_UDP],
	      p->timeout[CGNAT_LRU_TCP_ESTABLISHED],
	      p->timeout[CGNAT_LRU_TCP_TRANSITORY], p->timeout[CGNAT_LRU_ICMP],
	      p->port_reuse_timeout);
  s = format (s, "  mappings %u sessions %llu created %llu expired %llu in2out %llu out2in %llu\n",
	      p->n_mappings, sessions, c.sessions_created, c.sessions_expired,
	      c.in2out_packets, c.out2in_packets);
  s = format (s, "  drops: port exhaustion %llu session limit %llu rate %llu capacity %llu no mapping %llu filtered %llu portless %llu\n",
	      c.port_exhaustion_drops, c.session_limit_drops, c.rate_limit_drops,
	      c.capacity_drops, c.no_mapping_drops, c.filtered_drops,
	      c.portless_drops);
  s = format (s, "  handoffs %llu congestion drops %llu icmp errors sent %llu events %llu; barriers taken by cgnat %llu\n",
	      c.handoffs, c.handoff_congestion_drops, c.icmp_errors_sent,
	      c.events_sent, cgnat_main.barriers);
  s = format (s, "  icmp errors translated %llu, dropped: no mapping %llu unsupported %llu; hairpinned %llu fragments %llu bypassed %llu\n",
	      c.icmp_errors_translated, c.icmp_error_no_mapping_drops,
	      c.icmp_unsupported_drops, c.hairpinned, c.fragments, c.bypassed);
  return s;
}

static clib_error_t *
show_cgnat_pools_fn (vlib_main_t *vm, unformat_input_t *input,
		     vlib_cli_command_t *cmd)
{
  cgnat_main_t *cm = &cgnat_main;
  cgnat_pool_t *p;
  if (pool_elts (cm->pools) == 0)
    vlib_cli_output (vm, "no pools; barriers taken by cgnat %llu", cm->barriers);
  pool_foreach (p, cm->pools)
    vlib_cli_output (vm, "%U", format_cgnat_pool, p);
  return 0;
}

VLIB_CLI_COMMAND (show_cgnat_pools_command, static) = {
  .path = "show cgnat pools",
  .short_help = "show cgnat pools",
  .function = show_cgnat_pools_fn,
  .is_mp_safe = 1,
};

/* The block owner tables as out2in reads them: per pool and prefix,
 * every (address, block) with an owner. The operator's view of which
 * blocks the dataplane will accept inbound packets for. */
static clib_error_t *
show_cgnat_blocks_fn (vlib_main_t *vm, unformat_input_t *input,
		      vlib_cli_command_t *cmd)
{
  cgnat_main_t *cm = &cgnat_main;
  cgnat_pool_t *p;
  pool_foreach (p, cm->pools)
    for (u32 i = 0; i < vec_len (p->prefixes); i++)
      {
	cgnat_prefix_t *pf = &p->prefixes[i];
	u32 owned = 0;
	for (u32 j = 0; j < vec_len (pf->owner_by_block); j++)
	  owned += pf->owner_by_block[j] != CGNAT_NO_OWNER;
	vlib_cli_output (vm, "pool %u prefix %U: %u blocks per address, %u entries, %u owned",
			 p->pool_id, format_fib_prefix, &pf->prefix,
			 p->blocks_per_address, vec_len (pf->owner_by_block),
			 owned);
	for (u32 j = 0; j < vec_len (pf->owner_by_block); j++)
	  if (pf->owner_by_block[j] != CGNAT_NO_OWNER)
	    {
	      ip4_address_t a = pf->prefix.fp_addr.ip4;
	      a.as_u32 = clib_host_to_net_u32 (clib_net_to_host_u32 (a.as_u32) +
					       j / p->blocks_per_address);
	      vlib_cli_output (vm, "  %U:%u-%u owner thread %u", format_ip4_address,
			       &a,
			       p->port_range_start +
				 (j % p->blocks_per_address) * p->block_size,
			       p->port_range_start +
				 (j % p->blocks_per_address + 1) * p->block_size - 1,
			       pf->owner_by_block[j]);
	    }
      }
  return 0;
}

VLIB_CLI_COMMAND (show_cgnat_blocks_command, static) = {
  .path = "show cgnat blocks",
  .short_help = "show cgnat blocks",
  .function = show_cgnat_blocks_fn,
  .is_mp_safe = 1,
};

static clib_error_t *
cgnat_pool_command_fn (vlib_main_t *vm, unformat_input_t *input,
		       vlib_cli_command_t *cmd)
{
  cgnat_pool_args_t a = { .filtering = 1,
			  .port_range_start = 1024,
			  .port_range_end = 65535,
			  .block_size = 512,
			  .max_blocks = 1,
			  .max_sessions_per_subscriber = 2000,
			  .max_sessions = 100000,
			  .port_reuse_timeout = 120,
			  .udp_timeout = 300,
			  .tcp_established_timeout = 7440,
			  .tcp_transitory_timeout = 240,
			  .icmp_timeout = 60,
			  .port_key = 0x5eed5eed5eed5eedULL };
  int del = 0, rv;
  u32 v, w;
  ip4_address_t addr;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "del"))
	del = 1;
      else if (unformat (input, "id %u", &a.pool_id))
	;
      else if (unformat (input, "outside-table %u", &a.outside_vrf_id))
	;
      else if (unformat (input, "inside-table %u", &v) &&
	       a.n_inside < CGNAT_MAX_INSIDE_VRFS)
	a.inside_vrf_ids[a.n_inside++] = v;
      else if (unformat (input, "outside %U/%u", unformat_ip4_address, &addr,
			 &v) &&
	       a.n_prefixes < CGNAT_MAX_OUTSIDE_PREFIXES)
	{
	  fib_prefix_t *pfx = &a.prefixes[a.n_prefixes++];
	  clib_memset (pfx, 0, sizeof (*pfx));
	  pfx->fp_proto = FIB_PROTOCOL_IP4;
	  pfx->fp_len = v;
	  pfx->fp_addr.ip4 = addr;
	  if (v < 32)
	    pfx->fp_addr.ip4.as_u32 &= clib_host_to_net_u32 (~0u << (32 - v));
	}
      /* %u writes four octets, more than these fields have. */
      else if (unformat (input, "ports %u-%u", &v, &w))
	{
	  a.port_range_start = v;
	  a.port_range_end = w;
	}
      else if (unformat (input, "block-size %u", &v))
	a.block_size = v;
      else if (unformat (input, "max-blocks %u", &v))
	a.max_blocks = v;
      else if (unformat (input, "max-sessions-per-subscriber %u",
			 &a.max_sessions_per_subscriber))
	;
      else if (unformat (input, "rate-limit %u", &a.session_rate_limit))
	;
      else if (unformat (input, "max-sessions %u", &a.max_sessions))
	;
      else if (unformat (input, "port-reuse %u", &a.port_reuse_timeout))
	;
      else if (unformat (input, "udp-timeout %u", &a.udp_timeout))
	;
      else if (unformat (input, "tcp-established-timeout %u",
			 &a.tcp_established_timeout))
	;
      else if (unformat (input, "tcp-transitory-timeout %u",
			 &a.tcp_transitory_timeout))
	;
      else if (unformat (input, "icmp-timeout %u", &a.icmp_timeout))
	;
      else if (unformat (input, "address-dependent"))
	a.filtering = 2;
      else if (unformat (input, "key %llx", &a.port_key))
	;
      else
	return clib_error_return (0, "parse error: '%U'",
				  format_unformat_error, input);
    }
  rv = del ? cgnat_pool_del (a.pool_id) : cgnat_pool_upsert (&a);
  if (rv)
    return clib_error_return (0, "cgnat: %U", format_vnet_api_errno, rv);
  return 0;
}

VLIB_CLI_COMMAND (cgnat_pool_command, static) = {
  .path = "cgnat pool",
  .short_help =
    "cgnat pool id <n> [del] outside-table <t> inside-table <t> [inside-table ...] outside <prefix> [outside ...] [ports <a>-<b>] [block-size <n>] [max-blocks <n>] [max-sessions-per-subscriber <n>] [rate-limit <n>] [max-sessions <n>] [port-reuse <s>] [udp-timeout <s>] [tcp-established-timeout <s>] [tcp-transitory-timeout <s>] [icmp-timeout <s>] [address-dependent] [key <hex>]",
  .function = cgnat_pool_command_fn,
  .is_mp_safe = 1,
};

static clib_error_t *
cgnat_interface_command_fn (vlib_main_t *vm, unformat_input_t *input,
			    vlib_cli_command_t *cmd)
{
  cgnat_main_t *cm = &cgnat_main;
  u32 sw_if_index = ~0;
  int enable = 1, drop_unmapped = 0, rv;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "%U", unformat_vnet_sw_interface, cm->vnet_main,
		    &sw_if_index))
	;
      else if (unformat (input, "enable"))
	enable = 1;
      else if (unformat (input, "disable"))
	enable = 0;
      else if (unformat (input, "drop-unmapped"))
	drop_unmapped = 1;
      else
	return clib_error_return (0, "parse error: '%U'",
				  format_unformat_error, input);
    }
  rv = cgnat_interface_enable_disable (sw_if_index, enable, drop_unmapped);
  if (rv)
    return clib_error_return (0, "cgnat: %U", format_vnet_api_errno, rv);
  return 0;
}

VLIB_CLI_COMMAND (cgnat_interface_command, static) = {
  .path = "cgnat interface",
  .short_help = "cgnat interface <if> [enable|disable] [drop-unmapped]",
  .function = cgnat_interface_command_fn,
};

/* The no-translate set from the CLI (the perf rig's): every
 * destination given replaces the set; none clears it. */
static clib_error_t *
cgnat_destinations_command_fn (vlib_main_t *vm, unformat_input_t *input,
			       vlib_cli_command_t *cmd)
{
  cgnat_destination_t dests[CGNAT_MAX_DESTINATIONS];
  u32 pool_id = ~0, n = 0, len, a, b;
  ip4_address_t addr;
  int rv;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "pool %u", &pool_id))
	;
      else if (unformat (input, "%U/%u ports %u-%u", unformat_ip4_address, &addr,
			 &len, &a, &b) &&
	       n < CGNAT_MAX_DESTINATIONS && len <= 32)
	{
	  fib_prefix_t pfx = { .fp_proto = FIB_PROTOCOL_IP4, .fp_len = len };
	  pfx.fp_addr.ip4 = addr;
	  dests[n++] = cgnat_destination_of (&pfx, a, b);
	}
      else if (unformat (input, "%U/%u", unformat_ip4_address, &addr, &len) &&
	       n < CGNAT_MAX_DESTINATIONS && len <= 32)
	{
	  fib_prefix_t pfx = { .fp_proto = FIB_PROTOCOL_IP4, .fp_len = len };
	  pfx.fp_addr.ip4 = addr;
	  dests[n++] = cgnat_destination_of (&pfx, 0, 0);
	}
      else
	return clib_error_return (0, "parse error: '%U'",
				  format_unformat_error, input);
    }
  rv = cgnat_destinations_set (pool_id, dests, n);
  if (rv)
    return clib_error_return (0, "cgnat: %U", format_vnet_api_errno, rv);
  return 0;
}

VLIB_CLI_COMMAND (cgnat_destinations_command, static) = {
  .path = "cgnat destinations",
  .short_help = "cgnat destinations pool <id> [<prefix> [ports <a>-<b>]]...",
  .function = cgnat_destinations_command_fn,
};

static clib_error_t *
cgnat_config (vlib_main_t *vm, unformat_input_t *input)
{
  cgnat_main_t *cm = &cgnat_main;
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "max-pools %u", &cm->max_pools))
	;
      else if (unformat (input, "max-mappings %u", &cm->max_mappings))
	;
      else if (unformat (input, "command-ring %u", &cm->ring_size))
	;
      else
	return clib_error_return (0, "unknown input '%U'",
				  format_unformat_error, input);
    }
  return 0;
}

VLIB_CONFIG_FUNCTION (cgnat_config, "cgnat");

/* Context A: an interface address comes or goes. The workers read
 * local_by_fib with no lock, so the change is made with them stopped;
 * the barrier nests when the caller already holds it. An interface
 * changes table only with no address on it (VPP refuses the bind
 * otherwise), so the table read here is the one the address was added
 * under. */
static void
cgnat_ip4_add_del_interface_address (ip4_main_t *im, uword opaque,
				     u32 sw_if_index, ip4_address_t *address,
				     u32 address_length, u32 if_address_index,
				     u32 is_del)
{
  cgnat_main_t *cm = &cgnat_main;
  vlib_main_t *vm = vlib_get_main ();
  u32 fib_index = ip4_fib_table_get_index_for_sw_if_index (sw_if_index);
  cgnat_local_t *l;

  vlib_worker_thread_barrier_sync (vm);
  vec_validate (cm->local_by_fib, fib_index);
  l = &cm->local_by_fib[fib_index];
  if (!is_del)
    vec_add1 (l->addrs, address->as_u32);
  else
    for (u32 i = 0; i < vec_len (l->addrs); i++)
      if (l->addrs[i] == address->as_u32)
	{
	  vec_del1 (l->addrs, i);
	  break;
	}
  l->filter = 0;
  for (u32 i = 0; i < vec_len (l->addrs); i++)
    l->filter |= cgnat_local_bit (l->addrs[i]);
  vlib_worker_thread_barrier_release (vm);
}

static clib_error_t *
cgnat_init (vlib_main_t *vm)
{
  cgnat_main_t *cm = &cgnat_main;
  ip4_add_del_interface_address_callback_t cb = {
    .function = cgnat_ip4_add_del_interface_address,
  };

  vec_add1 (ip4_main.add_del_interface_address_callbacks, cb);

  cm->vlib_main = vm;
  cm->vnet_main = vnet_get_main ();
  cm->log_class = vlib_log_register_class ("cgnat", 0);
  if (cm->max_pools == 0)
    cm->max_pools = 64;
  if (cm->max_mappings == 0)
    cm->max_mappings = 1 << 18;
  /* A quarter of VPP's heap for the mappings' ports, whatever their
   * number: the rest of it is everything else's. */
  cm->max_port_bytes = clib_mem_get_heap_size (clib_mem_get_heap ()) / 4;
  if (cm->ring_size == 0)
    cm->ring_size = 4096;
  cm->pool_by_id = hash_create (0, sizeof (uword));
  cm->owner_pending = hash_create (0, sizeof (uword));
  cm->dpo_type = dpo_register_new_type (&cgnat_dpo_vft, cgnat_dpo_nodes);
  cm->fib_src = fib_source_allocate ("cgnat", FIB_SOURCE_PRIORITY_HI,
				     FIB_SOURCE_BH_SIMPLE);
  cm->event_clients = hash_create (0, sizeof (uword));
  /* A fragment's continuation after VPP's shallow virtual reassembly
   * (rfc4787 REQ-14): back into the node that sent it, with the
   * datagram's ports in the buffer metadata (context/design/cgnat.md,
   * "Fragments"). The reassembly's own per-thread table and its bound
   * are VPP's (ip4_sv_reass_set). */
  cm->sv_reass_next_in2out =
    ip4_sv_reass_custom_register_next_node (cgnat_in2out_node.index);
  cm->sv_reass_next_out2in =
    ip4_sv_reass_custom_register_next_node (cgnat_out2in_node.index);
  /* The owner rule, through bng_qos's exported symbol (bng_qos.h);
   * absent, every upsert is refused and the capability says so. */
  cm->qos = bng_qos_get_main ();
  vlib_log_notice (cm->log_class, "ready: up to %u pools, %u mappings and %U of their ports, bng_qos %s",
		   cm->max_pools, cm->max_mappings, format_memory_size, (uword) cm->max_port_bytes,
		   cm->qos ? "loaded" : "absent");
  return 0;
}

VLIB_INIT_FUNCTION (cgnat_init);

/* The per-worker state and the frame queues want the workers to exist
 * (plugins/CLAUDE.md, context intersections). */
static clib_error_t *
cgnat_main_loop_enter (vlib_main_t *vm)
{
  cgnat_main_t *cm = &cgnat_main;
  u32 n = vlib_get_n_threads ();
  vec_validate_aligned (cm->per_thread, n - 1, CLIB_CACHE_LINE_BYTES);
  for (u32 t = 0; t < n; t++)
    cgnat_mapping_init_thread (&cm->per_thread[t], t);
  /* in2out hands off into itself on the owner (the feature node, so
   * vnet_feature_next holds there; cgnat.h CGNAT_BUFFER_F_HANDED_OFF);
   * out2in into its owner copy, which leaves by explicit nexts. */
  cm->fq_in2out = vlib_frame_queue_main_init (cgnat_in2out_node.index, bng_qos_handoff_nelts ());
  cm->fq_out2in = vlib_frame_queue_main_init (cgnat_out2in_owner_node.index, bng_qos_handoff_nelts ());
  cm->apply_node_index = cgnat_mapping_apply_node.index;
  cm->sweep_node_index = cgnat_sweep_node.index;
  return 0;
}

VLIB_MAIN_LOOP_ENTER_FUNCTION (cgnat_main_loop_enter);

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "cgnat: NAT44 on control-plane allocated port blocks",
};
