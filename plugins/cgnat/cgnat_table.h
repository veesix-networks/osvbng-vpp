/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * The per-worker session table (osvbng ADR 0064; context/design/cgnat.md,
 * the fifth section): an open-addressing hash table over 16-byte keys,
 * written and read by one thread, its owner. No lock, no bucket, no
 * second-level page: a hit is the key's home slot and at most the few
 * after it, an add the first empty slot from the home, a delete the
 * slot and a backward shift of the entries behind it (Knuth's
 * algorithm R for linear probing), so no tombstone accumulates and the
 * table is never rebuilt for its own sake. The two bihash_16_8 tables
 * this replaces paid a bucket word, a bucket lock and a key-value page
 * per operation, all on cold lines at a million sessions, for a table
 * nothing but its owner ever reads.
 *
 * Capacity is the caller's bound (the sum of the worker's pool shares,
 * cgnat_mapping.c): the table is a power of two at least twice it, and
 * the caller refuses a create at that bound before any slot is
 * written, so the table is never more than half full and an add always
 * finds an empty slot. The memory is an anonymous mapping, zero from
 * the kernel, so an empty slot is a zero slot; every page is written
 * at init so no create pays a page fault (cgnat_table_init).
 */

#ifndef __CGNAT_TABLE_H__
#define __CGNAT_TABLE_H__

#include <sys/mman.h>
#include <vppinfra/clib.h>
#include <vppinfra/mem.h>
#include <vppinfra/crc32.h>
#include <vppinfra/cache.h>

/* Two slots to a cache line, never straddling one. */
typedef struct
{
  u64 key[2];
  u64 value;
  u32 hash;
  u32 used; /* nonzero while the slot holds an entry; zero memory is empty */
} cgnat_slot_t;

STATIC_ASSERT_SIZEOF (cgnat_slot_t, 32);

typedef struct
{
  cgnat_slot_t *slots;
  u32 mask; /* size - 1, size a power of two */
  u32 n_entries;
  u32 capacity; /* the bound the size was chosen for */
} cgnat_table_t;

#define CGNAT_TABLE_MIN_LOG2 10

static_always_inline u32
cgnat_table_hash (const u64 key[2])
{
  return clib_crc32c ((u8 *) key, 16);
}

static_always_inline uword
cgnat_table_bytes (const cgnat_table_t *t)
{
  return ((uword) t->mask + 1) * sizeof (cgnat_slot_t);
}

/* A table for `capacity` entries, empty, every page present; 0 when the
 * kernel gives no memory for it. */
static inline int
cgnat_table_init (cgnat_table_t *t, u32 capacity)
{
  u32 log2 = CGNAT_TABLE_MIN_LOG2;
  uword bytes;
  while (((u64) 1 << log2) < 2 * (u64) capacity)
    log2++;
  t->mask = (1u << log2) - 1;
  t->capacity = capacity;
  t->n_entries = 0;
  bytes = cgnat_table_bytes (t);
  t->slots = clib_mem_vm_alloc (bytes);
  if (!t->slots)
    return 0;
  /* Transparent huge pages where the kernel grants them (a random
   * slot in a table of tens of megabytes is a TLB miss on 4 KB pages),
   * and every page written now, under the pool change's barrier: left
   * to its first touch, the kernel's page fault landed on the create
   * row, which read 1180 clocks cold on the dev box against the
   * bihash's 912 (the hash scatters the first touches over every page
   * of the table). 64 MB a table at a million sessions, written once
   * per pool change, before the barrier (cgnat_memory.c). */
  madvise (t->slots, bytes, MADV_HUGEPAGE);
  clib_memset (t->slots, 0, bytes);
  return 1;
}

/* Every entry gone, the memory kept. */
static inline void
cgnat_table_reset (cgnat_table_t *t)
{
  clib_memset (t->slots, 0, cgnat_table_bytes (t));
  t->n_entries = 0;
}

static inline void
cgnat_table_free (cgnat_table_t *t)
{
  if (t->slots)
    clib_mem_vm_free (t->slots, cgnat_table_bytes (t));
  t->slots = 0;
  t->mask = 0;
  t->n_entries = 0;
  t->capacity = 0;
}

static_always_inline void
cgnat_table_prefetch (const cgnat_table_t *t, u32 hash)
{
  clib_prefetch_load (&t->slots[hash & t->mask]);
}

/* The value of the key, or ~0 when absent. */
static_always_inline u64
cgnat_table_get (const cgnat_table_t *t, const u64 key[2], u32 hash)
{
  u32 i = hash & t->mask;
  for (;;)
    {
      const cgnat_slot_t *s = &t->slots[i];
      if (PREDICT_TRUE (s->key[0] == key[0] && s->key[1] == key[1] && s->used))
	return s->value;
      if (!s->used)
	return ~0ULL;
      i = (i + 1) & t->mask;
    }
}

/* Adds a key the caller knows to be absent. */
static_always_inline void
cgnat_table_add (cgnat_table_t *t, const u64 key[2], u32 hash, u64 value)
{
  u32 i = hash & t->mask;
  while (t->slots[i].used)
    i = (i + 1) & t->mask;
  t->slots[i].key[0] = key[0];
  t->slots[i].key[1] = key[1];
  t->slots[i].value = value;
  t->slots[i].hash = hash;
  t->slots[i].used = 1;
  t->n_entries++;
}

/*
 * Removes the key if present. The gap is closed by shifting back every
 * following entry whose home slot is not inside the gap's run, so a
 * later probe for any of them still reaches it from its home; the
 * entry's stored hash gives its home without a rehash.
 */
static_always_inline void
cgnat_table_del (cgnat_table_t *t, const u64 key[2], u32 hash)
{
  u32 i = hash & t->mask, j;
  for (;;)
    {
      cgnat_slot_t *s = &t->slots[i];
      if (!s->used)
	return;
      if (s->key[0] == key[0] && s->key[1] == key[1])
	break;
      i = (i + 1) & t->mask;
    }
  j = i;
  for (;;)
    {
      u32 home;
      j = (j + 1) & t->mask;
      if (!t->slots[j].used)
	break;
      home = t->slots[j].hash & t->mask;
      /* The entry at j may move to i unless its home lies cyclically
       * in (i, j]: then the probe from home would pass i only after
       * j, and moving it would strand it. */
      if (i <= j ? (home > i && home <= j) : (home > i || home <= j))
	continue;
      t->slots[i] = t->slots[j];
      i = j;
    }
  clib_memset (&t->slots[i], 0, sizeof (t->slots[i]));
  t->n_entries--;
}

#endif /* __CGNAT_TABLE_H__ */
