/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * The two indexes of a pool's endpoint entries on one worker: by the
 * inside endpoint, and by the outside port it was given. cgnat_table.h's
 * shape (open addressing, probed linearly, a backward shift on delete,
 * one thread's alone) with eight bytes a slot: the key's hash and the
 * entry's index, the key itself read from the entry, which every lookup
 * that hits reads anyway.
 *
 * They replace two bihashes on VPP's main heap. Those grew with the
 * traffic, and VPP aborts when its heap is full, so how many endpoints a
 * user plane survived was whatever its other features had left there.
 * These are made with the pool at their whole size (cgnat_memory.c), and
 * no traffic makes them larger.
 */

#ifndef __CGNAT_REF_H__
#define __CGNAT_REF_H__

#include <cgnat/cgnat_table.h>

typedef struct
{
  u32 hash;
  u32 ref; /* the entry's index and one; zero memory is empty */
} cgnat_ref_t;

STATIC_ASSERT_SIZEOF (cgnat_ref_t, 8);

typedef struct
{
  cgnat_ref_t *slots;
  u32 mask;
} cgnat_refs_t;

static_always_inline void
cgnat_ref_add (cgnat_refs_t *t, u32 hash, u32 index)
{
  u32 i = hash & t->mask;
  while (t->slots[i].ref)
    i = (i + 1) & t->mask;
  t->slots[i] = (cgnat_ref_t) { .hash = hash, .ref = index + 1 };
}

/* The entry of an index, which the caller knows to be there. */
static_always_inline void
cgnat_ref_del (cgnat_refs_t *t, u32 hash, u32 index)
{
  u32 i = hash & t->mask, j;
  while (t->slots[i].ref != index + 1)
    {
      if (PREDICT_FALSE (!t->slots[i].ref))
	return;
      i = (i + 1) & t->mask;
    }
  for (j = i;;)
    {
      u32 home;
      j = (j + 1) & t->mask;
      if (!t->slots[j].ref)
	break;
      home = t->slots[j].hash & t->mask;
      /* cgnat_table_del's rule: an entry whose home is within (i, j]
       * stays, any other may fill the gap. */
      if (i <= j ? (home > i && home <= j) : (home > i || home <= j))
	continue;
      t->slots[i] = t->slots[j];
      i = j;
    }
  t->slots[i] = (cgnat_ref_t) { 0 };
}

#endif /* __CGNAT_REF_H__ */
