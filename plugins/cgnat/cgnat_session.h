/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * The owner's session machinery, inlined into the two data path nodes:
 * the keyed port choice over the mapping's blocks, the EIM entry, the
 * session create and free, the lazy expiry, the TCP state machine and
 * the rewrites. Context B, on the owner of the mapping only: every
 * structure touched here is that worker's own (cgnat.h, the affinity
 * statement).
 *
 * Every port in a session, an EIM entry and a table key is in network
 * byte order, as the packet carries it, so a lookup key is built from
 * the header without a swap and a rewrite stores the field as is. The
 * block arithmetic (the slot of a port, the bitmap, the rest ring) is
 * the one place that needs the host value, and it converts at its
 * edge; the first build kept the outside port in host order and every
 * inbound packet missed its session.
 */

#ifndef __CGNAT_SESSION_H__
#define __CGNAT_SESSION_H__

#include <vnet/ip/ip_packet.h>
#include <vnet/udp/udp_packet.h>
#include <vnet/tcp/tcp_packet.h>
#include <vnet/ip/icmp46_packet.h>
#include <cgnat/cgnat.h>

/* The port fields of UDP and TCP sit at the same offsets; ICMP's
 * identifier takes the source port's slot (rfc5508 3.1). */
typedef struct
{
  u16 src_port;
  u16 dst_port;
} cgnat_ports_t;

static_always_inline u32
cgnat_lru_of (u8 proto, u8 tcp_state)
{
  if (proto == CGNAT_PROTO_UDP)
    return CGNAT_LRU_UDP;
  if (proto == CGNAT_PROTO_ICMP)
    return CGNAT_LRU_ICMP;
  return tcp_state == CGNAT_TCP_ESTABLISHED ? CGNAT_LRU_TCP_ESTABLISHED :
					      CGNAT_LRU_TCP_TRANSITORY;
}

static_always_inline cgnat_list_t *
cgnat_lru_list (cgnat_per_thread_t *pt, u32 pool_index, u32 lru)
{
  return &pt->lru[pool_index * CGNAT_N_LRU + lru];
}

/* The intrusive lists (cgnat.h cgnat_list_t): the LRU links or the
 * mapping links of a session, chosen by `map`, over one pool's session
 * pool. */
static_always_inline u32 *
cgnat_link_next (cgnat_session_t *s, int map)
{
  return map ? &s->map_next : &s->lru_next;
}

static_always_inline u32 *
cgnat_link_prev (cgnat_session_t *s, int map)
{
  return map ? &s->map_prev : &s->lru_prev;
}

static_always_inline void
cgnat_list_push_tail (cgnat_list_t *l, cgnat_session_t *sessions, u32 index,
		      int map)
{
  cgnat_session_t *s = pool_elt_at_index (sessions, index);
  *cgnat_link_next (s, map) = CGNAT_LIST_END;
  *cgnat_link_prev (s, map) = l->tail;
  if (l->tail != CGNAT_LIST_END)
    *cgnat_link_next (pool_elt_at_index (sessions, l->tail), map) = index;
  else
    l->head = index;
  l->tail = index;
}

static_always_inline void
cgnat_list_remove (cgnat_list_t *l, cgnat_session_t *sessions, u32 index,
		   int map)
{
  cgnat_session_t *s = pool_elt_at_index (sessions, index);
  u32 next = *cgnat_link_next (s, map), prev = *cgnat_link_prev (s, map);
  if (prev != CGNAT_LIST_END)
    *cgnat_link_next (pool_elt_at_index (sessions, prev), map) = next;
  else
    l->head = next;
  if (next != CGNAT_LIST_END)
    *cgnat_link_prev (pool_elt_at_index (sessions, next), map) = prev;
  else
    l->tail = prev;
}

#define CGNAT_LIST_EMPTY                                                      \
  (cgnat_list_t) { .head = CGNAT_LIST_END, .tail = CGNAT_LIST_END }

static_always_inline u64
cgnat_session_value (u32 pool_index, u32 session_index)
{
  return ((u64) pool_index << 32) | session_index;
}

static_always_inline cgnat_session_t *
cgnat_session_of_value (cgnat_per_thread_t *pt, u64 value)
{
  return pool_elt_at_index (pt->pools[value >> 32].sessions, (u32) value);
}

/*
 * The port a flow takes within the mapping's blocks (ADR 0062 points 3
 * and 7): the keyed slot of (protocol, inside port) in the first block,
 * a linear probe over the block's bitmap and rest ring of that
 * protocol, then the next block from its own slot. A resting port is
 * skipped unless it is the
 * flow's first choice in that block (rfc6888 REQ-8 b, Brandon
 * 2026-11-21): an established flow resumes on it after a state loss,
 * a colliding new flow probes past it. Returns the block and sets the
 * bit, or ~0 when every block is exhausted (the caller counts and
 * answers, rfc6888 REQ-11, and evicts nothing). The inside port is the
 * wire's and so is the outside port handed back: the keyed slot is a
 * function of the wire value, the same on every instance.
 */
static_always_inline u32
cgnat_port_take (cgnat_mapping_t *m, const cgnat_pool_t *p, u8 proto,
		 u16 inside_port, f64 now, u16 *outside_port)
{
  for (u32 b = 0; b < m->n_blocks; b++)
    {
      cgnat_block_t *blk = &m->blocks[b];
      u32 n = blk->n_ports;
      u32 first = cgnat_keyed_slot (p->port_key, proto, inside_port, n);
      u32 slot = first;
      for (u32 i = 0; i < n; i++)
	{
	  u32 port = cgnat_port_index (n, proto, slot);
	  if (!clib_bitmap_get_no_check (m->in_use[b], port) &&
	      (slot == first || (u32) now >= m->rest_until[b][port]))
	    {
	      clib_bitmap_set_no_check (m->in_use[b], port, 1);
	      m->ports_in_use++;
	      *outside_port = clib_host_to_net_u16 (blk->port_start + slot);
	      return b;
	    }
	  slot = slot + 1 == n ? 0 : slot + 1;
	}
    }
  return ~0;
}

/* A port back to its block: at once for a TCP session that closed
 * through the state machine (rfc6888 REQ-8 a), after the rest for the
 * rest (REQ-8). */
static_always_inline void
cgnat_port_release (cgnat_mapping_t *m, const cgnat_pool_t *p, u32 block,
		    u8 proto, u16 outside_port, int closed_cleanly, f64 now)
{
  u32 slot = clib_net_to_host_u16 (outside_port) - m->blocks[block].port_start;
  u32 port = cgnat_port_index (m->blocks[block].n_ports, proto, slot);
  clib_bitmap_set_no_check (m->in_use[block], port, 0);
  m->rest_until[block][port] =
    closed_cleanly ? 0 : cgnat_rest_deadline (now, p->port_reuse_timeout);
  m->ports_in_use--;
}

/* The hashes of an endpoint entry's two keys. */
static_always_inline u32
cgnat_eim_hash (u32 fib_index, u8 proto, u32 inside_net, u16 inside_port)
{
  u64 key[2];
  cgnat_eim_key (key, fib_index, proto, inside_net, inside_port);
  return cgnat_table_hash (key);
}

static_always_inline u32
cgnat_outside_hash (u32 outside_net, u16 outside_port, u8 proto)
{
  u64 key[2] = { cgnat_reverse_key (outside_net, outside_port, proto), 0 };
  return cgnat_table_hash (key);
}

/* The EIM entry of an inside endpoint, or 0. */
static_always_inline cgnat_eim_t *
cgnat_eim_find (cgnat_per_thread_t *pt, const cgnat_mapping_t *m, u8 proto,
		u16 inside_port, u32 *eim_index)
{
  cgnat_pool_per_thread_t *pp = &pt->pools[m->pool_index];
  u32 hash = cgnat_eim_hash (m->fib_index, proto, m->inside.as_u32, inside_port);
  for (u32 i = hash & pp->eim_refs.mask;; i = (i + 1) & pp->eim_refs.mask)
    {
      cgnat_ref_t r = pp->eim_refs.slots[i];
      if (!r.ref)
	return 0;
      if (r.hash == hash)
	{
	  cgnat_eim_t *e = pool_elt_at_index (pp->eims, r.ref - 1);
	  if (e->inside.as_u32 == m->inside.as_u32 && e->inside_port == inside_port &&
	      e->proto == proto && e->fib_index == m->fib_index)
	    {
	      *eim_index = r.ref - 1;
	      return e;
	    }
	}
    }
}

/* The EIM entry an outside port of a pool was given to, or 0. */
static_always_inline cgnat_eim_t *
cgnat_eim_of_outside (cgnat_per_thread_t *pt, u32 pool_index, u32 outside_net,
		      u16 outside_port, u8 proto, u32 *eim_index)
{
  cgnat_pool_per_thread_t *pp = &pt->pools[pool_index];
  u32 hash = cgnat_outside_hash (outside_net, outside_port, proto);
  for (u32 i = hash & pp->outside_refs.mask;; i = (i + 1) & pp->outside_refs.mask)
    {
      cgnat_ref_t r = pp->outside_refs.slots[i];
      if (!r.ref)
	return 0;
      if (r.hash == hash)
	{
	  cgnat_eim_t *e = pool_elt_at_index (pp->eims, r.ref - 1);
	  if (e->outside.as_u32 == outside_net && e->outside_port == outside_port &&
	      e->proto == proto)
	    {
	      *eim_index = r.ref - 1;
	      return e;
	    }
	}
    }
}

/* The EIM entry of an inside endpoint, or a fresh one with a port
 * taken; 0 when the blocks are exhausted. */
static_always_inline cgnat_eim_t *
cgnat_eim_get (cgnat_per_thread_t *pt, const cgnat_pool_t *p,
	       cgnat_mapping_t *m, u32 mapping_index, u8 proto,
	       u16 inside_port, f64 now, u32 *eim_index)
{
  cgnat_pool_per_thread_t *pp = &pt->pools[m->pool_index];
  cgnat_eim_t *e;
  u16 outside_port;
  u32 block;

  e = cgnat_eim_find (pt, m, proto, inside_port, eim_index);
  if (e)
    return e;
  block = cgnat_port_take (m, p, proto, inside_port, now, &outside_port);
  if (block == ~0)
    return 0;
  pool_get_zero (pp->eims, e);
  *eim_index = e - pp->eims;
  e->fib_index = m->fib_index;
  e->inside = m->inside;
  e->outside = m->blocks[block].outside;
  e->inside_port = inside_port;
  e->outside_port = outside_port;
  e->proto = proto;
  e->block = block;
  e->mapping_index = mapping_index;
  cgnat_ref_add (&pp->eim_refs,
		 cgnat_eim_hash (m->fib_index, proto, m->inside.as_u32, inside_port),
		 *eim_index);
  cgnat_ref_add (&pp->outside_refs,
		 cgnat_outside_hash (e->outside.as_u32, outside_port, proto), *eim_index);
  return e;
}

static_always_inline void
cgnat_eim_free (cgnat_per_thread_t *pt, const cgnat_pool_t *p,
		cgnat_mapping_t *m, cgnat_eim_t *e, int closed_cleanly,
		f64 now)
{
  cgnat_pool_per_thread_t *pp = &pt->pools[m->pool_index];
  u32 index = e - pp->eims;

  cgnat_ref_del (&pp->eim_refs,
		 cgnat_eim_hash (e->fib_index, e->proto, e->inside.as_u32, e->inside_port),
		 index);
  cgnat_ref_del (&pp->outside_refs,
		 cgnat_outside_hash (e->outside.as_u32, e->outside_port, e->proto), index);
  cgnat_port_release (m, p, e->block, e->proto, e->outside_port, closed_cleanly,
		      now);
  pool_put (pp->eims, e);
}

/* A remote address noted on the EIM entry for address-dependent
 * filtering; the list is small and the oldest slot is reused. */
static_always_inline void
cgnat_eim_note_remote (cgnat_eim_t *e, ip4_address_t remote)
{
  for (u32 i = 0; i < e->n_remotes; i++)
    if (e->remotes[i].as_u32 == remote.as_u32)
      return;
  if (e->n_remotes < CGNAT_ADF_REMOTES)
    e->remotes[e->n_remotes++] = remote;
  else
    {
      for (u32 i = 1; i < CGNAT_ADF_REMOTES; i++)
	e->remotes[i - 1] = e->remotes[i];
      e->remotes[CGNAT_ADF_REMOTES - 1] = remote;
    }
}

static_always_inline int
cgnat_eim_knows_remote (const cgnat_eim_t *e, ip4_address_t remote)
{
  for (u32 i = 0; i < e->n_remotes; i++)
    if (e->remotes[i].as_u32 == remote.as_u32)
      return 1;
  return 0;
}

/* A session's two table keys, from its own fields. */
static_always_inline void
cgnat_session_keys (const cgnat_session_t *s, u64 in2out[2], u64 out2in[2])
{
  cgnat_in2out_key (in2out, s->fib_index, s->proto, s->inside.as_u32,
		    s->inside_port, s->remote.as_u32, s->remote_port);
  cgnat_out2in_key (out2in, s->proto, s->outside.as_u32, s->outside_port,
		    s->remote.as_u32, s->remote_port);
}

/*
 * The lines a free of this session will touch, asked for together so
 * their misses overlap (ADR 0064; design/cgnat.md, "The create's
 * order"): its two table slots and the neighbours its two lists link
 * it to. The caller has the session's first line; the second (the
 * links) is prefetched by the expiry's peek.
 */
static_always_inline void
cgnat_session_prefetch_free (cgnat_per_thread_t *pt, const cgnat_session_t *s)
{
  cgnat_session_t *sessions = pt->pools[s->pool_index].sessions;
  u64 k_in[2], k_out[2];
  cgnat_session_keys (s, k_in, k_out);
  cgnat_table_prefetch (&pt->in2out_table, cgnat_table_hash (k_in));
  cgnat_table_prefetch (&pt->out2in_table, cgnat_table_hash (k_out));
  if (s->lru_next != CGNAT_LIST_END)
    clib_prefetch_load (pool_elt_at_index (sessions, s->lru_next));
  if (s->map_next != CGNAT_LIST_END)
    clib_prefetch_load (pool_elt_at_index (sessions, s->map_next));
  if (s->map_prev != CGNAT_LIST_END)
    clib_prefetch_load (pool_elt_at_index (sessions, s->map_prev));
}

static_always_inline void
cgnat_session_free (cgnat_per_thread_t *pt, const cgnat_pool_t *p,
		    cgnat_session_t *s, f64 now, int expired)
{
  cgnat_pool_per_thread_t *pp = &pt->pools[s->pool_index];
  cgnat_mapping_t *m = pool_elt_at_index (pt->mappings, s->mapping_index);
  cgnat_eim_t *e = pool_elt_at_index (pp->eims, s->eim_index);
  u64 k_in[2], k_out[2];
  u32 index = s - pp->sessions;

  cgnat_session_keys (s, k_in, k_out);
  cgnat_table_del (&pt->in2out_table, k_in, cgnat_table_hash (k_in));
  cgnat_table_del (&pt->out2in_table, k_out, cgnat_table_hash (k_out));
  cgnat_list_remove (cgnat_lru_list (pt, s->pool_index, s->lru), pp->sessions,
		     index, 0);
  cgnat_list_remove (&m->sessions, pp->sessions, index, 1);
  m->n_sessions--;
  if (--e->n_sessions == 0)
    /* The port rests unless TCP closed it through the machine. */
    cgnat_eim_free (pt, p, m, e,
		    s->proto == CGNAT_PROTO_TCP &&
		      s->tcp_state == CGNAT_TCP_CLOSING && !expired,
		    now);
  pt->counters[s->pool_index].sessions_expired += expired;
  pool_put (pp->sessions, s);
  pp->n_sessions--;
}

/*
 * The lazy expiry (nat44-ed's rule, nat44_ed_inlines.h 326 to 357,
 * cited): the oldest session of the list is freed if its timer ran
 * out, else left where it is. One look per create, no walker. In two
 * steps here (ADR 0064): the peek names the expired session and asks
 * for the lines its free will touch, the caller does other work of the
 * create, then frees it with cgnat_session_free (.., expired 1).
 */
static_always_inline cgnat_session_t *
cgnat_lru_expired (cgnat_per_thread_t *pt, const cgnat_pool_t *p,
		   u32 pool_index, u32 lru, f64 now)
{
  /* A peek, not an unlink and relink: the list is written only when a
   * session goes. */
  u32 oldest = cgnat_lru_list (pt, pool_index, lru)->head;
  if (oldest == CGNAT_LIST_END)
    return 0;
  cgnat_session_t *s =
    pool_elt_at_index (pt->pools[pool_index].sessions, oldest);
  /* The links are on the second line: on their way while the timer on
   * the first is read. */
  clib_prefetch_load (&s->pool_index);
  if (now < s->last_heard + p->timeout[lru])
    return 0;
  cgnat_session_prefetch_free (pt, s);
  return s;
}

/* Moves a session to the tail of the list its state names, from the
 * one it is on; the session's timer is the caller's. */
static_always_inline void
cgnat_session_relist (cgnat_per_thread_t *pt, cgnat_session_t *s, u32 lru)
{
  cgnat_session_t *sessions = pt->pools[s->pool_index].sessions;
  u32 index = s - sessions;
  cgnat_list_remove (cgnat_lru_list (pt, s->pool_index, s->lru), sessions,
		     index, 0);
  s->lru = lru;
  cgnat_list_push_tail (cgnat_lru_list (pt, s->pool_index, lru), sessions,
			index, 0);
}

/* Refreshes a session: its timer and its place at the tail of its list,
 * or of another list when its TCP state moved it between timeouts. */
static_always_inline void
cgnat_session_touch (cgnat_per_thread_t *pt, cgnat_session_t *s, u32 lru,
		     f64 now)
{
  s->last_heard = now;
  cgnat_session_relist (pt, s, lru);
}

/*
 * A session created on the owner: the inside endpoint's EIM entry
 * (fresh or shared), the remote, both table entries, the lists. The
 * caller has checked the limits and run the lazy expiry. Returns 0
 * when this worker's pool for the pool is full (a counted refusal,
 * never a realloc). An outbound create notes the remote on the EIM
 * entry for address-dependent filtering; an inbound one does not
 * (CGNAT_SESSION_F_INBOUND, cgnat.h).
 */
static_always_inline cgnat_session_t *
cgnat_session_create (cgnat_per_thread_t *pt, const cgnat_pool_t *p,
		      u32 pool_index, cgnat_mapping_t *m, u32 mapping_index,
		      cgnat_eim_t *e, u32 eim_index, ip4_address_t remote,
		      u16 remote_port, u8 proto, u8 tcp_state, int inbound,
		      f64 now)
{
  cgnat_pool_per_thread_t *pp = &pt->pools[pool_index];
  cgnat_session_t *s;
  u64 k_in[2], k_out[2];
  u32 index, lru;

  /* The bound the tables are sized for (cgnat_table.h): refused here,
   * before any slot is written. */
  if (pp->n_sessions >= pp->capacity)
    return 0;
  pool_get_aligned (pp->sessions, s, CLIB_CACHE_LINE_BYTES);
  clib_memset (s, 0, sizeof (*s));
  index = s - pp->sessions;
  pp->n_sessions++;
  s->fib_index = m->fib_index;
  s->inside = m->inside;
  s->outside = e->outside;
  s->remote = remote;
  s->inside_port = e->inside_port;
  s->outside_port = e->outside_port;
  s->remote_port = remote_port;
  s->proto = proto;
  s->tcp_state = tcp_state;
  s->last_heard = now;
  s->eim_index = eim_index;
  s->mapping_index = mapping_index;
  s->pool_index = pool_index;
  if (inbound)
    s->flags |= CGNAT_SESSION_F_INBOUND;
  else
    cgnat_eim_note_remote (e, remote);

  cgnat_session_keys (s, k_in, k_out);
  cgnat_table_add (&pt->in2out_table, k_in, cgnat_table_hash (k_in),
		   cgnat_session_value (pool_index, index));
  cgnat_table_add (&pt->out2in_table, k_out, cgnat_table_hash (k_out),
		   cgnat_session_value (pool_index, index));

  lru = cgnat_lru_of (proto, tcp_state);
  s->lru = lru;
  cgnat_list_push_tail (cgnat_lru_list (pt, pool_index, lru), pp->sessions,
			index, 0);
  cgnat_list_push_tail (&m->sessions, pp->sessions, index, 1);

  e->n_sessions++;
  m->n_sessions++;
  pt->counters[pool_index].sessions_created++;
  return s;
}

/*
 * The TCP state machine of rfc7857 section 2 (rfc6146 3.5.2.2, Figure
 * 1) over one segment's flags, from the inside (in2out) or the outside.
 * A RST moves to CLOSING, where the session rests the transitory time
 * and is then freed (rfc7857 2.2); FIN from each side moves through
 * the FIN states to CLOSING; a SYN in either transitory state completes
 * the open; any data segment on a transitory open establishes. Returns
 * whether the segment refreshes the session (rfc7857 7.1: an RST does
 * not; a FIN does, as any segment of a live connection).
 */
static_always_inline int
cgnat_tcp_advance (cgnat_session_t *s, u8 flags, int in2out)
{
  if (flags & TCP_FLAG_RST)
    {
      s->tcp_state = CGNAT_TCP_CLOSING;
      return 0;
    }
  switch (s->tcp_state)
    {
    case CGNAT_TCP_TRANS_OUT:
      if (!in2out && (flags & TCP_FLAG_SYN))
	s->tcp_state = CGNAT_TCP_ESTABLISHED;
      else if (in2out && !(flags & TCP_FLAG_SYN))
	s->tcp_state = CGNAT_TCP_ESTABLISHED;
      break;
    case CGNAT_TCP_TRANS_IN:
      if (in2out && (flags & TCP_FLAG_SYN))
	s->tcp_state = CGNAT_TCP_ESTABLISHED;
      break;
    case CGNAT_TCP_ESTABLISHED:
      if (flags & TCP_FLAG_FIN)
	s->tcp_state = in2out ? CGNAT_TCP_FIN_OUT : CGNAT_TCP_FIN_IN;
      break;
    case CGNAT_TCP_FIN_OUT:
      if (!in2out && (flags & TCP_FLAG_FIN))
	s->tcp_state = CGNAT_TCP_CLOSING;
      break;
    case CGNAT_TCP_FIN_IN:
      if (in2out && (flags & TCP_FLAG_FIN))
	s->tcp_state = CGNAT_TCP_CLOSING;
      break;
    case CGNAT_TCP_CLOSING:
      /* A late segment of a closed connection: the session waits out
       * its transitory time and is not reopened (rfc7857 2.2). */
      return 0;
    default:
      break;
    }
  return 1;
}

/*
 * The rewrites with rfc1624's incremental checksum update, the IP
 * header's and the transport's (a UDP checksum of zero is none and
 * stays none, rfc768). ICMP carries no pseudo-header, so only its
 * identifier moves the ICMP checksum. A non-first fragment has no
 * transport header (ip_proto 0 from the caller): the address alone.
 * The first fragment's transport checksum covers the whole datagram
 * and is updated for the header words like any packet's.
 */
static_always_inline void
cgnat_rewrite_source (ip4_header_t *ip, void *l4, u8 ip_proto,
		      ip4_address_t new_addr, u16 new_port)
{
  ip4_address_t old_addr = ip->src_address;
  ip_csum_t sum = ip->checksum;
  sum = ip_csum_update (sum, old_addr.as_u32, new_addr.as_u32, ip4_header_t,
			src_address);
  ip->checksum = ip_csum_fold (sum);
  ip->src_address = new_addr;
  if (ip_proto == 0)
    return;
  if (ip_proto == IP_PROTOCOL_TCP)
    {
      tcp_header_t *tcp = l4;
      u16 old_port = tcp->src_port;
      sum = tcp->checksum;
      sum = ip_csum_update (sum, old_addr.as_u32, new_addr.as_u32,
			    ip4_header_t, src_address);
      sum = ip_csum_update (sum, old_port, new_port, tcp_header_t, src_port);
      tcp->checksum = ip_csum_fold (sum);
      tcp->src_port = new_port;
    }
  else if (ip_proto == IP_PROTOCOL_UDP)
    {
      udp_header_t *udp = l4;
      u16 old_port = udp->src_port;
      if (udp->checksum)
	{
	  sum = udp->checksum;
	  sum = ip_csum_update (sum, old_addr.as_u32, new_addr.as_u32,
				ip4_header_t, src_address);
	  sum = ip_csum_update (sum, old_port, new_port, udp_header_t,
				src_port);
	  udp->checksum = ip_csum_fold (sum);
	  if (udp->checksum == 0)
	    udp->checksum = 0xffff;
	}
      udp->src_port = new_port;
    }
  else
    {
      icmp46_header_t *icmp = l4;
      u16 *id = (u16 *) (icmp + 1);
      u16 old_id = *id;
      sum = icmp->checksum;
      sum = ip_csum_update (sum, old_id, new_port, icmp46_header_t, checksum);
      icmp->checksum = ip_csum_fold (sum);
      *id = new_port;
    }
}

static_always_inline void
cgnat_rewrite_destination (ip4_header_t *ip, void *l4, u8 ip_proto,
			   ip4_address_t new_addr, u16 new_port)
{
  ip4_address_t old_addr = ip->dst_address;
  ip_csum_t sum = ip->checksum;
  sum = ip_csum_update (sum, old_addr.as_u32, new_addr.as_u32, ip4_header_t,
			dst_address);
  ip->checksum = ip_csum_fold (sum);
  ip->dst_address = new_addr;
  if (ip_proto == 0)
    return;
  if (ip_proto == IP_PROTOCOL_TCP)
    {
      tcp_header_t *tcp = l4;
      u16 old_port = tcp->dst_port;
      sum = tcp->checksum;
      sum = ip_csum_update (sum, old_addr.as_u32, new_addr.as_u32,
			    ip4_header_t, dst_address);
      sum = ip_csum_update (sum, old_port, new_port, tcp_header_t, dst_port);
      tcp->checksum = ip_csum_fold (sum);
      tcp->dst_port = new_port;
    }
  else if (ip_proto == IP_PROTOCOL_UDP)
    {
      udp_header_t *udp = l4;
      u16 old_port = udp->dst_port;
      if (udp->checksum)
	{
	  sum = udp->checksum;
	  sum = ip_csum_update (sum, old_addr.as_u32, new_addr.as_u32,
				ip4_header_t, dst_address);
	  sum = ip_csum_update (sum, old_port, new_port, udp_header_t,
				dst_port);
	  udp->checksum = ip_csum_fold (sum);
	  if (udp->checksum == 0)
	    udp->checksum = 0xffff;
	}
      udp->dst_port = new_port;
    }
  else
    {
      icmp46_header_t *icmp = l4;
      u16 *id = (u16 *) (icmp + 1);
      u16 old_id = *id;
      sum = icmp->checksum;
      sum = ip_csum_update (sum, old_id, new_port, icmp46_header_t, checksum);
      icmp->checksum = ip_csum_fold (sum);
      *id = new_port;
    }
}

/*
 * What a packet is to the translation (rfc6888 REQ-1's transport
 * list; rfc5508 2 and 7 REQ-10 for ICMP):
 *
 *   FLOW      TCP, UDP or an ICMP Echo Request or Reply, with the
 *             transport ports (the Echo's identifier as both, rfc5508
 *             3.1); a fragment's from the reassembly metadata
 *             (cgnat_ports_of_fragment), which the caller asks for
 *             after the shallow reassembly visit
 *   ERROR     an ICMP Destination Unreachable, Time Exceeded or
 *             Parameter Problem: translated by its inner header
 *             (cgnat_icmp.h)
 *   ICMP_OTHER the ICMP types a NAT MAY support or SHOULD NOT
 *             (Redirect, Source Quench, Timestamp, Information,
 *             Address Mask, Router Advertisement and Solicitation):
 *             dropped and counted
 *   PORTLESS  any other protocol (GRE, ESP, SCTP, ...): refused with
 *             ICMP Protocol Unreachable from inside, dropped from
 *             outside (ADR 0062 point 4)
 *   FRAGMENT  a fragment not yet through the shallow reassembly: the
 *             caller sends it there first
 */
typedef enum
{
  CGNAT_KIND_FLOW = 0,
  CGNAT_KIND_ERROR,
  CGNAT_KIND_ICMP_OTHER,
  CGNAT_KIND_PORTLESS,
  CGNAT_KIND_FRAGMENT,
} cgnat_kind_t;

static_always_inline cgnat_kind_t
cgnat_classify (vlib_buffer_t *b, const ip4_header_t *ip, void *l4, u16 *src,
		u16 *dst)
{
  if (PREDICT_FALSE (ip4_is_fragment (ip)))
    {
      if (!(b->flags & CGNAT_BUFFER_F_REASSEMBLED))
	return CGNAT_KIND_FRAGMENT;
      /* Through the reassembly: the datagram's ports, the first
       * fragment's, ride in the metadata of every fragment
       * (ip4_sv_reass.c); an ICMP datagram's identifier reads as
       * both, as ip4_get_port makes it. Only the three protocols are
       * tracked, and an ICMP error is never translated in pieces. */
      if (ip->protocol != IP_PROTOCOL_TCP && ip->protocol != IP_PROTOCOL_UDP &&
	  ip->protocol != IP_PROTOCOL_ICMP)
	return CGNAT_KIND_PORTLESS;
      if (vnet_buffer (b)->ip.reass.l4_hdr_truncated)
	return CGNAT_KIND_ICMP_OTHER;
      if (ip->protocol == IP_PROTOCOL_ICMP &&
	  vnet_buffer (b)->ip.reass.icmp_type_or_tcp_flags != ICMP4_echo_request &&
	  vnet_buffer (b)->ip.reass.icmp_type_or_tcp_flags != ICMP4_echo_reply)
	return CGNAT_KIND_ICMP_OTHER;
      *src = vnet_buffer (b)->ip.reass.l4_src_port;
      *dst = vnet_buffer (b)->ip.reass.l4_dst_port;
      return CGNAT_KIND_FLOW;
    }
  switch (ip->protocol)
    {
    case IP_PROTOCOL_TCP:
    case IP_PROTOCOL_UDP:
      {
	cgnat_ports_t *p = l4;
	*src = p->src_port;
	*dst = p->dst_port;
	return CGNAT_KIND_FLOW;
      }
    case IP_PROTOCOL_ICMP:
      {
	icmp46_header_t *icmp = l4;
	switch (icmp->type)
	  {
	  case ICMP4_echo_request:
	  case ICMP4_echo_reply:
	    *src = *dst = *(u16 *) (icmp + 1);
	    return CGNAT_KIND_FLOW;
	  case ICMP4_destination_unreachable:
	  case ICMP4_time_exceeded:
	  case ICMP4_parameter_problem:
	    return CGNAT_KIND_ERROR;
	  default:
	    return CGNAT_KIND_ICMP_OTHER;
	  }
      }
    default:
      return CGNAT_KIND_PORTLESS;
    }
}

/* Whether the packet carries its transport header: a non-first
 * fragment does not, and only its addresses are rewritten. */
static_always_inline int
cgnat_has_l4 (const ip4_header_t *ip)
{
  return ip4_get_fragment_offset (ip) == 0;
}

/*
 * The IPv4 Identification of a translated datagram (rfc7857 10,
 * rfc6864 5.3.1: a rewriter is the source of what it translates and
 * keeps the ID of its non-atomic datagrams unique as a source would).
 * An atomic datagram (DF set, unfragmented) keeps its ID, which has
 * no meaning (rfc6864 4.1); a DF-clear unfragmented one takes the
 * owner's next from its own sequence, the thread index in the high
 * bits so no two owners share one; a fragment keeps the ID it
 * arrived with, since every fragment of a datagram must carry the
 * same ID and that needs reassembly state (rfc6864 5.3.1's own
 * caveat; design/cgnat.md reading 6).
 */
static_always_inline void
cgnat_ip_id_rewrite (cgnat_per_thread_t *pt, ip4_header_t *ip,
		     u32 thread_index)
{
  u16 flags_frag = ip->flags_and_fragment_offset;
  if (flags_frag & clib_host_to_net_u16 (IP4_HEADER_FLAG_DONT_FRAGMENT |
					  IP4_HEADER_FLAG_MORE_FRAGMENTS |
					  0x1fff))
    return;
  u16 old_id = ip->fragment_id;
  u16 new_id = clib_host_to_net_u16 ((u16) ((thread_index & 0xf) << 12 |
					     (++pt->ip_id_seq & 0x0fff)));
  ip_csum_t sum = ip->checksum;
  sum = ip_csum_update (sum, old_id, new_id, ip4_header_t, fragment_id);
  ip->checksum = ip_csum_fold (sum);
  ip->fragment_id = new_id;
}

#endif /* __CGNAT_SESSION_H__ */
