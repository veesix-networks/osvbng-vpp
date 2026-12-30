/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Session lifecycle, the DPO type, the groups and their backup gate,
 * the CLI and init.
 * Everything here is Context A (main thread). The session pool, the
 * echo vector and the bihash are written only from binapi handlers,
 * which VPP runs under the worker barrier, so a worker never sees a
 * pool realloc or a half-written entry (plugins/CLAUDE.md, context
 * intersections).
 */

#include <vnet/vnet.h>
#include <vnet/plugin/plugin.h>
#include <vpp/app/version.h>
#include <vnet/fib/fib_table.h>
#include <vnet/dpo/dpo.h>
#include <vnet/ip/ip_types.h>
#include <vnet/ip/ip6_link.h>
#include <vnet/ip/ip6_ll_table.h>
#include <vlib/threads.h>

#include <bng_pppoe/bng_pppoe.h>
#include <bng_punt/bng_line.h>
/* The one translation unit that instantiates the 8_8 bihash. */
#include <vppinfra/bihash_template.c>

bng_pppoe_main_t bng_pppoe_main;

/*
 * The DPO on a client's host route names the session; the FIB locks
 * and unlocks it as the entry comes and goes, and the session's
 * lifetime is the control plane's (the delete removes the route
 * first), so the lock is a formality here.
 */
static void
bng_pppoe_dpo_lock (dpo_id_t *dpo)
{
}

static void
bng_pppoe_dpo_unlock (dpo_id_t *dpo)
{
}

static u8 *
format_bng_pppoe_dpo (u8 *s, va_list *args)
{
  index_t index = va_arg (*args, index_t);
  CLIB_UNUSED (u32 indent) = va_arg (*args, u32);
  bng_pppoe_main_t *pm = &bng_pppoe_main;

  if (pool_is_free_index (pm->sessions, index))
    return format (s, "bng-pppoe-session:%u (freed)", index);
  bng_pppoe_session_t *sess = pool_elt_at_index (pm->sessions, index);
  return format (s, "bng-pppoe-session:%u id %u client %U", index,
		 sess->session_id, format_ethernet_address, sess->rewrite);
}

/*
 * The interface the host route's uRPF list carries. ip4-local drops a
 * packet for one of VPP's own addresses when the source's route has an
 * empty uRPF list ("ip4 source lookup miss"), and an exclusive path
 * contributes only what its DPO reports here, so without this a
 * subscriber could reach everything except the UP itself: the gateway
 * did not answer a ping (found by the osvbng lab, suite 09). The circuit
 * is the interface the session's frames arrive on.
 */
static u32
bng_pppoe_dpo_get_urpf (const dpo_id_t *dpo)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;

  if (pool_is_free_index (pm->sessions, dpo->dpoi_index))
    return ~0;
  return pool_elt_at_index (pm->sessions, dpo->dpoi_index)->encap_sw_if_index;
}

static const dpo_vft_t bng_pppoe_dpo_vft = {
  .dv_lock = bng_pppoe_dpo_lock,
  .dv_unlock = bng_pppoe_dpo_unlock,
  .dv_format = format_bng_pppoe_dpo,
  .dv_get_urpf = bng_pppoe_dpo_get_urpf,
};

/* The DPO resolves to the encap node of each family (ADR 0042
 * amendment point 2: the SLAAC /64, the delegated prefix and the IA_NA
 * /128 are all the session's next hop). */
static const char *const bng_pppoe_ip4_nodes[] = { "bng-pppoe-encap4", NULL };
static const char *const bng_pppoe_ip6_nodes[] = { "bng-pppoe-encap6", NULL };
static const char *const *const bng_pppoe_dpo_nodes[DPO_PROTO_NUM] = {
  [DPO_PROTO_IP4] = bng_pppoe_ip4_nodes,
  [DPO_PROTO_IP6] = bng_pppoe_ip6_nodes,
};

/*
 * The downstream frame up to and including the PPP protocol, built
 * once per session: Ethernet with the tags the caller gave (a circuit
 * matching any inner tag has no rewrite of its own, so tags come from
 * the control plane, as bng_srg's announce does), the PPPoE header
 * with the session id and a zero length the encap node fills, and the
 * PPP protocol for IPv4. The echo generator reuses the same bytes with
 * the protocol replaced.
 */
static u8
build_rewrite (u8 *rw, bng_pppoe_session_args_t *a)
{
  u8 *p = rw;
  clib_memcpy_fast (p, a->client_mac, 6);
  clib_memcpy_fast (p + 6, a->local_mac, 6);
  p += 12;
  if (a->outer_vlan)
    {
      u16 tpid = a->outer_tpid ? a->outer_tpid : ETHERNET_TYPE_VLAN;
      *(u16 *) p = clib_host_to_net_u16 (tpid);
      *(u16 *) (p + 2) = clib_host_to_net_u16 (a->outer_vlan & 0xfff);
      p += 4;
      if (a->inner_vlan)
	{
	  *(u16 *) p = clib_host_to_net_u16 (ETHERNET_TYPE_VLAN);
	  *(u16 *) (p + 2) = clib_host_to_net_u16 (a->inner_vlan & 0xfff);
	  p += 4;
	}
    }
  *(u16 *) p = clib_host_to_net_u16 (ETHERNET_TYPE_PPPOE_SESSION);
  p += 2;
  bng_pppoe_header_t *h = (bng_pppoe_header_t *) p;
  h->ver_type = BNG_PPPOE_VER_TYPE;
  h->code = 0;
  h->session_id = clib_host_to_net_u16 (a->session_id);
  h->length = 0;
  h->ppp_proto = clib_host_to_net_u16 (BNG_PPP_PROTO_IP4);
  p += sizeof (*h);
  return p - rw;
}

int
bng_pppoe_session_lookup (u16 session_id, const u8 *client_mac,
			  u32 *session_index)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;
  clib_bihash_kv_8_8_t kv;
  kv.key = bng_pppoe_make_key (client_mac, clib_host_to_net_u16 (session_id));
  if (clib_bihash_search_8_8 (&pm->session_table, &kv, &kv))
    return VNET_API_ERROR_NO_SUCH_ENTRY;
  *session_index = (u32) kv.value;
  return 0;
}

/* The SLAAC prefix as a full address, rebuilt from its stored high 64
 * bits (the low 64 are zero for a /64). */
static void
slaac_address (const bng_pppoe_session_t *sess, ip6_address_t *a)
{
  a->as_u64[0] = sess->slaac_prefix;
  a->as_u64[1] = 0;
}

/* Clear the host bits of a prefix (ip6_address_mask_from_width builds
 * the mask, it does not apply one). */
static void
prefix_truncate (ip6_address_t *a, u8 len)
{
  ip6_address_t mask;
  ip6_address_mask_from_width (&mask, len);
  ip6_address_mask (a, &mask);
}

/* The IPv4 host route, only when the session has an IPv4 address. */
static void
host_route (bng_pppoe_session_t *sess, u32 session_index, int is_add)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;
  fib_prefix_t pfx = {
    .fp_proto = FIB_PROTOCOL_IP4,
    .fp_len = 32,
    .fp_addr.ip4.as_u32 = sess->client_ip4,
  };
  if (sess->client_ip4 == 0)
    return;
  if (is_add)
    {
      dpo_id_t dpo = DPO_INVALID;
      dpo_set (&dpo, pm->dpo_type, DPO_PROTO_IP4, session_index);
      fib_table_entry_special_dpo_add (sess->decap_fib_index, &pfx,
				       pm->fib_src, FIB_ENTRY_FLAG_NONE, &dpo);
      dpo_reset (&dpo);
    }
  else
    fib_table_entry_special_remove (sess->decap_fib_index, &pfx, pm->fib_src);
}

/*
 * One IPv6 route to the session's DPO in its IPv6 table (ADR 0042
 * amendment point 2): the next hop of the SLAAC /64, the delegated
 * prefix at its length and the IA_NA /128 alike, since nothing
 * resolves a PPP peer's address by ND.
 */
static void
route6 (bng_pppoe_session_t *sess, u32 session_index, const ip6_address_t *a,
	u8 len, int is_add)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;
  fib_prefix_t pfx = {
    .fp_proto = FIB_PROTOCOL_IP6,
    .fp_len = len,
    .fp_addr.ip6 = *a,
  };
  if (is_add)
    {
      dpo_id_t dpo = DPO_INVALID;
      dpo_set (&dpo, pm->dpo_type, DPO_PROTO_IP6, session_index);
      fib_table_entry_special_dpo_add (sess->decap_fib_index6, &pfx,
				       pm->fib_src, FIB_ENTRY_FLAG_NONE, &dpo);
      dpo_reset (&dpo);
    }
  else
    fib_table_entry_special_remove (sess->decap_fib_index6, &pfx, pm->fib_src);
}

/*
 * The route to the peer's link-local, in the circuit's own link-local
 * table, to the session's DPO (osvbng #1043; bng_ipoe's ll_route is the
 * same for an IPoE client). VPP answers an Echo Request from the peer's
 * link-local to ours by looking the reply's destination up in the
 * receiving interface's link-local table, where fe80::/10 is a glean,
 * and a glean solicits a neighbour no PPP link has: the reply never
 * left, and a CPE whose WAN holds a link-local alone, the usual PPPoE
 * client with a delegated prefix, saw its default router down. With
 * this entry the reply leaves through bng-pppoe-encap6 inside the
 * session. Nothing else reads it: the upstream filter's lookups are in
 * the session's routed table.
 *
 * The circuit has a link-local table once an address is on it; one
 * that has none gets no entry. The table is locked while the entry is
 * in it, since VPP gives the table back when its own last entry goes.
 * The first session of a circuit to name a link-local holds its route;
 * a second that names the same one gets none. Main thread only.
 */
typedef struct
{
  u32 fib_index;
  fib_prefix_t pfx;
} ll_key_t;

static void
ll_route (bng_pppoe_session_t *sess, u32 session_index, int is_add)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;
  ll_key_t key;

  clib_memset (&key, 0, sizeof (key));
  key.pfx.fp_proto = FIB_PROTOCOL_IP6;
  key.pfx.fp_len = 128;
  key.pfx.fp_addr.ip6 = sess->client_ll;
  if (is_add)
    {
      dpo_id_t dpo = DPO_INVALID;

      sess->ll_fib_index = ~0;
      if (!ip6_address_is_link_local_unicast (&sess->client_ll) ||
	  !ip6_link_is_enabled (sess->encap_sw_if_index))
	return;
      key.fib_index = ip6_ll_fib_get (sess->encap_sw_if_index);
      if (key.fib_index == ~0 || hash_get_mem (pm->ll_owner, &key))
	return;
      fib_table_lock (key.fib_index, FIB_PROTOCOL_IP6, pm->fib_src);
      dpo_set (&dpo, pm->dpo_type, DPO_PROTO_IP6, session_index);
      fib_table_entry_special_dpo_add (key.fib_index, &key.pfx, pm->fib_src,
				       FIB_ENTRY_FLAG_NONE, &dpo);
      dpo_reset (&dpo);
      hash_set_mem_alloc (&pm->ll_owner, &key, session_index);
      sess->ll_fib_index = key.fib_index;
      return;
    }
  if (sess->ll_fib_index == ~0)
    return;
  key.fib_index = sess->ll_fib_index;
  fib_table_entry_special_remove (key.fib_index, &key.pfx, pm->fib_src);
  hash_unset_mem_free (&pm->ll_owner, &key);
  fib_table_unlock (key.fib_index, FIB_PROTOCOL_IP6, pm->fib_src);
  sess->ll_fib_index = ~0;
}

static void
routes6 (bng_pppoe_session_t *sess, u32 session_index, int is_add)
{
  ll_route (sess, session_index, is_add);
  if (sess->slaac_prefix)
    {
      ip6_address_t a;
      slaac_address (sess, &a);
      route6 (sess, session_index, &a, 64, is_add);
    }
  if (sess->delegated_len)
    route6 (sess, session_index, &sess->delegated_prefix,
	    sess->delegated_len, is_add);
  if (!ip6_address_is_unspecified (&sess->client_ip6))
    route6 (sess, session_index, &sess->client_ip6, 128, is_add);
}

/*
 * The framed routes of a session (RADIUS Framed-Route and
 * Framed-IPv6-Route, rfc2865 5.22 and rfc3162 2.5; TR-459 R-15): the
 * peer is the next hop of each, so each is one more entry to the
 * session's DPO in its family's table, exactly the delegated prefix's
 * shape, and the input node admits its sources by a lookup in the
 * session's table when the source is not the session's own
 * (bng_pppoe_input.c). The set is the control plane's whole list,
 * replaced in place at a re-add (plugins/CLAUDE.md, one call per
 * change). The owner hash keys (table, prefix) to the session, so a
 * prefix two sessions claim refuses the second: one FIB source per
 * entry means a second add would move the route and the first
 * session's removal would take it. Main thread only.
 */
typedef struct
{
  u32 fib_index;
  fib_prefix_t pfx;
} framed_key_t;

static u32
framed_fib_index (const bng_pppoe_session_t *sess, const fib_prefix_t *pfx)
{
  return pfx->fp_proto == FIB_PROTOCOL_IP4 ? sess->decap_fib_index :
					     sess->decap_fib_index6;
}

/*
 * A framed prefix equal to one of the session's own routes is that
 * route (rfc3162 2.3: the server need not repeat a prefix the NAS
 * routes already); installing it here would make its removal take the
 * session's route with it, so it changes nothing.
 */
static int
own_route (const bng_pppoe_session_t *sess, const fib_prefix_t *pfx)
{
  if (pfx->fp_proto == FIB_PROTOCOL_IP4)
    return sess->client_ip4 && pfx->fp_len == 32 &&
	   pfx->fp_addr.ip4.as_u32 == sess->client_ip4;
  if (pfx->fp_len == 128 && !ip6_address_is_unspecified (&sess->client_ip6) &&
      ip6_address_is_equal (&pfx->fp_addr.ip6, &sess->client_ip6))
    return 1;
  if (sess->slaac_prefix && pfx->fp_len == 64 &&
      pfx->fp_addr.ip6.as_u64[0] == sess->slaac_prefix)
    return 1;
  return sess->delegated_len && pfx->fp_len == sess->delegated_len &&
	 ip6_address_is_equal (&pfx->fp_addr.ip6, &sess->delegated_prefix);
}

static void
framed_route (bng_pppoe_session_t *sess, u32 session_index,
	      const fib_prefix_t *pfx, int is_add)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;
  framed_key_t key = { .fib_index = framed_fib_index (sess, pfx), .pfx = *pfx };

  if (own_route (sess, pfx))
    return;
  if (is_add)
    {
      dpo_id_t dpo = DPO_INVALID;
      dpo_set (&dpo, pm->dpo_type, fib_proto_to_dpo (pfx->fp_proto),
	       session_index);
      fib_table_entry_special_dpo_add (key.fib_index, pfx, pm->fib_src,
				       FIB_ENTRY_FLAG_NONE, &dpo);
      dpo_reset (&dpo);
      hash_set_mem_alloc (&pm->framed_owner, &key, session_index);
    }
  else
    {
      fib_table_entry_special_remove (key.fib_index, pfx, pm->fib_src);
      hash_unset_mem_free (&pm->framed_owner, &key);
    }
}

/* Every stored framed route of the session, with its line as it is. */
static void
framed_routes (bng_pppoe_session_t *sess, u32 session_index, int is_add)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;
  fib_prefix_t *p;
  if (session_index >= vec_len (pm->framed_by_session))
    return;
  vec_foreach (p, pm->framed_by_session[session_index])
    framed_route (sess, session_index, p, is_add);
}

static int
framed_in (const fib_prefix_t *list, const fib_prefix_t *pfx)
{
  const fib_prefix_t *p;
  vec_foreach (p, list)
    if (!fib_prefix_cmp (p, pfx))
      return 1;
  return 0;
}

/*
 * Refused before anything changes: a framed prefix of the add that
 * another session of the table holds. The session's own index is not
 * a conflict (a re-add repeating the list), nor is one of its own
 * routes (own_route installs nothing).
 */
static int
framed_held_elsewhere (const bng_pppoe_session_t *want, u32 session_index,
		       const fib_prefix_t *list)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;
  const fib_prefix_t *p;
  vec_foreach (p, list)
    {
      framed_key_t key = { .fib_index = framed_fib_index (want, p), .pfx = *p };
      uword *owner;
      if (own_route (want, p))
	continue;
      owner = hash_get_mem (pm->framed_owner, &key);
      if (owner && *owner != session_index)
	return 1;
    }
  return 0;
}

/* The owner seed (osvbng ADR 0062 point 5, amending ADR 0060 point 3):
 * the session's table and IPv4 address when it has one, the same
 * hash the cgnat plugin seeds its mapping of that address with, so the
 * policer and the mapping share a worker; the index for a session
 * without one, so those spread round robin as before. */
static u32
owner_seed (u32 fib_index, u32 client_ip4, u32 index)
{
  return client_ip4 ? bng_qos_owner_seed (fib_index, client_ip4) : index;
}

/*
 * The groups are interned by name, never freed: a control plane names a
 * few thousand over a VPP's life, and the index is what the session
 * carries (bng_pppoe.h). The first mention, on a session add or a gate
 * call, creates the group active with no sessions.
 */
u16
bng_pppoe_group_index (const u8 *name)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;
  uword *p;
  u16 index;
  if (!name || !name[0])
    return BNG_PPPOE_NO_GROUP;
  p = hash_get_mem (pm->group_by_name, name);
  if (p)
    return p[0];
  index = vec_len (pm->group_names);
  vec_add1 (pm->group_names, format (0, "%s%c", name, 0));
  hash_set_mem (pm->group_by_name, pm->group_names[index], index);
  vec_validate_init_empty (pm->sessions_by_group, index, 0);
  /* Workers read the bitmap per echo; it grows under the barrier. */
  vlib_worker_thread_barrier_sync (pm->vlib_main);
  pm->backup_by_group = clib_bitmap_set (pm->backup_by_group, index, 0);
  vlib_worker_thread_barrier_release (pm->vlib_main);
  return index;
}

const u8 *
bng_pppoe_group_name (u16 group)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;
  if (group == BNG_PPPOE_NO_GROUP || group >= vec_len (pm->group_names))
    return (const u8 *) "";
  return pm->group_names[group];
}

/* The group's session count, the N of its activation budget. */
static void
group_count (u16 group, int delta)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;
  if (group == BNG_PPPOE_NO_GROUP)
    return;
  vec_validate_init_empty (pm->sessions_by_group, group, 0);
  pm->sessions_by_group[group] += delta;
}

/* The stored list becomes want; the routes the two lists disagree on
 * leave or arrive, the rest are untouched. */
static void
framed_set (bng_pppoe_session_t *sess, u32 session_index,
	    const fib_prefix_t *want)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;
  fib_prefix_t *cur, *p;

  vec_validate_init_empty (pm->framed_by_session, session_index, 0);
  cur = pm->framed_by_session[session_index];
  vec_foreach (p, cur)
    if (!framed_in (want, p))
      framed_route (sess, session_index, p, 0);
  vec_foreach (p, (fib_prefix_t *) want)
    if (!framed_in (cur, p))
      framed_route (sess, session_index, p, 1);
  vec_free (cur);
  pm->framed_by_session[session_index] = vec_dup ((fib_prefix_t *) want);
}

/* The stored list replaced without touching the FIB: between an
 * unlink and a link, which install what is stored. */
static void
framed_store (u32 session_index, const fib_prefix_t *want)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;
  vec_validate_init_empty (pm->framed_by_session, session_index, 0);
  vec_free (pm->framed_by_session[session_index]);
  pm->framed_by_session[session_index] = vec_dup ((fib_prefix_t *) want);
}

static int
framed_has_family (const fib_prefix_t *list, fib_protocol_t proto)
{
  const fib_prefix_t *p;
  vec_foreach (p, list)
    if (p->fp_proto == proto)
      return 1;
  return 0;
}

const fib_prefix_t *
bng_pppoe_session_framed_routes (u32 session_index)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;
  if (session_index >= vec_len (pm->framed_by_session))
    return NULL;
  return pm->framed_by_session[session_index];
}

/* The prefix as the FIB keys it, host bits clear; refused when the
 * length is beyond the family. */
int
bng_pppoe_framed_normalize (fib_prefix_t *pfx)
{
  if (pfx->fp_proto == FIB_PROTOCOL_IP4)
    {
      if (pfx->fp_len > 32)
	return VNET_API_ERROR_INVALID_VALUE;
      pfx->fp_addr.ip4.as_u32 &= ip4_main.fib_masks[pfx->fp_len];
      /* The union keeps the IPv4 address in its last four bytes; the
       * pad ahead of it must be zero for the FIB's and the owner
       * hash's whole-key compares. */
      ip46_address_mask_ip4 (&pfx->fp_addr);
      return 0;
    }
  if (pfx->fp_len > 128)
    return VNET_API_ERROR_INVALID_VALUE;
  prefix_truncate (&pfx->fp_addr.ip6, pfx->fp_len);
  return 0;
}

/*
 * An add naming a programmed session (its client MAC and session id,
 * rfc2516 section 4) is that session's new shape, applied here in the
 * one handler, under the barrier binapi handlers run in (osvbng ADR
 * 0047, plugins/CLAUDE.md "Binapi is idempotent"): identical, nothing
 * changes; otherwise the old routes leave and the new arrive on the
 * same index, the lookup key unchanged, so no frame of the session
 * ever finds it absent, and its counters run on. A control plane that
 * changed a session by a delete and an add left a round trip in which
 * the session's upstream was dropped and its routes were gone. The echo
 * offload restarts only when its own parameters change, so a change of
 * address keeps the keepalive where it was.
 */
static void
session_change (u32 index, const bng_pppoe_session_t *want,
		const bng_pppoe_session_args_t *a)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;
  bng_pppoe_session_t *sess = pool_elt_at_index (pm->sessions, index);
  bng_pppoe_echo_t *echo = &pm->echoes[index];
  int echo_changed = ((sess->flags ^ want->flags) & BNG_PPPOE_F_ECHO) ||
		     echo->interval != a->echo_interval ||
		     echo->max_missed != a->echo_max_missed ||
		     echo->tx_magic != a->tx_magic ||
		     echo->rx_magic != a->rx_magic;
  u32 gone[2] = { sess->policer[0], sess->policer[1] };
  u32 gone_sched = (sess->flags & BNG_PPPOE_F_SCHED) ? sess->scheduler :
							  BNG_QOS_NO_SCHED;
  u32 want_sched = (want->flags & BNG_PPPOE_F_SCHED) ? want->scheduler :
							  BNG_QOS_NO_SCHED;
  bng_pppoe_session_t same = *want;

  /* A policer or a scheduler joining or leaving touches no route: the
   * compare is on everything else. */
  same.policer[0] = gone[0];
  same.policer[1] = gone[1];
  same.scheduler = sess->scheduler;
  same.ll_fib_index = sess->ll_fib_index;
  same.flags = (same.flags & ~BNG_PPPOE_F_SCHED) | (sess->flags & BNG_PPPOE_F_SCHED);
  if (memcmp (sess, &same, sizeof (same)))
    {
      /* The tables or the addresses moved: every route is re-made
       * from the new line, the framed ones from the new list. */
      framed_routes (sess, index, 0);
      host_route (sess, index, 0);
      routes6 (sess, index, 0);
      group_count (sess->group, -1);
      clib_memcpy_fast (sess, want, sizeof (*want));
      group_count (sess->group, 1);
      host_route (sess, index, 1);
      routes6 (sess, index, 1);
      framed_store (index, a->framed_routes);
      framed_routes (sess, index, 1);
    }
  else
    {
      sess->policer[0] = want->policer[0];
      sess->policer[1] = want->policer[1];
      sess->scheduler = want->scheduler;
      sess->flags = want->flags;
      framed_set (sess, index, a->framed_routes);
    }
  for (int d = 0; d < 2; d++)
    if (gone[d] != want->policer[d])
      bng_qos_free_of (pm->qos, gone[d]);
  if (gone_sched != want_sched)
    bng_qos_sched_free_of (pm->qos, gone_sched);
  if (!echo_changed)
    return;
  if (echo->timer_handle != ~0)
    {
      tw_timer_stop_1t_3w_1024sl_ov (&pm->tw, echo->timer_handle);
      echo->timer_handle = ~0;
    }
  echo->interval = a->echo_interval;
  echo->max_missed = a->echo_max_missed;
  echo->tx_magic = a->tx_magic;
  echo->rx_magic = a->rx_magic;
  echo->missed = 0;
  echo->timed_out = 0;
  echo->outstanding = 0;
  echo->announce = 0;
  if (sess->flags & BNG_PPPOE_F_ECHO)
    echo->timer_handle =
      tw_timer_start_1t_3w_1024sl_ov (&pm->tw, index, 0, echo->interval);
}

int
bng_pppoe_session_add (bng_pppoe_session_args_t *a, u32 *session_index)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;
  vnet_main_t *vnm = pm->vnet_main;
  bng_pppoe_session_t *sess, want;
  bng_pppoe_echo_t *echo;
  clib_bihash_kv_8_8_t kv;
  u32 fib_index = ~0, fib_index6 = ~0, index;
  int rv, any_inner;
  int has4 = a->client_ip4.as_u32 != 0;
  int has6 = !ip6_address_is_unspecified (&a->slaac_prefix) ||
	     a->delegated_len != 0 ||
	     !ip6_address_is_unspecified (&a->client_ip6);

  if (a->session_id == 0 || a->session_id == 0xffff)
    return VNET_API_ERROR_INVALID_VALUE; /* rfc2516 section 4 */
  if (a->ppp_mtu == 0)
    return VNET_API_ERROR_INVALID_VALUE;
  if (a->delegated_len > 128)
    return VNET_API_ERROR_INVALID_VALUE;
  if (a->echo_enabled && (a->echo_interval == 0 || a->echo_max_missed == 0))
    return VNET_API_ERROR_INVALID_VALUE;
  if (vec_len (a->framed_routes) > BNG_PPPOE_MAX_FRAMED_ROUTES)
    return VNET_API_ERROR_INVALID_VALUE;
  /* A handed-off session (2.2; osvbng ADR 0079 points 5 and 14) carries
   * its frames to a tunnel and nothing of a terminated one: no address
   * or route, no clamp, no echo of ours (the LNS keeps the link alive,
   * TR-459 4.5.22). Stated and refused, never ignored, so a caller does
   * not believe a service is applied that is not. Its policers and
   * scheduler are the session's as ever. */
  if (a->bridged)
    {
      if (pm->l2tp_bridge_next_arc == ~0)
	return VNET_API_ERROR_FEATURE_DISABLED;
      if (has4 || has6 || vec_len (a->framed_routes) || a->mss4 || a->mss6 ||
	  a->echo_enabled)
	return VNET_API_ERROR_INVALID_VALUE;
    }
  if (!vnet_sw_interface_is_valid (vnm, a->encap_sw_if_index))
    return VNET_API_ERROR_INVALID_SW_IF_INDEX;
  /* On a circuit that matches any inner tag only the caller knows the
   * session's line (2.4): without both tags its frames could be neither
   * sent nor told from another line's. */
  any_inner = bng_line_is_any_inner (vnm, a->encap_sw_if_index);
  if (any_inner && (!a->outer_vlan || !a->inner_vlan))
    return VNET_API_ERROR_INVALID_VLAN;
  /* The IPv4 table must exist when the session is routed there; an
   * IPv6-only or addressless link needs no IPv4 table. A framed
   * route's family needs its table like an address does. */
  if (has4 || framed_has_family (a->framed_routes, FIB_PROTOCOL_IP4))
    {
      fib_index = fib_table_find (FIB_PROTOCOL_IP4, a->vrf_id);
      if (fib_index == ~0)
	return VNET_API_ERROR_NO_SUCH_FIB;
    }
  if (has6 || framed_has_family (a->framed_routes, FIB_PROTOCOL_IP6))
    {
      fib_index6 = fib_table_find (FIB_PROTOCOL_IP6, a->vrf_id);
      if (fib_index6 == ~0)
	return VNET_API_ERROR_NO_SUCH_FIB;
    }
  /* The session line as this add describes it; zeroed first, as the
   * pool's zeroed get, so an unchanged session compares equal. */
  clib_memset (&want, 0, sizeof (want));
  want.rewrite_len = build_rewrite (want.rewrite, a);
  want.flags = a->echo_enabled ? BNG_PPPOE_F_ECHO : 0;
  if (any_inner)
    want.flags |= BNG_PPPOE_F_LINE;
  want.session_id = a->session_id;
  want.ppp_mtu = a->ppp_mtu;
  if (a->bridged)
    {
      want.flags |= BNG_PPPOE_F_BRIDGE;
      want.bridge = a->bridge;
    }
  else
    {
      want.mss4 = a->mss4;
      want.mss6 = a->mss6;
    }
  want.client_ip4 = a->client_ip4.as_u32;
  want.decap_fib_index = fib_index;
  want.decap_fib_index6 = fib_index6;
  want.slaac_prefix = a->slaac_prefix.as_u64[0];
  want.delegated_prefix = a->delegated_prefix;
  want.delegated_len = a->delegated_len;
  if (want.delegated_len)
    prefix_truncate (&want.delegated_prefix, want.delegated_len);
  want.client_ip6 = a->client_ip6;
  want.client_ll = a->client_ll;
  want.ll_fib_index = ~0;
  want.encap_sw_if_index = a->encap_sw_if_index;
  /*
   * The rewrite carries the tags, so the frame leaves on the port, not
   * the sub-interface, and nothing tags it twice (bng_srg's reply does
   * the same).
   */
  want.tx_sw_if_index =
    vnet_get_sup_hw_interface (vnm, a->encap_sw_if_index)->sw_if_index;
  /* The group is what the backup gate is keyed by (TR-459 4.4.3: a
   * session is tagged with its SGRP at establishment; 4.4.8: the
   * sessions of one port may be in different groups). */
  want.group = bng_pppoe_group_index (a->group);
  /* Both policers and the scheduler are checked before any is touched,
   * so a refused add changes nothing (ADR 0060 point 2; bng_qos
   * absent, a policer or a scheduler is FEATURE_DISABLED). */
  for (int d = 0; d < 2; d++)
    {
      if (a->policer[d].type == BNG_QOS_POLICER_NONE)
	continue;
      if (!pm->qos)
	return VNET_API_ERROR_FEATURE_DISABLED;
      if ((rv = pm->qos->fn.policer_check (&a->policer[d])))
	return rv;
    }
  if (a->scheduler.mode != BNG_QOS_MODE_NONE)
    {
      if (!pm->qos)
	return VNET_API_ERROR_FEATURE_DISABLED;
      if ((rv = pm->qos->fn.sched_check (&a->scheduler)))
	return rv;
    }

  kv.key = bng_pppoe_make_key (a->client_mac,
			       clib_host_to_net_u16 (a->session_id));
  if (!clib_bihash_search_8_8 (&pm->session_table, &kv, &kv))
    {
      u32 had_sched;
      index = (u32) kv.value;
      sess = pool_elt_at_index (pm->sessions, index);
      /* The same identity on another circuit is another session whose
       * id collided (a control plane allocating per circuit and MAC),
       * never this one's new shape: refused, as before, rather than
       * moved under the first. */
      if (sess->encap_sw_if_index != a->encap_sw_if_index)
	return VNET_API_ERROR_ENTRY_ALREADY_EXISTS;
      if (framed_held_elsewhere (&want, index, a->framed_routes))
	return VNET_API_ERROR_ENTRY_ALREADY_EXISTS;
      /* The policers and the scheduler are the session's own objects:
       * one that stays is rewritten in place with its buckets or its
       * queues (rule 12), one that leaves is freed by session_change
       * after the line moves, one that joins is allocated now. The
       * owner never changes on an upsert (ADR 0060 point 2). */
      /* The owner moves only when the IPv4 address does (ADR 0062
       * point 5): an address that lands after the add (IPCP after
       * IPv6CP), or a new one, re-seeds the choice so the NAT mapping
       * of that address and this session share a worker; an address
       * leaving moves nothing. */
      want.owner = sess->owner;
      if (pm->qos && want.client_ip4 && want.client_ip4 != sess->client_ip4)
	want.owner = pm->qos->fn.owner (
	  a->encap_sw_if_index, owner_seed (fib_index, want.client_ip4, index));
      for (int d = 0; d < 2; d++)
	{
	  want.policer[d] = a->policer[d].type == BNG_QOS_POLICER_NONE ?
			      BNG_QOS_NO_POLICER :
			      sess->policer[d];
	  if (a->policer[d].type != BNG_QOS_POLICER_NONE &&
	      (rv = pm->qos->fn.policer_set (&want.policer[d], &a->policer[d])))
	    {
	      if (d == 1 && want.policer[0] != sess->policer[0])
		bng_qos_free_of (pm->qos, want.policer[0]);
	      return rv;
	    }
	}
      had_sched = (sess->flags & BNG_PPPOE_F_SCHED) ? sess->scheduler :
							 BNG_QOS_NO_SCHED;
      if (a->scheduler.mode != BNG_QOS_MODE_NONE)
	{
	  want.scheduler = had_sched;
	  if ((rv = pm->qos->fn.sched_set (&want.scheduler, &a->scheduler,
					   want.owner, &pm->tx_counters,
					   &pm->tx6_counters, index,
					   a->ppp_mtu + want.rewrite_len,
					   a->encap_sw_if_index)))
	    {
	      for (int d = 0; d < 2; d++)
		if (want.policer[d] != sess->policer[d])
		  bng_qos_free_of (pm->qos, want.policer[d]);
	      return rv;
	    }
	  want.flags |= BNG_PPPOE_F_SCHED;
	  /* A scheduler that stays follows the owner (a new one was
	   * made on it); the policer's writer is whoever the line names.
	   * A frame in flight to the old owner is re-checked there and
	   * handed on. */
	  if (want.owner != sess->owner && want.scheduler == had_sched)
	    bng_qos_sched_move_of (pm->qos, want.scheduler, want.owner);
	}
      {
	int moved = want.owner != sess->owner;
	/* The card's rule follows the owner; until it does a frame
	 * arrives off its owner and is handed to it. */
	if (moved)
	  bng_pppoe_steer_del (sess);
	session_change (index, &want, a);
	if (moved)
	  {
	    /* The entry names the owner to bng-pppoe-spread. */
	    kv.value = bng_pppoe_entry (index, sess->owner);
	    clib_bihash_add_del_8_8 (&pm->session_table, &kv, 1);
	    bng_pppoe_steer_add (sess);
	  }
      }
      *session_index = index;
      return 0;
    }
  if (pool_elts (pm->sessions) >= pm->max_sessions)
    return VNET_API_ERROR_LIMIT_EXCEEDED;
  if (framed_held_elsewhere (&want, ~0, a->framed_routes))
    return VNET_API_ERROR_ENTRY_ALREADY_EXISTS;
  want.policer[0] = want.policer[1] = BNG_QOS_NO_POLICER;
  for (int d = 0; d < 2; d++)
    if (a->policer[d].type != BNG_QOS_POLICER_NONE &&
	(rv = pm->qos->fn.policer_set (&want.policer[d], &a->policer[d])))
      {
	bng_qos_free_of (pm->qos, want.policer[0]);
	return rv;
      }

  pool_get_aligned_zero (pm->sessions, sess, CLIB_CACHE_LINE_BYTES);
  index = sess - pm->sessions;
  /* The owner is the plugin's choice (ADR 0060 point 3), never the
   * caller's: the circuit's port names the candidate workers, the
   * seed picks among them (owner_seed). */
  want.owner = pm->qos ? pm->qos->fn.owner (a->encap_sw_if_index,
					    owner_seed (fib_index,
							want.client_ip4, index)) :
			 0;
  /* The scheduler wants the session's index (its tx counters) and
   * owner, so it is made after the entry; a refusal here returns the
   * entry and the policers, and nothing was linked. The largest frame
   * it can queue is the peer's MRU under the PPPoE rewrite. */
  if (a->scheduler.mode != BNG_QOS_MODE_NONE)
    {
      want.scheduler = BNG_QOS_NO_SCHED;
      if ((rv = pm->qos->fn.sched_set (&want.scheduler, &a->scheduler,
				       want.owner, &pm->tx_counters,
				       &pm->tx6_counters, index,
				       a->ppp_mtu + want.rewrite_len,
				       a->encap_sw_if_index)))
	{
	  bng_qos_free_of (pm->qos, want.policer[0]);
	  bng_qos_free_of (pm->qos, want.policer[1]);
	  pool_put (pm->sessions, sess);
	  return rv;
	}
      want.flags |= BNG_PPPOE_F_SCHED;
    }
  clib_memcpy_fast (sess, &want, sizeof (want));
  framed_store (index, a->framed_routes);
  group_count (sess->group, 1);

  vec_validate_aligned (pm->echoes, index, CLIB_CACHE_LINE_BYTES);
  echo = &pm->echoes[index];
  clib_memset (echo, 0, sizeof (*echo));
  echo->interval = a->echo_interval;
  echo->max_missed = a->echo_max_missed;
  echo->tx_magic = a->tx_magic;
  echo->rx_magic = a->rx_magic;
  echo->timer_handle = ~0;

  vlib_validate_combined_counter (&pm->rx_counters, index);
  vlib_validate_combined_counter (&pm->tx_counters, index);
  vlib_validate_combined_counter (&pm->rx6_counters, index);
  vlib_validate_combined_counter (&pm->tx6_counters, index);
  vlib_zero_combined_counter (&pm->rx_counters, index);
  vlib_zero_combined_counter (&pm->tx_counters, index);
  vlib_zero_combined_counter (&pm->rx6_counters, index);
  vlib_zero_combined_counter (&pm->tx6_counters, index);

  kv.value = bng_pppoe_entry (index, sess->owner);
  clib_bihash_add_del_8_8 (&pm->session_table, &kv, 1);
  host_route (sess, index, 1);
  routes6 (sess, index, 1);
  framed_routes (sess, index, 1);
  bng_pppoe_steer_add (sess);

  /* The first Echo-Request leaves one interval after the install. */
  if (sess->flags & BNG_PPPOE_F_ECHO)
    echo->timer_handle =
      tw_timer_start_1t_3w_1024sl_ov (&pm->tw, index, 0, echo->interval);

  *session_index = index;
  return 0;
}

int
bng_pppoe_session_del (u16 session_id, const u8 *client_mac)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;
  bng_pppoe_session_t *sess;
  bng_pppoe_echo_t *echo;
  clib_bihash_kv_8_8_t kv;
  u32 index;
  int rv;

  rv = bng_pppoe_session_lookup (session_id, client_mac, &index);
  /* Idempotent like the add: deleting what is not there leaves what
   * the caller asked for. */
  if (rv)
    return 0;
  sess = pool_elt_at_index (pm->sessions, index);
  echo = &pm->echoes[index];

  if (echo->timer_handle != ~0)
    {
      tw_timer_stop_1t_3w_1024sl_ov (&pm->tw, echo->timer_handle);
      echo->timer_handle = ~0;
    }
  /* No new lookups find it, then the route, then the entry. */
  kv.key = bng_pppoe_make_key (client_mac, clib_host_to_net_u16 (session_id));
  clib_bihash_add_del_8_8 (&pm->session_table, &kv, 0);
  bng_pppoe_steer_del (sess);
  framed_routes (sess, index, 0);
  framed_store (index, NULL);
  host_route (sess, index, 0);
  routes6 (sess, index, 0);
  group_count (sess->group, -1);
  bng_qos_free_of (pm->qos, sess->policer[BNG_QOS_UP]);
  bng_qos_free_of (pm->qos, sess->policer[BNG_QOS_DOWN]);
  if (sess->flags & BNG_PPPOE_F_SCHED)
    bng_qos_sched_free_of (pm->qos, sess->scheduler);
  /* The slot no longer says "handed off": bng-pppoe-bridge-encap tests
   * the flag of whatever index bng_l2tp hands it, and one that outlived
   * its session must fail there. */
  sess->flags = 0;
  pool_put (pm->sessions, sess);
  return 0;
}

int
bng_pppoe_group_set_backup (const u8 *name, u8 backup)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;
  u16 group = bng_pppoe_group_index (name);
  int was_backup;
  if (group == BNG_PPPOE_NO_GROUP)
    return VNET_API_ERROR_INVALID_VALUE;
  was_backup = clib_bitmap_get (pm->backup_by_group, group);
  /*
   * Workers read the bitmap per echo. Binapi handlers already hold the
   * barrier, the CLI does not, so take it here either way: one-shot
   * configuration, never per packet.
   */
  vlib_worker_thread_barrier_sync (pm->vlib_main);
  pm->backup_by_group = clib_bitmap_set (pm->backup_by_group, group, backup != 0);
  vlib_worker_thread_barrier_release (pm->vlib_main);
  /*
   * A group leaving backup announces its sessions (ADR 0035). The walk
   * is the echo process's, outside the barrier a binapi handler holds
   * here. A group set active that was active already announces
   * nothing, which is what lets a control plane re-apply the gate
   * freely.
   */
  if (was_backup && !backup)
    vlib_process_signal_event (pm->vlib_main,
			       bng_pppoe_echo_process_node.index,
			       BNG_PPPOE_ECHO_EVENT_ACTIVATE, group);
  return 0;
}

/*
 * The announce again, asked for by name (2.1; osvbng ADR 0083): the same
 * walk an activation signals, for a group that is active already. The
 * activation's own announce can be undone by the member that was
 * active before it, which sends from the group's MAC until it is told
 * to stand down; the control plane asks for this once it has, and an
 * operator may at any time. A group marked backup announces nothing
 * (R-108) and that is not an error.
 */
int
bng_pppoe_group_announce (const u8 *name)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;
  u16 group = bng_pppoe_group_index (name);
  if (group == BNG_PPPOE_NO_GROUP)
    return VNET_API_ERROR_INVALID_VALUE;
  if (!clib_bitmap_get (pm->backup_by_group, group))
    vlib_process_signal_event (pm->vlib_main,
			       bng_pppoe_echo_process_node.index,
			       BNG_PPPOE_ECHO_EVENT_ACTIVATE, group);
  return 0;
}

static u8 *
format_bng_pppoe_session (u8 *s, va_list *args)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;
  u32 index = va_arg (*args, u32);
  bng_pppoe_session_t *sess = pool_elt_at_index (pm->sessions, index);
  bng_pppoe_echo_t *echo = &pm->echoes[index];
  vlib_counter_t rx, tx, rx6, tx6;
  u32 fib_index = sess->client_ip4 ? sess->decap_fib_index :
				     sess->decap_fib_index6;

  vlib_get_combined_counter (&pm->rx_counters, index, &rx);
  vlib_get_combined_counter (&pm->tx_counters, index, &tx);
  vlib_get_combined_counter (&pm->rx6_counters, index, &rx6);
  vlib_get_combined_counter (&pm->tx6_counters, index, &tx6);
  /* The IPv4 line is kept as it was, since the osvbng lab greps it
   * ("10.1.1.x vrf 0 mtu 1492", "] id N client", "local <mac>"); the
   * table id is the IPv4 one for a dual-stack or IPv4 session and the
   * IPv6 one for an IPv6-only link. A session with no address yet, or
   * one handed off to a tunnel, holds no table (the index is ~0, which
   * fib_table_get_table_id reads out of bounds) and prints 0, the
   * dump's choice. */
  s = format (s, "[%u] id %u client %U local %U %U vrf %u mtu %u\n", index,
	      sess->session_id, format_ethernet_address, sess->rewrite,
	      format_ethernet_address, sess->rewrite + 6,
	      format_ip4_address, &sess->client_ip4,
	      fib_index == ~0 ?
		0 :
		fib_table_get_table_id (fib_index, sess->client_ip4 ?
						     FIB_PROTOCOL_IP4 :
						     FIB_PROTOCOL_IP6),
	      sess->ppp_mtu);
  s = format (s, "    circuit %U port %U group %s%s mss %u %u",
	      format_vnet_sw_if_index_name, pm->vnet_main,
	      sess->encap_sw_if_index, format_vnet_sw_if_index_name,
	      pm->vnet_main, sess->tx_sw_if_index,
	      sess->group == BNG_PPPOE_NO_GROUP ? "-" :
						  (char *) bng_pppoe_group_name (sess->group),
	      bng_pppoe_group_is_backup (sess->group) ? " backup" : "",
	      (sess->flags & BNG_PPPOE_F_BRIDGE) ? 0 : sess->mss4,
	      (sess->flags & BNG_PPPOE_F_BRIDGE) ? 0 : sess->mss6);
  if (sess->flags & BNG_PPPOE_F_LINE)
    s = format (s, " c-vlan %u", bng_line_of (sess->rewrite));
  s = format (s, "\n");
  if (sess->flags & BNG_PPPOE_F_BRIDGE)
    s = format (s, "    handed off to bng_l2tp session %u\n", sess->bridge);
  if (sess->slaac_prefix || sess->delegated_len ||
      !ip6_address_is_unspecified (&sess->client_ip6))
    {
      ip6_address_t slaac;
      slaac_address (sess, &slaac);
      s = format (s, "    ipv6");
      if (sess->slaac_prefix)
	s = format (s, " slaac %U/64", format_ip6_address, &slaac);
      if (sess->delegated_len)
	s = format (s, " pd %U/%u", format_ip6_address, &sess->delegated_prefix,
		    sess->delegated_len);
      if (!ip6_address_is_unspecified (&sess->client_ip6))
	s = format (s, " %U", format_ip6_address, &sess->client_ip6);
      if (!ip6_address_is_unspecified (&sess->client_ll))
	s = format (s, " link-local %U", format_ip6_address, &sess->client_ll);
      s = format (s, "\n");
    }
  if (vec_len (bng_pppoe_session_framed_routes (index)))
    {
      const fib_prefix_t *p;
      s = format (s, "    framed");
      vec_foreach (p, bng_pppoe_session_framed_routes (index))
	s = format (s, " %U", format_fib_prefix, p);
      s = format (s, "\n");
    }
  if (sess->flags & BNG_PPPOE_F_ECHO)
    s = format (s,
		"    echo every %us, %u misses allowed, tx-magic 0x%08x "
		"rx-magic 0x%08x, missed %u%s, %lu sent, %lu timeouts\n",
		echo->interval, echo->max_missed, echo->tx_magic, echo->rx_magic,
		echo->missed, echo->timed_out ? " TIMED OUT" : "",
		echo->requests_sent, echo->timeouts_reported);
  else
    s = format (s, "    echo offload disabled, LCP punted, %lu announce sent\n",
		echo->requests_sent);
  s = format (s, "    rx %lu packets %lu bytes, tx %lu packets %lu bytes",
	      rx.packets, rx.bytes, tx.packets, tx.bytes);
  s = format (s, "\n    rx6 %lu packets %lu bytes, tx6 %lu packets %lu bytes",
	      rx6.packets, rx6.bytes, tx6.packets, tx6.bytes);
  s = format (s, "\n    owner thread %u, %U", sess->owner, format_bng_pppoe_steer,
	      sess);
  for (int d = 0; d < 2; d++)
    {
      const bng_qos_policer_cfg_t *c =
	bng_qos_config_of (pm->qos, sess->policer[d]);
      vlib_counter_t cnt[NUM_POLICE_RESULTS];
      if (!c)
	continue;
      bng_qos_counters_of (pm->qos, sess->policer[d], cnt);
      s = format (s, "\n    %s policer [%u] %s cir %u kbps cb %u bytes",
		  d == BNG_QOS_UP ? "up" : "down", sess->policer[d],
		  c->type == BNG_QOS_POLICER_ONE_RATE_TWO_COLOR ? "1r2c" : "2r3c",
		  c->cir_kbps, c->cb_bytes);
      if (c->type == BNG_QOS_POLICER_TWO_RATE_THREE_COLOR)
	s = format (s, " pir %u kbps eb %u bytes", c->pir_kbps, c->eb_bytes);
      s = format (s, ": conform %lu/%lu exceed %lu/%lu violate %lu/%lu",
		  cnt[0].packets, cnt[0].bytes, cnt[1].packets, cnt[1].bytes,
		  cnt[2].packets, cnt[2].bytes);
    }
  if ((sess->flags & BNG_PPPOE_F_SCHED) && pm->qos)
    s = format (s, "\n    down scheduler %U", pm->qos->fn.format_sched,
		sess->scheduler);
  return s;
}

static clib_error_t *
show_bng_pppoe_sessions_fn (vlib_main_t *vm, unformat_input_t *input,
			    vlib_cli_command_t *cmd)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;
  bng_pppoe_session_t *sess;
  int summary = unformat (input, "summary");

  vlib_cli_output (vm,
		   "%u session(s), %lu keepalive events sent, %lu with no "
		   "listener, %lu activation echoes sent",
		   pool_elts (pm->sessions), pm->events_sent,
		   pm->events_unconsumed, pm->activation_echoes);
  /* The totals alone, for anything that polls: the walk below runs
   * with the workers stopped (bng_ipoe's show has the measurement). */
  if (summary)
    return 0;
  pool_foreach (sess, pm->sessions)
    vlib_cli_output (vm, "%U", format_bng_pppoe_session, sess - pm->sessions);
  return 0;
}

VLIB_CLI_COMMAND (show_bng_pppoe_sessions_command, static) = {
  .path = "show bng_pppoe sessions",
  .short_help = "show bng_pppoe sessions [summary]",
  .function = show_bng_pppoe_sessions_fn,
};

/* Every group named so far with its gate and session count; the gate
 * line reads "<group> backup" per marked group, as the lab asserts. */
static clib_error_t *
show_bng_pppoe_groups_fn (vlib_main_t *vm, unformat_input_t *input,
			  vlib_cli_command_t *cmd)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;
  int any = 0;

  for (u32 i = 0; i < vec_len (pm->group_names); i++)
    {
      int backup = clib_bitmap_get (pm->backup_by_group, i);
      vlib_cli_output (vm, "%s %s, %u sessions", pm->group_names[i],
		       backup ? "backup" : "active",
		       i < vec_len (pm->sessions_by_group) ?
			 pm->sessions_by_group[i] :
			 0);
      any |= backup;
    }
  if (!any)
    vlib_cli_output (vm, "no group marked backup");
  return 0;
}

VLIB_CLI_COMMAND (show_bng_pppoe_groups_command, static) = {
  .path = "show bng_pppoe groups",
  .short_help = "show bng_pppoe groups",
  .function = show_bng_pppoe_groups_fn,
};

/*
 * The CLI mirrors the binapi so a session can be programmed by hand on
 * the perf rig, where no control plane runs (perf/README.md).
 */
static clib_error_t *
bng_pppoe_session_command_fn (vlib_main_t *vm, unformat_input_t *input,
			      vlib_cli_command_t *cmd)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;
  bng_pppoe_session_args_t a = { .ppp_mtu = 1492 };
  ip_prefix_t framed_ip;
  fib_prefix_t framed;
  u32 tmp, tmp2, index;
  u8 *group = 0;
  int is_del = 0, rv;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      /* "delegated-prefix" before "del": unformat matches a prefix. */
      if (unformat (input, "delegated-prefix %U/%u", unformat_ip6_address,
		    &a.delegated_prefix, &tmp))
	a.delegated_len = tmp;
      else if (unformat (input, "del"))
	is_del = 1;
      else if (unformat (input, "id %u", &tmp))
	a.session_id = tmp;
      else if (unformat (input, "client-mac %U", unformat_ethernet_address,
			 a.client_mac))
	;
      else if (unformat (input, "local-mac %U", unformat_ethernet_address,
			 a.local_mac))
	;
      else if (unformat (input, "interface %U", unformat_vnet_sw_interface,
			 pm->vnet_main, &a.encap_sw_if_index))
	;
      else if (unformat (input, "outer-vlan %u", &tmp))
	a.outer_vlan = tmp;
      else if (unformat (input, "inner-vlan %u", &tmp))
	a.inner_vlan = tmp;
      else if (unformat (input, "outer-tpid 0x%x", &tmp))
	a.outer_tpid = tmp;
      /* "client-ip6" before "client-ip": the latter is a prefix. */
      else if (unformat (input, "client-ip6 %U", unformat_ip6_address,
			 &a.client_ip6))
	;
      else if (unformat (input, "client-ip %U", unformat_ip4_address,
			 &a.client_ip4))
	;
      else if (unformat (input, "slaac-prefix %U/%u", unformat_ip6_address,
			 &a.slaac_prefix, &tmp))
	; /* only a /64 is accepted; the length is checked at the add */
      else if (unformat (input, "link-local %U", unformat_ip6_address,
			 &a.client_ll))
	;
      else if (unformat (input, "vrf %u", &a.vrf_id))
	;
      else if (unformat (input, "mtu %u", &tmp))
	a.ppp_mtu = tmp;
      else if (unformat (input, "mss %u %u", &tmp, &tmp2))
	{
	  a.mss4 = tmp;
	  a.mss6 = tmp2;
	}
      else if (unformat (input, "echo %u misses %u", &a.echo_interval,
			 &a.echo_max_missed))
	a.echo_enabled = 1;
      else if (unformat (input, "tx-magic 0x%x", &a.tx_magic))
	;
      else if (unformat (input, "rx-magic 0x%x", &a.rx_magic))
	;
      else if (unformat (input, "bridge %u", &a.bridge))
	a.bridged = 1;
      else if (unformat (input, "group %s", &group))
	{
	  bng_pppoe_name_terminate (a.group, group, sizeof (a.group));
	  vec_free (group);
	}
      /* A two-rate policer with transmit, transmit, drop (the rig's
       * shape); the binapi takes every form. */
      else if (unformat (input, "up-policer %u %u %u %u",
			 &a.policer[BNG_QOS_UP].cir_kbps,
			 &a.policer[BNG_QOS_UP].pir_kbps,
			 &a.policer[BNG_QOS_UP].cb_bytes,
			 &a.policer[BNG_QOS_UP].eb_bytes))
	{
	  a.policer[BNG_QOS_UP].type = BNG_QOS_POLICER_TWO_RATE_THREE_COLOR;
	  a.policer[BNG_QOS_UP].action[POLICE_VIOLATE] = BNG_QOS_ACTION_DROP;
	}
      else if (unformat (input, "down-policer %u %u %u %u",
			 &a.policer[BNG_QOS_DOWN].cir_kbps,
			 &a.policer[BNG_QOS_DOWN].pir_kbps,
			 &a.policer[BNG_QOS_DOWN].cb_bytes,
			 &a.policer[BNG_QOS_DOWN].eb_bytes))
	{
	  a.policer[BNG_QOS_DOWN].type = BNG_QOS_POLICER_TWO_RATE_THREE_COLOR;
	  a.policer[BNG_QOS_DOWN].action[POLICE_VIOLATE] = BNG_QOS_ACTION_DROP;
	}
      /* A DIFFSERV4 scheduler at rfc8289's defaults (the rig's shape);
       * the binapi takes every form. */
      else if (unformat (input, "down-scheduler %u %u %u",
			 &a.scheduler.rate_kbps, &a.scheduler.burst_bytes,
			 &a.scheduler.queue_limit_bytes))
	{
	  a.scheduler.mode = BNG_QOS_MODE_DIFFSERV4;
	  a.scheduler.codel_target_us = 5000;
	  a.scheduler.codel_interval_us = 100000;
	}
      else if (unformat (input, "framed-route %U", unformat_ip_prefix,
			 &framed_ip))
	{
	  ip_prefix_to_fib_prefix (&framed_ip, &framed);
	  if (bng_pppoe_framed_normalize (&framed))
	    {
	      vec_free (a.framed_routes);
	      return clib_error_return (0, "framed-route length");
	    }
	  vec_add1 (a.framed_routes, framed);
	}
      else
	{
	  vec_free (a.framed_routes);
	  return clib_error_return (0, "parse error: '%U'",
				    format_unformat_error, input);
	}
    }

  if (is_del)
    rv = bng_pppoe_session_del (a.session_id, a.client_mac);
  else
    rv = bng_pppoe_session_add (&a, &index);
  vec_free (a.framed_routes);
  if (rv)
    return clib_error_return (0, "bng_pppoe: %U", format_vnet_api_errno, rv);
  if (!is_del)
    vlib_cli_output (vm, "session %u", index);
  return 0;
}

VLIB_CLI_COMMAND (bng_pppoe_session_command, static) = {
  .path = "bng_pppoe session",
  .short_help = "bng_pppoe session [del] id <n> client-mac <mac> local-mac <mac> "
		"interface <if> [outer-vlan <n> [inner-vlan <n>] [outer-tpid 0x..]] "
		"[client-ip <a.b.c.d>] "
		"[slaac-prefix <p>/64] [delegated-prefix <p>/<len>] [client-ip6 <addr>] "
		"[link-local <addr>] [vrf <n>] [mtu <n>] [mss <v4> <v6>] "
		"[echo <secs> misses <n> [tx-magic 0x..] [rx-magic 0x..]] "
		"[group <name>] [bridge <bng_l2tp-session>] "
		"[framed-route <prefix>/<len>]... "
		"[up-policer <cir-kbps> <pir-kbps> <cb> <eb>] "
		"[down-policer <cir-kbps> <pir-kbps> <cb> <eb>] "
		"[down-scheduler <rate-kbps> <burst> <limit>]",
  .function = bng_pppoe_session_command_fn,
};

static clib_error_t *
bng_pppoe_group_command_fn (vlib_main_t *vm, unformat_input_t *input,
			    vlib_cli_command_t *cmd)
{
  u8 *name = 0;
  int backup = 1, rv;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "active"))
	backup = 0;
      else if (unformat (input, "backup"))
	backup = 1;
      else if (unformat (input, "%s", &name))
	;
      else
	return clib_error_return (0, "parse error: '%U'",
				  format_unformat_error, input);
    }
  if (!name)
    return clib_error_return (0, "group name required");
  rv = bng_pppoe_group_set_backup (name, backup);
  vec_free (name);
  if (rv)
    return clib_error_return (0, "bng_pppoe: %U", format_vnet_api_errno, rv);
  return 0;
}

VLIB_CLI_COMMAND (bng_pppoe_group_command, static) = {
  .path = "bng_pppoe group",
  .short_help = "bng_pppoe group <name> [backup|active]",
  .function = bng_pppoe_group_command_fn,
};

static clib_error_t *
bng_pppoe_config (vlib_main_t *vm, unformat_input_t *input)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "max-sessions %u", &pm->max_sessions))
	;
      else
	return clib_error_return (0, "unknown input '%U'",
				  format_unformat_error, input);
    }
  return 0;
}

VLIB_CONFIG_FUNCTION (bng_pppoe_config, "bng_pppoe");

static clib_error_t *
bng_pppoe_init (vlib_main_t *vm)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;

  pm->vlib_main = vm;
  pm->vnet_main = vnet_get_main ();
  pm->log_class = vlib_log_register_class ("bng_pppoe", 0);
  if (pm->max_sessions == 0)
    pm->max_sessions = 65536;
  pm->punt_shm_tx_next_arc = ~0;
  pm->l2tp_bridge_next_arc = ~0;

  /* Buckets at a quarter of the sessions keep the bihash chains short. */
  clib_bihash_init_8_8 (&pm->session_table, "bng_pppoe sessions",
			clib_max (pm->max_sessions / 4, 1024),
			clib_max ((u64) pm->max_sessions * 128, 8 << 20));

  pm->dpo_type =
    dpo_register_new_type (&bng_pppoe_dpo_vft, bng_pppoe_dpo_nodes);
  /* SIMPLE is the behaviour that takes a DPO; API takes paths (cnat,
   * lb and the classify source are the precedents). */
  pm->fib_src = fib_source_allocate ("bng-pppoe", FIB_SOURCE_PRIORITY_HI,
				     FIB_SOURCE_BH_SIMPLE);
  pm->framed_owner = hash_create_mem (0, sizeof (framed_key_t), sizeof (uword));
  pm->ll_owner = hash_create_mem (0, sizeof (ll_key_t), sizeof (uword));
  pm->group_by_name = hash_create_string (0, sizeof (uword));
  pm->intf_output_node_idx =
    vlib_get_node_by_name (vm, (u8 *) "interface-output")->index;
  pm->rx_counters.name = "bng-pppoe-rx";
  pm->tx_counters.name = "bng-pppoe-tx";
  pm->rx6_counters.name = "bng-pppoe-rx6";
  pm->tx6_counters.name = "bng-pppoe-tx6";
  /* The QoS library's main, through its exported symbol (bng_qos.h);
   * absent, sessions forward unpoliced and an add with a policer is
   * refused, which the capability reply says. */
  pm->qos = bng_qos_get_main ();

  /* One second ticks, three wheels with overflow: any interval fits. */
  tw_timer_wheel_init_1t_3w_1024sl_ov (&pm->tw, NULL, 1.0, ~0);
  return 0;
}

VLIB_INIT_FUNCTION (bng_pppoe_init);

/* bng_punt has registered its nodes by now, if it is loaded. */
static clib_error_t *
bng_pppoe_main_loop_enter (vlib_main_t *vm)
{
  bng_pppoe_main_t *pm = &bng_pppoe_main;
  vlib_node_t *n = vlib_get_node_by_name (vm, (u8 *) "bng-punt-shm-tx");
  if (n)
    pm->punt_shm_tx_next_arc =
      vlib_node_add_next (vm, bng_pppoe_input_node.index, n->index);
  else
    vlib_log_warn (pm->log_class,
		   "bng_punt is not loaded: PPPoE control frames will drop");
  /* The LAC bridge's arc out, by node name (osvbng ADR 0079 point 5);
   * without bng_l2tp no session can be handed off and the capability
   * says so. */
  n = vlib_get_node_by_name (vm, (u8 *) "bng-l2tp-bridge-encap");
  if (n)
    pm->l2tp_bridge_next_arc =
      vlib_node_add_next (vm, bng_pppoe_input_node.index, n->index);
  /* The frame queues want the workers to exist: one per node that
   * polices, so a packet off its owner re-enters the same node there. */
  pm->fq_input = vlib_frame_queue_main_init (bng_pppoe_input_node.index, bng_qos_handoff_nelts ());
  pm->fq_encap4 = vlib_frame_queue_main_init (bng_pppoe_encap4_node.index, bng_qos_handoff_nelts ());
  pm->fq_encap6 = vlib_frame_queue_main_init (bng_pppoe_encap6_node.index, bng_qos_handoff_nelts ());
  pm->fq_bridge =
    vlib_frame_queue_main_init (bng_pppoe_bridge_encap_node.index, bng_qos_handoff_nelts ());
  /* The spread's ring is the one every worker writes at once: a card
   * that spreads PPPoE by MAC address delivers a port's frames to every
   * worker, and each hands the frames that are not its own to their
   * owners. A writer takes a ring element a dispatch whatever it
   * carries, so what an owner may fall behind by is the ring over its
   * writers. The 64 elements a ring has by default, enough behind one
   * writer, lost 15 of 1.4 billion frames in five minutes behind eight
   * (osvbng #726). So 64 a worker, as a power of two, and no more than
   * 1024, about 2 MB a thread. */
  pm->fq_spread = vlib_frame_queue_main_init (
    bng_pppoe_spread_handoff_node.index,
    clib_min (1024, max_pow2 (64 * clib_max (1, vlib_num_workers ()))));
  vlib_log_notice (pm->log_class, "ready: up to %u sessions, qos %s, l2tp %s",
		   pm->max_sessions, pm->qos ? "loaded" : "absent",
		   n ? "loaded" : "absent");
  return 0;
}

VLIB_MAIN_LOOP_ENTER_FUNCTION (bng_pppoe_main_loop_enter);

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "bng_pppoe: PPPoE sessions with the LCP echo offload",
};
