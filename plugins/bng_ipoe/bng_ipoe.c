/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Session lifecycle, the DPO type, the per-interface enable, the MTU
 * vectors, the CLI and init. Everything here is Context A (main
 * thread). The session pool and the bihashes are written only from
 * binapi handlers, which VPP runs under the worker barrier, so a worker
 * never sees a pool realloc or a half-written entry (plugins/CLAUDE.md,
 * context intersections); the CLI takes the barrier itself.
 */

#include <vnet/vnet.h>
#include <vnet/plugin/plugin.h>
#include <vpp/app/version.h>
#include <vnet/fib/fib_table.h>
#include <vnet/dpo/dpo.h>
#include <vnet/feature/feature.h>
#include <vnet/ip/ip_types.h>
#include <vnet/ip/ip6_link.h>
#include <vnet/ip/ip6_ll_table.h>
#include <vlib/threads.h>

#include <bng_ipoe/bng_ipoe.h>
#include <bng_punt/bng_line.h>
/* The one translation unit that instantiates the 8_8 bihash; the 24_8
 * one is bng_ipoe_table6.c (one template per unit). */
#include <vppinfra/bihash_template.c>

bng_ipoe_main_t bng_ipoe_main;

/*
 * The DPO on a client's routes names the session; the FIB locks and
 * unlocks it as the entries come and go, and the session's lifetime is
 * the control plane's (the delete removes the routes first), so the
 * lock is a formality here.
 */
static void
bng_ipoe_dpo_lock (dpo_id_t *dpo)
{
}

static void
bng_ipoe_dpo_unlock (dpo_id_t *dpo)
{
}

static u8 *
format_bng_ipoe_dpo (u8 *s, va_list *args)
{
  index_t index = va_arg (*args, index_t);
  CLIB_UNUSED (u32 indent) = va_arg (*args, u32);
  bng_ipoe_main_t *pm = &bng_ipoe_main;

  if (pool_is_free_index (pm->sessions, index))
    return format (s, "bng-ipoe-session:%u (freed)", index);
  bng_ipoe_session_t *sess = pool_elt_at_index (pm->sessions, index);
  s = format (s, "bng-ipoe-session:%u client %U", index,
	      format_ethernet_address, sess->rewrite);
  if (sess->client_ip4)
    s = format (s, " %U", format_ip4_address, &sess->client_ip4);
  if (!ip6_address_is_unspecified (&sess->client_ip6))
    s = format (s, " %U", format_ip6_address, &sess->client_ip6);
  if (sess->delegated_len)
    s = format (s, " %U/%u", format_ip6_address, &sess->delegated_prefix,
		sess->delegated_len);
  return s;
}

/*
 * The interface the routes' uRPF list carries. ip4-local and ip6-local
 * drop a packet for one of VPP's own addresses when the source's route
 * has an empty uRPF list, and an exclusive path contributes only what
 * its DPO reports here; bng_pppoe found it on the lab's ping to the
 * gateway (vbng-vpp #8). The circuit is the interface the session's
 * packets arrive on, for both families.
 */
static u32
bng_ipoe_dpo_get_urpf (const dpo_id_t *dpo)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;

  if (pool_is_free_index (pm->sessions, dpo->dpoi_index))
    return ~0;
  return pool_elt_at_index (pm->sessions, dpo->dpoi_index)->encap_sw_if_index;
}

static const dpo_vft_t bng_ipoe_dpo_vft = {
  .dv_lock = bng_ipoe_dpo_lock,
  .dv_unlock = bng_ipoe_dpo_unlock,
  .dv_format = format_bng_ipoe_dpo,
  .dv_get_urpf = bng_ipoe_dpo_get_urpf,
};

/* One node per family: the lookup of each hands straight to it. */
static const char *const bng_ipoe_ip4_nodes[] = { "bng-ipoe-encap4", NULL };
static const char *const bng_ipoe_ip6_nodes[] = { "bng-ipoe-encap6", NULL };
static const char *const *const bng_ipoe_dpo_nodes[DPO_PROTO_NUM] = {
  [DPO_PROTO_IP4] = bng_ipoe_ip4_nodes,
  [DPO_PROTO_IP6] = bng_ipoe_ip6_nodes,
};

/*
 * The downstream frame up to the IP header, built once per session:
 * Ethernet to the client from the local MAC the caller gave (the
 * group's virtual MAC on a grouped port, TR-459 4.4.6), the tags the
 * caller gave (a circuit matching any inner tag has no rewrite of its
 * own, so tags come from the control plane, as bng_pppoe's and
 * bng_srg's do), then the IPv4 ethertype; the IPv6 encap overwrites
 * the ethertype after its copy.
 */
static u8
build_rewrite (u8 *rw, bng_ipoe_session_args_t *a)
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
  *(u16 *) p = clib_host_to_net_u16 (ETHERNET_TYPE_IP4);
  p += 2;
  return p - rw;
}

int
bng_ipoe_session_lookup (u32 encap_sw_if_index, u32 client_ip4_net,
			 u32 *session_index)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  clib_bihash_kv_8_8_t kv;
  kv.key = bng_ipoe_make_key (encap_sw_if_index, client_ip4_net);
  if (clib_bihash_search_8_8 (&pm->session_table, &kv, &kv))
    return VNET_API_ERROR_NO_SUCH_ENTRY;
  *session_index = (u32) kv.value;
  return 0;
}

/* Clear the host bits of a prefix (ip6_address_mask_from_width builds
 * the mask itself, it does not apply one). */
static void
prefix_truncate (ip6_address_t *a, u8 len)
{
  ip6_address_t mask;
  ip6_address_mask_from_width (&mask, len);
  ip6_address_mask (a, &mask);
}

/*
 * The IPv6 identity of a session (ADR 0042 point 1): the IA_NA address
 * when it has one, else the delegated prefix's first address for a
 * PD-only session. Returns 0 when the session has no IPv6 at all.
 */
static int
identity6 (const ip6_address_t *client_ip6, const ip6_address_t *prefix,
	   u8 len, ip6_address_t *out)
{
  if (!ip6_address_is_unspecified (client_ip6))
    {
      *out = *client_ip6;
      return 1;
    }
  if (len)
    {
      *out = *prefix;
      prefix_truncate (out, len);
      return 1;
    }
  return 0;
}

static int
session_lookup6 (u32 encap_sw_if_index, const ip6_address_t *id,
		 u32 *session_index)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  clib_bihash_kv_24_8_t kv;
  bng_ipoe_make_key6 (&kv, encap_sw_if_index, id);
  if (clib_bihash_search_24_8 (&pm->session_table6, &kv, &kv))
    return VNET_API_ERROR_NO_SUCH_ENTRY;
  *session_index = (u32) kv.value;
  return 0;
}

static void
host_route (bng_ipoe_session_t *sess, u32 session_index, int is_add)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  fib_prefix_t pfx = {
    .fp_proto = FIB_PROTOCOL_IP4,
    .fp_len = 32,
    .fp_addr.ip4.as_u32 = sess->client_ip4,
  };
  if (is_add)
    {
      dpo_id_t dpo = DPO_INVALID;
      dpo_set (&dpo, pm->dpo_type, DPO_PROTO_IP4, session_index);
      fib_table_entry_special_dpo_add (sess->fib_index, &pfx, pm->fib_src,
				       FIB_ENTRY_FLAG_NONE, &dpo);
      dpo_reset (&dpo);
    }
  else
    fib_table_entry_special_remove (sess->fib_index, &pfx, pm->fib_src);
}

/*
 * The IPv6 routes (ADR 0042 points 1 and 2): the /128 host route and
 * the delegated prefix route at the IA_PD's exact length (rfc8987 R-1,
 * R-2), both to the session's DPO in the session's table, so
 * ip6-lookup hands a packet for either straight to bng-ipoe-encap6 and
 * the CPE is the next hop for its own prefix: nothing resolves a PD
 * address by ND. The upstream filter's source lookup finds the same
 * two entries (R-3), which is what keeps the filter and the routes in
 * step by construction.
 */
static void
route6 (bng_ipoe_session_t *sess, u32 session_index, const ip6_address_t *a,
	u8 len, int is_add)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  fib_prefix_t pfx = {
    .fp_proto = FIB_PROTOCOL_IP6,
    .fp_len = len,
    .fp_addr.ip6 = *a,
  };
  prefix_truncate (&pfx.fp_addr.ip6, len);
  if (is_add)
    {
      dpo_id_t dpo = DPO_INVALID;
      dpo_set (&dpo, pm->dpo_type, DPO_PROTO_IP6, session_index);
      fib_table_entry_special_dpo_add (sess->fib_index6, &pfx, pm->fib_src,
				       FIB_ENTRY_FLAG_NONE, &dpo);
      dpo_reset (&dpo);
    }
  else
    fib_table_entry_special_remove (sess->fib_index6, &pfx, pm->fib_src);
}

static void
routes6 (bng_ipoe_session_t *sess, u32 session_index, int is_add)
{
  if (!ip6_address_is_unspecified (&sess->client_ip6))
    route6 (sess, session_index, &sess->client_ip6, 128, is_add);
  if (sess->delegated_len)
    route6 (sess, session_index, &sess->delegated_prefix,
	    sess->delegated_len, is_add);
}

/*
 * The framed routes of a session (RADIUS Framed-Route and
 * Framed-IPv6-Route, rfc2865 5.22 and rfc3162 2.5; TR-459 R-15): the
 * subscriber is the next hop of each, so each is one more entry to the
 * session's DPO in its family's table, exactly the delegated prefix's
 * shape, and the filters admit its sources by the same lookup that
 * admits the delegated prefix (bng_ipoe_input.c on the bihash miss,
 * bng_ipoe_input6.c always). The set is the control plane's whole
 * list, replaced in place at a re-add (plugins/CLAUDE.md, one call per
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
framed_fib_index (const bng_ipoe_session_t *sess, const fib_prefix_t *pfx)
{
  return pfx->fp_proto == FIB_PROTOCOL_IP4 ? sess->fib_index :
					     sess->fib_index6;
}

/*
 * A framed prefix equal to one of the session's own routes is that
 * route (rfc3162 2.3: the server need not repeat a prefix the NAS
 * routes already); installing it here would make its removal take the
 * session's route with it, so it changes nothing.
 */
static int
own_route (const bng_ipoe_session_t *sess, const fib_prefix_t *pfx)
{
  if (pfx->fp_proto == FIB_PROTOCOL_IP4)
    return sess->client_ip4 && pfx->fp_len == 32 &&
	   pfx->fp_addr.ip4.as_u32 == sess->client_ip4;
  if (pfx->fp_len == 128 && !ip6_address_is_unspecified (&sess->client_ip6) &&
      ip6_address_is_equal (&pfx->fp_addr.ip6, &sess->client_ip6))
    return 1;
  return sess->delegated_len && pfx->fp_len == sess->delegated_len &&
	 ip6_address_is_equal (&pfx->fp_addr.ip6, &sess->delegated_prefix);
}

static void
framed_route (bng_ipoe_session_t *sess, u32 session_index,
	      const fib_prefix_t *pfx, int is_add)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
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
framed_routes (bng_ipoe_session_t *sess, u32 session_index, int is_add)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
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
framed_held_elsewhere (const bng_ipoe_session_t *want, u32 session_index,
		       const fib_prefix_t *list)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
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
 * The groups are interned by name, never freed, as bng_pppoe's are: a
 * control plane names a few thousand over a VPP's life, and the index
 * is what the session carries. The first mention, on a session add or
 * a gate call, creates the group active with no sessions.
 */
u16
bng_ipoe_group_index (const u8 *name)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  uword *p;
  u16 index;
  if (!name || !name[0])
    return BNG_IPOE_NO_GROUP;
  p = hash_get_mem (pm->group_by_name, name);
  if (p)
    return p[0];
  index = vec_len (pm->group_names);
  vec_add1 (pm->group_names, format (0, "%s%c", name, 0));
  hash_set_mem (pm->group_by_name, pm->group_names[index], index);
  vec_validate_init_empty (pm->sessions_by_group, index, 0);
  vec_validate_init_empty (pm->activations_by_group, index, 0);
  vec_validate_init_empty (pm->activated_by_group, index, 0);
  /* Workers read the bitmap per BFD packet; it grows under the barrier. */
  vlib_worker_thread_barrier_sync (pm->vlib_main);
  pm->backup_by_group = clib_bitmap_set (pm->backup_by_group, index, 0);
  vlib_worker_thread_barrier_release (pm->vlib_main);
  return index;
}

const u8 *
bng_ipoe_group_name (u16 group)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  if (group == BNG_IPOE_NO_GROUP || group >= vec_len (pm->group_names))
    return (const u8 *) "";
  return pm->group_names[group];
}

static void
group_count (u16 group, int delta)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  if (group != BNG_IPOE_NO_GROUP)
    pm->sessions_by_group[group] += delta;
}

/* The index is a u16 with one value meaning none: a name that would
 * be the 65,535th is refused where it is first given, before it is
 * interned. */
static int
group_table_full (const u8 *name)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  return name[0] && vec_len (pm->group_names) >= BNG_IPOE_NO_GROUP &&
	 !hash_get_mem (pm->group_by_name, name);
}

/*
 * The gate (osvbng ADR 0109 point 4; TR-459 4.4.1): a session of a
 * backup group sends no BFD, counts no Detection Time and raises no
 * event, and BFD arriving for it is dropped. Setting the state a group
 * already has changes nothing, so a control plane re-applies it
 * freely. A group leaving backup resumes its sessions: the activation
 * is counted here and each session catches up with it where it is next
 * touched (bng_ipoe_bfd.c), so nothing is walked and no packet can find
 * the gate open ahead of the session's resume.
 */
int
bng_ipoe_group_set_backup (const u8 *name, u8 backup)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  u16 group;
  int was_backup;

  if (group_table_full (name))
    return VNET_API_ERROR_LIMIT_EXCEEDED;
  group = bng_ipoe_group_index (name);
  if (group == BNG_IPOE_NO_GROUP)
    return VNET_API_ERROR_INVALID_VALUE;
  was_backup = clib_bitmap_get (pm->backup_by_group, group);
  if (was_backup == (backup != 0))
    return 0;
  if (!backup)
    {
      pm->activations_by_group[group]++;
      pm->activated_by_group[group] = vlib_time_now (pm->vlib_main);
    }
  /* Binapi handlers hold the barrier already, the CLI does not: one
   * shot configuration, never per packet. */
  vlib_worker_thread_barrier_sync (pm->vlib_main);
  pm->backup_by_group = clib_bitmap_set (pm->backup_by_group, group, backup != 0);
  vlib_worker_thread_barrier_release (pm->vlib_main);
  return 0;
}

/* The stored list becomes want; the routes the two lists disagree on
 * leave or arrive, the rest are untouched. */
static void
framed_set (bng_ipoe_session_t *sess, u32 session_index,
	    const fib_prefix_t *want)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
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
  bng_ipoe_main_t *pm = &bng_ipoe_main;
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

/* The prefix as the FIB keys it, host bits clear; refused when the
 * length is beyond the family. */
int
bng_ipoe_framed_normalize (fib_prefix_t *pfx)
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
 * The bounds the encap nodes check a downstream packet against: the
 * circuit's IPv4 and IPv6 MTU, as ip4-rewrite and ip6-rewrite take the
 * adjacency's. Read here at the add and refreshed by the MTU change
 * callback below; a sub-interface created after its port's MTU changed
 * inherits at creation, exactly as VPP's own adjacencies do.
 */
static void
mtu_refresh (u32 sw_if_index)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  pm->mtu_by_sw_if_index[sw_if_index] =
    vnet_sw_interface_get_mtu (pm->vnet_main, sw_if_index, VNET_MTU_IP4);
  pm->mtu6_by_sw_if_index[sw_if_index] =
    vnet_sw_interface_get_mtu (pm->vnet_main, sw_if_index, VNET_MTU_IP6);
}

/*
 * The route to the client's link-local, in the circuit's own link-local
 * table, to the session's DPO (osvbng #1043; osvbng-context
 * design/dhcpv6-ipoe.md, "The echo answered from a subscriber's
 * link-local source"). VPP answers an Echo Request from the client's
 * link-local to the gateway's by looking the reply's destination up in
 * the receiving interface's link-local table, where fe80::/10 is a
 * glean: it solicits the client, and the client's advertisement is
 * dropped as every ND a subscriber sends is, so the reply never left
 * and a CPE that tests its default router from its link-local saw it
 * down. With this entry the reply leaves through bng-ipoe-encap6 with
 * the session's rewrite, as a packet for its address does. Nothing
 * else reads it: the upstream filter's lookups are in the session's
 * routed table.
 *
 * The circuit has a link-local table once an address is on it
 * (ip6_link_enable makes it); a circuit that has none answers no
 * echo there and gets no entry. The table is locked while the entry is
 * in it, since VPP gives the table back when its own last entry goes.
 * The first session of a circuit to name a link-local holds its route;
 * a second that names the same one gets none, and takes it only when it
 * is linked again after the first has gone. Main thread only.
 */
static void
ll_route (bng_ipoe_session_t *sess, u32 session_index, int is_add)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  framed_key_t key;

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

/* The session's lookup keys and routes, both families, from what the
 * session line holds. */
static void
session_link (bng_ipoe_session_t *sess, u32 index)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  ip6_address_t id6;

  if (sess->client_ip4)
    {
      clib_bihash_kv_8_8_t kv;
      kv.key = bng_ipoe_make_key (sess->encap_sw_if_index, sess->client_ip4);
      kv.value = index;
      clib_bihash_add_del_8_8 (&pm->session_table, &kv, 1);
      host_route (sess, index, 1);
    }
  if (identity6 (&sess->client_ip6, &sess->delegated_prefix,
		 sess->delegated_len, &id6))
    {
      clib_bihash_kv_24_8_t kv6;
      bng_ipoe_make_key6 (&kv6, sess->encap_sw_if_index, &id6);
      kv6.value = index;
      clib_bihash_add_del_24_8 (&pm->session_table6, &kv6, 1);
      routes6 (sess, index, 1);
    }
  ll_route (sess, index, 1);
  framed_routes (sess, index, 1);
}

/* No new lookups find it, then the routes: session_link undone. */
static void
session_unlink (bng_ipoe_session_t *sess, u32 index)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  ip6_address_t id6;

  framed_routes (sess, index, 0);
  ll_route (sess, index, 0);
  if (sess->client_ip4)
    {
      clib_bihash_kv_8_8_t kv;
      kv.key = bng_ipoe_make_key (sess->encap_sw_if_index, sess->client_ip4);
      clib_bihash_add_del_8_8 (&pm->session_table, &kv, 0);
      host_route (sess, index, 0);
    }
  if (identity6 (&sess->client_ip6, &sess->delegated_prefix,
		 sess->delegated_len, &id6))
    {
      clib_bihash_kv_24_8_t kv6;
      bng_ipoe_make_key6 (&kv6, sess->encap_sw_if_index, &id6);
      clib_bihash_add_del_24_8 (&pm->session_table6, &kv6, 0);
      routes6 (sess, index, 0);
    }
}

/*
 * The add is an upsert, idempotent and one call per change (osvbng-vpp
 * plugin guide, binapi): the session is named by its circuit and any of
 * its addresses, so an add whose addresses name an existing session is
 * that session's new shape. Identical, it changes nothing; otherwise
 * the old keys and routes leave and the new ones arrive inside this one
 * handler, under the barrier, on the same index with its counters, so
 * no packet of a family that stays ever finds the session absent. A
 * control plane that changed a session by a delete and an add left a
 * gap of one API round trip in which the anti-spoof filter dropped the
 * subscriber's packets, a DHCPv4 RELEASE among them (vbng #304).
 */
int
bng_ipoe_session_add (bng_ipoe_session_args_t *a, u32 *session_index)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  vnet_main_t *vnm = pm->vnet_main;
  bng_ipoe_session_t *sess, want;
  clib_bihash_kv_8_8_t kv;
  clib_bihash_kv_24_8_t kv6;
  ip6_address_t id6;
  u32 fib_index = ~0, fib_index6 = ~0, index, found4 = ~0, found6 = ~0;
  int rv, any_inner;
  int has4 = a->client_ip4.as_u32 != 0;
  int has6 = identity6 (&a->client_ip6, &a->delegated_prefix,
			a->delegated_len, &id6);

  /* A session holds IPv4, IPv6 or both (ADR 0042 point 1), never
   * neither: an entry with no address forwards nothing. */
  if (!has4 && !has6)
    return VNET_API_ERROR_INVALID_VALUE;
  if (a->delegated_len > 128)
    return VNET_API_ERROR_INVALID_VALUE;
  if (vec_len (a->framed_routes) > BNG_IPOE_MAX_FRAMED_ROUTES)
    return VNET_API_ERROR_INVALID_VALUE;
  if (!vnet_sw_interface_is_valid (vnm, a->encap_sw_if_index))
    return VNET_API_ERROR_INVALID_SW_IF_INDEX;
  /* On a circuit that matches any inner tag only the caller knows the
   * session's line (1.12): without both tags its frames could be
   * neither sent nor told from another line's. */
  any_inner = bng_line_is_any_inner (vnm, a->encap_sw_if_index);
  if (any_inner && (!a->outer_vlan || !a->inner_vlan))
    return VNET_API_ERROR_INVALID_VLAN;
  /* A framed route's family needs its table like an address does; the
   * lookup keys stay the addresses' (a framed source is found by its
   * route, never by a key). */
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
  /* Which session the addresses name, if any. Two different sessions
   * (the IPv4 address one subscriber's, the IPv6 another's) is no one
   * session's new shape and is refused, as before. */
  if (has4)
    {
      kv.key = bng_ipoe_make_key (a->encap_sw_if_index, a->client_ip4.as_u32);
      if (!clib_bihash_search_8_8 (&pm->session_table, &kv, &kv))
	found4 = (u32) kv.value;
    }
  if (has6)
    {
      bng_ipoe_make_key6 (&kv6, a->encap_sw_if_index, &id6);
      if (!clib_bihash_search_24_8 (&pm->session_table6, &kv6, &kv6))
	found6 = (u32) kv6.value;
    }
  if (found4 != ~0 && found6 != ~0 && found4 != found6)
    return VNET_API_ERROR_ENTRY_ALREADY_EXISTS;
  index = found4 != ~0 ? found4 : found6;
  if (index == ~0 && pool_elts (pm->sessions) >= pm->max_sessions)
    return VNET_API_ERROR_LIMIT_EXCEEDED;
  if ((rv = bng_ipoe_bfd_args_check (a, index)))
    return rv;
  if (group_table_full (a->group))
    return VNET_API_ERROR_LIMIT_EXCEEDED;

  /* The session line as this add describes it; zeroed first, as the
   * pool's zeroed get, so an unchanged session compares equal. */
  clib_memset (&want, 0, sizeof (want));
  want.rewrite_len = build_rewrite (want.rewrite, a);
  want.client_ip4 = a->client_ip4.as_u32;
  want.mss4 = a->mss4;
  want.mss6 = a->mss6;
  want.fib_index = fib_index;
  want.fib_index6 = fib_index6;
  want.encap_sw_if_index = a->encap_sw_if_index;
  want.client_ip6 = a->client_ip6;
  want.delegated_prefix = a->delegated_prefix;
  want.delegated_len = a->delegated_len;
  want.client_ll = a->client_ll;
  want.ll_fib_index = ~0;
  if (want.delegated_len)
    prefix_truncate (&want.delegated_prefix, want.delegated_len);
  /*
   * The rewrite carries the tags, so the frame leaves on the port, not
   * the sub-interface, and nothing tags it twice (bng_pppoe and
   * bng_srg do the same).
   */
  want.tx_sw_if_index =
    vnet_get_sup_hw_interface (vnm, a->encap_sw_if_index)->sw_if_index;
  /* What bng-ipoe-input reads of the session's BFD (osvbng ADR 0109
   * point 2); the state itself is bng_ipoe_bfd_set's, once the line
   * is settled. */
  want.bfd_index = BNG_IPOE_NO_BFD;
  want.group = bng_ipoe_group_index (a->group);
  if (any_inner)
    want.flags |= BNG_IPOE_F_LINE;
  if (a->bfd.enabled)
    {
      want.flags |= BNG_IPOE_F_BFD;
      want.bfd_local_ip4 = a->bfd.local_ip4.as_u32;
    }

  if (framed_held_elsewhere (&want, index, a->framed_routes))
    return VNET_API_ERROR_ENTRY_ALREADY_EXISTS;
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

  if (index != ~0)
    {
      /*
       * The policers and the scheduler are the session's own objects:
       * one that stays is rewritten in place with its buckets or its
       * queues (rule 12), one that leaves is freed after the line
       * moves, one that joins is allocated now. The owner never
       * changes on an upsert (ADR 0060 point 2: "keeping the buckets
       * and the owner").
       */
      sess = pool_elt_at_index (pm->sessions, index);
      /* The owner moves only when the IPv4 address does (ADR 0062
       * point 5): an address that lands after the add, or a new one,
       * re-seeds the choice so the NAT mapping of that address and
       * this session share a worker; an address leaving moves nothing. */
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
      want.scheduler = a->scheduler.mode == BNG_QOS_MODE_NONE ?
			 BNG_QOS_NO_SCHED :
			 sess->scheduler;
      if (a->scheduler.mode != BNG_QOS_MODE_NONE &&
	  (rv = pm->qos->fn.sched_set (
	     &want.scheduler, &a->scheduler, want.owner, &pm->tx_counters,
	     &pm->tx6_counters, index,
	     pm->mtu_by_sw_if_index[a->encap_sw_if_index] + want.rewrite_len,
	     a->encap_sw_if_index)))
	{
	  for (int d = 0; d < 2; d++)
	    if (want.policer[d] != sess->policer[d])
	      bng_qos_free_of (pm->qos, want.policer[d]);
	  return rv;
	}
      /* A scheduler that stays follows the owner (a new one was made
       * on it); the policer needs no move, its writer is whoever the
       * line names. A frame in flight to the old owner is re-checked
       * there and handed on. */
      if (want.owner != sess->owner && want.scheduler == sess->scheduler)
	bng_qos_sched_move_of (pm->qos, want.scheduler, want.owner);
      {
	u32 gone[2] = { sess->policer[0], sess->policer[1] };
	u32 gone_sched = sess->scheduler;
	bng_ipoe_session_t same;
	/* The BFD state is the session's own object too, kept by index
	 * across the upsert and changed in place by bng_ipoe_bfd_set. */
	want.bfd_index = sess->bfd_index;
	group_count (sess->group, -1);
	group_count (want.group, 1);
	same = want;
	same.policer[0] = gone[0];
	same.policer[1] = gone[1];
	same.scheduler = gone_sched;
	same.flags = sess->flags;
	same.group = sess->group;
	same.bfd_local_ip4 = sess->bfd_local_ip4;
	same.ll_fib_index = sess->ll_fib_index;
	if (memcmp (sess, &same, sizeof (same)))
	  {
	    /* The tables or the addresses moved: every route is re-made
	     * from the new line, the framed ones from the new list. */
	    session_unlink (sess, index);
	    clib_memcpy_fast (sess, &want, sizeof (want));
	    framed_store (index, a->framed_routes);
	    session_link (sess, index);
	  }
	else
	  {
	    /* A policer or a scheduler joining or leaving touches no
	     * route, nor does the group or BFD. */
	    sess->policer[0] = want.policer[0];
	    sess->policer[1] = want.policer[1];
	    sess->scheduler = want.scheduler;
	    sess->flags = want.flags;
	    sess->group = want.group;
	    sess->bfd_local_ip4 = want.bfd_local_ip4;
	    framed_set (sess, index, a->framed_routes);
	  }
	bng_ipoe_bfd_set (index, &a->bfd);
	if (sess->client_ip4)
	  bng_ipoe_bfd_stint_end (sess->encap_sw_if_index, sess->client_ip4);
	for (int d = 0; d < 2; d++)
	  if (gone[d] != want.policer[d])
	    bng_qos_free_of (pm->qos, gone[d]);
	if (gone_sched != want.scheduler)
	  bng_qos_sched_free_of (pm->qos, gone_sched);
      }
      *session_index = index;
      return 0;
    }

  want.policer[0] = want.policer[1] = BNG_QOS_NO_POLICER;
  want.scheduler = BNG_QOS_NO_SCHED;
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

  /* Workers index these vectors per packet: they grow here, under the
   * barrier, never on the data path. */
  vec_validate_init_empty (pm->mtu_by_sw_if_index, a->encap_sw_if_index, 0);
  vec_validate_init_empty (pm->mtu6_by_sw_if_index, a->encap_sw_if_index, 0);
  mtu_refresh (a->encap_sw_if_index);

  vlib_validate_combined_counter (&pm->rx_counters, index);
  vlib_validate_combined_counter (&pm->tx_counters, index);
  vlib_validate_combined_counter (&pm->rx6_counters, index);
  vlib_validate_combined_counter (&pm->tx6_counters, index);
  vlib_zero_combined_counter (&pm->rx_counters, index);
  vlib_zero_combined_counter (&pm->tx_counters, index);
  vlib_zero_combined_counter (&pm->rx6_counters, index);
  vlib_zero_combined_counter (&pm->tx6_counters, index);

  /* The scheduler wants the session's index (its tx counters) and
   * owner, so it is made after the entry; a refusal here returns the
   * entry and the policers, and nothing was linked. */
  if (a->scheduler.mode != BNG_QOS_MODE_NONE &&
      (rv = pm->qos->fn.sched_set (
	 &want.scheduler, &a->scheduler, want.owner, &pm->tx_counters,
	 &pm->tx6_counters, index,
	 pm->mtu_by_sw_if_index[a->encap_sw_if_index] + want.rewrite_len,
	 a->encap_sw_if_index)))
    {
      bng_qos_free_of (pm->qos, want.policer[0]);
      bng_qos_free_of (pm->qos, want.policer[1]);
      pool_put (pm->sessions, sess);
      return rv;
    }
  clib_memcpy_fast (sess, &want, sizeof (want));
  framed_store (index, a->framed_routes);
  vlib_validate_simple_counter (&pm->probe_counters, index);
  vlib_zero_simple_counter (&pm->probe_counters, index);
  group_count (sess->group, 1);
  bng_ipoe_bfd_set (index, &a->bfd);
  /* The subscriber is back: its last session's AdminDown notice, if
   * one is still running, ends here (osvbng ADR 0109 point 6). */
  if (sess->client_ip4)
    bng_ipoe_bfd_stint_end (sess->encap_sw_if_index, sess->client_ip4);

  session_link (sess, index);
  *session_index = index;
  return 0;
}

int
bng_ipoe_session_del (u32 encap_sw_if_index, ip4_address_t client_ip4,
		      const ip6_address_t *client_ip6,
		      const ip6_address_t *delegated_prefix, u8 delegated_len)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  bng_ipoe_session_t *sess;
  ip6_address_t id6;
  u32 index;
  int rv;

  if (client_ip4.as_u32)
    rv = bng_ipoe_session_lookup (encap_sw_if_index, client_ip4.as_u32, &index);
  else if (identity6 (client_ip6, delegated_prefix, delegated_len, &id6))
    rv = session_lookup6 (encap_sw_if_index, &id6, &index);
  else
    return VNET_API_ERROR_INVALID_VALUE;
  /* Idempotent like the add: deleting what is not there leaves what
   * the caller asked for. */
  if (rv)
    return 0;
  sess = pool_elt_at_index (pm->sessions, index);
  session_unlink (sess, index);
  framed_store (index, NULL);
  /* The BFD state goes with the session; a gateway that is listening
   * is told AdminDown from a record of its own (osvbng ADR 0109 point
   * 6). */
  bng_ipoe_bfd_del (index);
  group_count (sess->group, -1);
  bng_qos_free_of (pm->qos, sess->policer[BNG_QOS_UP]);
  bng_qos_free_of (pm->qos, sess->policer[BNG_QOS_DOWN]);
  bng_qos_sched_free_of (pm->qos, sess->scheduler);
  pool_put (pm->sessions, sess);
  return 0;
}

/* The framed routes of a session as stored, for the dump and the show;
 * NULL for none. Main thread. */
const fib_prefix_t *
bng_ipoe_session_framed_routes (u32 session_index)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  if (session_index >= vec_len (pm->framed_by_session))
    return NULL;
  return pm->framed_by_session[session_index];
}

int
bng_ipoe_interface_enable_disable (u32 sw_if_index, u8 enable)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  if (!vnet_sw_interface_is_valid (pm->vnet_main, sw_if_index))
    return VNET_API_ERROR_INVALID_SW_IF_INDEX;
  /* Idempotent: the driver re-applies what it holds and adoption
   * re-enables what it found (ADR 0022); the arcs are changed once. */
  if (clib_bitmap_get (pm->enabled_by_sw_if_index, sw_if_index) == (enable != 0))
    return 0;
  vnet_feature_enable_disable ("ip4-unicast", "bng-ipoe-input", sw_if_index,
			       enable != 0, 0, 0);
  vnet_feature_enable_disable ("ip6-unicast", "bng-ipoe-input6", sw_if_index,
			       enable != 0, 0, 0);
  pm->enabled_by_sw_if_index =
    clib_bitmap_set (pm->enabled_by_sw_if_index, sw_if_index, enable != 0);
  return 0;
}

/* An interface's MTU changed: refresh its bounds in place, two u16
 * stores the workers read whole; nothing reallocs here. */
static clib_error_t *
bng_ipoe_mtu_change (vnet_main_t *vnm, u32 sw_if_index, u32 flags)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  if (sw_if_index < vec_len (pm->mtu_by_sw_if_index) &&
      (pm->mtu_by_sw_if_index[sw_if_index] ||
       pm->mtu6_by_sw_if_index[sw_if_index]))
    mtu_refresh (sw_if_index);
  return 0;
}

VNET_SW_INTERFACE_MTU_CHANGE_FUNCTION (bng_ipoe_mtu_change);

static u8 *
format_bng_ipoe_session (u8 *s, va_list *args)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  u32 index = va_arg (*args, u32);
  bng_ipoe_session_t *sess = pool_elt_at_index (pm->sessions, index);
  vlib_counter_t rx, tx, rx6, tx6;
  u32 fib_index = sess->client_ip4 ? sess->fib_index : sess->fib_index6;
  fib_protocol_t proto = sess->client_ip4 ? FIB_PROTOCOL_IP4 : FIB_PROTOCOL_IP6;

  vlib_get_combined_counter (&pm->rx_counters, index, &rx);
  vlib_get_combined_counter (&pm->tx_counters, index, &tx);
  vlib_get_combined_counter (&pm->rx6_counters, index, &rx6);
  vlib_get_combined_counter (&pm->tx6_counters, index, &tx6);
  /* The table by id and by name: the name is what a control plane
   * gave the table, so a reader can match a session to its VRF. The
   * lab's keywords read "client <mac> <ip4>" for an IPv4 session. */
  s = format (s, "[%u] client %U", index, format_ethernet_address,
	      sess->rewrite);
  if (sess->client_ip4)
    s = format (s, " %U", format_ip4_address, &sess->client_ip4);
  if (!ip6_address_is_unspecified (&sess->client_ip6))
    s = format (s, " %U", format_ip6_address, &sess->client_ip6);
  if (sess->delegated_len)
    s = format (s, " pd %U/%u", format_ip6_address, &sess->delegated_prefix,
		sess->delegated_len);
  s = format (s, " vrf %u (%U) local %U\n",
	      fib_table_get_table_id (fib_index, proto), format_fib_table_name,
	      fib_index, proto, format_ethernet_address, sess->rewrite + 6);
  s = format (s, "    circuit %U port %U mtu %u mtu6 %u mss %u %u",
	      format_vnet_sw_if_index_name, pm->vnet_main,
	      sess->encap_sw_if_index, format_vnet_sw_if_index_name,
	      pm->vnet_main, sess->tx_sw_if_index,
	      pm->mtu_by_sw_if_index[sess->encap_sw_if_index],
	      pm->mtu6_by_sw_if_index[sess->encap_sw_if_index], sess->mss4,
	      sess->mss6);
  if (!ip6_address_is_unspecified (&sess->client_ll))
    s = format (s, " link-local %U", format_ip6_address, &sess->client_ll);
  if (sess->flags & BNG_IPOE_F_LINE)
    s = format (s, " c-vlan %u", bng_line_of (sess->rewrite));
  if (vec_len (bng_ipoe_session_framed_routes (index)))
    {
      const fib_prefix_t *p;
      s = format (s, "\n    framed");
      vec_foreach (p, bng_ipoe_session_framed_routes (index))
	s = format (s, " %U", format_fib_prefix, p);
    }
  s = format (s, "\n    rx %lu packets %lu bytes, tx %lu packets %lu bytes",
	      rx.packets, rx.bytes, tx.packets, tx.bytes);
  s = format (s, "\n    rx6 %lu packets %lu bytes, tx6 %lu packets %lu bytes",
	      rx6.packets, rx6.bytes, tx6.packets, tx6.bytes);
  s = format (s, "\n    owner thread %u", sess->owner);
  if (sess->group != BNG_IPOE_NO_GROUP)
    s = format (s, "\n    group %s%s", bng_ipoe_group_name (sess->group),
		bng_ipoe_group_is_backup (sess->group) ? " backup" : "");
  if (sess->bfd_index != BNG_IPOE_NO_BFD)
    s = format (s, "\n    %U", format_bng_ipoe_bfd, index);
  if (sess->client_ip4)
    s = format (s, "\n    probes reflected %lu",
		vlib_get_simple_counter (&pm->probe_counters, index));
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
  if (sess->scheduler != BNG_QOS_NO_SCHED && pm->qos)
    s = format (s, "\n    down scheduler %U", pm->qos->fn.format_sched,
		sess->scheduler);
  return s;
}

static clib_error_t *
show_bng_ipoe_sessions_fn (vlib_main_t *vm, unformat_input_t *input,
			   vlib_cli_command_t *cmd)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  bng_ipoe_session_t *sess;
  int summary = unformat (input, "summary");

  vlib_cli_output (vm, "%u session(s)", pool_elts (pm->sessions));
  /* A CLI command runs with the workers stopped, and printing 50,000
   * sessions held them long enough for the access port to drop what
   * arrived, DHCPRELEASEs among it (osvbng
   * research/control-overload.md, M7). summary is the count alone,
   * for anything that polls. */
  if (summary)
    return 0;
  pool_foreach (sess, pm->sessions)
    vlib_cli_output (vm, "%U", format_bng_ipoe_session, sess - pm->sessions);
  return 0;
}

VLIB_CLI_COMMAND (show_bng_ipoe_sessions_command, static) = {
  .path = "show bng_ipoe sessions",
  .short_help = "show bng_ipoe sessions [summary]",
  .function = show_bng_ipoe_sessions_fn,
};

static clib_error_t *
show_bng_ipoe_interfaces_fn (vlib_main_t *vm, unformat_input_t *input,
			     vlib_cli_command_t *cmd)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  uword i;
  int any = 0;

  clib_bitmap_foreach (i, pm->enabled_by_sw_if_index)
    {
      vlib_cli_output (vm, "%U", format_vnet_sw_if_index_name, pm->vnet_main,
		       (u32) i);
      any = 1;
    }
  if (!any)
    vlib_cli_output (vm, "no interface enabled");
  return 0;
}

VLIB_CLI_COMMAND (show_bng_ipoe_interfaces_command, static) = {
  .path = "show bng_ipoe interfaces",
  .short_help = "show bng_ipoe interfaces",
  .function = show_bng_ipoe_interfaces_fn,
};

/* Every group named so far with its gate and session count, in
 * bng_pppoe's form, then what BFD has done across all sessions. */
static clib_error_t *
show_bng_ipoe_groups_fn (vlib_main_t *vm, unformat_input_t *input,
			 vlib_cli_command_t *cmd)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;

  for (u32 i = 0; i < vec_len (pm->group_names); i++)
    vlib_cli_output (vm, "%s %s, %u sessions", pm->group_names[i],
		     clib_bitmap_get (pm->backup_by_group, i) ? "backup" :
								"active",
		     pm->sessions_by_group[i]);
  if (!vec_len (pm->group_names))
    vlib_cli_output (vm, "no group named");
  vlib_cli_output (vm,
		   "bfd: %u sessions, %u up, %u timers, events %lu sent %lu unconsumed, "
		   "admin-down notices %lu started %u running %lu refused, "
		   "no buffer %lu",
		   pool_elts (pm->bfds), pm->bfd_up, pm->bfd_timers, pm->bfd_events_sent,
		   pm->bfd_events_unconsumed, pm->bfd_stints_started,
		   pool_elts (pm->bfd_stints), pm->bfd_stints_refused,
		   pm->bfd_no_buffer);
  return 0;
}

VLIB_CLI_COMMAND (show_bng_ipoe_groups_command, static) = {
  .path = "show bng_ipoe groups",
  .short_help = "show bng_ipoe groups",
  .function = show_bng_ipoe_groups_fn,
};

/*
 * The CLI mirrors the binapi so a session can be programmed by hand on
 * the perf rig, where no control plane runs (perf/README.md), and
 * staged in the lab ahead of the control plane's DHCPv6. The binapi
 * handlers run under the barrier; the CLI takes it here.
 */
static clib_error_t *
bng_ipoe_session_command_fn (vlib_main_t *vm, unformat_input_t *input,
			     vlib_cli_command_t *cmd)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  bng_ipoe_session_args_t a = { .encap_sw_if_index = ~0 };
  ip_prefix_t framed_ip;
  fib_prefix_t framed;
  u32 tmp, tmp2, index;
  u8 *group = 0;
  int is_del = 0, rv;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      /* BFD at the defaults of osvbng ADR 0109 point 5 unless bfd-timers
       * follows; the binapi takes every field. */
      if (unformat (input, "bfd-timers %u %u %u", &a.bfd.desired_min_tx_ms,
		    &a.bfd.required_min_rx_ms, &tmp))
	a.bfd.detect_mult = tmp;
      else if (unformat (input, "bfd-reset"))
	a.bfd.forwarding_reset = 1;
      else if (unformat (input, "bfd %u %U", &a.bfd.local_discr,
			 unformat_ip4_address, &a.bfd.local_ip4))
	{
	  a.bfd.enabled = 1;
	  if (!a.bfd.detect_mult)
	    {
	      a.bfd.desired_min_tx_ms = a.bfd.required_min_rx_ms = 1000;
	      a.bfd.detect_mult = 3;
	    }
	}
      else if (unformat (input, "group %s", &group))
	{
	  bng_ipoe_name_terminate (a.group, group, sizeof (a.group));
	  vec_free (group);
	}
      /* "delegated-prefix" before "del": unformat matches a prefix. */
      else if (unformat (input, "delegated-prefix %U/%u", unformat_ip6_address,
			 &a.delegated_prefix, &tmp))
	a.delegated_len = tmp;
      else if (unformat (input, "del"))
	is_del = 1;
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
      else if (unformat (input, "client-ip6 %U", unformat_ip6_address,
			 &a.client_ip6))
	;
      else if (unformat (input, "client-ip %U", unformat_ip4_address,
			 &a.client_ip4))
	;
      else if (unformat (input, "link-local %U", unformat_ip6_address,
			 &a.client_ll))
	;
      else if (unformat (input, "vrf %u", &a.vrf_id))
	;
      else if (unformat (input, "mss %u %u", &tmp, &tmp2))
	{
	  a.mss4 = tmp;
	  a.mss6 = tmp2;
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
	  if (bng_ipoe_framed_normalize (&framed))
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
  if (a.encap_sw_if_index == ~0)
    {
      vec_free (a.framed_routes);
      return clib_error_return (0, "interface required");
    }

  vlib_worker_thread_barrier_sync (vm);
  if (is_del)
    rv = bng_ipoe_session_del (a.encap_sw_if_index, a.client_ip4,
			       &a.client_ip6, &a.delegated_prefix,
			       a.delegated_len);
  else
    rv = bng_ipoe_session_add (&a, &index);
  vlib_worker_thread_barrier_release (vm);
  vec_free (a.framed_routes);
  if (rv)
    return clib_error_return (0, "bng_ipoe: %U", format_vnet_api_errno, rv);
  if (!is_del)
    vlib_cli_output (vm, "session %u", index);
  return 0;
}

VLIB_CLI_COMMAND (bng_ipoe_session_command, static) = {
  .path = "bng_ipoe session",
  .short_help = "bng_ipoe session [del] interface <if> [client-ip <a.b.c.d>] "
		"[client-ip6 <addr>] [delegated-prefix <prefix>/<len>] "
		"[link-local <addr>] client-mac <mac> local-mac <mac> "
		"[outer-vlan <n> [inner-vlan <n>] [outer-tpid 0x..]] [vrf <n>] "
		"[mss <v4> <v6>] "
		"[framed-route <prefix>/<len>]... "
		"[up-policer <cir-kbps> <pir-kbps> <cb> <eb>] "
		"[down-policer <cir-kbps> <pir-kbps> <cb> <eb>] "
		"[down-scheduler <rate-kbps> <burst> <limit>] [group <name>] "
		"[bfd <discriminator> <local-ip4>] "
		"[bfd-timers <tx-ms> <rx-ms> <mult>] [bfd-reset]",
  .function = bng_ipoe_session_command_fn,
};

static clib_error_t *
bng_ipoe_group_command_fn (vlib_main_t *vm, unformat_input_t *input,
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
  rv = bng_ipoe_group_set_backup (name, backup);
  vec_free (name);
  if (rv)
    return clib_error_return (0, "bng_ipoe: %U", format_vnet_api_errno, rv);
  return 0;
}

VLIB_CLI_COMMAND (bng_ipoe_group_command, static) = {
  .path = "bng_ipoe group",
  .short_help = "bng_ipoe group <name> [backup|active]",
  .function = bng_ipoe_group_command_fn,
};

static clib_error_t *
bng_ipoe_interface_command_fn (vlib_main_t *vm, unformat_input_t *input,
			       vlib_cli_command_t *cmd)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  u32 sw_if_index = ~0;
  int enable = 1, rv;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "%U", unformat_vnet_sw_interface, pm->vnet_main,
		    &sw_if_index))
	;
      else if (unformat (input, "enable"))
	enable = 1;
      else if (unformat (input, "disable"))
	enable = 0;
      else
	return clib_error_return (0, "parse error: '%U'",
				  format_unformat_error, input);
    }
  rv = bng_ipoe_interface_enable_disable (sw_if_index, enable);
  if (rv)
    return clib_error_return (0, "bng_ipoe: %U", format_vnet_api_errno, rv);
  return 0;
}

VLIB_CLI_COMMAND (bng_ipoe_interface_command, static) = {
  .path = "bng_ipoe interface",
  .short_help = "bng_ipoe interface <if> [enable|disable]",
  .function = bng_ipoe_interface_command_fn,
};

static clib_error_t *
bng_ipoe_config (vlib_main_t *vm, unformat_input_t *input)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "max-sessions %u", &pm->max_sessions))
	;
      else if (unformat (input, "bfd-max-stints %u", &pm->bfd_max_stints))
	;
      else
	return clib_error_return (0, "unknown input '%U'",
				  format_unformat_error, input);
    }
  return 0;
}

VLIB_CONFIG_FUNCTION (bng_ipoe_config, "bng_ipoe");

static clib_error_t *
bng_ipoe_init (vlib_main_t *vm)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;

  pm->vlib_main = vm;
  pm->vnet_main = vnet_get_main ();
  pm->log_class = vlib_log_register_class ("bng_ipoe", 0);
  if (pm->max_sessions == 0)
    pm->max_sessions = 65536;

  /* Buckets at a quarter of the sessions keep the bihash chains short. */
  clib_bihash_init_8_8 (&pm->session_table, "bng_ipoe sessions",
			clib_max (pm->max_sessions / 4, 1024),
			clib_max ((u64) pm->max_sessions * 128, 8 << 20));
  clib_bihash_init_24_8 (&pm->session_table6, "bng_ipoe sessions6",
			 clib_max (pm->max_sessions / 4, 1024),
			 clib_max ((u64) pm->max_sessions * 128, 8 << 20));

  pm->dpo_type = dpo_register_new_type (&bng_ipoe_dpo_vft, bng_ipoe_dpo_nodes);
  /* SIMPLE is the behaviour that takes a DPO; API takes paths (cnat,
   * lb and the classify source are the precedents). */
  pm->fib_src = fib_source_allocate ("bng-ipoe", FIB_SOURCE_PRIORITY_HI,
				     FIB_SOURCE_BH_SIMPLE);
  pm->framed_owner = hash_create_mem (0, sizeof (framed_key_t), sizeof (uword));
  pm->ll_owner = hash_create_mem (0, sizeof (framed_key_t), sizeof (uword));
  pm->rx_counters.name = "bng-ipoe-rx";
  pm->tx_counters.name = "bng-ipoe-tx";
  pm->rx6_counters.name = "bng-ipoe-rx6";
  pm->tx6_counters.name = "bng-ipoe-tx6";
  /* The QoS library's main, through its exported symbol (bng_qos.h);
   * absent, sessions forward unpoliced and unshaped and an add with a
   * policer or a scheduler is refused, which the capability reply
   * says. */
  pm->qos = bng_qos_get_main ();
  pm->punt_dhcp_next = ~0;
  pm->punt_dhcp6_next = ~0;
  pm->group_by_name = hash_create_string (0, sizeof (uword));
  bng_ipoe_bfd_init (vm);
  vlib_log_notice (pm->log_class, "ready: up to %u sessions, qos %s",
		   pm->max_sessions, pm->qos ? "loaded" : "absent");
  return 0;
}

VLIB_INIT_FUNCTION (bng_ipoe_init);

/* The frame queues want the workers to exist (plugins/CLAUDE.md,
 * context intersections): one per node that polices, so a packet off
 * its owner re-enters the same node there. */
static clib_error_t *
bng_ipoe_main_loop_enter (vlib_main_t *vm)
{
  bng_ipoe_main_t *pm = &bng_ipoe_main;
  pm->fq_input = vlib_frame_queue_main_init (bng_ipoe_input_node.index, bng_qos_handoff_nelts ());
  pm->fq_input6 = vlib_frame_queue_main_init (bng_ipoe_input6_node.index, bng_qos_handoff_nelts ());
  pm->fq_encap4 = vlib_frame_queue_main_init (bng_ipoe_encap4_node.index, bng_qos_handoff_nelts ());
  pm->fq_encap6 = vlib_frame_queue_main_init (bng_ipoe_encap6_node.index, bng_qos_handoff_nelts ());
  /* The workers' queue to the main thread's BFD node (bng_ipoe_bfd.h). */
  pm->bfd_fq = vlib_frame_queue_main_init (bng_ipoe_bfd_main_node.index, 0);
  /* bng_punt has registered its nodes by now, if it is loaded: the
   * arc a subscriber's DHCPv4 message takes to the control plane
   * whatever its destination (bng_ipoe_input.c). */
  vlib_node_t *n = vlib_get_node_by_name (vm, (u8 *) "bng-punt-dhcp");
  if (n)
    pm->punt_dhcp_next =
      vlib_node_add_next (vm, bng_ipoe_input_node.index, n->index);
  else
    vlib_log_warn (pm->log_class,
		   "bng_punt is not loaded: a DHCPv4 message to a server "
		   "that is not this node is forwarded to it");
  /* The same for a session's DHCPv6 message (bng_ipoe_input6.c). */
  n = vlib_get_node_by_name (vm, (u8 *) "bng-punt-dhcp6");
  if (n)
    pm->punt_dhcp6_next =
      vlib_node_add_next (vm, bng_ipoe_input6_node.index, n->index);
  return 0;
}

VLIB_MAIN_LOOP_ENTER_FUNCTION (bng_ipoe_main_loop_enter);

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "bng_ipoe: IPoE sessions with counters and anti-spoof",
};
