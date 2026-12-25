/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Tunnel, session and circuit lifecycle, the session DPO, the tracked
 * route to a tunnel's peer, the groups and their backup gate, and
 * init. Everything here is Context A (main thread). The pools and the
 * two bihashes are written only from binapi handlers, which VPP runs
 * under the worker barrier, so a worker never sees a pool realloc or a
 * half-written entry (plugins/CLAUDE.md, context intersections). The
 * one writer outside a handler is the route tracker's back walk, which
 * replaces a tunnel's forwarding object in single stores (restack).
 * The CLI is in bng_l2tp_cli.c.
 */

#include <vnet/vnet.h>
#include <vnet/plugin/plugin.h>
#include <vpp/app/version.h>
#include <vnet/fib/fib_table.h>
#include <vnet/fib/fib_entry.h>
#include <vnet/fib/fib_entry_track.h>
#include <vnet/dpo/dpo.h>
#include <vnet/dpo/drop_dpo.h>
#include <vnet/adj/adj.h>
#include <vnet/udp/udp_local.h>
#include <vlib/threads.h>
#include <vppinfra/xxhash.h>

#include <bng_l2tp/bng_l2tp.h>
/* The one translation unit that instantiates the two bihashes: each
 * type header sets the template's parameters again, the template's
 * code follows it. */
#include <vppinfra/bihash_32_8.h>
#include <vppinfra/bihash_template.c>
#include <vppinfra/bihash_24_8.h>
#include <vppinfra/bihash_template.c>

bng_l2tp_main_t bng_l2tp_main;

/* ------------------------------------------------------------------ */
/* The session DPO: what an LNS session's routes resolve to.          */

/* The session's lifetime is the control plane's (the delete removes
 * the routes first), so the FIB's lock is a formality, as bng_pppoe's. */
static void
bng_l2tp_dpo_lock (dpo_id_t *dpo)
{
}

static void
bng_l2tp_dpo_unlock (dpo_id_t *dpo)
{
}

static u8 *
format_bng_l2tp_dpo (u8 *s, va_list *args)
{
  index_t index = va_arg (*args, index_t);
  CLIB_UNUSED (u32 indent) = va_arg (*args, u32);
  bng_l2tp_main_t *lm = &bng_l2tp_main;

  if (pool_is_free_index (lm->sessions, index))
    return format (s, "bng-l2tp-session:%u (freed)", index);
  bng_l2tp_session_t *sess = pool_elt_at_index (lm->sessions, index);
  return format (s, "bng-l2tp-session:%u tunnel %u id %u", index,
		 sess->tunnel_index, sess->local_session_id);
}

/*
 * The interface the route's uRPF list carries. ip4-local drops a
 * packet for one of VPP's own addresses when the source's route has an
 * empty list, and a route through a DPO lists only what the DPO
 * reports here (bng_pppoe found this in the lab: a subscriber that
 * could reach everything but the node itself). A session inside a
 * tunnel has no interface to name, so it names local0, which exists on
 * every VPP and carries nothing: the list is not empty and says "a
 * route exists", which is all the node's own check asks.
 */
static u32
bng_l2tp_dpo_get_urpf (const dpo_id_t *dpo)
{
  return 0;
}

static const dpo_vft_t bng_l2tp_dpo_vft = {
  .dv_lock = bng_l2tp_dpo_lock,
  .dv_unlock = bng_l2tp_dpo_unlock,
  .dv_format = format_bng_l2tp_dpo,
  .dv_get_urpf = bng_l2tp_dpo_get_urpf,
};

/* By the family of the subscriber's packet, not the tunnel's. */
static const char *const bng_l2tp_ip4_nodes[] = { "bng-l2tp-encap4", NULL };
static const char *const bng_l2tp_ip6_nodes[] = { "bng-l2tp-encap6", NULL };
static const char *const *const bng_l2tp_dpo_nodes[DPO_PROTO_NUM] = {
  [DPO_PROTO_IP4] = bng_l2tp_ip4_nodes,
  [DPO_PROTO_IP6] = bng_l2tp_ip6_nodes,
};

u32
bng_l2tp_table_id (u32 fib_index, int is_ip6)
{
  if (fib_index == ~0)
    return 0;
  return fib_table_get_table_id (fib_index,
				 is_ip6 ? FIB_PROTOCOL_IP6 : FIB_PROTOCOL_IP4);
}

/* ------------------------------------------------------------------ */
/* The tunnel's way to its peer.                                      */

/*
 * The forwarding object of a tunnel (osvbng ADR 0079 point 8): stacked
 * on whatever the route to the peer in the tunnel's table resolves to,
 * so an outer packet goes to the adjacency with no lookup and follows
 * a route change. Called at the add and from the tracker's back walk.
 *
 * A single-path load balance is skipped to its bucket, as VPP's own
 * tunnels do; with several paths the load balance node picks by the
 * outer header. A peer that resolves to nothing, or to one of our own
 * addresses, is a tunnel that cannot send: flagged, dropped and
 * counted in the transmit nodes. What the path's MTU is and whether
 * its port computes UDP checksums are read here once, not per packet.
 *
 * Every store a worker can read is single: the object is one 8 octet
 * write (dpo_stack), the MTU, the load balance index and each flags
 * octet one each. A worker mid-frame sees the old path or the new.
 */
static void
tunnel_restack (bng_l2tp_tunnel_t *t)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  int is_ip6 = (t->flags & BNG_L2TP_T_IP6) != 0;
  u8 flags = t->flags & ~(BNG_L2TP_T_UNREACHABLE | BNG_L2TP_T_CKSUM_OFFLOAD);
  dpo_id_t dpo = DPO_INVALID;

  fib_entry_contribute_forwarding (t->fib_entry_index,
				   is_ip6 ? FIB_FORW_CHAIN_TYPE_UNICAST_IP6 :
					    FIB_FORW_CHAIN_TYPE_UNICAST_IP4,
				   &dpo);
  t->lbi = dpo.dpoi_type == DPO_LOAD_BALANCE ? dpo.dpoi_index : ~0;
  t->mtu = dpo_get_mtu (&dpo);
  while (DPO_LOAD_BALANCE == dpo.dpoi_type)
    {
      const load_balance_t *lb = load_balance_get (dpo.dpoi_index);
      const dpo_id_t *choice;
      if (lb->lb_n_buckets > 1)
	break;
      choice = load_balance_get_bucket_i (lb, 0);
      if (DPO_RECEIVE == choice->dpoi_type)
	dpo_copy (&dpo, drop_dpo_get (choice->dpoi_proto));
      else
	dpo_copy (&dpo, choice);
    }
  if (dpo_is_drop (&dpo))
    flags |= BNG_L2TP_T_UNREACHABLE;
  if (dpo.dpoi_type == DPO_ADJACENCY)
    {
      const ip_adjacency_t *adj = adj_get (dpo.dpoi_index);
      const vnet_hw_interface_t *hw = vnet_get_sup_hw_interface (
	lm->vnet_main, adj->rewrite_header.sw_if_index);
      if (hw->caps & VNET_HW_IF_CAP_TX_UDP_CKSUM)
	flags |= BNG_L2TP_T_CKSUM_OFFLOAD;
    }
  dpo_stack_from_node (bng_l2tp_encap4_node.index, &t->next_dpo, &dpo);
  dpo_reset (&dpo);
  t->flags = flags;
}

/*
 * A route change walks back to the tunnels it concerns; a change of an
 * interface's MTU does not, though the path's MTU is read at the
 * restack. So every tunnel is restacked after one: asked of the
 * plugin's process, which runs once every MTU callback has (the
 * adjacencies update theirs in one of them), in slices, off any
 * handler. A configuration-rate event over a pool bounded by
 * max-tunnels.
 */
void
bng_l2tp_tunnels_restack (u32 first, u32 n)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  for (u32 i = first; i < first + n && i < pool_len (lm->tunnels); i++)
    if (!pool_is_free_index (lm->tunnels, i))
      tunnel_restack (pool_elt_at_index (lm->tunnels, i));
}

static clib_error_t *
bng_l2tp_mtu_change (vnet_main_t *vnm, u32 sw_if_index, u32 flags)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  if (lm->vlib_main && pool_elts (lm->tunnels))
    vlib_process_signal_event (lm->vlib_main,
			       bng_l2tp_echo_process_node.index,
			       BNG_L2TP_ECHO_EVENT_PATHS, 0);
  return 0;
}

VNET_SW_INTERFACE_MTU_CHANGE_FUNCTION (bng_l2tp_mtu_change);

static bng_l2tp_tunnel_t *
tunnel_from_fib_node (fib_node_t *node)
{
  return (bng_l2tp_tunnel_t *) ((char *) node -
				STRUCT_OFFSET_OF (bng_l2tp_tunnel_t, node));
}

static fib_node_back_walk_rc_t
tunnel_back_walk (fib_node_t *node, fib_node_back_walk_ctx_t *ctx)
{
  tunnel_restack (tunnel_from_fib_node (node));
  return FIB_NODE_BACK_WALK_CONTINUE;
}

static fib_node_t *
tunnel_fib_node_get (fib_node_index_t index)
{
  return &pool_elt_at_index (bng_l2tp_main.tunnels, index)->node;
}

/* A tunnel is a root of the FIB graph: nothing depends on it, so it is
 * never locked. */
static void
tunnel_last_lock_gone (fib_node_t *node)
{
  ASSERT (0);
}

static const fib_node_vft_t bng_l2tp_fib_vft = {
  .fnv_get = tunnel_fib_node_get,
  .fnv_last_lock = tunnel_last_lock_gone,
  .fnv_back_walk = tunnel_back_walk,
};

/* A worker for an object's control bucket (osvbng ADR 0080 point 4): the
 * plugin's choice, spread by index; the main thread without workers. */
static u16
control_owner (u32 index)
{
  u32 n = vlib_num_workers ();
  return n ? 1 + index % n : 0;
}

/*
 * The IPv6 flow label of a session's data, or with session id zero of
 * a tunnel's control (osvbng ADR 0079 point 10; rfc6437 section 3: a
 * source assigns each stream to a flow; rfc6438 section 3: one value
 * for every packet of a user flow, which one label per session gives
 * with no inner parse). From our own two ids, which never change for
 * the life of the object, so the label is as stable. Zero is "not
 * labelled" in rfc6437, so the hash never yields it.
 */
static u32
flow_label (u16 local_tunnel_id, u16 local_session_id)
{
  u32 l = clib_xxhash (((u64) local_tunnel_id << 16) | local_session_id) &
	  0xfffff;
  return l ? l : 1;
}

/* The first word of an outer IPv6 header: version 6, the DSCP in the
 * traffic class's high six bits, the label. Network order. */
static u32
ip6_vtf (u8 dscp, u32 label)
{
  return clib_host_to_net_u32 ((6u << 28) | ((u32) dscp << 22) | label);
}

/*
 * Everything of a tunnel a re-add may change, written from the add's
 * arguments: the peer's port and id once learned (rfc2661 8.1, 5.3),
 * DF, the data checksum, the control DSCP and the control rate limit.
 * Until the peer's port is learned a message goes to 1701 (8.1: the
 * initiator "sends to the desired destination address at port
 * 1701").
 */
static void
tunnel_set (bng_l2tp_tunnel_t *t, const bng_l2tp_tunnel_args_t *a)
{
  u16 dst_port = a->peer_port ? a->peer_port : BNG_L2TP_UDP_PORT;
  u8 keep = t->flags & (BNG_L2TP_T_IP6 | BNG_L2TP_T_UNREACHABLE |
			BNG_L2TP_T_CKSUM_OFFLOAD);
  u8 flags = keep | (a->df ? BNG_L2TP_T_DF : 0) |
	     (a->data_checksum ? BNG_L2TP_T_DATA_CKSUM : 0) |
	     (a->control_rate ? BNG_L2TP_T_BUCKET : 0);

  /* The outer IPv4 header as every packet of the tunnel has it, with
   * the three fields a packet writes left zero: its sum is what the
   * transmit path adds those three to (bng_l2tp_tx.h). The checksum
   * function returns the complement of the folded sum. */
  if (!(t->flags & BNG_L2TP_T_IP6))
    {
      ip4_header_t ip4 = { 0 };
      ip4.ip_version_and_header_length = 0x45;
      ip4.flags_and_fragment_offset =
	a->df ? clib_host_to_net_u16 (IP4_HEADER_FLAG_DONT_FRAGMENT) : 0;
      ip4.ttl = BNG_L2TP_TTL;
      ip4.protocol = IP_PROTOCOL_UDP;
      ip4.src_address = t->local.ip4;
      ip4.dst_address = t->peer.ip4;
      t->ip4_sum = ~ip4_header_checksum (&ip4);
    }

  t->tx_port = clib_host_to_net_u16 (dst_port);
  t->peer_port = clib_host_to_net_u16 (a->peer_port);
  t->peer_tunnel_id = clib_host_to_net_u16 (a->peer_tunnel_id);
  t->has_control_dscp = a->has_control_dscp;
  t->control_dscp = a->has_control_dscp ? a->control_dscp : 0;
  t->control_tos = t->control_dscp << 2;
  t->control_vtf = ip6_vtf (t->control_dscp, flow_label (t->local_tunnel_id, 0));
  /* The bucket keeps what it holds across a change of its rate, bounded
   * by the new burst; a new one starts full. */
  if (a->control_rate && !t->control_rate)
    {
      t->tokens = a->control_burst;
      t->last_update = vlib_time_now (bng_l2tp_main.vlib_main);
    }
  t->control_rate = a->control_rate;
  t->control_burst = a->control_burst;
  t->rate = a->control_rate;
  t->burst = a->control_burst;
  if (t->tokens > t->burst)
    t->tokens = t->burst;
  t->flags = flags;
}

static int
tunnel_lookup (u32 fib_index, const ip46_address_t *local, int is_ip6,
	       u16 local_tunnel_id, u32 *index)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  clib_bihash_kv_32_8_t kv;
  bng_l2tp_make_key (&kv, local, fib_index, is_ip6,
		     clib_host_to_net_u16 (local_tunnel_id), 0);
  if (clib_bihash_search_32_8 (&lm->table, &kv, &kv))
    return VNET_API_ERROR_NO_SUCH_ENTRY;
  *index = (u32) kv.value;
  return 0;
}

/* An address as the key and the compare take it: an IPv4 address in
 * the union's last four octets with the rest zero. */
static void
address_normalize (ip46_address_t *a, int is_ip6)
{
  if (!is_ip6)
    ip46_address_mask_ip4 (a);
}

/*
 * A tunnel is identified by its table, its local address and its
 * local tunnel id (rfc2661 3.1: the id in a message is the
 * recipient's). An add naming a programmed tunnel is its new shape in
 * this one call (plugins/CLAUDE.md, binapi is idempotent): the peer's
 * id and port learned, a rate or a DSCP changed, nothing absent in
 * between. The peer's address is not among what may change: 8.1 holds
 * the addresses "static for the life of the tunnel", so a different
 * one names another tunnel whose id collided, and is refused.
 */
/* A local address tunnels end at, given to the cards or taken back
 * (bng_l2tp.h, the affinity statement). A tunnel's and a circuit's are
 * each told: the plugins count an address's users. */
static void
card_address (const ip46_address_t *local, u8 is_ip6, u8 is_add)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  bng_l2tp_local_t *l;

  for (int i = 0; i < ARRAY_LEN (lm->card_address); i++)
    if (lm->card_address[i])
      lm->card_address[i](local, is_ip6, is_add);
  /* The spread at receive reads the vector on the workers; every caller
   * is a binapi handler or the CLI, under the barrier. */
  vec_foreach (l, lm->locals)
    if (ip46_address_is_equal (&l->address, local))
      {
	if (is_add)
	  l->n_users++;
	else if (--l->n_users == 0)
	  vec_del1 (lm->locals, l - lm->locals);
	return;
      }
  if (is_add)
    {
      bng_l2tp_local_t one = { .address = *local, .n_users = 1 };
      vec_add1 (lm->locals, one);
    }
}

int
bng_l2tp_tunnel_add (const bng_l2tp_tunnel_args_t *a, u32 *tunnel_index)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  bng_l2tp_tunnel_t *t;
  ip46_address_t local = a->local, peer = a->peer;
  clib_bihash_kv_32_8_t kv;
  fib_prefix_t pfx = { 0 };
  u32 fib_index, index;

  address_normalize (&local, a->is_ip6);
  address_normalize (&peer, a->is_ip6);
  /* rfc2661 5.3: zero is never an assigned tunnel id. */
  if (a->local_tunnel_id == 0)
    return VNET_API_ERROR_INVALID_VALUE;
  if (ip46_address_is_zero (&local) || ip46_address_is_zero (&peer))
    return VNET_API_ERROR_INVALID_VALUE;
  if (a->has_control_dscp && a->control_dscp > 63)
    return VNET_API_ERROR_INVALID_VALUE;
  /* A rate and its burst come together or not at all; neither is
   * derived from the other (osvbng ADR 0080 point 3). */
  if ((a->control_rate == 0) != (a->control_burst == 0))
    return VNET_API_ERROR_INVALID_VALUE;
  fib_index = fib_table_find (a->is_ip6 ? FIB_PROTOCOL_IP6 : FIB_PROTOCOL_IP4,
			      a->vrf_id);
  if (fib_index == ~0)
    return VNET_API_ERROR_NO_SUCH_FIB;

  if (!tunnel_lookup (fib_index, &local, a->is_ip6, a->local_tunnel_id, &index))
    {
      t = pool_elt_at_index (lm->tunnels, index);
      if (!ip46_address_is_equal (&t->peer, &peer))
	return VNET_API_ERROR_ENTRY_ALREADY_EXISTS;
      tunnel_set (t, a);
      *tunnel_index = index;
      return 0;
    }
  if (pool_elts (lm->tunnels) >= lm->max_tunnels)
    return VNET_API_ERROR_LIMIT_EXCEEDED;

  pool_get_aligned_zero (lm->tunnels, t, CLIB_CACHE_LINE_BYTES);
  index = t - lm->tunnels;
  t->local = local;
  t->peer = peer;
  t->fib_index = fib_index;
  t->local_tunnel_id = a->local_tunnel_id;
  t->flags = a->is_ip6 ? BNG_L2TP_T_IP6 : 0;
  t->control_owner = control_owner (index);
  tunnel_set (t, a);
  card_address (&local, a->is_ip6, 1);

  for (int c = 0; c < BNG_L2TP_TUNNEL_N_COUNTERS; c++)
    {
      vlib_validate_simple_counter (&lm->tunnel_counters[c], index);
      vlib_zero_simple_counter (&lm->tunnel_counters[c], index);
    }

  /* The route to the peer, tracked: the tunnel becomes a child of the
   * entry and is walked back to whenever its forwarding changes. */
  fib_node_init (&t->node, lm->fib_node_type);
  pfx.fp_proto = a->is_ip6 ? FIB_PROTOCOL_IP6 : FIB_PROTOCOL_IP4;
  pfx.fp_len = a->is_ip6 ? 128 : 32;
  pfx.fp_addr = peer;
  t->fib_entry_index =
    fib_entry_track (fib_index, &pfx, lm->fib_node_type, index, &t->sibling);
  tunnel_restack (t);

  /* Found last: a control message for it is redirected from here on. */
  bng_l2tp_make_key (&kv, &local, fib_index, a->is_ip6,
		     clib_host_to_net_u16 (a->local_tunnel_id), 0);
  kv.value = index;
  clib_bihash_add_del_32_8 (&lm->table, &kv, 1);
  *tunnel_index = index;
  return 0;
}

/*
 * Idempotent: deleting a tunnel that is not programmed succeeds. One
 * that still holds sessions is refused: the sessions are the caller's
 * to delete, one call each, and a walk of up to 65535 here would hold
 * the barrier for all of them.
 */
int
bng_l2tp_tunnel_del (u32 vrf_id, const ip46_address_t *local_in, u8 is_ip6,
		     u16 local_tunnel_id)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  bng_l2tp_tunnel_t *t;
  ip46_address_t local = *local_in;
  clib_bihash_kv_32_8_t kv;
  u32 fib_index, index;

  address_normalize (&local, is_ip6);
  fib_index =
    fib_table_find (is_ip6 ? FIB_PROTOCOL_IP6 : FIB_PROTOCOL_IP4, vrf_id);
  if (fib_index == ~0 ||
      tunnel_lookup (fib_index, &local, is_ip6, local_tunnel_id, &index))
    return 0;
  t = pool_elt_at_index (lm->tunnels, index);
  if (t->n_sessions)
    return VNET_API_ERROR_INSTANCE_IN_USE;
  bng_l2tp_make_key (&kv, &local, fib_index, is_ip6,
		     clib_host_to_net_u16 (local_tunnel_id), 0);
  clib_bihash_add_del_32_8 (&lm->table, &kv, 0);
  fib_entry_untrack (t->fib_entry_index, t->sibling);
  dpo_reset (&t->next_dpo);
  fib_node_deinit (&t->node);
  card_address (&local, is_ip6, 0);
  pool_put (lm->tunnels, t);
  return 0;
}

/* ------------------------------------------------------------------ */
/* Circuits: where a message with tunnel id zero is accepted.         */

static int
circuit_lookup (u32 fib_index, const ip46_address_t *local, int is_ip6,
		u32 *index)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  clib_bihash_kv_24_8_t kv;
  bng_l2tp_make_circuit_key (&kv, local, fib_index, is_ip6);
  if (clib_bihash_search_24_8 (&lm->circuit_table, &kv, &kv))
    return VNET_API_ERROR_NO_SUCH_ENTRY;
  *index = (u32) kv.value;
  return 0;
}

/*
 * A circuit is identified by its table and local address; an add
 * naming a programmed one is its new peer list and rate in this one
 * call. The list replaces the old one whole.
 */
int
bng_l2tp_circuit_add (const bng_l2tp_circuit_args_t *a, u32 *circuit_index)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  bng_l2tp_circuit_t *c;
  bng_l2tp_peer_t *peers = 0, *p;
  ip46_address_t local = a->local;
  clib_bihash_kv_24_8_t kv;
  u32 fib_index, index;
  u32 had_rate = 0;

  address_normalize (&local, a->is_ip6);
  if (ip46_address_is_zero (&local))
    return VNET_API_ERROR_INVALID_VALUE;
  if (vec_len (a->peers) > BNG_L2TP_MAX_PEERS)
    return VNET_API_ERROR_INVALID_VALUE;
  if ((a->setup_rate == 0) != (a->setup_burst == 0))
    return VNET_API_ERROR_INVALID_VALUE;
  vec_foreach (p, a->peers)
    if (p->len > (a->is_ip6 ? 128 : 32))
      return VNET_API_ERROR_INVALID_VALUE;
  fib_index = fib_table_find (a->is_ip6 ? FIB_PROTOCOL_IP6 : FIB_PROTOCOL_IP4,
			      a->vrf_id);
  if (fib_index == ~0)
    return VNET_API_ERROR_NO_SUCH_FIB;

  /* The list as the input compares it: an IPv4 prefix in the IPv6
   * form of its address (the union's last four octets, 96 bits ahead),
   * host bits clear. */
  vec_foreach (p, a->peers)
    {
      bng_l2tp_peer_t n = *p;
      ip6_address_t mask;
      address_normalize (&n.address, a->is_ip6);
      if (!a->is_ip6)
	n.len += 96;
      ip6_address_mask_from_width (&mask, n.len);
      ip6_address_mask (&n.address.ip6, &mask);
      vec_add1 (peers, n);
    }

  if (!circuit_lookup (fib_index, &local, a->is_ip6, &index))
    {
      c = pool_elt_at_index (lm->circuits, index);
      vec_free (c->peers);
      had_rate = c->setup_rate;
    }
  else
    {
      pool_get_aligned_zero (lm->circuits, c, CLIB_CACHE_LINE_BYTES);
      index = c - lm->circuits;
      c->local = local;
      c->fib_index = fib_index;
      c->is_ip6 = a->is_ip6;
      c->control_owner = control_owner (index);
      card_address (&local, a->is_ip6, 1);
      for (int k = 0; k < BNG_L2TP_CIRCUIT_N_COUNTERS; k++)
	{
	  vlib_validate_simple_counter (&lm->circuit_counters[k], index);
	  vlib_zero_simple_counter (&lm->circuit_counters[k], index);
	}
      bng_l2tp_make_circuit_key (&kv, &local, fib_index, a->is_ip6);
      kv.value = index;
      clib_bihash_add_del_24_8 (&lm->circuit_table, &kv, 1);
    }
  c->peers = peers;
  if (a->setup_rate && !had_rate)
    {
      c->tokens = a->setup_burst;
      c->last_update = vlib_time_now (lm->vlib_main);
    }
  c->setup_rate = a->setup_rate;
  c->setup_burst = a->setup_burst;
  c->rate = a->setup_rate;
  c->burst = a->setup_burst;
  if (c->tokens > c->burst)
    c->tokens = c->burst;
  c->has_bucket = a->setup_rate != 0;
  *circuit_index = index;
  return 0;
}

int
bng_l2tp_circuit_del (u32 vrf_id, const ip46_address_t *local_in, u8 is_ip6)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  bng_l2tp_circuit_t *c;
  ip46_address_t local = *local_in;
  clib_bihash_kv_24_8_t kv;
  u32 fib_index, index;

  address_normalize (&local, is_ip6);
  fib_index =
    fib_table_find (is_ip6 ? FIB_PROTOCOL_IP6 : FIB_PROTOCOL_IP4, vrf_id);
  if (fib_index == ~0 || circuit_lookup (fib_index, &local, is_ip6, &index))
    return 0;
  c = pool_elt_at_index (lm->circuits, index);
  bng_l2tp_make_circuit_key (&kv, &local, fib_index, is_ip6);
  clib_bihash_add_del_24_8 (&lm->circuit_table, &kv, 0);
  vec_free (c->peers);
  card_address (&local, is_ip6, 0);
  pool_put (lm->circuits, c);
  return 0;
}

/* ------------------------------------------------------------------ */
/* Groups: the echo offload's backup gate, as bng_pppoe keeps it.     */

/* Interned by name, never freed: a control plane names a few thousand
 * over a VPP's life, and the index is what a session carries. */
u16
bng_l2tp_group_index (const u8 *name)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  uword *p;
  u16 index;
  if (!name || !name[0])
    return BNG_L2TP_NO_GROUP;
  p = hash_get_mem (lm->group_by_name, name);
  if (p)
    return p[0];
  index = vec_len (lm->group_names);
  vec_add1 (lm->group_names, format (0, "%s%c", name, 0));
  hash_set_mem (lm->group_by_name, lm->group_names[index], index);
  vec_validate_init_empty (lm->sessions_by_group, index, 0);
  /* Workers read the bitmap per echo; it grows under the barrier. */
  vlib_worker_thread_barrier_sync (lm->vlib_main);
  lm->backup_by_group = clib_bitmap_set (lm->backup_by_group, index, 0);
  vlib_worker_thread_barrier_release (lm->vlib_main);
  return index;
}

const u8 *
bng_l2tp_group_name (u16 group)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  if (group == BNG_L2TP_NO_GROUP || group >= vec_len (lm->group_names))
    return (const u8 *) "";
  return lm->group_names[group];
}

static void
group_count (u16 group, int delta)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  if (group == BNG_L2TP_NO_GROUP)
    return;
  vec_validate_init_empty (lm->sessions_by_group, group, 0);
  lm->sessions_by_group[group] += delta;
}

/*
 * Sessions of a backup group generate no Echo-Request and drop a
 * received one (TR-459 R-108, 4.4.1: a backup implements everything
 * but the offloaded control messaging). Forwarding is not gated (osvbng
 * ADR 0079 point 13). A group leaving backup restarts each session's
 * stint from zero in the echo process; nothing is announced, since a
 * tunnel has no MAC to move: the group's address moves by its route.
 */
int
bng_l2tp_group_set_backup (const u8 *name, u8 backup)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  u16 group = bng_l2tp_group_index (name);
  int was_backup;
  if (group == BNG_L2TP_NO_GROUP)
    return VNET_API_ERROR_INVALID_VALUE;
  was_backup = clib_bitmap_get (lm->backup_by_group, group);
  vlib_worker_thread_barrier_sync (lm->vlib_main);
  lm->backup_by_group = clib_bitmap_set (lm->backup_by_group, group, backup != 0);
  vlib_worker_thread_barrier_release (lm->vlib_main);
  if (was_backup && !backup)
    vlib_process_signal_event (lm->vlib_main,
			       bng_l2tp_echo_process_node.index,
			       BNG_L2TP_ECHO_EVENT_ACTIVATE, group);
  return 0;
}

/* ------------------------------------------------------------------ */
/* An LNS session's routes: bng_pppoe's rules on this plugin's DPO.   */

static void
slaac_address (const bng_l2tp_session_t *sess, ip6_address_t *a)
{
  a->as_u64[0] = sess->slaac_prefix;
  a->as_u64[1] = 0;
}

static void
prefix_truncate (ip6_address_t *a, u8 len)
{
  ip6_address_t mask;
  ip6_address_mask_from_width (&mask, len);
  ip6_address_mask (a, &mask);
}

static void
session_route (u32 fib_index, const fib_prefix_t *pfx, u32 session_index,
	       int is_add)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  if (is_add)
    {
      dpo_id_t dpo = DPO_INVALID;
      dpo_set (&dpo, lm->dpo_type, fib_proto_to_dpo (pfx->fp_proto),
	       session_index);
      fib_table_entry_special_dpo_add (fib_index, pfx, lm->fib_src,
				       FIB_ENTRY_FLAG_NONE, &dpo);
      dpo_reset (&dpo);
    }
  else
    fib_table_entry_special_remove (fib_index, pfx, lm->fib_src);
}

/* The host route of the IPv4 address, and the SLAAC /64, the delegated
 * prefix and the IA_NA /128: the peer is the next hop of each. */
static void
own_routes (bng_l2tp_session_t *sess, u32 session_index, int is_add)
{
  fib_prefix_t pfx = { 0 };
  if (sess->client_ip4)
    {
      pfx.fp_proto = FIB_PROTOCOL_IP4;
      pfx.fp_len = 32;
      pfx.fp_addr.ip4.as_u32 = sess->client_ip4;
      session_route (sess->decap_fib_index, &pfx, session_index, is_add);
    }
  clib_memset (&pfx, 0, sizeof (pfx));
  pfx.fp_proto = FIB_PROTOCOL_IP6;
  if (sess->slaac_prefix)
    {
      slaac_address (sess, &pfx.fp_addr.ip6);
      pfx.fp_len = 64;
      session_route (sess->decap_fib_index6, &pfx, session_index, is_add);
    }
  if (sess->delegated_len)
    {
      pfx.fp_addr.ip6 = sess->delegated_prefix;
      pfx.fp_len = sess->delegated_len;
      session_route (sess->decap_fib_index6, &pfx, session_index, is_add);
    }
  if (!ip6_address_is_unspecified (&sess->client_ip6))
    {
      pfx.fp_addr.ip6 = sess->client_ip6;
      pfx.fp_len = 128;
      session_route (sess->decap_fib_index6, &pfx, session_index, is_add);
    }
}

/*
 * The framed routes of a session (RADIUS Framed-Route and
 * Framed-IPv6-Route, rfc2865 5.22 and rfc3162 2.5): each one more
 * entry to the session's DPO in its family's table, admitted as an
 * upstream source by a lookup when the source is not the session's
 * own. The owner hash keys (table, prefix) to the session so a prefix
 * two sessions claim refuses the second. Main thread only.
 */
typedef struct
{
  u32 fib_index;
  fib_prefix_t pfx;
} framed_key_t;

static u32
framed_fib_index (const bng_l2tp_session_t *sess, const fib_prefix_t *pfx)
{
  return pfx->fp_proto == FIB_PROTOCOL_IP4 ? sess->decap_fib_index :
					     sess->decap_fib_index6;
}

/* A framed prefix equal to one of the session's own routes is that
 * route (rfc3162 2.3) and installs nothing. */
static int
own_route (const bng_l2tp_session_t *sess, const fib_prefix_t *pfx)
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
framed_route (bng_l2tp_session_t *sess, u32 session_index,
	      const fib_prefix_t *pfx, int is_add)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  framed_key_t key;

  if (own_route (sess, pfx))
    return;
  /* The key is hashed whole, padding included. */
  clib_memset (&key, 0, sizeof (key));
  key.fib_index = framed_fib_index (sess, pfx);
  key.pfx = *pfx;
  session_route (key.fib_index, pfx, session_index, is_add);
  if (is_add)
    hash_set_mem_alloc (&lm->framed_owner, &key, session_index);
  else
    hash_unset_mem_free (&lm->framed_owner, &key);
}

static void
framed_routes (bng_l2tp_session_t *sess, u32 session_index, int is_add)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  fib_prefix_t *p;
  if (session_index >= vec_len (lm->framed_by_session))
    return;
  vec_foreach (p, lm->framed_by_session[session_index])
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

static int
framed_held_elsewhere (const bng_l2tp_session_t *want, u32 session_index,
		       const fib_prefix_t *list)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  const fib_prefix_t *p;
  vec_foreach (p, list)
    {
      framed_key_t key;
      uword *owner;
      if (own_route (want, p))
	continue;
      clib_memset (&key, 0, sizeof (key));
      key.fib_index = framed_fib_index (want, p);
      key.pfx = *p;
      owner = hash_get_mem (lm->framed_owner, &key);
      if (owner && *owner != session_index)
	return 1;
    }
  return 0;
}

/* The stored list becomes want; the routes the two lists disagree on
 * leave or arrive, the rest are untouched. */
static void
framed_set (bng_l2tp_session_t *sess, u32 session_index,
	    const fib_prefix_t *want)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  fib_prefix_t *cur, *p;

  vec_validate_init_empty (lm->framed_by_session, session_index, 0);
  cur = lm->framed_by_session[session_index];
  vec_foreach (p, cur)
    if (!framed_in (want, p))
      framed_route (sess, session_index, p, 0);
  vec_foreach (p, (fib_prefix_t *) want)
    if (!framed_in (cur, p))
      framed_route (sess, session_index, p, 1);
  vec_free (cur);
  lm->framed_by_session[session_index] = vec_dup ((fib_prefix_t *) want);
}

static void
framed_store (u32 session_index, const fib_prefix_t *want)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  vec_validate_init_empty (lm->framed_by_session, session_index, 0);
  vec_free (lm->framed_by_session[session_index]);
  lm->framed_by_session[session_index] = vec_dup ((fib_prefix_t *) want);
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
bng_l2tp_session_framed_routes (u32 session_index)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  if (session_index >= vec_len (lm->framed_by_session))
    return NULL;
  return lm->framed_by_session[session_index];
}

int
bng_l2tp_framed_normalize (fib_prefix_t *pfx)
{
  if (pfx->fp_proto == FIB_PROTOCOL_IP4)
    {
      if (pfx->fp_len > 32)
	return VNET_API_ERROR_INVALID_VALUE;
      pfx->fp_addr.ip4.as_u32 &= ip4_main.fib_masks[pfx->fp_len];
      ip46_address_mask_ip4 (&pfx->fp_addr);
      return 0;
    }
  if (pfx->fp_len > 128)
    return VNET_API_ERROR_INVALID_VALUE;
  prefix_truncate (&pfx->fp_addr.ip6, pfx->fp_len);
  return 0;
}

/* ------------------------------------------------------------------ */
/* Sessions.                                                          */

static int
session_lookup (const bng_l2tp_tunnel_t *t, u16 local_session_id, u32 *index)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  clib_bihash_kv_32_8_t kv;
  bng_l2tp_make_key (&kv, &t->local, t->fib_index,
		     t->flags & BNG_L2TP_T_IP6,
		     clib_host_to_net_u16 (t->local_tunnel_id),
		     clib_host_to_net_u16 (local_session_id));
  if (clib_bihash_search_32_8 (&lm->table, &kv, &kv))
    return VNET_API_ERROR_NO_SUCH_ENTRY;
  *index = (u32) kv.value;
  return 0;
}

static void
echo_timer_stop (u32 index)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  bng_l2tp_echo_t *echo = &lm->echoes[index];
  if (echo->timer_handle != ~0)
    {
      tw_timer_stop_1t_3w_1024sl_ov (&lm->tw, echo->timer_handle);
      echo->timer_handle = ~0;
    }
}

/*
 * A programmed session's new shape, applied in the one handler under
 * the barrier (bng_pppoe's rule, plugins/CLAUDE.md): identical,
 * nothing changes; otherwise the old routes leave and the new arrive
 * on the same index with the lookup key unchanged, so no packet of the
 * session finds it absent and its counters and its Ns run on. The echo
 * offload restarts only when its own parameters change.
 */
static void
session_change (u32 index, const bng_l2tp_session_t *want,
		const bng_l2tp_session_args_t *a)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  bng_l2tp_session_t *sess = pool_elt_at_index (lm->sessions, index);
  bng_l2tp_echo_t *echo = &lm->echoes[index];
  int echo_changed = ((sess->flags ^ want->flags) & BNG_L2TP_S_ECHO) ||
		     echo->interval != a->echo_interval ||
		     echo->max_missed != a->echo_max_missed ||
		     echo->tx_magic != a->tx_magic ||
		     echo->rx_magic != a->rx_magic;
  u32 gone[2] = { sess->policer[0], sess->policer[1] };
  u32 gone_sched = (sess->flags & BNG_L2TP_S_SCHED) ? sess->scheduler :
						      BNG_QOS_NO_SCHED;
  u32 want_sched = (want->flags & BNG_L2TP_S_SCHED) ? want->scheduler :
						      BNG_QOS_NO_SCHED;
  bng_l2tp_session_t same = *want;

  /* What moves no route: the QoS objects, the sequencing flag, the
   * DSCP, the peer's id and the two fields the data path writes. */
  same.policer[0] = gone[0];
  same.policer[1] = gone[1];
  same.scheduler = sess->scheduler;
  same.flags = sess->flags;
  same.tos = sess->tos;
  same.has_dscp = sess->has_dscp;
  same.data_vtf = sess->data_vtf;
  same.peer_session_id = sess->peer_session_id;
  same.peer_sequences = sess->peer_sequences;
  same.ns = sess->ns;
  if (memcmp (sess, &same, sizeof (same)))
    {
      u8 seq = sess->peer_sequences;
      u16 ns = sess->ns;
      framed_routes (sess, index, 0);
      own_routes (sess, index, 0);
      group_count (sess->group, -1);
      clib_memcpy_fast (sess, want, sizeof (*want));
      sess->peer_sequences = seq;
      sess->ns = ns;
      group_count (sess->group, 1);
      own_routes (sess, index, 1);
      framed_store (index, a->framed_routes);
      framed_routes (sess, index, 1);
    }
  else
    {
      sess->policer[0] = want->policer[0];
      sess->policer[1] = want->policer[1];
      sess->scheduler = want->scheduler;
      sess->flags = want->flags;
      sess->tos = want->tos;
      sess->has_dscp = want->has_dscp;
      sess->data_vtf = want->data_vtf;
      sess->peer_session_id = want->peer_session_id;
      framed_set (sess, index, a->framed_routes);
    }
  for (int d = 0; d < 2; d++)
    if (gone[d] != want->policer[d])
      bng_qos_free_of (lm->qos, gone[d]);
  if (gone_sched != want_sched)
    bng_qos_sched_free_of (lm->qos, gone_sched);
  if (!echo_changed)
    return;
  echo_timer_stop (index);
  echo->interval = a->echo_interval;
  echo->max_missed = a->echo_max_missed;
  echo->tx_magic = a->tx_magic;
  echo->rx_magic = a->rx_magic;
  echo->missed = 0;
  echo->timed_out = 0;
  echo->outstanding = 0;
  if (sess->flags & BNG_L2TP_S_ECHO)
    echo->timer_handle =
      tw_timer_start_1t_3w_1024sl_ov (&lm->tw, index, 0, echo->interval);
}

/* The owner seed, bng_pppoe's (osvbng ADR 0062 point 5): the table and
 * IPv4 address when the session has one, so a NAT mapping of that
 * address and this session share a worker; the index otherwise. */
static u32
owner_seed (u32 fib_index, u32 client_ip4, u32 index)
{
  return client_ip4 ? bng_qos_owner_seed (fib_index, client_ip4) : index;
}

/* The owner of a session's per-packet state (osvbng ADR 0079 point 6):
 * bng_qos's rule over every worker, a session inside a tunnel having
 * no access port; without bng_qos the session can still sequence, so
 * the same spread is made here. */
static u16
session_owner (u32 seed)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  u32 n = vlib_num_workers ();
  if (lm->qos)
    return lm->qos->fn.owner (BNG_QOS_NO_CIRCUIT, seed);
  return n ? 1 + seed % n : 0;
}

/*
 * A session is identified by its tunnel and its local session id. An
 * add naming a programmed session is that session's new shape in this
 * one call. A bridged session and a terminated one are different
 * things under one key: an add of the other kind is refused, never a
 * conversion.
 */
int
bng_l2tp_session_add (bng_l2tp_session_args_t *a, u32 *session_index)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  bng_l2tp_session_t *sess, want;
  bng_l2tp_tunnel_t *t;
  bng_l2tp_echo_t *echo;
  clib_bihash_kv_32_8_t kv;
  u32 fib_index = ~0, fib_index6 = ~0, index;
  int rv;
  int has4 = a->client_ip4.as_u32 != 0;
  int has6 = !ip6_address_is_unspecified (&a->slaac_prefix) ||
	     a->delegated_len != 0 ||
	     !ip6_address_is_unspecified (&a->client_ip6);

  if (pool_is_free_index (lm->tunnels, a->tunnel_index))
    return VNET_API_ERROR_NO_SUCH_ENTRY;
  t = pool_elt_at_index (lm->tunnels, a->tunnel_index);
  /* rfc2661 5.3: zero is never an assigned session id. The peer's may
   * be zero only until it is learned, and data needs it, so a session
   * is programmed once both are known. */
  if (a->local_session_id == 0 || a->peer_session_id == 0)
    return VNET_API_ERROR_INVALID_VALUE;
  if (a->has_dscp && a->dscp > 63)
    return VNET_API_ERROR_INVALID_VALUE;

  clib_memset (&want, 0, sizeof (want));
  want.tunnel_index = a->tunnel_index;
  want.local_session_id = a->local_session_id;
  want.peer_session_id = clib_host_to_net_u16 (a->peer_session_id);
  want.tos = a->has_dscp ? a->dscp << 2 : 0;
  want.has_dscp = a->has_dscp != 0;
  want.data_vtf =
    ip6_vtf (a->has_dscp ? a->dscp : 0,
	     flow_label (t->local_tunnel_id, a->local_session_id));
  want.policer[0] = want.policer[1] = BNG_QOS_NO_POLICER;
  want.group = BNG_L2TP_NO_GROUP;
  want.decap_fib_index = want.decap_fib_index6 = ~0;

  if (a->bridged)
    {
      /* The tunnel half of a LAC's session (osvbng ADR 0079 point 5):
       * nothing of a terminated one. Stated and refused, never
       * ignored. Without the arc to the access half there is no bridge
       * to make. */
      if (lm->pppoe_bridge_next_arc == ~0)
	return VNET_API_ERROR_FEATURE_DISABLED;
      if (has4 || has6 || vec_len (a->framed_routes) || a->mss4 || a->mss6 ||
	  a->echo_enabled || a->send_sequence || a->group[0] ||
	  a->policer[0].type != BNG_QOS_POLICER_NONE ||
	  a->policer[1].type != BNG_QOS_POLICER_NONE ||
	  a->scheduler.mode != BNG_QOS_MODE_NONE)
	return VNET_API_ERROR_INVALID_VALUE;
      want.flags = BNG_L2TP_S_BRIDGE;
      want.bridge = a->bridge;
    }
  else
    {
      if (a->ppp_mtu == 0 || a->delegated_len > 128)
	return VNET_API_ERROR_INVALID_VALUE;
      if (a->echo_enabled && (a->echo_interval == 0 || a->echo_max_missed == 0))
	return VNET_API_ERROR_INVALID_VALUE;
      if (vec_len (a->framed_routes) > BNG_L2TP_MAX_FRAMED_ROUTES)
	return VNET_API_ERROR_INVALID_VALUE;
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
      want.flags = (a->echo_enabled ? BNG_L2TP_S_ECHO : 0) |
		   (a->send_sequence ? BNG_L2TP_S_SEQ : 0);
      want.ppp_mtu = a->ppp_mtu;
      want.mss4 = a->mss4;
      want.mss6 = a->mss6;
      want.client_ip4 = a->client_ip4.as_u32;
      want.decap_fib_index = fib_index;
      want.decap_fib_index6 = fib_index6;
      want.slaac_prefix = a->slaac_prefix.as_u64[0];
      want.delegated_prefix = a->delegated_prefix;
      want.delegated_len = a->delegated_len;
      if (want.delegated_len)
	prefix_truncate (&want.delegated_prefix, want.delegated_len);
      want.client_ip6 = a->client_ip6;
      want.group = bng_l2tp_group_index (a->group);
      /* Both policers and the scheduler are checked before any is
       * touched, so a refused add changes nothing. */
      for (int d = 0; d < 2; d++)
	{
	  if (a->policer[d].type == BNG_QOS_POLICER_NONE)
	    continue;
	  if (!lm->qos)
	    return VNET_API_ERROR_FEATURE_DISABLED;
	  if ((rv = lm->qos->fn.policer_check (&a->policer[d])))
	    return rv;
	}
      if (a->scheduler.mode != BNG_QOS_MODE_NONE)
	{
	  if (!lm->qos)
	    return VNET_API_ERROR_FEATURE_DISABLED;
	  if ((rv = lm->qos->fn.sched_check (&a->scheduler)))
	    return rv;
	}
    }

  if (!session_lookup (t, a->local_session_id, &index))
    {
      u32 had_sched;
      sess = pool_elt_at_index (lm->sessions, index);
      if ((sess->flags ^ want.flags) & BNG_L2TP_S_BRIDGE)
	return VNET_API_ERROR_ENTRY_ALREADY_EXISTS;
      if (a->bridged)
	{
	  /* In place: the peer's id, the DSCP, the access half. */
	  sess->peer_session_id = want.peer_session_id;
	  sess->tos = want.tos;
	  sess->has_dscp = want.has_dscp;
	  sess->data_vtf = want.data_vtf;
	  sess->bridge = want.bridge;
	  *session_index = index;
	  return 0;
	}
      if (framed_held_elsewhere (&want, index, a->framed_routes))
	return VNET_API_ERROR_ENTRY_ALREADY_EXISTS;
      /* The owner moves only when the IPv4 address does (bng_pppoe's
       * rule): a new address re-seeds the choice. */
      want.owner = sess->owner;
      if (want.client_ip4 && want.client_ip4 != sess->client_ip4)
	want.owner =
	  session_owner (owner_seed (fib_index, want.client_ip4, index));
      for (int d = 0; d < 2; d++)
	{
	  want.policer[d] = a->policer[d].type == BNG_QOS_POLICER_NONE ?
			      BNG_QOS_NO_POLICER :
			      sess->policer[d];
	  if (a->policer[d].type != BNG_QOS_POLICER_NONE &&
	      (rv = lm->qos->fn.policer_set (&want.policer[d], &a->policer[d])))
	    {
	      if (d == 1 && want.policer[0] != sess->policer[0])
		bng_qos_free_of (lm->qos, want.policer[0]);
	      return rv;
	    }
	}
      had_sched = (sess->flags & BNG_L2TP_S_SCHED) ? sess->scheduler :
						     BNG_QOS_NO_SCHED;
      if (a->scheduler.mode != BNG_QOS_MODE_NONE)
	{
	  want.scheduler = had_sched;
	  if ((rv = lm->qos->fn.sched_set (&want.scheduler, &a->scheduler,
					   want.owner, &lm->tx_counters,
					   &lm->tx6_counters, index,
					   a->ppp_mtu + BNG_L2TP_ENCAP_MAX,
					   BNG_QOS_NO_CIRCUIT)))
	    {
	      for (int d = 0; d < 2; d++)
		if (want.policer[d] != sess->policer[d])
		  bng_qos_free_of (lm->qos, want.policer[d]);
	      return rv;
	    }
	  want.flags |= BNG_L2TP_S_SCHED;
	  if (want.owner != sess->owner && want.scheduler == had_sched)
	    bng_qos_sched_move_of (lm->qos, want.scheduler, want.owner);
	}
      session_change (index, &want, a);
      *session_index = index;
      return 0;
    }

  if (pool_elts (lm->sessions) >= lm->max_sessions)
    return VNET_API_ERROR_LIMIT_EXCEEDED;
  if (!a->bridged)
    {
      if (framed_held_elsewhere (&want, ~0, a->framed_routes))
	return VNET_API_ERROR_ENTRY_ALREADY_EXISTS;
      for (int d = 0; d < 2; d++)
	if (a->policer[d].type != BNG_QOS_POLICER_NONE &&
	    (rv = lm->qos->fn.policer_set (&want.policer[d], &a->policer[d])))
	  {
	    bng_qos_free_of (lm->qos, want.policer[0]);
	    return rv;
	  }
    }

  pool_get_aligned_zero (lm->sessions, sess, CLIB_CACHE_LINE_BYTES);
  index = sess - lm->sessions;
  if (!a->bridged)
    {
      want.owner = session_owner (owner_seed (fib_index, want.client_ip4, index));
      /* The scheduler wants the session's index and owner, so it is
       * made after the entry; the largest packet it can queue is the
       * peer's MRU under everything this plugin prepends. */
      if (a->scheduler.mode != BNG_QOS_MODE_NONE)
	{
	  want.scheduler = BNG_QOS_NO_SCHED;
	  if ((rv = lm->qos->fn.sched_set (&want.scheduler, &a->scheduler,
					   want.owner, &lm->tx_counters,
					   &lm->tx6_counters, index,
					   a->ppp_mtu + BNG_L2TP_ENCAP_MAX,
					   BNG_QOS_NO_CIRCUIT)))
	    {
	      bng_qos_free_of (lm->qos, want.policer[0]);
	      bng_qos_free_of (lm->qos, want.policer[1]);
	      pool_put (lm->sessions, sess);
	      return rv;
	    }
	  want.flags |= BNG_L2TP_S_SCHED;
	}
    }
  clib_memcpy_fast (sess, &want, sizeof (want));
  framed_store (index, a->bridged ? NULL : a->framed_routes);
  group_count (sess->group, 1);
  t->n_sessions++;
  if (lm->card_call)
    lm->card_call (&t->local, (t->flags & BNG_L2TP_T_IP6) != 0,
		   a->local_session_id, 1);

  vec_validate_aligned (lm->echoes, index, CLIB_CACHE_LINE_BYTES);
  echo = &lm->echoes[index];
  clib_memset (echo, 0, sizeof (*echo));
  echo->interval = a->echo_interval;
  echo->max_missed = a->echo_max_missed;
  echo->tx_magic = a->tx_magic;
  echo->rx_magic = a->rx_magic;
  echo->timer_handle = ~0;

  vlib_validate_combined_counter (&lm->rx_counters, index);
  vlib_validate_combined_counter (&lm->tx_counters, index);
  vlib_validate_combined_counter (&lm->rx6_counters, index);
  vlib_validate_combined_counter (&lm->tx6_counters, index);
  vlib_zero_combined_counter (&lm->rx_counters, index);
  vlib_zero_combined_counter (&lm->tx_counters, index);
  vlib_zero_combined_counter (&lm->rx6_counters, index);
  vlib_zero_combined_counter (&lm->tx6_counters, index);

  bng_l2tp_make_key (&kv, &t->local, t->fib_index, t->flags & BNG_L2TP_T_IP6,
		     clib_host_to_net_u16 (t->local_tunnel_id),
		     clib_host_to_net_u16 (a->local_session_id));
  kv.value = index;
  clib_bihash_add_del_32_8 (&lm->table, &kv, 1);
  own_routes (sess, index, 1);
  framed_routes (sess, index, 1);

  /* The first Echo-Request leaves one interval after the install. */
  if (sess->flags & BNG_L2TP_S_ECHO)
    echo->timer_handle =
      tw_timer_start_1t_3w_1024sl_ov (&lm->tw, index, 0, echo->interval);

  *session_index = index;
  return 0;
}

/* Idempotent like the add: a session, or a tunnel, that is not there
 * leaves what the caller asked for. */
int
bng_l2tp_session_del (u32 tunnel_index, u16 local_session_id)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  bng_l2tp_session_t *sess;
  bng_l2tp_tunnel_t *t;
  clib_bihash_kv_32_8_t kv;
  u32 index;

  if (pool_is_free_index (lm->tunnels, tunnel_index))
    return 0;
  t = pool_elt_at_index (lm->tunnels, tunnel_index);
  if (session_lookup (t, local_session_id, &index))
    return 0;
  sess = pool_elt_at_index (lm->sessions, index);

  echo_timer_stop (index);
  /* No new lookups find it, then the routes, then the entry. */
  bng_l2tp_make_key (&kv, &t->local, t->fib_index, t->flags & BNG_L2TP_T_IP6,
		     clib_host_to_net_u16 (t->local_tunnel_id),
		     clib_host_to_net_u16 (local_session_id));
  clib_bihash_add_del_32_8 (&lm->table, &kv, 0);
  framed_routes (sess, index, 0);
  framed_store (index, NULL);
  own_routes (sess, index, 0);
  group_count (sess->group, -1);
  bng_qos_free_of (lm->qos, sess->policer[BNG_QOS_UP]);
  bng_qos_free_of (lm->qos, sess->policer[BNG_QOS_DOWN]);
  if (sess->flags & BNG_L2TP_S_SCHED)
    bng_qos_sched_free_of (lm->qos, sess->scheduler);
  t->n_sessions--;
  if (lm->card_call)
    lm->card_call (&t->local, (t->flags & BNG_L2TP_T_IP6) != 0,
		   local_session_id, 0);
  /* The slot no longer says "bridged": the bridge node tests the flag
   * of whatever index it is handed, and one that outlived its session
   * must fail there. */
  sess->flags = 0;
  pool_put (lm->sessions, sess);
  return 0;
}

/* ------------------------------------------------------------------ */

static clib_error_t *
bng_l2tp_config (vlib_main_t *vm, unformat_input_t *input)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "max-sessions %u", &lm->max_sessions))
	;
      else if (unformat (input, "max-tunnels %u", &lm->max_tunnels))
	;
      else
	return clib_error_return (0, "unknown input '%U'",
				  format_unformat_error, input);
    }
  return 0;
}

VLIB_CONFIG_FUNCTION (bng_l2tp_config, "bng_l2tp");

static clib_error_t *
bng_l2tp_init (vlib_main_t *vm)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  static const char *tunnel_names[] = {
#define _(f, n, d) "bng-l2tp-tunnel-" n,
    foreach_bng_l2tp_tunnel_counter
#undef _
  };
  static const char *circuit_names[] = {
#define _(f, n, d) "bng-l2tp-circuit-" n,
    foreach_bng_l2tp_circuit_counter
#undef _
  };

  lm->vlib_main = vm;
  lm->vnet_main = vnet_get_main ();
  lm->log_class = vlib_log_register_class ("bng_l2tp", 0);
  if (lm->max_sessions == 0)
    lm->max_sessions = 65536;
  if (lm->max_tunnels == 0)
    lm->max_tunnels = 4096;
  lm->punt_next_arc = ~0;
  lm->pppoe_bridge_next_arc = ~0;
  lm->rs_next_arc = ~0;

  /* One entry per session and per tunnel; buckets at a quarter keep
   * the chains short, as bng_pppoe sizes its table. */
  clib_bihash_init_32_8 (&lm->table, "bng_l2tp tunnels and sessions",
			 clib_max ((lm->max_sessions + lm->max_tunnels) / 4, 1024),
			 clib_max ((u64) (lm->max_sessions + lm->max_tunnels) * 256,
				   16 << 20));
  /* A circuit per tunnel group: a small table. */
  clib_bihash_init_24_8 (&lm->circuit_table, "bng_l2tp circuits", 256, 1 << 20);

  lm->dpo_type = dpo_register_new_type (&bng_l2tp_dpo_vft, bng_l2tp_dpo_nodes);
  lm->fib_src = fib_source_allocate ("bng-l2tp", FIB_SOURCE_PRIORITY_HI,
				     FIB_SOURCE_BH_SIMPLE);
  lm->fib_node_type =
    fib_node_register_new_type ("bng-l2tp-tunnel", &bng_l2tp_fib_vft);
  lm->framed_owner = hash_create_mem (0, sizeof (framed_key_t), sizeof (uword));
  lm->group_by_name = hash_create_string (0, sizeof (uword));
  lm->rx_counters.name = "bng-l2tp-rx";
  lm->tx_counters.name = "bng-l2tp-tx";
  lm->rx6_counters.name = "bng-l2tp-rx6";
  lm->tx6_counters.name = "bng-l2tp-tx6";
  for (int c = 0; c < BNG_L2TP_TUNNEL_N_COUNTERS; c++)
    lm->tunnel_counters[c].name = (char *) tunnel_names[c];
  for (int c = 0; c < BNG_L2TP_CIRCUIT_N_COUNTERS; c++)
    lm->circuit_counters[c].name = (char *) circuit_names[c];
  lm->qos = bng_qos_get_main ();
  lm->cp_encap_node_index = bng_l2tp_cp_encap_node.index;

  tw_timer_wheel_init_1t_3w_1024sl_ov (&lm->tw, NULL, 1.0, ~0);

  /*
   * The one input on UDP 1701, both families (osvbng ADR 0079 point 1).
   * Registered here, before any worker exists, and never again: the
   * registration can reallocate the port table the workers read
   * (plugins/CLAUDE.md). It enables nothing: a packet that finds no
   * tunnel and no circuit is dropped and counted by the node.
   */
  udp_register_dst_port (vm, BNG_L2TP_UDP_PORT, bng_l2tp_input4_node.index, 1);
  udp_register_dst_port (vm, BNG_L2TP_UDP_PORT, bng_l2tp_input6_node.index, 0);
  return 0;
}

VLIB_INIT_FUNCTION (bng_l2tp_init) = {
  .runs_after = VLIB_INITS ("udp_local_init"),
};

/* The sibling plugins have registered their nodes by now, if loaded,
 * and the workers exist. */
static clib_error_t *
bng_l2tp_main_loop_enter (vlib_main_t *vm)
{
  bng_l2tp_main_t *lm = &bng_l2tp_main;
  vlib_node_t *n;

  /* An arc added to bng-l2tp-input4 exists in its sibling for IPv6 at
   * the same index. */
  n = vlib_get_node_by_name (vm, (u8 *) "bng-punt-shm-tx");
  if (n)
    lm->punt_next_arc =
      vlib_node_add_next (vm, bng_l2tp_input4_node.index, n->index);
  else
    vlib_log_warn (lm->log_class,
		   "bng_punt is not loaded: L2TP control and PPP control drop");
  n = vlib_get_node_by_name (vm, (u8 *) "bng-pppoe-bridge-encap");
  if (n)
    lm->pppoe_bridge_next_arc =
      vlib_node_add_next (vm, bng_l2tp_input4_node.index, n->index);
  /* Without bng_srg nothing advertises on a session, so its Router
   * Solicitation has no answer to wait for: dropped and counted. */
  n = vlib_get_node_by_name (vm, (u8 *) "bng-srg-l2tp-rs");
  if (n)
    lm->rs_next_arc =
      vlib_node_add_next (vm, bng_l2tp_input4_node.index, n->index);

  vec_validate_aligned (lm->per_thread, vlib_get_n_threads () - 1,
			CLIB_CACHE_LINE_BYTES);
  lm->fq_input4 = vlib_frame_queue_main_init (bng_l2tp_input4_node.index, bng_qos_handoff_nelts ());
  lm->fq_input6 = vlib_frame_queue_main_init (bng_l2tp_input6_node.index, bng_qos_handoff_nelts ());
  lm->fq_encap4 = vlib_frame_queue_main_init (bng_l2tp_encap4_node.index, bng_qos_handoff_nelts ());
  lm->fq_encap6 = vlib_frame_queue_main_init (bng_l2tp_encap6_node.index, bng_qos_handoff_nelts ());
  lm->fq_bridge =
    vlib_frame_queue_main_init (bng_l2tp_bridge_encap_node.index, bng_qos_handoff_nelts ());
  lm->fq_cp = vlib_frame_queue_main_init (bng_l2tp_cp_encap_node.index, 0);
  for (u32 i = 1, n = vlib_num_workers (); n && i < BNG_L2TP_N_BUCKETS; i++)
    lm->bucket_thread[i] = 1 + (i - 1) % n;
  for (u32 i = 1 << (BNG_L2TP_BUCKET_SHIFT - 8), n = vlib_num_workers ();
       n && i < ARRAY_LEN (lm->slot_thread); i++)
    lm->slot_thread[i] = 1 + i % n;
  bng_l2tp_spread_enter ();
  lm->card_address[0] =
    vlib_get_plugin_symbol ("dpdk_plugin.so", "dpdk_l2tp_spread_address");
  lm->card_call =
    vlib_get_plugin_symbol ("dpdk_plugin.so", "dpdk_l2tp_spread_call");
  lm->card_offset =
    vlib_get_plugin_symbol ("dpdk_plugin.so", "dpdk_l2tp_spread_offset");
  lm->card_address[1] = vlib_get_plugin_symbol (
    "af_packet_plugin.so", "af_packet_l2tp_spread_address");
  vlib_log_notice (lm->log_class,
		   "ready: up to %u tunnels and %u sessions, qos %s, punt %s, "
		   "lac bridge %s, srg %s",
		   lm->max_tunnels, lm->max_sessions,
		   lm->qos ? "loaded" : "absent",
		   lm->punt_next_arc != ~0 ? "loaded" : "absent",
		   lm->pppoe_bridge_next_arc != ~0 ? "loaded" : "absent",
		   lm->rs_next_arc != ~0 ? "loaded" : "absent");
  return 0;
}

VLIB_MAIN_LOOP_ENTER_FUNCTION (bng_l2tp_main_loop_enter);

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "bng_l2tp: L2TPv2 tunnels and sessions, LAC and LNS",
};
