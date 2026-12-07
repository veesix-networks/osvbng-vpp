/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * bng-srg-backup-gate: a member on which a group is backup sends no
 * frame from the group's virtual MAC (osvbng ADR 0083).
 *
 * TR-459 4.4 has the whole network consider one user plane active for
 * a session at a time, and 4.4.6 gives the group one MAC whichever
 * member is active. A backup member still holds every session (4.4.1)
 * and still receives the downstream the core has not yet moved to the
 * new active member, and a session's rewrite carries the virtual MAC
 * whatever the group's state. Each such frame sent to the access is
 * the MAC seen on the backup's port: a learning access network moves
 * the MAC back there, after the new member's activation announce, and
 * the subscribers' upstream follows it to a member that drops it until
 * the active member next sends something. The responders and the RA
 * sender already hold to "a backup sources nothing from the virtual
 * MAC" one by one; this node holds every other frame to it, whichever
 * plugin built it, where they all leave: the interface output arc.
 *
 * The feature is enabled on a circuit and on its port only while some
 * group of the port is backup and its MAC is not also an active
 * group's there, so a member on which every group is active runs
 * nothing. The set of gated MACs per interface is a small vector the
 * main thread replaces under the barrier on a group's state or
 * membership change (bng_srg_gate_sync).
 *
 * Context B. One load of the interface's vector and the frame's source
 * MAC per packet; counted on the node's per-thread counters.
 */

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/feature/feature.h>
#include <vnet/ethernet/ethernet.h>

#include <bng_srg/bng_srg.h>

typedef struct
{
  u32 sw_if_index;
  u8 src[6];
  u8 dropped;
} bng_srg_gate_trace_t;

static u8 *
format_bng_srg_gate_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  bng_srg_gate_trace_t *t = va_arg (*args, bng_srg_gate_trace_t *);
  s = format (s, "bng-srg-backup-gate sw_if_index %u src %U: %s",
	      t->sw_if_index, format_mac_address, t->src,
	      t->dropped ? "dropped, a backup group's virtual MAC" : "passed");
  return s;
}

#define foreach_bng_srg_gate_error                                            \
  _ (PASSED, passed, INFO, "frames passed")                                   \
  _ (DROPPED, dropped, ERROR,                                                 \
     "dropped, sourced from the virtual MAC of a group that is backup here")

typedef enum
{
#define _(f, n, s, d) BNG_SRG_GATE_ERROR_##f,
  foreach_bng_srg_gate_error
#undef _
    BNG_SRG_GATE_N_ERROR,
} bng_srg_gate_error_t;

static vlib_error_desc_t bng_srg_gate_error_counters[] = {
#define _(f, n, s, d) { #n, d, VL_COUNTER_SEVERITY_##s },
  foreach_bng_srg_gate_error
#undef _
};

typedef enum
{
  BNG_SRG_GATE_NEXT_DROP,
  BNG_SRG_GATE_N_NEXT,
} bng_srg_gate_next_t;

/* A MAC as the gate compares it: its six bytes in a u64, the rest
 * zero, the same on either byte order. */
static_always_inline u64
gate_mac (const u8 *mac)
{
  u64 k = 0;
  clib_memcpy_fast (&k, mac, 6);
  return k;
}

VLIB_NODE_FN (bng_srg_gate_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  bng_srg_main_t *sm = &bng_srg_main;
  u32 n_left_from, *from, *to_next, next_index;
  u32 dropped = 0;

  from = vlib_frame_vector_args (frame);
  n_left_from = frame->n_vectors;
  next_index = node->cached_next_index;

  while (n_left_from > 0)
    {
      u32 n_left_to_next;
      vlib_get_next_frame (vm, node, next_index, to_next, n_left_to_next);
      while (n_left_from > 0 && n_left_to_next > 0)
	{
	  u32 bi0 = from[0];
	  vlib_buffer_t *b0 = vlib_get_buffer (vm, bi0);
	  ethernet_header_t *eth0 = vlib_buffer_get_current (b0);
	  u32 sw_if_index0 = vnet_buffer (b0)->sw_if_index[VLIB_TX];
	  u32 next0;
	  u64 src0 = gate_mac (eth0->src_address);
	  u8 drop0 = 0;

	  if (PREDICT_TRUE (n_left_from >= 2))
	    vlib_prefetch_buffer_header (vlib_get_buffer (vm, from[1]), LOAD);

	  from += 1;
	  n_left_from -= 1;
	  to_next[0] = bi0;
	  to_next += 1;
	  n_left_to_next -= 1;

	  /* The feature is enabled only on an interface whose vector the
	   * main thread sized; the bound is for the interface whose
	   * feature is still being switched off. */
	  if (PREDICT_TRUE (sw_if_index0 < vec_len (sm->gate_macs)))
	    {
	      const u64 *macs0 = sm->gate_macs[sw_if_index0];
	      for (u32 i = 0; i < vec_len (macs0); i++)
		drop0 |= macs0[i] == src0;
	    }

	  if (PREDICT_FALSE (drop0))
	    {
	      b0->error = node->errors[BNG_SRG_GATE_ERROR_DROPPED];
	      next0 = BNG_SRG_GATE_NEXT_DROP;
	      dropped++;
	    }
	  else
	    vnet_feature_next (&next0, b0);

	  if (PREDICT_FALSE ((node->flags & VLIB_NODE_FLAG_TRACE) &&
			     (b0->flags & VLIB_BUFFER_IS_TRACED)))
	    {
	      bng_srg_gate_trace_t *t =
		vlib_add_trace (vm, node, b0, sizeof (*t));
	      t->sw_if_index = sw_if_index0;
	      clib_memcpy_fast (t->src, eth0->src_address, 6);
	      t->dropped = drop0;
	    }

	  vlib_validate_buffer_enqueue_x1 (vm, node, next_index, to_next,
					   n_left_to_next, bi0, next0);
	}
      vlib_put_next_frame (vm, node, next_index, n_left_to_next);
    }

  vlib_node_increment_counter (vm, node->node_index,
			       BNG_SRG_GATE_ERROR_DROPPED, dropped);
  vlib_node_increment_counter (vm, node->node_index, BNG_SRG_GATE_ERROR_PASSED,
			       frame->n_vectors - dropped);
  return frame->n_vectors;
}

VLIB_REGISTER_NODE (bng_srg_gate_node) = {
  .name = "bng-srg-backup-gate",
  .vector_size = sizeof (u32),
  .format_trace = format_bng_srg_gate_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = BNG_SRG_GATE_N_ERROR,
  .error_counters = bng_srg_gate_error_counters,
  .n_next_nodes = BNG_SRG_GATE_N_NEXT,
  .next_nodes = {
    [BNG_SRG_GATE_NEXT_DROP] = "error-drop",
  },
};

/* On the interface output arc, where every plugin's finished frame
 * leaves; enabled per interface by bng_srg_gate_sync. */
VNET_FEATURE_INIT (bng_srg_gate_feat, static) = {
  .arc_name = "interface-output",
  .node_name = "bng-srg-backup-gate",
  .runs_before = VNET_FEATURES ("interface-output-arc-end"),
};

/* The MACs gated on a port: every group with a circuit on it that is
 * backup, less a MAC the port still holds for an active group (groups
 * may share a MAC, TR-459 4.4.6, and the port's reference count is
 * what says an active one uses it). The port's member circuits are
 * appended to circuits. */
static u64 *
port_gated_macs (bng_srg_main_t *sm, u32 hw_if_index, u32 **circuits)
{
  vnet_main_t *vnm = sm->vnet_main;
  u64 *macs = 0;
  bng_srg_t *srg;

  pool_foreach (srg, sm->srgs)
    {
      int on_port = 0;
      for (u32 i = 0; i < vec_len (srg->sw_if_indices); i++)
	{
	  u32 sw = srg->sw_if_indices[i];
	  if (!vnet_sw_interface_is_valid (vnm, sw) ||
	      vnet_get_sup_hw_interface (vnm, sw)->hw_if_index != hw_if_index)
	    continue;
	  on_port = 1;
	  vec_add1 (*circuits, sw);
	}
      if (!on_port || srg->is_active)
	continue;
      bng_srg_hw_mac_key_t key;
      clib_memset (&key, 0, sizeof (key));
      key.hw_if_index = hw_if_index;
      clib_memcpy (key.mac, srg->virtual_mac.bytes, 6);
      if (mhash_get (&sm->hw_mac_refcount, &key))
	continue;
      u64 mac = gate_mac (srg->virtual_mac.bytes);
      if (vec_search (macs, mac) == ~0)
	vec_add1 (macs, mac);
    }
  return macs;
}

/* One interface's vector replaced and its feature following whether it
 * holds anything. Under the barrier. */
static void
gate_set (bng_srg_main_t *sm, u32 sw_if_index, const u64 *macs)
{
  vec_validate_init_empty (sm->gate_macs, sw_if_index, 0);
  int had = vec_len (sm->gate_macs[sw_if_index]) > 0;
  int want = vec_len (macs) > 0;

  vec_reset_length (sm->gate_macs[sw_if_index]);
  vec_append (sm->gate_macs[sw_if_index], macs);
  if (had != want && vnet_sw_interface_is_valid (sm->vnet_main, sw_if_index))
    vnet_feature_enable_disable ("interface-output", "bng-srg-backup-gate",
				 sw_if_index, want, 0, 0);
}

void
bng_srg_gate_sync (const u32 *sw_if_indices, u32 count)
{
  bng_srg_main_t *sm = &bng_srg_main;
  vnet_main_t *vnm = sm->vnet_main;
  u32 *ports = 0;
  /* What each interface is to hold, by sw_if_index: an interface named
   * here that no port's pass reaches (a circuit that left its last
   * group) ends empty. */
  uword *want = hash_create (0, sizeof (uword));
  u64 **sets = 0;
  hash_pair_t *hp;

  for (u32 i = 0; i < count; i++)
    {
      u32 sw = sw_if_indices[i];
      if (!vnet_sw_interface_is_valid (vnm, sw))
	continue;
      hash_set (want, sw, ~0);
      u32 hw_if_index = vnet_get_sup_hw_interface (vnm, sw)->hw_if_index;
      if (vec_search (ports, hw_if_index) == ~0)
	vec_add1 (ports, hw_if_index);
    }
  for (u32 p = 0; p < vec_len (ports); p++)
    {
      u32 *circuits = 0;
      u64 *macs = port_gated_macs (sm, ports[p], &circuits);
      u32 set = vec_len (sets);
      vec_add1 (sets, macs);
      /* A session frame leaves on the port with its tags in the
       * rewrite, a routed one on the circuit: both are gated. */
      hash_set (want, vnet_get_hw_interface (vnm, ports[p])->sw_if_index, set);
      for (u32 i = 0; i < vec_len (circuits); i++)
	hash_set (want, circuits[i], set);
      vec_free (circuits);
    }

  /* Workers load an interface's vector per packet. */
  vlib_worker_thread_barrier_sync (sm->vlib_main);
  hash_foreach_pair (hp, want, ({
		       gate_set (sm, hp->key,
				 hp->value[0] == ~0 ? 0 : sets[hp->value[0]]);
		     }));
  vlib_worker_thread_barrier_release (sm->vlib_main);

  for (u32 i = 0; i < vec_len (sets); i++)
    vec_free (sets[i]);
  vec_free (sets);
  vec_free (ports);
  hash_free (want);
}

/* One line per gated interface with the MACs it sends nothing from. */
static clib_error_t *
show_bng_srg_gate_command_fn (vlib_main_t *vm, unformat_input_t *input,
			      vlib_cli_command_t *cmd)
{
  bng_srg_main_t *sm = &bng_srg_main;
  u32 n = 0;

  for (u32 sw = 0; sw < vec_len (sm->gate_macs); sw++)
    {
      u8 *s = 0;
      if (!vec_len (sm->gate_macs[sw]))
	continue;
      for (u32 i = 0; i < vec_len (sm->gate_macs[sw]); i++)
	s = format (s, " %U", format_mac_address, &sm->gate_macs[sw][i]);
      vlib_cli_output (vm, "%U%v", format_vnet_sw_if_index_name,
		       sm->vnet_main, sw, s);
      vec_free (s);
      n++;
    }
  if (!n)
    vlib_cli_output (vm, "no interface gated");
  return 0;
}

VLIB_CLI_COMMAND (show_bng_srg_gate_command, static) = {
  .path = "show bng srg gate",
  .short_help = "show bng srg gate",
  .function = show_bng_srg_gate_command_fn,
};
