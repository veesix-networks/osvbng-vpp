/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Egress: frames the CP injected, travelling driver -> VPP -> wire.
 * The driver writes the egress ring and signals an eventfd; VPP's main
 * thread wakes this interrupt input node, copies each frame into a
 * buffer and hands it straight to the interface output node.
 *
 * Main thread by design: injection is control plane rate, and a single
 * consumer is what keeps the egress ring an honest SPSC ring with no
 * locking on either side.
 */

#include <vlib/vlib.h>
#include <vlib/unix/unix.h>
#include <vlib/file.h>
#include <vnet/vnet.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/fib/fib_table.h>
#include <sys/eventfd.h>
#include <unistd.h>

#include <bng_punt/bng_punt.h>

#define BNG_PUNT_EGRESS_MAX_BATCH VLIB_FRAME_SIZE

/*
 * Frames in flight are grouped per output node so a burst to one
 * interface costs one frame, not one per packet. Beyond this many
 * distinct interfaces in a single batch, the extras are sent one at a
 * time rather than growing state on the stack.
 */
#define BNG_PUNT_EGRESS_MAX_IFS 8

typedef struct
{
  u32 output_node_index;
  vlib_frame_t *f;
  u32 *to_next;
  u32 n_vectors;
} bng_punt_egress_pending_t;

typedef struct
{
  u32 sw_if_index;		/* or the table id of a routed inject */
  u32 fib_index;
  u16 data_length;
  u16 flags;
} bng_punt_egress_trace_t;

static u8 *
format_bng_punt_egress_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  bng_punt_egress_trace_t *t = va_arg (*args, bng_punt_egress_trace_t *);

  if (t->flags & BNG_PUNT_EGRESS_F_ROUTE)
    s = format (s, "egress routed in table %d (fib %d), %d bytes",
		t->sw_if_index, t->fib_index, t->data_length);
  else
    s = format (s, "egress sw_if_index %d, %d bytes", t->sw_if_index,
		t->data_length);
  return s;
}

VLIB_NODE_FN (bng_punt_egress_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  bng_punt_main_t *pm = &bng_punt_main;
  vnet_main_t *vnm = pm->vnet_main;
  bng_punt_ring_header_t *ring;
  bng_punt_egress_pending_t pending[BNG_PUNT_EGRESS_MAX_IFS];
  u32 n_pending = 0, n_tx = 0;
  u64 head, tail, mask;
  u32 n_trace;

  if (PREDICT_FALSE (!pm->shm_initialized))
    return 0;

  /* An input node owns its own trace accounting: vlib_add_trace alone
   * records nothing and leaves the buffer unmarked for downstream
   * nodes. Injection is the path an operator traces when a CP reply
   * never reaches a subscriber, so it has to work. */
  n_trace = vlib_get_trace_count (vm, node);

  ring = pm->egress_ring;
  mask = BNG_PUNT_RING_MASK (pm->egress_ring_size);
  head = atomic_load_explicit (&ring->head, memory_order_acquire);
  tail = pm->egress_tail;

  while (tail != head && n_tx < BNG_PUNT_EGRESS_MAX_BATCH)
    {
      bng_punt_egress_desc_t *desc = &pm->egress_descs[tail & mask];
      vnet_hw_interface_t *hw = NULL;
      bng_punt_egress_pending_t *p = NULL;
      vlib_buffer_t *b;
      u32 bi, out_node, len;
      u32 fib_index = ~0;
      int routed = desc->flags & BNG_PUNT_EGRESS_F_ROUTE;
      int entity = desc->flags & (BNG_PUNT_EGRESS_F_L2TP_TUNNEL |
				  BNG_PUNT_EGRESS_F_L2TP_SESSION);

      if (entity)
	{
	  /*
	   * An inject addressed to a tunnel or a session (shm version 3;
	   * osvbng ADR 0080 point 6): the data is the control message or
	   * the PPP frame alone and bng_l2tp builds what is outside it
	   * from the object the handle names. Whether the handle is
	   * live is that plugin's to check; here only its presence is.
	   */
	  if (PREDICT_FALSE (pm->l2tp_cp_encap_node_index == ~0u))
	    {
	      pm->egress_no_l2tp++;
	      tail++;
	      continue;
	    }
	}
      else if (routed)
	{
	  /*
	   * A routed inject (shm version 2): the data is an IP packet
	   * and sw_if_index names the table it is looked up in. The
	   * control plane reaches a server through this dataplane's FIB
	   * (osvbng ADR 0039, the CP's unicast toward a DHCP server); the
	   * family is the payload's own, read from the version nibble
	   * (osvbng ADR 0040 point 11: no flag per family), and a table
	   * this dataplane does not hold in that family is a
	   * control-plane error, counted and dropped, never guessed.
	   */
	  const u8 *p = (u8 *) pm->shm + desc->data_offset;
	  u8 version = desc->data_length ? p[0] >> 4 : 0;
	  if (version == 4)
	    fib_index = fib_table_find (FIB_PROTOCOL_IP4, desc->sw_if_index);
	  else if (version == 6)
	    fib_index = fib_table_find (FIB_PROTOCOL_IP6, desc->sw_if_index);
	  if (PREDICT_FALSE (fib_index == ~0))
	    {
	      vlib_log_warn (pm->log_class,
			     "egress: unknown ip%u table %u", version,
			     desc->sw_if_index);
	      pm->egress_bad_table++;
	      tail++;
	      continue;
	    }
	  routed = version;
	}
      else
	{
	  if (PREDICT_FALSE (pool_is_free_index (
		vnm->interface_main.sw_interfaces, desc->sw_if_index)))
	    {
	      vlib_log_warn (pm->log_class, "egress: unknown sw_if_index %u",
			     desc->sw_if_index);
	      tail++;
	      continue;
	    }

	  hw = vnet_get_sup_hw_interface (vnm, desc->sw_if_index);
	  if (PREDICT_FALSE (!hw))
	    {
	      vlib_log_warn (pm->log_class, "egress: no hw interface for %u",
			     desc->sw_if_index);
	      tail++;
	      continue;
	    }
	}

      if (PREDICT_FALSE (vlib_buffer_alloc (vm, &bi, 1) != 1))
	{
	  pm->egress_alloc_fail++;
	  break;
	}

      b = vlib_get_buffer (vm, bi);
      len = clib_min (desc->data_length, vlib_buffer_get_default_data_size (vm));
      if (PREDICT_FALSE (len != desc->data_length))
	vlib_log_warn (pm->log_class, "egress: frame truncated %u -> %u",
		       desc->data_length, len);

      clib_memcpy_fast (b->data, (u8 *) pm->shm + desc->data_offset, len);
      b->current_length = len;
      if (entity)
	{
	  /* RX is local0, as a routed inject's: the packet is routed once
	   * its headers exist, and a drop on the way is charged to an
	   * interface that exists. */
	  vnet_buffer (b)->sw_if_index[VLIB_RX] = 0;
	  vnet_buffer (b)->sw_if_index[VLIB_TX] = ~0;
	  vnet_buffer_punt_kind (b) =
	    (desc->flags & BNG_PUNT_EGRESS_F_L2TP_TUNNEL) ?
	      BNG_PUNT_KIND_L2TP_TUNNEL :
	      BNG_PUNT_KIND_L2TP_SESSION;
	  vnet_buffer_punt_handle (b) = desc->sw_if_index;
	  out_node = pm->l2tp_cp_encap_node_index;
	  pm->egress_entity++;
	}
      else if (routed)
	{
	  /*
	   * ip4-lookup reads fib_index_by_sw_if_index[RX] before it
	   * honours a TX override, so RX must be a real interface:
	   * local0 (index 0) exists on every VPP and holds no traffic
	   * of its own. TX carries the FIB index the lookup uses.
	   */
	  vnet_buffer (b)->sw_if_index[VLIB_RX] = 0;
	  vnet_buffer (b)->sw_if_index[VLIB_TX] = fib_index;
	  out_node = routed == 6 ? pm->ip6_lookup_node_index :
				   pm->ip4_lookup_node_index;
	  pm->egress_routed++;
	}
      else
	{
	  /*
	   * RX names the interface the frame leaves through, never ~0.
	   * Any drop between here and the wire ends in error-drop (the
	   * port's output node drops every frame of a down port), and
	   * error-drop charges the drop counter of the buffer's RX
	   * interface and reads that interface's parent with no check
	   * of the index: ~0 there is a wild access that kills VPP. With
	   * RX set the drop is counted on the circuit it was meant for.
	   */
	  vnet_buffer (b)->sw_if_index[VLIB_TX] = desc->sw_if_index;
	  vnet_buffer (b)->sw_if_index[VLIB_RX] = desc->sw_if_index;
	  out_node = hw->output_node_index;
	}

      if (PREDICT_FALSE (n_trace > 0 &&
			 vlib_trace_buffer (vm, node, 0, b, 0 /* chain */)))
	{
	  bng_punt_egress_trace_t *t = vlib_add_trace (vm, node, b, sizeof (*t));
	  t->sw_if_index = desc->sw_if_index;
	  t->fib_index = fib_index;
	  t->data_length = len;
	  t->flags = desc->flags;
	  vlib_set_trace_count (vm, node, --n_trace);
	}

      for (u32 i = 0; i < n_pending; i++)
	if (pending[i].output_node_index == out_node)
	  {
	    p = &pending[i];
	    break;
	  }

      if (!p)
	{
	  if (PREDICT_FALSE (n_pending >= BNG_PUNT_EGRESS_MAX_IFS))
	    {
	      vlib_frame_t *f = vlib_get_frame_to_node (vm, out_node);
	      u32 *to_next = vlib_frame_vector_args (f);
	      to_next[0] = bi;
	      f->n_vectors = 1;
	      vlib_put_frame_to_node (vm, out_node, f);
	      tail++;
	      n_tx++;
	      continue;
	    }
	  p = &pending[n_pending++];
	  p->output_node_index = out_node;
	  p->f = vlib_get_frame_to_node (vm, out_node);
	  p->to_next = vlib_frame_vector_args (p->f);
	  p->n_vectors = 0;
	}

      p->to_next[p->n_vectors++] = bi;

      if (PREDICT_FALSE (p->n_vectors >= VLIB_FRAME_SIZE))
	{
	  p->f->n_vectors = p->n_vectors;
	  vlib_put_frame_to_node (vm, p->output_node_index, p->f);
	  *p = pending[--n_pending];
	}

      tail++;
      n_tx++;
    }

  for (u32 i = 0; i < n_pending; i++)
    {
      pending[i].f->n_vectors = pending[i].n_vectors;
      vlib_put_frame_to_node (vm, pending[i].output_node_index, pending[i].f);
    }

  pm->egress_tail = tail;
  atomic_store_explicit (&ring->tail, tail, memory_order_release);
  atomic_store_explicit (&ring->interrupt_pending, 0, memory_order_release);

  /*
   * The batch cap can leave frames in the ring, and the driver only
   * signals on the flag's 0 to 1 edge, so without this self-interrupt
   * a burst larger than one batch would strand its tail until the NEXT
   * inject arrived, however long that takes. Same for a frame that
   * slipped in between the drain and the flag clear.
   */
  if (atomic_load_explicit (&ring->head, memory_order_acquire) != tail)
    vlib_node_set_interrupt_pending (vm, node->node_index);

  pm->egress_transmitted += n_tx;
  return n_tx;
}

VLIB_REGISTER_NODE (bng_punt_egress_node) = {
  .name = "bng-punt-egress",
  .type = VLIB_NODE_TYPE_INPUT,
  .state = VLIB_NODE_STATE_INTERRUPT,
  .vector_size = sizeof (u32),
  /* Without this an input node refuses `trace add`, and injection is
   * exactly the path an operator wants to trace when a CP reply does
   * not reach a subscriber. */
  .flags = VLIB_NODE_FLAG_TRACE_SUPPORTED,
  .format_trace = format_bng_punt_egress_trace,
};

static clib_error_t *
bng_punt_egress_eventfd_handler (clib_file_t *f)
{
  bng_punt_main_t *pm = &bng_punt_main;
  u64 counter;

  CLIB_UNUSED (ssize_t rv) =
    read (f->file_descriptor, &counter, sizeof (counter));

  vlib_node_set_interrupt_pending (pm->vlib_main, bng_punt_egress_node.index);
  return 0;
}

int
bng_punt_egress_init (vlib_main_t *vm)
{
  bng_punt_main_t *pm = &bng_punt_main;

  if (!pm->shm_initialized || pm->egress_eventfd < 0)
    {
      vlib_log_err (pm->log_class, "egress init: shm not ready");
      return -1;
    }

  pm->egress_tail = 0;
  pm->egress_transmitted = 0;
  pm->egress_alloc_fail = 0;
  pm->egress_routed = 0;
  pm->egress_bad_table = 0;
  pm->egress_entity = 0;
  pm->egress_no_l2tp = 0;
  /* Optional: bng_punt runs on a box without bng_l2tp, and an inject
   * for a tunnel is then counted and dropped. Every plugin has
   * registered its nodes by main loop entry, where this runs. */
  {
    vlib_node_t *n = vlib_get_node_by_name (vm, (u8 *) "bng-l2tp-cp-encap");
    pm->l2tp_cp_encap_node_index = n ? n->index : ~0;
  }
  /* A graph arc resolved by name, never a symbol (plugins/CLAUDE.md). */
  pm->ip4_lookup_node_index =
    vlib_get_node_by_name (vm, (u8 *) "ip4-lookup")->index;
  pm->ip6_lookup_node_index =
    vlib_get_node_by_name (vm, (u8 *) "ip6-lookup")->index;

  clib_file_t cf = {
    .read_function = bng_punt_egress_eventfd_handler,
    .file_descriptor = pm->egress_eventfd,
    .description = format (0, "bng_punt-egress"),
  };
  pm->egress_file_index = clib_file_add (&file_main, &cf);

  return 0;
}
