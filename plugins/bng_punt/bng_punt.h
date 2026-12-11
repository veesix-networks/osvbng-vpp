/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * bng_punt: the platform punt service. Classifier nodes decide a frame
 * is control plane, this plugin moves it to the UP driver over shared
 * memory, and the driver turns it into a CPRi frame. Every BNG service
 * plugin punts through here; a CGNAT-only box still loads it as infra
 * (ADR 0005).
 *
 * WORKER AFFINITY (required per-plugin statement, see
 * up/vpp/plugins/CLAUDE.md): none needed. Punt is stateless per packet,
 * so a frame is punted by whichever worker RSS delivered it to, using
 * that worker's own ring, policer bucket and counters. There is no
 * flow-to-worker requirement, no handoff, and no shared writable state
 * on the punt path at all. The only main-thread state a worker reads is
 * the per-protocol enabled bitmap and the policer parameters, both
 * updated one-shot under a worker barrier.
 */

#ifndef __BNG_PUNT_H__
#define __BNG_PUNT_H__

#include <unistd.h>

#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vnet/ethernet/ethernet.h>
#include <vppinfra/bitmap.h>
#include <vppinfra/error.h>
#include <vlib/log.h>

#include <bng_punt/bng_punt_shared.h>

#define BNG_PUNT_API_MAJOR 1
#define BNG_PUNT_API_MINOR 3

/*
 * Per-thread punt state. Single writer: the owning thread. Cache line
 * aligned because the whole point of the per-thread split is that no
 * two threads ever touch the same line on the punt path (measured 57x
 * on shared counters, vpp-dataplane-performance.md).
 */
typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);

  /* This thread's slice of the shared region, resolved once at init. */
  bng_punt_ring_header_t *ring;
  bng_punt_desc_t *descs;
  u8 *data;			/* base of this thread's data slots */

  /*
   * Token bucket per protocol. rate is this thread's share of the
   * configured aggregate and burst is the configured burst, whole
   * (bng_punt_policer_apply); tokens/last_update are datapath state.
   * need is what the bucket must hold to admit a packet of each class
   * (osvbng ADR 0099 point 3): one token for an ending packet, a
   * quarter of the burst and one for a continuing packet, half and
   * one for a new packet.
   */
  f64 rate[BNG_PUNT_N_PROTO];
  f64 burst[BNG_PUNT_N_PROTO];
  f64 tokens[BNG_PUNT_N_PROTO];
  f64 last_update[BNG_PUNT_N_PROTO];
  f64 need[BNG_PUNT_N_PROTO][BNG_PUNT_N_CLASS];

  u64 punted[BNG_PUNT_N_PROTO];
  u64 dropped[BNG_PUNT_N_PROTO];
  u64 policed[BNG_PUNT_N_PROTO][BNG_PUNT_N_CLASS];
  u64 ring_full;
  u64 truncated;
} bng_punt_per_thread_t;

typedef struct
{
  u16 msg_id_base;

  /*
   * Per-protocol set of interfaces with punt enabled. A bitmap keyed by
   * sw_if_index, not v0's hash: the datapath check is one load and a
   * shift instead of a hash lookup, and enable/disable is a one-shot
   * config change under a worker barrier.
   */
  clib_bitmap_t *enabled[BNG_PUNT_N_PROTO];

  /* Configured aggregate policer, main thread writes, workers read. */
  f64 policer_rate[BNG_PUNT_N_PROTO];
  u32 policer_burst[BNG_PUNT_N_PROTO];

  /* Runtime configuration (startup.conf, never hardcoded paths). */
  char *shm_path;
  char *event_socket_path;
  u32 punt_ring_size;
  u32 egress_ring_size;
  u32 slot_size;

  void *shm;
  int shm_fd;
  u32 shm_size;
  u8 shm_initialized;
  u8 client_connected;

  u32 n_punt_rings;
  u32 punt_ring_stride;
  u32 punt_data_offset;
  u32 egress_data_offset;

  bng_punt_ring_header_t *egress_ring;
  bng_punt_egress_desc_t *egress_descs;
  u64 egress_tail;		/* main thread only */
  u64 egress_transmitted;
  u64 egress_alloc_fail;
  /* Routed injects (BNG_PUNT_EGRESS_F_ROUTE) and those naming a table
   * this dataplane does not hold. */
  u64 egress_routed;
  u64 egress_bad_table;
  /* ip4-lookup and ip6-lookup, resolved by name once at egress init:
   * the next node of a routed inject, chosen by the payload's version
   * nibble (osvbng ADR 0040 point 11: no descriptor flag per family). */
  u32 ip4_lookup_node_index;
  u32 ip6_lookup_node_index;

  int punt_eventfd;		/* VPP writes, driver reads */
  int egress_eventfd;		/* driver writes, VPP reads */
  int eventfd_listen_fd;
  u32 eventfd_listen_file_index;
  u32 egress_file_index;

  bng_punt_per_thread_t *per_thread;

  /*
   * Per-FIB refcount of DHCPv4-punt-enabled interfaces. Enabling the
   * punt implies receivability: the all-ones broadcast a discover is
   * addressed to needs a receive route in the interface FIB, exactly
   * as VPP's own DHCP machinery installs when IT is enabled. Keyed by
   * fib_index; entry added on 0 to 1, removed on 1 to 0.
   */
  uword *dhcp_bcast_refs;
  /*
   * The FIB each interface holds a reference in, ~0 for none, indexed
   * by sw_if_index (the mfib's for the IPv6 twin below). The count is
   * of interfaces, so it moves only when this does: a repeated enable
   * takes nothing more and a disable of an interface holding nothing
   * releases nothing (osvbng ADR 0047). Main thread only.
   */
  u32 *dhcp_bcast_fib_by_sw_if_index;
  u32 *dhcp6_mcast_mfib_by_sw_if_index;
  /*
   * The IPv6 twin, keyed by mfib index: VPP's IPv6 mfib tables carry
   * local paths for ff02::1, ff02::2, ff02::16 and the solicited-node
   * range and nothing else, so a Solicit to ff02::1:2 dies in the
   * mfib before ip6-local unless the DHCPv6 punt adds that group with
   * a local path (osvbng ADR 0042 point 4; VPP's own dhcp6 proxy does
   * the same when IT is enabled).
   */
  uword *dhcp6_mcast_refs;

  /*
   * bng_l2tp's bng-l2tp-cp-encap, resolved by name once every plugin is
   * loaded: where an inject addressed to a tunnel or a session goes
   * (shm version 3). ~0 means bng_l2tp is absent, and such an inject is
   * counted and dropped.
   */
  u32 l2tp_cp_encap_node_index;
  u64 egress_entity;
  u64 egress_no_l2tp;

  /*
   * Next-arc to bng_pppoe's session input, resolved by name: bng_punt
   * must load and run on a box without it. Absent means PPPoE session
   * frames drop.
   */
  u32 pppoe_input_next_arc;

  vlib_log_class_t log_class;
  vnet_main_t *vnet_main;
  vlib_main_t *vlib_main;
} bng_punt_main_t;

extern bng_punt_main_t bng_punt_main;

extern vlib_node_registration_t bng_punt_dhcp_node;
extern vlib_node_registration_t bng_punt_dhcp6_node;
extern vlib_node_registration_t bng_punt_pppoe_disc_node;
extern vlib_node_registration_t bng_punt_pppoe_sess_node;
extern vlib_node_registration_t bng_punt_shm_tx_node;
extern vlib_node_registration_t bng_punt_egress_node;

/*
 * Buffer-opaque slots carrying a punt from a classifier node in another
 * plugin to bng-punt-shm-tx: the bng_punt_protocol_t, and for the two
 * protocols that arrive inside a tunnel (L2TP and PPP) what the frame
 * belongs to, a bng_punt_kind_t and the sender's handle of it. The
 * kind and the handle are read for those two protocols alone, so a
 * sender of any other protocol sets only the first. The same two slots
 * carry an inject the other way, from bng-punt-egress to the node that
 * builds the tunnel's headers. They sit in the tail of opaque2, which
 * nothing between a punt's classifier and this plugin writes.
 */
#define vnet_buffer_punt_protocol(b) ((b)->opaque2[1])
#define vnet_buffer_punt_kind(b)     (vnet_buffer2 (b)->unused[4])
#define vnet_buffer_punt_handle(b)   (vnet_buffer2 (b)->unused[5])

int bng_punt_enable_disable (u32 sw_if_index, bng_punt_protocol_t protocol,
			     int enable_disable);
int bng_punt_policer_configure (bng_punt_protocol_t protocol, f64 rate,
				u32 burst);
void bng_punt_policer_apply (void);

int bng_punt_shm_init (vlib_main_t *vm);
int bng_punt_eventfd_socket_init (vlib_main_t *vm);
int bng_punt_egress_init (vlib_main_t *vm);
void bng_punt_shm_cleanup (void);

unformat_function_t unformat_bng_punt_protocol;
format_function_t format_bng_punt_protocol;

/* Protocol registrations owned by the individual node files. */
void bng_punt_dhcp_register (vlib_main_t *vm, int enable);
void bng_punt_dhcp_bcast_route (u32 sw_if_index, int enable);
void bng_punt_dhcp6_mcast_route (u32 sw_if_index, int enable);
void bng_punt_dhcp6_register (vlib_main_t *vm, int enable);

/* The next-arc into bng_pppoe, resolved by node name once every plugin
 * has registered. */
void bng_punt_pppoe_resolve_next_arc (vlib_main_t *vm);

static_always_inline bng_punt_per_thread_t *
bng_punt_get_per_thread (vlib_main_t *vm)
{
  return vec_elt_at_index (bng_punt_main.per_thread, vm->thread_index);
}

/*
 * Why bng_punt_entity_to_shm did not punt a frame. A node counts each
 * apart: a policed class and a full ring are different faults to an
 * operator, the first a rate to raise or a storm to find and the
 * second a driver that is not draining. The order is the order of the
 * error counters foreach_bng_punt_drop_error declares.
 */
typedef enum
{
  BNG_PUNT_OK = 0,
  BNG_PUNT_POLICED_CONTINUING = 1 + BNG_PUNT_CLASS_CONTINUING,
  BNG_PUNT_POLICED_NEW = 1 + BNG_PUNT_CLASS_NEW,
  BNG_PUNT_POLICED_ENDING = 1 + BNG_PUNT_CLASS_ENDING,
  BNG_PUNT_RING_FULL,
  BNG_PUNT_NOT_READY,
  BNG_PUNT_N_RESULT,
} bng_punt_result_t;

/*
 * The error counters of a punting node for the frames it could not
 * punt, one per bng_punt_result_t after BNG_PUNT_OK and in its order.
 * what names the node's frames in the counter's text, after the
 * reason: `show errors` prints 35 characters of it, and the reason is
 * what must survive the cut.
 */
#define foreach_bng_punt_drop_error(what)                                     \
  _ (POLICED_CONTINUING, policed_continuing, ERROR,                           \
     "policed (continuing): " what)                                           \
  _ (POLICED_NEW, policed_new, ERROR, "policed (new): " what)                 \
  _ (POLICED_ENDING, policed_ending, ERROR, "policed (ending): " what)        \
  _ (RING_FULL, ring_full, ERROR, "punt ring full: " what)                    \
  _ (NOT_READY, not_ready, ERROR, "punt region not ready: " what)

/* Add a frame's worth of results to a node's drop counters. first is
 * the node's POLICED_CONTINUING error and n is indexed by result. */
static_always_inline void
bng_punt_count_drops (vlib_main_t *vm, u32 node_index, u32 first, const u32 *n)
{
  for (u32 r = BNG_PUNT_POLICED_CONTINUING; r < BNG_PUNT_N_RESULT; r++)
    if (PREDICT_FALSE (n[r] != 0))
      vlib_node_increment_counter (vm, node_index,
				   first + r - BNG_PUNT_POLICED_CONTINUING,
				   n[r]);
}

/*
 * Token bucket for one protocol on this thread, one bucket for the
 * three classes (osvbng ADR 0099 point 3). A packet is admitted while
 * the bucket holds what its class needs, so when the bucket runs low
 * the new packets stop first, the continuing ones next and the ending
 * ones last, and the protocol never punts more than its rate. Single
 * writer by construction, so no atomics and no locks; a rate of 0
 * means unlimited. `now` is passed in because the caller already read
 * the clock for the descriptor timestamp.
 */
static_always_inline int
bng_punt_policer_allow (bng_punt_per_thread_t *pt, f64 now,
			bng_punt_protocol_t protocol, bng_punt_class_t class)
{
  f64 elapsed;

  if (pt->rate[protocol] == 0)
    return 1;

  elapsed = now - pt->last_update[protocol];
  pt->last_update[protocol] = now;

  pt->tokens[protocol] += elapsed * pt->rate[protocol];
  if (pt->tokens[protocol] > pt->burst[protocol])
    pt->tokens[protocol] = pt->burst[protocol];

  if (PREDICT_TRUE (pt->tokens[protocol] >= pt->need[protocol][class]))
    {
      pt->tokens[protocol] -= 1.0;
      return 1;
    }

  pt->policed[protocol][class]++;
  return 0;
}

/*
 * Rewind a buffer that arrived on an interface to the L2 header of the
 * frame we were handed, wherever the dispatch left it (past the tags
 * for an ethertype registration, at the UDP payload for a port). Every
 * such arrival went through ethernet-input, which records the frame's
 * L2 header offset on every path, tagged or not. A length computed from
 * the headers is wrong: IPv4 options change the IP header's size, and
 * ethernet-input writes the VLAN depth flags for tagged frames only, so
 * on an untagged frame they say whatever the node before it left there
 * (the vxlan decap recomputes them; another path need not). A reset is
 * wrong too: on a tunnel path the inner frame sits deep in the buffer
 * and the reset points at the outer encapsulation (v0 fix 137bb54). A
 * buffer that never saw ethernet-input has no L2 header to find and is
 * reset as the last resort.
 */
static_always_inline void
bng_punt_rewind_to_l2 (vlib_buffer_t *b)
{
  if (PREDICT_TRUE (b->flags & VNET_BUFFER_F_L2_HDR_OFFSET_VALID))
    vlib_buffer_advance (b, vnet_buffer (b)->l2_hdr_offset - b->current_data);
  else
    vlib_buffer_reset (b);
}

/*
 * Copy one frame into this thread's punt ring. The buffer must already
 * be where the protocol's data starts, the Ethernet header for an
 * arrival on an interface: every caller does that rewind itself
 * because only the caller knows which dispatch mechanism delivered the
 * packet (see up/vpp/plugins/CLAUDE.md, punt dispatch buffer
 * positions). kind and handle name what an arrival inside a tunnel
 * belongs to (bng_punt_shared.h); an arrival on an interface passes
 * BNG_PUNT_KIND_INTERFACE and 0. class is what the message is to its
 * exchange, read by the caller from the message type.
 *
 * Returns BNG_PUNT_OK on success. A full ring, a policed packet or an
 * uninitialised region all drop, and never block: the punt leg sheds
 * rather than pushing back into the dataplane (ADR 0010).
 */
static_always_inline bng_punt_result_t
bng_punt_entity_to_shm (vlib_main_t *vm, vlib_buffer_t *b, u32 sw_if_index,
			bng_punt_protocol_t protocol, u8 kind, u32 handle,
			bng_punt_class_t class)
{
  bng_punt_main_t *pm = &bng_punt_main;
  bng_punt_per_thread_t *pt;
  bng_punt_desc_t *desc;
  u64 head, tail, mask;
  u32 slot;
  u16 len;
  f64 now;

  if (PREDICT_FALSE (!pm->shm_initialized))
    return BNG_PUNT_NOT_READY;

  pt = bng_punt_get_per_thread (vm);
  now = vlib_time_now (vm);

  if (PREDICT_FALSE (!bng_punt_policer_allow (pt, now, protocol, class)))
    return BNG_PUNT_POLICED_CONTINUING + class;

  mask = BNG_PUNT_RING_MASK (pm->punt_ring_size);
  head = atomic_load_explicit (&pt->ring->head, memory_order_relaxed);
  tail = atomic_load_explicit (&pt->ring->tail, memory_order_acquire);

  if (PREDICT_FALSE ((head - tail) >= pm->punt_ring_size))
    {
      pt->ring_full++;
      pt->dropped[protocol]++;
      return BNG_PUNT_RING_FULL;
    }

  slot = head & mask;
  desc = &pt->descs[slot];

  len = b->current_length;
  if (PREDICT_FALSE (len > pm->slot_size))
    {
      len = pm->slot_size;
      pt->truncated++;
    }
  clib_memcpy_fast (pt->data + (u64) slot * pm->slot_size,
		    vlib_buffer_get_current (b), len);

  desc->data_offset =
    (u32) ((pt->data - (u8 *) pm->shm) + (u64) slot * pm->slot_size);
  desc->sw_if_index = sw_if_index;
  desc->data_length = len;
  desc->protocol = (u8) protocol;
  desc->kind = kind;
  desc->handle = handle;
  desc->timestamp = (u64) (now * 1e9);
  desc->punt_class = (u8) class;
  clib_memset_u8 (desc->reserved, 0, sizeof (desc->reserved));

  /* Release: the descriptor and its frame must be visible before head. */
  atomic_store_explicit (&pt->ring->head, head + 1, memory_order_release);

  if (atomic_exchange_explicit (&pt->ring->interrupt_pending, 1,
				memory_order_acq_rel) == 0)
    {
      u64 val = 1;
      CLIB_UNUSED (ssize_t written) =
	write (pm->punt_eventfd, &val, sizeof (val));
    }

  pt->punted[protocol]++;
  return BNG_PUNT_OK;
}

/* An arrival on an interface: the frame from its Ethernet header. */
static_always_inline bng_punt_result_t
bng_punt_to_shm (vlib_main_t *vm, vlib_buffer_t *b, u32 sw_if_index,
		 bng_punt_protocol_t protocol, bng_punt_class_t class)
{
  return bng_punt_entity_to_shm (vm, b, sw_if_index, protocol,
				 BNG_PUNT_KIND_INTERFACE, 0, class);
}

/*
 * The class of a DHCPv4 message from its message type, option 53
 * (rfc2132 9.6). p is the BOOTP message, the UDP payload, and len what
 * the buffer holds of it. The options start after the fixed 236 octets
 * and the magic cookie; the walk is bounded by len and stops at the
 * first 53. A message with no readable type is continuing.
 */
static_always_inline bng_punt_class_t
bng_punt_dhcp4_class (const u8 *p, u32 len)
{
  u32 i = 240;

  while (i + 2 < len)
    {
      u8 code = p[i];

      if (code == 0) /* pad */
	{
	  i++;
	  continue;
	}
      if (code == 255) /* end */
	break;
      if (code == 53)
	{
	  switch (p[i + 2])
	    {
	    case 1: /* DHCPDISCOVER */
	      return BNG_PUNT_CLASS_NEW;
	    case 4: /* DHCPDECLINE */
	    case 7: /* DHCPRELEASE */
	      return BNG_PUNT_CLASS_ENDING;
	    default:
	      return BNG_PUNT_CLASS_CONTINUING;
	    }
	}
      i += 2 + p[i + 1];
    }
  return BNG_PUNT_CLASS_CONTINUING;
}

static_always_inline bng_punt_class_t
bng_punt_dhcp6_type_class (u8 type)
{
  switch (type)
    {
    case 1: /* SOLICIT */
      return BNG_PUNT_CLASS_NEW;
    case 8: /* RELEASE */
    case 9: /* DECLINE */
      return BNG_PUNT_CLASS_ENDING;
    default:
      return BNG_PUNT_CLASS_CONTINUING;
    }
}

/*
 * The class of a DHCPv6 message from its msg-type, the first octet
 * (rfc8415 8). A Relay-forward (rfc8415 9: msg-type, hop-count, two
 * addresses, then options) is what an access node's relay agent wraps
 * the client's message in, so its class is the class of the message
 * in its Relay Message option (9), one level deep; a relay inside a
 * relay is continuing.
 */
static_always_inline bng_punt_class_t
bng_punt_dhcp6_class (const u8 *p, u32 len)
{
  u32 i = 34;

  if (len < 1)
    return BNG_PUNT_CLASS_CONTINUING;
  if (p[0] != 12) /* RELAY-FORW */
    return bng_punt_dhcp6_type_class (p[0]);

  while (i + 4 < len)
    {
      u32 code = (p[i] << 8) | p[i + 1];
      u32 olen = (p[i + 2] << 8) | p[i + 3];

      if (code == 9) /* OPTION_RELAY_MSG */
	return p[i + 4] == 12 ? BNG_PUNT_CLASS_CONTINUING :
				bng_punt_dhcp6_type_class (p[i + 4]);
      i += 4 + olen;
    }
  return BNG_PUNT_CLASS_CONTINUING;
}

/*
 * The class of a PPPoE discovery packet from its CODE (rfc2516 4): p
 * is the PPPoE header, whose second octet it is.
 */
static_always_inline bng_punt_class_t
bng_punt_pppoe_disc_class (const u8 *p, u32 len)
{
  if (len < 2)
    return BNG_PUNT_CLASS_CONTINUING;
  switch (p[1])
    {
    case 0x09: /* PADI */
      return BNG_PUNT_CLASS_NEW;
    case 0xa7: /* PADT */
      return BNG_PUNT_CLASS_ENDING;
    default:
      return BNG_PUNT_CLASS_CONTINUING;
    }
}

static_always_inline int
bng_punt_enabled (bng_punt_protocol_t protocol, u32 sw_if_index)
{
  return clib_bitmap_get (bng_punt_main.enabled[protocol], sw_if_index);
}

#endif /* __BNG_PUNT_H__ */
