/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * bng_punt <-> UP driver shared memory protocol.
 *
 * This header IS the node-internal punt protocol: the only thing the
 * VPP plugin and the UP agent's VPP driver agree on. It is deliberately
 * versioned even though both ends are ours, because the plugin ships in
 * a VPP image and the driver ships in the agent, and those two are
 * upgraded separately (see context/design/up-contract.md, "Driver punt
 * boundary"). Nothing above the driver ever sees this layout: the
 * driver turns sw_if_index and the frame's own VLAN tags into a
 * contract CircuitRef at its edge.
 *
 * Rings are lock-free SPSC, one punt ring per VPP thread. Per-thread
 * rings are what let the punt path stay single-writer with no locks and
 * no cross-worker cache line sharing (see
 * context/research/vpp-dataplane-performance.md); the driver reads all
 * of them. The egress ring is the reverse direction and has exactly one
 * producer (the driver) and one consumer (VPP's main thread).
 */

#ifndef __BNG_PUNT_SHARED_H__
#define __BNG_PUNT_SHARED_H__

#include <stdint.h>
#include <stdatomic.h>

/* "VBNGPUNT" */
#define BNG_PUNT_SHM_MAGIC 0x56424E4750554E54ULL

/*
 * Bump on any layout or semantic change. The driver refuses a version
 * it was not built for rather than guessing, so a mismatched pair fails
 * loudly at attach instead of corrupting frames.
 */
#define BNG_PUNT_SHM_VERSION 5

#define BNG_PUNT_SHM_DEFAULT_PUNT_RING_SIZE   4096
#define BNG_PUNT_SHM_DEFAULT_EGRESS_RING_SIZE 4096
#define BNG_PUNT_SHM_DEFAULT_SLOT_SIZE	      2048

#define BNG_PUNT_SHM_DEFAULT_PATH   "/dev/shm/osvbng-punt"
#define BNG_PUNT_SHM_DEFAULT_SOCKET "/run/vpp/bng-punt.evt"

/*
 * Punt protocols. Dense from zero because every per-protocol array in
 * the plugin is indexed by it. This is NOT the CPRi Protocol enum: the
 * driver maps between them (docs/API.md carries the table). ARP and
 * IPv6 ND are answered on the box and never handed to the control
 * plane to answer: TR-459 6.2.2 allows punt or drop per PDR and osvbng
 * chose drop, with on-box responders (up-contract.md audit item 7).
 * The one ND message that is punted is a copy of a Router Solicitation
 * on an interface enabled for it, as what starts a session (osvbng ADR
 * 0105); the answer to it is still the box's.
 */
typedef enum
{
  BNG_PUNT_PROTO_DHCPV4 = 0,
  BNG_PUNT_PROTO_DHCPV6 = 1,
  BNG_PUNT_PROTO_PPPOE_DISCOVERY = 2,
  BNG_PUNT_PROTO_PPPOE_SESSION = 3,
  /* L2TP tunnel control (rfc2661 T=1). Version 3: the descriptor names
   * a tunnel or a circuit. Version 4: the data starts with a
   * bng_punt_l2tp_peer_t for both, then the L2TP header. */
  BNG_PUNT_PROTO_L2TP = 4,
  BNG_PUNT_PROTO_L2GW_TRIGGER = 5,
  /* Version 3: a PPP frame of a session with no Ethernet of its own
   * (an L2TP session terminated here). The data starts at the PPP
   * protocol field and the descriptor names the session. */
  BNG_PUNT_PROTO_PPP = 6,
  /* (api 1.3) A copy of a Router Solicitation from a link-local
   * source on an interface enabled for it, from its Ethernet header:
   * what starts the session of a subscriber that speaks no DHCP
   * (osvbng ADR 0105). Sent by bng_srg's ND node through
   * bng-punt-shm-tx, which drops it where the interface is not
   * enabled. */
  BNG_PUNT_PROTO_ND_RS = 7,
  BNG_PUNT_N_PROTO,
} bng_punt_protocol_t;

/*
 * What a punt descriptor's handle names (version 3). An arrival on an
 * interface names nothing: the frame carries its own tags. An arrival
 * inside a tunnel has no interface that identifies it, so the plugin
 * that terminates the tunnel hands over its own index of the object
 * the driver programmed, and the driver maps it back to what the
 * control plane called that object. The handle is node-local and
 * never leaves the driver.
 */
typedef enum
{
  BNG_PUNT_KIND_INTERFACE = 0,
  /* A control message of a tunnel held here. The data starts with a
   * bng_punt_l2tp_peer_t (version 4; version 3 had none), then the
   * L2TP header. */
  BNG_PUNT_KIND_L2TP_TUNNEL = 1,
  BNG_PUNT_KIND_L2TP_SESSION = 2,
  /* A message with tunnel id zero (rfc2661 5.3: the peer has not been
   * given our id yet) that matched a circuit's local address and
   * peers. The data starts with a bng_punt_l2tp_peer_t, then the L2TP
   * header. */
  BNG_PUNT_KIND_L2TP_CIRCUIT = 3,
} bng_punt_kind_t;

/*
 * Who sent an L2TP control message. The handle cannot say it of a
 * tunnel id zero message, since no tunnel exists for it yet, and it
 * cannot say the port of a tunnel's: the peer answers an SCCRQ from a
 * port of its choosing (rfc2661 8.1), which the control plane learns
 * from here and then programs. Fixed size in front of the L2TP header
 * of both kinds, the address in network order with an IPv4 address in
 * its first four octets.
 */
typedef struct
{
  uint8_t address[16];
  uint16_t port;		/* network order */
  uint8_t is_ip6;
  uint8_t reserved;
} bng_punt_l2tp_peer_t;

_Static_assert (sizeof (bng_punt_l2tp_peer_t) == 20, "l2tp peer prefix layout");

/*
 * What a punted message is to the exchange it belongs to (version 5;
 * osvbng ADR 0099). Every stage that drops control packets under
 * pressure, this plugin's policer first, drops new before continuing
 * before ending: a message that ends a session is often sent once
 * (rfc2131 4.4.6, rfc2516 5.5), one that continues an exchange has
 * work behind it already, and one that starts an exchange is sent
 * again. Continuing is zero, so a sender that names no class and a
 * message a classifier cannot read are continuing.
 */
typedef enum
{
  /* From a subscriber already answered: a DHCPREQUEST, a DHCPv6
   * Request, Renew or Rebind, a PADR, a session's PPP, the control of
   * a tunnel held here. */
  BNG_PUNT_CLASS_CONTINUING = 0,
  /* Starts an exchange: a DHCPDISCOVER, a Solicit, a PADI, a first
   * SCCRQ, a data trigger. */
  BNG_PUNT_CLASS_NEW = 1,
  /* Ends a session or a lease: a DHCPRELEASE, a DHCPDECLINE, a DHCPv6
   * Release or Decline, a PADT. */
  BNG_PUNT_CLASS_ENDING = 2,
  BNG_PUNT_N_CLASS,
} bng_punt_class_t;

/*
 * Region header at offset 0. Every other offset in the region is
 * derived from here, so the driver never hardcodes geometry.
 */
typedef struct
{
  uint64_t magic;
  uint32_t version;
  uint32_t flags;		/* reserved, must be 0 */
  uint32_t n_punt_rings;	/* one per VPP thread */
  uint32_t punt_ring_size;	/* descriptors per punt ring, power of 2 */
  uint32_t punt_ring_stride;	/* bytes from one punt ring to the next */
  uint32_t punt_ring_offset;	/* offset of punt ring 0 */
  uint32_t egress_ring_offset;
  uint32_t egress_ring_size;	/* descriptors, power of 2 */
  uint32_t punt_data_offset;	/* first punt data slot */
  uint32_t egress_data_offset;	/* first egress data slot */
  uint32_t slot_size;		/* bytes per data slot, both directions */
  uint8_t reserved[12];
} __attribute__ ((aligned (64))) bng_punt_shm_header_t;

_Static_assert (sizeof (bng_punt_shm_header_t) == 64,
		"shm header must be one cache line");

/*
 * Ring header. Producer writes head, consumer writes tail; each ring
 * gets its own cache line so the two sides never share one.
 * interrupt_pending coalesces eventfd wakeups: the producer only writes
 * the fd when it flips 0 -> 1.
 */
typedef struct
{
  _Atomic uint64_t head;
  _Atomic uint64_t tail;
  /*
   * 32 bits rather than the byte this only needs: the peer is Go, which
   * has no atomic byte, and mixing atomic widths on one address is a
   * portability trap not worth taking for 3 bytes.
   */
  _Atomic uint32_t interrupt_pending;
  uint8_t reserved[44];
} __attribute__ ((aligned (64))) bng_punt_ring_header_t;

_Static_assert (sizeof (bng_punt_ring_header_t) == 64,
		"ring header must be one cache line");

/*
 * Punt descriptor: VPP -> driver. With kind INTERFACE the frame at
 * data_offset starts at the Ethernet header and still carries its VLAN
 * tags, which is how the driver reconstructs the arrival circuit; there
 * are deliberately no VLAN fields here to go stale against the frame
 * itself. With any other kind (version 3) the data starts where the
 * protocol's and the kind's comments say and handle names the object.
 * Version 5 adds the class and grows the descriptor from 24 to 32
 * octets, two to a cache line.
 */
typedef struct
{
  uint32_t data_offset;		/* from region base */
  uint32_t sw_if_index;		/* the interface the packet arrived on */
  uint16_t data_length;
  uint8_t protocol;		/* bng_punt_protocol_t */
  uint8_t kind;			/* bng_punt_kind_t */
  uint32_t handle;		/* by kind; 0 for INTERFACE */
  uint64_t timestamp;		/* VPP clock, nanoseconds */
  uint8_t punt_class;		/* bng_punt_class_t */
  uint8_t reserved[7];		/* must be 0 */
} bng_punt_desc_t;

_Static_assert (sizeof (bng_punt_desc_t) == 32, "punt descriptor layout");

/*
 * Egress descriptor: driver -> VPP. Without flags the data is an
 * Ethernet frame transmitted out sw_if_index. With BNG_PUNT_EGRESS_F_ROUTE
 * (version 2) the data starts at an IPv4 header, sw_if_index carries
 * an IPv4 table id and VPP routes the packet in that table: the
 * control plane's unicast toward a server it reaches through this
 * dataplane (a DHCP relay's forward), whose source is an address this
 * dataplane holds. The layout is the version 1 layout; the half-word
 * was reserved.
 *
 * With BNG_PUNT_EGRESS_F_L2TP_TUNNEL or _SESSION (version 3) sw_if_index
 * carries the handle the tunnel's or the session's add returned and the
 * dataplane builds everything outside the data: for a tunnel the data
 * is a control message from its L2TP header, for a session a PPP frame
 * from its protocol field. At most one flag is set.
 */
typedef struct
{
  uint32_t data_offset;
  uint32_t sw_if_index;		/* transmit interface, table id or handle, by flag */
  uint16_t data_length;
  uint16_t flags;		/* BNG_PUNT_EGRESS_F_* */
} bng_punt_egress_desc_t;

#define BNG_PUNT_EGRESS_F_ROUTE	       (1 << 0)
#define BNG_PUNT_EGRESS_F_L2TP_TUNNEL  (1 << 1)
#define BNG_PUNT_EGRESS_F_L2TP_SESSION (1 << 2)

_Static_assert (sizeof (bng_punt_egress_desc_t) == 12,
		"egress descriptor layout");

#define BNG_PUNT_RING_MASK(size) ((size) - 1)

static inline uint64_t
bng_punt_ring_count (bng_punt_ring_header_t *ring)
{
  uint64_t head = atomic_load_explicit (&ring->head, memory_order_acquire);
  uint64_t tail = atomic_load_explicit (&ring->tail, memory_order_relaxed);
  return head - tail;
}

/*
 * Total region size. Data slots are 1:1 with descriptors in both
 * directions, so a slot cannot be recycled while its descriptor is
 * still in flight; that invariant is why there is no separate slot
 * count to get wrong.
 */
static inline uint32_t
bng_punt_shm_calc_size (uint32_t n_punt_rings, uint32_t punt_ring_size,
			uint32_t egress_ring_size, uint32_t slot_size)
{
  uint32_t punt_ring_stride =
    sizeof (bng_punt_ring_header_t) + punt_ring_size * sizeof (bng_punt_desc_t);

  return sizeof (bng_punt_shm_header_t) + n_punt_rings * punt_ring_stride +
	 sizeof (bng_punt_ring_header_t) +
	 egress_ring_size * sizeof (bng_punt_egress_desc_t) +
	 n_punt_rings * punt_ring_size * slot_size +
	 egress_ring_size * slot_size;
}

#endif /* __BNG_PUNT_SHARED_H__ */
