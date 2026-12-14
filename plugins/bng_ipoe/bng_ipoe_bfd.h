/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * The BFD session of an IPoE subscriber (osvbng ADR 0109): single hop
 * over IPv4 (rfc5880, rfc5881), Asynchronous mode, the Passive end, no
 * authentication, no Echo function and no Demand mode of its own. The
 * state is part of the installed session, made by the add and never by
 * a packet (ADR 0109 point 3).
 *
 * WHO OWNS WHAT. The state machine, the timers, the transmit and the
 * events are the main thread's (bng_ipoe_bfd.c). A worker validates a
 * received packet and absorbs the steady state: a packet equal to the
 * last one the main thread accepted for an Up session only refreshes
 * last_rx and is freed there. Anything else goes to the main thread on
 * a frame queue. The two share three things, each with one direction:
 *
 *   steady, seq   written by the main thread, read by the workers. seq
 *                 is odd while steady is being written or names
 *                 nothing; a reader takes it before and after.
 *   last_rx_us    when a packet last counted as received (rfc5880
 *                 6.8.4), stored by whoever accepted it, read by the
 *                 detection timer.
 *   handed        stored 1 by the worker that queued a packet for the
 *                 main thread, 0 by the main thread when it took it:
 *                 one packet of a session on the queue at a time, the
 *                 rest dropped and counted (rfc5880 6.8.7 lets the
 *                 answers to a Poll be limited).
 */

#ifndef __BNG_IPOE_BFD_H__
#define __BNG_IPOE_BFD_H__

#include <vnet/vnet.h>
#include <vnet/ip/ip4_packet.h>
#include <vppinfra/tw_timer_1t_3w_1024sl_ov.h>

/* rfc5881 section 4. */
#define BNG_BFD_UDP_PORT      3784
#define BNG_BFD_ECHO_UDP_PORT 3785
#define BNG_BFD_SRC_PORT_MIN  49152
#define BNG_BFD_SRC_PORTS     16384

/* rfc5880 4.1: the state and the diagnostics this end sets. */
#define BNG_BFD_STATE_ADMIN_DOWN 0
#define BNG_BFD_STATE_DOWN	 1
#define BNG_BFD_STATE_INIT	 2
#define BNG_BFD_STATE_UP	 3

#define BNG_BFD_DIAG_NONE	   0
#define BNG_BFD_DIAG_DETECT_EXPIRED 1
#define BNG_BFD_DIAG_NEIGHBOR_DOWN 3
#define BNG_BFD_DIAG_FWD_RESET	   4
#define BNG_BFD_DIAG_ADMIN_DOWN	   7

/* The second byte of the packet (rfc5880 4.1): Sta, then P F C A D M. */
#define BNG_BFD_F_POLL	 0x20
#define BNG_BFD_F_FINAL	 0x10
#define BNG_BFD_F_CPI	 0x08
#define BNG_BFD_F_AUTH	 0x04
#define BNG_BFD_F_DEMAND 0x02
#define BNG_BFD_F_MPOINT 0x01

/* The floor of both intervals (ADR 0109 point 5), which is also what
 * keeps rfc5880 6.8.3's slow rate while not Up without a second value:
 * the configured Desired Min TX is never under a second. The ceiling
 * is the wire field's, microseconds in 32 bits. */
#define BNG_BFD_MIN_INTERVAL_MS 1000
#define BNG_BFD_MAX_INTERVAL_MS 4294967

/*
 * The wheel's tick. rfc5880 6.8.7 has each interval reduced by a
 * random 0 to 25 percent, which at the one second floor is a window of
 * 250 ms that a timer must land inside, never under 75 percent and
 * never over the interval. A timer on the wheel fires up to a tick
 * either side of what it was started for (it counts from the wheel's
 * tick, and is seen at the process's next wake), so the tick is a
 * tenth of that window: a second's interval is drawn from nine slots
 * and the mean reduction is the 12.5 percent the section expects. The
 * process wakes forty times a second while a timer runs and every ten
 * seconds while none does.
 */
#define BNG_BFD_TICK	    0.025
#define BNG_BFD_TICK_US	    25000
#define BNG_BFD_IDLE_PERIOD 10.0

/* The AdminDown notice of a deleted session (ADR 0109 point 6; rfc5880
 * 6.8.16): three packets a second apart. */
#define BNG_BFD_STINT_PACKETS 3
#define BNG_BFD_STINT_TICKS   40

/* What a timer on the wheel is for, the low two bits of its handle;
 * the rest is the index in the session's or the stint's pool. */
#define BNG_BFD_TIMER_TX     0
#define BNG_BFD_TIMER_DETECT 1
#define BNG_BFD_TIMER_STINT  2

#define BNG_BFD_EVENT_WAKE 1

typedef CLIB_PACKED (struct {
  u8 vers_diag;
  u8 sta_flags;
  u8 detect_mult;
  u8 length;
  u32 my_discr;
  u32 your_discr;
  u32 desired_min_tx;
  u32 required_min_rx;
  u32 required_min_echo_rx;
}) bng_bfd_pkt_t;

STATIC_ASSERT_SIZEOF (bng_bfd_pkt_t, 24);

static_always_inline u8
bng_bfd_pkt_state (const bng_bfd_pkt_t *p)
{
  return p->sta_flags >> 6;
}

/* Why a received packet was discarded, in the order the checks run;
 * each is a node error of bng-ipoe-bfd and of bng-ipoe-bfd-main. */
#define foreach_bng_bfd_discard                                               \
  _ (UDP, udp, "BFD dropped, wrong UDP checksum or length")                   \
  _ (BACKUP, backup, "BFD dropped, the session's group is backup")            \
  _ (TTL, ttl, "BFD dropped, TTL is not 255")                                 \
  _ (VERSION, version, "BFD dropped, version is not 1")                       \
  _ (LENGTH, length, "BFD dropped, Length under 24")                          \
  _ (PAYLOAD, payload, "BFD dropped, Length over the UDP payload")            \
  _ (DETECT_MULT, detect_mult, "BFD dropped, Detect Mult is zero")            \
  _ (MULTIPOINT, multipoint, "BFD dropped, Multipoint bit set")               \
  _ (MY_DISCR, my_discr, "BFD dropped, My Discriminator is zero")             \
  _ (YOUR_DISCR, your_discr,                                                  \
     "BFD dropped, Your Discriminator is not the session's")                  \
  _ (STATE, state,                                                            \
     "BFD dropped, Your Discriminator zero in state Init or Up")              \
  _ (AUTH, auth, "BFD dropped, Authentication bit set")                       \
  _ (LIMITED, limited,                                                        \
     "BFD dropped, one of the session is with the main thread already")       \
  _ (CONGESTION, congestion,                                                  \
     "BFD dropped, the main thread's frame queue is full")                    \
  _ (GONE, gone, "BFD dropped, the session left while it was queued")

typedef enum
{
  BNG_BFD_OK,
#define _(f, n, d) BNG_BFD_DISCARD_##f,
  foreach_bng_bfd_discard
#undef _
    BNG_BFD_N_DISCARD,
} bng_bfd_discard_t;

/*
 * Reception, the checks of rfc5880 6.8.6 in its order, behind rfc5881
 * section 5's TTL: 0 for a packet to process, else why it is
 * discarded. The session was selected before this by the IPoE lookup
 * (the packet's circuit, source address and source MAC), so 6.8.6's
 * "select the session" is a table of one: a nonzero Your Discriminator
 * is this session's or the packet names no session. That also keeps
 * one subscriber out of another's session (osvbng
 * research/ipoe-subscriber-bfd.md, Options 3). payload is the UDP
 * payload's length; local_discr is host order.
 */
static_always_inline bng_bfd_discard_t
bng_bfd_check (const ip4_header_t *ip, const bng_bfd_pkt_t *p, u32 payload,
	       u32 local_discr)
{
  /* rfc5881 section 5: without authentication the TTL MUST be 255. */
  if (ip->ttl != 255)
    return BNG_BFD_DISCARD_TTL;
  /* A payload too short to hold the mandatory section fails one of the
   * two Length checks below whatever its Length field says. */
  if (payload < sizeof (*p))
    return BNG_BFD_DISCARD_PAYLOAD;
  if ((p->vers_diag >> 5) != 1)
    return BNG_BFD_DISCARD_VERSION;
  /* The A bit is refused below, so the minimum is always 24. */
  if (p->length < sizeof (*p))
    return BNG_BFD_DISCARD_LENGTH;
  if (p->length > payload)
    return BNG_BFD_DISCARD_PAYLOAD;
  if (p->detect_mult == 0)
    return BNG_BFD_DISCARD_DETECT_MULT;
  if (p->sta_flags & BNG_BFD_F_MPOINT)
    return BNG_BFD_DISCARD_MULTIPOINT;
  if (p->my_discr == 0)
    return BNG_BFD_DISCARD_MY_DISCR;
  if (p->your_discr)
    {
      if (clib_net_to_host_u32 (p->your_discr) != local_discr)
	return BNG_BFD_DISCARD_YOUR_DISCR;
    }
  else if (bng_bfd_pkt_state (p) != BNG_BFD_STATE_DOWN &&
	   bng_bfd_pkt_state (p) != BNG_BFD_STATE_ADMIN_DOWN)
    return BNG_BFD_DISCARD_STATE;
  /* bfd.AuthType is zero (ADR 0109 point 5). */
  if (p->sta_flags & BNG_BFD_F_AUTH)
    return BNG_BFD_DISCARD_AUTH;
  return BNG_BFD_OK;
}

/*
 * One session's BFD state, in three parts by who writes them, each
 * starting a cache line. The first is the main thread's to write and
 * the workers' to read; the second is written by the worker the
 * subscriber's packets land on; the rest no worker touches.
 */
typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  u32 seq;
  u32 local_discr; /* host order */
  u8 steady[sizeof (bng_bfd_pkt_t)];
  u16 group; /* the gate's key, BNG_IPOE_NO_GROUP for none */

  CLIB_CACHE_LINE_ALIGN_MARK (cacheline1);
  u64 last_rx_us; /* the receiving thread's clock, microseconds */
  u8 handed;

  CLIB_CACHE_LINE_ALIGN_MARK (cacheline2);
  u32 session_index;
  u32 local_ip4; /* network order: the source of what is sent */
  u32 remote_discr; /* host order; 0 is rfc5880 6.8.1's unknown */
  u8 state;
  u8 remote_state;
  u8 local_diag;
  u8 remote_diag;
  u8 detect_mult;
  u8 remote_detect_mult;
  u8 remote_demand;
  /* A Poll Sequence of ours is running (rfc5880 6.5, 6.8.3). */
  u8 poll;
  /* The group became active and no packet has arrived since: the
   * first one may resume the session (ADR 0109 point 4). */
  u8 resume;
  /* The intervals changed while a Poll Sequence ran: 1 until its
   * Final, 2 until a packet with Final clear, then the next sequence
   * (rfc5880 6.8.3). */
  u8 repoll;
  /* The group's activation this session has been caught up with. */
  u32 activation;
  /* The intervals as configured, which is what is advertised, and as
   * in use: rfc5880 6.8.3 holds a raised Desired Min TX out of the
   * transmit interval, and a lowered Required Min RX out of the
   * Detection Time, until the Poll Sequence that announces it ends. */
  u32 desired_min_tx_us;
  u32 required_min_rx_us;
  u32 desired_in_use_us;
  u32 required_in_use_us;
  u32 remote_min_rx_us;
  u32 remote_desired_min_tx_us;
  u32 tx_interval_us; /* the negotiated interval the tx timer was armed for */
  u32 tx_timer;
  u32 detect_timer;
  u32 down_count;
  f64 last_tx;
  f64 last_change;
  u64 tx_packets;
} bng_ipoe_bfd_t;

STATIC_ASSERT_SIZEOF (bng_ipoe_bfd_t, 4 * CLIB_CACHE_LINE_BYTES);

/*
 * What is kept of a deleted session for its AdminDown notice (ADR 0109
 * point 6): enough to build three frames, nothing that names the
 * session, whose index and address are free from the delete on.
 */
typedef struct
{
  u8 rewrite[24];
  u8 rewrite_len;
  u8 left;
  u8 detect_mult;
  u16 group;
  u32 tx_sw_if_index;
  u32 encap_sw_if_index;
  u32 client_ip4;
  u32 local_ip4;
  u32 local_discr;
  u32 remote_discr;
  u32 desired_min_tx_us;
  u32 required_min_rx_us;
  u32 timer;
} bng_ipoe_bfd_stint_t;

/* The BFD member of a session add, as the control plane gave it. */
typedef struct
{
  u8 enabled;
  u8 detect_mult;
  /* The session is put back after the forwarding plane was reset
   * (rfc5880 6.8.15); read only when the add makes the BFD session. */
  u8 forwarding_reset;
  u32 local_discr;
  ip4_address_t local_ip4;
  u32 desired_min_tx_ms;
  u32 required_min_rx_ms;
} bng_ipoe_bfd_args_t;

/* A session's BFD as the dump and the show read it. */
typedef struct
{
  u8 enabled;
  u8 state;
  u8 remote_state;
  u8 local_diag;
  u8 remote_diag;
  u8 detect_mult;
  u8 remote_detect_mult;
  u8 poll;
  u8 resume;
  u32 local_discr;
  u32 remote_discr;
  u32 desired_min_tx_ms;
  u32 required_min_rx_ms;
  u32 tx_interval_us;
  u32 detection_time_us;
  u32 last_change_seconds_ago;
  u32 down_count;
  u64 rx_packets;
  u64 tx_packets;
  u64 rx_dropped;
} bng_ipoe_bfd_info_t;

#endif /* __BNG_IPOE_BFD_H__ */
