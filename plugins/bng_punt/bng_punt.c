/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

#include <vnet/vnet.h>
#include <vnet/plugin/plugin.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/fib/fib_table.h>
#include <vnet/fib/fib_source.h>
#include <vnet/fib/ip4_fib.h>
#include <vnet/mfib/mfib_table.h>
#include <vnet/mfib/ip6_mfib.h>
#include <vlibapi/api.h>
#include <vlibmemory/api.h>
#include <vpp/app/version.h>
#include <vlib/log.h>
#include <vlib/global_funcs.h>

#include <bng_punt/bng_punt.h>

bng_punt_main_t bng_punt_main;

/*
 * Our own FIB source for the DHCP broadcast receive route: allocated
 * at init the way 26.06 wants plugins to (no static plugin source
 * exists), with DHCP-level priority so it composes with, rather than
 * fights, VPP's own dhcp machinery if both ever run.
 */
static fib_source_t bng_punt_fib_source;

static char *bng_punt_proto_names[BNG_PUNT_N_PROTO] = {
  [BNG_PUNT_PROTO_DHCPV4] = "dhcpv4",
  [BNG_PUNT_PROTO_DHCPV6] = "dhcpv6",
  [BNG_PUNT_PROTO_PPPOE_DISCOVERY] = "pppoe-disc",
  [BNG_PUNT_PROTO_PPPOE_SESSION] = "pppoe-sess",
  [BNG_PUNT_PROTO_L2TP] = "l2tp",
  [BNG_PUNT_PROTO_L2GW_TRIGGER] = "l2gw-trigger",
  [BNG_PUNT_PROTO_PPP] = "ppp",
  [BNG_PUNT_PROTO_ND_RS] = "nd-rs",
};

/*
 * The protocols that arrive inside a tunnel another plugin terminates:
 * nothing is enabled per interface for them, the tunnel's plugin
 * decides what is redirected from the objects it holds (osvbng ADR 0073
 * point 5, ADR 0080 point 1). They keep their aggregate bucket,
 * counters and ring like any other.
 */
static int
bng_punt_proto_has_no_interface (bng_punt_protocol_t protocol)
{
  return protocol == BNG_PUNT_PROTO_L2TP || protocol == BNG_PUNT_PROTO_PPP;
}

/*
 * Default aggregate punt rates, packets per second. These size the
 * management link, not the subscriber load: a punt storm that outruns
 * the CP is the failure this exists to prevent (up-contract.md, CPRi
 * notes). DHCP carries two messages per IPv4 session (DISCOVER and
 * REQUEST), so 5000 is about 2500 session setups a second, above what
 * a single control plane was measured to carry on the lab rig; 1000
 * capped setup at 500 a second and policed a reconnect wave the CP
 * could have served.
 *
 * PPPoE is the same reasoning with more frames: a dual-stack session
 * sets up with about 10 session-stage frames (LCP, CHAP, IPCP, IP6CP,
 * DHCPv6) and about 3 discovery frames. At 1000 a second each, PPPoE was
 * capped near 100 setups a second and a 400-a-second storm collapsed
 * into retries and flaps; with them out of the way one control plane
 * set up 20,000 PPPoE sessions at 1000 a second with none flapped
 * (osvbng tests/55-scale-mlx5). 20000 and 5000 left twice that, until
 * the rate was divided among the workers alone and discovery's 5000
 * admitted 2500 sessions a second: their PPP is about 30000 packets a
 * second, so the session stage policed frames of sessions half way
 * through LCP (135,449 in one wave of 50,000) where the discovery
 * stage should have turned away PADIs. 40000 keeps the session stage
 * from binding before discovery does (osvbng ADR 0099 point 8). The
 * PPP control of sessions terminated inside a tunnel is the same frames
 * as a PPPoE session's, so the same figures.
 *
 * DHCPv4, DHCPv6 and PPPoE discovery are 20000 (osvbng ADR 0101 point
 * 7). 5000 admits 2500 setups a second only when every packet is a
 * first one: in a wave offered above the rate a DHCPDISCOVER that was
 * turned away is sent again, and one wave of 50,000 IPoE subscribers
 * set up at about 1000 a second with two DISCOVERs in three policed,
 * behind a control plane that sets up 2500. At 20000 the same wave ran
 * at the control plane's rate, and a stop of 50,000 PPPoE subscribers
 * in one burst had no PADT policed where 5000 policed about half of
 * them. 40000 measured the same as 20000. The session stage's 40000
 * still does not bind first: its count in a wave at discovery's 20000
 * was 829 frames or none.
 *
 * L2TP control is 20000 too (osvbng ADR 0103 point 6). A tunnelled
 * session is about two control messages from the peer, and a peer
 * sends them a window at a time. At 500 with a burst of 50 a LAC's
 * tunnels had ICRPs policed in a ramp offered at 500 sessions a
 * second; every one cost its tunnel a retransmission interval, a
 * second, and 10,000 sessions took 230 s, 43 a second. What opens a
 * tunnel is bounded before it gets here: bng_l2tp refuses an SCCRQ
 * from a peer no circuit lists and holds the rest to the circuit's
 * own setup rate.
 */
static f64 bng_punt_default_rate[BNG_PUNT_N_PROTO] = {
  [BNG_PUNT_PROTO_DHCPV4] = 20000,
  [BNG_PUNT_PROTO_DHCPV6] = 20000,
  [BNG_PUNT_PROTO_PPPOE_DISCOVERY] = 20000,
  [BNG_PUNT_PROTO_PPPOE_SESSION] = 40000,
  [BNG_PUNT_PROTO_L2TP] = 20000,
  [BNG_PUNT_PROTO_L2GW_TRIGGER] = 500,
  [BNG_PUNT_PROTO_PPP] = 40000,
  /* One solicitation a subscriber every 3.5 s reaches here at most
   * (bng_srg's intake limit), and each is a session's start at most
   * once: the rate of DHCP's. */
  [BNG_PUNT_PROTO_ND_RS] = 20000,
};

static u32 bng_punt_default_burst[BNG_PUNT_N_PROTO] = {
  [BNG_PUNT_PROTO_DHCPV4] = 2000,
  [BNG_PUNT_PROTO_DHCPV6] = 2000,
  [BNG_PUNT_PROTO_PPPOE_DISCOVERY] = 2000,
  [BNG_PUNT_PROTO_PPPOE_SESSION] = 4000,
  [BNG_PUNT_PROTO_L2TP] = 2000,
  [BNG_PUNT_PROTO_L2GW_TRIGGER] = 50,
  [BNG_PUNT_PROTO_PPP] = 4000,
  [BNG_PUNT_PROTO_ND_RS] = 2000,
};

/*
 * The share of its burst a bucket must hold, beside the packet's own
 * token, to admit a packet of each class (osvbng ADR 0099 point 3). An
 * ending packet needs none, so it is the last a draining bucket turns
 * away; a new packet needs half, so it is the first.
 *
 * The share is counted in whole packets, rounded down: a share smaller
 * than a packet holds nothing back. As a fraction, a burst of 2 let a
 * PADI through at two tokens and policed its PADR at one, because a
 * continuing packet needed one and a half, so the smallest burst that
 * admitted one handshake was 4.
 */
static const f64 bng_punt_class_floor[BNG_PUNT_N_CLASS] = {
  [BNG_PUNT_CLASS_CONTINUING] = 0.25,
  [BNG_PUNT_CLASS_NEW] = 0.5,
  [BNG_PUNT_CLASS_ENDING] = 0,
};

/*
 * Push the configured aggregate rates down into the per-thread buckets.
 * The rate is divided, so the sustained aggregate holds however traffic
 * spreads across workers, and a storm landing on one worker is limited
 * to its share. That errs towards protecting the management link, which
 * is the direction a punt policer should err in.
 *
 * It is divided among the threads that receive packets: the workers
 * when there are workers, the main thread when there are none. A share
 * for a main thread that polls nothing was a third of the rate never
 * used on a box with two workers, which policed 5000 at 3333 (osvbng
 * ADR 0099 point 4). The main thread keeps a worker's share all the
 * same, for the little it punts itself (a CLI replay, an interface
 * polled there by a configuration that says so).
 *
 * The burst is not divided. A subscriber's flow hashes whole onto one
 * worker, so the handshakes of a few subscribers arriving together land
 * on one or two threads, and a share of the burst polices them on a box
 * with many workers: a PPPoE discovery burst of 100 over 21 workers
 * leaves each thread 4 packets. The cost is a transient of the burst on
 * every worker at once, bounded and small beside the sustained rate.
 */
void
bng_punt_policer_apply (void)
{
  bng_punt_main_t *pm = &bng_punt_main;
  u32 n_threads = vec_len (pm->per_thread);
  u32 n_receiving = n_threads > 1 ? n_threads - 1 : 1;

  for (u32 t = 0; t < n_threads; t++)
    {
      bng_punt_per_thread_t *pt = vec_elt_at_index (pm->per_thread, t);

      for (int i = 0; i < BNG_PUNT_N_PROTO; i++)
	{
	  pt->rate[i] = pm->policer_rate[i] / (f64) n_receiving;
	  pt->burst[i] = (f64) pm->policer_burst[i];
	  if (pt->burst[i] < 1.0)
	    pt->burst[i] = 1.0;
	  for (int c = 0; c < BNG_PUNT_N_CLASS; c++)
	    pt->need[i][c] =
	      1.0 + (f64) (u64) (bng_punt_class_floor[c] * pt->burst[i]);
	  pt->tokens[i] = pt->burst[i];
	  pt->last_update[i] = vlib_time_now (pm->vlib_main);
	}
    }
}

int
bng_punt_policer_configure (bng_punt_protocol_t protocol, f64 rate, u32 burst)
{
  bng_punt_main_t *pm = &bng_punt_main;

  if (protocol >= BNG_PUNT_N_PROTO)
    return VNET_API_ERROR_INVALID_VALUE;

  /* A negative rate gives the protocol its default rate and burst back:
   * how a driver undoes a setting it made without keeping its own copy
   * of these figures. Idempotent, as every add and delete here is. */
  if (rate < 0)
    {
      pm->policer_rate[protocol] = bng_punt_default_rate[protocol];
      pm->policer_burst[protocol] = bng_punt_default_burst[protocol];
    }
  else
    {
      pm->policer_rate[protocol] = rate;
      if (burst > 0)
	pm->policer_burst[protocol] = burst;
    }

  /*
   * Rewriting another thread's bucket needs the workers stopped. This
   * is a one-shot config change, never a per-packet or per-session
   * path, which is the only place a barrier is acceptable.
   */
  vlib_worker_thread_barrier_sync (pm->vlib_main);
  bng_punt_policer_apply ();
  vlib_worker_thread_barrier_release (pm->vlib_main);

  return 0;
}

int
bng_punt_enable_disable (u32 sw_if_index, bng_punt_protocol_t protocol,
			 int enable_disable)
{
  bng_punt_main_t *pm = &bng_punt_main;
  vnet_main_t *vnm = pm->vnet_main;
  vlib_main_t *vm = pm->vlib_main;

  if (protocol >= BNG_PUNT_N_PROTO)
    return VNET_API_ERROR_INVALID_VALUE;
  /* (1.2) Refused, never ignored: a caller that enables L2TP on an
   * interface expects every sender to port 1701 there to reach it, and
   * no such punt exists. */
  if (bng_punt_proto_has_no_interface (protocol))
    return VNET_API_ERROR_UNSUPPORTED;

  if (pool_is_free_index (vnm->interface_main.sw_interfaces, sw_if_index))
    return VNET_API_ERROR_INVALID_SW_IF_INDEX;

  if (!pm->shm_initialized)
    {
      vlib_log_err (pm->log_class, "shm not initialized, cannot enable punt");
      return VNET_API_ERROR_INIT_FAILED;
    }

  /*
   * The bitmap is read by every worker on the punt path and can be
   * reallocated by this write, so the workers stop for it. The UDP
   * port registrations stay INSIDE the barrier: udp_register_dst_port
   * can realloc the dst-port table workers read per packet, and while
   * a binapi handler already holds the API barrier (nested sync just
   * refcounts), the CLI path holds nothing. One-shot config change:
   * see the policer note above.
   */
  vlib_worker_thread_barrier_sync (vm);
  pm->enabled[protocol] =
    clib_bitmap_set (pm->enabled[protocol], sw_if_index, enable_disable != 0);

  /*
   * Protocols that arrive by UDP demux only need their registration
   * while at least one interface wants them.
   */
  switch (protocol)
    {
    case BNG_PUNT_PROTO_DHCPV4:
      bng_punt_dhcp_register (vm, !clib_bitmap_is_zero (pm->enabled[protocol]));
      bng_punt_dhcp_bcast_route (sw_if_index, enable_disable);
      break;
    case BNG_PUNT_PROTO_DHCPV6:
      bng_punt_dhcp6_register (vm,
			       !clib_bitmap_is_zero (pm->enabled[protocol]));
      bng_punt_dhcp6_mcast_route (sw_if_index, enable_disable);
      break;
    default:
      break;
    }
  vlib_worker_thread_barrier_release (vm);

  vlib_log_info (pm->log_class, "punt %s: protocol %s on sw_if_index %d",
		 enable_disable ? "enabled" : "disabled",
		 bng_punt_proto_names[protocol], sw_if_index);

  return 0;
}

/*
 * Enabling DHCPv4 punt on an interface implies the all-ones broadcast
 * is receivable in that interface FIB, or a discover dies at
 * ip4-lookup before punt selection ever sees it (found live in the
 * first blaster lab). Refcounted per FIB, one reference per enabled
 * interface, so overlapping enables share one route and the last
 * disable removes it. Runs under the caller worker barrier.
 */
static void
dhcp_bcast_ref (u32 fib_index, int take)
{
  bng_punt_main_t *pm = &bng_punt_main;
  const fib_prefix_t all_ones = {
    .fp_len = 32,
    .fp_proto = FIB_PROTOCOL_IP4,
    .fp_addr.ip4.as_u32 = 0xffffffff,
  };
  uword *count = hash_get (pm->dhcp_bcast_refs, fib_index);

  if (take)
    {
      if (!count)
	{
	  fib_table_entry_special_add (fib_index, &all_ones,
				       bng_punt_fib_source,
				       FIB_ENTRY_FLAG_LOCAL);
	  hash_set (pm->dhcp_bcast_refs, fib_index, 1);
	}
      else
	hash_set (pm->dhcp_bcast_refs, fib_index, count[0] + 1);
    }
  else if (count)
    {
      if (count[0] <= 1)
	{
	  fib_table_entry_special_remove (fib_index, &all_ones,
					  bng_punt_fib_source);
	  hash_unset (pm->dhcp_bcast_refs, fib_index);
	}
      else
	hash_set (pm->dhcp_bcast_refs, fib_index, count[0] - 1);
    }
}

/*
 * The interface's reference follows its enable state, set not counted
 * (osvbng ADR 0047): an enable of an interface already holding one in
 * its FIB takes nothing, a disable of one holding none releases
 * nothing. The FIB the reference was taken in is recorded, so an
 * interface that moved tables since releases the right one and an
 * enable after a move takes the reference across.
 */
void
bng_punt_dhcp_bcast_route (u32 sw_if_index, int enable)
{
  bng_punt_main_t *pm = &bng_punt_main;
  u32 want =
    enable ? ip4_fib_table_get_index_for_sw_if_index (sw_if_index) : ~0;
  u32 have;

  vec_validate_init_empty (pm->dhcp_bcast_fib_by_sw_if_index, sw_if_index,
			   ~0);
  have = pm->dhcp_bcast_fib_by_sw_if_index[sw_if_index];
  if (have == want)
    return;
  if (have != ~0)
    dhcp_bcast_ref (have, 0);
  if (want != ~0)
    dhcp_bcast_ref (want, 1);
  pm->dhcp_bcast_fib_by_sw_if_index[sw_if_index] = want;
}

/*
 * Enabling the DHCPv6 punt on an interface implies that
 * All_DHCP_Relay_Agents_and_Servers (ff02::1:2, rfc9915 7.1) is
 * receivable in that interface's IPv6 mfib: VPP's tables are created
 * with local paths for ff02::1, ff02::2, ff02::16 and the
 * solicited-node range only (ip6_mfib.c), so a Solicit dies in the
 * mfib before ip6-local ever sees it, the IPv6 shape of the broadcast
 * route above. The entry is VPP's own dhcp6 proxy's: a local path,
 * accepted from any interface (the ip6-unicast features still gate
 * what arrives), under MFIB_SOURCE_DHCP so the two compose if both
 * ever run. Refcounted per mfib, one reference per enabled interface,
 * so overlapping enables share one entry and the last disable removes
 * it. Runs under the caller's worker barrier.
 */
static void
dhcp6_mcast_ref (u32 mfib_index, int take)
{
  bng_punt_main_t *pm = &bng_punt_main;
  const mfib_prefix_t all_dhcp_servers = {
    .fp_len = 128,
    .fp_proto = FIB_PROTOCOL_IP6,
    .fp_grp_addr.ip6 = {
      .as_u8 = { 0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 2 },
    },
  };
  const fib_route_path_t path_for_us = {
    .frp_proto = DPO_PROTO_IP6,
    .frp_sw_if_index = ~0,
    .frp_fib_index = ~0,
    .frp_weight = 1,
    .frp_flags = FIB_ROUTE_PATH_LOCAL,
    .frp_mitf_flags = MFIB_ITF_FLAG_FORWARD,
  };
  uword *count = hash_get (pm->dhcp6_mcast_refs, mfib_index);

  if (take)
    {
      if (!count)
	{
	  mfib_table_entry_path_update (mfib_index, &all_dhcp_servers,
					MFIB_SOURCE_DHCP, MFIB_ENTRY_FLAG_NONE,
					&path_for_us);
	  mfib_table_entry_update (mfib_index, &all_dhcp_servers,
				   MFIB_SOURCE_DHCP, MFIB_RPF_ID_NONE,
				   MFIB_ENTRY_FLAG_ACCEPT_ALL_ITF);
	  hash_set (pm->dhcp6_mcast_refs, mfib_index, 1);
	}
      else
	hash_set (pm->dhcp6_mcast_refs, mfib_index, count[0] + 1);
    }
  else if (count)
    {
      if (count[0] <= 1)
	{
	  mfib_table_entry_delete (mfib_index, &all_dhcp_servers,
				   MFIB_SOURCE_DHCP);
	  hash_unset (pm->dhcp6_mcast_refs, mfib_index);
	}
      else
	hash_set (pm->dhcp6_mcast_refs, mfib_index, count[0] - 1);
    }
}

/* The interface's reference follows its enable state, as the
 * broadcast route's does. */
void
bng_punt_dhcp6_mcast_route (u32 sw_if_index, int enable)
{
  bng_punt_main_t *pm = &bng_punt_main;
  u32 want =
    enable ? ip6_mfib_table_get_index_for_sw_if_index (sw_if_index) : ~0;
  u32 have;

  vec_validate_init_empty (pm->dhcp6_mcast_mfib_by_sw_if_index, sw_if_index,
			   ~0);
  have = pm->dhcp6_mcast_mfib_by_sw_if_index[sw_if_index];
  if (have == want)
    return;
  if (have != ~0)
    dhcp6_mcast_ref (have, 0);
  if (want != ~0)
    dhcp6_mcast_ref (want, 1);
  pm->dhcp6_mcast_mfib_by_sw_if_index[sw_if_index] = want;
}

/*
 * PPPoE ethertypes are claimed unconditionally: both are BNG control
 * plane by definition, and leaving them on VPP's native pppoe plugin
 * would put session state somewhere the CP does not own. ARP is
 * deliberately NOT claimed (v0 did): ARP never punts in osvbng.
 */
static void
bng_punt_register_ethertypes (vlib_main_t *vm)
{
  bng_punt_main_t *pm = &bng_punt_main;

  ethernet_register_input_type (vm, ETHERNET_TYPE_PPPOE_DISCOVERY,
				bng_punt_pppoe_disc_node.index);
  ethernet_register_input_type (vm, ETHERNET_TYPE_PPPOE_SESSION,
				bng_punt_pppoe_sess_node.index);

  vlib_log_info (pm->log_class,
		 "claimed ethertypes: PPPoE discovery (0x8863), "
		 "PPPoE session (0x8864)");
}

static clib_error_t *
bng_punt_config (vlib_main_t *vm, unformat_input_t *input)
{
  bng_punt_main_t *pm = &bng_punt_main;
  u8 *path;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "shm-path %s", &path))
	pm->shm_path = (char *) path;
      else if (unformat (input, "event-socket %s", &path))
	pm->event_socket_path = (char *) path;
      else if (unformat (input, "punt-ring-size %u", &pm->punt_ring_size))
	;
      else if (unformat (input, "egress-ring-size %u", &pm->egress_ring_size))
	;
      else if (unformat (input, "slot-size %u", &pm->slot_size))
	;
      else
	return clib_error_return (0, "unknown input '%U'",
				  format_unformat_error, input);
    }

  if (!is_pow2 (pm->punt_ring_size) || !is_pow2 (pm->egress_ring_size))
    return clib_error_return (0, "ring sizes must be powers of 2");

  return 0;
}

VLIB_CONFIG_FUNCTION (bng_punt_config, "bng_punt");

static clib_error_t *
bng_punt_init (vlib_main_t *vm)
{
  bng_punt_main_t *pm = &bng_punt_main;

  pm->log_class = vlib_log_register_class ("bng_punt", 0);
  pm->vlib_main = vm;
  pm->vnet_main = vnet_get_main ();

  pm->shm_fd = -1;
  pm->punt_eventfd = -1;
  pm->egress_eventfd = -1;
  pm->eventfd_listen_fd = -1;
  pm->eventfd_listen_file_index = ~0;
  pm->egress_file_index = ~0;
  pm->l2tp_cp_encap_node_index = ~0;
  pm->pppoe_input_next_arc = ~0;
  pm->dhcp_bcast_refs = hash_create (0, sizeof (uword));
  pm->dhcp6_mcast_refs = hash_create (0, sizeof (uword));
  bng_punt_fib_source = fib_source_allocate ("bng-punt",
					     FIB_SOURCE_PRIORITY_HI,
					     FIB_SOURCE_BH_SIMPLE);

  pm->shm_path = BNG_PUNT_SHM_DEFAULT_PATH;
  pm->event_socket_path = BNG_PUNT_SHM_DEFAULT_SOCKET;
  pm->punt_ring_size = BNG_PUNT_SHM_DEFAULT_PUNT_RING_SIZE;
  pm->egress_ring_size = BNG_PUNT_SHM_DEFAULT_EGRESS_RING_SIZE;
  pm->slot_size = BNG_PUNT_SHM_DEFAULT_SLOT_SIZE;

  for (int i = 0; i < BNG_PUNT_N_PROTO; i++)
    {
      pm->policer_rate[i] = bng_punt_default_rate[i];
      pm->policer_burst[i] = bng_punt_default_burst[i];
    }

  bng_punt_register_ethertypes (vm);

  return 0;
}

/*
 * Runs after the native pppoe plugin so our ethertype registration is
 * the surviving one.
 */
VLIB_INIT_FUNCTION (bng_punt_init) = {
  .runs_after = VLIB_INITS ("pppoe_init"),
};

/*
 * Worker count is only known once the threads exist, and the shared
 * region has one punt ring per thread, so the region is built here and
 * not in init (up/vpp/plugins/CLAUDE.md: late worker-count-dependent
 * init).
 */
static clib_error_t *
bng_punt_main_loop_enter (vlib_main_t *vm)
{
  bng_punt_main_t *pm = &bng_punt_main;

  if (bng_punt_shm_init (vm) < 0)
    return clib_error_return (0,
			      "bng_punt: no punt region: %u bytes needed at "
			      "%s; nothing is punted by this VPP",
			      pm->shm_size, pm->shm_path);

  if (bng_punt_eventfd_socket_init (vm) < 0)
    return clib_error_return (0, "bng_punt: event socket init failed");

  if (bng_punt_egress_init (vm) < 0)
    return clib_error_return (0, "bng_punt: egress init failed");

  bng_punt_policer_apply ();

  /* Sibling plugins have registered their nodes by now, if they exist. */
  bng_punt_pppoe_resolve_next_arc (vm);

  vlib_log_notice (pm->log_class, "ready: %u punt ring(s), shm %s",
		   pm->n_punt_rings, pm->shm_path);
  return 0;
}

VLIB_MAIN_LOOP_ENTER_FUNCTION (bng_punt_main_loop_enter);

static clib_error_t *
bng_punt_enable_disable_command_fn (vlib_main_t *vm, unformat_input_t *input,
				    vlib_cli_command_t *cmd)
{
  bng_punt_main_t *pm = &bng_punt_main;
  u32 sw_if_index = ~0;
  int enable = 1;
  int protocol = BNG_PUNT_N_PROTO;
  int rv;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "disable"))
	enable = 0;
      else if (unformat (input, "enable"))
	enable = 1;
      else if (unformat (input, "protocol %U", unformat_bng_punt_protocol,
			 &protocol))
	;
      else if (sw_if_index == ~0 &&
	       unformat (input, "%U", unformat_vnet_sw_interface, pm->vnet_main,
			 &sw_if_index))
	;
      else
	break;
    }

  if (sw_if_index == ~0)
    return clib_error_return (0, "please specify an interface");
  if (protocol == BNG_PUNT_N_PROTO)
    return clib_error_return (0, "please specify a protocol");

  rv = bng_punt_enable_disable (sw_if_index, protocol, enable);
  switch (rv)
    {
    case 0:
      return 0;
    case VNET_API_ERROR_INVALID_SW_IF_INDEX:
      return clib_error_return (0, "invalid interface");
    case VNET_API_ERROR_INVALID_VALUE:
      return clib_error_return (0, "invalid protocol");
    case VNET_API_ERROR_UNSUPPORTED:
      return clib_error_return (0, "the protocol is not enabled per interface");
    case VNET_API_ERROR_INIT_FAILED:
      return clib_error_return (0, "shared memory not initialized");
    default:
      return clib_error_return (0, "failed: %d", rv);
    }
}

VLIB_CLI_COMMAND (bng_punt_enable_disable_command, static) = {
  .path = "bng_punt",
  .short_help = "bng_punt [enable|disable] <interface> protocol "
		"<dhcpv4|dhcpv6|pppoe-disc|pppoe-sess|l2gw-trigger|nd-rs>",
  .function = bng_punt_enable_disable_command_fn,
};

static clib_error_t *
bng_punt_show_stats_command_fn (vlib_main_t *vm, unformat_input_t *input,
				vlib_cli_command_t *cmd)
{
  bng_punt_main_t *pm = &bng_punt_main;

  vlib_cli_output (vm, "shared memory: %s, driver: %s, punt rings: %u",
		   pm->shm_initialized ? "ready" : "NOT INITIALIZED",
		   pm->client_connected ? "attached" : "not attached",
		   pm->n_punt_rings);
  /* policed is the three classes together; the columns after burst
   * are it by class, added on the right so a reader of the older
   * columns still finds them. */
  vlib_cli_output (vm, "%-14s %12s %12s %12s %10s %8s %12s %12s %12s",
		   "protocol", "punted", "dropped", "policed", "rate", "burst",
		   "new", "continuing", "ending");

  for (int i = 0; i < BNG_PUNT_N_PROTO; i++)
    {
      u64 punted = 0, dropped = 0, policed[BNG_PUNT_N_CLASS] = { 0 };
      bng_punt_per_thread_t *pt;

      /* Aggregation is off the data path, which is why the counters
       * can stay per-thread and lock-free. */
      vec_foreach (pt, pm->per_thread)
	{
	  punted += pt->punted[i];
	  dropped += pt->dropped[i];
	  for (int c = 0; c < BNG_PUNT_N_CLASS; c++)
	    policed[c] += pt->policed[i][c];
	}

      vlib_cli_output (
	vm, "%-14s %12llu %12llu %12llu %10.0f %8u %12llu %12llu %12llu",
	bng_punt_proto_names[i], punted, dropped,
	policed[BNG_PUNT_CLASS_NEW] + policed[BNG_PUNT_CLASS_CONTINUING] +
	  policed[BNG_PUNT_CLASS_ENDING],
	pm->policer_rate[i], pm->policer_burst[i], policed[BNG_PUNT_CLASS_NEW],
	policed[BNG_PUNT_CLASS_CONTINUING], policed[BNG_PUNT_CLASS_ENDING]);
    }

  return 0;
}

VLIB_CLI_COMMAND (bng_punt_show_stats_command, static) = {
  .path = "show bng_punt stats",
  .short_help = "show bng_punt stats",
  .function = bng_punt_show_stats_command_fn,
};

static clib_error_t *
bng_punt_show_interfaces_command_fn (vlib_main_t *vm, unformat_input_t *input,
				     vlib_cli_command_t *cmd)
{
  bng_punt_main_t *pm = &bng_punt_main;

  for (int i = 0; i < BNG_PUNT_N_PROTO; i++)
    {
      u32 sw_if_index;
      int count = 0;

      vlib_cli_output (vm, "%s:", bng_punt_proto_names[i]);

      clib_bitmap_foreach (sw_if_index, pm->enabled[i])
	{
	  vlib_cli_output (vm, "  %U", format_vnet_sw_if_index_name,
			   pm->vnet_main, sw_if_index);
	  count++;
	}

      if (count == 0)
	vlib_cli_output (vm, "  (none)");
    }

  return 0;
}

VLIB_CLI_COMMAND (bng_punt_show_interfaces_command, static) = {
  .path = "show bng_punt interfaces",
  .short_help = "show bng_punt interfaces",
  .function = bng_punt_show_interfaces_command_fn,
};

static clib_error_t *
bng_punt_policer_command_fn (vlib_main_t *vm, unformat_input_t *input,
			     vlib_cli_command_t *cmd)
{
  int protocol = BNG_PUNT_N_PROTO;
  f64 rate = -1;
  u32 burst = 0;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "protocol %U", unformat_bng_punt_protocol,
		    &protocol))
	;
      else if (unformat (input, "rate %f", &rate))
	;
      else if (unformat (input, "burst %u", &burst))
	;
      else
	break;
    }

  if (protocol == BNG_PUNT_N_PROTO)
    return clib_error_return (0, "please specify a protocol");
  if (rate < 0 && burst == 0)
    return clib_error_return (0, "please specify rate and/or burst");

  if (rate < 0)
    rate = bng_punt_main.policer_rate[protocol];

  bng_punt_policer_configure (protocol, rate, burst);
  return 0;
}

VLIB_CLI_COMMAND (bng_punt_policer_command, static) = {
  .path = "bng_punt policer",
  .short_help =
    "bng_punt policer protocol <protocol> [rate <pps>] [burst <packets>]",
  .function = bng_punt_policer_command_fn,
};

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "osvbng control plane punt",
};

uword
unformat_bng_punt_protocol (unformat_input_t *input, va_list *args)
{
  int *result = va_arg (*args, int *);

  for (int i = 0; i < BNG_PUNT_N_PROTO; i++)
    if (unformat (input, bng_punt_proto_names[i]))
      {
	*result = i;
	return 1;
      }

  return 0;
}

u8 *
format_bng_punt_protocol (u8 *s, va_list *args)
{
  u32 protocol = va_arg (*args, u32);

  if (protocol >= BNG_PUNT_N_PROTO)
    return format (s, "unknown(%u)", protocol);
  return format (s, "%s", bng_punt_proto_names[protocol]);
}
