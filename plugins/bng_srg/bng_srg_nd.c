/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * The access circuit's Neighbor Discovery (osvbng ADR 0041, design/
 * dhcpv6-ipoe.md "The ND node"): a feature on the ip6-local arc of
 * every circuit the control plane enabled it on, ahead of VPP's own
 * ICMPv6 dispatch, so every ND message a subscriber sends is this
 * plugin's. ND never punts in osvbng (up-contract.md, audit item 7),
 * VPP's own responder would answer from the port's hardware address
 * and not a group's virtual MAC, and nothing a subscriber sends may
 * create a neighbor entry (the session is the entry).
 *
 * Per ICMPv6 message, after the rfc4861 validation (hop limit 255,
 * code 0, the checksum, the type's minimum length, every option
 * length non-zero; 6.1.1, 7.1.1, 7.1.2, 4.6):
 *
 *   RS   handed to the main thread's RA sender when the circuit has
 *        RA parameters (the answer is delayed 0 to MAX_RA_DELAY_TIME
 *        and rate limited, 6.2.6, so no worker answers in place),
 *        after an intake limit that is one subscriber's (osvbng ADR
 *        0089: one solicitation per subscriber per 3.5 s); dropped and
 *        counted otherwise
 *   NS   for one of the circuit's group's gateway addresses (the
 *        global list and the group's link-local): answered in place
 *        with the virtual MAC when the group is active (7.2.4; TR-459
 *        6.2.2, R-110), dropped and counted when backup; a DAD probe
 *        for the gateway (the unspecified source) is answered to
 *        all-nodes, the defence (rfc4862 5.4.3). Any other target is
 *        dropped: no proxy ND (7.2.8), a subscriber's address is
 *        reached by routing through its session. On an ungrouped
 *        circuit the NS continues to VPP's responder, which answers
 *        for the port's own addresses from the port MAC, the right
 *        identity there
 *   NA   dropped and counted: received ND never creates or updates an
 *        entry here (rfc9131 6.1.1's router SHOULD, deviated from and
 *        recorded; 11.1's spoofing vector on a shared access port)
 *   RA, Redirect  dropped and counted: no second router lives on a
 *        subscriber circuit (RA guard, rfc8106 7.2, rfc6104)
 *   an NS or NA sourced from the virtual MAC  another member's frame
 *        flooded here by the access network, dropped and counted
 *        (ADR 0037 point 7)
 *   anything else  continues down the arc (echo to the gateway is
 *        VPP's, DHCPv6 reaches bng_punt)
 *
 * Context B at control-plane rate; the reads are group and circuit
 * state the main thread writes under the barrier, the writes this
 * thread's counters. The RS handoff node (bng-srg-rs) runs on the main
 * thread and records the solicitation on the RA sender's state.
 *
 * A session bng_l2tp terminates has no circuit and its packets never
 * pass ip6-local on one, so its Router Solicitation comes by another
 * door (osvbng ADR 0087 points 24 and 25, design/l2tp.md "The Router
 * Solicitation"): that plugin's decap hands it to bng-srg-l2tp-rs, the
 * buffer at the IPv6 header and the session's index in the punt slots.
 * That node holds it to the same 6.1.1 checks, then to an intake limit
 * that is the session's own, and hands it to bng-srg-rs through the
 * same queue.
 */

#include <vnet/vnet.h>
#include <vnet/feature/feature.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/ip/ip6_packet.h>
#include <vnet/ip/icmp46_packet.h>
#include <vnet/ip/ip6.h>
#include <vnet/ip/ip6_link.h>
#include <vlib/buffer_node.h>
#include <vppinfra/xxhash.h>
#include <bng_srg/bng_srg.h>
#include <bng_punt/bng_punt.h>

static const u8 all_nodes_mac[6] = { 0x33, 0x33, 0, 0, 0, 1 };

/* ff02::1 (rfc4291 2.7.1). */
static const ip6_address_t all_nodes_addr = {
  .as_u8 = { 0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 },
};

/*
 * The Ethernet header with the exact tags (a circuit matching any
 * inner tag has no rewrite of its own, so the tags come from the
 * caller: the received frame's, the session's or the announce entry's).
 */
u32
bng_srg_l2_header (u8 *p, const u8 *dst_mac, const u8 *src_mac,
		   u16 outer_vlan, u16 inner_vlan, u16 outer_tpid,
		   u16 ethertype)
{
  ethernet_header_t *eth = (ethernet_header_t *) p;
  u8 *cur = p + sizeof (*eth);
  u16 tpid = outer_tpid ? outer_tpid : ETHERNET_TYPE_VLAN;

  clib_memcpy (eth->dst_address, dst_mac, 6);
  clib_memcpy (eth->src_address, src_mac, 6);
  if (outer_vlan && inner_vlan)
    {
      eth->type = clib_host_to_net_u16 (tpid);
      ethernet_vlan_header_t *svlan = (ethernet_vlan_header_t *) cur;
      svlan->priority_cfi_and_id = clib_host_to_net_u16 (outer_vlan & 0xfff);
      svlan->type = clib_host_to_net_u16 (ETHERNET_TYPE_VLAN);
      cur += sizeof (*svlan);
      ethernet_vlan_header_t *cvlan = (ethernet_vlan_header_t *) cur;
      cvlan->priority_cfi_and_id = clib_host_to_net_u16 (inner_vlan & 0xfff);
      cvlan->type = clib_host_to_net_u16 (ethertype);
      cur += sizeof (*cvlan);
    }
  else if (outer_vlan || inner_vlan)
    {
      u16 vid = outer_vlan ? outer_vlan : inner_vlan;
      eth->type = clib_host_to_net_u16 (outer_vlan ? tpid : ETHERNET_TYPE_VLAN);
      ethernet_vlan_header_t *tag = (ethernet_vlan_header_t *) cur;
      tag->priority_cfi_and_id = clib_host_to_net_u16 (vid & 0xfff);
      tag->type = clib_host_to_net_u16 (ethertype);
      cur += sizeof (*tag);
    }
  else
    eth->type = clib_host_to_net_u16 (ethertype);
  return cur - p;
}

u32
bng_srg_pppoe_l2_header (u8 *p, const u8 *dst_mac, const u8 *src_mac,
			 u16 outer_vlan, u16 inner_vlan, u16 outer_tpid,
			 u16 session_id)
{
  u32 l2 = bng_srg_l2_header (p, dst_mac, src_mac, outer_vlan, inner_vlan,
			      outer_tpid, ETHERNET_TYPE_PPPOE_SESSION);
  u8 *q = p + l2;
  /* rfc2516 section 4: VER 1, TYPE 1, CODE 0, the session id, a zero
   * LENGTH the caller patches; then PPP protocol 0x0057 (rfc5072 2). */
  q[0] = 0x11;
  q[1] = 0x00;
  *(u16 *) (q + 2) = clib_host_to_net_u16 (session_id);
  *(u16 *) (q + 4) = 0;
  *(u16 *) (q + 6) = clib_host_to_net_u16 (0x0057);
  return l2 + 8;
}

/* The octets between the PPPoE ethertype and the IPv6 header of a
 * frame bng_pppoe decapsulated: the 6 octet PPPoE header (rfc2516 4)
 * and the 2 octet PPP protocol (rfc5072 2). */
#define BNG_SRG_PPPOE_L3_GAP 8

/* A PPP link's frame: bng_pppoe decapsulated a 0x0057 session frame
 * into ip6-input by advancing past the PPPoE header and the PPP
 * protocol, so the two octets before l3_hdr_offset are 0x0057 and the
 * 0x8864 ethertype sits BNG_SRG_PPPOE_L3_GAP + 2 octets before it. A
 * plain IPv6 frame has 0x86dd before its IPv6 header, so both octet
 * pairs are checked and neither alone (ADR 0041 amendment point 3). */
static_always_inline int
bng_srg_nd_is_pppoe (const vlib_buffer_t *b)
{
  const u8 *l3;
  if (!(b->flags & VNET_BUFFER_F_L3_HDR_OFFSET_VALID) ||
      vnet_buffer (b)->l3_hdr_offset < BNG_SRG_PPPOE_L3_GAP + 2)
    return 0;
  l3 = b->data + vnet_buffer (b)->l3_hdr_offset;
  return *(const u16 *) (l3 - 2) == clib_host_to_net_u16 (0x0057) &&
	 *(const u16 *) (l3 - BNG_SRG_PPPOE_L3_GAP - 2) ==
	   clib_host_to_net_u16 (ETHERNET_TYPE_PPPOE_SESSION);
}

/* The IPv6 header every ND message shares: hop limit 255 (4.2 to
 * 4.4), ICMPv6 next header, the lengths filled by the caller. */
static ip6_header_t *
ip6_nd_header (u8 *p, const ip6_address_t *src, const ip6_address_t *dst,
	       u16 payload_length)
{
  ip6_header_t *ip = (ip6_header_t *) p;
  ip->ip_version_traffic_class_and_flow_label = clib_host_to_net_u32 (6 << 28);
  ip->payload_length = clib_host_to_net_u16 (payload_length);
  ip->protocol = IP_PROTOCOL_ICMP6;
  ip->hop_limit = 255;
  ip->src_address = *src;
  ip->dst_address = *dst;
  return ip;
}

/* The ICMPv6 checksum over the pseudo-header (rfc4443 2.3, rfc8200
 * 8.1): the buffer's current data is the IPv6 header. */
static void
icmp6_checksum (vlib_main_t *vm, vlib_buffer_t *b, ip6_header_t *ip,
		icmp46_header_t *icmp)
{
  int bogus = 0;
  icmp->checksum = 0;
  icmp->checksum = ip6_tcp_udp_icmp_compute_checksum (vm, b, ip, &bogus);
}

/*
 * A Neighbor Advertisement (rfc4861 4.4) appended at the buffer's
 * current data (the caller wrote the L2 header and advanced past it):
 * the flags as given, the target, the Target Link-Layer Address option
 * (4.6.1, length 1 for Ethernet, rfc2464 5). The buffer ends up with
 * its current data at the L2 header and its length the whole frame.
 */
void
bng_srg_build_na (vlib_main_t *vm, vlib_buffer_t *b,
		  const ip6_address_t *target, const ip6_address_t *src,
		  const ip6_address_t *dst, const u8 *tll_mac, u32 flags)
{
  const u16 icmp_len = sizeof (icmp6_neighbor_solicitation_or_advertisement_header_t) +
		       sizeof (icmp6_neighbor_discovery_ethernet_link_layer_address_option_t);
  u8 *p = vlib_buffer_get_current (b);
  ip6_header_t *ip = ip6_nd_header (p, src, dst, icmp_len);
  icmp6_neighbor_solicitation_or_advertisement_header_t *na =
    (void *) (ip + 1);
  icmp6_neighbor_discovery_ethernet_link_layer_address_option_t *opt =
    (void *) (na + 1);

  na->icmp.type = ICMP6_neighbor_advertisement;
  na->icmp.code = 0;
  na->advertisement_flags = clib_host_to_net_u32 (flags);
  na->target_address = *target;
  opt->header.type = ICMP6_NEIGHBOR_DISCOVERY_OPTION_target_link_layer_address;
  opt->header.n_data_u64s = 1;
  clib_memcpy (opt->ethernet_address, tll_mac, 6);
  b->current_length += sizeof (*ip) + icmp_len;
  icmp6_checksum (vm, b, ip, &na->icmp);
  vlib_buffer_reset (b);
}

/*
 * A Neighbor Solicitation (rfc4861 4.3) for target, appended as
 * bng_srg_build_na appends its message: the Source Link-Layer Address
 * option (4.6.1) so the answer needs no resolution of us. The probe of
 * a subscriber (7.2.2: unicast to the neighbour, osvbng ADR 0105).
 */
void
bng_srg_build_ns (vlib_main_t *vm, vlib_buffer_t *b,
		  const ip6_address_t *target, const ip6_address_t *src,
		  const ip6_address_t *dst, const u8 *sll_mac)
{
  const u16 icmp_len = sizeof (icmp6_neighbor_solicitation_or_advertisement_header_t) +
		       sizeof (icmp6_neighbor_discovery_ethernet_link_layer_address_option_t);
  u8 *p = vlib_buffer_get_current (b);
  ip6_header_t *ip = ip6_nd_header (p, src, dst, icmp_len);
  icmp6_neighbor_solicitation_or_advertisement_header_t *ns =
    (void *) (ip + 1);
  icmp6_neighbor_discovery_ethernet_link_layer_address_option_t *opt =
    (void *) (ns + 1);

  ns->icmp.type = ICMP6_neighbor_solicitation;
  ns->icmp.code = 0;
  ns->advertisement_flags = 0;
  ns->target_address = *target;
  opt->header.type = ICMP6_NEIGHBOR_DISCOVERY_OPTION_source_link_layer_address;
  opt->header.n_data_u64s = 1;
  clib_memcpy (opt->ethernet_address, sll_mac, 6);
  b->current_length += sizeof (*ip) + icmp_len;
  icmp6_checksum (vm, b, ip, &ns->icmp);
  vlib_buffer_reset (b);
}

/* rfc8106 5.2: the DNSSL field is a multiple of 8 octets. */
static u32
dnssl_padded (u32 len)
{
  return (len + 7) & ~7u;
}

/*
 * A Router Advertisement (rfc4861 4.2, 6.2.3; design/dhcpv6-ipoe.md
 * "The RA sender") appended at the buffer's current data: Cur Hop
 * Limit, M and O, Router Lifetime as given (zero for a final RA,
 * 6.2.5), Reachable Time and Retrans Timer unspecified, then the
 * Source Link-Layer Address option when include_sll (4.6.1; a PPP
 * link omits it, ADR 0041 amendment point 3), the MTU option (4.6.4),
 * one RDNSS option (rfc8106 5.1) and one DNSSL option (rfc8106 5.2)
 * when configured, each with lifetime 3 x MaxRtrAdvInterval (5.1's
 * default), and one Prefix Information option per advertised prefix
 * (4.6.2; a link's SLAAC /64, an IPoE circuit none). The buffer ends up
 * with its current data at the L2 header and its length the whole frame.
 */
void
bng_srg_build_ra (vlib_main_t *vm, vlib_buffer_t *b, const bng_srg_ra_t *ra,
		  const ip6_address_t *src, const ip6_address_t *dst,
		  const u8 *sll_mac, u16 router_lifetime, u32 mtu,
		  int include_sll)
{
  u8 *p = vlib_buffer_get_current (b);
  ip6_header_t *ip = (ip6_header_t *) p;
  icmp6_router_advertisement_header_t *rah = (void *) (ip + 1);
  u8 *cur = (u8 *) (rah + 1);
  u32 dns_lifetime = 3 * (u32) ra->max_interval;

  rah->icmp.type = ICMP6_router_advertisement;
  rah->icmp.code = 0;
  rah->current_hop_limit = ra->hop_limit;
  rah->flags = (ra->managed ? ICMP6_ROUTER_DISCOVERY_FLAG_ADDRESS_CONFIG_VIA_DHCP : 0) |
	       (ra->other ? ICMP6_ROUTER_DISCOVERY_FLAG_OTHER_CONFIG_VIA_DHCP : 0);
  rah->router_lifetime_in_sec = clib_host_to_net_u16 (router_lifetime);
  rah->neighbor_reachable_time_in_msec = 0;
  rah->time_in_msec_between_retransmitted_neighbor_solicitations = 0;

  if (include_sll)
    {
      icmp6_neighbor_discovery_ethernet_link_layer_address_option_t *o =
	(void *) cur;
      o->header.type = ICMP6_NEIGHBOR_DISCOVERY_OPTION_source_link_layer_address;
      o->header.n_data_u64s = 1;
      clib_memcpy (o->ethernet_address, sll_mac, 6);
      cur += sizeof (*o);
    }
  {
    icmp6_neighbor_discovery_mtu_option_t *o = (void *) cur;
    o->header.type = ICMP6_NEIGHBOR_DISCOVERY_OPTION_mtu;
    o->header.n_data_u64s = 1;
    o->unused = 0;
    o->mtu = clib_host_to_net_u32 (mtu);
    cur += sizeof (*o);
  }
  if (ra->n_dns)
    {
      /* Type 25, Length 1 + 2 per address, Reserved, Lifetime, the
       * addresses (rfc8106 5.1). */
      cur[0] = 25; /* RDNSS, rfc8106 5.1 (not in VPP's option list) */
      cur[1] = 1 + 2 * ra->n_dns;
      cur[2] = cur[3] = 0;
      *(u32 *) (cur + 4) = clib_host_to_net_u32 (dns_lifetime);
      clib_memcpy (cur + 8, ra->dns, 16 * ra->n_dns);
      cur += 8 + 16 * ra->n_dns;
    }
  if (ra->dnssl_len)
    {
      /* Type 31, Length 1 + the padded names in units of 8, Reserved,
       * Lifetime, the names padded with zero octets (rfc8106 5.2). */
      u32 padded = dnssl_padded (ra->dnssl_len);
      cur[0] = ICMP6_NEIGHBOR_DISCOVERY_OPTION_dns_search_list;
      cur[1] = 1 + padded / 8;
      cur[2] = cur[3] = 0;
      *(u32 *) (cur + 4) = clib_host_to_net_u32 (dns_lifetime);
      clib_memset (cur + 8, 0, padded);
      clib_memcpy (cur + 8, ra->dnssl, ra->dnssl_len);
      cur += 8 + padded;
    }
  for (u32 i = 0; i < ra->n_prefixes; i++)
    {
      /* Type 3, Length 4, Prefix Length, L and A, Valid, Preferred,
       * Reserved2 zero, the prefix (rfc4861 4.6.2). */
      const bng_srg_ra_prefix_t *pi = &ra->prefixes[i];
      icmp6_neighbor_discovery_prefix_information_option_t *o = (void *) cur;
      o->header.type = ICMP6_NEIGHBOR_DISCOVERY_OPTION_prefix_information;
      o->header.n_data_u64s = 4;
      o->dst_address_length = pi->prefix_len;
      o->flags = pi->flags;
      o->valid_time = clib_host_to_net_u32 (pi->valid_lifetime);
      o->preferred_time = clib_host_to_net_u32 (pi->preferred_lifetime);
      o->unused = 0;
      o->dst_address = pi->prefix;
      cur += sizeof (*o);
    }
  ip6_nd_header (p, src, dst, cur - (u8 *) rah);
  b->current_length += cur - p;
  icmp6_checksum (vm, b, ip, &rah->icmp);
  vlib_buffer_reset (b);
}

/* ---- The ND node ---- */

typedef enum
{
  BNG_SRG_ND_NEXT_DROP,
  BNG_SRG_ND_NEXT_TX,
  BNG_SRG_ND_N_NEXT,
} bng_srg_nd_next_t;

#define foreach_bng_srg_nd_error                                              \
  _ (NA_REPLIED, "gateway NS answered with the virtual MAC")                  \
  _ (NA_DROPPED_BACKUP, "gateway NS dropped, group is backup")                \
  _ (NOT_GATEWAY, "NS for a target that is not a gateway, dropped")           \
  _ (NA_DROPPED, "NA from the subscriber side, dropped")                      \
  _ (RA_GUARD, "RA or redirect from the subscriber side, dropped")            \
  _ (OWN_ANNOUNCE, "the group's own announcement, not answered")              \
  _ (RS_HANDED, "RS handed to the RA sender")                                 \
  _ (RS_COPIED, "RS copied toward the punt path")                             \
  _ (NA_HANDED, "NA of a probed subscriber handed to the prober")             \
  _ (RS_NO_RA, "RS on a circuit without RA parameters, dropped")              \
  _ (RS_LIMITED, "RS over its subscriber's intake limit, dropped")            \
  _ (RS_CONGESTED, "RS dropped, the handoff queue is full")                   \
  _ (INVALID, "ND message failing rfc4861 validation, dropped")

typedef enum
{
#define _(sym, str) BNG_SRG_ND_ERROR_##sym,
  foreach_bng_srg_nd_error
#undef _
    BNG_SRG_ND_N_ERROR,
} bng_srg_nd_error_t;

static char *bng_srg_nd_error_strings[] = {
#define _(sym, str) str,
  foreach_bng_srg_nd_error
#undef _
};

typedef struct
{
  u32 sw_if_index;
  u8 type;
  u8 action; /* 0 passed on, else BNG_SRG_ND_ERROR_* + 1 */
  ip6_address_t target;
} bng_srg_nd_trace_t;

static u8 *
format_bng_srg_nd_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  bng_srg_nd_trace_t *t = va_arg (*args, bng_srg_nd_trace_t *);
  s = format (s, "bng-srg-nd: sw_if_index %u icmp6 type %u target %U: %s",
	      t->sw_if_index, t->type, format_ip6_address, &t->target,
	      t->action ? bng_srg_nd_error_strings[t->action - 1] : "passed on");
  return s;
}

/*
 * rfc4861 6.1.1, 7.1.1, 7.1.2 and 4.6: the options walk. Returns the
 * presence of a Source Link-Layer Address option, or -1 when an option
 * has length zero or runs past the message.
 */
static_always_inline int
nd_options_ok (const u8 *opts, const u8 *end)
{
  int sllao = 0;
  while (opts < end)
    {
      if (end - opts < 8 || opts[1] == 0)
	return -1;
      u32 len = opts[1] * 8;
      if (opts + len > end)
	return -1;
      if (opts[0] == ICMP6_NEIGHBOR_DISCOVERY_OPTION_source_link_layer_address)
	sllao = 1;
      opts += len;
    }
  return sllao;
}

/*
 * What every ND message is held to before its type is acted on
 * (rfc4861 6.1.1, 7.1.1, 7.1.2 and 4.6), by the ND node and by
 * bng-srg-l2tp-rs alike: hop limit 255, code 0, the ICMP length within the
 * buffer, the checksum (ip6-local's head may have computed it already),
 * the type's minimum length, every option length non-zero. The buffer
 * is at the IPv6 header and the type is one of the five. Returns the
 * presence of a Source Link-Layer Address option, or -1 for a message
 * to discard.
 */
static_always_inline int
nd_message_valid (vlib_main_t *vm, vlib_buffer_t *b, const ip6_header_t *ip)
{
  const icmp46_header_t *icmp = (const void *) (ip + 1);
  u16 len = clib_net_to_host_u16 (ip->payload_length);
  u32 flags = b->flags, fixed;

  if (ip->hop_limit != 255 || icmp->code != 0 ||
      len > b->current_length - sizeof (*ip))
    return -1;
  if (!(flags & VNET_BUFFER_F_L4_CHECKSUM_COMPUTED))
    flags = ip6_tcp_udp_icmp_validate_checksum (vm, b);
  if (!(flags & VNET_BUFFER_F_L4_CHECKSUM_CORRECT))
    return -1;
  switch (icmp->type)
    {
    case ICMP6_router_solicitation:
      fixed = 8;
      break;
    case ICMP6_router_advertisement:
      fixed = 16;
      break;
    case ICMP6_neighbor_solicitation:
    case ICMP6_neighbor_advertisement:
      fixed = 24;
      break;
    default: /* redirect */
      fixed = 40;
      break;
    }
  if (len < fixed)
    return -1;
  return nd_options_ok ((const u8 *) icmp + fixed, (const u8 *) icmp + len);
}

/* rfc4861 6.1.1's last check: "If the IP source address is the
 * unspecified address, there is no source link-layer address option in
 * the message". */
static_always_inline int
rs_source_valid (const ip6_header_t *ip, int sllao)
{
  return !(sllao && ip6_address_is_unspecified (&ip->src_address));
}

/* ff02::1:ffXX:XXXX, the solicited-node group (rfc4291 2.7.1). */
static_always_inline int
is_solicited_node (const ip6_address_t *a)
{
  return a->as_u32[0] == clib_host_to_net_u32 (0xff020000) &&
	 a->as_u32[1] == 0 && a->as_u32[2] == clib_host_to_net_u32 (1) &&
	 (a->as_u32[3] & clib_host_to_net_u32 (0xff000000)) ==
	   clib_host_to_net_u32 (0xff000000);
}

/*
 * The NS becomes the NA in place (rfc4861 7.2.4; DH6-393 to DH6-396):
 * R=1 (a router), O=1 (neither anycast nor proxied), the target copied;
 * a unicast source gets S=1 and the advertisement unicast to it, the
 * unspecified source (a DAD probe for the gateway) S=0 to all-nodes;
 * the Target Link-Layer Address option carries the virtual MAC, the
 * IPv6 source is the targeted address (4.4: an address of the
 * interface). The received Ethernet header and tags are reused with
 * the addresses rewritten, as the ARP responder does, and the frame
 * leaves on the port.
 */
static_always_inline void
make_na (vlib_main_t *vm, vnet_main_t *vnm, vlib_buffer_t *b,
	 ip6_header_t *ip, const bng_srg_t *srg, u32 sw_if_index, int is_pppoe)
{
  icmp6_neighbor_solicitation_or_advertisement_header_t *h = (void *) (ip + 1);
  icmp6_neighbor_discovery_ethernet_link_layer_address_option_t *opt =
    (void *) (h + 1);
  ethernet_header_t *eth =
    (ethernet_header_t *) (b->data + vnet_buffer (b)->l2_hdr_offset);
  vnet_hw_interface_t *hw = vnet_get_sup_hw_interface (vnm, sw_if_index);
  ip6_address_t target = h->target_address;
  u32 flags = ICMP6_NEIGHBOR_ADVERTISEMENT_FLAG_ROUTER |
	      ICMP6_NEIGHBOR_ADVERTISEMENT_FLAG_OVERRIDE;
  /*
   * No Target Link-Layer Address option on a PPP link: PPP has no
   * link-layer address (rfc4861 4.6.1, 7.2.4; ADR 0041 amendment point
   * 3), so the NA is just the NS/NA header.
   */
  u16 icmp_len = is_pppoe ? sizeof (*h) : sizeof (*h) + sizeof (*opt);

  if (ip6_address_is_unspecified (&ip->src_address))
    {
      ip->dst_address = all_nodes_addr;
      clib_memcpy (eth->dst_address, all_nodes_mac, 6);
    }
  else
    {
      flags |= ICMP6_NEIGHBOR_ADVERTISEMENT_FLAG_SOLICITED;
      ip->dst_address = ip->src_address;
      clib_memcpy (eth->dst_address, eth->src_address, 6);
    }
  ip->src_address = target;
  ip->hop_limit = 255;
  ip->payload_length = clib_host_to_net_u16 (icmp_len);
  clib_memcpy (eth->src_address, srg->virtual_mac.bytes, 6);

  h->icmp.type = ICMP6_neighbor_advertisement;
  h->icmp.code = 0;
  h->advertisement_flags = clib_host_to_net_u32 (flags);
  if (!is_pppoe)
    {
      opt->header.type =
	ICMP6_NEIGHBOR_DISCOVERY_OPTION_target_link_layer_address;
      opt->header.n_data_u64s = 1;
      clib_memcpy (opt->ethernet_address, srg->virtual_mac.bytes, 6);
    }
  else
    {
      /* The PPPoE header stays between the L2 header and the IPv6 one,
       * BNG_SRG_PPPOE_L3_GAP octets before the IPv6 header; its LENGTH
       * (rfc2516 4, at offset 4 of the header) becomes the NA's: PPP
       * protocol 2 + IPv6 header 40 + the NA's ICMPv6. */
      u8 *pppoe =
	b->data + vnet_buffer (b)->l3_hdr_offset - BNG_SRG_PPPOE_L3_GAP;
      *(u16 *) (pppoe + 4) =
	clib_host_to_net_u16 (2 + sizeof (*ip) + icmp_len);
    }

  /* The NA may be longer than a DAD NS (no option) and shorter than an
   * NS with unknown options: the length is the NA's own. The ICMPv6
   * checksum is over the IPv6 payload only; the PPPoE bytes are before
   * the IPv6 header and outside it. */
  b->current_length = sizeof (*ip) + icmp_len;
  icmp6_checksum (vm, b, ip, &h->icmp);

  vlib_buffer_advance (b, -(word) (b->current_data -
				   vnet_buffer (b)->l2_hdr_offset));
  vnet_buffer (b)->sw_if_index[VLIB_TX] = hw->sw_if_index;
  b->flags |= VNET_BUFFER_F_LOCALLY_ORIGINATED;
}

/* The tags as the frame carries them (ethernet-input recorded the
 * depth; the values are read from the bytes). */
static_always_inline void
frame_tags (const ethernet_header_t *eth, u16 *outer, u16 *inner, u16 *tpid)
{
  u16 type = clib_net_to_host_u16 (eth->type);
  *outer = *inner = *tpid = 0;
  if (ethernet_frame_is_tagged (type))
    {
      const ethernet_vlan_header_t *tag = (const void *) (eth + 1);
      *tpid = type;
      *outer = clib_net_to_host_u16 (tag->priority_cfi_and_id) & 0xfff;
      if (clib_net_to_host_u16 (tag->type) == ETHERNET_TYPE_VLAN)
	*inner = clib_net_to_host_u16 (tag[1].priority_cfi_and_id) & 0xfff;
    }
}

/* A PPP link's session id, from the PPPoE header between the L2 and
 * IPv6 headers of a frame bng_srg_nd_is_pppoe recognised. */
static_always_inline u16
frame_pppoe_session (const vlib_buffer_t *b)
{
  return clib_net_to_host_u16 (
    *(const u16 *) (b->data + vnet_buffer (b)->l3_hdr_offset -
		    BNG_SRG_PPPOE_L3_GAP + 2));
}

/*
 * A circuit's RS intake limit (osvbng ADR 0089 points 1 and 3). The
 * solicitation comes before any session, so the subscriber is read
 * from the frame: the tag pair on a circuit that matches any inner tag,
 * where a tag pair is one line whatever MAC speaks on it, and the
 * source MAC on every other circuit; a PPP link adds its session id.
 * One subscriber hands over one solicitation per
 * BNG_SRG_RS_MIN_INTERVAL. Its record is one slot of this thread's
 * table, which a subscriber hashing to the same slot takes over: the
 * limit then forgets the first, and no subscriber ever spends another's
 * budget. Returns whether this solicitation may be handed over.
 */
static_always_inline int
rs_subscriber_admit (bng_srg_per_thread_t *pt, vnet_main_t *vnm,
		     const vlib_buffer_t *b, u32 sw_if_index, int is_pppoe,
		     f64 now)
{
  const ethernet_header_t *eth =
    (const void *) (b->data + vnet_buffer (b)->l2_hdr_offset);
  const vnet_sw_interface_t *si = vnet_get_sw_interface (vnm, sw_if_index);
  bng_srg_rs_intake_t *e;
  u16 outer, inner, tpid;
  /* The MAC's six octets and the session id's two. */
  union
  {
    u8 mac[6];
    u16 words[4];
    u64 as_u64;
  } who = { .as_u64 = 0 };
  u64 k0, k1;

  frame_tags (eth, &outer, &inner, &tpid);
  k0 = (u64) sw_if_index | (u64) outer << 32 | (u64) inner << 48;
  if (!(si->type == VNET_SW_INTERFACE_TYPE_SUB &&
	si->sub.eth.flags.inner_vlan_id_any))
    clib_memcpy_fast (who.mac, eth->src_address, 6);
  if (is_pppoe == 1)
    who.words[3] = frame_pppoe_session (b);
  else if (is_pppoe)
    /* The caller's other kind of message from the same subscriber (a
     * probed one's Neighbor Advertisement), limited apart from its
     * solicitations: the session id no session has (rfc2516 5.4). */
    who.words[3] = 0xffff;
  k1 = who.as_u64;

  e = &pt->rs_intake[clib_xxhash (k0 ^ clib_xxhash (k1)) &
		     (BNG_SRG_RS_INTAKE_SLOTS - 1)];
  if (e->key[0] == k0 && e->key[1] == k1 &&
      now - e->last < BNG_SRG_RS_MIN_INTERVAL)
    return 0;
  e->key[0] = k0;
  e->key[1] = k1;
  e->last = now;
  return 1;
}

/* An L2TP link's RS intake limit (osvbng ADR 0087 point 25): a count per
 * thread in the current second, in this thread's pair of arrays, for
 * the one session the index names. */
static_always_inline int
rs_within_budget (u32 *seconds, u32 *counts, u32 index, u32 limit, f64 now)
{
  u32 second = (u32) now;
  if (seconds[index] != second)
    {
      seconds[index] = second;
      counts[index] = 0;
    }
  if (counts[index] >= limit)
    return 0;
  counts[index]++;
  return 1;
}

VLIB_NODE_FN (bng_srg_nd_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  bng_srg_main_t *sm = &bng_srg_main;
  vnet_main_t *vnm = sm->vnet_main;
  bng_srg_per_thread_t *pt = &sm->per_thread[vm->thread_index];
  u32 n_left_from, *from, *to_next, next_index;
  u32 counts[BNG_SRG_ND_N_ERROR] = { 0 };
  u32 handoff[VLIB_FRAME_SIZE], n_handoff = 0;
  u32 punts[VLIB_FRAME_SIZE], n_punt = 0;
  f64 now = vlib_time_now (vm);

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
	  ip6_header_t *ip0 = vlib_buffer_get_current (b0);
	  u32 sw_if_index0 = vnet_buffer (b0)->sw_if_index[VLIB_RX];
	  u32 next0 = BNG_SRG_ND_NEXT_DROP;
	  int handoff0 = 0;
	  u8 action0 = 0, type0 = 0;
	  ip6_address_t target0 = { 0 };
	  /* A PPP link's ND carries no link-layer option and its RS names
	   * the session id (ADR 0041 amendment point 3). */
	  int is_pppoe0 = bng_srg_nd_is_pppoe (b0);

	  from += 1;
	  n_left_from -= 1;
	  to_next[0] = bi0;
	  to_next += 1;
	  n_left_to_next -= 1;

	  if (ip0->protocol != IP_PROTOCOL_ICMP6 ||
	      !(b0->flags & VNET_BUFFER_F_L2_HDR_OFFSET_VALID))
	    {
	      vnet_feature_next (&next0, b0);
	      goto trace;
	    }
	  {
	    icmp46_header_t *icmp0 = (void *) (ip0 + 1);
	    int sllao0;
	    const u8 *src_mac0 =
	      ((ethernet_header_t *) (b0->data + vnet_buffer (b0)->l2_hdr_offset))
		->src_address;
	    bng_srg_t *srg0;
	    u32 srg_index0 = ~0;

	    type0 = icmp0->type;
	    if (type0 < ICMP6_router_solicitation || type0 > ICMP6_redirect)
	      {
		vnet_feature_next (&next0, b0);
		goto trace;
	      }
	    if (type0 == ICMP6_router_solicitation)
	      {
		/*
		 * A circuit RS needs circuit RA parameters here; a PPP
		 * link's RA state is keyed by the session, which the
		 * worker cannot look up, so a link RS is handed off and
		 * the main thread resolves it (ADR 0041 amendment point
		 * 1). A pure-PPPoE circuit has no circuit RA.
		 */
		if (!is_pppoe0 &&
		    (sw_if_index0 >= vec_len (sm->ra_by_sw_if_index) ||
		     sm->ra_by_sw_if_index[sw_if_index0] == ~0))
		  {
		    action0 = BNG_SRG_ND_ERROR_RS_NO_RA;
		    goto counted;
		  }
		/* The subscriber's limit before the checksum: one that
		 * floods pays for one validation per interval, not for
		 * one a packet. */
		if (!rs_subscriber_admit (pt, vnm, b0, sw_if_index0, is_pppoe0,
					  now))
		  {
		    action0 = BNG_SRG_ND_ERROR_RS_LIMITED;
		    goto counted;
		  }
	      }
	    /* 6.1.1, 7.1.1, 7.1.2: hop limit 255, code 0, the checksum,
	     * the minimum length, every option length non-zero. */
	    sllao0 = nd_message_valid (vm, b0, ip0);
	    if (sllao0 < 0)
	      goto invalid;

	    switch (type0)
	      {
	      case ICMP6_router_advertisement:
	      case ICMP6_redirect:
		/* RA guard (rfc8106 7.2): no second router on a
		 * subscriber circuit; 8.3: a host sends no redirect. */
		action0 = BNG_SRG_ND_ERROR_RA_GUARD;
		break;

	      case ICMP6_neighbor_advertisement:
		target0 = ((icmp6_neighbor_solicitation_or_advertisement_header_t *) icmp0)
			    ->target_address;
		if (bng_srg_circuit_owns_mac (sw_if_index0, src_mac0))
		  action0 = BNG_SRG_ND_ERROR_OWN_ANNOUNCE;
		/*
		 * While a subscriber is probed (1.10, osvbng ADR 0105)
		 * its advertisement is the answer: handed to the main
		 * thread, which knows whose it is, under the limit a
		 * solicitation is under, kept apart from it. Nothing is
		 * learnt from it but that its sender is there.
		 */
		else if (sm->n_probing && !is_pppoe0)
		  {
		    if (rs_subscriber_admit (pt, vnm, b0, sw_if_index0, 2,
					     now))
		      {
			handoff0 = 1;
			action0 = BNG_SRG_ND_ERROR_NA_HANDED;
		      }
		    else
		      action0 = BNG_SRG_ND_ERROR_NA_DROPPED;
		  }
		else
		  action0 = BNG_SRG_ND_ERROR_NA_DROPPED;
		break;

	      case ICMP6_router_solicitation:
		/* 6.1.1: no Source Link-Layer Address option with the
		 * unspecified source. */
		if (!rs_source_valid (ip0, sllao0))
		  goto invalid;
		/* Answered by the main thread after the 6.2.6 delay;
		 * the frame travels through the handoff queue. */
		handoff0 = 1;
		action0 = BNG_SRG_ND_ERROR_RS_HANDED;
		/*
		 * A copy for the control plane, which may start a session
		 * of it (1.10, osvbng ADR 0105): from a link-local source,
		 * since the session's probe and its RA need the
		 * subscriber's address and one that has none yet
		 * solicits again when it has (rfc4861 6.3.7); never a PPP
		 * link's, whose session exists. bng_punt drops the copy
		 * where the interface is not enabled for it. The answer
		 * stays the box's, above.
		 */
		if (!is_pppoe0 && sm->rs_punt_next != ~0 &&
		    ip6_address_is_link_local_unicast (&ip0->src_address))
		  {
		    /* vlib_buffer_copy copies from the current data on, so
		     * the frame is at its Ethernet header for the copy and
		     * back at its IPv6 header after it. */
		    i32 to_l2 =
		      vnet_buffer (b0)->l2_hdr_offset - b0->current_data;
		    vlib_buffer_t *c0;
		    vlib_buffer_advance (b0, to_l2);
		    c0 = vlib_buffer_copy (vm, b0);
		    vlib_buffer_advance (b0, -to_l2);
		    if (c0)
		      {
			vnet_buffer (c0)->sw_if_index[VLIB_RX] = sw_if_index0;
			vnet_buffer_punt_protocol (c0) = BNG_PUNT_PROTO_ND_RS;
			punts[n_punt++] = vlib_get_buffer_index (vm, c0);
			counts[BNG_SRG_ND_ERROR_RS_COPIED]++;
		      }
		  }
		break;

	      case ICMP6_neighbor_solicitation:
		{
		  icmp6_neighbor_solicitation_or_advertisement_header_t *ns0 =
		    (void *) icmp0;
		  target0 = ns0->target_address;
		  /* 7.1.1: the target is never multicast; an unspecified
		   * source goes to a solicited-node group and carries no
		   * Source Link-Layer Address option. */
		  if (ip6_address_is_multicast (&target0))
		    goto invalid;
		  if (ip6_address_is_unspecified (&ip0->src_address) &&
		      (sllao0 || !is_solicited_node (&ip0->dst_address)))
		    goto invalid;
		  if (!vec_len (bng_srg_circuit_groups (sw_if_index0)))
		    {
		      /* Ungrouped: VPP answers for the port's own
		       * addresses from the port MAC. */
		      vnet_feature_next (&next0, b0);
		      break;
		    }
		  if (bng_srg_circuit_owns_mac (sw_if_index0, src_mac0))
		    {
		      action0 = BNG_SRG_ND_ERROR_OWN_ANNOUNCE;
		      break;
		    }
		  /* The group of the circuit whose gateway the target is
		   * (4.4.8: a circuit may be in several). */
		  srg0 = bng_srg_group_for6 (sw_if_index0, &target0, &srg_index0);
		  if (!srg0)
		    {
		      action0 = BNG_SRG_ND_ERROR_NOT_GATEWAY;
		      break;
		    }
		  if (!srg0->is_active)
		    {
		      action0 = BNG_SRG_ND_ERROR_NA_DROPPED_BACKUP;
		      pt->na_dropped_backup[srg_index0]++;
		      break;
		    }
		  make_na (vm, vnm, b0, ip0, srg0, sw_if_index0, is_pppoe0);
		  next0 = BNG_SRG_ND_NEXT_TX;
		  action0 = BNG_SRG_ND_ERROR_NA_REPLIED;
		  pt->na_replied[srg_index0]++;
		  break;
		}
	      }
	    goto counted;
	  invalid:
	    action0 = BNG_SRG_ND_ERROR_INVALID;
	  counted:
	    if (action0)
	      {
		/* A drop is counted once, by error-drop from b->error;
		 * the node counts only what it does not drop. */
		if (next0 == BNG_SRG_ND_NEXT_DROP && !handoff0)
		  b0->error = node->errors[action0];
		else
		  counts[action0]++;
	      }
	  }
	trace:
	  if (PREDICT_FALSE ((node->flags & VLIB_NODE_FLAG_TRACE) &&
			     (b0->flags & VLIB_BUFFER_IS_TRACED)))
	    {
	      bng_srg_nd_trace_t *t = vlib_add_trace (vm, node, b0, sizeof (*t));
	      t->sw_if_index = sw_if_index0;
	      t->type = type0;
	      t->action = action0 ? action0 + 1 : 0;
	      t->target = target0;
	    }

	  if (handoff0)
	    {
	      /* Not a graph arc: the handoff queue to the main thread. */
	      to_next -= 1;
	      n_left_to_next += 1;
	      /* bng-srg-rs tells a circuit's solicitation from an L2TP
	       * link's by this slot, which nothing on the way here wrote. */
	      vnet_buffer_punt_kind (b0) = BNG_PUNT_KIND_INTERFACE;
	      handoff[n_handoff++] = bi0;
	      continue;
	    }
	  vlib_validate_buffer_enqueue_x1 (vm, node, next_index, to_next,
					   n_left_to_next, bi0, next0);
	}
      vlib_put_next_frame (vm, node, next_index, n_left_to_next);
    }

  if (n_handoff)
    {
      /*
       * One enqueue for the frame's solicitations: the queue holds a
       * fixed number of elements whatever each carries, and one element
       * per solicitation let a burst from 64 subscribers fill it (osvbng
       * ADR 0089: the queue is shared by every subscriber, so it is
       * spent a frame at a time, not a packet). A full queue frees what
       * it could not take (vlib buffer_funcs.c, the single-thread
       * enqueue's drop list), so those buffers are gone either way.
       * Freeing them here as well put a buffer on the free list twice:
       * two owners later, and the RX frames written into it reached
       * ip4-input with a length or an ethertype that was not theirs.
       */
      u32 n_enq = vlib_buffer_enqueue_to_single_thread (
	vm, node, sm->rs_fq_index, handoff, 0, n_handoff);
      counts[BNG_SRG_ND_ERROR_RS_HANDED] -= n_handoff - n_enq;
      counts[BNG_SRG_ND_ERROR_RS_CONGESTED] += n_handoff - n_enq;
    }
  if (n_punt)
    vlib_buffer_enqueue_to_single_next (vm, node, punts, sm->rs_punt_next,
					n_punt);
  for (u32 i = 0; i < BNG_SRG_ND_N_ERROR; i++)
    if (counts[i])
      vlib_node_increment_counter (vm, node->node_index, i, counts[i]);
  return frame->n_vectors;
}

VLIB_REGISTER_NODE (bng_srg_nd_node) = {
  .name = "bng-srg-nd",
  .vector_size = sizeof (u32),
  .format_trace = format_bng_srg_nd_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = BNG_SRG_ND_N_ERROR,
  .error_strings = bng_srg_nd_error_strings,
  .n_next_nodes = BNG_SRG_ND_N_NEXT,
  .next_nodes = {
    [BNG_SRG_ND_NEXT_DROP] = "error-drop",
    [BNG_SRG_ND_NEXT_TX] = "interface-output",
  },
};

/* At the head of ip6-local's arc, ahead of VPP's ICMPv6 dispatch. */
VNET_FEATURE_INIT (bng_srg_nd_feat, static) = {
  .arc_name = "ip6-local",
  .node_name = "bng-srg-nd",
  .runs_before = VNET_FEATURES ("ip6-local-end-of-arc"),
};

/* ---- The RS handoff node, main thread ---- */

/*
 * The RS arrives from a worker through the frame queue with the buffer
 * as the ND node left it: current data at the IPv6 header, the L2
 * header at l2_hdr_offset. The solicitation is recorded on the RA
 * sender's state (its tags read from the frame, since an inner-any
 * circuit has no rewrite to answer with) and the buffer freed; the
 * answer is the RA process's, after the rfc4861 6.2.6 delay.
 *
 * An L2TP link's RS says so in the punt kind slot and names its session
 * in the handle; it has no L2 header to read and nothing else of it is
 * read (a PPP link has no link-layer address, rfc4861 4.1 and 4.6.1, so
 * its Source Link-Layer Address option means nothing; osvbng ADR 0087
 * point 24).
 */
VLIB_NODE_FN (bng_srg_rs_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  u32 *from = vlib_frame_vector_args (frame);
  u32 n = frame->n_vectors, n_free = 0;
  u32 to_free[VLIB_FRAME_SIZE];

  for (u32 i = 0; i < n; i++)
    {
      vlib_buffer_t *b = vlib_get_buffer (vm, from[i]);
      to_free[n_free++] = from[i];
      if (vnet_buffer_punt_kind (b) == BNG_PUNT_KIND_L2TP_SESSION)
	{
	  ip6_header_t *ip6 = vlib_buffer_get_current (b);
	  /* The link's Echo Request or Neighbor Solicitation, which the
	   * worker validated: answered in its own buffer, which then
	   * leaves for the session and is not this node's to free. */
	  if (((icmp46_header_t *) (ip6 + 1))->type !=
	      ICMP6_router_solicitation)
	    {
	      if (bng_srg_ra_l2tp_answer (vm, vnet_buffer_punt_handle (b),
					  from[i]))
		n_free--;
	      continue;
	    }
	  bng_srg_ra_l2tp_solicited (vnet_buffer_punt_handle (b),
				     &ip6->dst_address);
	  continue;
	}
      ip6_header_t *ip = vlib_buffer_get_current (b);
      ethernet_header_t *eth =
	(ethernet_header_t *) (b->data + vnet_buffer (b)->l2_hdr_offset);
      u32 sw_if_index = vnet_buffer (b)->sw_if_index[VLIB_RX];
      u16 outer, inner, tpid;
      /* A PPP link's RS carries its session id; the main thread finds
       * the link RA by (circuit, src MAC, session id, inner tag). */
      u16 session_id = 0;
      frame_tags (eth, &outer, &inner, &tpid);
      /* The one other message the workers hand over: the Neighbor
       * Advertisement of a subscriber under probe (1.10). The worker
       * validated it, so the ICMPv6 header follows the IPv6 one. */
      if (ip->protocol == IP_PROTOCOL_ICMP6 &&
	  ((icmp46_header_t *) (ip + 1))->type ==
	    ICMP6_neighbor_advertisement)
	{
	  bng_srg_ra_probe_answered (sw_if_index, eth->src_address, inner);
	  continue;
	}
      if (bng_srg_nd_is_pppoe (b))
	session_id = frame_pppoe_session (b);
      bng_srg_ra_solicited (sw_if_index, eth->src_address, &ip->src_address,
			    outer, inner, tpid, session_id);
    }
  vlib_buffer_free (vm, to_free, n_free);
  return n;
}

VLIB_REGISTER_NODE (bng_srg_rs_node) = {
  .name = "bng-srg-rs",
  .vector_size = sizeof (u32),
  .type = VLIB_NODE_TYPE_INTERNAL,
};

/* ---- The L2TP link's RS node ---- */

typedef enum
{
  BNG_SRG_L2TP_RS_NEXT_DROP,
  BNG_SRG_L2TP_RS_N_NEXT,
} bng_srg_l2tp_rs_next_t;

#define foreach_bng_srg_l2tp_rs_error                                         \
  _ (HANDED, "RS handed to the RA sender")                                    \
  _ (NO_RA, "RS on a session without RA parameters, dropped")                 \
  _ (LIMITED, "RS over the per-session intake limit, dropped")                \
  _ (CONGESTED, "RS dropped, the handoff queue is full")                      \
  _ (INVALID, "message failing its validation, dropped")                      \
  _ (NOT_OURS, "packet the link's router does not answer, dropped")           \
  _ (LINK_HANDED, "echo or NS handed to the link's router")                   \
  _ (LINK_LIMITED, "echo or NS over the per-session limit, dropped")

/*
 * An Echo Request the link's router may answer (rfc4443 4.1): code 0,
 * the whole message in this one buffer, its checksum good. The reply
 * is written over it, so a request in a chain of buffers is not
 * answered; one that fits the link's MTU is in one.
 */
static_always_inline int
echo_request_valid (vlib_main_t *vm, vlib_buffer_t *b, const ip6_header_t *ip)
{
  u16 len = clib_net_to_host_u16 (ip->payload_length);
  if ((b->flags & VLIB_BUFFER_NEXT_PRESENT) ||
      ((const icmp46_header_t *) (ip + 1))->code != 0 || len < 8 ||
      len > b->current_length - sizeof (*ip))
    return 0;
  return (ip6_tcp_udp_icmp_validate_checksum (vm, b) &
	  VNET_BUFFER_F_L4_CHECKSUM_CORRECT) != 0;
}

/* The groups a router answers a solicitation on: all-routers, which it
 * MUST join on an advertising interface (rfc4861 6.2.2), and all-nodes. */
static_always_inline int
rs_group_is_ours (const ip6_address_t *dst)
{
  return dst->as_u64[0] == clib_host_to_net_u64 (0xff02000000000000ULL) &&
	 (dst->as_u64[1] == clib_host_to_net_u64 (1) ||
	  dst->as_u64[1] == clib_host_to_net_u64 (2));
}

typedef enum
{
#define _(sym, str) BNG_SRG_L2TP_RS_ERROR_##sym,
  foreach_bng_srg_l2tp_rs_error
#undef _
    BNG_SRG_L2TP_RS_N_ERROR,
} bng_srg_l2tp_rs_error_t;

static char *bng_srg_l2tp_rs_error_strings[] = {
#define _(sym, str) str,
  foreach_bng_srg_l2tp_rs_error
#undef _
};

typedef struct
{
  u32 session_index;
  u8 error;
} bng_srg_l2tp_rs_trace_t;

static u8 *
format_bng_srg_l2tp_rs_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  bng_srg_l2tp_rs_trace_t *t = va_arg (*args, bng_srg_l2tp_rs_trace_t *);
  s = format (s, "bng-srg-l2tp-rs: l2tp session %u: %s", t->session_index,
	      bng_srg_l2tp_rs_error_strings[t->error]);
  return s;
}

/*
 * A Router Solicitation bng_l2tp's decap took out of a terminated
 * session (osvbng ADR 0087 points 24 and 25): the buffer at the inner
 * IPv6 header, the session's index in the punt handle. That plugin
 * looked at the type and the length alone, so everything rfc4861 6.1.1
 * asks is asked here, by the code the ND node asks it with. Then the
 * session must advertise, and it may hand over one solicitation a
 * second: the count is this session's on this thread, so a session that
 * floods spends nothing of another's, whatever tunnel, group or worker
 * they share. What passes goes to the main thread, where the answer's
 * delay and the session's own MIN_DELAY_BETWEEN_RAS are kept (6.2.6).
 * Nothing leaves by an arc but a drop.
 *
 * Context B at control rate. Reads l2tp_ra_present (bng_srg.h on its
 * staleness); writes this thread's intake arrays and counters.
 */
VLIB_NODE_FN (bng_srg_l2tp_rs_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  bng_srg_main_t *sm = &bng_srg_main;
  bng_srg_per_thread_t *pt = &sm->per_thread[vm->thread_index];
  u32 *from = vlib_frame_vector_args (frame);
  u32 n = frame->n_vectors, n_handed = 0, n_drop = 0, n_enq = 0, n_link = 0;
  u32 handed[VLIB_FRAME_SIZE], drops[VLIB_FRAME_SIZE];
  u16 nexts[VLIB_FRAME_SIZE];
  u8 handed_link[VLIB_FRAME_SIZE];
  f64 now = vlib_time_now (vm);

  for (u32 i = 0; i < n; i++)
    {
      vlib_buffer_t *b = vlib_get_buffer (vm, from[i]);
      ip6_header_t *ip = vlib_buffer_get_current (b);
      u32 session = vnet_buffer_punt_handle (b);
      u8 error = BNG_SRG_L2TP_RS_ERROR_HANDED, gen, type = 0;
      int sllao;

      /* The sender's test again, since the validation below reads the
       * message by its type: an ICMPv6 message with its eight octets in
       * this buffer, one of the three this link's router answers. A
       * packet for a link-local that is none of them is nobody's: a PPP
       * link has no third node. */
      if (b->current_length < sizeof (*ip) + 8 ||
	  ip->protocol != IP_PROTOCOL_ICMP6 ||
	  ((type = ((icmp46_header_t *) (ip + 1))->type) !=
	     ICMP6_router_solicitation &&
	   type != ICMP6_neighbor_solicitation && type != ICMP6_echo_request))
	error = BNG_SRG_L2TP_RS_ERROR_NOT_OURS;
      /* A circuit's solicitation reaches the ND node through ip6-local,
       * so it is addressed to this router or to a group it joined
       * (6.2.2: all-routers; all-nodes as every node; 7.2.1: the
       * solicited-node group of its addresses). The decap asks nothing
       * of the destination, so the same is asked here: the type's
       * groups, or a link-local unicast the main thread holds against
       * the group's own address. An Echo Request is answered at that
       * address alone. */
      else if (ip6_address_is_multicast (&ip->dst_address) ?
		 (type == ICMP6_router_solicitation ?
		    !rs_group_is_ours (&ip->dst_address) :
		    type != ICMP6_neighbor_solicitation ||
		      !is_solicited_node (&ip->dst_address)) :
		 !ip6_address_is_link_local_unicast (&ip->dst_address))
	error = BNG_SRG_L2TP_RS_ERROR_NOT_OURS;
      else if (session >= vec_len (sm->l2tp_ra_present) ||
	       !(gen = __atomic_load_n (&sm->l2tp_ra_present[session],
					__ATOMIC_RELAXED)))
	error = BNG_SRG_L2TP_RS_ERROR_NO_RA;
      else
	{
	  /* The index is bng_l2tp's and is given to the next session
	   * when this one ends: a new generation starts with a whole
	   * budget, whatever the last holder spent this second. */
	  if (pt->l2tp_rs_gen[session] != gen)
	    {
	      pt->l2tp_rs_gen[session] = gen;
	      pt->l2tp_rs_second[session] = 0;
	      pt->l2tp_link_second[session] = 0;
	    }
	  if (type == ICMP6_router_solicitation)
	    {
	      /* The limit before the checksum: a session that floods
	       * pays for one validation a second, not for one a packet. */
	      if (!rs_within_budget (pt->l2tp_rs_second, pt->l2tp_rs_count,
				     session, BNG_SRG_L2TP_RS_PER_SECOND, now))
		error = BNG_SRG_L2TP_RS_ERROR_LIMITED;
	      /* 6.1.1, the unspecified source with a Source Link-Layer
	       * Address option included; an option on a valid one is not
	       * read. */
	      else if ((sllao = nd_message_valid (vm, b, ip)) < 0 ||
		       !rs_source_valid (ip, sllao))
		error = BNG_SRG_L2TP_RS_ERROR_INVALID;
	    }
	  else if (!rs_within_budget (pt->l2tp_link_second,
				      pt->l2tp_link_count, session,
				      BNG_SRG_L2TP_LINK_PER_SECOND, now))
	    error = BNG_SRG_L2TP_RS_ERROR_LINK_LIMITED;
	  /* rfc4861 7.1.1 for a Neighbor Solicitation: what every ND
	   * message is held to, a target that is not multicast, and no
	   * Source Link-Layer Address option from the unspecified
	   * source (a DAD probe, which the decap lets through to a
	   * multicast group alone). */
	  else if (type == ICMP6_neighbor_solicitation ?
		     ((sllao = nd_message_valid (vm, b, ip)) < 0 ||
		      !rs_source_valid (ip, sllao) ||
		      ip6_address_is_multicast (
			&((icmp6_neighbor_solicitation_or_advertisement_header_t
			     *) (ip + 1))
			   ->target_address)) :
		     !echo_request_valid (vm, b, ip))
	    error = BNG_SRG_L2TP_RS_ERROR_INVALID;
	  else
	    error = BNG_SRG_L2TP_RS_ERROR_LINK_HANDED;
	}

      if (PREDICT_FALSE ((node->flags & VLIB_NODE_FLAG_TRACE) &&
			 (b->flags & VLIB_BUFFER_IS_TRACED)))
	{
	  bng_srg_l2tp_rs_trace_t *t = vlib_add_trace (vm, node, b, sizeof (*t));
	  t->session_index = session;
	  t->error = error;
	}
      if (error == BNG_SRG_L2TP_RS_ERROR_HANDED ||
	  error == BNG_SRG_L2TP_RS_ERROR_LINK_HANDED)
	{
	  handed_link[n_handed] = error == BNG_SRG_L2TP_RS_ERROR_LINK_HANDED;
	  handed[n_handed++] = from[i];
	}
      else
	{
	  /* Counted once, by error-drop. */
	  b->error = node->errors[error];
	  drops[n_drop] = from[i];
	  nexts[n_drop++] = BNG_SRG_L2TP_RS_NEXT_DROP;
	}
    }

  if (n_handed)
    {
      /* Not a graph arc: the queue to the main thread's bng-srg-rs,
       * the one the circuits' solicitations take. A full queue frees
       * what it could not take (see the ND node), which is counted
       * here. */
      n_enq = vlib_buffer_enqueue_to_single_thread (vm, node, sm->rs_fq_index,
						    handed, 0, n_handed);
      /* The queue takes the first of them in order. */
      for (u32 i = 0; i < n_enq; i++)
	n_link += handed_link[i];
      if (n_enq - n_link)
	vlib_node_increment_counter (vm, node->node_index,
				     BNG_SRG_L2TP_RS_ERROR_HANDED,
				     n_enq - n_link);
      if (n_link)
	vlib_node_increment_counter (vm, node->node_index,
				     BNG_SRG_L2TP_RS_ERROR_LINK_HANDED, n_link);
      if (n_enq < n_handed)
	vlib_node_increment_counter (vm, node->node_index,
				     BNG_SRG_L2TP_RS_ERROR_CONGESTED,
				     n_handed - n_enq);
    }
  if (n_drop)
    vlib_buffer_enqueue_to_next (vm, node, drops, nexts, n_drop);
  return n;
}

VLIB_REGISTER_NODE (bng_srg_l2tp_rs_node) = {
  .name = "bng-srg-l2tp-rs",
  .vector_size = sizeof (u32),
  .format_trace = format_bng_srg_l2tp_rs_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = BNG_SRG_L2TP_RS_N_ERROR,
  .error_strings = bng_srg_l2tp_rs_error_strings,
  .n_next_nodes = BNG_SRG_L2TP_RS_N_NEXT,
  .next_nodes = {
    [BNG_SRG_L2TP_RS_NEXT_DROP] = "error-drop",
  },
};

int
bng_srg_l2tp_rs_set (u32 session_index, u8 present)
{
  bng_srg_main_t *sm = &bng_srg_main;
  vlib_main_t *vm = sm->vlib_main;

  if (session_index >= vec_len (sm->l2tp_ra_present))
    {
      bng_srg_per_thread_t *pt;
      u32 last;
      if (!present)
	return 0;
      if (session_index >= BNG_SRG_L2TP_MAX_SESSIONS)
	return VNET_API_ERROR_INVALID_VALUE;
      /* Workers index these per packet: grown under the barrier, and to
       * the next power of two so that sessions coming up one index
       * after another stop the workers a handful of times and not once
       * each (plugins/CLAUDE.md: no barrier on a churning path). */
      last = clib_max (max_pow2 (session_index + 1), 1024) - 1;
      vlib_worker_thread_barrier_sync (vm);
      vec_validate_init_empty (sm->l2tp_ra_present, last, 0);
      vec_foreach (pt, sm->per_thread)
	{
	  vec_validate_init_empty (pt->l2tp_rs_count, last, 0);
	  vec_validate_init_empty (pt->l2tp_rs_second, last, 0);
	  vec_validate_init_empty (pt->l2tp_link_count, last, 0);
	  vec_validate_init_empty (pt->l2tp_link_second, last, 0);
	  vec_validate_init_empty (pt->l2tp_rs_gen, last, 0);
	}
      vlib_worker_thread_barrier_release (vm);
    }
  if (present)
    {
      /* Never zero, which is absent. Two holders of one index 255 adds
       * apart share a value, and the second then inherits at most one
       * second's spent budget. */
      if (++sm->l2tp_ra_generation == 0)
	sm->l2tp_ra_generation = 1;
      present = sm->l2tp_ra_generation;
    }
  __atomic_store_n (&sm->l2tp_ra_present[session_index], present,
		    __ATOMIC_RELAXED);
  return 0;
}

int
bng_srg_nd_enable_disable (u32 sw_if_index, u8 enable)
{
  bng_srg_main_t *sm = &bng_srg_main;
  vlib_main_t *vm = sm->vlib_main;
  if (!vnet_sw_interface_is_valid (sm->vnet_main, sw_if_index))
    return VNET_API_ERROR_INVALID_SW_IF_INDEX;
  /* Idempotent: the driver re-applies what it holds and adoption
   * re-enables what it found (ADR 0022). */
  if (sw_if_index < vec_len (sm->nd_enabled) &&
      sm->nd_enabled[sw_if_index] == (enable != 0))
    return 0;
  /*
   * ND on a circuit owns its IPv6 link. An access circuit is
   * unnumbered, and VPP's unnumbered binding enables only the ip6
   * feature arcs (ip6_sw_interface_enable_disable), never the link:
   * without ip6_link_enable the circuit has no link-local (rfc4861 2.3,
   * the RA and NA source) and no entry in the mfib specials, so every
   * multicast RS, NS and RA from the subscriber side dies in ip6-input's
   * RPF check before this node. VPP derives the circuit's own link-local
   * from the port MAC; each group of the circuit adds its own as a
   * receive entry beside it (ADR 0041 point 4, bng_srg_ll_entries), so
   * the entries come with the link and leave before it. Disabling ND
   * takes the link down again: the circuit carries no address of its
   * own, so nothing else holds IPv6 on it.
   */
  if (enable && !ip6_link_is_enabled (sw_if_index))
    {
      int rv = ip6_link_enable (sw_if_index, 0);
      if (rv)
	return rv;
      bng_srg_ll_entries (sw_if_index, 1);
    }
  else if (!enable && ip6_link_is_enabled (sw_if_index))
    {
      bng_srg_ll_entries (sw_if_index, 0);
      ip6_link_disable (sw_if_index);
    }
  /* Workers index these per packet: grown under the barrier. */
  vlib_worker_thread_barrier_sync (vm);
  vec_validate_init_empty (sm->nd_enabled, sw_if_index, 0);
  vec_validate_init_empty (sm->ra_by_sw_if_index, sw_if_index, ~0);
  sm->nd_enabled[sw_if_index] = enable != 0;
  vlib_worker_thread_barrier_release (vm);
  vnet_feature_enable_disable ("ip6-local", "bng-srg-nd", sw_if_index,
			       enable != 0, 0, 0);
  return 0;
}
