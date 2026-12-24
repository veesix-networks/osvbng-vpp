/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * bng_l2gw: the layer 2 wholesale gateway's dataplane (osvbng ADR 0091
 * point 5; context/design/l2gw.md).
 *
 * A line joins an access tuple (an interface, its S-VLAN and C-VLAN) to
 * a handoff (an interface and the tags frames leave with): every frame
 * of the tuple crosses with its tags rewritten, and every frame of the
 * handoff's tags crosses back, whatever its ethertype. A transparent
 * line (a static map) covers every C-VLAN of its S-VLANs and leaves the
 * inner tag as received. An arming says which S-VLANs of an interface
 * make lines on demand: the first frame of a tuple with no line is
 * punted to the control plane (any frame, or a DHCP message only), at
 * most once per tuple per hold time, and nothing of the tuple crosses
 * until a line is added (TR-459 4.5.11). A line belongs to a group: on
 * a member where the group is backup it forwards nothing either way,
 * and when the group becomes active here each line with a client MAC
 * is announced out its handoff by one RARP request (rfc903) from that
 * MAC, so a learning handoff network moves the subscriber at once.
 * Which lines exist, their tags, the groups and their state are policy
 * above this API.
 *
 * The node sits on the device-input arc, before ethernet-input, of
 * each interface a line or an arming names: a frame no line or arming
 * claims goes on to ethernet-input untouched, so an interface carries
 * subscriber circuits beside wholesale lines.
 *
 * WORKER AFFINITY (required per-plugin statement, see plugins/CLAUDE.md):
 * RSS-pinned, no handoff. A frame is switched by whichever worker
 * received it: the line table is read-only on workers (bihash and a
 * pool the main thread changes under the barrier), counters are
 * per-thread (vlib combined counters), and the punt hold table is per
 * worker, so a tuple whose frames spread over workers may be punted
 * once per worker per hold, which bng_punt's node-wide policer bounds.
 * Announcements are built and sent by a main thread process.
 */

#ifndef __included_bng_l2gw_h__
#define __included_bng_l2gw_h__

#include <vnet/vnet.h>
#include <vnet/ethernet/ethernet.h>
#include <vppinfra/bihash_8_8.h>

#define BNG_L2GW_API_MAJOR 1
#define BNG_L2GW_API_MINOR 1

#define BNG_L2GW_NAME_LEN 64

/* The bihash's key kinds: a line's exact tuple, a transparent line's
 * S-VLAN (every C-VLAN), and an arming's S-VLAN. */
#define BNG_L2GW_KEY_EXACT    0
#define BNG_L2GW_KEY_WILDCARD 1
#define BNG_L2GW_KEY_ARM      2

/* The per-worker punt hold (L2GW-5: one punt per tuple per hold). A
 * direct-mapped table: a collision can let one extra punt through,
 * which the node-wide policer bounds, and it never allocates. */
#define BNG_L2GW_HOLD_SLOTS   4096
#define BNG_L2GW_HOLD_SECONDS 5.0

/* Announcements sent per process wake, and the wake's spacing. */
#define BNG_L2GW_ANNOUNCE_BATCH	   256
#define BNG_L2GW_ANNOUNCE_INTERVAL 0.01

typedef enum
{
  BNG_L2GW_MODE_DHCP = 1,
  BNG_L2GW_MODE_PACKET = 2,
} bng_l2gw_mode_t;

/* One line. Pool allocated on the main thread; workers read it under
 * the barrier's protection only. */
typedef struct
{
  u32 access_sw_if_index;
  u32 handoff_sw_if_index;
  /* ~0 for a line in no group: it always forwards. */
  u32 group_index;
  u16 access_outer_first;
  u16 access_outer_last;
  /* 0 for a one-tag line and a transparent one. */
  u16 access_inner;
  u16 access_outer_tpid;
  u16 handoff_outer;
  u16 handoff_inner;
  u16 handoff_outer_tpid;
  /* Tags a frame leaves the handoff with: 0 keeps a transparent line's
   * outer as received, 1 or 2 replaces the access tags. */
  u8 handoff_n_tags;
  u8 transparent;
  u8 has_client_mac;
  mac_address_t client_mac;
} bng_l2gw_line_t;

/* One arming: the S-VLANs of an interface on which lines are made. */
typedef struct
{
  u32 sw_if_index;
  u16 outer_first;
  u16 outer_last;
  u8 mode;
  u8 two_tags;
} bng_l2gw_arm_t;

typedef struct
{
  u8 name[BNG_L2GW_NAME_LEN];
  u8 is_active;
} bng_l2gw_group_t;

typedef struct
{
  u64 hold_key[BNG_L2GW_HOLD_SLOTS];
  f64 hold_until[BNG_L2GW_HOLD_SLOTS];
} bng_l2gw_per_thread_t;

typedef struct
{
  bng_l2gw_line_t *lines;
  bng_l2gw_arm_t *arms;
  bng_l2gw_group_t *groups;
  uword *group_by_name;
  clib_bihash_8_8_t table;
  /* Per line: frames from the access side, and from the handoff side. */
  vlib_combined_counter_main_t up;
  vlib_combined_counter_main_t down;
  /* How many lines and armings name each interface: the feature is on
   * while it is above zero. Main thread only. */
  u32 *users_by_sw_if_index;

  /* dpdk_plugin's dpdk_spread_lines, 0 without it: told of the ports
   * with lines, since some devices deliver all their frames to one
   * receive queue and their workers then share them out. */
  void (*device_lines) (u32 sw_if_index, u32 node_index, int is_on);
  bng_l2gw_per_thread_t *per_thread;
  /* Lines waiting their announce, main thread only. */
  u32 *announce;
  u32 announce_process_node_index;
  u32 punt_next_arc;
  u32 interface_output_node_index;
  u16 msg_id_base;
  vlib_log_class_t log_class;
} bng_l2gw_main_t;

extern bng_l2gw_main_t bng_l2gw_main;
extern vlib_node_registration_t bng_l2gw_input_node;
extern vlib_node_registration_t bng_l2gw_input_handed_node;
extern vlib_node_registration_t bng_l2gw_announce_process_node;

/* The bihash key: the interface, the kind, the outer and inner VIDs. */
static_always_inline u64
bng_l2gw_key (u32 sw_if_index, u32 kind, u32 outer, u32 inner)
{
  return ((u64) sw_if_index << 32) | ((u64) kind << 24) |
	 ((u64) (outer & 0xfff) << 12) | (inner & 0xfff);
}

/* Context A, each under the barrier where workers read what it changes. */
int bng_l2gw_line_add (bng_l2gw_line_t *line, u8 *group, u32 *line_index);
int bng_l2gw_line_del (u32 sw_if_index, u16 outer, u16 inner,
		       u8 transparent);
u32 bng_l2gw_line_find (u32 sw_if_index, u16 outer, u16 inner,
			u8 transparent);
int bng_l2gw_arm_add_del (bng_l2gw_arm_t *arm, u8 is_add);
int bng_l2gw_group_set (u8 *name, u8 is_active);

#endif /* __included_bng_l2gw_h__ */
