# bng_l2gw: architecture

The layer 2 wholesale gateway's dataplane. A wholesale aggregator
cross-connects an access operator's lines to a retail ISP's handoff
without terminating them: every frame of a line crosses with its VLAN
tags rewritten, whatever its ethertype, and the retail ISP's BNG
terminates the subscriber.

## Objects

- **Line**: an access tuple (interface, outer VLAN, inner VLAN, or one
  tag) joined to a handoff (interface and the one or two tags frames
  leave with). Frames of the tuple cross to the handoff and frames of
  the handoff's tags cross back. A **transparent** line (a static map)
  covers every inner VLAN of a range of outer VLANs; the inner tag
  passes through as received and the outer is kept, or translated when
  the range is one VLAN.
- **Arming**: a range of outer VLANs on an access interface on which
  lines are made on demand. The first frame of a tuple with no line is
  punted to the control plane through bng_punt (`L2GW_TRIGGER`): any
  frame, or in DHCP mode only a DHCPv4 or DHCPv6 message toward a
  server. A tuple is punted at most once per worker per 5 s, and
  nothing of it crosses until the control plane adds its line.
- **Group**: a name and a state. A line in a group whose state here is
  backup forwards nothing either way. When a group becomes active, each
  of its lines with a client MAC is announced out its handoff by one
  RARP request (rfc903) from that MAC, paced, so a learning handoff
  network moves the subscriber at once.

Which lines exist, their tags and the groups' states are the control
plane's; the plugin is mechanism.

## The node

`bng-l2gw-input` is a feature of the device-input arc, before
ethernet-input, enabled on an interface while a line or an arming names
it. Per frame: the outer and inner tag, then up to three lookups in one
bihash keyed by interface, kind and VLANs: the exact tuple (a dynamic
line, from either side), the outer VLAN (a transparent line, either
side), the outer VLAN's arming (access side). A frame none of them
claims goes on to ethernet-input untouched, so one interface carries
subscriber circuits beside wholesale lines.

`bng-l2gw-input-handed` is the same work for a frame that another worker
received. Some devices hash nothing in a line's frames and deliver a
port's to one receive queue; the worker that polls it shares them out by
MAC addresses and VLANs (dpdk-spread, core patch 0023), and a frame
handed over is on no feature arc, so it comes here first. bng_l2gw tells
the dpdk plugin when a port gets its first line or loses its last
(`dpdk_spread_lines`). Without that plugin, or on a device that spreads
the frames itself, this node never runs.

A VXLAN tunnel reaches the node the same way: osvbng-vpp's vxlan patch
starts the device-input arc on the tunnel's frames when a feature is
enabled on it (patch 0009, `vxlan-device-input`).

A bond is not a device: its members receive, and `bond-input` on each
member's arc gives the frame the bond's index. So a line or an arming
on a bond enables the feature on every member, behind `bond-input`,
and the node finds the bond's lines by the index the frame then
carries (osvbng ADR 0111 point 9). The members are the bond's when its
first user arrives; a control plane that changes them under an armed
line arms it again.

## Context and state

- Context A (main thread): line, arming and group adds and deletes,
  each under the worker barrier where workers read what it changes; the
  announce process.
- Context B (workers): the node. It writes nothing shared: the line
  counters are per-thread combined counters, the punt hold table is the
  worker's own.

Worker affinity: RSS-pinned, no handoff (bng_l2gw.h).

## Idempotence

A line is keyed by its access tuple: an add naming a held tuple is the
line's new shape in one call, its index and counters kept. A delete of
an absent line or arming succeeds. A key another line holds is refused.
