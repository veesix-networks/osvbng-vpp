# bng_ipoe interfaces

Two surfaces: the binapi the UP driver programs and the CLI for humans
and the perf rig. No shared memory. The plugin forwards and counts and
the control plane reads the counters from the dump; the one event is a
change of a session's BFD state (1.10).

## Binapi

| Message | Purpose |
| --- | --- |
| `bng_ipoe_capabilities_get` | api version (1.11), IPv4 and IPv6 support, the anti-spoof filter, the MSS clamp, the add as an upsert (`replace`), the session limit, `framed_routes` (1.4), `qos_policer` (1.5: bng_qos and VPP's policer plugin are loaded), `qos_scheduler` (1.6: bng_qos is loaded), `qos_hierarchy` (1.7), `owner_by_address` (1.8: a session with an IPv4 address is owned by the worker its table and address hash to, the cgnat plugin's seed for the mapping of that address; a re-add that gives a session its address moves it there), `group_gate` and `bfd` (1.10: a session names its group and can hold a BFD session, below); ask before relying on any of it |
| `bng_ipoe_session_add` | program one session, or change a programmed one in place: the circuit, the client's IPv4 address, IA_NA address, delegated prefix and link-local (any family, at least one address), its MAC, the local MAC, the tags, the VRF, the TCP MSS clamp per family, the framed routes (1.4, at most 16), a policer per direction (1.5, `bng_qos_types.api`, type NONE for none), a downstream scheduler (1.6, mode NONE for none), its group and its BFD session (1.10), and whether it is put back after a forwarding plane reset (1.11) |
| `bng_ipoe_session_del` | delete one session by circuit and whichever address identifies it (IPv4, else IPv6, else the delegated prefix) |
| `bng_ipoe_interface_enable_disable` | run the input nodes of both families on an interface, or stop them; idempotent |
| `bng_ipoe_interface_dump` | the interfaces the nodes run on, for adoption after a control plane restart |
| `bng_ipoe_session_dump` | every session as programmed with both families' counters, its framed routes, its policers with their per-color counters and its owner thread (1.5), its scheduler with its class counters (1.6), for adoption; with `by_index` the sessions whose adds returned the indexes in `session_indexes` (1.9), which is how the statistics reports read the sessions they are about in one call, without paying for every other one. From 1.10 each session carries its group, its BFD state and counters and the count of probes it reflected |
| `bng_ipoe_group_set_backup` | (1.10) mark a group backup or active; a group not yet named is created active, an empty name is refused, and setting the state a group has changes nothing |
| `bng_ipoe_group_dump` | (1.10) every group named so far with its gate and its session count |
| `want_bng_ipoe_bfd_events` | (1.10) register for `bng_ipoe_bfd_event`, sent once on every change of a session's BFD state on an instance where its group is active |

The add and the delete are idempotent and a change is one call. An add
whose (circuit, address) in either family names a programmed session
is that session's new shape: a family joining or leaving, the MAC, the
tags, the VRF or the MSS change in that one call under the barrier, on
the same session index with its counters, so the workers never see a
half-updated line and a family that stays never finds the session
absent. An add identical to the session changes nothing; a delete of
a session that is not there succeeds. An add whose IPv4 and IPv6
addresses name two different sessions refuses with
ENTRY_ALREADY_EXISTS. Everything the control plane sees in the dump
is what it programmed plus the plugin's own session index, which names
nothing outside this VPP.

The tags come from the caller because a circuit matching any inner tag
has no single rewrite of its own (bng_pppoe and bng_srg take them the
same way). The local MAC comes from the caller because on a grouped
port it is the group's virtual MAC, which only the control plane's
driver knows (TR-459 4.4.6).

On a sub-interface that matches any inner tag of an S-VLAN (1.12,
`any_inner_vlan`; osvbng ADR 0129) `inner_vlan` names the subscriber's
line and is required, with `outer_vlan`: an add without either is
refused with INVALID_VLAN. The session's frames are then held to that
C-VLAN: one from its address and MAC on another is dropped and counted
(`wrong_line`). The priority bits are not compared. On any other
interface nothing is compared, since the sub-interface matched the
tags.

`mss4` and `mss6` (ADR 0043) are the TCP MSS clamp per family, 0 for
none: a SYN crossing the session in either direction whose MSS option
is above the value has it lowered to the value with the checksum
updated (rfc9293 3.1, 3.2); an option at or below it is left alone, a
SYN without one is not given one, and an IPv6 SYN behind an extension
header is not inspected. The values are the control plane's: the
plugin derives nothing from the interface MTU. The dump reads them
back.

`framed_routes` (1.4) are prefixes of either family routed to the
session beside its own addresses (RADIUS Framed-Route and
Framed-IPv6-Route, rfc2865 5.22 and rfc3162 2.5: the subscriber is
the next hop), each an entry in the session's table to the session's
DPO exactly as the delegated prefix is, and admitted as the session's
upstream sources by the same lookup. The list is the whole set, at
most 16: a re-add with a different list applies the difference in
the one call. A prefix equal to one of the session's own routes
changes nothing (rfc3162 2.3); a prefix another session of the table
holds refuses the add with ENTRY_ALREADY_EXISTS, since one FIB source
per entry means the second add would move the route and the first
session's removal would take it. Which prefixes a subscriber may
route is the control plane's to decide before the add (osvbng ADR 0038
point 4: only under an advertised prefix); the plugin installs what
it is given. The dump reads them back.

## BFD (1.10, osvbng ADR 0109)

A session added with `bfd_enabled` holds a single-hop BFD session with
its subscriber (rfc5880, rfc5881): IPv4, Asynchronous mode, no
authentication, the plugin the Passive end of rfc5880 6.1. It sends
nothing until a valid BFD Control packet from `client_ip4` to
`bfd_local_ip4` on UDP 3784 has named the subscriber's discriminator,
and no packet creates a session: BFD from an address without a
session, or from a session without BFD, takes the path it had before.
That osvbng is Passive is ADR 0109's recorded deviation from rfc5881
section 3; a gateway that is itself Passive never comes up.

| Field of the add | Meaning |
| --- | --- |
| `bfd_local_discriminator` | bfd.LocalDiscr: nonzero, unique among this instance's sessions, chosen by the control plane and the same on every member of the group. The UDP source port is 49152 plus the value modulo 16384 |
| `bfd_local_ip4` | the address the subscriber sends to and is answered from |
| `bfd_desired_min_tx_ms`, `bfd_required_min_rx_ms` | the two intervals, 1000 ms at least |
| `bfd_detect_mult` | bfd.DetectMult, nonzero |

Refused with INVALID_VALUE and nothing changed: a zero discriminator,
a zero local address, no `client_ip4`, a zero multiplier, an interval
under 1000 ms or over 4294967 ms (the packet carries microseconds in
32 bits). A discriminator another session holds is
ENTRY_ALREADY_EXISTS.

The add stays an upsert, and what a re-add does to the BFD session is
by what changed:

| Re-add | Effect |
| --- | --- |
| identical | nothing; the BFD session runs on |
| other intervals | a Poll Sequence on the periodic packets (rfc5880 6.8.3); while Up a raised Desired Min TX stays out of the transmit interval, and a lowered Required Min RX out of the Detection Time, until the gateway's Final |
| another multiplier | in the next packet, no Poll (rfc5880 6.8.12) |
| another discriminator or local address | the BFD session starts again from Down; if it was not Down, an event with `local_diag` 7 |
| `bfd_enabled` false | the BFD state is removed, silently |

`bfd_forwarding_reset` (1.11) is for an add that puts a session back
after this instance lost its forwarding state, a restart: the BFD
session that add makes starts Down with Diag 4, Forwarding Plane
Reset (rfc5880 6.8.15), and its packets carry that until the session
is Up. Only the add that makes the BFD session reads it; on a session
that holds one it changes nothing. A session whose group is activated
before its gateway is heard is the group's again (the resume below)
and the diagnostic is dropped.

What the plugin sends: the session's rewrite (so the source MAC is the
`local_mac` of the add), source `bfd_local_ip4`, TTL 255, the C bit
set, Required Min Echo RX Interval zero, Demand never set. A gateway's
own Demand bit is honoured. After a Detection Time without a packet
the session is Down with Diag 1, its remote discriminator is zero
again and it is quiet until the gateway speaks; the state is kept for
as long as the session is.

When a session whose gateway has been heard is deleted, the gateway is
sent AdminDown with Diag 7 three times a second apart (rfc5880
6.8.16), from a record kept for those seconds: the session, its
address and its index are free at the delete. An add of the same
(circuit, `client_ip4`) ends the notice. At most `bfd-max-stints`
notices run at once; a delete past that is not announced and is
counted (`show bng_ipoe groups`).

`bng_ipoe_group_set_backup` is the gate (TR-459 4.4.1). For a session
of a backup group the plugin sends no BFD, counts no Detection Time
and raises no event; BFD arriving for it is dropped and counted; its
counters stay and its state returns to the initial values. A group
becoming active resumes its sessions: each is Down and silent, and for
one Detection Time of its own (the multiplier times the Required Min
RX Interval) the first valid packet that carries the session's
discriminator in Your Discriminator with the state Up is the session
being Up, answered at once; any other first packet, or an Up after
that time, meets the state machine as rfc5880 6.8.6 has it. This is
ADR 0109 point 4's reading of rfc5880 6.8.1, and it is what lets a
switchover pass without a Down at the gateway.

`bng_ipoe_bfd_event` carries the session's index, circuit, address and
MAC with `state`, `previous_state`, `local_diag`, `remote_diag` and
`remote_state`, in rfc5880 4.1's numbers. The cases a control plane
tells apart: a Detection Time without a packet is Down with
`local_diag` 1; the gateway's own Down or AdminDown is Down with
`local_diag` 3 and `remote_state` 1 or 0. The plugin reports and never
ends a session.

The dump's `bfd_` fields are the state (both ends), both diagnostics,
both discriminators, the intervals as given, `bfd_tx_interval_us` and
`bfd_detection_time_us` as in use (zero while the gateway is not
heard), both multipliers, seconds since the last change, packets
received, sent and discarded, and the count of times the session left
Up. `probe_reflected_packets` is on every session with an IPv4
address, BFD or not: packets it sent to its own address on UDP 3785
(an rfc9747 Unaffiliated BFD Echo, the health check of
draft-patterson-intarea-ipoe-health), which ordinary forwarding
returns to it and the input node counts on the way.

## CLI

```
bng_ipoe session [del] interface <if> [client-ip <a.b.c.d>] [client-ip6 <addr>]
                 [delegated-prefix <prefix>/<len>] [link-local <addr>]
                 client-mac <mac> local-mac <mac> [outer-vlan <n> [inner-vlan <n>]] [vrf <n>]
                 [mss <v4> <v6>] [framed-route <prefix>/<len>]...
                 [group <name>] [bfd <discriminator> <local-ip4>]
                 [bfd-timers <tx-ms> <rx-ms> <mult>] [bfd-reset]
bng_ipoe interface <if> [enable|disable]
bng_ipoe group <name> [backup|active]
show bng_ipoe sessions [summary]
show bng_ipoe interfaces
show bng_ipoe groups
```

`show bng_ipoe sessions summary` prints the count alone. Use it for
anything that polls: a CLI command runs with the workers stopped, and
printing tens of thousands of sessions holds them long enough for a
port to drop frames at receive.

`show bng_ipoe sessions` prints the clamp on the circuit line as
`mss <v4> <v6>` (0 0 for none) and a `framed <prefix>...` line for a
session that holds framed routes.

A session in a group has a `group <name>` line, `backup` after the
name while the gate holds it. A session with BFD has three lines: the
state and diagnostic of each end and both discriminators; the address,
the intervals and multipliers as given and the transmit interval and
Detection Time in use, with `poll` while a Poll Sequence runs and
`resuming` while a resume is offered; the packets received, sent and
discarded, the count of Downs and the seconds since the last change.
`probes reflected` is on every session with an IPv4 address. `bfd
<discriminator> <local-ip4>` alone takes 1000 ms, 1000 ms and 3.

`show bng_ipoe groups` prints each group as `<name> backup|active,
<n> sessions`, then one line for BFD across the instance: sessions,
how many are Up, timers running, events sent and events nobody was registered for,
AdminDown notices started, running and refused, and transmits lost to
an empty buffer pool.

The session command mirrors the binapi so the perf rig can program a
session with no control plane running (perf/ipoe-baseline.sh).

## startup.conf

```
bng_ipoe {
  max-sessions 65536
  bfd-max-stints 8192
}
```

`max-sessions` sizes the bihash and bounds the pool. `bfd-max-stints`
bounds the AdminDown notices of deleted sessions running at once, each
a record of about 80 bytes for three seconds. The defaults are shown.
