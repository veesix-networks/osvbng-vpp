# bng_pppoe interfaces

Two surfaces: the binapi the UP driver programs and the CLI for humans
and the perf rig. No shared memory of its own: control frames travel
through bng_punt's rings, keepalive timeouts are binapi events.

## Binapi

| Message | Purpose |
| --- | --- |
| `bng_pppoe_capabilities_get` | api version (2.3), the echo offload, IPv4 and IPv6 support (both true), the MSS clamp, the session limit, `replace` (1.4), `framed_routes` (1.5), `qos_policer` (1.6: bng_qos and VPP's policer plugin are loaded), `qos_scheduler` (1.7: bng_qos is loaded), `qos_hierarchy` (1.8), `owner_by_address` (1.9: a session with an IPv4 address is owned by the worker its table and address hash to, the cgnat plugin's seed for the mapping of that address; a re-add that gives a session its address moves it there), `fragments` (1.9: a downstream packet over the MRU with DF clear is fragmented), `group_gate` (2.0: the backup gate is per group, named by the session), `l2tp_bridge` (2.2: a session can be handed off to an L2TP tunnel; false without bng_l2tp); ask before relying on any of it |
| `bng_pppoe_session_add` | program one session: identity, encapsulation, the IPv4 address and the IPv6 members (SLAAC /64, delegated prefix, IA_NA /128, peer link-local), VRF, MRU, the echo parameters with both magics, the TCP MSS clamp per family, the framed routes (1.5, at most 16), a policer per direction (1.6, `bng_qos_types.api`, type NONE for none), a downstream scheduler (1.7, mode NONE for none), the session's group (2.0, empty for none), the bridge member of a session handed off to an L2TP tunnel (2.2: `l2tp_bridged` with bng_l2tp's index of the tunnel half; nothing of a terminated session may accompany it) |
| `bng_pppoe_session_del` | delete one session by client MAC and session id; an absent one succeeds (1.4) |
| `bng_pppoe_session_dump` | every session as programmed with its echo state, counters (the requests sent and the timeouts reported since 1.3), framed routes (1.5), its policers with their per-color counters and its owner thread (1.6), its scheduler with its class counters (1.7), its group (2.0), its bridge member (2.2), for adoption after a control plane restart and for an operator's show; with `by_index` the sessions whose adds returned the indexes in `session_indexes` (2.3), which is how the statistics reports read the sessions they are about in one call, without paying for every other one |
| `bng_pppoe_group_set_backup` | mark or clear a group as backup (2.0): its sessions generate and answer no echo (TR-459 R-108); clearing a marked group announces its sessions, each with its Echo-Request, paced (ADR 0035); a group not yet named is created active |
| `bng_pppoe_group_announce` | announce a group's sessions again (2.1): each with its Echo-Request, paced as an activation is, the stint from zero; nothing for a group marked backup. What a control plane asks of the active member once every other member has stopped sending from the group's MAC, and an operator's re-announce |
| `bng_pppoe_group_dump` | every group named so far with its gate and session count (2.0): what `show bng_pppoe groups` prints, for a control plane that reads the gate back |
| `want_bng_pppoe_keepalive_events` | register for `bng_pppoe_keepalive_event` |
| `bng_pppoe_keepalive_event` | a session passed `echo_max_missed` intervals without a valid echo; repeated once per interval while it stays programmed and silent |

Every message is idempotent (osvbng ADR 0047). From 1.4 a session add
with the (client MAC, session id) of a session programmed on the same
circuit is that session's new shape: its addresses, VRF, MRU, MSS,
local MAC or tags change in the one call, under the barrier, on the
same index with its counters running on, so the workers never see it
absent or half written; identical, nothing changes, and the echo
offload restarts only when its own parameters change. The same
identity on another circuit is another session and still refuses
with ENTRY_ALREADY_EXISTS; that change is a delete and an add. Before
1.4 every existing identity refused, and a change was a delete and an
add with a round trip in which the session was gone. Everything the control
plane sees in the dump and the event is what it programmed plus the
plugin's own session index, which names nothing outside this VPP.

A session holds IPv4, IPv6, both, or neither yet (ADR 0042 amendment):
`client_ip4` is 0.0.0.0 for a session with no IPv4, and the IPv6
members are the unspecified address or a zero length for none. A
present member needs its family's table in `vrf_id` or the add fails
with NO_SUCH_FIB; the dump reports the IPv4 table, the IPv6 one for a
session with no IPv4, and 0 for a session with no address yet, which
holds no table. Routes are installed per present member (the IPv4
/32, the SLAAC /64, the delegated prefix, the IA_NA /128), all to the
plugin's DPO, which resolves IPv4 to `bng-pppoe-encap4` and IPv6 to
`bng-pppoe-encap6`. The counters are per family: `rx_packets`/`tx_packets`
for IPv4, `rx6_packets`/`tx6_packets` for IPv6.

The tags come from the caller because a circuit matching any inner tag
has no single rewrite of its own (bng_srg's announce takes them the
same way). The local MAC comes from the caller because on a grouped
port it is the group's virtual MAC, which only the control plane's
driver knows (TR-459 4.4.6).

On a sub-interface that matches any inner tag of an S-VLAN (2.4,
`any_inner_vlan`; osvbng ADR 0129) `inner_vlan` names the subscriber's
line and is required, with `outer_vlan`: an add without either is
refused with INVALID_VLAN. The session's frames are then held to that
C-VLAN: one from its MAC and session id on another is dropped and counted
(`wrong_line`). The priority bits are not compared. On any other
interface nothing is compared, since the sub-interface matched the
tags.

`group` (2.0) is the session's resilience group as the control plane
names it (TR-459 4.4.3: a session is tagged with its SGRP at
establishment): the key of the backup gate and the unit of the
activation announce, so the sessions of one port may sit in different
groups with opposite states on one member (4.4.8). Names are interned
once for the life of the VPP; a group is created active by the first
session or gate call that names it, and nothing ties the name to any
other plugin's groups. A session with an empty group is never gated.
Before 2.0 the gate was per port (`bng_pppoe_interface_set_backup`),
which could not hold two groups of one port apart.

`mss4` and `mss6` (ADR 0043) are the TCP MSS clamp per family, 0 for
none: a SYN crossing the session in either direction whose MSS option
is above the value has it lowered to the value with the checksum
updated (rfc9293 3.1, 3.2); an option at or below it is left alone, a
SYN without one is not given one, and an IPv6 SYN behind an extension
header is not inspected. The values are the control plane's: the
plugin derives nothing from the MRU or the interface MTU. The dump
reads them back.

`framed_routes` (1.5) are prefixes of either family routed to the
session beside its own addresses (RADIUS Framed-Route and
Framed-IPv6-Route, rfc2865 5.22 and rfc3162 2.5: the peer is the next
hop), each an entry in the session's table to the session's DPO
exactly as the delegated prefix is. Upstream a source that is none of
the session's own addresses is admitted when it resolves in the
session's table to this session, so the route and the filter cannot
disagree, and the lookup runs only on that mismatch. The list is the
whole set, at most 16: a re-add with a different list applies the
difference in the one call. A prefix equal to one of the session's
own routes changes nothing (rfc3162 2.3); a prefix another session of
the table holds refuses the add with ENTRY_ALREADY_EXISTS, since one
FIB source per entry means the second add would move the route and
the first session's removal would take it. Which prefixes a peer may
route is the control plane's to decide before the add (osvbng ADR 0038
point 4: only under an advertised prefix); the plugin installs what
it is given. The dump reads them back.

## Event flow

A client registers once per connection. When a session's miss count
reaches its limit the plugin sends the event to every registered
client, then again once per interval until the peer's echo is seen or
the session is deleted. A client whose registration is gone is
forgotten; an event with no client at all is counted
(`show bng_pppoe sessions` prints both totals).

## CLI

```
bng_pppoe session [del] id <n> client-mac <mac> local-mac <mac> interface <if>
                  [outer-vlan <n> [inner-vlan <n>]] [client-ip <a.b.c.d>]
                  [slaac-prefix <p>/64] [delegated-prefix <p>/<len>]
                  [client-ip6 <addr>] [link-local <addr>] [vrf <n>]
                  [mtu <n>] [mss <v4> <v6>]
                  [echo <secs> misses <n> [tx-magic 0x..] [rx-magic 0x..]]
                  [group <name>] [framed-route <prefix>/<len>]...
bng_pppoe group <name> [backup|active]
show bng_pppoe sessions
show bng_pppoe groups
```

`show bng_pppoe sessions` keeps its IPv4 line and counter format and
adds an `ipv6` line with the SLAAC, delegated and IA_NA members and the
peer link-local, a `framed <prefix>...` line for a session that holds
framed routes, and an `rx6`/`tx6` counter line. The circuit line names
the session's group (`-` for none) with `backup` while its gate holds,
and ends with `mss <v4> <v6>`, the clamp as programmed (0 0 for none).
`show bng_pppoe groups` prints one line per group, `<group> backup` or
`<group> active` with its session count, and `no group marked backup`
when none is.

The session command mirrors the binapi so the perf rig can program a
session with no control plane running (perf/pppoe-baseline.sh).

## startup.conf

```
bng_pppoe {
  max-sessions 65536
}
```

The limit sizes the bihash and bounds the pool; the default is shown.
