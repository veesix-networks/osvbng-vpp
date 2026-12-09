# bng_ipoe interfaces

Two surfaces: the binapi the UP driver programs and the CLI for humans
and the perf rig. No shared memory and no events: the plugin forwards
and counts; the control plane reads the counters from the dump.

## Binapi

| Message | Purpose |
| --- | --- |
| `bng_ipoe_capabilities_get` | api version (1.9), IPv4 and IPv6 support, the anti-spoof filter, the MSS clamp, the add as an upsert (`replace`), the session limit, `framed_routes` (1.4), `qos_policer` (1.5: bng_qos and VPP's policer plugin are loaded), `qos_scheduler` (1.6: bng_qos is loaded), `qos_hierarchy` (1.7), `owner_by_address` (1.8: a session with an IPv4 address is owned by the worker its table and address hash to, the cgnat plugin's seed for the mapping of that address; a re-add that gives a session its address moves it there); ask before relying on any of it |
| `bng_ipoe_session_add` | program one session, or change a programmed one in place: the circuit, the client's IPv4 address, IA_NA address, delegated prefix and link-local (any family, at least one address), its MAC, the local MAC, the tags, the VRF, the TCP MSS clamp per family, the framed routes (1.4, at most 16), a policer per direction (1.5, `bng_qos_types.api`, type NONE for none), a downstream scheduler (1.6, mode NONE for none) |
| `bng_ipoe_session_del` | delete one session by circuit and whichever address identifies it (IPv4, else IPv6, else the delegated prefix) |
| `bng_ipoe_interface_enable_disable` | run the input nodes of both families on an interface, or stop them; idempotent |
| `bng_ipoe_interface_dump` | the interfaces the nodes run on, for adoption after a control plane restart |
| `bng_ipoe_session_dump` | every session as programmed with both families' counters, its framed routes, its policers with their per-color counters and its owner thread (1.5), its scheduler with its class counters (1.6), for adoption; with `by_index` the sessions whose adds returned the indexes in `session_indexes` (1.9), which is how the statistics reports read the sessions they are about in one call, without paying for every other one |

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

## CLI

```
bng_ipoe session [del] interface <if> [client-ip <a.b.c.d>] [client-ip6 <addr>]
                 [delegated-prefix <prefix>/<len>] [link-local <addr>]
                 client-mac <mac> local-mac <mac> [outer-vlan <n> [inner-vlan <n>]] [vrf <n>]
                 [mss <v4> <v6>] [framed-route <prefix>/<len>]...
bng_ipoe interface <if> [enable|disable]
show bng_ipoe sessions [summary]
show bng_ipoe interfaces
```

`show bng_ipoe sessions summary` prints the count alone. Use it for
anything that polls: a CLI command runs with the workers stopped, and
printing tens of thousands of sessions holds them long enough for a
port to drop frames at receive.

`show bng_ipoe sessions` prints the clamp on the circuit line as
`mss <v4> <v6>` (0 0 for none) and a `framed <prefix>...` line for a
session that holds framed routes.

The session command mirrors the binapi so the perf rig can program a
session with no control plane running (perf/ipoe-baseline.sh).

## startup.conf

```
bng_ipoe {
  max-sessions 65536
}
```

The limit sizes the bihash and bounds the pool; the default is shown.
