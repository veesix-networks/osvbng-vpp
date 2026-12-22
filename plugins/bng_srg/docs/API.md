# bng_srg interfaces

Two surfaces: the binapi the UP driver programs and the CLI for
humans and the perf rig. Nothing in either names a subscriber or a
group by anything but the control plane's own name; interface indices
stay inside the driver that terminates this API.

## Binapi (1.10)

| Message | Purpose |
| --- | --- |
| `bng_srg_capabilities_get` | what this build implements: the ARP responder, the NA responder, the RA sender, `replace` (1.3), `multi_group` (1.5), `local_address` (1.6), `ra_l2tp_link` (1.7, false when bng_l2tp is not loaded), `rs_l2tp_link` (1.8, a Router Solicitation inside an L2TP link is answered; false when bng_l2tp is not loaded), `ra_ether_link` (1.9, `bng_srg_ra_config` takes `ether_link`), `rs_punt` (1.10, a Router Solicitation is copied toward bng_punt; false when bng_punt is not loaded), `nd_probe` (1.10, the neighbour probe of an Ethernet link), `ra_link_inner_vlan` (1.11, the inner tag is part of what names a link) |
| `bng_srg_add_del` | create, change or delete a group: virtual MAC plus the circuits it spans; the virtual MAC's EUI-64 becomes a receive entry on each ip6-enabled circuit. An add over an existing group is its new shape in the one call (1.3, `replace`): the circuits that stay keep the virtual MAC, the responders and the pending announce; a member circuit deleted from VPP leaves its groups the same way, releasing its port's virtual MAC references. A circuit may be in several groups (1.5, TR-459 4.4.8) whose virtual MACs differ and whose gateways do not overlap; a group that would collide with another group of the circuit is refused with `VALUE_EXIST` |
| `bng_srg_set_state` | active or backup; moves the virtual MAC on the ports, gates the responders and the RAs. While a group is backup no frame leaves its circuits or their port from its virtual MAC, whichever plugin built it (the backup gate, ADR 0083). An activation a port refuses the MAC for fails with `UNSUPPORTED`, the group backup and unchanged (1.4); a change of an active group likewise |
| `bng_srg_gateway_add_del` | a gateway address the responders answer for, IPv4 or IPv6; one another group of a shared circuit answers for is refused with `VALUE_EXIST` (1.5) |
| `bng_srg_announce` | the activation announce: an rfc5227 ARP Announcement of each IPv4 gateway and an unsolicited NA of each IPv6 gateway per encapsulation from the virtual MAC, paced at one frame per second per group, refused while backup (ADR 0037, ADR 0041 point 6) |
| `bng_srg_nd_enable_disable` | run the ND node on an access circuit, enabling the circuit's ip6 link with it (the link-local, the mfib specials): the RS to the RA sender, the gateway NS answered, NAs dropped, RAs and redirects dropped (the guard) |
| `bng_srg_ra_config` | a circuit's Router Advertisement parameters (rfc4861 6.2.1 as the control plane narrows them, RDNSS and DNSSL); clearing sends the final RA. With `pppoe_session_id` non-zero it is a PPP link's RA instead (ADR 0041 amendment): framed in the session to `client_mac` with the given tags, carrying the Prefix Information options and no Source Link-Layer option, sourced from the link's group (`srg_name`, 1.5); its add sends the first RA at once and its delete sends none. With `l2tp_link` (1.7) the link is a session bng_l2tp terminates, named by `l2tp_session_index` (that plugin's session add reply): the same RA, sent into the session as PPP protocol 0x0057 by `bng-l2tp-cp-encap`, sourced from and gated by the group `srg_name` names, which is required and need hold no circuit; `mtu` is required; the interface, the MAC and the tags are not read |
| `bng_srg_ra_listener_add_del` | a session the circuit's RA teaches: the add sends it a unicast RA at once from the listener's group (`srg_name`, 1.5), the set keeps the unsolicited RAs running; a repeated add is one listener (1.3) |
| `bng_srg_nd_dump` | the circuits with the ND node, their RA parameters and listener counts, for adoption |
| `bng_srg_dump` | groups with state and counters, summed across threads |
| `bng_srg_member_dump` | a group's member circuits, so a restarted control plane adopts it exactly instead of recreating it |
| `bng_srg_gateway_dump` | a group's gateway addresses of both families, same purpose |
| `bng_srg_local_address_add_del` | (1.6) an address the group owns in a FIB table, IPv4 or IPv6: a receive entry for its host prefix, held whatever the group's state. An address another group owns in the same table is refused with `VALUE_EXIST`, a table VPP does not hold with `NO_SUCH_FIB`; a deleted group's addresses leave with it |
| `bng_srg_local_address_dump` | a group's local addresses with their tables, for adoption |

Semantics follow TR-459: one virtual MAC per group (4.4.6), gateway
replies only while active and sourced from that MAC (6.2.2), the
announcement on CP-managed switchover (4.5.47.2), the sessions of one
logical port in different groups (4.4.8, `multi_group`); and rfc4861
for the RA sender and the responder, as the design narrows them
(design/dhcpv6-ipoe.md). The requested state, the switchover order,
which addresses are gateways, what a circuit advertises, which
sessions listen and which group a session is in are the control
plane's decisions; the plugin applies them.

A group name on `bng_srg_ra_config` (a PPP link) and
`bng_srg_ra_listener_add_del` resolves on the circuit: empty is the
circuit's one group (none on an ungrouped circuit), refused with
`INVALID_VALUE` on a circuit in several groups, where the caller must
name one; a group the circuit is not in is `NO_SUCH_ENTRY`. An L2TP
link has no circuit to resolve on: its group is the one of that name,
`NO_SUCH_ENTRY` when there is none and `INVALID_VALUE` when the name
is empty.

**An L2TP link's order.** The group, then `bng_l2tp_session_add`,
then the RA with the index that returned; on the way out the RA's
delete, then the session's. The index is not checked here beyond its
size (1048576 or more is `INVALID_VALUE`): the RA
state of a session deleted first sends frames `bng-l2tp-cp-encap`
drops and counts ("the index names no tunnel or terminated session")
until it is deleted, and would send into whatever session took the
index next. A session re-added in place keeps its index and its RA
state.

**A Router Solicitation as a session's start (1.10, `rs_punt`).** The
ND node copies every Router Solicitation it hands to the RA sender, when
it comes from a link-local source and not inside a PPPoE session, and
sends the copy to `bng-punt-shm-tx` as bng_punt's protocol 7. bng_punt
punts it where the interface is enabled for that protocol and drops it
elsewhere. The solicitation itself is answered here as before. Counted
as `RS copied toward the punt path`.

**The neighbour probe (1.10, `nd_probe`).** `bng_srg_ra_config` for an
Ethernet link takes `probe_interval`, `probe_max_missed` and
`probe_target`, the subscriber's link-local. Every interval the link
sends a Neighbor Solicitation for the target, unicast to the
subscriber's MAC from the group's link-local and virtual MAC. An
interval with no Neighbor Advertisement and no Router Solicitation from
that MAC is a miss. At `probe_max_missed` misses in a row every client
registered with `want_bng_srg_unreachable_events` receives
`bng_srg_unreachable_event` (the circuit, the MAC, the misses), and
again every interval until the subscriber answers or the link is
deleted. The plugin deletes nothing. No probe is sent while the link's
group is backup. `show bng srg ra` prints a probe line under the link.

**A circuit that matches any inner tag (1.11, `ra_link_inner_vlan`).**
Its multicast RA has no one tag to leave with, so none is sent. Each of
its lines is an Ethernet link instead, with or without a prefix: the
circuit's parameters, that line's tags, its own timer. The inner tag is
part of what names a link, so one MAC on two C-VLANs is two
(osvbng ADR 0129). A link given a Router Lifetime of zero sends that RA
at once, inside MIN_DELAY_BETWEEN_RAS too: it is the final one of
rfc4861 6.2.5, before the link's delete.

**An Ethernet link (1.9, `ra_ether_link`).** `bng_srg_ra_config` with
`ether_link` is the RA of one IPoE subscriber that has a prefix of its
own (rfc8273): named by the circuit and the subscriber's MAC, framed
as the circuit's RA is but to that MAC alone with the tags given
(rfc6085), sent to the all-nodes address with the Source Link-Layer
Address option, carrying the prefixes given. The add sends the first
RA at once and the link then advertises on its own timer, so the
prefix's lifetimes are refreshed without the subscriber asking. A
Router Solicitation from that MAC on the circuit is answered with the
link's RA on the link's schedule; a solicitor with no link is the
circuit's, as before. The delete sends one last RA with every
prefix's lifetimes zero, since the subscriber stays on the circuit
after its session and rfc4862 5.5.3 has it stop preferring the
addresses it formed. `show bng srg ra` lists it as `ether <mac>`.

**A Router Solicitation on an L2TP link (1.8, `rs_l2tp_link`).** No
message carries it. bng_l2tp hands a solicitation received inside a
terminated session to `bng-srg-l2tp-rs`, and a session that has an RA
gets it by multicast into the session after a random delay of up to
0.5 s, no sooner than 3 s after its own last multicast RA, with every
option and no Source Link-Layer Address option. At most one
solicitation a second is taken from a session. Both limits are the
session's own: no session waits on another's. The node's counters say
what became of each solicitation: handed to the RA sender, dropped for
a session without RA parameters, over the per-session intake limit,
failing rfc4861 validation, to another destination, or dropped at a
full handoff queue; `show bng srg ra` ends with the count of those to
a link-local unicast that is not the group's; a
solicitation that reaches a link whose group is backup is counted in
the link's Backup column of `show bng srg ra`.

Every message is idempotent (osvbng ADR 0047): an add of what is held
changes nothing and sends nothing, a delete of what is absent
succeeds, and a change is the one add. The listeners are a set, not a
count of calls; RA parameters identical to the held ones restart no
burst; the announce list still pacing, asked again, keeps its place.

## CLI

`show bng srg`: every group with its MAC, state, circuit and gateway
counts, both responders' counters and the announcement counters.
`show bng srg nd`: the circuits the ND node runs on. `show bng srg
local-address`: each group's owned addresses with their tables. `show
bng srg gate`: each interface the backup gate is on with the virtual
MACs no frame leaves it from, "no interface gated" when every group is
active. `show
bng srg ra`: each advertising interface's parameters, listeners, counters and
the time to its next unsolicited RA; a PPP link names its session id
and client MAC in the Link column, a circuit reads "circuit", an L2TP
link reads "l2tp" with bng_l2tp's session index and has no circuit.

The binapi mirrored for the perf rig (perf/srg-nd-baseline.sh) and the
lab's staging: `bng srg group <name> [del] vmac <mac> interface
<if>...`, `bng srg state <name> active|backup`, `bng srg gateway <name>
[del] <address>`, `bng srg local-address <name> [del] [table <id>]
<address>`, `bng srg nd <if> [enable|disable]`, `bng srg ra <if> | l2tp-session
<index> [del] [pppoe-session <id> client-mac <mac> [outer-vlan <n>
[inner-vlan <n>]]] [group <name>] [interval <s>] [lifetime <s>] [hop-limit <n>]
[mtu <n>] [dns <addr>]... [prefix <p>/<len> [valid <n>] [preferred
<n>] [on-link] [autonomous]]...`, `bng srg ra-listener <if> [del] mac
<mac> ll <addr> [outer-vlan <n> [inner-vlan <n>]] [group <name>]`.

## Errors

`VNET_API_ERROR_VALUE_EXIST` when a group would share a circuit with
another group of the same virtual MAC or a common gateway, or would own
an address another group owns in the same table, `NO_SUCH_FIB` for a
local address in a table VPP does not hold,
`INVALID_SW_IF_INDEX` for an unknown circuit, `NO_SUCH_ENTRY` for an
unknown group on a state, gateway add or announce call, a group named
on a listener or a link that the circuit is not in, or a listener
added on a circuit without RA parameters (a delete of anything absent
succeeds), `FEATURE_DISABLED` for an announce on a backup group, RA
parameters on a circuit without the ND node or an L2TP link without
bng_l2tp, `INVALID_VALUE` for RA parameters outside rfc4861 6.2.1's
bounds, for a listener or a link naming no group on a circuit in
several, or for an L2TP link with no group, no MTU, a PPPoE session
id beside it or a session index of 1048576 or more.
