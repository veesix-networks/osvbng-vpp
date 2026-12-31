# bng_srg architecture

Lineage: osvbng's `osvbng_srg` (sole author Brandon, imported under
Apache-2.0 per ADR 0085), which managed the virtual MAC on hardware
ports and sent the announcement burst. This plugin keeps both, renames
per ADR 0005, adds the capability query and adds what the osvbng contract
needs that v0 answered in its control plane: the gateway ARP
responder, and with step 6 the IPv6 half, the gateway NA responder and
the Router Advertisement per circuit (ADR 0041). ARP and ND never punt
in osvbng (up-contract.md, audit item 7), so the dataplane must answer,
and VPP's own responders source from the port's hardware address, not
a group's virtual MAC.

## State

A group is a pool entry: name, virtual MAC, active flag, gateway
addresses of both families, the gateway link-local (the virtual MAC's
EUI-64), member circuits. `if_to_srgs` maps a circuit's sw_if_index to
the groups it is in, a vec per circuit: a circuit may be in several
(TR-459 4.4.8: the sessions of one logical port grouped into different
SGRPs, osvbng ADR 0065), and the groups of one circuit differ in virtual
MAC and share no gateway address, which the add, the membership change
and the gateway add refuse otherwise, so a gateway ARP or NS resolves
to one group by (circuit, target). Workers read the active flag, the
gateway lists and the map on every gateway ARP or NS; the main thread
writes them only under the worker barrier, on one-shot configuration
calls (plugins/CLAUDE.md, context intersections). Responder counters
are per thread, indexed by group, summed on dump.

Per circuit, independent of groups: whether the ND node runs
(`nd_enabled`), and the RA sender's state (`ras`, a pool indexed from
`ra_by_sw_if_index`): the parameters, the size of its listener set
(`ra_listener_by_key`, keyed by circuit, client MAC and link-local, so
a repeated add is one listener), the unsolicited timer and the
counters; beside the pool, the ring of pending answers to Router
Solicitations. The main thread owns all of it; workers read only the
two index vectors, grown under the barrier, and for an L2TP link the
one octet described below, and each worker owns its table of the
subscribers it took a solicitation from.

A group add over an existing group changes it in place: the circuits
leaving and joining are worked out against the held member list, and
only those are touched (the virtual MAC reference on their port, the
ARP responder feature, the link-local, their RA gate and their pending
announce entries), so a circuit that stays never loses the MAC.

A PPP link is an advertising interface of its own (ADR 0041 amendment):
its RA state lives in the same `ras` pool but is found by (circuit,
client MAC, session id) through a main-thread hash (`ra_link_by_key`),
not `ra_by_sw_if_index`. A link carries its tags, its peer MAC, its
session id, its group and a Prefix Information list (its SLAAC /64); it
has no listener count, since the session is its one listener, so its
config add sends the first RA at once and starts the burst and its
delete sends no final RA (the router ends with the link). The group
state walk and the RA process cover both, since both are in `ras`.

A session bng_l2tp terminates is a link of the same kind with no
circuit under it (osvbng ADR 0087 point 6): its RA state is in `ras`
too, found by that plugin's session index (`ra_l2tp_by_session`). It
has no interface, no peer MAC and no tags, so its group is found by
name alone and must be given, and the group need hold no circuit: a
group of tunnels has only its virtual MAC, whose EUI-64 is the RA's
source, and its state, which is the gate. The plugin builds the same
IPv6 packet a PPPoE link gets behind the PPP protocol 0x0057 and
hands it to `bng-l2tp-cp-encap`, found by name at main loop entry,
with the session's index in the punt slots as a control plane's
inject carries it; that node writes the data header, 0xFF 0x03 and the
outer headers, on the session's owner when the session sequences. The
index is checked there, not here: the RA state of a session deleted
first sends frames that node drops and counts until the state is
deleted. Without bng_l2tp the link is refused and `ra_l2tp_link` is
false.

The router of such a link answers two more messages than its Router
Solicitation (osvbng ADR 0087's amendment of 2026-12-30, osvbng
#1044): an Echo Request to the link's link-local and a Neighbor
Solicitation for it. The link's link-local is the group's, and a
session has no interface to hold it, so nothing of VPP's answers
there. bng_l2tp hands `bng-srg-l2tp-rs` every inner packet for a
link-local unicast address and every Neighbor Solicitation to a
multicast group, and the node holds the two to their own validity
(rfc4443 4.1: code 0, the checksum, the message in one buffer; rfc4861
7.1.1 as the ND node asks it) and to ten a second a session a thread
(`BNG_SRG_L2TP_LINK_PER_SECOND`, a budget beside the solicitation's
one). The main thread writes the answer over the request
(`bng_srg_ra_l2tp_answer`): the Echo Reply from the address the
request was sent to (rfc4443 4.2), or the Neighbor Advertisement with
R and O set, S unless the solicitation came from the unspecified
address, and no Target Link-Layer Address option (rfc4861 7.2.4,
4.6.1). It leaves through `bng-l2tp-cp-encap` for the session the
request came out of, so it needs no route to the peer. Anything else
for a link-local is dropped and counted (`packet the link's router
does not answer`), and a backup member answers nothing.

A Router Solicitation inside such a session never passes `ip6-local`
on a circuit, so it does not reach the ND node. bng_l2tp's decap takes
it out of the session (an ICMPv6 type 133 from a link-local or the
unspecified source) and hands it to `bng-srg-l2tp-rs`, found by name,
with the buffer at the inner IPv6 header and the session's index in
the punt slots (osvbng ADR 0087 points 24 and 25). That node, on the
worker the packet arrived on, asks in this order. The destination: the
all-routers or the all-nodes group, or a link-local unicast, which the
main thread then holds against the group's own link-local (a circuit's
solicitation is held to the same by `ip6-local`). The session's RA
state (`l2tp_ra_present`, one octet per session index that the main
thread stores at the RA's add and delete; its value names the add, so
a session that takes a freed index starts with a whole budget). The
intake limit: at most one solicitation a second from the session,
counted in arrays that are this thread's and indexed by the session.
Then the rfc4861 6.1.1 checks with the code the ND node uses (hop
limit 255, code 0, the checksum, the length, every option length
non-zero, no Source Link-Layer Address option from the unspecified
source). The limit comes before the checksum so that a session that
floods pays for one validation a second. What
passes goes to the main thread's `bng-srg-rs` through the frame queue
the circuits' solicitations use, and is answered as a PPPoE link's is:
the session's RA by multicast, due after a random 0 to 0.5 s, no
sooner than 3 s after that session's last multicast RA, folded into
its unsolicited timer when that is sooner, the timer reset (6.2.6). A
Source Link-Layer Address option is not read and a solicitation from
the unspecified address is answered the same way: the link has one
peer and no link-layer address, and nothing here keeps a neighbor
entry. Nothing while the link's group is backup.

No limit on that path is wider than a session. The 3 s floor is read
from the session's own RA state and the intake count is the session's
own, so a session that floods solicitations delays and displaces
nobody else's answer, whatever tunnel, group or worker they share. The
two things sessions do share are the queue to the main thread, whose
overflow is counted, and the RA process's one frame of work per wake,
after which the rest is due again at once. The intake arrays and
`l2tp_ra_present` grow under the barrier, to the next power of two of
the highest session index an RA has named, so a run of new sessions
stops the workers a handful of times; an index of 1048576 or more is
refused.

Every frame the plugin sources carries a group's identity, its
link-local and its virtual MAC: the responders the resolved group's,
a listener's unicast RA and the answer to a solicitor whose session is
a listener that session's group's, a link's RA the link's group's, and
a circuit's unsolicited RA or the answer to an unknown solicitor one
frame per group active on this member. The group of a listener or a
link is named by the control plane (`srg_name`), resolved on the
circuit: empty is the circuit's one group and is refused on a circuit
in several. A circuit in several groups is several routers on one link
to the hosts behind it, each advertised by the member active for it;
which hosts belong to which is the control plane's placement, not the
plugin's.

## Virtual MAC on the port, link-local on the circuit

While a group is active its virtual MAC is a secondary hardware
address on each member circuit's port, refcounted per (port, MAC) so
circuits of one group and groups with one MAC share a port cleanly.
ethernet-input accepts frames to secondary addresses on L3
interfaces, which is what makes subscriber traffic addressed to the
gateway MAC land on the active member and nowhere else.

A device can refuse the address. A DPDK port takes it as a hardware
MAC filter entry and then skips the software DMAC check, and an Intel
VF with its 16 filters used (one is the port's own) or a PMD with no
filter operation (net_af_packet keeps one address) has none to give.

The device's filter is always tried first: it costs the workers
nothing. Where the device has none, the port is made promiscuous and
ethernet-input checks each unicast destination against the
interface's primary and secondary addresses in software, so the port
still takes only its own frames. That is what lets every port hold a
group, which osvbng requires of every circuit (ADR 0149), on a kernel
interface under DPDK and on a virtio port whose host gives it no MAC
table. It costs that port the card's filtering and one compare a
frame, so it is never chosen where the card can filter, and it is
said: a notice in the log the first time a port goes that way, and
`show bng srg ports` gives each port's virtual MACs with `device` or
`software`. The port leaves promiscuous mode with its last such MAC.

Where the device will not go promiscuous either (a VF its host does
not trust), the refusal is the caller's, as from 1.4: an activation,
or a change of an active group, adds the MAC everywhere it must go
before anything else changes, releases what it took on the first
refusal and fails with VNET_API_ERROR_UNSUPPORTED, the group as it
was (osvbng ADR 0052 point 10, amended by ADR 0150). A cloud's
network is outside this: it delivers a frame only to an address it
assigned, whatever the guest's port accepts, so a group there rides a
tunnel, whose inner frames the cloud does not read.

The ND enable owns a circuit's IPv6 link: an access circuit is
unnumbered, and VPP's unnumbered binding enables the ip6 feature arcs
but not the link, so without `ip6_link_enable` the circuit has no
link-local and no mfib specials, and every multicast ND message from
the subscriber side fails ip6-input's RPF check. `bng_srg_nd_enable_disable`
enables the link (VPP derives the circuit's own link-local from the
port MAC) and disables it with ND. Each group's link-local, the
virtual MAC's EUI-64 (rfc4862 5.3, rfc2464 4), is a receive entry in
the circuit's link-local table (`ip6_ll_table_entry_update`) while the
circuit is in the group and the link is up, added when the circuit
joins or the link comes and removed when it leaves or the link goes:
the RA source and the NS target every member shares (rfc4861 6.2.8: a
changed source is a new router to every host), one per group of the
circuit. The solicited-node prefix is one of the link's mfib specials,
so an NS for any of them is delivered, and the ND node answers for it.

## Local addresses

A group can own addresses in a FIB table (1.6): the endpoint of a
tunnel that must look the same to its peer whichever member is active
(TR-459 4.4 leaves tunnel endpoints for further study; osvbng ADR 0069
point 2). Each is a receive entry for the host prefix in that table,
from the plugin's own FIB source at a priority above the routing
sources, so a route a routing stack learns for the address never takes
it from this VPP. With the entry in place VPP accepts packets addressed
to the address, its own responders answer from it (an echo request is
answered by the ping plugin) and a plugin that terminates on it sources
from it. No interface carries the address and nothing in the kernel
holds it.

The entry does not follow the group's state: every member holds it,
active or backup, and a state change touches nothing here. Which member
attracts the traffic is the routing stack's advertisement of the host
route, which the control plane moves with the group. A packet that
still reaches a backup member is answered there, the same rule the
backup's sessions follow for data (TR-459 4.4.1).

The path of the entry names no next hop and no interface, as VPP's own
`ip route add ... via local` does: a next hop equal to the prefix with
no interface is read by the FIB as a prefix that recurses via itself
and is forced to drop. The plugin locks the table for as long as an
entry is in it. An address is one group's in a table, since every
group's entries come from the one source; the list is main-thread state
and no worker reads it.

## The responders

`bng-srg-arp` is a feature on the `arp` arc ahead of `arp-reply`,
enabled per member circuit (on its first group, off with its last).
An ARP request for a gateway address of one of the circuit's groups
resolves to that group and is answered in place when the group is active: the
received Ethernet header and tags become the reply's (a circuit
matching any inner tag has no rewrite of its own, and the request's
tags are exactly where the requester is), the sender becomes the
virtual MAC and the gateway address, and the frame leaves on the port
through `interface-output`. When the group is backup the request is
dropped and counted (TR-459 6.2.2). A request for the gateway whose
sender hardware address is the virtual MAC is another member's ARP
Announcement flooded here by the access network; it is dropped and
counted, never answered, because a reply from this port during the
4.5.47.2 overlap in which both members are active would move the MAC
straight back. Anything else continues down the arc to VPP's own
handling.

`bng-srg-nd` is a feature on the `ip6-local` arc, at its head, enabled
per access circuit by the control plane whatever the circuit serves.
Every ICMPv6 ND message a subscriber sends reaches ip6-local (all-nodes,
all-routers, a solicited-node group or a gateway address) and passes
the node before VPP's own dispatch. After rfc4861's validation (hop
limit 255, code 0, the checksum, the type's minimum length, every
option length non-zero): a Router Solicitation goes to the RA sender
(below) after an intake limit per subscriber; a Neighbor
Solicitation for a gateway address of one of the circuit's groups, the
global list or the derived link-local, resolves to that group and is answered in place as the ARP one is
(R=1, O=1, S=1 unicast to a unicast source, S=0 to all-nodes for a DAD
probe from the unspecified source, which is how the gateway is
defended, the target link-layer option the virtual MAC, sourced from
the targeted address) when the group is active and dropped and counted
when backup; an NS for any other target is dropped (no proxy ND, the
session is the neighbor entry); a Neighbor Advertisement is dropped
(received ND never creates an entry; rfc9131's router SHOULD is the
recorded deviation); a Router Advertisement or a Redirect from the
subscriber side is dropped and counted, the RA guard (rfc8106 7.2);
an NS or NA sourced from the virtual MAC is another member's frame,
dropped as the ARP responder drops the own announcement. On an
ungrouped circuit an NS continues to VPP's responder, which answers
for the port's own addresses from the port MAC, the right identity
there. Everything else continues down the arc: echo to the gateway is
VPP's, DHCPv6 reaches bng_punt.

An ND message that arrives inside a PPPoE session frame (bng_pppoe
decapsulated a 0x0057 frame into ip6-input, so the 0x8864 ethertype
sits just before `l3_hdr_offset`) is a PPP link's (ADR 0041
amendment). Its NA is built with the PPPoE header kept between the L2
and IPv6 headers, its LENGTH rewritten to the NA's size, and no Target
Link-Layer Address option, because PPP has no link-layer address
(rfc4861 4.6.1, 7.2.4); the ICMPv6 checksum covers the IPv6 payload
only. Its RS is handed to the main thread carrying the session id read
from the PPPoE header, so the RA sender finds the link's state by
(circuit, source MAC, session id); a link with no RA state is dropped
and counted on the main thread.

Both nodes are single loops by design: gateway ARP and ND are
control-plane rate, and the work per packet is a few loads, a
checksum for ND and the in-place rewrite. No per-packet shared
writable state exists.

## The RA sender

Per circuit, from the parameters the control plane programs (rfc4861
6.2.1 as design/dhcpv6-ipoe.md narrows them): the Router Advertisement
with Cur Hop Limit, M and O, Router Lifetime, the Source Link-Layer
Address option on a circuit (a PPP link omits it, ADR 0041 amendment),
the MTU option (the circuit's IPv6 MTU unless given), one RDNSS and one
DNSSL option with lifetime three times the interval (rfc8106 5.1, 5.2),
and one Prefix Information option per advertised prefix (rfc4861
4.6.2): none on an IPoE circuit, the SLAAC /64 on a PPP link. An RA is
sourced from a group's link-local and virtual MAC (the port's on an
ungrouped circuit): a circuit's unsolicited RA is sent multicast once
per group active on this member, a listener's or a known solicitor's
unicast RA from that session's group alone; a PPP link's is framed in
the session to its peer (Ethernet to the client MAC, the PPPoE header,
PPP protocol 0x0057, the IPv6 RA to ff02::1) from the link's group,
the only kind of RA a PPP link carries.

`bng-srg-ra-process` on the main thread owns the timers: unsolicited
multicast RAs while the circuit has a listener (the sessions the
control plane counted) and its group is active or absent, the timer
reset after each to a uniform random value between MinRtrAdvInterval
and MaxRtrAdvInterval, the first three after the circuit becomes
advertising at most 16 seconds apart (6.2.4); a listener's add sends
one unicast RA at once (the session's install); nothing from a group
while it is backup here, with its pending answers dropped, and nothing
at all from a circuit none of whose groups is active here; one final
RA with Router Lifetime 0 when the parameters are cleared or an active
group is deleted (6.2.5), from the identity that was advertising.

### A Router Solicitation is one subscriber's (osvbng ADR 0089)

rfc4861 6.2.6 states its limits per interface and assumes the
interface is one link. A circuit holds one subscriber or thousands (an
N:1 VLAN, or one S-VLAN matching any C-VLAN), each its own link, and
the plugin cannot tell which, so no limit on the answer is the
circuit's:

- **The intake, on the worker.** The solicitation comes before any
  session, so the subscriber is read from the frame: the outer and
  inner tag on a sub-interface that matches any inner tag (the line,
  whatever MAC speaks on it), the source MAC on any other circuit, and
  the PPPoE session id with it on a PPP link. One subscriber hands
  over one solicitation per 3.5 s (MIN_DELAY_BETWEEN_RAS plus
  MAX_RA_DELAY_TIME), which keeps 6.2.6's floor on RAs to all-nodes
  per subscriber with no record of the solicitor on the main thread; a
  host's own retries are 4 s apart (6.3.7). The worker's record is a
  slot of a per-thread table of 8192 entries holding the whole key and
  the time; a subscriber hashing to an occupied slot replaces it, so
  the limit can forget a subscriber and never charges one for
  another. The limit is asked before the checksum: a flood costs one
  validation per interval. An L2TP link keeps its own limit, one a
  second per session (osvbng ADR 0087 point 25).
- **The answer, on the main thread.** `bng-srg-rs` turns each circuit
  solicitation into one pending answer: the solicitor's MAC and tags,
  its address or all-nodes when its source was the unspecified address
  (sent to its MAC either way, rfc6085), the listener's group when it
  is one, due after a random 0 to 0.5 s. A solicitor needs no Source
  Link-Layer Address option to be answered at its MAC (6.2.6: with no
  cache entry the router may answer either way, and no cache is kept).
  Nothing is folded into the circuit's multicast and nothing of the
  circuit's RA state is written, so a thousand solicitors of one
  circuit are a thousand independent answers. A PPPoE or L2TP link's
  solicitation schedules the link's own multicast into the session,
  not before MIN_DELAY_BETWEEN_RAS plus the random value after the
  link's last, and at the unsolicited timer when that is sooner.
- **The ring.** Pending answers sit in a ring of 1024 vecs, one per
  10 ms tick, indexed by the due time's tick. The process serves the
  ticks in order and resumes inside a tick its budget cut short. At
  most 16384 circuit answers are pending; one more is dropped and
  counted (`RS dropped, answers pending at the limit` in `show bng srg
  ra`) and the host's retry recovers it. A link's entry names the
  link's RA state, whose `mcast_due` says whether the answer is still
  owed, so an entry left by a link that went answers nothing.

### What the process costs

`bng-srg-ra-process` does a bounded amount a wake whatever the number
of RA states and whatever is due: at most one vlib frame (256) of RAs,
the pending answers first, and at most 4096 RA states of the pass that
looks for due unsolicited RAs. A pass starts once a second and goes on
10 ms later from the index it stopped at, so a state never waits
behind lower pool indices for longer than a pass takes, and only the
clock starts a pass: a solicitation or a session's install never costs
a walk of the states. An unsolicited RA is sent up to a pass after it
is due, never before. The process sleeps on its event alone with no RA
state, until the next pass with states and nothing pending, and one
tick at a time otherwise; work is signalled only when that sleep would
come to it too late, so a storm costs one event. The figures are in
PERF.md.

## The activation announce

On activation the control plane sends the gateway addresses the
group answers for, once per access encapsulation its subscribers use
(the driver deduplicates its sessions' tags); the plugin sends an
rfc5227 ARP Announcement per IPv4 entry from the virtual MAC (an ARP
Request, sender and target the gateway, target hardware zero, 1.1 and
section 3) and an unsolicited Neighbor Advertisement per IPv6 entry
(rfc4861 7.2.6: R=1, S=0, O=1, the target the gateway address, the
target link-layer option the virtual MAC, to all-nodes), and hands the
frames to `interface-output` on the circuit's port. This is how the
access network's forwarding tables learn the group's new port (TR-459
4.5.47.2). The address announced is the group's own, never a
subscriber's: a frame claiming a subscriber's address from another MAC
is an address conflict for that subscriber (rfc5227 2.4, rfc4862
5.4.4), which is what the first version of this plugin sent (ADR
0037). The driver lists the group's link-local as an entry of its own,
so the plugin takes what it is given.

The list is paced, never a burst (ADR 0037, the rule of ADR 0035
point 6): the entries wait on the group's pending vector and
`bng-srg-announce-process` sends one vlib frame (256) of them per
one-second tick per group, the first the instant the call arrives.
An event wake drains only the groups the event names and a clock wake
drains them all, so no group ever sees two frames closer than a tick.
A new call replaces the group's pending list, a group set backup or
deleted drops it (a backup sources nothing from the virtual MAC,
TR-459 6.2.2) and a call for a backup group is refused. Entries whose
interface has no device output path are refused and counted rather
than sent to local0-output to die silently (v0 issue 417). `show bng
srg` reports announced, NAs sent, pending, skipped and dropped per
group.

## The backup gate

A member on which a group is backup sends no frame from the group's
virtual MAC (osvbng ADR 0083; TR-459 4.4: the network considers one
user plane active for a session at a time, 4.4.6: one MAC for the
group whichever member is active). The responders, the RA sender and
the announce already hold to that for what this plugin originates.
`bng-srg-backup-gate` (bng_srg_gate.c) holds every other frame to it:
a backup still has every session programmed and still receives the
downstream the core has not moved to the active member yet, and a
session's rewrite carries the virtual MAC whatever the group's state.
Each such frame on the wire is the MAC seen on the backup's port, and
a learning access network moves the MAC back there, behind the active
member's announce.

The node is a feature on the interface output arc, where the frames
of every plugin leave (the session plugins' encapsulation, bng_qos's
dequeue, the punt egress), so nothing is protocol specific. It is
enabled on a group's circuits and on their port, since a session
frame leaves on the port with its tags in the rewrite and a routed
one on the circuit, and only while the interface has a MAC to gate:
the virtual MAC of a group that is backup there and that no active
group of the same port also uses (the port's MAC reference count
says so). A member on which every group is active has the feature on
no interface.

`gate_macs` is a vector per sw_if_index of the gated MACs, six bytes
in a u64. `bng_srg_gate_sync` recomputes it for the ports of the
circuits a change touched and replaces it under the barrier; it is
called from the state flip, before anything is announced, and from
every change of a group's circuits or MAC and its deletion. Per packet
the node loads the interface's vector and compares the frame's source
MAC with each entry, one in the common case.

What it costs is the downstream a backup would have delivered while
the core converges. The control plane closes a switchover by asking
the active member to announce once the other reports backup; this
plugin's part of that is `bng_srg_announce` as before.

## Not here yet

Logical port tracking that lets a UP flip itself is the driver's
(TR-459 4.4.7); an echo to the gateway's link-local from a
subscriber's link-local is VPP's and unanswered without a route to the
subscriber's link-local (design/dhcpv6-ipoe.md records it).
