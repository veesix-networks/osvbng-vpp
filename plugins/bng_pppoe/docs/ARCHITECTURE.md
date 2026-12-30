# bng_pppoe architecture

The PPPoE session dataplane: upstream decapsulation of a subscriber's
PPPoE session frames (rfc2516 section 4), downstream encapsulation of
the packets routed to the subscriber for both address families, and
the LCP echo offload of TR-459 R-106 to R-108. Discovery and every
other PPP control exchange belong to the control plane; this plugin
punts them through bng_punt and forwards what the control plane
programmed. ADR 0034 records the shape; ADR 0032 points 7 and 8 the
echo rule it implements; ADR 0042 amendment the IPv6 half.

## What it is not

It negotiates nothing and ends nothing. A session exists from the
moment the control plane adds it to the moment it deletes it; a
keepalive timeout is reported, not acted on (TR-459 4.5.39: the
control plane terminates). A group here is a name the control plane
gives a session and a gate it sets per name; which sessions share a
name, and which names are backup where, is policy above this plugin.

## Session state

A session is one pool entry of two cache lines. The first is all an
IPv4 frame touches, as before: the downstream rewrite (Ethernet header
with the client and local MACs, the tags, the PPPoE header with the
session id, the PPP protocol), the client's IPv4 address (0 for none),
the IPv4 FIB index, the port its frames leave on, the peer's MRU and
the TCP MSS clamp per family (ADR 0043, two u16 in what were pad
bytes). The second holds the IPv6 identity (ADR 0042 amendment): the SLAAC /64
as its high 64 bits, the delegated prefix and its length, the IA_NA
/128, the peer's link-local and the IPv6 FIB index, and in its padding
the session's group index, read on the echo path alone (the group of a
session is an index on the session, never a lookup per packet). The
IPv6 upstream path reads the line for the anti-spoof compare;
otherwise it is the control plane's (the routes, the dump). A session
holds IPv4, IPv6, both, or
neither yet: the PPP link exists before any address is bound, the RA
being what starts the CPE's DHCPv6. There is no interface per session:
the upstream VPP plugin's two graph nodes and barrier-held registration
per subscriber is the storm failure mode a BNG exists to survive (ADR
0034).

Upstream lookup is a bihash_8_8 keyed by (client MAC, session id), the
key rfc2516 defines a session by. Downstream each present address is a
FIB entry in its family's table whose DPO is this plugin's type with
the session index: the IPv4 /32 resolves to `bng-pppoe-encap4`, and the
SLAAC /64, the delegated prefix and the IA_NA /128 resolve to
`bng-pppoe-encap6`. A SLAAC host forms addresses of its own inside the
/64 (rfc5072 sec 5), so the /64 is the session's and the anti-spoof
unit, not an address.

A session's framed routes (api 1.5; RADIUS Framed-Route and
Framed-IPv6-Route) are more entries of the same shape in the session's
table of each family, with the peer as their next hop; they are cold
state, a vec per session index and an owner hash by (table, prefix)
the main thread keeps, never read by a worker. Upstream a source that
is none of the session's own addresses is looked up in the session's
table and admitted when it resolves to this plugin's DPO with the
session's index, so the route and the filter cannot disagree; the
lookup runs on the mismatch alone and a peer sourcing its own
addresses pays nothing for it. The input node counts the framed
sources apart (`framed`, `ip6 framed`).

The echo state is a second entry per session on its own cache line:
the interval, the miss limit, both magic numbers, the miss count, the
timer handle and the one flag the workers write.

## Nodes

| Node | Type | Reached from | Does |
| --- | --- | --- | --- |
| `bng-pppoe-input` | internal | `bng-punt-pppoe-sess` by next-arc, and its own frame queue for a handed-off frame | checks the PPPoE header, looks the session up, meters IP on the owner, decapsulates IPv4 and IPv6, answers or consumes echoes, punts control (and in-band DHCPv6) |
| `bng-pppoe-encap4` | internal | ip4-lookup through the DPO, and its own frame queue | TTL, checksum and MRU (ICMP with DF, ip4-frag without), the downstream policer on the owner, then the rewrite with the PPPoE LENGTH written |
| `bng-pppoe-encap6` | internal | ip6-lookup through the DPO, and its own frame queue | hop limit, MRU (ICMPv6 Packet Too Big, never a fragment), the downstream policer on the owner, then the rewrite with the PPP protocol patched to 0x0057 and the PPPoE LENGTH written |
| `bng-pppoe-bridge-encap` | internal | `bng-l2tp-input4` and `bng-l2tp-input6` by next-arc, and its own frame queue | a handed-off session's downstream: the MRU, the policer and the scheduler on the owner, then the rewrite up to the PPPoE LENGTH in front of the PPP frame as it came |
| `bng-pppoe-spread` | internal | the receive arc (`device-input`) of a port whose card steers nothing, ahead of ethernet-input | reads the Ethernet header, up to two tags and the PPPoE session id, finds the session's owner in the session table's entry and hands the frame to it; everything else goes on along the arc |
| `bng-pppoe-spread-handoff` | internal | the spread's frame queue, on the owner | resumes the arc the frame was taken off |
| `bng-pppoe-steer-process` | process | an event a session add or delete | asks a port's card for the rule that steers a client MAC to its owner's queue, and gives it back, off the barrier |
| `bng-pppoe-echo-process` | process | the clock, once a second | the timer wheel: generates Echo-Requests, counts misses, raises the event |

The input node reads the client MAC through `l2_hdr_offset`, never by
a buffer reset (plugins/CLAUDE.md, buffer positions). Per frame, by PPP
protocol: IPv4 of a programmed session is decapsulated into the
session's FIB after the source address is checked against the session's
(the anti-spoof rule; the session is the only binding, there is no
neighbour cache on the access side); IPv4 without a session drops, so
data never reaches the control plane; an LCP Echo-Request or Echo-Reply
of a session with the offload enabled is handled here and never punted
(TR-459 6.8.5); everything else is punted through `bng-punt-shm-tx`
with the PPPoE session protocol set, which is what carries LCP, PAP,
CHAP, IPCP and IP6CP to the control plane, and also the echoes of a
session the plugin does not hold yet (the control plane's own answer
path between LCP Opened and the install) or whose offload is off.

IPv6 (PPP protocol 0x0057, ADR 0042 amendment) is handled in order: a
UDP datagram to port 547 is punted as PPPOE_SESSION whatever the
session's address state and even without a session, so the control
plane owns the link's in-band DHCPv6; any other IPv6 without a session
drops (`ip6 no session`); a link-local source reaches only a link-local
or multicast destination and an unspecified source only a multicast one
(rfc4291 2.5.6, else `ip6 off link`). What the node answers the peer
there, an Echo Reply to a request from the peer's link-local to ours,
leaves inside the session by a /128 for the peer's link-local in the
circuit's own link-local table, with the session's DPO; without it the
reply met that table's fe80::/10 glean, which solicits a neighbour no
PPP link has (osvbng #1043). A multicast source drops; a
global source must lie in one of the session's own prefixes (the SLAAC
/64, the delegated prefix, the IA_NA /128) or resolve in the session's
IPv6 table to this session (a framed route) else it drops (`ip6
spoofed`); the rest decapsulates into ip6-input on the circuit with the
session's IPv6 table, counted rx6. An IPv4 datagram of a session with
no IPv4 address drops (`ip4 no address`); one whose source is neither
the session's address nor a framed route's drops (`spoofed`).

The encap node does what ip4-rewrite and a midchain adjacency would
have done ahead of an interface: the TTL check with the ICMP time
exceeded, the TTL decrement with the incremental checksum, the MRU
check (ICMP fragmentation needed when DF is set, ip4-frag when not,
the fragments looked up again in the session's table and encapsulated
one by one, as bng_ipoe does; the counted drop with the MSS clamp as
TCP's mitigation went with osvbng ADR 0062 issue 2, rfc1812 4.2.2.7 and
rfc4787 REQ-13 a), then the session's rewrite prepended and the PPPoE
LENGTH written. Both ICMP errors restore a destination a translating
peer rewrote (bng_qos.h's origin record, rfc5508 7.1.1) before they
are generated. Frames leave on the port with the rewrite's tags, so
nothing tags them twice.

## A session handed off to an L2TP tunnel (2.2; ADR 0079 points 5 and 14)

A LAC's session is one session here with a bridge member: bng_l2tp's
index of its tunnel half, given at the add (`l2tp_bridged`,
`l2tp_session_index`). It is the same pool entry, key and rewrite; the
index sits where the two MSS clamps would, on the first line, because
a handed-off session has none of what a terminated one has: no
address, no route, no clamp, no echo of ours. An add that names any of
them beside the bridge is refused, and setting or clearing the bridge
on a programmed session is a change in place like any other, which is
how a control plane hands a session off after authentication.

Upstream, the input node sends every PPP frame of such a session to
`bng-l2tp-bridge-encap`, by node name, LCP and the NCPs included:
nothing of it is decapsulated, answered or punted. The frame is the
PPPoE payload from its protocol field, passed on untouched with
bng_l2tp's index and this session's owner thread in the buffer. Only
the upstream policer acts first, on the session's owner, on the IPv4
or IPv6 the frame carries; the protocol field is read in either form
(rfc1661 6.5) to find it.

Downstream, bng_l2tp's input sends what the tunnel delivers for the
session to `bng-pppoe-bridge-encap` with this plugin's index, which is
checked before it is used: the two halves are two calls, and a slot's
flags are cleared at the delete so an index that outlived its session
finds nothing handed off. The node drops a frame over the peer's MRU
(a PPP frame cannot be fragmented here and nothing can answer for it),
meters the IP it carries, writes the rewrite up to the PPPoE LENGTH in
front of the frame as it came, and queues it on the session's
scheduler.

A frame that is not IP is never metered and is queued in the
scheduler's best effort class, so the LNS's LCP and NCP frames are not
dropped by the subscriber's rate and stay in order with its data. The
session is counted as the PPPoE session it is, by the IP it carries:
packets and octets by family, and a frame that is not IP as neither,
as the LCP and NCP of a terminated session are not counted. Counted
as a packet with no octets, which this plugin did until 2026-12-14, a
subscriber that negotiated and sent nothing was accounted five
packets and no octets.

A group leaving backup still announces a handed-off session with an
Echo-Request (ADR 0035): it is the one frame that moves the group's
MAC, whoever terminates the PPP. The peer's reply goes up the bridge
and the LNS discards it.

Without bng_l2tp the capability `l2tp_bridge` is false and an add
naming a bridge is refused.

## The MSS clamp (ADR 0043)

Every node a session's packets cross (`bng-pppoe-input` for both
families, `bng-pppoe-encap4`, `bng-pppoe-encap6`) applies the session's
clamp to a TCP SYN when the family's value is set: on the encap nodes
after the MTU check and before the rewrite is prepended, on the input
node after the source check and before the decapsulation. The test is
the IP protocol and the SYN flag in the headers the node already reads,
`PREDICT_FALSE` on the SYN; the option walk and the incremental
checksum update (`bng_punt/bng_tcp_mss.h`, shared with bng_ipoe as a
header, no symbol) run on SYNs only. rfc9293 3.2 governs the walk (End
of Option List, No-Operation, every other option's length octet; a
malformed list leaves the segment alone); an MSS at or below the clamp
is left alone (rfc879 sec 3, the receiver's own bound); a SYN without
the option is not given one (the default send MSS applies, 3.7.1); an
IPv6 SYN behind an extension header is not walked and is counted
(`mss ext hdr`). Both directions are clamped because segments cross the
PPP link both ways and each direction's MSS is announced independently
(rfc879 sec 3). The values are the control plane's; the plugin derives
nothing from the MRU. Each node counts the SYNs it clamped.

## The echo rule (ADR 0032 point 7)

A worker that receives a valid echo for a session stores 1 into the
session's `peer_seen` flag. Valid means the magic equals `rx_magic`
when `rx_magic` is set (TR-459 6.9.8); when it is zero nothing is
verified. An Echo-Request is answered in place: the MACs swapped (the
received destination is the identity the peer addressed, virtual or
port MAC, so no lookup), code 10, the Identifier and Data kept, our
`tx_magic` written (rfc1661 5.8). An Echo-Reply is consumed.

The process node ticks the timer wheel (1 s ticks, three wheels with
overflow, so any interval fits) and for every session whose timer
fired exchanges the flag with 0: seen clears the miss count and any
timeout; not seen after a request is a miss; subscriber data never
resets the count (rfc1661 5.8 is the only liveness signal). On the
`max_missed`-th miss the keepalive event is sent, generation stops,
forwarding and the session stay until the control plane deletes them,
and while the session stays silent the event repeats once per interval
(a bounded repeat, no acknowledgement). Otherwise one Echo-Request
leaves carrying `tx_magic`, built from the session's rewrite with the
protocol set to LCP, in one frame per tick to `interface-output`.

## Groups and backup (ADR 0032 point 8, R-108; osvbng ADR 0065)

A session names its group at the add (TR-459 4.4.3: tagged with its
SGRP at establishment). Names are interned to a u16 index for the
VPP's life, a few thousand at most and never freed; per group the
plugin keeps the backup gate bit and the session count.
`bng_pppoe_group_set_backup` marks a group. For a session of a marked
group a received Echo-Request is dropped and counted, no Echo-Request
is generated, and the tick holds the miss count and the timeout at
zero, so a group that becomes active starts from zero. Two groups on
one port are gated apart (4.4.8), which the per-port gate of api 1.x
could not do. Forwarding is not gated: a backup implements everything
but the offloaded control messaging (TR-459 4.4.1).

## Activation (ADR 0035)

A group leaving backup announces every session in it with that
session's Echo-Request, from the session's rewrite, so the access
network's forwarding tables move the local MAC (the group's virtual
MAC) to this port at once rather than on the first periodic echo an
interval later. Clearing the mark signals the echo process, which
walks the pool in slices with a yield between them (outside the API
barrier the handler held) and places session k of the group on tick k
/ budget, where the budget per tick is the larger of the group's
steady-state echo rate (sessions over the interval) and one frame
(VLIB_FRAME_SIZE); tick 0 is sent in the walk itself. One session or
a few hundred are announced in the instant the group activates; ten
thousand at a 30 s interval take the 30 s at the rate the wheel sends
every second anyway. The walk zeroes the miss state, the announce is
the stint's first request, and a session whose offload is disabled is
announced once with no timer after it and no miss counted. Clearing
the mark on a group that is not marked announces nothing, so a control
plane may re-apply the mark freely. `show bng_pppoe sessions` counts
the activation echoes sent.

## A session's frames reach its owner (osvbng ADR 0119)

No card hashes inside PPPoE, so a port's PPPoE sessions all arrive on
one receive queue and, left there, one worker carries the port's whole
upstream. Every session has an owner worker (bng_qos chooses it at the
add, from the session's table and address), and three things bring a
session's frames to it, each a backstop for the one before:

- **The card** (`bng_pppoe_steer.c`). A card with flow rules takes one
  that matches a source MAC and names a queue. Each session asks for
  the rule that sends its client's MAC to the queue its owner polls,
  through VPP's flow API, so nothing here knows a card by name. The
  frames then arrive on the owner and no worker receives for another.
  A rule is a client MAC's on a port: two sessions of one MAC there
  share the first one's. Installing or removing a rule takes a card
  some 0.2 ms, so the session handlers, which hold the barrier, only
  queue the request and a process asks the card with the workers
  running; a session forwards by the next path until its rule is in.
- **The spread at receive** (`bng_pppoe_spread.c`). The first time a
  port's card refuses a rule (or a port is an aggregate, which has no
  card of its own), the port is remembered and never asked again, and
  `bng-pppoe-spread` joins its receive arc, or its members'. The worker
  polling the queue then pays the receive, that node and the hand-off
  for a frame, and the owner pays the rest. The session table's entry
  carries the owner in its high half, so the node reads no session
  line.
- **The hand-off in `bng-pppoe-input`**. A session's IP that arrives
  off its owner is handed to it on the node's own frame queue, as a
  policed session's always was: a session whose rule is not in the
  card yet, an owner that polls no queue of the port, a rule naming
  the queue of an owner that has since moved.

Whichever path, every frame of a session is worked by one worker, a
hand-off never waits (a frame the owner's queue has no room for is
dropped and counted by the node that held it) and a handed-off frame
is never handed on again. `show bng_pppoe steering` says what the
cards hold, what a rule costs and which ports spread in software; a
session's line says which queue it is steered to. `bng_pppoe steering
software` stops asking the cards, for measuring the spread on a card
that steers.

A card told to spread what it reads no IP in by MAC address (patch
0018, osvbng-context ADR 0130) delivers a port's PPPoE to every
worker, and each hands what is not its own to the owner: the spread
then has every worker as a writer of every owner's ring. A writer
takes a ring element a dispatch whatever it carries, so the ring is
sized by its writers, 64 elements a worker up to 1024
(`bng_pppoe_main_loop_enter`). Behind eight writers the default 64
lost 15 of 1.4 billion frames in five minutes on the load rig, and
512 lost none.

## Policing (ADR 0060, api 1.6)

The shape is bng_ipoe's (its ARCHITECTURE.md, "Policing"): a policer
index per direction and the owner thread on the session's first line,
`bng_qos_police` on the IP packet in the input node after the source
check and the MSS clamp and before the buffer advances past the PPPoE
header (so a handed-off frame re-enters this node whole), and in the
encap nodes after the MRU check and before the header is touched; a
packet off the owner handed to it on the receiving node's own frame
queue, where the node runs again. LCP is never metered: the echoes and
the punted control frames are the plugin's and the control plane's,
not the subscriber's data. The session line gained the owner and the
two indices; the circuit index and the peer's link-local, read only by
the control plane, moved to a third cache line to make room, and the
pool's elements are three lines.

## Shaping (ADR 0060 point 4, api 1.7)

The shape is bng_ipoe's (its ARCHITECTURE.md, "Shaping"): the encap
nodes queue a shaped session's finished frame, PPPoE and PPP headers
included, into its bng_qos scheduler after the rewrite, and
bng-qos-dequeue on the owner sends it and counts it on the session.
The first line was full after the policing change, so the scheduler's
index sits on the second line with a presence bit (`BNG_PPPOE_F_SCHED`)
in the first line's flags byte, which also took the echo offload's
enable bit; an unshaped session's IPv4 path touches one line as before.
The largest frame a session can queue, for CoDel's occupancy floor, is
the peer's MRU under the rewrite.

## State and threading

The pool, the echo vector and the bihash are written only in binapi
handlers, which VPP runs under the worker barrier, and by the CLI,
which takes it for the bitmap. The process node and the API handlers
share the main thread cooperatively. The workers read the session line
and the bitmap and write one flag per received echo per session; the
data path never touches the echo line. Per-session counters are
combined counters per thread, summed on dump and in the CLI; they are
what the session statistics report will read. A policed session's
buckets and a shaped session's queues are written by its owner thread
alone (bng_qos's affinity statement). The cards' rules and the
requests for them are the main thread's alone; the steer process asks
a card outside the barrier, which no worker's state depends on, and
takes the barrier once a port to add the spread to its receive arc.

## Known limits

- IPv6 is never fragmented (rfc8200 5): the source learns the path
  MTU from Packet Too Big.
- One session per (client MAC, session id) on the whole instance, as
  the key is; a MAC that holds the same id on two circuits is refused
  with ENTRY_ALREADY_EXISTS (an add on the session's own circuit is a
  change in place), as is an add whose framed route another session
  of the table holds (api 1.5).
- At most 16 framed routes per session, a bound on the main thread's
  work per add; a longer list is refused with INVALID_VALUE.
- Session add and delete run under VPP's API barrier like every other
  plugin's; an mp-safe handler with a preallocated pool is the
  follow-up if a storm measures badly (docs/PERF.md).
