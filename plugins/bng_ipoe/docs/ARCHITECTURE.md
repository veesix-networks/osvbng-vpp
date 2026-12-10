# bng_ipoe architecture

The IPoE session dataplane: the anti-spoof filter and the upstream
counter of an access circuit, the downstream encapsulation of the
packets routed to a subscriber, per-session counters both ways for the
control plane's statistics reports (TR-459 4.5.46). DHCP and every
other control exchange belong to the control plane; this plugin
forwards what the control plane programmed and learns nothing from the
wire. ADR 0036 records the shape; ADR 0034 is the shape it copies.

## What it is not

It negotiates nothing, learns nothing and ends nothing. A session
exists from the moment the control plane adds it to the moment it
deletes it. There is no neighbour cache on the access side: the
session is the neighbour entry (up-contract.md), and a received ARP
never creates or changes a binding. Which interfaces are access
circuits is told to the plugin per interface.

## Session state

A session is one pool entry on its own cache line: the downstream
rewrite (Ethernet header with the client and local MACs, the tags, the
IPv4 ethertype), the client's IPv4 address, the FIB index of its VRF,
the circuit it was learnt on, the port its frames leave on and the TCP
MSS clamp per family (ADR 0043, two u16 in what were pad bytes). There
is no interface per session (ADR 0034's reasoning) and no neighbour or
adjacency per session.

Upstream lookup is a bihash_8_8 keyed by (circuit sw_if_index, source
address): a circuit is the subscriber's attachment, so one address on
two circuits is two sessions in two VRFs. Downstream the client's /32 in
its VRF is a FIB entry whose DPO is this plugin's type with the session
index as its index; ip4-lookup resolves it straight to
`bng-ipoe-encap4`.

A session's framed routes (api 1.4; RADIUS Framed-Route and
Framed-IPv6-Route) are more entries of the same shape in the session's
table of each family, with the subscriber as their next hop; they are
cold state, a vec per session index and an owner hash by (table,
prefix) the main thread keeps, never read by a worker. Upstream a
source that misses the bihash is looked up in the circuit's IPv4 FIB
and admitted when it resolves to this plugin's DPO for a session on
the circuit (the IPv6 filter's shape, below), so the route and the
filter cannot disagree; the lookup runs on the miss alone and a
subscriber sourcing its assigned address pays nothing for it. The
filter counts the framed sources apart (`framed`).

A vector indexed by sw_if_index holds the IPv4 MTU of every circuit a
session was learnt on, read at the add and refreshed by VPP's MTU
change callback; it is the bound the encap node checks against, as
ip4-rewrite checks the adjacency's.

## Nodes

| Node | Type | Reached from | Does |
| --- | --- | --- | --- |
| `bng-ipoe-input` | feature on `ip4-unicast`, ahead of every other feature | ip4-input on an enabled interface, and its own frame queue for a handed-off packet | the anti-spoof filter (the bihash, then the FIB on a miss for a framed route's source), the upstream policer on the owner, and the rx counter |
| `bng-ipoe-encap4` | internal | ip4-lookup through the DPO, and its own frame queue | TTL, checksum and MTU with fragmentation, the downstream policer on the owner, then the rewrite and the tx counter |
| `bng-ipoe-input6` | feature on `ip6-unicast`, ahead of every other feature | ip6-input on an enabled interface, and its own frame queue | the IPv6 anti-spoof filter by FIB source lookup, the upstream policer on the owner, and the rx6 counter |
| `bng-ipoe-encap6` | internal | ip6-lookup through the DPO, and its own frame queue | hop limit and MTU with Packet Too Big, never fragmentation, the downstream policer on the owner, then the rewrite and the tx6 counter |

All four apply the session's TCP MSS clamp to a SYN when the family's
value is set (ADR 0043): the input nodes after the MAC check, the encap
nodes after the MTU check and before the rewrite. The test is the IP
protocol and the SYN flag in the header the node already reads,
`PREDICT_FALSE` on the SYN; the option walk and the incremental checksum
update are `bng_punt/bng_tcp_mss.h`, shared with bng_pppoe as a header
(no symbol), and run on SYNs only. rfc9293 3.2 governs the walk; an MSS
at or below the clamp is left alone (rfc879 sec 3); a SYN without the
option is not given one; an IPv6 SYN behind an extension header is not
walked and is counted (`mss ext hdr`). Both directions are clamped
because each direction's MSS is announced independently. The values
are the control plane's; the plugin derives nothing from the circuit's
MTU. Each node counts the SYNs it clamped.

## Policing (ADR 0060, api 1.5)

A session carries a bng_qos policer index per direction and the
worker that owns both (the session line's last ten bytes). The input
nodes meter the upstream after the MAC check and the MSS clamp,
before the lookup in the session's table (TR-459 Table 5: QoS after
decapsulation); the encap nodes meter the downstream after the TTL
and MTU checks and before the header is touched (QoS before
encapsulation). The call is `bng_qos_police` on the IP packet length;
a DROP verdict is the node's `policed` drop, a mark is applied in
place, and the policer's own per-color counters are bng_qos's. A
session without a policer pays one compare of a field on the line
already loaded.

A policed session's buckets have one writer, the owner `bng_qos_owner`
chose at the add (a worker serving the circuit's port on its NUMA
node). A packet of such a session on any other thread is collected
through the node's loop and handed to the owner after it, on the
node's own frame queue (registered for each of the four nodes at
main loop entry): the owner's copy of the node runs on it with the
buffer opaque intact, finds the session again (the bihash or the FIB
upstream, the adjacency slot downstream) and polices. Congestion on
the queue drops the packet and counts it (`handoff congestion`); the
handoffs are counted apart (`handoff`). The owner is chosen once and
kept across every re-add; the dump and the show print it, and it is
never identity (plugins/CLAUDE.md, node-local handles).

The add sets, rewrites or frees the session's policers: a direction
that stays with new rates is rewritten in place with its buckets
(bng_qos's rule 12), a direction that joins gets a fresh object, one
that leaves is freed after the line moves, and a policer change
touches no route. Both policers are checked before either is set, so
a refused add changes nothing. Without the bng_qos plugin (or VPP's
policer plugin behind it) the capability says so and an add naming a
policer is refused with FEATURE_DISABLED; sessions without one are
unaffected.

## Shaping (ADR 0060 point 4, api 1.6)

A session carries a bng_qos scheduler index on its first line (the
four bytes the policing change left). The encap nodes queue a shaped
session's finished frame after the rewrite: `bng_qos_enqueue` takes
the buffer with the IP and L2 lengths and the frame's TSC time, picks
the class from the DSCP (a downstream policer's MARK_DSCP, applied
before the rewrite, chooses the class), refuses it at the class limit
(the node's `sched_limit` drop) or keeps it (`queued`, the buffer taken
out of the frame with no tx count); bng_qos's `bng-qos-dequeue` on the
same worker sends it to `interface-output` later and counts it on the
session's tx counters through the hooks the add registered, so the
session counts what left the UP. The handoff branch tests any
downstream QoS, a policer or a scheduler, so a shaped session's packets
reach their owner as a policed session's do.

The add checks the scheduler with the policers before touching any of
them, sets it on the owner after the entry exists (the scheduler holds
the session's index for its tx counters and the circuit's largest
frame, the port MTU plus the rewrite, for CoDel's occupancy floor),
rewrites it in place on an upsert and frees it when the new shape drops
it or the session goes; a scheduler joining or leaving touches no
route. The dump and the show carry it with its class counters.

## The IPv6 half (ADR 0042)

A session holds IPv4, IPv6 or both. Its IPv6 members (the IA_NA /128,
the delegated prefix at its length, the client's link-local) live on
the entry's second cache line, which the data path never reads: the
/128 and the delegated prefix are FIB entries in the session's IPv6
table with the plugin's DPO (rfc8987 R-1, R-2), so ip6-lookup hands a
packet for either straight to `bng-ipoe-encap6` and the CPE is the
next hop for its own prefix without any ND. Upstream,
`bng-ipoe-input6` looks the source up in the circuit's IPv6 FIB and
admits the packet when the result is this plugin's DPO for a session
on this circuit whose MAC is the frame's source: one lookup covers the
/128 and the delegated prefix at whatever length it has (rfc8987 R-3),
with nothing kept in step with the FIB. A link-local source passes
only to a link-local or multicast destination (ND and DHCPv6 to the
link, rfc4291 2.5.6), the unspecified source only to multicast (a DAD
probe), a multicast source never. The encap node does ip6-rewrite's
duty without fragmentation: a packet over the circuit's IPv6 MTU draws
ICMPv6 Packet Too Big (rfc8200 5, rfc4443 3.2). The IPv6 identity of a
session for the control plane (the delete, the dump) is its /128, or
the prefix's first address for a PD-only session, in a second bihash
the main thread alone reads.

The input node runs on every IPv4 packet entering an enabled interface,
at the IPv4 header; the source MAC is read from the Ethernet header
through `l2_hdr_offset`, never by a buffer reset (plugins/CLAUDE.md,
buffer positions). A source of 0.0.0.0 passes uncounted: DHCP
DISCOVER, REQUEST and DECLINE have no address yet and must reach the
punt (rfc2131 4.1). A packet whose frame is a PPPoE session frame (the
ethertype before the L3 header ethernet-input recorded) passes
uncounted: bng_pppoe decapsulated it into ip4-input on this circuit
after checking the source against its own session and counts it there
(the osvbng lab's suite 07 found the filter dropping every PPPoE
subscriber's upstream). A source that names a session on this interface
with this source MAC is counted and passed on with the session's FIB
as its lookup table (the session's, not the circuit's). A DHCPv4 client
message (UDP 68 to 67) is not forwarded: from a session with its MAC,
or from an address with no session, it is handed to bng_punt's DHCPv4
node whatever its destination, and counted apart for each. A RENEWING
DHCPREQUEST and a DHCPRELEASE are unicast from the client's address to
the server that leased it (rfc2131 4.4.5, 4.4.6), and behind a relay
that server is not this node: left to the FIB they reached it past the
control plane, which then cut the subscriber's address at the first
expiry of a lease the client had renewed and never saw a release (the
osvbng lab, tests/55-scale-mlx5's relay wave). Only the control plane
can judge them. Without a session too: the control plane's ACK can
precede the session's install here, and a client that released in that
window was held until its lease ran out (78 of 50,000 in a release
storm). The packet no longer passes ip4-local, so its UDP checksum and
length are checked here as ip4-local checks them (rfc768), and one that
fails is dropped and counted; the punt's DHCPv4 policer bounds the
rest. With bng_punt not loaded they pass to the lookup as any packet.
Anything else is dropped and counted: no session for the source, or the session's
MAC is another (TR-459 6.8.1.5: the source MAC is the subscriber's
identity and the broadband anti-spoof filter).

The encap node does what ip4-rewrite would have done ahead of an
adjacency: the TTL check with ICMP time exceeded, the decrement with
the incremental checksum, and the MTU: a packet over the circuit's
IPv4 MTU with DF set draws ICMP fragmentation needed with the MTU;
without DF it goes to ip4-frag with the fragments re-entering ip4-lookup
in the session's table, so each resolves to the same host route and is
encapsulated here on its own (rfc791; rfc1812 4.2.2.7). The MTU is
checked before the TTL is touched so a fragment is decremented exactly
once. A packet the UP itself originated is neither checked for TTL nor
decremented, as in ip4-rewrite. Then the session's rewrite is
prepended; frames leave on the port with the rewrite's tags, so
nothing tags them twice. The ip4-output feature arc does not run for
these frames; what a per-session service needs attaches to the entry.

## State and threading

The pool, the bihash and the MTU vector are written only in binapi
handlers, which VPP runs under the worker barrier, and by the CLI,
which takes it. The MTU change callback writes one u16 in place. The
workers read the session line, the MTU vector and the bihash and write
nothing shared. Per-session counters are combined counters per thread,
summed on dump and in the CLI; they are what the session statistics
report reads.

## Known limits

- One session per (circuit, address) on the instance in either
  family, as the keys are. An add whose addresses name an existing
  session changes it in place (api 1.3, the `replace` capability): the
  old keys and routes leave and the new ones arrive in the one
  handler, under the barrier, on the same index, so a family that
  stays never misses a packet and the counters run on. Before 1.3 a
  change was a delete and an add, and a DHCPv4 RELEASE arriving in the
  round trip between them was dropped as a packet from no session
  (vbng #304). An add whose IPv4 and IPv6 addresses name two
  different sessions is refused with ENTRY_ALREADY_EXISTS, as is one
  whose framed route another session of the table holds (api 1.4).
- At most 16 framed routes per session, a bound on the main thread's
  work per add; a longer list is refused with INVALID_VALUE.
- The IPv6 source lookup is in the circuit's table: a session whose
  VRF is not its circuit's unnumbered lender's never matches, a
  configuration the control plane does not produce.
- The MTU vector follows VPP's own interface MTU: a sub-interface
  created after its port's MTU changed inherits at creation, and the
  callback fires per sw_if_index, exactly the behaviour VPP's own
  adjacencies have.
- Multicast destinations take the ip4-multicast arc and are not
  filtered here.
- Session add and delete run under VPP's API barrier like every other
  plugin's.
- A handed-off packet is looked up twice (once on the receiving
  thread, once on the owner); a dedicated police node fed by the
  frame queue with the session index carried in the buffer opaque is
  the named candidate if the measured handoff cost exceeds its budget
  (context/design/qos.md, the measurement).
