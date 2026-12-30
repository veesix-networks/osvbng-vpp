# bng_l2tp architecture

The L2TPv2 dataplane (rfc2661) for both roles over an IPv4 or an IPv6
underlay: an LNS's sessions terminated here, a LAC's sessions bridged
between a tunnel and an access plugin, and the control messages of the
tunnels held here redirected to a control plane. ADR 0079 records the
shape, ADR 0080 the control redirect and its rate limits, ADR 0073
what a control plane programs.

## What it is not

It runs no control channel. It never parses an AVP, never opens or
closes a tunnel or a session, and never answers a control message: a
tunnel exists from the moment the control plane adds it to the moment
it deletes it. A keepalive timeout is reported, not acted on (TR-459
4.5.39: the control plane terminates). A group here is a name the
control plane gives a session and a gate it sets per name; which
sessions share a name, and which names are backup where, is policy
above this plugin.

A session has no interface. v0's plugin made one per LNS session at
the ICRQ; bng_pppoe and bng_ipoe showed that a pool entry found by a
hash upstream and by a DPO downstream does the same work without a
barrier-held registration per subscriber (ADR 0034, ADR 0036).

## State

**A tunnel** is one pool entry, identified by its table, its local
address and its local tunnel id (rfc2661 3.1: the id in a message is
its recipient's). Its first cache line is all a data packet reads of
it in either direction: the two endpoints, the ports and ids, the
forwarding object, the path's MTU and a partial sum of the outer IPv4
header. Nothing on it is written per packet. Its second is the control
bucket, written per control message by one thread. The rest is the
main thread's.

**A session** is one pool entry of three lines, identified by its
tunnel and its local session id, in one of two kinds:

- *terminated* (an LNS's): PPP ends here. The first line is all an
  IPv4 packet touches in either direction, laid out as bng_pppoe's:
  the tunnel, the peer's session id, the subscriber's address and
  table, the MRU, the MSS clamps, the owner and the policers. The
  second holds the IPv6 identity and the scheduler. The third is the
  owner's alone: the next Ns.
- *bridged* (a LAC's): the tunnel half of a session whose access half
  bng_pppoe holds. It uses the tunnel, the ids, the DSCP and the flow
  label of the first line and nothing else: its addresses, QoS and
  counters are the access half's.

**A circuit** is a local address in a table with a list of peer
prefixes: where a message with tunnel id zero is accepted. An LNS's
tunnel group is one circuit.

**The lookup.** One bihash with a 32 octet key: the local address, the
table, the family and the two ids as they sit in the header. A data
message is found by its session in one lookup. A control message is
found by its tunnel, whose own entry is the key with session id zero
(rfc2661 5.3 never assigns zero to a session). A tunnel id zero message
takes neither: its destination is looked up in a second, small bihash
of circuits, and its source is tested against that circuit's prefixes,
a vector scanned in order. Both tables are written by binapi handlers
alone, under the barrier, and read by every worker.

**The way to the peer.** A tunnel tracks the route to its peer in its
table and stacks a forwarding object on whatever that route resolves
to, so an outer packet goes to the adjacency with no lookup per packet
and follows a route change. A single path is taken directly; several
are left to the load balance node, which hashes the outer header, so a
tunnel is one flow on an ECMP core over IPv4 and a session is one over
IPv6 (its flow label). A peer with no route, or one that resolves to
one of our own addresses, is a tunnel that cannot send: flagged at the
restack, dropped and counted in the transmit nodes. The path's MTU and
whether its port computes UDP checksums are read at the restack, not
per packet; a change of an interface's MTU restacks every tunnel from
the plugin's process, since VPP walks no child of a route for it.

The local address is not this plugin's to own. It must be an address
this VPP receives on in the tunnel's table: an interface's, or one a
resilience plugin holds as a receive entry (bng_srg's group address).

## Nodes

| Node | Type | Reached from | Does |
| --- | --- | --- | --- |
| `bng-l2tp-input4`, `bng-l2tp-input6` | internal | UDP demux, port 1701, both families | The header by its bits, the lookup, the peer check, the zero checksum drop over IPv6, then control to the filter and the punt, a terminated session's data to decap, a bridged session's to the access plugin |
| `bng-l2tp-encap4`, `bng-l2tp-encap6` | internal | the session DPO, by the subscriber's family | A terminated session's downstream: TTL, MRU, MSS clamp, policer and scheduler on the owner, then the frame |
| `bng-l2tp-bridge-encap` | internal | `bng-pppoe-input`, by name | A bridged session's upstream PPP frame into the tunnel, Ns on the owner while the LNS sequences |
| `bng-l2tp-cp-encap` | internal | `bng-punt-egress`, the input nodes, the echo process, bng_srg's RA process | A control plane's control message for a tunnel or PPP frame for a session, an Echo-Reply, an Echo-Request, a session's Router Advertisement |
| `bng-l2tp-echo-process` | process | a one second clock, events | The offloaded echo's timer; restacks tunnels after an MTU change |

`bng-l2tp-input6` is a sibling of `bng-l2tp-input4`, and the other
three transmit nodes are siblings of `bng-l2tp-encap4`: siblings share
their next nodes, so the arc a tunnel's forwarding object adds to the
head exists at the same index in all four, and one stored next index
serves every transmit path.

Arcs to other plugins are resolved by node name at main loop entry and
never by symbol: `bng-punt-shm-tx` (control and PPP punted),
`bng-pppoe-bridge-encap` (a bridged session's downstream),
`bng-srg-l2tp-rs` (a terminated session's Router Solicitation). Each is
optional. Without bng_punt, control and unoffloaded PPP are dropped
and counted; without bng_pppoe a bridged session is refused; without
bng_srg a Router Solicitation is dropped and counted. bng_qos is
a library resolved at init (its main through an exported symbol);
without it a session naming a policer or a scheduler is refused. The
capability reply states all three.

## The input

Per packet, in this order:

1. Ver. Anything but 2 is dropped and counted before any lookup
   (rfc2661 3.1; 8.1 for L2F's 1).
2. The ids, after the Length when the L bit says it is there.
3. With T set, the control filter (below).
4. With T clear, the session's lookup; the source must be the tunnel's
   peer address, and its port once learned (8.1: the endpoints "MUST
   remain static for the life of the tunnel"). Until the port is
   learned the address alone is checked.
5. Over IPv6 a UDP checksum of zero is dropped and counted (rfc8200
   8.1): `ip6-local` lets one through, so the discard is this node's.
   A non-zero checksum was verified before this node in both families.
6. The optional fields by their bits: Length bounds the message, Ns
   and Nr are stepped over, an offset pad is skipped, the Priority bit
   is ignored. Nothing is reordered, dropped or retransmitted for a
   sequence number (5.4), and Nr is never read (3.1).
7. The PPP frame, read per packet: a leading 0xFF 0x03 is skipped when
   present (rfc1662 3.2), whatever the link negotiated. v0 took a
   byte count per session and black-holed a peer on a pty that changes
   form when LCP opens.

A bridged session's frame then goes to `bng-pppoe-bridge-encap` from
its protocol field, with the access half's index in the buffer. A
terminated session's is taken by its protocol, either form of the
field (rfc1661 6.5): IPv4 and IPv6 get bng_pppoe's upstream rules (the
source against the session's addresses, prefixes and framed routes, the
MSS clamp, the policer) and enter `ip4-input` or `ip6-input` with the
session's table; an LCP echo of a session whose offload runs is
answered or consumed; a DHCPv6 datagram to UDP 547 and every other
protocol are punted as PPP, from the protocol field, with the
session's index; a Router Solicitation goes to bng_srg (below).

The decapsulated packet enters `ip4-input` on the interface the
tunnel's packet arrived on, since a session has none: the features of
that interface see it. The route back to the subscriber lists `local0`
for the unicast reverse path check, so the node's own addresses answer
a subscriber as they do on any other access.

## Control

**The filter.** A message with the T bit is redirected in two cases
and dropped and counted in every other:

- its tunnel id finds a tunnel held here and it comes from that
  tunnel's peer;
- its tunnel id is zero, its destination is a circuit's address in the
  circuit's table and its source lies within the circuit's peers.

The test is the id, the destination and the source, never the message
type: an SCCRQ carries tunnel id zero, and so does a StopCCN from a
peer that gives up before it has our id. Nothing is enabled per
interface and nothing is answered from here. A tunnel must therefore be
programmed before its first message leaves.

**Three limits, one writer each.** A redirected message is charged to
the bucket of its tunnel, or of its circuit for tunnel id zero, and
then to bng_punt's aggregate for the protocol. A message the first
refuses never reaches the second, so a peer that floods spends its own
allowance and not the node's. Each bucket has a control owner, a
worker picked at the add, and a message that arrives elsewhere is
handed to it through the input node's frame queue before it is charged:
the rate enforced is the rate configured, whatever the worker count. A
tunnel or circuit with no rate has no bucket and takes no hop.

**The punt.** Control goes to `bng-punt-shm-tx` with the tunnel's
index, or the circuit's for a tunnel id zero message, and in front of
its L2TP header who sent it: the address and the UDP source port. For
a circuit that is the only name the sender has. For a tunnel it is how
the peer's port is learned: an LNS may answer an SCCRQ from a port
other than 1701 (rfc2661 8.1), the filter accepts the peer's address
on any port until one is programmed, and nothing else tells a control
plane which port to program. It is written for every control message,
learned or not, so the reader's parse does not depend on the tunnel's
state at the time. PPP goes from its protocol field with the session's
index (bng_punt_shared.h, version 4).

**The other way.** `bng-l2tp-cp-encap` takes a control message for a
tunnel and adds the outer headers alone, always with the UDP checksum;
it takes a PPP frame for a terminated session and adds 0xFF 0x03, the
data header with the Priority bit and the outer headers.

A terminated session's Router Advertisement is such a frame (osvbng ADR
0087 point 6). bng_srg keeps its state and its timer, as it does for a
PPPoE link, and gates it on its own group; it finds this node by name
and hands it the PPP frame (protocol 0x0057, then the IPv6 packet)
with the session's index. Nothing here knows an RA from any other PPP
frame, and nothing here holds a reference to that state: an RA for a
session that is gone is dropped by the index check and counted.

What the peer sends to its link's router is not forwarded (osvbng ADR
0087 point 24 and its amendment of 2026-12-30). A session has no
interface, so the link's link-local is no address of this node's: a
packet for it that went on to `ip6-input` was looked up in the
link-local table of the port its tunnel arrived on, a glean, and this
node solicited on the core link for a subscriber's address while the
subscriber's ping of its default router went unanswered (osvbng
#1044). So every inner packet for a link-local unicast address leaves
by the `rs` exit, whatever its source: from a link-local, or from one
of the session's own addresses after the source check, where a
forwarded packet pays one test of its destination. In the link-local
source branch and the unspecified source branch, and only there, the
inner packet is also looked at for a solicitation to a multicast
group: ICMPv6 type 133 or 135 with at least the eight octets of the
message (rfc4861 4.1, 4.3), no extension header walked. What leaves
that way goes to `bng-srg-l2tp-rs` with the buffer at the inner IPv6
header and the session's index in the punt slots, and bng_srg
validates it, limits it per session and answers it: a Router
Solicitation, a Neighbor Solicitation for the link's link-local, an
Echo Request to it, and nothing else. It is not policed, not handed to
the session's owner and not in the session's counters: it is never
forwarded. A packet with a global source is never looked at for a
solicitation. Without bng_srg what would leave that way is dropped and
counted. A solicitation to a multicast group behind an extension
header, one shorter than eight octets, or one sent from a global
address (rfc4861 4.1 allows any address of the interface) is
decapsulated to `ip6-input` like any other packet and is not answered.

## Transmit

Every node that sends into a tunnel shares one inline
(`bng_l2tp_tx.h`), which writes everything in front of the payload in
one go: the buffer is advanced once, each header is composed in a
register and stored as one or two words, and nothing just written is
read back. docs/PERF.md says what the first build, which did none of
that, cost.

The data header is the flags and the peer's two ids, Ver 2, every
reserved bit zero, never the Length or an offset; S with Ns and a zero
Nr while the session sequences; P on what this node originates for the
link. 0xFF 0x03 always precedes the protocol.

The outer headers: the tunnel's two addresses, source port 1701
always, the peer's port (1701 until it is learned), TTL or hop limit
64, the DSCP given for the tunnel's control or the session's data,
over IPv4 the DF bit as given, an identification from a per-thread
counter and a header checksum made by adding this packet's three
fields to the tunnel's partial sum, over IPv6 a flow label hashed once
from our own ids.

**The UDP checksum.** Control always carries one. Data over IPv4
follows the tunnel's flag (rfc2661 8.1). Over IPv6 every message
carries one, a computed zero sent as 0xFFFF (rfc8200 8.1), and the flag
has no say. Where the output port computes UDP checksums the buffer is
marked for it; otherwise the sum is made in the node, with VPP's
vector checksum for a packet in one buffer. The four packet-path files
are built once per CPU variant (`MULTIARCH_SOURCES`), as VPP builds its
own nodes, which is what gives that sum its wide registers.

**Over the path MTU.** IPv4 with DF is dropped and counted. Otherwise
the outer packet is fragmented, by `ip4-frag` or by `ip6-frag` as its
source, and the fragments are looked up in the tunnel's table; its
checksum is then always made in the node. Fragments addressed to us are
reassembled by VPP before the input sees them. This is a slow path: a
core sized for the tunnel's overhead never takes it.

## Sequencing

Ns is a per-session counter with one writer.

A terminated session sends Ns when its add says so (the LAC's ICCN
carried Sequencing Required), from zero.

A bridged session follows the LNS (rfc2661 5.4): the input records on
the session whether the LNS's last data message carried Ns, one octet
written only when it changes, and `bng-l2tp-bridge-encap` sends Ns
while it is set. The counter is left alone while it is clear, so
sequencing that resumes continues from where it stopped.

A received Ns is never acted on. The counter restarts on another
member after a switchover; a peer that reorders by Ns can discard
until it resynchronises.

## Worker affinity

An L2TPv2 tunnel is one outer 5-tuple, so a card that reads
addresses and ports gives one worker everything a peer sends. What
differs between two calls is the session id, which is ours in every
message we receive (rfc2661 3.1), and its top octet says which worker
the call is for: the top four bits are a bucket, 1 to 15, and the
thread is `1 + octet % workers` (osvbng-context ADR 0131). A tunnel
id's top four bits are 0.

A data message reaches its worker one of three ways:

- **The card delivers it** (patch 0021). A ConnectX reads the id as a
  VXLAN header's VNI, behind any tags. An X710 matches the bucket with
  its flow director, so its thread is `1 + (bucket - 1) % workers`, and
  reads one kind of two tags a port. An 82599 takes an exact rule a
  call, 2,047 of them over IPv4, once it is told where in the frame the
  id is.
- **The kernel delivers it** to an af_packet port, whose fanout group
  runs a program that reads the id (patch 0022).
- **`bng-l2tp-spread` hands it over** ahead of `ethernet-input`, from
  the worker the tunnel arrives on. That worker is given none of the
  port's calls while such workers are a quarter at most. The node comes
  onto a port when `bng-l2tp-input` has met 1,024 messages off their
  worker there, and leaves it when the card has delivered every one for
  30 seconds. The frame goes on at `ethernet-input` and not along the
  receive arc: its place on the arc is freed by any change of the
  port's features while it is in the ring.

An X710's flow director holds about 8,000 rules, 255 a local address and
family and as many again for the two tag layout: some sixteen tunnel
addresses. Past that the card refuses, its rules for L2TP are taken out
and the port is spread by `bng-l2tp-spread`; the log says so.

Control, and a session id with no bucket (one a control plane assigned
before the scheme), are worked where they arrive. A card's rule cannot
test the T bit, so a tunnel's control messages arrive on several workers
and the control plane puts them in order. On the call's worker a packet
is handed off again only when what it needs has one writer elsewhere:

| State | Writer | Handed off in |
| --- | --- | --- |
| A terminated session's policers, scheduler and Ns | the session's owner, bng_qos's rule over every worker | `bng-l2tp-input4/6`, `bng-l2tp-encap4/6`, `bng-l2tp-cp-encap` |
| A bridged session's Ns | the access half's owner, carried on the bridge arc | `bng-l2tp-bridge-encap` |
| A tunnel's or circuit's control bucket | its control owner | `bng-l2tp-input4/6` |

A session with no policer, no scheduler and no sequencing takes no
further hop. Measured on a ConnectX-5 with eight workers (osvbng-context
research/l2tp-one-tunnel-every-worker.md): one tunnel with 32,768
sessions sending carried 21 Mpps with the card delivering, 89 Gb/s at
512 octets, and 12 Mpps with `bng-l2tp-spread`, none lost; one worker
carries 4.

The two cross-thread stores are a bridged session's record of the
LNS's sequencing and the echo's liveness flag, each one store when
something changes, the second on a line of its own.

## QoS

A terminated session carries a policer per direction and a downstream
scheduler, bng_qos's objects, on its owner. It has no access port, so
its owner is picked among every worker and its scheduler joins no port
tree: it shapes the subscriber alone. The scheduler queues the whole
outer packet and releases it into the routed path through the load
balance of the route to the peer (bng_qos 1.4). An outer packet that
must be fragmented is not queued.

A bridged session's QoS is applied by bng_pppoe on both sides of the
bridge.

## The echo offload

bng_pppoe's rule for a terminated session: a request every interval
with our magic, a reply to the peer's with ours, the peer's magic
verified when given, a miss counted per silent interval and a
keepalive event at the limit, repeated while the session stays silent.
Requests and replies leave through `bng-l2tp-cp-encap` with the
Priority bit. Sessions of a backup group generate and answer nothing
and their count is held at zero; a group leaving backup starts every
session's count again. Forwarding is never gated: a backup forwards
what reaches it.

## Counters

Per session and per thread, by family and direction, for a terminated
session. Per tunnel: control redirected and sent, control dropped by
the rate limit, packets from another source than the peer, packets not
sent for want of a route, outer packets fragmented, outer packets
dropped with DF. Per circuit: tunnel id zero messages redirected,
limited and refused by source. Node errors for everything dropped
before a tunnel is known. `show bng_l2tp tunnels`, `sessions`,
`circuits` and `groups` print them; the dumps carry them.
