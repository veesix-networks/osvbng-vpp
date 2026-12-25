# cgnat architecture

NAT44 for a BNG in TR-459.2's CP-centric model (osvbng ADR 0062;
context/design/cgnat.md): the control plane allocates every block of
outside ports and programs one mapping per inside address, the plugin
translates on those blocks, tracks the per-flow sessions itself and
allocates nothing. It is a peer of the session plugins, not a client
of them: its tables are keyed by (inside table, inside address), its
in2out node is a feature on the ip4-unicast arc behind their input
nodes and its out2in node sits behind a DPO on the pool's outside
prefixes, so a user plane without bng_ipoe or bng_pppoe runs it
unchanged (ADR 0062 point 13).

## What it is not

It chooses no block and knows no subscriber: a mapping is an inside
address with the blocks the control plane gave it, and a session is a
flow of that address. Which pool a subscriber is in, how many blocks
it may have and when a block is released are the control plane's
(TR-459.2 3.3.1); the plugin refuses what it cannot translate and
counts it. Deterministic mode is the control plane's allocator alone
(vbng #457, rfc7422): the plugin sees a mapping whose one block is a
range of several block sizes (1.2, below) and runs no det44 code. The
standalone user plane (vbng #458) loads this plugin with bng_qos and
no session plugin and runs it unchanged on a routed interface ("Without
the session plugins", below). ICMP error translation, hairpinning,
fragments and the portless refusal are 1.1 (vbng #456); block ranges
and the no-translate destinations' matching are 1.2 (vbng #457); the
event's reason and protocol are 1.3 (vbng #458), below.

## Pools and mappings

A pool (`cgnat_pool_t`) is the control plane's shape: the inside
tables as a bitmap of fib indices, the outside table, the outside
prefixes, the port range and block size, the behaviours (filtering,
the limits, the timeouts, the port reuse rest), the capacity and the
port choice key. It is written by the main thread under the API
barrier, which is the one-shot change the barrier is for; a pool
appearing, changing or leaving is rare and bounded. The block of a
port is one multiply with the reciprocal of the block size (exact over
a 16-bit range), never a division on the packet path.

A mapping (`cgnat_mapping_t`) is one inside address of one pool with
one to sixteen blocks, each a bitmap of ports in use and a rest ring
(the second from which a freed port may be handed out again), both
once per protocol: a UDP port, a TCP port and an ICMP identifier of
one number are three ports, so a block serves its range to each
protocol and flows of different protocols never contend for a slot.
It lives on one
worker, its owner, with everything that hangs off it: the EIM entries,
the sessions, the LRU lists, the counters. The owner is bng_qos's rule
(`fn.owner`, ADR 0060 point 3) from the access port's NUMA node, seeded
by `bng_qos_owner_seed` of the inside table and address; bng_ipoe and
bng_pppoe seed a session with an IPv4 address the same way since their
1.8 and 1.9 (and move a session whose address lands late), so a NAT
subscriber's policer and its translation run on one worker and its
upstream takes one hop (ADR 0062 point 5). Without bng_qos the
capability answers `cp_centric` false and every upsert is
FEATURE_DISABLED.

## No barrier on a churning path

A mapping add or delete never takes the barrier (ADR 0062 point 5,
CGN-93; v0 took one per mapping and stalled every worker). The main
thread validates the command, picks the owner, writes it to the
owner's ring (an SPSC ring per worker: the main thread writes the tail,
the owner the head, each on its own cache line) and sets the interrupt
on `cgnat-mapping-apply`, the owner's input node. The owner installs
the mapping in its own pool and tables and then writes the two shared
owner tables for its own entries:

- the in2out owner table, a bihash keyed (fib index, inside address)
  whose value packs the owner thread and the mapping index on it;
  bihash writers lock a bucket, never a reader, and two owners never
  write one key;
- the block owner table, per outside prefix a vector of `u16` indexed
  by (address offset, block index): two bytes per block, `CGNAT_NO_
  OWNER` for none, one aligned store at install, one load in out2in.

A reader racing an entry not yet written drops the packet as unmapped,
which is the right answer for a block whose mapping is not installed.
The apply node drains at most 64 commands per visit and re-arms itself
when more remain, so a burst of mappings never holds the worker. A
full ring refuses the call with QUEUE_FULL and the control plane's
driver retries; `show cgnat workers` shows the depth.

An upsert naming a programmed mapping is its new set of blocks on the
same owner (osvbng rule 12): a block that stays keeps its bitmap and
sessions, one that leaves has its owner entries cleared and its
sessions ended, one that joins is installed; there is no moment with
the mapping absent. A mapping may not change pool through an upsert
(INVALID_VALUE): its blocks belong to one pool, and a move is a delete
and an add by the control plane.

A delete clears the owner tables first, so no new packet arrives, then
hands the mapping to `cgnat-sweep`, the owner's other interrupt node,
which ends its sessions in slices of 256 per visit (a mapping may hold
`max_sessions_per_subscriber` of them) and frees the mapping when its
list is empty. The main thread answers the API when the command is
queued; the dump shows `installed` once the owner has it.

A pool delete is the one place the main thread touches an owner's
state, and it does so under the barrier: every worker's ring is
drained first, so a mapping queued but not yet installed is installed
and then freed with its pool instead of outliving it in the ring; the
sweep list is purged of the pool's mappings; the pool's sessions,
mappings and per-worker session pool go.

## Ports within the block

The slot a flow takes within a block is a keyed hash of the pool's
64-bit key and the flow's (protocol, inside port), both in wire order
(ADR 0062 point 7): the first block's slot is tried, then a linear
probe over the block, then the next block from its own slot. Two
instances programmed with the same pool and mapping compute the same
first choice, so an established flow resumes on the new active member
after a switchover with the same outside port and no session sync;
the flows that break are those whose slot another flow of the same
protocol took on the new member: two flows of one subscriber and one
protocol whose first slots coincide take their ports in arrival order,
and the member that sees the other order gives them each other's. The
lab states that as a bound. Ports are tracked in use per block and
protocol (one bit per port) so exhaustion is a counted refusal, and
the exhausted mapping's next new flow draws one ICMP destination
unreachable code 1 per second and one `cgnat_ports_exhausted_event`
per second, never an eviction (rfc6888 REQ-11). (1.3) A flow refused
at `max_sessions_per_subscriber` raises the same event with reason
SESSION_LIMIT on the mapping's one-per-second clock, whichever reason
last used it, and no ICMP: the subscriber's own flows hold the limit
(rfc6888 REQ-4 a). Both carry the refused flow's IP protocol, which the
control plane's rfc8158 Ports Exhausted record needs.

The rest ring (rfc6888 REQ-8): a UDP or ICMP port freed by expiry, or
a TCP port freed by expiry rather than by the state machine, rests
for `port_reuse_timeout`; a TCP port whose session closed through the
machine is reusable at once (REQ-8 a). After a state loss every port
of the pool's blocks rests except to the flow whose keyed first
choice it is (REQ-8 b: the assignment is constant across the loss, so
the flow's own port may be reused at once while a colliding new flow
probes past it). A state loss is a pool resize or reshape, which the
plugin does itself, or a dataplane restart, which the control plane
signals by re-asserting the mapping with `rest_ports`. A block new to
this instance hands out any free port at once: the control plane keeps
a released block out of reallocation for the reuse time, so its ports
were idle before they arrived (Brandon, 2026-11-21: the rest is the
deallocation's and the state loss's, never a fresh block's; the first
build rested every install and refused 27 percent of a fresh
subscriber's first flows).

## Sessions

Every port in a session, an EIM entry and a table key is in network
byte order, as the packet carries it; the block arithmetic converts at
its edge. Per worker, per pool, a fixed session pool sized at pool
upsert from `max_sessions` divided across the workers: the capacity
check comes first and a full pool is a counted refusal, never a
`pool_get` past the end from a worker. All of a pool's memory is made
with it (`cgnat_memory.c`, osvbng ADR 0138): the sessions and the EIM
entries in a heap of their own, never VPP's, the tables in mappings of
their own, every page written before the barrier, for as many sessions as
there is memory for (`cgnat_store_fit`, osvbng ADR 0139). Per worker, the first two also
per pool:

- the EIM index (`cgnat_ref.h`), (fib, protocol, inside address, inside port) to the
  endpoint-independent mapping entry (rfc4787 REQ-1): the outside port
  that inside endpoint was given, shared by its sessions to every
  remote, freed with its last session (rfc7857 5), and for
  address-dependent filtering the few remote addresses it has talked
  to (rfc4787 REQ-8, rfc7857 6);
- the outside index, (outside address, outside port, protocol) to the
  EIM entry, for an inbound packet with no session;
- the in2out session table keyed by the inside 6-tuple and the out2in
  session table keyed by the outside 5-tuple, both to the session:
  open-addressing tables of 32-byte slots two to a cache line
  (`cgnat_table.h`, osvbng ADR 0064), the home slot the key's crc32c,
  linear probing, a delete closing its gap by backward shift so no
  tombstone accumulates; written and read by the owner alone, so no
  bucket and no lock. Each is a power of two at least twice the sum
  of the worker's pool shares. One made larger, or without a pool that
  went, is made before the barrier and swapped in under it with the
  sessions of the worker's other pools entered again; 64 MB a table at a
  million sessions of capacity. Until 1.3
  these were two `bihash_16_8`, whose bucket word, lock and key-value
  page put the create row over its budget at a million sessions
  (docs/PERF.md);
- the LRU lists, one per (pool, protocol class): UDP, TCP established,
  TCP transitory, ICMP, each with the pool's timeout.

Expiry is lazy (nat44-ed's rule): on every session create the owner
looks at the oldest entry of the protocol's list and frees it if its
timer ran out, else leaves it. No walker, no barrier, constant work
per create. Outbound packets refresh a session, inbound ones do not
(rfc4787 REQ-6), a RST does not (rfc7857 7.1).

The TCP state machine is rfc7857 section 2's over rfc6146 3.5.2.2's
figure: an outbound SYN opens TRANS_OUT, an inbound SYN under
endpoint-independent filtering opens TRANS_IN, the handshake
establishes, a FIN from each side moves through FIN_OUT or FIN_IN to
CLOSING, a RST moves to CLOSING, and CLOSING rests the transitory
timeout and is not reopened. A non-SYN outbound segment with no session
opens ESTABLISHED at once: the mid-stream pickup a switchover and a
resize need (ADR 0062 points 7 and 11). Every state but ESTABLISHED
runs on the transitory timeout.

## The data path

`cgnat-in2out` is a feature on ip4-unicast after `bng-ipoe-input` and
before `ip4-flow-classify`, enabled per interface by
`cgnat_interface_enable_disable`; the control plane enables the
circuits whose subscriber holds a mapping and no others, so a
subscriber in no pool never enters the node. For a PPPoE session the
decapsulator (`bng-pppoe-input`, not an arc feature) leaves the payload
to ip4-input, which starts this arc on the circuit's interface, so the
node is the same for both access protocols and the MSS clamp, inside
each decapsulator, runs before the translation by construction. The
buffer is at the IPv4 header with `sw_if_index[VLIB_TX]` holding the
session's table when a session plugin set it, else the interface's
table applies. The first test is one bitmap load: a table in no pool
passes uncounted (the NAT-less row, for a circuit that is enabled
anyway). A fragment goes to the shallow reassembly first (below). Then
the owner table: a miss passes and counts (a subscriber without a pool
in a translated table); a TTL of 1 or less passes untranslated and
counted (rfc5508 7.2: the next hop's rewrite discards it with a Time
Exceeded that quotes the packet as the subscriber sent it, and a
traceroute probe makes no session); a hit off this thread is collected
for the handoff, unless this node delivers the packet to itself, which
passes on the thread it arrived on (nothing of it is translated, and a
frame queue that is full drops: a stop of 50,000 subscribers lost DHCP
RELEASEs there, each a session left to its lease). That question is
asked of every packet that would be handed off, so it is answered
from the table's own interface addresses, kept from ip4's address
callbacks: one word for a transit packet, and the FIB only to confirm
a match. A hit here is
classified (a flow, an ICMP error, an ICMP type neither query nor
error, a protocol without ports), anything but a flow passes when it
is to this node itself, and a
flow is the session table lookup by the 6-tuple, the rewrite of source
address and port with rfc1624's incremental checksum update of the IP
and transport headers (a UDP checksum of zero stays zero), the IPv4 ID
of a DF-clear unfragmented datagram from the owner's sequence (rfc6864
5.3.1), the refresh, the TCP state and the counters, and
`vnet_feature_next` with the TX table unchanged so the inside table's
lookup finds the core. A miss is the slow path on the same thread:
first the destination, passed untranslated and counted when this node
delivers it to itself (a receive route in the inside table, so the
subscriber's gateway and the DHCP server address, the all-ones
broadcast, multicast: a DHCP RENEW or RELEASE translated to the
outside address would never match its session, found by tests/36),
then the limits, the rate bucket (one second's new sessions, refilled
whole), the lazy expiry, the EIM entry or the keyed port choice, the
session created in both tables and flagged when its destination lies
in the pool's outside prefixes (the hairpin decision, once per flow).
The FIB walk and the prefix compares are paid by a miss only, never on
the hit path.

`cgnat-out2in` is the node behind the `cgnat-outside` DPO that a pool
installs on each outside prefix in its outside table; the DPO index
names the pool and the prefix. A fragment goes to the shallow
reassembly first; the packet is classified as in2out does. For a flow:
the destination port outside the range drops; the block owner table
says none, drop as unmapped; another thread, handoff; this thread, the
session table by the outside 5-tuple, the destination rewritten to the
inside address and port, no refresh, the origin record written (below),
the TX table set to the inside table and `ip4-lookup`. A miss is the
reverse table: no EIM entry drops (no inside flow holds the port; an
unsolicited SYN is dropped silently for ever, rfc5382 REQ-4 a's
policy, design/cgnat.md reading 2), an entry under endpoint-independent
filtering creates the session on this owner (rfc4787 REQ-8), under
address-dependent filtering only from a remote address the entry has
talked to. "Talked to" is what the inside endpoint sent (REQ-8 b): an
outbound create notes the remote on the entry, an inbound create does
not and flags the session (`CGNAT_SESSION_F_INBOUND`), and the first
outbound packet on such a session notes the remote and clears the
flag, so a pool moved from endpoint-independent to address-dependent
filtering admits only the addresses the subscriber sent to, not every
address that once reached an open port (found by tests/40).

## ICMP (1.1)

A query (Echo Request or Reply) is a flow whose port is the identifier
in both directions (rfc5508 3.1), external-host independent through
the EIM entry, on the ICMP timeout (3.2). An error (Destination
Unreachable, Time Exceeded, Parameter Problem) is translated by the
packet embedded in it (rfc5508 4; `cgnat_icmp.h`): the ICMP checksum
over the whole message and the inner IP checksum must verify, the
inner transport header is found past the inner options, its checksum
is never validated or rewritten, and an extension past the inner eight
bytes rides untouched because the outer checksum is updated
incrementally for the words that change (REQ-3). From outside
(4.2.1) the owner is the block of the inner source port, the inner
source address first checked to lie in the DPO's pool; on the owner the
reverse EIM entry of the inner source endpoint reverts the inner
source and sets the outer destination to the inside address (the
mapping is the lookup, so an error about a flow whose session expired
still arrives); from inside (4.2.2) the owner is the subscriber's, the
EIM entry of the inner destination port reverts the inner destination
to the outside endpoint and the outer source becomes the mapping's
outside address. Nothing is refreshed by an error (4.3 REQ-6), the
filtering does not apply to one (rfc4787 REQ-12 a), an error with no
mapping or a failing check is dropped and counted. The other ICMP
types (Redirect, Source Quench, Timestamp, Information, Address Mask,
Router Advertisement and Solicitation) are dropped and counted
(rfc5508 7 REQ-10 b and c, REQ-11).

The errors this node's own neighbours generate quote the packet as its
sender sent it: a TTL of 1 or less is passed untranslated by in2out
(above), and out2in writes the destination as the remote sent it into
the buffer's opaque2 tail behind the handoff slot, flagged
(`bng_qos_origin_t`, bng_qos.h), which the session plugins' encap
nodes restore before a Fragmentation Needed or Time Exceeded of their
own (rfc5508 7.1.1). The record costs two stores on out2in's hit path
and is read on the encap nodes' ICMP paths alone.

## Hairpinning (1.1)

A session whose destination lies in the pool's outside prefixes is
flagged at create (rfc4787 REQ-9, rfc5382 REQ-8); on every hit, after
the source rewrite so the packet carries the external source (REQ-9
a), in2out reads the destination block's owner from the block owner
table and hands the packet to `cgnat-out2in-owner` with the pool index
in the buffer: by the named next on the same thread, by the out2in
frame queue on another. The owner pass of out2in runs its session
lookup with the sender's outside endpoint as the remote and admits or
refuses under the filtering as for any inbound packet; a block with no
owner drops as unmapped. A hairpinned ICMP error takes the same handoff
after in2out's error step, and out2in's error path sets the outer
destination to the receiver (rfc5508 5 REQ-7). Nothing is written for
the hairpinned case alone: it is the two paths composed.

## Fragments (1.1)

A fragment (MF set or an offset) arriving at either node is sent to
VPP's `ip4-sv-reassembly-custom-next` with the node's own index as the
continuation and `VNET_BUFFER_F_AVAIL2` as "visited"; the shallow
virtual reassembly records the first fragment's ports in the buffer
metadata of every fragment, holding an out-of-order non-first fragment
until the first arrives, in a per-thread table bounded by VPP's
`ip4_sv_reass_set` (1024 reassemblies and 100 ms by default; the
control plane sets its own), so a flood fills that table and drops,
never the unfragmented path (rfc4787 REQ-14). The visit is on the
thread the fragment arrived on and before the owner is derived (out2in
has no port to find the block by until then); the reassembly's own
per-thread lock is taken by fragments and its expiry walk alone. Back
in the node, flagged, the fragment continues as its datagram's first
would: the owner, the session, the rewrite of the address in every
fragment and of the port in the first alone (a non-first fragment has
no transport header); a fragment keeps the IPv4 ID it arrived with.

## The portless refusal (1.1)

A packet of a protocol that is not TCP, UDP or ICMP from a mapped
source is dropped, counted per pool and per mapping, and answered with
ICMP Destination Unreachable, Protocol Unreachable (3, 2) at the
mapping's one-ICMP-per-second bound, the exhaustion reply's (ADR 0062
point 4; rfc6888 REQ-1's transport list). Inbound, such a packet to an
outside address drops and counts; nothing answers.

The handoff goes through bng_qos's `bng_qos_handoff_t` and
`vlib_buffer_enqueue_to_thread`, the handed-off packet carrying the
mapping index or the pool index in the buffer opaque and skipping the
owner lookup on arrival. `cgnat-in2out` hands off into itself: it is
a feature node and leaves through `vnet_feature_next`, whose next
index belongs to the arc's own node, so a copy of the node fed by the
frame queue alone would leave through a next index that means nothing
to it (the first build had such a copy, and its nexts happened to line
up until 1.1 added more; the debug build's assertion in
`vlib_node_runtime_get_next_frame` names it). The handed-off buffer
carries `CGNAT_BUFFER_F_HANDED_OFF`, which the owner's pass clears.
`cgnat-out2in` sits behind a DPO and leaves by explicit nexts, so its
owner copy (`cgnat-out2in-owner`) is a separate node that in2out's
hairpin also names as a next. A packet on its owner takes no hop.
Nothing waits for another worker and no worker takes a lock.

## Block ranges (1.2)

A deterministic pool (rfc7422 2 step 2, the control plane's allocator;
osvbng ADR 0062 point 2) gives a subscriber a range of ports that is a
whole number of block sizes, as one block entry of the mapping: one
bitmap and one rest ring per protocol over the range, the keyed slot taken over the
whole range (step 3's "randomly within the port range assigned": the
keyed choice of ADR 0062 point 7, the same on every member), and one
owner entry per block size the range spans, so out2in's one-load
lookup by the destination port's block is unchanged whatever the
block's length. A block whose length changed at the same start is a
block leaving and another joining (its sessions end, its bitmap is
re-made), which is what a pool reshape on the control plane means.
The plugin knows no mode: a PBA pool's block is a range of one.

## The destination bypass (1.2)

The pool's no-translate destinations (rfc6888 REQ-6; `cgnat_
destinations_set`, at most 32 prefixes in the inside table with an
optional destination port range each) are matched by `cgnat-in2out` on
the owner, for a flow its session table misses, before the
receive-route check, and ahead of the ICMP error, unsupported ICMP and
portless branches, so a traceroute probe's error or a GRE tunnel to
the ISP's own server passes as sent. A matched packet leaves by
`vnet_feature_next` untranslated and is counted (`bypassed` per pool,
the node's `bypassed` outcome); no session is made, so every packet of
a bypassed flow pays the miss and the compare, and no translated
flow's hit path pays anything (the compare on every packet would cost
the in2out row what it cannot afford). An entry without a port range
matches any packet to its prefix; one with a range matches a TCP or
UDP datagram whose destination port lies in it, never an ICMP
identifier. The reply to a bypassed flow is routed to the subscriber's
own address inside the instance and never meets the DPO. The set is
written under the worker barrier (a configuration change, the one
kind the barrier is for), since a worker may be reading the vector it
would otherwise reallocate under; an identical set changes nothing.

## Without the session plugins (1.3)

A standalone CGNAT user plane (osvbng ADR 0062 point 13) loads bng_punt,
bng_srg, policer, bng_qos and cgnat and neither bng_ipoe nor
bng_pppoe. Nothing in this plugin changes for it: `cgnat-in2out` is a
feature on `ip4-unicast` keyed by the packet's (rx fib index, source
address), enabled by the control plane on the routed interfaces of the
inside table instead of on access circuits; the feature constraint
that orders it after `bng-ipoe-input` names a node that is not there,
which VPP resolves with a warning at init and not a failure (the
standalone rig's log shows it); the mapping's `sw_if_index` for the
owner's NUMA set is the routed interface's; `cgnat-out2in` behind the
DPO leaves by `ip4-lookup` into the inside table as always, and the
rewrite to the subscriber is `ip4-rewrite`'s, since no session plugin
encapsulates. The owner rule is bng_qos's through
`vlib_get_plugin_symbol` (cgnat.h, `bng_qos_get_main`): with bng_qos
absent the plugin loads, logs "bng_qos absent", answers `cp_centric`
false and refuses every pool with FEATURE_DISABLED, so a control plane
sees an honest capability and never a mapping that cannot be owned.
The one rule that differs is the unmapped source: on an access circuit
a source with no mapping is passed (the NAT-less subscriber of an N:1
circuit), on the routed inside interface it is dropped, since an
untranslated private source must not reach the core. The control plane
says which with `drop_unmapped` on the interface enable; the node reads
the interface's bit on the owner table's miss alone and counts the drop
(`dropped, no mapping for the source, drop-unmapped interface`).
perf/cgnat-standalone.sh measures the rows and the refusal
(docs/PERF.md).

## Counters

Per thread per mapping, the owner's: sessions, ports in use, packets
and bytes per direction, exhaustion, session-limit, rate-limit and
portless drops. Per thread per pool: translations per direction,
sessions created and expired, every drop class, handoffs and
congestion drops, ICMP errors and events sent, (1.1) ICMP errors
translated, errors about no mapping, unsupported ICMP types,
hairpinned packets and fragments, and (1.2) packets bypassed. The
dumps and the CLI sum them; the
plugin's barrier count is on the pool dump so a lab can prove no
mapping took one. The node error counters carry the per-path outcomes
as every node here does: a dropped packet is counted by error-drop
from `b->error`, every other outcome by the node, each packet once.

## Known limits

- A mapping's owner is fixed at its first install; a subscriber that
  moves to an access port on another NUMA node keeps its owner until
  the control plane deletes and re-adds the mapping.
- `max_blocks_per_subscriber` is at most 16 and the block mask in the
  sweep is a `u32`; the API arrays are sized to match.
- The command ring is `cgnat { command-ring N }` deep (4096); a
  control plane that queues faster than an owner drains gets
  QUEUE_FULL and retries. The events ring is 256 per worker and drops
  with a count.
- The no-translate set is at most 32 entries and matched linearly on
  the miss path; an operator with more servers names their aggregate.
- rfc5382 REQ-4's ICMP 3,3 for an unsolicited inbound SYN after six
  seconds is not sent: the SYN is dropped silently (REQ-4 a). A ring of
  dropped SYNs on the worker would be attacker-fillable; reopened when
  an operator's application needs the error.
- An ICMP error longer than one buffer, or whose inner packet is a
  non-first fragment, is dropped and counted.
- The IPv4 ID of a fragment is not rewritten (rfc6864 5.3.1's own
  caveat: it would need reassembly state carrying one ID for every
  fragment of a datagram); a DF-clear unfragmented datagram's is.
- There is no per-interface suppression of ICMP generation (rfc5508 7
  REQ-9's MAY).
