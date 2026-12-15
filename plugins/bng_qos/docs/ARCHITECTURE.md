# bng_qos architecture

The per-subscriber QoS library of the session plugins (osvbng ADR 0060;
context/design/qos.md). It owns the objects a subscriber's QoS runs
on (the policers, the class schedulers) and the rule that says which
worker runs it; it has no session of its own, and its one node,
bng-qos-dequeue, is on no arc but the one to interface-output. bng_ipoe
and bng_pppoe carry a policer index per direction and a scheduler
index on their session entries, police inside their own input and
encap nodes and queue from their encap nodes, because a session is not
an interface in osvbng (ADR 0034, ADR 0036) and nothing of VPP's binds per
session.

## What it is not

It takes no session, binds to no interface and classifies nothing: the
session plugins decide which packet belongs to which session and call
the inline with the packet and the session's policer. Which rates a
subscriber gets is the control plane's (the service profile and
RADIUS); the plugin takes the resolved values in VPP's units (kbps,
bytes) and converts nothing.

## The policers

A pool of VPP `policer_t` objects (the policer plugin's struct and its
`vnet_police_packet` inline, one cache line each), configured through
that plugin's `pol_logical_2_physical`, resolved by symbol at init.
VPP's own conversion is the one place the kbps-and-bytes vocabulary
becomes tokens per period, limits and the scale; this plugin carries
no copy of the arithmetic, and without the policer plugin it answers
no capability and refuses every set. Two types (bng_qos_types.api):
ONE_RATE_TWO_COLOR (VPP's 1r2c) and TWO_RATE_THREE_COLOR (rfc2698's
trTCM), color-blind, with a TRANSMIT, DROP or MARK_DSCP action per
color (rfc2698 section 5). rfc2697's 1r3c is not offered while VPP's
implementation takes from both buckets on a conforming packet, and
rfc4115 is not offered while VPP stores it as rfc2698 code
(research/qos.md option 1 and QOS-34).

A set with no index allocates and configures an object with its
buckets full (rfc2698 section 3: the buckets start at their burst
sizes). A set with an index rewrites the live object in place: the
rate, scale, limits and actions move, the buckets are clamped to the
new limits and `last_update_time` stays, so the owner's next packet
continues from the state it had and no worker ever sees the object
absent (osvbng rule 12). An equal configuration changes nothing. The
configuration as given is kept beside the pool for that compare and
for the dumps.

Counters are three combined counter mains (conform, exceed, violate)
indexed by policer and per thread; the session plugins sum them into
their dumps.

## The inline

`bng_qos_police` meters the IP packet length (rfc2697 and rfc2698
section 2: bytes of IP packets, link headers excluded), counts the
color for the calling thread and applies the action: TRANSMIT leaves
the packet, DROP is the verdict the caller turns into its drop next,
MARK_DSCP rewrites the DSCP in the IPv4 header with the one-word
incremental checksum update (rfc1624) or the IPv6 traffic class and
passes. The clock is `clib_cpu_time_now` in the policer's periods, read
once per frame by the caller.

## The owner

`vnet_police_packet` writes the buckets with plain stores, so a policer
has one writer or it is wrong. `bng_qos_owner` is that writer's rule,
shared with every per-subscriber stateful service that follows: the
candidates are the workers that serve an RX queue of the hardware
interface under the access circuit on that port's NUMA node; none,
every worker on the node; none, every worker; no workers, the main
thread. A bond has no queues and no NUMA node of its own, so its
members' queues and its first member's node stand for it (osvbng ADR
0111 point 9). The pick is the candidate at the seed modulo their count,
ascending by thread index: the seed is `bng_qos_owner_seed` of the
session's table and IPv4 address when it has one (osvbng ADR 0062 point
5, so the cgnat plugin's mapping of that address, seeded the same way,
lands on the same worker and a NAT subscriber's upstream takes one
hop), and the session index otherwise, so those spread round robin. It
is chosen at session add and kept across every re-add except one that
gives the session an IPv4 address it did not have, or another one,
which re-seeds it: the session plugin rewrites the owner under the
barrier and moves a tree-less scheduler with it through `sched_move`
(1.3); a frame already queued to the old owner is re-checked there and
handed on. First
touch ownership (VPP's own policer node) was rejected because it lets
a subscriber be owned on the wrong socket for its lifetime and lets
the two directions claim two owners; per-worker rate shards were
rejected because one elephant flow is one worker's (research/qos.md
option 3).

A session plugin handles a packet off its session's owner by handing
it to the owner through the receiving node's own frame queue
(`bng_qos_handoff_t`, flushed once per node call with
`vlib_buffer_enqueue_to_thread`, drop on congestion counted): the same
node runs again on the owner with the buffer opaque intact, finds the
session and polices. A packet on its owner takes no hop; a session
without a policer takes none anywhere.

## A session with no port (1.4)

A session inside a routed tunnel (bng_l2tp's terminated session) has
no access circuit: nothing names the workers that serve its port, no
port tree can hold its scheduler, and what the scheduler releases is
not a frame for an interface but an IP packet still to be routed to
the tunnel's peer. Three small things serve it, each keyed by
`BNG_QOS_NO_CIRCUIT` where a circuit's `sw_if_index` would be:

- the owner rule takes every worker as the candidate set and picks by
  the seed;
- a scheduler set with no circuit records no port, so no tree ever
  attaches it and it shapes the subscriber alone;
- a queued buffer carries where it is released
  (`bng_qos_buffer_t.release`): out of its port, which is what the
  enqueue writes, or into `ip4-load-balance` or `ip6-load-balance`
  with the load balance index the session plugin left in the buffer.
  The dequeue collects the routed ones apart from the port's frame and
  enqueues them once after its walk, counted as `routed`.

## How a plugin uses it

Resolve `bng_qos_main` once at init through `bng_qos_get_main` (VPP's
own `policer_get_main` is the same shape: `vlib_get_plugin_symbol`,
never a symbol on the packet path), include `bng_qos.h` for the layout
and the inlines, check both policers of an add with
`bng_qos_policer_check` before touching either, set and free them from
the add and delete handlers under the barrier, register a frame queue
per policing node at main loop entry, and state the ownership in the
plugin's affinity block.

## State and threading

The pool, the configurations and the counters' validation are written
by the session plugins' binapi handlers (under the barrier) and their
CLI (which takes it). The owner worker writes a policer's three MOD
fields per packet; the main thread rewrites its configuration fields
under the barrier. Nothing else is shared.

## Known limits

- The shaper's rate is one worker's: a subscriber's downstream is
  served by its owner, and a port with a tree binds every scheduler
  on it to one worker (the port tree below). A deployment that needs
  more than one core's shaped downstream on one port waits for a
  measured alternative (ADR 0060's consequences).
- The dequeue visits every scheduler with a packet queued on each
  call, blocked on its own tokens or not; a timing wheel for the
  blocked ones is the named candidate if a port's tree concentrates
  enough of them on one worker to show in the idle cost.
- The queue list touches the previous tail buffer's header on every
  enqueue; a per-class ring of buffer indices is the named candidate
  if the measured enqueue cost asks for it.
- Color-blind only: nothing precolors a subscriber's traffic.
- The 32-bit buckets of `policer_t` cap a burst at 2^32-1 bytes.
- A burst is never derived: a policer with a burst that cannot hold
  one packet never conforms, which the control plane's verifier
  refuses before it gets here.

## The scheduler (ADR 0060 point 4, api 1.1)

The second thing the library owns: a class scheduler per shaped
session, built fresh (nothing of v0's CAKE derivative, ADR 0060 point
14), reached through the same function table (`sched_check`,
`sched_set`, `sched_free`, `sched_config`, `sched_counters`,
`format_sched`) and one more inline, `bng_qos_enqueue`, which the
session plugins' encap nodes call after their rewrite on the session's
owner. The one node of this plugin, `bng-qos-dequeue`, is an input
node with a next arc to `interface-output`: it polls on a worker while
that worker owns at least one scheduler (`vlib_node_set_state` on the
worker's `vlib_main` under the barrier, pg's pattern for a stream
placed on a worker) and is disabled otherwise.

One scheduler (`bng_qos_sched_t`, ten cache lines, one pool entry per
shaped session) is a token-bucket shaper at the session's rate with a
burst the control plane states, four class queues served in strict
priority (voice, video, best effort, bulk), a CoDel instance per queue
(rfc8289), the overhead compensation, the configuration as given, the
session plugin's tx counter hooks and the class counters. The class map
is rfc4594's (section 2.3, Figure 3) in three modes: DIFFSERV4 puts EF
and CS5 in voice, AF4x, CS4, AF3x and CS3 in video, CS1 in bulk and
everything else (DF, CS6, CS2, AF2x, AF1x and every codepoint the RFC
does not name) in best effort; DIFFSERV3 folds video into voice;
BEST_EFFORT is one queue. The tables are static in `bng_qos.h`, so
each session plugin's `.so` carries its own copy: a plugin sees none
of another's data symbols.

A queue is a singly linked list through the buffers: the enqueue
writes the link, the class, the charged length, the IP and L2 lengths,
the family and the enqueue timestamp (rfc8289 5.4) into the tail of the
buffer's `opaque2`, which nothing between the encap node and the device
reads, and links the buffer at the class's tail. Nothing is allocated
per subscriber beyond the entry; the queued buffers are bounded by the
per-class limit in L2 bytes, and a packet that would exceed it is the
caller's drop (counted as the class's overflow, not CoDel's: rfc8289
5.4). The shaper is charged the wire length: the L2 frame as this UP
sends it (for PPPoE the PPPoE and PPP headers included) plus the
profile's overhead, raised to the MPU, and in whole 48-byte cells at 53
bytes each when the line is ATM.

The dequeue, once per main-loop iteration on the owner: an empty active
ring returns in one compare (the idle cost of an owner with nothing
queued); otherwise one pass over the ring as it stood at entry, each
scheduler's bucket refilled from the ticks since its last visit (32.32
fixed point, capped at the burst, the arithmetic skipped past the fill
time), then while the frame has room the lowest non-empty queue is
served: the head's charge is checked against the tokens (short, the
scheduler waits with the packet where it is), rfc8289 5.5's dequeue
runs on that queue (5.6's `dodequeue` with the sojourn from the
timestamp and the occupancy test on the whole scheduler's bytes against
the largest frame, 4.4's SHOULD for queues sharing one link;
`control_law` as `drop_next + INTERVAL / sqrt(count)` in floating point
since it runs once per drop; the Linux re-entry rule the RFC prints),
the dropped packets freed and counted on the class, and the packet that
comes out sent to `interface-output` with the tokens reduced, the class
counted and the session's tx counter incremented through the hook, so
the session counts what left and not what the queues dropped (the
policer's rule for tx). A drained scheduler leaves the ring; the ring
rotates by one after each call so a full frame never serves the same
schedulers first.

`sched_set` is the policer's shape (rule 12): a new entry starts with
its tokens at the burst, empty queues and the node enabled on the owner
if it was not; a re-set rewrites the configuration in place, clamps the
tokens to the new burst and keeps the queues and their packets, so a
rate or shape change loses nothing and no worker sees the scheduler
absent; an equal configuration changes nothing. A mode change moves no
queued packet (the four queues always exist; the mode maps the next
packets). `sched_free` unlinks the entry from its ring, frees its queued
buffers under the barrier (counted on the plugin's `flushed` counter,
since the entry's counters go with it), zeroes it, returns it and stops
the node on the owner when it was the last.

The class counters (enqueued, dequeued, overflow, CoDel; packets and IP
bytes) are inline in the entry rather than a counter main per class:
one thread writes them, so the guide's per-thread rule holds, and the
main thread reads them for the dumps and `show bng_qos schedulers`.

## The port tree (ADR 0060 point 5, api 1.2)

The third thing the library owns (`bng_qos_port.c`; TR-101 5.2 R-196
to R-203; context/design/qos.md, "The port tree"): a tree per access
port, set and deleted through this plugin's own binapi
(`bng_qos_port_set`, `bng_qos_port_del`, `bng_qos_port_dump`) and
keyed by the hardware interface the subscribers' frames leave on. The
port is the root with a shaper of its own; the middle tier is a set of
S-VLAN groups, each a set of outer tag values and ranges with a weight
and an optional shaper; the leaves are the schedulers of the sessions
on the port, attached by the plugin at `sched_set` from the circuit
(the port is the circuit's hardware parent, the S-VLAN its fixed outer
tag; a circuit with no tag or any tag hangs its scheduler off the port
tier directly), so a session add carries nothing of the tree.

Each tree has one owner worker, chosen by the owner rule on the port
with the tree's index as the seed. Every scheduler on a port with a
tree is owned by it (the session plugins read that owner per shaped
packet from `port_owner_by_sw_if_index`, one load from a read-mostly
line, and hand off to it as they hand off to a session's own owner),
so the port and S-VLAN tiers are one worker's state: weighted deficit
round robin with no atomic and no shared line, the doctrine's answer
to v0's per-packet CAS (research/qos.md option 5). The upstream
policer stays on the session's own owner.

The tiers are DRR rings with a cursor (the ring's head) and a
credited flag each: a group's quantum in the port tier is its weight
over the port's smallest weight in units of a millisecond of the
port's rate, at least the port's largest frame (a weight-1 group's
turn is a millisecond of the port: long enough on a fast port that
re-entering the group's tier is paid once per millisecond, which a
single frame per turn made a third of the dequeue's clocks on the
rig, and short enough on a slow one for the group's own bucket to
fill it), a scheduler's quantum in any tier is a millisecond of its
rate (`rate_kbps / 8` bytes, at least one), and a credit is capped at
the quantum plus two largest frames so a child blocked on its own
tokens keeps a bounded deficit. The enqueue activates up the tree on
the idle-to-active edge (the scheduler into its group's ring or the
port tier, the group into the port tier, the port into the owner's
ring of ports); the dequeue walks the owner's flat ring of tree-less
schedulers, then its ports: a tier's turn is passes over its ring
from the cursor, each child credited once per pass and served while
five constraints hold for the head's charged length (the scheduler's
tokens and deficit, the group's tokens and deficit, the port's
tokens), the passes continuing while a pass sent something or a child
waits on its deficit alone (bounded at 64 per call) and ending when
every child waits on its tokens, the group's or the port's constraint
ending the turn at its level, and the cursors stay where a full frame
stops them so the next call resumes without a second credit. A sent
packet is charged to every bucket and deficit on the way up and
counted on the class, the session, the group and the port.

`bng_qos_port_set` is the policer's shape: a port without a tree gets
one, and every scheduler whose port it is moves to the owner (off its
home's flat ring, its queued packets kept) and is attached; an equal
configuration changes nothing; a changed one rewrites the port's
bucket in place with its tokens clamped, rebuilds the groups (buckets
full, deficits zero) and re-attaches the port's schedulers by outer
tag. `bng_qos_port_del` moves every scheduler back to its home owner
(onto the home's flat ring if it holds packets). Both walk the
scheduler pool once under the barrier, which is the one-shot
configuration change the guide allows, and nothing is dropped and no
session is touched by either. `show bng_qos ports` prints the trees
with each group's attachment, tokens, deficit and counters;
`bng_qos port <if> ...` sets one from the CLI for the perf rig.

The capability query answers `hierarchy`, `max_svlan_groups` (startup
`max-groups-per-port`, 256 by default) and `max_svlan_ranges` (16).
