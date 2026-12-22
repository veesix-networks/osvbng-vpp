# bng_punt architecture

The platform punt service: control frames leave the dataplane here, and
CP-injected frames come back in here. Every BNG service plugin punts
through it, and a CGNAT-only box still loads it as infrastructure
(ADR 0005).

## What it is not

It does not decide policy. Which interface punts which protocol is CP
desired state arriving over the SCi (`up-contract.md`, CPRi notes);
this plugin only moves frames it was told to move. It also never sees a
CPRi message: the UP driver reads the shared memory rings and turns
descriptors into contract frames at its own edge, which is what keeps
VPP details out of the agent (`up-contract.md`, driver punt boundary).

## Nodes

| Node | Type | Reached from | Does |
| --- | --- | --- | --- |
| `bng-punt-dhcp` | internal | UDP 67/68 demux | rewinds to L2, punts DHCPv4 |
| `bng-punt-dhcp6` | internal | UDP 546/547 demux | rewinds to L2, punts DHCPv6 |
| `bng-punt-pppoe-disc` | internal | ethertype 0x8863 | rewinds to L2, punts PADI/PADO/PADR/PADS/PADT |
| `bng-punt-pppoe-sess` | internal | ethertype 0x8864 | forwards to `bng-pppoe-input`, drops if bng_pppoe is absent |
| `bng-punt-shm-tx` | internal | other plugins, by next-arc | punts a frame another plugin classified |
| `bng-punt-egress` | input, interrupt | driver eventfd | transmits injected frames |

Sibling plugins reach `bng-punt-shm-tx` through a next-arc resolved by
node name, never a direct symbol: plugins are independently loaded .so
files, so a cross-plugin symbol reference is a dlopen ordering problem
waiting to happen. The caller sets `vnet_buffer_punt_protocol(b)` and
rewinds the buffer to the full L2 frame first.

`bng-pppoe-input` and `bng-l2tp-cp-encap` are also resolved by name, at
main-loop entry. Both are optional; when absent the affected frames drop
with a counter that says why.

## Arrivals inside a tunnel

Two protocols have no interface that identifies them: L2TP control and
the PPP of a session terminated inside a tunnel. This plugin has no
node for either and enables neither per interface (the enable refuses
them). The plugin that terminates the tunnel, bng_l2tp, decides what is
redirected from the tunnels, sessions and circuits it holds and punts
through `bng-punt-shm-tx` like any sibling, with two more buffer slots
set: a kind and its own index of the object. Both land in the
descriptor, where the driver maps the index back to what the control
plane called the object. The buffer is where that protocol's data
starts, not at an Ethernet header: for control the sender's address
and port (`bng_punt_l2tp_peer_t`) and then the L2TP header, for PPP
the protocol field.

The other way, an inject may be addressed to a tunnel or a session
instead of an interface or a table: `bng-punt-egress` hands it to
`bng-l2tp-cp-encap` with the kind and the index in the same two slots,
and that node builds every header outside the data.

Until version 3 this plugin registered UDP 1701 itself for IPv4 and
punted every message with the T bit on an enabled interface, whoever
sent it. The port and the filter are bng_l2tp's now.

## Buffer positions

Where a buffer points depends on how the frame was dispatched, and
getting it wrong silently punts the wrong bytes. This is the v0
hard-won table (`plugins/CLAUDE.md`):

- UDP dst-port demux (DHCPv4/v6): buffer at the UDP payload, rewind to
  `l2_hdr_offset`, never by a computed length: ethernet-input writes
  the VLAN depth flags for tagged frames only, so on an untagged frame
  they say whatever the node before it left there, and IPv4 options
  change the IP header's size.
- ethertype dispatch (PPPoE): buffer past Ethernet and VLANs, rewind to
  `l2_hdr_offset`, not to the buffer start. On a tunnel path the inner
  frame sits deep in the buffer and a reset would punt the outer
  encapsulation.

ARP and IPv6 ND are absent from this plugin entirely. TR-459 6.2.2
allows punt or drop per PDR and osvbng chose drop with on-box responders,
so there is no ARP/ND punt path to get wrong (`up-contract.md` audit
item 7). v0 punted both to the CP forever; that is a confirmed
do-not-port shape.

## State and threading

Everything on the punt path is per-thread, in one cache-line-aligned
`bng_punt_per_thread_t` per VPP thread:

- its own SPSC ring in the shared region (descriptors and data slots),
- its own token bucket per protocol,
- its own counters.

No two threads write the same cache line while punting, so there are no
locks, no atomics beyond the ring's own head/tail publication, and no
handoff. Aggregation across threads happens only in CLI and binapi
handlers, off the data path.

Main-thread state the workers read: the per-protocol `enabled` bitmap
(keyed by `sw_if_index`) and the per-thread policer parameters. Both
change only on a config message, and both writes take a worker barrier,
which is the one place a barrier is allowed (never on a churning path).

The egress direction has a single ring: one producer (the driver), one
consumer (VPP's main thread). Injection is control-plane rate, and a
single consumer is what keeps that ring honestly SPSC.

An injected frame is either transmitted out an interface as it is, or,
with the descriptor's route flag, handed to `ip4-lookup` or
`ip6-lookup` as an IP packet in a named table, the family read from
the version nibble: the control plane reaches a server through the
dataplane's own FIB instead of building a frame it has no addresses
for. The batch groups buffers by their next node, so routed and
transmitted injects share one pass.

A transmitted inject carries its own interface as the buffer's RX
interface, and a routed one carries `local0`. VPP's `error-drop`
counts a drop against the RX interface without checking the index, so
a frame that is dropped on its way out (the port is down) must name a
real one; the drop then shows on the circuit the frame was meant for.

Enabling the DHCPv6 punt on an interface also adds ff02::1:2 with a
local path to the interface's IPv6 mfib (refcounted per table): VPP's
tables carry local paths for ff02::1, ff02::2, ff02::16 and the
solicited-node range only, and a Solicit would otherwise die in the
mfib before `ip6-local` and the UDP demux ever saw it, the IPv6 twin
of the all-ones broadcast route the DHCPv4 punt installs.

## Policing

Punt policers size the management link, not the subscriber load: a
storm that outruns the CP is exactly what they exist to stop. Configured
rates are aggregate; the plugin divides them into equal buckets, one
for each thread that receives packets: the workers when there are
workers, the main thread when there are none. Traffic spread across
workers sees the aggregate rate, and a storm landing on one worker is
limited to that worker's share, which errs towards protecting the
link. Until shared memory version 5 the main thread was counted in the
division on a box with workers, so two workers policed a rate of 5000
at 3333.

A protocol has one bucket for its three classes (API.md, the
descriptor's class) and a packet is admitted while the bucket holds
what its class needs: one token for an ending packet, a quarter of the
burst and one for a continuing packet, half the burst and one for a new
packet. The share of the burst is counted in whole packets, rounded
down, so a burst of 2 admits a PADI and the PADR behind it. When more
arrives than the rate, the bucket settles at the new
packets' floor: they take what the rate has left, and every continuing
and ending packet passes. So a DHCPREQUEST for an offer already made is
not policed to make room for another DHCPDISCOVER, and a DHCPRELEASE or
a PADT, which its sender does not send twice (rfc2131 4.4.6, rfc2516
5.5), is the last thing a storm displaces. Measured before this, one
bucket without classes held a control plane that sets up 2267
subscribers a second to 589 and policed 14,381 of 50,000 releases
(osvbng ADR 0099). The cost is that a flood of one class starves the
classes below it.

The burst is not divided: every thread's bucket holds the configured
burst. A subscriber's flow hashes whole onto one worker, so a handful
of handshakes arriving together land on one or two threads, and a
divided burst would police them on a box with many workers (a PPPoE
discovery burst of 100 over 21 workers is 4 packets a thread). The
worst case this admits is one burst per worker at once.

The DHCPv4, DHCPv6 and PPPoE discovery defaults are 20000 packets a
second with a burst of 2000. A session setup is two punted messages of
each, but a wave offered above the rate sends again what was turned
away, so a rate admits far fewer setups than half of itself: at 5000
one wave of 50,000 IPoE subscribers set up at about 1000 a second with
two DHCPDISCOVERs in three policed, behind a control plane that sets
up 2500, and a stop of 50,000 PPPoE subscribers in one burst had about
half its PADTs policed. At 20000 the wave runs at the control plane's
rate and no PADT is policed; 40000 measured the same. PPPoE session and
PPP stay at 40000 with a burst of 4000, the packet triggers at 500
with a burst of 50.

L2TP control is 20000 with a burst of 2000. A tunnelled session is
about two control messages from the peer, sent a window at a time. At
500 with a burst of 50 a LAC had ICRPs policed in a ramp of 500
sessions a second, each costing its tunnel a retransmission interval,
and 10,000 sessions took 230 s. An SCCRQ is bounded earlier, by
bng_l2tp: a peer no circuit lists is refused and the rest are held to
the circuit's setup rate.

## Counters

Per-protocol totals (`show bng_punt stats`, `bng_punt_stats_dump`) come
from summing the per-thread counters. Per-node error counters carry the
reason a frame did not punt: not enabled on the interface, policed (one
counter per class), ring full, the region not ready, sibling plugin
absent, or a caller-supplied protocol that does not exist. Policed and
ring full are apart because they are different faults: the first is a
rate to raise or a storm to find, the second a driver that is not
draining. `show bng_punt stats` has the policed count by class too.

## Shared memory region

Layout, versioning and the descriptor formats are in
`bng_punt_shared.h`, which is the contract with the driver, and
summarised in `docs/API.md`. Region path, socket path and ring geometry
are startup.conf settings with defaults; nothing is hardcoded, so two
VPP instances can coexist and a deployment can size the rings to its
punt load.

Every page of the region is reserved when it is made. A sparse file
takes a page when a ring first reaches it, and where the filesystem
has none left (a container's `/dev/shm` is 64 MB unless it is given
more; the default rings are 8 MB a thread and 8 MB for egress) the
write is a SIGBUS that ends VPP under load. The rings are written round
and round, so the memory is used in the end either way. When it cannot
be reserved VPP says how much was needed and where, and runs without a
region: `show bng_punt` says so, and the driver finds it not ready.
