# Clocks/Packet rig

`make vpp-perf`: release VPP from the ADR 0012 work volume, VPP's own
packet generator as load, the real osvbng-up driver draining the punt
rings, per-node cycle and memory readout. Import PRs run it before and
after and paste the table (vpp-dataplane-performance.md, review item 7).

## What a containerized run legitimately claims

`show runtime` clocks are rdtsc cycles the node's own code consumed
per packet. They measure OUR algorithmic cost (branches, working-set
cache behavior, copies) and they do it at both ends of the load curve:

- **Paced** (vectors near 1): an idle dataplane taking occasional
  control frames. Worst-case per-packet cost; batching machinery
  contributes nothing here.
- **Saturated** (pg flat out, vectors at 256): where dual loops,
  prefetch and interrupt coalescing either show up or do not. The
  2026-08-09 baseline measured the bng_punt not-enabled gate at 95.9
  clocks paced against 5.87 saturated; a rig that cannot see batching
  would call that node 16x more expensive than it is under load. The
  regression signal for import PRs is the SATURATED number.

Valid use: same box, relative. Before/after an import, path against
path, run against run. Memory is read at the end (main heap, buffer
pools); the punt path allocates nothing per packet, so heap growth
between two runs of this rig is itself a finding.

## What it cannot claim, ever

- Absolute throughput or absolute clocks for qualification. Shared
  CPUs, no isolation, no frequency pinning, containerized.
- Anything about dpdk-input, NIC descriptors, RSS spread or
  multi-worker behavior: the dpdk plugin is disabled here and the rig
  runs the main thread only.
- Cache-miss attribution: PMU counters are not available in the
  container, so a working-set problem shows up as clocks, not as the
  reason for the clocks.

Those belong to the DUT rig: real hardware, a real DPDK NIC,
bngblaster subscriber load, RSS on QinQ inner headers. That rig is
part of the M2 qualified-hardware work (todo: NIC qualification
matrix) and its numbers are the only ones that qualify a platform.
This rig exists so an import PR cannot make a node quietly more
expensive between DUT sessions.

## Reading the output

Each scenario prints clocks/pkt, vectors/call and packet count per
node, then the plugin's own counters so the mix is explicit (a
"punting" number where most frames actually took the ring-full shed
path says so instead of pretending to be a punt cost). Scenario
details live as comments in punt-baseline.sh.

## The one scenario that judges

`ipoe-bfd-check.sh` is not a measurement. The plugins have no unit
harness, so bng_ipoe's BFD state machine, its discards, its timers,
the backup gate and the binapi are exercised here case by case:
hand-built packets into pg0, the answers read from a capture of what
leaves it. Each case prints `ok` or `FAIL`, the last line counts them
and the run fails on any. `WORKERS=2` runs the same cases with the
receiving nodes on a worker and the state machine on the main thread.
`ipoe-bfd-baseline.sh` is the measurement beside it: 10,000 sessions
Up at one second (`SESSIONS_MANY` for another count).

## A card that steers

`bng_pppoe steering software` stops bng_pppoe asking the cards for the
rules that steer a session to its owner's queue, so a port with no
rule yet spreads its sessions at receive instead: how the software
path is measured on a card that takes the rules. `bng_pppoe steering
card` is the default.
