# VPP plugins - coding guide

Adapted from Brandon's v0 template guide (osvbng-vpp-plugin-template,
sole-authored, freely portable) with osvbng's rules applied. This guide
plus `context/research/vpp-dataplane-performance.md` (the review bar,
in the context submodule) governs every plugin under this directory.
Suite naming per ADR 0005; build model per ADR 0012 (pinned VPP +
patch queue, remote builds only); this repo per ADR 0025.

## The two execution contexts

Every design and review decision starts with: which context does this
code run in?

### Context A - VPP main thread (control plane)

One dedicated core, cooperatively scheduled, single-threaded: every
binapi handler, CLI command, VLIB_NODE_TYPE_PROCESS tick, FIB update
and plugin init serialises here. Anything slow blocks ALL control
plane work in VPP.

- Zero unnecessary allocations; no format-to-heap on any busy path.
- No polling loops: vlib_process_wait_for_event_or_clock with generous
  intervals (1s+; 10s normal for housekeeping).
- No blocking I/O; binapi handlers return in microseconds. Unbounded
  work dispatches to workers via interrupt and replies asynchronously.
- No vlib_worker_thread_barrier_sync on any churning path: one-shot
  config changes only, never per packet/session/API call.
- Mutations of worker-read state go through multi-writer-safe
  structures (bihash, atomics; spinlocks slow-path only).
- No unbounded batches: a handler walking 10k sessions blocks every
  other binapi and FIB update. Bucket, or move to a per-worker walk.

### Context B - VPP workers (data plane)

One worker per dedicated core, count is a deployment choice: design
for N, never a specific number.

- Per-worker state for anything mutated per-packet:
  per_thread_data[vm->thread_index]. Shared mutable datapath state is
  MESI ping-pong (50-100 cycles per cross-thread write) and DEGRADES
  with more workers.
- Shared lookups via bihash; pack (thread_index << 32 | index) into
  the value so a hit names the owning worker and its pool slot
  (reference: nat44_ed_inlines.h init_ed_kv).
- Worker handoff (vlib_buffer_enqueue_to_thread) when RSS lands a
  packet on a worker that does not own the flow (stateful NAT reply
  direction is the classic): 50-100 cycles once per packet beats
  shared-state contention (reference: nat44_ed_handoff.c).
- Per-thread counters only (vlib_node_increment_counter is already
  per-thread); never hand-share counters.
- NEVER pool_get/pool_put on a shared pool from a worker (realloc
  races corrupt the freelist). NEVER pool_put another worker's entry:
  periodic reaps use the centralised-process + per-worker
  interrupt-walk pattern (reference: nat64.c expire walk pair).
- NEVER ASSERT(vm->thread_index == 0) to force single-worker: that
  caps the box at one core and is a regression, not a stopgap.

### Context intersections

- VLIB_INIT_FUNCTION runs before workers exist (vlib_num_workers()
  is 0); size per_thread_data and register frame queues in
  VLIB_MAIN_LOOP_ENTER_FUNCTION.
- Periodic processes (Context A) never touch per-worker state
  directly: they interrupt per-worker walk nodes (Context B,
  VLIB_NODE_TYPE_INPUT + VLIB_NODE_STATE_INTERRUPT).
- DPO lookup functions run on every worker: multi-worker-safe
  structures only; store indices, never pointers into vecs.
- Cross-plugin calls go through graph next-arcs resolved by node
  name, never direct symbols between .so files on the packet path. A
  plugin that serves others as a library (bng_qos: the policer pool
  and the owner rule, ADR 0060) exports its main and its control-plane
  functions, and a user resolves the main once at init with
  vlib_get_plugin_symbol (VPP's own policer_get_main is the same
  shape) and reads through that pointer per packet; the user states
  the dependency in its affinity block and degrades honestly (a
  capability false, an add refused) when the library is absent. The
  rule covers data and format functions too: a format function or a
  table the user needs goes through the library's function table or
  is static in the shared header (bng_qos's class map), never a
  symbol; bng_ipoe's first scheduler build referenced the library's
  formatter by name and the plugin silently failed to load.
- Ownership can move, under the barrier only. When a configuration
  change moves per-packet state from one worker to another (bng_qos's
  port tree gathering a port's schedulers to the tree's owner, ADR
  0060 point 5), the handler relinks the rings and rewrites the owner
  while every worker is stopped, walks the pool once (bounded by its
  configured maximum, one shot per change), and publishes the new
  owner in a read-mostly table the packet path loads per packet
  (bng_qos_port_owner), never in a per-session field another plugin
  would have to be told to rewrite. Nothing queued is dropped and no
  session is touched; the move is hitless by construction.
- Anything workers read per packet that the main thread mutates
  changes under the barrier, including on CLI paths.
  udp_register_dst_port is the trap: it can realloc the port table.

## Plugins serve any control plane

A plugin is a general VPP dataplane building block. Its .api, its
node graph and any shared-memory protocol are the entire contract;
nothing inside a plugin may assume osvbng's agent sits above it. Policy
(which subscriber, which pool, which service) belongs to the control
plane; the plugin exposes mechanism. This is what keeps the plugins
reusable (ADR 0018, plugins stay generic by contract) and forces the
seam that makes them correct.

## Reference patterns (read these before inventing)

| Pattern | VPP reference |
| --- | --- |
| Per-worker session pool + bihash value packing | plugins/nat/nat44-ed (snat_main_per_thread_data_t, init_ed_kv) |
| Worker handoff for flow affinity | plugins/nat/nat44-ed/nat44_ed_handoff.c |
| Centralised process + per-worker interrupt walk | plugins/nat/nat64/nat64.c expire walk pair |
| Per-thread counter aggregation | vnet/interface_output.c |
| Late worker-count-dependent init | VLIB_MAIN_LOOP_ENTER_FUNCTION |

The v0 cgnat plugin implemented these end to end and remains the
in-house study reference, with the caveat that its shared-pool
violations are exactly what the osvbng rewrite removes.

## Punt dispatch buffer positions (v0 hard-won; bng_punt import)

Where the buffer points depends on the dispatch mechanism, and getting
it wrong corrupts frames silently:

- ethernet-input dispatch (ethertype registration): buffer past
  Ethernet and VLANs; rewind to l2_hdr_offset, never a plain
  vlib_buffer_reset. Tunnel paths (pseudowire headend, VXLAN decap)
  put the inner frame deep in the buffer and a reset points at the
  outer header. v0 learned this on the PWHE work.
- icmp6_register_type dispatch (IPv6 ND-class): buffer at the IPv6
  header, NOT ICMPv6; rewind only Ethernet + VLANs.
- udp_register_dst_port dispatch (DHCP-class): buffer at the UDP
  payload; rewind to l2_hdr_offset (bng_punt_rewind_to_l2), never by a
  computed length. ethernet-input records l2_hdr_offset on every path,
  but writes the VLAN depth flags for tagged frames only, so on an
  untagged frame they say whatever the node before it left there, and
  IPv4 options break a fixed IP length; a rewind of Ethernet + VLANs +
  IP + UDP then punts from the wrong byte.
- Plugin .so changes require a VPP restart (dlopen at startup, never
  hot-reloaded).

(ARP/ND themselves never punt in osvbng: audit item 7. The positions
matter for the responder nodes and remaining punt protocols.)

## Per-plugin requirements (osvbng additions)

- **Affinity header block**: every plugin's main .h states its
  flow-to-worker assumption (RSS-pinned / handoff / main-thread) and
  why (vpp-dataplane-performance.md, deployment qualification).
- **Binapi is idempotent, and a change is one call** (Brandon,
  2026-10-31). An add of what is already programmed succeeds and
  changes nothing; a delete of what is absent succeeds; an add that
  names an existing object is its new shape, applied in the one
  handler under the barrier, never a delete and an add from the
  caller. Two calls leave a round trip where the object is absent and
  the workers act on that (bng_ipoe's anti-spoof filter dropped a
  DHCPv4 RELEASE in the gap of a family leaving, vbng #304), and every
  extra call is a round trip the control plane's apply rate pays. No
  reference counts a repeated add can inflate: state is set, not
  incremented.
- **No read holds a worker** (Brandon, 2026-12-25). Reading is never a
  reason to stop forwarding. VPP runs a message's handler with every
  worker at the barrier unless the message is marked thread safe, so a
  read that is not marked stops the dataplane for as long as its answer
  takes to write: an LNS's counters were read so every minute. Every
  `_dump`, `_get` and `_counters` message is marked in its plugin's
  `_api.c`, and what it reads is made for it: state only the main thread
  writes, per-thread counters, and memory that never moves under a reader
  (a worker's own pool is `pool_init_fixed`). A read that could not be
  marked is a design to change and not an exception.
  `scripts/check-repo.sh` fails on one that is not. The same holds for
  VPP's own messages the control plane reads with (patch 0027), and for
  the CLI, whose commands hold the workers unless they are `is_mp_safe`:
  nothing of ours runs one.
- **Capability/version query message** in every .api so any CP can
  discover what it is talking to (research note: genericize behavior).
- No hardcoded paths (v0's /var/run/osvbng class): every runtime
  parameter via .api or startup.conf.
- **Node-local handles stay node-local** (root CLAUDE.md rule 5).
  sw_if_index, pool indices and the like are fine inside a plugin and
  inside a node-internal protocol the driver terminates. They may never
  be the identity of anything the CP sees, because the next UP numbers
  them differently and a restart renumbers them here. If a plugin needs
  to hand identity upward, hand up what the CP named it.
- Import PRs answer the performance checklist and record
  Clocks/Packet (release build) before/after.
- **Node-internal shared-memory protocols carry a magic and a
  version** in their header, and a consumer refuses a version it was
  not built for. bng_punt does this (BNG_PUNT_SHM_MAGIC); v0's punt
  shm header was unversioned and is listed as a known debt there.

## Layout

```
plugins/<name>/
  CMakeLists.txt
  <name>.api            # includes the capability/version query
  <name>.h              # main_t, per_thread_data_t, affinity header
  <name>.c              # init, main_loop_enter
  <name>_api.c          # binapi handlers (Context A)
  <name>_<node>.c       # one datapath node per file (Context B)
  <name>_handoff.c      # if stateful
  <name>_error.def
  docs/                 # ARCHITECTURE, STATE, API, NODES, COUNTERS
```

## Anti-patterns (all of these happened in v0 and cost real time)

- Single shared sessions pool with pool_get_zero from any worker.
- ASSERT(thread_index == 0) at the top of a datapath node.
- Main-thread periodic walk pool_put-ing other workers' entries.
- Spinlock on a hot-path field.
- fmt-style formatting in a binapi handler.
- Unbounded session walk on enable/disable/config change.
- DPO holding a pointer into a vec (store the index).
- barrier_sync on a churning path.
- A shared SPSC ring published by multiple workers: a correctness
  race, not a slowdown. One ring per worker (bng_punt's shape).
- Datapath gating that checks nothing: a global UDP port
  registration is not per-interface enablement; the node checks.
- Input or egress nodes without TRACE_SUPPORTED, or vlib_add_trace
  from an input node without vlib_trace_buffer: trace silently
  records nothing exactly where an operator needs it.
- Interrupt coalescing that clears the pending flag after a capped
  batch without re-arming: frames strand until unrelated traffic.
- A buffer a plugin originates with sw_if_index[VLIB_RX] of ~0:
  error-drop indexes the drop counters by RX with no check, so the
  first drop of such a frame (a down port is enough) kills VPP. RX is
  the interface the frame leaves through, or local0 for a routed one.
- A per-thread share of a policer's burst: flows hash whole onto a
  worker, so the share polices a small legitimate burst on a box with
  many workers. Divide the rate, not the burst.
- Punt enablement without receivability: enabling a punt implies the
  frames can reach it (broadcast receive routes and friends), or they
  die in ip4-lookup before the punt node ever sees them.

## Style deltas from the v0 template

- Headers: the two-line Apache-2.0 SPDX header (root CLAUDE.md), never
  v0's GPL header.
- Comments: purposeful comments citing ADRs/specs are ENCOURAGED here
  (the design memory is published with the project; root CLAUDE.md
  conventions): the v0 template's no-internal-references rule is
  inverted, its no-noise rule stands.
- Build: remote build machine only, against the ADR 0012 patched tree;
  build entry points land with the CMake umbrella.
- Verification: a plugin is not done until its containerlab suite runs
  green (testing-strategy layer 3); compiling is not verification.
