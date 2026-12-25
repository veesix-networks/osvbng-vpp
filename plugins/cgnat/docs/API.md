# cgnat interfaces

Every add is an upsert and every delete of what is absent succeeds
(osvbng rule 12); an identical upsert changes nothing. Table ids and
interface indices are this node's own, resolved by the control plane's
driver at its edge (osvbng rule 5).

## Binapi (`cgnat.api`, 1.4)

| Message | Purpose |
| --- | --- |
| `cgnat_capabilities_get` | api version, `cp_centric` (bng_qos is loaded, so mappings can be owned and programmed), `max_pools`, `max_mappings`, `filtering_eif`, `filtering_adf`, `replace`, `exhausted_event`; (1.1) `icmp_errors`, `hairpinning`, `fragments`, `portless_refusal`; (1.2) `block_ranges`, `destination_bypass`. The version answers 1.5 with `session_capacity`, 1.3 when the event carries `reason` and `protocol` |
| `cgnat_pool_upsert` | a pool: id, filtering, the outside table and prefixes, the inside tables, the port range and block size, the per-subscriber limits and rate, `max_sessions`, the reuse rest and the four timeouts, the port choice key. A new pool sizes the per-worker session pools; a changed `max_sessions`, outside table, range or block size, or a prefix or inside table that leaves, clears the pool's sessions (the mappings stay, flows resume on their next packet); a changed timeout, filtering, limit or key, or a prefix or inside table that joins (1.5), applies in place. `max_sessions` 0 (1.5) leaves the size to the plugin, and one there is not the memory for makes a pool of as many as there is: `session_capacity` in the dump |
| `cgnat_pool_del` | the pool and every mapping on it |
| `cgnat_pool_dump`, `cgnat_pool_details` | every pool as programmed with its summed counters, the live session and mapping counts, and the barriers this plugin has taken; (1.1) ICMP errors translated, errors about no mapping, unsupported ICMP types, hairpinned packets, fragments; (1.2) `bypassed` and the no-translate destination set as programmed |
| `cgnat_mapping_upsert` | a mapping: pool, inside table and address, the access port for the owner's NUMA set (`~0` for none), one to sixteen blocks, `rest_ports` (the blocks' ports rest from this install except to their first-choice flows: set on a re-assert after a dataplane restart). A programmed mapping gets its new set of blocks on the same owner. (1.2) A block may be a range of several whole block sizes on the pool's block grid (a deterministic pool's range, rfc7422 2 step 2): one block entry, the keyed slot over the range, one owner entry per block size it spans; a block whose length changed is a block leaving and another joining |
| `cgnat_mapping_del` | the mapping and its sessions, on the owner |
| `cgnat_mapping_dump`, `cgnat_mapping_details` | every mapping or the one named, with its owner thread (display only), `installed`, blocks and counters (1.1: `portless_drops` among them) |
| `cgnat_mapping_counters` | one mapping's counters, for the statistics reports (1.1: `portless_drops`) |
| `cgnat_mapping_counters_dump`, `cgnat_mapping_counters_details` | (1.4) the counters of the mappings named by key, one call for all of them; each details carries the mapping's position in the request, and a key that names no mapping is answered with none. No worker is held for it |
| `cgnat_interface_enable_disable` | run `cgnat-in2out` on an interface, or stop; idempotent. The control plane enables the circuits that carry a mapping, so a subscriber in no pool never enters the node (the NAT-less row of PERF.md). (1.3) `drop_unmapped`: a source with no mapping is dropped and counted rather than passed, the routed inside interface of a translator without session plugins; a repeated enable with the other value is the interface's new rule |
| `cgnat_interface_dump`, `cgnat_interface_details` | the interfaces the feature runs on |
| `want_cgnat_events`, `cgnat_ports_exhausted_event` | a mapping that refused a new session, at most once per second per mapping while a condition holds (rfc6888 REQ-11; TR-459.2 5.3.3); (1.3) `reason` (PORTS_EXHAUSTED: no free port in its blocks; SESSION_LIMIT: `max_sessions_per_subscriber` held, rfc6888 REQ-4 a) and `protocol`, the refused flow's IP protocol, so a control plane's rfc8158 Ports Exhausted and per-user quota records have their source |
| `cgnat_destinations_set` | a pool's no-translate destination set, replaced whole (rfc6888 REQ-6): up to 32 prefixes in the inside table, each with an optional destination port range. (1.2) `cgnat-in2out` matches it on the owner for a flow its session table misses and for the ICMP and portless kinds, and passes the packet untranslated, counted as `bypassed`; a matched flow makes no session. An identical set changes nothing; a changed one is written under the worker barrier (a configuration change, counted with the pool changes) |

Refusals: a pool without bng_qos is FEATURE_DISABLED; an unknown table
NO_SUCH_FIB; a range the block size does not divide, an empty prefix
or table list, a zero limit or timeout, a prefix shorter than /16, or
a filtering value outside the enum is INVALID_VALUE; more pools than
`max_pools` LIMIT_EXCEEDED; a machine with
no memory left for a pool INVALID_MEMORY_SIZE; a `max_sessions` below a worker's live
sessions TABLE_TOO_BIG with the worker and counts in the log. A
mapping on an unknown pool is NO_SUCH_ENTRY; a table the pool does not
translate NO_SUCH_FIB; a block outside the pool's prefixes, not
aligned to the block size or not a whole number of block sizes long,
more blocks than the pool allows, or a pool change for a programmed
mapping INVALID_VALUE; an owner at its mapping capacity
LIMIT_EXCEEDED; a full command ring QUEUE_FULL (retry). A destination
set on an unknown pool is NO_SUCH_ENTRY, one of more than 32 entries
INVALID_VALUE.

## CLI

| Command | Purpose |
| --- | --- |
| `show cgnat pools` | every pool as programmed with its summed counters and the barrier count |
| `show cgnat mappings` | every mapping on every worker with its sessions, ports in use, ports resting (in the rest ring and held by no session), blocks and counters |
| `show cgnat blocks` | the block owner tables as out2in reads them: per pool and prefix, every block with an owner thread |
| `show cgnat sessions [<address>]` | every translation session, or those of one inside or outside address |
| `show cgnat workers` | per worker: mappings held, commands queued and refused, mappings being swept, events queued and dropped, the session tables' entries, slots and the capacity they serve |
| `cgnat pool id <n> ...` | a pool from the CLI (the perf rig's), `del` removes it |
| `cgnat mapping pool <id> table <t> inside <addr> [port <if>] [rest] block <outside> <a>-<b> ...` | a mapping from the CLI; `del table <t> inside <addr>` removes it |
| `cgnat interface <if> [enable\|disable]` | the in2out feature on an interface |
| `cgnat destinations pool <id> [<prefix> [ports <a>-<b>]]...` | (1.2) the pool's no-translate set from the CLI (the perf rig's); none clears it |
| `cgnat churn pool <id> table <t> base <inside> outside <addr> [count <n>] [rounds <r>]` | the rig's mapping churn: count mappings added and deleted, rounds times, timed, the barrier count printed |

## startup.conf

`cgnat { max-pools N max-mappings M command-ring R }`: the pool limit
(64), the mapping limit over every worker (262144; the mappings' ports
may take a quarter of VPP's heap, 15 bytes a port, and a mapping past
that is refused; the list of them is made with the first pool) and the command ring depth per worker (4096). What
sessions need follows the pools' `max_sessions` (osvbng ADR 0138).
