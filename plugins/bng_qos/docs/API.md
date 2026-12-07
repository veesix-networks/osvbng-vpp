# bng_qos interfaces

The capability query and the port trees are this plugin's binapi;
everything else is the session plugins', which take and report a
session's policers and scheduler on their own messages
(`bng_ipoe_session_add` 1.7, `bng_pppoe_session_add` 1.8 and their
dumps) through the types of `bng_qos_types.api`.

## Binapi

| Message | Purpose |
| --- | --- |
| `bng_qos_capabilities_get` | api version (1.4), `portless` (1.4: a session with no access port, one inside a routed tunnel, is policed and shaped as any other; see ARCHITECTURE.md, "A session with no port"), `policer` (the pool and the inline are usable: VPP's policer plugin is loaded for the conversion), the policer limit, `scheduler` (1.1: the scheduler pool, the enqueue inline and the dequeue node), the scheduler limit, `hierarchy` (1.2: the port trees), the groups per port and the ranges per group, `owner_by_address` (1.3: the session plugins seed a subscriber with an IPv4 address by `bng_qos_owner_seed` of its table and address, as cgnat does, and move a session whose address lands late through the table's `sched_move`) |
| `bng_qos_port_set` | (1.2) a port's tree: the hardware interface, the root rate and burst, the S-VLAN groups (`bng_qos_svlan_group`); the policer's shape: a new tree gathers the port's schedulers to its owner, an equal re-set changes nothing, a changed one is rewritten in place with the schedulers re-attached |
| `bng_qos_port_del` | (1.2) the tree removed, the port's schedulers back on their own owners; absent, succeeds |
| `bng_qos_port_dump`, `bng_qos_port_details` | (1.2) every tree with its owner thread, attachment and counters, the groups with theirs |

## Types (`bng_qos_types.api`)

| Type | Purpose |
| --- | --- |
| `bng_qos_policer_type` | NONE, ONE_RATE_TWO_COLOR, TWO_RATE_THREE_COLOR |
| `bng_qos_policer_action` | TRANSMIT, DROP, MARK_DSCP |
| `bng_qos_policer` | one direction's policer: type, cir and pir in kbps, cb and eb in bytes, an action and a DSCP per color |
| `bng_qos_policer_counters` | packets and IP bytes per color, every thread summed |
| `bng_qos_class_mode` | NONE, BEST_EFFORT, DIFFSERV3, DIFFSERV4 (1.1; rfc4594's classes in four strict-priority queues) |
| `bng_qos_scheduler` | a session's downstream scheduler (1.1): the mode, the rate in kbps, the burst and the per-class queue limit in bytes, the overhead (signed bytes), MPU and ATM, rfc8289's TARGET and INTERVAL in microseconds |
| `bng_qos_class_counters` | one class's enqueued, dequeued, overflow and CoDel packets and IP bytes (1.1) |
| `bng_qos_scheduler_counters` | the four classes' counters in priority order (1.1) |
| `bng_qos_vlan_range` | an inclusive range of 802.1Q ids, one value when low equals high (1.2) |
| `bng_qos_svlan_group` | one S-VLAN group of a port tree (1.2): its rate and burst (zero and zero for a group with no shaper), its weight (a ratio against its siblings), up to 16 ranges of outer tags |
| `bng_qos_svlan_group_details` | a group as set with its attachment and dequeued counters (1.2) |

The shape a type takes is checked before anything changes: a zero
rate or burst, a one-rate policer with a peak rate or burst, a peak
rate below the committed one, or a DSCP beside an action that is not
MARK_DSCP is INVALID_VALUE on the session add; a policer on a
dataplane without this plugin or without VPP's policer plugin is
FEATURE_DISABLED. A scheduler with a zero rate, burst, limit or target,
a target at or above the interval, or an overhead or MPU outside the
type's range is INVALID_VALUE; a scheduler on a dataplane without this
plugin is FEATURE_DISABLED. A port tree on a sub-interface is
INVALID_SW_IF_INDEX; a zero port rate or burst, a group with no range,
a range outside 1 to 4094 or out of order, a group rate above the
port's, a group burst without a rate or a rate without a burst, or a
zero weight is INVALID_VALUE; an outer tag in two groups is
VALUE_EXIST; more groups than `max_svlan_groups` is LIMIT_EXCEEDED.

## CLI

| Command | Purpose |
| --- | --- |
| `show bng_qos policers` | every policer as configured with its counters, and whether the conversion is loaded |
| `show bng_qos schedulers` | every scheduler as configured with its tokens, occupancy and class counters, its place in a port tree, which thread owns how many, and the buffers flushed with freed schedulers |
| `show bng_qos ports` | every port tree with its owner thread, tokens, attachment and counters, and each group's ranges, rate, weight, quantum, deficit, attachment and counters |
| `bng_qos port <if> rate <kbps> burst <bytes> [group <svid>\|<lo>-<hi> ... weight <w> [rate <kbps> burst <bytes>]] ...` | a port tree from the CLI (the perf rig's); `bng_qos port <if> del` removes it |

## startup.conf

`bng_qos { max-policers N max-schedulers M max-groups-per-port G }`:
the pools' bounds, two policers per policed session (131072 by
default), one scheduler per shaped session (65536 by default) and the
S-VLAN groups one port tree may hold (256 by default). The policer
plugin must be enabled
beside this one (`plugin policer_plugin.so { enable }`) for the
policers; the scheduler needs nothing of VPP's.
