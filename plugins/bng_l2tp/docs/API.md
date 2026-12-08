# bng_l2tp interfaces

Two surfaces: the binapi a UP driver programs and the CLI for humans
and the perf rig. No shared memory of its own: control messages and
PPP travel through bng_punt's rings, keepalive timeouts are binapi
events.

## Binapi

| Message | Purpose |
| --- | --- |
| `bng_l2tp_capabilities_get` | api version (1.1); `lns`; `lac_bridge` (bng_pppoe is loaded, so both bridge arcs exist); `underlay_ip4`, `underlay_ip6`; `data_sequencing`; `control_rate_limit`; `dscp_marking`; `lcp_echo_offload`; `control_punt` (bng_punt is loaded); `qos_policer` and `qos_scheduler` (bng_qos is loaded); the tunnel and session limits. Ask before relying on any of it |
| `bng_l2tp_tunnel_add` | program one tunnel or change one in place: the table, both addresses, both tunnel ids, the peer's port, DF, the data checksum, the control DSCP, the control rate and burst. Returns the tunnel index |
| `bng_l2tp_tunnel_del` | delete one by table, local address and local tunnel id; an absent one succeeds; one that still holds sessions is refused with INSTANCE_IN_USE |
| `bng_l2tp_tunnel_dump` | every tunnel as programmed, with whether its peer has a route, the path's MTU, who computes the checksum, the control owner and its counters |
| `bng_l2tp_session_add` | program one terminated session or change one in place: the tunnel index, both session ids, the addresses and prefixes, the table, the MRU, the MSS clamps, `send_sequence`, the session DSCP, the echo parameters, a policer per direction, a downstream scheduler, the group, the framed routes. Returns the session index |
| `bng_l2tp_bridge_add` | program one bridged session or change one in place: the tunnel index, both session ids, the access plugin's index of the other half, the session DSCP. Returns the session index, which the access half is programmed with |
| `bng_l2tp_session_del` | delete one session of either kind by tunnel index and local session id; an absent one succeeds |
| `bng_l2tp_session_dump` | every session of either kind as programmed, with its echo state, its next Ns, whether a bridged one is sequencing, its counters and QoS objects; with `by_index` the sessions whose adds returned the indexes in `session_indexes` (1.1) |
| `bng_l2tp_circuit_add` | program one circuit or change one in place: the table, the local address, the peer prefixes (at most 64), the setup rate and burst. Returns the circuit index |
| `bng_l2tp_circuit_del` | delete one by table and local address; an absent one succeeds |
| `bng_l2tp_circuit_dump` | every circuit as programmed with its control owner and counters |
| `bng_l2tp_group_set_backup` | mark or clear a group as backup: its terminated sessions generate and answer no echo (TR-459 R-108); clearing starts their counts from zero. Forwarding is never gated |
| `bng_l2tp_group_dump` | every group named so far with its gate and session count |
| `want_bng_l2tp_keepalive_events` | register for `bng_l2tp_keepalive_event` |
| `bng_l2tp_keepalive_event` | a terminated session passed `echo_max_missed` intervals without a valid echo; repeated once per interval while it stays programmed and silent |

Every add is an upsert and every delete of what is absent succeeds. A
change is one call, applied under the barrier on the same index with
the lookup key unchanged, so the workers never see the object absent
or half written.

**Order.** A tunnel before its first control message leaves in either
role: what is redirected to the control plane follows from the tunnels
and circuits held, and a reply to a tunnel nobody programmed is
dropped. A session after both session ids are known. A tunnel's
sessions before the tunnel on the way out.

**A tunnel's identity** is its table, local address and local tunnel
id. The peer's tunnel id and port are zero until learned and then
change in place; until the port is learned, messages go to port 1701
and a packet is accepted from the peer's address on any port. A control
plane learns the port from the sender in front of the tunnel's
redirected control messages (below) and programs it with the add. The
peer's address never changes: an add with another is refused with
ENTRY_ALREADY_EXISTS.

**A rate limit** is a rate in packets per second with a burst in
packets, both or neither. Unset, the tunnel or circuit has no limit of
its own and bng_punt's aggregate for the protocol is the only one.

**A bridged session** is two calls, one in each plugin, each naming
the other's index. A control plane programs the access session, then
`bng_l2tp_bridge_add` with its index, then the access session again
with the index that returned (`bng_pppoe_session_add`,
`l2tp_bridged`). On the way out the access session's member is cleared
or the access session deleted before the bridged session is. Either
node drops and counts a frame whose index names nothing bridged.

**Indices** are this VPP's own. A tunnel, session or circuit index
names nothing outside it: a driver maps each to what the control plane
called the object and keeps the mapping private.

## What reaches the control plane

Through bng_punt (bng_punt_shared.h, shm version 4), each with the
interface the outer packet arrived on:

| Protocol | Kind | Handle | Data starts at |
| --- | --- | --- | --- |
| `L2TP` | `L2TP_TUNNEL` | the tunnel index | a 20 octet sender prefix (address, port, family), then the L2TP header |
| `L2TP` | `L2TP_CIRCUIT` | the circuit index | a 20 octet sender prefix (address, port, family), then the L2TP header |
| `PPP` | `L2TP_SESSION` | the session index | the PPP protocol field |

The sender prefix is on every control message of a tunnel, whether its
peer port is programmed or not (version 3 had it on a circuit's
alone): one shape, so a reader never needs to know what the tunnel
held when the message was redirected.

And back, as egress descriptors: `BNG_PUNT_EGRESS_F_L2TP_TUNNEL` with a
tunnel index and a control message from its L2TP header;
`BNG_PUNT_EGRESS_F_L2TP_SESSION` with a session index and a PPP frame
from its protocol field. An index that names nothing is dropped and
counted.

A terminated session's IPv6 Router Advertisement is not this plugin's
message: it is bng_srg's (`bng_srg_ra_config` with `l2tp_link` and the
session index a session add returned, capability `ra_l2tp_link`
there), sent into the session through `bng-l2tp-cp-encap` like an
inject. A control plane deletes that RA state before the session. A
Router Solicitation received inside the session is handed to bng_srg,
which answers it with that RA (capability `rs_l2tp_link` there); no
message of this plugin carries it and nothing is punted. The input
nodes count what they handed ("Router Solicitations handed to
bng_srg") and, with bng_srg not loaded, what they dropped ("Router
Solicitations dropped, bng_srg absent").

## CLI

| Command | Purpose |
| --- | --- |
| `show bng_l2tp tunnels` | every tunnel: endpoints, ids, the path, the checksum mode, the rate limit and the counters |
| `show bng_l2tp sessions` | every session of either kind, as `show bng_pppoe sessions` prints a PPPoE one |
| `show bng_l2tp circuits` | every circuit with its peers, rate limit and counters |
| `show bng_l2tp groups` | every group with its gate and session count |
| `bng_l2tp tunnel [del] local <addr> peer <addr> id <n> ...` | the tunnel add and delete by hand |
| `bng_l2tp session [del] tunnel <index> id <n> peer-id <n> ...` | a terminated session; with `access <index>` a bridged one |
| `bng_l2tp circuit [del] local <addr> [peer <prefix>]... ` | the circuit add and delete |
| `bng_l2tp group <name> [backup\|active]` | the gate |
| `bng_l2tp send tunnel <index> \| session <index> hex <octets>` | hands a control message or a PPP frame to `bng-l2tp-cp-encap` as an inject would: the perf rig's way to see what that node writes |

The CLI does not hold the worker barrier a binapi handler does. It is
for a VPP that runs no workers or forwards nothing yet, as on the perf
rig.

## startup.conf

```
bng_l2tp { max-tunnels 4096 max-sessions 65536 }
```

Both bound the pools and size the lookup table. The defaults are the
values shown.
