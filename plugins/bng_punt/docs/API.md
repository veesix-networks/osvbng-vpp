# bng_punt interfaces

Three surfaces: the binapi the UP driver programs, the shared memory
protocol it then attaches to, and the CLI for humans.

## Binapi

| Message | Purpose |
| --- | --- |
| `bng_punt_capabilities_get` | what this plugin supports and where its region lives; ask before attaching |
| `bng_punt_enable_disable` | punt one protocol on one interface |
| `bng_punt_policer_configure` | aggregate rate and per-thread burst for one protocol |
| `bng_punt_stats_dump` | per-protocol counters, summed across threads |
| `bng_punt_registration_dump` | which (interface, protocol) pairs are enabled |

The capability query exists so no CP or driver has to assume anything
about the punt transport. It returns the protocol version, the
supported-protocol bitmap, the ring geometry and both paths, so a driver
built against a different plugin version fails loudly on version rather
than misreading descriptors. From 1.1 it carries `api_version`.

Every message is idempotent. `bng_punt_enable_disable` sets the
interface's state for the protocol: an enable of an enabled interface
and a disable of one never enabled change nothing. The receive route
an enable implies (the all-ones broadcast for DHCPv4, ff02::1:2 for
DHCPv6) is held once per enabled interface in that interface's table
and removed with the last; before 1.1 every call counted, so a
repeated enable kept the route past the last disable and a stray
disable could remove another interface's.

From 1.2 `bng_punt_enable_disable` refuses L2TP and PPP with
`VNET_API_ERROR_UNSUPPORTED`: neither is enabled per interface (see
"Arrivals inside a tunnel" in ARCHITECTURE.md). Both keep their
policer and their counters.

## Punt protocol numbering

The plugin enum is dense and independent of the CPRi contract enum; the
driver maps between them at its edge, which is the whole point of the
boundary. Both ends of this table must move together.

| bng_punt | CPRi `Protocol` (api/proto/osvbng/cpri/v1) |
| --- | --- |
| 0 DHCPv4 | `PROTOCOL_DHCPV4` |
| 1 DHCPv6 | `PROTOCOL_DHCPV6` |
| 2 PPPoE discovery | `PROTOCOL_PPPOE_DISCOVERY` |
| 3 PPPoE session | `PROTOCOL_PPPOE_SESSION` |
| 4 L2TP | `PROTOCOL_L2TP` |
| 5 L2GW trigger | `PROTOCOL_TRIGGER` |
| 6 PPP | `PROTOCOL_PPP` |
| 7 ND RS | `PROTOCOL_ND_RS` |

There is no ARP in either enum, on purpose, and no IPv6 ND message is
handed over to be answered: bng_srg answers them on the box. From 1.3
a copy of a Router Solicitation from a link-local source is punted on
an interface enabled for protocol 7, as what starts a session (osvbng
ADR 0105). bng_srg sends the copy through `bng-punt-shm-tx`, which
drops it where the interface is not enabled, and still answers the
solicitation itself.

## Shared memory protocol

Defined by `bng_punt_shared.h`, version 5. The region starts with a
header giving every other offset, so the driver derives geometry rather
than hardcoding it:

```
header (64B)
punt ring 0 header (64B) + punt ring 0 descriptors
punt ring 1 ...                     one ring per VPP thread
egress ring header (64B) + egress descriptors
punt data slots      n_punt_rings * punt_ring_size * slot_size
egress data slots    egress_ring_size * slot_size
```

Data slots are 1:1 with descriptors, so a slot cannot be recycled while
its descriptor is still in flight.

An egress descriptor carries `flags`. Without flags the slot holds an
Ethernet frame transmitted out `sw_if_index`. With
`BNG_PUNT_EGRESS_F_ROUTE` (version 2; version 1 had the half-word
reserved and is refused) the slot holds an IPv4 or IPv6 packet, told
apart by the version nibble, and `sw_if_index` is a table id in that
family: the packet is looked up in that table and forwarded by the
FIB, which is how a control plane sends a
unicast toward a server it reaches through this dataplane (a DHCP
relay's forward, sourced from an address the dataplane holds). A
table the dataplane does not hold is dropped and counted
(`bad-table` in `show bng_punt`). The buffer enters `ip4-lookup` with
local0 as its receive interface, because the lookup reads the receive
interface's table before it honours the transmit override.

With `BNG_PUNT_EGRESS_F_L2TP_TUNNEL` or `BNG_PUNT_EGRESS_F_L2TP_SESSION`
(version 3) `sw_if_index` is the index bng_l2tp returned for a tunnel
or a session, and the slot holds a control message from its L2TP
header or a PPP frame from its protocol field: bng_l2tp builds the
outer headers. Without bng_l2tp such an inject is dropped and counted.

The driver side of this protocol is `internal/dataplane/vpp` in this
repo; its tests implement the producer half independently from this
document, so the two implementations check each other.

Attach sequence:

1. read the capability message for the paths and the version;
2. connect to the event socket; VPP sends the punt and egress eventfds
   over `SCM_RIGHTS` (fds, not names, so a VPP restart invalidates a
   stale driver rather than silently sharing a dead region);
3. `mmap` the region, check magic and version;
4. read every punt ring on a punt eventfd wakeup, write the egress ring
   and signal the egress eventfd.

Punt descriptors carry `sw_if_index`, length, protocol and a timestamp.
They deliberately carry no VLAN fields: the frame starts at its
Ethernet header with its tags intact, so the driver reads the tags from
the frame and cannot disagree with it.

From version 5 a descriptor is 32 octets and carries a class, what the
message is to the exchange it belongs to, read from its message type by
the node that punts it:

| Class | Messages |
| --- | --- |
| 0 continuing | DHCPREQUEST and every DHCPv4 type not below, DHCPv6 Request, Renew, Rebind and every type not below, PADR, a PPPoE session's PPP, PPP inside an L2TP session, the control of a held tunnel, anything unreadable |
| 1 new | DHCPDISCOVER, DHCPv6 Solicit, PADI, an L2TP message that matched a circuit and no tunnel, a data trigger |
| 2 ending | DHCPRELEASE, DHCPDECLINE, DHCPv6 Release and Decline, PADT |

A DHCPv6 Relay-forward has the class of the message it relays, one
level deep. The policer uses the class (ARCHITECTURE.md, Policing), and
a consumer that drops under pressure should drop in the same order: new
first, ending last.

From version 3 a descriptor also carries a kind and a handle, in the
two fields version 2 reserved as zero. Kind 0 is the arrival on an
interface described above. The other kinds are arrivals inside a
tunnel, where the handle is the punting plugin's index of the object:

| Kind | Handle | Protocol | Data starts at |
| --- | --- | --- | --- |
| 1 L2TP tunnel | bng_l2tp's tunnel index | L2TP | a `bng_punt_l2tp_peer_t`, then the L2TP header |
| 2 L2TP session | its session index | PPP | the PPP protocol field |
| 3 L2TP circuit | its circuit index | L2TP | a `bng_punt_l2tp_peer_t`, then the L2TP header |

Every L2TP control message has the sender's address and port in front
of it, 20 octets. Kind 3 is a message with tunnel id zero: no tunnel
exists yet to say who sent it. Kind 1 carries the same from version 4
(version 3 started at the L2TP header): a tunnel's peer may answer
from a port other than 1701 (rfc2661 8.1), a tunnel whose peer port is
not yet programmed accepts its peer's address on any port, and the
port on the message is how a control plane learns it. A handle names
nothing outside this VPP; the driver resolves it to the object it
programmed and drops what it cannot resolve.

Both directions coalesce wakeups through `interrupt_pending`: a producer
only writes the eventfd when it flips the flag from 0 to 1.

## CLI

```
bng_punt [enable|disable] <interface> protocol <protocol>
bng_punt policer protocol <protocol> [rate <pps>] [burst <packets>]
show bng_punt stats
show bng_punt interfaces
show bng_punt shm
```

## startup.conf

```
bng_punt {
  shm-path /dev/shm/osvbng-punt
  event-socket /run/vpp/bng-punt.evt
  punt-ring-size 4096
  egress-ring-size 4096
  slot-size 2048
}
```

Ring sizes must be powers of 2. Defaults are the values shown.
