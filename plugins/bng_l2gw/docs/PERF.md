# bng_l2gw: Clocks/Packet

`PERF_SCENARIO=l2gw-baseline.sh make vpp-perf`, release build, one
worker on the dev box, 300-byte frames from the packet generator,
which starts the device-input arc as a NIC driver does. Saturated
(256 frames a vector):

| Scenario | bng-l2gw-input clocks/pkt |
| --- | --- |
| up: a QinQ line, access to handoff, both tags rewritten in place | 39.3 |
| down: the same line, handoff to access | 40.8 |
| transparent: a static map's S-VLAN, the outer kept | 44.2 |
| held: an armed tuple with no line, the hold's drop | 43.1 |
| backup: the line's group backup here, dropped | 31.1 |
| other: an untagged frame on an interface with the feature, passed to ethernet-input | 7.0 |

Measured 2026-12-07 with vbng #634. The cost a frame no line claims
pays is one ethertype check; a line's frame pays up to two bihash
lookups, the group's state, a per-thread counter and the retag.
