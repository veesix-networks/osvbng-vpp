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

## A line on a bond

Measured 2026-12-15 with `l2gw-baseline.sh`, main and the change back
to back on one box (osvbng #675). The feature's enable walks a bond's
members; the node itself is unchanged, and so are its rows.

| scenario (saturated, clk/pkt) | main | the change |
| - | - | - |
| up | 51.4 | 51.1 |
| down | 53.8 | 53.3 |
| transparent | 55.1 | 55.0 |
| held | 59.4 | 59.3 |
| other | 11.5 | 11.5 |
| backup | 39.1 | 39.0 |
| up-bond: the up scenario into a member of a two-member bond | - | 50.8, and bond-input 10.4 before it |
| down-bond: that line's frames back, out of the bond | - | 53.1, and the bond's transmit node 10.4 after it |

The absolute figures are higher than December 7th's on both builds,
so the box moved, not the node. `bond-input` and the bond's
transmit node are VPP's: about ten clocks each way is what any frame
pays to cross a bond, whatever is on it.
