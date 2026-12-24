# bng_l2gw: API (bng_l2gw.api 1.0)

| Message | What it does |
| --- | --- |
| `bng_l2gw_capabilities_get` | The API version, and whether a trigger reaches the control plane (bng_punt loaded). |
| `bng_l2gw_line_add` | Add a line, or give the line keyed by the same access tuple its new shape. Refused: a VLAN out of 1 to 4094, a TPID other than 0x8100 or 0x88a8, a transparent line with two handoff tags or one tag over a range, a dynamic line with no handoff tag, a key another line holds. |
| `bng_l2gw_line_del` | Delete a line by its access tuple; absent succeeds. |
| `bng_l2gw_arm_add_del` | Arm (mode 1 DHCP, 2 packet) or disarm a range of outer VLANs; an add of an armed range is its new mode; a delete of what is not armed succeeds. |
| `bng_l2gw_group_set` | A group's state; the first set makes it. Active announces its lines with a client MAC. |
| `bng_l2gw_line_counters_dump` | Every line's counters, keyed as its add was: frames and bytes from the access side (up) and from the handoff side (down). With an access interface and the tags of a line's add, that line's alone (1.1). |

CLI: `bng_l2gw line ...`, `bng_l2gw arm ...`, `bng_l2gw group <name>
active|backup`, `show bng_l2gw` (the lines with their counters, the
armings).

Errors counted by `bng-l2gw-input` and `bng-l2gw-input-handed`: switched, backup, punted, held,
not_trigger, shape, no_punt.
