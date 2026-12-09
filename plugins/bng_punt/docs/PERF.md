# bng_punt Clocks/Packet baseline

Measured 2026-08-09 with `make vpp-perf` (method and validity limits:
perf/README.md). Release build, VPP v26.06, containerized main
thread on the dev workstation: numbers are same-box relative, never
absolute. This is the "before" for every future change to this plugin;
the import itself has no before, because v0's plugin predates the rig.

| scenario | paced 50kpps (clk/pkt, vec~1) | saturated (clk/pkt, vec=256) |
| - | - | - |
| not-enabled gate | 95.9 | 5.87 |
| policed storm (1000pps policer) | 151 | 34.8 |
| punting, driver draining | 2940 | 59.1 |

Context nodes at saturation for scale: ethernet-input 7.17,
ip4-input 11.4, ip4-udp-lookup 23.1.

Reading it:

- The not-enabled gate is the number every non-punted packet on a
  registered UDP port pays: 5.87 clocks under load, one bitmap load
  and a shift, amortized by the vector.
- The paced punting figure (2940) includes one eventfd write per tiny
  batch; at vector 256 the coalescing works and the whole punt path
  (policer pass, shm copy of a 300 byte frame, descriptor publish,
  wakeup) costs 59.1 blended with ring-full shed. Punt is control
  plane traffic: the paced case is the realistic one for volume, the
  saturated case proves overload sheds cheaply instead of collapsing.
- During the saturated punt run the Go driver sustained roughly
  4.5Mpps of drain (22.5M frames in the 5s window) while the plugin
  shed the excess without ever blocking the graph (ADR 0010).
- Memory: main heap flat across scenarios, buffer pool fully cached at
  rest, no per-packet allocation on any punt path.

## The message class (shared memory version 5, osvbng ADR 0099)

Measured 2026-12-09 with `make vpp-perf` on the mlx5 host, the commit
before and this one, the work volume rebuilt between. Same box, so the
two columns compare with each other and not with the table above.

| scenario | before, paced / saturated | after, paced / saturated |
| - | - | - |
| not-enabled gate | 126 / 8.94 | 127 / 6.69 |
| policed storm (1000pps policer) | 248 / 41.1 | 302 / 58.3 |
| punting, unlimited policer | 150 / 40.4 | 175 / 55.7 |

Reading it:

- The gate is untouched: a frame on an interface without the punt
  enabled is dropped before anything reads its class.
- A frame that reaches the policer costs about 17 clocks more at
  saturation. That is the class: DHCPv4's message type is option 53,
  240 octets into the BOOTP message, so reading it touches a part of
  the frame nothing on this path read before. The policer cannot
  choose what to drop without it, and the control plane's queues use
  it after. A storm is still turned away at over 7 Mpps on one thread.
  DHCPv6 and PPPoE read one octet at the head of the message and were
  not measured apart.
- The third scenario measured the ring-full path in both columns, not
  the punt: on this host the rig's agent did not attach (`driver: not
  attached`), in the run before the change as in the run after. The
  agent has waited for a control plane before it starts its dataplane
  since the rig was written, and the rig gives it none. The two columns
  still compare; the row is not the cost of a punt.
- Memory: unchanged, nothing is allocated per packet.
