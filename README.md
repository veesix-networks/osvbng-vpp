# osvbng-vpp

The osvbng dataplane: VPP built from the pinned upstream tag with the
patch queue in `patches/` applied in order, then the `bng_` plugin
suite in `plugins/` built against that exact tree. One pipeline, one
versioned artifact set (ADR 0012). Consumed by veesix-networks/osvbng as
the `vpp/` submodule; design memory is the `context/` submodule
(osvbng-context), whose ADRs govern this repo.

Licensed under the Apache License 2.0 from the first commit (ADR
0020). Split from osvbng's `up/vpp` with its history (ADR 0025).

## Build

- Pin: VPP v26.06. A bump is a PR that lists the disposition of every
  patch (ADR 0012).
- Patch format: `patches/NNNN-short-name.patch`, applied in lexical
  order with `git apply`. Every patch carries a header block:

```
Problem: <one sentence, what breaks without this>
Upstream: <gerrit/issue link, or "not submitted" with why>
Upstream-Status: submitted | merged-in-<version> | local-only
```

- Upstream first: if it can go to fd.io, it goes to fd.io; local-only
  needs a stated reason.
- A change to DPDK itself is a patch in this queue that adds a file
  under `build/external/patches/dpdk_<version>/`, where VPP's external
  build applies it to the DPDK it builds (0008 is the first). A VPP
  bump that moves the DPDK version moves the file with it.
- `make vpp-build`: release path. Builder image with baked deps,
  persistent source and ccache volumes, tree cleaned, patch queue
  applied, plugins glued in, debs into `dist/`. Runs on the designated
  build host, never in CI. The only path that produces
  artifacts.
- `make vpp-dev`: iteration loop. Same image, same volumes, same
  patched tree, no clean, no artifacts; cmake regenerates only when
  the plugin set changes and ninja rebuilds what changed.
  `VPP_DEV_BUILD=debug` for an ASSERT-enabled tree (release is the
  default and the only build perf numbers may come from);
  `VPP_DEV_TARGET=<ninja target>` for one plugin.
- The two builds write one tree in one volume, so they run one at a
  time: both use the container name `osvbng-vpp-build`, a second build
  is refused while the first runs, and the container is removed when
  the script that started it exits, however it exits.
- `make vpp-perf`: the Clocks/Packet rig (`perf/README.md`). Plugin
  PRs paste before and after. It drives the real osvbng-up agent as the
  ring drainer: `OSVBNG_UP_BIN` names a prebuilt binary, otherwise it is
  built from the osvbng checkout at `OSVBNG_SRC` (default `../osvbng`).
- `make check`: what CI runs. Headers, plugin naming and style; no
  VPP build.

## Plugins

- Names follow ADR 0005: `bng_` for subscriber-BNG and platform
  plugins, bare product names (`cgnat`, `l2gw`) for services sold
  standalone. A plugin directory name equals its `add_vpp_plugin`
  target.
- Every plugin passes the performance review bar
  (`context/research/vpp-dataplane-performance.md`) and the coding
  guide (`plugins/CLAUDE.md`) before it merges. Plugins arrive from
  v0 (the `v0` branch) one at a time, rewritten where they do not meet the bar;
  nothing is copied across unreviewed.
- In the tree: `bng_punt` (the punt service), `bng_srg` (resilience
  groups), `bng_pppoe` (PPPoE sessions with the echo offload, ADR
  0034), `bng_ipoe` (IPoE sessions with counters and the anti-spoof
  filter, ADR 0036), `bng_qos` (the per-subscriber policers and
  schedulers the session plugins share, ADR 0060), `bng_l2tp` (L2TPv2
  tunnels and sessions for a LAC and an LNS, ADR 0079) and `cgnat`,
  each with its `docs/`. Further plugins arrive one at a time, each
  from its research note and ADR in osvbng-context.
- Both builds symlink each plugin into `src/plugins/`, where VPP's own
  glob picks it up, so plugins compile against the exact patched tree
  they run on and never need an out-of-tree build.

## Layout

```
build/     containerized build pipeline (builder image, release and dev drivers)
patches/   VPP patch queue
plugins/   one directory per plugin, plus the coding guide
perf/      Clocks/Packet regression rig
scripts/   repo checks
dist/      release debs (untracked)
```
