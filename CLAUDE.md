# osvbng-vpp - working notes for Claude

The osvbng dataplane: every VPP plugin and the containerized VPP build,
one repo, one versioned artifact set. Consumed by osvbng as the `vpp/`
submodule. Architecture decisions live in the `context/` submodule
(osvbng-context); read osvbng's CLAUDE.md foundational rules 1 to 11
before the first change here, and cite ADRs by number when a decision
governs the code you touch. `plugins/CLAUDE.md` is the plugin coding
guide and `context/research/vpp-dataplane-performance.md` is the
review bar; both govern every plugin PR.

## Repo rules

- License is Apache-2.0 (ADR 0085). Every new file gets the two-line
  SPDX header (copy from any file here). Never v0's GPL header and
  never the osvbng tree's AGPL header: GPL and AGPL code is rewritten
  fresh here, not copied in.
- Plugin names, .api files, message prefixes, C symbols and vppctl
  commands carry the `bng_` prefix or a bare product name per ADR
  0005; a plugin's directory name equals its add_vpp_plugin target.
  `make check` enforces both.
- Conventional Commits, title only, imperative, no attribution
  trailers of any kind, and signed off (`git commit -s`): the PR gate
  fails a commit without its author's Signed-off-by
  (scripts/dco-check.sh). PRs are written for a public reader (ADR 0085).
- Every pull request says whether an LLM was used, in the template's
  "LLM use" section, with the author's statement that they understand
  the problem and directed the decisions behind the change (ADR 0122); the PR gate refuses a description
  without it, a maintainer's included. Work starts from an issue in
  osvbng, or one here when nothing in osvbng needs it.
- Comments are for what code cannot say: the invariant, the why, the
  constraint, the ADR or RFC section that governs. Never narrate a
  line. Plain ASCII, no em dashes, no emoji.
- Protocol behavior is written with the spec text open, never from
  memory, and each behavioral branch cites its section. The corpus is
  in the context submodule.
- Nothing enters from v0 (this repository's `v0` branch) or any v0
  plugin repo without the
  review bar and the guide, and never the four external GPL
  contributions named in osvbng's CLAUDE.md.
- Find the root cause; never tune past a symptom (osvbng's CLAUDE.md,
  rule 14). A timer, a retry, a wider tolerance or a sleep is never
  the answer to behaviour that is not understood: when something is
  slow, flaps or passes only some of the time, find the event that
  caused it from timestamped evidence of the component that did it,
  down to the line of code or the protocol rule, and remove that
  cause. An unstable test is a defect report about the product until
  proven otherwise. What is not yet understood is said so.
- Timers are the operator's (osvbng's CLAUDE.md, rule 15). The product
  never times failover or the subscriber dataplane with a timer of its
  own: the only timers on a failover or recovery path are the protocol
  timers the operator configured, and everything the product does
  there is started by the event that makes it possible. No hold time,
  settle delay, backoff, debounce or poll interval chosen in code
  decides when something recovers; where an event is missing, the
  work is to get the event. Tuning a timer is never a fix.

## Build

- `make vpp-build`: release path, the only artifact producer.
- `make vpp-dev`: iteration loop, seconds per edit; `VPP_DEV_BUILD`,
  `VPP_DEV_TARGET` knobs.
- `make vpp-perf`: Clocks/Packet rig; same-box relative numbers only.
- Rig scripts own their containers: named, cleaned on any exit. Never
  `exec docker run` from a rig script and never leave a privileged VPP
  container to a killed client.
- The build never uses a host toolchain; edit on the host, build in
  the container. A plugin .so change needs a VPP restart.
- Builds run on the designated build host. CI runs `make check` only,
  on the project's own runner; no job runs on a GitHub-hosted runner.
  Before this repo is published its CI leaves that runner: a
  self-hosted runner on a public repository runs strangers' code.

## Working with osvbng

- A plugin API change is versioned and capability-advertised (every
  .api has a capability query). osvbng regenerates its bindings from
  this repo's build artifacts and moves its submodule pin in its own
  PR after the change merges here.
- The shared-memory punt protocol carries a magic and a version; a
  consumer refuses a version it was not built for. Changing it is a
  version bump, never an in-place edit.
