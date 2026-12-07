#!/usr/bin/env bash
# Copyright 2026 The osvbng Authors
# SPDX-License-Identifier: Apache-2.0

# Host driver for the Clocks/Packet rig (PERF_SCENARIO picks the
# scenario script, punt-baseline.sh by default): release VPP from the ADR 0012
# work volume, VPP's own packet generator as the load source, and the
# real osvbng-up driver attached as the punt ring drainer. Import PRs run
# this before and after and paste the table
# (vpp-dataplane-performance.md, import review item 7).
#
# The numbers are per-node clocks from `show runtime` on THIS machine,
# inside a container, main thread only: compare runs on the same box,
# never across boxes, and never against the doc's bare-metal figures.

set -euo pipefail
cd "$(dirname "$0")/.."
source build/builder.sh

ensure_builder

# The driver binary doubles as the ring drainer; static so the builder
# image needs no Go. The agent lives in the osvbng repo, which consumes
# this one as a submodule: OSVBNG_UP_BIN names a prebuilt binary,
# otherwise it is built from the osvbng checkout at OSVBNG_SRC.
if [ -n "${OSVBNG_UP_BIN:-}" ]; then
  cp "$OSVBNG_UP_BIN" perf/.osvbng-up
else
  OSVBNG_SRC="${OSVBNG_SRC:-../osvbng}"
  [ -f "$OSVBNG_SRC/go.mod" ] || {
    echo "no osvbng checkout at $OSVBNG_SRC: set OSVBNG_SRC or OSVBNG_UP_BIN" >&2
    exit 1
  }
  (cd "$OSVBNG_SRC" && CGO_ENABLED=0 go build -o "$OLDPWD/perf/.osvbng-up" ./cmd/osvbng-up)
fi

# Named container, removed on ANY exit of this script. Killing the
# docker CLIENT (timeout, ctrl-c) does not kill the container, and a
# leaked privileged VPP spins a core forever: this exact leak drove
# the dev box to load 300 on 2026-08-09. Never exec docker run from a
# rig script; keep the shell alive to own the cleanup.
SCENARIO=${PERF_SCENARIO:-punt-baseline.sh}
NAME=osvbng-perf-${SCENARIO%%-*}
cleanup() {
  docker rm -f "$NAME" >/dev/null 2>&1 || true
  rm -f perf/.osvbng-up
}
trap cleanup EXIT INT TERM
docker rm -f "$NAME" >/dev/null 2>&1 || true

# WORKERS and MEASURE_SECONDS reach the scenario (ipoe-qos-baseline.sh
# runs its handoff cases on WORKERS workers; 0, the main thread alone).
docker run --rm --name "$NAME" --privileged \
  -e WORKERS="${WORKERS:-0}" \
  -e WORKER_CORES="${WORKER_CORES:-}" \
  -e CROSS_WORKERS="${CROSS_WORKERS:-}" \
  -e MEASURE_SECONDS="${MEASURE_SECONDS:-5}" \
  -e SESSIONS_MANY="${SESSIONS_MANY:-}" \
  -e SESSIONS_FIRST="${SESSIONS_FIRST:-}" \
  -e MAIN_HEAP="${MAIN_HEAP:-}" \
  -e HANDOFF_PPS="${HANDOFF_PPS:-}" \
  -e HANDOFF_SENDERS="${HANDOFF_SENDERS:-}" \
  -e VPP_BUILD_DIR="${VPP_BUILD_DIR:-}" \
  -v "$WORK_VOL":/work \
  -v "$PWD/perf":/perf \
  "$IMG" bash "/perf/$SCENARIO"
