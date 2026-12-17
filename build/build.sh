#!/usr/bin/env bash
# Copyright 2026 The osvbng Authors
# SPDX-License-Identifier: Apache-2.0

# Host driver for the ADR 0012 VPP build: builds the builder image if
# missing, then runs the containerized build with persistent source
# and ccache volumes. Host-agnostic: any docker host with ~50G free
# runs this identically (currently Brandon's workstation, per the
# ADR 0012 amendment). This is the ONLY path that produces release
# artifacts; the dev loop (dev.sh) never writes to dist/.

set -euo pipefail
cd "$(dirname "$0")/.."
source build/builder.sh

ensure_builder
mkdir -p dist

run_build \
  -e VPP_TAG="$TAG" \
  -e OSVBNG_REVISION="$(build_revision)" \
  -e VPP_CORE="$(core_id)" \
  -v "$WORK_VOL":/work \
  -v "$CCACHE_VOL":/ccache \
  -v "$PWD/patches":/patches:ro \
  -v "$PWD/plugins":/plugins:ro \
  -v "$PWD/dist":/out \
  -v "$PWD/build/inner-build.sh":/inner-build.sh:ro \
  -v "$PWD/build/glue-plugins.sh":/glue-plugins.sh:ro \
  "$IMG" bash /inner-build.sh
