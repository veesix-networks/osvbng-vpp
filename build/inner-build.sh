#!/bin/bash
# Copyright 2026 The osvbng Authors
# SPDX-License-Identifier: Apache-2.0

# Runs INSIDE the builder container (ADR 0012): fetch the pin, apply
# the patch queue in order, glue the plugin suite into the tree and
# build VPP debs into /out, so the dataplane and its plugins ship as
# one versioned artifact set. The tree is
# cleaned before every build (v0 lesson: never trust incremental
# dataplane builds); ccache keeps that honest without being slow.

set -euo pipefail

TAG="${VPP_TAG:-v26.06}"
cd /work

if [ ! -d vpp/.git ]; then
  git clone https://github.com/FDio/vpp.git vpp
fi
cd vpp
git fetch --tags --force origin
git checkout -f "$TAG"
git clean -fdx

shopt -s nullglob
patches=(/patches/*.patch)
if [ ${#patches[@]} -gt 0 ]; then
  for p in "${patches[@]}"; do
    echo "applying $(basename "$p")"
    git apply --verbose "$p"
  done
else
  echo "patch queue empty"
fi

bash /glue-plugins.sh

# The builder image bakes the build dependencies at the pinned tag
# (Dockerfile.builder), so the stamp VPP's build targets expect is a
# statement of fact here, as in inner-dev.sh, not an apt run: a release
# build that ran `make install-dep` reached for archive.ubuntu.com every
# time and sat in `apt-get update` for 25 minutes on 2026-11-23 (the
# same hang tests/build-images.sh bounds). The clean above removed the
# stamp with the rest of build-root.
mkdir -p build-root && touch build-root/.deps.ok
make pkg-deb

mkdir -p /out
rm -f /out/*.deb
cp build-root/*.deb /out/
echo "== artifacts:"
ls -la /out/
ccache -s | head -6 || true
