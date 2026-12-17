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
# A release tag of VPP's never moves, so a tree that has it needs
# nothing from the network: fetching on every build made a rebuild of
# an unchanged pin fail whenever the build container could not reach
# GitHub. A tag the tree lacks (a pin moved to a new release) is
# fetched as before.
if ! git rev-parse -q --verify "refs/tags/$TAG" >/dev/null; then
  git fetch --tags --force origin
fi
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

# VPP versions its debs from the tag alone ("26.06-release"), whatever
# patches and plugins went in, so dpkg could not tell one osvbng
# dataplane from another. Each deb is repacked with the build's
# revision appended to its version and to the exact-version
# dependencies between the debs; VPP's own version string, which the
# binary reports, is untouched.
if [ -n "${OSVBNG_REVISION:-}" ]; then
  repack=$(mktemp -d)
  for deb in build-root/*.deb; do
    name=$(dpkg-deb -f "$deb" Package)
    old=$(dpkg-deb -f "$deb" Version)
    new="${old}+osvbng${OSVBNG_REVISION}"
    dpkg-deb -R "$deb" "$repack/$name"
    sed -i -e "s/^Version: .*/Version: ${new}/" \
      -e "/^Depends:/s/(= ${old})/(= ${new})/g" "$repack/$name/DEBIAN/control"
    dpkg-deb --root-owner-group -b "$repack/$name" \
      "/out/${name}_${new}_$(dpkg-deb -f "$deb" Architecture).deb" >/dev/null
  done
  rm -rf "$repack"
else
  cp build-root/*.deb /out/
fi

# The core this tree and these debs were built from (builder.sh
# core_id), written only once the build succeeded: in the tree for
# inner-dev.sh to check before it builds plugins against it, and beside
# the debs for whoever installs them to compare with the plugins it
# loads. The clean at the top removes the tree's copy, so a failed
# build leaves none.
if [ -n "${VPP_CORE:-}" ]; then
  echo "$VPP_CORE" >.osvbng-core
  echo "$VPP_CORE" >/out/vpp-core
fi
echo "== artifacts:"
ls -la /out/
ccache -s | head -6 || true
