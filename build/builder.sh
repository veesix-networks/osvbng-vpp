#!/usr/bin/env bash
# Copyright 2026 The osvbng Authors
# SPDX-License-Identifier: Apache-2.0

# Shared plumbing for the ADR 0012 build container. Sourced by build.sh
# (release artifacts) and dev.sh (incremental loop) so both always use
# the same image and the same volumes: a dev build that ran somewhere
# other than the release build's tree would be worthless as a check.

TAG="${VPP_TAG:-v26.06}"
# The base distribution is part of every name: a tree or a ccache made
# on one base is never reused on another (Dockerfile.builder).
BASE=debian13
IMG="osvbng-vpp-builder:${TAG}-${BASE}"
WORK_VOL=osvbng-vpp-work-${BASE}
CCACHE_VOL=osvbng-vpp-ccache-${BASE}

# The osvbng part of the debs' version: when the dataplane's inputs
# last changed (the patch queue, the plugins, the build itself) and at
# which commit, in UTC so it sorts. Two builds of the same inputs carry
# the same version, and dpkg sees a changed dataplane as newer. Empty
# outside a git checkout, where inner-build.sh leaves VPP's version as
# it is.
build_revision() {
  TZ=UTC git log -1 --date=format-local:%Y%m%d%H%M --format=%cd.%h -- patches plugins build 2>/dev/null || true
}

# Names VPP's own tree as the plugins see it: the tag and the patch
# queue, nothing else. A plugin built against one core and loaded into
# a VPP of another can fail in ways no error names, so the release
# build records it beside the tree and the debs, and the dev loop,
# which never re-applies patches, refuses to build against a tree
# whose core has since changed. The plugins are not part of it:
# rebuilding them is the dev loop's whole job.
core_id() {
  { echo "$TAG"; cat patches/*.patch 2>/dev/null; } | sha256sum | cut -c1-16
}

ensure_builder() {
  if ! docker image inspect "$IMG" >/dev/null 2>&1; then
    docker build -t "$IMG" --build-arg VPP_TAG="$TAG" \
      -f build/Dockerfile.builder build
  fi
  docker volume create "$WORK_VOL" >/dev/null
  docker volume create "$CCACHE_VOL" >/dev/null
}

# Runs one build container and owns it. The release build and the dev
# loop write the same tree in the same volume, so they share one
# container name: a second build is refused by that name instead of
# cleaning or reconfiguring the tree under the first. The container is
# removed on any exit of the calling script. Killing the docker client
# alone (a timeout, a cancelled job) does not stop a container, which
# is why the client runs in the background: a trap only fires once the
# shell is no longer waiting on a foreground child.
BUILD_NAME=osvbng-vpp-build

run_build() {
  # The trap removes by id, after the name is ours: removing by name
  # after a refused create would stop the build that holds it.
  if ! BUILD_ID=$(docker create --rm --name "$BUILD_NAME" "$@"); then
    echo "a VPP build may already be running on $WORK_VOL (container $BUILD_NAME)" >&2
    exit 1
  fi
  trap 'docker rm -f "$BUILD_ID" >/dev/null 2>&1 || true' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  docker start -a "$BUILD_ID" &
  wait $!
}
