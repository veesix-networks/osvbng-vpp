#!/bin/bash
# Copyright 2026 The osvbng Authors
# SPDX-License-Identifier: Apache-2.0

# Glues the osvbng plugin suite into the VPP source tree, INSIDE the
# builder container. VPP's src/plugins/CMakeLists.txt globs every
# subdirectory holding a CMakeLists.txt, so a symlink per plugin is the
# whole mechanism: no vendoring, no separate out-of-tree build, and the
# plugins compile against the exact patched tree they will run on
# (ADR 0012). Stale links are removed so a deleted plugin cannot linger
# in the persistent work volume.

set -euo pipefail

src=${1:-/plugins}
dst=${2:-/work/vpp/src/plugins}

for link in "$dst"/*; do
  [ -L "$link" ] || continue
  name=$(basename "$link")
  if [ ! -d "$src/$name" ]; then
    echo "unlinking stale plugin $name"
    rm -f "$link"
  fi
done

count=0
shopt -s nullglob
for dir in "$src"/*/; do
  name=$(basename "$dir")
  # A directory without CMakeLists.txt would be silently ignored by
  # VPP's glob, which reads as "my plugin did not build" later.
  if [ ! -f "$dir/CMakeLists.txt" ]; then
    echo "skipping $name: no CMakeLists.txt" >&2
    continue
  fi
  ln -sfn "$src/$name" "$dst/$name"
  count=$((count + 1))
done

echo "glued $count plugin(s) into $dst"
