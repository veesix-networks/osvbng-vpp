#!/usr/bin/env bash
# Copyright 2026 The osvbng Authors
# SPDX-License-Identifier: Apache-2.0

# What CI can check without building VPP: every source file carries the
# Apache-2.0 header, every plugin directory name equals its
# add_vpp_plugin target, every plugin name carries the bng_ prefix or a
# bare product name from the ADR 0005 map, every message that reads is
# marked to run beside the workers, and nothing carries the characters
# the style rule bans.

set -euo pipefail
cd "$(dirname "$0")/.."

fail=0
while IFS= read -r f; do
  head -5 "$f" | grep -q 'SPDX-License-Identifier: Apache-2.0' || {
    echo "$f: missing Apache-2.0 SPDX header"; fail=1; }
done < <(git ls-files '*.c' '*.h' '*.sh' '*.api' 'CMakeLists.txt' 'Makefile' 'Dockerfile*' '*.def' '*.yaml' '*.yml' | grep -v '^LICENSE$')

for dir in plugins/*/; do
  name=$(basename "$dir")
  [ -f "$dir/CMakeLists.txt" ] || continue
  target=$(grep -o 'add_vpp_plugin([a-z0-9_]*' "$dir/CMakeLists.txt" | head -1 | sed 's/add_vpp_plugin(//')
  [ "$target" = "$name" ] || { echo "plugins/$name: add_vpp_plugin target is '$target'"; fail=1; }
  case "$name" in bng_*|cgnat|l2gw) ;; *) echo "plugins/$name: not a bng_ or product name (ADR 0005)"; fail=1 ;; esac
done

# No read holds a worker (plugins/CLAUDE.md): VPP holds every worker for a
# message that is not marked thread safe, so each of ours that reads is
# marked in its plugin's _api.c.
for api in plugins/*/*.api; do
  c="${api%.api}_api.c"
  [ -f "$c" ] || continue
  while IFS= read -r msg; do
    grep -qE "^ *_ \(${msg^^}\);?$" "$c" || {
      echo "$api: $msg reads and is not marked thread safe in $c: every worker would stop for it"; fail=1; }
  done < <(sed -nE 's/^ *((autoreply|autoendian) +)*define +([a-z0-9_]+(_dump|_get|_counters|_stats|_show)) *$/\3/p' "$api")
done

if grep -rn -P '[\x{2013}\x{2014}\x{2192}\x{2190}\x{2713}\x{2714}]|[\x{1F300}-\x{1FAFF}]' --include='*.md' --include='*.c' --include='*.h' --include='*.sh' --include='*.api' . 2>/dev/null | grep -v '^./LICENSE'; then
  echo "banned characters above (em dash, en dash, arrows, emoji)"
  fail=1
fi
exit $fail
