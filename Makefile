# Copyright 2026 The osvbng Authors
# SPDX-License-Identifier: Apache-2.0

.PHONY: vpp-build vpp-dev vpp-perf check

# Release: clean pinned tree, patch queue, every plugin, debs into dist/.
# The only artifact producer (ADR 0012).
vpp-build:
	./build/build.sh

# Incremental plugin loop in the same container; never produces
# release artifacts (build/dev.sh for the knobs).
vpp-dev:
	./build/dev.sh

# Clocks/Packet regression rig; plugin PRs paste before and after.
vpp-perf:
	./perf/run.sh

# Headers, plugin naming and style. CI never builds VPP; the build
# runs on the designated build host.
check:
	./scripts/check-repo.sh
