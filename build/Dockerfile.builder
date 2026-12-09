# Copyright 2026 The osvbng Authors
# SPDX-License-Identifier: Apache-2.0

# ADR 0012 build image: VPP build dependencies baked at the pinned tag
# so runtime builds never apt-install. Rebuild this image only on a
# VPP version bump (v0 lesson: dependency layers changing under you is
# how ABI surprises happen).
#
# The base is the distro the artifacts install on, Debian 13: the UP
# image and a host installed from the packages run the same debs. Debs
# built against another distro's glibc and library names fail there
# with unmet dependencies. A change of base is a new image tag and new
# volumes (builder.sh), never the old ones rebuilt in place.

FROM debian:13
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    git make sudo curl ca-certificates ccache python3 xz-utils \
    && rm -rf /var/lib/apt/lists/*

ARG VPP_TAG=v26.06
RUN git clone --depth 1 --branch ${VPP_TAG} https://github.com/FDio/vpp.git /tmp/vpp \
    && cd /tmp/vpp \
    && UNATTENDED=yes make install-dep \
    && rm -rf /tmp/vpp /var/lib/apt/lists/*

ENV CCACHE_DIR=/ccache
WORKDIR /work
