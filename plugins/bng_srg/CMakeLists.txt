# Copyright 2026 The osvbng Authors
# SPDX-License-Identifier: Apache-2.0

add_vpp_plugin(bng_srg
  SOURCES
  bng_srg.c
  bng_srg_api.c
  bng_srg_arp.c
  bng_srg_nd.c
  bng_srg_ra.c
  bng_srg_announce.c
  bng_srg_local.c
  bng_srg_gate.c

  API_FILES
  bng_srg.api
)
