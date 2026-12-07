# Copyright 2026 The osvbng Authors
# SPDX-License-Identifier: Apache-2.0

add_vpp_plugin(bng_l2gw
  SOURCES
  bng_l2gw.c
  bng_l2gw_api.c
  bng_l2gw_cli.c
  bng_l2gw_node.c

  MULTIARCH_SOURCES
  bng_l2gw_node.c

  API_FILES
  bng_l2gw.api
)
