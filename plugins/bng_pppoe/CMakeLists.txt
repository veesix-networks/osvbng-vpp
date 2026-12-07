# Copyright 2026 The osvbng Authors
# SPDX-License-Identifier: Apache-2.0

add_vpp_plugin(bng_pppoe
  SOURCES
  bng_pppoe.c
  bng_pppoe_api.c
  bng_pppoe_input.c
  bng_pppoe_encap.c
  bng_pppoe_encap6.c
  bng_pppoe_bridge.c
  bng_pppoe_echo.c

  API_FILES
  bng_pppoe.api
)
