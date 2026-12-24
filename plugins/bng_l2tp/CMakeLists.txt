# Copyright 2026 The osvbng Authors
# SPDX-License-Identifier: Apache-2.0

add_vpp_plugin(bng_l2tp
  SOURCES
  bng_l2tp.c
  bng_l2tp_api.c
  bng_l2tp_cli.c
  bng_l2tp_input.c
  bng_l2tp_encap.c
  bng_l2tp_bridge.c
  bng_l2tp_cp.c
  bng_l2tp_echo.c
  bng_l2tp_spread.c

  # The packet path's node functions, one build per CPU variant with the
  # one that fits picked at startup, as VPP builds its own.
  MULTIARCH_SOURCES
  bng_l2tp_input.c
  bng_l2tp_encap.c
  bng_l2tp_bridge.c
  bng_l2tp_cp.c
  bng_l2tp_spread.c

  API_FILES
  bng_l2tp.api
)
