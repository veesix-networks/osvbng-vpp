# Copyright 2026 The osvbng Authors
# SPDX-License-Identifier: Apache-2.0

# The data path's functions start on a cache line and their loops on
# half of one, wherever the linker puts the objects. Without this the
# encap node cost 28 or 31 clocks a packet by what was linked ahead of
# it, main's own sources in another order included (docs/PERF.md,
# "Where the data path's code starts").
set_source_files_properties(
  bng_pppoe_input.c
  bng_pppoe_encap.c
  bng_pppoe_encap6.c
  bng_pppoe_bridge.c
  bng_pppoe_spread.c
  PROPERTIES COMPILE_OPTIONS "-falign-functions=64;-falign-loops=32"
)

add_vpp_plugin(bng_pppoe
  SOURCES
  bng_pppoe.c
  bng_pppoe_api.c
  bng_pppoe_input.c
  bng_pppoe_encap.c
  bng_pppoe_encap6.c
  bng_pppoe_bridge.c
  bng_pppoe_echo.c
  bng_pppoe_steer.c
  bng_pppoe_spread.c

  API_FILES
  bng_pppoe.api
)
