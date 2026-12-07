# Copyright 2026 The osvbng Authors
# SPDX-License-Identifier: Apache-2.0

add_vpp_plugin(bng_ipoe
  SOURCES
  bng_ipoe.c
  bng_ipoe_api.c
  bng_ipoe_input.c
  bng_ipoe_input6.c
  bng_ipoe_encap.c
  bng_ipoe_encap6.c
  bng_ipoe_table6.c

  API_FILES
  bng_ipoe.api
)
