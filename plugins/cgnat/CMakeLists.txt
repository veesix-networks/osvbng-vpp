# Copyright 2026 The osvbng Authors
# SPDX-License-Identifier: Apache-2.0

add_vpp_plugin(cgnat
  SOURCES
  cgnat.c
  cgnat_api.c
  cgnat_mapping.c
  cgnat_in2out.c
  cgnat_out2in.c
  cgnat_table16.c

  API_FILES
  cgnat.api
)
