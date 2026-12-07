# Copyright 2026 The osvbng Authors
# SPDX-License-Identifier: Apache-2.0

add_vpp_plugin(bng_qos
  SOURCES
  bng_qos.c
  bng_qos_sched.c
  bng_qos_port.c
  bng_qos_api.c

  API_FILES
  bng_qos_types.api
  bng_qos.api
)
