# Copyright 2026 The osvbng Authors
# SPDX-License-Identifier: Apache-2.0

add_vpp_plugin(bng_punt
  SOURCES
  bng_punt.c
  bng_punt_api.c
  bng_punt_shm.c
  bng_punt_egress.c
  bng_punt_shm_tx.c
  bng_punt_dhcp.c
  bng_punt_dhcp6.c
  bng_punt_pppoe_disc.c
  bng_punt_pppoe_sess.c

  API_FILES
  bng_punt.api
)
