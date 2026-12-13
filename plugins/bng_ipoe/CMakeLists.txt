# Copyright 2026 The osvbng Authors
# SPDX-License-Identifier: Apache-2.0

# The packet path's files are first, so they are first in the library:
# where a node's loop lands against the cache lines and the 32 byte
# blocks of the decoded-instruction cache then depends on the node files
# alone, and a control plane file growing ahead of them cannot move
# them. With bng_ipoe.c first, the BFD change moved bng-ipoe-input's
# forward path by 6 clocks and bng-ipoe-encap4 by 4.5 the other way with
# no line of either path changed (docs/PERF.md, 2026-12-13).
add_vpp_plugin(bng_ipoe
  SOURCES
  bng_ipoe_input.c
  bng_ipoe_input6.c
  bng_ipoe_encap.c
  bng_ipoe_encap6.c
  bng_ipoe_table6.c
  bng_ipoe.c
  bng_ipoe_api.c
  bng_ipoe_bfd.c
  bng_ipoe_bfd_node.c

  API_FILES
  bng_ipoe.api
)
