# Copyright 2026 The osvbng Authors
# SPDX-License-Identifier: Apache-2.0

# The packet path's files are first, so they are first in the library:
# where a node's loop lands against the cache lines and the 32 byte
# blocks of the decoded-instruction cache then depends on the node files
# alone, and a control plane file growing ahead of them cannot move
# them. With bng_ipoe.c first, the BFD change moved bng-ipoe-input's
# forward path by 6 clocks and bng-ipoe-encap4 by 4.5 the other way with
# no line of either path changed (docs/PERF.md, 2026-12-13).
#
# That order does not help when a node file itself grows, so no branch is
# let across a 32 byte boundary either. Intel's microcode for the jump
# erratum of Skylake and its successors keeps such a branch out of the
# decoded-instruction cache, and which branches those are changes with
# every edit: one new test in bng-ipoe-input cost 4.7 clocks without
# this and 0.7 with it (docs/PERF.md, "A circuit of many lines").
if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64)$")
  add_compile_options(-mbranches-within-32B-boundaries)
endif()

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
