/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/* The 16_8 bihash unit: bihash_template.c instantiates the template
 * last defined, so each width has a unit of its own (cgnat.c is the
 * 8_8 one; bng_ipoe_table6.c is the precedent). */

#include <vppinfra/bihash_16_8.h>
#include <vppinfra/bihash_template.c>
