/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * The one translation unit that instantiates the 24_8 bihash of the
 * IPv6 identity index (bng_ipoe.c instantiates the 8_8 one; a unit
 * holds one template).
 */

#include <vppinfra/bihash_24_8.h>
#include <vppinfra/bihash_template.c>
