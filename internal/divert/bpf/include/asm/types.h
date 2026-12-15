/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* Copyright The berth Authors. */

/* Architecture-independent stand-in for <asm/types.h>, so the BPF object
 * builds with only the generic kernel UAPI headers (no multiarch include
 * directory). */
#include <asm-generic/types.h>
