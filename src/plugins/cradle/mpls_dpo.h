/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Kunihiro Ishiguro
 */

/*
 * A label which is popped and whose packet is then looked up in a table.
 *
 * An entry of the MPLS FIB of VPP for the last label of a stack says what
 * is under the label, IPv4 or IPv6, and VPP takes the packet for that. The
 * contract has one label for a table and both families: the label of a VRF
 * of an L3VPN is the usual case. So the entry of such a label leads to an
 * object of this plugin, which looks at the first four bits of the packet
 * and hands it to what VPP has for that family: the disposition, which
 * checks the header and sets its TTL, and the lookup in the table.
 */

#pragma once

#include <vnet/dpo/dpo.h>

typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  /* The disposition of VPP for IPv4 and for IPv6, with the lookup in the
     table behind it. */
  dpo_id_t child[2];
  u32 fib_index[2]; /* for show */
  u32 locks;
  u8 is_uniform;
} cradle_mpls_ip_t;

typedef struct
{
  cradle_mpls_ip_t *pool;
  dpo_type_t dpo_type;
} cradle_mpls_dpo_main_t;

extern cradle_mpls_dpo_main_t cradle_mpls_dpo_main;

/* An object for the two tables. The packet which is popped keeps its TTL,
   or with is_uniform gets that of the label. The caller holds the one lock
   on the object, through dpo, and the workers are stopped. */
void cradle_mpls_ip_dpo_create (u32 fib_index4, u32 fib_index6, int is_uniform, dpo_id_t *dpo);
