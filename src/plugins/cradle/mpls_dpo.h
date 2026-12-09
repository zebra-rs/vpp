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

/*
 * A label of a bridge domain with another label under it.
 *
 * The entry of VPP for a label which is the last one hands the frame to
 * the bridge domain as what came in at an interface. A frame may come with
 * a second label, which says more of where it is from: the Ethernet
 * segment it came in at on the router which sent it over (RFC 7432 8.3),
 * or that a leaf of an E-Tree sent it (RFC 8317 4.2). The entry for the
 * label with others under it leads to an object of this plugin: the frame
 * comes in at the interface the bridge domain has for that second label,
 * which has the origin the label says, see relay.h. A second label nothing
 * is said of says nothing, and the frame comes in where one without it
 * does.
 */
typedef struct
{
  u32 label;
  u32 sw_if_index;
} cradle_mpls_l2_label_t;

typedef struct
{
  u32 sw_if_index; /* of a frame whose second label says nothing, ~0 for none */
  cradle_mpls_l2_label_t *labels;
} cradle_mpls_l2_t;

typedef struct
{
  cradle_mpls_ip_t *pool;
  dpo_type_t dpo_type;
  cradle_mpls_l2_t *l2; /* by the index of the bridge domain */
  dpo_type_t l2_dpo_type;
} cradle_mpls_dpo_main_t;

extern cradle_mpls_dpo_main_t cradle_mpls_dpo_main;

/* An object for the two tables. The packet which is popped keeps its TTL,
   or with is_uniform gets that of the label. The caller holds the one lock
   on the object, through dpo, and the workers are stopped. */
void cradle_mpls_ip_dpo_create (u32 fib_index4, u32 fib_index6, int is_uniform, dpo_id_t *dpo);

/* The object of a bridge domain, which is there with the bridge domain and
   has no locks. */
void cradle_mpls_l2_dpo_set (vlib_main_t *vm, u32 bd_index, dpo_id_t *dpo);

/* The interface the frames under a second label come in at, ~0 for the one
   of the frames whose second label says nothing: label 0 is that one. Stops
   the workers. */
void cradle_mpls_l2_set (vlib_main_t *vm, u32 bd_index, u32 label, u32 sw_if_index);
