/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Kunihiro Ishiguro
 */

/*
 * EVPN E-Tree (RFC 8317): the ports of a bridge domain are roots or leaves,
 * and a frame of a leaf reaches no leaf. A port is a root unless the client
 * says that it is a leaf.
 *
 * A frame is from a leaf by where it came in, the origin of relay.h:
 *
 *  - at a leaf port of this router,
 *  - under the label this router gave for its leaves, beneath the label of
 *    the bridge domain: another router puts it on what its leaves sent and
 *    is flooded (MPLS, RFC 8317 4.2),
 *  - to a SID of this router with what it gave for its leaves as the
 *    argument, in the same way (SRv6, RFC 8986 4.12 and RFC 9819),
 *  - at the tunnel of a VTEP all of whose ports in the bridge domain are
 *    leaves, which the client names (VXLAN, where a frame has nothing
 *    which says more).
 *
 * Where such a frame does not go:
 *
 *  - Out of a leaf port. VPP has features on the output of an interface of
 *    a bridge domain, and one of the plugin is put on a leaf port: it drops
 *    what is from a leaf, whichever way the frame came to the port.
 *  - To an address which the client said is of a leaf of another router. It
 *    is in the L2 FIB at a relay which stands before what the address is
 *    behind, the filter, and sends on what no leaf sent.
 *  - Flooded to a router as what a root sent. The slots which flood to it
 *    have a gate for that, see l2.h: the frames of the leaves go by a slot
 *    of their own, with the label the other router gave for its leaves, or
 *    not at all if that router has leaves alone or cannot be told.
 */

#pragma once

#include <cradle/l2.h>

/* A port the client said is a leaf, by its name: it may be said before the
   port is there. */
typedef struct
{
  u8 *name; /* a c-string */
  u16 epoch;
} cradle_etree_leaf_t;

/* A VTEP which has leaves alone in a bridge domain. */
typedef struct
{
  u32 bd_id;
  ip46_address_t addr;
} cradle_etree_leaf_only_key_t;

/* A router whose slots carry what the roots sent and nothing else: its
   address and the label of the slot. */
typedef struct
{
  ip46_address_t addr;
  u32 label;
} cradle_etree_root_only_key_t;

/* A relay which stands before an interface and sends on to it what no leaf
   sent. One for an interface, for as many addresses as are behind it. */
typedef struct
{
  u32 target;
  u32 relay;
  u32 n_refs;
} cradle_etree_filter_t;

typedef struct
{
  cradle_etree_leaf_t *leaves; /* pool */
  uword *leaf_by_port;	       /* by the name */
  u8 *port_is_leaf;	       /* by the index of the port: its interface has the feature */
  u32 n_leaf_ports;

  u32 leaf_label; /* MPLS: which this router gave for its leaves, 0 for none */
  u16 leaf_label_epoch;
  /* SRv6: the argument of a SID which this router gave for its leaves, 0
     for none. The workers read it. */
  u32 leaf_arg;
  u16 leaf_arg_epoch;

  uword *leaf_only; /* by cradle_etree_leaf_only_key_t: the epoch */
  uword *root_only; /* by cradle_etree_root_only_key_t: the epoch */

  cradle_etree_filter_t *filters; /* pool */
  uword *filter_by_target;

  u64 n_roles;
  u64 n_remotes;
  u64 n_errors;
} cradle_etree_main_t;

extern cradle_etree_main_t cradle_etree_main;
extern vlib_node_registration_t cradle_etree_out_node;

/* The calls. Each sets the status of the request. */
void cradle_etree_set_role (vlib_main_t *vm, cradle_req_t *r);
void cradle_etree_set_leaf_label (vlib_main_t *vm, cradle_req_t *r);
void cradle_etree_set_leaf_arg (vlib_main_t *vm, cradle_req_t *r);
void cradle_etree_set_remote (vlib_main_t *vm, cradle_req_t *r);
void cradle_etree_set_root_only (vlib_main_t *vm, cradle_req_t *r);

int cradle_etree_port_is_leaf (const cradle_port_t *port);

/* A port is an interface of a bridge domain now, or is about to be one no
   more: is_valid says whether its interface is still the one of the port. */
void cradle_etree_port_joined (vlib_main_t *vm, cradle_port_t *port);
void cradle_etree_port_leaves (vlib_main_t *vm, cradle_port_t *port, int is_valid);

static inline u32
cradle_etree_leaf_label (void)
{
  return cradle_etree_main.leaf_label;
}

int cradle_etree_is_leaf_only (u32 bd_id, const ip46_address_t *addr);
int cradle_etree_is_root_only (const ip46_address_t *addr, u32 label);

/* The interface an address of a leaf is put in the L2 FIB with, in the
   place of the one it is behind: ~0 if VPP did not make it. It is there
   until it was put as often as it was gotten. */
u32 cradle_etree_filter_get (vlib_main_t *vm, u32 bd_index, u32 sw_if_index);
void cradle_etree_filter_put (vlib_main_t *vm, u32 sw_if_index);

int cradle_etree_is_empty (void);
void cradle_etree_flush (vlib_main_t *vm);
void cradle_etree_sweep (vlib_main_t *vm, u16 epoch);
void cradle_etree_epoch_restart (void);

/* 0, or -1 without memory */
int cradle_etree_add_stats (cradle_req_t *r);
void cradle_etree_show (vlib_main_t *vm);
