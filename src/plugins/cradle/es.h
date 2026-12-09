/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Kunihiro Ishiguro
 */

/* The Ethernet segments of EVPN multihoming, see es.c. Everything here
   belongs to the main thread. */

#pragma once

#include <cradle/l2.h>

/* What this router is for a segment in a bridge domain, where it is not the
   designated forwarder. Where it is, there is no role. */
typedef struct
{
  u32 bd_id;
  u16 epoch;
  u8 is_single_active; /* the port passes nothing, in neither direction */
} cradle_es_role_t;

/* A segment this router is of: with ports, or with what the client said of
   it before it named the ports. */
typedef struct
{
  u8 esi[CRADLE_ESI_LEN];
  u32 esi_label; /* MPLS: which other routers name the segment by, 0 for none */
  u8 **ports;	 /* the names, c-strings */
  cradle_es_role_t *roles;
  u32 *peers; /* the other routers of the segment, see the peers of l2.c */
  u16 epoch;
  u16 peers_epoch;
  u8 is_set;   /* SetEthernetSegment named it */
  u32 n_holds; /* the slots which are for its frames, see l2.h */
} cradle_es_t;

/* Where the frames come in which another router of a segment sent over
   with the label of the segment: an interface of the bridge domain which
   has the segment as its origin, so that they are kept from the ports of
   the segment as what came in at one of them is. There is one while a port
   of the segment is in the bridge domain and the segment has a label. */
typedef struct
{
  u32 bd_index;
  u32 segment;
  u32 label;
  u32 relay; /* nothing is sent to it */
  u32 n_ports;
} cradle_es_rx_t;

/* The routers of a segment in a bridge domain: where what is for an address
   behind the segment may be sent. The segment is one of other routers, and
   this router may be of it or not. */
typedef struct
{
  u32 bd_id;
  u8 esi[CRADLE_ESI_LEN];
  u8 pad[2];
} cradle_es_group_key_t;

typedef struct
{
  cradle_es_group_key_t key;
  u32 *remotes; /* of l2.c, as the client ordered them */
  u32 relay;	/* which the addresses are behind, ~0 while there is no remote */
  u32 n_usable; /* the remotes which have a tunnel */
  u32 n_fdb;	/* the addresses which are behind it */
  u16 epoch;
  u8 is_single_active; /* the first remote and no other */
} cradle_es_group_t;

/* What was done to a port for its segment. */
typedef struct
{
  u32 relay;   /* which gets the flooded frames in its place, ~0 for none */
  u32 segment; /* index, ~0 for none */
  u32 bd_index;
  u32 rx; /* of cradle_es_rx_t: index, ~0 for none */
  u8 is_blocked;
} cradle_es_port_t;

typedef struct
{
  cradle_es_t *segments; /* pool */
  uword *segment_by_esi;
  uword *segment_by_port; /* by the name */

  cradle_es_group_t *groups; /* pool */
  uword *group_by_key;

  cradle_es_port_t *ports; /* by the index of the port */
  u32 n_gates;

  cradle_es_rx_t *rxs; /* pool */

  u64 n_sets;
  u64 n_dels;
  u64 n_roles;
  u64 n_peers;
  u64 n_nhgs;
  u64 n_errors;
} cradle_es_main_t;

extern cradle_es_main_t cradle_es_main;

/* The calls. Each sets the status of the request. */
void cradle_es_set (vlib_main_t *vm, cradle_req_t *r);
void cradle_es_del (vlib_main_t *vm, cradle_req_t *r);
void cradle_es_set_role (vlib_main_t *vm, cradle_req_t *r);
void cradle_es_set_peers (vlib_main_t *vm, cradle_req_t *r);
void cradle_es_set_nhg (vlib_main_t *vm, cradle_req_t *r);

/* A port is an interface of a bridge domain now, or is about to be one no
   more: is_valid says whether its interface is still the one of the port. */
void cradle_es_port_joined (vlib_main_t *vm, cradle_port_t *port);
void cradle_es_port_leaves (vlib_main_t *vm, cradle_port_t *port, int is_valid);

/* The group of a segment in a bridge domain, for an address which is behind
   it: it is made if it is not there, and goes with the last address if the
   client named no router for it. 0 with the index, or -1 with the error
   set. */
int cradle_es_group_get (vlib_main_t *vm, cradle_bd_t *bd, const u8 *esi, u32 *group, l3_err_t *e);
void cradle_es_group_put (vlib_main_t *vm, u32 group);
int cradle_es_group_is (u32 group, u32 bd_id, const u8 *esi);

/* The interface the addresses behind a group are put in the L2 FIB with, ~0
   while the group has no router whose tunnel is there. */
u32 cradle_es_group_sw_if_index (u32 group);

/* A segment for as long as something is for its frames: it is made if it
   is not there, and its index stays. 0 with the index, or -1 with the error
   set. */
int cradle_es_hold (const u8 *esi, u32 *segment, l3_err_t *e);
void cradle_es_release (u32 segment);

/* The tunnel of a remote which a group holds was made, or goes. */
void cradle_es_remote_changed (vlib_main_t *vm, u32 remote);

/* The segment a port is of, its index, ~0 for none. */
u32 cradle_es_port_segment (const cradle_port_t *port);

int cradle_es_is_empty (void);
void cradle_es_flush (vlib_main_t *vm);
void cradle_es_sweep (vlib_main_t *vm, u16 epoch);
void cradle_es_epoch_restart (void);

/* 0, or -1 without memory */
int cradle_es_add_stats (cradle_req_t *r);
void cradle_es_show (vlib_main_t *vm);

u8 *format_cradle_esi (u8 *s, va_list *args);
u8 *format_cradle_es_group (u8 *s, va_list *args); /* the index */
