/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Kunihiro Ishiguro
 */

/* The L3 objects of the contract and what the plugin keeps of them, see l3.c.
   Everything here belongs to the main thread. */

#pragma once

#include <vnet/fib/fib_table.h>
#include <linux-cp/lcp_interface.h>

#include <cradle/bridge.h>

typedef struct
{
  u32 id;
  ip46_address_t gateway; /* if has_gateway */
  u8 *oif;		  /* the name in Linux, a c-string, if oif_index is 0 */
  u32 oif_index;	  /* the ifindex of Linux */
  u32 backup_id;
  u32 n_routes; /* which use it by its id; those of a group are not counted */
  u16 epoch;	/* of the resync it was last set in */
  u8 has_gateway;
  u8 is_ip6; /* the family of the gateway */
  u8 encap;  /* CRADLE_NH_ENCAP_*, what VPP does not do yet */
} cradle_nexthop_t;

typedef struct
{
  u32 id;
  u32 *members; /* the ids of nexthops */
  u32 n_routes;
  u16 epoch;
} cradle_group_t;

/* A table of VPP for a table of Linux, with the same id. */
typedef struct
{
  u32 table_id;
  u32 fib_index[FIB_PROTOCOL_IP_MAX];
  u32 mfib_index[FIB_PROTOCOL_IP_MAX];
} cradle_table_t;

typedef struct
{
  u8 *name; /* in Linux, a c-string */
  u32 sw_if_index;
  u32 table_id;
  u16 epoch;
} cradle_port_t;

/* What the plugin knows of a route beyond what the FIB of VPP has: the id it
   was added with. It is kept by the index of the FIB entry. */
typedef struct
{
  u32 nexthop_id;
  u16 epoch; /* of the resync it was last added in */
  u8 is_valid;
  u8 is_group;
} cradle_route_state_t;

#define CRADLE_ROUTE_PAGE_LOG2 12
#define CRADLE_ROUTE_PAGE_SIZE (1 << CRADLE_ROUTE_PAGE_LOG2)

typedef struct
{
  fib_source_t fib_src;

  /* linux-cp, 0 if it is not loaded */
  index_t (*lcp_pair_find_by_vif) (u32 vif_index);
  lcp_itf_pair_t *(*lcp_pair_get) (index_t index);
  void (*lcp_pair_walk) (lcp_itf_pair_walk_cb_t cb, void *ctx);
  void (*lcp_set_netlink_processing_active) (u8 is_processing);
  u8 (*lcp_get_netlink_processing_active) (void);
  u8 has_linux_nl;

  cradle_nexthop_t *nexthops; /* pool */
  uword *nexthop_by_id;
  cradle_group_t *groups; /* pool */
  uword *group_by_id;
  cradle_table_t *tables; /* pool */
  uword *table_by_id;
  cradle_port_t *ports; /* pool */
  uword *port_by_name;

  /* pages of CRADLE_ROUTE_PAGE_SIZE states, by the index of the FIB entry */
  cradle_route_state_t **route_pages;
  u64 n_routes[FIB_PROTOCOL_IP_MAX];

  fib_route_path_t *paths; /* of the route which is being added */

  /* a flush which is not finished, see cradle_l3_flush_step() */
  u8 is_flushing;
  u32 flush_page;
  u32 flush_slot;

  /* Resyncs, see cradle_l3_resync_begin(). What was set before the last one
     began has another epoch than this and is stale. */
  u16 epoch;
  u8 is_resyncing; /* one was begun and not ended */
  u8 is_sweeping;  /* its end is at work, with the cursor of the flush */

  /* counters */
  u64 n_route_adds;
  u64 n_route_dels;
  u64 n_route_dels_absent; /* the route was not there */
  u64 n_route_skips;	   /* prefixes which VPP handles itself */
  u64 n_route_errors;
  u64 n_neighbor_sets;
  u64 n_port_binds; /* an interface was moved to another table */
  u64 n_flushes;
  u64 n_flushed_routes;
  u64 n_resyncs;
  u64 n_swept_routes;
  u64 n_swept_nexthops; /* and groups */
  u64 n_swept_ports;
} cradle_l3_main_t;

extern cradle_l3_main_t cradle_l3_main;

/* Finds linux-cp. Called when the plugin starts, once every plugin is
   loaded. */
void cradle_l3_start (vlib_main_t *vm);

/* The calls. Each sets the status of the request. */
void cradle_l3_set_port (vlib_main_t *vm, cradle_req_t *r);
void cradle_l3_del_port (vlib_main_t *vm, cradle_req_t *r);
void cradle_l3_set_nexthop (vlib_main_t *vm, cradle_req_t *r);
void cradle_l3_set_nexthop_group (vlib_main_t *vm, cradle_req_t *r);
void cradle_l3_add_route (vlib_main_t *vm, cradle_req_t *r);
void cradle_l3_del_route (vlib_main_t *vm, cradle_req_t *r);
void cradle_l3_set_neighbor (vlib_main_t *vm, cradle_req_t *r);
void cradle_l3_get_fib_summary (vlib_main_t *vm, cradle_req_t *r);
void cradle_l3_dump (vlib_main_t *vm, cradle_req_t *r);

/* Adds routes of the batch until it is done or the time is up. 1 if the
   request is finished, 0 if it has to be called again. */
int cradle_l3_add_route_batch (vlib_main_t *vm, cradle_req_t *r, f64 deadline);

/* 0, or -1 without memory */
int cradle_l3_add_stats (cradle_req_t *r);

/* Removes everything the plugin was given. cradle_l3_flush_step() does the
   work until the time is up and returns 1 when nothing is left; no call may
   be executed in between. */
int cradle_l3_is_empty (void);
void cradle_l3_flush_start (void);
int cradle_l3_flush_step (vlib_main_t *vm, f64 deadline);

/* A resync. From its begin everything which is there is stale, and fresh
   again once it is set again. Its end removes what is still stale: it works
   until the time is up and returns 1 when it is finished, 0 if it has to be
   called again. */
void cradle_l3_resync_begin (vlib_main_t *vm, cradle_req_t *r);
int cradle_l3_resync_end (vlib_main_t *vm, cradle_req_t *r, f64 deadline);

u8 *format_cradle_nexthop (u8 *s, va_list *args);
