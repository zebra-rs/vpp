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
  /* which use it by its id, labels as well as routes; those of a group are
     not counted */
  u32 n_routes;
  fib_mpls_label_t *labels; /* which it puts on a packet, the outermost first */
  /* SRv6: the segments a packet is sent through, the first to be visited
     first. They are an SR policy of VPP, see srv6.c. */
  ip6_address_t *segs;
  u16 epoch; /* of the resync it was last set in */
  u8 has_gateway;
  u8 is_ip6;	 /* the family of the gateway */
  /* symmetric IRB: the router at another VTEP which the packets go to in a
     VXLAN tunnel, its index plus one. See irb.c. */
  u32 irb_remote;
  /* GTP-U: the tunnel the packets go in, its index plus one. See gtp.c. */
  u32 gtp;
  u8 has_gtp;	 /* it was told a GTP-U tunnel, which it has if gtp is set */
  u8 srv6_mode;	 /* CRADLE_SRV6_MODE_* */
  u8 has_policy; /* the SR policy of the segments is there */
  /* Fast reroute, see "A nexthop and its backup" in l3.c: the families of
     routes, a bit for each fib_protocol_t, which the nexthop has an entry
     with its backup for, and of a backup the ids of the nexthops which have
     it in theirs. */
  u8 has_pair;
  u32 *protects;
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

/* A port is routed, in a table, or bridged, in a bridge domain: see l2.c. */
typedef struct
{
  u8 *name; /* in Linux, a c-string */
  u32 sw_if_index;
  u32 table_id;
  u32 bd_id; /* if is_l2 */
  u32 vif;   /* of a bridged port: its ifindex in Linux */
  u16 epoch;
  u8 is_l2;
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

/* How a label is in the MPLS FIB of VPP. */
typedef enum
{
  /* The packet goes to the nexthop, with its labels in place of the one it
     came with, or with none. */
  CRADLE_ILM_PATH,
  /* The label is popped and what is under it is looked up: another label,
     or a packet in a table. */
  CRADLE_ILM_LOOKUP,
  /* The label is popped and the frame under it is bridged. */
  CRADLE_ILM_BRIDGE,
} cradle_ilm_kind_t;

/* An incoming label. Beyond what the client said of it, it keeps what its
   entries in the FIB were made as, to change them in place when it is set
   again. */
typedef struct
{
  u32 label;
  u32 nexthop_id;
  u32 table_id; /* of CRADLE_ILM_LOOKUP */
  u32 bd_id;	/* of CRADLE_ILM_BRIDGE */
  u16 epoch;
  u8 action;	 /* CRADLE_MPLS_OP_* */
  u8 is_uniform; /* of CRADLE_MPLS_OP_POP_L3 */
  u8 kind;	 /* cradle_ilm_kind_t */
  u8 payload;	 /* dpo_proto_t, what the entry for the last label says is under it */
  u8 has_neos;	 /* there is an entry for the label with others under it */
} cradle_ilm_t;

/* how many entries of a dump are filled in at once */
#define CRADLE_DUMP_PART_ENTRIES 256

#define CRADLE_ROUTE_PAGE_LOG2 12
#define CRADLE_ROUTE_PAGE_SIZE (1 << CRADLE_ROUTE_PAGE_LOG2)

typedef struct
{
  fib_source_t fib_src;

  /* linux-cp, 0 if it is not loaded */
  index_t (*lcp_pair_find_by_vif) (u32 vif_index);
  lcp_itf_pair_t *(*lcp_pair_get) (index_t index);
  void (*lcp_pair_walk) (lcp_itf_pair_walk_cb_t cb, void *ctx);
  void (*lcp_pair_register_vft) (lcp_itf_pair_vft_t *vft);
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
  cradle_ilm_t *ilms; /* pool */
  uword *ilm_by_label;

  /* The MPLS table, ~0 until a label is first named. From then on every
     interface linux-cp has a pair for takes labelled packets. */
  u32 mpls_fib_index;

  /* The tables of the nexthops which have a backup, one for the routes of
     each family, ~0 until the first of them. */
  u32 pair_fib_index[FIB_PROTOCOL_IP_MAX];
  u32 n_pairs;			/* nexthops which have an entry there */
  fib_route_path_t *pair_paths; /* of the entry which is being made */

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
  u64 n_route_unprotected; /* through a nexthop whose backup could not be had */
  u64 n_neighbor_sets;
  u64 n_port_binds; /* an interface was moved to another table */
  u64 n_ilm_adds;
  u64 n_ilm_dels;
  u64 n_ilm_dels_absent;
  u64 n_ilm_errors;
  u64 n_mpls_interfaces; /* which the plugin enabled MPLS on */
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

/* The first label: makes the MPLS table of VPP and lets MPLS in on the
   interfaces. */
void cradle_l3_mpls_start (vlib_main_t *vm);
void cradle_l3_label_release (vlib_main_t *vm, u32 label);

/* The calls. Each sets the status of the request. */
void cradle_l3_set_port (vlib_main_t *vm, cradle_req_t *r);
void cradle_l3_del_port (vlib_main_t *vm, cradle_req_t *r);
void cradle_l3_set_nexthop (vlib_main_t *vm, cradle_req_t *r);
void cradle_l3_set_nexthop_group (vlib_main_t *vm, cradle_req_t *r);
void cradle_l3_add_route (vlib_main_t *vm, cradle_req_t *r);
void cradle_l3_del_route (vlib_main_t *vm, cradle_req_t *r);
void cradle_l3_set_neighbor (vlib_main_t *vm, cradle_req_t *r);
void cradle_l3_add_ilm (vlib_main_t *vm, cradle_req_t *r);
void cradle_l3_del_ilm (vlib_main_t *vm, cradle_req_t *r);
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

/*
 * For the files of the other calls, srv6.c and l2.c.
 */

typedef struct
{
  cradle_status_t status;
  char msg[sizeof (((cradle_req_t *) 0)->error)];
} l3_err_t;

/* Sets the error and returns -1. */
int l3_fail (l3_err_t *e, cradle_status_t status, const char *fmt, ...);

void l3_mk_addr (const cradle_ip_t *ip, ip46_address_t *a);
void l3_mk_ip (const ip46_address_t *a, int is_ip6, u8 len, cradle_ip_t *ip);

/* The pair of the interface which Linux names by its ifindex or, if that is
   0, by its name. 0 with the error set if there is none. */
lcp_itf_pair_t *l3_pair_find (u32 oif_index, const char *oif, l3_err_t *e);

cradle_port_t *l3_port_find (const char *name);

cradle_table_t *l3_table_find (u32 table_id);

/* The table, which is created if VPP does not have it. 0 if the id is not
   one of a table. */
cradle_table_t *l3_table_get (vlib_main_t *vm, u32 table_id);

cradle_nexthop_t *l3_nexthop_find (u32 id);

/* What a dump says of a nexthop. */
void l3_dump_nexthop (cradle_dump_entry_t *de, cradle_nexthop_t *nh);
