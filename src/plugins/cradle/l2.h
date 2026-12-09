/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Kunihiro Ishiguro
 */

/* The L2 calls of the contract, see l2.c. Everything here belongs to the
   main thread. */

#pragma once

#include <vnet/l2/l2_bd.h>
#include <vnet/l2/l2_fib.h>
#include <vnet/mpls/mpls_tunnel.h>
#include <vxlan/vxlan.h>

#include <cradle/l3.h>

/* A bridge domain: one of VPP with the id the client gave. It is there for
   as long as the client has something in it. */
typedef struct
{
  u32 id;
  u32 bd_index;	 /* of VPP */
  u32 vni;	 /* which SetVni bound to it, 0 for none */
  u32 n_members; /* how many ports SetL2Domain named */
  u32 n_ports;	 /* the ports of the plugin which are in it */
  u32 n_remotes;
  u32 n_fdb;	/* the addresses the client set in it */
  u32 n_labels; /* the labels which are popped into it */
  /* which the frames under those labels come in at, ~0 while there is no
     label, see cradle_l2_label_join() */
  u32 label_sw_if_index;
  u16 vni_epoch;
  u16 members_epoch;
  u8 is_ours; /* VPP did not have it, the plugin made it */
} cradle_bd_t;

/* Where the frames of a bridge domain go which leave this router: a tunnel
   of VPP, which is an interface of the bridge domain. A VTEP is one for each
   bridge domain it is named in, as the tunnel is for one VNI.

   It is there for as long as an address is behind it or a replication slot
   names it, and gets the flooded frames only for a slot. Its tunnel is made
   when VPP can make it: a VXLAN tunnel needs the VNI of the bridge domain
   and the address of this VTEP, and the calls come in any order.

   A PE is one for each label it gave for the bridge domain, and its tunnel
   is an MPLS tunnel which carries frames: to the address of the PE by the
   routes of the default table, under that label. It needs nothing else. */
typedef struct
{
  u32 bd_id;
  u32 label; /* of CRADLE_L2_REMOTE_PE */
  ip46_address_t addr;
  u8 kind; /* CRADLE_L2_REMOTE_* */
  u8 is_ip6;
} cradle_l2_remote_key_t;

typedef struct
{
  cradle_l2_remote_key_t key;
  u32 sw_if_index; /* of its tunnel, ~0 while it has none */
  u32 n_fdb;	   /* the addresses behind it */
  u32 n_flood;	   /* of them, the all-ones address */
  /* what the tunnel was made of, which it is deleted by */
  ip46_address_t tunnel_src;
  u32 tunnel_vni;
  u16 slot_epoch;
  u8 is_slot;	 /* a replication slot names it */
  u8 is_flooded; /* its tunnel is in the flood list of the bridge domain */
  u8 has_failed; /* VPP refused its tunnel */
} cradle_l2_remote_t;

/* An address the client set: behind a remote, or on a port. */
typedef struct
{
  u64 key;	   /* of the L2 FIB of VPP: the address and the index of the bridge domain */
  u32 bd;	   /* index */
  u32 remote;	   /* index, ~0 if it is on a port */
  u32 port;	   /* index, ~0 if it is behind a remote */
  u32 sw_if_index; /* which it was put in the L2 FIB of VPP with, ~0 if it is not there */
  u16 epoch;
  u8 is_flood; /* the all-ones address: the remote gets the flooded frames */
} cradle_fdb_t;

/* An address VPP learned on a port, as WatchFdb said it. */
typedef struct
{
  u64 key;
  u32 bd_id;
  u32 sw_if_index;
  u32 vif;  /* the ifindex of Linux of the port */
  u32 scan; /* the scan which saw it last */
} cradle_learned_t;

/* how many events are kept for the clients of WatchFdb to read */
#define CRADLE_FDB_EVENT_LOG2 16

/* how often the L2 FIB of VPP is looked through for what was learned, while
   a client watches */
#define CRADLE_L2_SCAN_INTERVAL 0.25

/* after how many minutes VPP forgets an address which sent nothing */
#define CRADLE_L2_MAC_AGE 5

typedef struct
{
  /* of the vxlan plugin, 0 if it is not loaded */
  int (*vxlan_add_del_tunnel) (vnet_vxlan_add_del_tunnel_args_t *a, u32 *sw_if_index);

  /* config: the age of the bridge domains the plugin makes, in minutes, 0
     for none */
  u8 mac_age;

  cradle_bd_t *bds; /* pool */
  uword *bd_by_id;
  u32 *bd_by_index; /* by the index of VPP: the index in the pool plus one */
  uword *bd_id_by_vni;

  cradle_l2_remote_t *remotes; /* pool */
  uword *remote_by_key;
  u32 n_tunnels;

  cradle_fdb_t *fdb; /* pool */
  uword *fdb_by_key;

  cradle_learned_t *learned; /* pool */
  uword *learned_by_key;

  /* the L2 ports by the interface of VPP: the index of the port plus one */
  u32 *port_by_sw_if_index;
  u32 n_ports;

  /* the address of this VTEP, for each family */
  ip46_address_t vtep_source[FIB_PROTOCOL_IP_MAX];
  u8 has_vtep_source[FIB_PROTOCOL_IP_MAX];
  u16 vtep_source_epoch[FIB_PROTOCOL_IP_MAX];

  /* What was learned and forgotten, for WatchFdb: a ring of the last
     events, each with a number, and the calls which wait for the next. */
  cradle_fdb_event_t *events;
  u64 event_seq;	  /* of the next event */
  cradle_req_t *watchers; /* which have nothing to say, linked with next */
  u32 n_watchers;	  /* and those which the gRPC side writes a part of */
  u32 scan;
  f64 next_scan;

  /* counters */
  u64 n_fdb_adds;
  u64 n_fdb_dels;
  u64 n_fdb_dels_absent;
  u64 n_fdb_errors;
  u64 n_learns;
  u64 n_ages;
  u64 n_scans;
  u64 n_tunnel_adds;
  u64 n_tunnel_dels;
  u64 n_tunnel_errors;
  u64 n_watches;
  u64 n_watch_overruns; /* a client of WatchFdb read too slowly and was ended */
} cradle_l2_main_t;

extern cradle_l2_main_t cradle_l2_main;

/* A hash by a key which is copied, so that what it is in may move. */
void cradle_l2_hash_set (uword **h, const void *key, uword size, uword value);
void cradle_l2_hash_unset (uword **h, const void *key);

/* Whether the vxlan plugin is there, and whether this VTEP has an address of
   the family. */
int cradle_l2_has_vxlan (void);
int cradle_l2_has_vtep_source (int is_ip6);
/* whether the interface is that of a port of a bridge domain */
int cradle_l2_port_is_bridged (u32 sw_if_index);

/* A VXLAN tunnel from the address of this VTEP to another one, as an
   interface of a bridge domain of VPP: in the group of the tunnels, between
   which nothing is bridged, and without learning. 0 with the interface and
   the source the tunnel was made with, which it is deleted with, or the
   error of VPP. */
int cradle_l2_tunnel_add (vlib_main_t *vm, const ip46_address_t *dst, int is_ip6, u32 vni,
			  u32 bd_index, int is_flooded, u32 *sw_if_index, ip46_address_t *src);
void cradle_l2_tunnel_del (vlib_main_t *vm, const ip46_address_t *src, const ip46_address_t *dst,
			   int is_ip6, u32 vni);

/* A label which is popped into a bridge domain. The frame under it comes in
   at an interface of the bridge domain which is there for that and for
   nothing else: of no remote, as a label says nothing of where its frame is
   from, and in the group of the tunnels, so that the frame goes to the
   ports alone. 0 with the interface, or -1 with the error set. */
/* An MPLS tunnel which carries frames to a PE under its label, in a bridge
   domain as a VXLAN tunnel is, or in none (~0). 0, or the error of VPP. */
int cradle_l2_mpls_tunnel_add (vlib_main_t *vm, const ip46_address_t *addr, int is_ip6,
			       u32 pe_label, u32 bd_index, int is_flooded, u32 *sw_if_indexp);
void cradle_l2_mpls_tunnel_del (vlib_main_t *vm, u32 sw_if_index);

int cradle_l2_label_join (vlib_main_t *vm, u32 bd_id, u32 *sw_if_index, l3_err_t *e);
void cradle_l2_label_leave (vlib_main_t *vm, u32 bd_id);

/* Finds the vxlan plugin. Called when the plugin starts. */
void cradle_l2_start (vlib_main_t *vm);

/* The calls. Each sets the status of the request. */
void cradle_l2_set_domain (vlib_main_t *vm, cradle_req_t *r);
void cradle_l2_add_fdb_local (vlib_main_t *vm, cradle_req_t *r);
void cradle_l2_add_fdb_remote (vlib_main_t *vm, cradle_req_t *r);
void cradle_l2_del_fdb_remote (vlib_main_t *vm, cradle_req_t *r);
void cradle_l2_flush_fdb (vlib_main_t *vm, cradle_req_t *r);
void cradle_l2_set_vni (vlib_main_t *vm, cradle_req_t *r);
void cradle_l2_del_vni (vlib_main_t *vm, cradle_req_t *r);
void cradle_l2_set_vtep_source (vlib_main_t *vm, cradle_req_t *r);
void cradle_l2_add_repl_slot (vlib_main_t *vm, cradle_req_t *r);
void cradle_l2_del_repl_slot (vlib_main_t *vm, cradle_req_t *r);

/* WatchFdb, or its next part. 1 if the request is answered: with events, or
   with a status which ends it. 0 if there is nothing to say yet: the request
   is to be kept with cradle_l2_watch_keep() once it is in no other list, and
   is given back by cradle_l2_tick() or cradle_l2_watch_end(). */
int cradle_l2_watch_fdb (vlib_main_t *vm, cradle_req_t *r);
void cradle_l2_watch_keep (cradle_req_t *r);

/* Whether cradle_l2_tick() has to be called, at next_scan. */
int cradle_l2_wants_tick (void);

/* Looks for what was learned and forgotten. The requests which were kept
   and now have something to say are added to the list of replies, which is
   linked with next from the newest to the oldest. */
void cradle_l2_tick (vlib_main_t *vm, cradle_req_t **newest, cradle_req_t **oldest);

/* Every request which was kept ends with the status: VPP stops. */
void cradle_l2_watch_end (cradle_status_t status, const char *error, cradle_req_t **newest,
			  cradle_req_t **oldest);

/* The interface of a port becomes one of the bridge domain. 0, or -1 with
   the error set: the port is then where it was, or in no bridge domain if
   VPP refused the interface. */
int cradle_l2_port_join (vlib_main_t *vm, cradle_port_t *port, u32 sw_if_index, u32 vif, u32 bd_id,
			 l3_err_t *e);

/* The port is no longer one of a bridge domain: what was learned on it is
   forgotten, and the addresses the client set on it go. */
void cradle_l2_port_leave (vlib_main_t *vm, cradle_port_t *port);

/* One part of the dump of the addresses. 0, or -1 without memory. */
int cradle_l2_dump (vlib_main_t *vm, cradle_req_t *r);

/* 0, or -1 without memory */
int cradle_l2_add_stats (cradle_req_t *r);

/* Everything but the ports goes, or what was not set in the epoch: the
   number of addresses which went is returned. The ports go after it, they
   belong to l3.c. */
int cradle_l2_is_empty (void);
void cradle_l2_flush (vlib_main_t *vm);
u32 cradle_l2_sweep (vlib_main_t *vm, u16 epoch);
void cradle_l2_epoch_restart (void);

void cradle_l2_show (vlib_main_t *vm);
void cradle_l2_show_fdb (vlib_main_t *vm);

/* config: the age of the bridge domains the plugin makes, in minutes */
clib_error_t *cradle_l2_set_mac_age (u32 minutes);
