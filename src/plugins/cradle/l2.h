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
  u32 n_groups; /* the groups of the Ethernet segments addresses of it are behind, see es.c */
  /* which the frames under those labels come in at, ~0 while there is no
     label, see cradle_l2_label_join() */
  u32 label_sw_if_index;
  /* E-Tree: where the frames come in which have the label of the leaves
     of this router under one of those labels, a relay which nothing is
     sent to: ~0 for none. See etree.h. */
  u32 leaf_rx;
  u32 leaf_rx_label;
  /* SRv6: where the frames come in which were sent to a SID of the bridge
     domain, a relay which nothing is sent to, ~0 for none; and how many
     SIDs there are. See cradle_l2_sid_join(). */
  u32 sid_rx;
  u32 n_sids;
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
   routes of the default table, under that label. It needs nothing else.

   A remote is also there while something else holds it: the group of an
   Ethernet segment, which sends to it what is for an address behind the
   segment.

   A PE which is of an Ethernet segment this router is of too gets the
   frames which came in at the segment here with a second label, the one it
   gave for the segment: it then keeps them from the segment (RFC 7432
   8.3). That is a remote of its own, a slot and nothing else, whose tunnel
   has both labels. Its tunnel is not in the flood list, and neither is the
   one of the slot of the PE which has the label alone: each has a relay
   there, the gate, which sends on the frames of the segment and all
   others.

   The frames of the leaves of an E-Tree go to a PE in the same way, with
   the label the PE gave for its leaves: then it keeps them from its
   leaves (RFC 8317 4.2). A gate is also what keeps the frames of the
   leaves from a router which has leaves alone, or which cannot be told
   that they are of leaves. */
typedef struct
{
  u32 bd_id;
  u32 label;  /* of CRADLE_L2_REMOTE_PE */
  u32 label2; /* under it, 0 for none */
  ip46_address_t addr;
  u8 kind; /* CRADLE_L2_REMOTE_* */
  u8 is_ip6;
  u8 is_es;   /* for the frames of the segment alone */
  u8 is_leaf; /* for the frames of the leaves of an E-Tree alone */
  u8 esi[CRADLE_ESI_LEN];
} cradle_l2_remote_key_t;

typedef struct
{
  cradle_l2_remote_key_t key;
  u32 sw_if_index; /* of its tunnel, ~0 while it has none */
  u32 n_fdb;	   /* the addresses behind it */
  u32 n_flood;	   /* of them, the all-ones address */
  u32 n_holds;	   /* who else needs its tunnel */
  u32 peer;	   /* of a VTEP: its address as a peer, the index */
  u32 gate;	   /* the relay in the flood list in the place of its tunnel, ~0 for none */
  /* of a SID: the relay which stands for it, and where the frames of the
     leaves go if the remote is for them */
  u32 encap;
  ip6_address_t leaf_sid;
  u32 segment; /* of a slot of a segment: the index of the segment */
  /* what the tunnel was made of, which it is deleted by */
  ip46_address_t tunnel_src;
  u32 tunnel_vni;
  u16 slot_epoch;
  u8 is_slot;	 /* a replication slot names it */
  u8 is_flooded; /* its tunnel is in the flood list of the bridge domain */
  u8 has_failed; /* VPP refused its tunnel */
} cradle_l2_remote_t;

/* The address of another router, as what says where a frame is from: the
   VTEP a tunnel receives from, and a router of an Ethernet segment this
   router is of too. See relay.h. */
typedef struct
{
  ip46_address_t addr;
  u32 n_refs;
} cradle_l2_peer_t;

/* An address the client set: behind a remote, behind the routers of an
   Ethernet segment, or on a port. */
typedef struct
{
  u64 key;	   /* of the L2 FIB of VPP: the address and the index of the bridge domain */
  u32 bd;	   /* index */
  u32 remote;	   /* index, ~0 if it is not behind a remote */
  u32 group;	   /* of es.c: index, ~0 if it is not behind a segment */
  u32 port;	   /* index, ~0 if it is not on a port */
  u32 sw_if_index; /* which it was put in the L2 FIB of VPP with, ~0 if it is not there */
  /* E-Tree: what a filter stands before for it, see etree.h. ~0 if it is
     put in the L2 FIB with what it is behind. */
  u32 filter_target;
  u16 epoch;
  u8 is_flood; /* the all-ones address: the remote gets the flooded frames */
  u8 is_leaf;  /* of a leaf of an E-Tree on the router it is behind */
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

/* The split horizon group of the remotes: what came from one is not sent to
   another. */
#define CRADLE_L2_REMOTE_SHG 1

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
  u32 n_es_slots; /* the remotes which are the slot of a segment, or of the leaves */

  cradle_l2_peer_t *peers; /* pool */
  uword *peer_by_addr;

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

/* A bridge domain, which is made if it is not there, and which goes with
   cradle_l2_bd_put() if nothing is left in it. */
cradle_bd_t *cradle_l2_bd_find (u32 id);
cradle_bd_t *cradle_l2_bd_get (vlib_main_t *vm, u32 id, l3_err_t *e);
void cradle_l2_bd_put (vlib_main_t *vm, cradle_bd_t *bd);

/* A remote which something else than an address or a slot needs the tunnel
   of. 0 with the index of the remote, or -1 with the error set.
   cradle_es_remote_changed() is called when its tunnel is made or goes. */
int cradle_l2_remote_hold (vlib_main_t *vm, cradle_bd_t *bd, const cradle_l2_remote_addr_t *ra,
			   u32 *remote, l3_err_t *e);
void cradle_l2_remote_release (vlib_main_t *vm, u32 remote);
u8 *format_cradle_l2_remote (u8 *s, va_list *args); /* the index */

/* The address of another router as a peer: the index, for as long as
   someone has it. */
u32 cradle_l2_peer_get (const ip46_address_t *addr);
void cradle_l2_peer_put (u32 peer);

/* Whether an interface of a bridge domain gets the frames which are flooded.
   It is taken out of the flood list and put in again: the list is ordered
   by the class. Stops the workers. */
/* Where the frames which come in at a port are from: its segment, and
   whether it is a leaf. */
void cradle_l2_port_origin_update (vlib_main_t *vm, cradle_port_t *port);

/* E-Tree: the label of the leaves of this router has changed, or what the
   client said of a router with this address. */
void cradle_l2_etree_label_changed (vlib_main_t *vm);
void cradle_l2_etree_remote_changed (vlib_main_t *vm, const ip46_address_t *addr);

void cradle_l2_member_set_flood (vlib_main_t *vm, u32 bd_index, u32 sw_if_index, u32 shg,
				 vnet_flood_class_t flood_class);

/* The interface which the addresses behind a group of es.c are behind has
   changed: they are put in the L2 FIB of VPP again, or taken out. */
void cradle_l2_group_changed (vlib_main_t *vm, u32 group);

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
			       u32 pe_label, u32 label2, u32 bd_index, int is_flooded,
			       u32 *sw_if_indexp);
void cradle_l2_mpls_tunnel_del (vlib_main_t *vm, u32 sw_if_index);

int cradle_l2_label_join (vlib_main_t *vm, u32 bd_id, u32 *sw_if_index, l3_err_t *e);

/* The same for a SID of SRv6: the frames which are sent to it are frames of
   the bridge domain, which come in at the interface. Where each is from is
   written in it, see CRADLE_ORIGIN_F_IN_BUFFER. */
int cradle_l2_sid_join (vlib_main_t *vm, u32 bd_id, u32 *bd_index, u32 *sw_if_index, l3_err_t *e);
void cradle_l2_sid_leave (vlib_main_t *vm, u32 bd_id);

/* The address the packets to a SID are sent from has changed. */
void cradle_l2_srv6_source_changed (vlib_main_t *vm);

/* The router with this address as a peer, the index plus one, 0 if it is
   none. For the workers. */
static inline u32
cradle_l2_peer6_find (const ip6_address_t *addr)
{
  cradle_l2_main_t *lm = &cradle_l2_main;
  uword *p;

  if (pool_elts (lm->peers) == 0)
    return 0;
  /* an IPv6 address is the key as it is */
  p = hash_get_mem (lm->peer_by_addr, addr);
  return p ? p[0] + 1 : 0;
}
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
