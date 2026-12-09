/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Kunihiro Ishiguro
 */

/*
 * The boundary between the two sides of the plugin:
 *
 *  - the gRPC side, C++: the threads of grpc++ and the control thread which
 *    owns the server,
 *  - the VPP side, C: the main thread.
 *
 * This header is plain C. It includes no header of VPP and none of gRPC, and
 * the functions of bridge.c use libc only, so that both sides can call them.
 * The C++ side includes it within extern "C".
 *
 * The rules which keep the sides apart:
 *
 *  - a thread of the gRPC side never calls a function of VPP,
 *  - the main thread never calls grpc++ or protobuf; cradle_server_start()
 *    and cradle_server_stop() only create and join the control thread,
 *  - a request belongs to the gRPC side. The main thread takes it from
 *    requests, fills in status and the reply, and gives it back on replies.
 */

#pragma once

#include <stdint.h>

/* the same numbers as grpc::StatusCode */
typedef enum
{
  CRADLE_STATUS_OK = 0,
  CRADLE_STATUS_CANCELLED = 1,
  CRADLE_STATUS_INVALID_ARGUMENT = 3,
  CRADLE_STATUS_NOT_FOUND = 5,
  CRADLE_STATUS_ALREADY_EXISTS = 6,
  CRADLE_STATUS_RESOURCE_EXHAUSTED = 8,
  CRADLE_STATUS_FAILED_PRECONDITION = 9,
  CRADLE_STATUS_ABORTED = 10,
  CRADLE_STATUS_UNIMPLEMENTED = 12,
  CRADLE_STATUS_INTERNAL = 13,
  CRADLE_STATUS_UNAVAILABLE = 14,
} cradle_status_t;

/* the RPCs which the main thread executes */
typedef enum
{
  CRADLE_OP_NONE = 0,
  CRADLE_OP_GET_STATS,
  CRADLE_OP_SET_PORT,
  CRADLE_OP_DEL_PORT,
  CRADLE_OP_SET_NEXTHOP,
  CRADLE_OP_SET_NEXTHOP_GROUP,
  CRADLE_OP_ADD_ROUTE,	     /* AddRoute4 and AddRoute6 */
  CRADLE_OP_ADD_ROUTE_BATCH, /* AddRoute4Batch */
  CRADLE_OP_DEL_ROUTE,	     /* DelRoute4 and DelRoute6 */
  CRADLE_OP_SET_NEIGHBOR,    /* SetNeighbor4 and SetNeighbor6 */
  CRADLE_OP_GET_FIB_SUMMARY,
  CRADLE_OP_DUMP,
  CRADLE_OP_RESYNC_BEGIN,
  CRADLE_OP_RESYNC_END,
  CRADLE_OP_ADD_ILM,
  CRADLE_OP_DEL_ILM,
  CRADLE_OP_ADD_LOCAL_SID,
  CRADLE_OP_DEL_LOCAL_SID,
  CRADLE_OP_SET_SRV6_ENCAP_SOURCE,
  CRADLE_OP_SET_L2_DOMAIN,
  CRADLE_OP_ADD_FDB_LOCAL,
  CRADLE_OP_ADD_FDB_REMOTE,
  CRADLE_OP_DEL_FDB_REMOTE,
  CRADLE_OP_FLUSH_FDB,
  CRADLE_OP_SET_VNI,
  CRADLE_OP_DEL_VNI,
  CRADLE_OP_SET_VTEP_SOURCE,
  CRADLE_OP_ADD_REPL_SLOT,
  CRADLE_OP_DEL_REPL_SLOT,
  CRADLE_OP_ADD_XCONNECT,
  CRADLE_OP_DEL_XCONNECT,
  CRADLE_OP_WATCH_FDB,
  CRADLE_OP_SET_ES,
  CRADLE_OP_DEL_ES,
  CRADLE_OP_SET_ES_ROLE,
  CRADLE_OP_SET_ES_PEERS,
  CRADLE_OP_SET_ES_NHG,
  CRADLE_OP_SET_ETREE_ROLE,
  CRADLE_OP_SET_ETREE_LEAF_LABEL,
  CRADLE_OP_SET_ETREE_LEAF_ARG,
  CRADLE_OP_SET_ETREE_REMOTE,
  CRADLE_OP_SET_ETREE_ROOT_ONLY,
  CRADLE_OP_SET_REPL_SEG,
  CRADLE_OP_DEL_REPL_SEG,
  CRADLE_OP_ADD_MIRROR_ROUTE,
  CRADLE_OP_DEL_MIRROR_ROUTE,
  CRADLE_OP_ADD_GTP_PDR,
  CRADLE_OP_DEL_GTP_PDR,
  CRADLE_OP_ARM_BFD_ECHO,
  CRADLE_OP_DISARM_BFD_ECHO,
  CRADLE_OP_ARM_BFD_DETECT,
  CRADLE_OP_DISARM_BFD_DETECT,
  CRADLE_OP_WATCH_BFD,
  CRADLE_N_OPS,
} cradle_op_t;

#define CRADLE_STAT_NAME_LEN 48

typedef struct
{
  char name[CRADLE_STAT_NAME_LEN];
  uint64_t packets;
} cradle_stat_t;

/* the name of an interface of Linux, with its 0 */
#define CRADLE_IFNAME_LEN 16

/* An address or a prefix, in network order. An IPv4 address is in the first
   four bytes of addr. */
typedef struct
{
  uint8_t is_ip6;
  uint8_t len; /* of a prefix */
  uint8_t addr[16];
} cradle_ip_t;

/* Route.flags, the FIB_F_* of the contract */
#define CRADLE_FIB_F_BLACKHOLE (1 << 0)
#define CRADLE_FIB_F_LOCAL     (1 << 1)
#define CRADLE_FIB_F_CONNECTED (1 << 2)
#define CRADLE_FIB_F_ECMP      (1 << 3) /* nexthop_id is the id of a group */

/* NexthopInfo.flags, the NH_F_* of the contract */
#define CRADLE_NH_F_V6	   (1 << 0)
#define CRADLE_NH_F_ONLINK (1 << 1)
#define CRADLE_NH_F_MPLS   (1 << 2)
#define CRADLE_NH_F_SRV6   (1 << 3)
#define CRADLE_NH_F_GTP	   (1 << 4)

/* the most branches a replication segment has */
#define CRADLE_MAX_REPL_BRANCHES 32

/* One branch of a replication segment: where a copy goes. */
typedef struct
{
  uint8_t sid[16];
  uint32_t nexthop_id; /* 0: the copy is looked up by the SID */
  uint8_t is_local;    /* the SID is one of this router */
} cradle_repl_branch_t;

/* BfdEvent.kind */
#define CRADLE_BFD_EVENT_ECHO_DOWN   0
#define CRADLE_BFD_EVENT_DETECT_DOWN 1

/* One event of WatchBfd: a session which is watched has gone down. */
typedef struct
{
  uint32_t discr;
  uint32_t kind; /* CRADLE_BFD_EVENT_* */
} cradle_bfd_event_t;

/* the most labels a nexthop puts on a packet */
#define CRADLE_MAX_LABELS 12

/* the highest value of a label, and the lowest one which is not reserved */
#define CRADLE_LABEL_MAX	    0xfffff
#define CRADLE_LABEL_MIN_UNRESERVED 16

/* Ilm.action, the MPLS_OP_* of the contract */
#define CRADLE_MPLS_OP_SWAP   0 /* the labels of the nexthop for the one on top */
#define CRADLE_MPLS_OP_POP_L3 1 /* pop, and look the packet up in a table */
#define CRADLE_MPLS_OP_POP    2
#define CRADLE_MPLS_OP_POP_L2 3 /* pop into a bridge domain */

/* the most segments a nexthop puts on a packet */
#define CRADLE_MAX_SEGS 16

/* Nexthop.encap_mode, how the segments of a nexthop are put on a packet */
#define CRADLE_SRV6_MODE_ENCAPS	    0 /* H.Encaps: an IPv6 header around the packet */
#define CRADLE_SRV6_MODE_ENCAPS_RED 1 /* the same to VPP */
#define CRADLE_SRV6_MODE_INSERT	    2 /* H.Insert: a routing header in an IPv6 packet */

/* LocalSid.behavior, the SRV6_BH_* of the contract */
#define CRADLE_SRV6_BH_END	     0
#define CRADLE_SRV6_BH_END_X	     1
#define CRADLE_SRV6_BH_END_DT4	     2
#define CRADLE_SRV6_BH_END_DT6	     3
#define CRADLE_SRV6_BH_END_DT46	     4
#define CRADLE_SRV6_BH_END_B6	     5
#define CRADLE_SRV6_BH_UN	     6
#define CRADLE_SRV6_BH_UA	     7 /* End.X for a /128, no shift */
#define CRADLE_SRV6_BH_UALIB	     8 /* shift, then the adjacency */
#define CRADLE_SRV6_BH_END_DT2U	     9
#define CRADLE_SRV6_BH_END_DT2M	     10
#define CRADLE_SRV6_BH_END_M	     11
#define CRADLE_SRV6_BH_END_REP	     12
#define CRADLE_SRV6_BH_END_X_REP     13
#define CRADLE_SRV6_BH_END_T	     14
#define CRADLE_SRV6_BH_END_DX4	     15
#define CRADLE_SRV6_BH_END_DX6	     16
#define CRADLE_SRV6_BH_END_DX2	     17
#define CRADLE_SRV6_BH_END_DX2V	     18
#define CRADLE_SRV6_BH_END_REPLICATE 19

/* LocalSid.flavors, the SRV6_FLAVOR_* of the contract */
#define CRADLE_SRV6_FLAVOR_PSP (1 << 0)
#define CRADLE_SRV6_FLAVOR_USP (1 << 1)
#define CRADLE_SRV6_FLAVOR_USD (1 << 2)

typedef struct
{
  cradle_ip_t prefix;
  uint32_t nexthop_id;
  uint32_t flags;    /* CRADLE_FIB_F_* */
  uint32_t table_id; /* 0 is the default table */
} cradle_route_t;

/* FdbDumpEntry.flags, the FDB_F_* of the contract. An entry with none was
   learned from a frame. */
#define CRADLE_FDB_F_REMOTE (1 << 1) /* behind another router */
#define CRADLE_FDB_F_VXLAN  (1 << 2) /* which is a VTEP */
#define CRADLE_FDB_F_MPLS   (1 << 3) /* which is a PE, with its label */
#define CRADLE_FDB_F_ES	    (1 << 4) /* behind the routers of an Ethernet segment */
#define CRADLE_FDB_F_STATIC (1 << 5) /* on a port, as the client said */
#define CRADLE_FDB_F_LEAF   (1 << 6) /* of a leaf of an E-Tree on its router */

/* the identifier of an Ethernet segment */
#define CRADLE_ESI_LEN 10

/* Where the frames of a bridge domain go which leave this router: a VTEP,
   under the VNI of the bridge domain, or a PE with the label it gave. An
   address may also be behind an Ethernet segment: behind each of the routers
   which SetEsNhg names for the segment. */
#define CRADLE_L2_REMOTE_VTEP 1
#define CRADLE_L2_REMOTE_PE   2
#define CRADLE_L2_REMOTE_SID  3 /* an SRv6 SID of a router: its End.DT2U or End.DT2M */
#define CRADLE_L2_REMOTE_ES   4

/* What the client asked for with an address or a slot and VPP does not do:
   the call is refused, with a status which says so. */
#define CRADLE_L2_ASKS_NEXTHOP (1 << 2) /* the nexthop to reach the remote by */

typedef struct
{
  uint8_t kind; /* CRADLE_L2_REMOTE_* */
  uint8_t asks; /* CRADLE_L2_ASKS_* */
  cradle_ip_t addr;
  uint32_t label;	       /* of CRADLE_L2_REMOTE_PE */
  uint8_t esi[CRADLE_ESI_LEN]; /* of CRADLE_L2_REMOTE_ES, or of a slot with has_esi */
  /* A slot to a PE for the frames of one Ethernet segment alone, which go
     with label2 under the label: the one the PE gave for the segment. */
  uint8_t has_esi;
  /* A slot to a PE for the frames of the leaves of an E-Tree alone, which
     go with label2 under the label: the one the PE gave for its leaves. */
  uint8_t has_leaf;
  uint32_t label2;
  /* The same to a SID: the frames of the leaves go to leaf_sid, the SID
     with what the router gave for its leaves as the argument. */
  cradle_ip_t leaf_sid;
  /* an address: it is of a leaf on the router it is behind */
  uint8_t is_leaf;
} cradle_l2_remote_addr_t;

/* FdbEvent.event */
#define CRADLE_FDB_EVENT_LEARN 0
#define CRADLE_FDB_EVENT_AGE   1

/* One event of WatchFdb: an address was learned on a port, or one which was
   is gone. */
typedef struct
{
  uint8_t mac[6];
  uint8_t event; /* CRADLE_FDB_EVENT_* */
  uint32_t bd;
  uint32_t port; /* the ifindex of Linux it was learned on */
} cradle_fdb_event_t;

/* DumpRequest.table, the tables which VPP has */
#define CRADLE_DUMP_L2	    0
#define CRADLE_DUMP_IPV4    1
#define CRADLE_DUMP_IPV6    2
#define CRADLE_DUMP_MPLS    3
#define CRADLE_DUMP_SRV6    4 /* the SIDs, then the nexthops with segments */
#define CRADLE_DUMP_NEXTHOP 5

/* One entry of a dump: a route, a label or a SID, with its nexthop if the
   client asked for it and it has one, or a nexthop, or the segments of one,
   or a group with its members, or an address of a bridge domain. */
typedef struct
{
  uint8_t is_route;
  uint8_t is_ilm;
  uint8_t is_sid;
  uint8_t is_fdb; /* mac in the bridge domain table_id; flags are CRADLE_FDB_F_*,
		     oif the port, gateway and label where a remote one is */
  uint8_t mac[6];
  uint8_t is_segs;     /* the segments of the nexthop id */
  uint8_t has_nexthop; /* of a route, a label or a SID: the nexthop is filled in */
  uint8_t has_gateway;
  uint8_t n_labels;
  uint8_t n_segs;
  uint8_t srv6_mode;  /* of segments, CRADLE_SRV6_MODE_* */
  cradle_ip_t prefix; /* of a route or of a SID */
  uint32_t table_id;  /* of a route, or which a label or a SID pops into */
  uint32_t flags;     /* of a route, CRADLE_FIB_F_*; of a SID, CRADLE_SRV6_FLAVOR_* */
  uint32_t label;     /* of a label */
  uint32_t action;    /* of a label, CRADLE_MPLS_OP_*; of a SID, CRADLE_SRV6_BH_* */
  uint32_t id;	      /* of the nexthop or of the group */
  cradle_ip_t gateway;
  uint32_t oif;	     /* the ifindex of Linux */
  uint32_t nh_flags; /* CRADLE_NH_F_* */
  uint32_t backup_id;
  uint32_t labels[CRADLE_MAX_LABELS]; /* of the nexthop, the outermost first */
  uint8_t segs[CRADLE_MAX_SEGS][16];  /* of segments, the first to be visited first */
  uint32_t *members;		      /* of a group, allocated with malloc() */
  uint32_t n_members;
} cradle_dump_entry_t;

/* One call. The arguments and the reply of each RPC are plain C. */
typedef struct cradle_req
{
  struct cradle_req *next; /* in the queue or the list it is in */
  void *call;		   /* of the gRPC side */
  uint32_t op;		   /* cradle_op_t */
  int32_t status;	   /* cradle_status_t, set by the main thread */
  char error[128];	   /* the message of a status which is not OK */

  /* Which client sent the call: what it gave as cradle-client-instance, 0 if
     it gave nothing. See the sessions of cradle.c. */
  uint64_t client;

  /* of the main thread: a call which takes several slices was begun */
  uint8_t is_started;

  union
  {
    struct
    {
      /* the reply, filled with cradle_req_add_stat() */
      cradle_stat_t *entries;
      uint32_t n_entries;
      uint32_t n_alloc;
    } get_stats;

    struct
    {
      char name[CRADLE_IFNAME_LEN];
      uint32_t vrf_id;
      uint32_t vlan;
      uint8_t l3;
    } set_port;

    struct
    {
      char name[CRADLE_IFNAME_LEN];
    } del_port;

    struct
    {
      uint32_t id;
      cradle_ip_t gateway;	   /* if has_gateway */
      char oif[CRADLE_IFNAME_LEN]; /* used when oif_index is 0 */
      uint32_t oif_index;	   /* the ifindex of Linux */
      uint32_t backup_id;
      uint32_t labels[CRADLE_MAX_LABELS]; /* the outermost first */
      uint8_t n_labels;
      uint8_t is_pipe; /* the labels get a TTL of their own, not that of the packet */
      uint8_t has_gateway;
      uint8_t is_ip6;
      /* symmetric IRB: the packet goes in a VXLAN tunnel of the L3 VNI to the
	 VTEP, as a frame to the router there */
      uint8_t has_vxlan;
      uint8_t vxlan_rmac[6];
      uint32_t vxlan_vni;
      cradle_ip_t vxlan_vtep;
      uint8_t n_segs;			 /* SRv6: the segments a packet is sent through */
      uint8_t srv6_mode;		 /* CRADLE_SRV6_MODE_* */
      uint8_t segs[CRADLE_MAX_SEGS][16]; /* the first to be visited first */
      /* GTP-U: the packet goes in a tunnel, from gtp_src to gtp_dst, which
	 are of one family */
      uint8_t has_gtp;
      cradle_ip_t gtp_src;
      cradle_ip_t gtp_dst;
      uint32_t gtp_teid;
    } set_nexthop;

    struct
    {
      uint32_t id;
      const uint32_t *members; /* of the gRPC side */
      uint32_t n_members;
    } set_nexthop_group;

    cradle_route_t add_route;

    struct
    {
      const cradle_route_t *routes; /* of the gRPC side */
      uint32_t n_routes;
      /* of the main thread, which may need several slices for a batch */
      uint32_t n_done;
      uint32_t n_failed;
    } add_route_batch;

    struct
    {
      cradle_ip_t prefix;
      uint32_t table_id;
    } del_route;

    struct
    {
      cradle_ip_t ip;
      uint8_t mac[6];
      char oif[CRADLE_IFNAME_LEN]; /* used when oif_index is 0 */
      uint32_t oif_index;
    } set_neighbor;

    struct
    {
      uint32_t label;
      uint32_t nexthop_id;
      uint32_t action;	  /* CRADLE_MPLS_OP_* */
      uint32_t table_id;  /* which CRADLE_MPLS_OP_POP_L3 pops into */
      uint8_t is_uniform; /* the packet which is popped gets the TTL of the label */
    } add_ilm;

    struct
    {
      uint32_t label;
    } del_ilm;

    struct
    {
      cradle_ip_t sid;	   /* the address, or the prefix of a micro-SID */
      uint32_t behavior;   /* CRADLE_SRV6_BH_* */
      uint32_t flavors;	   /* CRADLE_SRV6_FLAVOR_* */
      uint32_t table_id;   /* which the behaviours with a table look up in */
      uint32_t oif_index;  /* the ifindex of Linux, of the behaviours with an adjacency */
      uint32_t nexthop_id; /* the adjacency as a nexthop, 0 if nh6 is */
      cradle_ip_t nh6;	   /* the neighbour of the adjacency, if has_nh6 */
      uint8_t has_nh6;
      uint8_t lb_bits; /* of a micro-SID: the block, */
      uint8_t ln_bits; /* the node, */
      uint8_t fun_bits;
      uint8_t arg_bits;
    } add_local_sid;

    struct
    {
      cradle_ip_t sid;
    } del_local_sid;

    struct
    {
      cradle_ip_t addr;
    } set_srv6_encap_source;

    struct
    {
      uint32_t bd;
      uint32_t n_members; /* how many ports are named, 0 to delete */
    } set_l2_domain;

    struct
    {
      uint8_t mac[6];
      uint32_t bd;
      char port[CRADLE_IFNAME_LEN];
    } add_fdb_local;

    struct
    {
      uint8_t mac[6];
      uint32_t bd;
      cradle_l2_remote_addr_t remote;
    } add_fdb_remote;

    struct
    {
      uint8_t mac[6];
      uint32_t bd;
    } del_fdb_remote;

    struct
    {
      char port[CRADLE_IFNAME_LEN]; /* empty for any */
      uint32_t bd;		    /* 0 for any */
    } flush_fdb;

    struct
    {
      uint32_t vni;
      uint32_t bd;	 /* which an L2 VNI is bound to */
      uint32_t table_id; /* which an L3 VNI is bound to, if is_l3 */
      uint8_t rmac[6];	 /* of an L3 VNI: the MAC of this router */
      uint8_t is_l3;
    } set_vni;

    struct
    {
      uint32_t vni;
    } del_vni;

    struct
    {
      cradle_ip_t addr;
    } set_vtep_source;

    /* AddReplSlot and DelReplSlot */
    struct
    {
      uint32_t bd;
      cradle_l2_remote_addr_t remote;
    } repl_slot;

    struct
    {
      char port[CRADLE_IFNAME_LEN];
      uint32_t port_index; /* of Linux, if no name is given */
      cradle_l2_remote_addr_t remote;
      uint32_t remote_vni;
      uint32_t local_vni;
      uint32_t local_label;
      uint32_t vid;
      /* of a cross-connect to a SID: the SID the frames come back to */
      uint8_t has_local_sid;
      cradle_ip_t local_sid;
    } add_xconnect;

    struct
    {
      char port[CRADLE_IFNAME_LEN];
      uint32_t port_index;
      uint32_t vid;
    } del_xconnect;

    struct
    {
      /* Set by the gRPC side when the client is gone, while the main thread
	 may have the request: read and written with atomics only. */
      uint8_t is_cancelled;

      /* WatchFdb is executed in parts, as a dump is, and has no last part:
	 first what is learned by now, then what changes as it changes. The
	 main thread keeps the request while it has nothing to say. These
	 are its, and stay from part to part. */
      uint8_t has_begun;
      uint8_t is_tail;	 /* what was learned before the call is said */
      uint64_t cursor;	 /* where the next part starts */
      uint64_t tail_seq; /* the first event after what was learned before */

      /* the reply, filled with cradle_req_add_fdb_event() */
      cradle_fdb_event_t *events;
      uint32_t n_events;
      uint32_t n_alloc;
    } watch_fdb;

    struct
    {
      uint8_t esi[CRADLE_ESI_LEN];
      uint32_t esi_label;
      const char (*ports)[CRADLE_IFNAME_LEN]; /* of the gRPC side */
      uint32_t n_ports;
    } set_es;

    struct
    {
      uint8_t esi[CRADLE_ESI_LEN];
    } del_es;

    struct
    {
      uint8_t esi[CRADLE_ESI_LEN];
      uint32_t bd;
      uint8_t is_df;
      uint8_t is_single_active;
    } set_es_role;

    struct
    {
      uint8_t esi[CRADLE_ESI_LEN];
      const cradle_ip_t *vteps; /* of the gRPC side */
      uint32_t n_vteps;
    } set_es_peers;

    struct
    {
      uint8_t esi[CRADLE_ESI_LEN];
      uint32_t bd;
      const cradle_l2_remote_addr_t *members; /* of the gRPC side */
      uint32_t n_members;
      uint8_t is_single_active;
    } set_es_nhg;

    struct
    {
      char port[CRADLE_IFNAME_LEN];
      uint8_t is_leaf;
    } set_etree_role;

    struct
    {
      uint32_t label; /* 0 for none */
    } set_etree_leaf_label;

    struct
    {
      uint32_t arg; /* 0 for none */
    } set_etree_leaf_arg;

    struct
    {
      uint32_t bd;
      cradle_ip_t addr;
      uint8_t is_leaf_only;
    } set_etree_remote;

    struct
    {
      cradle_ip_t addr;
      uint32_t label;
      uint8_t is_root_only;
    } set_etree_root_only;

    struct
    {
      uint8_t sid[16];
      uint32_t hop_limit_threshold;
      uint32_t n_branches;
      cradle_repl_branch_t branches[CRADLE_MAX_REPL_BRANCHES];
    } set_repl_seg;

    struct
    {
      uint8_t sid[16];
    } del_repl_seg;

    struct
    {
      uint32_t ctx;
      cradle_ip_t prefix;
      uint32_t behavior; /* CRADLE_SRV6_BH_END_DT4, _DT6 or _DT46 */
      uint32_t table_id;
    } add_mirror_route;

    struct
    {
      uint32_t ctx;
      cradle_ip_t prefix;
    } del_mirror_route;

    struct
    {
      cradle_ip_t dst;
      uint32_t teid;
      uint32_t table_id;       /* where the packet of the tunnel is looked up */
      uint32_t match_table_id; /* of the port the tunnel comes in at */
    } add_gtp_pdr;

    struct
    {
      cradle_ip_t dst;
      uint32_t teid;
      uint32_t match_table_id;
    } del_gtp_pdr;

    struct
    {
      uint32_t discr;
      cradle_ip_t local;
      cradle_ip_t peer;
      uint32_t tx_us;
      uint32_t detect_mult;
      char oif[CRADLE_IFNAME_LEN];
    } arm_bfd_echo;

    struct
    {
      uint32_t discr;
      uint32_t detect_us;
    } arm_bfd_detect;

    struct
    {
      uint32_t discr;
    } disarm_bfd; /* of both kinds */

    struct
    {
      /* as of WatchFdb, and at the same place: see cradle_req_cancel() */
      uint8_t is_cancelled;

      /* WatchBfd is executed in parts as WatchFdb is: first the sessions
	 which are down by now, then those which go down. These are of the
	 main thread. */
      uint8_t has_begun;
      uint64_t cursor; /* the next event of the ring */

      /* the reply, filled with cradle_req_add_bfd_event() */
      cradle_bfd_event_t *events;
      uint32_t n_events;
      uint32_t n_alloc;
    } watch_bfd;

    struct
    {
      /* the reply */
      uint64_t routes4;
    } get_fib_summary;

    struct
    {
      /* the reply: what was removed */
      uint64_t routes;
      uint64_t nexthops; /* and groups */
      uint64_t ports;
    } resync_end;

    struct
    {
      uint32_t table; /* CRADLE_DUMP_* */
      uint32_t table_id;
      uint8_t resolve;

      /* A dump is executed in parts. The main thread fills in one part of
	 the reply with cradle_req_add_dump_entry() and says where the next
	 one starts; the gRPC side sends the part and, unless it was the
	 last, frees it and queues the request again. */
      uint8_t is_last;
      uint64_t cursor;
      cradle_dump_entry_t *entries;
      uint32_t n_entries;
      uint32_t n_alloc;
    } dump;
  };
} cradle_req_t;

/* Requests from many threads to one. The fd of the queue is written when
   the queue gets its first request, so the taker is woken once for a burst. */
typedef struct
{
  cradle_req_t *head; /* newest first, read and written with atomics only */
  int efd;
} cradle_queue_t;

typedef enum
{
  CRADLE_SERVER_STOPPED = 0,
  CRADLE_SERVER_STARTING,
  CRADLE_SERVER_LISTENING,
  CRADLE_SERVER_FAILED,
} cradle_server_state_t;

typedef struct
{
  cradle_queue_t requests; /* threads of grpc++ -> main thread */
  cradle_queue_t replies;  /* main thread -> control thread */

  /* written by the control thread, error before state; read with
     cradle_bridge_get_state() */
  uint32_t state;
  char error[256];

  /* counted by the gRPC side, read with cradle_counter_get() */
  uint64_t n_calls;   /* given to the main thread */
  uint64_t n_refused; /* answered UNAVAILABLE because VPP is stopping */
  uint64_t n_invalid; /* answered INVALID_ARGUMENT, an argument was not read */

  /* written by the control thread before state: the errno with which its
     CPUs were refused, 0 if they were not */
  int32_t affinity_errno;

  void *server; /* of the gRPC side */
} cradle_bridge_t;

/* bridge.c */

/* 0, or -errno if the fds of the queues cannot be created */
int cradle_bridge_init (cradle_bridge_t *b);
void cradle_bridge_free (cradle_bridge_t *b);

uint32_t cradle_bridge_get_state (cradle_bridge_t *b);
void cradle_bridge_set_state (cradle_bridge_t *b, uint32_t state, const char *error);

void cradle_counter_inc (uint64_t *c);
uint64_t cradle_counter_get (uint64_t *c);

void cradle_queue_push (cradle_queue_t *q, cradle_req_t *r);

/* Pushes requests which are linked with next from newest to oldest, with one
   wake for all of them. */
void cradle_queue_push_list (cradle_queue_t *q, cradle_req_t *newest, cradle_req_t *oldest);

/* Everything which is queued, oldest first and linked with next. Only one
   thread at a time may take from a queue. */
cradle_req_t *cradle_queue_take (cradle_queue_t *q);

void cradle_queue_wake (cradle_queue_t *q);

/* Whether something is queued, for the taker: one load, nothing is written. */
static inline int
cradle_queue_is_pending (cradle_queue_t *q)
{
  return __atomic_load_n (&q->head, __ATOMIC_RELAXED) != 0;
}

/* Clears the fd of the queue, to be called before cradle_queue_take(). */
void cradle_queue_ack (cradle_queue_t *q);

/* Blocks until the fd of the queue is written, and clears it. */
void cradle_queue_wait (cradle_queue_t *q);

void cradle_req_fail (cradle_req_t *r, cradle_status_t status, const char *error);

/* 0, or -1 without memory */
int cradle_req_add_stat (cradle_req_t *r, const char *name, uint64_t packets);

/* A new entry of the part of a dump, all zero, or 0 without memory. */
cradle_dump_entry_t *cradle_req_add_dump_entry (cradle_req_t *r);

/* A new event of the part of a WatchFdb, all zero, or 0 without memory. */
cradle_fdb_event_t *cradle_req_add_fdb_event (cradle_req_t *r);

/* A new event of the part of a WatchBfd, all zero, or 0 without memory. */
cradle_bfd_event_t *cradle_req_add_bfd_event (cradle_req_t *r);

/* Whether the client of a WatchFdb or of a WatchBfd is gone, and saying so. */
int cradle_req_is_cancelled (cradle_req_t *r);
void cradle_req_cancel (cradle_req_t *r);

/* Copies the members of a group into an entry. 0, or -1 without memory. */
int cradle_dump_entry_set_members (cradle_dump_entry_t *e, const uint32_t *members, uint32_t n);

/* Frees what the main thread allocated for the reply. */
void cradle_req_free_reply (cradle_req_t *r);

/* server.cc */

typedef struct
{
  const char *socket_path; /* absolute, where the server listens */
  uint32_t socket_mode;	   /* of the file of the socket, e.g. 0660 */

  /* The CPUs the threads of the gRPC side run on. With none they stay where
     a new thread is put, which is the CPU of the main thread. */
  const uint32_t *cpus;
  uint32_t n_cpus;

  /* What GetCapabilities answers, which the gRPC side does by itself. */
  const char *version;
  uint64_t instance;
} cradle_server_config_t;

/* Creates the control thread, which starts the server. The outcome is in
   the state of the bridge, and requests is woken when it is known. 0, or
   -errno if the thread cannot be created. */
int cradle_server_start (cradle_bridge_t *b, const cradle_server_config_t *c);

/* Answers UNAVAILABLE to what is queued, stops the server and joins the
   control thread. The caller no longer takes from requests. */
void cradle_server_stop (cradle_bridge_t *b);
