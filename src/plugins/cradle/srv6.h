/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Kunihiro Ishiguro
 */

/* The SRv6 calls of the contract, see srv6.c. Everything here belongs to the
   main thread but what the node of srv6_node.c reads, which is said so. */

#pragma once

#include <vnet/srv6/sr.h>

#include <cradle/l3.h>

/* A local SID as the client set it, and what it was made of in VPP. */
typedef struct
{
  ip6_address_t addr;
  u8 len;
  u8 behavior; /* CRADLE_SRV6_BH_* */
  u8 flavors;  /* CRADLE_SRV6_FLAVOR_* */
  u8 lb_bits;  /* of a micro-SID: the block, which is not shifted */
  u32 table_id;
  u32 oif_index;
  u32 nexthop_id;
  /* of the behaviours with an adjacency: the neighbour and the interface of
     VPP it was made with */
  ip46_address_t nh;
  u32 sw_if_index;
  u8 has_nh;	/* the client named the neighbour, not a nexthop */
  u8 has_table; /* the behaviour looks up in table_id */
  u8 has_bd;	/* table_id is a bridge domain, which the SID is one of */
  u8 is_xc;	/* the SID of a cross-connect, which made it: sw_if_index is where
		   its frames come in */
  u8 arg_bits;	/* of a SID of a bridge domain: the argument behind the SID */
  u16 epoch;
} cradle_sid_t;

/* What an End.DT46 SID has beyond a SID of VPP: the tables. It is the
   plugin_mem of the SID, and the workers read it. */
typedef struct
{
  u32 table_id;
  u32 fib_index[FIB_PROTOCOL_IP_MAX];
} cradle_srv6_dt46_t;

/* What a SID of a bridge domain has, End.DT2U and End.DT2M: where the
   frames which are sent to it come in. The plugin_mem of the SID, as
   above. The SID of a cross-connect, End.DX2 and End.DX2V, has the same
   and no bridge domain: its frames come in at the interface which is
   connected to the port. */
typedef struct
{
  u32 bd_id; /* ~0: of a cross-connect */
  u32 bd_index;
  u32 sw_if_index;
  u32 port_sw_if_index; /* of a cross-connect: what is connected, to be shown */
  u8 arg_bits;
} cradle_srv6_dt2_t;

typedef struct
{
  cradle_sid_t *sids; /* pool */
  uword *sid_by_key;  /* by address and length */

  /* End.DT46, which VPP does not have: a behaviour of this plugin, by the
     number VPP gave it. */
  dpo_type_t dt46_dpo_type;
  u16 dt46_behavior;

  /* End.DT2U and End.DT2M, the same */
  dpo_type_t dt2_dpo_type;
  u16 dt2_behavior;

  /* The address a packet which is given segments is sent from. Without one
     it is the one of VPP, "set sr encaps source". */
  ip6_address_t encap_source;
  u8 has_encap_source;

  /* The addresses the nexthops with segments have in VPP: the prefix, and
     the id of the nexthop in the last 32 bits. */
  ip6_address_t bsid_prefix;

  /* Two tables of this plugin in which such an address leads to the policy,
     one for the IPv4 routes and one for the IPv6 routes. Both are IPv6
     tables. ~0 until the first nexthop with segments. */
  u32 steer_fib_index[FIB_PROTOCOL_IP_MAX];

  /* counters */
  u32 n_policies;
  u64 n_sid_adds;
  u64 n_sid_dels;
  u64 n_sid_dels_absent;
  u64 n_sid_errors;
  u64 n_policy_adds;
  u64 n_policy_dels;
  u64 n_policy_errors;
} cradle_srv6_main_t;

extern cradle_srv6_main_t cradle_srv6_main;
extern vlib_node_registration_t cradle_srv6_end_dt46_node;
extern vlib_node_registration_t cradle_srv6_end_dt2_node;

/* The calls. Each sets the status of the request. */
void cradle_srv6_add_local_sid (vlib_main_t *vm, cradle_req_t *r);
void cradle_srv6_del_local_sid (vlib_main_t *vm, cradle_req_t *r);
void cradle_srv6_set_encap_source (vlib_main_t *vm, cradle_req_t *r);

/* The address the packets of this router to a SID are sent from. */
void cradle_srv6_encap_source (ip6_address_t *addr);

/* The SID of a cross-connect: what is sent to it is a frame which comes in
   at sw_if_index, the interface the port is connected to. A SID a client
   set with the address before is replaced, as one it sets again is. 0, or
   -1 with what is wrong. */
int cradle_srv6_xc_sid_add (vlib_main_t *vm, const ip6_address_t *addr, u32 sw_if_index,
			    u32 port_sw_if_index, int is_vlan, l3_err_t *e);
/* The SID goes, if it is still the one of that interface. */
void cradle_srv6_xc_sid_del (vlib_main_t *vm, const ip6_address_t *addr, u32 sw_if_index);

/* The segments of a nexthop, n of them, 0 for none: its SR policy is made,
   changed or removed. 0, or -1 with the error set; the nexthop then has the
   segments and no policy, and a route through it is refused. */
int cradle_srv6_nexthop_set (vlib_main_t *vm, cradle_nexthop_t *nh, const u8 (*segs)[16],
			     u32 n_segs, u8 mode, l3_err_t *e);

/* The nexthop goes, with the workers stopped. */
void cradle_srv6_nexthop_free (cradle_nexthop_t *nh);

/* The path of a route of the family route_proto through the segments of a
   nexthop. 0, or -1 with the error set. */
int cradle_srv6_nexthop_path (cradle_nexthop_t *nh, fib_protocol_t route_proto,
			      fib_route_path_t *path, l3_err_t *e);

/* Whether the path is one cradle_srv6_nexthop_path() made. */
int cradle_srv6_path_has_segs (const fib_route_path_t *path);

/* One part of the dump of the SIDs and of the segments. 0, or -1 without
   memory. */
int cradle_srv6_dump (cradle_req_t *r);

/* 0, or -1 without memory */
int cradle_srv6_add_stats (cradle_req_t *r);

/* With the workers stopped: every SID goes, or those which were not set in
   the epoch, whose number is returned. The policies go with their nexthops. */
void cradle_srv6_flush (vlib_main_t *vm);
u32 cradle_srv6_sweep (vlib_main_t *vm, u16 epoch);
void cradle_srv6_epoch_restart (void);

/* Whether a SID looks up in the table. */
int cradle_srv6_table_is_used (u32 table_id);

clib_error_t *cradle_srv6_set_bsid_prefix (const ip6_address_t *prefix, u32 len);

u8 *format_cradle_sid (u8 *s, va_list *args);
u8 *format_cradle_srv6_behavior (u8 *s, va_list *args);
