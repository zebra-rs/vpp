/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Kunihiro Ishiguro
 */

#pragma once

#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vnet/udp/udp_packet.h>
#include <vnet/adj/adj.h>
#include <vnet/dpo/dpo.h>

#include <cradle/l3.h>

/* The header of GTP-U with none of its optional fields, TS 29.281. */
typedef CLIB_PACKED (struct {
  u8 flags;
  u8 type;
  u16 length; /* of what is behind these eight bytes */
  u32 teid;
}) cradle_gtpu_header_t;

#define CRADLE_GTPU_PORT 2152
/* version 1, GTP and not GTP', no extension, no sequence number, no N-PDU
   number */
#define CRADLE_GTPU_FLAGS	 0x30
#define CRADLE_GTPU_FLAGS_MASK	 0xf0
#define CRADLE_GTPU_FLAG_EXT	 0x04
#define CRADLE_GTPU_FLAGS_OPTION 0x07 /* any of the three: four more bytes */
#define CRADLE_GTPU_TYPE_GPDU	 0xff

#define CRADLE_GTPU_TTL 64

/* The tunnel of a nexthop: what is put in front of a packet, and where the
   packet then goes. The workers read it. */
typedef struct
{
  u32 nexthop_id;
  u32 teid;
  ip46_address_t src;
  ip46_address_t dst;
  /* With an interface, the neighbour the packets are sent to: the gateway
     of the nexthop or, without one, the other end of the tunnel. Without
     an interface the other end is looked up in the default table. */
  ip46_address_t nh;
  u32 sw_if_index; /* ~0 for none */
  adj_index_t adj;
  u8 is_ip6; /* of the tunnel, not of what is in it */
  u8 rewrite_len;
  u8 rewrite[sizeof (ip6_header_t) + sizeof (udp_header_t) + sizeof (cradle_gtpu_header_t)];
} cradle_gtp_tunnel_t;

/* A tunnel which comes in: the address it is sent to, its TEID, and the
   table of the port it comes in at. */
typedef struct
{
  ip46_address_t dst;
  u32 teid;
  u32 fib_index; /* of the family of dst */
  u32 is_ip6;
  u32 pad;
} cradle_gtp_pdr_key_t;

typedef struct
{
  ip46_address_t dst;
  u32 teid;
  u32 match_table_id;
  u32 match_fib_index; /* of match_table_id, of the family of dst */
  u32 table_id;	       /* where the packet of the tunnel is looked up */
  u32 fib_index[FIB_PROTOCOL_IP_MAX];
  u16 epoch;
  u8 is_ip6;
} cradle_gtp_pdr_t;

typedef struct
{
  cradle_gtp_tunnel_t *tunnels; /* pool, the index is that of the object of the FIB */
  cradle_gtp_pdr_t *pdrs;	/* pool */
  uword *pdr_by_key;		/* which the workers read */
  u32 n_pdrs[FIB_PROTOCOL_IP_MAX];

  dpo_type_t dpo_type;

  /* Two tables of this plugin in which the address of a nexthop leads to
     its tunnel, one for the IPv4 routes and one for the IPv6 routes, as
     those of the nexthops with segments, see srv6.c. ~0 until the first
     tunnel. */
  u32 fib_index[FIB_PROTOCOL_IP_MAX];

  /* counters */
  u64 n_tunnel_sets;
  u64 n_tunnel_errors;
  u64 n_pdr_adds;
  u64 n_pdr_dels;
  u64 n_pdr_errors;
} cradle_gtp_main_t;

extern cradle_gtp_main_t cradle_gtp_main;
extern vlib_node_registration_t cradle_gtp_encap_node;
extern vlib_node_registration_t cradle_gtp4_decap_node;
extern vlib_node_registration_t cradle_gtp6_decap_node;

/* The tunnel of a nexthop is made, changed or, with no dst, removed. 0, or
   -1 with the error set: the nexthop then is one which asks for a tunnel
   and has none, and a route through it is refused. */
int cradle_gtp_nexthop_set (vlib_main_t *vm, cradle_nexthop_t *nh, const cradle_ip_t *src,
			    const cradle_ip_t *dst, u32 teid, l3_err_t *e);

/* The nexthop goes, with the workers stopped. */
void cradle_gtp_nexthop_free (cradle_nexthop_t *nh);

/* The path of a route of the family route_proto into the tunnel of a
   nexthop which has one. */
void cradle_gtp_nexthop_path (cradle_nexthop_t *nh, fib_protocol_t route_proto,
			      fib_route_path_t *path);

/* The calls. Each sets the status of the request. */
void cradle_gtp_add_pdr (vlib_main_t *vm, cradle_req_t *r);
void cradle_gtp_del_pdr (vlib_main_t *vm, cradle_req_t *r);

/* 0, or -1 without memory */
int cradle_gtp_add_stats (cradle_req_t *r);

/* With the workers stopped: every tunnel which comes in goes, or those
   which were not set in the epoch, whose number is returned. The tunnels of
   the nexthops go with them. */
void cradle_gtp_flush (vlib_main_t *vm);
u32 cradle_gtp_sweep (vlib_main_t *vm, u16 epoch);
void cradle_gtp_epoch_restart (void);

int cradle_gtp_table_is_used (u32 table_id);
int cradle_gtp_is_empty (void);

u8 *format_cradle_gtp_nexthop (u8 *s, va_list *args);
u8 *format_cradle_gtp_pdr (u8 *s, va_list *args);
