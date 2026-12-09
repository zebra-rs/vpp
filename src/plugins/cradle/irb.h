/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Kunihiro Ishiguro
 */

/*
 * Symmetric IRB of EVPN over VXLAN: a VNI which belongs to a table, and the
 * nexthops which route into it. See irb.c.
 */

#ifndef __cradle_irb_h__
#define __cradle_irb_h__

#include <cradle/bridge.h>
#include <cradle/l3.h>

/* An L3 VNI: a bridge domain of VPP of the plugin's own, with one routed
   interface in it. It is there while SetVni names it or a nexthop routes
   into it. */
typedef struct
{
  u32 vni;
  u32 table_id; /* of Linux, if is_set */
  u8 rmac[6];	/* of this router, if is_set */
  u32 bd_id;	/* of VPP */
  u32 bd_index;
  u32 sw_if_index; /* the routed interface of the bridge domain */
  u32 n_remotes;
  u16 epoch;
  u8 is_set; /* SetVni said the table and the address: packets get through */
  u8 is_ip_enabled;
} cradle_l3vni_t;

typedef struct
{
  ip46_address_t addr;
  u32 vni;
  u8 is_ip6;
  u8 pad[3];
} cradle_irb_remote_key_t;

/* The router at another VTEP, for one L3 VNI: a tunnel in the bridge domain
   of the VNI, and the address of that router behind it. */
typedef struct
{
  cradle_irb_remote_key_t key;
  u8 rmac[6];
  u32 sw_if_index; /* the tunnel, ~0 if there is none */
  ip46_address_t tunnel_src;
  u32 n_nexthops; /* which route through it */
  u8 has_failed;  /* VPP refused the tunnel */
} cradle_irb_remote_t;

typedef struct
{
  cradle_l3vni_t *vnis; /* pool */
  uword *vni_by_vni;

  cradle_irb_remote_t *remotes; /* pool */
  uword *remote_by_key;
} cradle_irb_main_t;

extern cradle_irb_main_t cradle_irb_main;

/* SetVni of an L3 VNI. Sets the status of the request. */
void cradle_irb_set_vni (vlib_main_t *vm, cradle_req_t *r);

/* The VNI is no longer an L3 VNI: DelVni, or SetVni made it the VNI of a
   bridge domain. 1 if it was one. */
int cradle_irb_unset_vni (vlib_main_t *vm, u32 vni);

/* The nexthop routes into an L3 VNI, to the router with the address rmac at
   the VTEP, or with vtep 0 it does so no more. 0, or -1 with the error set:
   the nexthop then routes into none, and a route through it is one through
   its gateway. */
int cradle_irb_nexthop_set (vlib_main_t *vm, cradle_nexthop_t *nh, const cradle_ip_t *vtep, u32 vni,
			    const u8 *rmac, l3_err_t *e);

/* The nexthop goes. */
void cradle_irb_nexthop_free (vlib_main_t *vm, cradle_nexthop_t *nh);

/* The path of a route through a nexthop which routes into an L3 VNI. */
void cradle_irb_nexthop_path (cradle_nexthop_t *nh, fib_route_path_t *path);

u8 *format_cradle_irb_nexthop (u8 *s, va_list *args);

/* The address of this VTEP of a family was set, changed or removed: the
   tunnels are made again. */
void cradle_irb_source_changed (vlib_main_t *vm, int is_ip6);

int cradle_irb_table_is_used (u32 table_id);
int cradle_irb_is_empty (void);

/* The L3 VNIs are set no more, all of them or those not set in the epoch.
   One which a nexthop still routes into stays for it, and lets nothing
   through. */
void cradle_irb_flush (vlib_main_t *vm);
void cradle_irb_sweep (vlib_main_t *vm, u16 epoch);

/* 0, or -1 without memory */
int cradle_irb_add_stats (cradle_req_t *r);

void cradle_irb_show (vlib_main_t *vm);

#endif /* __cradle_irb_h__ */
