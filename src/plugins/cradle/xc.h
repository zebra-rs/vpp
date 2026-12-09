/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Kunihiro Ishiguro
 */

/*
 * The cross-connects of EVPN VPWS: a port whose frames all go to one other
 * PE, and the frames of that PE which all go to the port. See xc.c.
 */

#ifndef __cradle_xc_h__
#define __cradle_xc_h__

#include <cradle/bridge.h>
#include <cradle/l3.h>

typedef struct
{
  u8 *port;	       /* as the client named it, for what is shown */
  u32 phy_sw_if_index; /* the interface of the port */
  u32 vid;	       /* the VLAN of the port which is connected, 0: all of it */
  /* What is connected: the port, or its sub-interface of the VLAN, which
     is ~0 while there is none. */
  u32 sw_if_index;
  /* the other end: a VTEP, a PE or a SID, CRADLE_L2_REMOTE_* */
  ip46_address_t addr;
  u32 remote_id; /* the VNI or the label the frames are sent under */
  u32 local_id;	 /* the one they come in under, 0 if none was said */
  /* The tunnel the port is connected to, ~0 while VPP cannot make it. The
     frames from the other end come in at it as well, but for a VTEP which
     is sent to under another VNI than it sends under: a tunnel of VPP has
     one VNI, and the frames come in at a second one. */
  u32 tx_sw_if_index;
  u32 rx_sw_if_index;
  ip46_address_t tunnel_src; /* which the VXLAN tunnels were made with */
  /* To a SID: the SID the frames come back to, if one was said, and the
     relay which stands for the other end, which tx_sw_if_index is of. */
  ip6_address_t local_sid;
  u32 relay;
  u16 epoch;
  u8 kind;
  u8 is_ip6;
  u8 owns_sub;	/* the sub-interface was made for the cross-connect */
  u8 has_label; /* the label is in the MPLS FIB */
  u8 has_local_sid;
  u8 has_sid; /* the SID is one of VPP */
  u8 has_failed;
} cradle_xc_t;

typedef struct
{
  cradle_xc_t *xcs;  /* pool */
  uword *xc_by_port; /* by the interface of the port and the VLAN */

  u64 n_adds;
  u64 n_dels;
  u64 n_dels_absent;
  u64 n_errors;
} cradle_xc_main_t;

extern cradle_xc_main_t cradle_xc_main;

/* The calls. Each sets the status of the request. */
void cradle_xc_add (vlib_main_t *vm, cradle_req_t *r);
void cradle_xc_del (vlib_main_t *vm, cradle_req_t *r);

/* Whether an interface is a port all of which is cross-connected. */
int cradle_xc_port_is_used (u32 sw_if_index);

/* AddIlm says what the label is from now on: a cross-connect whose frames
   came in under it has nothing coming in any more. */
void cradle_xc_label_release (vlib_main_t *vm, u32 label);

/* This VTEP has another address of the family, or none: the tunnels which
   are made of it are made again, or go until VPP can make them. */
void cradle_xc_source_changed (vlib_main_t *vm, int is_ip6);
/* The address the packets to a SID are sent from has changed. */
void cradle_xc_srv6_source_changed (vlib_main_t *vm);

int cradle_xc_is_empty (void);
void cradle_xc_flush (vlib_main_t *vm);
/* The cross-connects which were not added again in the resync go. How
   many. */
u32 cradle_xc_sweep (vlib_main_t *vm, u16 epoch);
int cradle_xc_add_stats (cradle_req_t *r);
void cradle_xc_show (vlib_main_t *vm);

#endif /* __cradle_xc_h__ */
