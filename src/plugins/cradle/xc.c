/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Kunihiro Ishiguro
 */

/*
 * The cross-connects of the contract: EVPN VPWS (RFC 8214), a wire between
 * a port here and a port of one other PE.
 *
 * VPP has what it takes. An interface can be connected to another one
 * (`set interface l2 xconnect`): every frame which comes in at the first
 * goes out of the second, and no address is looked at. So a cross-connect
 * is the port connected to a tunnel, and the tunnel to the port.
 *
 *  - To a VTEP the tunnel is a VXLAN tunnel, with the VNI the other PE said
 *    it takes the frames under. The frames of that PE come under the VNI
 *    this PE said. If that is the same one, they come in at the same tunnel.
 *    If it is another, a tunnel of VPP having one VNI, they come in at a
 *    second tunnel, which is connected to the port and which nothing is
 *    sent to; what comes in at the first one is then dropped.
 *
 *  - To a PE the tunnel is an MPLS tunnel which carries frames, as for a
 *    bridge domain, see l2.c: to the address of the PE under its label. The
 *    label this PE said is an entry of the MPLS FIB which gives the frame
 *    under it to that tunnel as one which came in there, and so to the port.
 *
 *  - To a SID there is no tunnel of VPP. The port is connected to a relay
 *    of the plugin, see relay.h, which is of no bridge domain and puts each
 *    frame in an IPv6 packet to the SID, as the relay of a SID of a bridge
 *    domain does. The SID this PE said, End.DX2, is a SID of the plugin
 *    which gives the frame in a packet to it to that relay as one which
 *    came in there, and so to the port: see srv6.c. It is made and goes
 *    with the cross-connect; AddLocalSid does not make one.
 *
 * A cross-connect of one VLAN of a port is the same with a sub-interface of
 * the port, which VPP gives the frames with that tag, and which is made for
 * it. The tag stays on the frame, both ways. Each such service has a VNI, a
 * label or a SID of its own, so nothing has to be told apart by the tag
 * where the frames come back: the table the contract names for that, the
 * one of End.DX2V, is not needed.
 *
 * As with the remotes of a bridge domain, a cross-connect is kept as the
 * client said it, and what VPP has of it is made when it can be: a VXLAN
 * tunnel needs the address of this VTEP.
 */

#include <cradle/cradle.h>
#include <cradle/l2.h>
#include <cradle/relay.h>
#include <cradle/srv6.h>
#include <cradle/xc.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/fib/fib_table.h>
#include <vnet/l2/l2_input.h>
#include <vnet/mpls/mpls.h>

cradle_xc_main_t cradle_xc_main;

static uword
xc_key (u32 phy_sw_if_index, u32 vid)
{
  return ((uword) phy_sw_if_index << 12) | vid;
}

static cradle_xc_t *
xc_find (u32 phy_sw_if_index, u32 vid)
{
  cradle_xc_main_t *xm = &cradle_xc_main;
  uword *p = hash_get (xm->xc_by_port, xc_key (phy_sw_if_index, vid));

  return p ? pool_elt_at_index (xm->xcs, p[0]) : 0;
}

int
cradle_xc_port_is_used (u32 sw_if_index)
{
  return xc_find (sw_if_index, 0) != 0;
}

static void
xc_label_prefix (u32 label, fib_prefix_t *pfx)
{
  clib_memset (pfx, 0, sizeof (*pfx));
  pfx->fp_proto = FIB_PROTOCOL_MPLS;
  pfx->fp_len = 21;
  pfx->fp_label = label;
  pfx->fp_eos = MPLS_EOS;
  pfx->fp_payload_proto = DPO_PROTO_ETHERNET;
}

static void
xc_label_remove (cradle_xc_t *xc)
{
  cradle_l3_main_t *lm = &cradle_l3_main;
  fib_prefix_t pfx;

  if (!xc->has_label)
    return;

  xc_label_prefix (xc->local_id, &pfx);
  fib_table_entry_delete (lm->mpls_fib_index, &pfx, lm->fib_src);
  xc->has_label = 0;
}

/* A label is what the last call said it is, as it is among the labels of
   AddIlm: a client which starts again may give the label of a cross-connect
   to something else before it says the cross-connect again, or never does.
   The cross-connect which had it stays, with nothing coming in. */
void
cradle_xc_label_release (vlib_main_t *vm, u32 label)
{
  cradle_xc_main_t *xm = &cradle_xc_main;
  cradle_xc_t *xc;

  pool_foreach (xc, xm->xcs)
    if (xc->kind == CRADLE_L2_REMOTE_PE && xc->local_id == label)
      {
	xc_label_remove (xc);
	xc->local_id = 0;
      }
}

static u8 *
format_xc_remote (u8 *s, va_list *args)
{
  const cradle_xc_t *xc = va_arg (*args, cradle_xc_t *);
  int is_vtep = xc->kind == CRADLE_L2_REMOTE_VTEP;

  if (xc->kind == CRADLE_L2_REMOTE_SID)
    return format (s, "SID %U", format_ip6_address, &xc->addr.ip6);

  return format (s, "%s %U %s %u", is_vtep ? "VTEP" : "PE", format_ip46_address, &xc->addr,
		 xc->is_ip6 ? IP46_TYPE_IP6 : IP46_TYPE_IP4, is_vtep ? "VNI" : "label",
		 xc->remote_id);
}

/* Whether what is connected is still there and still connected to the
   tunnel: an interface which was deleted is not to be touched, and one
   which VPP took out of the cross-connect is as it should be. */
static int
xc_port_is_there (const cradle_xc_t *xc)
{
  vnet_main_t *vnm = vnet_get_main ();
  l2_input_config_t *config;

  if (xc->sw_if_index == ~0 ||
      pool_is_free_index (vnm->interface_main.sw_interfaces, xc->sw_if_index) ||
      xc->sw_if_index >= vec_len (l2input_main.configs))
    return 0;

  config = vec_elt_at_index (l2input_main.configs, xc->sw_if_index);
  return l2_input_is_xconnect (config) && config->output_sw_if_index == xc->tx_sw_if_index;
}

/* linux-cp may be set to make a device of Linux for each sub-interface
   which is made in VPP (`lcp-auto-subint`). One which is cross-connected
   gives Linux nothing, and the device would be told of by Linux in turn,
   later, when the sub-interface may be gone again, and linux-cp would make
   it anew. So linux-cp is told that it is Linux which is being followed
   while the sub-interface is made and deleted, and does nothing. The state
   before is returned. */
static int
xc_lcp_quiet (int is_quiet)
{
  cradle_l3_main_t *lm = &cradle_l3_main;
  int was;

  if (lm->lcp_get_netlink_processing_active == 0)
    return 0;

  was = lm->lcp_get_netlink_processing_active ();
  lm->lcp_set_netlink_processing_active (is_quiet);
  return was;
}

/* The sub-interface of the VLAN of the port: the one which is there, which
   is someone else's and is used as it is, or one which is made, as `create
   sub-interfaces <port> <vid>` makes it. */
static int
xc_sub_get (vlib_main_t *vm, cradle_xc_t *xc)
{
  vnet_main_t *vnm = vnet_get_main ();
  vnet_interface_main_t *im = &vnm->interface_main;
  u64 key = ((u64) xc->phy_sw_if_index << 32) | xc->vid;
  vnet_sw_interface_t template = {
    .type = VNET_SW_INTERFACE_TYPE_SUB,
    .flood_class = VNET_FLOOD_CLASS_NORMAL,
    .sup_sw_if_index = xc->phy_sw_if_index,
    .sub.id = xc->vid,
    .sub.eth.flags.one_tag = 1,
    .sub.eth.flags.exact_match = 1,
    .sub.eth.outer_vlan_id = xc->vid,
  };
  clib_error_t *error;
  u32 sub = ~0;
  int was_quiet;
  uword *p;

  if ((p = hash_get_mem (im->sw_if_index_by_sup_and_sub, &key)))
    {
      xc->sw_if_index = p[0];
      return 0;
    }

  vlib_worker_thread_barrier_sync (vm);
  was_quiet = xc_lcp_quiet (1);
  if ((error = vnet_create_sw_interface (vnm, &template, &sub)) == 0)
    {
      hash_set (
	vnet_get_sup_hw_interface (vnm, xc->phy_sw_if_index)->sub_interface_sw_if_index_by_id,
	xc->vid, sub);
      hash_set_mem_alloc (&im->sw_if_index_by_sup_and_sub, &key, sub);
      vnet_sw_interface_set_flags (vnm, sub, VNET_SW_INTERFACE_FLAG_ADMIN_UP);
    }
  xc_lcp_quiet (was_quiet);
  vlib_worker_thread_barrier_release (vm);

  if (error)
    {
      log_err ("cross-connect of %v: VPP did not make the interface of VLAN %u: %U", xc->port,
	       xc->vid, format_clib_error, error);
      clib_error_free (error);
      return -1;
    }

  xc->sw_if_index = sub;
  xc->owns_sub = 1;
  return 0;
}

static void
xc_sub_put (vlib_main_t *vm, cradle_xc_t *xc)
{
  u32 sub = xc->sw_if_index;
  int was_quiet;

  if (xc->vid == 0)
    return;

  /* first, so that this is not taken for someone else deleting it */
  xc->sw_if_index = ~0;
  if (!xc->owns_sub)
    return;
  xc->owns_sub = 0;

  vlib_worker_thread_barrier_sync (vm);
  was_quiet = xc_lcp_quiet (1);
  vnet_delete_sub_interface (sub);
  xc_lcp_quiet (was_quiet);
  vlib_worker_thread_barrier_release (vm);
}

/* Under the barrier. */
static int
xc_connect (vlib_main_t *vm, u32 from, u32 to)
{
  return set_int_l2_mode (vm, vnet_get_main (), MODE_L2_XC, from, 0, L2_BD_PORT_TYPE_NORMAL, 0, to);
}

/* What VPP has of the cross-connect goes: the port is an interface as any
   other again, which is routed. VPP does that itself as the tunnel it is
   connected to is deleted, and here it is done before, in one step. */
static void
xc_unrealize (vlib_main_t *vm, cradle_xc_t *xc)
{
  if (xc->tx_sw_if_index != ~0)
    {
      vlib_worker_thread_barrier_sync (vm);
      if (xc_port_is_there (xc))
	set_int_l2_mode (vm, vnet_get_main (), MODE_L3, xc->sw_if_index, 0, L2_BD_PORT_TYPE_NORMAL,
			 0, 0);
      vlib_worker_thread_barrier_release (vm);

      xc_label_remove (xc);

      if (xc->kind == CRADLE_L2_REMOTE_SID)
	{
	  if (xc->has_sid)
	    cradle_srv6_xc_sid_del (vm, &xc->local_sid, xc->tx_sw_if_index);
	  xc->has_sid = 0;
	  cradle_relay_del (vm, xc->relay);
	  xc->relay = ~0;
	}
      else if (xc->kind == CRADLE_L2_REMOTE_PE)
	cradle_l2_mpls_tunnel_del (vm, xc->tx_sw_if_index);
      else
	{
	  cradle_l2_tunnel_del (vm, &xc->tunnel_src, &xc->addr, xc->is_ip6, xc->remote_id);
	  if (xc->rx_sw_if_index != ~0)
	    cradle_l2_tunnel_del (vm, &xc->tunnel_src, &xc->addr, xc->is_ip6, xc->local_id);
	}
      xc->tx_sw_if_index = xc->rx_sw_if_index = ~0;
    }

  xc_sub_put (vm, xc);
}

/* The header of the packets to the SID. */
static void
xc_encap_set (vlib_main_t *vm, cradle_xc_t *xc)
{
  cradle_relay_t *r;

  cradle_relay_change_begin (vm);
  r = cradle_relay_get (xc->relay);
  r->has_encap = 1;
  cradle_srv6_encap_source (&r->encap_src);
  r->encap_dst = xc->addr.ip6;
  cradle_relay_change_end (vm);
}

/* Makes the tunnels and connects them, if VPP has what they are made of. */
static void
xc_realize (vlib_main_t *vm, cradle_xc_t *xc)
{
  cradle_l3_main_t *lm = &cradle_l3_main;
  u32 tx = ~0, rx = ~0;
  int rv;

  if (xc->tx_sw_if_index != ~0 || xc->has_failed)
    return;

  if (xc->kind == CRADLE_L2_REMOTE_VTEP && !cradle_l2_has_vtep_source (xc->is_ip6))
    return;

  if (xc->vid && xc->sw_if_index == ~0 && xc_sub_get (vm, xc) < 0)
    {
      xc->has_failed = 1;
      return;
    }

  if (xc->kind == CRADLE_L2_REMOTE_SID)
    {
      if ((rv = cradle_relay_add (vm, ~0 /* no bd */, 0, 0, &xc->relay)) == 0)
	{
	  xc_encap_set (vm, xc);
	  tx = cradle_relay_get (xc->relay)->sw_if_index;
	}
    }
  else if (xc->kind == CRADLE_L2_REMOTE_PE)
    {
      cradle_l3_mpls_start (vm);
      rv = cradle_l2_mpls_tunnel_add (vm, &xc->addr, xc->is_ip6, xc->remote_id, 0, ~0 /* no bd */,
				      0, &tx);
    }
  else
    {
      rv = cradle_l2_tunnel_add (vm, &xc->addr, xc->is_ip6, xc->remote_id, ~0 /* no bd */, 0, &tx,
				 &xc->tunnel_src);
      if (rv == 0 && xc->local_id && xc->local_id != xc->remote_id &&
	  (rv = cradle_l2_tunnel_add (vm, &xc->addr, xc->is_ip6, xc->local_id, ~0, 0, &rx,
				      &xc->tunnel_src)))
	{
	  cradle_l2_tunnel_del (vm, &xc->tunnel_src, &xc->addr, xc->is_ip6, xc->remote_id);
	  tx = ~0;
	}
    }

  if (rv)
    {
      log_err ("cross-connect of %v: VPP did not make the tunnel to %U, error %d", xc->port,
	       format_xc_remote, xc, rv);
      xc_sub_put (vm, xc);
      xc->has_failed = 1;
      return;
    }

  xc->tx_sw_if_index = tx;
  xc->rx_sw_if_index = rx;

  /* VPP sends a frame out of an interface which is itself bridged or
     connected, and out of no other: the tunnel is connected to the port
     whether frames come in at it or not. If none are to, because none come
     back or because they come back under another VNI, at the second
     tunnel, what does come in at it is dropped. */
  vlib_worker_thread_barrier_sync (vm);
  rv = xc_connect (vm, xc->sw_if_index, tx);
  if (rv == 0)
    rv = xc_connect (vm, tx, xc->sw_if_index);
  /* nothing comes in at a relay but what a SID gives it */
  if (rv == 0 && xc->kind != CRADLE_L2_REMOTE_SID && (rx != ~0 || xc->local_id == 0))
    l2input_intf_bitmap_enable (tx, L2INPUT_FEAT_XCONNECT, 0);
  if (rv == 0 && rx != ~0)
    rv = xc_connect (vm, rx, xc->sw_if_index);
  vlib_worker_thread_barrier_release (vm);

  if (rv)
    {
      log_err ("cross-connect of %v: VPP did not connect the port and the tunnel, error %d",
	       xc->port, rv);
      xc_unrealize (vm, xc);
      xc->has_failed = 1;
      return;
    }

  if (xc->kind == CRADLE_L2_REMOTE_PE && xc->local_id)
    {
      fib_route_path_t *paths = 0, path = {
	.frp_proto = DPO_PROTO_ETHERNET,
	.frp_sw_if_index = tx,
	.frp_flags = FIB_ROUTE_PATH_INTF_RX,
	.frp_fib_index = ~0,
	.frp_weight = 1,
      };
      fib_prefix_t pfx;

      vec_add1 (paths, path);
      xc_label_prefix (xc->local_id, &pfx);
      fib_table_entry_update (lm->mpls_fib_index, &pfx, lm->fib_src, FIB_ENTRY_FLAG_NONE, paths);
      vec_free (paths);
      xc->has_label = 1;
    }

  if (xc->kind == CRADLE_L2_REMOTE_SID && xc->has_local_sid)
    {
      l3_err_t e;

      if (cradle_srv6_xc_sid_add (vm, &xc->local_sid, tx, xc->sw_if_index, xc->vid != 0, &e) < 0)
	{
	  log_err ("cross-connect of %v: SID %U: %s", xc->port, format_ip6_address, &xc->local_sid,
		   e.msg);
	  xc_unrealize (vm, xc);
	  xc->has_failed = 1;
	  return;
	}
      xc->has_sid = 1;
    }
}

static void
xc_free (vlib_main_t *vm, cradle_xc_t *xc)
{
  cradle_xc_main_t *xm = &cradle_xc_main;

  xc_unrealize (vm, xc);
  hash_unset (xm->xc_by_port, xc_key (xc->phy_sw_if_index, xc->vid));
  vec_free (xc->port);
  pool_put (xm->xcs, xc);
}

static int
xc_add (vlib_main_t *vm, cradle_req_t *r, l3_err_t *e)
{
  cradle_xc_main_t *xm = &cradle_xc_main;
  const cradle_l2_remote_addr_t *ra = &r->add_xconnect.remote;
  int is_vtep = ra->kind == CRADLE_L2_REMOTE_VTEP;
  int is_sid = ra->kind == CRADLE_L2_REMOTE_SID;
  int has_local_sid = r->add_xconnect.has_local_sid;
  u32 remote_id = is_vtep ? r->add_xconnect.remote_vni : ra->label;
  u32 local_id = is_vtep ? r->add_xconnect.local_vni : r->add_xconnect.local_label;
  u32 vid = r->add_xconnect.vid;
  ip6_address_t local_sid = {};
  ip46_address_t addr;
  lcp_itf_pair_t *lip;
  cradle_xc_t *xc;
  u32 sw_if_index;

  if (vid > 4094)
    return l3_fail (e, CRADLE_STATUS_INVALID_ARGUMENT, "%u is not a VLAN", vid);

  l3_mk_addr (&ra->addr, &addr);
  if (is_sid && !ra->addr.is_ip6)
    return l3_fail (e, CRADLE_STATUS_INVALID_ARGUMENT, "a SID is an IPv6 address");
  if (ip46_address_is_zero (&addr) || ip46_address_is_multicast (&addr))
    return l3_fail (e, CRADLE_STATUS_INVALID_ARGUMENT, "%U is not %s", format_ip46_address, &addr,
		    ra->addr.is_ip6 ? IP46_TYPE_IP6 : IP46_TYPE_IP4,
		    is_sid  ? "a SID" :
		    is_vtep ? "the address of a VTEP" :
			      "the address of a PE");
  if (has_local_sid && !is_sid)
    return l3_fail (e, CRADLE_STATUS_INVALID_ARGUMENT,
		    "a SID to come back to is of a cross-connect to a SID");

  if (is_sid)
    {
      /* a SID is all there is: no VNI and no label, either way */
      remote_id = local_id = 0;
      if (has_local_sid)
	{
	  clib_memcpy (&local_sid, r->add_xconnect.local_sid.addr, sizeof (local_sid));
	  if (ip6_address_is_zero (&local_sid) || ip6_address_is_multicast (&local_sid))
	    return l3_fail (e, CRADLE_STATUS_INVALID_ARGUMENT, "%U is not a SID",
			    format_ip6_address, &local_sid);
	}
    }
  else if (is_vtep)
    {
      if (remote_id == 0 || remote_id > 0xffffff || local_id > 0xffffff)
	return l3_fail (e, CRADLE_STATUS_INVALID_ARGUMENT, "%u is not a VNI",
			local_id > 0xffffff ? local_id : remote_id);
      if (!cradle_l2_has_vxlan ())
	return l3_fail (e, CRADLE_STATUS_FAILED_PRECONDITION, "the vxlan plugin is not loaded");
    }
  else if (remote_id < CRADLE_LABEL_MIN_UNRESERVED || remote_id > CRADLE_LABEL_MAX ||
	   (local_id && (local_id < CRADLE_LABEL_MIN_UNRESERVED || local_id > CRADLE_LABEL_MAX)))
    return l3_fail (
      e, CRADLE_STATUS_INVALID_ARGUMENT, "label %u: reserved, or not a label of 20 bits",
      remote_id < CRADLE_LABEL_MIN_UNRESERVED || remote_id > CRADLE_LABEL_MAX ? remote_id :
										local_id);

  if ((lip = l3_pair_find (r->add_xconnect.port_index, r->add_xconnect.port, e)) == 0)
    return -1;
  sw_if_index = lip->lip_phy_sw_if_index;

  if (vid == 0 && cradle_l2_port_is_bridged (sw_if_index))
    return l3_fail (e, CRADLE_STATUS_FAILED_PRECONDITION,
		    "the port is one of a bridge domain, and cannot be cross-connected as well");
  if (vid && vnet_get_sw_interface (vnet_get_main (), sw_if_index)->type !=
	       VNET_SW_INTERFACE_TYPE_HARDWARE)
    return l3_fail (e, CRADLE_STATUS_UNIMPLEMENTED,
		    "a VLAN of a port which is a VLAN itself is not implemented");

  xc = xc_find (sw_if_index, vid);

  /* the same one again */
  if (xc && xc->kind == ra->kind && xc->is_ip6 == ra->addr.is_ip6 &&
      ip46_address_is_equal (&xc->addr, &addr) && xc->remote_id == remote_id &&
      xc->local_id == local_id && xc->has_local_sid == has_local_sid &&
      ip6_address_is_equal (&xc->local_sid, &local_sid) && !(is_sid && xc->has_failed))
    {
      xc->epoch = cradle_l3_main.epoch;
      return 0;
    }

  if (xc)
    xc_unrealize (vm, xc);

  /* the label is this cross-connect's from now on, whatever it was */
  if (!is_vtep && !is_sid && local_id)
    {
      cradle_l3_mpls_start (vm);
      cradle_l3_label_release (vm, local_id);
      cradle_xc_label_release (vm, local_id);
    }

  if (xc == 0)
    {
      pool_get_zero (xm->xcs, xc);
      xc->phy_sw_if_index = sw_if_index;
      xc->vid = vid;
      xc->sw_if_index = vid ? ~0 : sw_if_index;
      xc->tx_sw_if_index = xc->rx_sw_if_index = ~0;
      xc->relay = ~0;
      hash_set (xm->xc_by_port, xc_key (sw_if_index, vid), xc - xm->xcs);
    }

  vec_reset_length (xc->port);
  if (r->add_xconnect.port[0])
    xc->port = format (xc->port, "%s", r->add_xconnect.port);
  else
    xc->port = format (xc->port, "%v", lip->lip_host_name);

  xc->kind = ra->kind;
  xc->is_ip6 = ra->addr.is_ip6;
  xc->addr = addr;
  xc->remote_id = remote_id;
  xc->local_id = local_id;
  xc->local_sid = local_sid;
  xc->has_local_sid = has_local_sid;
  xc->epoch = cradle_l3_main.epoch;
  xc->has_failed = 0;

  xc_realize (vm, xc);
  /* what makes the way to a SID is there or is not, and does not come
     later: the client is told */
  if (is_sid && xc->has_failed)
    return l3_fail (e, CRADLE_STATUS_FAILED_PRECONDITION,
		    "VPP did not make the cross-connect to the SID, see its log");
  return 0;
}

void
cradle_xc_add (vlib_main_t *vm, cradle_req_t *r)
{
  cradle_xc_main_t *xm = &cradle_xc_main;
  l3_err_t e;

  if (xc_add (vm, r, &e) < 0)
    {
      xm->n_errors++;
      cradle_req_fail (r, e.status, e.msg);
      return;
    }
  xm->n_adds++;
}

/* A cross-connect which is not there is not an error. */
void
cradle_xc_del (vlib_main_t *vm, cradle_req_t *r)
{
  cradle_xc_main_t *xm = &cradle_xc_main;
  cradle_xc_t *xc = 0, *i;
  lcp_itf_pair_t *lip;
  l3_err_t e;

  if ((lip = l3_pair_find (r->del_xconnect.port_index, r->del_xconnect.port, &e)))
    xc = xc_find (lip->lip_phy_sw_if_index, r->del_xconnect.vid);
  else
    /* the interface is gone from linux-cp: by the name it was added with */
    pool_foreach (i, xm->xcs)
      if (r->del_xconnect.port[0] && i->vid == r->del_xconnect.vid &&
	  vec_len (i->port) == strlen (r->del_xconnect.port) &&
	  clib_memcmp (i->port, r->del_xconnect.port, vec_len (i->port)) == 0)
	xc = i;

  if (xc == 0)
    {
      xm->n_dels_absent++;
      return;
    }

  xc_free (vm, xc);
  xm->n_dels++;
}

void
cradle_xc_source_changed (vlib_main_t *vm, int is_ip6)
{
  cradle_xc_main_t *xm = &cradle_xc_main;
  cradle_xc_t *xc;

  pool_foreach (xc, xm->xcs)
    if (xc->kind == CRADLE_L2_REMOTE_VTEP && xc->is_ip6 == is_ip6)
      {
	xc_unrealize (vm, xc);
	xc->has_failed = 0;
	xc_realize (vm, xc);
      }
}

void
cradle_xc_srv6_source_changed (vlib_main_t *vm)
{
  cradle_xc_main_t *xm = &cradle_xc_main;
  cradle_xc_t *xc;

  pool_foreach (xc, xm->xcs)
    if (xc->kind == CRADLE_L2_REMOTE_SID && xc->tx_sw_if_index != ~0)
      xc_encap_set (vm, xc);
}

/* An interface which is deleted takes its cross-connects with it: VPP has
   the port out of them by itself, but not the tunnels, which would give
   what comes in to an interface which is no more. A sub-interface which the
   plugin deletes itself is not seen here, see xc_sub_put(). */
static clib_error_t *
xc_sw_interface_add_del (vnet_main_t *vnm, u32 sw_if_index, u32 is_add)
{
  cradle_xc_main_t *xm = &cradle_xc_main;
  u32 *gone = 0, *i;
  cradle_xc_t *xc;

  if (is_add)
    return 0;

  pool_foreach (xc, xm->xcs)
    if (xc->sw_if_index == sw_if_index || xc->phy_sw_if_index == sw_if_index)
      vec_add1 (gone, xc - xm->xcs);

  vec_foreach (i, gone)
    {
      xc = pool_elt_at_index (xm->xcs, *i);
      /* VPP is deleting it */
      if (xc->sw_if_index == sw_if_index)
	xc->owns_sub = 0;
      xc_free (vlib_get_main (), xc);
    }
  vec_free (gone);
  return 0;
}

VNET_SW_INTERFACE_ADD_DEL_FUNCTION (xc_sw_interface_add_del);

int
cradle_xc_is_empty (void)
{
  return pool_elts (cradle_xc_main.xcs) == 0;
}

static u32
xc_remove (vlib_main_t *vm, int is_all, u16 epoch)
{
  cradle_xc_main_t *xm = &cradle_xc_main;
  u32 *gone = 0, *i, n;
  cradle_xc_t *xc;

  pool_foreach (xc, xm->xcs)
    if (is_all || xc->epoch != epoch)
      vec_add1 (gone, xc - xm->xcs);

  vec_foreach (i, gone)
    xc_free (vm, pool_elt_at_index (xm->xcs, *i));

  n = vec_len (gone);
  vec_free (gone);
  return n;
}

void
cradle_xc_flush (vlib_main_t *vm)
{
  xc_remove (vm, 1, 0);
}

u32
cradle_xc_sweep (vlib_main_t *vm, u16 epoch)
{
  return xc_remove (vm, 0, epoch);
}

int
cradle_xc_add_stats (cradle_req_t *r)
{
  cradle_xc_main_t *xm = &cradle_xc_main;
  struct
  {
    char *name;
    u64 value;
  } stats[] = {
    { "xconnects", pool_elts (xm->xcs) }, { "xconnect_adds", xm->n_adds },
    { "xconnect_dels", xm->n_dels },	  { "xconnect_dels_absent", xm->n_dels_absent },
    { "xconnect_errors", xm->n_errors },
  };

  for (int i = 0; i < ARRAY_LEN (stats); i++)
    if (cradle_req_add_stat (r, stats[i].name, stats[i].value) < 0)
      return -1;
  return 0;
}

void
cradle_xc_show (vlib_main_t *vm)
{
  cradle_xc_main_t *xm = &cradle_xc_main;
  vnet_main_t *vnm = vnet_get_main ();
  cradle_xc_t *xc;

  pool_foreach (xc, xm->xcs)
    {
      int is_vtep = xc->kind == CRADLE_L2_REMOTE_VTEP;
      u8 *s = format (0, "cross-connect %v", xc->port);

      if (xc->vid)
	s = format (s, " VLAN %u", xc->vid);
      s = format (s, ": to %U, ", format_xc_remote, xc);

      if (xc->tx_sw_if_index != ~0)
	s = format (s, "%U", format_vnet_sw_if_index_name, vnm, xc->tx_sw_if_index);
      else
	s = format (s, "no tunnel%s", xc->has_failed ? ", VPP refused it" : "");

      if (xc->kind == CRADLE_L2_REMOTE_SID)
	{
	  if (xc->has_local_sid)
	    s = format (s, ", back to SID %U", format_ip6_address, &xc->local_sid);
	  else
	    s = format (s, ", nothing comes back");
	}
      else if (xc->local_id == 0)
	s = format (s, ", nothing comes back");
      else
	{
	  s = format (s, ", back under %s %u", is_vtep ? "VNI" : "label", xc->local_id);
	  if (xc->rx_sw_if_index != ~0)
	    s = format (s, " at %U", format_vnet_sw_if_index_name, vnm, xc->rx_sw_if_index);
	}
      vlib_cli_output (vm, "%v", s);
      vec_free (s);
    }
}
