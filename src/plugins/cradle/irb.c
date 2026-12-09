/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Kunihiro Ishiguro
 */

/*
 * Symmetric IRB of EVPN over VXLAN (RFC 9135): a route of a table whose
 * packets leave in a VXLAN tunnel under the VNI of the table, the L3 VNI, as
 * Ethernet frames to the router at the other VTEP, which routes them again.
 *
 * VPP has no such nexthop. It has what one is made of:
 *
 * - For an L3 VNI, a bridge domain which is not one of the contract and has
 *   an id the client cannot name, from the highest one down. Nothing is
 *   learned and nothing is flooded in it. Its one routed interface (a BVI,
 *   a loopback of VPP) has the address of this router, the one SetVni says
 *   and BGP advertises, and is in the table of the VNI. So a frame which
 *   comes out of a tunnel of the bridge domain to that address is routed in
 *   the table.
 *
 * - For a router at another VTEP, a VXLAN tunnel in that bridge domain, as
 *   those of l2.c, an entry of the L2 FIB which says that the address of
 *   that router is behind the tunnel, and a neighbour of the BVI: the
 *   address of the VTEP has the address of that router. The neighbour makes
 *   no route in the table, where the address of a VTEP means nothing.
 *
 * - A route through such a nexthop is a route through the BVI to the
 *   address of the VTEP: VPP writes the two router addresses in front of
 *   the packet and gives it to the bridge domain, which finds the tunnel.
 *   The address is one of the family of the VTEP whatever the family of
 *   the route.
 *
 * The gateway and the interface of the nexthop, by which the VTEP is
 * reached, are not used: VPP looks the address of the VTEP up itself.
 *
 * VPP takes a frame out of a tunnel only if it has the tunnel: from a VTEP
 * no route leads to, nothing is accepted.
 *
 * The client sends SetVni, the address of this VTEP and the nexthops in any
 * order. The BVI is there from the first of them which names the VNI, so
 * that a route always has an interface to go through, and is up once SetVni
 * said the table.
 */

#include <cradle/cradle.h>
#include <cradle/irb.h>
#include <cradle/l2.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/ethernet/mac_address.h>
#include <vnet/ip-neighbor/ip_neighbor.h>
#include <vnet/ip/ip.h>
#include <vnet/l2/l2_bd.h>
#include <vnet/l2/l2_fib.h>
#include <vnet/l2/l2_input.h>

cradle_irb_main_t cradle_irb_main;

static cradle_l3vni_t *
irb_vni_find (u32 vni)
{
  cradle_irb_main_t *im = &cradle_irb_main;
  uword *p = hash_get (im->vni_by_vni, vni);

  return p ? pool_elt_at_index (im->vnis, p[0]) : 0;
}

static u8 *
format_irb_remote_key (u8 *s, va_list *args)
{
  cradle_irb_remote_key_t *key = va_arg (*args, cradle_irb_remote_key_t *);

  return format (s, "VTEP %U", format_ip46_address, &key->addr, IP46_TYPE_ANY);
}

/* The BVI takes packets of both families, or none. It has no address,
   which would do that in VPP. With the workers stopped. */
static void
irb_vni_ip_enable (cradle_l3vni_t *v, int is_enable)
{
  if (v->is_ip_enabled == is_enable)
    return;

  ip4_sw_interface_enable_disable (v->sw_if_index, is_enable);
  ip6_sw_interface_enable_disable (v->sw_if_index, is_enable);
  v->is_ip_enabled = is_enable;
}

/* The BVI is in the table of the VNI, or in the default one. With the
   workers stopped. */
static int
irb_vni_bind (cradle_l3vni_t *v, u32 table_id)
{
  fib_protocol_t fproto;
  int rv = 0;

  irb_vni_ip_enable (v, 0);
  FOR_EACH_FIB_IP_PROTOCOL (fproto)
  rv = rv ? rv : ip_table_bind (fproto, v->sw_if_index, table_id);
  irb_vni_ip_enable (v, 1);
  return rv;
}

/* The L3 VNI, which is made if it is not there: its bridge domain and its
   BVI, down and without the address of this router. 0 with the error set
   if VPP makes neither. */
static cradle_l3vni_t *
irb_vni_get (vlib_main_t *vm, u32 vni, l3_err_t *e)
{
  cradle_irb_main_t *im = &cradle_irb_main;
  vnet_main_t *vnm = vnet_get_main ();
  cradle_l3vni_t *v = irb_vni_find (vni);
  l2_bridge_domain_add_del_args_t a = { .forward = 1, .is_add = 1 };
  u32 bd_index, sw_if_index = ~0;
  u8 mac[6] = { 0 };
  int rv;

  if (v)
    return v;

  for (a.bd_id = L2_BD_ID_MAX; a.bd_id && bd_find_index (&bd_main, a.bd_id) != ~0; a.bd_id--)
    ;

  vlib_worker_thread_barrier_sync (vm);

  if ((rv = bd_add_del (&a)) || (bd_index = bd_find_index (&bd_main, a.bd_id)) == ~0)
    {
      vlib_worker_thread_barrier_release (vm);
      l3_fail (e, CRADLE_STATUS_INTERNAL, "VPP did not make a bridge domain for VNI %u, error %d",
	       vni, rv);
      return 0;
    }

  if ((rv = vnet_create_loopback_interface (&sw_if_index, mac, 0, ~0)) ||
      (rv = set_int_l2_mode (vm, vnm, MODE_L2_BRIDGE, sw_if_index, bd_index, L2_BD_PORT_TYPE_BVI, 0,
			     0)))
    {
      if (sw_if_index != ~0)
	vnet_delete_loopback_interface (sw_if_index);
      a.is_add = 0;
      bd_add_del (&a);
      vlib_worker_thread_barrier_release (vm);
      l3_fail (e, CRADLE_STATUS_INTERNAL,
	       "VPP did not make a routed interface for VNI %u, error %d", vni, rv);
      return 0;
    }

  pool_get_zero (im->vnis, v);
  v->vni = vni;
  v->bd_id = a.bd_id;
  v->bd_index = bd_index;
  v->sw_if_index = sw_if_index;
  hash_set (im->vni_by_vni, vni, v - im->vnis);

  irb_vni_ip_enable (v, 1);
  vlib_worker_thread_barrier_release (vm);
  return v;
}

/* The L3 VNI goes if nothing names it. */
static void
irb_vni_put (vlib_main_t *vm, cradle_l3vni_t *v)
{
  cradle_irb_main_t *im = &cradle_irb_main;
  l2_bridge_domain_add_del_args_t a = { .bd_id = v->bd_id };
  int rv;

  if (v->is_set || v->n_remotes)
    return;

  vlib_worker_thread_barrier_sync (vm);
  irb_vni_ip_enable (v, 0);
  /* VPP takes the interface out of the bridge domain as it deletes it */
  if ((rv = vnet_delete_loopback_interface (v->sw_if_index)) || (rv = bd_add_del (&a)))
    log_err ("VNI %u: VPP did not remove what was made for it, error %d", v->vni, rv);
  vlib_worker_thread_barrier_release (vm);

  hash_unset (im->vni_by_vni, v->vni);
  pool_put (im->vnis, v);
}

/*
 * The routers at the other VTEPs
 */

static void
irb_remote_mk_ip (const cradle_irb_remote_t *rem, ip_address_t *ip)
{
  clib_memset (ip, 0, sizeof (*ip));
  ip_addr_version (ip) = rem->key.is_ip6 ? AF_IP6 : AF_IP4;
  ip_addr_46 (ip) = rem->key.addr;
}

/* The address of the router is behind the tunnel, if there is one. */
static void
irb_remote_install (cradle_l3vni_t *v, cradle_irb_remote_t *rem)
{
  if (rem->sw_if_index != ~0)
    l2fib_add_entry (rem->rmac, v->bd_index, rem->sw_if_index, L2FIB_ENTRY_RESULT_FLAG_STATIC);
}

static void
irb_remote_uninstall (cradle_l3vni_t *v, cradle_irb_remote_t *rem)
{
  if (rem->sw_if_index != ~0)
    l2fib_del_entry (rem->rmac, v->bd_index, rem->sw_if_index);
}

/* Makes the tunnel, if this VTEP has an address of the family. */
static void
irb_remote_realize (vlib_main_t *vm, cradle_l3vni_t *v, cradle_irb_remote_t *rem)
{
  u32 sw_if_index;
  int rv;

  if (rem->sw_if_index != ~0 || rem->has_failed || !cradle_l2_has_vtep_source (rem->key.is_ip6))
    return;

  if ((rv = cradle_l2_tunnel_add (vm, &rem->key.addr, rem->key.is_ip6, v->vni, v->bd_index,
				  0 /* is_flooded */, &sw_if_index, &rem->tunnel_src)))
    {
      log_err ("L3 VNI %u, %U: VPP did not make the tunnel, error %d", v->vni,
	       format_irb_remote_key, &rem->key, rv);
      rem->has_failed = 1;
      return;
    }

  rem->sw_if_index = sw_if_index;
  irb_remote_install (v, rem);
}

static void
irb_remote_unrealize (vlib_main_t *vm, cradle_l3vni_t *v, cradle_irb_remote_t *rem)
{
  if (rem->sw_if_index == ~0)
    return;

  irb_remote_uninstall (v, rem);
  cradle_l2_tunnel_del (vm, &rem->tunnel_src, &rem->key.addr, rem->key.is_ip6, v->vni);
  rem->sw_if_index = ~0;
}

/* The address of the router at the VTEP, for the BVI and for the bridge
   domain. */
static int
irb_remote_set_rmac (vlib_main_t *vm, cradle_l3vni_t *v, cradle_irb_remote_t *rem, const u8 *rmac,
		     l3_err_t *e)
{
  mac_address_t mac;
  ip_address_t ip;
  int rv;

  irb_remote_uninstall (v, rem);
  clib_memcpy (rem->rmac, rmac, sizeof (rem->rmac));
  irb_remote_install (v, rem);

  irb_remote_mk_ip (rem, &ip);
  mac_address_from_bytes (&mac, rmac);

  vlib_worker_thread_barrier_sync (vm);
  rv = ip_neighbor_add (&ip, &mac, v->sw_if_index,
			IP_NEIGHBOR_FLAG_STATIC | IP_NEIGHBOR_FLAG_NO_FIB_ENTRY, 0);
  vlib_worker_thread_barrier_release (vm);

  if (rv)
    return l3_fail (e, CRADLE_STATUS_INTERNAL,
		    "L3 VNI %u: VPP did not take the router at %U as a neighbour, error %d", v->vni,
		    format_irb_remote_key, &rem->key, rv);
  return 0;
}

/* The router at the VTEP goes if no nexthop routes through it: with its
   tunnel, unless is_kept says a resync is open. A client which takes over
   gives its nexthops ids of its own, and may give the id of the one nexthop
   which routes through here to another before it has set the one which
   takes its place. The routes of the last client still go through the
   tunnel, and from the other side packets still come: it stays until the
   resync ends, see cradle_irb_sweep(). */
static void
irb_remote_put (vlib_main_t *vm, cradle_l3vni_t *v, cradle_irb_remote_t *rem, int is_kept)
{
  cradle_irb_main_t *im = &cradle_irb_main;
  ip_address_t ip;

  if (rem->n_nexthops || is_kept)
    return;

  irb_remote_unrealize (vm, v, rem);
  irb_remote_mk_ip (rem, &ip);
  vlib_worker_thread_barrier_sync (vm);
  ip_neighbor_del (&ip, v->sw_if_index);
  vlib_worker_thread_barrier_release (vm);

  cradle_l2_hash_unset (&im->remote_by_key, &rem->key);
  pool_put (im->remotes, rem);
  v->n_remotes--;
}

void
cradle_irb_source_changed (vlib_main_t *vm, int is_ip6)
{
  cradle_irb_main_t *im = &cradle_irb_main;
  cradle_irb_remote_t *rem;

  pool_foreach (rem, im->remotes)
    if (rem->key.is_ip6 == is_ip6)
      {
	cradle_l3vni_t *v = irb_vni_find (rem->key.vni);

	irb_remote_unrealize (vm, v, rem);
	rem->has_failed = 0;
	irb_remote_realize (vm, v, rem);
      }
}

/*
 * The nexthops
 */

void
cradle_irb_nexthop_free (vlib_main_t *vm, cradle_nexthop_t *nh)
{
  cradle_irb_main_t *im = &cradle_irb_main;
  cradle_irb_remote_t *rem;
  cradle_l3vni_t *v;

  if (nh->irb_remote == 0)
    return;

  rem = pool_elt_at_index (im->remotes, nh->irb_remote - 1);
  v = irb_vni_find (rem->key.vni);
  nh->irb_remote = 0;
  rem->n_nexthops--;
  irb_remote_put (vm, v, rem, cradle_l3_main.is_resyncing);
  irb_vni_put (vm, v);
}

int
cradle_irb_nexthop_set (vlib_main_t *vm, cradle_nexthop_t *nh, const cradle_ip_t *vtep, u32 vni,
			const u8 *rmac, l3_err_t *e)
{
  cradle_irb_main_t *im = &cradle_irb_main;
  cradle_irb_remote_key_t key;
  cradle_irb_remote_t *rem;
  cradle_l3vni_t *v;
  uword *p;

  if (vtep == 0)
    {
      cradle_irb_nexthop_free (vm, nh);
      return 0;
    }

  if (!cradle_l2_has_vxlan ())
    {
      cradle_irb_nexthop_free (vm, nh);
      return l3_fail (e, CRADLE_STATUS_FAILED_PRECONDITION, "the vxlan plugin is not loaded");
    }

  clib_memset (&key, 0, sizeof (key));
  key.vni = vni;
  key.is_ip6 = vtep->is_ip6;
  l3_mk_addr (vtep, &key.addr);

  /* the same one again: the address of the router may be another */
  if (nh->irb_remote)
    {
      rem = pool_elt_at_index (im->remotes, nh->irb_remote - 1);
      if (clib_memcmp (&rem->key, &key, sizeof (key)) == 0)
	{
	  if (clib_memcmp (rem->rmac, rmac, sizeof (rem->rmac)) == 0)
	    return 0;
	  return irb_remote_set_rmac (vm, irb_vni_find (vni), rem, rmac, e);
	}
    }

  /* The new one is taken before the old one is given up: the VNI of both
     stays if it is the same. */
  if ((v = irb_vni_get (vm, vni, e)) == 0)
    {
      cradle_irb_nexthop_free (vm, nh);
      return -1;
    }

  if (im->remote_by_key && (p = hash_get_mem (im->remote_by_key, &key)))
    rem = pool_elt_at_index (im->remotes, p[0]);
  else
    {
      pool_get_zero (im->remotes, rem);
      rem->key = key;
      rem->sw_if_index = ~0;
      if (im->remote_by_key == 0)
	im->remote_by_key = hash_create_mem (0, sizeof (key), sizeof (uword));
      cradle_l2_hash_set (&im->remote_by_key, &key, sizeof (key), rem - im->remotes);
      v->n_remotes++;
    }
  rem->n_nexthops++;

  cradle_irb_nexthop_free (vm, nh);
  /* the pools may have moved */
  v = irb_vni_find (vni);
  rem = pool_elt_at_index (im->remotes, hash_get_mem (im->remote_by_key, &key)[0]);
  nh->irb_remote = rem - im->remotes + 1;

  irb_remote_realize (vm, v, rem);
  return irb_remote_set_rmac (vm, v, rem, rmac, e);
}

void
cradle_irb_nexthop_path (cradle_nexthop_t *nh, fib_route_path_t *path)
{
  cradle_irb_main_t *im = &cradle_irb_main;
  cradle_irb_remote_t *rem = pool_elt_at_index (im->remotes, nh->irb_remote - 1);

  clib_memset (path, 0, sizeof (*path));
  path->frp_proto = rem->key.is_ip6 ? DPO_PROTO_IP6 : DPO_PROTO_IP4;
  path->frp_addr = rem->key.addr;
  path->frp_sw_if_index = irb_vni_find (rem->key.vni)->sw_if_index;
  path->frp_fib_index = ~0;
  path->frp_weight = 1;
}

u8 *
format_cradle_irb_nexthop (u8 *s, va_list *args)
{
  cradle_irb_main_t *im = &cradle_irb_main;
  cradle_nexthop_t *nh = va_arg (*args, cradle_nexthop_t *);
  cradle_irb_remote_t *rem;

  if (nh->irb_remote == 0)
    return s;

  rem = pool_elt_at_index (im->remotes, nh->irb_remote - 1);
  return format (s, " L3 VNI %u to the router %U at %U", rem->key.vni, format_mac_address,
		 rem->rmac, format_irb_remote_key, &rem->key);
}

/*
 * The VNIs
 */

void
cradle_irb_set_vni (vlib_main_t *vm, cradle_req_t *r)
{
  vnet_main_t *vnm = vnet_get_main ();
  const u8 *rmac = r->set_vni.rmac;
  u32 table_id = r->set_vni.table_id;
  cradle_l3vni_t *v;
  l3_err_t e;
  int rv = 0;

  if (ethernet_address_cast (rmac) || ethernet_mac_address_is_zero (rmac))
    {
      cradle_req_fail (r, CRADLE_STATUS_INVALID_ARGUMENT,
		       "an L3 VNI needs the address of this router, of one station");
      return;
    }

  if (l3_table_get (vm, table_id) == 0)
    {
      cradle_req_fail (r, CRADLE_STATUS_INVALID_ARGUMENT, "not a table");
      return;
    }

  if ((v = irb_vni_get (vm, r->set_vni.vni, &e)) == 0)
    {
      cradle_req_fail (r, e.status, e.msg);
      return;
    }
  v->epoch = cradle_l3_main.epoch;

  if (v->is_set && v->table_id == table_id && clib_memcmp (v->rmac, rmac, sizeof (v->rmac)) == 0)
    return;

  vlib_worker_thread_barrier_sync (vm);

  if (clib_memcmp (v->rmac, rmac, sizeof (v->rmac)))
    {
      vnet_hw_interface_t *hw = vnet_get_sup_hw_interface (vnm, v->sw_if_index);
      clib_error_t *err;

      /* the bridge domain knows its BVI by the address it came in with */
      set_int_l2_mode (vm, vnm, MODE_L3, v->sw_if_index, 0, L2_BD_PORT_TYPE_NORMAL, 0, 0);
      if ((err = vnet_hw_interface_change_mac_address (vnm, hw->hw_if_index, rmac)))
	{
	  log_err ("L3 VNI %u: %U", v->vni, format_clib_error, err);
	  clib_error_free (err);
	  rv = -1;
	}
      set_int_l2_mode (vm, vnm, MODE_L2_BRIDGE, v->sw_if_index, v->bd_index, L2_BD_PORT_TYPE_BVI, 0,
		       0);
    }

  if (rv == 0 && (!v->is_set || v->table_id != table_id))
    rv = irb_vni_bind (v, table_id);

  if (rv == 0)
    {
      clib_memcpy (v->rmac, rmac, sizeof (v->rmac));
      v->table_id = table_id;
      v->is_set = 1;
      vnet_sw_interface_set_flags (vnm, v->sw_if_index, VNET_SW_INTERFACE_FLAG_ADMIN_UP);
    }

  vlib_worker_thread_barrier_release (vm);

  if (rv)
    cradle_req_fail (r, CRADLE_STATUS_INTERNAL,
		     "VPP did not take the table or the address of the router");
}

static void
irb_vni_unset (vlib_main_t *vm, cradle_l3vni_t *v)
{
  if (v->is_set)
    {
      vlib_worker_thread_barrier_sync (vm);
      vnet_sw_interface_set_flags (vnet_get_main (), v->sw_if_index, 0);
      /* the table may go */
      irb_vni_bind (v, 0);
      vlib_worker_thread_barrier_release (vm);
      v->is_set = 0;
      v->table_id = 0;
    }
  irb_vni_put (vm, v);
}

int
cradle_irb_unset_vni (vlib_main_t *vm, u32 vni)
{
  cradle_l3vni_t *v = irb_vni_find (vni);

  if (v == 0 || !v->is_set)
    return 0;

  irb_vni_unset (vm, v);
  return 1;
}

int
cradle_irb_table_is_used (u32 table_id)
{
  cradle_irb_main_t *im = &cradle_irb_main;
  cradle_l3vni_t *v;

  pool_foreach (v, im->vnis)
    if (v->is_set && v->table_id == table_id)
      return 1;
  return 0;
}

int
cradle_irb_is_empty (void)
{
  return pool_elts (cradle_irb_main.vnis) == 0;
}

/* The routers no nexthop routes through, which a resync kept, or which
   the nexthops left as everything went. */
static void
irb_remotes_reap (vlib_main_t *vm)
{
  cradle_irb_main_t *im = &cradle_irb_main;
  cradle_irb_remote_t *rem;
  u32 *idle = 0, *i;

  pool_foreach (rem, im->remotes)
    if (rem->n_nexthops == 0)
      vec_add1 (idle, rem - im->remotes);

  vec_foreach (i, idle)
    {
      cradle_l3vni_t *v;

      rem = pool_elt_at_index (im->remotes, *i);
      v = irb_vni_find (rem->key.vni);
      irb_remote_put (vm, v, rem, 0);
      irb_vni_put (vm, v);
    }
  vec_free (idle);
}

void
cradle_irb_sweep (vlib_main_t *vm, u16 epoch)
{
  cradle_irb_main_t *im = &cradle_irb_main;
  u32 *stale = 0, *i;
  cradle_l3vni_t *v;

  irb_remotes_reap (vm);

  pool_foreach (v, im->vnis)
    if (v->is_set && v->epoch != epoch)
      vec_add1 (stale, v - im->vnis);

  vec_foreach (i, stale)
    irb_vni_unset (vm, pool_elt_at_index (im->vnis, *i));
  vec_free (stale);
}

/* The nexthops are gone, and their routes. */
void
cradle_irb_flush (vlib_main_t *vm)
{
  cradle_irb_main_t *im = &cradle_irb_main;
  u32 *all = 0, *i;
  cradle_l3vni_t *v;

  irb_remotes_reap (vm);

  pool_foreach (v, im->vnis)
    vec_add1 (all, v - im->vnis);

  vec_foreach (i, all)
    irb_vni_unset (vm, pool_elt_at_index (im->vnis, *i));
  vec_free (all);
}

int
cradle_irb_add_stats (cradle_req_t *r)
{
  cradle_irb_main_t *im = &cradle_irb_main;

  return cradle_req_add_stat (r, "l3_vnis", pool_elts (im->vnis)) < 0 ||
	     cradle_req_add_stat (r, "l3_vni_remotes", pool_elts (im->remotes)) < 0 ?
	   -1 :
	   0;
}

void
cradle_irb_show (vlib_main_t *vm)
{
  cradle_irb_main_t *im = &cradle_irb_main;
  vnet_main_t *vnm = vnet_get_main ();
  cradle_irb_remote_t *rem;
  cradle_l3vni_t *v;

  pool_foreach (v, im->vnis)
    {
      u8 *s = format (0, "L3 VNI %u: %U, bridge domain %u of VPP", v->vni,
		      format_vnet_sw_if_index_name, vnm, v->sw_if_index, v->bd_id);

      if (v->is_set)
	s = format (s, ", table %u, this router %U", v->table_id, format_mac_address, v->rmac);
      else
	s = format (s, ", not set");
      vlib_cli_output (vm, "%v", s);
      vec_free (s);

      pool_foreach (rem, im->remotes)
	{
	  if (rem->key.vni != v->vni)
	    continue;

	  s = format (0, "  %U: ", format_irb_remote_key, &rem->key);
	  if (rem->sw_if_index != ~0)
	    s = format (s, "%U", format_vnet_sw_if_index_name, vnm, rem->sw_if_index);
	  else
	    s = format (s, "no tunnel%s", rem->has_failed ? ", VPP refused it" : "");
	  s = format (s, ", the router %U, %u nexthops", format_mac_address, rem->rmac,
		      rem->n_nexthops);
	  vlib_cli_output (vm, "%v", s);
	  vec_free (s);
	}
    }
}
