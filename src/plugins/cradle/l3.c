/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Kunihiro Ishiguro
 */

/*
 * The L3 calls of the contract, executed by the main thread.
 *
 * What the contract names and what VPP has differ, and this file owns the
 * difference:
 *
 *  - An interface is named by its name or its ifindex in Linux. linux-cp
 *    knows which interface of VPP that is, and it is asked each time: a pair
 *    may go and come back between two calls.
 *
 *  - A route names a nexthop or a group of nexthops by an id. VPP has no such
 *    object, a route of its FIB carries its paths. So the nexthops and the
 *    groups are kept here, and the paths are written into each route when it
 *    is added. A client gives an id one meaning for as long as it lives; one
 *    which sets an id again has to add the routes which use it again.
 *
 *  - A client never deletes a nexthop or a group. A nexthop stays until the
 *    session of the client ends. A group goes with the last route which uses
 *    it, because a client which has several paths to a prefix sets a new
 *    group each time it adds the route.
 *
 *  - The routes are in the FIB of VPP, under a source of their own. The
 *    plugin keeps the id a route was added with by the index of its FIB
 *    entry, and nothing else.
 *
 *  - A table has the id of the table of Linux and is created when it is
 *    first named.
 *
 * The labels are further down in this file. The SIDs of SRv6 and the nexthops
 * with segments are in srv6.c.
 *
 * As linux-nl does, routes are added and deleted while the workers run, and
 * everything else stops them.
 */

#include <cradle/bfd.h>
#include <cradle/cradle.h>
#include <cradle/gtp.h>
#include <cradle/irb.h>
#include <cradle/l2.h>
#include <cradle/l3.h>
#include <cradle/mpls_dpo.h>
#include <cradle/srv6.h>
#include <cradle/xc.h>

#include <vlib/unix/plugin.h>
#include <vnet/fib/fib_entry.h>
#include <vnet/fib/fib_source.h>
#include <vnet/ip/ip.h>
#include <vnet/ip/ip6_link.h>
#include <vnet/ip-neighbor/ip_neighbor.h>
#include <vnet/mfib/ip6_mfib.h>
#include <vnet/mfib/mfib_table.h>
#include <vnet/fib/mpls_fib.h>
#include <vnet/mpls/mpls.h>

/* The source of the routes. It ranks above the sources of linux-nl, so that
   where both write a prefix the one which the control plane sent here wins,
   and below the addresses of the interfaces. */
#define CRADLE_FIB_SOURCE_PRIORITY (FIB_SOURCE_PRIORITY_HI - 1)

/* how much of the routes a part of a dump looks through */
#define CRADLE_DUMP_PART_SLOTS (4 * CRADLE_ROUTE_PAGE_SIZE)

/* how often the time is read while a batch or a flush is at work */
#define CRADLE_TIME_CHECK_MASK 15

cradle_l3_main_t cradle_l3_main;

/* The message of an error from a vector of characters, which is freed. */
static void
l3_err_set_msg (l3_err_t *e, u8 *s)
{
  u32 n = clib_min (vec_len (s), sizeof (e->msg) - 1);

  if (n)
    clib_memcpy_fast (e->msg, s, n);
  e->msg[n] = 0;
  vec_free (s);
}

int
l3_fail (l3_err_t *e, cradle_status_t status, const char *fmt, ...)
{
  va_list va;
  u8 *s;

  va_start (va, fmt);
  s = va_format (0, fmt, &va);
  va_end (va);

  e->status = status;
  l3_err_set_msg (e, s);
  return -1;
}

/* Says which route an error is about. */
static int
l3_fail_route (l3_err_t *e, const fib_prefix_t *pfx)
{
  l3_err_set_msg (e, format (0, "%U: %s", format_fib_prefix, pfx, e->msg));
  return -1;
}

void
l3_mk_addr (const cradle_ip_t *ip, ip46_address_t *a)
{
  ip46_address_reset (a);
  if (ip->is_ip6)
    clib_memcpy (&a->ip6, ip->addr, sizeof (a->ip6));
  else
    clib_memcpy (&a->ip4, ip->addr, sizeof (a->ip4));
}

void
l3_mk_ip (const ip46_address_t *a, int is_ip6, u8 len, cradle_ip_t *ip)
{
  clib_memset (ip, 0, sizeof (*ip));
  ip->is_ip6 = is_ip6;
  ip->len = len;
  if (is_ip6)
    clib_memcpy (ip->addr, &a->ip6, sizeof (a->ip6));
  else
    clib_memcpy (ip->addr, &a->ip4, sizeof (a->ip4));
}

/* the gRPC side has cleared the bits beyond the length */
static void
l3_mk_prefix (const cradle_ip_t *ip, fib_prefix_t *pfx)
{
  clib_memset (pfx, 0, sizeof (*pfx));
  pfx->fp_proto = ip->is_ip6 ? FIB_PROTOCOL_IP6 : FIB_PROTOCOL_IP4;
  pfx->fp_len = ip->len;
  l3_mk_addr (ip, &pfx->fp_addr);
}

/* Prefixes which VPP forwards by itself: multicast, and the link-local
   addresses of IPv6, which have a table for each interface. linux-nl leaves
   them out as well. */
static int
l3_prefix_is_left_to_vpp (const fib_prefix_t *pfx)
{
  if (pfx->fp_proto == FIB_PROTOCOL_IP4)
    return pfx->fp_len >= 4 && ip4_address_is_multicast (&pfx->fp_addr.ip4);

  return (pfx->fp_len >= 8 && ip6_address_is_multicast (&pfx->fp_addr.ip6)) ||
	 (pfx->fp_len >= 10 && ip6_address_is_link_local_unicast (&pfx->fp_addr.ip6));
}

/*
 * Interfaces
 */

typedef struct
{
  const char *name;
  index_t lipi;
} l3_name_walk_t;

static walk_rc_t
l3_name_walk_cb (index_t lipi, void *arg)
{
  cradle_l3_main_t *lm = &cradle_l3_main;
  l3_name_walk_t *ctx = arg;
  lcp_itf_pair_t *lip = lm->lcp_pair_get (lipi);
  uword len = vec_len (lip->lip_host_name);

  /* with or without the 0 of a c-string */
  if (len && lip->lip_host_name[len - 1] == 0)
    len--;

  if (len != strlen (ctx->name) || memcmp (lip->lip_host_name, ctx->name, len))
    return WALK_CONTINUE;

  ctx->lipi = lipi;
  return WALK_STOP;
}

/* The pair of the interface which Linux names by its ifindex or, if that is
   0, by its name. */
lcp_itf_pair_t *
l3_pair_find (u32 oif_index, const char *oif, l3_err_t *e)
{
  cradle_l3_main_t *lm = &cradle_l3_main;
  lcp_itf_pair_t *lip;

  if (lm->lcp_pair_get == 0)
    {
      l3_fail (e, CRADLE_STATUS_FAILED_PRECONDITION, "the linux-cp plugin is not loaded");
      return 0;
    }

  if (oif_index)
    {
      lip = lm->lcp_pair_get (lm->lcp_pair_find_by_vif (oif_index));
      if (lip == 0)
	l3_fail (e, CRADLE_STATUS_FAILED_PRECONDITION,
		 "no interface of VPP is paired with ifindex %u of Linux", oif_index);
      return lip;
    }

  if (oif && oif[0])
    {
      l3_name_walk_t ctx = { .name = oif, .lipi = INDEX_INVALID };

      lm->lcp_pair_walk (l3_name_walk_cb, &ctx);
      lip = lm->lcp_pair_get (ctx.lipi);
      if (lip == 0)
	l3_fail (e, CRADLE_STATUS_FAILED_PRECONDITION,
		 "no interface of VPP is paired with %s of Linux", oif);
      return lip;
    }

  l3_fail (e, CRADLE_STATUS_INVALID_ARGUMENT, "no interface is named");
  return 0;
}

/*
 * Tables
 */

cradle_table_t *
l3_table_find (u32 table_id)
{
  cradle_l3_main_t *lm = &cradle_l3_main;
  uword *p = hash_get (lm->table_by_id, table_id);

  return p ? pool_elt_at_index (lm->tables, p[0]) : 0;
}

/* The table, which is created if VPP does not have it. The default table
   always exists and is not locked. */
cradle_table_t *
l3_table_get (vlib_main_t *vm, u32 table_id)
{
  cradle_l3_main_t *lm = &cradle_l3_main;
  cradle_table_t *t = l3_table_find (table_id);
  fib_protocol_t fproto;

  if (t || table_id == ~0)
    return t;

  pool_get_zero (lm->tables, t);
  t->table_id = table_id;

  vlib_worker_thread_barrier_sync (vm);
  FOR_EACH_FIB_IP_PROTOCOL (fproto)
  {
    if (table_id == 0)
      {
	t->fib_index[fproto] = fib_table_find (fproto, 0);
	t->mfib_index[fproto] = mfib_table_find (fproto, 0);
      }
    else
      {
	t->fib_index[fproto] = fib_table_find_or_create_and_lock (fproto, table_id, lm->fib_src);
	t->mfib_index[fproto] =
	  mfib_table_find_or_create_and_lock (fproto, table_id, MFIB_SOURCE_PLUGIN_LOW);
      }
  }
  vlib_worker_thread_barrier_release (vm);

  hash_set (lm->table_by_id, table_id, t - lm->tables);
  return t;
}

/* with the workers stopped */
static void
l3_table_unlock (cradle_table_t *t)
{
  cradle_l3_main_t *lm = &cradle_l3_main;
  fib_protocol_t fproto;

  if (t->table_id == 0)
    return;

  FOR_EACH_FIB_IP_PROTOCOL (fproto)
  {
    fib_table_unlock (t->fib_index[fproto], fproto, lm->fib_src);
    mfib_table_unlock (t->mfib_index[fproto], fproto, MFIB_SOURCE_PLUGIN_LOW);
  }
}

/*
 * MPLS on the interfaces
 *
 * VPP takes labelled packets on the interfaces which MPLS was enabled on.
 * The contract does not say which those are: the engine it was written for
 * takes them on every port, and Linux under zebra-rs on every interface. So
 * from the first label on, one a packet comes with or one a nexthop puts on,
 * MPLS is enabled on every interface linux-cp has a pair for. linux-cp then
 * does the same for the interface of Linux, and lets the labelled packets
 * which Linux sends on it through.
 */

static void
l3_mpls_enable (u32 sw_if_index)
{
  cradle_l3_main_t *lm = &cradle_l3_main;

  if (mpls_sw_interface_is_enabled (sw_if_index))
    return;

  if (mpls_sw_interface_enable_disable (&mpls_main, sw_if_index, 1) == 0)
    lm->n_mpls_interfaces++;
}

static walk_rc_t
l3_mpls_walk_cb (index_t lipi, void *arg)
{
  l3_mpls_enable (cradle_l3_main.lcp_pair_get (lipi)->lip_phy_sw_if_index);
  return WALK_CONTINUE;
}

/* linux-cp has a new pair */
static void
l3_pair_add_cb (lcp_itf_pair_t *lip)
{
  vlib_main_t *vm = vlib_get_main ();

  if (cradle_l3_main.mpls_fib_index == ~0)
    return;

  vlib_worker_thread_barrier_sync (vm);
  l3_mpls_enable (lip->lip_phy_sw_if_index);
  vlib_worker_thread_barrier_release (vm);
}

static lcp_itf_pair_vft_t l3_pair_vft = {
  .pair_add_fn = l3_pair_add_cb,
};

/* The first label: VPP has no MPLS table until one is made. */
void
cradle_l3_mpls_start (vlib_main_t *vm)
{
  cradle_l3_main_t *lm = &cradle_l3_main;

  if (lm->mpls_fib_index != ~0)
    return;

  vlib_worker_thread_barrier_sync (vm);
  lm->mpls_fib_index =
    fib_table_find_or_create_and_lock (FIB_PROTOCOL_MPLS, MPLS_FIB_DEFAULT_TABLE_ID, lm->fib_src);
  if (lm->lcp_pair_walk)
    lm->lcp_pair_walk (l3_mpls_walk_cb, 0);
  vlib_worker_thread_barrier_release (vm);
}

/*
 * Ports
 *
 * A port of the contract is an interface which the engine forwards on. VPP
 * forwards on all of its interfaces, so the one thing a routed port says is
 * its table. linux-nl has copied the addresses of the interface from Linux,
 * and VPP does not move an interface which has addresses to another table:
 * they are taken off, the interface is moved, and they are put back.
 */

typedef struct
{
  ip46_address_t addr;
  u8 len;
} l3_if_addr_t;

/* linux-nl lets the groups of the link in on an interface which has an
   address, in the multicast table of the interface. It does so when Linux
   reports an address, which does not happen here, so they are moved with the
   interface. */
static void
l3_port_mroutes (fib_protocol_t fproto, u32 sw_if_index, int is_add)
{
  static const mfib_prefix_t specials[FIB_PROTOCOL_IP_MAX] = {
    [FIB_PROTOCOL_IP4] = {
      /* 224.0.0.0/24, in network order */
      .fp_grp_addr.ip4.data_u32 = 0x000000e0,
      .fp_len = 24,
      .fp_proto = FIB_PROTOCOL_IP4,
    },
    [FIB_PROTOCOL_IP6] = {
      /* ff00::/8 */
      .fp_grp_addr.ip6.as_u64[0] = 0x00000000000000ff,
      .fp_len = 8,
      .fp_proto = FIB_PROTOCOL_IP6,
    },
  };
  const fib_route_path_t path = {
    .frp_proto = fib_proto_to_dpo (fproto),
    .frp_sw_if_index = sw_if_index,
    .frp_fib_index = ~0,
    .frp_weight = 1,
    .frp_mitf_flags = MFIB_ITF_FLAG_ACCEPT,
  };
  u32 mfib_index = mfib_table_get_index_for_sw_if_index (fproto, sw_if_index);

  if (!cradle_l3_main.has_linux_nl || mfib_index == ~0)
    return;

  if (is_add)
    mfib_table_entry_path_update (mfib_index, &specials[fproto], MFIB_SOURCE_SPECIAL,
				  MFIB_ENTRY_FLAG_NONE, &path);
  else
    mfib_table_entry_path_remove (mfib_index, &specials[fproto], MFIB_SOURCE_SPECIAL, &path);
}

static clib_error_t *
l3_port_addr_add_del (vlib_main_t *vm, fib_protocol_t fproto, u32 sw_if_index, l3_if_addr_t *a,
		      int is_del)
{
  if (fproto == FIB_PROTOCOL_IP4)
    return ip4_add_del_interface_address (vm, sw_if_index, &a->addr.ip4, a->len, is_del);

  return ip6_add_del_interface_address (vm, sw_if_index, &a->addr.ip6, a->len, is_del);
}

/* Moves the interface to the table for one family, with the workers
   stopped. */
static int
l3_port_bind_proto (vlib_main_t *vm, fib_protocol_t fproto, u32 sw_if_index, u32 table_id,
		    l3_err_t *e)
{
  cradle_l3_main_t *lm = &cradle_l3_main;
  ip_lookup_main_t *ilm =
    fproto == FIB_PROTOCOL_IP4 ? &ip4_main.lookup_main : &ip6_main.lookup_main;
  ip_interface_address_t *ia = 0;
  l3_if_addr_t *addrs = 0, *a;
  clib_error_t *err;
  u8 was_active;
  int rv, failed = 0, ip6_is_on;

  foreach_ip_interface_address (ilm, ia, sw_if_index, 0 /* not of another interface */, ({
				  vec_add2 (addrs, a, 1);
				  ip46_address_reset (&a->addr);
				  if (fproto == FIB_PROTOCOL_IP4)
				    a->addr.ip4 =
				      *(ip4_address_t *) ip_interface_address_get_address (ilm, ia);
				  else
				    a->addr.ip6 =
				      *(ip6_address_t *) ip_interface_address_get_address (ilm, ia);
				  a->len = ia->address_length;
				}));

  /* What is done to the addresses here must not reach Linux, which has them
     as they are to be: linux-cp is told that it is Linux which is being
     followed. */
  was_active = lm->lcp_get_netlink_processing_active ();
  lm->lcp_set_netlink_processing_active (1);

  if (vec_len (addrs))
    l3_port_mroutes (fproto, sw_if_index, 0);

  vec_foreach (a, addrs)
    if ((err = l3_port_addr_add_del (vm, fproto, sw_if_index, a, 1 /* is_del */)))
      {
	log_err ("%U: cannot take off %U/%u: %U", format_vnet_sw_if_index_name, vnet_get_main (),
		 sw_if_index, format_ip46_address, &a->addr, IP46_TYPE_ANY, a->len,
		 format_clib_error, err);
	clib_error_free (err);
      }

  /* IPv6 is still enabled on an interface which has a link-local address,
     which linux-nl gives every interface of Linux that is up. VPP lets the
     groups of the link in on such an interface in the multicast table it is
     in when IPv6 is enabled, and does not move them. Left behind, they keep
     neighbour discovery from working in the new table, and the old table
     from being deleted. */
  ip6_is_on = fproto == FIB_PROTOCOL_IP6 && ip6_link_is_enabled (sw_if_index);
  if (ip6_is_on)
    ip6_mfib_interface_enable_disable (sw_if_index, 0);

  rv = ip_table_bind (fproto, sw_if_index, table_id);

  if (ip6_is_on)
    ip6_mfib_interface_enable_disable (sw_if_index, 1);

  vec_foreach (a, addrs)
    if ((err = l3_port_addr_add_del (vm, fproto, sw_if_index, a, 0 /* is_del */)))
      {
	log_err ("%U: cannot put back %U/%u: %U", format_vnet_sw_if_index_name, vnet_get_main (),
		 sw_if_index, format_ip46_address, &a->addr, IP46_TYPE_ANY, a->len,
		 format_clib_error, err);
	clib_error_free (err);
	failed++;
      }

  if (vec_len (addrs))
    l3_port_mroutes (fproto, sw_if_index, 1);

  lm->lcp_set_netlink_processing_active (was_active);
  vec_free (addrs);

  if (rv)
    return l3_fail (e, CRADLE_STATUS_INTERNAL, "%U cannot be moved to %U table %u: error %d",
		    format_vnet_sw_if_index_name, vnet_get_main (), sw_if_index,
		    format_fib_protocol, fproto, table_id, rv);
  if (failed)
    return l3_fail (e, CRADLE_STATUS_INTERNAL,
		    "%U is in %U table %u, but %d of its addresses could not be put back",
		    format_vnet_sw_if_index_name, vnet_get_main (), sw_if_index,
		    format_fib_protocol, fproto, table_id, failed);

  lm->n_port_binds++;
  return 0;
}

/* Moves the interface to the table, for both families, unless it is there. */
static int
l3_port_bind (vlib_main_t *vm, u32 sw_if_index, u32 table_id, l3_err_t *e)
{
  fib_protocol_t fproto;
  int rv = 0;

  if (l3_table_get (vm, table_id) == 0)
    return l3_fail (e, CRADLE_STATUS_INVALID_ARGUMENT, "%u is not the id of a table", table_id);

  vlib_worker_thread_barrier_sync (vm);
  FOR_EACH_FIB_IP_PROTOCOL (fproto)
  {
    if (fib_table_get_table_id_for_sw_if_index (fproto, sw_if_index) == table_id)
      continue;
    if (l3_port_bind_proto (vm, fproto, sw_if_index, table_id, e) < 0)
      rv = -1;
  }
  vlib_worker_thread_barrier_release (vm);

  return rv;
}

cradle_port_t *
l3_port_find (const char *name)
{
  cradle_l3_main_t *lm = &cradle_l3_main;
  uword *p = hash_get_mem (lm->port_by_name, name);

  return p ? pool_elt_at_index (lm->ports, p[0]) : 0;
}

/* Gives the interface of a port back to the default table, if it is still
   the interface which the port was set on and still where it was put. */
static int
l3_port_unbind (vlib_main_t *vm, cradle_port_t *port, l3_err_t *e)
{
  l3_err_t ignored;
  lcp_itf_pair_t *lip;

  if (port->table_id == 0)
    return 0;

  lip = l3_pair_find (0, (char *) port->name, &ignored);
  if (lip == 0 || lip->lip_phy_sw_if_index != port->sw_if_index)
    return 0;

  if (fib_table_get_table_id_for_sw_if_index (FIB_PROTOCOL_IP4, port->sw_if_index) !=
	port->table_id &&
      fib_table_get_table_id_for_sw_if_index (FIB_PROTOCOL_IP6, port->sw_if_index) !=
	port->table_id)
    return 0;

  return l3_port_bind (vm, port->sw_if_index, 0, e);
}

static void
l3_port_free (cradle_port_t *port)
{
  cradle_l3_main_t *lm = &cradle_l3_main;

  hash_unset_mem (lm->port_by_name, port->name);
  vec_free (port->name);
  pool_put (lm->ports, port);
}

void
cradle_l3_set_port (vlib_main_t *vm, cradle_req_t *r)
{
  cradle_l3_main_t *lm = &cradle_l3_main;
  const char *name = r->set_port.name;
  cradle_port_t *port;
  lcp_itf_pair_t *lip;
  l3_err_t e;

  if ((lip = l3_pair_find (0, name, &e)) == 0)
    {
      cradle_req_fail (r, e.status, e.msg);
      return;
    }

  port = l3_port_find (name);

  /* A bridged port: its interface joins the bridge domain, and leaves the
     table it was routed in. */
  if (!r->set_port.l3)
    {
      int is_new = port == 0;

      if (cradle_xc_port_is_used (lip->lip_phy_sw_if_index))
	{
	  cradle_req_fail (r, CRADLE_STATUS_FAILED_PRECONDITION,
			   "the port is cross-connected, and cannot be one of a bridge domain "
			   "as well");
	  return;
	}

      if (is_new)
	{
	  pool_get_zero (lm->ports, port);
	  port->name = format (0, "%s%c", name, 0);
	  hash_set_mem (lm->port_by_name, port->name, port - lm->ports);
	  port->sw_if_index = lip->lip_phy_sw_if_index;
	}
      else if (!port->is_l2)
	{
	  if (l3_port_unbind (vm, port, &e) < 0)
	    log_err ("port %s: %s", name, e.msg);
	  port->table_id = 0;
	}

      if (cradle_l2_port_join (vm, port, lip->lip_phy_sw_if_index, lip->lip_vif_index,
			       r->set_port.vlan, &e) < 0)
	{
	  cradle_req_fail (r, e.status, e.msg);
	  if (is_new)
	    l3_port_free (port);
	  return;
	}

      port->epoch = lm->epoch;
      return;
    }

  /* a port which was bridged is routed from now on */
  if (port)
    cradle_l2_port_leave (vm, port);

  if (l3_port_bind (vm, lip->lip_phy_sw_if_index, r->set_port.vrf_id, &e) < 0)
    {
      cradle_req_fail (r, e.status, e.msg);
      return;
    }

  if (port == 0)
    {
      pool_get_zero (lm->ports, port);
      port->name = format (0, "%s%c", name, 0);
      hash_set_mem (lm->port_by_name, port->name, port - lm->ports);
    }

  port->sw_if_index = lip->lip_phy_sw_if_index;
  port->table_id = r->set_port.vrf_id;
  port->epoch = lm->epoch;
}

/* A port which was not set is not an error: a client deletes what it does
   not want, whether the engine has it or not. */
void
cradle_l3_del_port (vlib_main_t *vm, cradle_req_t *r)
{
  cradle_port_t *port = l3_port_find (r->del_port.name);
  l3_err_t e;

  if (port == 0)
    return;

  cradle_l2_port_leave (vm, port);
  if (l3_port_unbind (vm, port, &e) < 0)
    cradle_req_fail (r, e.status, e.msg);

  l3_port_free (port);
}

/*
 * Nexthops and groups
 */

cradle_nexthop_t *
l3_nexthop_find (u32 id)
{
  cradle_l3_main_t *lm = &cradle_l3_main;
  uword *p = hash_get (lm->nexthop_by_id, id);

  return p ? pool_elt_at_index (lm->nexthops, p[0]) : 0;
}

static cradle_group_t *
l3_group_find (u32 id)
{
  cradle_l3_main_t *lm = &cradle_l3_main;
  uword *p = hash_get (lm->group_by_id, id);

  return p ? pool_elt_at_index (lm->groups, p[0]) : 0;
}

static void
l3_group_free (cradle_group_t *g)
{
  cradle_l3_main_t *lm = &cradle_l3_main;

  hash_unset (lm->group_by_id, g->id);
  vec_free (g->members);
  pool_put (lm->groups, g);
}

static void l3_pair_refresh (cradle_nexthop_t *nh);

void
cradle_l3_set_nexthop (vlib_main_t *vm, cradle_req_t *r)
{
  cradle_l3_main_t *lm = &cradle_l3_main;
  cradle_nexthop_t *nh = l3_nexthop_find (r->set_nexthop.id);
  u32 old_backup_id;
  l3_err_t e;

  if (nh == 0)
    {
      pool_get_zero (lm->nexthops, nh);
      nh->id = r->set_nexthop.id;
      hash_set (lm->nexthop_by_id, nh->id, nh - lm->nexthops);
    }

  ip46_address_reset (&nh->gateway);
  nh->has_gateway = r->set_nexthop.has_gateway;
  nh->is_ip6 = r->set_nexthop.is_ip6;
  if (nh->has_gateway)
    l3_mk_addr (&r->set_nexthop.gateway, &nh->gateway);

  nh->oif_index = r->set_nexthop.oif_index;
  vec_free (nh->oif);
  if (nh->oif_index == 0 && r->set_nexthop.oif[0])
    nh->oif = format (0, "%s%c", r->set_nexthop.oif, 0);

  /* Each label says how its TTL is set: from that of the packet, or 255
     whatever the packet has. VPP goes by the last one. */
  vec_reset_length (nh->labels);
  for (u32 i = 0; i < r->set_nexthop.n_labels; i++)
    {
      fib_mpls_label_t label = {
	.fml_value = r->set_nexthop.labels[i],
	.fml_mode = r->set_nexthop.is_pipe ? FIB_MPLS_LSP_MODE_PIPE : FIB_MPLS_LSP_MODE_UNIFORM,
	.fml_ttl = r->set_nexthop.is_pipe ? 255 : 0,
      };

      vec_add1 (nh->labels, label);
    }

  old_backup_id = nh->backup_id;
  nh->backup_id = r->set_nexthop.backup_id;
  nh->epoch = lm->epoch;

  if (vec_len (nh->labels))
    cradle_l3_mpls_start (vm);

  if (cradle_srv6_nexthop_set (vm, nh, r->set_nexthop.segs, r->set_nexthop.n_segs,
			       r->set_nexthop.srv6_mode, &e) < 0)
    cradle_req_fail (r, e.status, e.msg);

  if (cradle_irb_nexthop_set (vm, nh, r->set_nexthop.has_vxlan ? &r->set_nexthop.vxlan_vtep : 0,
			      r->set_nexthop.vxlan_vni, r->set_nexthop.vxlan_rmac, &e) < 0)
    cradle_req_fail (r, e.status, e.msg);

  if (cradle_gtp_nexthop_set (vm, nh, &r->set_nexthop.gtp_src,
			      r->set_nexthop.has_gtp ? &r->set_nexthop.gtp_dst : 0,
			      r->set_nexthop.gtp_teid, &e) < 0)
    cradle_req_fail (r, e.status, e.msg);

  /* it has another backup, or none: it is no longer one the old one
     protects */
  if (nh->has_pair && nh->backup_id != old_backup_id)
    {
      cradle_nexthop_t *b = l3_nexthop_find (old_backup_id);
      u32 i;

      if (b && (i = vec_search (b->protects, nh->id)) != ~0)
	vec_del1 (b->protects, i);
    }
  if (nh->has_pair || vec_len (nh->protects))
    l3_pair_refresh (nh);
}

void
cradle_l3_set_nexthop_group (vlib_main_t *vm, cradle_req_t *r)
{
  cradle_l3_main_t *lm = &cradle_l3_main;
  cradle_group_t *g = l3_group_find (r->set_nexthop_group.id);

  if (g == 0)
    {
      pool_get_zero (lm->groups, g);
      g->id = r->set_nexthop_group.id;
      hash_set (lm->group_by_id, g->id, g - lm->groups);
    }

  vec_reset_length (g->members);
  vec_add (g->members, r->set_nexthop_group.members, r->set_nexthop_group.n_members);
  g->epoch = lm->epoch;
}

u8 *
format_cradle_nexthop (u8 *s, va_list *args)
{
  cradle_nexthop_t *nh = va_arg (*args, cradle_nexthop_t *);

  s = format (s, "%u:", nh->id);
  if (nh->has_gateway)
    s = format (s, " via %U", format_ip46_address, &nh->gateway, IP46_TYPE_ANY);
  if (nh->oif_index)
    s = format (s, " ifindex %u", nh->oif_index);
  else if (nh->oif)
    s = format (s, " dev %s", nh->oif);
  if (vec_len (nh->labels))
    {
      fib_mpls_label_t *label;

      s = format (s, " labels");
      vec_foreach (label, nh->labels)
	s = format (s, " %u", label->fml_value);
      s = format (s, nh->labels[0].fml_mode == FIB_MPLS_LSP_MODE_PIPE ? " pipe" : " uniform");
    }
  if (vec_len (nh->segs))
    {
      ip6_address_t *seg;

      s = format (s, " segs");
      vec_foreach (seg, nh->segs)
	s = format (s, " %U", format_ip6_address, seg);
      s = format (s, nh->srv6_mode == CRADLE_SRV6_MODE_INSERT ? " insert" : " encaps");
      if (!nh->has_policy)
	s = format (s, ", which VPP did not take");
    }
  s = format (s, "%U", format_cradle_irb_nexthop, nh);
  s = format (s, "%U", format_cradle_gtp_nexthop, nh);
  if (nh->backup_id)
    s = format (s, " backup %u%s", nh->backup_id, nh->has_pair ? ", in the FIB" : "");
  return format (s, ", %u routes", nh->n_routes);
}

/*
 * Routes
 */

static cradle_route_state_t *
l3_route_state (fib_node_index_t fei, int create)
{
  cradle_l3_main_t *lm = &cradle_l3_main;
  u32 page = fei >> CRADLE_ROUTE_PAGE_LOG2;

  if (page >= vec_len (lm->route_pages) || lm->route_pages[page] == 0)
    {
      uword size = CRADLE_ROUTE_PAGE_SIZE * sizeof (cradle_route_state_t);

      if (!create)
	return 0;

      vec_validate (lm->route_pages, page);
      lm->route_pages[page] = clib_mem_alloc_aligned (size, CLIB_CACHE_LINE_BYTES);
      clib_memset (lm->route_pages[page], 0, size);
    }

  return lm->route_pages[page] + (fei & (CRADLE_ROUTE_PAGE_SIZE - 1));
}

/* A route no longer uses what it was added with. */
static void
l3_route_unref (const cradle_route_state_t *st)
{
  if (st->is_group)
    {
      cradle_group_t *g = l3_group_find (st->nexthop_id);

      if (g && --g->n_routes == 0)
	l3_group_free (g);
    }
  else
    {
      cradle_nexthop_t *nh = l3_nexthop_find (st->nexthop_id);

      if (nh)
	nh->n_routes--;
    }
}

/* The path of a nexthop, without its labels. A nexthop which has no gateway
   is of the family nh_proto, and a gateway which has no interface is found
   through the table t. One with segments has a path of another kind, which
   a route has and a label has not, see l3_route_add_path(). */
static int
l3_nexthop_path (cradle_nexthop_t *nh, fib_protocol_t nh_proto, const cradle_table_t *t,
		 fib_route_path_t *path, l3_err_t *e)
{
  if (nh->has_gateway)
    nh_proto = nh->is_ip6 ? FIB_PROTOCOL_IP6 : FIB_PROTOCOL_IP4;

  clib_memset (path, 0, sizeof (*path));
  path->frp_proto = fib_proto_to_dpo (nh_proto);
  path->frp_addr = nh->gateway;
  path->frp_sw_if_index = ~0;
  path->frp_fib_index = ~0;
  path->frp_weight = 1;

  if (nh->has_gtp)
    return l3_fail (e, CRADLE_STATUS_INVALID_ARGUMENT,
		    "nexthop %u is a GTP-U tunnel, which a labelled packet is not sent in", nh->id);

  if (vec_len (nh->segs))
    return l3_fail (e, CRADLE_STATUS_UNIMPLEMENTED,
		    "nexthop %u has segments, which a labelled packet is not given yet", nh->id);

  if (nh->irb_remote)
    return l3_fail (e, CRADLE_STATUS_INVALID_ARGUMENT,
		    "nexthop %u routes into an L3 VNI, which a labelled packet cannot", nh->id);

  if (nh->oif_index || nh->oif)
    {
      lcp_itf_pair_t *lip = l3_pair_find (nh->oif_index, (char *) nh->oif, e);

      if (lip == 0)
	return -1;
      path->frp_sw_if_index = lip->lip_phy_sw_if_index;
    }
  else if (nh->has_gateway)
    /* no interface: the FIB finds the way to the gateway */
    path->frp_fib_index = t->fib_index[nh_proto];
  else
    return l3_fail (e, CRADLE_STATUS_INVALID_ARGUMENT, "nexthop %u has no gateway and no interface",
		    nh->id);

  return 0;
}

/*
 * A nexthop and its backup
 *
 * A nexthop with backup_id is one whose packets go to the backup once its
 * interface is down. The FIB of VPP has no pair of a path and its backup,
 * and has what makes one: of the paths of an entry those with the best
 * preference which are resolved forward, and a path whose interface is down
 * is not resolved.
 *
 * The two paths are not put in each route. A nexthop with a backup has an
 * entry of its own, in a table of the plugin, under an address made of its
 * id: its path, and the path of the backup with a worse preference. A route
 * through the nexthop has one path, through that address. When the interface
 * goes down the FIB makes the forwarding of that one entry anew, in the
 * object the routes point to, and every route through the nexthop has
 * switched with it, however many there are. The FIB then walks the routes,
 * which no packet waits for.
 *
 * The labels of the two are on the paths of that entry. A backup with
 * segments is a path through the address of its policy, see srv6.c; what
 * that address gives depends on the family of the packet, which is why
 * there is a table for the routes of each family.
 *
 * The entry is made when the first route of a family names the nexthop, so
 * that the backup may be set after the nexthop. A nexthop whose backup is
 * not there by then, or cannot be a path, is used without it.
 */

static void
l3_pair_prefix (u32 id, fib_prefix_t *pfx)
{
  clib_memset (pfx, 0, sizeof (*pfx));
  pfx->fp_proto = FIB_PROTOCOL_IP6;
  pfx->fp_len = 128;
  pfx->fp_addr.ip6.as_u8[0] = 0xfd;
  pfx->fp_addr.ip6.as_u32[3] = clib_host_to_net_u32 (id);
}

/* They are made once and stay, as the tables of the policies do. */
static void
l3_pair_tables (void)
{
  cradle_l3_main_t *lm = &cradle_l3_main;

  if (lm->pair_fib_index[FIB_PROTOCOL_IP4] != ~0)
    return;

  lm->pair_fib_index[FIB_PROTOCOL_IP4] = fib_table_create_and_lock (
    FIB_PROTOCOL_IP6, lm->fib_src, "cradle: a nexthop and its backup, for IPv4 routes");
  lm->pair_fib_index[FIB_PROTOCOL_IP6] = fib_table_create_and_lock (
    FIB_PROTOCOL_IP6, lm->fib_src, "cradle: a nexthop and its backup, for IPv6 routes");
}

/* A nexthop which can have such an entry: one to a gateway on an interface,
   with labels or without. The others have a path of another kind, and
   zebra-rs gives them no backup. */
static int
l3_nexthop_can_pair (const cradle_nexthop_t *nh)
{
  return nh->has_gateway && (nh->oif_index || nh->oif) && vec_len (nh->segs) == 0 &&
	 !nh->irb_remote && !nh->has_gtp;
}

/* The labels of a path of such an entry. One to a gateway without a label
   gets the label which says that there is none: a packet goes as it would
   without, and what has a label of its own may take the path, see
   l3_route_add(). */
static fib_mpls_label_t *
l3_pair_labels (const cradle_nexthop_t *nh)
{
  fib_mpls_label_t null = {
    .fml_value = MPLS_IETF_IMPLICIT_NULL_LABEL,
    .fml_mode = FIB_MPLS_LSP_MODE_PIPE,
  };
  fib_mpls_label_t *labels = 0;

  if (vec_len (nh->labels))
    return vec_dup (nh->labels);

  vec_add1 (labels, null);
  return labels;
}

static void
l3_pair_remove (cradle_nexthop_t *nh)
{
  cradle_l3_main_t *lm = &cradle_l3_main;
  cradle_nexthop_t *b;
  fib_prefix_t pfx;
  u32 i;

  if (!nh->has_pair)
    return;

  l3_pair_prefix (nh->id, &pfx);
  for (i = 0; i < FIB_PROTOCOL_IP_MAX; i++)
    if (nh->has_pair & (1 << i))
      fib_table_entry_delete (lm->pair_fib_index[i], &pfx, lm->fib_src);

  if ((b = l3_nexthop_find (nh->backup_id)) && (i = vec_search (b->protects, nh->id)) != ~0)
    vec_del1 (b->protects, i);

  nh->has_pair = 0;
  lm->n_pairs--;
}

/* The path of the backup of a nexthop, for the routes of a family. */
static int
l3_pair_backup_path (const cradle_nexthop_t *nh, cradle_nexthop_t *b, fib_protocol_t route_proto,
		     fib_route_path_t *backup, fib_entry_flag_t *eflags, l3_err_t *e)
{
  if (b == 0)
    return l3_fail (e, CRADLE_STATUS_NOT_FOUND, "nexthop %u: its backup, nexthop %u, is not set",
		    nh->id, nh->backup_id);

  if (vec_len (b->segs))
    {
      if (cradle_srv6_nexthop_path (b, route_proto, backup, e) < 0)
	return -1;
      /* see l3_route_add() */
      *eflags |= FIB_ENTRY_FLAG_LOOSE_URPF_EXEMPT;
    }
  else if (!l3_nexthop_can_pair (b))
    return l3_fail (e, CRADLE_STATUS_UNIMPLEMENTED,
		    "nexthop %u: its backup, nexthop %u, is not one to a gateway on an interface",
		    nh->id, b->id);
  else if (l3_nexthop_path (b, route_proto, 0, backup, e) < 0)
    return -1;
  else
    backup->frp_label_stack = l3_pair_labels (b);

  backup->frp_preference = 1;
  return 0;
}

/* Makes the entry of a nexthop and its backup for the routes of a family,
   or makes it anew. Where there is none yet and the backup cannot be had,
   -1 with the error set: the nexthop is used as one without a backup. An
   entry which is there has routes through it, and is made anew with the
   path of the nexthop alone. */
static int
l3_pair_update (cradle_nexthop_t *nh, fib_protocol_t route_proto, l3_err_t *e)
{
  cradle_l3_main_t *lm = &cradle_l3_main;
  cradle_nexthop_t *b = l3_nexthop_find (nh->backup_id);
  int is_there = (nh->has_pair & (1 << route_proto)) != 0;
  fib_entry_flag_t eflags = FIB_ENTRY_FLAG_NONE;
  fib_route_path_t path, backup;
  int has_backup = 1;
  fib_prefix_t pfx;

  if (!l3_nexthop_can_pair (nh))
    return l3_fail (e, CRADLE_STATUS_UNIMPLEMENTED,
		    "nexthop %u has a backup, and is not one to a gateway on an interface", nh->id);

  if (l3_nexthop_path (nh, route_proto, 0, &path, e) < 0)
    return -1;

  if (l3_pair_backup_path (nh, b, route_proto, &backup, &eflags, e) < 0)
    {
      if (!is_there)
	return -1;
      log_warn ("%s: it is used without", e->msg);
      has_backup = 0;
    }

  path.frp_label_stack = l3_pair_labels (nh);

  l3_pair_tables ();
  l3_pair_prefix (nh->id, &pfx);

  vec_reset_length (lm->pair_paths);
  vec_add1 (lm->pair_paths, path);
  if (has_backup)
    vec_add1 (lm->pair_paths, backup);
  fib_table_entry_update (lm->pair_fib_index[route_proto], &pfx, lm->fib_src, eflags,
			  lm->pair_paths);
  vec_reset_length (lm->pair_paths); /* their labels are the FIB's now */

  if (!nh->has_pair)
    lm->n_pairs++;
  nh->has_pair |= 1 << route_proto;
  if (has_backup && vec_search (b->protects, nh->id) == ~0)
    vec_add1 (b->protects, nh->id);
  return 0;
}

/* The path of a route through a nexthop which has a backup, whose entry is
   made if it is not there. -1 with the error set if the route has to go
   through the nexthop as it would without a backup. */
static int
l3_pair_path (cradle_nexthop_t *nh, fib_protocol_t route_proto, fib_route_path_t *path, l3_err_t *e)
{
  cradle_l3_main_t *lm = &cradle_l3_main;
  fib_prefix_t pfx;

  if (!(nh->has_pair & (1 << route_proto)) && l3_pair_update (nh, route_proto, e) < 0)
    return -1;

  l3_pair_prefix (nh->id, &pfx);

  clib_memset (path, 0, sizeof (*path));
  path->frp_proto = DPO_PROTO_IP6;
  path->frp_addr = pfx.fp_addr;
  path->frp_sw_if_index = ~0;
  path->frp_fib_index = lm->pair_fib_index[route_proto];
  path->frp_weight = 1;
  return 0;
}

static int
l3_path_is_pair (const fib_route_path_t *path)
{
  cradle_l3_main_t *lm = &cradle_l3_main;

  return path->frp_proto == DPO_PROTO_IP6 && path->frp_sw_if_index == ~0 &&
	 lm->pair_fib_index[FIB_PROTOCOL_IP4] != ~0 &&
	 (path->frp_fib_index == lm->pair_fib_index[FIB_PROTOCOL_IP4] ||
	  path->frp_fib_index == lm->pair_fib_index[FIB_PROTOCOL_IP6]);
}

/* The backup of the nexthop behind such a path has segments. */
static int
l3_pair_path_has_segs (const fib_route_path_t *path)
{
  cradle_nexthop_t *nh, *b;

  if (!l3_path_is_pair (path))
    return 0;

  nh = l3_nexthop_find (clib_net_to_host_u32 (path->frp_addr.ip6.as_u32[3]));
  return nh && (b = l3_nexthop_find (nh->backup_id)) && vec_len (b->segs);
}

/* A nexthop was set again: the entries it is in are made anew, its own and
   those of the nexthops it is the backup of. An entry of a nexthop which is
   no longer one to a gateway on an interface goes, and the routes through
   it have no path until they are added again. */
static void
l3_pair_refresh (cradle_nexthop_t *nh)
{
  u32 *ids = vec_dup (nh->protects), *id, has = nh->has_pair;
  cradle_nexthop_t *p;
  l3_err_t e;

  for (u32 i = 0; i < FIB_PROTOCOL_IP_MAX; i++)
    if ((has & (1 << i)) && l3_pair_update (nh, i, &e) < 0)
      {
	log_warn ("%s", e.msg);
	l3_pair_remove (nh);
	break;
      }

  vec_foreach (id, ids)
    {
      if ((p = l3_nexthop_find (*id)) == 0)
	continue;
      has = p->has_pair;
      for (u32 i = 0; i < FIB_PROTOCOL_IP_MAX; i++)
	if ((has & (1 << i)) && l3_pair_update (p, i, &e) < 0)
	  {
	    log_warn ("%s", e.msg);
	    l3_pair_remove (p);
	    break;
	  }
    }
  vec_free (ids);
}

static int
l3_labels_are_equal (const fib_mpls_label_t *a, const fib_mpls_label_t *b)
{
  if (vec_len (a) != vec_len (b))
    return 0;

  for (u32 i = 0; i < vec_len (a); i++)
    if (a[i].fml_value != b[i].fml_value || a[i].fml_mode != b[i].fml_mode)
      return 0;

  return 1;
}

/* The FIB takes the labels of a path it is given for its own. Those of the
   paths it was not given are freed here. */
static void
l3_paths_drop (void)
{
  cradle_l3_main_t *lm = &cradle_l3_main;
  fib_route_path_t *p;

  vec_foreach (p, lm->paths)
    vec_free (p->frp_label_stack);
  vec_reset_length (lm->paths);
}

/* Adds the path of a nexthop to the paths of the route which is being
   added. */
static int
l3_route_add_path (cradle_nexthop_t *nh, cradle_table_t *t, fib_protocol_t route_proto, l3_err_t *e)
{
  cradle_l3_main_t *lm = &cradle_l3_main;
  /* segments are put on in place of labels, not with them */
  int has_segs = vec_len (nh->segs) != 0;
  const fib_mpls_label_t *labels = has_segs ? 0 : nh->labels;
  fib_route_path_t path, *p;

  if (nh->has_gtp && !nh->gtp)
    return l3_fail (e, CRADLE_STATUS_FAILED_PRECONDITION,
		    "nexthop %u: VPP did not take its GTP-U tunnel", nh->id);

  if (nh->gtp)
    {
      cradle_gtp_nexthop_path (nh, route_proto, &path);
      labels = 0;
    }
  else if (nh->irb_remote)
    {
      cradle_irb_nexthop_path (nh, &path);
      labels = 0;
    }
  else if (nh->backup_id && l3_pair_path (nh, route_proto, &path, e) == 0)
    /* the labels are on the paths of the entry of the two */
    labels = 0;
  else if (has_segs ? cradle_srv6_nexthop_path (nh, route_proto, &path, e) < 0 :
		      l3_nexthop_path (nh, route_proto, t, &path, e) < 0)
    return -1;
  else if (nh->backup_id)
    lm->n_route_unprotected++;

  /* A path which is there twice is one path with twice the weight. The FIB
     tells two paths apart by their gateway and their interface, not by
     their labels: of two nexthops which differ in their labels alone the
     first is the path. */
  vec_foreach (p, lm->paths)
    if (p->frp_proto == path.frp_proto && p->frp_sw_if_index == path.frp_sw_if_index &&
	p->frp_fib_index == path.frp_fib_index &&
	ip46_address_is_equal (&p->frp_addr, &path.frp_addr))
      {
	if (l3_labels_are_equal (p->frp_label_stack, labels) && p->frp_weight < 255)
	  p->frp_weight++;
	return 0;
      }

  path.frp_label_stack = vec_dup (labels);
  vec_add1 (lm->paths, path);
  return 0;
}

static int
l3_route_add (vlib_main_t *vm, const cradle_route_t *rt, l3_err_t *e)
{
  cradle_l3_main_t *lm = &cradle_l3_main;
  int is_group = (rt->flags & CRADLE_FIB_F_ECMP) != 0;
  fib_entry_flag_t eflags = FIB_ENTRY_FLAG_NONE;
  cradle_route_state_t *st, old;
  cradle_nexthop_t *nh = 0;
  cradle_group_t *g = 0;
  fib_route_path_t *p;
  fib_node_index_t fei;
  cradle_table_t *t;
  fib_prefix_t pfx;
  u32 *id;

  l3_mk_prefix (&rt->prefix, &pfx);

  if (l3_prefix_is_left_to_vpp (&pfx))
    {
      lm->n_route_skips++;
      return 0;
    }

  if (is_group && (g = l3_group_find (rt->nexthop_id)) == 0)
    return l3_fail (e, CRADLE_STATUS_NOT_FOUND, "%U: nexthop group %u is not set",
		    format_fib_prefix, &pfx, rt->nexthop_id);
  if (!is_group && (nh = l3_nexthop_find (rt->nexthop_id)) == 0)
    return l3_fail (e, CRADLE_STATUS_NOT_FOUND, "%U: nexthop %u is not set", format_fib_prefix,
		    &pfx, rt->nexthop_id);

  if ((t = l3_table_get (vm, rt->table_id)) == 0)
    return l3_fail (e, CRADLE_STATUS_INVALID_ARGUMENT, "%U: %u is not the id of a table",
		    format_fib_prefix, &pfx, rt->table_id);

  vec_reset_length (lm->paths);

  if (is_group)
    {
      cradle_nexthop_t *member;

      vec_foreach (id, g->members)
	{
	  if ((member = l3_nexthop_find (*id)) == 0)
	    {
	      l3_paths_drop ();
	      return l3_fail (e, CRADLE_STATUS_NOT_FOUND, "%U: nexthop %u of group %u is not set",
			      format_fib_prefix, &pfx, *id, g->id);
	    }
	  if (l3_route_add_path (member, t, pfx.fp_proto, e) < 0)
	    {
	      l3_paths_drop ();
	      return l3_fail_route (e, &pfx);
	    }
	}

      if (vec_len (lm->paths) == 0)
	return l3_fail (e, CRADLE_STATUS_INVALID_ARGUMENT, "%U: nexthop group %u has no member",
			format_fib_prefix, &pfx, g->id);
    }
  else if (l3_route_add_path (nh, t, pfx.fp_proto, e) < 0)
    return l3_fail_route (e, &pfx);

  /* a path to an interface and no gateway: the prefix is on the link */
  vec_foreach (p, lm->paths)
    if (p->frp_sw_if_index != ~0 && ip46_address_is_zero (&p->frp_addr))
      {
	eflags |= FIB_ENTRY_FLAG_ATTACHED;
	break;
      }

  /* A route of the default table to one address, by a gateway and without
     a label, is taken for what a label-switched path ends in: the gateway
     is the router of the address, or the one before it, to which the label
     of the path is not sent (zebra-rs leaves it out of the nexthop). The
     path gets the label which says so. A packet goes as it would without,
     and what has a label of its own and is sent to that address goes to the
     gateway under that label alone: the frames of a bridge domain to a PE
     which is the neighbour, see l2.c. Without it VPP drops them, as a path
     without a label is one no labelled packet may take. */
  if (rt->table_id == 0 && pfx.fp_len == (pfx.fp_proto == FIB_PROTOCOL_IP4 ? 32 : 128))
    vec_foreach (p, lm->paths)
      if (p->frp_label_stack == 0 &&
	  (l3_path_is_pair (p) ||
	   (p->frp_sw_if_index != ~0 && !ip46_address_is_zero (&p->frp_addr))))
	{
	  fib_mpls_label_t null = {
	    .fml_value = MPLS_IETF_IMPLICIT_NULL_LABEL,
	    .fml_mode = FIB_MPLS_LSP_MODE_PIPE,
	  };

	  vec_add1 (p->frp_label_stack, null);
	}

  /* Segments lead to no interface, and VPP drops a packet to an address of
     its own from a source it reaches through none. That check is not for
     these, as it is not for what VPP itself steers into a policy. */
  vec_foreach (p, lm->paths)
    if (cradle_srv6_path_has_segs (p) || l3_pair_path_has_segs (p))
      {
	eflags |= FIB_ENTRY_FLAG_LOOSE_URPF_EXEMPT;
	break;
      }

  fei = fib_table_entry_update (t->fib_index[pfx.fp_proto], &pfx, lm->fib_src, eflags, lm->paths);
  vec_reset_length (lm->paths); /* their labels are the FIB's now */
  if (fei == FIB_NODE_INDEX_INVALID)
    return l3_fail (e, CRADLE_STATUS_INTERNAL, "%U: the FIB did not take the route",
		    format_fib_prefix, &pfx);

  st = l3_route_state (fei, 1);
  old = *st;

  st->is_valid = 1;
  st->is_group = is_group;
  st->nexthop_id = rt->nexthop_id;
  st->epoch = lm->epoch;

  /* the new one first: it may be the group which the route had, with no
     other route on it */
  if (is_group)
    g->n_routes++;
  else
    nh->n_routes++;

  if (old.is_valid)
    l3_route_unref (&old);
  else
    lm->n_routes[pfx.fp_proto]++;

  lm->n_route_adds++;
  return 0;
}

void
cradle_l3_add_route (vlib_main_t *vm, cradle_req_t *r)
{
  cradle_l3_main_t *lm = &cradle_l3_main;
  l3_err_t e;

  if (l3_route_add (vm, &r->add_route, &e) < 0)
    {
      lm->n_route_errors++;
      cradle_req_fail (r, e.status, e.msg);
    }
}

/* Every route of a batch is tried. The status is that of the first one which
   failed, and says how many did. */
int
cradle_l3_add_route_batch (vlib_main_t *vm, cradle_req_t *r, f64 deadline)
{
  cradle_l3_main_t *lm = &cradle_l3_main;
  l3_err_t e;

  while (r->add_route_batch.n_done < r->add_route_batch.n_routes)
    {
      const cradle_route_t *rt = r->add_route_batch.routes + r->add_route_batch.n_done++;

      if (l3_route_add (vm, rt, &e) < 0)
	{
	  lm->n_route_errors++;
	  if (r->add_route_batch.n_failed++ == 0)
	    cradle_req_fail (r, e.status, e.msg);
	}

      if ((r->add_route_batch.n_done & CRADLE_TIME_CHECK_MASK) == 0 &&
	  vlib_time_now (vm) > deadline)
	break;
    }

  if (r->add_route_batch.n_done < r->add_route_batch.n_routes)
    return 0;

  if (r->add_route_batch.n_failed)
    {
      /* the message of the first failure, which the count goes in front of */
      u8 *s = format (0, "%u of %u routes failed, the first: %s%c", r->add_route_batch.n_failed,
		      r->add_route_batch.n_routes, r->error, 0);

      cradle_req_fail (r, r->status, (char *) s);
      vec_free (s);
    }

  return 1;
}

/* A route which is not there is not an error, as with a port. */
void
cradle_l3_del_route (vlib_main_t *vm, cradle_req_t *r)
{
  cradle_l3_main_t *lm = &cradle_l3_main;
  cradle_table_t *t = l3_table_find (r->del_route.table_id);
  fib_node_index_t fei = FIB_NODE_INDEX_INVALID;
  cradle_route_state_t *st = 0, old;
  fib_prefix_t pfx;

  l3_mk_prefix (&r->del_route.prefix, &pfx);

  if (t)
    fei = fib_table_lookup_exact_match (t->fib_index[pfx.fp_proto], &pfx);
  if (fei != FIB_NODE_INDEX_INVALID)
    st = l3_route_state (fei, 0);

  if (st == 0 || !st->is_valid)
    {
      lm->n_route_dels_absent++;
      return;
    }

  old = *st;
  st->is_valid = 0;

  fib_table_entry_delete_index (fei, lm->fib_src);

  l3_route_unref (&old);
  lm->n_routes[pfx.fp_proto]--;
  lm->n_route_dels++;
}

/*
 * Labels
 *
 * An incoming label of the contract is one or two entries of the MPLS FIB of
 * VPP, which has an entry for a label which is the last of its stack and
 * another for the same label with more under it.
 *
 *  - The nexthop of the label has labels of its own: they take the place of
 *    the label, a swap. Both entries.
 *
 *  - It has a gateway or an interface and no labels: the label is popped and
 *    the packet goes to the nexthop, as the last router but one of a path
 *    does. Both entries. The one for the last label has to say what is under
 *    it, and that is taken to be of the family of the gateway.
 *
 *  - It has neither: the label is this router's own. It is popped and what
 *    is under it is looked up, a label in the MPLS table and a packet in the
 *    default table. Both entries.
 *
 *  - The action is to pop into a table: the label of a VRF. One entry, for
 *    the last label, and the packet under it is looked up in that table.
 *
 *  - The action is to pop into a bridge domain: the label of an EVPN
 *    instance. What is under it is a frame, which comes in at the interface
 *    the bridge domain has for that, see cradle_l2_label_join(), and is
 *    bridged from there. Both entries: a second label says more of where
 *    the frame is from, see mpls_dpo.h.
 *
 * A packet which is looked up may be of either family, see mpls_dpo.h.
 */

static cradle_ilm_t *
l3_ilm_find (u32 label)
{
  cradle_l3_main_t *lm = &cradle_l3_main;
  uword *p = hash_get (lm->ilm_by_label, label);

  return p ? pool_elt_at_index (lm->ilms, p[0]) : 0;
}

static void
l3_ilm_prefix (const cradle_ilm_t *ilm, mpls_eos_bit_t eos, fib_prefix_t *pfx)
{
  clib_memset (pfx, 0, sizeof (*pfx));
  pfx->fp_proto = FIB_PROTOCOL_MPLS;
  pfx->fp_len = 21;
  pfx->fp_label = ilm->label;
  pfx->fp_eos = eos;
  pfx->fp_payload_proto = eos == MPLS_EOS ? ilm->payload : DPO_PROTO_MPLS;
}

/* Takes the entries of a label out of the FIB, or the one for the label with
   others under it alone. */
static void
l3_ilm_remove (const cradle_ilm_t *ilm, int is_neos_only)
{
  cradle_l3_main_t *lm = &cradle_l3_main;
  fib_prefix_t pfx;

  if (ilm->has_neos)
    {
      l3_ilm_prefix (ilm, MPLS_NON_EOS, &pfx);
      fib_table_entry_delete (lm->mpls_fib_index, &pfx, lm->fib_src);
    }

  if (is_neos_only)
    return;

  l3_ilm_prefix (ilm, MPLS_EOS, &pfx);
  if (ilm->kind == CRADLE_ILM_LOOKUP)
    fib_table_entry_special_remove (lm->mpls_fib_index, &pfx, lm->fib_src);
  else
    fib_table_entry_delete (lm->mpls_fib_index, &pfx, lm->fib_src);
}

static void
l3_ilm_free (cradle_ilm_t *ilm)
{
  cradle_l3_main_t *lm = &cradle_l3_main;
  cradle_nexthop_t *nh = l3_nexthop_find (ilm->nexthop_id);

  if (nh)
    nh->n_routes--;
  if (ilm->kind == CRADLE_ILM_BRIDGE)
    cradle_l2_label_leave (vlib_get_main (), ilm->bd_id);
  hash_unset (lm->ilm_by_label, ilm->label);
  pool_put (lm->ilms, ilm);
}

/* What a path of a label puts in its place: the labels of the nexthop, or
   nothing. The vector is the FIB's once the path is given to it. */
static fib_mpls_label_t *
l3_ilm_out_labels (const cradle_nexthop_t *nh)
{
  fib_mpls_label_t pop = { .fml_value = MPLS_LABEL_POP, .fml_mode = FIB_MPLS_LSP_MODE_PIPE };
  fib_mpls_label_t *labels = 0;

  if (vec_len (nh->labels))
    return vec_dup (nh->labels);

  vec_add1 (labels, pop);
  return labels;
}

static int
l3_ilm_add (vlib_main_t *vm, cradle_req_t *r, l3_err_t *e)
{
  cradle_l3_main_t *lm = &cradle_l3_main;
  cradle_ilm_t *ilm, new = {
    .label = r->add_ilm.label,
    .nexthop_id = r->add_ilm.nexthop_id,
    .action = r->add_ilm.action,
    .epoch = lm->epoch,
    .payload = DPO_PROTO_IP4,
  };
  fib_route_path_t path = {}, backup = {};
  u32 bd_sw_if_index = ~0;
  cradle_nexthop_t *nh, *b = 0;
  int has_backup = 0;
  cradle_table_t *t;
  fib_prefix_t pfx;
  int rv = 0;

  if (new.label < CRADLE_LABEL_MIN_UNRESERVED || new.label > CRADLE_LABEL_MAX)
    return l3_fail (e, CRADLE_STATUS_INVALID_ARGUMENT,
		    "label %u: reserved, or not a label of 20 bits", new.label);

  switch (r->add_ilm.action)
    {
    case CRADLE_MPLS_OP_SWAP:
    case CRADLE_MPLS_OP_POP:
    case CRADLE_MPLS_OP_POP_L3:
    case CRADLE_MPLS_OP_POP_L2:
      break;
    default:
      return l3_fail (e, CRADLE_STATUS_INVALID_ARGUMENT, "label %u: %u is not an action", new.label,
		      r->add_ilm.action);
    }

  if ((nh = l3_nexthop_find (new.nexthop_id)) == 0)
    return l3_fail (e, CRADLE_STATUS_NOT_FOUND, "label %u: nexthop %u is not set", new.label,
		    new.nexthop_id);

  if (new.action == CRADLE_MPLS_OP_POP_L2)
    {
      /* the contract has the bridge domain where a table is otherwise */
      new.kind = CRADLE_ILM_BRIDGE;
      new.bd_id = r->add_ilm.table_id;
      new.payload = DPO_PROTO_ETHERNET;
      /* a second label says more of where the frame is from */
      new.has_neos = 1;
    }
  else if (new.action == CRADLE_MPLS_OP_POP_L3)
    {
      new.kind = CRADLE_ILM_LOOKUP;
      new.table_id = r->add_ilm.table_id;
      new.is_uniform = r->add_ilm.is_uniform;
    }
  /* a nexthop into an L3 VNI has no gateway of its own, and would be taken
     for none at all below */
  else if (nh->irb_remote)
    return l3_fail (e, CRADLE_STATUS_INVALID_ARGUMENT,
		    "label %u: nexthop %u routes into an L3 VNI, which a labelled packet cannot",
		    new.label, new.nexthop_id);
  else if (nh->has_gtp)
    return l3_fail (
      e, CRADLE_STATUS_INVALID_ARGUMENT,
      "label %u: nexthop %u is a GTP-U tunnel, which a labelled packet is not sent in", new.label,
      new.nexthop_id);
  else if (nh->has_gateway || nh->oif_index || nh->oif || vec_len (nh->labels))
    {
      new.kind = CRADLE_ILM_PATH;
      new.has_neos = 1;
      if (nh->has_gateway && nh->is_ip6)
	new.payload = DPO_PROTO_IP6;
    }
  else
    {
      new.kind = CRADLE_ILM_LOOKUP;
      new.has_neos = 1;
    }

  if ((t = l3_table_get (vm, new.table_id)) == 0)
    return l3_fail (e, CRADLE_STATUS_INVALID_ARGUMENT, "label %u: %u is not the id of a table",
		    new.label, new.table_id);

  /* before anything is changed: the nexthop may not make a path, and the id
     may not be one of a bridge domain */
  if (new.kind == CRADLE_ILM_PATH)
    {
      rv = l3_nexthop_path (nh, FIB_PROTOCOL_IP4, t, &path, e);
      /* a backup which cannot be a path of a label is left out */
      if (rv == 0 && nh->backup_id && (b = l3_nexthop_find (nh->backup_id)) &&
	  l3_nexthop_can_pair (b))
	{
	  l3_err_t be;

	  has_backup = l3_nexthop_path (b, FIB_PROTOCOL_IP4, t, &backup, &be) == 0 &&
		       backup.frp_sw_if_index != path.frp_sw_if_index;
	  backup.frp_preference = 1;
	}
    }
  else if (new.kind == CRADLE_ILM_BRIDGE)
    rv = cradle_l2_label_join (vm, new.bd_id, &bd_sw_if_index, e);

  if (rv < 0)
    {
      l3_err_set_msg (e, format (0, "label %u: %s", new.label, e->msg));
      return -1;
    }

  cradle_l3_mpls_start (vm);

  /* a cross-connect whose frames came in under the label has it no more */
  cradle_xc_label_release (vm, new.label);

  /* A label which is set again is changed in place where that can be done,
     so that it forwards meanwhile. An entry of another kind, or for another
     family under the label, is made anew. */
  if ((ilm = l3_ilm_find (new.label)))
    {
      if (ilm->kind != new.kind || ilm->payload != new.payload)
	{
	  l3_ilm_remove (ilm, 0);
	  ilm->has_neos = 0;
	}
      else if (ilm->has_neos && !new.has_neos)
	l3_ilm_remove (ilm, 1);
    }

  if (new.kind == CRADLE_ILM_PATH)
    {
      mpls_eos_bit_t eos;

      FOR_EACH_MPLS_EOS_BIT (eos)
      {
	vec_reset_length (lm->paths);
	path.frp_label_stack = l3_ilm_out_labels (nh);
	vec_add1 (lm->paths, path);
	/* The backup of the nexthop, for when its interface is down: a
	   second path, which the FIB takes when the first is not resolved.
	   Each label has its own, there is no entry of the two as a route
	   has. */
	if (has_backup)
	  {
	    backup.frp_label_stack = l3_ilm_out_labels (b);
	    vec_add1 (lm->paths, backup);
	  }
	l3_ilm_prefix (&new, eos, &pfx);
	fib_table_entry_update (lm->mpls_fib_index, &pfx, lm->fib_src, FIB_ENTRY_FLAG_NONE,
				lm->paths);
      }
    }
  else if (new.kind == CRADLE_ILM_BRIDGE)
    {
      path.frp_proto = DPO_PROTO_ETHERNET;
      path.frp_sw_if_index = bd_sw_if_index;
      path.frp_flags = FIB_ROUTE_PATH_INTF_RX;
      path.frp_fib_index = ~0;
      path.frp_weight = 1;

      vec_reset_length (lm->paths);
      vec_add1 (lm->paths, path);
      l3_ilm_prefix (&new, MPLS_EOS, &pfx);
      fib_table_entry_update (lm->mpls_fib_index, &pfx, lm->fib_src, FIB_ENTRY_FLAG_NONE,
			      lm->paths);

      {
	dpo_id_t dpo = DPO_INVALID;

	cradle_mpls_l2_dpo_set (vm, cradle_l2_bd_find (new.bd_id)->bd_index, &dpo);
	l3_ilm_prefix (&new, MPLS_NON_EOS, &pfx);
	fib_table_entry_special_dpo_update (lm->mpls_fib_index, &pfx, lm->fib_src,
					    FIB_ENTRY_FLAG_EXCLUSIVE, &dpo);
	dpo_reset (&dpo);
      }
    }
  else
    {
      dpo_id_t dpo = DPO_INVALID;

      /* the object of the plugin is in a pool which the workers read */
      vlib_worker_thread_barrier_sync (vm);
      cradle_mpls_ip_dpo_create (t->fib_index[FIB_PROTOCOL_IP4], t->fib_index[FIB_PROTOCOL_IP6],
				 new.is_uniform, &dpo);
      l3_ilm_prefix (&new, MPLS_EOS, &pfx);
      fib_table_entry_special_dpo_update (lm->mpls_fib_index, &pfx, lm->fib_src,
					  FIB_ENTRY_FLAG_EXCLUSIVE, &dpo);
      dpo_reset (&dpo);
      vlib_worker_thread_barrier_release (vm);

      if (new.has_neos)
	{
	  /* the label under it is looked up as the one on top was */
	  path.frp_proto = DPO_PROTO_MPLS;
	  path.frp_sw_if_index = ~0;
	  path.frp_fib_index = lm->mpls_fib_index;
	  path.frp_weight = 1;

	  vec_reset_length (lm->paths);
	  vec_add1 (lm->paths, path);
	  l3_ilm_prefix (&new, MPLS_NON_EOS, &pfx);
	  fib_table_entry_update (lm->mpls_fib_index, &pfx, lm->fib_src, FIB_ENTRY_FLAG_NONE,
				  lm->paths);
	}
    }
  vec_reset_length (lm->paths);

  nh->n_routes++;
  if (ilm)
    {
      cradle_nexthop_t *old = l3_nexthop_find (ilm->nexthop_id);

      if (old)
	old->n_routes--;
      /* after the new bridge domain was joined: the same one stays */
      if (ilm->kind == CRADLE_ILM_BRIDGE)
	cradle_l2_label_leave (vm, ilm->bd_id);
    }
  else
    {
      pool_get (lm->ilms, ilm);
      hash_set (lm->ilm_by_label, new.label, ilm - lm->ilms);
    }
  *ilm = new;

  lm->n_ilm_adds++;
  return 0;
}

void
cradle_l3_add_ilm (vlib_main_t *vm, cradle_req_t *r)
{
  cradle_l3_main_t *lm = &cradle_l3_main;
  l3_err_t e;

  if (l3_ilm_add (vm, r, &e) < 0)
    {
      lm->n_ilm_errors++;
      cradle_req_fail (r, e.status, e.msg);
    }
}

/* A label which is not there is not an error, as with a route. */
void
cradle_l3_del_ilm (vlib_main_t *vm, cradle_req_t *r)
{
  cradle_l3_main_t *lm = &cradle_l3_main;
  cradle_ilm_t *ilm = l3_ilm_find (r->del_ilm.label);

  if (ilm == 0)
    {
      lm->n_ilm_dels_absent++;
      return;
    }

  l3_ilm_remove (ilm, 0);
  l3_ilm_free (ilm);
  lm->n_ilm_dels++;
}

/* A label which a cross-connect takes is no longer what AddIlm said: the
   last one to say what a label is is right, see xc.c. */
void
cradle_l3_label_release (vlib_main_t *vm, u32 label)
{
  cradle_ilm_t *ilm = l3_ilm_find (label);

  if (ilm == 0)
    return;

  l3_ilm_remove (ilm, 0);
  l3_ilm_free (ilm);
}

/*
 * Neighbours
 *
 * They are entered as linux-nl enters the ones it reads from Linux, and they
 * are not the plugin's: a client never deletes one, linux-nl does when Linux
 * drops it.
 */

void
cradle_l3_set_neighbor (vlib_main_t *vm, cradle_req_t *r)
{
  cradle_l3_main_t *lm = &cradle_l3_main;
  lcp_itf_pair_t *lip;
  mac_address_t mac;
  ip_address_t ip;
  l3_err_t e;
  int rv;

  if ((lip = l3_pair_find (r->set_neighbor.oif_index, r->set_neighbor.oif, &e)) == 0)
    {
      cradle_req_fail (r, e.status, e.msg);
      return;
    }

  clib_memset (&ip, 0, sizeof (ip));
  ip_addr_version (&ip) = r->set_neighbor.ip.is_ip6 ? AF_IP6 : AF_IP4;
  l3_mk_addr (&r->set_neighbor.ip, &ip_addr_46 (&ip));

  if (ip46_address_is_multicast (&ip_addr_46 (&ip)))
    return;

  mac_address_from_bytes (&mac, r->set_neighbor.mac);

  vlib_worker_thread_barrier_sync (vm);
  rv = ip_neighbor_add (&ip, &mac, lip->lip_phy_sw_if_index, IP_NEIGHBOR_FLAG_DYNAMIC, 0);
  vlib_worker_thread_barrier_release (vm);

  if (rv)
    {
      l3_fail (&e, CRADLE_STATUS_INTERNAL, "%U on %U: error %d", format_ip_address, &ip,
	       format_vnet_sw_if_index_name, vnet_get_main (), lip->lip_phy_sw_if_index, rv);
      cradle_req_fail (r, e.status, e.msg);
      return;
    }

  lm->n_neighbor_sets++;
}

/*
 * What a client reads
 */

void
cradle_l3_get_fib_summary (vlib_main_t *vm, cradle_req_t *r)
{
  r->get_fib_summary.routes4 = cradle_l3_main.n_routes[FIB_PROTOCOL_IP4];
}

void
l3_dump_nexthop (cradle_dump_entry_t *de, cradle_nexthop_t *nh)
{
  de->id = nh->id;
  de->has_gateway = nh->has_gateway;
  if (nh->has_gateway)
    l3_mk_ip (&nh->gateway, nh->is_ip6, 0, &de->gateway);
  de->oif = nh->oif_index;
  de->backup_id = nh->backup_id;
  de->n_labels = clib_min (vec_len (nh->labels), CRADLE_MAX_LABELS);
  for (u32 i = 0; i < de->n_labels; i++)
    de->labels[i] = nh->labels[i].fml_value;
  de->nh_flags = (nh->is_ip6 ? CRADLE_NH_F_V6 : 0) | (nh->has_gateway ? 0 : CRADLE_NH_F_ONLINK) |
		 (de->n_labels ? CRADLE_NH_F_MPLS : 0) |
		 (vec_len (nh->segs) ? CRADLE_NH_F_SRV6 : 0) | (nh->has_gtp ? CRADLE_NH_F_GTP : 0);
}

/* One part of the routes of a family in a table, from the FIB entry which
   the cursor names. */
static int
l3_dump_routes (cradle_req_t *r, fib_protocol_t fproto)
{
  cradle_l3_main_t *lm = &cradle_l3_main;
  u64 end = (u64) vec_len (lm->route_pages) << CRADLE_ROUTE_PAGE_LOG2;
  u64 fei = r->dump.cursor;
  u32 n_slots = 0;

  for (; fei < end; fei++)
    {
      cradle_route_state_t *page = lm->route_pages[fei >> CRADLE_ROUTE_PAGE_LOG2], *st;
      cradle_dump_entry_t *de;
      const fib_prefix_t *pfx;
      cradle_nexthop_t *nh;

      if (r->dump.n_entries >= CRADLE_DUMP_PART_ENTRIES || n_slots >= CRADLE_DUMP_PART_SLOTS)
	break;

      if (page == 0)
	{
	  fei |= CRADLE_ROUTE_PAGE_SIZE - 1;
	  n_slots += CRADLE_ROUTE_PAGE_SIZE / 16;
	  continue;
	}

      n_slots++;
      st = page + (fei & (CRADLE_ROUTE_PAGE_SIZE - 1));
      if (!st->is_valid)
	continue;

      pfx = fib_entry_get_prefix (fei);
      if (pfx->fp_proto != fproto ||
	  fib_table_get_table_id (fib_entry_get_fib_index (fei), fproto) != r->dump.table_id)
	continue;

      if ((de = cradle_req_add_dump_entry (r)) == 0)
	return -1;

      de->is_route = 1;
      l3_mk_ip (&pfx->fp_addr, fproto == FIB_PROTOCOL_IP6, pfx->fp_len, &de->prefix);
      de->table_id = r->dump.table_id;
      de->id = st->nexthop_id;
      de->flags = st->is_group ? CRADLE_FIB_F_ECMP : 0;

      if (r->dump.resolve && !st->is_group && (nh = l3_nexthop_find (st->nexthop_id)))
	{
	  de->has_nexthop = 1;
	  l3_dump_nexthop (de, nh);
	}
    }

  r->dump.cursor = fei;
  r->dump.is_last = fei >= end;
  return 0;
}

/* The nexthops, then the groups. The cursor is an index of the pool, with
   its highest bit set once the groups are reached. */
static int
l3_dump_nexthops (cradle_req_t *r)
{
  cradle_l3_main_t *lm = &cradle_l3_main;
  const u64 in_groups = 1ULL << 63;
  u64 i = r->dump.cursor & ~in_groups;
  cradle_dump_entry_t *de;

  if (!(r->dump.cursor & in_groups))
    {
      for (; i < pool_len (lm->nexthops); i++)
	{
	  if (r->dump.n_entries >= CRADLE_DUMP_PART_ENTRIES)
	    {
	      r->dump.cursor = i;
	      return 0;
	    }
	  if (pool_is_free_index (lm->nexthops, i))
	    continue;
	  if ((de = cradle_req_add_dump_entry (r)) == 0)
	    return -1;
	  l3_dump_nexthop (de, pool_elt_at_index (lm->nexthops, i));
	}
      i = 0;
    }

  for (; i < pool_len (lm->groups); i++)
    {
      cradle_group_t *g;

      if (r->dump.n_entries >= CRADLE_DUMP_PART_ENTRIES)
	{
	  r->dump.cursor = in_groups | i;
	  return 0;
	}
      if (pool_is_free_index (lm->groups, i))
	continue;
      g = pool_elt_at_index (lm->groups, i);
      /* the contract tells a group from a nexthop by its members, so one
	 without any cannot be said */
      if (vec_len (g->members) == 0)
	continue;
      if ((de = cradle_req_add_dump_entry (r)) == 0)
	return -1;
      de->id = g->id;
      if (cradle_dump_entry_set_members (de, g->members, vec_len (g->members)) < 0)
	return -1;
    }

  r->dump.is_last = 1;
  return 0;
}

/* The labels. The cursor is an index of their pool. */
static int
l3_dump_ilms (cradle_req_t *r)
{
  cradle_l3_main_t *lm = &cradle_l3_main;
  u64 i = r->dump.cursor;

  for (; i < pool_len (lm->ilms); i++)
    {
      cradle_dump_entry_t *de;
      cradle_nexthop_t *nh;
      cradle_ilm_t *ilm;

      if (r->dump.n_entries >= CRADLE_DUMP_PART_ENTRIES)
	{
	  r->dump.cursor = i;
	  return 0;
	}
      if (pool_is_free_index (lm->ilms, i))
	continue;
      ilm = pool_elt_at_index (lm->ilms, i);
      if ((de = cradle_req_add_dump_entry (r)) == 0)
	return -1;

      de->is_ilm = 1;
      de->label = ilm->label;
      de->action = ilm->action;
      de->table_id = ilm->kind == CRADLE_ILM_BRIDGE ? ilm->bd_id : ilm->table_id;
      de->id = ilm->nexthop_id;

      if (r->dump.resolve && (nh = l3_nexthop_find (ilm->nexthop_id)))
	{
	  de->has_nexthop = 1;
	  l3_dump_nexthop (de, nh);
	}
    }

  r->dump.is_last = 1;
  return 0;
}

/* A dump is not a snapshot: what changes between two of its parts is in it
   or not. */
void
cradle_l3_dump (vlib_main_t *vm, cradle_req_t *r)
{
  int rv;

  switch (r->dump.table)
    {
    case CRADLE_DUMP_IPV4:
      rv = l3_dump_routes (r, FIB_PROTOCOL_IP4);
      break;
    case CRADLE_DUMP_IPV6:
      rv = l3_dump_routes (r, FIB_PROTOCOL_IP6);
      break;
    case CRADLE_DUMP_MPLS:
      rv = l3_dump_ilms (r);
      break;
    case CRADLE_DUMP_SRV6:
      rv = cradle_srv6_dump (r);
      break;
    case CRADLE_DUMP_NEXTHOP:
      rv = l3_dump_nexthops (r);
      break;
    case CRADLE_DUMP_L2:
      rv = cradle_l2_dump (vm, r);
      break;
    default:
      cradle_req_fail (r, CRADLE_STATUS_UNIMPLEMENTED, "VPP does not have this table yet");
      return;
    }

  if (rv < 0)
    cradle_req_fail (r, CRADLE_STATUS_RESOURCE_EXHAUSTED, "out of memory");
}

int
cradle_l3_add_stats (cradle_req_t *r)
{
  cradle_l3_main_t *lm = &cradle_l3_main;
  struct
  {
    char *name;
    u64 value;
  } stats[] = {
    { "routes4", lm->n_routes[FIB_PROTOCOL_IP4] },
    { "routes6", lm->n_routes[FIB_PROTOCOL_IP6] },
    { "labels", pool_elts (lm->ilms) },
    { "nexthops", pool_elts (lm->nexthops) },
    { "nexthop_groups", pool_elts (lm->groups) },
    { "tables", pool_elts (lm->tables) },
    { "ports", pool_elts (lm->ports) },
    { "route_adds", lm->n_route_adds },
    { "routes_unprotected", lm->n_route_unprotected },
    { "nexthop_pairs", lm->n_pairs },
    { "route_dels", lm->n_route_dels },
    { "route_dels_absent", lm->n_route_dels_absent },
    { "route_skips", lm->n_route_skips },
    { "route_errors", lm->n_route_errors },
    { "label_adds", lm->n_ilm_adds },
    { "label_dels", lm->n_ilm_dels },
    { "label_dels_absent", lm->n_ilm_dels_absent },
    { "label_errors", lm->n_ilm_errors },
    { "mpls_interfaces", lm->n_mpls_interfaces },
    { "neighbor_sets", lm->n_neighbor_sets },
    { "port_binds", lm->n_port_binds },
    { "flushes", lm->n_flushes },
    { "flushed_routes", lm->n_flushed_routes },
    { "resyncs", lm->n_resyncs },
    { "resync_open", lm->is_resyncing },
    { "swept_routes", lm->n_swept_routes },
    { "swept_nexthops", lm->n_swept_nexthops },
    { "swept_ports", lm->n_swept_ports },
  };

  for (int i = 0; i < ARRAY_LEN (stats); i++)
    if (cradle_req_add_stat (r, stats[i].name, stats[i].value) < 0)
      return -1;

  if (cradle_srv6_add_stats (r) < 0)
    return -1;

  if (cradle_irb_add_stats (r) < 0)
    return -1;

  if (cradle_gtp_add_stats (r) < 0)
    return -1;

  if (cradle_bfd_add_stats (r) < 0)
    return -1;

  if (cradle_xc_add_stats (r) < 0)
    return -1;

  return cradle_l2_add_stats (r);
}

/*
 * The flush
 */

int
cradle_l3_is_empty (void)
{
  cradle_l3_main_t *lm = &cradle_l3_main;

  return lm->n_routes[FIB_PROTOCOL_IP4] + lm->n_routes[FIB_PROTOCOL_IP6] + pool_elts (lm->ilms) +
	     pool_elts (cradle_srv6_main.sids) + pool_elts (lm->nexthops) + pool_elts (lm->groups) +
	     pool_elts (lm->tables) + pool_elts (lm->ports) + pool_elts (cradle_srv6_main.mirrors) +
	     pool_elts (cradle_srv6_main.repl_segs) ==
	   0 &&
	 cradle_l2_is_empty () && cradle_irb_is_empty () && cradle_xc_is_empty () &&
	 cradle_gtp_is_empty ();
}

void
cradle_l3_flush_start (void)
{
  cradle_l3_main_t *lm = &cradle_l3_main;

  lm->is_flushing = 1;
  lm->flush_page = 0;
  lm->flush_slot = 0;
  lm->n_flushes++;
}

/* The routes go first, a slice at a time. The rest is little and is done at
   once. */
static int
l3_flush_step (vlib_main_t *vm, f64 deadline)
{
  cradle_l3_main_t *lm = &cradle_l3_main;
  cradle_nexthop_t *nh;
  cradle_table_t *t;
  cradle_port_t *port;
  cradle_group_t *g;
  cradle_ilm_t *ilm;
  u32 n = 0;

  for (; lm->flush_page < vec_len (lm->route_pages); lm->flush_page++, lm->flush_slot = 0)
    {
      cradle_route_state_t *page = lm->route_pages[lm->flush_page];

      if (page == 0)
	continue;

      for (; lm->flush_slot < CRADLE_ROUTE_PAGE_SIZE; lm->flush_slot++)
	{
	  if (!page[lm->flush_slot].is_valid)
	    continue;

	  if ((++n & CRADLE_TIME_CHECK_MASK) == 0 && vlib_time_now (vm) > deadline)
	    return 0;

	  page[lm->flush_slot].is_valid = 0;
	  fib_table_entry_delete_index (
	    ((fib_node_index_t) lm->flush_page << CRADLE_ROUTE_PAGE_LOG2) + lm->flush_slot,
	    lm->fib_src);
	  lm->n_flushed_routes++;
	}

      clib_mem_free (page);
      lm->route_pages[lm->flush_page] = 0;
    }

  vec_free (lm->route_pages);
  lm->n_routes[FIB_PROTOCOL_IP4] = lm->n_routes[FIB_PROTOCOL_IP6] = 0;

  /* the cross-connects, with their tunnels and labels */
  cradle_xc_flush (vm);

  /* The labels go. The MPLS table stays and so does MPLS on the interfaces:
     the next client is likely to want them again. */
  pool_foreach (ilm, lm->ilms)
    {
      l3_ilm_remove (ilm, 0);
      if (ilm->kind == CRADLE_ILM_BRIDGE)
	cradle_l2_label_leave (vm, ilm->bd_id);
    }
  pool_free (lm->ilms);
  hash_free (lm->ilm_by_label);

  /* the entries of the nexthops which have a backup, before the policies a
     backup may be */
  pool_foreach (nh, lm->nexthops)
    l3_pair_remove (nh);

  /* the SIDs, and with the nexthops the policies of their segments */
  cradle_srv6_flush (vm);
  /* the tunnels which come in, and with the nexthops those which go out */
  cradle_gtp_flush (vm);

  pool_foreach (nh, lm->nexthops)
    {
      vec_free (nh->protects);
      cradle_srv6_nexthop_free (nh);
      cradle_gtp_nexthop_free (nh);
      cradle_irb_nexthop_free (vm, nh);
      vec_free (nh->oif);
      vec_free (nh->labels);
    }
  pool_free (lm->nexthops);
  hash_free (lm->nexthop_by_id);

  /* the L3 VNIs, which no nexthop routes into any more */
  cradle_irb_flush (vm);

  pool_foreach (g, lm->groups)
    vec_free (g->members);
  pool_free (lm->groups);
  hash_free (lm->group_by_id);

  /* The addresses and the remotes of the bridge domains go, and then the
     ports: the bridged ones leave their bridge domains, which go with their
     last port, and the routed ones leave the tables before the tables are
     given up. */
  cradle_l2_flush (vm);

  pool_foreach (port, lm->ports)
    {
      l3_err_t e;

      cradle_l2_port_leave (vm, port);
      if (l3_port_unbind (vm, port, &e) < 0)
	log_err ("flush: %s", e.msg);
      vec_free (port->name);
    }
  pool_free (lm->ports);
  hash_free (lm->port_by_name);
  lm->port_by_name = hash_create_string (0, sizeof (uword));

  pool_foreach (t, lm->tables)
    l3_table_unlock (t);
  pool_free (lm->tables);
  hash_free (lm->table_by_id);

  lm->is_flushing = 0;
  lm->is_resyncing = 0;
  return 1;
}

/* The workers are stopped for a slice of the flush. For each route it takes
   away the FIB waits until every worker has been round its loop once,
   unless they are stopped: with two idle workers that made 12 s of the
   removal of a million routes, and a worker which is busy takes longer to
   come round. Stopped, they miss half a millisecond at a time, and VPP
   leaves them a millisecond to run before they are stopped again. */
int
cradle_l3_flush_step (vlib_main_t *vm, f64 deadline)
{
  int is_done;

  vlib_worker_thread_barrier_sync (vm);
  is_done = l3_flush_step (vm, deadline);
  vlib_worker_thread_barrier_release (vm);

  return is_done;
}

/*
 * Resyncs
 *
 * A client which sends everything again says where that begins and where it
 * ends. At the begin nothing is touched: the epoch goes up, and what has
 * another epoch than that is stale. The routes stay in the FIB and forward.
 * Whatever is set from then on gets the new epoch, whether it was there or
 * not. The end removes what still has an old one.
 */

/* with the workers stopped */
static void
l3_nexthop_free (cradle_nexthop_t *nh)
{
  cradle_l3_main_t *lm = &cradle_l3_main;

  /* its own entry, and it is the backup of none any more */
  l3_pair_remove (nh);
  while (vec_len (nh->protects))
    {
      cradle_nexthop_t *p = l3_nexthop_find (nh->protects[0]);

      if (p && p->has_pair)
	l3_pair_remove (p);
      else
	vec_del1 (nh->protects, 0);
    }
  vec_free (nh->protects);

  hash_unset (lm->nexthop_by_id, nh->id);
  cradle_srv6_nexthop_free (nh);
  cradle_gtp_nexthop_free (nh);
  cradle_irb_nexthop_free (vlib_get_main (), nh);
  vec_free (nh->oif);
  vec_free (nh->labels);
  pool_put (lm->nexthops, nh);
}

/* Resyncs were begun 65535 times and none was ended: the oldest epoch would
   come round again. Everything gets one epoch and the count starts over. */
static void
l3_epoch_restart (void)
{
  cradle_l3_main_t *lm = &cradle_l3_main;
  cradle_route_state_t **page, *st;
  cradle_nexthop_t *nh;
  cradle_port_t *port;
  cradle_group_t *g;
  cradle_ilm_t *ilm;

  vec_foreach (page, lm->route_pages)
    if (*page)
      for (st = *page; st < *page + CRADLE_ROUTE_PAGE_SIZE; st++)
	st->epoch = 0;

  pool_foreach (ilm, lm->ilms)
    ilm->epoch = 0;
  pool_foreach (nh, lm->nexthops)
    nh->epoch = 0;
  pool_foreach (g, lm->groups)
    g->epoch = 0;
  pool_foreach (port, lm->ports)
    port->epoch = 0;
  cradle_srv6_epoch_restart ();
  cradle_gtp_epoch_restart ();
  cradle_l2_epoch_restart ();

  lm->epoch = 0;
}

void
cradle_l3_resync_begin (vlib_main_t *vm, cradle_req_t *r)
{
  cradle_l3_main_t *lm = &cradle_l3_main;

  if (lm->epoch == (u16) ~0)
    l3_epoch_restart ();

  lm->epoch++;
  lm->is_resyncing = 1;
  lm->n_resyncs++;
}

/* The stale routes go, until the time is up. 1 when none is left. */
static int
l3_sweep_routes (vlib_main_t *vm, cradle_req_t *r, f64 deadline)
{
  cradle_l3_main_t *lm = &cradle_l3_main;
  u32 n = 0;

  for (; lm->flush_page < vec_len (lm->route_pages); lm->flush_page++, lm->flush_slot = 0)
    {
      cradle_route_state_t *page = lm->route_pages[lm->flush_page];

      if (page == 0)
	continue;

      /* a page of routes which stay takes time to look through as well */
      if (lm->flush_slot == 0 && vlib_time_now (vm) > deadline)
	return 0;

      for (; lm->flush_slot < CRADLE_ROUTE_PAGE_SIZE; lm->flush_slot++)
	{
	  cradle_route_state_t *st = page + lm->flush_slot, old;
	  fib_node_index_t fei;

	  if (!st->is_valid || st->epoch == lm->epoch)
	    continue;

	  if ((++n & CRADLE_TIME_CHECK_MASK) == 0 && vlib_time_now (vm) > deadline)
	    return 0;

	  fei = ((fib_node_index_t) lm->flush_page << CRADLE_ROUTE_PAGE_LOG2) + lm->flush_slot;
	  old = *st;
	  st->is_valid = 0;

	  lm->n_routes[fib_entry_get_prefix (fei)->fp_proto]--;
	  fib_table_entry_delete_index (fei, lm->fib_src);
	  l3_route_unref (&old);
	  r->resync_end.routes++;
	}
    }

  return 1;
}

/* A table other than the default one which no port is in, which no label
   pops into, which no SID looks up in and which has no route of the plugin. */
static int
l3_table_is_unused (cradle_table_t *t)
{
  cradle_l3_main_t *lm = &cradle_l3_main;
  fib_protocol_t fproto;
  cradle_port_t *port;
  cradle_ilm_t *ilm;

  if (t->table_id == 0)
    return 0;

  pool_foreach (port, lm->ports)
    if (port->table_id == t->table_id)
      return 0;

  pool_foreach (ilm, lm->ilms)
    if (ilm->kind == CRADLE_ILM_LOOKUP && ilm->table_id == t->table_id)
      return 0;

  if (cradle_srv6_table_is_used (t->table_id) || cradle_irb_table_is_used (t->table_id) ||
      cradle_gtp_table_is_used (t->table_id))
    return 0;

  FOR_EACH_FIB_IP_PROTOCOL (fproto)
  if (fib_table_get_num_entries (t->fib_index[fproto], fproto, lm->fib_src))
    return 0;

  return 1;
}

/* What is left to do once the stale routes are gone. */
static void
l3_sweep_rest (vlib_main_t *vm, cradle_req_t *r)
{
  cradle_l3_main_t *lm = &cradle_l3_main;
  u32 *stale = 0, *i, *id;
  cradle_nexthop_t *nh;
  cradle_port_t *port;
  cradle_table_t *t;
  cradle_group_t *g;
  cradle_ilm_t *ilm;
  l3_err_t e;

  /* the labels which were not set again, counted with the routes */
  pool_foreach (ilm, lm->ilms)
    if (ilm->epoch != lm->epoch)
      vec_add1 (stale, ilm - lm->ilms);

  vec_foreach (i, stale)
    {
      ilm = pool_elt_at_index (lm->ilms, *i);
      l3_ilm_remove (ilm, 0);
      l3_ilm_free (ilm);
      r->resync_end.routes++;
    }
  vec_reset_length (stale);

  /* and the SIDs, counted with them as well */
  r->resync_end.routes += cradle_srv6_sweep (vm, lm->epoch);
  r->resync_end.routes += cradle_gtp_sweep (vm, lm->epoch);

  /* and the cross-connects */
  r->resync_end.routes += cradle_xc_sweep (vm, lm->epoch);

  /* and the addresses of the bridge domains; with them go the slots, the
     VNIs and the address of this VTEP which were not set again */
  r->resync_end.routes += cradle_l2_sweep (vm, lm->epoch);

  /* the ports which were not set again leave their tables and their bridge
     domains */
  pool_foreach (port, lm->ports)
    if (port->epoch != lm->epoch)
      vec_add1 (stale, port - lm->ports);

  vec_foreach (i, stale)
    {
      port = pool_elt_at_index (lm->ports, *i);
      cradle_l2_port_leave (vm, port);
      if (l3_port_unbind (vm, port, &e) < 0)
	log_err ("resync: %s", e.msg);
      l3_port_free (port);
      r->resync_end.ports++;
    }

  /* A group or a nexthop which was not set again and which a fresh route
     names all the same is in use, by a client which counts on it: it stays.
     So does a nexthop of a group which stays. */
  vec_reset_length (stale);
  pool_foreach (g, lm->groups)
    {
      if (g->epoch != lm->epoch && g->n_routes == 0)
	vec_add1 (stale, g - lm->groups);
      else
	g->epoch = lm->epoch;
    }

  vec_foreach (i, stale)
    {
      l3_group_free (pool_elt_at_index (lm->groups, *i));
      r->resync_end.nexthops++;
    }

  pool_foreach (g, lm->groups)
    vec_foreach (id, g->members)
      if ((nh = l3_nexthop_find (*id)))
	nh->epoch = lm->epoch;

  /* and the backup of a nexthop which stays */
  pool_foreach (nh, lm->nexthops)
    if ((nh->epoch == lm->epoch || nh->n_routes) && nh->backup_id)
      {
	cradle_nexthop_t *b = l3_nexthop_find (nh->backup_id);

	if (b)
	  b->epoch = lm->epoch;
      }

  vec_reset_length (stale);
  pool_foreach (nh, lm->nexthops)
    {
      if (nh->epoch != lm->epoch && nh->n_routes == 0)
	vec_add1 (stale, nh - lm->nexthops);
      else
	nh->epoch = lm->epoch;
    }

  vec_foreach (i, stale)
    {
      l3_nexthop_free (pool_elt_at_index (lm->nexthops, *i));
      r->resync_end.nexthops++;
    }

  /* The L3 VNIs which were not set again are set no more, and go once no
     nexthop routes into them. */
  cradle_irb_sweep (vm, lm->epoch);

  /* the tables which nothing is in any more */
  vec_reset_length (stale);
  pool_foreach (t, lm->tables)
    if (l3_table_is_unused (t))
      vec_add1 (stale, t - lm->tables);

  vec_foreach (i, stale)
    {
      t = pool_elt_at_index (lm->tables, *i);
      l3_table_unlock (t);
      hash_unset (lm->table_by_id, t->table_id);
      pool_put (lm->tables, t);
    }

  vec_free (stale);
}

/* The workers are stopped for each slice, as they are for one of the flush
   and for the same reason. An end without a begin finds nothing stale. */
int
cradle_l3_resync_end (vlib_main_t *vm, cradle_req_t *r, f64 deadline)
{
  cradle_l3_main_t *lm = &cradle_l3_main;
  int is_done;

  if (!lm->is_resyncing)
    return 1;

  if (!lm->is_sweeping)
    {
      lm->is_sweeping = 1;
      lm->flush_page = 0;
      lm->flush_slot = 0;
    }

  vlib_worker_thread_barrier_sync (vm);
  if ((is_done = l3_sweep_routes (vm, r, deadline)))
    l3_sweep_rest (vm, r);
  vlib_worker_thread_barrier_release (vm);

  if (!is_done)
    return 0;

  lm->is_sweeping = 0;
  lm->is_resyncing = 0;
  lm->n_swept_routes += r->resync_end.routes;
  lm->n_swept_nexthops += r->resync_end.nexthops;
  lm->n_swept_ports += r->resync_end.ports;

  return 1;
}

/*
 * Start
 */

void
cradle_l3_start (vlib_main_t *vm)
{
  cradle_l3_main_t *lm = &cradle_l3_main;
  plugin_main_t *pm = &vlib_plugin_main;

  lm->port_by_name = hash_create_string (0, sizeof (uword));
  lm->mpls_fib_index = ~0;
  lm->pair_fib_index[FIB_PROTOCOL_IP4] = lm->pair_fib_index[FIB_PROTOCOL_IP6] = ~0;

  /* The functions of linux-cp are in a library which its plugin brings.
     They are looked up, not linked, so that this plugin loads without it. */
#define _(f, name) lm->f = vlib_get_plugin_symbol ("linux_cp_plugin.so", name)
  _ (lcp_pair_find_by_vif, "lcp_itf_pair_find_by_vif");
  _ (lcp_pair_get, "lcp_itf_pair_get");
  _ (lcp_pair_walk, "lcp_itf_pair_walk");
  _ (lcp_set_netlink_processing_active, "lcp_set_netlink_processing_active");
  _ (lcp_get_netlink_processing_active, "lcp_get_netlink_processing_active");
  _ (lcp_pair_register_vft, "lcp_itf_pair_register_vft");
#undef _

  if (lm->lcp_pair_find_by_vif == 0 || lm->lcp_pair_get == 0 || lm->lcp_pair_walk == 0 ||
      lm->lcp_set_netlink_processing_active == 0 || lm->lcp_get_netlink_processing_active == 0)
    {
      lm->lcp_pair_find_by_vif = 0;
      lm->lcp_pair_get = 0;
      lm->lcp_pair_walk = 0;
      lm->lcp_set_netlink_processing_active = 0;
      lm->lcp_get_netlink_processing_active = 0;
      lm->lcp_pair_register_vft = 0;
      log_warn ("the linux-cp plugin is not loaded: calls which name an interface are refused");
    }

  /* to enable MPLS on the interfaces which come later, see cradle_l3_mpls_start() */
  if (lm->lcp_pair_register_vft)
    lm->lcp_pair_register_vft (&l3_pair_vft);

  lm->has_linux_nl = hash_get_mem (pm->plugin_by_name_hash, "linux_nl_plugin.so") != 0;
}

static clib_error_t *
cradle_l3_init (vlib_main_t *vm)
{
  cradle_l3_main.fib_src =
    fib_source_allocate ("cradle", CRADLE_FIB_SOURCE_PRIORITY, FIB_SOURCE_BH_API);
  return 0;
}

VLIB_INIT_FUNCTION (cradle_l3_init);
