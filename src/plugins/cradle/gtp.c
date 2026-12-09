/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Kunihiro Ishiguro
 */

/*
 * GTP-U, the tunnels of a mobile network (TS 29.281), as the contract has
 * them: a nexthop which puts a packet in a tunnel, and a rule which takes
 * the packets of a tunnel out and has them looked up in a table.
 *
 * VPP has a plugin for GTP-U, in which a tunnel is an interface with both
 * ends and one TEID for the two directions. The contract has two things
 * which know nothing of each other: a packet is put in a tunnel by a
 * route, and a tunnel which comes in is told by the address it is sent to,
 * its TEID and the table of the port it comes in at, whoever sends it. So
 * the two are done here, each by a node of the plugin, and that plugin is
 * not needed.
 *
 * - A nexthop with a tunnel has an object of the FIB which puts the headers
 *   on: IPv4 or IPv6, UDP from and to port 2152, and the eight bytes of
 *   GTP-U with the TEID. The packet in the tunnel is not changed, its TTL
 *   neither. The object is reached as the segments of a nexthop are, see
 *   srv6.c: the nexthop has an address in two tables of the plugin, and a
 *   route has one path through it. The packet then goes to the neighbour
 *   the nexthop names, on its interface; one without an interface is looked
 *   up in the default table by the other end of the tunnel.
 *
 * - The packets of a tunnel which comes in are sent to an address of this
 *   router, to port 2152, which the plugin takes while there is such a
 *   rule. A packet which no rule is for, or which is not a packet of a
 *   tunnel (an echo request, an end marker), goes where it would have gone
 *   without the plugin: to Linux.
 */

#include <vnet/vnet.h>
#include <vnet/fib/fib_table.h>
#include <vnet/udp/udp.h>
#include <vnet/udp/udp_local.h>

#include <cradle/cradle.h>
#include <cradle/gtp.h>
#include <cradle/srv6.h>

cradle_gtp_main_t cradle_gtp_main;

/*
 * The tunnel of a nexthop
 */

static void
gtp_tables (void)
{
  cradle_gtp_main_t *gm = &cradle_gtp_main;
  cradle_l3_main_t *lm = &cradle_l3_main;

  if (gm->fib_index[FIB_PROTOCOL_IP4] != ~0)
    return;

  gm->fib_index[FIB_PROTOCOL_IP4] = fib_table_create_and_lock (
    FIB_PROTOCOL_IP6, lm->fib_src, "cradle: the GTP-U tunnel of a nexthop, for IPv4 routes");
  gm->fib_index[FIB_PROTOCOL_IP6] = fib_table_create_and_lock (
    FIB_PROTOCOL_IP6, lm->fib_src, "cradle: the GTP-U tunnel of a nexthop, for IPv6 routes");
}

/* The address of a nexthop in the two tables: the one it would have with
   segments, which a nexthop with a tunnel has not. */
static void
gtp_prefix (u32 id, fib_prefix_t *pfx)
{
  clib_memset (pfx, 0, sizeof (*pfx));
  pfx->fp_proto = FIB_PROTOCOL_IP6;
  pfx->fp_len = 128;
  pfx->fp_addr.ip6 = cradle_srv6_main.bsid_prefix;
  pfx->fp_addr.ip6.as_u32[3] = clib_host_to_net_u32 (id);
}

/* The headers, with the lengths and the checksum of IPv4 left for the node
   which puts them on. */
static void
gtp_rewrite (cradle_gtp_tunnel_t *t)
{
  cradle_gtpu_header_t *gtp;
  udp_header_t *udp;

  clib_memset (t->rewrite, 0, sizeof (t->rewrite));

  if (t->is_ip6)
    {
      ip6_header_t *ip6 = (ip6_header_t *) t->rewrite;

      ip6->ip_version_traffic_class_and_flow_label = clib_host_to_net_u32 (6 << 28);
      ip6->protocol = IP_PROTOCOL_UDP;
      ip6->hop_limit = CRADLE_GTPU_TTL;
      ip6->src_address = t->src.ip6;
      ip6->dst_address = t->dst.ip6;
      udp = (udp_header_t *) (ip6 + 1);
    }
  else
    {
      ip4_header_t *ip4 = (ip4_header_t *) t->rewrite;

      ip4->ip_version_and_header_length = 0x45;
      ip4->protocol = IP_PROTOCOL_UDP;
      ip4->ttl = CRADLE_GTPU_TTL;
      ip4->src_address = t->src.ip4;
      ip4->dst_address = t->dst.ip4;
      udp = (udp_header_t *) (ip4 + 1);
    }

  /* no checksum: what is in the tunnel has its own */
  udp->src_port = udp->dst_port = clib_host_to_net_u16 (CRADLE_GTPU_PORT);

  gtp = (cradle_gtpu_header_t *) (udp + 1);
  gtp->flags = CRADLE_GTPU_FLAGS;
  gtp->type = CRADLE_GTPU_TYPE_GPDU;
  gtp->teid = clib_host_to_net_u32 (t->teid);

  t->rewrite_len = (u8 *) (gtp + 1) - t->rewrite;
}

/* with the workers stopped */
static void
gtp_tunnel_del (cradle_nexthop_t *nh)
{
  cradle_gtp_main_t *gm = &cradle_gtp_main;
  cradle_l3_main_t *lm = &cradle_l3_main;
  cradle_gtp_tunnel_t *t;
  fib_protocol_t fproto;
  fib_prefix_t pfx;

  if (nh->gtp == 0)
    return;

  t = pool_elt_at_index (gm->tunnels, nh->gtp - 1);
  gtp_prefix (nh->id, &pfx);
  FOR_EACH_FIB_IP_PROTOCOL (fproto)
  fib_table_entry_special_remove (gm->fib_index[fproto], &pfx, lm->fib_src);

  if (t->adj != ADJ_INDEX_INVALID)
    adj_unlock (t->adj);
  pool_put (gm->tunnels, t);
  nh->gtp = 0;
}

int
cradle_gtp_nexthop_set (vlib_main_t *vm, cradle_nexthop_t *nh, const cradle_ip_t *src,
			const cradle_ip_t *dst, u32 teid, l3_err_t *e)
{
  cradle_gtp_main_t *gm = &cradle_gtp_main;
  cradle_l3_main_t *lm = &cradle_l3_main;
  cradle_gtp_tunnel_t new, *t = 0;
  fib_protocol_t fproto;
  fib_prefix_t pfx;

  if (dst == 0)
    {
      if (nh->gtp)
	{
	  vlib_worker_thread_barrier_sync (vm);
	  gtp_tunnel_del (nh);
	  vlib_worker_thread_barrier_release (vm);
	}
      nh->has_gtp = 0;
      return 0;
    }

  nh->has_gtp = 1;

  clib_memset (&new, 0, sizeof (new));
  new.nexthop_id = nh->id;
  new.teid = teid;
  new.is_ip6 = dst->is_ip6;
  l3_mk_addr (src, &new.src);
  l3_mk_addr (dst, &new.dst);
  new.sw_if_index = ~0;
  new.adj = ADJ_INDEX_INVALID;

  if (nh->oif_index || nh->oif)
    {
      lcp_itf_pair_t *lip = l3_pair_find (nh->oif_index, (char *) nh->oif, e);

      if (lip == 0)
	{
	  /* what it had is not what it was told now */
	  vlib_worker_thread_barrier_sync (vm);
	  gtp_tunnel_del (nh);
	  vlib_worker_thread_barrier_release (vm);
	  gm->n_tunnel_errors++;
	  return -1;
	}
      new.sw_if_index = lip->lip_phy_sw_if_index;
      new.nh = nh->has_gateway ? nh->gateway : new.dst;
    }

  if (nh->gtp)
    {
      t = pool_elt_at_index (gm->tunnels, nh->gtp - 1);

      /* set again as it is, in a resync */
      if (t->teid == new.teid && t->is_ip6 == new.is_ip6 &&
	  t->sw_if_index == new.sw_if_index &&ip46_address_is_equal (&t->src, &new.src) &&
	  ip46_address_is_equal (&t->dst, &new.dst) && ip46_address_is_equal (&t->nh, &new.nh))
	return 0;
    }

  /* The workers read the tunnels. A route which is there goes on through
     the address of the nexthop, and finds the tunnel as it is now. */
  vlib_worker_thread_barrier_sync (vm);
  if (t)
    {
      if (t->adj != ADJ_INDEX_INVALID)
	adj_unlock (t->adj);
    }
  else
    pool_get (gm->tunnels, t);

  *t = new;
  if (t->sw_if_index != ~0)
    t->adj =
      adj_nbr_add_or_lock (t->is_ip6 ? FIB_PROTOCOL_IP6 : FIB_PROTOCOL_IP4,
			   t->is_ip6 ? VNET_LINK_IP6 : VNET_LINK_IP4, &t->nh, t->sw_if_index);
  gtp_rewrite (t);

  if (nh->gtp == 0)
    {
      gtp_tables ();
      gtp_prefix (nh->id, &pfx);
      FOR_EACH_FIB_IP_PROTOCOL (fproto)
      {
	dpo_id_t dpo = DPO_INVALID;

	dpo_set (&dpo, gm->dpo_type, fib_proto_to_dpo (fproto), t - gm->tunnels);
	fib_table_entry_special_dpo_update (gm->fib_index[fproto], &pfx, lm->fib_src,
					    FIB_ENTRY_FLAG_EXCLUSIVE, &dpo);
	dpo_reset (&dpo);
      }
      nh->gtp = t - gm->tunnels + 1;
    }
  vlib_worker_thread_barrier_release (vm);

  gm->n_tunnel_sets++;
  return 0;
}

void
cradle_gtp_nexthop_free (cradle_nexthop_t *nh)
{
  gtp_tunnel_del (nh);
  nh->has_gtp = 0;
}

void
cradle_gtp_nexthop_path (cradle_nexthop_t *nh, fib_protocol_t route_proto, fib_route_path_t *path)
{
  cradle_gtp_main_t *gm = &cradle_gtp_main;
  fib_prefix_t pfx;

  gtp_prefix (nh->id, &pfx);

  clib_memset (path, 0, sizeof (*path));
  path->frp_proto = DPO_PROTO_IP6;
  path->frp_addr = pfx.fp_addr;
  path->frp_sw_if_index = ~0;
  path->frp_fib_index = gm->fib_index[route_proto];
  path->frp_weight = 1;
}

static u8 *
format_gtp_tunnel (u8 *s, va_list *args)
{
  cradle_gtp_tunnel_t *t = va_arg (*args, cradle_gtp_tunnel_t *);

  s = format (s, "GTP-U TEID %u from %U to %U", t->teid, format_ip46_address, &t->src,
	      IP46_TYPE_ANY, format_ip46_address, &t->dst, IP46_TYPE_ANY);
  if (t->sw_if_index != ~0)
    s = format (s, ", by %U at %U", format_ip46_address, &t->nh, IP46_TYPE_ANY,
		format_vnet_sw_if_index_name, vnet_get_main (), t->sw_if_index);
  else
    s = format (s, ", looked up");
  return s;
}

u8 *
format_cradle_gtp_nexthop (u8 *s, va_list *args)
{
  cradle_gtp_main_t *gm = &cradle_gtp_main;
  cradle_nexthop_t *nh = va_arg (*args, cradle_nexthop_t *);

  if (nh->gtp)
    return format (s, " %U", format_gtp_tunnel, pool_elt_at_index (gm->tunnels, nh->gtp - 1));
  if (nh->has_gtp)
    return format (s, " a GTP-U tunnel, which VPP did not take");
  return s;
}

static void
gtp_dpo_lock (dpo_id_t *dpo)
{
}

static void
gtp_dpo_unlock (dpo_id_t *dpo)
{
}

static u8 *
format_gtp_dpo (u8 *s, va_list *args)
{
  cradle_gtp_main_t *gm = &cradle_gtp_main;
  index_t index = va_arg (*args, index_t);
  CLIB_UNUSED (u32 indent) = va_arg (*args, u32);

  if (pool_is_free_index (gm->tunnels, index))
    return format (s, "cradle-gtp-encap: gone");
  return format (s, "cradle-gtp-encap: %U", format_gtp_tunnel,
		 pool_elt_at_index (gm->tunnels, index));
}

const static dpo_vft_t gtp_dpo_vft = {
  .dv_lock = gtp_dpo_lock,
  .dv_unlock = gtp_dpo_unlock,
  .dv_format = format_gtp_dpo,
};

const static char *const gtp_encap_nodes[] = {
  "cradle-gtp-encap",
  NULL,
};

/* the family is that of the packet which goes in the tunnel */
const static char *const *const gtp_nodes[DPO_PROTO_NUM] = {
  [DPO_PROTO_IP4] = gtp_encap_nodes,
  [DPO_PROTO_IP6] = gtp_encap_nodes,
};

/*
 * The tunnels which come in
 */

static void
gtp_pdr_key (const ip46_address_t *dst, int is_ip6, u32 teid, u32 fib_index,
	     cradle_gtp_pdr_key_t *key)
{
  clib_memset (key, 0, sizeof (*key));
  key->dst = *dst;
  key->teid = teid;
  key->fib_index = fib_index;
  key->is_ip6 = is_ip6;
}

u8 *
format_cradle_gtp_pdr (u8 *s, va_list *args)
{
  cradle_gtp_pdr_t *pdr = va_arg (*args, cradle_gtp_pdr_t *);

  return format (s, "to %U TEID %u in table %u: looked up in table %u", format_ip46_address,
		 &pdr->dst, IP46_TYPE_ANY, pdr->teid, pdr->match_table_id, pdr->table_id);
}

/* The port is taken while a rule of the family is there. */
static int
gtp_port_take (vlib_main_t *vm, int is_ip6, l3_err_t *e)
{
  cradle_gtp_main_t *gm = &cradle_gtp_main;
  fib_protocol_t fproto = is_ip6 ? FIB_PROTOCOL_IP6 : FIB_PROTOCOL_IP4;

  if (gm->n_pdrs[fproto]++)
    return 0;

  if (udp_is_valid_dst_port (CRADLE_GTPU_PORT, !is_ip6))
    {
      gm->n_pdrs[fproto]--;
      return l3_fail (e, CRADLE_STATUS_FAILED_PRECONDITION,
		      "UDP port %u is taken in VPP, by its own plugin for GTP-U if that has a "
		      "tunnel",
		      CRADLE_GTPU_PORT);
    }

  udp_register_dst_port (vm, CRADLE_GTPU_PORT,
			 is_ip6 ? cradle_gtp6_decap_node.index : cradle_gtp4_decap_node.index,
			 !is_ip6);
  return 0;
}

static void
gtp_port_release (vlib_main_t *vm, int is_ip6)
{
  cradle_gtp_main_t *gm = &cradle_gtp_main;
  fib_protocol_t fproto = is_ip6 ? FIB_PROTOCOL_IP6 : FIB_PROTOCOL_IP4;

  if (--gm->n_pdrs[fproto] == 0)
    udp_unregister_dst_port (vm, CRADLE_GTPU_PORT, !is_ip6);
}

static cradle_gtp_pdr_t *
gtp_pdr_find (const cradle_gtp_pdr_key_t *key)
{
  cradle_gtp_main_t *gm = &cradle_gtp_main;
  uword *p = hash_get_mem (gm->pdr_by_key, key);

  return p ? pool_elt_at_index (gm->pdrs, p[0]) : 0;
}

/* with the workers stopped */
static void
gtp_pdr_remove (vlib_main_t *vm, cradle_gtp_pdr_t *pdr)
{
  cradle_gtp_main_t *gm = &cradle_gtp_main;
  cradle_gtp_pdr_key_t key;
  hash_pair_t *hp;

  gtp_pdr_key (&pdr->dst, pdr->is_ip6, pdr->teid, pdr->match_fib_index, &key);
  if ((hp = hash_get_pair_mem (gm->pdr_by_key, &key)))
    {
      void *stored = uword_to_pointer (hp->key, void *);

      hash_unset_mem (gm->pdr_by_key, &key);
      clib_mem_free (stored);
    }

  gtp_port_release (vm, pdr->is_ip6);
  pool_put (gm->pdrs, pdr);
}

static int
gtp_pdr_add (vlib_main_t *vm, cradle_req_t *r, l3_err_t *e)
{
  cradle_gtp_main_t *gm = &cradle_gtp_main;
  cradle_l3_main_t *lm = &cradle_l3_main;
  int is_ip6 = r->add_gtp_pdr.dst.is_ip6;
  cradle_gtp_pdr_key_t key, *stored;
  cradle_table_t *mt, *t;
  cradle_gtp_pdr_t *pdr;
  ip46_address_t dst;

  l3_mk_addr (&r->add_gtp_pdr.dst, &dst);

  if ((mt = l3_table_get (vm, r->add_gtp_pdr.match_table_id)) == 0)
    return l3_fail (e, CRADLE_STATUS_INVALID_ARGUMENT, "%u is not the id of a table",
		    r->add_gtp_pdr.match_table_id);
  /* the pool of the tables may have moved */
  if ((t = l3_table_get (vm, r->add_gtp_pdr.table_id)) == 0)
    return l3_fail (e, CRADLE_STATUS_INVALID_ARGUMENT, "%u is not the id of a table",
		    r->add_gtp_pdr.table_id);
  mt = l3_table_find (r->add_gtp_pdr.match_table_id);

  gtp_pdr_key (&dst, is_ip6, r->add_gtp_pdr.teid,
	       mt->fib_index[is_ip6 ? FIB_PROTOCOL_IP6 : FIB_PROTOCOL_IP4], &key);

  vlib_worker_thread_barrier_sync (vm);
  if ((pdr = gtp_pdr_find (&key)) == 0)
    {
      if (gtp_port_take (vm, is_ip6, e) < 0)
	{
	  vlib_worker_thread_barrier_release (vm);
	  return -1;
	}

      pool_get_zero (gm->pdrs, pdr);
      pdr->dst = dst;
      pdr->is_ip6 = is_ip6;
      pdr->teid = r->add_gtp_pdr.teid;
      pdr->match_table_id = r->add_gtp_pdr.match_table_id;
      pdr->match_fib_index = key.fib_index;

      stored = clib_mem_alloc (sizeof (*stored));
      *stored = key;
      hash_set_mem (gm->pdr_by_key, stored, pdr - gm->pdrs);
    }

  pdr->table_id = r->add_gtp_pdr.table_id;
  clib_memcpy (pdr->fib_index, t->fib_index, sizeof (pdr->fib_index));
  pdr->epoch = lm->epoch;
  vlib_worker_thread_barrier_release (vm);

  gm->n_pdr_adds++;
  return 0;
}

void
cradle_gtp_add_pdr (vlib_main_t *vm, cradle_req_t *r)
{
  cradle_gtp_main_t *gm = &cradle_gtp_main;
  l3_err_t e;

  if (gtp_pdr_add (vm, r, &e) < 0)
    {
      ip46_address_t dst;
      u8 *s;

      l3_mk_addr (&r->add_gtp_pdr.dst, &dst);
      s = format (0, "GTP-U tunnel to %U TEID %u: %s%c", format_ip46_address, &dst, IP46_TYPE_ANY,
		  r->add_gtp_pdr.teid, e.msg, 0);

      gm->n_pdr_errors++;
      cradle_req_fail (r, e.status, (char *) s);
      vec_free (s);
    }
}

/* One which is not there is gone already. */
void
cradle_gtp_del_pdr (vlib_main_t *vm, cradle_req_t *r)
{
  cradle_gtp_main_t *gm = &cradle_gtp_main;
  int is_ip6 = r->del_gtp_pdr.dst.is_ip6;
  cradle_table_t *mt = l3_table_find (r->del_gtp_pdr.match_table_id);
  cradle_gtp_pdr_key_t key;
  cradle_gtp_pdr_t *pdr;
  ip46_address_t dst;

  if (mt == 0)
    return;

  l3_mk_addr (&r->del_gtp_pdr.dst, &dst);
  gtp_pdr_key (&dst, is_ip6, r->del_gtp_pdr.teid,
	       mt->fib_index[is_ip6 ? FIB_PROTOCOL_IP6 : FIB_PROTOCOL_IP4], &key);
  if ((pdr = gtp_pdr_find (&key)) == 0)
    return;

  gm->n_pdr_dels++;
  vlib_worker_thread_barrier_sync (vm);
  gtp_pdr_remove (vm, pdr);
  vlib_worker_thread_barrier_release (vm);
}

/*
 * Counters, the flush and the resyncs
 */

int
cradle_gtp_add_stats (cradle_req_t *r)
{
  cradle_gtp_main_t *gm = &cradle_gtp_main;
  struct
  {
    char *name;
    u64 value;
  } stats[] = {
    { "gtp_nexthops", pool_elts (gm->tunnels) },
    { "gtp_nexthop_sets", gm->n_tunnel_sets },
    { "gtp_nexthop_errors", gm->n_tunnel_errors },
    { "gtp_pdrs", pool_elts (gm->pdrs) },
    { "gtp_pdr_adds", gm->n_pdr_adds },
    { "gtp_pdr_dels", gm->n_pdr_dels },
    { "gtp_pdr_errors", gm->n_pdr_errors },
  };

  for (int i = 0; i < ARRAY_LEN (stats); i++)
    if (cradle_req_add_stat (r, stats[i].name, stats[i].value) < 0)
      return -1;

  return 0;
}

static u32
gtp_pdrs_remove (vlib_main_t *vm, int is_sweep, u16 epoch)
{
  cradle_gtp_main_t *gm = &cradle_gtp_main;
  cradle_gtp_pdr_t *pdr;
  u32 *indices = 0, *i, n;

  pool_foreach (pdr, gm->pdrs)
    if (!is_sweep || pdr->epoch != epoch)
      vec_add1 (indices, pdr - gm->pdrs);

  vec_foreach (i, indices)
    gtp_pdr_remove (vm, pool_elt_at_index (gm->pdrs, *i));

  n = vec_len (indices);
  vec_free (indices);
  return n;
}

void
cradle_gtp_flush (vlib_main_t *vm)
{
  gtp_pdrs_remove (vm, 0, 0);
}

u32
cradle_gtp_sweep (vlib_main_t *vm, u16 epoch)
{
  return gtp_pdrs_remove (vm, 1, epoch);
}

void
cradle_gtp_epoch_restart (void)
{
  cradle_gtp_main_t *gm = &cradle_gtp_main;
  cradle_gtp_pdr_t *pdr;

  pool_foreach (pdr, gm->pdrs)
    pdr->epoch = 0;
}

int
cradle_gtp_table_is_used (u32 table_id)
{
  cradle_gtp_main_t *gm = &cradle_gtp_main;
  cradle_gtp_pdr_t *pdr;

  pool_foreach (pdr, gm->pdrs)
    if (pdr->table_id == table_id || pdr->match_table_id == table_id)
      return 1;

  return 0;
}

int
cradle_gtp_is_empty (void)
{
  return pool_elts (cradle_gtp_main.pdrs) == 0;
}

static clib_error_t *
cradle_gtp_init (vlib_main_t *vm)
{
  cradle_gtp_main_t *gm = &cradle_gtp_main;

  gm->fib_index[FIB_PROTOCOL_IP4] = gm->fib_index[FIB_PROTOCOL_IP6] = ~0;
  gm->pdr_by_key = hash_create_mem (0, sizeof (cradle_gtp_pdr_key_t), sizeof (uword));
  gm->dpo_type = dpo_register_new_type (&gtp_dpo_vft, gtp_nodes);
  return 0;
}

VLIB_INIT_FUNCTION (cradle_gtp_init);
