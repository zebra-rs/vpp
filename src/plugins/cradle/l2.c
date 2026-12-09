/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Kunihiro Ishiguro
 */

/*
 * The L2 calls of the contract: bridge domains, and EVPN over VXLAN, over
 * MPLS and over SRv6.
 *
 * A bridge domain of the contract is a bridge domain of VPP with the same
 * id. A port which SetPort puts in one is an interface of that bridge
 * domain: VPP learns the addresses behind it, forwards to them and floods,
 * as it does without this plugin.
 *
 * What leaves the router leaves through a remote, which is a tunnel of VPP,
 * one for each bridge domain the remote is named in: to another VTEP a
 * VXLAN tunnel, to another PE with its label an MPLS tunnel which carries
 * frames, to a SID a relay of the plugin which puts the frame in an IPv6
 * packet, see relay.h. The tunnel is an interface of the bridge domain as
 * a port is, with these differences:
 *
 * - it is in split horizon group 1, so a frame which came from one remote is
 *   not sent to another;
 * - nothing is learned on it: the addresses behind it are those the client
 *   sets, which it knows from BGP;
 * - it gets the flooded frames only while a replication slot names it.
 *
 * An address behind a remote is an entry of the L2 FIB of VPP which is not
 * aged and not static: when the address is learned on a port, it moves
 * there, which is how the client learns that the host moved.
 *
 * The client sends the calls in any order, and VPP makes a VXLAN tunnel of
 * the VNI of the bridge domain and of the address of this VTEP. So what the
 * client set is kept here, and the tunnels are made when both are known and
 * made again when either changes. An MPLS tunnel needs neither: it goes to
 * the address of the PE by the routes of the default table, under the label
 * the PE advertised.
 *
 * What comes from a VTEP comes in at its tunnel. What comes from a PE comes
 * under a label of this router, which AddIlm pops into the bridge domain,
 * see l3.c, and which says nothing of where it came from: the frame comes
 * in at one interface which the bridge domain has for its labels, a
 * loopback in the group of the tunnels on which nothing is learned and to
 * which nothing is flooded. What comes to a SID of the bridge domain comes
 * in likewise at one relay, see srv6.c, and there the packet says which
 * router sent the frame.
 *
 * Ethernet segments and E-Tree change which of the flooded frames an
 * interface gets and where a frame to an address goes: see es.c, etree.h
 * and the gates of the slots below.
 *
 * WatchFdb says what VPP learned on the ports. VPP does not tell: while a
 * client watches, its L2 FIB is looked through every CRADLE_L2_SCAN_INTERVAL
 * and compared with what was found before.
 */

#include <cradle/cradle.h>
#include <cradle/es.h>
#include <cradle/etree.h>
#include <cradle/irb.h>
#include <cradle/srv6.h>
#include <cradle/l2.h>
#include <cradle/mpls_dpo.h>
#include <cradle/relay.h>
#include <cradle/xc.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/l2/l2_input.h>
#include <vnet/plugin/plugin.h>

#define L2_EVENT_RING_SIZE (1 << CRADLE_FDB_EVENT_LOG2)

#define L2_REMOTE_SHG CRADLE_L2_REMOTE_SHG

cradle_l2_main_t cradle_l2_main;

static const u8 l2_mac_flood[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };

static u16
l2_epoch (void)
{
  return cradle_l3_main.epoch;
}

/* A hash by a key which is copied, so that what it is in may move. */
void
cradle_l2_hash_set (uword **h, const void *key, uword size, uword value)
{
  void *stored = clib_mem_alloc (size);

  clib_memcpy (stored, key, size);
  hash_set_mem (*h, stored, value);
}

void
cradle_l2_hash_unset (uword **h, const void *key)
{
  hash_pair_t *hp = hash_get_pair_mem (*h, key);

  if (hp)
    {
      void *stored = uword_to_pointer (hp->key, void *);

      hash_unset_mem (*h, key);
      clib_mem_free (stored);
    }
}

/*
 * Bridge domains
 */

cradle_bd_t *
cradle_l2_bd_find (u32 id)
{
  cradle_l2_main_t *lm = &cradle_l2_main;
  uword *p = hash_get (lm->bd_by_id, id);

  return p ? pool_elt_at_index (lm->bds, p[0]) : 0;
}

/* The bridge domain, which is made if VPP does not have it. 0 with the
   error set if the id is not one of a bridge domain. */
cradle_bd_t *
cradle_l2_bd_get (vlib_main_t *vm, u32 id, l3_err_t *e)
{
  cradle_l2_main_t *lm = &cradle_l2_main;
  cradle_bd_t *bd = cradle_l2_bd_find (id);
  int is_ours = 0;
  u32 bd_index;

  if (bd)
    return bd;

  /* 0 is the bridge domain of VPP which nothing may be put in */
  if (id == 0 || id > L2_BD_ID_MAX)
    {
      l3_fail (e, CRADLE_STATUS_INVALID_ARGUMENT, "%u is not the id of a bridge domain", id);
      return 0;
    }

  if ((bd_index = bd_find_index (&bd_main, id)) == ~0)
    {
      l2_bridge_domain_add_del_args_t a = {
	.bd_id = id,
	.flood = 1,
	.uu_flood = 1,
	.forward = 1,
	.learn = 1,
	.mac_age = lm->mac_age,
	.is_add = 1,
      };
      int rv;

      vlib_worker_thread_barrier_sync (vm);
      rv = bd_add_del (&a);
      vlib_worker_thread_barrier_release (vm);

      if (rv || (bd_index = bd_find_index (&bd_main, id)) == ~0)
	{
	  l3_fail (e, CRADLE_STATUS_INTERNAL, "VPP did not make bridge domain %u, error %d", id,
		   rv);
	  return 0;
	}
      is_ours = 1;
    }

  pool_get_zero (lm->bds, bd);
  bd->id = id;
  bd->bd_index = bd_index;
  bd->label_sw_if_index = ~0;
  bd->leaf_rx = ~0;
  bd->sid_rx = ~0;
  bd->is_ours = is_ours;
  hash_set (lm->bd_by_id, id, bd - lm->bds);
  vec_validate (lm->bd_by_index, bd_index);
  lm->bd_by_index[bd_index] = bd - lm->bds + 1;
  return bd;
}

/* The bridge domain goes if nothing of the client is left in it. Every call
   which may have taken the last thing out of one ends with this. */
void
cradle_l2_bd_put (vlib_main_t *vm, cradle_bd_t *bd)
{
  cradle_l2_main_t *lm = &cradle_l2_main;

  if (bd->n_ports || bd->n_remotes || bd->n_fdb || bd->n_members || bd->n_labels || bd->n_sids ||
      bd->n_groups || bd->vni)
    return;

  if (bd->is_ours)
    {
      l2_bridge_domain_add_del_args_t a = { .bd_id = bd->id };
      int rv;

      vlib_worker_thread_barrier_sync (vm);
      rv = bd_add_del (&a);
      vlib_worker_thread_barrier_release (vm);

      /* an interface which is not of the plugin was put in it: it stays */
      if (rv && rv != VNET_API_ERROR_BD_IN_USE)
	log_err ("bridge domain %u: VPP did not remove it, error %d", bd->id, rv);
    }

  lm->bd_by_index[bd->bd_index] = 0;
  hash_unset (lm->bd_by_id, bd->id);
  pool_put (lm->bds, bd);
}

/*
 * Peers
 */

u32
cradle_l2_peer_get (const ip46_address_t *addr)
{
  cradle_l2_main_t *lm = &cradle_l2_main;
  uword *p = hash_get_mem (lm->peer_by_addr, addr);
  cradle_l2_peer_t *peer;

  if (p)
    peer = pool_elt_at_index (lm->peers, p[0]);
  else
    {
      /* a worker looks up who sent a packet to a SID */
      vlib_worker_thread_barrier_sync (vlib_get_main ());
      pool_get_zero (lm->peers, peer);
      peer->addr = *addr;
      cradle_l2_hash_set (&lm->peer_by_addr, addr, sizeof (*addr), peer - lm->peers);
      vlib_worker_thread_barrier_release (vlib_get_main ());
    }

  peer->n_refs++;
  return peer - lm->peers;
}

void
cradle_l2_peer_put (u32 index)
{
  cradle_l2_main_t *lm = &cradle_l2_main;
  cradle_l2_peer_t *peer = pool_elt_at_index (lm->peers, index);

  if (--peer->n_refs)
    return;

  vlib_worker_thread_barrier_sync (vlib_get_main ());
  cradle_l2_hash_unset (&lm->peer_by_addr, &peer->addr);
  pool_put (lm->peers, peer);
  vlib_worker_thread_barrier_release (vlib_get_main ());
}

/*
 * Remotes
 */

static u8 *
format_l2_remote_key (u8 *s, va_list *args)
{
  const cradle_l2_remote_key_t *key = va_arg (*args, cradle_l2_remote_key_t *);

  s = format (s, "%s %U",
	      key->kind == CRADLE_L2_REMOTE_VTEP ? "VTEP" :
	      key->kind == CRADLE_L2_REMOTE_SID	 ? "SID" :
						   "PE",
	      format_ip46_address, &key->addr, key->is_ip6 ? IP46_TYPE_IP6 : IP46_TYPE_IP4);
  if (key->kind == CRADLE_L2_REMOTE_PE)
    s = format (s, " label %u", key->label);
  if (key->is_es)
    s = format (s, " and %u, of segment %U", key->label2, format_cradle_esi, key->esi);
  if (key->is_leaf && key->kind == CRADLE_L2_REMOTE_SID)
    s = format (s, ", of the leaves");
  else if (key->is_leaf)
    s = format (s, " and %u, of the leaves", key->label2);
  return s;
}

u8 *
format_cradle_l2_remote (u8 *s, va_list *args)
{
  u32 index = va_arg (*args, u32);

  return format (s, "%U", format_l2_remote_key,
		 &pool_elt_at_index (cradle_l2_main.remotes, index)->key);
}

static void
l2_remote_mk_key (u32 bd_id, const cradle_l2_remote_addr_t *ra, cradle_l2_remote_key_t *key)
{
  clib_memset (key, 0, sizeof (*key));
  key->bd_id = bd_id;
  key->kind = ra->kind;
  key->is_ip6 = ra->addr.is_ip6;
  key->label = ra->label;
  if (ra->has_esi)
    {
      key->is_es = 1;
      key->label2 = ra->label2;
      clib_memcpy (key->esi, ra->esi, CRADLE_ESI_LEN);
    }
  else if (ra->has_leaf)
    {
      key->is_leaf = 1;
      /* of a SID the key is the SID, and where the frames go may change */
      key->label2 = ra->kind == CRADLE_L2_REMOTE_SID ? 0 : ra->label2;
    }
  l3_mk_addr (&ra->addr, &key->addr);
}

static cradle_l2_remote_t *
l2_remote_find (const cradle_l2_remote_key_t *key)
{
  cradle_l2_main_t *lm = &cradle_l2_main;
  uword *p = hash_get_mem (lm->remote_by_key, key);

  return p ? pool_elt_at_index (lm->remotes, p[0]) : 0;
}

int
cradle_l2_has_vxlan (void)
{
  return cradle_l2_main.vxlan_add_del_tunnel != 0;
}

int
cradle_l2_has_vtep_source (int is_ip6)
{
  return cradle_l2_main.has_vtep_source[is_ip6 ? FIB_PROTOCOL_IP6 : FIB_PROTOCOL_IP4];
}

int
cradle_l2_port_is_bridged (u32 sw_if_index)
{
  cradle_l2_main_t *lm = &cradle_l2_main;

  return sw_if_index < vec_len (lm->port_by_sw_if_index) && lm->port_by_sw_if_index[sw_if_index];
}

static void
l2_tunnel_args (const ip46_address_t *src, const ip46_address_t *dst, int is_ip6, u32 vni,
		vnet_vxlan_add_del_tunnel_args_t *a)
{
  clib_memset (a, 0, sizeof (*a));
  a->is_ip6 = is_ip6;
  a->instance = ~0;
  a->src = *src;
  a->dst = *dst;
  a->mcast_sw_if_index = ~0;
  a->encap_fib_index = fib_table_find (is_ip6 ? FIB_PROTOCOL_IP6 : FIB_PROTOCOL_IP4, 0);
  a->decap_next_index = VXLAN_INPUT_NEXT_L2_INPUT;
  a->vni = vni;
}

/* A tunnel becomes an interface of a bridge domain: in the group of the
   tunnels, between which nothing is bridged, and without learning. The
   flood class says where in the flood list of the bridge domain it is put,
   and whether it is one the frames are flooded to. Without a bridge domain
   (~0) it is set up and no more: a cross-connect takes it, see xc.c. Under
   the barrier. */
static int
l2_tunnel_join (vlib_main_t *vm, u32 sw_if_index, u32 bd_index, int is_flooded)
{
  vnet_main_t *vnm = vnet_get_main ();
  int rv;

  vnet_get_sw_interface (vnm, sw_if_index)->flood_class =
    is_flooded ? VNET_FLOOD_CLASS_TUNNEL_NORMAL : VNET_FLOOD_CLASS_NO_FLOOD;
  vnet_sw_interface_set_flags (vnm, sw_if_index, VNET_SW_INTERFACE_FLAG_ADMIN_UP);

  if (bd_index == ~0)
    return 0;

  if ((rv = set_int_l2_mode (vm, vnm, MODE_L2_BRIDGE, sw_if_index, bd_index, L2_BD_PORT_TYPE_NORMAL,
			     L2_REMOTE_SHG, 0)))
    return rv;

  l2input_intf_bitmap_enable (sw_if_index, L2INPUT_FEAT_LEARN, 0);
  return 0;
}

int
cradle_l2_tunnel_add (vlib_main_t *vm, const ip46_address_t *dst, int is_ip6, u32 vni, u32 bd_index,
		      int is_flooded, u32 *sw_if_indexp, ip46_address_t *src)
{
  cradle_l2_main_t *lm = &cradle_l2_main;
  vnet_vxlan_add_del_tunnel_args_t a;
  u32 sw_if_index = ~0;
  int rv;

  *src = lm->vtep_source[is_ip6 ? FIB_PROTOCOL_IP6 : FIB_PROTOCOL_IP4];
  l2_tunnel_args (src, dst, is_ip6, vni, &a);
  a.is_add = 1;

  vlib_worker_thread_barrier_sync (vm);

  if ((rv = lm->vxlan_add_del_tunnel (&a, &sw_if_index)))
    {
      vlib_worker_thread_barrier_release (vm);
      lm->n_tunnel_errors++;
      return rv;
    }

  if ((rv = l2_tunnel_join (vm, sw_if_index, bd_index, is_flooded)))
    {
      a.is_add = 0;
      lm->vxlan_add_del_tunnel (&a, 0);
      vlib_worker_thread_barrier_release (vm);
      lm->n_tunnel_errors++;
      return rv;
    }
  vlib_worker_thread_barrier_release (vm);

  *sw_if_indexp = sw_if_index;
  lm->n_tunnels++;
  lm->n_tunnel_adds++;
  return 0;
}

void
cradle_l2_tunnel_del (vlib_main_t *vm, const ip46_address_t *src, const ip46_address_t *dst,
		      int is_ip6, u32 vni)
{
  cradle_l2_main_t *lm = &cradle_l2_main;
  vnet_vxlan_add_del_tunnel_args_t a;
  int rv;

  l2_tunnel_args (src, dst, is_ip6, vni, &a);

  /* VPP takes the interface out of the bridge domain as it deletes it */
  vlib_worker_thread_barrier_sync (vm);
  rv = lm->vxlan_add_del_tunnel (&a, 0);
  vlib_worker_thread_barrier_release (vm);
  if (rv)
    log_err ("VPP did not have the tunnel of VNI %u to %U, error %d", vni, format_ip46_address, dst,
	     IP46_TYPE_ANY, rv);

  lm->n_tunnels--;
  lm->n_tunnel_dels++;
}

/* An MPLS tunnel of VPP which carries frames, as an interface of a bridge
   domain. It has one path: to the address of the PE, by whatever route the
   default table has to it, under the label of the PE. That route has to
   have labels of its own, as VPP sends nothing which is labelled by a route
   which has none, see l3_route_add(). A second label, if there is one, is
   under that of the PE. */
int
cradle_l2_mpls_tunnel_add (vlib_main_t *vm, const ip46_address_t *addr, int is_ip6, u32 pe_label,
			   u32 label2, u32 bd_index, int is_flooded, u32 *sw_if_indexp)
{
  cradle_l2_main_t *lm = &cradle_l2_main;
  fib_protocol_t fproto = is_ip6 ? FIB_PROTOCOL_IP6 : FIB_PROTOCOL_IP4;
  /* a frame has no TTL which the label could take */
  fib_mpls_label_t label = {
    .fml_value = pe_label,
    .fml_mode = FIB_MPLS_LSP_MODE_PIPE,
    .fml_ttl = 255,
  };
  fib_route_path_t path = {
    .frp_proto = is_ip6 ? DPO_PROTO_IP6 : DPO_PROTO_IP4,
    .frp_addr = *addr,
    .frp_sw_if_index = ~0,
    .frp_fib_index = fib_table_find (fproto, 0),
    .frp_weight = 1,
  };
  fib_route_path_t *paths = 0;
  u32 sw_if_index;
  int rv;

  vlib_worker_thread_barrier_sync (vm);

  /* the vector of the labels is the tunnel's once it has the path */
  sw_if_index = vnet_mpls_tunnel_create (1 /* l2_only */, 0 /* is_multicast */, 0);
  vec_add1 (path.frp_label_stack, label);
  if (label2)
    {
      label.fml_value = label2;
      vec_add1 (path.frp_label_stack, label);
    }
  vec_add1 (paths, path);
  vnet_mpls_tunnel_path_add (sw_if_index, paths);
  vec_free (paths);

  if ((rv = l2_tunnel_join (vm, sw_if_index, bd_index, is_flooded)))
    {
      vnet_mpls_tunnel_del (sw_if_index);
      vlib_worker_thread_barrier_release (vm);
      lm->n_tunnel_errors++;
      return rv;
    }
  vlib_worker_thread_barrier_release (vm);

  *sw_if_indexp = sw_if_index;
  lm->n_tunnels++;
  lm->n_tunnel_adds++;
  return 0;
}

void
cradle_l2_mpls_tunnel_del (vlib_main_t *vm, u32 sw_if_index)
{
  cradle_l2_main_t *lm = &cradle_l2_main;

  /* VPP takes the interface out of the bridge domain as it deletes it */
  vlib_worker_thread_barrier_sync (vm);
  vnet_mpls_tunnel_del (sw_if_index);
  vlib_worker_thread_barrier_release (vm);

  lm->n_tunnels--;
  lm->n_tunnel_dels++;
}

static void l2_remote_set_flood (vlib_main_t *vm, cradle_bd_t *bd, cradle_l2_remote_t *rem);

/* The header of the packets to a SID: from the address of this router to
   the SID, or to the SID with the argument for the leaves. */
static void
l2_remote_encap_set (vlib_main_t *vm, cradle_l2_remote_t *rem)
{
  cradle_relay_t *r;

  if (rem->key.kind != CRADLE_L2_REMOTE_SID || rem->sw_if_index == ~0)
    return;

  cradle_relay_change_begin (vm);
  r = cradle_relay_get (rem->encap);
  r->has_encap = 1;
  cradle_srv6_encap_source (&r->encap_src);
  r->encap_dst = rem->key.is_leaf ? rem->leaf_sid : rem->key.addr.ip6;
  cradle_relay_change_end (vm);
}

void
cradle_l2_srv6_source_changed (vlib_main_t *vm)
{
  cradle_l2_main_t *lm = &cradle_l2_main;
  cradle_l2_remote_t *rem;

  pool_foreach (rem, lm->remotes)
    l2_remote_encap_set (vm, rem);
}

/* What comes in at the tunnel of a VTEP is what that VTEP sent over, and
   is of a leaf if the VTEP has leaves alone. */
static void
l2_remote_origin_set (vlib_main_t *vm, cradle_l2_remote_t *rem)
{
  cradle_origin_t origin = { .flags = CRADLE_ORIGIN_F_CORE, .peer = rem->peer + 1 };

  if (rem->key.kind != CRADLE_L2_REMOTE_VTEP || rem->sw_if_index == ~0)
    return;

  if (cradle_etree_is_leaf_only (rem->key.bd_id, &rem->key.addr))
    origin.flags |= CRADLE_ORIGIN_F_LEAF;
  cradle_origin_set (vm, rem->sw_if_index, &origin);
}

/* Makes the tunnel of the remote and puts it in the bridge domain, if VPP
   has what the tunnel is made of. Without a tunnel the remote waits. */
static void
l2_remote_realize (vlib_main_t *vm, cradle_bd_t *bd, cradle_l2_remote_t *rem)
{
  cradle_l2_main_t *lm = &cradle_l2_main;
  fib_protocol_t fproto = rem->key.is_ip6 ? FIB_PROTOCOL_IP6 : FIB_PROTOCOL_IP4;
  int is_flooded = rem->is_slot || rem->n_flood;
  u32 sw_if_index;
  int rv;

  if (rem->sw_if_index != ~0 || rem->has_failed)
    return;

  if (rem->key.kind == CRADLE_L2_REMOTE_SID)
    {
      /* A relay stands for the router: an interface of the bridge domain
	 which puts the frame in a packet to the SID. */
      if ((rv =
	     cradle_relay_add (vm, bd->bd_index, L2_REMOTE_SHG, 0 /* is_flooded */, &rem->encap)))
	{
	  log_err ("bridge domain %u, %U: VPP did not make the relay, error %d", bd->id,
		   format_l2_remote_key, &rem->key, rv);
	  rem->has_failed = 1;
	  lm->n_tunnel_errors++;
	  return;
	}
      /* counted with the tunnels, which it is in the place of */
      lm->n_tunnels++;
      lm->n_tunnel_adds++;
      rem->sw_if_index = cradle_relay_get (rem->encap)->sw_if_index;
      rem->is_flooded = 0;
      l2_remote_encap_set (vm, rem);
      l2_remote_set_flood (vm, bd, rem);
      if (rem->n_holds)
	cradle_es_remote_changed (vm, rem - lm->remotes);
      return;
    }

  if (rem->key.kind == CRADLE_L2_REMOTE_PE)
    {
      /* in the flood list it is put by l2_remote_set_flood(), which knows
	 whether a gate is there in its place */
      if ((rv = cradle_l2_mpls_tunnel_add (vm, &rem->key.addr, rem->key.is_ip6, rem->key.label,
					   rem->key.label2, bd->bd_index, 0 /* is_flooded */,
					   &sw_if_index)))
	{
	  log_err ("bridge domain %u, %U: VPP did not make the tunnel, error %d", bd->id,
		   format_l2_remote_key, &rem->key, rv);
	  rem->has_failed = 1;
	  return;
	}
      rem->sw_if_index = sw_if_index;
      rem->is_flooded = 0;
      l2_remote_set_flood (vm, bd, rem);
      if (rem->n_holds)
	cradle_es_remote_changed (vm, rem - lm->remotes);
      return;
    }

  if (bd->vni == 0 || !lm->has_vtep_source[fproto])
    return;

  if ((rv = cradle_l2_tunnel_add (vm, &rem->key.addr, rem->key.is_ip6, bd->vni, bd->bd_index,
				  is_flooded, &sw_if_index, &rem->tunnel_src)))
    {
      log_err ("bridge domain %u, %U: VPP did not make the tunnel of VNI %u, error %d", bd->id,
	       format_l2_remote_key, &rem->key, bd->vni, rv);
      rem->has_failed = 1;
      return;
    }

  rem->sw_if_index = sw_if_index;
  rem->tunnel_vni = bd->vni;
  rem->is_flooded = is_flooded;
  l2_remote_origin_set (vm, rem);
  /* the frames of the leaves may not be for it */
  l2_remote_set_flood (vm, bd, rem);

  if (rem->n_holds)
    cradle_es_remote_changed (vm, rem - lm->remotes);
}

/* The tunnel goes. The addresses behind it have left the L2 FIB, and who
   holds the remote is told before the interface is no more. */
static void
l2_remote_unrealize (vlib_main_t *vm, cradle_l2_remote_t *rem)
{
  u32 sw_if_index = rem->sw_if_index;

  if (sw_if_index == ~0)
    return;

  rem->sw_if_index = ~0;
  rem->is_flooded = 0;
  if (rem->gate != ~0)
    {
      cradle_relay_del (vm, rem->gate);
      rem->gate = ~0;
    }
  if (rem->n_holds)
    cradle_es_remote_changed (vm, rem - cradle_l2_main.remotes);

  /* the vxlan plugin gives the interface to its next tunnel */
  cradle_origin_clear (vm, sw_if_index);

  if (rem->key.kind == CRADLE_L2_REMOTE_SID)
    {
      cradle_relay_del (vm, rem->encap);
      rem->encap = ~0;
      cradle_l2_main.n_tunnels--;
      cradle_l2_main.n_tunnel_dels++;
    }
  else if (rem->key.kind == CRADLE_L2_REMOTE_PE)
    cradle_l2_mpls_tunnel_del (vm, sw_if_index);
  else
    cradle_l2_tunnel_del (vm, &rem->tunnel_src, &rem->key.addr, rem->key.is_ip6, rem->tunnel_vni);
}

/* How a remote gets the flooded frames. */
typedef struct
{
  u8 is_wanted; /* it gets them */
  u8 is_gated;	/* and not all: a relay is in the flood list for its tunnel */
  u8 flags;	/* of the relay */
  u16 only_segment;
  uword *not_segments;
} l2_flood_t;

static int
l2_remote_is_same_pe (const cradle_l2_remote_t *a, const cradle_l2_remote_t *b)
{
  return a->key.bd_id == b->key.bd_id && a->key.kind == b->key.kind &&
	 a->key.is_ip6 == b->key.is_ip6 && ip46_address_is_equal (&a->key.addr, &b->key.addr);
}

/* The slot of a segment gets the frames of the segment, and the slot of
   the leaves those of the leaf ports. The slot of the same PE which is of
   neither gets all others: not the frames of the segments which have a
   slot of their own to that PE, and not those of the leaves if they have
   one. Nothing of a leaf goes to a router which has leaves alone, or which
   the client said gets none. */
static void
l2_remote_flood (cradle_l2_remote_t *rem, l2_flood_t *fl)
{
  cradle_l2_main_t *lm = &cradle_l2_main;
  cradle_l2_remote_t *other;

  clib_memset (fl, 0, sizeof (*fl));
  fl->is_wanted = rem->is_slot || rem->n_flood;

  if (!fl->is_wanted)
    return;

  if (rem->key.is_leaf)
    {
      fl->is_gated = 1;
      fl->flags = CRADLE_RELAY_F_ONLY_LEAF;
      return;
    }

  if (rem->key.kind == CRADLE_L2_REMOTE_VTEP ?
	cradle_etree_is_leaf_only (rem->key.bd_id, &rem->key.addr) :
	cradle_etree_is_root_only (&rem->key.addr, rem->key.label))
    {
      fl->is_gated = 1;
      fl->flags = CRADLE_RELAY_F_NOT_LEAF;
    }

  if (rem->key.is_es)
    {
      fl->is_gated = 1;
      fl->only_segment = rem->segment + 1;
    }

  if (rem->key.kind == CRADLE_L2_REMOTE_VTEP || lm->n_es_slots == 0)
    return;

  pool_foreach (other, lm->remotes)
    {
      if (other == rem || !other->is_slot || !l2_remote_is_same_pe (rem, other))
	continue;

      if (other->key.is_leaf)
	{
	  fl->is_gated = 1;
	  fl->flags |= CRADLE_RELAY_F_NOT_LEAF;
	}
      else if (other->key.is_es && !rem->key.is_es)
	{
	  fl->is_gated = 1;
	  fl->not_segments = clib_bitmap_set (fl->not_segments, other->segment + 1, 1);
	}
    }
}

/* Whether the remote gets the flooded frames has changed, or which of them:
   its tunnel moves in the flood list of the bridge domain, which is ordered
   by the class, or leaves it for a gate. */
static void
l2_remote_set_flood (vlib_main_t *vm, cradle_bd_t *bd, cradle_l2_remote_t *rem)
{
  vnet_main_t *vnm = vnet_get_main ();
  l2_flood_member_t member = {
    .sw_if_index = rem->sw_if_index,
    .flags = L2_FLOOD_MEMBER_NORMAL,
    .shg = L2_REMOTE_SHG,
  };
  l2_bridge_domain_t *bd_config;
  cradle_relay_t *gate;
  u8 is_flooded;
  l2_flood_t fl;
  int rv;

  if (rem->sw_if_index == ~0)
    return;

  l2_remote_flood (rem, &fl);
  is_flooded = fl.is_wanted && !fl.is_gated;

  if (rem->is_flooded != is_flooded)
    {
      vlib_worker_thread_barrier_sync (vm);
      bd_config = vec_elt_at_index (l2input_main.bd_configs, bd->bd_index);
      bd_remove_member (bd_config, rem->sw_if_index);
      vnet_get_sw_interface (vnm, rem->sw_if_index)->flood_class =
	is_flooded ? VNET_FLOOD_CLASS_TUNNEL_NORMAL : VNET_FLOOD_CLASS_NO_FLOOD;
      bd_add_member (bd_config, &member);
      vlib_worker_thread_barrier_release (vm);

      rem->is_flooded = is_flooded;
    }

  if (!fl.is_gated)
    {
      if (rem->gate != ~0)
	{
	  cradle_relay_del (vm, rem->gate);
	  rem->gate = ~0;
	}
      return;
    }

  if (rem->gate == ~0 &&
      (rv = cradle_relay_add (vm, bd->bd_index, L2_REMOTE_SHG, 1 /* is_flooded */, &rem->gate)))
    {
      log_err ("bridge domain %u, %U: VPP did not make the relay, error %d", bd->id,
	       format_l2_remote_key, &rem->key, rv);
      rem->gate = ~0;
      clib_bitmap_free (fl.not_segments);
      return;
    }

  cradle_relay_change_begin (vm);
  gate = cradle_relay_get (rem->gate);
  gate->target = rem->sw_if_index;
  gate->flags = fl.flags;
  gate->only_segment = fl.only_segment;
  clib_bitmap_free (gate->not_segments);
  gate->not_segments = fl.not_segments;
  cradle_relay_change_end (vm);
}

/* A slot of a segment or of the leaves to a PE has come or gone: the other
   slots of the PE get its frames no more, or again. */
static void
l2_pe_slots_update (vlib_main_t *vm, cradle_bd_t *bd, const cradle_l2_remote_key_t *key)
{
  cradle_l2_main_t *lm = &cradle_l2_main;
  cradle_l2_remote_t *rem;

  pool_foreach (rem, lm->remotes)
    if (rem->key.bd_id == key->bd_id && rem->key.kind == key->kind &&
	rem->key.is_ip6 == key->is_ip6 && ip46_address_is_equal (&rem->key.addr, &key->addr))
      l2_remote_set_flood (vm, bd, rem);
}

/* What the client said of a router with this address has changed: whether
   it has leaves alone, or gets nothing of a leaf. */
void
cradle_l2_etree_remote_changed (vlib_main_t *vm, const ip46_address_t *addr)
{
  cradle_l2_main_t *lm = &cradle_l2_main;
  cradle_l2_remote_t *rem;

  pool_foreach (rem, lm->remotes)
    if (ip46_address_is_equal (&rem->key.addr, addr))
      {
	l2_remote_origin_set (vm, rem);
	l2_remote_set_flood (vm, cradle_l2_bd_find (rem->key.bd_id), rem);
      }
}

/* The remote, which is made if it is not there. 0 with the error set if VPP
   cannot have such a remote. */
static cradle_l2_remote_t *
l2_remote_get (vlib_main_t *vm, cradle_bd_t *bd, const cradle_l2_remote_addr_t *ra, l3_err_t *e)
{
  cradle_l2_main_t *lm = &cradle_l2_main;
  cradle_l2_remote_key_t key;
  cradle_l2_remote_t *rem;
  u32 segment = ~0;

  if (ra->kind == CRADLE_L2_REMOTE_ES)
    {
      l3_fail (e, CRADLE_STATUS_INVALID_ARGUMENT, "an Ethernet segment is not a router");
      return 0;
    }

  if (ra->asks)
    {
      l3_fail (e, CRADLE_STATUS_UNIMPLEMENTED,
	       "a nexthop to reach a remote by is not implemented by VPP");
      return 0;
    }

  if (ra->kind == CRADLE_L2_REMOTE_SID && !ra->addr.is_ip6)
    {
      l3_fail (e, CRADLE_STATUS_INVALID_ARGUMENT, "a SID is an IPv6 address");
      return 0;
    }

  if (ra->has_leaf && ra->kind == CRADLE_L2_REMOTE_VTEP)
    {
      l3_fail (e, CRADLE_STATUS_INVALID_ARGUMENT,
	       "a slot for the leaves of an E-Tree is one to a PE, with its label for them, "
	       "or to a SID");
      return 0;
    }

  /* a VTEP tells the segment of a frame by who sent it, and has no label
     for it */
  if (ra->has_esi && ra->kind != CRADLE_L2_REMOTE_PE)
    {
      l3_fail (e, CRADLE_STATUS_INVALID_ARGUMENT,
	       "a slot for an Ethernet segment is one to a PE, with the label of the segment");
      return 0;
    }

  l2_remote_mk_key (bd->id, ra, &key);

  if ((rem = l2_remote_find (&key)))
    {
      /* the leaves of a SID: where their frames go is that of the last
	 call */
      if (key.kind == CRADLE_L2_REMOTE_SID && key.is_leaf &&
	  clib_memcmp (&rem->leaf_sid, ra->leaf_sid.addr, sizeof (rem->leaf_sid)))
	{
	  clib_memcpy (&rem->leaf_sid, ra->leaf_sid.addr, sizeof (rem->leaf_sid));
	  l2_remote_encap_set (vm, rem);
	}
      return rem;
    }

  if (ra->kind == CRADLE_L2_REMOTE_VTEP && lm->vxlan_add_del_tunnel == 0)
    {
      l3_fail (e, CRADLE_STATUS_FAILED_PRECONDITION, "the vxlan plugin is not loaded");
      return 0;
    }

  if (ip46_address_is_zero (&key.addr) || ip46_address_is_multicast (&key.addr))
    {
      l3_fail (e, CRADLE_STATUS_INVALID_ARGUMENT, "%U is not the address of a %s",
	       format_ip46_address, &key.addr, key.is_ip6 ? IP46_TYPE_IP6 : IP46_TYPE_IP4,
	       ra->kind == CRADLE_L2_REMOTE_VTEP ? "VTEP" :
	       ra->kind == CRADLE_L2_REMOTE_SID	 ? "SID" :
						   "PE");
      return 0;
    }

  if (ra->kind == CRADLE_L2_REMOTE_PE)
    {
      if (key.label < CRADLE_LABEL_MIN_UNRESERVED || key.label > CRADLE_LABEL_MAX)
	{
	  l3_fail (e, CRADLE_STATUS_INVALID_ARGUMENT,
		   "label %u: reserved, or not a label of 20 bits", key.label);
	  return 0;
	}
      if ((key.is_es || key.is_leaf) &&
	  (key.label2 < CRADLE_LABEL_MIN_UNRESERVED || key.label2 > CRADLE_LABEL_MAX))
	{
	  l3_fail (e, CRADLE_STATUS_INVALID_ARGUMENT,
		   "label %u of the %s: reserved, or not a label of 20 bits", key.label2,
		   key.is_es ? "segment" : "leaves");
	  return 0;
	}
      if (key.is_es && cradle_es_hold (key.esi, &segment, e) < 0)
	return 0;
      /* the MPLS table, and MPLS on the interfaces */
      cradle_l3_mpls_start (vm);
    }

  pool_get_zero (lm->remotes, rem);
  rem->key = key;
  rem->sw_if_index = ~0;
  rem->gate = ~0;
  rem->encap = ~0;
  if (key.kind == CRADLE_L2_REMOTE_SID && key.is_leaf)
    clib_memcpy (&rem->leaf_sid, ra->leaf_sid.addr, sizeof (rem->leaf_sid));
  rem->segment = segment;
  lm->n_es_slots += key.is_es || key.is_leaf;
  rem->peer = ra->kind == CRADLE_L2_REMOTE_VTEP ? cradle_l2_peer_get (&key.addr) : ~0;
  cradle_l2_hash_set (&lm->remote_by_key, &key, sizeof (key), rem - lm->remotes);
  bd->n_remotes++;

  l2_remote_realize (vm, bd, rem);
  return rem;
}

/* The remote goes if no address is behind it, no slot names it and nobody
   holds it. */
static void
l2_remote_put (vlib_main_t *vm, cradle_bd_t *bd, cradle_l2_remote_t *rem)
{
  cradle_l2_main_t *lm = &cradle_l2_main;

  cradle_l2_remote_key_t key = rem->key;
  u32 segment = rem->segment;

  if (rem->n_fdb || rem->is_slot || rem->n_holds)
    return;

  l2_remote_unrealize (vm, rem);
  if (rem->peer != ~0)
    cradle_l2_peer_put (rem->peer);
  cradle_l2_hash_unset (&lm->remote_by_key, &rem->key);
  pool_put (lm->remotes, rem);
  bd->n_remotes--;

  if (key.is_es || key.is_leaf)
    {
      lm->n_es_slots--;
      if (key.is_es)
	cradle_es_release (segment);
      l2_pe_slots_update (vm, bd, &key);
    }
}

int
cradle_l2_remote_hold (vlib_main_t *vm, cradle_bd_t *bd, const cradle_l2_remote_addr_t *ra,
		       u32 *remote, l3_err_t *e)
{
  cradle_l2_remote_t *rem = l2_remote_get (vm, bd, ra, e);

  if (rem == 0)
    return -1;

  rem->n_holds++;
  *remote = rem - cradle_l2_main.remotes;
  return 0;
}

/* The bridge domain is not put: who held the remote has it still. */
void
cradle_l2_remote_release (vlib_main_t *vm, u32 remote)
{
  cradle_l2_remote_t *rem = pool_elt_at_index (cradle_l2_main.remotes, remote);

  rem->n_holds--;
  l2_remote_put (vm, cradle_l2_bd_find (rem->key.bd_id), rem);
}

void
cradle_l2_port_origin_update (vlib_main_t *vm, cradle_port_t *port)
{
  u32 segment = cradle_es_port_segment (port);
  cradle_origin_t origin = {};

  if (segment != ~0)
    origin.segment = segment + 1;
  if (cradle_etree_port_is_leaf (port))
    origin.flags |= CRADLE_ORIGIN_F_LEAF;
  cradle_origin_set (vm, port->sw_if_index, &origin);
}

void
cradle_l2_member_set_flood (vlib_main_t *vm, u32 bd_index, u32 sw_if_index, u32 shg,
			    vnet_flood_class_t flood_class)
{
  vnet_main_t *vnm = vnet_get_main ();
  l2_flood_member_t member = {
    .sw_if_index = sw_if_index,
    .flags = L2_FLOOD_MEMBER_NORMAL,
    .shg = shg,
  };
  l2_bridge_domain_t *bd_config;

  int is_member;

  /* An interface which is being deleted may have left the bridge domain:
     it gets its class and no more. */
  vlib_worker_thread_barrier_sync (vm);
  bd_config = vec_elt_at_index (l2input_main.bd_configs, bd_index);
  is_member = bd_remove_member (bd_config, sw_if_index) == 0;
  vnet_get_sw_interface (vnm, sw_if_index)->flood_class = flood_class;
  if (is_member)
    bd_add_member (bd_config, &member);
  vlib_worker_thread_barrier_release (vm);
}

/*
 * The addresses the client sets
 */

static cradle_fdb_t *
l2_fdb_find (u64 key)
{
  cradle_l2_main_t *lm = &cradle_l2_main;
  uword *p = hash_get (lm->fdb_by_key, key);

  return p ? pool_elt_at_index (lm->fdb, p[0]) : 0;
}

/* Puts the address in the L2 FIB of VPP, if what it leads to is there. The
   workers look up in the L2 FIB and learn into it while this runs, as they
   do while each other learns. */
static void
l2_fdb_install (cradle_bd_t *bd, cradle_fdb_t *f)
{
  cradle_l2_main_t *lm = &cradle_l2_main;
  l2fib_entry_key_t key = { .raw = f->key };
  u32 sw_if_index;

  if (f->is_flood || f->sw_if_index != ~0)
    return;

  if (f->remote != ~0)
    sw_if_index = pool_elt_at_index (lm->remotes, f->remote)->sw_if_index;
  else if (f->group != ~0)
    sw_if_index = cradle_es_group_sw_if_index (f->group);
  else
    sw_if_index = pool_elt_at_index (cradle_l3_main.ports, f->port)->sw_if_index;

  if (sw_if_index == ~0)
    return;

  /* An address of a leaf on another router: a filter stands before what
     it is behind. Without it the address is not put there at all. */
  if (f->is_leaf && f->port == ~0)
    {
      u32 filter = cradle_etree_filter_get (vlib_get_main (), bd->bd_index, sw_if_index);

      if (filter == ~0)
	return;
      f->filter_target = sw_if_index;
      sw_if_index = filter;
    }

  l2fib_add_entry (key.fields.mac, bd->bd_index, sw_if_index, L2FIB_ENTRY_RESULT_FLAG_NONE);
  f->sw_if_index = sw_if_index;
}

/* Takes the address out of the L2 FIB of VPP, unless it was learned on a
   port since: then the entry is no longer the one which was put there. */
static void
l2_fdb_uninstall (cradle_bd_t *bd, cradle_fdb_t *f)
{
  l2fib_entry_key_t key = { .raw = f->key };

  if (f->sw_if_index == ~0)
    return;

  l2fib_del_entry (key.fields.mac, bd->bd_index, f->sw_if_index);
  f->sw_if_index = ~0;

  if (f->filter_target != ~0)
    {
      cradle_etree_filter_put (vlib_get_main (), f->filter_target);
      f->filter_target = ~0;
    }
}

/* The address no longer leads anywhere. */
static void
l2_fdb_detach (vlib_main_t *vm, cradle_bd_t *bd, cradle_fdb_t *f)
{
  cradle_l2_main_t *lm = &cradle_l2_main;

  l2_fdb_uninstall (bd, f);

  if (f->remote != ~0)
    {
      cradle_l2_remote_t *rem = pool_elt_at_index (lm->remotes, f->remote);

      rem->n_fdb--;
      if (f->is_flood)
	{
	  rem->n_flood--;
	  l2_remote_set_flood (vm, bd, rem);
	}
      l2_remote_put (vm, bd, rem);
    }
  else if (f->group != ~0)
    cradle_es_group_put (vm, f->group);

  f->remote = ~0;
  f->group = ~0;
  f->port = ~0;
}

static void
l2_fdb_free (vlib_main_t *vm, cradle_bd_t *bd, cradle_fdb_t *f)
{
  cradle_l2_main_t *lm = &cradle_l2_main;

  l2_fdb_detach (vm, bd, f);
  hash_unset (lm->fdb_by_key, f->key);
  pool_put (lm->fdb, f);
  bd->n_fdb--;
}

/* Sets an address behind a remote or behind the routers of an Ethernet
   segment, or on a port if ra is 0. */
static int
l2_fdb_add (vlib_main_t *vm, u32 bd_id, const u8 *mac, const cradle_l2_remote_addr_t *ra,
	    const char *port_name, l3_err_t *e)
{
  cradle_l2_main_t *lm = &cradle_l2_main;
  int is_flood = !memcmp (mac, l2_mac_flood, sizeof (l2_mac_flood));
  int is_es = ra && ra->kind == CRADLE_L2_REMOTE_ES;
  u32 remote = ~0, group = ~0, port_index = ~0;
  cradle_l2_remote_t *rem = 0;
  cradle_bd_t *bd;
  cradle_fdb_t *f;
  u64 key;

  if (ethernet_address_cast (mac) && !(is_flood && ra && !is_es))
    return l3_fail (e, CRADLE_STATUS_INVALID_ARGUMENT,
		    "%U is the address of a group: a frame to it is flooded", format_mac_address,
		    mac);

  if ((bd = cradle_l2_bd_get (vm, bd_id, e)) == 0)
    return -1;

  if (is_es)
    {
      /* found again below if it is the one the address is behind */
      if ((f = l2_fdb_find (l2fib_make_key (mac, bd->bd_index))) && f->group != ~0 &&
	  cradle_es_group_is (f->group, bd_id, ra->esi) && f->is_leaf == ra->is_leaf)
	{
	  f->epoch = l2_epoch ();
	  return 0;
	}
      if (cradle_es_group_get (vm, bd, ra->esi, &group, e) < 0)
	{
	  cradle_l2_bd_put (vm, bd);
	  return -1;
	}
    }
  else if (ra)
    {
      if ((rem = l2_remote_get (vm, bd, ra, e)) == 0)
	{
	  cradle_l2_bd_put (vm, bd);
	  return -1;
	}
      remote = rem - lm->remotes;
    }
  else
    {
      cradle_port_t *port = l3_port_find (port_name);

      if (port == 0 || !port->is_l2 || port->bd_id != bd_id)
	{
	  cradle_l2_bd_put (vm, bd);
	  return l3_fail (e, CRADLE_STATUS_FAILED_PRECONDITION,
			  "%s is not a port of bridge domain %u", port_name, bd_id);
	}
      port_index = port - cradle_l3_main.ports;
    }

  key = l2fib_make_key (mac, bd->bd_index);

  if ((f = l2_fdb_find (key)))
    {
      /* Set again as it is: VPP is not told. If the address was learned on
	 a port since, it stays there. */
      if (!is_es && f->remote == remote && f->port == port_index &&
	  f->is_leaf == (ra ? ra->is_leaf : 0))
	{
	  f->epoch = l2_epoch ();
	  return 0;
	}

      /* it moves; what it moves to is another one and stays */
      l2_fdb_detach (vm, bd, f);
    }
  else
    {
      pool_get_zero (lm->fdb, f);
      f->key = key;
      f->bd = bd - lm->bds;
      f->sw_if_index = ~0;
      f->filter_target = ~0;
      hash_set (lm->fdb_by_key, key, f - lm->fdb);
      bd->n_fdb++;
    }

  f->remote = remote;
  f->group = group;
  f->port = port_index;
  f->is_flood = is_flood;
  f->is_leaf = ra ? ra->is_leaf : 0;
  f->epoch = l2_epoch ();

  if (rem)
    {
      rem->n_fdb++;
      if (is_flood)
	{
	  rem->n_flood++;
	  l2_remote_set_flood (vm, bd, rem);
	}
    }

  l2_fdb_install (bd, f);
  return 0;
}

void
cradle_l2_add_fdb_remote (vlib_main_t *vm, cradle_req_t *r)
{
  cradle_l2_main_t *lm = &cradle_l2_main;
  l3_err_t e;

  if (l2_fdb_add (vm, r->add_fdb_remote.bd, r->add_fdb_remote.mac, &r->add_fdb_remote.remote, 0,
		  &e) < 0)
    {
      lm->n_fdb_errors++;
      cradle_req_fail (r, e.status, e.msg);
      return;
    }

  lm->n_fdb_adds++;
}

void
cradle_l2_add_fdb_local (vlib_main_t *vm, cradle_req_t *r)
{
  cradle_l2_main_t *lm = &cradle_l2_main;
  l3_err_t e;

  if (l2_fdb_add (vm, r->add_fdb_local.bd, r->add_fdb_local.mac, 0, r->add_fdb_local.port, &e) < 0)
    {
      lm->n_fdb_errors++;
      cradle_req_fail (r, e.status, e.msg);
      return;
    }

  lm->n_fdb_adds++;
}

/* An address which was not set is not an error, as with a route. */
void
cradle_l2_del_fdb_remote (vlib_main_t *vm, cradle_req_t *r)
{
  cradle_l2_main_t *lm = &cradle_l2_main;
  cradle_bd_t *bd = cradle_l2_bd_find (r->del_fdb_remote.bd);
  cradle_fdb_t *f;

  if (bd == 0 || (f = l2_fdb_find (l2fib_make_key (r->del_fdb_remote.mac, bd->bd_index))) == 0)
    {
      lm->n_fdb_dels_absent++;
      return;
    }

  l2_fdb_free (vm, bd, f);
  cradle_l2_bd_put (vm, bd);
  lm->n_fdb_dels++;
}

/* The addresses which were set on a port go with it. */
static void
l2_fdb_port_gone (vlib_main_t *vm, cradle_bd_t *bd, u32 port_index)
{
  cradle_l2_main_t *lm = &cradle_l2_main;
  u32 *gone = 0, *i;
  cradle_fdb_t *f;

  if (bd->n_fdb == 0)
    return;

  pool_foreach (f, lm->fdb)
    if (f->port == port_index)
      vec_add1 (gone, f - lm->fdb);

  vec_foreach (i, gone)
    l2_fdb_free (vm, bd, pool_elt_at_index (lm->fdb, *i));

  vec_free (gone);
}

/* A group has an interface now, or another one, or none any more: none
   while it names no router whose tunnel is there, and what is sent to an
   address behind it is then flooded, as to an address nobody knows. */
void
cradle_l2_group_changed (vlib_main_t *vm, u32 group)
{
  cradle_l2_main_t *lm = &cradle_l2_main;
  u32 sw_if_index = cradle_es_group_sw_if_index (group);
  cradle_fdb_t *f;

  /* an address of a leaf is behind the group through its filter */
  pool_foreach (f, lm->fdb)
    if (f->group == group &&
	(f->filter_target != ~0 ? f->filter_target : f->sw_if_index) != sw_if_index)
      {
	cradle_bd_t *bd = pool_elt_at_index (lm->bds, f->bd);

	l2_fdb_uninstall (bd, f);
	l2_fdb_install (bd, f);
      }
}

/*
 * What a tunnel is made of
 */

/* The VNI of a bridge domain or the address of this VTEP has changed: the
   tunnels which are made of it are made again, or go until VPP can make
   them. bd is 0 for every bridge domain, is_ip6 is -1 for both families. */
static void
l2_remotes_update (vlib_main_t *vm, cradle_bd_t *only, int is_ip6)
{
  cradle_l2_main_t *lm = &cradle_l2_main;
  cradle_l2_remote_t *rem;
  cradle_fdb_t *f;

  /* a PE has a tunnel which is made of neither */
#define l2_is_meant(rem)                                                                           \
  ((rem)->key.kind == CRADLE_L2_REMOTE_VTEP && (only == 0 || (rem)->key.bd_id == only->id) &&      \
   (is_ip6 < 0 || (rem)->key.is_ip6 == is_ip6))

  vlib_worker_thread_barrier_sync (vm);

  /* the addresses behind them leave the L2 FIB before the tunnels go */
  pool_foreach (f, lm->fdb)
    if (f->remote != ~0 && f->sw_if_index != ~0 &&
	l2_is_meant (pool_elt_at_index (lm->remotes, f->remote)))
      l2_fdb_uninstall (pool_elt_at_index (lm->bds, f->bd), f);

  pool_foreach (rem, lm->remotes)
    if (l2_is_meant (rem))
      {
	l2_remote_unrealize (vm, rem);
	rem->has_failed = 0;
	l2_remote_realize (vm, cradle_l2_bd_find (rem->key.bd_id), rem);
      }

  pool_foreach (f, lm->fdb)
    if (f->remote != ~0 && f->sw_if_index == ~0 &&
	l2_is_meant (pool_elt_at_index (lm->remotes, f->remote)))
      l2_fdb_install (pool_elt_at_index (lm->bds, f->bd), f);

  vlib_worker_thread_barrier_release (vm);
#undef l2_is_meant
}

static void
l2_vni_unbind (vlib_main_t *vm, cradle_bd_t *bd)
{
  cradle_l2_main_t *lm = &cradle_l2_main;

  hash_unset (lm->bd_id_by_vni, bd->vni);
  bd->vni = 0;
  l2_remotes_update (vm, bd, -1);
  cradle_l2_bd_put (vm, bd);
}

void
cradle_l2_set_vni (vlib_main_t *vm, cradle_req_t *r)
{
  cradle_l2_main_t *lm = &cradle_l2_main;
  u32 vni = r->set_vni.vni;
  cradle_bd_t *bd, *old;
  l3_err_t e;
  uword *p;

  if (vni == 0 || vni > 0xffffff)
    {
      cradle_req_fail (r, CRADLE_STATUS_INVALID_ARGUMENT, "not a VNI");
      return;
    }

  if (lm->vxlan_add_del_tunnel == 0)
    {
      cradle_req_fail (r, CRADLE_STATUS_FAILED_PRECONDITION, "the vxlan plugin is not loaded");
      return;
    }

  /* A VNI is that of a bridge domain or that of a table, see irb.c: what
     it was before, it is no more. */
  if (r->set_vni.is_l3)
    {
      if ((p = hash_get (lm->bd_id_by_vni, vni)) && (old = cradle_l2_bd_find (p[0])))
	l2_vni_unbind (vm, old);
      cradle_irb_set_vni (vm, r);
      return;
    }

  if ((bd = cradle_l2_bd_get (vm, r->set_vni.bd, &e)) == 0)
    {
      cradle_req_fail (r, e.status, e.msg);
      return;
    }
  cradle_irb_unset_vni (vm, vni);

  /* the VNI moves from another bridge domain */
  if ((p = hash_get (lm->bd_id_by_vni, vni)) && p[0] != bd->id && (old = cradle_l2_bd_find (p[0])))
    l2_vni_unbind (vm, old);

  if (bd->vni != vni)
    {
      if (bd->vni)
	hash_unset (lm->bd_id_by_vni, bd->vni);
      bd->vni = vni;
      hash_set (lm->bd_id_by_vni, vni, bd->id);
      l2_remotes_update (vm, bd, -1);
    }

  bd->vni_epoch = l2_epoch ();
}

/* A VNI which was not set is not an error. */
void
cradle_l2_del_vni (vlib_main_t *vm, cradle_req_t *r)
{
  cradle_l2_main_t *lm = &cradle_l2_main;
  uword *p = hash_get (lm->bd_id_by_vni, r->del_vni.vni);
  cradle_bd_t *bd;

  if (p && (bd = cradle_l2_bd_find (p[0])))
    l2_vni_unbind (vm, bd);
  else
    cradle_irb_unset_vni (vm, r->del_vni.vni);
}

void
cradle_l2_set_vtep_source (vlib_main_t *vm, cradle_req_t *r)
{
  cradle_l2_main_t *lm = &cradle_l2_main;
  int is_ip6 = r->set_vtep_source.addr.is_ip6;
  fib_protocol_t fproto = is_ip6 ? FIB_PROTOCOL_IP6 : FIB_PROTOCOL_IP4;
  ip46_address_t addr;

  l3_mk_addr (&r->set_vtep_source.addr, &addr);

  if (ip46_address_is_zero (&addr) || ip46_address_is_multicast (&addr))
    {
      cradle_req_fail (r, CRADLE_STATUS_INVALID_ARGUMENT, "not the address of a VTEP");
      return;
    }

  if (lm->vxlan_add_del_tunnel == 0)
    {
      cradle_req_fail (r, CRADLE_STATUS_FAILED_PRECONDITION, "the vxlan plugin is not loaded");
      return;
    }

  lm->vtep_source_epoch[fproto] = l2_epoch ();

  if (lm->has_vtep_source[fproto] && ip46_address_is_equal (&lm->vtep_source[fproto], &addr))
    return;

  lm->vtep_source[fproto] = addr;
  lm->has_vtep_source[fproto] = 1;
  l2_remotes_update (vm, 0, is_ip6);
  cradle_irb_source_changed (vm, is_ip6);
  cradle_xc_source_changed (vm, is_ip6);
}

/*
 * Replication slots
 */

/* Whether the slot is the one a call names. A call which deletes the slot
   of a PE has not its labels, which a client which withdraws it may not
   have any more. */
static int
l2_slot_is_meant (const cradle_l2_remote_t *rem, const cradle_l2_remote_key_t *key, int by_labels)
{
  const cradle_l2_remote_key_t *k = &rem->key;

  return k->bd_id == key->bd_id && k->kind == key->kind && k->is_ip6 == key->is_ip6 &&
	 ip46_address_is_equal (&k->addr, &key->addr) && k->is_es == key->is_es &&
	 k->is_leaf == key->is_leaf && !clib_memcmp (k->esi, key->esi, CRADLE_ESI_LEN) &&
	 (!by_labels || (k->label == key->label && k->label2 == key->label2));
}

void
cradle_l2_add_repl_slot (vlib_main_t *vm, cradle_req_t *r)
{
  cradle_l2_main_t *lm = &cradle_l2_main;
  cradle_l2_remote_t *rem;
  cradle_bd_t *bd;
  l3_err_t e;

  if ((bd = cradle_l2_bd_get (vm, r->repl_slot.bd, &e)) == 0)
    {
      cradle_req_fail (r, e.status, e.msg);
      return;
    }

  if ((rem = l2_remote_get (vm, bd, &r->repl_slot.remote, &e)) == 0)
    {
      cradle_l2_bd_put (vm, bd);
      cradle_req_fail (r, e.status, e.msg);
      return;
    }

  rem->is_slot = 1;
  rem->slot_epoch = l2_epoch ();
  l2_remote_set_flood (vm, bd, rem);

  if (rem->key.is_es || rem->key.is_leaf)
    {
      cradle_l2_remote_key_t key = rem->key;
      u32 *old = 0, *i;

      /* A segment has one slot to a PE, and so have the leaves: the labels
	 are those of the last call. */
      pool_foreach (rem, lm->remotes)
	if (rem->is_slot && l2_slot_is_meant (rem, &key, 0 /* any labels */) &&
	    (rem->key.label != key.label || rem->key.label2 != key.label2))
	  vec_add1 (old, rem - lm->remotes);

      vec_foreach (i, old)
	{
	  rem = pool_elt_at_index (lm->remotes, *i);
	  rem->is_slot = 0;
	  l2_remote_set_flood (vm, bd, rem);
	  l2_remote_put (vm, bd, rem);
	}
      vec_free (old);

      l2_pe_slots_update (vm, bd, &key);
    }
}

/* A slot which was not added is not an error. The slot of a PE is deleted
   without its label, which a client which withdraws it may not have any
   more: the slots of the PE under every label go. Those of a segment are
   another matter, and go when the segment is named. */
void
cradle_l2_del_repl_slot (vlib_main_t *vm, cradle_req_t *r)
{
  cradle_l2_main_t *lm = &cradle_l2_main;
  cradle_bd_t *bd = cradle_l2_bd_find (r->repl_slot.bd);
  cradle_l2_remote_key_t key;
  cradle_l2_remote_t *rem;
  u32 *slots = 0, *i;

  if (bd == 0)
    return;

  l2_remote_mk_key (bd->id, &r->repl_slot.remote, &key);
  /* the slot of the leaves is named by a label of the leaves, any */
  if (key.is_leaf)
    key.label = 0;
  if (key.kind == CRADLE_L2_REMOTE_PE && key.label == 0)
    {
      pool_foreach (rem, lm->remotes)
	if (rem->is_slot && l2_slot_is_meant (rem, &key, 0 /* any labels */))
	  vec_add1 (slots, rem - lm->remotes);
    }
  else if ((rem = l2_remote_find (&key)) && rem->is_slot)
    vec_add1 (slots, rem - lm->remotes);

  vec_foreach (i, slots)
    {
      rem = pool_elt_at_index (lm->remotes, *i);
      rem->is_slot = 0;
      l2_remote_set_flood (vm, bd, rem);
      l2_remote_put (vm, bd, rem);
    }
  vec_free (slots);
  cradle_l2_bd_put (vm, bd);
}

/*
 * The labels
 */

static void l2_bd_leaf_rx_update (vlib_main_t *vm, cradle_bd_t *bd);

/* The interface is a loopback of VPP, which nothing is sent to: it is not
   flooded to, and no address is behind it. An MPLS tunnel without a path
   would say better what it is, and VPP has code which takes every MPLS
   tunnel to have one. */
int
cradle_l2_label_join (vlib_main_t *vm, u32 bd_id, u32 *sw_if_index, l3_err_t *e)
{
  cradle_bd_t *bd;

  if ((bd = cradle_l2_bd_get (vm, bd_id, e)) == 0)
    return -1;

  if (bd->label_sw_if_index == ~0)
    {
      cradle_origin_t origin = {};
      u8 mac[6] = {}; /* VPP gives it one */
      u32 new = ~0;
      int rv;

      vlib_worker_thread_barrier_sync (vm);
      rv = vnet_create_loopback_interface (&new, mac, 0, 0);
      if (rv == 0 && (rv = l2_tunnel_join (vm, new, bd->bd_index, 0 /* is_flooded */)))
	vnet_delete_loopback_interface (new);
      vlib_worker_thread_barrier_release (vm);

      if (rv)
	{
	  cradle_l2_bd_put (vm, bd);
	  return l3_fail (e, CRADLE_STATUS_INTERNAL,
			  "bridge domain %u: VPP did not make the interface for the frames of "
			  "its labels, error %d",
			  bd_id, rv);
	}
      bd->label_sw_if_index = new;

      /* another router sent it over, and the label does not say which */
      origin.flags = CRADLE_ORIGIN_F_CORE;
      cradle_origin_set (vm, new, &origin);
      /* a frame with a second label which says nothing comes in here too */
      cradle_mpls_l2_set (vm, bd->bd_index, 0, new);
    }

  bd->n_labels++;
  *sw_if_index = bd->label_sw_if_index;
  l2_bd_leaf_rx_update (vm, bd);
  return 0;
}

void
cradle_l2_label_leave (vlib_main_t *vm, u32 bd_id)
{
  cradle_bd_t *bd = cradle_l2_bd_find (bd_id);

  if (bd == 0 || bd->n_labels == 0)
    return;

  if (--bd->n_labels == 0)
    {
      l2_bd_leaf_rx_update (vm, bd);
      /* VPP takes the interface out of the bridge domain as it deletes it */
      cradle_mpls_l2_set (vm, bd->bd_index, 0, ~0);
      vlib_worker_thread_barrier_sync (vm);
      vnet_delete_loopback_interface (bd->label_sw_if_index);
      vlib_worker_thread_barrier_release (vm);
      bd->label_sw_if_index = ~0;
    }
  cradle_l2_bd_put (vm, bd);
}

/* The frames which are sent to a SID of the bridge domain come in at a
   relay, which nothing is sent to. It does not say where they are from:
   the node which takes them out of their packets writes that in each, who
   sent it and whether a leaf did. */
int
cradle_l2_sid_join (vlib_main_t *vm, u32 bd_id, u32 *bd_index, u32 *sw_if_index, l3_err_t *e)
{
  cradle_origin_t origin = { .flags = CRADLE_ORIGIN_F_CORE | CRADLE_ORIGIN_F_IN_BUFFER };
  cradle_relay_t *r;
  cradle_bd_t *bd;
  int rv;

  if ((bd = cradle_l2_bd_get (vm, bd_id, e)) == 0)
    return -1;

  if (bd->sid_rx == ~0)
    {
      if ((rv =
	     cradle_relay_add (vm, bd->bd_index, L2_REMOTE_SHG, 0 /* is_flooded */, &bd->sid_rx)))
	{
	  bd->sid_rx = ~0;
	  cradle_l2_bd_put (vm, bd);
	  return l3_fail (e, CRADLE_STATUS_INTERNAL,
			  "bridge domain %u: VPP did not make the interface for the frames of "
			  "its SIDs, error %d",
			  bd_id, rv);
	}

      cradle_relay_change_begin (vm);
      r = cradle_relay_get (bd->sid_rx);
      r->flags = CRADLE_RELAY_F_DROP;
      cradle_relay_change_end (vm);
      cradle_origin_set (vm, r->sw_if_index, &origin);
    }

  bd->n_sids++;
  *bd_index = bd->bd_index;
  *sw_if_index = cradle_relay_get (bd->sid_rx)->sw_if_index;
  return 0;
}

void
cradle_l2_sid_leave (vlib_main_t *vm, u32 bd_id)
{
  cradle_bd_t *bd = cradle_l2_bd_find (bd_id);

  if (bd == 0 || bd->n_sids == 0)
    return;

  if (--bd->n_sids == 0)
    {
      cradle_relay_del (vm, bd->sid_rx);
      bd->sid_rx = ~0;
    }
  cradle_l2_bd_put (vm, bd);
}

/* E-Tree: the frames which another router sent over with the label of the
   leaves of this one under a label of the bridge domain. They come in at
   an interface which says that a leaf sent them: a relay, which is one of
   the bridge domain among those of the other routers and drops what it is
   sent, which is nothing. There is one while the bridge domain has a label
   and this router one for its leaves. */
static void
l2_bd_leaf_rx_update (vlib_main_t *vm, cradle_bd_t *bd)
{
  cradle_origin_t origin = { .flags = CRADLE_ORIGIN_F_CORE | CRADLE_ORIGIN_F_LEAF };
  u32 label = bd->n_labels ? cradle_etree_leaf_label () : 0;
  cradle_relay_t *r;
  int rv;

  if (bd->leaf_rx != ~0)
    {
      if (bd->leaf_rx_label == label)
	return;
      cradle_mpls_l2_set (vm, bd->bd_index, bd->leaf_rx_label, ~0);
      cradle_relay_del (vm, bd->leaf_rx);
      bd->leaf_rx = ~0;
    }

  if (label == 0)
    return;

  if ((rv = cradle_relay_add (vm, bd->bd_index, L2_REMOTE_SHG, 0 /* is_flooded */, &bd->leaf_rx)))
    {
      log_err ("bridge domain %u: VPP did not make the interface for the frames of the leaves, "
	       "error %d",
	       bd->id, rv);
      bd->leaf_rx = ~0;
      return;
    }
  bd->leaf_rx_label = label;

  cradle_relay_change_begin (vm);
  r = cradle_relay_get (bd->leaf_rx);
  r->flags = CRADLE_RELAY_F_DROP;
  cradle_relay_change_end (vm);

  cradle_origin_set (vm, r->sw_if_index, &origin);
  cradle_mpls_l2_set (vm, bd->bd_index, label, r->sw_if_index);
}

void
cradle_l2_etree_label_changed (vlib_main_t *vm)
{
  cradle_l2_main_t *lm = &cradle_l2_main;
  cradle_bd_t *bd;

  pool_foreach (bd, lm->bds)
    l2_bd_leaf_rx_update (vm, bd);
}

/*
 * Ports
 */

/* SetL2Domain names the ports a frame is flooded to. In VPP those are the
   interfaces of the bridge domain, which SetPort puts there: the names say
   nothing more, and all they do is keep the bridge domain. */
void
cradle_l2_set_domain (vlib_main_t *vm, cradle_req_t *r)
{
  cradle_bd_t *bd;
  l3_err_t e;

  if (r->set_l2_domain.n_members == 0)
    {
      if ((bd = cradle_l2_bd_find (r->set_l2_domain.bd)))
	{
	  bd->n_members = 0;
	  cradle_l2_bd_put (vm, bd);
	}
      return;
    }

  if ((bd = cradle_l2_bd_get (vm, r->set_l2_domain.bd, &e)) == 0)
    {
      cradle_req_fail (r, e.status, e.msg);
      return;
    }

  bd->n_members = r->set_l2_domain.n_members;
  bd->members_epoch = l2_epoch ();
}

void
cradle_l2_port_leave (vlib_main_t *vm, cradle_port_t *port)
{
  cradle_l2_main_t *lm = &cradle_l2_main;
  vnet_main_t *vnm = vnet_get_main ();
  u32 port_index = port - cradle_l3_main.ports;
  u32 sw_if_index = port->sw_if_index;
  cradle_bd_t *bd;

  if (!port->is_l2)
    return;

  /* while the port still says where it is */
  {
    int is_valid = sw_if_index < vec_len (lm->port_by_sw_if_index) &&
		   lm->port_by_sw_if_index[sw_if_index] == port_index + 1 &&
		   vnet_sw_interface_is_valid (vnm, sw_if_index);

    cradle_es_port_leaves (vm, port, is_valid);
    cradle_etree_port_leaves (vm, port, is_valid);
    if (is_valid)
      cradle_origin_clear (vm, sw_if_index);
  }

  port->is_l2 = 0;
  lm->n_ports--;

  /* The interface is the one of the port unless it was deleted since, and
     its number given to another. VPP forgets what it learned on an
     interface which leaves its bridge domain. */
  if (sw_if_index < vec_len (lm->port_by_sw_if_index) &&
      lm->port_by_sw_if_index[sw_if_index] == port_index + 1)
    {
      lm->port_by_sw_if_index[sw_if_index] = 0;

      if (vnet_sw_interface_is_valid (vnm, sw_if_index))
	{
	  vlib_worker_thread_barrier_sync (vm);
	  set_int_l2_mode (vm, vnm, MODE_L3, sw_if_index, 0, L2_BD_PORT_TYPE_NORMAL, 0, 0);
	  vlib_worker_thread_barrier_release (vm);
	}
    }

  if ((bd = cradle_l2_bd_find (port->bd_id)))
    {
      l2_fdb_port_gone (vm, bd, port_index);
      bd->n_ports--;
      cradle_l2_bd_put (vm, bd);
    }
}

int
cradle_l2_port_join (vlib_main_t *vm, cradle_port_t *port, u32 sw_if_index, u32 vif, u32 bd_id,
		     l3_err_t *e)
{
  cradle_l2_main_t *lm = &cradle_l2_main;
  vnet_main_t *vnm = vnet_get_main ();
  cradle_bd_t *bd;
  u32 rv;

  /* set again as it is: what was learned on it stays */
  if (port->is_l2 && port->sw_if_index == sw_if_index && port->bd_id == bd_id)
    {
      port->vif = vif;
      return 0;
    }

  if ((bd = cradle_l2_bd_get (vm, bd_id, e)) == 0)
    return -1;

  /* counted before the port leaves where it was, which may be here */
  bd->n_ports++;
  cradle_l2_port_leave (vm, port);

  vlib_worker_thread_barrier_sync (vm);
  rv = set_int_l2_mode (vm, vnm, MODE_L2_BRIDGE, sw_if_index, bd->bd_index, L2_BD_PORT_TYPE_NORMAL,
			0, 0);
  vlib_worker_thread_barrier_release (vm);

  if (rv)
    {
      bd->n_ports--;
      cradle_l2_bd_put (vm, bd);
      return l3_fail (e, CRADLE_STATUS_FAILED_PRECONDITION,
		      "%U cannot be a port of a bridge domain%s", format_vnet_sw_if_index_name, vnm,
		      sw_if_index, rv == MODE_ERROR_ETH ? ": it is not an Ethernet interface" : "");
    }

  vec_validate (lm->port_by_sw_if_index, sw_if_index);
  lm->port_by_sw_if_index[sw_if_index] = port - cradle_l3_main.ports + 1;
  lm->n_ports++;

  port->is_l2 = 1;
  port->sw_if_index = sw_if_index;
  port->bd_id = bd_id;
  port->vif = vif;

  cradle_es_port_joined (vm, port);
  cradle_etree_port_joined (vm, port);
  return 0;
}

/* VPP takes an interface which is deleted out of its bridge domain. The
   port stays, as one of no bridge domain. */
static clib_error_t *
l2_sw_interface_add_del (vnet_main_t *vnm, u32 sw_if_index, u32 is_add)
{
  cradle_l2_main_t *lm = &cradle_l2_main;

  if (!is_add && sw_if_index < vec_len (lm->port_by_sw_if_index) &&
      lm->port_by_sw_if_index[sw_if_index])
    cradle_l2_port_leave (
      vlib_get_main (),
      pool_elt_at_index (cradle_l3_main.ports, lm->port_by_sw_if_index[sw_if_index] - 1));

  return 0;
}

VNET_SW_INTERFACE_ADD_DEL_FUNCTION (l2_sw_interface_add_del);

/* FlushFdb: what was learned is forgotten, on a port, in a bridge domain,
   or everywhere. VPP marks the entries as stale and removes them later; a
   stale entry forwards nothing and counts as gone here. */
void
cradle_l2_flush_fdb (vlib_main_t *vm, cradle_req_t *r)
{
  cradle_l2_main_t *lm = &cradle_l2_main;
  u32 bd_id = r->flush_fdb.bd;
  cradle_bd_t *bd;

  vlib_worker_thread_barrier_sync (vm);

  if (r->flush_fdb.port[0])
    {
      cradle_port_t *port = l3_port_find (r->flush_fdb.port);

      /* a port which is in no bridge domain has left one, and VPP forgot
	 what it learned on it then */
      if (port && port->is_l2 && (bd_id == 0 || port->bd_id == bd_id))
	l2fib_flush_int_mac (vm, port->sw_if_index);
    }
  else if (bd_id)
    {
      if ((bd = cradle_l2_bd_find (bd_id)))
	l2fib_flush_bd_mac (vm, bd->bd_index);
    }
  else
    {
      pool_foreach (bd, lm->bds)
	l2fib_flush_bd_mac (vm, bd->bd_index);
    }

  vlib_worker_thread_barrier_release (vm);
}

/*
 * What VPP learned
 */

static void
l2_event (u64 key, u32 bd_id, u32 vif, u8 event)
{
  cradle_l2_main_t *lm = &cradle_l2_main;
  l2fib_entry_key_t k = { .raw = key };
  cradle_fdb_event_t *ev;

  if (event == CRADLE_FDB_EVENT_LEARN)
    lm->n_learns++;
  else
    lm->n_ages++;

  /* nobody has watched yet */
  if (lm->events == 0)
    return;

  ev = lm->events + (lm->event_seq++ & (L2_EVENT_RING_SIZE - 1));
  clib_memcpy (ev->mac, k.fields.mac, sizeof (ev->mac));
  ev->event = event;
  ev->bd = bd_id;
  ev->port = vif;
}

/* Looks through the L2 FIB of VPP for the addresses which were learned on
   the ports, and says what is new and what is gone. An address which moved
   to another port is learned again, there. */
static void
l2_scan (vlib_main_t *vm)
{
  cradle_l2_main_t *lm = &cradle_l2_main;
  l2fib_entry_result_t *results = 0;
  l2fib_entry_key_t *keys = 0;
  u32 *gone = 0, *gi, i;
  cradle_learned_t *le;

  lm->scan++;
  lm->n_scans++;

  if (lm->n_ports)
    l2fib_table_dump (~0, &keys, &results);

  vec_foreach_index (i, keys)
    {
      const l2fib_entry_result_t *res = results + i;
      u32 sw_if_index = res->fields.sw_if_index;
      u32 bd_index = keys[i].fields.bd_index;
      l2_bridge_domain_t *bd_config;
      cradle_port_t *port;
      cradle_bd_t *bd;
      uword *p;

      /* an address which was set, by the client or by somebody else */
      if (res->fields.flags & (L2FIB_ENTRY_RESULT_FLAG_AGE_NOT | L2FIB_ENTRY_RESULT_FLAG_BVI |
			       L2FIB_ENTRY_RESULT_FLAG_FILTER))
	continue;

      if (sw_if_index >= vec_len (lm->port_by_sw_if_index) ||
	  lm->port_by_sw_if_index[sw_if_index] == 0 || bd_index >= vec_len (lm->bd_by_index) ||
	  lm->bd_by_index[bd_index] == 0)
	continue;

      port = pool_elt_at_index (cradle_l3_main.ports, lm->port_by_sw_if_index[sw_if_index] - 1);
      bd = pool_elt_at_index (lm->bds, lm->bd_by_index[bd_index] - 1);
      if (port->bd_id != bd->id)
	continue;

      /* flushed, and not removed by VPP yet */
      bd_config = vec_elt_at_index (l2input_main.bd_configs, bd_index);
      if (res->fields.sn != l2_fib_mk_seq_num (bd_config->seq_num, l2_input_seq_num (sw_if_index)))
	continue;

      if ((p = hash_get (lm->learned_by_key, keys[i].raw)))
	{
	  le = pool_elt_at_index (lm->learned, p[0]);

	  /* the index of the bridge domain was given to another one */
	  if (le->bd_id != bd->id)
	    {
	      l2_event (le->key, le->bd_id, le->vif, CRADLE_FDB_EVENT_AGE);
	      le->bd_id = bd->id;
	      le->sw_if_index = ~0;
	    }

	  if (le->sw_if_index != sw_if_index || le->vif != port->vif)
	    {
	      le->sw_if_index = sw_if_index;
	      le->vif = port->vif;
	      l2_event (le->key, le->bd_id, le->vif, CRADLE_FDB_EVENT_LEARN);
	    }
	}
      else
	{
	  pool_get_zero (lm->learned, le);
	  le->key = keys[i].raw;
	  le->bd_id = bd->id;
	  le->sw_if_index = sw_if_index;
	  le->vif = port->vif;
	  hash_set (lm->learned_by_key, le->key, le - lm->learned);
	  l2_event (le->key, le->bd_id, le->vif, CRADLE_FDB_EVENT_LEARN);
	}

      le->scan = lm->scan;
    }

  pool_foreach (le, lm->learned)
    if (le->scan != lm->scan)
      vec_add1 (gone, le - lm->learned);

  vec_foreach (gi, gone)
    {
      le = pool_elt_at_index (lm->learned, *gi);
      l2_event (le->key, le->bd_id, le->vif, CRADLE_FDB_EVENT_AGE);
      hash_unset (lm->learned_by_key, le->key);
      pool_put (lm->learned, le);
    }

  vec_free (gone);
  vec_free (keys);
  vec_free (results);
}

/*
 * WatchFdb
 *
 * The call has no end. It is answered in parts, as a dump is: the gRPC side
 * writes the events of a part to the client and gives the request back for
 * the next. First come the addresses which are learned by now, then the
 * events from the ring, from the one which was the next when the call began:
 * what changes while the first parts are written is said after them. A
 * request which has nothing to say is kept here until it has.
 *
 * It ends when the client is gone, which the gRPC side says with a flag, or
 * when the client reads so slowly that the ring has come round to what it
 * has not read: then it has to watch again, and is told everything anew.
 */

static void
l2_watch_ended (cradle_req_t *r, cradle_status_t status, const char *error)
{
  cradle_l2_main.n_watchers--;
  cradle_req_free_reply (r);
  cradle_req_fail (r, status, error);
}

/* 1 if the request has something to be answered with: events, or the status
   it ends with. */
static int
l2_watch_fill (cradle_req_t *r)
{
  cradle_l2_main_t *lm = &cradle_l2_main;
  cradle_fdb_event_t *ev;

  if (cradle_req_is_cancelled (r))
    {
      l2_watch_ended (r, CRADLE_STATUS_CANCELLED, "the client is gone");
      return 1;
    }

  if (!r->watch_fdb.is_tail)
    {
      u64 i;

      for (i = r->watch_fdb.cursor; i < pool_len (lm->learned); i++)
	{
	  cradle_learned_t *le;
	  l2fib_entry_key_t k;

	  if (r->watch_fdb.n_events >= CRADLE_DUMP_PART_ENTRIES)
	    {
	      r->watch_fdb.cursor = i;
	      return 1;
	    }
	  if (pool_is_free_index (lm->learned, i))
	    continue;
	  if ((ev = cradle_req_add_fdb_event (r)) == 0)
	    goto no_memory;

	  le = pool_elt_at_index (lm->learned, i);
	  k.raw = le->key;
	  clib_memcpy (ev->mac, k.fields.mac, sizeof (ev->mac));
	  ev->event = CRADLE_FDB_EVENT_LEARN;
	  ev->bd = le->bd_id;
	  ev->port = le->vif;
	}

      r->watch_fdb.is_tail = 1;
      r->watch_fdb.cursor = r->watch_fdb.tail_seq;
    }

  if (lm->event_seq - r->watch_fdb.cursor > L2_EVENT_RING_SIZE)
    {
      lm->n_watch_overruns++;
      l2_watch_ended (r, CRADLE_STATUS_ABORTED,
		      "events were lost, they were not read in time: watch again");
      return 1;
    }

  while (r->watch_fdb.cursor < lm->event_seq && r->watch_fdb.n_events < CRADLE_DUMP_PART_ENTRIES)
    {
      if ((ev = cradle_req_add_fdb_event (r)) == 0)
	goto no_memory;
      *ev = lm->events[r->watch_fdb.cursor++ & (L2_EVENT_RING_SIZE - 1)];
    }

  return r->watch_fdb.n_events > 0;

no_memory:
  l2_watch_ended (r, CRADLE_STATUS_RESOURCE_EXHAUSTED, "out of memory");
  return 1;
}

int
cradle_l2_watch_fdb (vlib_main_t *vm, cradle_req_t *r)
{
  cradle_l2_main_t *lm = &cradle_l2_main;

  if (!r->watch_fdb.has_begun)
    {
      if (lm->events == 0)
	vec_validate (lm->events, L2_EVENT_RING_SIZE - 1);

      /* nobody watched, so nobody looked: what is learned is found now */
      if (lm->n_watchers == 0)
	l2_scan (vm);

      r->watch_fdb.has_begun = 1;
      r->watch_fdb.is_tail = 0;
      r->watch_fdb.cursor = 0;
      r->watch_fdb.tail_seq = lm->event_seq;
      lm->n_watchers++;
      lm->n_watches++;

      /* answered at once, as WatchBfd: the client gets the headers now */
      l2_watch_fill (r);
      return 1;
    }

  return l2_watch_fill (r);
}

void
cradle_l2_watch_keep (cradle_req_t *r)
{
  cradle_l2_main_t *lm = &cradle_l2_main;

  r->next = lm->watchers;
  lm->watchers = r;
}

int
cradle_l2_wants_tick (void)
{
  return cradle_l2_main.n_watchers != 0;
}

/* The scan takes as long as the L2 FIB is large, and the main thread does
   nothing else meanwhile: it is not begun again before twenty times as long
   has passed. */
void
cradle_l2_tick (vlib_main_t *vm, cradle_req_t **newest, cradle_req_t **oldest)
{
  cradle_l2_main_t *lm = &cradle_l2_main;
  cradle_req_t *r, *next, *kept = 0;
  f64 start = vlib_time_now (vm), now;

  l2_scan (vm);

  for (r = lm->watchers; r; r = next)
    {
      next = r->next;

      if (l2_watch_fill (r))
	{
	  r->next = *newest;
	  *newest = r;
	  if (*oldest == 0)
	    *oldest = r;
	}
      else
	{
	  r->next = kept;
	  kept = r;
	}
    }

  lm->watchers = kept;

  now = vlib_time_now (vm);
  lm->next_scan = now + clib_max (CRADLE_L2_SCAN_INTERVAL, 20 * (now - start));
}

void
cradle_l2_watch_end (cradle_status_t status, const char *error, cradle_req_t **newest,
		     cradle_req_t **oldest)
{
  cradle_l2_main_t *lm = &cradle_l2_main;
  cradle_req_t *r, *next;

  for (r = lm->watchers; r; r = next)
    {
      next = r->next;
      l2_watch_ended (r, status, error);
      r->next = *newest;
      *newest = r;
      if (*oldest == 0)
	*oldest = r;
    }

  lm->watchers = 0;
}

/*
 * Dump and counters
 */

/* The addresses the client set, then those which were learned. */
int
cradle_l2_dump (vlib_main_t *vm, cradle_req_t *r)
{
  cradle_l2_main_t *lm = &cradle_l2_main;
  const u64 in_learned = 1ULL << 63;
  u64 i = r->dump.cursor & ~in_learned;
  cradle_dump_entry_t *de;
  l2fib_entry_key_t k;

  /* nobody watches, so nobody looked: what is learned is found now */
  if (r->dump.cursor == 0 && lm->n_watchers == 0)
    l2_scan (vm);

  if (!(r->dump.cursor & in_learned))
    {
      for (; i < pool_len (lm->fdb); i++)
	{
	  cradle_fdb_t *f;

	  if (r->dump.n_entries >= CRADLE_DUMP_PART_ENTRIES)
	    {
	      r->dump.cursor = i;
	      return 0;
	    }
	  if (pool_is_free_index (lm->fdb, i))
	    continue;
	  if ((de = cradle_req_add_dump_entry (r)) == 0)
	    return -1;

	  f = pool_elt_at_index (lm->fdb, i);
	  k.raw = f->key;
	  de->is_fdb = 1;
	  clib_memcpy (de->mac, k.fields.mac, sizeof (de->mac));
	  de->table_id = pool_elt_at_index (lm->bds, f->bd)->id;

	  if (f->remote != ~0)
	    {
	      cradle_l2_remote_t *rem = pool_elt_at_index (lm->remotes, f->remote);

	      de->flags =
		CRADLE_FDB_F_REMOTE | (rem->key.kind == CRADLE_L2_REMOTE_VTEP ? CRADLE_FDB_F_VXLAN :
				       rem->key.kind == CRADLE_L2_REMOTE_PE   ? CRADLE_FDB_F_MPLS :
										0);
	      de->has_gateway = 1;
	      l3_mk_ip (&rem->key.addr, rem->key.is_ip6, 0, &de->gateway);
	      de->label = rem->key.label;
	    }
	  else if (f->group != ~0)
	    de->flags = CRADLE_FDB_F_REMOTE | CRADLE_FDB_F_ES;
	  else
	    {
	      de->flags = CRADLE_FDB_F_STATIC;
	      de->oif = pool_elt_at_index (cradle_l3_main.ports, f->port)->vif;
	    }
	  if (f->is_leaf)
	    de->flags |= CRADLE_FDB_F_LEAF;
	}
      i = 0;
    }

  for (; i < pool_len (lm->learned); i++)
    {
      cradle_learned_t *le;

      if (r->dump.n_entries >= CRADLE_DUMP_PART_ENTRIES)
	{
	  r->dump.cursor = in_learned | i;
	  return 0;
	}
      if (pool_is_free_index (lm->learned, i))
	continue;
      if ((de = cradle_req_add_dump_entry (r)) == 0)
	return -1;

      le = pool_elt_at_index (lm->learned, i);
      k.raw = le->key;
      de->is_fdb = 1;
      clib_memcpy (de->mac, k.fields.mac, sizeof (de->mac));
      de->table_id = le->bd_id;
      de->oif = le->vif;
    }

  r->dump.is_last = 1;
  return 0;
}

int
cradle_l2_add_stats (cradle_req_t *r)
{
  cradle_l2_main_t *lm = &cradle_l2_main;
  struct
  {
    char *name;
    u64 value;
  } stats[] = {
    { "bridge_domains", pool_elts (lm->bds) },
    { "l2_ports", lm->n_ports },
    { "l2_remotes", pool_elts (lm->remotes) },
    { "l2_tunnels", lm->n_tunnels },
    { "l2_tunnel_adds", lm->n_tunnel_adds },
    { "l2_tunnel_dels", lm->n_tunnel_dels },
    { "l2_tunnel_errors", lm->n_tunnel_errors },
    { "fdb", pool_elts (lm->fdb) },
    { "fdb_adds", lm->n_fdb_adds },
    { "fdb_dels", lm->n_fdb_dels },
    { "fdb_dels_absent", lm->n_fdb_dels_absent },
    { "fdb_errors", lm->n_fdb_errors },
    { "fdb_learned", pool_elts (lm->learned) },
    { "fdb_learns", lm->n_learns },
    { "fdb_ages", lm->n_ages },
    { "fdb_scans", lm->n_scans },
    { "fdb_watchers", lm->n_watchers },
    { "fdb_watches", lm->n_watches },
    { "fdb_watch_overruns", lm->n_watch_overruns },
  };

  for (int i = 0; i < ARRAY_LEN (stats); i++)
    if (cradle_req_add_stat (r, stats[i].name, stats[i].value) < 0)
      return -1;

  if (cradle_es_add_stats (r) < 0)
    return -1;
  return cradle_etree_add_stats (r);
}

void
cradle_l2_show (vlib_main_t *vm)
{
  cradle_l2_main_t *lm = &cradle_l2_main;
  vnet_main_t *vnm = vnet_get_main ();
  cradle_l2_remote_t *rem;
  fib_protocol_t fproto;
  cradle_bd_t *bd;

  FOR_EACH_FIB_IP_PROTOCOL (fproto)
  if (lm->has_vtep_source[fproto])
    vlib_cli_output (vm, "VTEP source %U", format_ip46_address, &lm->vtep_source[fproto],
		     IP46_TYPE_ANY);

  pool_foreach (bd, lm->bds)
    {
      u8 *s = format (0, "bridge domain %u: index %u of VPP", bd->id, bd->bd_index);

      if (bd->vni)
	s = format (s, ", VNI %u", bd->vni);
      s = format (s, ", %u ports, %u named, %u remotes, %u addresses set", bd->n_ports,
		  bd->n_members, bd->n_remotes, bd->n_fdb);
      if (bd->n_labels)
	s = format (s, ", %u labels at %U", bd->n_labels, format_vnet_sw_if_index_name, vnm,
		    bd->label_sw_if_index);
      if (bd->n_sids)
	s = format (s, ", %u SIDs at %U", bd->n_sids, format_vnet_sw_if_index_name, vnm,
		    cradle_relay_get (bd->sid_rx)->sw_if_index);
      vlib_cli_output (vm, "%v", s);
      vec_free (s);

      pool_foreach (rem, lm->remotes)
	{
	  if (rem->key.bd_id != bd->id)
	    continue;

	  s = format (0, "  %U: ", format_l2_remote_key, &rem->key);
	  if (rem->sw_if_index != ~0)
	    s = format (s, "%U", format_vnet_sw_if_index_name, vnm, rem->sw_if_index);
	  else
	    s = format (s, "no tunnel%s", rem->has_failed ? ", VPP refused it" : "");
	  s = format (s, ", %u addresses%s", rem->n_fdb, rem->is_slot ? ", a slot" : "");
	  if (rem->n_holds)
	    s = format (s, ", of %u groups", rem->n_holds);
	  if (rem->is_flooded)
	    s = format (s, ", flooded to");
	  if (rem->gate != ~0)
	    s = format (s, ", flooded to through %U", format_vnet_sw_if_index_name, vnm,
			cradle_relay_get (rem->gate)->sw_if_index);
	  vlib_cli_output (vm, "%v", s);
	  vec_free (s);
	}
    }

  cradle_es_show (vm);
  cradle_etree_show (vm);
}

/* The addresses: what the client set, then what VPP learned. */
void
cradle_l2_show_fdb (vlib_main_t *vm)
{
  cradle_l2_main_t *lm = &cradle_l2_main;
  vnet_main_t *vnm = vnet_get_main ();
  cradle_learned_t *le;
  l2fib_entry_key_t k;
  cradle_fdb_t *f;

  pool_foreach (f, lm->fdb)
    {
      cradle_bd_t *bd = pool_elt_at_index (lm->bds, f->bd);
      u8 *s;

      k.raw = f->key;
      s = format (0, "bridge domain %u: %U", bd->id, format_mac_address, k.fields.mac);
      if (f->remote != ~0)
	s = format (s, " at %U", format_l2_remote_key,
		    &pool_elt_at_index (lm->remotes, f->remote)->key);
      else if (f->group != ~0)
	s = format (s, " at %U", format_cradle_es_group, f->group);
      else
	s = format (s, " set at %U", format_vnet_sw_if_index_name, vnm,
		    pool_elt_at_index (cradle_l3_main.ports, f->port)->sw_if_index);
      if (f->is_leaf)
	s = format (s, ", of a leaf");
      if (f->is_flood)
	s = format (s, ", which names it for the flooded frames");
      else if (f->sw_if_index == ~0)
	s = format (s, ", not in VPP");
      vlib_cli_output (vm, "%v", s);
      vec_free (s);
    }

  pool_foreach (le, lm->learned)
    {
      k.raw = le->key;
      vlib_cli_output (vm, "bridge domain %u: %U learned at %U", le->bd_id, format_mac_address,
		       k.fields.mac, format_vnet_sw_if_index_name, vnm, le->sw_if_index);
    }
}

/*
 * Flush and resync
 */

int
cradle_l2_is_empty (void)
{
  cradle_l2_main_t *lm = &cradle_l2_main;

  return pool_elts (lm->bds) == 0 && !lm->has_vtep_source[FIB_PROTOCOL_IP4] &&
	 !lm->has_vtep_source[FIB_PROTOCOL_IP6] && cradle_es_is_empty () &&
	 cradle_etree_is_empty ();
}

void
cradle_l2_flush (vlib_main_t *vm)
{
  cradle_l2_main_t *lm = &cradle_l2_main;
  cradle_l2_remote_t *rem;
  cradle_l2_peer_t *peer;
  u32 *unused = 0, *i;
  cradle_fdb_t *f;
  cradle_bd_t *bd;

  pool_foreach (f, lm->fdb)
    l2_fdb_uninstall (pool_elt_at_index (lm->bds, f->bd), f);
  pool_free (lm->fdb);
  hash_free (lm->fdb_by_key);

  /* the segments and their groups, which let go of everything at once */
  cradle_es_flush (vm);
  /* and what is said of leaves: the remotes below go, and the bridge
     domains are told */
  cradle_etree_flush (vm);
  pool_foreach (bd, lm->bds)
    l2_bd_leaf_rx_update (vm, bd);

  pool_foreach (rem, lm->remotes)
    {
      rem->n_holds = 0;
      l2_remote_unrealize (vm, rem);
      cradle_l2_hash_unset (&lm->remote_by_key, &rem->key);
    }
  pool_free (lm->remotes);
  lm->n_es_slots = 0;

  pool_foreach (peer, lm->peers)
    cradle_l2_hash_unset (&lm->peer_by_addr, &peer->addr);
  pool_free (lm->peers);

  hash_free (lm->bd_id_by_vni);
  clib_memset (lm->has_vtep_source, 0, sizeof (lm->has_vtep_source));

  /* a bridge domain with ports stays until they have left it */
  pool_foreach (bd, lm->bds)
    {
      bd->n_remotes = bd->n_fdb = bd->n_members = bd->n_groups = bd->vni = 0;
      if (bd->n_ports == 0)
	vec_add1 (unused, bd - lm->bds);
    }

  vec_foreach (i, unused)
    cradle_l2_bd_put (vm, pool_elt_at_index (lm->bds, *i));
  vec_free (unused);
}

u32
cradle_l2_sweep (vlib_main_t *vm, u16 epoch)
{
  cradle_l2_main_t *lm = &cradle_l2_main;
  cradle_l2_remote_t *rem;
  fib_protocol_t fproto;
  u32 *stale = 0, *i;
  cradle_fdb_t *f;
  cradle_bd_t *bd;
  u32 n = 0;

  /* the addresses which were not set again */
  pool_foreach (f, lm->fdb)
    if (f->epoch != epoch)
      vec_add1 (stale, f - lm->fdb);

  vec_foreach (i, stale)
    {
      f = pool_elt_at_index (lm->fdb, *i);
      bd = pool_elt_at_index (lm->bds, f->bd);
      l2_fdb_free (vm, bd, f);
      cradle_l2_bd_put (vm, bd);
      n++;
    }

  /* the segments, and the routers of those the addresses are behind */
  cradle_es_sweep (vm, epoch);
  cradle_etree_sweep (vm, epoch);

  /* the slots */
  vec_reset_length (stale);
  pool_foreach (rem, lm->remotes)
    if (rem->is_slot && rem->slot_epoch != epoch)
      vec_add1 (stale, rem - lm->remotes);

  vec_foreach (i, stale)
    {
      rem = pool_elt_at_index (lm->remotes, *i);
      bd = cradle_l2_bd_find (rem->key.bd_id);
      rem->is_slot = 0;
      l2_remote_set_flood (vm, bd, rem);
      l2_remote_put (vm, bd, rem);
      cradle_l2_bd_put (vm, bd);
    }

  /* the VNIs, and the ports which were named */
  vec_reset_length (stale);
  pool_foreach (bd, lm->bds)
    if ((bd->vni && bd->vni_epoch != epoch) || (bd->n_members && bd->members_epoch != epoch))
      vec_add1 (stale, bd - lm->bds);

  vec_foreach (i, stale)
    {
      bd = pool_elt_at_index (lm->bds, *i);
      if (bd->n_members && bd->members_epoch != epoch)
	bd->n_members = 0;
      if (bd->vni && bd->vni_epoch != epoch)
	l2_vni_unbind (vm, bd);
      else
	cradle_l2_bd_put (vm, bd);
    }
  vec_free (stale);

  /* the address of this VTEP */
  FOR_EACH_FIB_IP_PROTOCOL (fproto)
  if (lm->has_vtep_source[fproto] && lm->vtep_source_epoch[fproto] != epoch)
    {
      lm->has_vtep_source[fproto] = 0;
      l2_remotes_update (vm, 0, fproto == FIB_PROTOCOL_IP6);
      cradle_irb_source_changed (vm, fproto == FIB_PROTOCOL_IP6);
      cradle_xc_source_changed (vm, fproto == FIB_PROTOCOL_IP6);
    }

  return n;
}

void
cradle_l2_epoch_restart (void)
{
  cradle_l2_main_t *lm = &cradle_l2_main;
  cradle_l2_remote_t *rem;
  cradle_fdb_t *f;
  cradle_bd_t *bd;

  pool_foreach (f, lm->fdb)
    f->epoch = 0;
  pool_foreach (rem, lm->remotes)
    rem->slot_epoch = 0;
  pool_foreach (bd, lm->bds)
    bd->vni_epoch = bd->members_epoch = 0;
  clib_memset (lm->vtep_source_epoch, 0, sizeof (lm->vtep_source_epoch));
  cradle_es_epoch_restart ();
  cradle_etree_epoch_restart ();
}

/*
 * Start
 */

void
cradle_l2_start (vlib_main_t *vm)
{
  cradle_l2_main_t *lm = &cradle_l2_main;

  lm->remote_by_key = hash_create_mem (0, sizeof (cradle_l2_remote_key_t), sizeof (uword));
  lm->peer_by_addr = hash_create_mem (0, sizeof (ip46_address_t), sizeof (uword));

  /* looked up, not linked, as linux-cp is: the plugin loads without it */
  lm->vxlan_add_del_tunnel =
    vlib_get_plugin_symbol ("vxlan_plugin.so", "vnet_vxlan_add_del_tunnel");
  if (lm->vxlan_add_del_tunnel == 0)
    log_notice ("the vxlan plugin is not loaded: calls which name a VNI or a VTEP are refused");
}

clib_error_t *
cradle_l2_set_mac_age (u32 minutes)
{
  if (minutes > 255)
    return clib_error_return (0, "l2-mac-age %u is more than 255 minutes", minutes);

  cradle_l2_main.mac_age = minutes;
  return 0;
}

static clib_error_t *
cradle_l2_init (vlib_main_t *vm)
{
  cradle_l2_main.mac_age = CRADLE_L2_MAC_AGE;
  return 0;
}

VLIB_INIT_FUNCTION (cradle_l2_init);
