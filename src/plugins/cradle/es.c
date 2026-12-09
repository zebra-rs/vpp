/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Kunihiro Ishiguro
 */

/*
 * EVPN multihoming: the Ethernet segments (RFC 7432, RFC 8365).
 *
 * A segment is a device which is attached to several routers, and has an
 * identifier which all of them know it by. The client elects the designated
 * forwarder, knows the other routers and their addresses, and says here
 * what follows from that for the frames:
 *
 *  - SetEthernetSegment: which ports of this router are of the segment,
 *  - SetEsRole: where this router is not the designated forwarder of the
 *    segment, in which bridge domain,
 *  - SetEsPeers: the addresses of the other routers of the segment,
 *  - SetEsNhg and an address which AddFdbRemote puts behind a segment: the
 *    routers of a segment which this router may not be of at all, as where
 *    what is for an address behind the segment is sent.
 *
 * The port of a segment
 *
 * It is an interface of its bridge domain as any port is: VPP learns on it
 * and sends to it what is for an address behind it. What changes is the
 * flooded frames. The port is taken out of the flood list, and a relay is
 * put in for it, see relay.h, which sends on to the port:
 *
 *  - nothing which is from the segment itself: from another port of it, or
 *    from another router which named the segment with the frame;
 *  - nothing which another router of the segment sent over: that router gave
 *    the frame to the segment, or got it from there (RFC 8365 8.3.1);
 *  - where this router is not the designated forwarder: nothing which any
 *    router sent over. What a port of this router sent goes on if the
 *    routers cannot name the segment a frame is from, which is so if the
 *    segment has no label: the designated forwarder then drops what this
 *    router sends over, as it cannot tell it from what the segment sent,
 *    so this router is the only one which can give it to the segment. With
 *    a label, nothing goes on: the designated forwarder gets the frame and
 *    is the one which gives it to the segment (RFC 7432 8.5).
 *
 * With single-active redundancy the port of a router which is not the
 * designated forwarder passes nothing at all: VPP has a bit for a port which
 * the spanning tree blocks, which is what such a port is, and what comes in
 * at it is dropped where a frame which nothing forwards is.
 *
 * The routers of a segment
 *
 * An address behind a segment is behind each router of it, and each flow
 * takes one: such an address is behind a relay in the L2 FIB, which has the
 * tunnels of the routers as its members. With single-active redundancy the
 * first router gets everything and the others are what is there when it
 * goes. While no router is named, or none has a tunnel, the addresses are
 * not in the L2 FIB, and what is for them is flooded.
 */

#include <cradle/cradle.h>
#include <cradle/es.h>
#include <cradle/relay.h>
#include <vnet/l2/l2_input.h>
#include <vnet/l2/l2_output.h>

#include <cradle/mpls_dpo.h>

cradle_es_main_t cradle_es_main;

static u16
es_epoch (void)
{
  return cradle_l3_main.epoch;
}

u8 *
format_cradle_esi (u8 *s, va_list *args)
{
  const u8 *esi = va_arg (*args, u8 *);

  for (int i = 0; i < CRADLE_ESI_LEN; i++)
    s = format (s, "%s%02x", i ? ":" : "", esi[i]);
  return s;
}

/*
 * The ports
 */

static cradle_es_port_t *
es_port_state (u32 port_index)
{
  cradle_es_main_t *em = &cradle_es_main;
  static const cradle_es_port_t none = { .relay = ~0, .segment = ~0, .rx = ~0 };

  vec_validate_init_empty (em->ports, port_index, none);
  return &em->ports[port_index];
}

static cradle_es_role_t *
es_role_find (cradle_es_t *seg, u32 bd_id)
{
  cradle_es_role_t *role;

  vec_foreach (role, seg->roles)
    if (role->bd_id == bd_id)
      return role;
  return 0;
}

/* Whether the port forwards what comes in at it and sends what it is given.
   What was learned on a port which does neither is forgotten. */
static void
es_port_block (vlib_main_t *vm, u32 sw_if_index, int is_blocked)
{
  /* what an interface of a bridge domain has */
  const u32 feats = L2INPUT_FEAT_FWD | L2INPUT_FEAT_UU_FLOOD | L2INPUT_FEAT_UU_FWD |
		    L2INPUT_FEAT_FLOOD | L2INPUT_FEAT_LEARN | L2INPUT_FEAT_ARP_UFWD |
		    L2INPUT_FEAT_ARP_TERM;

  vlib_worker_thread_barrier_sync (vm);
  l2input_intf_bitmap_enable (sw_if_index, feats, !is_blocked);
  l2output_intf_bitmap_enable (sw_if_index, L2OUTPUT_FEAT_STP_BLOCKED, is_blocked);
  vlib_worker_thread_barrier_release (vm);

  if (is_blocked)
    l2fib_flush_int_mac (vm, sw_if_index);
}

/* The port needs the interface of its segment and bridge domain for the
   label no more. */
static void
es_port_rx_put (vlib_main_t *vm, cradle_es_port_t *ep)
{
  cradle_es_main_t *em = &cradle_es_main;
  cradle_es_rx_t *rx;

  if (ep->rx == ~0)
    return;

  rx = pool_elt_at_index (em->rxs, ep->rx);
  ep->rx = ~0;
  if (--rx->n_ports)
    return;

  cradle_mpls_l2_set (vm, rx->bd_index, rx->label, ~0);
  cradle_relay_del (vm, rx->relay);
  pool_put (em->rxs, rx);
}

/* The frames which come with the label of the segment come in at an
   interface which says so. A relay is that interface: it is one of the
   bridge domain, among those of the other routers, and drops what it is
   sent, which is nothing. */
static void
es_port_rx_update (vlib_main_t *vm, cradle_es_port_t *ep, cradle_es_t *seg)
{
  cradle_es_main_t *em = &cradle_es_main;
  cradle_origin_t origin = { .flags = CRADLE_ORIGIN_F_CORE, .segment = ep->segment + 1 };
  cradle_es_rx_t *rx = ep->rx != ~0 ? pool_elt_at_index (em->rxs, ep->rx) : 0;
  cradle_relay_t *r;
  int rv;

  if (rx && rx->label == seg->esi_label)
    return;

  es_port_rx_put (vm, ep);
  if (seg->esi_label == 0)
    return;

  pool_foreach (rx, em->rxs)
    if (rx->bd_index == ep->bd_index && rx->segment == ep->segment && rx->label == seg->esi_label)
      {
	rx->n_ports++;
	ep->rx = rx - em->rxs;
	return;
      }

  pool_get_zero (em->rxs, rx);
  if ((rv =
	 cradle_relay_add (vm, ep->bd_index, CRADLE_L2_REMOTE_SHG, 0 /* is_flooded */, &rx->relay)))
    {
      log_err ("segment %U: VPP did not make the interface for the frames of label %u, error %d",
	       format_cradle_esi, seg->esi, seg->esi_label, rv);
      em->n_errors++;
      pool_put (em->rxs, rx);
      return;
    }

  rx->bd_index = ep->bd_index;
  rx->segment = ep->segment;
  rx->label = seg->esi_label;
  rx->n_ports = 1;
  ep->rx = rx - em->rxs;

  cradle_relay_change_begin (vm);
  r = cradle_relay_get (rx->relay);
  r->flags = CRADLE_RELAY_F_DROP;
  cradle_relay_change_end (vm);

  cradle_origin_set (vm, r->sw_if_index, &origin);
  cradle_mpls_l2_set (vm, rx->bd_index, rx->label, r->sw_if_index);
}

/* The port is one of no segment again. Its interface is touched only if it
   is still the one of the port. */
static void
es_port_ungate (vlib_main_t *vm, cradle_port_t *port, cradle_es_port_t *ep, int is_valid)
{
  cradle_es_main_t *em = &cradle_es_main;

  if (ep->relay == ~0)
    return;

  es_port_rx_put (vm, ep);
  cradle_relay_del (vm, ep->relay);
  ep->relay = ~0;
  ep->segment = ~0;

  if (is_valid)
    {
      if (ep->is_blocked)
	es_port_block (vm, port->sw_if_index, 0);
      cradle_l2_member_set_flood (vm, ep->bd_index, port->sw_if_index, 0, VNET_FLOOD_CLASS_NORMAL);
      cradle_l2_port_origin_update (vm, port);
    }

  ep->is_blocked = 0;
  em->n_gates--;
}

u32
cradle_es_port_segment (const cradle_port_t *port)
{
  cradle_es_main_t *em = &cradle_es_main;
  u32 port_index = port - cradle_l3_main.ports;

  return port_index < vec_len (em->ports) ? em->ports[port_index].segment : ~0;
}

/* What the port is of has changed, or what its segment is: the port gets
   the relay and the rules which follow, or loses them. */
static void
es_port_update (vlib_main_t *vm, cradle_port_t *port)
{
  cradle_es_main_t *em = &cradle_es_main;
  cradle_es_port_t *ep = es_port_state (port - cradle_l3_main.ports);
  uword *p = hash_get_mem (em->segment_by_port, port->name);
  cradle_es_t *seg = p ? pool_elt_at_index (em->segments, p[0]) : 0;
  cradle_bd_t *bd = port->is_l2 ? cradle_l2_bd_find (port->bd_id) : 0;
  cradle_es_role_t *role;
  cradle_relay_t *r;
  int is_blocked;
  u32 *peer;
  u8 flags;

  if (seg == 0 || bd == 0)
    {
      es_port_ungate (vm, port, ep, port->is_l2);
      return;
    }

  /* a port which changes its bridge domain leaves the old one first */
  ASSERT (ep->relay == ~0 || ep->bd_index == bd->bd_index);

  if (ep->relay == ~0)
    {
      int rv = cradle_relay_add (vm, bd->bd_index, 0 /* shg */, 1 /* is_flooded */, &ep->relay);

      if (rv)
	{
	  log_err ("port %s of segment %U: VPP did not make the relay, error %d", port->name,
		   format_cradle_esi, seg->esi, rv);
	  em->n_errors++;
	  ep->relay = ~0;
	  return;
	}
      ep->bd_index = bd->bd_index;
      em->n_gates++;
      cradle_l2_member_set_flood (vm, bd->bd_index, port->sw_if_index, 0,
				  VNET_FLOOD_CLASS_NO_FLOOD);
    }

  ep->segment = seg - em->segments;
  role = es_role_find (seg, port->bd_id);
  is_blocked = role && role->is_single_active;

  flags = 0;
  if (role)
    flags = is_blocked || seg->esi_label ? CRADLE_RELAY_F_DROP : CRADLE_RELAY_F_NOT_CORE;

  cradle_relay_change_begin (vm);
  r = cradle_relay_get (ep->relay);
  r->target = port->sw_if_index;
  r->flags = flags;
  clib_bitmap_zero (r->not_segments);
  r->not_segments = clib_bitmap_set (r->not_segments, ep->segment + 1, 1);
  clib_bitmap_zero (r->not_peers);
  vec_foreach (peer, seg->peers)
    r->not_peers = clib_bitmap_set (r->not_peers, *peer + 1, 1);
  cradle_relay_change_end (vm);

  cradle_l2_port_origin_update (vm, port);
  es_port_rx_update (vm, ep, seg);

  if (is_blocked != ep->is_blocked)
    {
      es_port_block (vm, port->sw_if_index, is_blocked);
      ep->is_blocked = is_blocked;
    }
}

static void
es_port_update_by_name (vlib_main_t *vm, const u8 *name)
{
  cradle_port_t *port = l3_port_find ((const char *) name);

  if (port)
    es_port_update (vm, port);
}

void
cradle_es_port_joined (vlib_main_t *vm, cradle_port_t *port)
{
  if (hash_elts (cradle_es_main.segment_by_port))
    es_port_update (vm, port);
}

void
cradle_es_port_leaves (vlib_main_t *vm, cradle_port_t *port, int is_valid)
{
  cradle_es_main_t *em = &cradle_es_main;
  u32 port_index = port - cradle_l3_main.ports;

  if (port_index < vec_len (em->ports))
    es_port_ungate (vm, port, &em->ports[port_index], is_valid);
}

/*
 * The segments
 */

static cradle_es_t *
es_find (const u8 *esi)
{
  cradle_es_main_t *em = &cradle_es_main;
  uword *p = hash_get_mem (em->segment_by_esi, esi);

  return p ? pool_elt_at_index (em->segments, p[0]) : 0;
}

/* The segment, which is made if it is not there. 0 with the error set if
   there are more segments than an origin can name. */
static cradle_es_t *
es_get (const u8 *esi, l3_err_t *e)
{
  cradle_es_main_t *em = &cradle_es_main;
  cradle_es_t *seg = es_find (esi);

  if (seg)
    return seg;

  if (pool_elts (em->segments) >= 0xfffe)
    {
      l3_fail (e, CRADLE_STATUS_RESOURCE_EXHAUSTED, "there are %u Ethernet segments",
	       pool_elts (em->segments));
      return 0;
    }

  pool_get_zero (em->segments, seg);
  clib_memcpy (seg->esi, esi, CRADLE_ESI_LEN);
  cradle_l2_hash_set (&em->segment_by_esi, esi, CRADLE_ESI_LEN, seg - em->segments);
  return seg;
}

/* The segment goes if the client has said nothing which is still so. */
static void
es_put (cradle_es_t *seg)
{
  cradle_es_main_t *em = &cradle_es_main;

  if (seg->is_set || vec_len (seg->roles) || vec_len (seg->peers) || seg->n_holds)
    return;

  ASSERT (vec_len (seg->ports) == 0);
  vec_free (seg->ports);
  vec_free (seg->roles);
  vec_free (seg->peers);
  cradle_l2_hash_unset (&em->segment_by_esi, seg->esi);
  pool_put (em->segments, seg);
}

/* The ports of the segment are those which are named, in a vector of
   c-strings which becomes the segment's. A port which was of another
   segment is of this one now. The ports are not told. */
static void
es_set_ports (cradle_es_t *seg, u8 **names)
{
  cradle_es_main_t *em = &cradle_es_main;
  u8 **name;

  vec_foreach (name, seg->ports)
    {
      hash_unset_mem (em->segment_by_port, *name);
      vec_free (*name);
    }
  vec_free (seg->ports);

  vec_foreach (name, names)
    {
      uword *p = hash_get_mem (em->segment_by_port, *name);

      if (p)
	{
	  cradle_es_t *other = pool_elt_at_index (em->segments, p[0]);
	  u8 **o;

	  /* named twice */
	  if (other == seg)
	    {
	      vec_free (*name);
	      continue;
	    }

	  vec_foreach (o, other->ports)
	    if (!strcmp ((char *) *o, (char *) *name))
	      {
		hash_unset_mem (em->segment_by_port, *o);
		vec_free (*o);
		vec_delete (other->ports, 1, o - other->ports);
		break;
	      }
	}

      hash_set_mem (em->segment_by_port, *name, seg - em->segments);
      vec_add1 (seg->ports, *name);
    }
  vec_free (names);
}

/* The names of the ports of the segment, copied: for those which are told
   after the segment has changed. */
static u8 **
es_port_names (cradle_es_t *seg)
{
  u8 **names = 0, **name;

  vec_foreach (name, seg->ports)
    vec_add1 (names, vec_dup (*name));
  return names;
}

static void
es_ports_update (vlib_main_t *vm, u8 **names)
{
  u8 **name;

  vec_foreach (name, names)
    es_port_update_by_name (vm, *name);
}

static void
es_names_free (u8 **names)
{
  u8 **name;

  vec_foreach (name, names)
    vec_free (*name);
  vec_free (names);
}

static void
es_seg_ports_update (vlib_main_t *vm, cradle_es_t *seg)
{
  es_ports_update (vm, seg->ports);
}

int
cradle_es_hold (const u8 *esi, u32 *segment, l3_err_t *e)
{
  cradle_es_t *seg = es_get (esi, e);

  if (seg == 0)
    return -1;

  seg->n_holds++;
  *segment = seg - cradle_es_main.segments;
  return 0;
}

void
cradle_es_release (u32 segment)
{
  cradle_es_t *seg = pool_elt_at_index (cradle_es_main.segments, segment);

  seg->n_holds--;
  es_put (seg);
}

void
cradle_es_set (vlib_main_t *vm, cradle_req_t *r)
{
  cradle_es_main_t *em = &cradle_es_main;
  u8 **old, **names = 0;
  cradle_es_t *seg;
  l3_err_t e;

  if ((seg = es_get (r->set_es.esi, &e)) == 0)
    {
      em->n_errors++;
      cradle_req_fail (r, e.status, e.msg);
      return;
    }

  for (u32 i = 0; i < r->set_es.n_ports; i++)
    vec_add1 (names, format (0, "%s%c", r->set_es.ports[i], 0));

  old = es_port_names (seg);
  es_set_ports (seg, names);
  seg->esi_label = r->set_es.esi_label;
  seg->is_set = 1;
  seg->epoch = es_epoch ();
  em->n_sets++;

  /* those which are of it no more, then those which are */
  es_ports_update (vm, old);
  es_names_free (old);
  es_seg_ports_update (vm, seg);
}

static void es_group_set_remotes (vlib_main_t *vm, cradle_es_group_t *g, u32 *remotes);
static void es_group_put (vlib_main_t *vm, cradle_es_group_t *g);

/* The routers of the segment are named no more, in any bridge domain. */
static void
es_groups_clear (vlib_main_t *vm, const u8 *esi)
{
  cradle_es_main_t *em = &cradle_es_main;
  cradle_es_group_t *g;
  u32 *groups = 0, *i;

  pool_foreach (g, em->groups)
    if (!clib_memcmp (g->key.esi, esi, CRADLE_ESI_LEN))
      vec_add1 (groups, g - em->groups);

  vec_foreach (i, groups)
    {
      cradle_bd_t *bd;

      g = pool_elt_at_index (em->groups, *i);
      bd = cradle_l2_bd_find (g->key.bd_id);
      es_group_set_remotes (vm, g, 0);
      es_group_put (vm, g);
      cradle_l2_bd_put (vm, bd);
    }
  vec_free (groups);
}

/* Everything the client said of the segment is no longer so. A segment
   which was not set is not an error, and its routers may have been named
   and nothing else. */
void
cradle_es_del (vlib_main_t *vm, cradle_req_t *r)
{
  cradle_es_main_t *em = &cradle_es_main;
  cradle_es_t *seg = es_find (r->del_es.esi);

  es_groups_clear (vm, r->del_es.esi);

  if (seg)
    {
      u8 **old = es_port_names (seg);
      u32 *peer;

      es_set_ports (seg, 0);
      vec_foreach (peer, seg->peers)
	cradle_l2_peer_put (*peer);
      vec_free (seg->peers);
      vec_free (seg->roles);
      seg->esi_label = 0;
      seg->is_set = 0;

      es_ports_update (vm, old);
      es_names_free (old);
      es_put (seg);
      em->n_dels++;
    }
}

void
cradle_es_set_role (vlib_main_t *vm, cradle_req_t *r)
{
  cradle_es_main_t *em = &cradle_es_main;
  cradle_es_role_t *role;
  cradle_es_t *seg;
  l3_err_t e;

  if ((seg = es_get (r->set_es_role.esi, &e)) == 0)
    {
      em->n_errors++;
      cradle_req_fail (r, e.status, e.msg);
      return;
    }

  role = es_role_find (seg, r->set_es_role.bd);
  if (r->set_es_role.is_df)
    {
      if (role)
	vec_delete (seg->roles, 1, role - seg->roles);
    }
  else
    {
      if (role == 0)
	{
	  vec_add2 (seg->roles, role, 1);
	  role->bd_id = r->set_es_role.bd;
	}
      role->is_single_active = r->set_es_role.is_single_active;
      role->epoch = es_epoch ();
    }
  em->n_roles++;

  es_seg_ports_update (vm, seg);
  es_put (seg);
}

void
cradle_es_set_peers (vlib_main_t *vm, cradle_req_t *r)
{
  cradle_es_main_t *em = &cradle_es_main;
  u32 *old, *peers = 0, *peer;
  cradle_es_t *seg;
  l3_err_t e;

  if ((seg = es_get (r->set_es_peers.esi, &e)) == 0)
    {
      em->n_errors++;
      cradle_req_fail (r, e.status, e.msg);
      return;
    }

  for (u32 i = 0; i < r->set_es_peers.n_vteps; i++)
    {
      ip46_address_t addr;

      l3_mk_addr (&r->set_es_peers.vteps[i], &addr);
      vec_add1 (peers, cradle_l2_peer_get (&addr));
    }

  /* an address which stays is one of the new before it is none of the old */
  old = seg->peers;
  seg->peers = peers;
  vec_foreach (peer, old)
    cradle_l2_peer_put (*peer);
  vec_free (old);
  seg->peers_epoch = es_epoch ();
  em->n_peers++;

  es_seg_ports_update (vm, seg);
  es_put (seg);
}

/*
 * The routers of a segment
 */

static void
es_group_mk_key (u32 bd_id, const u8 *esi, cradle_es_group_key_t *key)
{
  clib_memset (key, 0, sizeof (*key));
  key->bd_id = bd_id;
  clib_memcpy (key->esi, esi, CRADLE_ESI_LEN);
}

static cradle_es_group_t *
es_group_find (u32 bd_id, const u8 *esi)
{
  cradle_es_main_t *em = &cradle_es_main;
  cradle_es_group_key_t key;
  uword *p;

  es_group_mk_key (bd_id, esi, &key);
  p = hash_get_mem (em->group_by_key, &key);
  return p ? pool_elt_at_index (em->groups, p[0]) : 0;
}

static cradle_es_group_t *
es_group_get (cradle_bd_t *bd, const u8 *esi)
{
  cradle_es_main_t *em = &cradle_es_main;
  cradle_es_group_t *g = es_group_find (bd->id, esi);

  if (g)
    return g;

  pool_get_zero (em->groups, g);
  es_group_mk_key (bd->id, esi, &g->key);
  g->relay = ~0;
  cradle_l2_hash_set (&em->group_by_key, &g->key, sizeof (g->key), g - em->groups);
  bd->n_groups++;
  return g;
}

/* The group goes if no address is behind it and the client names no router
   for it. Its bridge domain is the caller's to put. */
static void
es_group_put (vlib_main_t *vm, cradle_es_group_t *g)
{
  cradle_es_main_t *em = &cradle_es_main;
  cradle_bd_t *bd;

  if (g->n_fdb || vec_len (g->remotes))
    return;

  if (g->relay != ~0)
    cradle_relay_del (vm, g->relay);
  if ((bd = cradle_l2_bd_find (g->key.bd_id)))
    bd->n_groups--;
  vec_free (g->remotes);
  cradle_l2_hash_unset (&em->group_by_key, &g->key);
  pool_put (em->groups, g);
}

/* What the relay of the group sends to follows what the group has: the
   tunnels of its remotes which have one. The addresses behind the group
   are told when the group gets its first tunnel or loses its last. */
static void
es_group_refresh (vlib_main_t *vm, cradle_es_group_t *g)
{
  cradle_es_main_t *em = &cradle_es_main;
  u32 group = g - em->groups;
  u32 *members = 0, *ri;
  cradle_relay_t *r;
  u32 n, was;

  vec_foreach (ri, g->remotes)
    {
      u32 sw_if_index = pool_elt_at_index (cradle_l2_main.remotes, *ri)->sw_if_index;

      if (sw_if_index != ~0)
	vec_add1 (members, sw_if_index);
    }
  n = vec_len (members);

  /* the addresses leave the L2 FIB before what they are behind changes */
  if (n == 0 && g->n_usable)
    {
      g->n_usable = 0;
      cradle_l2_group_changed (vm, group);
    }

  if (n && g->relay == ~0)
    {
      cradle_bd_t *bd = cradle_l2_bd_find (g->key.bd_id);
      int rv =
	cradle_relay_add (vm, bd->bd_index, CRADLE_L2_REMOTE_SHG, 0 /* is_flooded */, &g->relay);

      if (rv)
	{
	  log_err ("bridge domain %u, segment %U: VPP did not make the relay, error %d",
		   g->key.bd_id, format_cradle_esi, g->key.esi, rv);
	  em->n_errors++;
	  g->relay = ~0;
	  vec_free (members);
	  return;
	}
    }

  if (g->relay == ~0)
    return;

  if (vec_len (g->remotes) == 0)
    {
      cradle_relay_del (vm, g->relay);
      g->relay = ~0;
      vec_free (members);
      return;
    }

  cradle_relay_change_begin (vm);
  r = cradle_relay_get (g->relay);
  vec_free (r->members);
  r->members = members;
  r->flags = g->is_single_active ? CRADLE_RELAY_F_FIRST : 0;
  cradle_relay_change_end (vm);

  was = g->n_usable;
  g->n_usable = n;
  if (n && was == 0)
    cradle_l2_group_changed (vm, group);
}

/* The remotes of the group are those of the vector, which becomes the
   group's and holds each of them. */
static void
es_group_set_remotes (vlib_main_t *vm, cradle_es_group_t *g, u32 *remotes)
{
  u32 *old = g->remotes, *ri;

  g->remotes = remotes;
  es_group_refresh (vm, g);

  vec_foreach (ri, old)
    cradle_l2_remote_release (vm, *ri);
  vec_free (old);
}

void
cradle_es_set_nhg (vlib_main_t *vm, cradle_req_t *r)
{
  cradle_es_main_t *em = &cradle_es_main;
  u32 *remotes = 0, *ri;
  cradle_es_group_t *g;
  cradle_bd_t *bd;
  l3_err_t e;

  if (r->set_es_nhg.n_members == 0)
    {
      if ((g = es_group_find (r->set_es_nhg.bd, r->set_es_nhg.esi)))
	{
	  bd = cradle_l2_bd_find (g->key.bd_id);
	  es_group_set_remotes (vm, g, 0);
	  es_group_put (vm, g);
	  cradle_l2_bd_put (vm, bd);
	}
      em->n_nhgs++;
      return;
    }

  if ((bd = cradle_l2_bd_get (vm, r->set_es_nhg.bd, &e)) == 0)
    {
      em->n_errors++;
      cradle_req_fail (r, e.status, e.msg);
      return;
    }

  /* The group is there before its remotes are held: the bridge domain is
     then one which has something in it. */
  g = es_group_get (bd, r->set_es_nhg.esi);

  for (u32 i = 0; i < r->set_es_nhg.n_members; i++)
    {
      u32 remote;

      if (cradle_l2_remote_hold (vm, bd, &r->set_es_nhg.members[i], &remote, &e) < 0)
	{
	  /* the group stays as it was */
	  vec_foreach (ri, remotes)
	    cradle_l2_remote_release (vm, *ri);
	  vec_free (remotes);
	  es_group_put (vm, g);
	  cradle_l2_bd_put (vm, bd);
	  em->n_errors++;
	  cradle_req_fail (r, e.status, e.msg);
	  return;
	}
      vec_add1 (remotes, remote);
    }

  g->is_single_active = r->set_es_nhg.is_single_active;
  g->epoch = es_epoch ();
  es_group_set_remotes (vm, g, remotes);
  em->n_nhgs++;
}

int
cradle_es_group_get (vlib_main_t *vm, cradle_bd_t *bd, const u8 *esi, u32 *group, l3_err_t *e)
{
  cradle_es_group_t *g = es_group_get (bd, esi);

  g->n_fdb++;
  *group = g - cradle_es_main.groups;
  return 0;
}

void
cradle_es_group_put (vlib_main_t *vm, u32 group)
{
  cradle_es_group_t *g = pool_elt_at_index (cradle_es_main.groups, group);

  g->n_fdb--;
  es_group_put (vm, g);
}

int
cradle_es_group_is (u32 group, u32 bd_id, const u8 *esi)
{
  cradle_es_group_t *g = pool_elt_at_index (cradle_es_main.groups, group);

  return g->key.bd_id == bd_id && !clib_memcmp (g->key.esi, esi, CRADLE_ESI_LEN);
}

u32
cradle_es_group_sw_if_index (u32 group)
{
  cradle_es_group_t *g = pool_elt_at_index (cradle_es_main.groups, group);

  return g->n_usable ? cradle_relay_get (g->relay)->sw_if_index : ~0;
}

void
cradle_es_remote_changed (vlib_main_t *vm, u32 remote)
{
  cradle_es_main_t *em = &cradle_es_main;
  cradle_es_group_t *g;

  pool_foreach (g, em->groups)
    if (vec_search (g->remotes, remote) != ~0)
      es_group_refresh (vm, g);
}

u8 *
format_cradle_es_group (u8 *s, va_list *args)
{
  u32 group = va_arg (*args, u32);
  cradle_es_group_t *g = pool_elt_at_index (cradle_es_main.groups, group);

  return format (s, "segment %U", format_cradle_esi, g->key.esi);
}

/*
 * Flush and resync
 */

int
cradle_es_is_empty (void)
{
  cradle_es_main_t *em = &cradle_es_main;

  return pool_elts (em->segments) == 0 && pool_elts (em->groups) == 0;
}

/* Everything goes. The remotes and the peers are not let go of one by one:
   l2.c, which calls this, frees all of them after it. */
void
cradle_es_flush (vlib_main_t *vm)
{
  cradle_es_main_t *em = &cradle_es_main;
  cradle_es_group_t *g;
  cradle_es_port_t *ep;
  cradle_es_t *seg;
  u8 **name;

  vec_foreach (ep, em->ports)
    if (ep->relay != ~0)
      {
	cradle_port_t *port = pool_elt_at_index (cradle_l3_main.ports, ep - em->ports);

	es_port_ungate (vm, port, ep, port->is_l2);
      }

  pool_foreach (g, em->groups)
    {
      if (g->relay != ~0)
	cradle_relay_del (vm, g->relay);
      vec_free (g->remotes);
      cradle_l2_hash_unset (&em->group_by_key, &g->key);
    }
  pool_free (em->groups);

  pool_foreach (seg, em->segments)
    {
      vec_foreach (name, seg->ports)
	{
	  hash_unset_mem (em->segment_by_port, *name);
	  vec_free (*name);
	}
      vec_free (seg->ports);
      vec_free (seg->roles);
      vec_free (seg->peers);
      cradle_l2_hash_unset (&em->segment_by_esi, seg->esi);
    }
  pool_free (em->segments);
  ASSERT (pool_elts (em->rxs) == 0);
  pool_free (em->rxs);
}

/* What was not said again in the epoch is no longer so. */
void
cradle_es_sweep (vlib_main_t *vm, u16 epoch)
{
  cradle_es_main_t *em = &cradle_es_main;
  cradle_es_group_t *g;
  u32 *stale = 0, *i;
  cradle_es_t *seg;

  pool_foreach (seg, em->segments)
    vec_add1 (stale, seg - em->segments);

  vec_foreach (i, stale)
    {
      u8 **old = 0;
      u32 *peer;
      int j;

      seg = pool_elt_at_index (em->segments, *i);

      if (seg->is_set && seg->epoch != epoch)
	{
	  old = es_port_names (seg);
	  es_set_ports (seg, 0);
	  seg->esi_label = 0;
	  seg->is_set = 0;
	}

      if (vec_len (seg->peers) && seg->peers_epoch != epoch)
	{
	  vec_foreach (peer, seg->peers)
	    cradle_l2_peer_put (*peer);
	  vec_free (seg->peers);
	}

      for (j = vec_len (seg->roles) - 1; j >= 0; j--)
	if (seg->roles[j].epoch != epoch)
	  vec_delete (seg->roles, 1, j);

      es_ports_update (vm, old);
      es_names_free (old);
      es_seg_ports_update (vm, seg);
      es_put (seg);
    }

  vec_reset_length (stale);
  pool_foreach (g, em->groups)
    if (vec_len (g->remotes) && g->epoch != epoch)
      vec_add1 (stale, g - em->groups);

  vec_foreach (i, stale)
    {
      cradle_bd_t *bd;

      g = pool_elt_at_index (em->groups, *i);
      bd = cradle_l2_bd_find (g->key.bd_id);
      es_group_set_remotes (vm, g, 0);
      es_group_put (vm, g);
      cradle_l2_bd_put (vm, bd);
    }
  vec_free (stale);
}

void
cradle_es_epoch_restart (void)
{
  cradle_es_main_t *em = &cradle_es_main;
  cradle_es_role_t *role;
  cradle_es_group_t *g;
  cradle_es_t *seg;

  pool_foreach (seg, em->segments)
    {
      seg->epoch = seg->peers_epoch = 0;
      vec_foreach (role, seg->roles)
	role->epoch = 0;
    }
  pool_foreach (g, em->groups)
    g->epoch = 0;
}

int
cradle_es_add_stats (cradle_req_t *r)
{
  cradle_es_main_t *em = &cradle_es_main;
  struct
  {
    char *name;
    u64 value;
  } stats[] = {
    { "es_segments", pool_elts (em->segments) },
    { "es_ports", em->n_gates },
    { "es_groups", pool_elts (em->groups) },
    { "es_sets", em->n_sets },
    { "es_dels", em->n_dels },
    { "es_roles", em->n_roles },
    { "es_peers", em->n_peers },
    { "es_nhgs", em->n_nhgs },
    { "es_errors", em->n_errors },
  };

  for (int i = 0; i < ARRAY_LEN (stats); i++)
    if (cradle_req_add_stat (r, stats[i].name, stats[i].value) < 0)
      return -1;

  return 0;
}

void
cradle_es_show (vlib_main_t *vm)
{
  cradle_es_main_t *em = &cradle_es_main;
  vnet_main_t *vnm = vnet_get_main ();
  cradle_es_role_t *role;
  cradle_es_group_t *g;
  cradle_es_t *seg;
  u32 *peer, *ri;
  u8 **name;

  pool_foreach (seg, em->segments)
    {
      u8 *s = format (0, "segment %U: index %u", format_cradle_esi, seg->esi, seg - em->segments);

      if (seg->esi_label)
	s = format (s, ", label %u", seg->esi_label);
      if (!seg->is_set)
	s = format (s, ", not set");
      if (seg->n_holds)
	s = format (s, ", %u slots", seg->n_holds);
      vec_foreach (name, seg->ports)
	{
	  cradle_port_t *port = l3_port_find ((char *) *name);
	  cradle_es_port_t *ep = port ? es_port_state (port - cradle_l3_main.ports) : 0;

	  s = format (s, "%s %s", name == seg->ports ? ", ports" : "", *name);
	  if (ep && ep->relay != ~0)
	    {
	      s = format (s, " (%U%s", format_vnet_sw_if_index_name, vnm,
			  cradle_relay_get (ep->relay)->sw_if_index,
			  ep->is_blocked ? ", blocked" : "");
	      if (ep->rx != ~0)
		s = format (
		  s, ", the label at %U", format_vnet_sw_if_index_name, vnm,
		  cradle_relay_get (pool_elt_at_index (em->rxs, ep->rx)->relay)->sw_if_index);
	      s = format (s, ")");
	    }
	}
      vec_foreach (peer, seg->peers)
	s = format (s, "%s %U (%u)", peer == seg->peers ? ", peers" : "", format_ip46_address,
		    &pool_elt_at_index (cradle_l2_main.peers, *peer)->addr, IP46_TYPE_ANY, *peer);
      vlib_cli_output (vm, "%v", s);
      vec_free (s);

      vec_foreach (role, seg->roles)
	vlib_cli_output (vm, "  bridge domain %u: not the designated forwarder%s", role->bd_id,
			 role->is_single_active ? ", single-active" : "");
    }

  pool_foreach (g, em->groups)
    {
      u8 *s = format (0, "bridge domain %u, the routers of segment %U:", g->key.bd_id,
		      format_cradle_esi, g->key.esi);

      vec_foreach (ri, g->remotes)
	s = format (s, "%s %U", ri == g->remotes ? "" : ",", format_cradle_l2_remote, *ri);
      if (vec_len (g->remotes) == 0)
	s = format (s, " none");
      if (g->is_single_active)
	s = format (s, ", single-active");
      if (g->relay != ~0)
	s = format (s, ", %U", format_vnet_sw_if_index_name, vnm,
		    cradle_relay_get (g->relay)->sw_if_index);
      s = format (s, ", %u with a tunnel, %u addresses", g->n_usable, g->n_fdb);
      vlib_cli_output (vm, "%v", s);
      vec_free (s);
    }
}

static clib_error_t *
cradle_es_init (vlib_main_t *vm)
{
  cradle_es_main_t *em = &cradle_es_main;

  em->segment_by_esi = hash_create_mem (0, CRADLE_ESI_LEN, sizeof (uword));
  em->segment_by_port = hash_create_string (0, sizeof (uword));
  em->group_by_key = hash_create_mem (0, sizeof (cradle_es_group_key_t), sizeof (uword));
  return 0;
}

VLIB_INIT_FUNCTION (cradle_es_init);
