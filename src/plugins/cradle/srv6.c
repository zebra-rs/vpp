/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Kunihiro Ishiguro
 */

/*
 * The SRv6 calls of the contract, executed by the main thread.
 *
 * VPP has SRv6 of its own, and the plugin drives that:
 *
 *  - A local SID of the contract is a local SID of VPP, with the behaviour of
 *    VPP which does the same. One behaviour VPP does not have: End.DT46, the
 *    SID of a VRF whichever family the packet in it is of. It is a behaviour
 *    of this plugin, registered with the SRv6 of VPP as its plugins are; the
 *    node the packets go through is in srv6_node.c.
 *
 *  - A nexthop with segments is an SR policy of VPP. A policy is named by an
 *    address, its binding SID, and VPP steers a prefix into a policy with a
 *    route through that address in a table kept for it. The plugin does the
 *    same with tables of its own, so that such a route is a route of the
 *    plugin like any other: it has paths, several of them make a group, and
 *    it goes with a flush or at the end of a resync. The address is the id
 *    of the nexthop under a prefix which nothing else uses.
 *
 * VPP sends a packet with segments by the route to the first of them. The
 * gateway and the interface of such a nexthop are not used.
 */

#include <cradle/cradle.h>
#include <cradle/srv6.h>

#include <vnet/fib/fib_table.h>

cradle_srv6_main_t cradle_srv6_main;

/* The prefix of the addresses of the nexthops with segments unless the
   startup config names another: a unique local one, "cradle" in its bytes. */
static const ip6_address_t srv6_bsid_prefix_default = {
  .as_u8 = { 0xfd, 0x63, 0x72, 0x61, 0x64, 0x6c, 0x65, 0x00 },
};

typedef struct
{
  ip6_address_t addr;
  u8 len;
  u8 pad[7];
} srv6_sid_key_t;

u8 *
format_cradle_srv6_behavior (u8 *s, va_list *args)
{
  u32 behavior = va_arg (*args, u32);
  static const char *const names[] = {
    [CRADLE_SRV6_BH_END] = "End",
    [CRADLE_SRV6_BH_END_X] = "End.X",
    [CRADLE_SRV6_BH_END_DT4] = "End.DT4",
    [CRADLE_SRV6_BH_END_DT6] = "End.DT6",
    [CRADLE_SRV6_BH_END_DT46] = "End.DT46",
    [CRADLE_SRV6_BH_END_B6] = "End.B6.Encaps",
    [CRADLE_SRV6_BH_UN] = "uN",
    [CRADLE_SRV6_BH_UA] = "uA",
    [CRADLE_SRV6_BH_UALIB] = "uA.lib",
    [CRADLE_SRV6_BH_END_DT2U] = "End.DT2U",
    [CRADLE_SRV6_BH_END_DT2M] = "End.DT2M",
    [CRADLE_SRV6_BH_END_M] = "End.M",
    [CRADLE_SRV6_BH_END_REP] = "End.Replace",
    [CRADLE_SRV6_BH_END_X_REP] = "End.X.Replace",
    [CRADLE_SRV6_BH_END_T] = "End.T",
    [CRADLE_SRV6_BH_END_DX4] = "End.DX4",
    [CRADLE_SRV6_BH_END_DX6] = "End.DX6",
    [CRADLE_SRV6_BH_END_DX2] = "End.DX2",
    [CRADLE_SRV6_BH_END_DX2V] = "End.DX2V",
    [CRADLE_SRV6_BH_END_REPLICATE] = "End.Replicate",
  };

  if (behavior < ARRAY_LEN (names) && names[behavior])
    return format (s, "%s", names[behavior]);
  return format (s, "behaviour %u", behavior);
}

u8 *
format_cradle_sid (u8 *s, va_list *args)
{
  cradle_sid_t *sid = va_arg (*args, cradle_sid_t *);

  s = format (s, "%U/%u %U", format_ip6_address, &sid->addr, sid->len, format_cradle_srv6_behavior,
	      (u32) sid->behavior);
  if (sid->lb_bits)
    s = format (s, " block %u", sid->lb_bits);
  if (sid->has_table)
    s = format (s, " table %u", sid->table_id);
  if (sid->has_nh)
    s = format (s, " via %U", format_ip46_address, &sid->nh, IP46_TYPE_ANY);
  if (sid->oif_index && (sid->has_nh || sid->nexthop_id))
    s = format (s, " ifindex %u", sid->oif_index);
  if (sid->nexthop_id)
    s = format (s, " nexthop %u", sid->nexthop_id);
  if (sid->flavors & CRADLE_SRV6_FLAVOR_PSP)
    s = format (s, " psp");
  return s;
}

/*
 * End.DT46
 */

static int
srv6_dt46_creation (ip6_sr_localsid_t *ls)
{
  cradle_srv6_dt46_t *d = ls->plugin_mem;
  fib_protocol_t fproto;

  if (d == 0)
    return -1;

  FOR_EACH_FIB_IP_PROTOCOL (fproto)
  d->fib_index[fproto] = fib_table_find (fproto, d->table_id);

  if (d->fib_index[FIB_PROTOCOL_IP4] == ~0 || d->fib_index[FIB_PROTOCOL_IP6] == ~0)
    {
      /* VPP forgets the SID and with it this */
      clib_mem_free (d);
      ls->plugin_mem = 0;
      return -1;
    }

  return 0;
}

static int
srv6_dt46_removal (ip6_sr_localsid_t *ls)
{
  clib_mem_free (ls->plugin_mem);
  ls->plugin_mem = 0;
  return 0;
}

static cradle_srv6_dt46_t *
srv6_dt46_alloc (u32 table_id)
{
  cradle_srv6_dt46_t *d = clib_mem_alloc (sizeof (*d));

  clib_memset (d, 0, sizeof (*d));
  d->table_id = table_id;
  return d;
}

/* "show sr localsids" */
static u8 *
format_srv6_dt46 (u8 *s, va_list *args)
{
  cradle_srv6_dt46_t *d = va_arg (*args, void *);

  return format (s, "Table: %u", d->table_id);
}

/* "sr localsid address <address> behavior cradle.dt46 <table-id>": VPP has
   the SID then and the plugin does not, it is the operator's. The word is
   not end.dt46: VPP tries its own behaviours first and without looking for
   the end of the word, so that would be its end.dt4 with table 6. */
static uword
unformat_srv6_dt46 (unformat_input_t *input, va_list *args)
{
  void **plugin_mem_p = va_arg (*args, void **);
  u32 table_id;

  if (!unformat (input, "cradle.dt46 %u", &table_id))
    return 0;

  *plugin_mem_p = srv6_dt46_alloc (table_id);
  return 1;
}

/* A SID is locked by VPP's own table of them, not through its object. */
static void
srv6_dt46_dpo_lock (dpo_id_t *dpo)
{
}

static void
srv6_dt46_dpo_unlock (dpo_id_t *dpo)
{
}

static u8 *
format_srv6_dt46_dpo (u8 *s, va_list *args)
{
  index_t index = va_arg (*args, index_t);
  CLIB_UNUSED (u32 indent) = va_arg (*args, u32);
  ip6_sr_localsid_t *ls = pool_elt_at_index (sr_main.localsids, index);
  cradle_srv6_dt46_t *d = ls->plugin_mem;

  return format (s, "cradle-srv6-end-dt46: table %u", d->table_id);
}

const static dpo_vft_t srv6_dt46_dpo_vft = {
  .dv_lock = srv6_dt46_dpo_lock,
  .dv_unlock = srv6_dt46_dpo_unlock,
  .dv_format = format_srv6_dt46_dpo,
};

/* A SID is an address of an IPv6 FIB, and nothing else. */
const static char *const srv6_dt46_ip6_nodes[] = {
  "cradle-srv6-end-dt46",
  NULL,
};

const static char *const *const srv6_dt46_nodes[DPO_PROTO_NUM] = {
  [DPO_PROTO_IP6] = srv6_dt46_ip6_nodes,
};

/*
 * Local SIDs
 */

static void
srv6_sid_key (const ip6_address_t *addr, u8 len, srv6_sid_key_t *key)
{
  clib_memset (key, 0, sizeof (*key));
  key->addr = *addr;
  key->len = len;
}

static cradle_sid_t *
srv6_sid_find (const ip6_address_t *addr, u8 len)
{
  cradle_srv6_main_t *tm = &cradle_srv6_main;
  srv6_sid_key_t key;
  uword *p;

  srv6_sid_key (addr, len, &key);
  p = hash_get_mem (tm->sid_by_key, &key);
  return p ? pool_elt_at_index (tm->sids, p[0]) : 0;
}

/* Takes the SID out of VPP and forgets it, with the workers stopped. */
static void
srv6_sid_remove (cradle_sid_t *sid)
{
  cradle_srv6_main_t *tm = &cradle_srv6_main;
  srv6_sid_key_t key;
  hash_pair_t *hp;
  int rv;

  rv = sr_cli_localsid (1, &sid->addr, sid->len, 0, 0, 0, 0, 0, 0, 0);
  if (rv)
    log_err ("SID %U/%u: VPP did not have it, error %d", format_ip6_address, &sid->addr, sid->len,
	     rv);

  srv6_sid_key (&sid->addr, sid->len, &key);
  if ((hp = hash_get_pair_mem (tm->sid_by_key, &key)))
    {
      void *stored = uword_to_pointer (hp->key, void *);

      hash_unset_mem (tm->sid_by_key, &key);
      clib_mem_free (stored);
    }
  pool_put (tm->sids, sid);
}

/* What sr_cli_localsid() takes. */
typedef struct
{
  u8 behavior;	   /* of VPP */
  u32 sw_if_index; /* of an adjacency, or the id of the table of the behaviours with one */
  ip46_address_t nh;
  int usid_len;
} srv6_sid_args_t;

/* The adjacency of a SID: the neighbour it names with the interface it
   names, or those of the nexthop it names. */
static int
srv6_sid_adjacency (const cradle_sid_t *sid, int is_ip6, srv6_sid_args_t *a, l3_err_t *e)
{
  u32 oif_index = sid->oif_index;
  const char *oif = 0;
  lcp_itf_pair_t *lip;

  if (sid->has_nh && is_ip6)
    a->nh = sid->nh;
  else
    {
      cradle_nexthop_t *nh = sid->nexthop_id ? l3_nexthop_find (sid->nexthop_id) : 0;

      if (sid->nexthop_id && nh == 0)
	return l3_fail (e, CRADLE_STATUS_NOT_FOUND, "nexthop %u is not set", sid->nexthop_id);
      if (nh == 0 || !nh->has_gateway || nh->is_ip6 != is_ip6)
	return l3_fail (e, CRADLE_STATUS_INVALID_ARGUMENT, "no IPv%u neighbour is named",
			is_ip6 ? 6 : 4);

      a->nh = nh->gateway;
      oif_index = nh->oif_index;
      oif = (char *) nh->oif;
    }

  if ((lip = l3_pair_find (oif_index, oif, e)) == 0)
    return -1;

  a->sw_if_index = lip->lip_phy_sw_if_index;
  return 0;
}

/* A micro-SID is a prefix: a block which every node of the domain has, then
   the part which names this node or one of its adjacencies. That part is
   what VPP shifts out of the address. */
static int
srv6_sid_usid (const cradle_sid_t *sid, srv6_sid_args_t *a, l3_err_t *e)
{
  int usid_len = (int) sid->len - sid->lb_bits;

  if (sid->lb_bits == 0 || sid->lb_bits % 8 || sid->len % 8 || usid_len <= 0 ||
      sid->len + usid_len > 128)
    return l3_fail (e, CRADLE_STATUS_INVALID_ARGUMENT,
		    "a micro-SID of %u bits with a block of %u cannot be shifted", sid->len,
		    sid->lb_bits);

  a->usid_len = usid_len;
  return 0;
}

static int
srv6_sid_table (vlib_main_t *vm, cradle_sid_t *sid, srv6_sid_args_t *a, l3_err_t *e)
{
  if (l3_table_get (vm, sid->table_id) == 0)
    return l3_fail (e, CRADLE_STATUS_INVALID_ARGUMENT, "%u is not the id of a table",
		    sid->table_id);

  /* sr_cli_localsid() takes the id where an interface goes */
  a->sw_if_index = sid->table_id;
  sid->has_table = 1;
  return 0;
}

/* The behaviour of VPP for the behaviour of the contract, with what it
   needs. */
static int
srv6_sid_args (vlib_main_t *vm, cradle_sid_t *sid, srv6_sid_args_t *a, l3_err_t *e)
{
  cradle_srv6_main_t *tm = &cradle_srv6_main;

  clib_memset (a, 0, sizeof (*a));
  a->sw_if_index = ~0;

  switch (sid->behavior)
    {
    case CRADLE_SRV6_BH_END:
      a->behavior = SR_BEHAVIOR_END;
      return 0;

    case CRADLE_SRV6_BH_END_X:
    case CRADLE_SRV6_BH_UA:
      a->behavior = SR_BEHAVIOR_X;
      return srv6_sid_adjacency (sid, 1, a, e);

    case CRADLE_SRV6_BH_UALIB:
      a->behavior = SR_BEHAVIOR_UA;
      if (srv6_sid_usid (sid, a, e) < 0)
	return -1;
      return srv6_sid_adjacency (sid, 1, a, e);

    case CRADLE_SRV6_BH_UN:
      if (sid->table_id)
	return l3_fail (e, CRADLE_STATUS_UNIMPLEMENTED,
			"a micro-SID with a table of its own, which VPP does not do");
      a->behavior = SR_BEHAVIOR_END_UN;
      return srv6_sid_usid (sid, a, e);

    case CRADLE_SRV6_BH_END_T:
      a->behavior = SR_BEHAVIOR_T;
      return srv6_sid_table (vm, sid, a, e);

    case CRADLE_SRV6_BH_END_DT4:
      a->behavior = SR_BEHAVIOR_DT4;
      return srv6_sid_table (vm, sid, a, e);

    case CRADLE_SRV6_BH_END_DT6:
      a->behavior = SR_BEHAVIOR_DT6;
      return srv6_sid_table (vm, sid, a, e);

    case CRADLE_SRV6_BH_END_DT46:
      a->behavior = tm->dt46_behavior;
      if (srv6_sid_table (vm, sid, a, e) < 0)
	return -1;
      a->sw_if_index = ~0;
      return 0;

    case CRADLE_SRV6_BH_END_DX4:
      a->behavior = SR_BEHAVIOR_DX4;
      return srv6_sid_adjacency (sid, 0, a, e);

    case CRADLE_SRV6_BH_END_DX6:
      a->behavior = SR_BEHAVIOR_DX6;
      return srv6_sid_adjacency (sid, 1, a, e);
    }

  return l3_fail (e, CRADLE_STATUS_UNIMPLEMENTED, "%U, which VPP does not do yet",
		  format_cradle_srv6_behavior, (u32) sid->behavior);
}

/* Whether a SID which is set again is what is there. */
static int
srv6_sid_is_same (const cradle_sid_t *a, const cradle_sid_t *b)
{
  return a->behavior == b->behavior && a->flavors == b->flavors && a->lb_bits == b->lb_bits &&
	 a->table_id == b->table_id && a->oif_index == b->oif_index &&
	 a->nexthop_id == b->nexthop_id && a->has_nh == b->has_nh &&
	 a->sw_if_index == b->sw_if_index && ip46_address_is_equal (&a->nh, &b->nh);
}

static int
srv6_sid_add (vlib_main_t *vm, cradle_req_t *r, l3_err_t *e)
{
  cradle_srv6_main_t *tm = &cradle_srv6_main;
  cradle_l3_main_t *lm = &cradle_l3_main;
  cradle_srv6_dt46_t *dt46 = 0;
  cradle_sid_t *sid, new = {
    .len = r->add_local_sid.sid.len,
    .behavior = r->add_local_sid.behavior,
    .flavors = r->add_local_sid.flavors,
    .lb_bits = r->add_local_sid.lb_bits,
    .table_id = r->add_local_sid.table_id,
    .oif_index = r->add_local_sid.oif_index,
    .nexthop_id = r->add_local_sid.nexthop_id,
    .has_nh = r->add_local_sid.has_nh6,
    .epoch = lm->epoch,
  };
  srv6_sid_args_t a;
  srv6_sid_key_t *key;
  int rv;

  clib_memcpy (&new.addr, r->add_local_sid.sid.addr, sizeof (new.addr));
  if (new.has_nh)
    l3_mk_addr (&r->add_local_sid.nh6, &new.nh);

  if (r->add_local_sid.behavior > 255)
    return l3_fail (e, CRADLE_STATUS_INVALID_ARGUMENT, "%u is not a behaviour",
		    r->add_local_sid.behavior);
  if (new.len == 0 || new.len > 128)
    return l3_fail (e, CRADLE_STATUS_INVALID_ARGUMENT, "a SID is not %u bits long", new.len);
  /* VPP takes the routing header off for the last segment but one (PSP) and
     has nothing for a packet which comes with none left */
  if (r->add_local_sid.flavors & ~CRADLE_SRV6_FLAVOR_PSP)
    return l3_fail (e, CRADLE_STATUS_UNIMPLEMENTED,
		    "the flavors USP and USD, which VPP does not do");

  if (srv6_sid_args (vm, &new, &a, e) < 0)
    return -1;
  /* the neighbour and the interface it is of now, which may not be the one
     the SID was made with */
  new.nh = a.nh;
  new.sw_if_index = a.sw_if_index;

  /* A SID which is set again as it is stays as it is, counters and all. One
     which has changed is made anew. */
  if ((sid = srv6_sid_find (&new.addr, new.len)) && srv6_sid_is_same (sid, &new))
    {
      sid->epoch = new.epoch;
      tm->n_sid_adds++;
      return 0;
    }

  if (a.behavior == tm->dt46_behavior)
    dt46 = srv6_dt46_alloc (new.table_id);

  /* the SIDs of VPP are in a pool which the workers read */
  vlib_worker_thread_barrier_sync (vm);
  if (sid)
    srv6_sid_remove (sid);
  rv = sr_cli_localsid (0, &new.addr, new.len, (new.flavors &CRADLE_SRV6_FLAVOR_PSP) != 0,
			a.behavior, a.sw_if_index, 0, &a.nh, a.usid_len, dt46);
  vlib_worker_thread_barrier_release (vm);

  if (rv)
    {
      /* at -6 the behaviour was asked and has freed it */
      if (dt46 && rv != -6)
	clib_mem_free (dt46);

      if (rv == -1)
	return l3_fail (e, CRADLE_STATUS_FAILED_PRECONDITION,
			"VPP has the SID, and not from a client of the plugin");
      if (rv == -4)
	return l3_fail (e, CRADLE_STATUS_FAILED_PRECONDITION,
			"VPP has a route for the very prefix, which a SID cannot share");
      return l3_fail (e, CRADLE_STATUS_INTERNAL, "VPP did not take it, error %d", rv);
    }

  pool_get (tm->sids, sid);
  *sid = new;
  key = clib_mem_alloc (sizeof (*key));
  srv6_sid_key (&new.addr, new.len, key);
  hash_set_mem (tm->sid_by_key, key, sid - tm->sids);

  tm->n_sid_adds++;
  return 0;
}

void
cradle_srv6_add_local_sid (vlib_main_t *vm, cradle_req_t *r)
{
  cradle_srv6_main_t *tm = &cradle_srv6_main;
  l3_err_t e;

  if (srv6_sid_add (vm, r, &e) < 0)
    {
      u8 *s = format (0, "SID %U/%u: %s%c", format_ip6_address, r->add_local_sid.sid.addr,
		      r->add_local_sid.sid.len, e.msg, 0);

      tm->n_sid_errors++;
      cradle_req_fail (r, e.status, (char *) s);
      vec_free (s);
    }
}

/* A SID which is not there is not an error, as with a route. */
void
cradle_srv6_del_local_sid (vlib_main_t *vm, cradle_req_t *r)
{
  cradle_srv6_main_t *tm = &cradle_srv6_main;
  cradle_sid_t *sid =
    srv6_sid_find ((ip6_address_t *) r->del_local_sid.sid.addr, r->del_local_sid.sid.len);

  if (sid == 0)
    {
      tm->n_sid_dels_absent++;
      return;
    }

  vlib_worker_thread_barrier_sync (vm);
  srv6_sid_remove (sid);
  vlib_worker_thread_barrier_release (vm);
  tm->n_sid_dels++;
}

/*
 * Nexthops with segments
 */

static void
srv6_bsid (u32 id, fib_prefix_t *pfx)
{
  clib_memset (pfx, 0, sizeof (*pfx));
  pfx->fp_proto = FIB_PROTOCOL_IP6;
  pfx->fp_len = 128;
  pfx->fp_addr.ip6 = cradle_srv6_main.bsid_prefix;
  pfx->fp_addr.ip6.as_u32[3] = clib_host_to_net_u32 (id);
}

static int
srv6_mode_is_encap (u8 mode)
{
  return mode != CRADLE_SRV6_MODE_INSERT;
}

/* The tables through which a route reaches a policy. They are made once and
   stay: a route which names a nexthop whose policy is gone finds nothing in
   them, and no more than that. */
static void
srv6_steer_tables (void)
{
  cradle_srv6_main_t *tm = &cradle_srv6_main;
  cradle_l3_main_t *lm = &cradle_l3_main;

  if (tm->steer_fib_index[FIB_PROTOCOL_IP4] != ~0)
    return;

  tm->steer_fib_index[FIB_PROTOCOL_IP4] = fib_table_create_and_lock (
    FIB_PROTOCOL_IP6, lm->fib_src, "cradle: the segments of a nexthop, for IPv4 routes");
  tm->steer_fib_index[FIB_PROTOCOL_IP6] = fib_table_create_and_lock (
    FIB_PROTOCOL_IP6, lm->fib_src, "cradle: the segments of a nexthop, for IPv6 routes");
}

/* with the workers stopped */
static int
srv6_policy_add (cradle_nexthop_t *nh, l3_err_t *e)
{
  cradle_srv6_main_t *tm = &cradle_srv6_main;
  cradle_l3_main_t *lm = &cradle_l3_main;
  int is_encap = srv6_mode_is_encap (nh->srv6_mode);
  ip6_sr_main_t *sm = &sr_main;
  ip6_sr_policy_t *policy;
  fib_prefix_t pfx;
  uword *p = 0;
  int rv;

  srv6_bsid (nh->id, &pfx);

  rv = sr_policy_add (&pfx.fp_addr.ip6, nh->segs, tm->has_encap_source ? &tm->encap_source : 0,
		      (u32) ~0, SR_POLICY_TYPE_DEFAULT, 0, is_encap, 0, 0);
  if (rv == 0 && (p = mhash_get (&sm->sr_policies_index_hash, &pfx.fp_addr.ip6)) == 0)
    rv = -1;
  if (rv)
    {
      tm->n_policy_errors++;
      if (rv == -12)
	return l3_fail (e, CRADLE_STATUS_FAILED_PRECONDITION,
			"nexthop %u: its address in VPP, %U, is taken; see srv6-bsid-prefix",
			nh->id, format_ip6_address, &pfx.fp_addr.ip6);
      return l3_fail (e, CRADLE_STATUS_INTERNAL,
		      "nexthop %u: VPP did not take its segments, error %d", nh->id, rv);
    }

  policy = pool_elt_at_index (sm->sr_policies, p[0]);
  srv6_steer_tables ();

  fib_table_entry_special_dpo_update (tm->steer_fib_index[FIB_PROTOCOL_IP6], &pfx, lm->fib_src,
				      FIB_ENTRY_FLAG_EXCLUSIVE, &policy->ip6_dpo);
  if (is_encap)
    fib_table_entry_special_dpo_update (tm->steer_fib_index[FIB_PROTOCOL_IP4], &pfx, lm->fib_src,
					FIB_ENTRY_FLAG_EXCLUSIVE, &policy->ip4_dpo);

  nh->has_policy = 1;
  tm->n_policies++;
  tm->n_policy_adds++;
  return 0;
}

/* With the workers stopped. The entries of the plugin go first: they hold
   what the policy is made of. */
static void
srv6_policy_del (cradle_nexthop_t *nh)
{
  cradle_srv6_main_t *tm = &cradle_srv6_main;
  cradle_l3_main_t *lm = &cradle_l3_main;
  fib_prefix_t pfx;
  int rv;

  if (!nh->has_policy)
    return;

  srv6_bsid (nh->id, &pfx);

  fib_table_entry_special_remove (tm->steer_fib_index[FIB_PROTOCOL_IP6], &pfx, lm->fib_src);
  if (srv6_mode_is_encap (nh->srv6_mode))
    fib_table_entry_special_remove (tm->steer_fib_index[FIB_PROTOCOL_IP4], &pfx, lm->fib_src);

  if ((rv = sr_policy_del (&pfx.fp_addr.ip6, 0)))
    log_err ("nexthop %u: VPP did not have its segments, error %d", nh->id, rv);

  nh->has_policy = 0;
  tm->n_policies--;
  tm->n_policy_dels++;
}

int
cradle_srv6_nexthop_set (vlib_main_t *vm, cradle_nexthop_t *nh, const u8 (*segs)[16], u32 n_segs,
			 u8 mode, l3_err_t *e)
{
  int rv = 0;

  if (n_segs == 0 && vec_len (nh->segs) == 0)
    return 0;

  if (n_segs && mode > CRADLE_SRV6_MODE_INSERT)
    return l3_fail (e, CRADLE_STATUS_INVALID_ARGUMENT,
		    "nexthop %u: %u is not a way to put segments on", nh->id, mode);

  /* set again as it is, in a resync: the policy stays, and its counters */
  if (nh->has_policy && nh->srv6_mode == mode && vec_len (nh->segs) == n_segs &&
      clib_memcmp (nh->segs, segs, n_segs * sizeof (ip6_address_t)) == 0)
    return 0;

  /* The policies are in pools which the workers read. A route which is there
     goes on through the address of the nexthop, and finds the new policy. */
  vlib_worker_thread_barrier_sync (vm);
  srv6_policy_del (nh);

  vec_reset_length (nh->segs);
  vec_add (nh->segs, (const ip6_address_t *) segs, n_segs);
  nh->srv6_mode = n_segs ? mode : 0;

  if (n_segs)
    rv = srv6_policy_add (nh, e);
  else
    vec_free (nh->segs);
  vlib_worker_thread_barrier_release (vm);

  return rv;
}

void
cradle_srv6_nexthop_free (cradle_nexthop_t *nh)
{
  srv6_policy_del (nh);
  vec_free (nh->segs);
}

int
cradle_srv6_nexthop_path (cradle_nexthop_t *nh, fib_protocol_t route_proto, fib_route_path_t *path,
			  l3_err_t *e)
{
  cradle_srv6_main_t *tm = &cradle_srv6_main;
  fib_prefix_t pfx;

  if (!nh->has_policy)
    return l3_fail (e, CRADLE_STATUS_FAILED_PRECONDITION,
		    "nexthop %u: VPP did not take its segments", nh->id);

  if (route_proto == FIB_PROTOCOL_IP4 && !srv6_mode_is_encap (nh->srv6_mode))
    return l3_fail (e, CRADLE_STATUS_INVALID_ARGUMENT,
		    "nexthop %u inserts its segments, and an IPv4 packet has no header for them",
		    nh->id);

  srv6_bsid (nh->id, &pfx);

  clib_memset (path, 0, sizeof (*path));
  path->frp_proto = DPO_PROTO_IP6;
  path->frp_addr = pfx.fp_addr;
  path->frp_sw_if_index = ~0;
  path->frp_fib_index = tm->steer_fib_index[route_proto];
  path->frp_weight = 1;
  return 0;
}

/* No other path is through one of the two tables. */
int
cradle_srv6_path_has_segs (const fib_route_path_t *path)
{
  cradle_srv6_main_t *tm = &cradle_srv6_main;

  return path->frp_proto == DPO_PROTO_IP6 && path->frp_sw_if_index == ~0 &&
	 tm->steer_fib_index[FIB_PROTOCOL_IP4] != ~0 &&
	 (path->frp_fib_index == tm->steer_fib_index[FIB_PROTOCOL_IP4] ||
	  path->frp_fib_index == tm->steer_fib_index[FIB_PROTOCOL_IP6]);
}

/* The source is written into a policy when it is made, so the policies
   which are there are made again. */
void
cradle_srv6_set_encap_source (vlib_main_t *vm, cradle_req_t *r)
{
  cradle_srv6_main_t *tm = &cradle_srv6_main;
  cradle_l3_main_t *lm = &cradle_l3_main;
  const ip6_address_t *addr = (const ip6_address_t *) r->set_srv6_encap_source.addr.addr;
  int has = !ip6_address_is_zero (addr);
  cradle_nexthop_t *nh;
  l3_err_t e;

  if (has == tm->has_encap_source && (!has || ip6_address_is_equal (addr, &tm->encap_source)))
    return;

  tm->encap_source = *addr;
  tm->has_encap_source = has;

  if (tm->n_policies == 0)
    return;

  vlib_worker_thread_barrier_sync (vm);
  pool_foreach (nh, lm->nexthops)
    if (nh->has_policy)
      {
	srv6_policy_del (nh);
	if (srv6_policy_add (nh, &e) < 0)
	  log_err ("%s", e.msg);
      }
  vlib_worker_thread_barrier_release (vm);
}

/*
 * What a client reads
 */

/* The SIDs, then the nexthops which have segments. The cursor is an index of
   the pool, with its highest bit set once the nexthops are reached. */
int
cradle_srv6_dump (cradle_req_t *r)
{
  cradle_srv6_main_t *tm = &cradle_srv6_main;
  cradle_l3_main_t *lm = &cradle_l3_main;
  const u64 in_nexthops = 1ULL << 63;
  u64 i = r->dump.cursor & ~in_nexthops;
  cradle_dump_entry_t *de;
  cradle_nexthop_t *nh;

  if (!(r->dump.cursor & in_nexthops))
    {
      for (; i < pool_len (tm->sids); i++)
	{
	  ip46_address_t addr = {};
	  cradle_sid_t *sid;

	  if (r->dump.n_entries >= CRADLE_DUMP_PART_ENTRIES)
	    {
	      r->dump.cursor = i;
	      return 0;
	    }
	  if (pool_is_free_index (tm->sids, i))
	    continue;
	  sid = pool_elt_at_index (tm->sids, i);
	  if ((de = cradle_req_add_dump_entry (r)) == 0)
	    return -1;

	  if (r->dump.resolve && sid->nexthop_id && (nh = l3_nexthop_find (sid->nexthop_id)))
	    {
	      de->has_nexthop = 1;
	      l3_dump_nexthop (de, nh);
	    }

	  de->is_sid = 1;
	  addr.ip6 = sid->addr;
	  l3_mk_ip (&addr, 1, sid->len, &de->prefix);
	  de->action = sid->behavior;
	  de->flags = sid->flavors;
	  de->table_id = sid->table_id;
	  de->id = sid->nexthop_id;
	}
      i = 0;
    }

  for (; i < pool_len (lm->nexthops); i++)
    {
      if (r->dump.n_entries >= CRADLE_DUMP_PART_ENTRIES)
	{
	  r->dump.cursor = in_nexthops | i;
	  return 0;
	}
      if (pool_is_free_index (lm->nexthops, i))
	continue;
      nh = pool_elt_at_index (lm->nexthops, i);
      if (vec_len (nh->segs) == 0)
	continue;
      if ((de = cradle_req_add_dump_entry (r)) == 0)
	return -1;

      de->is_segs = 1;
      de->id = nh->id;
      de->srv6_mode = nh->srv6_mode;
      de->n_segs = clib_min (vec_len (nh->segs), CRADLE_MAX_SEGS);
      clib_memcpy (de->segs, nh->segs, de->n_segs * sizeof (ip6_address_t));
    }

  r->dump.is_last = 1;
  return 0;
}

int
cradle_srv6_add_stats (cradle_req_t *r)
{
  cradle_srv6_main_t *tm = &cradle_srv6_main;
  struct
  {
    char *name;
    u64 value;
  } stats[] = {
    { "sids", pool_elts (tm->sids) },
    { "sid_adds", tm->n_sid_adds },
    { "sid_dels", tm->n_sid_dels },
    { "sid_dels_absent", tm->n_sid_dels_absent },
    { "sid_errors", tm->n_sid_errors },
    { "srv6_nexthops", tm->n_policies },
    { "srv6_nexthop_adds", tm->n_policy_adds },
    { "srv6_nexthop_dels", tm->n_policy_dels },
    { "srv6_nexthop_errors", tm->n_policy_errors },
  };

  for (int i = 0; i < ARRAY_LEN (stats); i++)
    if (cradle_req_add_stat (r, stats[i].name, stats[i].value) < 0)
      return -1;

  return 0;
}

/*
 * The flush and the resyncs
 */

void
cradle_srv6_flush (vlib_main_t *vm)
{
  cradle_srv6_main_t *tm = &cradle_srv6_main;
  u32 *indices = 0, *i;
  cradle_sid_t *sid;

  pool_foreach (sid, tm->sids)
    vec_add1 (indices, sid - tm->sids);

  vec_foreach (i, indices)
    srv6_sid_remove (pool_elt_at_index (tm->sids, *i));

  vec_free (indices);
  pool_free (tm->sids);

  /* the next client has a source of its own, or none */
  tm->has_encap_source = 0;
  ip6_address_set_zero (&tm->encap_source);
}

u32
cradle_srv6_sweep (vlib_main_t *vm, u16 epoch)
{
  cradle_srv6_main_t *tm = &cradle_srv6_main;
  u32 *stale = 0, *i, n;
  cradle_sid_t *sid;

  pool_foreach (sid, tm->sids)
    if (sid->epoch != epoch)
      vec_add1 (stale, sid - tm->sids);

  vec_foreach (i, stale)
    srv6_sid_remove (pool_elt_at_index (tm->sids, *i));

  n = vec_len (stale);
  vec_free (stale);
  return n;
}

void
cradle_srv6_epoch_restart (void)
{
  cradle_srv6_main_t *tm = &cradle_srv6_main;
  cradle_sid_t *sid;

  pool_foreach (sid, tm->sids)
    sid->epoch = 0;
}

int
cradle_srv6_table_is_used (u32 table_id)
{
  cradle_srv6_main_t *tm = &cradle_srv6_main;
  cradle_sid_t *sid;

  pool_foreach (sid, tm->sids)
    if (sid->has_table && sid->table_id == table_id)
      return 1;

  return 0;
}

/*
 * Start
 */

clib_error_t *
cradle_srv6_set_bsid_prefix (const ip6_address_t *prefix, u32 len)
{
  cradle_srv6_main_t *tm = &cradle_srv6_main;
  ip6_address_t mask;

  if (len == 0 || len > 96)
    return clib_error_return (0,
			      "srv6-bsid-prefix: /%u, the id of a nexthop takes the last 32 "
			      "bits of an address",
			      len);

  ip6_address_mask_from_width (&mask, len);
  tm->bsid_prefix.as_u64[0] = prefix->as_u64[0] & mask.as_u64[0];
  tm->bsid_prefix.as_u64[1] = prefix->as_u64[1] & mask.as_u64[1];
  return 0;
}

static clib_error_t *
cradle_srv6_init (vlib_main_t *vm)
{
  cradle_srv6_main_t *tm = &cradle_srv6_main;
  int rv;

  if (ip6_address_is_zero (&tm->bsid_prefix))
    tm->bsid_prefix = srv6_bsid_prefix_default;
  tm->steer_fib_index[FIB_PROTOCOL_IP4] = tm->steer_fib_index[FIB_PROTOCOL_IP6] = ~0;
  tm->sid_by_key = hash_create_mem (0, sizeof (srv6_sid_key_t), sizeof (uword));

  tm->dt46_dpo_type = dpo_register_new_type (&srv6_dt46_dpo_vft, srv6_dt46_nodes);

  rv = sr_localsid_register_function (
    vm, (u8 *) "cradle End.DT46", (u8 *) "cradle.dt46",
    (u8 *) "Endpoint with decapsulation and a lookup of the IPv4 or IPv6 packet in a table",
    (u8 *) "<table-id>", 128, &tm->dt46_dpo_type, format_srv6_dt46, unformat_srv6_dt46,
    srv6_dt46_creation, srv6_dt46_removal);
  if (rv < 0)
    return clib_error_return (0, "the SRv6 of VPP did not take the End.DT46 behaviour");

  tm->dt46_behavior = rv;
  return 0;
}

VLIB_INIT_FUNCTION (cradle_srv6_init) = {
  .runs_after = VLIB_INITS ("sr_localsids_init"),
};
