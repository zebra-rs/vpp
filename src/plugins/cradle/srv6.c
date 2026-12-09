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
 *    node the packets go through is in srv6_node.c. So are the SIDs of a
 *    bridge domain, and an endpoint which does what the one of VPP does not,
 *    see cradle_srv6_end_t.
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
#include <cradle/l2.h>
#include <cradle/xc.h>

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
  if (sid->has_bd)
    s = format (s, " bridge domain %u", sid->table_id);
  if (sid->behavior == CRADLE_SRV6_BH_END_M)
    s = format (s, " context %u", sid->table_id);
  if (sid->is_xc)
    s = format (s, " of a cross-connect, at %U", format_vnet_sw_if_index_name, vnet_get_main (),
		sid->sw_if_index);
  if (sid->arg_bits)
    s = format (s, " argument %u bits", sid->arg_bits);
  if (sid->has_nh)
    s = format (s, " via %U", format_ip46_address, &sid->nh, IP46_TYPE_ANY);
  if (sid->oif_index && (sid->has_nh || sid->nexthop_id))
    s = format (s, " ifindex %u", sid->oif_index);
  if (sid->nexthop_id)
    s = format (s, " nexthop %u", sid->nexthop_id);
  if (sid->csid_bits)
    s = format (s, " C-SID %u bits", sid->csid_bits);
  if (sid->flavors & CRADLE_SRV6_FLAVOR_PSP)
    s = format (s, " psp");
  if (sid->flavors & CRADLE_SRV6_FLAVOR_USP)
    s = format (s, " usp");
  if (sid->flavors & CRADLE_SRV6_FLAVOR_USD)
    s = format (s, " usd");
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
 * End.DT2U and End.DT2M: the SID of a bridge domain. What is sent to it is
 * a frame of the bridge domain in an IPv6 packet, which the node of
 * srv6_node.c takes out and gives to the bridge domain as a frame which
 * came in at the interface the bridge domain has for that, see
 * cradle_l2_sid_join(). VPP has neither behaviour.
 *
 * The two are one here: the bridge domain floods a frame or sends it to
 * the address it is for by what it knows, as with a label of MPLS. A SID
 * may have an argument behind it, which says that a leaf of an E-Tree sent
 * the frame, see etree.h.
 *
 * End.DX2 and End.DX2V, the SID of a cross-connect, is the same with no
 * bridge domain: the frame comes in at the interface the port is connected
 * to, see xc.c. Such a SID is made with its cross-connect, and not by
 * AddLocalSid. VPP has End.DX2, which gives the frame to the output of an
 * interface: the one here is as the other ways of a cross-connect are, the
 * frame of a VLAN keeps its tag, and each service has a SID of its own, so
 * that the table of End.DX2V is not needed.
 */

static int
srv6_dt2_creation (ip6_sr_localsid_t *ls)
{
  return ls->plugin_mem ? 0 : -1;
}

static int
srv6_dt2_removal (ip6_sr_localsid_t *ls)
{
  clib_mem_free (ls->plugin_mem);
  ls->plugin_mem = 0;
  return 0;
}

static u8 *
format_srv6_dt2 (u8 *s, va_list *args)
{
  cradle_srv6_dt2_t *d = va_arg (*args, void *);

  if (d->bd_id == ~0)
    return format (s, "Cross-connect: of %U", format_vnet_sw_if_index_name, vnet_get_main (),
		   d->port_sw_if_index);

  s = format (s, "Bridge domain: %u", d->bd_id);
  if (d->arg_bits)
    s = format (s, ", an argument of %u bits", d->arg_bits);
  return s;
}

/* A bridge domain of the plugin is one a client asked for: the operator has
   no such SID of their own. */
static uword
unformat_srv6_dt2 (unformat_input_t *input, va_list *args)
{
  return 0;
}

static u8 *
format_srv6_dt2_dpo (u8 *s, va_list *args)
{
  index_t index = va_arg (*args, index_t);
  CLIB_UNUSED (u32 indent) = va_arg (*args, u32);
  ip6_sr_localsid_t *ls = pool_elt_at_index (sr_main.localsids, index);
  cradle_srv6_dt2_t *d = ls->plugin_mem;

  if (d->bd_id == ~0)
    return format (s, "cradle-srv6-end-dt2: cross-connect, at %U", format_vnet_sw_if_index_name,
		   vnet_get_main (), d->sw_if_index);
  return format (s, "cradle-srv6-end-dt2: bridge domain index %u, at %U", d->bd_index,
		 format_vnet_sw_if_index_name, vnet_get_main (), d->sw_if_index);
}

const static dpo_vft_t srv6_dt2_dpo_vft = {
  .dv_lock = srv6_dt46_dpo_lock,
  .dv_unlock = srv6_dt46_dpo_unlock,
  .dv_format = format_srv6_dt2_dpo,
};

const static char *const srv6_dt2_ip6_nodes[] = {
  "cradle-srv6-end-dt2",
  NULL,
};

const static char *const *const srv6_dt2_nodes[DPO_PROTO_NUM] = {
  [DPO_PROTO_IP6] = srv6_dt2_ip6_nodes,
};

/*
 * An endpoint with what the one of VPP does not do. VPP has End, End.T and
 * the micro-SID uN, which take the next segment of a routing header, or the
 * next micro-SID of the address. Three things they do not do, and the node
 * of srv6_node.c does:
 *
 *  - A packet which comes with no segment left, or with no routing header.
 *    VPP drops it. With the flavor USD the packet which is in it is taken
 *    out and looked up, as at a SID of a VRF. Otherwise the packet is for
 *    this router, an echo request say, and with the flavor USP the routing
 *    header is taken off first.
 *
 *  - A micro-SID with a table: the last one of an address, which takes the
 *    next segment of the routing header, has it looked up in that table, as
 *    End.T does.
 *
 *  - REPLACE-C-SID (RFC 9800): the SID is a block, a C-SID and an argument,
 *    and a segment of the routing header is a container of C-SIDs. The
 *    argument is the place in the container of the C-SID which is in the
 *    address: the next one is copied over it, and the block stays. With an
 *    adjacency, End.X, the packet then goes to the neighbour.
 *
 * A SID is one of VPP's own wherever VPP does all it is asked for.
 */

static int
srv6_end_creation (ip6_sr_localsid_t *ls)
{
  cradle_srv6_end_t *d = ls->plugin_mem;
  fib_protocol_t fproto;

  if (d == 0)
    return -1;

  d->adj = ADJ_INDEX_INVALID;
  /* End.M has the table of its context, and End.Replicate none */
  if (d->kind == CRADLE_SRV6_END_KIND_M || d->kind == CRADLE_SRV6_END_KIND_REPLICATE)
    return 0;

  FOR_EACH_FIB_IP_PROTOCOL (fproto)
  d->fib_index[fproto] = fib_table_find (fproto, d->table_id);
  if (d->is_x)
    d->adj = adj_nbr_add_or_lock (FIB_PROTOCOL_IP6, VNET_LINK_IP6, &d->nh, d->sw_if_index);

  if (d->fib_index[FIB_PROTOCOL_IP4] == ~0 || d->fib_index[FIB_PROTOCOL_IP6] == ~0 ||
      (d->is_x && d->adj == ADJ_INDEX_INVALID))
    {
      if (d->adj != ADJ_INDEX_INVALID)
	adj_unlock (d->adj);
      /* VPP forgets the SID and with it this */
      clib_mem_free (d);
      ls->plugin_mem = 0;
      return -1;
    }

  return 0;
}

static int
srv6_end_removal (ip6_sr_localsid_t *ls)
{
  cradle_srv6_end_t *d = ls->plugin_mem;

  if (d->adj != ADJ_INDEX_INVALID)
    adj_unlock (d->adj);
  clib_mem_free (d);
  ls->plugin_mem = 0;
  return 0;
}

static u8 *
format_srv6_end_flavors (u8 *s, va_list *args)
{
  u32 flavors = va_arg (*args, u32);

  if (flavors & CRADLE_SRV6_FLAVOR_PSP)
    s = format (s, " psp");
  if (flavors & CRADLE_SRV6_FLAVOR_USP)
    s = format (s, " usp");
  if (flavors & CRADLE_SRV6_FLAVOR_USD)
    s = format (s, " usd");
  return s;
}

/* "show sr localsids", and the object of the FIB */
static u8 *
format_srv6_end (u8 *s, va_list *args)
{
  cradle_srv6_end_t *d = va_arg (*args, void *);

  switch (d->kind)
    {
    case CRADLE_SRV6_END_KIND_UN:
      s = format (s, "uN, a micro-SID of %u bits behind a block of %u",
		  (d->sid_bytes - d->lb_bytes) * 8, d->lb_bytes * 8);
      break;
    case CRADLE_SRV6_END_KIND_REP:
      s = format (s, "End%s with REPLACE-C-SID, a C-SID of %u bits behind a block of %u",
		  d->is_x ? ".X" : "", d->csid_bytes * 8, d->lb_bytes * 8);
      break;
    case CRADLE_SRV6_END_KIND_M:
      return format (s, "End.M, the mirror routes of context %u", d->table_id);
    case CRADLE_SRV6_END_KIND_REPLICATE:
      return format (s, "End.Replicate");
    default:
      s = format (s, "%s", d->has_table ? "End.T" : "End");
    }

  if (d->has_table)
    s = format (s, ", table %u", d->table_id);
  if (d->is_x)
    s = format (s, ", to %U at %U", format_ip6_address, &d->nh.ip6, format_vnet_sw_if_index_name,
		vnet_get_main (), d->sw_if_index);
  if (d->flavors)
    s = format (s, ", flavors%U", format_srv6_end_flavors, (u32) d->flavors);
  return s;
}

/* The SIDs of this kind are those of a client: what such a SID is depends
   on more than a line of the CLI says. */
static uword
unformat_srv6_end (unformat_input_t *input, va_list *args)
{
  return 0;
}

static u8 *
format_srv6_end_dpo (u8 *s, va_list *args)
{
  index_t index = va_arg (*args, index_t);
  CLIB_UNUSED (u32 indent) = va_arg (*args, u32);
  ip6_sr_localsid_t *ls = pool_elt_at_index (sr_main.localsids, index);

  return format (s, "cradle-srv6-end: %U", format_srv6_end, ls->plugin_mem);
}

const static dpo_vft_t srv6_end_dpo_vft = {
  .dv_lock = srv6_dt46_dpo_lock,
  .dv_unlock = srv6_dt46_dpo_unlock,
  .dv_format = format_srv6_end_dpo,
};

const static char *const srv6_end_ip6_nodes[] = {
  "cradle-srv6-end",
  NULL,
};

const static char *const *const srv6_end_nodes[DPO_PROTO_NUM] = {
  [DPO_PROTO_IP6] = srv6_end_ip6_nodes,
};

/*
 * Local SIDs
 */

static cradle_mirror_ctx_t *srv6_mirror_ctx_ref (u32 id);
static void srv6_mirror_ctx_unref (u32 id);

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
  if (sid->has_bd)
    cradle_l2_sid_leave (vlib_get_main (), sid->table_id);
  if (sid->behavior == CRADLE_SRV6_BH_END_M)
    srv6_mirror_ctx_unref (sid->table_id);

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
  cradle_srv6_end_t end; /* of the endpoint of the plugin */
} srv6_sid_args_t;

#define SRV6_FLAVORS_LAST (CRADLE_SRV6_FLAVOR_USP | CRADLE_SRV6_FLAVOR_USD)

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

/* The SID is an endpoint of the plugin, see cradle_srv6_end_t. */
static void
srv6_sid_end (const cradle_sid_t *sid, cradle_srv6_end_kind_t kind, srv6_sid_args_t *a)
{
  cradle_srv6_main_t *tm = &cradle_srv6_main;

  a->behavior = tm->end_behavior;
  a->end.kind = kind;
  a->end.flavors = sid->flavors;
  a->end.has_table = sid->has_table;
  a->end.table_id = sid->has_table ? sid->table_id : 0;
  a->end.lb_bytes = sid->lb_bits / 8;
  a->end.sid_bytes = sid->len / 8;
  a->end.csid_bytes = sid->csid_bits / 8;
  if (a->end.is_x)
    {
      a->end.nh = a->nh;
      a->end.sw_if_index = a->sw_if_index;
    }
  else
    /* sr_cli_localsid() has no use for it */
    a->sw_if_index = ~0;
  a->usid_len = 0;
}

/* A SID with REPLACE-C-SID: the block, the C-SID, and at the end of the
   address the place in the container, which the node writes. */
static int
srv6_sid_csid (const cradle_sid_t *sid, l3_err_t *e)
{
  if (sid->lb_bits == 0 || sid->lb_bits % 8 || (sid->csid_bits != 16 && sid->csid_bits != 32) ||
      sid->lb_bits + sid->csid_bits > 120)
    return l3_fail (e, CRADLE_STATUS_INVALID_ARGUMENT,
		    "a C-SID of %u bits behind a block of %u cannot be replaced", sid->csid_bits,
		    sid->lb_bits);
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
      if (sid->flavors & SRV6_FLAVORS_LAST)
	srv6_sid_end (sid, CRADLE_SRV6_END_KIND_END, a);
      return 0;

    case CRADLE_SRV6_BH_END_REP:
      if (srv6_sid_csid (sid, e) < 0)
	return -1;
      srv6_sid_end (sid, CRADLE_SRV6_END_KIND_REP, a);
      return 0;

    case CRADLE_SRV6_BH_END_X_REP:
      if (srv6_sid_csid (sid, e) < 0 || srv6_sid_adjacency (sid, 1, a, e) < 0)
	return -1;
      a->end.is_x = 1;
      srv6_sid_end (sid, CRADLE_SRV6_END_KIND_REP, a);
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
      a->behavior = SR_BEHAVIOR_END_UN;
      if (srv6_sid_usid (sid, a, e) < 0)
	return -1;
      if (sid->table_id && srv6_sid_table (vm, sid, a, e) < 0)
	return -1;
      if (sid->table_id || (sid->flavors & SRV6_FLAVORS_LAST))
	srv6_sid_end (sid, CRADLE_SRV6_END_KIND_UN, a);
      return 0;

    case CRADLE_SRV6_BH_END_T:
      a->behavior = SR_BEHAVIOR_T;
      if (srv6_sid_table (vm, sid, a, e) < 0)
	return -1;
      if (sid->flavors & SRV6_FLAVORS_LAST)
	srv6_sid_end (sid, CRADLE_SRV6_END_KIND_END, a);
      return 0;

    case CRADLE_SRV6_BH_END_M:
      /* table_id is the context: its table is put in when the SID is made */
      srv6_sid_end (sid, CRADLE_SRV6_END_KIND_M, a);
      a->end.table_id = sid->table_id;
      return 0;

    case CRADLE_SRV6_BH_END_REPLICATE:
      if (sid->len != 128)
	return l3_fail (e, CRADLE_STATUS_INVALID_ARGUMENT,
			"the SID of a replication segment is an address, and not %u bits",
			sid->len);
      srv6_sid_end (sid, CRADLE_SRV6_END_KIND_REPLICATE, a);
      return 0;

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

    case CRADLE_SRV6_BH_END_DT2U:
    case CRADLE_SRV6_BH_END_DT2M:
      /* the bridge domain is joined when the SID is made */
      if (sid->arg_bits > 32 || sid->len + sid->arg_bits > 128)
	return l3_fail (e, CRADLE_STATUS_INVALID_ARGUMENT,
			"an argument of %u bits behind a SID of %u bits", sid->arg_bits, sid->len);
      a->behavior = tm->dt2_behavior;
      sid->has_bd = 1;
      return 0;

    case CRADLE_SRV6_BH_END_DX2:
    case CRADLE_SRV6_BH_END_DX2V:
      return l3_fail (e, CRADLE_STATUS_INVALID_ARGUMENT,
		      "%U is the SID of a cross-connect, and is set with it",
		      format_cradle_srv6_behavior, (u32) sid->behavior);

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
	 a->arg_bits == b->arg_bits && a->csid_bits == b->csid_bits && a->table_id == b->table_id &&
	 a->oif_index == b->oif_index && a->nexthop_id == b->nexthop_id && a->has_nh == b->has_nh &&
	 a->sw_if_index == b->sw_if_index && ip46_address_is_equal (&a->nh, &b->nh);
}

static int
srv6_sid_add (vlib_main_t *vm, cradle_req_t *r, l3_err_t *e)
{
  cradle_srv6_main_t *tm = &cradle_srv6_main;
  cradle_l3_main_t *lm = &cradle_l3_main;
  cradle_srv6_dt46_t *dt46 = 0;
  cradle_srv6_dt2_t *dt2 = 0;
  cradle_srv6_end_t *end = 0;
  void *mem;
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
  u32 behavior = r->add_local_sid.behavior;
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
  if (r->add_local_sid.flavors & ~(CRADLE_SRV6_FLAVOR_PSP | SRV6_FLAVORS_LAST))
    return l3_fail (e, CRADLE_STATUS_INVALID_ARGUMENT, "%u is not a flavor",
		    r->add_local_sid.flavors);
  /* What is done with a packet which comes with no segment left: of the
     endpoints which send it on by its address, and not of those with an
     adjacency, whose packet would go to the neighbour. */
  if ((r->add_local_sid.flavors & SRV6_FLAVORS_LAST) && behavior != CRADLE_SRV6_BH_END &&
      behavior != CRADLE_SRV6_BH_END_T && behavior != CRADLE_SRV6_BH_UN &&
      behavior != CRADLE_SRV6_BH_END_REP)
    return l3_fail (e, CRADLE_STATUS_UNIMPLEMENTED,
		    "the flavors USP and USD of %U, which is not done here",
		    format_cradle_srv6_behavior, behavior);

  /* the argument of the other behaviours is not looked at */
  if (behavior == CRADLE_SRV6_BH_END_DT2U || behavior == CRADLE_SRV6_BH_END_DT2M)
    new.arg_bits = r->add_local_sid.arg_bits;
  /* a C-SID is the node and the function */
  if (behavior == CRADLE_SRV6_BH_END_REP || behavior == CRADLE_SRV6_BH_END_X_REP)
    new.csid_bits = clib_min ((u32) r->add_local_sid.ln_bits + r->add_local_sid.fun_bits, 255);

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

  if (new.has_bd)
    {
      u32 bd_index, sw_if_index;

      if (cradle_l2_sid_join (vm, new.table_id, &bd_index, &sw_if_index, e) < 0)
	return -1;

      dt2 = clib_mem_alloc (sizeof (*dt2));
      clib_memset (dt2, 0, sizeof (*dt2));
      dt2->bd_id = new.table_id;
      dt2->bd_index = bd_index;
      dt2->sw_if_index = sw_if_index;
      dt2->arg_bits = new.arg_bits;
    }
  if (a.behavior == tm->end_behavior)
    {
      end = clib_mem_alloc (sizeof (*end));
      *end = a.end;
      if (behavior == CRADLE_SRV6_BH_END_M)
	end->fib_index[FIB_PROTOCOL_IP6] = srv6_mirror_ctx_ref (new.table_id)->fib_index;
    }
  mem = dt2 ? (void *) dt2 : end ? (void *) end : (void *) dt46;

  /* the SIDs of VPP are in a pool which the workers read */
  vlib_worker_thread_barrier_sync (vm);
  if (sid)
    srv6_sid_remove (sid);
  rv = sr_cli_localsid (0, &new.addr, new.len, (new.flavors &CRADLE_SRV6_FLAVOR_PSP) != 0,
			a.behavior, a.sw_if_index, 0, &a.nh, a.usid_len, mem);
  vlib_worker_thread_barrier_release (vm);

  if (rv)
    {
      /* at -6 the behaviour was asked and has freed it */
      if (mem && rv != -6)
	clib_mem_free (mem);
      if (new.has_bd)
	cradle_l2_sid_leave (vm, new.table_id);
      if (behavior == CRADLE_SRV6_BH_END_M)
	srv6_mirror_ctx_unref (new.table_id);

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

int
cradle_srv6_xc_sid_add (vlib_main_t *vm, const ip6_address_t *addr, u32 sw_if_index,
			u32 port_sw_if_index, int is_vlan, l3_err_t *e)
{
  cradle_srv6_main_t *tm = &cradle_srv6_main;
  ip46_address_t no_nh = {};
  cradle_srv6_dt2_t *dt2;
  cradle_sid_t *sid, new = {
    .addr = *addr,
    .len = 128,
    .behavior = is_vlan ? CRADLE_SRV6_BH_END_DX2V : CRADLE_SRV6_BH_END_DX2,
    .sw_if_index = sw_if_index,
    .is_xc = 1,
    .epoch = cradle_l3_main.epoch,
  };
  srv6_sid_key_t *key;
  int rv;

  dt2 = clib_mem_alloc (sizeof (*dt2));
  clib_memset (dt2, 0, sizeof (*dt2));
  dt2->bd_id = dt2->bd_index = ~0;
  dt2->sw_if_index = sw_if_index;
  dt2->port_sw_if_index = port_sw_if_index;

  vlib_worker_thread_barrier_sync (vm);
  /* a client which starts again gives its SIDs anew, and this one may have
     been something else before: it is what the last call said */
  if ((sid = srv6_sid_find (&new.addr, new.len)))
    srv6_sid_remove (sid);
  rv = sr_cli_localsid (0, &new.addr, new.len, 0, tm->dt2_behavior, ~0, 0, &no_nh, 0, dt2);
  vlib_worker_thread_barrier_release (vm);

  if (rv)
    {
      /* at -6 the behaviour was asked and has freed it */
      if (rv != -6)
	clib_mem_free (dt2);
      tm->n_sid_errors++;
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
cradle_srv6_xc_sid_del (vlib_main_t *vm, const ip6_address_t *addr, u32 sw_if_index)
{
  cradle_srv6_main_t *tm = &cradle_srv6_main;
  cradle_sid_t *sid = srv6_sid_find ((ip6_address_t *) addr, 128);

  /* the address may have been given to something else since */
  if (sid == 0 || !sid->is_xc || sid->sw_if_index != sw_if_index)
    return;

  vlib_worker_thread_barrier_sync (vm);
  srv6_sid_remove (sid);
  vlib_worker_thread_barrier_release (vm);
  tm->n_sid_dels++;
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
 * The contexts of End.M and their mirror routes
 *
 * A router which protects another has a SID, End.M, to which the packets
 * for that other router are sent when it is gone: each is a packet to one of
 * its SIDs, in a packet to the SID here. End.M takes the first out and has
 * it looked up in the table of its context. What is found there is a mirror
 * route, for the SIDs of the router which is protected: it does with the
 * packet what that router would have, takes out the packet of the VRF and
 * looks it up in the VRF here. A packet to anything else finds nothing
 * there and is dropped.
 *
 * The table of a context is a table of VPP which no interface is in, and
 * which the plugin makes: a context is a number of the client, and not the
 * id of a table.
 */

typedef struct
{
  ip6_address_t prefix;
  u32 ctx;
  u8 len;
  u8 pad[3];
} srv6_mirror_key_t;

static cradle_mirror_ctx_t *
srv6_mirror_ctx_find (u32 id)
{
  cradle_srv6_main_t *tm = &cradle_srv6_main;
  uword *p = hash_get (tm->mirror_ctx_by_id, id);

  return p ? pool_elt_at_index (tm->mirror_ctxs, p[0]) : 0;
}

static cradle_mirror_ctx_t *
srv6_mirror_ctx_ref (u32 id)
{
  cradle_srv6_main_t *tm = &cradle_srv6_main;
  cradle_l3_main_t *lm = &cradle_l3_main;
  cradle_mirror_ctx_t *ctx = srv6_mirror_ctx_find (id);

  if (ctx == 0)
    {
      pool_get_zero (tm->mirror_ctxs, ctx);
      ctx->id = id;
      ctx->fib_index = fib_table_create_and_lock (FIB_PROTOCOL_IP6, lm->fib_src,
						  "cradle: the mirror routes of context %u", id);
      hash_set (tm->mirror_ctx_by_id, id, ctx - tm->mirror_ctxs);
    }

  ctx->n_refs++;
  return ctx;
}

/* with the workers stopped */
static void
srv6_mirror_ctx_unref (u32 id)
{
  cradle_srv6_main_t *tm = &cradle_srv6_main;
  cradle_l3_main_t *lm = &cradle_l3_main;
  cradle_mirror_ctx_t *ctx = srv6_mirror_ctx_find (id);

  if (ctx == 0 || --ctx->n_refs)
    return;

  fib_table_unlock (ctx->fib_index, FIB_PROTOCOL_IP6, lm->fib_src);
  hash_unset (tm->mirror_ctx_by_id, id);
  pool_put (tm->mirror_ctxs, ctx);
}

u8 *
format_cradle_mirror (u8 *s, va_list *args)
{
  cradle_mirror_t *m = va_arg (*args, cradle_mirror_t *);

  return format (s, "context %u %U/%u %U table %u", m->ctx, format_ip6_address, &m->prefix, m->len,
		 format_cradle_srv6_behavior, (u32) m->behavior, m->table_id);
}

static u8 *
format_srv6_mirror_dpo (u8 *s, va_list *args)
{
  index_t index = va_arg (*args, index_t);
  CLIB_UNUSED (u32 indent) = va_arg (*args, u32);
  cradle_srv6_main_t *tm = &cradle_srv6_main;

  if (pool_is_free_index (tm->mirrors, index))
    return format (s, "cradle-srv6-mirror: gone");
  return format (s, "cradle-srv6-mirror: %U", format_cradle_mirror,
		 pool_elt_at_index (tm->mirrors, index));
}

const static dpo_vft_t srv6_mirror_dpo_vft = {
  .dv_lock = srv6_dt46_dpo_lock,
  .dv_unlock = srv6_dt46_dpo_unlock,
  .dv_format = format_srv6_mirror_dpo,
};

const static char *const srv6_mirror_ip6_nodes[] = {
  "cradle-srv6-mirror",
  NULL,
};

const static char *const *const srv6_mirror_nodes[DPO_PROTO_NUM] = {
  [DPO_PROTO_IP6] = srv6_mirror_ip6_nodes,
};

static void
srv6_mirror_key (u32 ctx, const ip6_address_t *prefix, u8 len, srv6_mirror_key_t *key)
{
  clib_memset (key, 0, sizeof (*key));
  key->prefix = *prefix;
  key->ctx = ctx;
  key->len = len;
}

static cradle_mirror_t *
srv6_mirror_find (u32 ctx, const ip6_address_t *prefix, u8 len)
{
  cradle_srv6_main_t *tm = &cradle_srv6_main;
  srv6_mirror_key_t key;
  uword *p;

  srv6_mirror_key (ctx, prefix, len, &key);
  p = hash_get_mem (tm->mirror_by_key, &key);
  return p ? pool_elt_at_index (tm->mirrors, p[0]) : 0;
}

static void
srv6_mirror_prefix (const cradle_mirror_t *m, fib_prefix_t *pfx)
{
  clib_memset (pfx, 0, sizeof (*pfx));
  pfx->fp_proto = FIB_PROTOCOL_IP6;
  pfx->fp_len = m->len;
  pfx->fp_addr.ip6 = m->prefix;
}

/* with the workers stopped */
static void
srv6_mirror_remove (cradle_mirror_t *m)
{
  cradle_srv6_main_t *tm = &cradle_srv6_main;
  cradle_l3_main_t *lm = &cradle_l3_main;
  cradle_mirror_ctx_t *ctx = srv6_mirror_ctx_find (m->ctx);
  srv6_mirror_key_t key;
  fib_prefix_t pfx;
  hash_pair_t *hp;

  srv6_mirror_prefix (m, &pfx);
  fib_table_entry_special_remove (ctx->fib_index, &pfx, lm->fib_src);

  srv6_mirror_key (m->ctx, &m->prefix, m->len, &key);
  if ((hp = hash_get_pair_mem (tm->mirror_by_key, &key)))
    {
      void *stored = uword_to_pointer (hp->key, void *);

      hash_unset_mem (tm->mirror_by_key, &key);
      clib_mem_free (stored);
    }

  srv6_mirror_ctx_unref (m->ctx);
  pool_put (tm->mirrors, m);
}

static int
srv6_mirror_add (vlib_main_t *vm, cradle_req_t *r, l3_err_t *e)
{
  cradle_srv6_main_t *tm = &cradle_srv6_main;
  cradle_l3_main_t *lm = &cradle_l3_main;
  u32 behavior = r->add_mirror_route.behavior;
  u32 table_id = r->add_mirror_route.table_id;
  u8 len = r->add_mirror_route.prefix.len;
  dpo_id_t dpo = DPO_INVALID;
  cradle_mirror_ctx_t *ctx;
  srv6_mirror_key_t *key;
  ip6_address_t prefix;
  cradle_mirror_t *m;
  cradle_table_t *t;
  fib_prefix_t pfx;

  clib_memcpy (&prefix, r->add_mirror_route.prefix.addr, sizeof (prefix));

  if (behavior != CRADLE_SRV6_BH_END_DT4 && behavior != CRADLE_SRV6_BH_END_DT6 &&
      behavior != CRADLE_SRV6_BH_END_DT46)
    return l3_fail (e, CRADLE_STATUS_INVALID_ARGUMENT,
		    "%U is not what is done with the packet of a VRF", format_cradle_srv6_behavior,
		    behavior);
  if ((t = l3_table_get (vm, table_id)) == 0)
    return l3_fail (e, CRADLE_STATUS_INVALID_ARGUMENT, "%u is not the id of a table", table_id);

  vlib_worker_thread_barrier_sync (vm);
  if ((m = srv6_mirror_find (r->add_mirror_route.ctx, &prefix, len)))
    {
      /* set again: the object of the FIB stays, and says what it is told now */
      m->behavior = behavior;
      m->table_id = table_id;
      clib_memcpy (m->fib_index, t->fib_index, sizeof (m->fib_index));
      m->epoch = lm->epoch;
      vlib_worker_thread_barrier_release (vm);
      tm->n_mirror_adds++;
      return 0;
    }

  ctx = srv6_mirror_ctx_ref (r->add_mirror_route.ctx);

  pool_get_zero (tm->mirrors, m);
  m->ctx = ctx->id;
  m->prefix = prefix;
  m->len = len;
  m->behavior = behavior;
  m->table_id = table_id;
  clib_memcpy (m->fib_index, t->fib_index, sizeof (m->fib_index));
  m->epoch = lm->epoch;

  key = clib_mem_alloc (sizeof (*key));
  srv6_mirror_key (m->ctx, &prefix, len, key);
  hash_set_mem (tm->mirror_by_key, key, m - tm->mirrors);

  srv6_mirror_prefix (m, &pfx);
  dpo_set (&dpo, tm->mirror_dpo_type, DPO_PROTO_IP6, m - tm->mirrors);
  fib_table_entry_special_dpo_update (ctx->fib_index, &pfx, lm->fib_src, FIB_ENTRY_FLAG_EXCLUSIVE,
				      &dpo);
  dpo_reset (&dpo);
  vlib_worker_thread_barrier_release (vm);

  tm->n_mirror_adds++;
  return 0;
}

void
cradle_srv6_add_mirror_route (vlib_main_t *vm, cradle_req_t *r)
{
  cradle_srv6_main_t *tm = &cradle_srv6_main;
  l3_err_t e;

  if (srv6_mirror_add (vm, r, &e) < 0)
    {
      u8 *s = format (0, "mirror route %U/%u of context %u: %s%c", format_ip6_address,
		      r->add_mirror_route.prefix.addr, r->add_mirror_route.prefix.len,
		      r->add_mirror_route.ctx, e.msg, 0);

      tm->n_mirror_errors++;
      cradle_req_fail (r, e.status, (char *) s);
      vec_free (s);
    }
}

/* One which is not there is gone already. */
void
cradle_srv6_del_mirror_route (vlib_main_t *vm, cradle_req_t *r)
{
  cradle_srv6_main_t *tm = &cradle_srv6_main;
  ip6_address_t prefix;
  cradle_mirror_t *m;

  clib_memcpy (&prefix, r->del_mirror_route.prefix.addr, sizeof (prefix));
  if ((m = srv6_mirror_find (r->del_mirror_route.ctx, &prefix, r->del_mirror_route.prefix.len)) ==
      0)
    return;

  tm->n_mirror_dels++;
  vlib_worker_thread_barrier_sync (vm);
  srv6_mirror_remove (m);
  vlib_worker_thread_barrier_release (vm);
}

/*
 * Replication segments, see cradle_repl_seg_t
 *
 * The SID of a segment is set as the other SIDs are, with the behaviour
 * End.Replicate, and the segment with a call of its own, in either order:
 * a packet to a SID which has no segment yet is dropped.
 */

static cradle_repl_seg_t *
srv6_repl_seg_find (const ip6_address_t *sid)
{
  cradle_srv6_main_t *tm = &cradle_srv6_main;
  uword *p = hash_get_mem (tm->repl_seg_by_sid, sid);

  return p ? pool_elt_at_index (tm->repl_segs, p[0]) : 0;
}

static void
srv6_repl_branches_free (cradle_repl_seg_branch_t *branches)
{
  cradle_repl_seg_branch_t *b;

  vec_foreach (b, branches)
    if (b->adj != ADJ_INDEX_INVALID)
      adj_unlock (b->adj);
  vec_free (branches);
}

u8 *
format_cradle_repl_seg (u8 *s, va_list *args)
{
  cradle_repl_seg_t *seg = va_arg (*args, cradle_repl_seg_t *);
  cradle_repl_seg_branch_t *b;

  s = format (s, "%U", format_ip6_address, &seg->sid);
  if (seg->hop_limit_threshold)
    s = format (s, ", not with a hop limit under %u", seg->hop_limit_threshold);
  vec_foreach (b, seg->branches)
    {
      s = format (s, "\n  to %U", format_ip6_address, &b->sid);
      if (b->nexthop_id)
	s = format (s, " nexthop %u", b->nexthop_id);
      if (b->is_local)
	s = format (s, ", of this router");
    }
  return s;
}

/* with the workers stopped */
static void
srv6_repl_seg_remove (cradle_repl_seg_t *seg)
{
  cradle_srv6_main_t *tm = &cradle_srv6_main;
  hash_pair_t *hp;

  if ((hp = hash_get_pair_mem (tm->repl_seg_by_sid, &seg->sid)))
    {
      void *stored = uword_to_pointer (hp->key, void *);

      hash_unset_mem (tm->repl_seg_by_sid, &seg->sid);
      clib_mem_free (stored);
    }

  srv6_repl_branches_free (seg->branches);
  pool_put (tm->repl_segs, seg);
}

/* The adjacency of a branch which names a nexthop: that of a neighbour and
   nothing more, as a copy is a packet with segments already. It is the one
   the nexthop has now. */
static int
srv6_repl_branch_adj (cradle_repl_seg_branch_t *b, l3_err_t *e)
{
  cradle_nexthop_t *nh = l3_nexthop_find (b->nexthop_id);
  lcp_itf_pair_t *lip;

  if (nh == 0)
    return l3_fail (e, CRADLE_STATUS_NOT_FOUND, "nexthop %u is not set", b->nexthop_id);
  if (!nh->has_gateway || !nh->is_ip6 || (!nh->oif_index && !nh->oif) || vec_len (nh->labels) ||
      vec_len (nh->segs) || nh->irb_remote || nh->has_gtp)
    return l3_fail (e, CRADLE_STATUS_INVALID_ARGUMENT,
		    "nexthop %u is not an IPv6 neighbour at an interface and nothing more",
		    b->nexthop_id);
  if ((lip = l3_pair_find (nh->oif_index, (char *) nh->oif, e)) == 0)
    return -1;

  b->adj =
    adj_nbr_add_or_lock (FIB_PROTOCOL_IP6, VNET_LINK_IP6, &nh->gateway, lip->lip_phy_sw_if_index);
  return 0;
}

static int
srv6_repl_seg_set (vlib_main_t *vm, cradle_req_t *r, l3_err_t *e)
{
  cradle_srv6_main_t *tm = &cradle_srv6_main;
  cradle_l3_main_t *lm = &cradle_l3_main;
  cradle_repl_seg_branch_t *branches = 0, *old;
  cradle_repl_seg_t *seg;
  ip6_address_t sid;

  clib_memcpy (&sid, r->set_repl_seg.sid, sizeof (sid));

  for (u32 i = 0; i < r->set_repl_seg.n_branches; i++)
    {
      const cradle_repl_branch_t *rb = r->set_repl_seg.branches + i;
      cradle_repl_seg_branch_t b = {
	.nexthop_id = rb->nexthop_id,
	.adj = ADJ_INDEX_INVALID,
	.is_local = rb->is_local,
      };
      int rv = 0;

      clib_memcpy (&b.sid, rb->sid, sizeof (b.sid));

      /* its copies would be copied again, and theirs */
      if (ip6_address_is_equal (&b.sid, &sid))
	rv = l3_fail (e, CRADLE_STATUS_INVALID_ARGUMENT, "a branch is the segment itself");
      else if (b.is_local && b.nexthop_id)
	rv = l3_fail (e, CRADLE_STATUS_INVALID_ARGUMENT,
		      "the branch %U is of this router, and names a nexthop", format_ip6_address,
		      &b.sid);
      else if (b.nexthop_id)
	rv = srv6_repl_branch_adj (&b, e);

      if (rv < 0)
	{
	  srv6_repl_branches_free (branches);
	  return -1;
	}
      vec_add1 (branches, b);
    }

  /* the workers read the segments, and find them by their SID */
  vlib_worker_thread_barrier_sync (vm);
  if ((seg = srv6_repl_seg_find (&sid)) == 0)
    {
      ip6_address_t *key = clib_mem_alloc (sizeof (*key));

      pool_get_zero (tm->repl_segs, seg);
      seg->sid = *key = sid;
      hash_set_mem (tm->repl_seg_by_sid, key, seg - tm->repl_segs);
    }

  old = seg->branches;
  seg->branches = branches;
  seg->hop_limit_threshold = r->set_repl_seg.hop_limit_threshold;
  seg->epoch = lm->epoch;
  vlib_worker_thread_barrier_release (vm);

  srv6_repl_branches_free (old);
  tm->n_repl_seg_sets++;
  return 0;
}

void
cradle_srv6_set_repl_seg (vlib_main_t *vm, cradle_req_t *r)
{
  cradle_srv6_main_t *tm = &cradle_srv6_main;
  l3_err_t e;

  if (srv6_repl_seg_set (vm, r, &e) < 0)
    {
      u8 *s = format (0, "replication segment %U: %s%c", format_ip6_address, r->set_repl_seg.sid,
		      e.msg, 0);

      tm->n_repl_seg_errors++;
      cradle_req_fail (r, e.status, (char *) s);
      vec_free (s);
    }
}

/* One which is not there is gone already. */
void
cradle_srv6_del_repl_seg (vlib_main_t *vm, cradle_req_t *r)
{
  cradle_srv6_main_t *tm = &cradle_srv6_main;
  cradle_repl_seg_t *seg;
  ip6_address_t sid;

  clib_memcpy (&sid, r->del_repl_seg.sid, sizeof (sid));
  if ((seg = srv6_repl_seg_find (&sid)) == 0)
    return;

  tm->n_repl_seg_dels++;
  vlib_worker_thread_barrier_sync (vm);
  srv6_repl_seg_remove (seg);
  vlib_worker_thread_barrier_release (vm);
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
cradle_srv6_encap_source (ip6_address_t *addr)
{
  cradle_srv6_main_t *tm = &cradle_srv6_main;

  *addr = tm->has_encap_source ? tm->encap_source : *sr_get_encaps_source ();
}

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
  /* the packets with a frame of a bridge domain in them */
  cradle_l2_srv6_source_changed (vm);
  cradle_xc_srv6_source_changed (vm);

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
    { "repl_segs", pool_elts (tm->repl_segs) },
    { "repl_seg_sets", tm->n_repl_seg_sets },
    { "repl_seg_dels", tm->n_repl_seg_dels },
    { "repl_seg_errors", tm->n_repl_seg_errors },
    { "mirror_routes", pool_elts (tm->mirrors) },
    { "mirror_route_adds", tm->n_mirror_adds },
    { "mirror_route_dels", tm->n_mirror_dels },
    { "mirror_route_errors", tm->n_mirror_errors },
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
  cradle_repl_seg_t *seg;
  u32 *indices = 0, *i;
  cradle_mirror_t *m;
  cradle_sid_t *sid;

  pool_foreach (sid, tm->sids)
    vec_add1 (indices, sid - tm->sids);

  vec_foreach (i, indices)
    srv6_sid_remove (pool_elt_at_index (tm->sids, *i));

  vec_reset_length (indices);
  pool_foreach (m, tm->mirrors)
    vec_add1 (indices, m - tm->mirrors);
  vec_foreach (i, indices)
    srv6_mirror_remove (pool_elt_at_index (tm->mirrors, *i));

  vec_reset_length (indices);
  pool_foreach (seg, tm->repl_segs)
    vec_add1 (indices, seg - tm->repl_segs);
  vec_foreach (i, indices)
    srv6_repl_seg_remove (pool_elt_at_index (tm->repl_segs, *i));

  vec_free (indices);
  pool_free (tm->sids);
  pool_free (tm->mirrors);
  pool_free (tm->repl_segs);

  /* the next client has a source of its own, or none */
  tm->has_encap_source = 0;
  ip6_address_set_zero (&tm->encap_source);
}

u32
cradle_srv6_sweep (vlib_main_t *vm, u16 epoch)
{
  cradle_srv6_main_t *tm = &cradle_srv6_main;
  cradle_repl_seg_t *seg;
  u32 *stale = 0, *i, n;
  cradle_mirror_t *m;
  cradle_sid_t *sid;

  /* the SID of a cross-connect goes with it, see cradle_xc_sweep() */
  pool_foreach (sid, tm->sids)
    if (sid->epoch != epoch && !sid->is_xc)
      vec_add1 (stale, sid - tm->sids);

  vec_foreach (i, stale)
    srv6_sid_remove (pool_elt_at_index (tm->sids, *i));
  n = vec_len (stale);

  vec_reset_length (stale);
  pool_foreach (m, tm->mirrors)
    if (m->epoch != epoch)
      vec_add1 (stale, m - tm->mirrors);
  vec_foreach (i, stale)
    srv6_mirror_remove (pool_elt_at_index (tm->mirrors, *i));
  n += vec_len (stale);

  vec_reset_length (stale);
  pool_foreach (seg, tm->repl_segs)
    if (seg->epoch != epoch)
      vec_add1 (stale, seg - tm->repl_segs);
  vec_foreach (i, stale)
    srv6_repl_seg_remove (pool_elt_at_index (tm->repl_segs, *i));
  n += vec_len (stale);

  vec_free (stale);
  return n;
}

void
cradle_srv6_epoch_restart (void)
{
  cradle_srv6_main_t *tm = &cradle_srv6_main;
  cradle_repl_seg_t *seg;
  cradle_mirror_t *m;
  cradle_sid_t *sid;

  pool_foreach (sid, tm->sids)
    sid->epoch = 0;
  pool_foreach (m, tm->mirrors)
    m->epoch = 0;
  pool_foreach (seg, tm->repl_segs)
    seg->epoch = 0;
}

int
cradle_srv6_table_is_used (u32 table_id)
{
  cradle_srv6_main_t *tm = &cradle_srv6_main;
  cradle_mirror_t *m;
  cradle_sid_t *sid;

  pool_foreach (sid, tm->sids)
    if (sid->has_table && sid->table_id == table_id)
      return 1;
  pool_foreach (m, tm->mirrors)
    if (m->table_id == table_id)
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
  tm->repl_seg_by_sid = hash_create_mem (0, sizeof (ip6_address_t), sizeof (uword));
  tm->mirror_by_key = hash_create_mem (0, sizeof (srv6_mirror_key_t), sizeof (uword));
  tm->mirror_dpo_type = dpo_register_new_type (&srv6_mirror_dpo_vft, srv6_mirror_nodes);

  tm->dt46_dpo_type = dpo_register_new_type (&srv6_dt46_dpo_vft, srv6_dt46_nodes);

  rv = sr_localsid_register_function (
    vm, (u8 *) "cradle End.DT46", (u8 *) "cradle.dt46",
    (u8 *) "Endpoint with decapsulation and a lookup of the IPv4 or IPv6 packet in a table",
    (u8 *) "<table-id>", 128, &tm->dt46_dpo_type, format_srv6_dt46, unformat_srv6_dt46,
    srv6_dt46_creation, srv6_dt46_removal);
  if (rv < 0)
    return clib_error_return (0, "the SRv6 of VPP did not take the End.DT46 behaviour");

  tm->dt46_behavior = rv;

  tm->dt2_dpo_type = dpo_register_new_type (&srv6_dt2_dpo_vft, srv6_dt2_nodes);
  rv = sr_localsid_register_function (
    vm, (u8 *) "cradle End.DT2", (u8 *) "cradle.dt2",
    (u8 *) "Endpoint with decapsulation of a frame, of a bridge domain or of a cross-connect",
    (u8 *) "", 128, &tm->dt2_dpo_type, format_srv6_dt2, unformat_srv6_dt2, srv6_dt2_creation,
    srv6_dt2_removal);
  if (rv < 0)
    return clib_error_return (0, "the SRv6 of VPP did not take the End.DT2 behaviour");

  tm->dt2_behavior = rv;

  tm->end_dpo_type = dpo_register_new_type (&srv6_end_dpo_vft, srv6_end_nodes);
  rv = sr_localsid_register_function (
    vm, (u8 *) "cradle End", (u8 *) "cradle.end",
    (u8 *) "Endpoint with what VPP's own does not do: USP and USD, a table, REPLACE-C-SID, End.M "
	   "and End.Replicate",
    (u8 *) "", 128, &tm->end_dpo_type, format_srv6_end, unformat_srv6_end, srv6_end_creation,
    srv6_end_removal);
  if (rv < 0)
    return clib_error_return (0, "the SRv6 of VPP did not take the End behaviour");

  tm->end_behavior = rv;
  return 0;
}

VLIB_INIT_FUNCTION (cradle_srv6_init) = {
  .runs_after = VLIB_INITS ("sr_localsids_init"),
};
