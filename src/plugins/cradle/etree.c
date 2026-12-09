/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Kunihiro Ishiguro
 */

/* E-Tree, see etree.h. The node which is on the output of a leaf port is in
   relay_node.c. */

#include <cradle/cradle.h>
#include <cradle/etree.h>
#include <cradle/relay.h>
#include <vnet/feature/feature.h>
#include <vnet/l2/l2_in_out_feat_arc.h>

cradle_etree_main_t cradle_etree_main;

static const char *etree_out_arcs[] = { "l2-output-ip4", "l2-output-ip6", "l2-output-nonip" };

static u16
etree_epoch (void)
{
  return cradle_l3_main.epoch;
}

/*
 * The leaf ports
 */

int
cradle_etree_port_is_leaf (const cradle_port_t *port)
{
  cradle_etree_main_t *em = &cradle_etree_main;

  return hash_elts (em->leaf_by_port) && hash_get_mem (em->leaf_by_port, port->name) != 0;
}

/* The feature of the plugin on the output of the interface, for a frame of
   each kind VPP tells apart there. */
static void
etree_port_feature (vlib_main_t *vm, u32 sw_if_index, int is_on)
{
  vlib_worker_thread_barrier_sync (vm);
  for (int i = 0; i < ARRAY_LEN (etree_out_arcs); i++)
    vnet_l2_feature_enable_disable (etree_out_arcs[i], "cradle-etree-out", sw_if_index, is_on, 0,
				    0);
  vlib_worker_thread_barrier_release (vm);
}

/* The port is what the client said it is: with the feature and as where
   the frames of a leaf come in, or without. */
static void
etree_port_update (vlib_main_t *vm, cradle_port_t *port)
{
  cradle_etree_main_t *em = &cradle_etree_main;
  u32 port_index = port - cradle_l3_main.ports;
  u8 is_leaf = port->is_l2 && cradle_etree_port_is_leaf (port);

  vec_validate (em->port_is_leaf, port_index);
  if (em->port_is_leaf[port_index] != is_leaf)
    {
      etree_port_feature (vm, port->sw_if_index, is_leaf);
      em->port_is_leaf[port_index] = is_leaf;
      em->n_leaf_ports += is_leaf ? 1 : -1;
    }

  if (port->is_l2)
    cradle_l2_port_origin_update (vm, port);
}

void
cradle_etree_port_joined (vlib_main_t *vm, cradle_port_t *port)
{
  if (hash_elts (cradle_etree_main.leaf_by_port))
    etree_port_update (vm, port);
}

void
cradle_etree_port_leaves (vlib_main_t *vm, cradle_port_t *port, int is_valid)
{
  cradle_etree_main_t *em = &cradle_etree_main;
  u32 port_index = port - cradle_l3_main.ports;

  if (port_index >= vec_len (em->port_is_leaf) || !em->port_is_leaf[port_index])
    return;

  if (is_valid)
    etree_port_feature (vm, port->sw_if_index, 0);
  em->port_is_leaf[port_index] = 0;
  em->n_leaf_ports--;
}

static void
etree_leaf_free (cradle_etree_leaf_t *leaf)
{
  cradle_etree_main_t *em = &cradle_etree_main;

  hash_unset_mem (em->leaf_by_port, leaf->name);
  vec_free (leaf->name);
  pool_put (em->leaves, leaf);
}

void
cradle_etree_set_role (vlib_main_t *vm, cradle_req_t *r)
{
  cradle_etree_main_t *em = &cradle_etree_main;
  const char *name = r->set_etree_role.port;
  uword *p = hash_get_mem (em->leaf_by_port, name);
  cradle_etree_leaf_t *leaf = p ? pool_elt_at_index (em->leaves, p[0]) : 0;
  cradle_port_t *port;

  if (name[0] == 0)
    {
      em->n_errors++;
      cradle_req_fail (r, CRADLE_STATUS_INVALID_ARGUMENT, "the port of the role is not named");
      return;
    }

  if (r->set_etree_role.is_leaf)
    {
      if (leaf == 0)
	{
	  pool_get_zero (em->leaves, leaf);
	  leaf->name = format (0, "%s%c", name, 0);
	  hash_set_mem (em->leaf_by_port, leaf->name, leaf - em->leaves);
	}
      leaf->epoch = etree_epoch ();
    }
  else if (leaf)
    etree_leaf_free (leaf);
  em->n_roles++;

  if ((port = l3_port_find (name)))
    etree_port_update (vm, port);
}

/*
 * The label of the leaves
 */

void
cradle_etree_set_leaf_label (vlib_main_t *vm, cradle_req_t *r)
{
  cradle_etree_main_t *em = &cradle_etree_main;
  u32 label = r->set_etree_leaf_label.label;

  if (label && (label < CRADLE_LABEL_MIN_UNRESERVED || label > CRADLE_LABEL_MAX))
    {
      l3_err_t e;

      em->n_errors++;
      l3_fail (&e, CRADLE_STATUS_INVALID_ARGUMENT,
	       "label %u of the leaves: reserved, or not a label of 20 bits", label);
      cradle_req_fail (r, e.status, e.msg);
      return;
    }

  em->leaf_label_epoch = etree_epoch ();
  if (em->leaf_label == label)
    return;

  em->leaf_label = label;
  cradle_l2_etree_label_changed (vm);
}

void
cradle_etree_set_leaf_arg (vlib_main_t *vm, cradle_req_t *r)
{
  cradle_etree_main_t *em = &cradle_etree_main;

  em->leaf_arg_epoch = etree_epoch ();
  /* one word, which a worker reads whole */
  em->leaf_arg = r->set_etree_leaf_arg.arg;
}

/*
 * The routers which have leaves alone, and those which get nothing of a leaf
 */

int
cradle_etree_is_leaf_only (u32 bd_id, const ip46_address_t *addr)
{
  cradle_etree_main_t *em = &cradle_etree_main;
  cradle_etree_leaf_only_key_t key = { .bd_id = bd_id, .addr = *addr };

  return hash_elts (em->leaf_only) && hash_get_mem (em->leaf_only, &key) != 0;
}

int
cradle_etree_is_root_only (const ip46_address_t *addr, u32 label)
{
  cradle_etree_main_t *em = &cradle_etree_main;
  cradle_etree_root_only_key_t key = { .addr = *addr, .label = label };

  return hash_elts (em->root_only) && hash_get_mem (em->root_only, &key) != 0;
}

/* Whether what the key says is so, as the client said last. The value is
   the epoch it was said in. */
static void
etree_mark (uword **h, const void *key, uword size, int is_set)
{
  uword *p = hash_get_mem (*h, key);

  if (is_set && p)
    p[0] = etree_epoch ();
  else if (is_set)
    cradle_l2_hash_set (h, key, size, etree_epoch ());
  else if (p)
    cradle_l2_hash_unset (h, key);
}

void
cradle_etree_set_remote (vlib_main_t *vm, cradle_req_t *r)
{
  cradle_etree_main_t *em = &cradle_etree_main;
  cradle_etree_leaf_only_key_t key = { .bd_id = r->set_etree_remote.bd };

  l3_mk_addr (&r->set_etree_remote.addr, &key.addr);
  if (key.bd_id == 0 || ip46_address_is_zero (&key.addr))
    {
      em->n_errors++;
      cradle_req_fail (
	r, CRADLE_STATUS_INVALID_ARGUMENT,
	"a router which has leaves alone is named by its address and a bridge domain");
      return;
    }

  etree_mark (&em->leaf_only, &key, sizeof (key), r->set_etree_remote.is_leaf_only);
  em->n_remotes++;
  cradle_l2_etree_remote_changed (vm, &key.addr);
}

void
cradle_etree_set_root_only (vlib_main_t *vm, cradle_req_t *r)
{
  cradle_etree_main_t *em = &cradle_etree_main;
  cradle_etree_root_only_key_t key = { .label = r->set_etree_root_only.label };

  l3_mk_addr (&r->set_etree_root_only.addr, &key.addr);
  if (ip46_address_is_zero (&key.addr))
    {
      em->n_errors++;
      cradle_req_fail (r, CRADLE_STATUS_INVALID_ARGUMENT,
		       "a router which gets nothing of a leaf is named by its address");
      return;
    }

  etree_mark (&em->root_only, &key, sizeof (key), r->set_etree_root_only.is_root_only);
  em->n_remotes++;
  cradle_l2_etree_remote_changed (vm, &key.addr);
}

/*
 * The filters
 */

u32
cradle_etree_filter_get (vlib_main_t *vm, u32 bd_index, u32 sw_if_index)
{
  cradle_etree_main_t *em = &cradle_etree_main;
  uword *p = hash_get (em->filter_by_target, sw_if_index);
  cradle_etree_filter_t *f;
  cradle_relay_t *r;
  int rv;

  if (p)
    {
      f = pool_elt_at_index (em->filters, p[0]);
      f->n_refs++;
      return cradle_relay_get (f->relay)->sw_if_index;
    }

  pool_get_zero (em->filters, f);
  /* among the interfaces of the other routers, as what it stands before */
  if ((rv = cradle_relay_add (vm, bd_index, CRADLE_L2_REMOTE_SHG, 0 /* is_flooded */, &f->relay)))
    {
      log_err ("VPP did not make the relay for the addresses of leaves, error %d", rv);
      em->n_errors++;
      pool_put (em->filters, f);
      return ~0;
    }

  f->target = sw_if_index;
  f->n_refs = 1;
  hash_set (em->filter_by_target, sw_if_index, f - em->filters);

  cradle_relay_change_begin (vm);
  r = cradle_relay_get (f->relay);
  r->target = sw_if_index;
  r->flags = CRADLE_RELAY_F_NOT_LEAF;
  cradle_relay_change_end (vm);

  return r->sw_if_index;
}

void
cradle_etree_filter_put (vlib_main_t *vm, u32 sw_if_index)
{
  cradle_etree_main_t *em = &cradle_etree_main;
  uword *p = hash_get (em->filter_by_target, sw_if_index);
  cradle_etree_filter_t *f;

  if (p == 0)
    return;

  f = pool_elt_at_index (em->filters, p[0]);
  if (--f->n_refs)
    return;

  cradle_relay_del (vm, f->relay);
  hash_unset (em->filter_by_target, sw_if_index);
  pool_put (em->filters, f);
}

/*
 * A session ends, or a resync
 */

int
cradle_etree_is_empty (void)
{
  cradle_etree_main_t *em = &cradle_etree_main;

  return pool_elts (em->leaves) == 0 && em->leaf_label == 0 && em->leaf_arg == 0 &&
	 hash_elts (em->leaf_only) == 0 && hash_elts (em->root_only) == 0;
}

static void
etree_marks_free (uword **h)
{
  hash_pair_t *hp;
  void **keys = 0, **key;

  hash_foreach_pair (hp, *h, ({ vec_add1 (keys, uword_to_pointer (hp->key, void *)); }));
  vec_foreach (key, keys)
    cradle_l2_hash_unset (h, *key);
  vec_free (keys);
}

/* Everything the client said is no longer so. The bridge domains and the
   remotes are told by who calls this, see cradle_l2_flush(). */
void
cradle_etree_flush (vlib_main_t *vm)
{
  cradle_etree_main_t *em = &cradle_etree_main;
  cradle_etree_leaf_t *leaf;
  u32 *leaves = 0, *i;

  pool_foreach (leaf, em->leaves)
    vec_add1 (leaves, leaf - em->leaves);

  vec_foreach (i, leaves)
    {
      cradle_port_t *port;
      u8 *name;

      leaf = pool_elt_at_index (em->leaves, *i);
      name = vec_dup (leaf->name);
      etree_leaf_free (leaf);
      if ((port = l3_port_find ((char *) name)))
	etree_port_update (vm, port);
      vec_free (name);
    }
  vec_free (leaves);

  em->leaf_label = 0;
  em->leaf_arg = 0;
  etree_marks_free (&em->leaf_only);
  etree_marks_free (&em->root_only);
}

/* The keys of a hash whose value is not the epoch, which the caller
   frees. */
static void **
etree_marks_stale (uword *h, u16 epoch)
{
  void **keys = 0;
  hash_pair_t *hp;

  hash_foreach_pair (hp, h, ({
		       if (hp->value[0] != epoch)
			 vec_add1 (keys, uword_to_pointer (hp->key, void *));
		     }));
  return keys;
}

/* What was not said again in the epoch is no longer so. */
void
cradle_etree_sweep (vlib_main_t *vm, u16 epoch)
{
  cradle_etree_main_t *em = &cradle_etree_main;
  cradle_etree_leaf_t *leaf;
  u32 *leaves = 0, *i;
  void **keys, **key;

  pool_foreach (leaf, em->leaves)
    if (leaf->epoch != epoch)
      vec_add1 (leaves, leaf - em->leaves);

  vec_foreach (i, leaves)
    {
      cradle_port_t *port;
      u8 *name;

      leaf = pool_elt_at_index (em->leaves, *i);
      name = vec_dup (leaf->name);
      etree_leaf_free (leaf);
      if ((port = l3_port_find ((char *) name)))
	etree_port_update (vm, port);
      vec_free (name);
    }
  vec_free (leaves);

  if (em->leaf_label && em->leaf_label_epoch != epoch)
    {
      em->leaf_label = 0;
      cradle_l2_etree_label_changed (vm);
    }

  if (em->leaf_arg && em->leaf_arg_epoch != epoch)
    em->leaf_arg = 0;

  keys = etree_marks_stale (em->leaf_only, epoch);
  vec_foreach (key, keys)
    {
      cradle_etree_leaf_only_key_t k = *(cradle_etree_leaf_only_key_t *) *key;

      cradle_l2_hash_unset (&em->leaf_only, &k);
      cradle_l2_etree_remote_changed (vm, &k.addr);
    }
  vec_free (keys);

  keys = etree_marks_stale (em->root_only, epoch);
  vec_foreach (key, keys)
    {
      cradle_etree_root_only_key_t k = *(cradle_etree_root_only_key_t *) *key;

      cradle_l2_hash_unset (&em->root_only, &k);
      cradle_l2_etree_remote_changed (vm, &k.addr);
    }
  vec_free (keys);
}

void
cradle_etree_epoch_restart (void)
{
  cradle_etree_main_t *em = &cradle_etree_main;
  cradle_etree_leaf_t *leaf;
  hash_pair_t *hp;

  pool_foreach (leaf, em->leaves)
    leaf->epoch = 0;
  em->leaf_label_epoch = 0;
  em->leaf_arg_epoch = 0;
  hash_foreach_pair (hp, em->leaf_only, ({ hp->value[0] = 0; }));
  hash_foreach_pair (hp, em->root_only, ({ hp->value[0] = 0; }));
}

int
cradle_etree_add_stats (cradle_req_t *r)
{
  cradle_etree_main_t *em = &cradle_etree_main;
  struct
  {
    char *name;
    u64 value;
  } stats[] = {
    { "etree_leaves", pool_elts (em->leaves) },
    { "etree_leaf_ports", em->n_leaf_ports },
    { "etree_leaf_only", hash_elts (em->leaf_only) },
    { "etree_root_only", hash_elts (em->root_only) },
    { "etree_filters", pool_elts (em->filters) },
    { "etree_roles", em->n_roles },
    { "etree_remotes", em->n_remotes },
    { "etree_errors", em->n_errors },
  };

  for (int i = 0; i < ARRAY_LEN (stats); i++)
    if (cradle_req_add_stat (r, stats[i].name, stats[i].value) < 0)
      return -1;

  return 0;
}

void
cradle_etree_show (vlib_main_t *vm)
{
  cradle_etree_main_t *em = &cradle_etree_main;
  vnet_main_t *vnm = vnet_get_main ();
  cradle_etree_filter_t *f;
  cradle_etree_leaf_t *leaf;
  hash_pair_t *hp;

  pool_foreach (leaf, em->leaves)
    {
      cradle_port_t *port = l3_port_find ((char *) leaf->name);
      u32 port_index = port ? port - cradle_l3_main.ports : ~0;

      vlib_cli_output (vm, "leaf port %s%s", leaf->name,
		       port_index < vec_len (em->port_is_leaf) && em->port_is_leaf[port_index] ?
			 "" :
			 ": not a port of a bridge domain");
    }

  if (em->leaf_label)
    vlib_cli_output (vm, "label of the leaves %u", em->leaf_label);
  if (em->leaf_arg)
    vlib_cli_output (vm, "argument of the leaves %u", em->leaf_arg);

  hash_foreach_pair (hp, em->leaf_only, ({
		       cradle_etree_leaf_only_key_t *k = uword_to_pointer (hp->key, void *);

		       vlib_cli_output (vm, "bridge domain %u: %U has leaves alone", k->bd_id,
					format_ip46_address, &k->addr, IP46_TYPE_ANY);
		     }));

  hash_foreach_pair (hp, em->root_only, ({
		       cradle_etree_root_only_key_t *k = uword_to_pointer (hp->key, void *);
		       u8 *s = format (0, "%U", format_ip46_address, &k->addr, IP46_TYPE_ANY);

		       if (k->label)
			 s = format (s, " label %u", k->label);
		       vlib_cli_output (vm, "%v gets nothing of a leaf", s);
		       vec_free (s);
		     }));

  pool_foreach (f, em->filters)
    vlib_cli_output (vm, "%U: %u addresses of leaves, at %U", format_vnet_sw_if_index_name, vnm,
		     f->target, f->n_refs, format_vnet_sw_if_index_name, vnm,
		     cradle_relay_get (f->relay)->sw_if_index);
}

VNET_FEATURE_INIT (cradle_etree_out_ip4, static) = {
  .arc_name = "l2-output-ip4",
  .node_name = "cradle-etree-out",
  .runs_before = VNET_FEATURES ("l2-output-feat-arc-end"),
};

VNET_FEATURE_INIT (cradle_etree_out_ip6, static) = {
  .arc_name = "l2-output-ip6",
  .node_name = "cradle-etree-out",
  .runs_before = VNET_FEATURES ("l2-output-feat-arc-end"),
};

VNET_FEATURE_INIT (cradle_etree_out_nonip, static) = {
  .arc_name = "l2-output-nonip",
  .node_name = "cradle-etree-out",
  .runs_before = VNET_FEATURES ("l2-output-feat-arc-end"),
};

static clib_error_t *
cradle_etree_init (vlib_main_t *vm)
{
  cradle_etree_main_t *em = &cradle_etree_main;

  em->leaf_by_port = hash_create_string (0, sizeof (uword));
  em->leaf_only = hash_create_mem (0, sizeof (cradle_etree_leaf_only_key_t), sizeof (uword));
  em->root_only = hash_create_mem (0, sizeof (cradle_etree_root_only_key_t), sizeof (uword));
  return 0;
}

VLIB_INIT_FUNCTION (cradle_etree_init);
