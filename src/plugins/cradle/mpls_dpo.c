/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Kunihiro Ishiguro
 */

/* The object of mpls_dpo.h. The node which the packets go through is in
   mpls_node.c. */

#include <cradle/mpls_dpo.h>

#include <vnet/dpo/lookup_dpo.h>
#include <vnet/dpo/mpls_disposition.h>
#include <vnet/fib/fib_table.h>
#include <vnet/interface_funcs.h>

cradle_mpls_dpo_main_t cradle_mpls_dpo_main;

static const dpo_proto_t cradle_mpls_ip_protos[2] = { DPO_PROTO_IP4, DPO_PROTO_IP6 };

void
cradle_mpls_ip_dpo_create (u32 fib_index4, u32 fib_index6, int is_uniform, dpo_id_t *dpo)
{
  cradle_mpls_dpo_main_t *dm = &cradle_mpls_dpo_main;
  fib_mpls_lsp_mode_t mode = is_uniform ? FIB_MPLS_LSP_MODE_UNIFORM : FIB_MPLS_LSP_MODE_PIPE;
  cradle_mpls_ip_t *d;

  pool_get_aligned_zero (dm->pool, d, CLIB_CACHE_LINE_BYTES);
  d->fib_index[0] = fib_index4;
  d->fib_index[1] = fib_index6;
  d->is_uniform = is_uniform != 0;

  for (int i = 0; i < 2; i++)
    {
      dpo_id_t lookup = DPO_INVALID, disp = DPO_INVALID;

      lookup_dpo_add_or_lock_w_fib_index (d->fib_index[i], cradle_mpls_ip_protos[i], LOOKUP_UNICAST,
					  LOOKUP_INPUT_DST_ADDR, LOOKUP_TABLE_FROM_CONFIG, &lookup);
      mpls_disp_dpo_create (cradle_mpls_ip_protos[i], ~0, mode, &lookup, &disp);
      dpo_stack (dm->dpo_type, DPO_PROTO_MPLS, &d->child[i], &disp);
      dpo_reset (&disp);
      dpo_reset (&lookup);
    }

  dpo_set (dpo, dm->dpo_type, DPO_PROTO_MPLS, d - dm->pool);
}

static void
cradle_mpls_ip_dpo_lock (dpo_id_t *dpo)
{
  pool_elt_at_index (cradle_mpls_dpo_main.pool, dpo->dpoi_index)->locks++;
}

static void
cradle_mpls_ip_dpo_unlock (dpo_id_t *dpo)
{
  cradle_mpls_dpo_main_t *dm = &cradle_mpls_dpo_main;
  cradle_mpls_ip_t *d = pool_elt_at_index (dm->pool, dpo->dpoi_index);

  if (--d->locks)
    return;

  dpo_reset (&d->child[0]);
  dpo_reset (&d->child[1]);
  pool_put (dm->pool, d);
}

static u8 *
format_cradle_mpls_ip_dpo (u8 *s, va_list *args)
{
  index_t index = va_arg (*args, index_t);
  u32 indent = va_arg (*args, u32);
  cradle_mpls_ip_t *d = pool_elt_at_index (cradle_mpls_dpo_main.pool, index);

  s = format (s, "cradle-mpls-pop-ip: ip4 table %u, ip6 table %u, %s",
	      fib_table_get_table_id (d->fib_index[0], FIB_PROTOCOL_IP4),
	      fib_table_get_table_id (d->fib_index[1], FIB_PROTOCOL_IP6),
	      d->is_uniform ? "uniform" : "pipe");
  for (int i = 0; i < 2; i++)
    s =
      format (s, "\n%U%U", format_white_space, indent + 2, format_dpo_id, &d->child[i], indent + 4);
  return s;
}

const static dpo_vft_t cradle_mpls_ip_dpo_vft = {
  .dv_lock = cradle_mpls_ip_dpo_lock,
  .dv_unlock = cradle_mpls_ip_dpo_unlock,
  .dv_format = format_cradle_mpls_ip_dpo,
};

/* The label is on the packets of an MPLS FIB, and nowhere else. */
const static char *const cradle_mpls_ip_mpls_nodes[] = {
  "cradle-mpls-pop-ip",
  NULL,
};

const static char *const *const cradle_mpls_ip_nodes[DPO_PROTO_NUM] = {
  [DPO_PROTO_MPLS] = cradle_mpls_ip_mpls_nodes,
};

/*
 * The second label of a bridge domain
 */

static cradle_mpls_l2_t *
cradle_mpls_l2_get (u32 bd_index)
{
  cradle_mpls_dpo_main_t *dm = &cradle_mpls_dpo_main;
  u32 n = vec_len (dm->l2);

  vec_validate (dm->l2, bd_index);
  for (; n < vec_len (dm->l2); n++)
    dm->l2[n].sw_if_index = ~0;
  return &dm->l2[bd_index];
}

void
cradle_mpls_l2_dpo_set (vlib_main_t *vm, u32 bd_index, dpo_id_t *dpo)
{
  cradle_mpls_dpo_main_t *dm = &cradle_mpls_dpo_main;

  if (bd_index >= vec_len (dm->l2))
    {
      vlib_worker_thread_barrier_sync (vm);
      cradle_mpls_l2_get (bd_index);
      vlib_worker_thread_barrier_release (vm);
    }
  dpo_set (dpo, dm->l2_dpo_type, DPO_PROTO_MPLS, bd_index);
}

void
cradle_mpls_l2_set (vlib_main_t *vm, u32 bd_index, u32 label, u32 sw_if_index)
{
  cradle_mpls_l2_label_t *e;
  cradle_mpls_l2_t *l;

  vlib_worker_thread_barrier_sync (vm);
  l = cradle_mpls_l2_get (bd_index);

  if (label == 0)
    l->sw_if_index = sw_if_index;
  else
    {
      vec_foreach (e, l->labels)
	if (e->label == label)
	  break;

      if (e < vec_end (l->labels))
	{
	  if (sw_if_index == ~0)
	    vec_del1 (l->labels, e - l->labels);
	  else
	    e->sw_if_index = sw_if_index;
	}
      else if (sw_if_index != ~0)
	{
	  cradle_mpls_l2_label_t new = { .label = label, .sw_if_index = sw_if_index };

	  vec_add1 (l->labels, new);
	}
    }
  vlib_worker_thread_barrier_release (vm);
}

/* the object is the bridge domain's, and is there while it is */
static void
cradle_mpls_l2_dpo_lock (dpo_id_t *dpo)
{
}

static void
cradle_mpls_l2_dpo_unlock (dpo_id_t *dpo)
{
}

static u8 *
format_cradle_mpls_l2_dpo (u8 *s, va_list *args)
{
  index_t index = va_arg (*args, index_t);
  u32 indent = va_arg (*args, u32);
  cradle_mpls_l2_t *l = vec_elt_at_index (cradle_mpls_dpo_main.l2, index);
  vnet_main_t *vnm = vnet_get_main ();
  cradle_mpls_l2_label_t *e;

  s = format (s, "cradle-mpls-pop-l2: bridge domain index %u", index);
  if (l->sw_if_index != ~0)
    s = format (s, ", at %U", format_vnet_sw_if_index_name, vnm, l->sw_if_index);
  vec_foreach (e, l->labels)
    s = format (s, "\n%Uunder label %u at %U", format_white_space, indent + 2, e->label,
		format_vnet_sw_if_index_name, vnm, e->sw_if_index);
  return s;
}

const static dpo_vft_t cradle_mpls_l2_dpo_vft = {
  .dv_lock = cradle_mpls_l2_dpo_lock,
  .dv_unlock = cradle_mpls_l2_dpo_unlock,
  .dv_format = format_cradle_mpls_l2_dpo,
};

const static char *const cradle_mpls_l2_mpls_nodes[] = {
  "cradle-mpls-pop-l2",
  NULL,
};

const static char *const *const cradle_mpls_l2_nodes[DPO_PROTO_NUM] = {
  [DPO_PROTO_MPLS] = cradle_mpls_l2_mpls_nodes,
};

static clib_error_t *
cradle_mpls_dpo_init (vlib_main_t *vm)
{
  cradle_mpls_dpo_main.dpo_type =
    dpo_register_new_type (&cradle_mpls_ip_dpo_vft, cradle_mpls_ip_nodes);
  cradle_mpls_dpo_main.l2_dpo_type =
    dpo_register_new_type (&cradle_mpls_l2_dpo_vft, cradle_mpls_l2_nodes);
  return 0;
}

VLIB_INIT_FUNCTION (cradle_mpls_dpo_init);
