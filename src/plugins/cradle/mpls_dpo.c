/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Kunihiro Ishiguro
 */

/* The object of mpls_dpo.h. The node which the packets go through is in
   mpls_node.c. */

#include <cradle/mpls_dpo.h>

#include <vnet/dpo/lookup_dpo.h>
#include <vnet/dpo/mpls_disposition.h>
#include <vnet/fib/fib_table.h>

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

static clib_error_t *
cradle_mpls_dpo_init (vlib_main_t *vm)
{
  cradle_mpls_dpo_main.dpo_type =
    dpo_register_new_type (&cradle_mpls_ip_dpo_vft, cradle_mpls_ip_nodes);
  return 0;
}

VLIB_INIT_FUNCTION (cradle_mpls_dpo_init);
