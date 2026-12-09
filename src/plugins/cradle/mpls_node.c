/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Kunihiro Ishiguro
 */

/* The packets whose last label is popped into a table, see mpls_dpo.h. They
   come from the lookup of the label, which has taken the label off, and go
   to the disposition of VPP for the family they are of. */

#include <vlib/vlib.h>
#include <vnet/vnet.h>

#include <vnet/mpls/packet.h>

#include <cradle/mpls_dpo.h>

typedef enum
{
  CRADLE_MPLS_POP_IP_NEXT_DROP,
  CRADLE_MPLS_POP_IP_N_NEXT,
} cradle_mpls_pop_ip_next_t;

typedef enum
{
  CRADLE_MPLS_POP_IP_ERROR_NOT_IP,
  CRADLE_MPLS_POP_IP_N_ERROR,
} cradle_mpls_pop_ip_error_t;

typedef struct
{
  u32 index;
  u8 version;
} cradle_mpls_pop_ip_trace_t;

#ifndef CLIB_MARCH_VARIANT
static u8 *
format_cradle_mpls_pop_ip_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  cradle_mpls_pop_ip_trace_t *t = va_arg (*args, cradle_mpls_pop_ip_trace_t *);

  if (t->version == 4 || t->version == 6)
    return format (s, "cradle-mpls-pop-ip: %u, the packet is IPv%u", t->index, t->version);
  return format (s, "cradle-mpls-pop-ip: %u, the packet is not IP, its first four bits are %u",
		 t->index, t->version);
}
#endif

VLIB_NODE_FN (cradle_mpls_pop_ip_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  cradle_mpls_dpo_main_t *dm = &cradle_mpls_dpo_main;
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b = bufs;
  u16 nexts[VLIB_FRAME_SIZE], *next = nexts;
  u32 *from = vlib_frame_vector_args (frame);
  u32 n_left = frame->n_vectors;

  vlib_get_buffers (vm, from, bufs, n_left);

  while (n_left)
    {
      u32 index = vnet_buffer (b[0])->ip.adj_index[VLIB_TX];
      cradle_mpls_ip_t *d = pool_elt_at_index (dm->pool, index);
      u8 version = *(u8 *) vlib_buffer_get_current (b[0]) >> 4;

      if (PREDICT_TRUE (version == 4 || version == 6))
	{
	  const dpo_id_t *child = &d->child[version == 6];

	  vnet_buffer (b[0])->ip.adj_index[VLIB_TX] = child->dpoi_index;
	  next[0] = child->dpoi_next_node;
	}
      else
	{
	  b[0]->error = node->errors[CRADLE_MPLS_POP_IP_ERROR_NOT_IP];
	  next[0] = CRADLE_MPLS_POP_IP_NEXT_DROP;
	}

      if (PREDICT_FALSE (b[0]->flags & VLIB_BUFFER_IS_TRACED))
	{
	  cradle_mpls_pop_ip_trace_t *t = vlib_add_trace (vm, node, b[0], sizeof (*t));

	  t->index = index;
	  t->version = version;
	}

      b++;
      next++;
      n_left--;
    }

  vlib_buffer_enqueue_to_next (vm, node, from, nexts, frame->n_vectors);
  return frame->n_vectors;
}

#ifndef CLIB_MARCH_VARIANT
static vlib_error_desc_t cradle_mpls_pop_ip_error_counters[] = {
  [CRADLE_MPLS_POP_IP_ERROR_NOT_IP] = {
    .name = "not-ip",
    .desc = "what was under the label is not IP",
    .severity = VL_COUNTER_SEVERITY_ERROR,
  },
};

/* The disposition nodes become next nodes when the first object is made. */
VLIB_REGISTER_NODE (cradle_mpls_pop_ip_node) = {
  .name = "cradle-mpls-pop-ip",
  .vector_size = sizeof (u32),
  .format_trace = format_cradle_mpls_pop_ip_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = CRADLE_MPLS_POP_IP_N_ERROR,
  .error_counters = cradle_mpls_pop_ip_error_counters,
  .n_next_nodes = CRADLE_MPLS_POP_IP_N_NEXT,
  .next_nodes = {
    [CRADLE_MPLS_POP_IP_NEXT_DROP] = "error-drop",
  },
};
#endif

/*
 * The frames of a bridge domain which have a label under the one of the
 * bridge domain, see mpls_dpo.h. The lookup has taken the first label off.
 */

typedef enum
{
  CRADLE_MPLS_POP_L2_NEXT_DROP,
  CRADLE_MPLS_POP_L2_NEXT_L2_INPUT,
  CRADLE_MPLS_POP_L2_N_NEXT,
} cradle_mpls_pop_l2_next_t;

typedef enum
{
  CRADLE_MPLS_POP_L2_ERROR_LABELS,
  CRADLE_MPLS_POP_L2_ERROR_NO_INTERFACE,
  CRADLE_MPLS_POP_L2_N_ERROR,
} cradle_mpls_pop_l2_error_t;

typedef struct
{
  u32 bd_index;
  u32 label;
  u32 sw_if_index;
} cradle_mpls_pop_l2_trace_t;

#ifndef CLIB_MARCH_VARIANT
static u8 *
format_cradle_mpls_pop_l2_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  cradle_mpls_pop_l2_trace_t *t = va_arg (*args, cradle_mpls_pop_l2_trace_t *);

  s = format (s, "cradle-mpls-pop-l2: bridge domain index %u, label %u", t->bd_index, t->label);
  if (t->sw_if_index != ~0)
    s = format (s, ", sw_if_index %u", t->sw_if_index);
  return s;
}
#endif

VLIB_NODE_FN (cradle_mpls_pop_l2_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  cradle_mpls_dpo_main_t *dm = &cradle_mpls_dpo_main;
  vnet_interface_main_t *im = &vnet_get_main ()->interface_main;
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b = bufs;
  u16 nexts[VLIB_FRAME_SIZE], *next = nexts;
  u32 *from = vlib_frame_vector_args (frame);
  u32 thread_index = vm->thread_index;
  u32 n_left = frame->n_vectors;

  vlib_get_buffers (vm, from, bufs, n_left);

  while (n_left)
    {
      u32 bd_index = vnet_buffer (b[0])->ip.adj_index[VLIB_TX];
      cradle_mpls_l2_t *l = vec_elt_at_index (dm->l2, bd_index);
      mpls_unicast_header_t *h = vlib_buffer_get_current (b[0]);
      u32 lse = clib_net_to_host_u32 (h->label_exp_s_ttl);
      u32 label = vnet_mpls_uc_get_label (lse);
      u32 sw_if_index = l->sw_if_index;
      cradle_mpls_l2_label_t *e;

      vec_foreach (e, l->labels)
	if (e->label == label)
	  {
	    sw_if_index = e->sw_if_index;
	    break;
	  }

      if (PREDICT_FALSE (!vnet_mpls_uc_get_s (lse)))
	{
	  b[0]->error = node->errors[CRADLE_MPLS_POP_L2_ERROR_LABELS];
	  next[0] = CRADLE_MPLS_POP_L2_NEXT_DROP;
	  sw_if_index = ~0;
	}
      else if (PREDICT_FALSE (sw_if_index == ~0))
	{
	  b[0]->error = node->errors[CRADLE_MPLS_POP_L2_ERROR_NO_INTERFACE];
	  next[0] = CRADLE_MPLS_POP_L2_NEXT_DROP;
	}
      else
	{
	  vlib_buffer_advance (b[0], sizeof (*h));
	  vnet_buffer (b[0])->sw_if_index[VLIB_RX] = sw_if_index;
	  vlib_increment_combined_counter (im->combined_sw_if_counters + VNET_INTERFACE_COUNTER_RX,
					   thread_index, sw_if_index, 1,
					   vlib_buffer_length_in_chain (vm, b[0]));
	  next[0] = CRADLE_MPLS_POP_L2_NEXT_L2_INPUT;
	}

      if (PREDICT_FALSE (b[0]->flags & VLIB_BUFFER_IS_TRACED))
	{
	  cradle_mpls_pop_l2_trace_t *t = vlib_add_trace (vm, node, b[0], sizeof (*t));

	  t->bd_index = bd_index;
	  t->label = label;
	  t->sw_if_index = sw_if_index;
	}

      b++;
      next++;
      n_left--;
    }

  vlib_buffer_enqueue_to_next (vm, node, from, nexts, frame->n_vectors);
  return frame->n_vectors;
}

#ifndef CLIB_MARCH_VARIANT
static vlib_error_desc_t cradle_mpls_pop_l2_error_counters[] = {
  [CRADLE_MPLS_POP_L2_ERROR_LABELS] = {
    .name = "labels",
    .desc = "more than one label under the one of the bridge domain",
    .severity = VL_COUNTER_SEVERITY_ERROR,
  },
  [CRADLE_MPLS_POP_L2_ERROR_NO_INTERFACE] = {
    .name = "no-interface",
    .desc = "the bridge domain has no interface for the frames of its labels",
    .severity = VL_COUNTER_SEVERITY_ERROR,
  },
};

VLIB_REGISTER_NODE (cradle_mpls_pop_l2_node) = {
  .name = "cradle-mpls-pop-l2",
  .vector_size = sizeof (u32),
  .format_trace = format_cradle_mpls_pop_l2_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = CRADLE_MPLS_POP_L2_N_ERROR,
  .error_counters = cradle_mpls_pop_l2_error_counters,
  .n_next_nodes = CRADLE_MPLS_POP_L2_N_NEXT,
  .next_nodes = {
    [CRADLE_MPLS_POP_L2_NEXT_DROP] = "error-drop",
    [CRADLE_MPLS_POP_L2_NEXT_L2_INPUT] = "l2-input",
  },
};
#endif
