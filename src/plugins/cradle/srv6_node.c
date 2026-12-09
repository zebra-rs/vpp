/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Kunihiro Ishiguro
 */

/* The packets to an End.DT46 SID, see srv6.c. They come from the lookup of
   their destination with the IPv6 header in front which another router put
   around a packet of a VRF. The header is taken off, with a routing header
   if there is one, and the packet is looked up in the table of the VRF for
   the family it is of. That is End.DT4 and End.DT6 of VPP in one. */

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vnet/srv6/sr_packet.h>

#include <cradle/srv6.h>

typedef enum
{
  CRADLE_SRV6_END_DT46_NEXT_DROP,
  CRADLE_SRV6_END_DT46_NEXT_IP4_LOOKUP,
  CRADLE_SRV6_END_DT46_NEXT_IP6_LOOKUP,
  CRADLE_SRV6_END_DT46_N_NEXT,
} cradle_srv6_end_dt46_next_t;

typedef enum
{
  CRADLE_SRV6_END_DT46_ERROR_NONE,
  CRADLE_SRV6_END_DT46_ERROR_NOT_IP,
  CRADLE_SRV6_END_DT46_ERROR_NOT_LAST,
  CRADLE_SRV6_END_DT46_ERROR_TRUNCATED,
  CRADLE_SRV6_END_DT46_N_ERROR,
} cradle_srv6_end_dt46_error_t;

typedef struct
{
  u32 table_id;
  u8 error;
  u8 protocol;
} cradle_srv6_end_dt46_trace_t;

#ifndef CLIB_MARCH_VARIANT
static u8 *
format_cradle_srv6_end_dt46_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  cradle_srv6_end_dt46_trace_t *t = va_arg (*args, cradle_srv6_end_dt46_trace_t *);

  s = format (s, "cradle-srv6-end-dt46: table %u, ", t->table_id);
  switch (t->error)
    {
    case CRADLE_SRV6_END_DT46_ERROR_NONE:
      return format (s, "the packet is IPv%u", t->protocol == IP_PROTOCOL_IPV6 ? 6 : 4);
    case CRADLE_SRV6_END_DT46_ERROR_NOT_LAST:
      return format (s, "this is not the last segment");
    case CRADLE_SRV6_END_DT46_ERROR_TRUNCATED:
      return format (s, "the headers do not end in the packet");
    }
  return format (s, "the packet is not IP, its protocol is %u", t->protocol);
}
#endif

VLIB_NODE_FN (cradle_srv6_end_dt46_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  ip6_sr_main_t *sm = &sr_main;
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b = bufs;
  u16 nexts[VLIB_FRAME_SIZE], *next = nexts;
  u32 *from = vlib_frame_vector_args (frame);
  clib_thread_index_t thread_index = vm->thread_index;
  u32 n_left = frame->n_vectors;

  vlib_get_buffers (vm, from, bufs, n_left);

  while (n_left)
    {
      u32 index = vnet_buffer (b[0])->ip.adj_index[VLIB_TX];
      ip6_sr_localsid_t *ls = pool_elt_at_index (sm->localsids, index);
      cradle_srv6_dt46_t *d = ls->plugin_mem;
      ip6_header_t *ip = vlib_buffer_get_current (b[0]);
      u32 len = b[0]->current_length;
      u32 size = sizeof (ip6_header_t);
      u8 protocol = ip->protocol;
      u8 error = CRADLE_SRV6_END_DT46_ERROR_NONE;

      /* the headers between the IPv6 header and the packet in it */
      while (ip6_ext_hdr (protocol))
	{
	  ip6_ext_header_t *ext = (ip6_ext_header_t *) ((u8 *) ip + size);

	  if (PREDICT_FALSE (size + sizeof (ip6_sr_header_t) > len))
	    {
	      error = CRADLE_SRV6_END_DT46_ERROR_TRUNCATED;
	      break;
	    }

	  if (protocol == IP_PROTOCOL_IPV6_ROUTE)
	    {
	      ip6_sr_header_t *sr = (ip6_sr_header_t *) ext;

	      if (sr->type == ROUTING_HEADER_TYPE_SR && sr->segments_left)
		{
		  error = CRADLE_SRV6_END_DT46_ERROR_NOT_LAST;
		  break;
		}
	    }

	  size += ip6_ext_header_len (ext);
	  protocol = ext->next_hdr;
	}

      if (PREDICT_TRUE (error == CRADLE_SRV6_END_DT46_ERROR_NONE))
	{
	  if (PREDICT_FALSE (size >= len))
	    error = CRADLE_SRV6_END_DT46_ERROR_TRUNCATED;
	  else if (protocol == IP_PROTOCOL_IP_IN_IP)
	    {
	      vnet_buffer (b[0])->sw_if_index[VLIB_TX] = d->fib_index[FIB_PROTOCOL_IP4];
	      next[0] = CRADLE_SRV6_END_DT46_NEXT_IP4_LOOKUP;
	    }
	  else if (protocol == IP_PROTOCOL_IPV6)
	    {
	      vnet_buffer (b[0])->sw_if_index[VLIB_TX] = d->fib_index[FIB_PROTOCOL_IP6];
	      next[0] = CRADLE_SRV6_END_DT46_NEXT_IP6_LOOKUP;
	    }
	  else
	    error = CRADLE_SRV6_END_DT46_ERROR_NOT_IP;
	}

      /* counted as the SIDs of VPP are, for "show sr localsids" */
      vlib_increment_combined_counter (
	error == CRADLE_SRV6_END_DT46_ERROR_NONE ? &sm->sr_ls_valid_counters :
						   &sm->sr_ls_invalid_counters,
	thread_index, index, 1, vlib_buffer_length_in_chain (vm, b[0]));

      if (PREDICT_TRUE (error == CRADLE_SRV6_END_DT46_ERROR_NONE))
	vlib_buffer_advance (b[0], size);
      else
	{
	  b[0]->error = node->errors[error];
	  next[0] = CRADLE_SRV6_END_DT46_NEXT_DROP;
	}

      if (PREDICT_FALSE (b[0]->flags & VLIB_BUFFER_IS_TRACED))
	{
	  cradle_srv6_end_dt46_trace_t *t = vlib_add_trace (vm, node, b[0], sizeof (*t));

	  t->table_id = d->table_id;
	  t->error = error;
	  t->protocol = protocol;
	}

      b++;
      next++;
      n_left--;
    }

  vlib_buffer_enqueue_to_next (vm, node, from, nexts, frame->n_vectors);
  return frame->n_vectors;
}

#ifndef CLIB_MARCH_VARIANT
static vlib_error_desc_t cradle_srv6_end_dt46_error_counters[] = {
  [CRADLE_SRV6_END_DT46_ERROR_NONE] = {
    .name = "none",
    .desc = "no error",
    .severity = VL_COUNTER_SEVERITY_INFO,
  },
  [CRADLE_SRV6_END_DT46_ERROR_NOT_IP] = {
    .name = "not-ip",
    .desc = "what was sent to the SID is neither IPv4 nor IPv6",
    .severity = VL_COUNTER_SEVERITY_ERROR,
  },
  [CRADLE_SRV6_END_DT46_ERROR_NOT_LAST] = {
    .name = "not-last",
    .desc = "the SID is not the last segment",
    .severity = VL_COUNTER_SEVERITY_ERROR,
  },
  [CRADLE_SRV6_END_DT46_ERROR_TRUNCATED] = {
    .name = "truncated",
    .desc = "the headers do not end in the packet",
    .severity = VL_COUNTER_SEVERITY_ERROR,
  },
};

VLIB_REGISTER_NODE (cradle_srv6_end_dt46_node) = {
  .name = "cradle-srv6-end-dt46",
  .vector_size = sizeof (u32),
  .format_trace = format_cradle_srv6_end_dt46_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = CRADLE_SRV6_END_DT46_N_ERROR,
  .error_counters = cradle_srv6_end_dt46_error_counters,
  .n_next_nodes = CRADLE_SRV6_END_DT46_N_NEXT,
  .next_nodes = {
    [CRADLE_SRV6_END_DT46_NEXT_DROP] = "error-drop",
    [CRADLE_SRV6_END_DT46_NEXT_IP4_LOOKUP] = "ip4-lookup",
    [CRADLE_SRV6_END_DT46_NEXT_IP6_LOOKUP] = "ip6-lookup",
  },
};
#endif
