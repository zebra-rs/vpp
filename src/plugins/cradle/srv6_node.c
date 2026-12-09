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
#include <cradle/l2.h>
#include <cradle/etree.h>
#include <cradle/relay.h>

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

/*
 * The packets to an End.DT2U or End.DT2M SID, see srv6.c: a frame of a
 * bridge domain with the IPv6 header in front which another router put
 * around it. The header is taken off, with a routing header if there is
 * one, and the frame is given to the bridge domain as one which came in at
 * the interface the bridge domain has for its SIDs. Where the frame is from
 * is written in it: who sent the packet, if that is a router the plugin
 * knows as a peer, and whether the argument behind the SID is the one this
 * router gave for the leaves of an E-Tree.
 */

typedef enum
{
  CRADLE_SRV6_END_DT2_NEXT_DROP,
  CRADLE_SRV6_END_DT2_NEXT_L2_INPUT,
  CRADLE_SRV6_END_DT2_N_NEXT,
} cradle_srv6_end_dt2_next_t;

typedef enum
{
  CRADLE_SRV6_END_DT2_ERROR_NONE,
  CRADLE_SRV6_END_DT2_ERROR_NOT_ETHERNET,
  CRADLE_SRV6_END_DT2_ERROR_NOT_LAST,
  CRADLE_SRV6_END_DT2_ERROR_TRUNCATED,
  CRADLE_SRV6_END_DT2_N_ERROR,
} cradle_srv6_end_dt2_error_t;

typedef struct
{
  u32 bd_id;
  u32 sw_if_index;
  cradle_origin_t origin;
  u8 error;
  u8 protocol;
} cradle_srv6_end_dt2_trace_t;

#ifndef CLIB_MARCH_VARIANT
static u8 *
format_cradle_srv6_end_dt2_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  cradle_srv6_end_dt2_trace_t *t = va_arg (*args, cradle_srv6_end_dt2_trace_t *);

  if (t->bd_id == ~0)
    s = format (s, "cradle-srv6-end-dt2: cross-connect, ");
  else
    s = format (s, "cradle-srv6-end-dt2: bridge domain %u, ", t->bd_id);
  switch (t->error)
    {
    case CRADLE_SRV6_END_DT2_ERROR_NONE:
      s = format (s, "the frame comes in at sw_if_index %u", t->sw_if_index);
      if (t->origin.flags & CRADLE_ORIGIN_F_LEAF)
	s = format (s, ", from a leaf");
      if (t->origin.peer)
	s = format (s, ", from peer %u", t->origin.peer - 1);
      return s;
    case CRADLE_SRV6_END_DT2_ERROR_NOT_LAST:
      return format (s, "this is not the last segment");
    case CRADLE_SRV6_END_DT2_ERROR_TRUNCATED:
      return format (s, "the headers do not end in the packet");
    }
  return format (s, "the packet has no frame in it, its protocol is %u", t->protocol);
}
#endif

/* The bits behind the first off bits of the address, n of them, at most
   32 and all in the address. */
static_always_inline u32
cradle_srv6_sid_arg (const ip6_address_t *a, u32 off, u32 n)
{
  u64 hi = clib_net_to_host_u64 (a->as_u64[0]);
  u64 lo = clib_net_to_host_u64 (a->as_u64[1]);
  u32 end = off + n;
  u64 v;

  if (end <= 64)
    v = hi >> (64 - end);
  else if (off >= 64)
    v = lo >> (128 - end);
  else
    v = (hi << (end - 64)) | (lo >> (128 - end));

  return v & pow2_mask (n);
}

VLIB_NODE_FN (cradle_srv6_end_dt2_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  ip6_sr_main_t *sm = &sr_main;
  vnet_interface_main_t *im = &vnet_get_main ()->interface_main;
  vlib_combined_counter_main_t *rx_counters =
    im->combined_sw_if_counters + VNET_INTERFACE_COUNTER_RX;
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b = bufs;
  u16 nexts[VLIB_FRAME_SIZE], *next = nexts;
  u32 *from = vlib_frame_vector_args (frame);
  clib_thread_index_t thread_index = vm->thread_index;
  u32 leaf_arg = cradle_etree_main.leaf_arg;
  u32 n_left = frame->n_vectors;

  vlib_get_buffers (vm, from, bufs, n_left);

  while (n_left)
    {
      u32 index = vnet_buffer (b[0])->ip.adj_index[VLIB_TX];
      ip6_sr_localsid_t *ls = pool_elt_at_index (sm->localsids, index);
      cradle_srv6_dt2_t *d = ls->plugin_mem;
      ip6_header_t *ip = vlib_buffer_get_current (b[0]);
      u32 len = b[0]->current_length;
      u32 size = sizeof (ip6_header_t);
      u8 protocol = ip->protocol;
      u8 error = CRADLE_SRV6_END_DT2_ERROR_NONE;
      cradle_origin_t origin = { .flags = CRADLE_ORIGIN_F_CORE };

      /* the headers between the IPv6 header and the frame in it */
      while (ip6_ext_hdr (protocol))
	{
	  ip6_ext_header_t *ext = (ip6_ext_header_t *) ((u8 *) ip + size);

	  if (PREDICT_FALSE (size + sizeof (ip6_sr_header_t) > len))
	    {
	      error = CRADLE_SRV6_END_DT2_ERROR_TRUNCATED;
	      break;
	    }

	  if (protocol == IP_PROTOCOL_IPV6_ROUTE)
	    {
	      ip6_sr_header_t *sr = (ip6_sr_header_t *) ext;

	      if (sr->type == ROUTING_HEADER_TYPE_SR && sr->segments_left)
		{
		  error = CRADLE_SRV6_END_DT2_ERROR_NOT_LAST;
		  break;
		}
	    }

	  size += ip6_ext_header_len (ext);
	  protocol = ext->next_hdr;
	}

      if (PREDICT_TRUE (error == CRADLE_SRV6_END_DT2_ERROR_NONE))
	{
	  if (PREDICT_FALSE (size + sizeof (ethernet_header_t) > len))
	    error = CRADLE_SRV6_END_DT2_ERROR_TRUNCATED;
	  else if (PREDICT_FALSE (protocol != IP_PROTOCOL_IP6_ETHERNET))
	    error = CRADLE_SRV6_END_DT2_ERROR_NOT_ETHERNET;
	}

      /* counted as the SIDs of VPP are, for "show sr localsids" */
      vlib_increment_combined_counter (
	error == CRADLE_SRV6_END_DT2_ERROR_NONE ? &sm->sr_ls_valid_counters :
						  &sm->sr_ls_invalid_counters,
	thread_index, index, 1, vlib_buffer_length_in_chain (vm, b[0]));

      if (PREDICT_TRUE (error == CRADLE_SRV6_END_DT2_ERROR_NONE))
	{
	  if (d->arg_bits && leaf_arg &&
	      cradle_srv6_sid_arg (&ip->dst_address, ls->localsid_prefix_len, d->arg_bits) ==
		leaf_arg)
	    origin.flags |= CRADLE_ORIGIN_F_LEAF;
	  origin.peer = cradle_l2_peer6_find (&ip->src_address);
	  *cradle_origin_in_buffer (b[0]) = origin;

	  vlib_buffer_advance (b[0], size);
	  vnet_buffer (b[0])->sw_if_index[VLIB_RX] = d->sw_if_index;
	  vnet_buffer (b[0])->sw_if_index[VLIB_TX] = ~0;
	  vlib_increment_combined_counter (rx_counters, thread_index, d->sw_if_index, 1,
					   vlib_buffer_length_in_chain (vm, b[0]));
	  next[0] = CRADLE_SRV6_END_DT2_NEXT_L2_INPUT;
	}
      else
	{
	  b[0]->error = node->errors[error];
	  next[0] = CRADLE_SRV6_END_DT2_NEXT_DROP;
	}

      if (PREDICT_FALSE (b[0]->flags & VLIB_BUFFER_IS_TRACED))
	{
	  cradle_srv6_end_dt2_trace_t *t = vlib_add_trace (vm, node, b[0], sizeof (*t));

	  t->bd_id = d->bd_id;
	  t->sw_if_index = d->sw_if_index;
	  t->origin = origin;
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
static vlib_error_desc_t cradle_srv6_end_dt2_error_counters[] = {
  [CRADLE_SRV6_END_DT2_ERROR_NONE] = {
    .name = "none",
    .desc = "no error",
    .severity = VL_COUNTER_SEVERITY_INFO,
  },
  [CRADLE_SRV6_END_DT2_ERROR_NOT_ETHERNET] = {
    .name = "not-ethernet",
    .desc = "what was sent to the SID is not a frame",
    .severity = VL_COUNTER_SEVERITY_ERROR,
  },
  [CRADLE_SRV6_END_DT2_ERROR_NOT_LAST] = {
    .name = "not-last",
    .desc = "the SID is not the last segment",
    .severity = VL_COUNTER_SEVERITY_ERROR,
  },
  [CRADLE_SRV6_END_DT2_ERROR_TRUNCATED] = {
    .name = "truncated",
    .desc = "the headers do not end in the packet",
    .severity = VL_COUNTER_SEVERITY_ERROR,
  },
};

VLIB_REGISTER_NODE (cradle_srv6_end_dt2_node) = {
  .name = "cradle-srv6-end-dt2",
  .vector_size = sizeof (u32),
  .format_trace = format_cradle_srv6_end_dt2_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = CRADLE_SRV6_END_DT2_N_ERROR,
  .error_counters = cradle_srv6_end_dt2_error_counters,
  .n_next_nodes = CRADLE_SRV6_END_DT2_N_NEXT,
  .next_nodes = {
    [CRADLE_SRV6_END_DT2_NEXT_DROP] = "error-drop",
    [CRADLE_SRV6_END_DT2_NEXT_L2_INPUT] = "l2-input",
  },
};
#endif

/*
 * The packets to an endpoint of the plugin, see cradle_srv6_end_t in srv6.h
 * and what is said of it in srv6.c: End, End.T and uN where VPP does not do
 * what is asked for, and the SIDs with REPLACE-C-SID.
 *
 * A packet is one of three things here. There is a next segment, and the
 * packet goes on to it: the next micro-SID of the address, the next C-SID
 * of a container, or the next address of the routing header, which is taken
 * off with the flavor PSP if that was the last. Or this was the last
 * segment and with the flavor USD the packet carries another, which is
 * taken out and looked up. Or it was the last and the packet is for this
 * router, which gets it as a packet for one of its addresses, without the
 * routing header with the flavor USP.
 */

typedef enum
{
  CRADLE_SRV6_END_NEXT_DROP,
  CRADLE_SRV6_END_NEXT_IP4_LOOKUP,
  CRADLE_SRV6_END_NEXT_IP6_LOOKUP,
  CRADLE_SRV6_END_NEXT_IP6_REWRITE,
  CRADLE_SRV6_END_NEXT_IP6_LOCAL,
  CRADLE_SRV6_END_NEXT_REPLICATE,
  CRADLE_SRV6_END_N_NEXT,
} cradle_srv6_end_next_t;

typedef enum
{
  CRADLE_SRV6_END_ERROR_NONE,
  CRADLE_SRV6_END_ERROR_MALFORMED,
  CRADLE_SRV6_END_ERROR_TRUNCATED,
  CRADLE_SRV6_END_ERROR_NOT_LAST,
  CRADLE_SRV6_END_ERROR_NOT_MIRRORED,
  CRADLE_SRV6_END_N_ERROR,
} cradle_srv6_end_error_t;

/* what was done with a packet */
typedef enum
{
  CRADLE_SRV6_END_ACT_NONE,
  CRADLE_SRV6_END_ACT_USID,    /* the next micro-SID */
  CRADLE_SRV6_END_ACT_CSID,    /* the next C-SID */
  CRADLE_SRV6_END_ACT_SEGMENT, /* the next address of the routing header */
  CRADLE_SRV6_END_ACT_DECAP,   /* USD */
  CRADLE_SRV6_END_ACT_LOCAL,   /* for this router */
  CRADLE_SRV6_END_ACT_MIRROR,  /* End.M */
  CRADLE_SRV6_END_ACT_REPLICATE,
} cradle_srv6_end_act_t;

typedef struct
{
  ip6_address_t dst; /* as the packet left */
  u32 table_id;
  u8 error;
  u8 act;
  u8 popped;	    /* the routing header was taken off */
  u8 segments_left; /* 0xff: no routing header */
  u8 protocol;	    /* of a packet which was taken out */
  u8 has_table;
  u8 is_x;
} cradle_srv6_end_trace_t;

#ifndef CLIB_MARCH_VARIANT
static u8 *
format_cradle_srv6_end_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  cradle_srv6_end_trace_t *t = va_arg (*args, cradle_srv6_end_trace_t *);

  s = format (s, "cradle-srv6-end: ");
  switch (t->error)
    {
    case CRADLE_SRV6_END_ERROR_MALFORMED:
      return format (s, "the routing header does not have the next segment");
    case CRADLE_SRV6_END_ERROR_TRUNCATED:
      return format (s, "the headers do not end in the packet");
    case CRADLE_SRV6_END_ERROR_NOT_LAST:
      return format (s, "End.M is not the last segment");
    case CRADLE_SRV6_END_ERROR_NOT_MIRRORED:
      return format (s, "no IPv6 packet is in the one to End.M");
    }

  switch (t->act)
    {
    case CRADLE_SRV6_END_ACT_USID:
      /* looked up as it came: the table is that of the last micro-SID */
      return format (s, "the next micro-SID, to %U", format_ip6_address, &t->dst);
    case CRADLE_SRV6_END_ACT_CSID:
      s = format (s, "the next C-SID, to %U", format_ip6_address, &t->dst);
      break;
    case CRADLE_SRV6_END_ACT_SEGMENT:
      s = format (s, "the next segment, to %U", format_ip6_address, &t->dst);
      break;
    case CRADLE_SRV6_END_ACT_DECAP:
      return format (s, "the last segment, the IPv%u packet in it is looked up in table %u",
		     t->protocol == IP_PROTOCOL_IPV6 ? 6 : 4, t->table_id);
    case CRADLE_SRV6_END_ACT_MIRROR:
      return format (s, "the packet in it, to %U, is looked up in the mirror routes of context %u",
		     format_ip6_address, &t->dst, t->table_id);
    case CRADLE_SRV6_END_ACT_REPLICATE:
      return format (s, "copies go to the branches of the replication segment");
    default:
      s = format (s, "the last segment, the packet is for this router");
      if (t->popped)
	s = format (s, ", without its routing header");
      return s;
    }

  if (t->segments_left != 0xff)
    s = format (s, ", %u left", t->segments_left);
  if (t->popped)
    s = format (s, ", the routing header is taken off");
  if (t->is_x)
    s = format (s, ", by the adjacency");
  else if (t->has_table)
    s = format (s, ", in table %u", t->table_id);
  return s;
}
#endif

/* The routing header of a packet with segments, or 0 with the protocol
   behind the headers and where it begins. An error if the headers do not
   end in the buffer. */
static_always_inline ip6_sr_header_t *
cradle_srv6_end_srh (vlib_buffer_t *b, ip6_header_t *ip, ip6_ext_header_t **prev, u32 *size,
		     u8 *protocol, u8 *error)
{
  u32 len = b->current_length;

  *prev = 0;
  *size = sizeof (ip6_header_t);
  *protocol = ip->protocol;

  while (ip6_ext_hdr (*protocol))
    {
      ip6_ext_header_t *ext = (ip6_ext_header_t *) ((u8 *) ip + *size);

      if (PREDICT_FALSE (*size + sizeof (ip6_sr_header_t) > len ||
			 *size + ip6_ext_header_len (ext) > len))
	{
	  *error = CRADLE_SRV6_END_ERROR_TRUNCATED;
	  return 0;
	}

      if (*protocol == IP_PROTOCOL_IPV6_ROUTE &&
	  ((ip6_sr_header_t *) ext)->type == ROUTING_HEADER_TYPE_SR)
	return (ip6_sr_header_t *) ext;

      *prev = ext;
      *size += ip6_ext_header_len (ext);
      *protocol = ext->next_hdr;
    }

  return 0;
}

/* Takes the routing header off: what is in front of it moves up to what is
   behind it. The IPv6 header where it is then, or 0 for a packet whose
   length is not that of its headers. */
static_always_inline ip6_header_t *
cradle_srv6_end_pop (vlib_buffer_t *b, ip6_header_t *ip, ip6_sr_header_t *sr,
		     ip6_ext_header_t *prev)
{
  u32 sr_len = ip6_ext_header_len (sr);
  u32 payload_len = clib_net_to_host_u16 (ip->payload_length);

  if (PREDICT_FALSE (payload_len < sr_len))
    return 0;

  if (prev)
    prev->next_hdr = sr->protocol;
  else
    ip->protocol = sr->protocol;
  ip->payload_length = clib_host_to_net_u16 (payload_len - sr_len);

  clib_memmove ((u8 *) ip + sr_len, ip, (u8 *) sr - (u8 *) ip);
  vlib_buffer_advance (b, sr_len);
  return vlib_buffer_get_current (b);
}

/* Whether the C-SID at a place of a container is none: the container ends
   before it. */
static_always_inline int
cradle_srv6_end_csid_is_zero (ip6_sr_header_t *sr, u8 entry, u8 pos, u8 csid_bytes)
{
  u8 *c = sr->segments[entry].as_u8 + pos * csid_bytes;

  if (csid_bytes == 4)
    return (c[0] | c[1] | c[2] | c[3]) == 0;
  return (c[0] | c[1]) == 0;
}

typedef enum
{
  CRADLE_SRV6_END_REP_LAST, /* no segment is left */
  CRADLE_SRV6_END_REP_NEXT, /* the address is the next one */
  CRADLE_SRV6_END_REP_MALFORMED,
} cradle_srv6_end_rep_t;

/* REPLACE-C-SID, RFC 9800 section 4.2. A container has 4 C-SIDs of 32 bits
   or 8 of 16 bits, and is read from its end: the last bits of the address
   are the place of the C-SID which is in the address. The one before it in
   the container is next; if that is none, or the place is 0, the container
   is done and the next entry of the routing header is: a whole address
   after a container which ended early, the last C-SID of a container
   otherwise. want_pop is set where the flavor PSP takes the routing header
   off: the address is then the last C-SID of the last container. */
static_always_inline cradle_srv6_end_rep_t
cradle_srv6_end_replace (ip6_header_t *ip, ip6_sr_header_t *sr, cradle_srv6_end_t *d, u8 *act,
			 u8 *want_pop)
{
  u8 *da = ip->dst_address.as_u8;
  u8 n = d->csid_bytes;
  u8 mask = n == 4 ? 3 : 7;
  u8 ext_len = sr->length;
  u8 sl = sr->segments_left;
  u8 idx = da[15] & mask;
  u8 last_entry, max_le, nidx;

  if (sl == 0 && (idx == 0 || (ext_len >= 2 && cradle_srv6_end_csid_is_zero (sr, 0, idx - 1, n))))
    return CRADLE_SRV6_END_REP_LAST;
  /* what follows reads the routing header */
  if (ext_len < 2)
    return CRADLE_SRV6_END_REP_MALFORMED;

  last_entry = sr->last_entry;
  max_le = ext_len / 2 - 1;

  if (idx != 0)
    {
      if (last_entry > max_le || sl > last_entry)
	return CRADLE_SRV6_END_REP_MALFORMED;

      nidx = idx - 1;
      if (cradle_srv6_end_csid_is_zero (sr, sl, nidx, n))
	{
	  /* sl is not 0: that was the last segment, above */
	  sl--;
	  sr->segments_left = sl;
	  ip->dst_address = sr->segments[sl];
	  *act = CRADLE_SRV6_END_ACT_SEGMENT;
	  *want_pop = sl == 0;
	  return CRADLE_SRV6_END_REP_NEXT;
	}
    }
  else
    {
      if (last_entry > max_le || sl > last_entry + 1)
	return CRADLE_SRV6_END_REP_MALFORMED;

      sl--;
      sr->segments_left = sl;
      nidx = mask;
    }

  clib_memcpy_fast (da + d->lb_bytes, sr->segments[sl].as_u8 + nidx * n, n);
  da[15] = (da[15] & ~mask) | nidx;
  *act = CRADLE_SRV6_END_ACT_CSID;
  *want_pop = sl == 0 && (nidx == 0 || cradle_srv6_end_csid_is_zero (sr, 0, nidx - 1, n));
  return CRADLE_SRV6_END_REP_NEXT;
}

VLIB_NODE_FN (cradle_srv6_end_node)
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
      cradle_srv6_end_t *d = ls->plugin_mem;
      ip6_header_t *ip = vlib_buffer_get_current (b[0]);
      u32 length = vlib_buffer_length_in_chain (vm, b[0]);
      ip6_ext_header_t *prev = 0;
      ip6_sr_header_t *sr = 0;
      u8 error = CRADLE_SRV6_END_ERROR_NONE;
      u8 act = CRADLE_SRV6_END_ACT_NONE;
      u8 protocol = 0, popped = 0, want_pop = 0, is_last = 0;
      u8 segments_left = 0xff;
      u32 size = 0;

      next[0] = CRADLE_SRV6_END_NEXT_DROP;

      /* the node which makes the copies finds the segment by the address */
      if (PREDICT_FALSE (d->kind == CRADLE_SRV6_END_KIND_REPLICATE))
	{
	  act = CRADLE_SRV6_END_ACT_REPLICATE;
	  next[0] = CRADLE_SRV6_END_NEXT_REPLICATE;
	  goto done;
	}

      /* a micro-SID with another behind it: that one is next, and the
	 routing header is not looked at */
      if (d->kind == CRADLE_SRV6_END_KIND_UN)
	{
	  u8 *da = ip->dst_address.as_u8;
	  u8 usid_bytes = d->sid_bytes - d->lb_bytes;
	  u8 more = 0, i;

	  for (i = 0; i < usid_bytes; i++)
	    more |= da[d->sid_bytes + i];

	  if (more)
	    {
	      clib_memmove (da + d->lb_bytes, da + d->sid_bytes, 16 - d->sid_bytes);
	      clib_memset (da + 16 - usid_bytes, 0, usid_bytes);
	      act = CRADLE_SRV6_END_ACT_USID;
	      next[0] = CRADLE_SRV6_END_NEXT_IP6_LOOKUP;
	      goto done;
	    }
	}

      sr = cradle_srv6_end_srh (b[0], ip, &prev, &size, &protocol, &error);
      if (PREDICT_FALSE (error != CRADLE_SRV6_END_ERROR_NONE))
	goto done;

      /* End.M: what was sent here is a packet to a SID of the router which
	 is protected. It is taken out and looked up among the mirror routes
	 of the context, see srv6.c. */
      if (d->kind == CRADLE_SRV6_END_KIND_M)
	{
	  if (sr)
	    {
	      if (PREDICT_FALSE (sr->segments_left != 0))
		{
		  error = CRADLE_SRV6_END_ERROR_NOT_LAST;
		  goto done;
		}
	      size += ip6_ext_header_len (sr);
	      protocol = sr->protocol;
	    }
	  if (PREDICT_FALSE (protocol != IP_PROTOCOL_IPV6))
	    {
	      error = CRADLE_SRV6_END_ERROR_NOT_MIRRORED;
	      goto done;
	    }
	  if (PREDICT_FALSE (size + sizeof (ip6_header_t) > b[0]->current_length))
	    {
	      error = CRADLE_SRV6_END_ERROR_TRUNCATED;
	      goto done;
	    }

	  vlib_buffer_advance (b[0], size);
	  ip = vlib_buffer_get_current (b[0]);
	  vnet_buffer (b[0])->sw_if_index[VLIB_TX] = d->fib_index[FIB_PROTOCOL_IP6];
	  act = CRADLE_SRV6_END_ACT_MIRROR;
	  next[0] = CRADLE_SRV6_END_NEXT_IP6_LOOKUP;
	  goto done;
	}

      if (sr == 0)
	is_last = 1;
      else if (d->kind == CRADLE_SRV6_END_KIND_REP)
	{
	  cradle_srv6_end_rep_t rep = cradle_srv6_end_replace (ip, sr, d, &act, &want_pop);

	  if (PREDICT_FALSE (rep == CRADLE_SRV6_END_REP_MALFORMED))
	    {
	      error = CRADLE_SRV6_END_ERROR_MALFORMED;
	      goto done;
	    }
	  is_last = rep == CRADLE_SRV6_END_REP_LAST;
	}
      else if (sr->segments_left == 0)
	is_last = 1;
      else
	{
	  u8 sl = sr->segments_left - 1;

	  if (PREDICT_FALSE (sizeof (*sr) + (sl + 1) * sizeof (ip6_address_t) >
			     ip6_ext_header_len (sr)))
	    {
	      error = CRADLE_SRV6_END_ERROR_MALFORMED;
	      goto done;
	    }

	  sr->segments_left = sl;
	  ip->dst_address = sr->segments[sl];
	  act = CRADLE_SRV6_END_ACT_SEGMENT;
	  want_pop = sl == 0;
	}

      if (!is_last)
	{
	  segments_left = sr->segments_left;
	  if (want_pop && (d->flavors & CRADLE_SRV6_FLAVOR_PSP))
	    {
	      if (PREDICT_FALSE ((ip = cradle_srv6_end_pop (b[0], ip, sr, prev)) == 0))
		{
		  error = CRADLE_SRV6_END_ERROR_TRUNCATED;
		  goto done;
		}
	      popped = 1;
	    }

	  if (d->is_x)
	    {
	      vnet_buffer (b[0])->ip.adj_index[VLIB_TX] = d->adj;
	      next[0] = CRADLE_SRV6_END_NEXT_IP6_REWRITE;
	    }
	  else
	    {
	      if (d->has_table)
		vnet_buffer (b[0])->sw_if_index[VLIB_TX] = d->fib_index[FIB_PROTOCOL_IP6];
	      next[0] = CRADLE_SRV6_END_NEXT_IP6_LOOKUP;
	    }
	  goto done;
	}

      /* The last segment. With USD, what is behind the headers if that is a
	 packet: behind the routing header if there is one. */
      if (sr)
	{
	  size += ip6_ext_header_len (sr);
	  protocol = sr->protocol;
	}

      if ((d->flavors & CRADLE_SRV6_FLAVOR_USD) &&
	  (protocol == IP_PROTOCOL_IP_IN_IP || protocol == IP_PROTOCOL_IPV6))
	{
	  int is_ip6 = protocol == IP_PROTOCOL_IPV6;

	  if (PREDICT_FALSE (size >= b[0]->current_length))
	    {
	      error = CRADLE_SRV6_END_ERROR_TRUNCATED;
	      goto done;
	    }

	  vlib_buffer_advance (b[0], size);
	  vnet_buffer (b[0])->sw_if_index[VLIB_TX] =
	    d->fib_index[is_ip6 ? FIB_PROTOCOL_IP6 : FIB_PROTOCOL_IP4];
	  act = CRADLE_SRV6_END_ACT_DECAP;
	  next[0] = is_ip6 ? CRADLE_SRV6_END_NEXT_IP6_LOOKUP : CRADLE_SRV6_END_NEXT_IP4_LOOKUP;
	  goto done;
	}

      if (sr && (d->flavors & CRADLE_SRV6_FLAVOR_USP))
	{
	  if (PREDICT_FALSE ((ip = cradle_srv6_end_pop (b[0], ip, sr, prev)) == 0))
	    {
	      error = CRADLE_SRV6_END_ERROR_TRUNCATED;
	      goto done;
	    }
	  popped = 1;
	}

      act = CRADLE_SRV6_END_ACT_LOCAL;
      next[0] = CRADLE_SRV6_END_NEXT_IP6_LOCAL;

    done:
      /* counted as the SIDs of VPP are, for "show sr localsids" */
      vlib_increment_combined_counter (error == CRADLE_SRV6_END_ERROR_NONE ?
					 &sm->sr_ls_valid_counters :
					 &sm->sr_ls_invalid_counters,
				       thread_index, index, 1, length);

      if (PREDICT_FALSE (error != CRADLE_SRV6_END_ERROR_NONE))
	{
	  b[0]->error = node->errors[error];
	  next[0] = CRADLE_SRV6_END_NEXT_DROP;
	}

      if (PREDICT_FALSE (b[0]->flags & VLIB_BUFFER_IS_TRACED))
	{
	  cradle_srv6_end_trace_t *t = vlib_add_trace (vm, node, b[0], sizeof (*t));

	  clib_memset (t, 0, sizeof (*t));
	  if (act != CRADLE_SRV6_END_ACT_DECAP && error == CRADLE_SRV6_END_ERROR_NONE)
	    t->dst = ip->dst_address;
	  t->table_id = d->table_id;
	  t->error = error;
	  t->act = act;
	  t->popped = popped;
	  t->segments_left = segments_left;
	  t->protocol = protocol;
	  t->has_table = d->has_table;
	  t->is_x = d->is_x;
	}

      b++;
      next++;
      n_left--;
    }

  vlib_buffer_enqueue_to_next (vm, node, from, nexts, frame->n_vectors);
  return frame->n_vectors;
}

#ifndef CLIB_MARCH_VARIANT
static vlib_error_desc_t cradle_srv6_end_error_counters[] = {
  [CRADLE_SRV6_END_ERROR_NONE] = {
    .name = "none",
    .desc = "no error",
    .severity = VL_COUNTER_SEVERITY_INFO,
  },
  [CRADLE_SRV6_END_ERROR_MALFORMED] = {
    .name = "malformed",
    .desc = "the routing header does not have the next segment",
    .severity = VL_COUNTER_SEVERITY_ERROR,
  },
  [CRADLE_SRV6_END_ERROR_TRUNCATED] = {
    .name = "truncated",
    .desc = "the headers do not end in the packet",
    .severity = VL_COUNTER_SEVERITY_ERROR,
  },
  [CRADLE_SRV6_END_ERROR_NOT_LAST] = {
    .name = "not-last",
    .desc = "End.M is not the last segment",
    .severity = VL_COUNTER_SEVERITY_ERROR,
  },
  [CRADLE_SRV6_END_ERROR_NOT_MIRRORED] = {
    .name = "not-mirrored",
    .desc = "no IPv6 packet is in the one to End.M",
    .severity = VL_COUNTER_SEVERITY_ERROR,
  },
};

VLIB_REGISTER_NODE (cradle_srv6_end_node) = {
  .name = "cradle-srv6-end",
  .vector_size = sizeof (u32),
  .format_trace = format_cradle_srv6_end_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = CRADLE_SRV6_END_N_ERROR,
  .error_counters = cradle_srv6_end_error_counters,
  .n_next_nodes = CRADLE_SRV6_END_N_NEXT,
  .next_nodes = {
    [CRADLE_SRV6_END_NEXT_DROP] = "error-drop",
    [CRADLE_SRV6_END_NEXT_IP4_LOOKUP] = "ip4-lookup",
    [CRADLE_SRV6_END_NEXT_IP6_LOOKUP] = "ip6-lookup",
    [CRADLE_SRV6_END_NEXT_IP6_REWRITE] = "ip6-rewrite",
    [CRADLE_SRV6_END_NEXT_IP6_LOCAL] = "ip6-local",
    [CRADLE_SRV6_END_NEXT_REPLICATE] = "cradle-srv6-replicate",
  },
};
#endif

/*
 * The packets which a mirror route was found for, see srv6.c: each is a
 * packet to a SID of a router which this one protects, and carries a packet
 * of a VRF. That one is taken out and looked up in the VRF here.
 */

typedef enum
{
  CRADLE_SRV6_MIRROR_NEXT_DROP,
  CRADLE_SRV6_MIRROR_NEXT_IP4_LOOKUP,
  CRADLE_SRV6_MIRROR_NEXT_IP6_LOOKUP,
  CRADLE_SRV6_MIRROR_N_NEXT,
} cradle_srv6_mirror_next_t;

typedef enum
{
  CRADLE_SRV6_MIRROR_ERROR_NONE,
  CRADLE_SRV6_MIRROR_ERROR_TRUNCATED,
  CRADLE_SRV6_MIRROR_ERROR_NOT_LAST,
  CRADLE_SRV6_MIRROR_ERROR_PROTOCOL,
  CRADLE_SRV6_MIRROR_N_ERROR,
} cradle_srv6_mirror_error_t;

typedef struct
{
  u32 ctx;
  u32 table_id;
  u8 error;
  u8 protocol;
} cradle_srv6_mirror_trace_t;

#ifndef CLIB_MARCH_VARIANT
static u8 *
format_cradle_srv6_mirror_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  cradle_srv6_mirror_trace_t *t = va_arg (*args, cradle_srv6_mirror_trace_t *);

  s = format (s, "cradle-srv6-mirror: context %u, ", t->ctx);
  switch (t->error)
    {
    case CRADLE_SRV6_MIRROR_ERROR_TRUNCATED:
      return format (s, "the headers do not end in the packet");
    case CRADLE_SRV6_MIRROR_ERROR_NOT_LAST:
      return format (s, "the SID is not the last segment");
    case CRADLE_SRV6_MIRROR_ERROR_PROTOCOL:
      return format (s, "what is in the packet, protocol %u, is not of the mirror route",
		     t->protocol);
    }
  return format (s, "the IPv%u packet in it is looked up in table %u",
		 t->protocol == IP_PROTOCOL_IPV6 ? 6 : 4, t->table_id);
}
#endif

VLIB_NODE_FN (cradle_srv6_mirror_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  cradle_srv6_main_t *tm = &cradle_srv6_main;
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b = bufs;
  u16 nexts[VLIB_FRAME_SIZE], *next = nexts;
  u32 *from = vlib_frame_vector_args (frame);
  u32 n_left = frame->n_vectors;

  vlib_get_buffers (vm, from, bufs, n_left);

  while (n_left)
    {
      cradle_mirror_t *m =
	pool_elt_at_index (tm->mirrors, vnet_buffer (b[0])->ip.adj_index[VLIB_TX]);
      ip6_header_t *ip = vlib_buffer_get_current (b[0]);
      u8 error = CRADLE_SRV6_MIRROR_ERROR_NONE;
      ip6_ext_header_t *prev = 0;
      ip6_sr_header_t *sr;
      u8 protocol = 0, end_error = 0;
      u32 size = 0;

      next[0] = CRADLE_SRV6_MIRROR_NEXT_DROP;

      sr = cradle_srv6_end_srh (b[0], ip, &prev, &size, &protocol, &end_error);
      if (PREDICT_FALSE (end_error))
	error = CRADLE_SRV6_MIRROR_ERROR_TRUNCATED;
      else if (PREDICT_FALSE (sr && sr->segments_left != 0))
	error = CRADLE_SRV6_MIRROR_ERROR_NOT_LAST;
      else
	{
	  int is_ip6;

	  if (sr)
	    {
	      size += ip6_ext_header_len (sr);
	      protocol = sr->protocol;
	    }
	  is_ip6 = protocol == IP_PROTOCOL_IPV6;

	  if (PREDICT_FALSE (size >= b[0]->current_length))
	    error = CRADLE_SRV6_MIRROR_ERROR_TRUNCATED;
	  else if ((is_ip6 && m->behavior != CRADLE_SRV6_BH_END_DT4) ||
		   (protocol == IP_PROTOCOL_IP_IN_IP && m->behavior != CRADLE_SRV6_BH_END_DT6))
	    {
	      vlib_buffer_advance (b[0], size);
	      vnet_buffer (b[0])->sw_if_index[VLIB_TX] =
		m->fib_index[is_ip6 ? FIB_PROTOCOL_IP6 : FIB_PROTOCOL_IP4];
	      next[0] =
		is_ip6 ? CRADLE_SRV6_MIRROR_NEXT_IP6_LOOKUP : CRADLE_SRV6_MIRROR_NEXT_IP4_LOOKUP;
	    }
	  else
	    error = CRADLE_SRV6_MIRROR_ERROR_PROTOCOL;
	}

      b[0]->error = node->errors[error];

      if (PREDICT_FALSE (b[0]->flags & VLIB_BUFFER_IS_TRACED))
	{
	  cradle_srv6_mirror_trace_t *t = vlib_add_trace (vm, node, b[0], sizeof (*t));

	  t->ctx = m->ctx;
	  t->table_id = m->table_id;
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
static vlib_error_desc_t cradle_srv6_mirror_error_counters[] = {
  [CRADLE_SRV6_MIRROR_ERROR_NONE] = {
    .name = "none",
    .desc = "no error",
    .severity = VL_COUNTER_SEVERITY_INFO,
  },
  [CRADLE_SRV6_MIRROR_ERROR_TRUNCATED] = {
    .name = "truncated",
    .desc = "the headers do not end in the packet",
    .severity = VL_COUNTER_SEVERITY_ERROR,
  },
  [CRADLE_SRV6_MIRROR_ERROR_NOT_LAST] = {
    .name = "not-last",
    .desc = "the SID of a mirror route is not the last segment",
    .severity = VL_COUNTER_SEVERITY_ERROR,
  },
  [CRADLE_SRV6_MIRROR_ERROR_PROTOCOL] = {
    .name = "protocol",
    .desc = "what is in the packet is not of the mirror route",
    .severity = VL_COUNTER_SEVERITY_ERROR,
  },
};

VLIB_REGISTER_NODE (cradle_srv6_mirror_node) = {
  .name = "cradle-srv6-mirror",
  .vector_size = sizeof (u32),
  .format_trace = format_cradle_srv6_mirror_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = CRADLE_SRV6_MIRROR_N_ERROR,
  .error_counters = cradle_srv6_mirror_error_counters,
  .n_next_nodes = CRADLE_SRV6_MIRROR_N_NEXT,
  .next_nodes = {
    [CRADLE_SRV6_MIRROR_NEXT_DROP] = "error-drop",
    [CRADLE_SRV6_MIRROR_NEXT_IP4_LOOKUP] = "ip4-lookup",
    [CRADLE_SRV6_MIRROR_NEXT_IP6_LOOKUP] = "ip6-lookup",
  },
};
#endif

/*
 * End.Replicate: a copy of the packet for each branch of the replication
 * segment of the SID, see cradle_repl_seg_t. A copy differs from the packet
 * in its destination, which is the SID of the branch, and in nothing else:
 * the routing header is not looked at. The hop limit is taken down once, by
 * the node which sends a copy out, and a packet whose hop limit would not
 * last, or is under the threshold of the segment, is not copied.
 *
 * A branch may be a SID of this router, and another replication segment:
 * the copies come back here. A packet is copied a few times and no more, so
 * that segments which name each other end.
 */

#define CRADLE_SRV6_REPLICATE_MAX_PASSES 4

typedef enum
{
  CRADLE_SRV6_REPLICATE_NEXT_DROP,
  CRADLE_SRV6_REPLICATE_NEXT_IP6_LOOKUP,
  CRADLE_SRV6_REPLICATE_NEXT_IP6_REWRITE,
  CRADLE_SRV6_REPLICATE_NEXT_IP6_ND,
  CRADLE_SRV6_REPLICATE_N_NEXT,
} cradle_srv6_replicate_next_t;

typedef enum
{
  CRADLE_SRV6_REPLICATE_ERROR_NONE,
  CRADLE_SRV6_REPLICATE_ERROR_COPIES,
  CRADLE_SRV6_REPLICATE_ERROR_NO_SEGMENT,
  CRADLE_SRV6_REPLICATE_ERROR_NO_BRANCH,
  CRADLE_SRV6_REPLICATE_ERROR_HOP_LIMIT,
  CRADLE_SRV6_REPLICATE_ERROR_LOOP,
  CRADLE_SRV6_REPLICATE_ERROR_NO_BUFFER,
  CRADLE_SRV6_REPLICATE_ERROR_NO_NEIGHBOUR,
  CRADLE_SRV6_REPLICATE_N_ERROR,
} cradle_srv6_replicate_error_t;

typedef struct
{
  ip6_address_t sid;
  ip6_address_t dst;
  u32 nexthop_id;
  u8 error;
  u8 is_local;
} cradle_srv6_replicate_trace_t;

#ifndef CLIB_MARCH_VARIANT
static u8 *
format_cradle_srv6_replicate_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  cradle_srv6_replicate_trace_t *t = va_arg (*args, cradle_srv6_replicate_trace_t *);

  s = format (s, "cradle-srv6-replicate: segment %U, ", format_ip6_address, &t->sid);
  switch (t->error)
    {
    case CRADLE_SRV6_REPLICATE_ERROR_NO_SEGMENT:
      return format (s, "which is not set");
    case CRADLE_SRV6_REPLICATE_ERROR_NO_BRANCH:
      return format (s, "which has no branch");
    case CRADLE_SRV6_REPLICATE_ERROR_HOP_LIMIT:
      return format (s, "the hop limit is too low");
    case CRADLE_SRV6_REPLICATE_ERROR_LOOP:
      return format (s, "the packet was copied %u times here", CRADLE_SRV6_REPLICATE_MAX_PASSES);
    case CRADLE_SRV6_REPLICATE_ERROR_NO_NEIGHBOUR:
      return format (s, "the nexthop %u of the branch %U cannot be sent to", t->nexthop_id,
		     format_ip6_address, &t->dst);
    }

  s = format (s, "a copy to %U", format_ip6_address, &t->dst);
  if (t->nexthop_id)
    s = format (s, ", by nexthop %u", t->nexthop_id);
  if (t->is_local)
    s = format (s, ", of this router");
  return s;
}
#endif

VLIB_NODE_FN (cradle_srv6_replicate_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  cradle_srv6_main_t *tm = &cradle_srv6_main;
  u32 *from = vlib_frame_vector_args (frame);
  u32 to[VLIB_FRAME_SIZE], n_to = 0, n_copies = 0, n_no_buffer = 0;
  u16 nexts[VLIB_FRAME_SIZE];
  u32 n_left = frame->n_vectors;

  STATIC_ASSERT (CRADLE_MAX_REPL_BRANCHES <= VLIB_FRAME_SIZE, "a packet's copies fit a frame");

  while (n_left)
    {
      vlib_buffer_t *b = vlib_get_buffer (vm, from[0]);
      ip6_header_t *ip = vlib_buffer_get_current (b);
      u8 error = CRADLE_SRV6_REPLICATE_ERROR_NONE;
      int is_traced = (b->flags & VLIB_BUFFER_IS_TRACED) != 0;
      ip6_address_t sid = ip->dst_address;
      cradle_repl_seg_t *seg = 0;
      u32 n_branches = 0, i;
      uword *p;

      /* what was made of the packets before goes on, to make room */
      if (n_to + CRADLE_MAX_REPL_BRANCHES > VLIB_FRAME_SIZE)
	{
	  vlib_buffer_enqueue_to_next (vm, node, to, nexts, n_to);
	  n_to = 0;
	}

      if (!(b->flags & VNET_BUFFER_F_LOOP_COUNTER_VALID))
	{
	  vnet_buffer2 (b)->loop_counter = 0;
	  b->flags |= VNET_BUFFER_F_LOOP_COUNTER_VALID;
	}

      if ((p = hash_get_mem (tm->repl_seg_by_sid, &sid)))
	{
	  seg = pool_elt_at_index (tm->repl_segs, p[0]);
	  n_branches = vec_len (seg->branches);
	}

      if (PREDICT_FALSE (seg == 0))
	error = CRADLE_SRV6_REPLICATE_ERROR_NO_SEGMENT;
      else if (PREDICT_FALSE (n_branches == 0))
	error = CRADLE_SRV6_REPLICATE_ERROR_NO_BRANCH;
      else if (PREDICT_FALSE (ip->hop_limit <= 1 || ip->hop_limit < seg->hop_limit_threshold))
	error = CRADLE_SRV6_REPLICATE_ERROR_HOP_LIMIT;
      else if (PREDICT_FALSE (++vnet_buffer2 (b)->loop_counter > CRADLE_SRV6_REPLICATE_MAX_PASSES))
	error = CRADLE_SRV6_REPLICATE_ERROR_LOOP;

      if (PREDICT_FALSE (error != CRADLE_SRV6_REPLICATE_ERROR_NONE))
	{
	  b->error = node->errors[error];
	  if (is_traced)
	    {
	      cradle_srv6_replicate_trace_t *t = vlib_add_trace (vm, node, b, sizeof (*t));

	      clib_memset (t, 0, sizeof (*t));
	      t->sid = sid;
	      t->error = error;
	    }
	  to[n_to] = from[0];
	  nexts[n_to++] = CRADLE_SRV6_REPLICATE_NEXT_DROP;
	  goto next_packet;
	}

      /* the packet itself is what goes to the last branch */
      for (i = 0; i < n_branches; i++)
	{
	  cradle_repl_seg_branch_t *br = vec_elt_at_index (seg->branches, i);
	  u16 next = CRADLE_SRV6_REPLICATE_NEXT_IP6_LOOKUP;
	  vlib_buffer_t *c = b;
	  u8 branch_error = CRADLE_SRV6_REPLICATE_ERROR_NONE;

	  if (i + 1 < n_branches)
	    {
	      if (PREDICT_FALSE ((c = vlib_buffer_copy (vm, b)) == 0))
		{
		  n_no_buffer++;
		  continue;
		}
	      /* a copy does not have them */
	      c->flags |= VNET_BUFFER_F_LOOP_COUNTER_VALID;
	      n_copies++;
	    }

	  ((ip6_header_t *) vlib_buffer_get_current (c))->dst_address = br->sid;

	  if (br->adj != ADJ_INDEX_INVALID)
	    {
	      ip_adjacency_t *adj = adj_get (br->adj);

	      vnet_buffer (c)->ip.adj_index[VLIB_TX] = br->adj;
	      if (adj->lookup_next_index == IP_LOOKUP_NEXT_REWRITE)
		next = CRADLE_SRV6_REPLICATE_NEXT_IP6_REWRITE;
	      else if (adj->lookup_next_index == IP_LOOKUP_NEXT_ARP)
		next = CRADLE_SRV6_REPLICATE_NEXT_IP6_ND;
	      else
		{
		  branch_error = CRADLE_SRV6_REPLICATE_ERROR_NO_NEIGHBOUR;
		  c->error = node->errors[branch_error];
		  next = CRADLE_SRV6_REPLICATE_NEXT_DROP;
		}
	    }
	  else
	    /* in the default table, whichever the packet came in */
	    vnet_buffer (c)->sw_if_index[VLIB_TX] = 0;

	  if (PREDICT_FALSE (is_traced))
	    {
	      cradle_srv6_replicate_trace_t *t;

	      /* a copy is a packet of its own from here on */
	      if (c == b || vlib_trace_buffer (vm, node, next, c, 0))
		{
		  t = vlib_add_trace (vm, node, c, sizeof (*t));
		  clib_memset (t, 0, sizeof (*t));
		  t->sid = sid;
		  t->dst = br->sid;
		  t->nexthop_id = br->nexthop_id;
		  t->is_local = br->is_local;
		  t->error = branch_error;
		}
	    }

	  to[n_to] = vlib_get_buffer_index (vm, c);
	  nexts[n_to++] = next;
	}

    next_packet:
      from++;
      n_left--;
    }

  if (n_to)
    vlib_buffer_enqueue_to_next (vm, node, to, nexts, n_to);

  vlib_node_increment_counter (vm, node->node_index, CRADLE_SRV6_REPLICATE_ERROR_COPIES, n_copies);
  vlib_node_increment_counter (vm, node->node_index, CRADLE_SRV6_REPLICATE_ERROR_NO_BUFFER,
			       n_no_buffer);
  return frame->n_vectors;
}

#ifndef CLIB_MARCH_VARIANT
static vlib_error_desc_t cradle_srv6_replicate_error_counters[] = {
  [CRADLE_SRV6_REPLICATE_ERROR_NONE] = {
    .name = "none",
    .desc = "no error",
    .severity = VL_COUNTER_SEVERITY_INFO,
  },
  [CRADLE_SRV6_REPLICATE_ERROR_COPIES] = {
    .name = "copies",
    .desc = "copies made of a packet, beside the packet itself",
    .severity = VL_COUNTER_SEVERITY_INFO,
  },
  [CRADLE_SRV6_REPLICATE_ERROR_NO_SEGMENT] = {
    .name = "no-segment",
    .desc = "the SID has no replication segment",
    .severity = VL_COUNTER_SEVERITY_ERROR,
  },
  [CRADLE_SRV6_REPLICATE_ERROR_NO_BRANCH] = {
    .name = "no-branch",
    .desc = "the replication segment has no branch",
    .severity = VL_COUNTER_SEVERITY_ERROR,
  },
  [CRADLE_SRV6_REPLICATE_ERROR_HOP_LIMIT] = {
    .name = "hop-limit",
    .desc = "the hop limit is too low for a copy",
    .severity = VL_COUNTER_SEVERITY_ERROR,
  },
  [CRADLE_SRV6_REPLICATE_ERROR_LOOP] = {
    .name = "loop",
    .desc = "copied too often in this router",
    .severity = VL_COUNTER_SEVERITY_ERROR,
  },
  [CRADLE_SRV6_REPLICATE_ERROR_NO_BUFFER] = {
    .name = "no-buffer",
    .desc = "no buffer for a copy",
    .severity = VL_COUNTER_SEVERITY_ERROR,
  },
  [CRADLE_SRV6_REPLICATE_ERROR_NO_NEIGHBOUR] = {
    .name = "no-neighbour",
    .desc = "the nexthop of a branch cannot be sent to",
    .severity = VL_COUNTER_SEVERITY_ERROR,
  },
};

VLIB_REGISTER_NODE (cradle_srv6_replicate_node) = {
  .name = "cradle-srv6-replicate",
  .vector_size = sizeof (u32),
  .format_trace = format_cradle_srv6_replicate_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = CRADLE_SRV6_REPLICATE_N_ERROR,
  .error_counters = cradle_srv6_replicate_error_counters,
  .n_next_nodes = CRADLE_SRV6_REPLICATE_N_NEXT,
  .next_nodes = {
    [CRADLE_SRV6_REPLICATE_NEXT_DROP] = "error-drop",
    [CRADLE_SRV6_REPLICATE_NEXT_IP6_LOOKUP] = "ip6-lookup",
    [CRADLE_SRV6_REPLICATE_NEXT_IP6_REWRITE] = "ip6-rewrite",
    [CRADLE_SRV6_REPLICATE_NEXT_IP6_ND] = "ip6-discover-neighbor",
  },
};
#endif
