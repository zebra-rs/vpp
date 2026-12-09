/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Kunihiro Ishiguro
 */

/* The frames a bridge domain sends to a relay, see relay.h. They come from
   l2-output, which a relay is an interface for, and those which go on go to
   l2-output again, for the interface the relay names, or to the lookup of
   IPv6 with a header to a SID in front. */

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/l2/l2_input.h>
#include <vnet/ip/ip.h>

#include <vnet/feature/feature.h>

#include <cradle/relay.h>

typedef enum
{
  CRADLE_RELAY_NEXT_DROP,
  CRADLE_RELAY_NEXT_L2_OUTPUT,
  CRADLE_RELAY_NEXT_IP6_LOOKUP,
  CRADLE_RELAY_N_NEXT,
} cradle_relay_next_t;

#define foreach_cradle_relay_error                                                                 \
  _ (RELAYED, "relayed", INFO, "frames sent on")                                                   \
  _ (CLOSED, "closed", INFO, "the relay sends nothing on")                                         \
  _ (FROM_CORE, "from-core", INFO, "another router sent the frame over, and is not sent on")       \
  _ (SAME_SEGMENT, "same-segment", INFO,                                                           \
     "the frame is from a segment whose frames are not sent on")                                   \
  _ (OTHER_SEGMENT, "other-segment", INFO, "the frame is not from the segment the relay is for")   \
  _ (FROM_PEER, "from-peer", INFO, "a router of the segment sent the frame over")                  \
  _ (NOT_LEAF, "not-leaf", INFO, "the frame is not from a leaf port, which the relay is for")      \
  _ (FROM_LEAF, "from-leaf", INFO, "the frame is from a leaf")                                     \
  _ (NO_TARGET, "no-target", ERROR, "the relay has nothing to send the frame on to")               \
  _ (NO_RELAY, "no-relay", ERROR, "the interface is not a relay")

typedef enum
{
#define _(sym, name, sev, desc) CRADLE_RELAY_ERROR_##sym,
  foreach_cradle_relay_error
#undef _
    CRADLE_RELAY_N_ERROR,
} cradle_relay_error_t;

typedef struct
{
  u32 rx_sw_if_index;
  u32 relay_sw_if_index;
  u32 target;
  u8 error;
} cradle_relay_trace_t;

#ifndef CLIB_MARCH_VARIANT
static vlib_error_desc_t cradle_relay_error_counters[] = {
#define _(sym, n, sev, d)                                                                          \
  [CRADLE_RELAY_ERROR_##sym] = { .name = n, .desc = d, .severity = VL_COUNTER_SEVERITY_##sev },
  foreach_cradle_relay_error
#undef _
};

static u8 *
format_cradle_relay_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  cradle_relay_trace_t *t = va_arg (*args, cradle_relay_trace_t *);

  s = format (s, "cradle-relay: sw_if_index %u, the frame is from sw_if_index %u: ",
	      t->relay_sw_if_index, t->rx_sw_if_index);
  if (t->error == CRADLE_RELAY_ERROR_RELAYED && t->target == ~0)
    return format (s, "to its SID");
  if (t->error == CRADLE_RELAY_ERROR_RELAYED)
    return format (s, "to sw_if_index %u", t->target);
  return format (s, "dropped, %s", cradle_relay_error_counters[t->error].desc);
}
#endif

static_always_inline u8
cradle_relay_one (cradle_relay_main_t *rm, vlib_buffer_t *b, u32 *target, cradle_relay_t **rp)
{
  u32 tx = vnet_buffer (b)->sw_if_index[VLIB_TX];
  u32 rx = vnet_buffer (b)->sw_if_index[VLIB_RX];
  cradle_origin_t o = cradle_origin_of (b);
  cradle_relay_t *r;
  u32 n;

  if (PREDICT_FALSE (tx >= vec_len (rm->relay_by_sw_if_index) || rm->relay_by_sw_if_index[tx] == 0))
    return CRADLE_RELAY_ERROR_NO_RELAY;

  r = pool_elt_at_index (rm->relays, rm->relay_by_sw_if_index[tx] - 1);
  *rp = r;

  if (r->flags & CRADLE_RELAY_F_DROP)
    return CRADLE_RELAY_ERROR_CLOSED;
  if ((r->flags & CRADLE_RELAY_F_NOT_CORE) && (o.flags & CRADLE_ORIGIN_F_CORE))
    return CRADLE_RELAY_ERROR_FROM_CORE;
  if (r->only_segment && o.segment != r->only_segment)
    return CRADLE_RELAY_ERROR_OTHER_SEGMENT;
  if (o.segment && clib_bitmap_get (r->not_segments, o.segment))
    return CRADLE_RELAY_ERROR_SAME_SEGMENT;
  if (o.peer && clib_bitmap_get (r->not_peers, o.peer))
    return CRADLE_RELAY_ERROR_FROM_PEER;
  if (r->flags & (CRADLE_RELAY_F_ONLY_LEAF | CRADLE_RELAY_F_NOT_LEAF))
    {
      /* a leaf port for the first, and any leaf for the second */
      if ((r->flags & CRADLE_RELAY_F_ONLY_LEAF) &&
	  (o.flags & (CRADLE_ORIGIN_F_LEAF | CRADLE_ORIGIN_F_CORE)) != CRADLE_ORIGIN_F_LEAF)
	return CRADLE_RELAY_ERROR_NOT_LEAF;
      if ((r->flags & CRADLE_RELAY_F_NOT_LEAF) && (o.flags & CRADLE_ORIGIN_F_LEAF))
	return CRADLE_RELAY_ERROR_FROM_LEAF;
    }

  if (r->has_encap)
    return CRADLE_RELAY_ERROR_RELAYED;

  n = vec_len (r->members);
  if (n == 0)
    *target = r->target;
  else if (n == 1 || (r->flags & CRADLE_RELAY_F_FIRST))
    *target = r->members[0];
  else
    *target = r->members[vnet_l2_compute_flow_hash (b) % n];

  /* a frame which would go back out of where it came in */
  if (PREDICT_FALSE (*target == ~0 || *target == rx))
    return CRADLE_RELAY_ERROR_NO_TARGET;

  return CRADLE_RELAY_ERROR_RELAYED;
}

VLIB_NODE_FN (cradle_relay_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  cradle_relay_main_t *rm = &cradle_relay_main;
  vnet_interface_main_t *im = &vnet_get_main ()->interface_main;
  vlib_combined_counter_main_t *tx_counters =
    im->combined_sw_if_counters + VNET_INTERFACE_COUNTER_TX;
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b = bufs;
  u16 nexts[VLIB_FRAME_SIZE], *next = nexts;
  u32 *from = vlib_frame_vector_args (frame);
  u32 n_left = frame->n_vectors;
  u32 thread_index = vm->thread_index;
  u32 n_relayed = 0;

  vlib_get_buffers (vm, from, bufs, n_left);

  while (n_left)
    {
      u32 relay_sw_if_index = vnet_buffer (b[0])->sw_if_index[VLIB_TX];
      cradle_relay_t *r = 0;
      u32 target = ~0;
      u8 error = cradle_relay_one (rm, b[0], &target, &r);

      if (error == CRADLE_RELAY_ERROR_RELAYED && r->has_encap)
	{
	  u32 len = vlib_buffer_length_in_chain (vm, b[0]);
	  /* the flows of the frames are those of the packets */
	  u32 flow = vnet_l2_compute_flow_hash (b[0]) & 0xfffff;
	  ip6_header_t *ip;

	  vlib_increment_combined_counter (tx_counters, thread_index, relay_sw_if_index, 1, len);
	  vlib_buffer_advance (b[0], -(word) sizeof (*ip));
	  ip = vlib_buffer_get_current (b[0]);
	  ip->ip_version_traffic_class_and_flow_label = clib_host_to_net_u32 (0x60000000 | flow);
	  ip->payload_length = clib_host_to_net_u16 (len);
	  ip->protocol = IP_PROTOCOL_IP6_ETHERNET;
	  ip->hop_limit = 64;
	  ip->src_address = r->encap_src;
	  ip->dst_address = r->encap_dst;
	  /* looked up in the table of the routers, not in one of the port */
	  vnet_buffer (b[0])->sw_if_index[VLIB_TX] = 0;
	  b[0]->flags &= ~(VNET_BUFFER_F_L3_HDR_OFFSET_VALID | VNET_BUFFER_F_L4_HDR_OFFSET_VALID);
	  next[0] = CRADLE_RELAY_NEXT_IP6_LOOKUP;
	  n_relayed++;
	}
      else if (PREDICT_TRUE (error == CRADLE_RELAY_ERROR_RELAYED))
	{
	  vlib_increment_combined_counter (tx_counters, thread_index, relay_sw_if_index, 1,
					   vlib_buffer_length_in_chain (vm, b[0]));
	  vnet_buffer (b[0])->sw_if_index[VLIB_TX] = target;
	  next[0] = CRADLE_RELAY_NEXT_L2_OUTPUT;
	  n_relayed++;
	}
      else
	{
	  b[0]->error = node->errors[error];
	  next[0] = CRADLE_RELAY_NEXT_DROP;
	}

      if (PREDICT_FALSE (b[0]->flags & VLIB_BUFFER_IS_TRACED))
	{
	  cradle_relay_trace_t *t = vlib_add_trace (vm, node, b[0], sizeof (*t));

	  t->rx_sw_if_index = vnet_buffer (b[0])->sw_if_index[VLIB_RX];
	  t->relay_sw_if_index = relay_sw_if_index;
	  t->target = target;
	  t->error = error;
	}

      b++;
      next++;
      n_left--;
    }

  vlib_node_increment_counter (vm, node->node_index, CRADLE_RELAY_ERROR_RELAYED, n_relayed);
  vlib_buffer_enqueue_to_next (vm, node, from, nexts, frame->n_vectors);
  return frame->n_vectors;
}

#ifndef CLIB_MARCH_VARIANT
VLIB_REGISTER_NODE (cradle_relay_node) = {
  .name = "cradle-relay",
  .vector_size = sizeof (u32),
  .format_trace = format_cradle_relay_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = CRADLE_RELAY_N_ERROR,
  .error_counters = cradle_relay_error_counters,
  .n_next_nodes = CRADLE_RELAY_N_NEXT,
  .next_nodes = {
    [CRADLE_RELAY_NEXT_DROP] = "error-drop",
    [CRADLE_RELAY_NEXT_L2_OUTPUT] = "l2-output",
    [CRADLE_RELAY_NEXT_IP6_LOOKUP] = "ip6-lookup",
  },
};
#endif

/*
 * The output of a leaf port of an E-Tree, see etree.h: a feature of the
 * output of an interface of a bridge domain. What a leaf sent goes no
 * further.
 */

typedef enum
{
  CRADLE_ETREE_OUT_NEXT_DROP,
  CRADLE_ETREE_OUT_N_NEXT,
} cradle_etree_out_next_t;

typedef enum
{
  CRADLE_ETREE_OUT_ERROR_FROM_LEAF,
  CRADLE_ETREE_OUT_N_ERROR,
} cradle_etree_out_error_t;

typedef struct
{
  u32 rx_sw_if_index;
  u32 tx_sw_if_index;
  u8 is_dropped;
} cradle_etree_out_trace_t;

#ifndef CLIB_MARCH_VARIANT
static u8 *
format_cradle_etree_out_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  cradle_etree_out_trace_t *t = va_arg (*args, cradle_etree_out_trace_t *);

  return format (s, "cradle-etree-out: from sw_if_index %u to the leaf sw_if_index %u%s",
		 t->rx_sw_if_index, t->tx_sw_if_index,
		 t->is_dropped ? ", dropped: a leaf sent it" : "");
}
#endif

VLIB_NODE_FN (cradle_etree_out_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b = bufs;
  u16 nexts[VLIB_FRAME_SIZE], *next = nexts;
  u32 *from = vlib_frame_vector_args (frame);
  u32 n_left = frame->n_vectors;

  vlib_get_buffers (vm, from, bufs, n_left);

  while (n_left)
    {
      u32 rx = vnet_buffer (b[0])->sw_if_index[VLIB_RX];
      int is_dropped = (cradle_origin_of (b[0]).flags & CRADLE_ORIGIN_F_LEAF) != 0;

      if (PREDICT_FALSE (is_dropped))
	{
	  b[0]->error = node->errors[CRADLE_ETREE_OUT_ERROR_FROM_LEAF];
	  next[0] = CRADLE_ETREE_OUT_NEXT_DROP;
	}
      else
	vnet_feature_next_u16 (&next[0], b[0]);

      if (PREDICT_FALSE (b[0]->flags & VLIB_BUFFER_IS_TRACED))
	{
	  cradle_etree_out_trace_t *t = vlib_add_trace (vm, node, b[0], sizeof (*t));

	  t->rx_sw_if_index = rx;
	  t->tx_sw_if_index = vnet_buffer (b[0])->sw_if_index[VLIB_TX];
	  t->is_dropped = is_dropped;
	}

      b++;
      next++;
      n_left--;
    }

  vlib_buffer_enqueue_to_next (vm, node, from, nexts, frame->n_vectors);
  return frame->n_vectors;
}

#ifndef CLIB_MARCH_VARIANT
static vlib_error_desc_t cradle_etree_out_error_counters[] = {
  [CRADLE_ETREE_OUT_ERROR_FROM_LEAF] = {
    .name = "from-leaf",
    .desc = "a leaf sent the frame to a leaf",
    .severity = VL_COUNTER_SEVERITY_INFO,
  },
};

VLIB_REGISTER_NODE (cradle_etree_out_node) = {
  .name = "cradle-etree-out",
  .vector_size = sizeof (u32),
  .format_trace = format_cradle_etree_out_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = CRADLE_ETREE_OUT_N_ERROR,
  .error_counters = cradle_etree_out_error_counters,
  .n_next_nodes = CRADLE_ETREE_OUT_N_NEXT,
  .next_nodes = {
    [CRADLE_ETREE_OUT_NEXT_DROP] = "error-drop",
  },
};
#endif
