/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Kunihiro Ishiguro
 */

/* The packets of BFD which the plugin looks at, see bfd.c: the Echo packets
   of this router which come back, on the interfaces it sends them on, and
   the control packets of the sessions whose detection time it watches. */

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vnet/feature/feature.h>
#include <vnet/udp/udp_packet.h>

#include <cradle/bfd.h>

/*
 * The Echo packets which come back
 *
 * A node of the interface, before the lookup. A packet from and to the
 * same address, to the port of Echo, which has what this router writes in
 * its own and names a session of that address, is one which came back: the
 * session is told and the packet ends here. Every other packet goes on.
 */

typedef enum
{
  CRADLE_BFD_ECHO_NEXT_DROP,
  CRADLE_BFD_ECHO_N_NEXT,
} cradle_bfd_echo_next_t;

typedef enum
{
  CRADLE_BFD_ECHO_ERROR_RETURNED,
  CRADLE_BFD_ECHO_N_ERROR,
} cradle_bfd_echo_error_t;

typedef struct
{
  u32 discr;
  u32 seq;
} cradle_bfd_echo_trace_t;

#ifndef CLIB_MARCH_VARIANT
static u8 *
format_cradle_bfd_echo_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  cradle_bfd_echo_trace_t *t = va_arg (*args, cradle_bfd_echo_trace_t *);

  return format (s, "cradle-bfd-echo: session %u, its packet %u is back", t->discr, t->seq);
}
#endif

static_always_inline uword
cradle_bfd_echo_inline (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame, int is_ip6)
{
  cradle_bfd_main_t *bm = &cradle_bfd_main;
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b = bufs;
  u16 nexts[VLIB_FRAME_SIZE], *next = nexts;
  u32 *from = vlib_frame_vector_args (frame);
  u32 n_left = frame->n_vectors, n_returned = 0;
  u16 port = clib_host_to_net_u16 (CRADLE_BFD_PORT_ECHO);
  f64 now = vlib_time_now (vm);

  vlib_get_buffers (vm, from, bufs, n_left);

  while (n_left)
    {
      cradle_bfd_echo_payload_t *payload = 0;
      ip46_address_t local;
      udp_header_t *udp = 0;

      vnet_feature_next_u16 (next, b[0]);

      if (is_ip6)
	{
	  ip6_header_t *ip6 = vlib_buffer_get_current (b[0]);

	  if (PREDICT_FALSE (ip6->protocol == IP_PROTOCOL_UDP &&
			     ip6_address_is_equal (&ip6->src_address, &ip6->dst_address) &&
			     b[0]->current_length >=
			       sizeof (*ip6) + sizeof (*udp) + sizeof (*payload)))
	    {
	      udp = (udp_header_t *) (ip6 + 1);
	      ip46_address_set_ip6 (&local, &ip6->dst_address);
	    }
	}
      else
	{
	  ip4_header_t *ip4 = vlib_buffer_get_current (b[0]);

	  if (PREDICT_FALSE (ip4->protocol == IP_PROTOCOL_UDP &&
			     ip4->src_address.as_u32 == ip4->dst_address.as_u32 &&
			     ip4->ip_version_and_header_length == 0x45 &&
			     b[0]->current_length >=
			       sizeof (*ip4) + sizeof (*udp) + sizeof (*payload)))
	    {
	      udp = (udp_header_t *) (ip4 + 1);
	      ip46_address_set_ip4 (&local, &ip4->dst_address);
	    }
	}

      if (PREDICT_FALSE (udp && udp->dst_port == port))
	{
	  payload = (cradle_bfd_echo_payload_t *) (udp + 1);

	  if (payload->magic == clib_host_to_net_u32 (CRADLE_BFD_ECHO_MAGIC))
	    {
	      uword *p = hash_get (bm->echo_by_discr, clib_net_to_host_u32 (payload->discr));
	      cradle_bfd_echo_t *e = p ? pool_elt_at_index (bm->echos, p[0]) : 0;

	      if (e && e->is_ip6 == is_ip6 && ip46_address_is_equal (&e->local, &local))
		{
		  e->last_rx = now;
		  clib_atomic_fetch_add (&e->n_rx, 1);
		  next[0] = CRADLE_BFD_ECHO_NEXT_DROP;
		  b[0]->error = node->errors[CRADLE_BFD_ECHO_ERROR_RETURNED];
		  n_returned++;

		  if (PREDICT_FALSE (b[0]->flags & VLIB_BUFFER_IS_TRACED))
		    {
		      cradle_bfd_echo_trace_t *t = vlib_add_trace (vm, node, b[0], sizeof (*t));

		      t->discr = e->discr;
		      t->seq = clib_net_to_host_u32 (payload->seq);
		    }
		}
	    }
	}

      b++;
      next++;
      n_left--;
    }

  vlib_buffer_enqueue_to_next (vm, node, from, nexts, frame->n_vectors);
  return frame->n_vectors;
}

VLIB_NODE_FN (cradle_bfd_echo4_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return cradle_bfd_echo_inline (vm, node, frame, 0);
}

VLIB_NODE_FN (cradle_bfd_echo6_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return cradle_bfd_echo_inline (vm, node, frame, 1);
}

#ifndef CLIB_MARCH_VARIANT
static vlib_error_desc_t cradle_bfd_echo_error_counters[] = {
  [CRADLE_BFD_ECHO_ERROR_RETURNED] = {
    .name = "returned",
    .desc = "Echo packets of this router which came back",
    .severity = VL_COUNTER_SEVERITY_INFO,
  },
};

VLIB_REGISTER_NODE (cradle_bfd_echo4_node) = {
  .name = "cradle-bfd-echo4",
  .vector_size = sizeof (u32),
  .format_trace = format_cradle_bfd_echo_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = CRADLE_BFD_ECHO_N_ERROR,
  .error_counters = cradle_bfd_echo_error_counters,
  .n_next_nodes = CRADLE_BFD_ECHO_N_NEXT,
  .next_nodes = {
    [CRADLE_BFD_ECHO_NEXT_DROP] = "error-drop",
  },
};

VLIB_REGISTER_NODE (cradle_bfd_echo6_node) = {
  .name = "cradle-bfd-echo6",
  .vector_size = sizeof (u32),
  .format_trace = format_cradle_bfd_echo_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = CRADLE_BFD_ECHO_N_ERROR,
  .error_counters = cradle_bfd_echo_error_counters,
  .n_next_nodes = CRADLE_BFD_ECHO_N_NEXT,
  .next_nodes = {
    [CRADLE_BFD_ECHO_NEXT_DROP] = "error-drop",
  },
};

VNET_FEATURE_INIT (cradle_bfd_echo4_feature, static) = {
  .arc_name = "ip4-unicast",
  .node_name = "cradle-bfd-echo4",
  .runs_before = VNET_FEATURES ("ip4-lookup"),
};

VNET_FEATURE_INIT (cradle_bfd_echo6_feature, static) = {
  .arc_name = "ip6-unicast",
  .node_name = "cradle-bfd-echo6",
  .runs_before = VNET_FEATURES ("ip6-lookup"),
};
#endif

/*
 * The control packets which come
 *
 * To UDP port 3784 of an address of this router, behind their UDP header.
 * One of a session which is watched says that the other end is there. Each
 * goes on, with its headers, to where a packet to a port nobody has goes:
 * the control plane gets it as it did before the plugin looked.
 */

typedef enum
{
  CRADLE_BFD_CONTROL_NEXT_PUNT,
  CRADLE_BFD_CONTROL_N_NEXT,
} cradle_bfd_control_next_t;

typedef enum
{
  CRADLE_BFD_CONTROL_ERROR_SEEN,
  CRADLE_BFD_CONTROL_ERROR_OTHER,
  CRADLE_BFD_CONTROL_N_ERROR,
} cradle_bfd_control_error_t;

typedef struct
{
  u32 discr;
  u8 is_watched;
} cradle_bfd_control_trace_t;

#ifndef CLIB_MARCH_VARIANT
static u8 *
format_cradle_bfd_control_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  cradle_bfd_control_trace_t *t = va_arg (*args, cradle_bfd_control_trace_t *);

  if (t->is_watched)
    return format (s, "cradle-bfd-control: session %u, the other end is there", t->discr);
  return format (s, "cradle-bfd-control: not of a session which is watched");
}
#endif

static_always_inline uword
cradle_bfd_control_inline (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame,
			   int is_ip6)
{
  cradle_bfd_main_t *bm = &cradle_bfd_main;
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b = bufs;
  u32 *from = vlib_frame_vector_args (frame);
  u32 n_left = frame->n_vectors, n_seen = 0;
  /* from what is behind the header of UDP back to the one of IP, of a
     packet with nothing between the two */
  word back = (is_ip6 ? sizeof (ip6_header_t) : sizeof (ip4_header_t)) + sizeof (udp_header_t);
  f64 now = vlib_time_now (vm);

  vlib_get_buffers (vm, from, bufs, n_left);

  while (n_left)
    {
      u8 *bfd = vlib_buffer_get_current (b[0]);
      cradle_bfd_detect_t *d = 0;
      u32 discr = 0;
      u8 ttl = 0;

      if (is_ip6)
	{
	  ip6_header_t *ip6 = (ip6_header_t *) (bfd - back);

	  if (ip6->protocol == IP_PROTOCOL_UDP)
	    ttl = ip6->hop_limit;
	}
      else
	{
	  ip4_header_t *ip4 = (ip4_header_t *) (bfd - back);

	  if (ip4->ip_version_and_header_length == 0x45)
	    ttl = ip4->ttl;
	}

      /* of one hop, version 1, and for a session of this router: the
	 discriminator of this end is the second of the two */
      if (ttl == 255 && b[0]->current_length >= 24 && (bfd[0] >> 5) == 1)
	{
	  uword *p;

	  discr = clib_net_to_host_u32 (*(u32u *) (bfd + 8));
	  if (discr && (p = hash_get (bm->detect_by_discr, discr)))
	    {
	      d = pool_elt_at_index (bm->detects, p[0]);
	      d->last_rx = now;
	      clib_atomic_fetch_add (&d->n_rx, 1);
	      n_seen++;
	    }
	}

      if (PREDICT_FALSE (b[0]->flags & VLIB_BUFFER_IS_TRACED))
	{
	  cradle_bfd_control_trace_t *t = vlib_add_trace (vm, node, b[0], sizeof (*t));

	  t->discr = discr;
	  t->is_watched = d != 0;
	}

      /* as it came to the node which looks at the ports */
      vlib_buffer_advance (b[0], -back);

      b++;
      n_left--;
    }

  vlib_buffer_enqueue_to_single_next (vm, node, from, CRADLE_BFD_CONTROL_NEXT_PUNT,
				      frame->n_vectors);
  vlib_node_increment_counter (vm, node->node_index, CRADLE_BFD_CONTROL_ERROR_SEEN, n_seen);
  vlib_node_increment_counter (vm, node->node_index, CRADLE_BFD_CONTROL_ERROR_OTHER,
			       frame->n_vectors - n_seen);
  return frame->n_vectors;
}

VLIB_NODE_FN (cradle_bfd_control4_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return cradle_bfd_control_inline (vm, node, frame, 0);
}

VLIB_NODE_FN (cradle_bfd_control6_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return cradle_bfd_control_inline (vm, node, frame, 1);
}

#ifndef CLIB_MARCH_VARIANT
static vlib_error_desc_t cradle_bfd_control_error_counters[] = {
  [CRADLE_BFD_CONTROL_ERROR_SEEN] = {
    .name = "seen",
    .desc = "control packets of a session which is watched",
    .severity = VL_COUNTER_SEVERITY_INFO,
  },
  [CRADLE_BFD_CONTROL_ERROR_OTHER] = {
    .name = "other",
    .desc = "control packets of no session which is watched",
    .severity = VL_COUNTER_SEVERITY_INFO,
  },
};

VLIB_REGISTER_NODE (cradle_bfd_control4_node) = {
  .name = "cradle-bfd-control4",
  .vector_size = sizeof (u32),
  .format_trace = format_cradle_bfd_control_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = CRADLE_BFD_CONTROL_N_ERROR,
  .error_counters = cradle_bfd_control_error_counters,
  .n_next_nodes = CRADLE_BFD_CONTROL_N_NEXT,
  .next_nodes = {
    [CRADLE_BFD_CONTROL_NEXT_PUNT] = "ip4-punt",
  },
};

VLIB_REGISTER_NODE (cradle_bfd_control6_node) = {
  .name = "cradle-bfd-control6",
  .vector_size = sizeof (u32),
  .format_trace = format_cradle_bfd_control_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = CRADLE_BFD_CONTROL_N_ERROR,
  .error_counters = cradle_bfd_control_error_counters,
  .n_next_nodes = CRADLE_BFD_CONTROL_N_NEXT,
  .next_nodes = {
    [CRADLE_BFD_CONTROL_NEXT_PUNT] = "ip6-punt",
  },
};
#endif
