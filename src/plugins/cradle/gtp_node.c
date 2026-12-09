/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Kunihiro Ishiguro
 */

/* The packets which go into the GTP-U tunnel of a nexthop, and those which
   come out of a tunnel there is a rule for. See gtp.c. */

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vnet/udp/udp_packet.h>

#include <cradle/gtp.h>

/*
 * Into a tunnel
 */

typedef enum
{
  CRADLE_GTP_ENCAP_NEXT_DROP,
  CRADLE_GTP_ENCAP_NEXT_IP4_LOOKUP,
  CRADLE_GTP_ENCAP_NEXT_IP6_LOOKUP,
  CRADLE_GTP_ENCAP_NEXT_IP4_REWRITE,
  CRADLE_GTP_ENCAP_NEXT_IP6_REWRITE,
  CRADLE_GTP_ENCAP_NEXT_IP4_ARP,
  CRADLE_GTP_ENCAP_NEXT_IP6_ND,
  CRADLE_GTP_ENCAP_N_NEXT,
} cradle_gtp_encap_next_t;

typedef enum
{
  CRADLE_GTP_ENCAP_ERROR_NONE,
  CRADLE_GTP_ENCAP_ERROR_ENCAPSULATED,
  CRADLE_GTP_ENCAP_ERROR_NOT_IP,
  CRADLE_GTP_ENCAP_ERROR_LENGTH,
  CRADLE_GTP_ENCAP_ERROR_NO_ROOM,
  CRADLE_GTP_ENCAP_ERROR_NO_NEIGHBOUR,
  CRADLE_GTP_ENCAP_N_ERROR,
} cradle_gtp_encap_error_t;

typedef struct
{
  ip46_address_t dst;
  u32 nexthop_id;
  u32 teid;
  u16 length;
  u8 error;
  u8 is_ip6;
  u8 is_looked_up;
} cradle_gtp_encap_trace_t;

#ifndef CLIB_MARCH_VARIANT
static u8 *
format_cradle_gtp_encap_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  cradle_gtp_encap_trace_t *t = va_arg (*args, cradle_gtp_encap_trace_t *);

  s = format (s, "cradle-gtp-encap: nexthop %u, ", t->nexthop_id);
  switch (t->error)
    {
    case CRADLE_GTP_ENCAP_ERROR_NOT_IP:
      return format (s, "what goes in the tunnel is no IP packet");
    case CRADLE_GTP_ENCAP_ERROR_LENGTH:
      return format (s, "the packet is not as long as it says");
    case CRADLE_GTP_ENCAP_ERROR_NO_ROOM:
      return format (s, "no room in front of the packet for the headers");
    case CRADLE_GTP_ENCAP_ERROR_NO_NEIGHBOUR:
      return format (s, "the neighbour of the tunnel cannot be sent to");
    }

  return format (s, "%u bytes in the tunnel to %U TEID %u, %s", t->length, format_ip46_address,
		 &t->dst, IP46_TYPE_ANY, t->teid,
		 t->is_looked_up ? "which is looked up" : "by its neighbour");
}
#endif

VLIB_NODE_FN (cradle_gtp_encap_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  cradle_gtp_main_t *gm = &cradle_gtp_main;
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b = bufs;
  u16 nexts[VLIB_FRAME_SIZE], *next = nexts;
  u32 *from = vlib_frame_vector_args (frame);
  u32 n_left = frame->n_vectors, n_ok = 0;

  vlib_get_buffers (vm, from, bufs, n_left);

  while (n_left)
    {
      cradle_gtp_tunnel_t *t =
	pool_elt_at_index (gm->tunnels, vnet_buffer (b[0])->ip.adj_index[VLIB_TX]);
      u8 *inner = vlib_buffer_get_current (b[0]);
      u32 have = vlib_buffer_length_in_chain (vm, b[0]);
      u8 error = CRADLE_GTP_ENCAP_ERROR_NONE;
      cradle_gtpu_header_t *gtp;
      udp_header_t *udp;
      u32 length = 0;

      next[0] = CRADLE_GTP_ENCAP_NEXT_DROP;

      /* the length of what goes in the tunnel, without what a short frame
	 was filled up with */
      if ((inner[0] >> 4) == 4 && have >= sizeof (ip4_header_t))
	length = clib_net_to_host_u16 (((ip4_header_t *) inner)->length);
      else if ((inner[0] >> 4) == 6 && have >= sizeof (ip6_header_t))
	length =
	  clib_net_to_host_u16 (((ip6_header_t *) inner)->payload_length) + sizeof (ip6_header_t);
      else
	error = CRADLE_GTP_ENCAP_ERROR_NOT_IP;

      if (PREDICT_FALSE (error != CRADLE_GTP_ENCAP_ERROR_NONE))
	goto done;
      if (PREDICT_FALSE (length > have || length + sizeof (*gtp) + sizeof (*udp) > 0xffff))
	{
	  error = CRADLE_GTP_ENCAP_ERROR_LENGTH;
	  goto done;
	}
      if (PREDICT_FALSE (b[0]->current_data - (i32) t->rewrite_len < -VLIB_BUFFER_PRE_DATA_SIZE))
	{
	  error = CRADLE_GTP_ENCAP_ERROR_NO_ROOM;
	  goto done;
	}

      vlib_buffer_advance (b[0], -(word) t->rewrite_len);
      clib_memcpy_fast (vlib_buffer_get_current (b[0]), t->rewrite, t->rewrite_len);

      if (t->is_ip6)
	{
	  ip6_header_t *ip6 = vlib_buffer_get_current (b[0]);

	  ip6->payload_length = clib_host_to_net_u16 (length + sizeof (*gtp) + sizeof (*udp));
	  udp = (udp_header_t *) (ip6 + 1);
	}
      else
	{
	  ip4_header_t *ip4 = vlib_buffer_get_current (b[0]);

	  ip4->length = clib_host_to_net_u16 (length + t->rewrite_len);
	  ip4->checksum = ip4_header_checksum (ip4);
	  udp = (udp_header_t *) (ip4 + 1);
	}
      udp->length = clib_host_to_net_u16 (length + sizeof (*gtp) + sizeof (*udp));
      gtp = (cradle_gtpu_header_t *) (udp + 1);
      gtp->length = clib_host_to_net_u16 (length);

      /* the packet is one of this router: the nodes which send it out
	 leave its TTL, and cut it up if it is too long for the link */
      b[0]->flags |= VNET_BUFFER_F_LOCALLY_ORIGINATED;
      vnet_buffer (b[0])->ip.flow_hash = 0;

      if (t->adj != ADJ_INDEX_INVALID)
	{
	  ip_adjacency_t *adj = adj_get (t->adj);

	  vnet_buffer (b[0])->ip.adj_index[VLIB_TX] = t->adj;
	  if (adj->lookup_next_index == IP_LOOKUP_NEXT_REWRITE)
	    next[0] =
	      t->is_ip6 ? CRADLE_GTP_ENCAP_NEXT_IP6_REWRITE : CRADLE_GTP_ENCAP_NEXT_IP4_REWRITE;
	  else if (adj->lookup_next_index == IP_LOOKUP_NEXT_ARP)
	    next[0] = t->is_ip6 ? CRADLE_GTP_ENCAP_NEXT_IP6_ND : CRADLE_GTP_ENCAP_NEXT_IP4_ARP;
	  else
	    error = CRADLE_GTP_ENCAP_ERROR_NO_NEIGHBOUR;
	}
      else
	{
	  /* in the default table, whichever the packet came in */
	  vnet_buffer (b[0])->sw_if_index[VLIB_TX] = 0;
	  next[0] = t->is_ip6 ? CRADLE_GTP_ENCAP_NEXT_IP6_LOOKUP : CRADLE_GTP_ENCAP_NEXT_IP4_LOOKUP;
	}

    done:
      if (PREDICT_FALSE (error != CRADLE_GTP_ENCAP_ERROR_NONE))
	{
	  b[0]->error = node->errors[error];
	  next[0] = CRADLE_GTP_ENCAP_NEXT_DROP;
	}
      else
	n_ok++;

      if (PREDICT_FALSE (b[0]->flags & VLIB_BUFFER_IS_TRACED))
	{
	  cradle_gtp_encap_trace_t *tr = vlib_add_trace (vm, node, b[0], sizeof (*tr));

	  clib_memset (tr, 0, sizeof (*tr));
	  tr->dst = t->dst;
	  tr->nexthop_id = t->nexthop_id;
	  tr->teid = t->teid;
	  tr->length = length;
	  tr->error = error;
	  tr->is_ip6 = t->is_ip6;
	  tr->is_looked_up = t->adj == ADJ_INDEX_INVALID;
	}

      b++;
      next++;
      n_left--;
    }

  vlib_buffer_enqueue_to_next (vm, node, from, nexts, frame->n_vectors);
  vlib_node_increment_counter (vm, node->node_index, CRADLE_GTP_ENCAP_ERROR_ENCAPSULATED, n_ok);
  return frame->n_vectors;
}

#ifndef CLIB_MARCH_VARIANT
static vlib_error_desc_t cradle_gtp_encap_error_counters[] = {
  [CRADLE_GTP_ENCAP_ERROR_NONE] = {
    .name = "none",
    .desc = "no error",
    .severity = VL_COUNTER_SEVERITY_INFO,
  },
  [CRADLE_GTP_ENCAP_ERROR_ENCAPSULATED] = {
    .name = "encapsulated",
    .desc = "packets put in a tunnel",
    .severity = VL_COUNTER_SEVERITY_INFO,
  },
  [CRADLE_GTP_ENCAP_ERROR_NOT_IP] = {
    .name = "not-ip",
    .desc = "what goes in the tunnel is no IP packet",
    .severity = VL_COUNTER_SEVERITY_ERROR,
  },
  [CRADLE_GTP_ENCAP_ERROR_LENGTH] = {
    .name = "length",
    .desc = "the packet is not as long as it says, or too long for a tunnel",
    .severity = VL_COUNTER_SEVERITY_ERROR,
  },
  [CRADLE_GTP_ENCAP_ERROR_NO_ROOM] = {
    .name = "no-room",
    .desc = "no room in front of the packet for the headers",
    .severity = VL_COUNTER_SEVERITY_ERROR,
  },
  [CRADLE_GTP_ENCAP_ERROR_NO_NEIGHBOUR] = {
    .name = "no-neighbour",
    .desc = "the neighbour of the tunnel cannot be sent to",
    .severity = VL_COUNTER_SEVERITY_ERROR,
  },
};

VLIB_REGISTER_NODE (cradle_gtp_encap_node) = {
  .name = "cradle-gtp-encap",
  .vector_size = sizeof (u32),
  .format_trace = format_cradle_gtp_encap_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = CRADLE_GTP_ENCAP_N_ERROR,
  .error_counters = cradle_gtp_encap_error_counters,
  .n_next_nodes = CRADLE_GTP_ENCAP_N_NEXT,
  .next_nodes = {
    [CRADLE_GTP_ENCAP_NEXT_DROP] = "error-drop",
    [CRADLE_GTP_ENCAP_NEXT_IP4_LOOKUP] = "ip4-lookup",
    [CRADLE_GTP_ENCAP_NEXT_IP6_LOOKUP] = "ip6-lookup",
    [CRADLE_GTP_ENCAP_NEXT_IP4_REWRITE] = "ip4-rewrite",
    [CRADLE_GTP_ENCAP_NEXT_IP6_REWRITE] = "ip6-rewrite",
    [CRADLE_GTP_ENCAP_NEXT_IP4_ARP] = "ip4-arp",
    [CRADLE_GTP_ENCAP_NEXT_IP6_ND] = "ip6-discover-neighbor",
  },
};
#endif

/*
 * Out of a tunnel
 *
 * The packets to UDP port 2152 of an address of this router. They come
 * behind their UDP header. One which is a packet of a tunnel there is a
 * rule for has the headers taken off, and what was in it is looked up in
 * the table of the rule. Any other goes where a packet to a port nobody has
 * goes, with its headers.
 */

typedef enum
{
  CRADLE_GTP_DECAP_NEXT_DROP,
  CRADLE_GTP_DECAP_NEXT_PUNT,
  CRADLE_GTP_DECAP_NEXT_IP4_LOOKUP,
  CRADLE_GTP_DECAP_NEXT_IP6_LOOKUP,
  CRADLE_GTP_DECAP_N_NEXT,
} cradle_gtp_decap_next_t;

typedef enum
{
  CRADLE_GTP_DECAP_ERROR_NONE,
  CRADLE_GTP_DECAP_ERROR_DECAPSULATED,
  CRADLE_GTP_DECAP_ERROR_NO_RULE,
  CRADLE_GTP_DECAP_ERROR_NOT_GPDU,
  CRADLE_GTP_DECAP_ERROR_MALFORMED,
  CRADLE_GTP_DECAP_ERROR_NOT_IP,
  CRADLE_GTP_DECAP_N_ERROR,
} cradle_gtp_decap_error_t;

typedef struct
{
  ip46_address_t dst;
  u32 teid;
  u32 table_id;
  u8 error;
  u8 is_ip6;	   /* of the tunnel */
  u8 inner_is_ip6; /* of what was in it */
} cradle_gtp_decap_trace_t;

#ifndef CLIB_MARCH_VARIANT
static u8 *
format_cradle_gtp_decap_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  cradle_gtp_decap_trace_t *t = va_arg (*args, cradle_gtp_decap_trace_t *);

  s = format (s, "cradle-gtp-decap: ");
  switch (t->error)
    {
    case CRADLE_GTP_DECAP_ERROR_NOT_GPDU:
      return format (s, "not a packet of a tunnel, it goes on as a packet to a port nobody has");
    case CRADLE_GTP_DECAP_ERROR_MALFORMED:
      return format (s, "the header of GTP-U does not end in the packet");
    }

  s =
    format (s, "the tunnel to %U TEID %u, ", format_ip46_address, &t->dst, IP46_TYPE_ANY, t->teid);
  switch (t->error)
    {
    case CRADLE_GTP_DECAP_ERROR_NO_RULE:
      return format (s, "which is not set: it goes on as a packet to a port nobody has");
    case CRADLE_GTP_DECAP_ERROR_NOT_IP:
      return format (s, "what is in it is no IP packet which can be sent on");
    }
  return format (s, "the IPv%u packet in it is looked up in table %u", t->inner_is_ip6 ? 6 : 4,
		 t->table_id);
}
#endif

/* How long the header of GTP-U is, 0 if it does not end in what there is
   of the packet. Behind the eight bytes every packet has there are four
   more if any of three flags is set, and then, if the one of them says so,
   extension headers: each has its length in units of four bytes in its
   first byte and the type of the next in its last, 0 for none. */
static_always_inline u32
cradle_gtp_header_len (const u8 *gtp, u32 have)
{
  u32 len = sizeof (cradle_gtpu_header_t);
  u8 next_type;

  if ((gtp[0] & CRADLE_GTPU_FLAGS_OPTION) == 0)
    return len;

  len += 4;
  if (have < len)
    return 0;
  if ((gtp[0] & CRADLE_GTPU_FLAG_EXT) == 0)
    return len;

  next_type = gtp[len - 1];
  while (next_type)
    {
      u32 ext_len;

      if (have < len + 1)
	return 0;
      ext_len = 4 * gtp[len];
      if (ext_len == 0 || have < len + ext_len)
	return 0;
      len += ext_len;
      next_type = gtp[len - 1];
    }

  return len;
}

static_always_inline uword
cradle_gtp_decap_inline (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame,
			 int is_ip6)
{
  cradle_gtp_main_t *gm = &cradle_gtp_main;
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b = bufs;
  u16 nexts[VLIB_FRAME_SIZE], *next = nexts;
  u32 *from = vlib_frame_vector_args (frame);
  u32 n_left = frame->n_vectors, n_ok = 0, n_no_rule = 0, n_not_gpdu = 0;
  /* from the header of GTP-U back to the one of IP, of a packet with
     nothing between the two but the one of UDP */
  word ip_len = is_ip6 ? sizeof (ip6_header_t) : sizeof (ip4_header_t);
  word back = ip_len + sizeof (udp_header_t);

  vlib_get_buffers (vm, from, bufs, n_left);

  while (n_left)
    {
      u8 *gtp = vlib_buffer_get_current (b[0]);
      u32 have = b[0]->current_length;
      u8 error = CRADLE_GTP_DECAP_ERROR_NONE;
      cradle_gtp_pdr_key_t key;
      cradle_gtp_pdr_t *pdr = 0;
      u8 inner_is_ip6 = 0;
      u32 hdr_len;
      uword *p;

      next[0] = CRADLE_GTP_DECAP_NEXT_PUNT;
      clib_memset (&key, 0, sizeof (key));

      if (have < sizeof (cradle_gtpu_header_t) ||
	  (gtp[0] & CRADLE_GTPU_FLAGS_MASK) != CRADLE_GTPU_FLAGS || gtp[1] != CRADLE_GTPU_TYPE_GPDU)
	{
	  error = CRADLE_GTP_DECAP_ERROR_NOT_GPDU;
	  goto done;
	}

      key.teid = clib_net_to_host_u32 (((cradle_gtpu_header_t *) gtp)->teid);
      key.is_ip6 = is_ip6;
      if (is_ip6)
	{
	  ip6_header_t *ip6 = (ip6_header_t *) (gtp - back);

	  /* a packet with a header between the two has its address elsewhere */
	  if (PREDICT_FALSE (ip6->protocol != IP_PROTOCOL_UDP))
	    {
	      error = CRADLE_GTP_DECAP_ERROR_NO_RULE;
	      goto done;
	    }
	  key.dst.ip6 = ip6->dst_address;
	  key.fib_index =
	    vec_elt (ip6_main.fib_index_by_sw_if_index, vnet_buffer (b[0])->sw_if_index[VLIB_RX]);
	}
      else
	{
	  ip4_header_t *ip4 = (ip4_header_t *) (gtp - back);

	  if (PREDICT_FALSE (ip4->ip_version_and_header_length != 0x45))
	    {
	      error = CRADLE_GTP_DECAP_ERROR_NO_RULE;
	      goto done;
	    }
	  ip46_address_set_ip4 (&key.dst, &ip4->dst_address);
	  key.fib_index =
	    vec_elt (ip4_main.fib_index_by_sw_if_index, vnet_buffer (b[0])->sw_if_index[VLIB_RX]);
	}

      if ((p = hash_get_mem (gm->pdr_by_key, &key)) == 0)
	{
	  error = CRADLE_GTP_DECAP_ERROR_NO_RULE;
	  goto done;
	}
      pdr = pool_elt_at_index (gm->pdrs, p[0]);

      /* from here on the packet is of the tunnel, and is not sent on as
	 another */
      next[0] = CRADLE_GTP_DECAP_NEXT_DROP;

      hdr_len = cradle_gtp_header_len (gtp, have);
      if (PREDICT_FALSE (hdr_len == 0))
	{
	  error = CRADLE_GTP_DECAP_ERROR_MALFORMED;
	  goto done;
	}

      /* What is in it: a packet which the nodes behind the lookup can send
	 on, which leave it to those in front of them that it has a TTL. */
      error = CRADLE_GTP_DECAP_ERROR_NOT_IP;
      if (have >= hdr_len + sizeof (ip4_header_t) && (gtp[hdr_len] >> 4) == 4)
	{
	  ip4_header_t *ip4 = (ip4_header_t *) (gtp + hdr_len);

	  if (ip4->ttl && (ip4->ip_version_and_header_length & 0xf) >= 5 &&
	      clib_net_to_host_u16 (ip4->length) <=
		vlib_buffer_length_in_chain (vm, b[0]) - hdr_len)
	    error = CRADLE_GTP_DECAP_ERROR_NONE;
	}
      else if (have >= hdr_len + sizeof (ip6_header_t) && (gtp[hdr_len] >> 4) == 6)
	{
	  ip6_header_t *ip6 = (ip6_header_t *) (gtp + hdr_len);

	  inner_is_ip6 = 1;
	  if (ip6->hop_limit && clib_net_to_host_u16 (ip6->payload_length) + sizeof (*ip6) <=
				  vlib_buffer_length_in_chain (vm, b[0]) - hdr_len)
	    error = CRADLE_GTP_DECAP_ERROR_NONE;
	}
      if (PREDICT_FALSE (error != CRADLE_GTP_DECAP_ERROR_NONE))
	goto done;

      vlib_buffer_advance (b[0], hdr_len);
      vnet_buffer (b[0])->sw_if_index[VLIB_TX] =
	pdr->fib_index[inner_is_ip6 ? FIB_PROTOCOL_IP6 : FIB_PROTOCOL_IP4];
      vnet_buffer (b[0])->ip.flow_hash = 0;
      next[0] = inner_is_ip6 ? CRADLE_GTP_DECAP_NEXT_IP6_LOOKUP : CRADLE_GTP_DECAP_NEXT_IP4_LOOKUP;
      n_ok++;

    done:
      if (next[0] == CRADLE_GTP_DECAP_NEXT_PUNT)
	{
	  /* as it came to the node which looks at the ports */
	  vlib_buffer_advance (b[0], -back);
	  n_no_rule += error == CRADLE_GTP_DECAP_ERROR_NO_RULE;
	  n_not_gpdu += error == CRADLE_GTP_DECAP_ERROR_NOT_GPDU;
	}
      else if (error != CRADLE_GTP_DECAP_ERROR_NONE)
	b[0]->error = node->errors[error];

      if (PREDICT_FALSE (b[0]->flags & VLIB_BUFFER_IS_TRACED))
	{
	  cradle_gtp_decap_trace_t *t = vlib_add_trace (vm, node, b[0], sizeof (*t));

	  clib_memset (t, 0, sizeof (*t));
	  t->dst = key.dst;
	  t->teid = key.teid;
	  t->table_id = pdr ? pdr->table_id : 0;
	  t->error = error;
	  t->is_ip6 = is_ip6;
	  t->inner_is_ip6 = inner_is_ip6;
	}

      b++;
      next++;
      n_left--;
    }

  vlib_buffer_enqueue_to_next (vm, node, from, nexts, frame->n_vectors);
  vlib_node_increment_counter (vm, node->node_index, CRADLE_GTP_DECAP_ERROR_DECAPSULATED, n_ok);
  vlib_node_increment_counter (vm, node->node_index, CRADLE_GTP_DECAP_ERROR_NO_RULE, n_no_rule);
  vlib_node_increment_counter (vm, node->node_index, CRADLE_GTP_DECAP_ERROR_NOT_GPDU, n_not_gpdu);
  return frame->n_vectors;
}

VLIB_NODE_FN (cradle_gtp4_decap_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return cradle_gtp_decap_inline (vm, node, frame, 0);
}

VLIB_NODE_FN (cradle_gtp6_decap_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return cradle_gtp_decap_inline (vm, node, frame, 1);
}

#ifndef CLIB_MARCH_VARIANT
static vlib_error_desc_t cradle_gtp_decap_error_counters[] = {
  [CRADLE_GTP_DECAP_ERROR_NONE] = {
    .name = "none",
    .desc = "no error",
    .severity = VL_COUNTER_SEVERITY_INFO,
  },
  [CRADLE_GTP_DECAP_ERROR_DECAPSULATED] = {
    .name = "decapsulated",
    .desc = "packets taken out of a tunnel",
    .severity = VL_COUNTER_SEVERITY_INFO,
  },
  [CRADLE_GTP_DECAP_ERROR_NO_RULE] = {
    .name = "no-rule",
    .desc = "packets of a tunnel which is not set, sent on with their headers",
    .severity = VL_COUNTER_SEVERITY_INFO,
  },
  [CRADLE_GTP_DECAP_ERROR_NOT_GPDU] = {
    .name = "not-gpdu",
    .desc = "messages of GTP-U which are not packets of a tunnel, sent on",
    .severity = VL_COUNTER_SEVERITY_INFO,
  },
  [CRADLE_GTP_DECAP_ERROR_MALFORMED] = {
    .name = "malformed",
    .desc = "the header of GTP-U does not end in the packet",
    .severity = VL_COUNTER_SEVERITY_ERROR,
  },
  [CRADLE_GTP_DECAP_ERROR_NOT_IP] = {
    .name = "not-ip",
    .desc = "what is in the tunnel is no IP packet which can be sent on",
    .severity = VL_COUNTER_SEVERITY_ERROR,
  },
};

VLIB_REGISTER_NODE (cradle_gtp4_decap_node) = {
  .name = "cradle-gtp4-decap",
  .vector_size = sizeof (u32),
  .format_trace = format_cradle_gtp_decap_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = CRADLE_GTP_DECAP_N_ERROR,
  .error_counters = cradle_gtp_decap_error_counters,
  .n_next_nodes = CRADLE_GTP_DECAP_N_NEXT,
  .next_nodes = {
    [CRADLE_GTP_DECAP_NEXT_DROP] = "error-drop",
    [CRADLE_GTP_DECAP_NEXT_PUNT] = "ip4-punt",
    [CRADLE_GTP_DECAP_NEXT_IP4_LOOKUP] = "ip4-lookup",
    [CRADLE_GTP_DECAP_NEXT_IP6_LOOKUP] = "ip6-lookup",
  },
};

VLIB_REGISTER_NODE (cradle_gtp6_decap_node) = {
  .name = "cradle-gtp6-decap",
  .vector_size = sizeof (u32),
  .format_trace = format_cradle_gtp_decap_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = CRADLE_GTP_DECAP_N_ERROR,
  .error_counters = cradle_gtp_decap_error_counters,
  .n_next_nodes = CRADLE_GTP_DECAP_N_NEXT,
  .next_nodes = {
    [CRADLE_GTP_DECAP_NEXT_DROP] = "error-drop",
    [CRADLE_GTP_DECAP_NEXT_PUNT] = "ip6-punt",
    [CRADLE_GTP_DECAP_NEXT_IP4_LOOKUP] = "ip4-lookup",
    [CRADLE_GTP_DECAP_NEXT_IP6_LOOKUP] = "ip6-lookup",
  },
};
#endif
