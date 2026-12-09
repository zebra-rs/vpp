/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Kunihiro Ishiguro
 */

/*
 * What a bridge domain of VPP does not decide by itself: which of the
 * frames it floods an interface gets, and which of several interfaces a
 * frame to an address goes out of.
 *
 * A bridge domain floods a frame to every interface of its flood list but
 * the one the frame came in at and those of its split horizon group, and
 * nothing at an interface tells a flooded frame from one which was sent to
 * an address the bridge domain knows. EVPN has rules for the flooded frames
 * alone, and rules which look at where a frame is from:
 *
 *  - the port of an Ethernet segment gets the flooded frames only where
 *    this router is the designated forwarder of the segment, and never those
 *    another router of the segment sent over (RFC 7432 8.5, RFC 8365 8.3.1),
 *  - a replication slot may be for the frames of one segment, or of the
 *    leaves of an E-Tree,
 *  - an address behind a segment is behind every router of it, and a flow
 *    takes one of them (RFC 7432 8.4).
 *
 * So the plugin has an interface of its own, the relay. A relay is in a
 * bridge domain in the place of an interface: in the flood list, where the
 * interface it stands for is taken out of the flood list and stays an
 * interface of the bridge domain, or in the L2 FIB, as what an address is
 * behind. What a relay is sent it drops or sends on to another interface of
 * the bridge domain, by its rules and by where the frame is from.
 *
 * Where a frame is from is what the interface it came in at says: every
 * interface the plugin puts in a bridge domain has an origin. An interface
 * which has none is a port of no segment.
 *
 * A relay is also what stands for another router which is reached with a
 * SID of SRv6: VPP has no interface which puts a frame of a bridge domain
 * in an IPv6 packet to a SID. Such a relay sends nothing on to an interface.
 * It puts the IPv6 header in front of the frame, with the SID as the
 * destination, and the packet is looked up as any IPv6 packet is.
 *
 * Everything here is written by the main thread, with the workers stopped,
 * and read by the workers.
 */

#pragma once

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/buffer.h>
#include <vnet/ip/ip6_packet.h>

/* Where the frames which come in at an interface are from. */
typedef struct
{
  u8 flags; /* CRADLE_ORIGIN_F_* */
  u8 pad;
  /* the Ethernet segment they are from, its index plus one: that of a port,
     or the one another router named with the frame. 0 for none. */
  u16 segment;
  /* the router which sent them over, the index of its address plus one, see
     the peers of l2.c. 0 if they are from a port, or if the interface does
     not say which router. */
  u32 peer;
} cradle_origin_t;

#define CRADLE_ORIGIN_F_CORE (1 << 0) /* another router sent them over */
#define CRADLE_ORIGIN_F_LEAF (1 << 1) /* a leaf of an E-Tree sent them */
/* The interface does not say where a frame is from: the node which gave the
   frame that interface wrote it in the frame, see cradle_origin_of(). That
   is so of the frames which came to a SID of SRv6, where the packet says
   what an interface says otherwise. */
#define CRADLE_ORIGIN_F_IN_BUFFER (1 << 2)

/* The rules of a relay. A frame which none of them drops goes on. */
#define CRADLE_RELAY_F_DROP	 (1 << 0) /* nothing goes on */
#define CRADLE_RELAY_F_NOT_CORE	 (1 << 1) /* not what another router sent over */
#define CRADLE_RELAY_F_ONLY_LEAF (1 << 2) /* only what a leaf port sent */
#define CRADLE_RELAY_F_NOT_LEAF	 (1 << 3) /* not what a leaf sent */
#define CRADLE_RELAY_F_FIRST	 (1 << 4) /* of the members, the first and no other */

typedef struct
{
  u32 sw_if_index; /* of the relay */
  u32 hw_if_index;
  u32 bd_index;
  /* the interface a frame goes on to. With members, one of them is taken
     for a flow. ~0 with no members: nothing goes on. */
  u32 target;
  u32 *members;
  /* the frames of these segments are dropped, by the index plus one */
  uword *not_segments;
  /* the frames these routers sent over are dropped, by the index of the
     address plus one */
  uword *not_peers;
  /* the frames of this segment alone go on, its index plus one, 0 for any */
  u16 only_segment;
  u8 flags; /* CRADLE_RELAY_F_* */
  /* The relay stands for a router with a SID: what goes on is not sent to
     an interface, it gets this header and is looked up. */
  u8 has_encap;
  ip6_address_t encap_src;
  ip6_address_t encap_dst;
} cradle_relay_t;

typedef struct
{
  cradle_relay_t *relays;    /* pool */
  u32 *relay_by_sw_if_index; /* the index plus one */
  cradle_origin_t *origins;  /* by the interface */
  u32 n_origins;
  u64 n_adds;
  u64 n_dels;
} cradle_relay_main_t;

extern cradle_relay_main_t cradle_relay_main;
extern vlib_node_registration_t cradle_relay_node;

/* A relay as an interface of the bridge domain, in the split horizon group,
   in the flood list or not. It drops everything until it has a target or
   members. 0 with the index of the relay, or the error of VPP. With ~0 for
   the bridge domain the relay is of none: it is an interface a port can be
   cross-connected to, see xc.c. */
int cradle_relay_add (vlib_main_t *vm, u32 bd_index, u32 shg, int is_flooded, u32 *index);
void cradle_relay_del (vlib_main_t *vm, u32 index);

static inline cradle_relay_t *
cradle_relay_get (u32 index)
{
  return pool_elt_at_index (cradle_relay_main.relays, index);
}

/* The rules of a relay are changed between these two, which stop the
   workers. */
void cradle_relay_change_begin (vlib_main_t *vm);
void cradle_relay_change_end (vlib_main_t *vm);

/* Where the frames of an interface are from. Stops the workers. */
void cradle_origin_set (vlib_main_t *vm, u32 sw_if_index, const cradle_origin_t *o);
void cradle_origin_clear (vlib_main_t *vm, u32 sw_if_index);

static inline cradle_origin_t
cradle_origin_get (u32 sw_if_index)
{
  cradle_relay_main_t *rm = &cradle_relay_main;
  cradle_origin_t none = {};

  return sw_if_index < vec_len (rm->origins) ? rm->origins[sw_if_index] : none;
}

/* The origin of a frame, for the nodes. The second half of what a buffer
   has for the features of VPP has room which nothing uses: a node which
   gives a frame an interface whose origin says so writes the origin of the
   frame there, for every frame. */
static inline cradle_origin_t *
cradle_origin_in_buffer (vlib_buffer_t *b)
{
  return (cradle_origin_t *) &vnet_buffer2 (b)->unused[0];
}

static inline cradle_origin_t
cradle_origin_of (vlib_buffer_t *b)
{
  cradle_origin_t o = cradle_origin_get (vnet_buffer (b)->sw_if_index[VLIB_RX]);

  if (PREDICT_FALSE (o.flags & CRADLE_ORIGIN_F_IN_BUFFER))
    o = *cradle_origin_in_buffer (b);
  return o;
}

void cradle_relay_show (vlib_main_t *vm);
u8 *format_cradle_origin (u8 *s, va_list *args);
