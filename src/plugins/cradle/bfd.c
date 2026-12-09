/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Kunihiro Ishiguro
 */

/*
 * What a BFD of the control plane leaves to the engine (RFC 5880, 5881).
 * The sessions are those of the control plane: it sends the control
 * packets, takes those of the other end and decides what a session is. Two
 * things about a session which is up it hands over, because they are about
 * packets which come, or do not, many times a second:
 *
 * - The Echo function. The plugin sends a packet to the neighbour which is
 *   addressed to this router, so that the neighbour sends it back without
 *   knowing what it is, and tells the control plane when none has come
 *   back for the time it was given. The packets are sent by a process on
 *   the main thread, and those which come back are taken by a node on the
 *   interface, before the lookup: VPP does not accept a packet from one of
 *   its own addresses as one for it.
 *
 * - The detection time. The plugin looks at the control packets of the
 *   other end as they come by, does not take them, and tells the control
 *   plane when none has come for the time it was given. The time runs from
 *   the first packet after the session was armed.
 *
 * The control plane hears of both with WatchBfd: a session which went down
 * is said once, and again if it goes down again after packets came. It
 * then disarms the session.
 *
 * VPP has a BFD of its own, a plugin with sessions which VPP runs. It is
 * not used: here the sessions are not VPP's.
 *
 * The Echo packets of the other end need nothing: they are addressed to
 * the other end, and VPP forwards them as any packet.
 */

#include <vnet/vnet.h>
#include <vnet/feature/feature.h>
#include <vnet/udp/udp.h>
#include <vnet/udp/udp_local.h>
#include <vppinfra/random.h>

#include <cradle/bfd.h>
#include <cradle/cradle.h>
#include <cradle/l3.h>

/* A packet is not sent more often than this, whatever a client asks for:
   the process which sends is on the main thread, where the calls are
   executed too. */
#define CRADLE_BFD_MIN_TX_INTERVAL 1e-3

/* How long the process sleeps at most while somebody watches: a client
   which is gone is seen when the process next looks. */
#define CRADLE_BFD_WATCH_INTERVAL 1.0

#define CRADLE_BFD_EVENT_WAKE 1

cradle_bfd_main_t cradle_bfd_main;

static void
bfd_wake (vlib_main_t *vm)
{
  cradle_bfd_main_t *bm = &cradle_bfd_main;

  vlib_process_signal_event (vm, bm->process_node_index, CRADLE_BFD_EVENT_WAKE, 0);
}

static cradle_bfd_echo_t *
bfd_echo_find (u32 discr)
{
  cradle_bfd_main_t *bm = &cradle_bfd_main;
  uword *p = hash_get (bm->echo_by_discr, discr);

  return p ? pool_elt_at_index (bm->echos, p[0]) : 0;
}

static cradle_bfd_detect_t *
bfd_detect_find (u32 discr)
{
  cradle_bfd_main_t *bm = &cradle_bfd_main;
  uword *p = hash_get (bm->detect_by_discr, discr);

  return p ? pool_elt_at_index (bm->detects, p[0]) : 0;
}

u8 *
format_cradle_bfd_echo (u8 *s, va_list *args)
{
  cradle_bfd_echo_t *e = va_arg (*args, cradle_bfd_echo_t *);

  s = format (s, "%u: echo from %U by %U at %U every %u us, down after %u without one back",
	      e->discr, format_ip46_address, &e->local, IP46_TYPE_ANY, format_ip46_address,
	      &e->peer, IP46_TYPE_ANY, format_vnet_sw_if_index_name, vnet_get_main (),
	      e->sw_if_index, e->tx_us, e->detect_mult);
  s = format (s, ", %lu sent, %lu back", e->n_tx, e->n_rx);
  if (e->is_down)
    s = format (s, ", down");
  return s;
}

u8 *
format_cradle_bfd_detect (u8 *s, va_list *args)
{
  cradle_bfd_detect_t *d = va_arg (*args, cradle_bfd_detect_t *);

  s = format (s, "%u: down after %u us without a control packet, %lu seen", d->discr, d->detect_us,
	      d->n_rx);
  if (d->is_down)
    s = format (s, ", down");
  else if (d->last_rx == 0)
    s = format (s, ", none yet");
  return s;
}

/*
 * The node on an interface which takes the Echo packets that come back: it
 * is there while a session sends on the interface.
 */

static void
bfd_echo_feature (cradle_bfd_echo_t *e, int is_enable)
{
  cradle_bfd_main_t *bm = &cradle_bfd_main;
  fib_protocol_t fproto = e->is_ip6 ? FIB_PROTOCOL_IP6 : FIB_PROTOCOL_IP4;
  u32 *n;

  vec_validate (bm->n_echo_by_sw_if_index[fproto], e->sw_if_index);
  n = vec_elt_at_index (bm->n_echo_by_sw_if_index[fproto], e->sw_if_index);

  if (is_enable ? (*n)++ == 0 : --(*n) == 0)
    vnet_feature_enable_disable (e->is_ip6 ? "ip6-unicast" : "ip4-unicast",
				 e->is_ip6 ? "cradle-bfd-echo6" : "cradle-bfd-echo4",
				 e->sw_if_index, is_enable, 0, 0);
}

/* with the workers stopped */
static void
bfd_echo_remove (cradle_bfd_echo_t *e)
{
  cradle_bfd_main_t *bm = &cradle_bfd_main;

  bfd_echo_feature (e, 0);
  if (e->adj != ADJ_INDEX_INVALID)
    adj_unlock (e->adj);
  hash_unset (bm->echo_by_discr, e->discr);
  pool_put (bm->echos, e);
}

void
cradle_bfd_arm_echo (vlib_main_t *vm, cradle_req_t *r)
{
  cradle_bfd_main_t *bm = &cradle_bfd_main;
  u32 discr = r->arm_bfd_echo.discr;
  int is_ip6 = r->arm_bfd_echo.local.is_ip6;
  ip46_address_t local, peer;
  cradle_bfd_echo_t *e;
  lcp_itf_pair_t *lip;
  f64 now = vlib_time_now (vm);
  u32 sw_if_index;
  l3_err_t err;

  if ((lip = l3_pair_find (0, r->arm_bfd_echo.oif, &err)) == 0)
    {
      u8 *s = format (0, "BFD session %u: %s%c", discr, err.msg, 0);

      bm->n_echo_errors++;
      cradle_req_fail (r, err.status, (char *) s);
      vec_free (s);
      return;
    }
  sw_if_index = lip->lip_phy_sw_if_index;
  l3_mk_addr (&r->arm_bfd_echo.local, &local);
  l3_mk_addr (&r->arm_bfd_echo.peer, &peer);

  /* the workers find the sessions by their discriminator */
  vlib_worker_thread_barrier_sync (vm);
  e = bfd_echo_find (discr);
  if (e && (e->is_ip6 != is_ip6 || e->sw_if_index != sw_if_index ||
	    !ip46_address_is_equal (&e->peer, &peer)))
    {
      /* on another link than before */
      bfd_echo_remove (e);
      e = 0;
    }
  if (e == 0)
    {
      pool_get_zero (bm->echos, e);
      e->discr = discr;
      e->is_ip6 = is_ip6;
      e->peer = peer;
      e->sw_if_index = sw_if_index;
      e->adj = adj_nbr_add_or_lock (is_ip6 ? FIB_PROTOCOL_IP6 : FIB_PROTOCOL_IP4,
				    is_ip6 ? VNET_LINK_IP6 : VNET_LINK_IP4, &peer, sw_if_index);
      hash_set (bm->echo_by_discr, discr, e - bm->echos);
      bfd_echo_feature (e, 1);
    }

  /* armed again it begins again: what it waited for before is forgotten */
  e->client = r->client;
  e->local = local;
  e->tx_us = clib_max (r->arm_bfd_echo.tx_us, 1);
  e->detect_mult = clib_max (r->arm_bfd_echo.detect_mult, 1);
  e->tx_interval = clib_max (e->tx_us * 1e-6, CRADLE_BFD_MIN_TX_INTERVAL);
  e->detect_time = clib_max ((f64) e->tx_us * e->detect_mult * 1e-6, e->tx_interval);
  e->next_tx = now;
  e->armed_at = now;
  e->last_rx = 0;
  e->is_down = 0;
  vlib_worker_thread_barrier_release (vm);

  bm->n_echo_arms++;
  bfd_wake (vm);
}

/* One which is not armed is disarmed already. */
void
cradle_bfd_disarm_echo (vlib_main_t *vm, cradle_req_t *r)
{
  cradle_bfd_main_t *bm = &cradle_bfd_main;
  cradle_bfd_echo_t *e = bfd_echo_find (r->disarm_bfd.discr);

  if (e == 0)
    return;

  bm->n_echo_disarms++;
  vlib_worker_thread_barrier_sync (vm);
  bfd_echo_remove (e);
  vlib_worker_thread_barrier_release (vm);
}

/*
 * The control packets which come are looked at while a session is watched:
 * the plugin takes their port, and sends each on to where a packet to a
 * port nobody has goes, which is Linux.
 */

static int
bfd_control_port (vlib_main_t *vm, int is_take, l3_err_t *e)
{
  cradle_bfd_main_t *bm = &cradle_bfd_main;

  if (is_take == bm->has_control_port)
    return 0;

  if (!is_take)
    {
      udp_unregister_dst_port (vm, CRADLE_BFD_PORT_CONTROL, 1);
      udp_unregister_dst_port (vm, CRADLE_BFD_PORT_CONTROL, 0);
      bm->has_control_port = 0;
      return 0;
    }

  if (udp_is_valid_dst_port (CRADLE_BFD_PORT_CONTROL, 1) ||
      udp_is_valid_dst_port (CRADLE_BFD_PORT_CONTROL, 0))
    return l3_fail (e, CRADLE_STATUS_FAILED_PRECONDITION,
		    "UDP port %u is taken in VPP, by its own BFD if that is loaded",
		    CRADLE_BFD_PORT_CONTROL);

  udp_register_dst_port (vm, CRADLE_BFD_PORT_CONTROL, cradle_bfd_control4_node.index, 1);
  udp_register_dst_port (vm, CRADLE_BFD_PORT_CONTROL, cradle_bfd_control6_node.index, 0);
  bm->has_control_port = 1;
  return 0;
}

/* with the workers stopped */
static void
bfd_detect_remove (vlib_main_t *vm, cradle_bfd_detect_t *d)
{
  cradle_bfd_main_t *bm = &cradle_bfd_main;

  hash_unset (bm->detect_by_discr, d->discr);
  pool_put (bm->detects, d);
  if (pool_elts (bm->detects) == 0)
    bfd_control_port (vm, 0, 0);
}

void
cradle_bfd_arm_detect (vlib_main_t *vm, cradle_req_t *r)
{
  cradle_bfd_main_t *bm = &cradle_bfd_main;
  u32 discr = r->arm_bfd_detect.discr;
  cradle_bfd_detect_t *d;
  l3_err_t err;

  if (discr == 0 || r->arm_bfd_detect.detect_us == 0)
    {
      bm->n_detect_errors++;
      cradle_req_fail (r, CRADLE_STATUS_INVALID_ARGUMENT,
		       "a BFD session has a discriminator and a detection time, neither is 0");
      return;
    }

  vlib_worker_thread_barrier_sync (vm);
  if (bfd_control_port (vm, 1, &err) < 0)
    {
      vlib_worker_thread_barrier_release (vm);
      bm->n_detect_errors++;
      cradle_req_fail (r, err.status, err.msg);
      return;
    }

  if ((d = bfd_detect_find (discr)) == 0)
    {
      pool_get_zero (bm->detects, d);
      d->discr = discr;
      hash_set (bm->detect_by_discr, discr, d - bm->detects);
    }

  /* armed again it waits for the next packet, as one which is new */
  d->client = r->client;
  d->detect_us = r->arm_bfd_detect.detect_us;
  d->detect_time = d->detect_us * 1e-6;
  d->last_rx = 0;
  d->is_down = 0;
  vlib_worker_thread_barrier_release (vm);

  bm->n_detect_arms++;
  bfd_wake (vm);
}

void
cradle_bfd_disarm_detect (vlib_main_t *vm, cradle_req_t *r)
{
  cradle_bfd_main_t *bm = &cradle_bfd_main;
  cradle_bfd_detect_t *d = bfd_detect_find (r->disarm_bfd.discr);

  if (d == 0)
    return;

  bm->n_detect_disarms++;
  vlib_worker_thread_barrier_sync (vm);
  bfd_detect_remove (vm, d);
  vlib_worker_thread_barrier_release (vm);
}

void
cradle_bfd_client_changed (vlib_main_t *vm, u64 client)
{
  cradle_bfd_main_t *bm = &cradle_bfd_main;
  cradle_bfd_detect_t *d;
  cradle_bfd_echo_t *e;
  u32 *indices = 0, *i;

  if (pool_elts (bm->echos) + pool_elts (bm->detects) == 0)
    return;

  vlib_worker_thread_barrier_sync (vm);
  pool_foreach (e, bm->echos)
    if (e->client != client)
      vec_add1 (indices, e - bm->echos);
  vec_foreach (i, indices)
    bfd_echo_remove (pool_elt_at_index (bm->echos, *i));

  vec_reset_length (indices);
  pool_foreach (d, bm->detects)
    if (d->client != client)
      vec_add1 (indices, d - bm->detects);
  vec_foreach (i, indices)
    bfd_detect_remove (vm, pool_elt_at_index (bm->detects, *i));
  vlib_worker_thread_barrier_release (vm);

  vec_free (indices);
}

/*
 * Sending
 */

/* An Echo packet of a session: from this router to this router, so that
   the neighbour it is sent to sends it back. 0 if it was not sent. */
static int
bfd_echo_send (vlib_main_t *vm, cradle_bfd_echo_t *e, f64 now)
{
  cradle_bfd_main_t *bm = &cradle_bfd_main;
  fib_protocol_t fproto = e->is_ip6 ? FIB_PROTOCOL_IP6 : FIB_PROTOCOL_IP4;
  cradle_bfd_echo_payload_t *payload;
  ip_adjacency_t *adj;
  udp_header_t *udp;
  vlib_buffer_t *b;
  vlib_frame_t *f;
  u32 bi, node_index, *to_next;
  u16 udp_len = sizeof (*udp) + sizeof (*payload);

  if (!vnet_sw_interface_is_up (vnet_get_main (), e->sw_if_index))
    return 0;

  adj = adj_get (e->adj);
  if (adj->lookup_next_index == IP_LOOKUP_NEXT_REWRITE)
    node_index = bm->rewrite_node_index[fproto];
  else if (adj->lookup_next_index == IP_LOOKUP_NEXT_ARP)
    /* the packet is lost, and the neighbour is asked for */
    node_index = bm->arp_node_index[fproto];
  else
    return 0;

  if (vlib_buffer_alloc (vm, &bi, 1) != 1)
    return 0;

  b = vlib_get_buffer (vm, bi);
  b->flags |= VLIB_BUFFER_TOTAL_LENGTH_VALID | VNET_BUFFER_F_LOCALLY_ORIGINATED;
  b->total_length_not_including_first_buffer = 0;
  vnet_buffer (b)->sw_if_index[VLIB_RX] = e->sw_if_index;
  vnet_buffer (b)->sw_if_index[VLIB_TX] = ~0;
  vnet_buffer (b)->ip.adj_index[VLIB_TX] = e->adj;

  if (e->is_ip6)
    {
      ip6_header_t *ip6 = vlib_buffer_get_current (b);
      int bogus = 0;

      clib_memset (ip6, 0, sizeof (*ip6));
      /* network control, as the control packets are */
      ip6->ip_version_traffic_class_and_flow_label = clib_host_to_net_u32 (6 << 28 | 0xc0 << 20);
      ip6->payload_length = clib_host_to_net_u16 (udp_len);
      ip6->protocol = IP_PROTOCOL_UDP;
      ip6->hop_limit = 255;
      ip6->src_address = ip6->dst_address = e->local.ip6;
      udp = (udp_header_t *) (ip6 + 1);
      b->current_length = sizeof (*ip6) + udp_len;

      udp->src_port = udp->dst_port = clib_host_to_net_u16 (CRADLE_BFD_PORT_ECHO);
      udp->length = clib_host_to_net_u16 (udp_len);
      udp->checksum = 0;
      payload = (cradle_bfd_echo_payload_t *) (udp + 1);
      payload->magic = clib_host_to_net_u32 (CRADLE_BFD_ECHO_MAGIC);
      payload->discr = clib_host_to_net_u32 (e->discr);
      payload->seq = clib_host_to_net_u32 (e->seq);
      payload->tx_time = clib_host_to_net_u64 ((u64) (now * 1e6));
      udp->checksum = ip6_tcp_udp_icmp_compute_checksum (vm, b, ip6, &bogus);
    }
  else
    {
      ip4_header_t *ip4 = vlib_buffer_get_current (b);

      clib_memset (ip4, 0, sizeof (*ip4));
      ip4->ip_version_and_header_length = 0x45;
      ip4->tos = 0xc0;
      ip4->length = clib_host_to_net_u16 (sizeof (*ip4) + udp_len);
      ip4->ttl = 255;
      ip4->protocol = IP_PROTOCOL_UDP;
      ip4->src_address = ip4->dst_address = e->local.ip4;
      ip4->checksum = ip4_header_checksum (ip4);
      udp = (udp_header_t *) (ip4 + 1);
      b->current_length = sizeof (*ip4) + udp_len;

      udp->src_port = udp->dst_port = clib_host_to_net_u16 (CRADLE_BFD_PORT_ECHO);
      udp->length = clib_host_to_net_u16 (udp_len);
      udp->checksum = 0;
      payload = (cradle_bfd_echo_payload_t *) (udp + 1);
      payload->magic = clib_host_to_net_u32 (CRADLE_BFD_ECHO_MAGIC);
      payload->discr = clib_host_to_net_u32 (e->discr);
      payload->seq = clib_host_to_net_u32 (e->seq);
      payload->tx_time = clib_host_to_net_u64 ((u64) (now * 1e6));
      udp->checksum = ip4_tcp_udp_compute_checksum (vm, b, ip4);
    }

  f = vlib_get_frame_to_node (vm, node_index);
  to_next = vlib_frame_vector_args (f);
  to_next[0] = bi;
  f->n_vectors = 1;
  vlib_put_frame_to_node (vm, node_index, f);

  e->seq++;
  return adj->lookup_next_index == IP_LOOKUP_NEXT_REWRITE;
}

/*
 * WatchBfd
 *
 * The call has no end, and is answered in parts as WatchFdb is, see l2.c:
 * first the sessions which are down by now, then those which go down, from
 * a ring. A request which has nothing to say is kept here.
 */

static void
bfd_event (u32 discr, u32 kind)
{
  cradle_bfd_main_t *bm = &cradle_bfd_main;
  cradle_bfd_event_t *ev = bm->events + (bm->event_seq++ & (CRADLE_BFD_EVENT_RING_SIZE - 1));

  ev->discr = discr;
  ev->kind = kind;
}

static void
bfd_watch_ended (cradle_req_t *r, cradle_status_t status, const char *error)
{
  cradle_bfd_main.n_watchers--;
  cradle_req_free_reply (r);
  cradle_req_fail (r, status, error);
}

/* 1 if the request has something to be answered with. */
static int
bfd_watch_fill (cradle_req_t *r)
{
  cradle_bfd_main_t *bm = &cradle_bfd_main;
  cradle_bfd_event_t *ev;

  if (cradle_req_is_cancelled (r))
    {
      bfd_watch_ended (r, CRADLE_STATUS_CANCELLED, "the client is gone");
      return 1;
    }

  if (bm->event_seq - r->watch_bfd.cursor > CRADLE_BFD_EVENT_RING_SIZE)
    {
      bm->n_watch_overruns++;
      bfd_watch_ended (r, CRADLE_STATUS_ABORTED,
		       "events were lost, they were not read in time: watch again");
      return 1;
    }

  while (r->watch_bfd.cursor < bm->event_seq)
    {
      if ((ev = cradle_req_add_bfd_event (r)) == 0)
	{
	  bfd_watch_ended (r, CRADLE_STATUS_RESOURCE_EXHAUSTED, "out of memory");
	  return 1;
	}
      *ev = bm->events[r->watch_bfd.cursor++ & (CRADLE_BFD_EVENT_RING_SIZE - 1)];
    }

  return r->watch_bfd.n_events > 0;
}

int
cradle_bfd_watch (vlib_main_t *vm, cradle_req_t *r)
{
  cradle_bfd_main_t *bm = &cradle_bfd_main;

  if (!r->watch_bfd.has_begun)
    {
      cradle_bfd_event_t *ev;
      cradle_bfd_detect_t *d;
      cradle_bfd_echo_t *e;
      int rv = 0;

      r->watch_bfd.has_begun = 1;
      r->watch_bfd.cursor = bm->event_seq;
      bm->n_watchers++;
      bm->n_watches++;

      /* what went down before the call, and did not come back since: the
	 process may not have seen yet that it did */
      pool_foreach (e, bm->echos)
	if (e->is_down && e->last_rx <= e->down_at && rv == 0)
	  {
	    if ((ev = cradle_req_add_bfd_event (r)) == 0)
	      rv = -1;
	    else
	      {
		ev->discr = e->discr;
		ev->kind = CRADLE_BFD_EVENT_ECHO_DOWN;
	      }
	  }
      pool_foreach (d, bm->detects)
	if (d->is_down && d->last_rx <= d->down_at && rv == 0)
	  {
	    if ((ev = cradle_req_add_bfd_event (r)) == 0)
	      rv = -1;
	    else
	      {
		ev->discr = d->discr;
		ev->kind = CRADLE_BFD_EVENT_DETECT_DOWN;
	      }
	  }
      if (rv < 0)
	{
	  bfd_watch_ended (r, CRADLE_STATUS_RESOURCE_EXHAUSTED, "out of memory");
	  return 1;
	}

      /* the process looks whether the client is still there */
      bfd_wake (vm);

      /* Answered at once, with nothing if nothing is down: the client gets
	 the headers of the stream now, and takes the engine for there. */
      bfd_watch_fill (r);
      return 1;
    }

  return bfd_watch_fill (r);
}

void
cradle_bfd_watch_keep (cradle_req_t *r)
{
  cradle_bfd_main_t *bm = &cradle_bfd_main;

  r->next = bm->watchers;
  bm->watchers = r;
}

/* The requests which are kept and have something to say by now go back to
   the gRPC side. */
static void
bfd_watchers_answer (void)
{
  cradle_bfd_main_t *bm = &cradle_bfd_main;
  cradle_req_t *r, *next, *kept = 0, *newest = 0, *oldest = 0;

  for (r = bm->watchers; r; r = next)
    {
      next = r->next;

      if (bfd_watch_fill (r))
	{
	  r->next = newest;
	  newest = r;
	  if (oldest == 0)
	    oldest = r;
	}
      else
	{
	  r->next = kept;
	  kept = r;
	}
    }

  bm->watchers = kept;
  if (newest)
    cradle_queue_push_list (&cradle_main.bridge.replies, newest, oldest);
}

void
cradle_bfd_watch_end (cradle_status_t status, const char *error, cradle_req_t **newest,
		      cradle_req_t **oldest)
{
  cradle_bfd_main_t *bm = &cradle_bfd_main;
  cradle_req_t *r, *next;

  for (r = bm->watchers; r; r = next)
    {
      next = r->next;
      bfd_watch_ended (r, status, error);
      r->next = *newest;
      *newest = r;
      if (*oldest == 0)
	*oldest = r;
    }

  bm->watchers = 0;
}

/*
 * The process: it sends what is due, finds the sessions whose time has run
 * out, and says by when it has to look again.
 */

/* When a session which waits for a packet has waited too long, with what
   it last saw: no later than that the process looks again. A session which
   is down, or one which waits for its first control packet, has no such
   time, and is looked at once in a detection time: a packet which comes
   starts the time anew. */
static_always_inline f64
bfd_deadline (f64 now, f64 seen, f64 detect_time, int is_waiting)
{
  return is_waiting ? seen + detect_time : now + detect_time;
}

static f64
bfd_run (vlib_main_t *vm)
{
  cradle_bfd_main_t *bm = &cradle_bfd_main;
  f64 now = vlib_time_now (vm);
  f64 wake = now + 3600;
  cradle_bfd_detect_t *d;
  cradle_bfd_echo_t *e;

  pool_foreach (e, bm->echos)
    {
      f64 last_rx = e->last_rx;
      f64 seen = last_rx ? last_rx : e->armed_at;

      if (now >= e->next_tx)
	{
	  if (bfd_echo_send (vm, e, now))
	    {
	      e->n_tx++;
	      bm->n_echo_tx++;
	    }
	  else
	    bm->n_echo_tx_errors++;
	  /* not at the same time as the others, and as the other end */
	  e->next_tx = now + e->tx_interval * (1 - .25 * random_f64 (&bm->random_seed));
	}
      wake = clib_min (wake, e->next_tx);

      /* one came back since: it may go down again */
      if (e->is_down && last_rx > e->down_at)
	e->is_down = 0;
      if (!e->is_down && now - seen > e->detect_time)
	{
	  e->is_down = 1;
	  e->down_at = now;
	  e->n_downs++;
	  bm->n_echo_downs++;
	  bfd_event (e->discr, CRADLE_BFD_EVENT_ECHO_DOWN);
	}
      wake = clib_min (wake, bfd_deadline (now, seen, e->detect_time, !e->is_down));
    }

  pool_foreach (d, bm->detects)
    {
      f64 last_rx = d->last_rx;

      if (d->is_down && last_rx > d->down_at)
	d->is_down = 0;
      if (!d->is_down && last_rx && now - last_rx > d->detect_time)
	{
	  d->is_down = 1;
	  d->down_at = now;
	  d->n_downs++;
	  bm->n_detect_downs++;
	  bfd_event (d->discr, CRADLE_BFD_EVENT_DETECT_DOWN);
	}
      wake = clib_min (wake, bfd_deadline (now, last_rx, d->detect_time, !d->is_down && last_rx));
    }

  /* those who watch are told, and one who is gone is seen to be */
  if (bm->watchers)
    {
      bfd_watchers_answer ();
      wake = clib_min (wake, now + CRADLE_BFD_WATCH_INTERVAL);
    }

  return wake;
}

static uword
cradle_bfd_process (vlib_main_t *vm, vlib_node_runtime_t *rt, vlib_frame_t *f)
{
  cradle_bfd_main_t *bm = &cradle_bfd_main;
  uword *event_data = 0;
  f64 wake = 0;

  bm->process_node_index = rt->node_index;

  while (1)
    {
      f64 wait = wake - vlib_time_now (vm);

      if (pool_elts (bm->echos) + pool_elts (bm->detects) == 0 && bm->watchers == 0)
	vlib_process_wait_for_event (vm);
      else if (wait > 0)
	vlib_process_wait_for_event_or_clock (vm, wait);

      vlib_process_get_events (vm, &event_data);
      vec_reset_length (event_data);

      wake = bfd_run (vm);
      /* what is due in no time is due when the others have run */
      wake = clib_max (wake, vlib_time_now (vm) + 50e-6);
    }

  return 0;
}

VLIB_REGISTER_NODE (cradle_bfd_process_node) = {
  .function = cradle_bfd_process,
  .type = VLIB_NODE_TYPE_PROCESS,
  .name = "cradle-bfd-process",
  .process_log2_n_stack_bytes = 16,
};

int
cradle_bfd_add_stats (cradle_req_t *r)
{
  cradle_bfd_main_t *bm = &cradle_bfd_main;
  struct
  {
    char *name;
    u64 value;
  } stats[] = {
    { "bfd_echo_sessions", pool_elts (bm->echos) },
    { "bfd_echo_arms", bm->n_echo_arms },
    { "bfd_echo_disarms", bm->n_echo_disarms },
    { "bfd_echo_errors", bm->n_echo_errors },
    { "bfd_echo_tx", bm->n_echo_tx },
    { "bfd_echo_tx_errors", bm->n_echo_tx_errors },
    { "bfd_echo_downs", bm->n_echo_downs },
    { "bfd_detect_sessions", pool_elts (bm->detects) },
    { "bfd_detect_arms", bm->n_detect_arms },
    { "bfd_detect_disarms", bm->n_detect_disarms },
    { "bfd_detect_errors", bm->n_detect_errors },
    { "bfd_detect_downs", bm->n_detect_downs },
    { "bfd_watchers", bm->n_watchers },
    { "bfd_watches", bm->n_watches },
    { "bfd_watch_overruns", bm->n_watch_overruns },
  };

  for (int i = 0; i < ARRAY_LEN (stats); i++)
    if (cradle_req_add_stat (r, stats[i].name, stats[i].value) < 0)
      return -1;

  return 0;
}

static clib_error_t *
cradle_bfd_init (vlib_main_t *vm)
{
  cradle_bfd_main_t *bm = &cradle_bfd_main;
  static const char *const rewrite[] = { "ip4-rewrite", "ip6-rewrite" };
  static const char *const arp[] = { "ip4-arp", "ip6-discover-neighbor" };
  fib_protocol_t fproto;

  bm->random_seed = random_default_seed ();
  bm->process_node_index = cradle_bfd_process_node.index;

  FOR_EACH_FIB_IP_PROTOCOL (fproto)
  {
    vlib_node_t *n;

    if ((n = vlib_get_node_by_name (vm, (u8 *) rewrite[fproto])) == 0)
      return clib_error_return (0, "VPP has no node %s", rewrite[fproto]);
    bm->rewrite_node_index[fproto] = n->index;
    if ((n = vlib_get_node_by_name (vm, (u8 *) arp[fproto])) == 0)
      return clib_error_return (0, "VPP has no node %s", arp[fproto]);
    bm->arp_node_index[fproto] = n->index;
  }

  return 0;
}

VLIB_INIT_FUNCTION (cradle_bfd_init);
