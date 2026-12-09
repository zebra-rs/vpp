/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Kunihiro Ishiguro
 */

#pragma once

#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vnet/adj/adj.h>

#include <cradle/bridge.h>

#define CRADLE_BFD_PORT_CONTROL 3784
#define CRADLE_BFD_PORT_ECHO	3785

/* What is in an Echo packet of this router. Nobody else reads it: the
   other end of the link sends the packet back as it is. */
typedef CLIB_PACKED (struct {
  u32 magic;
  u32 discr;
  u32 seq;
  u64 tx_time; /* in microseconds */
}) cradle_bfd_echo_payload_t;

#define CRADLE_BFD_ECHO_MAGIC 0x7a626664 /* "zbfd" */

/* A session whose Echo packets this router sends and waits for. */
typedef struct
{
  u32 discr;
  u64 client; /* which armed it, see the sessions of cradle.c */
  ip46_address_t local;
  ip46_address_t peer;
  u32 sw_if_index;
  adj_index_t adj; /* of the peer, which the packets are sent to */
  u8 is_ip6;
  u8 is_down;
  u32 tx_us;
  u32 detect_mult;
  f64 tx_interval;
  f64 detect_time;
  f64 next_tx;
  f64 armed_at;
  f64 down_at;
  u32 seq;
  u64 n_tx;
  u64 n_downs;
  /* written by the workers: when the last one came back, 0 if none has */
  f64 last_rx;
  u64 n_rx;
} cradle_bfd_echo_t;

/* A session whose control packets are watched: they are not taken, Linux
   gets them as before. */
typedef struct
{
  u32 discr;
  u64 client;
  u32 detect_us;
  f64 detect_time;
  f64 down_at;
  u8 is_down;
  u64 n_downs;
  /* written by the workers: when the last one came, 0 if none has since the
     session was armed */
  f64 last_rx;
  u64 n_rx;
} cradle_bfd_detect_t;

#define CRADLE_BFD_EVENT_RING_SIZE 256 /* a power of two */

typedef struct
{
  cradle_bfd_echo_t *echos; /* pool */
  uword *echo_by_discr;	    /* which the workers read */
  cradle_bfd_detect_t *detects;
  uword *detect_by_discr;

  /* on how many sessions an interface has the node which takes the Echo
     packets that come back, by family and sw_if_index */
  u32 *n_echo_by_sw_if_index[FIB_PROTOCOL_IP_MAX];
  u8 has_control_port; /* UDP port 3784 is taken, to look at what comes */

  /* The sessions which went down, for those who watch: a ring, in which
     event_seq is the next to be written. */
  cradle_bfd_event_t events[CRADLE_BFD_EVENT_RING_SIZE];
  u64 event_seq;
  cradle_req_t *watchers; /* which have nothing to say, linked with next */
  u32 n_watchers;	  /* and those which the gRPC side writes a part of */

  u32 process_node_index;
  u32 random_seed;
  /* the nodes a packet of this router is given to */
  u32 rewrite_node_index[FIB_PROTOCOL_IP_MAX];
  u32 arp_node_index[FIB_PROTOCOL_IP_MAX];

  /* counters */
  u64 n_echo_arms;
  u64 n_echo_disarms;
  u64 n_echo_errors;
  u64 n_echo_tx;
  u64 n_echo_tx_errors; /* no buffer, the interface is down, no neighbour */
  u64 n_echo_downs;
  u64 n_detect_arms;
  u64 n_detect_disarms;
  u64 n_detect_errors;
  u64 n_detect_downs;
  u64 n_watches;
  u64 n_watch_overruns;
} cradle_bfd_main_t;

extern cradle_bfd_main_t cradle_bfd_main;
extern vlib_node_registration_t cradle_bfd_echo4_node;
extern vlib_node_registration_t cradle_bfd_echo6_node;
extern vlib_node_registration_t cradle_bfd_control4_node;
extern vlib_node_registration_t cradle_bfd_control6_node;

/* The calls. Each sets the status of the request. */
void cradle_bfd_arm_echo (vlib_main_t *vm, cradle_req_t *r);
void cradle_bfd_disarm_echo (vlib_main_t *vm, cradle_req_t *r);
void cradle_bfd_arm_detect (vlib_main_t *vm, cradle_req_t *r);
void cradle_bfd_disarm_detect (vlib_main_t *vm, cradle_req_t *r);

/* WatchBfd, a part of it: 1 if the request has something to be answered
   with, events or the status it ends with, 0 if it has nothing to say. It
   is then to be kept with cradle_bfd_watch_keep() once it is in no other
   list, and is given back by the process of bfd.c or by
   cradle_bfd_watch_end(). */
int cradle_bfd_watch (vlib_main_t *vm, cradle_req_t *r);
void cradle_bfd_watch_keep (cradle_req_t *r);

/* VPP is stopping: the requests which are kept are ended with the status
   and linked into the list. */
void cradle_bfd_watch_end (cradle_status_t status, const char *error, cradle_req_t **newest,
			   cradle_req_t **oldest);

/* Another client has taken the plugin over: the sessions of the others go,
   which nobody will disarm. */
void cradle_bfd_client_changed (vlib_main_t *vm, u64 client);

/* 0, or -1 without memory */
int cradle_bfd_add_stats (cradle_req_t *r);

u8 *format_cradle_bfd_echo (u8 *s, va_list *args);
u8 *format_cradle_bfd_detect (u8 *s, va_list *args);
