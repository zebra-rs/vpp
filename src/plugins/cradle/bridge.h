/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Kunihiro Ishiguro
 */

/*
 * The boundary between the two sides of the plugin:
 *
 *  - the gRPC side, C++: the threads of grpc++ and the control thread which
 *    owns the server,
 *  - the VPP side, C: the main thread.
 *
 * This header is plain C. It includes no header of VPP and none of gRPC, and
 * the functions of bridge.c use libc only, so that both sides can call them.
 * The C++ side includes it within extern "C".
 *
 * The rules which keep the sides apart:
 *
 *  - a thread of the gRPC side never calls a function of VPP,
 *  - the main thread never calls grpc++ or protobuf; cradle_server_start()
 *    and cradle_server_stop() only create and join the control thread,
 *  - a request belongs to the gRPC side. The main thread takes it from
 *    requests, fills in status and the reply, and gives it back on replies.
 */

#pragma once

#include <stdint.h>

/* the same numbers as grpc::StatusCode */
typedef enum
{
  CRADLE_STATUS_OK = 0,
  CRADLE_STATUS_INVALID_ARGUMENT = 3,
  CRADLE_STATUS_NOT_FOUND = 5,
  CRADLE_STATUS_ALREADY_EXISTS = 6,
  CRADLE_STATUS_RESOURCE_EXHAUSTED = 8,
  CRADLE_STATUS_FAILED_PRECONDITION = 9,
  CRADLE_STATUS_UNIMPLEMENTED = 12,
  CRADLE_STATUS_INTERNAL = 13,
  CRADLE_STATUS_UNAVAILABLE = 14,
} cradle_status_t;

/* the RPCs which the main thread executes */
typedef enum
{
  CRADLE_OP_NONE = 0,
  CRADLE_OP_GET_STATS,
  CRADLE_N_OPS,
} cradle_op_t;

#define CRADLE_STAT_NAME_LEN 48

typedef struct
{
  char name[CRADLE_STAT_NAME_LEN];
  uint64_t packets;
} cradle_stat_t;

/* One call. The arguments and the reply of each RPC are plain C. */
typedef struct cradle_req
{
  struct cradle_req *next; /* in the queue or the list it is in */
  void *call;		   /* of the gRPC side */
  uint32_t op;		   /* cradle_op_t */
  int32_t status;	   /* cradle_status_t, set by the main thread */
  char error[128];	   /* the message of a status which is not OK */
  union
  {
    struct
    {
      /* the reply, filled with cradle_req_add_stat() */
      cradle_stat_t *entries;
      uint32_t n_entries;
      uint32_t n_alloc;
    } get_stats;
  };
} cradle_req_t;

/* Requests from many threads to one. The fd of the queue is written when
   the queue gets its first request, so the taker is woken once for a burst. */
typedef struct
{
  cradle_req_t *head; /* newest first, read and written with atomics only */
  int efd;
} cradle_queue_t;

typedef enum
{
  CRADLE_SERVER_STOPPED = 0,
  CRADLE_SERVER_STARTING,
  CRADLE_SERVER_LISTENING,
  CRADLE_SERVER_FAILED,
} cradle_server_state_t;

typedef struct
{
  cradle_queue_t requests; /* threads of grpc++ -> main thread */
  cradle_queue_t replies;  /* main thread -> control thread */

  /* written by the control thread, error before state; read with
     cradle_bridge_get_state() */
  uint32_t state;
  char error[256];

  /* counted by the gRPC side, read with cradle_counter_get() */
  uint64_t n_calls;   /* given to the main thread */
  uint64_t n_refused; /* answered UNAVAILABLE because VPP is stopping */

  void *server; /* of the gRPC side */
} cradle_bridge_t;

/* bridge.c */

/* 0, or -errno if the fds of the queues cannot be created */
int cradle_bridge_init (cradle_bridge_t *b);
void cradle_bridge_free (cradle_bridge_t *b);

uint32_t cradle_bridge_get_state (cradle_bridge_t *b);
void cradle_bridge_set_state (cradle_bridge_t *b, uint32_t state, const char *error);

void cradle_counter_inc (uint64_t *c);
uint64_t cradle_counter_get (uint64_t *c);

void cradle_queue_push (cradle_queue_t *q, cradle_req_t *r);

/* Pushes requests which are linked with next from newest to oldest, with one
   wake for all of them. */
void cradle_queue_push_list (cradle_queue_t *q, cradle_req_t *newest, cradle_req_t *oldest);

/* Everything which is queued, oldest first and linked with next. Only one
   thread at a time may take from a queue. */
cradle_req_t *cradle_queue_take (cradle_queue_t *q);

void cradle_queue_wake (cradle_queue_t *q);

/* Clears the fd of the queue, to be called before cradle_queue_take(). */
void cradle_queue_ack (cradle_queue_t *q);

/* Blocks until the fd of the queue is written, and clears it. */
void cradle_queue_wait (cradle_queue_t *q);

void cradle_req_fail (cradle_req_t *r, cradle_status_t status, const char *error);

/* 0, or -1 without memory */
int cradle_req_add_stat (cradle_req_t *r, const char *name, uint64_t packets);

/* Frees what the main thread allocated for the reply. */
void cradle_req_free_reply (cradle_req_t *r);

/* server.cc */

typedef struct
{
  const char *socket_path; /* absolute, where the server listens */
  uint32_t socket_mode;	   /* of the file of the socket, e.g. 0660 */
} cradle_server_config_t;

/* Creates the control thread, which starts the server. The outcome is in
   the state of the bridge, and requests is woken when it is known. 0, or
   -errno if the thread cannot be created. */
int cradle_server_start (cradle_bridge_t *b, const cradle_server_config_t *c);

/* Answers UNAVAILABLE to what is queued, stops the server and joins the
   control thread. The caller no longer takes from requests. */
void cradle_server_stop (cradle_bridge_t *b);
