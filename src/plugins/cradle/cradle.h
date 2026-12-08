/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Kunihiro Ishiguro
 */

#pragma once

#include <vlib/vlib.h>

#include <cradle/bridge.h>

typedef struct
{
  /* config */
  u8 *socket_name; /* c-string, runtime-dir/cradle.sock if not given */

  /* the main thread */
  cradle_bridge_t bridge;
  u32 process_node_index;
  u32 logged_state; /* the state of the server which was logged last */
  u8 is_started;
  u8 is_signaled; /* cradle-wake woke the process, which has not run yet */

  /* the CPUs of the threads of the gRPC side, see cradle_set_cpus() */
  uword *cpu_bitmap;
  u32 *cpus;

  /* When the plugin started, in nanoseconds since the epoch. A client tells
     from it that the engine it talks to is a new one, with nothing in it. */
  u64 start_time;

  /* The client whose calls built what the plugin has: what it gave as
     cradle-client-instance, 0 if it gave nothing. */
  u64 client;
  u64 n_sessions;
  u64 n_flushed_logged; /* the routes whose removal was logged */

  /* taken from the queue and not executed yet, oldest first */
  cradle_req_t *pending;
  cradle_req_t *pending_tail;
  u32 n_pending;

  /* counters of the main thread */
  u64 n_wakeups;
  u64 n_slices;
  u64 n_requests;
  u64 n_ok;
  u64 n_failed;
  u64 n_per_op[CRADLE_N_OPS];
  u32 max_pending;
  f64 max_slice_time;
} cradle_main_t;

extern cradle_main_t cradle_main;
extern vlib_log_class_registration_t cradle_log;

#define log_debug(f, ...)  vlib_log_debug (cradle_log.class, f, ##__VA_ARGS__)
#define log_info(f, ...)   vlib_log_info (cradle_log.class, f, ##__VA_ARGS__)
#define log_notice(f, ...) vlib_log_notice (cradle_log.class, f, ##__VA_ARGS__)
#define log_warn(f, ...)   vlib_log_warn (cradle_log.class, f, ##__VA_ARGS__)
#define log_err(f, ...)	   vlib_log_err (cradle_log.class, f, ##__VA_ARGS__)

/* Sets where the server listens, name is a c-string which is copied. */
clib_error_t *cradle_set_socket_name (const char *name);

u8 *format_cradle_server_state (u8 *s, va_list *args);
u8 *format_cradle_op (u8 *s, va_list *args);
