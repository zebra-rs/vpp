/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Kunihiro Ishiguro
 */

/*
 * The VPP side of the plugin: the main thread executes the calls which the
 * gRPC side queues, see bridge.h.
 *
 * The gRPC side wakes the main thread with an eventfd, which is polled like
 * any other file. The process below takes the calls and executes them in
 * slices, so that a burst of them does not keep the main loop from its other
 * work.
 */

#include <cradle/cradle.h>
#include <vlib/file.h>
#include <vlib/unix/unix.h>
#include <vnet/plugin/plugin.h>
#include <vpp/app/version.h>

#include <sys/un.h>

#define CRADLE_SOCKET_FILE "cradle.sock"
#define CRADLE_SOCKET_MODE 0660

/* the directory which the server listens in until the mode of its socket is
   set, see Listen() in server.cc */
#define CRADLE_SOCKET_TMP_SUFFIX "/.crXXXXXX/s"

/* A slice of the process ends after so many calls or after so long, then
   the main loop gets a turn. */
#define CRADLE_SLICE_N_CALLS 64
#define CRADLE_SLICE_TIME    500e-6

VLIB_REGISTER_LOG_CLASS (cradle_log) = {
  .class_name = "cradle",
};

cradle_main_t cradle_main;

u8 *
format_cradle_server_state (u8 *s, va_list *args)
{
  u32 state = va_arg (*args, u32);

  switch (state)
    {
    case CRADLE_SERVER_STOPPED:
      return format (s, "stopped");
    case CRADLE_SERVER_STARTING:
      return format (s, "starting");
    case CRADLE_SERVER_LISTENING:
      return format (s, "listening");
    case CRADLE_SERVER_FAILED:
      return format (s, "failed");
    }
  return format (s, "unknown (%u)", state);
}

u8 *
format_cradle_op (u8 *s, va_list *args)
{
  u32 op = va_arg (*args, u32);

  switch (op)
    {
    case CRADLE_OP_GET_STATS:
      return format (s, "GetStats");
    }
  return format (s, "unknown (%u)", op);
}

clib_error_t *
cradle_set_socket_name (const char *name)
{
  cradle_main_t *cm = &cradle_main;
  struct sockaddr_un sa;
  const char *slash = strrchr (name, '/');

  if (name[0] != '/')
    return clib_error_return (0, "socket-name '%s' is not an absolute path", name);

  if (slash[1] == 0)
    return clib_error_return (0, "socket-name '%s' is a directory", name);

  if (strlen (name) >= sizeof (sa.sun_path) ||
      (slash - name) + strlen (CRADLE_SOCKET_TMP_SUFFIX) >= sizeof (sa.sun_path))
    return clib_error_return (0, "socket-name '%s' is too long", name);

  vec_free (cm->socket_name);
  cm->socket_name = format (0, "%s%c", name, 0);
  return 0;
}

/* GetStats: the counters of the plugin itself. It is the call which a
   client probes the server with, and there is no forwarding state yet.
   engine_start_time is not a counter: it differs after each start of VPP, so
   a client which probes sees that VPP restarted and has to be programmed
   again. */
static void
cradle_get_stats (vlib_main_t *vm, cradle_req_t *r)
{
  cradle_main_t *cm = &cradle_main;
  struct
  {
    char *name;
    u64 value;
  } stats[] = {
    { "engine_start_time", cm->start_time },
    { "rpc_calls", cm->n_requests },
    { "rpc_ok", cm->n_ok },
    { "rpc_failed", cm->n_failed },
    { "rpc_refused", cradle_counter_get (&cm->bridge.n_refused) },
    { "main_wakeups", cm->n_wakeups },
    { "main_slices", cm->n_slices },
    { "main_max_pending", cm->max_pending },
  };

  for (int i = 0; i < ARRAY_LEN (stats); i++)
    if (cradle_req_add_stat (r, stats[i].name, stats[i].value) < 0)
      {
	cradle_req_fail (r, CRADLE_STATUS_RESOURCE_EXHAUSTED, "out of memory");
	return;
      }
}

static void
cradle_execute (vlib_main_t *vm, cradle_req_t *r)
{
  cradle_main_t *cm = &cradle_main;

  r->status = CRADLE_STATUS_OK;
  cm->n_requests++;
  if (r->op < CRADLE_N_OPS)
    cm->n_per_op[r->op]++;

  switch (r->op)
    {
    case CRADLE_OP_GET_STATS:
      cradle_get_stats (vm, r);
      break;
    default:
      cradle_req_fail (r, CRADLE_STATUS_UNIMPLEMENTED, "not implemented by VPP");
      break;
    }

  if (r->status == CRADLE_STATUS_OK)
    cm->n_ok++;
  else
    cm->n_failed++;
}

/* Moves what the gRPC side queued to the end of pending. */
static void
cradle_take (cradle_main_t *cm)
{
  cradle_req_t *r = cradle_queue_take (&cm->bridge.requests);

  if (r == 0)
    return;

  if (cm->pending_tail)
    cm->pending_tail->next = r;
  else
    cm->pending = r;

  for (; r; r = r->next)
    {
      cm->pending_tail = r;
      cm->n_pending++;
    }

  cm->max_pending = clib_max (cm->max_pending, cm->n_pending);
}

static cradle_req_t *
cradle_pending_pop (cradle_main_t *cm)
{
  cradle_req_t *r = cm->pending;

  if (r)
    {
      cm->pending = r->next;
      if (cm->pending == 0)
	cm->pending_tail = 0;
      cm->n_pending--;
    }

  return r;
}

/* Executes calls until the slice is used up, and gives them back to the
   gRPC side with one wake. */
static void
cradle_slice (vlib_main_t *vm, cradle_main_t *cm)
{
  cradle_req_t *r, *newest = 0, *oldest = 0;
  f64 start = vlib_time_now (vm), t = 0;
  u32 n = 0;

  while ((r = cradle_pending_pop (cm)))
    {
      cradle_execute (vm, r);

      r->next = newest;
      newest = r;
      if (oldest == 0)
	oldest = r;

      t = vlib_time_now (vm) - start;
      if (++n >= CRADLE_SLICE_N_CALLS || t > CRADLE_SLICE_TIME)
	break;
    }

  if (n == 0)
    return;

  cradle_queue_push_list (&cm->bridge.replies, newest, oldest);
  cm->n_slices++;
  cm->max_slice_time = clib_max (cm->max_slice_time, t);
}

/* The control thread reports the outcome of the start through the bridge,
   it is logged here because logging belongs to the main thread. */
static void
cradle_log_server_state (cradle_main_t *cm)
{
  u32 state = cradle_bridge_get_state (&cm->bridge);

  if (state == cm->logged_state)
    return;

  cm->logged_state = state;

  if (state == CRADLE_SERVER_LISTENING)
    log_notice ("listening on %s", cm->socket_name);
  else if (state == CRADLE_SERVER_FAILED)
    log_err ("the server is not running: %s", cm->bridge.error);
}

static clib_error_t *
cradle_wake_read_ready (clib_file_t *uf)
{
  cradle_main_t *cm = &cradle_main;

  cradle_queue_ack (&cm->bridge.requests);
  cm->n_wakeups++;
  vlib_process_signal_event (vlib_get_main (), cm->process_node_index, 0, 0);
  return 0;
}

static void
cradle_start (vlib_main_t *vm)
{
  cradle_main_t *cm = &cradle_main;
  cradle_server_config_t sc = { .socket_mode = CRADLE_SOCKET_MODE };
  clib_error_t *err;
  int rv;

  if (cm->socket_name == 0)
    {
      u8 *name = format (0, "%s/%s%c", vlib_unix_get_runtime_dir (), CRADLE_SOCKET_FILE, 0);

      err = cradle_set_socket_name ((char *) name);
      vec_free (name);
      if (err)
	{
	  log_err ("%U", format_clib_error, err);
	  clib_error_free (err);
	  return;
	}
    }

  cm->start_time = unix_time_now_nsec ();

  if ((rv = cradle_bridge_init (&cm->bridge)) < 0)
    {
      log_err ("cannot create the queues: %s", strerror (-rv));
      return;
    }

  /* the fd belongs to the bridge and lives as long as VPP */
  clib_file_add (&file_main, &(clib_file_t){
			       .read_function = cradle_wake_read_ready,
			       .file_descriptor = cm->bridge.requests.efd,
			       .description = format (0, "cradle requests"),
			       .dont_close = 1,
			     });

  sc.socket_path = (char *) cm->socket_name;
  if ((rv = cradle_server_start (&cm->bridge, &sc)) < 0)
    {
      log_err ("cannot create the control thread: %s", strerror (-rv));
      return;
    }

  cm->logged_state = CRADLE_SERVER_STARTING;
  cm->is_started = 1;
}

/*
 * The server is started here and not when the config is read: by now VPP
 * has become a daemon if it was asked to, and its main thread is pinned to
 * its core. The control thread and the threads of grpc++ are created after
 * both, a fork would not carry them over.
 */
static uword
cradle_process (vlib_main_t *vm, vlib_node_runtime_t *rt, vlib_frame_t *f)
{
  cradle_main_t *cm = &cradle_main;
  uword *event_data = 0;

  cm->process_node_index = rt->node_index;
  cradle_start (vm);

  while (1)
    {
      /* with calls left over from the last slice the process only steps
	 aside for one turn of the main loop */
      if (cm->pending)
	vlib_process_yield (vm);
      else
	vlib_process_wait_for_event (vm);

      vlib_process_get_events (vm, &event_data);
      vec_reset_length (event_data);

      if (!cm->is_started)
	continue;

      cradle_log_server_state (cm);
      cradle_take (cm);
      cradle_slice (vm, cm);
    }

  return 0;
}

VLIB_REGISTER_NODE (cradle_process_node) = {
  .function = cradle_process,
  .type = VLIB_NODE_TYPE_PROCESS,
  .name = "cradle-process",
  .process_log2_n_stack_bytes = 17,
};

/* The server is stopped before the process exits, so that no thread of
   grpc++ runs while the destructors of the libraries do. */
static clib_error_t *
cradle_exit (vlib_main_t *vm)
{
  cradle_main_t *cm = &cradle_main;
  cradle_req_t *r, *newest = 0, *oldest = 0;
  int was_listening;

  if (!cm->is_started)
    return 0;

  cm->is_started = 0;

  /* What was taken and not executed is answered by the control thread, as
     what is still queued is. */
  while ((r = cradle_pending_pop (cm)))
    {
      cradle_req_fail (r, CRADLE_STATUS_UNAVAILABLE, "VPP is stopping");
      r->next = newest;
      newest = r;
      if (oldest == 0)
	oldest = r;
    }

  if (newest)
    cradle_queue_push_list (&cm->bridge.replies, newest, oldest);

  was_listening = cradle_bridge_get_state (&cm->bridge) == CRADLE_SERVER_LISTENING;
  cradle_server_stop (&cm->bridge);

  /* a server which did not start was logged when it failed */
  if (!was_listening)
    return 0;

  if (cradle_bridge_get_state (&cm->bridge) == CRADLE_SERVER_FAILED)
    log_err ("the server did not stop: %s", cm->bridge.error);
  else
    log_notice ("stopped, %lu calls executed, %lu refused", cm->n_requests,
		cradle_counter_get (&cm->bridge.n_refused));
  return 0;
}

VLIB_MAIN_LOOP_EXIT_FUNCTION (cradle_exit);

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "cradle.v1 gRPC server for a routing control plane",
  .default_disabled = 1,
};
