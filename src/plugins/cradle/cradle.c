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

#include <cradle/bfd.h>
#include <cradle/cradle.h>
#include <cradle/es.h>
#include <cradle/etree.h>
#include <cradle/gtp.h>
#include <cradle/l2.h>
#include <cradle/l3.h>
#include <cradle/srv6.h>
#include <cradle/xc.h>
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
    case CRADLE_OP_SET_PORT:
      return format (s, "SetPort");
    case CRADLE_OP_DEL_PORT:
      return format (s, "DelPort");
    case CRADLE_OP_SET_NEXTHOP:
      return format (s, "SetNexthop");
    case CRADLE_OP_SET_NEXTHOP_GROUP:
      return format (s, "SetNexthopGroup");
    case CRADLE_OP_ADD_ROUTE:
      return format (s, "AddRoute");
    case CRADLE_OP_ADD_ROUTE_BATCH:
      return format (s, "AddRouteBatch");
    case CRADLE_OP_DEL_ROUTE:
      return format (s, "DelRoute");
    case CRADLE_OP_SET_NEIGHBOR:
      return format (s, "SetNeighbor");
    case CRADLE_OP_GET_FIB_SUMMARY:
      return format (s, "GetFibSummary");
    case CRADLE_OP_DUMP:
      return format (s, "Dump");
    case CRADLE_OP_RESYNC_BEGIN:
      return format (s, "ResyncBegin");
    case CRADLE_OP_RESYNC_END:
      return format (s, "ResyncEnd");
    case CRADLE_OP_ADD_ILM:
      return format (s, "AddIlm");
    case CRADLE_OP_DEL_ILM:
      return format (s, "DelIlm");
    case CRADLE_OP_ADD_LOCAL_SID:
      return format (s, "AddLocalSid");
    case CRADLE_OP_DEL_LOCAL_SID:
      return format (s, "DelLocalSid");
    case CRADLE_OP_SET_SRV6_ENCAP_SOURCE:
      return format (s, "SetSrv6EncapSource");
    case CRADLE_OP_SET_L2_DOMAIN:
      return format (s, "SetL2Domain");
    case CRADLE_OP_ADD_FDB_LOCAL:
      return format (s, "AddFdbLocal");
    case CRADLE_OP_ADD_FDB_REMOTE:
      return format (s, "AddFdbRemote");
    case CRADLE_OP_DEL_FDB_REMOTE:
      return format (s, "DelFdbRemote");
    case CRADLE_OP_FLUSH_FDB:
      return format (s, "FlushFdb");
    case CRADLE_OP_SET_VNI:
      return format (s, "SetVni");
    case CRADLE_OP_DEL_VNI:
      return format (s, "DelVni");
    case CRADLE_OP_SET_VTEP_SOURCE:
      return format (s, "SetVtepSource");
    case CRADLE_OP_ADD_REPL_SLOT:
      return format (s, "AddReplSlot");
    case CRADLE_OP_DEL_REPL_SLOT:
      return format (s, "DelReplSlot");
    case CRADLE_OP_ADD_XCONNECT:
      return format (s, "AddXconnect");
    case CRADLE_OP_DEL_XCONNECT:
      return format (s, "DelXconnect");
    case CRADLE_OP_WATCH_FDB:
      return format (s, "WatchFdb");
    case CRADLE_OP_SET_ES:
      return format (s, "SetEthernetSegment");
    case CRADLE_OP_DEL_ES:
      return format (s, "DelEthernetSegment");
    case CRADLE_OP_SET_ES_ROLE:
      return format (s, "SetEsRole");
    case CRADLE_OP_SET_ES_PEERS:
      return format (s, "SetEsPeers");
    case CRADLE_OP_SET_ES_NHG:
      return format (s, "SetEsNhg");
    case CRADLE_OP_SET_ETREE_ROLE:
      return format (s, "SetEtreeRole");
    case CRADLE_OP_SET_ETREE_LEAF_LABEL:
      return format (s, "SetEtreeLeafLabel");
    case CRADLE_OP_SET_ETREE_LEAF_ARG:
      return format (s, "SetEtreeLeafArg");
    case CRADLE_OP_SET_ETREE_REMOTE:
      return format (s, "SetEtreeRemote");
    case CRADLE_OP_SET_ETREE_ROOT_ONLY:
      return format (s, "SetEtreeRootOnly");
    case CRADLE_OP_SET_REPL_SEG:
      return format (s, "SetReplSeg");
    case CRADLE_OP_DEL_REPL_SEG:
      return format (s, "DelReplSeg");
    case CRADLE_OP_ADD_MIRROR_ROUTE:
      return format (s, "AddMirrorRoute");
    case CRADLE_OP_DEL_MIRROR_ROUTE:
      return format (s, "DelMirrorRoute");
    case CRADLE_OP_ADD_GTP_PDR:
      return format (s, "AddGtpPdr");
    case CRADLE_OP_DEL_GTP_PDR:
      return format (s, "DelGtpPdr");
    case CRADLE_OP_ARM_BFD_ECHO:
      return format (s, "ArmBfdEcho");
    case CRADLE_OP_DISARM_BFD_ECHO:
      return format (s, "DisarmBfdEcho");
    case CRADLE_OP_ARM_BFD_DETECT:
      return format (s, "ArmBfdDetect");
    case CRADLE_OP_DISARM_BFD_DETECT:
      return format (s, "DisarmBfdDetect");
    case CRADLE_OP_WATCH_BFD:
      return format (s, "WatchBfd");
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

/* GetStats: the counters of the plugin, and how much it holds. It is the
   call which a client probes the server with. engine_start_time is not a
   counter: it differs after each start of VPP, so a client which probes sees
   that VPP restarted and has to be programmed again. */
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
    { "rpc_invalid", cradle_counter_get (&cm->bridge.n_invalid) },
    { "main_wakeups", cm->n_wakeups },
    { "main_slices", cm->n_slices },
    { "main_max_pending", cm->max_pending },
    { "main_max_slice_us", (u64) (cm->max_slice_time * 1e6) },
    { "client_sessions", cm->n_sessions },
  };

  for (int i = 0; i < ARRAY_LEN (stats); i++)
    if (cradle_req_add_stat (r, stats[i].name, stats[i].value) < 0)
      {
	cradle_req_fail (r, CRADLE_STATUS_RESOURCE_EXHAUSTED, "out of memory");
	return;
      }

  if (cradle_l3_add_stats (r) < 0)
    cradle_req_fail (r, CRADLE_STATUS_RESOURCE_EXHAUSTED, "out of memory");
}

/* What became of a call which was executed. */
typedef enum
{
  CRADLE_CALL_AGAIN, /* it is not finished and has to be executed again */
  CRADLE_CALL_DONE,  /* it is answered */
  CRADLE_CALL_KEPT,  /* it has nothing to say yet: it is answered later, see WatchFdb */
} cradle_call_rv_t;

/* Executes a call, or the next part of one which is too long for a slice. */
static cradle_call_rv_t
cradle_execute (vlib_main_t *vm, cradle_req_t *r, f64 deadline)
{
  cradle_main_t *cm = &cradle_main;

  if (!r->is_started)
    {
      r->is_started = 1;
      r->status = CRADLE_STATUS_OK;
      cm->n_requests++;
      if (r->op < CRADLE_N_OPS)
	cm->n_per_op[r->op]++;
    }

  switch (r->op)
    {
    case CRADLE_OP_GET_STATS:
      cradle_get_stats (vm, r);
      break;
    case CRADLE_OP_SET_PORT:
      cradle_l3_set_port (vm, r);
      break;
    case CRADLE_OP_DEL_PORT:
      cradle_l3_del_port (vm, r);
      break;
    case CRADLE_OP_SET_NEXTHOP:
      cradle_l3_set_nexthop (vm, r);
      break;
    case CRADLE_OP_SET_NEXTHOP_GROUP:
      cradle_l3_set_nexthop_group (vm, r);
      break;
    case CRADLE_OP_ADD_ROUTE:
      cradle_l3_add_route (vm, r);
      break;
    case CRADLE_OP_ADD_ROUTE_BATCH:
      if (!cradle_l3_add_route_batch (vm, r, deadline))
	return CRADLE_CALL_AGAIN;
      break;
    case CRADLE_OP_DEL_ROUTE:
      cradle_l3_del_route (vm, r);
      break;
    case CRADLE_OP_SET_NEIGHBOR:
      cradle_l3_set_neighbor (vm, r);
      break;
    case CRADLE_OP_ADD_ILM:
      cradle_l3_add_ilm (vm, r);
      break;
    case CRADLE_OP_DEL_ILM:
      cradle_l3_del_ilm (vm, r);
      break;
    case CRADLE_OP_ADD_LOCAL_SID:
      cradle_srv6_add_local_sid (vm, r);
      break;
    case CRADLE_OP_DEL_LOCAL_SID:
      cradle_srv6_del_local_sid (vm, r);
      break;
    case CRADLE_OP_SET_SRV6_ENCAP_SOURCE:
      cradle_srv6_set_encap_source (vm, r);
      break;
    case CRADLE_OP_GET_FIB_SUMMARY:
      cradle_l3_get_fib_summary (vm, r);
      break;
    case CRADLE_OP_DUMP:
      cradle_l3_dump (vm, r);
      /* it comes back for its next part, which is a call again */
      r->is_started = 0;
      break;
    case CRADLE_OP_RESYNC_BEGIN:
      cradle_l3_resync_begin (vm, r);
      break;
    case CRADLE_OP_RESYNC_END:
      {
	int was_open = cradle_l3_main.is_resyncing;

	if (!cradle_l3_resync_end (vm, r, deadline))
	  return CRADLE_CALL_AGAIN;
	if (was_open)
	  log_notice ("the resync ended: %lu routes, %lu nexthops and %lu ports which were not "
		      "sent again are removed",
		      r->resync_end.routes, r->resync_end.nexthops, r->resync_end.ports);
      }
      break;
    case CRADLE_OP_SET_L2_DOMAIN:
      cradle_l2_set_domain (vm, r);
      break;
    case CRADLE_OP_ADD_FDB_LOCAL:
      cradle_l2_add_fdb_local (vm, r);
      break;
    case CRADLE_OP_ADD_FDB_REMOTE:
      cradle_l2_add_fdb_remote (vm, r);
      break;
    case CRADLE_OP_DEL_FDB_REMOTE:
      cradle_l2_del_fdb_remote (vm, r);
      break;
    case CRADLE_OP_FLUSH_FDB:
      cradle_l2_flush_fdb (vm, r);
      break;
    case CRADLE_OP_SET_VNI:
      cradle_l2_set_vni (vm, r);
      break;
    case CRADLE_OP_DEL_VNI:
      cradle_l2_del_vni (vm, r);
      break;
    case CRADLE_OP_SET_VTEP_SOURCE:
      cradle_l2_set_vtep_source (vm, r);
      break;
    case CRADLE_OP_ADD_REPL_SLOT:
      cradle_l2_add_repl_slot (vm, r);
      break;
    case CRADLE_OP_DEL_REPL_SLOT:
      cradle_l2_del_repl_slot (vm, r);
      break;
    case CRADLE_OP_ADD_XCONNECT:
      cradle_xc_add (vm, r);
      break;
    case CRADLE_OP_DEL_XCONNECT:
      cradle_xc_del (vm, r);
      break;
    case CRADLE_OP_SET_ES:
      cradle_es_set (vm, r);
      break;
    case CRADLE_OP_DEL_ES:
      cradle_es_del (vm, r);
      break;
    case CRADLE_OP_SET_ES_ROLE:
      cradle_es_set_role (vm, r);
      break;
    case CRADLE_OP_SET_ES_PEERS:
      cradle_es_set_peers (vm, r);
      break;
    case CRADLE_OP_SET_ES_NHG:
      cradle_es_set_nhg (vm, r);
      break;
    case CRADLE_OP_SET_ETREE_ROLE:
      cradle_etree_set_role (vm, r);
      break;
    case CRADLE_OP_SET_ETREE_LEAF_LABEL:
      cradle_etree_set_leaf_label (vm, r);
      break;
    case CRADLE_OP_SET_ETREE_LEAF_ARG:
      cradle_etree_set_leaf_arg (vm, r);
      break;
    case CRADLE_OP_SET_ETREE_REMOTE:
      cradle_etree_set_remote (vm, r);
      break;
    case CRADLE_OP_SET_ETREE_ROOT_ONLY:
      cradle_etree_set_root_only (vm, r);
      break;
    case CRADLE_OP_SET_REPL_SEG:
      cradle_srv6_set_repl_seg (vm, r);
      break;
    case CRADLE_OP_DEL_REPL_SEG:
      cradle_srv6_del_repl_seg (vm, r);
      break;
    case CRADLE_OP_ADD_MIRROR_ROUTE:
      cradle_srv6_add_mirror_route (vm, r);
      break;
    case CRADLE_OP_DEL_MIRROR_ROUTE:
      cradle_srv6_del_mirror_route (vm, r);
      break;
    case CRADLE_OP_ADD_GTP_PDR:
      cradle_gtp_add_pdr (vm, r);
      break;
    case CRADLE_OP_DEL_GTP_PDR:
      cradle_gtp_del_pdr (vm, r);
      break;
    case CRADLE_OP_ARM_BFD_ECHO:
      cradle_bfd_arm_echo (vm, r);
      break;
    case CRADLE_OP_DISARM_BFD_ECHO:
      cradle_bfd_disarm_echo (vm, r);
      break;
    case CRADLE_OP_ARM_BFD_DETECT:
      cradle_bfd_arm_detect (vm, r);
      break;
    case CRADLE_OP_DISARM_BFD_DETECT:
      cradle_bfd_disarm_detect (vm, r);
      break;
    case CRADLE_OP_WATCH_FDB:
      /* it comes back for its next part, which is a call again */
      r->is_started = 0;
      if (!cradle_l2_watch_fdb (vm, r))
	{
	  cm->n_ok++;
	  return CRADLE_CALL_KEPT;
	}
      break;
    case CRADLE_OP_WATCH_BFD:
      r->is_started = 0;
      if (!cradle_bfd_watch (vm, r))
	{
	  cm->n_ok++;
	  return CRADLE_CALL_KEPT;
	}
      break;
    default:
      cradle_req_fail (r, CRADLE_STATUS_UNIMPLEMENTED, "not implemented by VPP");
      break;
    }

  if (r->status == CRADLE_STATUS_OK)
    cm->n_ok++;
  else
    {
      /* the client is told, and so is who reads the log of VPP */
      log_notice ("%U failed with status %u: %s", format_cradle_op, (int) r->op, (u32) r->status,
		  r->error);
      cm->n_failed++;
    }

  return CRADLE_CALL_DONE;
}

/*
 * Sessions
 *
 * What the plugin holds was built by one client. A client says which one it
 * is with each call: the metadata cradle-client-instance, a number which
 * differs each time the client starts. A call from another client than the
 * one before says that the control plane has restarted and knows nothing of
 * what the plugin holds. What happens to that is the choice of the new
 * client, by the first call with which it changes anything:
 *
 * - ResyncBegin: everything stays and forwards, as stale. The client sends
 *   what it wants, and ends the resync when it has; what it did not send
 *   goes then. A control plane restarts this way without an interruption.
 * - any other call: everything is removed before the call is executed, and
 *   the client programs the plugin from nothing. That is what happens to an
 *   engine which the control plane starts itself, and what a client does
 *   which does not know of resyncs.
 *
 * A call which only reads changes nothing and decides nothing: a client
 * probes the plugin, and asks what it can do, before it takes it over. It
 * also watches what is learned from before it programs anything.
 *
 * The calls of BFD decide nothing either. A session of BFD is not a part of
 * what a client programs and syncs again: it arms one when the session is
 * up, whenever that is, and a client which is new may do so before it has
 * said what becomes of the rest. Each session is of the client which armed
 * it, and those of other clients go when a new client takes over, see
 * cradle_bfd_client_changed().
 *
 * A call without the number belongs to the session there is: a tool, or a
 * client which does not know of this.
 *
 * 1 if a flush was started for the call.
 */
static int
cradle_op_only_reads (u32 op)
{
  return op == CRADLE_OP_GET_STATS || op == CRADLE_OP_GET_FIB_SUMMARY || op == CRADLE_OP_DUMP ||
	 op == CRADLE_OP_WATCH_FDB || op == CRADLE_OP_WATCH_BFD;
}

static int
cradle_op_is_bfd (u32 op)
{
  return op == CRADLE_OP_ARM_BFD_ECHO || op == CRADLE_OP_DISARM_BFD_ECHO ||
	 op == CRADLE_OP_ARM_BFD_DETECT || op == CRADLE_OP_DISARM_BFD_DETECT;
}

static int
cradle_session_check (cradle_main_t *cm, cradle_req_t *r)
{
  if (r->client == 0 || r->client == cm->client || cradle_op_only_reads (r->op) ||
      cradle_op_is_bfd (r->op))
    return 0;

  cm->client = r->client;
  cm->n_sessions++;
  cradle_bfd_client_changed (vlib_get_main (), r->client);

  if (cradle_l3_is_empty ())
    {
      log_notice ("a new client, instance %lu", r->client);
      return 0;
    }

  if (r->op == CRADLE_OP_RESYNC_BEGIN)
    {
      log_notice ("a new client, instance %lu: it keeps what the last one programmed until its "
		  "resync ends",
		  r->client);
      return 0;
    }

  log_notice ("a new client, instance %lu: what the last one programmed is removed", r->client);
  cradle_l3_flush_start ();
  return 1;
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
   gRPC side with one wake. A flush comes before any call, and a call which
   is not finished stays the first one. */
static void
cradle_slice (vlib_main_t *vm, cradle_main_t *cm)
{
  cradle_req_t *r, *newest = 0, *oldest = 0;
  f64 start = vlib_time_now (vm), t = 0;
  f64 deadline = start + CRADLE_SLICE_TIME;
  u32 n = 0, worked = 0;
  cradle_call_rv_t rv;

  while (1)
    {
      if (cradle_l3_main.is_flushing)
	{
	  worked = 1;
	  if (!cradle_l3_flush_step (vm, deadline))
	    break;
	  log_notice ("removed %lu routes of the last client",
		      cradle_l3_main.n_flushed_routes - cm->n_flushed_logged);
	  cm->n_flushed_logged = cradle_l3_main.n_flushed_routes;
	}

      if ((r = cm->pending) == 0)
	break;

      if (cradle_session_check (cm, r))
	continue;

      worked = 1;
      if ((rv = cradle_execute (vm, r, deadline)) == CRADLE_CALL_AGAIN)
	break;

      /* out of the queue before it is linked into another list */
      cradle_pending_pop (cm);
      if (rv == CRADLE_CALL_KEPT && r->op == CRADLE_OP_WATCH_BFD)
	cradle_bfd_watch_keep (r);
      else if (rv == CRADLE_CALL_KEPT)
	cradle_l2_watch_keep (r);
      else
	{
	  r->next = newest;
	  newest = r;
	  if (oldest == 0)
	    oldest = r;
	}

      if (++n >= CRADLE_SLICE_N_CALLS || vlib_time_now (vm) > deadline)
	break;
    }

  if (!worked)
    return;

  t = vlib_time_now (vm) - start;
  cm->n_slices++;
  cm->max_slice_time = clib_max (cm->max_slice_time, t);

  if (newest)
    cradle_queue_push_list (&cm->bridge.replies, newest, oldest);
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

  if (state != CRADLE_SERVER_STARTING && cm->bridge.affinity_errno)
    log_warn ("the threads of the server stay on the CPU of the main thread: %s",
	      strerror (cm->bridge.affinity_errno));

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

/* While an input node polls, VPP looks at its files once in 1024 turns of
   the main loop, and a call waits that long for the fd of the queue to be
   seen: 44 us where a turn takes 43 ns, and more the more the loop does.
   This node looks at the queue in every turn instead, at the price of one
   load. The fd is still what wakes a main thread which sleeps. */
VLIB_NODE_FN (cradle_wake_node)
(vlib_main_t *vm, vlib_node_runtime_t *rt, vlib_frame_t *f)
{
  cradle_main_t *cm = &cradle_main;

  if (PREDICT_TRUE (!cradle_queue_is_pending (&cm->bridge.requests)) || cm->is_signaled)
    return 0;

  /* only the main thread has the node enabled */
  if (PREDICT_FALSE (vm->thread_index != 0))
    return 0;

  cm->is_signaled = 1;
  vlib_process_signal_event (vm, cm->process_node_index, 0, 0);
  return 0;
}

VLIB_REGISTER_NODE (cradle_wake_node) = {
  .name = "cradle-wake",
  .type = VLIB_NODE_TYPE_PRE_INPUT,
  .state = VLIB_NODE_STATE_DISABLED,
};

/* The CPUs of the threads of the gRPC side. A new thread gets the CPUs of
   the thread which makes it, and VPP pins its main thread to one. Left there
   the threads of grpc++ share that CPU with a main loop which polls and does
   not sleep, and a call waits until the scheduler takes the CPU from it:
   milliseconds, for one call in twelve when it was measured. They get the
   CPUs VPP was started on less those its own threads are pinned to. If none
   is left they stay where they are. */
static void
cradle_set_cpus (cradle_main_t *cm)
{
  vlib_thread_main_t *tm = vlib_get_thread_main ();
  vlib_worker_thread_t *w;
  uword cpu;

  cm->cpu_bitmap = clib_bitmap_dup (tm->cpu_core_bitmap);

  vec_foreach (w, vlib_worker_threads)
    if (w->cpu_id >= 0 && clib_bitmap_get (cm->cpu_bitmap, w->cpu_id))
      cm->cpu_bitmap = clib_bitmap_set (cm->cpu_bitmap, w->cpu_id, 0);

  clib_bitmap_foreach (cpu, cm->cpu_bitmap)
    vec_add1 (cm->cpus, cpu);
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
  cradle_l3_start (vm);
  cradle_l2_start (vm);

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

  cradle_set_cpus (cm);
  sc.cpus = cm->cpus;
  sc.n_cpus = vec_len (cm->cpus);
  sc.socket_path = (char *) cm->socket_name;
  sc.version = VPP_BUILD_VER;
  sc.instance = cm->start_time;
  if ((rv = cradle_server_start (&cm->bridge, &sc)) < 0)
    {
      log_err ("cannot create the control thread: %s", strerror (-rv));
      return;
    }

  cm->logged_state = CRADLE_SERVER_STARTING;
  cm->is_started = 1;
  vlib_node_set_state (vm, cradle_wake_node.index, VLIB_NODE_STATE_POLLING);
}

/* The process has more to do and steps aside for one turn of the main loop.

   The loop does not know of a process which yielded. With no input node
   polling on this thread, which is how it is when the interfaces are on
   workers, it sleeps until its next timer: a millisecond, for every slice of
   a batch. So it is told not to sleep in its next turn. It is also told to
   look at its files in that turn, which it otherwise does once in 1024
   turns: the turns are now as long as a slice, and the CLI, the API and the
   netlink socket of linux-nl would wait for half a second.

   A flush, and the end of a resync, stop the workers for each of their
   slices, and VPP keeps them running for some time after a stop: the next
   stop spins until then. That time is waited out here instead, where the
   main loop runs. */
static void
cradle_yield (vlib_main_t *vm)
{
  f64 dt = vm->barrier_no_close_before - vlib_time_now (vm);

  if ((cradle_l3_main.is_flushing || cradle_l3_main.is_sweeping) &&
      !vlib_process_suspend_time_is_zero (dt))
    {
      vlib_process_suspend (vm, dt);
      return;
    }

  vm->file_poll_skip_loops = 0;
  if (vm->file_poll_no_sleep_epolls == 0)
    vm->file_poll_no_sleep_epolls = 1;
  vlib_process_yield (vm);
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
      /* while a client watches what is learned, the process also wakes to
	 look for it, see cradle_l2_tick() */
      int ticks = cradle_l2_wants_tick ();
      f64 wait = ticks ? cradle_l2_main.next_scan - vlib_time_now (vm) : 0;

      /* with work left over from the last slice the process only steps
	 aside */
      if (cm->pending || cradle_l3_main.is_flushing || (ticks && wait <= 0))
	cradle_yield (vm);
      else if (ticks)
	vlib_process_wait_for_event_or_clock (vm, wait);
      else
	vlib_process_wait_for_event (vm);

      vlib_process_get_events (vm, &event_data);
      vec_reset_length (event_data);

      if (!cm->is_started)
	continue;

      cradle_log_server_state (cm);
      cm->is_signaled = 0;
      cradle_take (cm);
      cradle_slice (vm, cm);

      if (cradle_l2_wants_tick () && vlib_time_now (vm) >= cradle_l2_main.next_scan)
	{
	  cradle_req_t *newest = 0, *oldest = 0;

	  cradle_l2_tick (vm, &newest, &oldest);
	  if (newest)
	    cradle_queue_push_list (&cm->bridge.replies, newest, oldest);
	}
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
  vlib_node_set_state (vm, cradle_wake_node.index, VLIB_NODE_STATE_DISABLED);

  /* What was taken and not executed is answered by the control thread, as
     what is still queued is. So are the calls which watch. */
  while ((r = cradle_pending_pop (cm)))
    {
      cradle_req_fail (r, CRADLE_STATUS_UNAVAILABLE, "VPP is stopping");
      r->next = newest;
      newest = r;
      if (oldest == 0)
	oldest = r;
    }
  cradle_l2_watch_end (CRADLE_STATUS_UNAVAILABLE, "VPP is stopping", &newest, &oldest);
  cradle_bfd_watch_end (CRADLE_STATUS_UNAVAILABLE, "VPP is stopping", &newest, &oldest);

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
