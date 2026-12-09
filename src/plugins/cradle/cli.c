/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Kunihiro Ishiguro
 */

#include <cradle/irb.h>
#include <cradle/cradle.h>
#include <cradle/l2.h>
#include <cradle/l3.h>
#include <cradle/relay.h>
#include <cradle/srv6.h>
#include <cradle/bfd.h>
#include <cradle/gtp.h>
#include <cradle/xc.h>

static void
show_cradle_nexthops (vlib_main_t *vm)
{
  cradle_l3_main_t *lm = &cradle_l3_main;
  cradle_nexthop_t *nh;
  cradle_group_t *g;

  pool_foreach (nh, lm->nexthops)
    vlib_cli_output (vm, "nexthop %U", format_cradle_nexthop, nh);

  pool_foreach (g, lm->groups)
    vlib_cli_output (vm, "group %u: members %U, %u routes", g->id, format_vec32, g->members, "%u",
		     g->n_routes);
}

static void
show_cradle_ports (vlib_main_t *vm)
{
  cradle_l3_main_t *lm = &cradle_l3_main;
  cradle_port_t *port;
  cradle_table_t *t;

  pool_foreach (port, lm->ports)
    {
      if (port->is_l2)
	vlib_cli_output (vm, "port %s: %U, bridge domain %u", port->name,
			 format_vnet_sw_if_index_name, vnet_get_main (), port->sw_if_index,
			 port->bd_id);
      else
	vlib_cli_output (vm, "port %s: %U, table %u", port->name, format_vnet_sw_if_index_name,
			 vnet_get_main (), port->sw_if_index, port->table_id);
    }

  pool_foreach (t, lm->tables)
    vlib_cli_output (vm, "table %u: ip4 fib %u, ip6 fib %u", t->table_id,
		     t->fib_index[FIB_PROTOCOL_IP4], t->fib_index[FIB_PROTOCOL_IP6]);
}

static void
show_cradle_sids (vlib_main_t *vm)
{
  cradle_srv6_main_t *tm = &cradle_srv6_main;
  cradle_repl_seg_t *seg;
  cradle_mirror_t *m;
  cradle_sid_t *sid;

  pool_foreach (sid, tm->sids)
    vlib_cli_output (vm, "SID %U", format_cradle_sid, sid);
  pool_foreach (seg, tm->repl_segs)
    vlib_cli_output (vm, "replication segment %U", format_cradle_repl_seg, seg);
  pool_foreach (m, tm->mirrors)
    vlib_cli_output (vm, "mirror route %U", format_cradle_mirror, m);
}

static void
show_cradle_gtp (vlib_main_t *vm)
{
  cradle_gtp_main_t *gm = &cradle_gtp_main;
  cradle_l3_main_t *lm = &cradle_l3_main;
  cradle_gtp_pdr_t *pdr;
  cradle_nexthop_t *nh;

  pool_foreach (nh, lm->nexthops)
    if (nh->has_gtp)
      vlib_cli_output (vm, "nexthop %u:%U", nh->id, format_cradle_gtp_nexthop, nh);
  pool_foreach (pdr, gm->pdrs)
    vlib_cli_output (vm, "tunnel %U", format_cradle_gtp_pdr, pdr);
}

static void
show_cradle_bfd (vlib_main_t *vm)
{
  cradle_bfd_main_t *bm = &cradle_bfd_main;
  cradle_bfd_detect_t *d;
  cradle_bfd_echo_t *e;

  pool_foreach (e, bm->echos)
    vlib_cli_output (vm, "session %U", format_cradle_bfd_echo, e);
  pool_foreach (d, bm->detects)
    vlib_cli_output (vm, "session %U", format_cradle_bfd_detect, d);
  vlib_cli_output (vm, "%u watch, %lu events", bm->n_watchers, bm->event_seq);
}

static clib_error_t *
show_cradle_command_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  cradle_main_t *cm = &cradle_main;
  cradle_l3_main_t *lm = &cradle_l3_main;
  cradle_srv6_main_t *tm = &cradle_srv6_main;
  cradle_l2_main_t *l2m = &cradle_l2_main;
  cradle_xc_main_t *xm = &cradle_xc_main;
  cradle_gtp_main_t *gm = &cradle_gtp_main;
  cradle_bfd_main_t *bm = &cradle_bfd_main;
  u32 state = cm->is_started ? cradle_bridge_get_state (&cm->bridge) : CRADLE_SERVER_STOPPED;

  if (unformat (input, "nexthops"))
    {
      show_cradle_nexthops (vm);
      return 0;
    }
  if (unformat (input, "ports"))
    {
      show_cradle_ports (vm);
      return 0;
    }
  if (unformat (input, "sids"))
    {
      show_cradle_sids (vm);
      return 0;
    }
  if (unformat (input, "l2"))
    {
      cradle_l2_show (vm);
      cradle_irb_show (vm);
      cradle_xc_show (vm);
      return 0;
    }
  if (unformat (input, "fdb"))
    {
      cradle_l2_show_fdb (vm);
      return 0;
    }
  if (unformat (input, "relays"))
    {
      cradle_relay_show (vm);
      return 0;
    }
  if (unformat (input, "gtp"))
    {
      show_cradle_gtp (vm);
      return 0;
    }
  if (unformat (input, "bfd"))
    {
      show_cradle_bfd (vm);
      return 0;
    }

  vlib_cli_output (vm, "socket:        %s", cm->socket_name ? (char *) cm->socket_name : "-");
  vlib_cli_output (vm, "server:        %U", format_cradle_server_state, state);
  if (state == CRADLE_SERVER_FAILED)
    vlib_cli_output (vm, "error:         %s", cm->bridge.error);

  if (!cm->is_started)
    return 0;

  vlib_cli_output (vm, "calls:         %lu executed, %lu ok, %lu failed, %lu refused, %lu invalid",
		   cm->n_requests, cm->n_ok, cm->n_failed,
		   cradle_counter_get (&cm->bridge.n_refused),
		   cradle_counter_get (&cm->bridge.n_invalid));

  for (u32 op = CRADLE_OP_NONE + 1; op < CRADLE_N_OPS; op++)
    if (cm->n_per_op[op])
      vlib_cli_output (vm, "  %-16U %lu", format_cradle_op, op, cm->n_per_op[op]);

  vlib_cli_output (vm, "main thread:   %lu wakeups, %lu slices, longest %.0f us", cm->n_wakeups,
		   cm->n_slices, cm->max_slice_time * 1e6);
  if (vec_len (cm->cpus) && cm->bridge.affinity_errno == 0)
    vlib_cli_output (vm, "gRPC threads:  on CPU %U", format_bitmap_list, cm->cpu_bitmap);
  else
    vlib_cli_output (vm, "gRPC threads:  on the CPU of the main thread");
  vlib_cli_output (vm, "pending:       %u now, %u at most", cm->n_pending, cm->max_pending);

  if (cm->client)
    vlib_cli_output (vm, "client:        instance %lu, %lu sessions", cm->client, cm->n_sessions);
  else
    vlib_cli_output (vm, "client:        none has named itself");
  vlib_cli_output (vm, "linux-cp:      %s%s", lm->lcp_pair_get ? "found" : "not loaded",
		   lm->has_linux_nl ? ", with linux-nl" : "");
  vlib_cli_output (vm, "routes:        %lu ip4, %lu ip6, source %U", lm->n_routes[FIB_PROTOCOL_IP4],
		   lm->n_routes[FIB_PROTOCOL_IP6], format_fib_source, lm->fib_src);
  vlib_cli_output (vm,
		   "               %lu added, %lu deleted, %lu not there, %lu left to VPP, "
		   "%lu failed",
		   lm->n_route_adds, lm->n_route_dels, lm->n_route_dels_absent, lm->n_route_skips,
		   lm->n_route_errors);
  vlib_cli_output (vm, "labels:        %u, %lu set, %lu deleted, %lu not there, %lu failed",
		   pool_elts (lm->ilms), lm->n_ilm_adds, lm->n_ilm_dels, lm->n_ilm_dels_absent,
		   lm->n_ilm_errors);
  if (lm->mpls_fib_index != ~0)
    vlib_cli_output (vm, "               MPLS enabled on %lu interfaces", lm->n_mpls_interfaces);
  vlib_cli_output (vm, "SIDs:          %u, %lu set, %lu deleted, %lu not there, %lu failed",
		   pool_elts (tm->sids), tm->n_sid_adds, tm->n_sid_dels, tm->n_sid_dels_absent,
		   tm->n_sid_errors);
  if (pool_elts (tm->repl_segs) || tm->n_repl_seg_sets || tm->n_repl_seg_errors)
    vlib_cli_output (vm, "               %u replication segments, %lu set, %lu deleted, %lu failed",
		     pool_elts (tm->repl_segs), tm->n_repl_seg_sets, tm->n_repl_seg_dels,
		     tm->n_repl_seg_errors);
  if (pool_elts (tm->mirrors) || tm->n_mirror_adds || tm->n_mirror_errors)
    vlib_cli_output (vm,
		     "               %u mirror routes in %u contexts, %lu set, %lu deleted, "
		     "%lu failed",
		     pool_elts (tm->mirrors), pool_elts (tm->mirror_ctxs), tm->n_mirror_adds,
		     tm->n_mirror_dels, tm->n_mirror_errors);
  vlib_cli_output (vm, "nexthops:      %u, %u groups", pool_elts (lm->nexthops),
		   pool_elts (lm->groups));
  if (lm->n_pairs || lm->n_route_unprotected)
    vlib_cli_output (vm, "               %u with their backup in the FIB, %lu routes without one",
		     lm->n_pairs, lm->n_route_unprotected);
  if (tm->n_policy_adds || tm->n_policy_errors || tm->has_encap_source)
    {
      u8 *s = format (0, "               %u with segments, %lu failed", tm->n_policies,
		      tm->n_policy_errors);

      if (tm->has_encap_source)
	s = format (s, ", sent from %U", format_ip6_address, &tm->encap_source);
      vlib_cli_output (vm, "%v", s);
      vec_free (s);
    }
  vlib_cli_output (vm, "ports:         %u, %u tables, %lu moves of an interface",
		   pool_elts (lm->ports), pool_elts (lm->tables), lm->n_port_binds);
  if (pool_elts (l2m->bds) || l2m->n_fdb_adds || l2m->n_watches || l2m->n_tunnel_adds)
    {
      vlib_cli_output (vm, "bridging:      %u bridge domains, %u ports, %u remotes",
		       pool_elts (l2m->bds), l2m->n_ports, pool_elts (l2m->remotes));
      vlib_cli_output (vm, "               %u tunnels, %lu made, %lu removed, %lu failed",
		       l2m->n_tunnels, l2m->n_tunnel_adds, l2m->n_tunnel_dels,
		       l2m->n_tunnel_errors);
      vlib_cli_output (vm,
		       "               %u addresses set, %lu added, %lu deleted, %lu not there, "
		       "%lu failed",
		       pool_elts (l2m->fdb), l2m->n_fdb_adds, l2m->n_fdb_dels,
		       l2m->n_fdb_dels_absent, l2m->n_fdb_errors);
      vlib_cli_output (vm,
		       "               %u addresses learned, %lu learned, %lu aged, %u watchers, "
		       "%lu scans",
		       pool_elts (l2m->learned), l2m->n_learns, l2m->n_ages, l2m->n_watchers,
		       l2m->n_scans);
    }
  if (pool_elts (xm->xcs) || xm->n_adds || xm->n_errors)
    vlib_cli_output (vm, "xconnects:     %u, %lu set, %lu deleted, %lu not there, %lu failed",
		     pool_elts (xm->xcs), xm->n_adds, xm->n_dels, xm->n_dels_absent, xm->n_errors);
  if (pool_elts (gm->tunnels) || pool_elts (gm->pdrs) || gm->n_tunnel_errors || gm->n_pdr_adds ||
      gm->n_pdr_errors)
    vlib_cli_output (vm,
		     "GTP-U:         %u nexthops with a tunnel, %lu failed; %u tunnels which come "
		     "in, %lu set, %lu deleted, %lu failed",
		     pool_elts (gm->tunnels), gm->n_tunnel_errors, pool_elts (gm->pdrs),
		     gm->n_pdr_adds, gm->n_pdr_dels, gm->n_pdr_errors);
  if (bm->n_echo_arms || bm->n_detect_arms || bm->n_watches || bm->n_echo_errors ||
      bm->n_detect_errors)
    {
      vlib_cli_output (vm,
		       "BFD:           %u sessions with Echo, %lu armed, %lu disarmed, %lu failed, "
		       "%lu sent, %lu not sent, %lu went down",
		       pool_elts (bm->echos), bm->n_echo_arms, bm->n_echo_disarms,
		       bm->n_echo_errors, bm->n_echo_tx, bm->n_echo_tx_errors, bm->n_echo_downs);
      vlib_cli_output (vm,
		       "               %u sessions watched, %lu armed, %lu disarmed, %lu failed, "
		       "%lu went down; %u watch",
		       pool_elts (bm->detects), bm->n_detect_arms, bm->n_detect_disarms,
		       bm->n_detect_errors, bm->n_detect_downs, bm->n_watchers);
    }
  vlib_cli_output (vm, "neighbours:    %lu set", lm->n_neighbor_sets);
  vlib_cli_output (vm, "flushes:       %lu, %lu routes removed%s", lm->n_flushes,
		   lm->n_flushed_routes, lm->is_flushing ? ", one is at work" : "");
  vlib_cli_output (vm, "resyncs:       %lu, %lu routes removed%s", lm->n_resyncs,
		   lm->n_swept_routes,
		   lm->is_sweeping  ? ", one is ending" :
		   lm->is_resyncing ? ", one is open" :
				      "");

  return 0;
}

VLIB_CLI_COMMAND (show_cradle_command, static) = {
  .path = "show cradle",
  .short_help = "show cradle [nexthops|ports|sids|l2|fdb|relays|gtp|bfd]",
  .function = show_cradle_command_fn,
};
