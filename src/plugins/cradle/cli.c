/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Kunihiro Ishiguro
 */

#include <cradle/cradle.h>

static clib_error_t *
show_cradle_command_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  cradle_main_t *cm = &cradle_main;
  u32 state = cm->is_started ? cradle_bridge_get_state (&cm->bridge) : CRADLE_SERVER_STOPPED;

  vlib_cli_output (vm, "socket:        %s", cm->socket_name ? (char *) cm->socket_name : "-");
  vlib_cli_output (vm, "server:        %U", format_cradle_server_state, state);
  if (state == CRADLE_SERVER_FAILED)
    vlib_cli_output (vm, "error:         %s", cm->bridge.error);

  if (!cm->is_started)
    return 0;

  vlib_cli_output (vm, "calls:         %lu executed, %lu ok, %lu failed, %lu refused",
		   cm->n_requests, cm->n_ok, cm->n_failed,
		   cradle_counter_get (&cm->bridge.n_refused));

  for (u32 op = CRADLE_OP_NONE + 1; op < CRADLE_N_OPS; op++)
    if (cm->n_per_op[op])
      vlib_cli_output (vm, "  %-12U %lu", format_cradle_op, op, cm->n_per_op[op]);

  vlib_cli_output (vm, "main thread:   %lu wakeups, %lu slices, longest %.0f us", cm->n_wakeups,
		   cm->n_slices, cm->max_slice_time * 1e6);
  vlib_cli_output (vm, "pending:       %u now, %u at most", cm->n_pending, cm->max_pending);

  return 0;
}

VLIB_CLI_COMMAND (show_cradle_command, static) = {
  .path = "show cradle",
  .short_help = "show cradle",
  .function = show_cradle_command_fn,
};
