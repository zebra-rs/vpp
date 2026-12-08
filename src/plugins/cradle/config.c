/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Kunihiro Ishiguro
 */

/* The cradle section of the startup config, legacy and YAML. The plugin is
   not loaded by default; once it is, the server runs also without a
   section. */

#include <cradle/cradle.h>

static clib_error_t *
cradle_config (vlib_main_t *vm, unformat_input_t *input)
{
  clib_error_t *err = 0;
  char *name;

  while (err == 0 && unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "socket-name %s", &name))
	{
	  err = cradle_set_socket_name (name);
	  vec_free (name);
	}
      else
	err = clib_error_return (0, "unknown input '%U'", format_unformat_error, input);
    }

  return err;
}

VLIB_CONFIG_FUNCTION (cradle_config, "cradle");

typedef struct
{
  u8 *socket_name;
} cradle_yaml_config_t;

static clib_config_field_t cradle_yaml_config_fields[] = CLIB_CONFIG_FIELDS (CLIB_CONFIG_VALUE (
  "socket-name", cradle_yaml_config_t, socket_name, clib_config_type_string,
  .help = "path of the Unix socket which the gRPC server listens on, cradle.sock in the "
	  "runtime-dir of process if not given"));

static clib_error_t *
cradle_yaml_config_apply (vlib_main_t *vm, void *data)
{
  cradle_yaml_config_t *c = data;
  clib_error_t *err = 0;

  if (c->socket_name)
    {
      char *name = (char *) format (0, "%v%c", c->socket_name, 0);

      err = cradle_set_socket_name (name);
      vec_free (name);
    }

  return err;
}

VLIB_YAML_CONFIG (cradle_yaml_config, "cradle", .replaces = "cradle",
		  .fields = cradle_yaml_config_fields, .data_size = sizeof (cradle_yaml_config_t),
		  .handler = cradle_yaml_config_apply);
