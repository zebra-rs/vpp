/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Kunihiro Ishiguro
 */

/* The cradle section of the startup config, legacy and YAML. The plugin is
   not loaded by default; once it is, the server runs also without a
   section. */

#include <cradle/cradle.h>
#include <cradle/l2.h>
#include <cradle/srv6.h>

#include <vnet/ip/ip.h>

static clib_error_t *
cradle_config (vlib_main_t *vm, unformat_input_t *input)
{
  clib_error_t *err = 0;
  ip6_address_t prefix;
  u32 prefix_len, age;
  char *name;

  while (err == 0 && unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "socket-name %s", &name))
	{
	  err = cradle_set_socket_name (name);
	  vec_free (name);
	}
      else if (unformat (input, "srv6-bsid-prefix %U/%u", unformat_ip6_address, &prefix,
			 &prefix_len))
	err = cradle_srv6_set_bsid_prefix (&prefix, prefix_len);
      else if (unformat (input, "l2-mac-age %u", &age))
	err = cradle_l2_set_mac_age (age);
      else
	err = clib_error_return (0, "unknown input '%U'", format_unformat_error, input);
    }

  return err;
}

VLIB_CONFIG_FUNCTION (cradle_config, "cradle");

typedef struct
{
  u8 *socket_name;
  u8 *srv6_bsid_prefix;
  u32 l2_mac_age;
} cradle_yaml_config_t;

static clib_config_field_t cradle_yaml_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE (
    "socket-name", cradle_yaml_config_t, socket_name, clib_config_type_string,
    .help = "path of the Unix socket which the gRPC server listens on, cradle.sock in the "
	    "runtime-dir of process if not given"),
  CLIB_CONFIG_VALUE (
    "srv6-bsid-prefix", cradle_yaml_config_t, srv6_bsid_prefix, clib_config_type_string,
    .help = "IPv6 prefix, /96 or shorter, of the addresses by which VPP names the nexthops "
	    "with SRv6 segments, fd63:7261:646c:6500::/64 if not given"),
  CLIB_CONFIG_VALUE (
    "l2-mac-age", cradle_yaml_config_t, l2_mac_age, clib_config_type_uint, .absent_is_ones = 1,
    .help = "minutes after which a bridge domain forgets an address it learned and which sent "
	    "nothing since, 0 for never, 5 if not given"));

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

  if (err == 0 && c->srv6_bsid_prefix)
    {
      unformat_input_t in;
      ip6_address_t prefix;
      u32 prefix_len;

      unformat_init_vector (&in, vec_dup (c->srv6_bsid_prefix));
      if (unformat (&in, "%U/%u", unformat_ip6_address, &prefix, &prefix_len))
	err = cradle_srv6_set_bsid_prefix (&prefix, prefix_len);
      else
	err =
	  clib_error_return (0, "srv6-bsid-prefix '%v' is not an IPv6 prefix", c->srv6_bsid_prefix);
      unformat_free (&in);
    }

  if (err == 0 && c->l2_mac_age != ~0)
    err = cradle_l2_set_mac_age (c->l2_mac_age);

  return err;
}

VLIB_YAML_CONFIG (cradle_yaml_config, "cradle", .replaces = "cradle",
		  .fields = cradle_yaml_config_fields, .data_size = sizeof (cradle_yaml_config_t),
		  .handler = cradle_yaml_config_apply);
