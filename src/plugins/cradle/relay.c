/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Kunihiro Ishiguro
 */

/* The relays and the origins, see relay.h. The node of the relays is in
   relay_node.c. */

#include <vnet/l2/l2_input.h>
#include <vnet/l2/l2_bd.h>

#include <cradle/relay.h>

cradle_relay_main_t cradle_relay_main;

static u8 *
format_cradle_relay_name (u8 *s, va_list *args)
{
  u32 dev_instance = va_arg (*args, u32);

  return format (s, "cradle-relay%u", dev_instance);
}

/* Nothing looks at whether a relay is up: it is, so that it is not shown as
   what does not work. */
static clib_error_t *
cradle_relay_admin_up_down (vnet_main_t *vnm, u32 hw_if_index, u32 flags)
{
  vnet_hw_interface_set_flags (
    vnm, hw_if_index, flags & VNET_SW_INTERFACE_FLAG_ADMIN_UP ? VNET_HW_INTERFACE_FLAG_LINK_UP : 0);
  return 0;
}

/* It has no function which sends: a relay has no nodes of its own, and its
   frames go from l2-output to the node of the relays. */
VNET_DEVICE_CLASS (cradle_relay_device_class, static) = {
  .name = "cradle-relay",
  .format_device_name = format_cradle_relay_name,
  .admin_up_down_function = cradle_relay_admin_up_down,
};

VNET_HW_INTERFACE_CLASS (cradle_relay_hw_class, static) = {
  .name = "cradle-relay",
  .build_rewrite = default_build_rewrite,
  .flags = VNET_HW_INTERFACE_CLASS_FLAG_P2P,
};

void
cradle_relay_change_begin (vlib_main_t *vm)
{
  vlib_worker_thread_barrier_sync (vm);
}

void
cradle_relay_change_end (vlib_main_t *vm)
{
  vlib_worker_thread_barrier_release (vm);
}

int
cradle_relay_add (vlib_main_t *vm, u32 bd_index, u32 shg, int is_flooded, u32 *index)
{
  cradle_relay_main_t *rm = &cradle_relay_main;
  vnet_main_t *vnm = vnet_get_main ();
  cradle_relay_t *r;
  u32 i;
  int rv;

  vlib_worker_thread_barrier_sync (vm);

  pool_get_zero (rm->relays, r);
  i = r - rm->relays;
  r->bd_index = bd_index;
  r->target = ~0;

  r->hw_if_index = vnet_register_interface (vnm, cradle_relay_device_class.index, i,
					    cradle_relay_hw_class.index, i);
  r->sw_if_index = vnet_get_hw_interface (vnm, r->hw_if_index)->sw_if_index;
  vnet_set_interface_output_node (vnm, r->hw_if_index, cradle_relay_node.index);

  vec_validate (rm->relay_by_sw_if_index, r->sw_if_index);
  rm->relay_by_sw_if_index[r->sw_if_index] = i + 1;

  /* the flood class says where in the flood list of the bridge domain an
     interface is put, and whether it is in the part which is flooded to */
  vnet_get_sw_interface (vnm, r->sw_if_index)->flood_class =
    is_flooded ? VNET_FLOOD_CLASS_NORMAL : VNET_FLOOD_CLASS_NO_FLOOD;
  vnet_sw_interface_set_flags (vnm, r->sw_if_index, VNET_SW_INTERFACE_FLAG_ADMIN_UP);

  /* without a bridge domain the relay is the other end of a cross-connect,
     and whoever made it connects it */
  if (bd_index != ~0 && (rv = set_int_l2_mode (vm, vnm, MODE_L2_BRIDGE, r->sw_if_index, bd_index,
					       L2_BD_PORT_TYPE_NORMAL, shg, 0)))
    {
      rm->relay_by_sw_if_index[r->sw_if_index] = 0;
      vnet_delete_hw_interface (vnm, r->hw_if_index);
      pool_put (rm->relays, r);
      vlib_worker_thread_barrier_release (vm);
      return rv;
    }

  /* nothing comes in at a relay */
  if (bd_index != ~0)
    l2input_intf_bitmap_enable (r->sw_if_index, L2INPUT_FEAT_LEARN, 0);

  vlib_worker_thread_barrier_release (vm);

  rm->n_adds++;
  *index = i;
  return 0;
}

void
cradle_relay_del (vlib_main_t *vm, u32 index)
{
  cradle_relay_main_t *rm = &cradle_relay_main;
  vnet_main_t *vnm = vnet_get_main ();
  cradle_relay_t *r = pool_elt_at_index (rm->relays, index);

  /* VPP takes the interface out of the bridge domain as it deletes it, and
     an address which is behind it out of the L2 FIB */
  vlib_worker_thread_barrier_sync (vm);
  if (r->bd_index == ~0)
    set_int_l2_mode (vm, vnm, MODE_L3, r->sw_if_index, 0, L2_BD_PORT_TYPE_NORMAL, 0, 0);
  rm->relay_by_sw_if_index[r->sw_if_index] = 0;
  vnet_delete_hw_interface (vnm, r->hw_if_index);
  vec_free (r->members);
  clib_bitmap_free (r->not_segments);
  clib_bitmap_free (r->not_peers);
  pool_put (rm->relays, r);
  vlib_worker_thread_barrier_release (vm);

  rm->n_dels++;
}

void
cradle_origin_set (vlib_main_t *vm, u32 sw_if_index, const cradle_origin_t *o)
{
  cradle_relay_main_t *rm = &cradle_relay_main;
  static const cradle_origin_t none = {};
  int was, is = clib_memcmp (o, &none, sizeof (none)) != 0;

  if (sw_if_index >= vec_len (rm->origins) && !is)
    return;

  vlib_worker_thread_barrier_sync (vm);
  vec_validate (rm->origins, sw_if_index);
  was = clib_memcmp (&rm->origins[sw_if_index], &none, sizeof (none)) != 0;
  rm->origins[sw_if_index] = *o;
  vlib_worker_thread_barrier_release (vm);

  rm->n_origins += is - was;
}

void
cradle_origin_clear (vlib_main_t *vm, u32 sw_if_index)
{
  static const cradle_origin_t none = {};

  cradle_origin_set (vm, sw_if_index, &none);
}

/* The number of an interface which is deleted is given to the next one,
   which is not from where the old one was. */
static clib_error_t *
cradle_origin_sw_interface_add_del (vnet_main_t *vnm, u32 sw_if_index, u32 is_add)
{
  if (!is_add)
    cradle_origin_clear (vlib_get_main (), sw_if_index);
  return 0;
}

VNET_SW_INTERFACE_ADD_DEL_FUNCTION (cradle_origin_sw_interface_add_del);

u8 *
format_cradle_origin (u8 *s, va_list *args)
{
  const cradle_origin_t *o = va_arg (*args, cradle_origin_t *);

  if (o->flags & CRADLE_ORIGIN_F_IN_BUFFER)
    return format (s, "core, as each frame says");
  s = format (s, "%s", o->flags & CRADLE_ORIGIN_F_CORE ? "core" : "port");
  if (o->flags & CRADLE_ORIGIN_F_LEAF)
    s = format (s, " leaf");
  if (o->segment)
    s = format (s, " segment %u", o->segment - 1);
  if (o->peer)
    s = format (s, " peer %u", o->peer - 1);
  return s;
}

static u8 *
format_cradle_relay_rules (u8 *s, va_list *args)
{
  const cradle_relay_t *r = va_arg (*args, cradle_relay_t *);
  uword i;

  if (r->flags & CRADLE_RELAY_F_DROP)
    return format (s, " drops everything");
  if (r->flags & CRADLE_RELAY_F_NOT_CORE)
    s = format (s, " not-core");
  if (r->flags & CRADLE_RELAY_F_ONLY_LEAF)
    s = format (s, " only-leaf");
  if (r->flags & CRADLE_RELAY_F_NOT_LEAF)
    s = format (s, " not-leaf");
  if (r->only_segment)
    s = format (s, " only-segment %u", r->only_segment - 1);
  clib_bitmap_foreach (i, r->not_segments)
    s = format (s, " not-segment %u", i - 1);
  clib_bitmap_foreach (i, r->not_peers)
    s = format (s, " not-peer %u", i - 1);
  return s;
}

void
cradle_relay_show (vlib_main_t *vm)
{
  cradle_relay_main_t *rm = &cradle_relay_main;
  vnet_main_t *vnm = vnet_get_main ();
  cradle_relay_t *r;
  u32 sw_if_index, *m;

  vlib_cli_output (vm, "relays: %u, %lu added, %lu deleted", pool_elts (rm->relays), rm->n_adds,
		   rm->n_dels);
  pool_foreach (r, rm->relays)
    {
      u8 *s = 0, *rules;

      if (vec_len (r->members))
	{
	  s = format (s, "%s of", r->flags & CRADLE_RELAY_F_FIRST ? "the first" : "one");
	  vec_foreach (m, r->members)
	    s = format (s, " %U", format_vnet_sw_if_index_name, vnm, *m);
	}
      else if (r->has_encap)
	s = format (s, "SID %U", format_ip6_address, &r->encap_dst);
      else if (r->target != ~0)
	s = format (s, "%U", format_vnet_sw_if_index_name, vnm, r->target);
      else
	s = format (s, "nothing");

      rules = format (0, "%U", format_cradle_relay_rules, r);
      vlib_cli_output (vm, "  %U: to %v%s%v", format_vnet_sw_if_index_name, vnm, r->sw_if_index, s,
		       vec_len (rules) ? "," : "", rules);
      vec_free (rules);
      vec_free (s);
    }

  vlib_cli_output (vm, "origins: %u", rm->n_origins);
  vec_foreach_index (sw_if_index, rm->origins)
    {
      cradle_origin_t *o = &rm->origins[sw_if_index];

      if (o->flags || o->segment || o->peer)
	vlib_cli_output (vm, "  %U: %U", format_vnet_sw_if_index_name, vnm, sw_if_index,
			 format_cradle_origin, o);
    }
}
