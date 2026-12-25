/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Binapi handlers, Context A. A pool call is one-shot configuration
 * under the API barrier; a mapping call queues a command to its owner
 * and returns, taking no barrier (ADR 0062 point 5). The dump reads
 * an owner's mapping through the fields it writes once at install.
 */

#include <vnet/vnet.h>
#include <vlibmemory/api.h>
#include <vnet/format_fns.h>
#include <vnet/ip/ip_types_api.h>
#include <vnet/fib/fib_table.h>

#include <cgnat/cgnat.h>
#include <cgnat/cgnat.api_enum.h>
#include <cgnat/cgnat.api_types.h>

#define REPLY_MSG_ID_BASE cm->msg_id_base
#include <vlibapi/api_helper_macros.h>

static void
vl_api_cgnat_capabilities_get_t_handler (vl_api_cgnat_capabilities_get_t *mp)
{
  cgnat_main_t *cm = &cgnat_main;
  vl_api_cgnat_capabilities_get_reply_t *rmp;
  int rv = 0;
  REPLY_MACRO2 (VL_API_CGNAT_CAPABILITIES_GET_REPLY, ({
		  rmp->api_version =
		    htonl ((CGNAT_API_MAJOR << 16) | CGNAT_API_MINOR);
		  rmp->cp_centric = cm->qos != 0;
		  rmp->max_pools = htonl (cm->max_pools);
		  rmp->max_mappings = htonl (cm->max_mappings);
		  rmp->filtering_eif = true;
		  rmp->filtering_adf = true;
		  rmp->replace = true;
		  rmp->exhausted_event = true;
		  rmp->icmp_errors = true;
		  rmp->hairpinning = true;
		  rmp->fragments = true;
		  rmp->portless_refusal = true;
		  rmp->block_ranges = true;
		  rmp->destination_bypass = true;
		}));
}

static void
vl_api_cgnat_pool_upsert_t_handler (vl_api_cgnat_pool_upsert_t *mp)
{
  cgnat_main_t *cm = &cgnat_main;
  vl_api_cgnat_pool_upsert_reply_t *rmp;
  cgnat_pool_args_t a = { 0 };
  int rv = 0;

  a.pool_id = ntohl (mp->pool_id);
  a.filtering = mp->filtering;
  a.outside_vrf_id = ntohl (mp->outside_vrf_id);
  a.n_inside = clib_min (mp->n_inside_vrfs, CGNAT_MAX_INSIDE_VRFS);
  for (u32 i = 0; i < a.n_inside; i++)
    a.inside_vrf_ids[i] = ntohl (mp->inside_vrf_ids[i]);
  a.n_prefixes = clib_min (mp->n_outside_prefixes, CGNAT_MAX_OUTSIDE_PREFIXES);
  for (u32 i = 0; i < a.n_prefixes; i++)
    ip_prefix_decode (&mp->outside_prefixes[i], &a.prefixes[i]);
  a.port_range_start = ntohs (mp->port_range_start);
  a.port_range_end = ntohs (mp->port_range_end);
  a.block_size = ntohs (mp->block_size);
  a.max_blocks = mp->max_blocks_per_subscriber;
  a.max_sessions_per_subscriber = ntohl (mp->max_sessions_per_subscriber);
  a.session_rate_limit = ntohl (mp->session_rate_limit);
  a.max_sessions = ntohl (mp->max_sessions);
  a.port_reuse_timeout = ntohl (mp->port_reuse_timeout);
  a.udp_timeout = ntohl (mp->udp_timeout);
  a.tcp_established_timeout = ntohl (mp->tcp_established_timeout);
  a.tcp_transitory_timeout = ntohl (mp->tcp_transitory_timeout);
  a.icmp_timeout = ntohl (mp->icmp_timeout);
  a.port_key = clib_net_to_host_u64 (mp->port_key);
  rv = cgnat_pool_upsert (&a);
  REPLY_MACRO (VL_API_CGNAT_POOL_UPSERT_REPLY);
}

static void
vl_api_cgnat_pool_del_t_handler (vl_api_cgnat_pool_del_t *mp)
{
  cgnat_main_t *cm = &cgnat_main;
  vl_api_cgnat_pool_del_reply_t *rmp;
  int rv = cgnat_pool_del (ntohl (mp->pool_id));
  REPLY_MACRO (VL_API_CGNAT_POOL_DEL_REPLY);
}

static void
send_pool_details (vl_api_registration_t *reg, u32 context, cgnat_pool_t *p)
{
  cgnat_main_t *cm = &cgnat_main;
  vl_api_cgnat_pool_details_t *rmp = vl_msg_api_alloc (sizeof (*rmp));
  cgnat_pool_counters_t c;
  u64 sessions;

  clib_memset (rmp, 0, sizeof (*rmp));
  rmp->_vl_msg_id = htons (VL_API_CGNAT_POOL_DETAILS + cm->msg_id_base);
  rmp->context = context;
  rmp->pool_id = htonl (p->pool_id);
  rmp->filtering = p->filtering;
  rmp->outside_vrf_id = htonl (cgnat_pool_vrf_id (p->outside_fib_index));
  rmp->n_inside_vrfs = p->n_inside;
  for (u32 i = 0; i < p->n_inside; i++)
    rmp->inside_vrf_ids[i] = htonl (cgnat_pool_vrf_id (p->inside_fib_indices[i]));
  rmp->n_outside_prefixes = vec_len (p->prefixes);
  for (u32 i = 0; i < vec_len (p->prefixes); i++)
    ip_prefix_encode (&p->prefixes[i].prefix, &rmp->outside_prefixes[i]);
  rmp->port_range_start = htons (p->port_range_start);
  rmp->port_range_end = htons (p->port_range_end);
  rmp->block_size = htons (p->block_size);
  rmp->max_blocks_per_subscriber = p->max_blocks;
  rmp->max_sessions_per_subscriber = htonl (p->max_sessions_per_subscriber);
  rmp->session_rate_limit = htonl (p->session_rate_limit);
  rmp->max_sessions = htonl (p->max_sessions);
  rmp->session_capacity = htonl (p->capacity);
  rmp->port_reuse_timeout = htonl ((u32) p->port_reuse_timeout);
  rmp->udp_timeout = htonl ((u32) p->timeout[CGNAT_LRU_UDP]);
  rmp->tcp_established_timeout =
    htonl ((u32) p->timeout[CGNAT_LRU_TCP_ESTABLISHED]);
  rmp->tcp_transitory_timeout =
    htonl ((u32) p->timeout[CGNAT_LRU_TCP_TRANSITORY]);
  rmp->icmp_timeout = htonl ((u32) p->timeout[CGNAT_LRU_ICMP]);
  rmp->port_key = clib_host_to_net_u64 (p->port_key);
  cgnat_pool_counters_sum (p - cm->pools, &c, &sessions);
  rmp->sessions = clib_host_to_net_u64 (sessions);
  rmp->mappings = clib_host_to_net_u64 (p->n_mappings);
  rmp->in2out_packets = clib_host_to_net_u64 (c.in2out_packets);
  rmp->out2in_packets = clib_host_to_net_u64 (c.out2in_packets);
  rmp->sessions_created = clib_host_to_net_u64 (c.sessions_created);
  rmp->sessions_expired = clib_host_to_net_u64 (c.sessions_expired);
  rmp->port_exhaustion_drops = clib_host_to_net_u64 (c.port_exhaustion_drops);
  rmp->session_limit_drops = clib_host_to_net_u64 (c.session_limit_drops);
  rmp->rate_limit_drops = clib_host_to_net_u64 (c.rate_limit_drops);
  rmp->capacity_drops = clib_host_to_net_u64 (c.capacity_drops);
  rmp->no_mapping_drops = clib_host_to_net_u64 (c.no_mapping_drops);
  rmp->filtered_drops = clib_host_to_net_u64 (c.filtered_drops);
  rmp->portless_drops = clib_host_to_net_u64 (c.portless_drops);
  rmp->handoffs = clib_host_to_net_u64 (c.handoffs);
  rmp->handoff_congestion_drops =
    clib_host_to_net_u64 (c.handoff_congestion_drops);
  rmp->icmp_errors_sent = clib_host_to_net_u64 (c.icmp_errors_sent);
  rmp->events_sent = clib_host_to_net_u64 (c.events_sent);
  rmp->barriers = clib_host_to_net_u64 (cm->barriers);
  rmp->icmp_unsupported_drops = clib_host_to_net_u64 (c.icmp_unsupported_drops);
  rmp->icmp_error_no_mapping_drops =
    clib_host_to_net_u64 (c.icmp_error_no_mapping_drops);
  rmp->icmp_errors_translated = clib_host_to_net_u64 (c.icmp_errors_translated);
  rmp->hairpinned = clib_host_to_net_u64 (c.hairpinned);
  rmp->fragments = clib_host_to_net_u64 (c.fragments);
  rmp->bypassed = clib_host_to_net_u64 (c.bypassed);
  rmp->n_destinations = vec_len (p->destinations);
  for (u32 i = 0; i < vec_len (p->destinations); i++)
    {
      const cgnat_destination_t *d = &p->destinations[i];
      fib_prefix_t pfx = { .fp_proto = FIB_PROTOCOL_IP4,
			   .fp_len = count_set_bits (d->mask) };
      pfx.fp_addr.ip4.as_u32 = d->addr;
      ip_prefix_encode (&pfx, &rmp->destinations[i].prefix);
      rmp->destinations[i].port_start = htons (d->port_start);
      rmp->destinations[i].port_end = htons (d->port_end);
    }
  vl_api_send_msg (reg, (u8 *) rmp);
}

static void
vl_api_cgnat_pool_dump_t_handler (vl_api_cgnat_pool_dump_t *mp)
{
  cgnat_main_t *cm = &cgnat_main;
  vl_api_registration_t *reg =
    vl_api_client_index_to_registration (mp->client_index);
  cgnat_pool_t *p;
  if (!reg)
    return;
  pool_foreach (p, cm->pools)
    send_pool_details (reg, mp->context, p);
}

static void
vl_api_cgnat_mapping_upsert_t_handler (vl_api_cgnat_mapping_upsert_t *mp)
{
  cgnat_main_t *cm = &cgnat_main;
  vl_api_cgnat_mapping_upsert_reply_t *rmp;
  cgnat_mapping_args_t a = { 0 };
  int rv;

  a.pool_id = ntohl (mp->pool_id);
  a.vrf_id = ntohl (mp->vrf_id);
  ip4_address_decode (mp->inside_address, &a.inside);
  a.sw_if_index = ntohl (mp->sw_if_index);
  a.rest_ports = mp->rest_ports;
  a.n_blocks = clib_min (mp->n_blocks, CGNAT_MAX_BLOCKS);
  for (u32 b = 0; b < a.n_blocks; b++)
    {
      ip4_address_decode (mp->blocks[b].outside_address, &a.blocks[b].outside);
      a.blocks[b].port_start = ntohs (mp->blocks[b].port_start);
      a.blocks[b].port_end = ntohs (mp->blocks[b].port_end);
    }
  rv = cgnat_mapping_upsert (&a);
  REPLY_MACRO (VL_API_CGNAT_MAPPING_UPSERT_REPLY);
}

static void
vl_api_cgnat_mapping_del_t_handler (vl_api_cgnat_mapping_del_t *mp)
{
  cgnat_main_t *cm = &cgnat_main;
  vl_api_cgnat_mapping_del_reply_t *rmp;
  ip4_address_t inside;
  int rv;
  ip4_address_decode (mp->inside_address, &inside);
  rv = cgnat_mapping_del (ntohl (mp->vrf_id), inside);
  REPLY_MACRO (VL_API_CGNAT_MAPPING_DEL_REPLY);
}

static void
send_mapping_details (vl_api_registration_t *reg, u32 context,
		      cgnat_mapping_t *m)
{
  cgnat_main_t *cm = &cgnat_main;
  cgnat_pool_t *p = pool_elt_at_index (cm->pools, m->pool_index);
  vl_api_cgnat_mapping_details_t *rmp = vl_msg_api_alloc (sizeof (*rmp));

  clib_memset (rmp, 0, sizeof (*rmp));
  rmp->_vl_msg_id = htons (VL_API_CGNAT_MAPPING_DETAILS + cm->msg_id_base);
  rmp->context = context;
  rmp->pool_id = htonl (p->pool_id);
  rmp->vrf_id = htonl (cgnat_pool_vrf_id (m->fib_index));
  ip4_address_encode (&m->inside, rmp->inside_address);
  rmp->owner_thread = htons (m->owner);
  rmp->installed = m->installed;
  rmp->n_blocks = m->n_blocks;
  for (u32 b = 0; b < m->n_blocks; b++)
    {
      ip4_address_encode (&m->blocks[b].outside, rmp->blocks[b].outside_address);
      rmp->blocks[b].port_start = htons (m->blocks[b].port_start);
      rmp->blocks[b].port_end =
	htons (m->blocks[b].port_start + m->blocks[b].n_ports - 1);
    }
  rmp->active_sessions = htonl (m->n_sessions);
  rmp->ports_in_use = htonl (m->ports_in_use);
  rmp->in2out_packets = clib_host_to_net_u64 (m->in2out_packets);
  rmp->in2out_bytes = clib_host_to_net_u64 (m->in2out_bytes);
  rmp->out2in_packets = clib_host_to_net_u64 (m->out2in_packets);
  rmp->out2in_bytes = clib_host_to_net_u64 (m->out2in_bytes);
  rmp->port_exhaustion_drops = clib_host_to_net_u64 (m->port_exhaustion_drops);
  rmp->session_limit_drops = clib_host_to_net_u64 (m->session_limit_drops);
  rmp->rate_limit_drops = clib_host_to_net_u64 (m->rate_limit_drops);
  rmp->portless_drops = clib_host_to_net_u64 (m->portless_drops);
  vl_api_send_msg (reg, (u8 *) rmp);
}

/* The mapping of (fib, inside) as its owner holds it, or 0. The owner
 * table names the owner and the index; the owner's pool is read for
 * the display fields the owner wrote at install and the counters it
 * writes per packet (a torn counter is a display artefact). */
static cgnat_mapping_t *
mapping_of (u32 vrf_id, ip4_address_t inside)
{
  cgnat_main_t *cm = &cgnat_main;
  u32 fib_index = fib_table_find (FIB_PROTOCOL_IP4, vrf_id), index;
  u16 owner;
  if (fib_index == ~0 || !cgnat_mapping_find (fib_index, inside, &owner, &index))
    return 0;
  if (owner >= vec_len (cm->per_thread) ||
      pool_is_free_index (cm->per_thread[owner].mappings, index))
    return 0;
  return pool_elt_at_index (cm->per_thread[owner].mappings, index);
}

static void
vl_api_cgnat_mapping_dump_t_handler (vl_api_cgnat_mapping_dump_t *mp)
{
  cgnat_main_t *cm = &cgnat_main;
  vl_api_registration_t *reg =
    vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;
  if (mp->all)
    {
      cgnat_mapping_t *m;
      for (u32 t = 0; t < vec_len (cm->per_thread); t++)
	pool_foreach (m, cm->per_thread[t].mappings)
	  send_mapping_details (reg, mp->context, m);
      return;
    }
  ip4_address_t inside;
  ip4_address_decode (mp->inside_address, &inside);
  cgnat_mapping_t *m = mapping_of (ntohl (mp->vrf_id), inside);
  if (m)
    send_mapping_details (reg, mp->context, m);
}

static void
vl_api_cgnat_mapping_counters_t_handler (vl_api_cgnat_mapping_counters_t *mp)
{
  cgnat_main_t *cm = &cgnat_main;
  vl_api_cgnat_mapping_counters_reply_t *rmp;
  ip4_address_t inside;
  cgnat_mapping_t *m;
  int rv = 0;

  ip4_address_decode (mp->inside_address, &inside);
  m = mapping_of (ntohl (mp->vrf_id), inside);
  if (!m)
    rv = VNET_API_ERROR_NO_SUCH_ENTRY;
  REPLY_MACRO2 (VL_API_CGNAT_MAPPING_COUNTERS_REPLY, ({
		  if (m)
		    {
		      rmp->active_sessions = htonl (m->n_sessions);
		      rmp->ports_in_use = htonl (m->ports_in_use);
		      rmp->in2out_packets = clib_host_to_net_u64 (m->in2out_packets);
		      rmp->in2out_bytes = clib_host_to_net_u64 (m->in2out_bytes);
		      rmp->out2in_packets = clib_host_to_net_u64 (m->out2in_packets);
		      rmp->out2in_bytes = clib_host_to_net_u64 (m->out2in_bytes);
		      rmp->port_exhaustion_drops =
			clib_host_to_net_u64 (m->port_exhaustion_drops);
		      rmp->session_limit_drops =
			clib_host_to_net_u64 (m->session_limit_drops);
		      rmp->rate_limit_drops =
			clib_host_to_net_u64 (m->rate_limit_drops);
		      rmp->portless_drops =
			clib_host_to_net_u64 (m->portless_drops);
		    }
		}));
}

/* The counters of the mappings named, in one handler: a control plane
 * reads its subscribers' counters every statistics interval, and a
 * call a mapping was a round trip and a barrier a subscriber (350,917
 * calls for 50,000 held 200 s on osvbng's lab box, a tenth with this).
 * No worker is held, as for the single read: a worker's mapping pool is
 * made once at its full size (pool_init_fixed) and never moves, and the
 * delete that frees an entry is asked for on this thread. */
static void
vl_api_cgnat_mapping_counters_dump_t_handler (
  vl_api_cgnat_mapping_counters_dump_t *mp)
{
  cgnat_main_t *cm = &cgnat_main;
  vl_api_registration_t *reg =
    vl_api_client_index_to_registration (mp->client_index);
  u32 n = ntohl (mp->n_mappings);

  if (!reg)
    return;
  for (u32 i = 0; i < n; i++)
    {
      vl_api_cgnat_mapping_counters_details_t *rmp;
      ip4_address_t inside;
      cgnat_mapping_t *m;

      ip4_address_decode (mp->mappings[i].inside_address, &inside);
      m = mapping_of (ntohl (mp->mappings[i].vrf_id), inside);
      if (!m)
	continue;
      rmp = vl_msg_api_alloc (sizeof (*rmp));
      clib_memset (rmp, 0, sizeof (*rmp));
      rmp->_vl_msg_id =
	htons (VL_API_CGNAT_MAPPING_COUNTERS_DETAILS + cm->msg_id_base);
      rmp->context = mp->context;
      rmp->index = htonl (i);
      rmp->active_sessions = htonl (m->n_sessions);
      rmp->ports_in_use = htonl (m->ports_in_use);
      rmp->in2out_packets = clib_host_to_net_u64 (m->in2out_packets);
      rmp->in2out_bytes = clib_host_to_net_u64 (m->in2out_bytes);
      rmp->out2in_packets = clib_host_to_net_u64 (m->out2in_packets);
      rmp->out2in_bytes = clib_host_to_net_u64 (m->out2in_bytes);
      rmp->port_exhaustion_drops =
	clib_host_to_net_u64 (m->port_exhaustion_drops);
      rmp->session_limit_drops = clib_host_to_net_u64 (m->session_limit_drops);
      rmp->rate_limit_drops = clib_host_to_net_u64 (m->rate_limit_drops);
      rmp->portless_drops = clib_host_to_net_u64 (m->portless_drops);
      vl_api_send_msg (reg, (u8 *) rmp);
    }
}

static void
vl_api_want_cgnat_events_t_handler (vl_api_want_cgnat_events_t *mp)
{
  cgnat_main_t *cm = &cgnat_main;
  vl_api_want_cgnat_events_reply_t *rmp;
  int rv = 0;
  if (mp->enable_disable)
    hash_set (cm->event_clients, mp->client_index, mp->pid);
  else
    hash_unset (cm->event_clients, mp->client_index);
  REPLY_MACRO (VL_API_WANT_CGNAT_EVENTS_REPLY);
}

/* The main thread drains every worker's event ring to the clients
 * (cgnat_mapping.c's process calls it on the workers' signal). */
void
cgnat_events_drain (void)
{
  cgnat_main_t *cm = &cgnat_main;
  for (u32 t = 0; t < vec_len (cm->per_thread); t++)
    {
      cgnat_per_thread_t *pt = &cm->per_thread[t];
      while (pt->events_head != pt->events_tail)
	{
	  cgnat_event_t *ev = &pt->events[pt->events_head % pt->events_size];
	  uword client, pid;
	  hash_foreach (client, pid, cm->event_clients, ({
	    vl_api_registration_t *reg = vl_api_client_index_to_registration (client);
	    if (reg)
	      {
		vl_api_cgnat_ports_exhausted_event_t *e = vl_msg_api_alloc (sizeof (*e));
		clib_memset (e, 0, sizeof (*e));
		e->_vl_msg_id = htons (VL_API_CGNAT_PORTS_EXHAUSTED_EVENT + cm->msg_id_base);
		e->client_index = client;
		e->pid = pid;
		e->pool_id = htonl (ev->pool_id);
		e->vrf_id = htonl (cgnat_pool_vrf_id (ev->fib_index));
		ip4_address_encode (&ev->inside, e->inside_address);
		e->reason = ev->reason;
		e->protocol = ev->ip_proto;
		vl_api_send_msg (reg, (u8 *) e);
	      }
	  }));
	  CLIB_MEMORY_STORE_BARRIER ();
	  pt->events_head++;
	}
    }
}

static void
vl_api_cgnat_interface_enable_disable_t_handler (
  vl_api_cgnat_interface_enable_disable_t *mp)
{
  cgnat_main_t *cm = &cgnat_main;
  vl_api_cgnat_interface_enable_disable_reply_t *rmp;
  int rv = cgnat_interface_enable_disable (ntohl (mp->sw_if_index),
					   mp->enable, mp->drop_unmapped);
  REPLY_MACRO (VL_API_CGNAT_INTERFACE_ENABLE_DISABLE_REPLY);
}

static void
vl_api_cgnat_interface_dump_t_handler (vl_api_cgnat_interface_dump_t *mp)
{
  cgnat_main_t *cm = &cgnat_main;
  vl_api_registration_t *reg =
    vl_api_client_index_to_registration (mp->client_index);
  uword sw_if_index;
  if (!reg)
    return;
  clib_bitmap_foreach (sw_if_index, cm->enabled_by_sw_if_index)
    {
      vl_api_cgnat_interface_details_t *rmp = vl_msg_api_alloc (sizeof (*rmp));
      clib_memset (rmp, 0, sizeof (*rmp));
      rmp->_vl_msg_id = htons (VL_API_CGNAT_INTERFACE_DETAILS + cm->msg_id_base);
      rmp->context = mp->context;
      rmp->sw_if_index = htonl (sw_if_index);
      vl_api_send_msg (reg, (u8 *) rmp);
    }
}

static void
vl_api_cgnat_destinations_set_t_handler (vl_api_cgnat_destinations_set_t *mp)
{
  cgnat_main_t *cm = &cgnat_main;
  vl_api_cgnat_destinations_set_reply_t *rmp;
  cgnat_destination_t dests[CGNAT_MAX_DESTINATIONS];
  u32 n = clib_min (mp->n_destinations, CGNAT_MAX_DESTINATIONS);
  int rv;

  for (u32 i = 0; i < n; i++)
    {
      fib_prefix_t pfx;
      ip_prefix_decode (&mp->destinations[i].prefix, &pfx);
      dests[i] = cgnat_destination_of (&pfx, ntohs (mp->destinations[i].port_start),
				       ntohs (mp->destinations[i].port_end));
    }
  rv = cgnat_destinations_set (ntohl (mp->pool_id), dests, n);
  REPLY_MACRO (VL_API_CGNAT_DESTINATIONS_SET_REPLY);
}

#include <cgnat/cgnat.api.c>

static clib_error_t *
cgnat_api_init (vlib_main_t *vm)
{
  cgnat_main_t *cm = &cgnat_main;
  api_main_t *am = vlibapi_get_main ();
  cm->msg_id_base = setup_message_id_table ();
  /* The API framework runs a handler with every worker held at the
   * barrier unless the message is marked thread safe, which would put
   * the barrier the design refuses (ADR 0062 point 5) under every
   * mapping call without this plugin counting it. The mapping paths
   * are built for it: a command on the owner's ring, the reads of
   * fields the owner writes once. A pool's upsert and delete take the
   * barrier themselves, for the change and not for the memory it needs,
   * which is gigabytes to write (cgnat_memory.c). */
#define _(id) vl_api_set_msg_thread_safe (am, cm->msg_id_base + VL_API_##id, 1)
  _ (CGNAT_CAPABILITIES_GET);
  _ (CGNAT_POOL_UPSERT);
  _ (CGNAT_POOL_DEL);
  _ (CGNAT_MAPPING_UPSERT);
  _ (CGNAT_MAPPING_DEL);
  _ (CGNAT_MAPPING_DUMP);
  _ (CGNAT_MAPPING_COUNTERS);
  _ (CGNAT_MAPPING_COUNTERS_DUMP);
  _ (CGNAT_INTERFACE_DUMP);
  _ (CGNAT_POOL_DUMP);
  _ (WANT_CGNAT_EVENTS);
#undef _
  return 0;
}

VLIB_INIT_FUNCTION (cgnat_api_init) = {
  .runs_after = VLIB_INITS ("cgnat_init"),
};
