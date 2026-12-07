/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * The wire form of a policer, a scheduler and their counters
 * (bng_qos_types.api) to and from the library's, for the session
 * plugins' binapi handlers: one codec, so bng_ipoe and bng_pppoe cannot
 * disagree on a field. Context A only.
 */

#ifndef __BNG_QOS_CODEC_H__
#define __BNG_QOS_CODEC_H__

#include <bng_qos/bng_qos.h>
#include <bng_qos/bng_qos_types.api_types.h>

static inline void
bng_qos_policer_decode (const vl_api_bng_qos_policer_t *in,
			bng_qos_policer_cfg_t *out)
{
  clib_memset (out, 0, sizeof (*out));
  out->type = in->type;
  if (out->type == BNG_QOS_POLICER_NONE)
    return;
  out->cir_kbps = clib_net_to_host_u32 (in->cir_kbps);
  out->pir_kbps = clib_net_to_host_u32 (in->pir_kbps);
  out->cb_bytes = clib_net_to_host_u32 (in->cb_bytes);
  out->eb_bytes = clib_net_to_host_u32 (in->eb_bytes);
  out->action[POLICE_CONFORM] = in->conform_action;
  out->dscp[POLICE_CONFORM] = in->conform_dscp;
  out->action[POLICE_EXCEED] = in->exceed_action;
  out->dscp[POLICE_EXCEED] = in->exceed_dscp;
  out->action[POLICE_VIOLATE] = in->violate_action;
  out->dscp[POLICE_VIOLATE] = in->violate_dscp;
}

/* A policer index's configuration on the wire; type NONE for
 * BNG_QOS_NO_POLICER or without the plugin. */
static inline void
bng_qos_policer_encode (bng_qos_main_t *qm, u32 index,
			vl_api_bng_qos_policer_t *out)
{
  const bng_qos_policer_cfg_t *c = bng_qos_config_of (qm, index);
  clib_memset (out, 0, sizeof (*out));
  if (!c)
    return;
  out->type = c->type;
  out->cir_kbps = clib_host_to_net_u32 (c->cir_kbps);
  out->pir_kbps = clib_host_to_net_u32 (c->pir_kbps);
  out->cb_bytes = clib_host_to_net_u32 (c->cb_bytes);
  out->eb_bytes = clib_host_to_net_u32 (c->eb_bytes);
  out->conform_action = c->action[POLICE_CONFORM];
  out->conform_dscp = c->dscp[POLICE_CONFORM];
  out->exceed_action = c->action[POLICE_EXCEED];
  out->exceed_dscp = c->dscp[POLICE_EXCEED];
  out->violate_action = c->action[POLICE_VIOLATE];
  out->violate_dscp = c->dscp[POLICE_VIOLATE];
}

static inline void
bng_qos_counters_encode (bng_qos_main_t *qm, u32 index,
			 vl_api_bng_qos_policer_counters_t *out)
{
  vlib_counter_t c[NUM_POLICE_RESULTS];
  bng_qos_counters_of (qm, index, c);
  out->conform_packets = clib_host_to_net_u64 (c[POLICE_CONFORM].packets);
  out->conform_bytes = clib_host_to_net_u64 (c[POLICE_CONFORM].bytes);
  out->exceed_packets = clib_host_to_net_u64 (c[POLICE_EXCEED].packets);
  out->exceed_bytes = clib_host_to_net_u64 (c[POLICE_EXCEED].bytes);
  out->violate_packets = clib_host_to_net_u64 (c[POLICE_VIOLATE].packets);
  out->violate_bytes = clib_host_to_net_u64 (c[POLICE_VIOLATE].bytes);
}

static inline void
bng_qos_sched_decode (const vl_api_bng_qos_scheduler_t *in,
		      bng_qos_sched_cfg_t *out)
{
  clib_memset (out, 0, sizeof (*out));
  out->mode = in->mode;
  if (out->mode == BNG_QOS_MODE_NONE)
    return;
  out->atm = in->atm ? 1 : 0;
  out->overhead = (i16) clib_net_to_host_u16 ((u16) in->overhead_bytes);
  out->mpu = clib_net_to_host_u16 (in->mpu_bytes);
  out->rate_kbps = clib_net_to_host_u32 (in->rate_kbps);
  out->burst_bytes = clib_net_to_host_u32 (in->burst_bytes);
  out->queue_limit_bytes = clib_net_to_host_u32 (in->queue_limit_bytes);
  out->codel_target_us = clib_net_to_host_u32 (in->codel_target_us);
  out->codel_interval_us = clib_net_to_host_u32 (in->codel_interval_us);
}

/* A scheduler index's configuration on the wire; mode NONE for
 * BNG_QOS_NO_SCHED or without the plugin. */
static inline void
bng_qos_sched_encode (bng_qos_main_t *qm, u32 index,
		      vl_api_bng_qos_scheduler_t *out)
{
  const bng_qos_sched_cfg_t *c = bng_qos_sched_config_of (qm, index);
  clib_memset (out, 0, sizeof (*out));
  if (!c)
    return;
  out->mode = c->mode;
  out->atm = c->atm ? true : false;
  out->overhead_bytes = (i16) clib_host_to_net_u16 ((u16) c->overhead);
  out->mpu_bytes = clib_host_to_net_u16 (c->mpu);
  out->rate_kbps = clib_host_to_net_u32 (c->rate_kbps);
  out->burst_bytes = clib_host_to_net_u32 (c->burst_bytes);
  out->queue_limit_bytes = clib_host_to_net_u32 (c->queue_limit_bytes);
  out->codel_target_us = clib_host_to_net_u32 (c->codel_target_us);
  out->codel_interval_us = clib_host_to_net_u32 (c->codel_interval_us);
}

static inline void
bng_qos_class_counters_encode (const bng_qos_class_counters_t *c,
			       vl_api_bng_qos_class_counters_t *out)
{
  out->enqueued_packets = clib_host_to_net_u64 (c->enqueued_packets);
  out->enqueued_bytes = clib_host_to_net_u64 (c->enqueued_bytes);
  out->dequeued_packets = clib_host_to_net_u64 (c->dequeued_packets);
  out->dequeued_bytes = clib_host_to_net_u64 (c->dequeued_bytes);
  out->overflow_packets = clib_host_to_net_u64 (c->overflow_packets);
  out->overflow_bytes = clib_host_to_net_u64 (c->overflow_bytes);
  out->codel_packets = clib_host_to_net_u64 (c->codel_packets);
  out->codel_bytes = clib_host_to_net_u64 (c->codel_bytes);
}

static inline void
bng_qos_sched_counters_encode (bng_qos_main_t *qm, u32 index,
			       vl_api_bng_qos_scheduler_counters_t *out)
{
  bng_qos_class_counters_t c[BNG_QOS_N_CLASSES];
  bng_qos_sched_counters_of (qm, index, c);
  bng_qos_class_counters_encode (&c[BNG_QOS_CLASS_VOICE], &out->voice);
  bng_qos_class_counters_encode (&c[BNG_QOS_CLASS_VIDEO], &out->video);
  bng_qos_class_counters_encode (&c[BNG_QOS_CLASS_BE], &out->best_effort);
  bng_qos_class_counters_encode (&c[BNG_QOS_CLASS_BULK], &out->bulk);
}

#endif /* __BNG_QOS_CODEC_H__ */
