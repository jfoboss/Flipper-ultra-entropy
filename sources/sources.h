/*
 * Entropy sources available on every Flipper (milestone M1):
 *   S1 SrcRng    — the STM32WB55 hardware RNG, credited
 *   S5 SrcJitter — CPU cycle counter (DWT) at asynchronous events, mixed
 *                  without credit
 *
 * SPDX-License-Identifier: MIT
 */
#pragma once

#include "../core/health.h"
#include "../core/pool.h"

#include <stdbool.h>
#include <stdint.h>

typedef enum {
    SrcRng = 0,
    SrcJitter = 1,
    SrcCount,
} SourceId;

/* S1: 0.5 bit of credit per output bit, i.e. 16 bits per 32-bit word.
 * The RNG output is conditioned inside the chip, so this is trust in the
 * vendor's design, kept at half to leave a margin. */
#define SRC_RNG_H_MBITS      16000u
#define SRC_RNG_CREDIT_MBITS 16000u

/* S5: never credited. The nominal H only sets health test cutoffs so that
 * a stuck counter is noticed. */
#define SRC_JITTER_H_MBITS   500u
#define SRC_JITTER_FLUSH_MS  1000u

typedef struct {
    SourceGuard guard[SrcCount];
    uint64_t samples[SrcCount];
    uint32_t jitter_last_cyc;
    uint32_t jitter_last_flush_ms;
} Sources;

void sources_init(Sources* s, uint32_t now_ms);

/* Retry failed sources, flush uncredited ones into the pool. */
void sources_poll(Sources* s, Pool* pool, uint32_t now_ms);

/* S1: read `words` 32-bit words into the pool. Returns false if the
 * source is not accepting samples right now (failed or disabled). */
bool src_rng_harvest(Sources* s, Pool* pool, uint32_t words, uint32_t now_ms);

/* S5: call on every asynchronous event (USB transfer done, SD write done,
 * thread wake-up). */
void src_jitter_event(Sources* s, Pool* pool, uint32_t now_ms);
