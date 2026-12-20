/* S1: STM32WB55 hardware RNG. SPDX-License-Identifier: MIT */
#include "sources.h"

#include <furi_hal_random.h>

#define RNG_BATCH_WORDS 64u

void sources_init(Sources* s, uint32_t now_ms) {
    guard_init(&s->guard[SrcRng], SRC_RNG_H_MBITS, false, SRC_RNG_CREDIT_MBITS, now_ms);
    guard_init(&s->guard[SrcJitter], SRC_JITTER_H_MBITS, false, 0, now_ms);
    for(int i = 0; i < SrcCount; i++) s->samples[i] = 0;
    s->jitter_last_cyc = 0;
    s->jitter_last_flush_ms = now_ms;
}

void sources_poll(Sources* s, Pool* pool, uint32_t now_ms) {
    for(int i = 0; i < SrcCount; i++) guard_poll(&s->guard[i], now_ms);
    if(now_ms - s->jitter_last_flush_ms >= SRC_JITTER_FLUSH_MS) {
        pool_flush(pool, SrcJitter);
        s->jitter_last_flush_ms = now_ms;
    }
}

bool src_rng_harvest(Sources* s, Pool* pool, uint32_t words, uint32_t now_ms) {
    SourceGuard* g = &s->guard[SrcRng];
    uint32_t buf[RNG_BATCH_WORDS];
    while(words) {
        if(!guard_accepts(g)) return false;
        uint32_t n = words < RNG_BATCH_WORDS ? words : RNG_BATCH_WORDS;
        furi_hal_random_fill_buf((uint8_t*)buf, n * sizeof(uint32_t));
        for(uint32_t i = 0; i < n; i++) {
            uint32_t credit = guard_feed(g, buf[i], now_ms);
            if(credit == GUARD_FAIL) {
                pool_drop(pool, SrcRng);
                ue_memzero(buf, sizeof(buf));
                return false;
            }
            pool_add(pool, SrcRng, &buf[i], sizeof(buf[i]), credit);
            s->samples[SrcRng]++;
        }
        words -= n;
    }
    ue_memzero(buf, sizeof(buf));
    return true;
}
