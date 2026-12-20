/* S5: CPU cycle counter at asynchronous events. SPDX-License-Identifier: MIT
 *
 * DWT->CYCCNT counts core clock cycles (64 MHz) and stops while the core
 * sleeps, so the delta between two events is the CPU work done in between:
 * it depends on USB host polling, SD card latency, other threads and
 * interrupts. Mixed into the pool without credit.
 */
#include "sources.h"

#include <stm32wbxx.h>

void src_jitter_event(Sources* s, Pool* pool, uint32_t now_ms) {
    SourceGuard* g = &s->guard[SrcJitter];
    if(!guard_accepts(g)) return;
    const uint32_t cyc = DWT->CYCCNT;
    const uint32_t delta = cyc - s->jitter_last_cyc;
    s->jitter_last_cyc = cyc;
    /* Health tests watch the low byte, where the jitter is. */
    if(guard_feed(g, delta & 0xFFu, now_ms) == GUARD_FAIL) {
        pool_drop(pool, SrcJitter);
        return;
    }
    pool_add(pool, SrcJitter, &delta, sizeof(delta), 0);
    s->samples[SrcJitter]++;
}
