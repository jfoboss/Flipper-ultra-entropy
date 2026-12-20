/*
 * Host tests for core/ and the firmware-free part of sources/: NIST
 * known-answer vectors, health test cutoffs and behaviour, source guard
 * state machine, pool credit accounting, generator modes, source
 * bookkeeping (raw tap, TIM2 scheduler), Geiger timestamps and board
 * detection, and a statistical smoke test of
 * the whole pipeline.
 *
 * SPDX-License-Identifier: MIT
 */
#include "../core/generator.h"
#include "../core/health.h"
#include "../core/hmac_drbg.h"
#include "../core/pool.h"
#include "../core/selftest.h"
#include "../core/sha256.h"
#include "../sources/sources.h"
#include "drbg_vectors.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures = 0;
static int checks = 0;

#define CHECK(cond)                                                        \
    do {                                                                   \
        checks++;                                                          \
        if(!(cond)) {                                                      \
            failures++;                                                    \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #cond); \
        }                                                                  \
    } while(0)

static void hex_to_bytes(const char* hex, uint8_t* out) {
    for(size_t i = 0; hex[2 * i]; i++) {
        unsigned v;
        sscanf(hex + 2 * i, "%2x", &v);
        out[i] = (uint8_t)v;
    }
}

static int digest_eq(const uint8_t* d, const char* hex) {
    uint8_t want[32];
    hex_to_bytes(hex, want);
    return memcmp(d, want, 32) == 0;
}

/* Deterministic test PRNG (xorshift64*), so test runs are reproducible. */
static uint64_t rng_state = 0x9E3779B97F4A7C15ull;
static uint32_t test_rand32(void) {
    rng_state ^= rng_state >> 12;
    rng_state ^= rng_state << 25;
    rng_state ^= rng_state >> 27;
    return (uint32_t)((rng_state * 0x2545F4914F6CDD1Dull) >> 32);
}

/* ---- SHA-256 ------------------------------------------------------------ */

static void test_sha256(void) {
    uint8_t d[32];
    sha256("", 0, d);
    CHECK(digest_eq(d, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
    sha256("abc", 3, d);
    CHECK(digest_eq(d, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    const char* m448 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    sha256(m448, strlen(m448), d);
    CHECK(digest_eq(d, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"));

    Sha256 ctx;
    sha256_init(&ctx);
    uint8_t a[1000];
    memset(a, 'a', sizeof(a));
    for(int i = 0; i < 1000; i++) sha256_update(&ctx, a, sizeof(a));
    sha256_final(&ctx, d);
    CHECK(digest_eq(d, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"));

    /* Streaming in odd chunk sizes equals one-shot, for every length 0..300 */
    uint8_t buf[300];
    for(size_t i = 0; i < sizeof(buf); i++) buf[i] = (uint8_t)(i * 7 + 3);
    for(size_t len = 0; len <= sizeof(buf); len++) {
        uint8_t one[32], many[32];
        sha256(buf, len, one);
        sha256_init(&ctx);
        size_t off = 0, step = 1;
        while(off < len) {
            size_t n = step < len - off ? step : len - off;
            sha256_update(&ctx, buf + off, n);
            off += n;
            step = step * 3 % 71 + 1;
        }
        sha256_final(&ctx, many);
        CHECK(memcmp(one, many, 32) == 0);
    }
}

/* ---- HMAC-SHA-256, RFC 4231 ------------------------------------------------ */

static void test_hmac(void) {
    uint8_t d[32];
    uint8_t key[131];

    memset(key, 0x0b, 20);
    hmac_sha256(key, 20, "Hi There", 8, d);
    CHECK(digest_eq(d, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"));

    const char* tc2 = "what do ya want for nothing?";
    hmac_sha256((const uint8_t*)"Jefe", 4, tc2, strlen(tc2), d);
    CHECK(digest_eq(d, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"));

    memset(key, 0xaa, 131);
    const char* tc6 = "Test Using Larger Than Block-Size Key - Hash Key First";
    hmac_sha256(key, 131, tc6, strlen(tc6), d);
    CHECK(digest_eq(d, "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"));

    const char* tc7 =
        "This is a test using a larger than block-size key and a larger than block-size data. "
        "The key needs to be hashed before being used by the HMAC algorithm.";
    hmac_sha256(key, 131, tc7, strlen(tc7), d);
    CHECK(digest_eq(d, "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"));
}

/* ---- HMAC_DRBG, NIST CAVP ------------------------------------------------- */

static void test_drbg_vectors(void) {
    size_t n = sizeof(drbg_vectors) / sizeof(drbg_vectors[0]);
    CHECK(n >= 32);
    for(size_t i = 0; i < n; i++) {
        const DrbgVector* v = &drbg_vectors[i];
        HmacDrbg d;
        uint8_t out[128];
        hmac_drbg_instantiate(
            &d, v->entropy, v->entropy_len, v->nonce, v->nonce_len, v->pers, v->pers_len);
        if(v->reseed) {
            hmac_drbg_reseed(
                &d, v->entropy_reseed, v->entropy_reseed_len, v->add_reseed, v->add_reseed_len);
        }
        CHECK(v->returned_len == sizeof(out));
        CHECK(hmac_drbg_generate(&d, out, sizeof(out), v->add1, v->add1_len));
        CHECK(hmac_drbg_generate(&d, out, sizeof(out), v->add2, v->add2_len));
        if(memcmp(out, v->returned, sizeof(out)) != 0) {
            fprintf(stderr, "HMAC_DRBG vector %zu mismatch\n", i);
            failures++;
        }
        checks++;
    }

    HmacDrbg d;
    uint8_t out[16];
    memset(&d, 0, sizeof(d));
    CHECK(!hmac_drbg_generate(&d, out, sizeof(out), NULL, 0)); /* not instantiated */
    hmac_drbg_instantiate(&d, out, sizeof(out), NULL, 0, NULL, 0);
    static uint8_t big[HMAC_DRBG_MAX_REQUEST_BYTES + 1];
    CHECK(!hmac_drbg_generate(&d, big, sizeof(big), NULL, 0));
    CHECK(hmac_drbg_generate(&d, big, HMAC_DRBG_MAX_REQUEST_BYTES, NULL, 0));
    d.reseed_counter = HMAC_DRBG_RESEED_INTERVAL + 1;
    CHECK(!hmac_drbg_generate(&d, out, sizeof(out), NULL, 0));
    hmac_drbg_reseed(&d, out, sizeof(out), NULL, 0);
    CHECK(hmac_drbg_generate(&d, out, sizeof(out), NULL, 0));
}

/* ---- Health tests ----------------------------------------------------------- */

static void test_health_cutoffs(void) {
    /* RCT: C = 1 + ceil(20 / H) */
    CHECK(health_rct_cutoff(1000) == 21);
    CHECK(health_rct_cutoff(500) == 41);
    CHECK(health_rct_cutoff(16000) == 3);
    CHECK(health_rct_cutoff(8000) == 4);
    CHECK(health_rct_cutoff(30000) == 2);

    /* APT: reference values computed with exact rational arithmetic
     * (they match the cutoff table in SP 800-90B section 4.4.2) */
    CHECK(health_apt_cutoff(1000, 1024) == 589);
    CHECK(health_apt_cutoff(500, 1024) == 793);
    CHECK(health_apt_cutoff(500, 512) == 410);
    CHECK(health_apt_cutoff(1000, 512) == 311);
    CHECK(health_apt_cutoff(2000, 512) == 177);
    CHECK(health_apt_cutoff(4000, 512) == 62);
    CHECK(health_apt_cutoff(8000, 512) == 13);
    CHECK(health_apt_cutoff(16000, 512) == 3);
}

static void test_health_behaviour(void) {
    HealthTest t;

    /* Stuck source: RCT fires on exactly the cutoff-th repeat */
    health_init(&t, 1000, false);
    uint32_t i = 0;
    HealthResult r = HealthOk;
    while(r == HealthOk) {
        r = health_feed(&t, 7);
        i++;
    }
    CHECK(r == HealthFailRct);
    CHECK(i == 21);

    /* Random 32-bit words with H = 16: no failure in 2^20 samples */
    health_init(&t, 16000, false);
    int fails = 0;
    for(i = 0; i < (1u << 20); i++) {
        if(health_feed(&t, test_rand32()) != HealthOk) fails++;
    }
    CHECK(fails == 0);

    /* Biased bytes that still change every sample: APT, not RCT */
    health_init(&t, 4000, false);
    r = HealthOk;
    for(i = 0; i < 100000 && r == HealthOk; i++) {
        uint8_t s = (i & 1) ? 0x42 : (uint8_t)test_rand32();
        r = health_feed(&t, s);
    }
    CHECK(r == HealthFailApt);

    /* Fair bits with binary window: no failure */
    health_init(&t, 1000, true);
    fails = 0;
    for(i = 0; i < 200000; i++) {
        if(health_feed(&t, test_rand32() & 1) != HealthOk) fails++;
    }
    CHECK(fails == 0);
}

static void test_guard(void) {
    SourceGuard g;
    uint32_t now = 1000;
    guard_init(&g, 16000, false, 16000, now);
    CHECK(g.state == GuardStartup);

    /* Startup: HEALTH_STARTUP_SAMPLES samples earn nothing */
    uint32_t credit = 0;
    for(uint32_t i = 0; i < HEALTH_STARTUP_SAMPLES; i++) credit += guard_feed(&g, test_rand32(), now);
    CHECK(credit == 0);
    CHECK(g.state == GuardOk);
    CHECK(guard_feed(&g, test_rand32(), now) == 16000);

    /* Failure -> Failed, no samples accepted, retry after the delay */
    uint32_t r = 0;
    for(int i = 0; i < 10 && r != GUARD_FAIL; i++) r = guard_feed(&g, 0xDEADBEEF, now);
    CHECK(r == GUARD_FAIL);
    CHECK(g.state == GuardFailed);
    CHECK(!guard_accepts(&g));
    CHECK(guard_feed(&g, test_rand32(), now) == 0);
    guard_poll(&g, now + GUARD_RETRY_MS - 1);
    CHECK(g.state == GuardFailed);
    guard_poll(&g, now + GUARD_RETRY_MS);
    CHECK(g.state == GuardStartup);

    /* Three failures in a row -> Disabled for good */
    now += GUARD_RETRY_MS;
    for(int k = 0; k < 2; k++) {
        r = 0;
        for(int i = 0; i < 10 && r != GUARD_FAIL; i++) r = guard_feed(&g, 0x12345678, now);
        CHECK(r == GUARD_FAIL);
        now += GUARD_RETRY_MS;
        guard_poll(&g, now);
    }
    CHECK(g.state == GuardDisabled);
    guard_poll(&g, now + 10 * GUARD_RETRY_MS);
    CHECK(g.state == GuardDisabled);

    /* A long OK run forgets earlier failures */
    guard_init(&g, 16000, false, 16000, 0);
    for(uint32_t i = 0; i < HEALTH_STARTUP_SAMPLES + 4; i++) guard_feed(&g, test_rand32(), 0);
    g.failures = 2;
    guard_poll(&g, GUARD_STABLE_MS);
    CHECK(g.failures == 0);
}

/* ---- Sources: bookkeeping, raw tap, TIM2 scheduler ---------------------------- */

static void test_sources(void) {
    /* TIM2: IR manual mode wins, then Sub-GHz if a band is on */
    CHECK(tim2_owner_for(RadioOff, false) == Tim2Free);
    CHECK(tim2_owner_for(Radio433, false) == Tim2SubGhz);
    CHECK(tim2_owner_for(Radio868, true) == Tim2Ir);
    CHECK(tim2_owner_for(RadioOff, true) == Tim2Ir);
    CHECK(tim2_owner_for(RadioCount, false) == Tim2Free);
    CHECK(radio_freq_hz(RadioOff) == 0);
    CHECK(radio_freq_hz(Radio433) == 433920000u);
    CHECK(radio_freq_hz(RadioCount) == 0);
    CHECK(SrcCount <= POOL_MAX_SOURCES);
    for(int i = 0; i < SrcCount; i++) CHECK(strlen(source_short_name((SourceId)i)) <= 3);

    Pool p;
    Sources s;
    uint32_t now = 5000;
    pool_init(&p);
    sources_init(&s, now);
    CHECK(s.active[SrcRng] && s.active[SrcJitter]);
    CHECK(!s.active[SrcSubGhz] && !s.active[SrcIr]);
    CHECK(s.tap_src == RAW_TAP_OFF);

    /* Raw tap of a non-S1 source: one byte per sample, the low byte */
    sources_set_active(&s, &p, SrcSubGhz, true, now);
    sources_tap_start(&s, SrcSubGhz);
    for(uint32_t i = 0; i < 100; i++) {
        uint32_t v = 0x1000u + i * 7u;
        source_feed(&s, &p, SrcSubGhz, v, &v, sizeof(v), now);
        uint32_t w = test_rand32(); /* other sources do not reach the tap */
        source_feed(&s, &p, SrcRng, w, &w, sizeof(w), now);
    }
    CHECK(s.tap_len == 100);
    CHECK(s.tap[0] == 0x00 && s.tap[1] == 0x07 && s.tap[99] == (uint8_t)(99u * 7u));
    CHECK(s.samples[SrcSubGhz] == 100);

    /* S1 taps whole words, little-endian bytes as they sit in memory */
    sources_tap_start(&s, SrcRng);
    uint32_t w = 0x11223344u;
    source_feed(&s, &p, SrcRng, w, &w, sizeof(w), now);
    CHECK(s.tap_len == 4);
    CHECK(memcmp(s.tap, &w, 4) == 0);

    /* A full tap counts lost symbols instead of overflowing */
    sources_tap_start(&s, SrcAdc);
    sources_set_active(&s, &p, SrcAdc, true, now);
    for(uint32_t i = 0; i < RAW_TAP_SIZE + 10; i++) {
        uint32_t v = test_rand32() & 0xFFFu;
        source_feed(&s, &p, SrcAdc, v, &v, sizeof(v), now);
    }
    CHECK(s.tap_len == RAW_TAP_SIZE);
    CHECK(s.tap_lost == 10);
    sources_tap_stop(&s);
    CHECK(s.tap_src == RAW_TAP_OFF && s.tap_len == 0);

    /* Uncredited sources never add credit, but are flushed on the timer */
    const uint32_t credit_before = p.main_credit_mbits;
    for(int i = 0; i < 5000; i++) {
        uint32_t v = test_rand32();
        source_feed(&s, &p, SrcSubGhz, v, &v, sizeof(v), now);
    }
    CHECK(p.src[SrcSubGhz].dirty);
    sources_poll(&s, &p, now + SRC_MIX_FLUSH_MS - 1);
    CHECK(p.src[SrcSubGhz].dirty);
    sources_poll(&s, &p, now + SRC_MIX_FLUSH_MS);
    CHECK(!p.src[SrcSubGhz].dirty);
    CHECK(p.main_credit_mbits == credit_before);
    CHECK(p.src[SrcSubGhz].credited_mbits_total == 0);

    /* A stuck source fails its health test and stops feeding the pool,
     * but the raw tap still sees it (a dump is raw) */
    sources_tap_start(&s, SrcRssi);
    sources_set_active(&s, &p, SrcRssi, true, now);
    uint32_t fed = 0;
    for(int i = 0; i < 1000; i++) {
        uint32_t v = 0xFFFFFFB0u; /* -40 dBm, never changes */
        if(source_feed(&s, &p, SrcRssi, v, &v, sizeof(v), now)) fed++;
    }
    CHECK(s.guard[SrcRssi].state == GuardFailed);
    CHECK(fed < 1000);
    CHECK(s.samples[SrcRssi] == fed);
    CHECK(s.tap_len == 1000);
    CHECK(p.src[SrcRssi].drops == 1);

    /* Stopping a source flushes it; starting it again restarts its tests */
    sources_set_active(&s, &p, SrcRssi, false, now);
    CHECK(!s.active[SrcRssi]);
    sources_set_active(&s, &p, SrcRssi, true, now);
    CHECK(s.guard[SrcRssi].state == GuardStartup);
    sources_tap_stop(&s);
    pool_wipe(&p);
}

/* ---- Pool ------------------------------------------------------------------- */

static void test_pool(void) {
    Pool p;
    uint8_t block[32], block2[32];
    pool_init(&p);
    CHECK(!pool_ready(&p));

    /* Uncredited data never makes a block */
    for(int i = 0; i < 10000; i++) {
        uint32_t w = test_rand32();
        pool_add(&p, 1, &w, 4, 0);
    }
    pool_flush(&p, 1);
    CHECK(!pool_ready(&p));
    CHECK(!pool_take_block(&p, block));

    /* 16 bits per word: 20 words reach the 320-bit flush (256 credited),
     * the pool needs a second flush to pass 320 */
    for(int i = 0; i < 20; i++) {
        uint32_t w = test_rand32();
        pool_add(&p, 0, &w, 4, 16000);
    }
    CHECK(p.main_credit_mbits == POOL_DIGEST_CREDIT_MBITS);
    CHECK(!pool_ready(&p));
    for(int i = 0; i < 20; i++) {
        uint32_t w = test_rand32();
        pool_add(&p, 0, &w, 4, 16000);
    }
    CHECK(pool_ready(&p));
    CHECK(pool_take_block(&p, block));
    CHECK(!pool_ready(&p));
    CHECK(p.blocks == 1);
    CHECK(p.src[0].credited_mbits_total == 2 * POOL_DIGEST_CREDIT_MBITS);

    /* A partial accumulator flushed early carries no credit */
    for(int i = 0; i < 19; i++) {
        uint32_t w = test_rand32();
        pool_add(&p, 0, &w, 4, 16000);
    }
    pool_flush(&p, 0);
    CHECK(p.main_credit_mbits == 0);

    /* Drop discards pending credit */
    for(int i = 0; i < 19; i++) {
        uint32_t w = test_rand32();
        pool_add(&p, 0, &w, 4, 16000);
    }
    pool_drop(&p, 0);
    CHECK(p.src[0].credit_mbits == 0);
    CHECK(p.src[0].drops == 1);

    /* Deterministic: same inputs, same block; source id matters */
    Pool a, b, c;
    pool_init(&a);
    pool_init(&b);
    pool_init(&c);
    for(uint32_t i = 0; i < 40; i++) {
        pool_add(&a, 0, &i, 4, 16000);
        pool_add(&b, 0, &i, 4, 16000);
        pool_add(&c, 2, &i, 4, 16000);
    }
    CHECK(pool_take_block(&a, block));
    CHECK(pool_take_block(&b, block2));
    CHECK(memcmp(block, block2, 32) == 0);
    CHECK(pool_take_block(&c, block2));
    CHECK(memcmp(block, block2, 32) != 0);

    /* Consecutive blocks differ even with identical inputs */
    for(uint32_t i = 0; i < 40; i++) pool_add(&a, 0, &i, 4, 16000);
    CHECK(pool_take_block(&a, block2));
    CHECK(memcmp(block, block2, 32) != 0);
}

/* ---- Generator ------------------------------------------------------------ */

static void fill_pool(Pool* p, int blocks) {
    for(int i = 0; i < blocks * 40; i++) {
        uint32_t w = test_rand32();
        pool_add(p, 0, &w, 4, 16000);
    }
}

static void test_generator(void) {
    Pool p;
    Generator g;
    uint8_t out[100];
    pool_init(&p);
    generator_init(&g, &p);

    /* TRNG: nothing without credit, exactly one block per block */
    CHECK(!generator_can_output(&g, GenModeTrng));
    CHECK(generator_read(&g, GenModeTrng, out, sizeof(out)) == 0);
    fill_pool(&p, 1);
    CHECK(generator_can_output(&g, GenModeTrng));
    CHECK(generator_read(&g, GenModeTrng, out, 10) == 10);
    CHECK(generator_read(&g, GenModeTrng, out, sizeof(out)) == 22); /* rest of the block */
    CHECK(generator_read(&g, GenModeTrng, out, sizeof(out)) == 0);

    /* DRBG: needs two blocks to instantiate */
    CHECK(generator_read(&g, GenModeDrbg, out, sizeof(out)) == 0);
    fill_pool(&p, 1);
    CHECK(generator_read(&g, GenModeDrbg, out, sizeof(out)) == 0);
    CHECK(!generator_drbg_seeded(&g));
    fill_pool(&p, 1);
    CHECK(generator_read(&g, GenModeDrbg, out, sizeof(out)) == sizeof(out));
    CHECK(generator_drbg_seeded(&g));

    /* Runs dry after GEN_DRBG_MAX_BYTES_PER_SEED without a reseed */
    static uint8_t big[64 * 1024];
    size_t total = sizeof(out);
    for(;;) {
        size_t n = generator_read(&g, GenModeDrbg, big, sizeof(big));
        if(n == 0) break;
        total += n;
    }
    CHECK(total == GEN_DRBG_MAX_BYTES_PER_SEED);
    CHECK(!generator_can_output(&g, GenModeDrbg));

    /* A new pool block reseeds and unblocks it */
    fill_pool(&p, 1);
    CHECK(generator_can_output(&g, GenModeDrbg));
    CHECK(generator_read(&g, GenModeDrbg, out, sizeof(out)) == sizeof(out));
    CHECK(g.reseeds == 1);
}

/* ---- Pipeline smoke test ------------------------------------------------------ */

static double chi2_bytes(const uint8_t* buf, size_t len) {
    uint32_t hist[256] = {0};
    for(size_t i = 0; i < len; i++) hist[buf[i]]++;
    double e = (double)len / 256.0, chi2 = 0;
    for(int i = 0; i < 256; i++) chi2 += (hist[i] - e) * (hist[i] - e) / e;
    return chi2;
}

static void test_pipeline_stats(void) {
    /* A source of 32-bit words through guard + pool + generator. Even a
     * weak (biased, low-entropy) source must yield uniform output, since
     * the output is hashed. 255 degrees of freedom: p = 1e-4 at ~347. */
    static uint8_t out[1 << 20];
    for(int mode = 0; mode < 2; mode++) {
        Pool p;
        Generator g;
        SourceGuard guard;
        pool_init(&p);
        generator_init(&g, &p);
        guard_init(&guard, 16000, false, 16000, 0);
        size_t have = 0;
        while(have < sizeof(out)) {
            uint32_t w = test_rand32() & 0xFF00FF0Fu; /* only 20 bits vary */
            uint32_t credit = guard_feed(&guard, w, 0);
            CHECK(credit != GUARD_FAIL);
            pool_add(&p, 0, &w, 4, credit);
            have += generator_read(&g, (GenMode)mode, out + have, sizeof(out) - have);
        }
        double chi2 = chi2_bytes(out, sizeof(out));
        printf("  pipeline %s: 1 MiB, byte chi2 = %.1f\n", mode ? "DRBG" : "TRNG", chi2);
        CHECK(chi2 < 347.0);
    }
}

/* ---- S7 Geiger ------------------------------------------------------------ */

static void test_geiger(void) {
    /* Timestamp extension: overflow count in the high bits */
    CHECK(geiger_extend(0, 0x1234, false) == 0x1234u);
    CHECK(geiger_extend(3, 0xFFFF, false) == 0x3FFFFull);
    /* Pending overflow, capture just after the wrap: it belongs to the next period */
    CHECK(geiger_extend(3, 0x0005, true) == 0x40005ull);
    /* Pending overflow, capture just before the wrap: it belongs to this one */
    CHECK(geiger_extend(3, 0xFFF0, true) == 0x3FFF0ull);
    CHECK(geiger_extend(0xFFFFFFFFu, 0x0001, true) == 0x1000000000001ull);
    /* Monotonic across a wrap seen from either side */
    CHECK(geiger_extend(7, 0xFFFE, true) < geiger_extend(8, 0x0001, false));

    CHECK(strcmp(geiger_mode_name(GeigerAuto), "Auto") == 0);
    CHECK(strcmp(geiger_mode_name(GeigerModeCount), "?") == 0);

    GeigerDetect g;
    uint64_t iv = 0;
    uint32_t now = 1000;

    /* Off: nothing listens */
    geiger_init(&g, GeigerOff, now);
    CHECK(g.state == GeigerIdle && !geiger_listening(&g) && !geiger_source_active(&g));
    geiger_retry(&g, now);
    CHECK(g.state == GeigerIdle);

    /* Auto on a bare Flipper: search, give up after GEIGER_SEARCH_MS */
    geiger_init(&g, GeigerAuto, now);
    CHECK(g.state == GeigerSearching && geiger_listening(&g) && !geiger_source_active(&g));
    geiger_poll(&g, now + GEIGER_SEARCH_MS - 1);
    CHECK(g.state == GeigerSearching);
    geiger_poll(&g, now + GEIGER_SEARCH_MS);
    CHECK(g.state == GeigerNoBoard && !geiger_listening(&g));
    CHECK(geiger_cpm(&g, now + GEIGER_SEARCH_MS) == 0);

    /* Retry, then a board answers */
    now += 60000;
    geiger_retry(&g, now);
    CHECK(g.state == GeigerSearching && g.pulses == 0);
    const uint64_t t0 = 1000000;
    CHECK(geiger_pulse(&g, t0, now, &iv) == GeigerPulseFirst);
    CHECK(g.state == GeigerConnected && geiger_source_active(&g));
    /* Ringing 10 us later is dropped and does not move the reference */
    CHECK(geiger_pulse(&g, t0 + 640, now, &iv) == GeigerPulseGlitch);
    CHECK(g.glitches == 1 && g.pulses == 1);
    CHECK(geiger_pulse(&g, t0 + GEIGER_GLITCH_TICKS - 1, now, &iv) == GeigerPulseGlitch);
    /* A real decay 3 s later: interval from the first pulse */
    const uint64_t t1 = t0 + 3ull * GEIGER_TIMER_HZ;
    CHECK(geiger_pulse(&g, t1, now + 3000, &iv) == GeigerPulseInterval);
    CHECK(iv == 3ull * GEIGER_TIMER_HZ);
    /* Exactly at the glitch limit counts */
    CHECK(geiger_pulse(&g, t1 + GEIGER_GLITCH_TICKS, now + 3000, &iv) == GeigerPulseInterval);
    CHECK(iv == GEIGER_GLITCH_TICKS);
    CHECK(g.pulses == 3);

    /* Average rate since listening started */
    CHECK(geiger_cpm(&g, now + 5000) == 0); /* under 10 s: unknown */
    CHECK(geiger_cpm(&g, now + 12000) == 15); /* 3 pulses in 12 s */

    /* Connected Auto board never times out into NoBoard, only Lost */
    const uint32_t last = now + 3000;
    geiger_poll(&g, last + GEIGER_LOST_MS - 1);
    CHECK(g.state == GeigerConnected);
    geiger_poll(&g, last + GEIGER_LOST_MS);
    CHECK(g.state == GeigerLost && geiger_listening(&g) && geiger_source_active(&g));
    /* Lost stays lost without pulses, the next pulse brings it back */
    geiger_poll(&g, last + 10u * GEIGER_LOST_MS);
    CHECK(g.state == GeigerLost);
    const uint64_t t2 = t1 + 600ull * GEIGER_TIMER_HZ;
    CHECK(geiger_pulse(&g, t2, last + 600000, &iv) == GeigerPulseInterval);
    CHECK(g.state == GeigerConnected);

    /* Hardware stop: the next pulse starts a new chain, no interval across it */
    geiger_forget_last(&g);
    CHECK(geiger_pulse(&g, t2 + 100, last + 600001, &iv) == GeigerPulseFirst);

    /* On: searches forever */
    now = 50;
    geiger_init(&g, GeigerOn, now);
    geiger_poll(&g, now + 100u * GEIGER_SEARCH_MS);
    CHECK(g.state == GeigerSearching && geiger_listening(&g));

    /* Busy timer: not listening, retry searches again */
    geiger_set_busy(&g, now);
    CHECK(g.state == GeigerBusy && !geiger_listening(&g) && !geiger_source_active(&g));
    geiger_retry(&g, now + 1);
    CHECK(g.state == GeigerSearching);

    /* Uint32 time wrap does not break the timeouts */
    now = 0xFFFFF000u;
    geiger_init(&g, GeigerAuto, now);
    geiger_poll(&g, now + 1000u);
    CHECK(g.state == GeigerSearching);
    geiger_poll(&g, now + GEIGER_SEARCH_MS);
    CHECK(g.state == GeigerNoBoard);

    /* S7 in the source bookkeeping: uncredited, taps the low byte of the interval */
    Pool p;
    Sources s;
    pool_init(&p);
    sources_init(&s, 0);
    CHECK(!s.active[SrcGeiger]);
    CHECK(strcmp(source_short_name(SrcGeiger), "GEI") == 0);
    CHECK(strcmp(source_file_name(SrcGeiger), "geiger") == 0);
    sources_set_active(&s, &p, SrcGeiger, true, 0);
    sources_tap_start(&s, SrcGeiger);
    for(uint32_t i = 0; i < 2000; i++) {
        uint64_t interval = (uint64_t)test_rand32() * 4u + 64u * 1000u;
        source_feed(&s, &p, SrcGeiger, (uint32_t)interval, &interval, sizeof(interval), 0);
    }
    CHECK(s.samples[SrcGeiger] == 2000);
    CHECK(s.tap_len == 2000);
    CHECK(s.guard[SrcGeiger].state == GuardOk);
    CHECK(p.src[SrcGeiger].credited_mbits_total == 0);
    sources_tap_stop(&s);

    /* A stuck board (same interval every time) trips the health tests */
    sources_set_active(&s, &p, SrcGeiger, false, 0);
    sources_set_active(&s, &p, SrcGeiger, true, 0);
    bool tripped = false;
    for(int i = 0; i < 20 && !tripped; i++) {
        uint64_t interval = 64000u;
        tripped = !source_feed(&s, &p, SrcGeiger, (uint32_t)interval, &interval, 8, 0);
    }
    CHECK(tripped);
    CHECK(s.guard[SrcGeiger].state == GuardFailed);
}

int main(void) {
    test_sha256();
    test_hmac();
    test_drbg_vectors();
    test_health_cutoffs();
    test_health_behaviour();
    test_guard();
    test_pool();
    test_sources();
    test_geiger();
    test_generator();
    test_pipeline_stats();
    CHECK(selftest_run() == SelftestOk);

    if(failures) {
        printf("FAILED: %d of %d checks\n", failures, checks);
        return 1;
    }
    printf("OK: %d checks\n", checks);
    return 0;
}
