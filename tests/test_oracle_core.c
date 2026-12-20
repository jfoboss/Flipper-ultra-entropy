/* Host unit tests for oracle_core, taken from Atomic Oracle (github.com/jfoboss/flipper-atomic-oracle). Run: make test */
#include "../core/oracle_core.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>

static int failures = 0;

#define CHECK(cond)                                                     \
    do {                                                                \
        if(!(cond)) {                                                   \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            failures++;                                                 \
        }                                                               \
    } while(0)

/* Deterministic PRNG for simulating decays (xoshiro-style splitmix64). */
static uint64_t rng_state = 0x9E3779B97F4A7C15ull;
static uint64_t rng_next(void) {
    uint64_t z = (rng_state += 0x9E3779B97F4A7C15ull);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
    return z ^ (z >> 31);
}
static double rng_unit(void) {
    return ((rng_next() >> 11) + 0.5) * (1.0 / 9007199254740992.0);
}
/* Exponential interval (Poisson process) in 64 MHz timer ticks. */
static uint32_t decay_interval(double mean_ticks) {
    return (uint32_t)(-log(rng_unit()) * mean_ticks);
}

static void test_bits_for_range(void) {
    CHECK(oracle_bits_for_range(1) == 0);
    CHECK(oracle_bits_for_range(2) == 1);
    CHECK(oracle_bits_for_range(4) == 2);
    CHECK(oracle_bits_for_range(6) == 3);
    CHECK(oracle_bits_for_range(8) == 3);
    CHECK(oracle_bits_for_range(20) == 5);
    CHECK(oracle_bits_for_range(100) == 7);
}

static int32_t feed_bits(OracleSampler* s, const char* bits) {
    int32_t v = ORACLE_PENDING;
    for(const char* p = bits; *p; p++) v = oracle_sampler_feed(s, (uint32_t)(*p - '0'));
    return v;
}

static void test_sampler(void) {
    OracleSampler s;
    oracle_sampler_init(&s, 6);
    CHECK(oracle_sampler_feed(&s, 0) == ORACLE_PENDING);
    CHECK(oracle_sampler_feed(&s, 0) == ORACLE_PENDING);
    CHECK(oracle_sampler_feed(&s, 0) == 0);

    oracle_sampler_init(&s, 6);
    CHECK(feed_bits(&s, "110") == ORACLE_PENDING); /* 6 is rejected */
    CHECK(s.rejects == 1);
    CHECK(feed_bits(&s, "111") == ORACLE_PENDING); /* 7 is rejected */
    CHECK(s.rejects == 2);
    CHECK(feed_bits(&s, "101") == 5);
    CHECK(s.raw_bits == 9);

    /* Every 3-bit pattern maps to each D6 face exactly once, 6 and 7 rejected. */
    int seen[6] = {0};
    int rejected = 0;
    for(uint32_t pattern = 0; pattern < 8; pattern++) {
        oracle_sampler_init(&s, 6);
        int32_t v = ORACLE_PENDING;
        for(int b = 2; b >= 0; b--) v = oracle_sampler_feed(&s, (pattern >> b) & 1u);
        if(v == ORACLE_PENDING)
            rejected++;
        else
            seen[v]++;
    }
    for(int i = 0; i < 6; i++) CHECK(seen[i] == 1);
    CHECK(rejected == 2);

    /* Yes/no needs exactly one bit. */
    oracle_sampler_init(&s, 2);
    CHECK(oracle_sampler_feed(&s, 1) == 1);
    oracle_sampler_init(&s, 2);
    CHECK(oracle_sampler_feed(&s, 0) == 0);

    /* D100 never returns out of range values. */
    oracle_sampler_init(&s, 100);
    CHECK(feed_bits(&s, "1111111") == ORACLE_PENDING); /* 127 */
    CHECK(feed_bits(&s, "1100011") == 99);
}

static void test_extractor_pure(void) {
    OracleExtractor e;
    uint8_t out[4];
    oracle_extractor_reset(&e);
    CHECK(oracle_extract(&e, 10, false, out) == 0);
    CHECK(oracle_extract(&e, 20, false, out) == 1 && out[0] == 0); /* t1 < t2 */
    CHECK(oracle_extract(&e, 20, false, out) == 0);
    CHECK(oracle_extract(&e, 10, false, out) == 1 && out[0] == 1); /* t1 > t2 */
    CHECK(oracle_extract(&e, 7, false, out) == 0);
    CHECK(oracle_extract(&e, 7, false, out) == 0); /* tie dropped */
    CHECK(!e.have_pend);
    /* Pairs never overlap: the 2nd interval of a pair is not reused. */
    CHECK(oracle_extract(&e, 5, false, out) == 0);
    CHECK(e.have_pend);
    oracle_extractor_reset(&e);
    CHECK(!e.have_pend);
}

static void test_extractor_turbo(void) {
    OracleExtractor e;
    uint8_t out[4];
    oracle_extractor_reset(&e);
    CHECK(oracle_extract(&e, 0x24u, true, out) == 4); /* bits 2..5 = 1001 */
    CHECK(out[0] == 1 && out[1] == 0 && out[2] == 0 && out[3] == 1);
    CHECK(oracle_extract(&e, 0x3u, true, out) == 4); /* bits 0..1 ignored */
    CHECK(out[0] == 0 && out[1] == 0 && out[2] == 0 && out[3] == 0);
}

static void test_chi2(void) {
    uint32_t flat[6] = {10, 10, 10, 10, 10, 10};
    CHECK(fabsf(oracle_chi2_uniform(flat, 6)) < 1e-6f);
    uint32_t skew[2] = {30, 10}; /* e = 20: (100 + 100) / 20 = 10 */
    CHECK(fabsf(oracle_chi2_uniform(skew, 2) - 10.0f) < 1e-4f);
    uint32_t empty[3] = {0, 0, 0};
    CHECK(oracle_chi2_uniform(empty, 3) == 0.0f);
}

/* Simulate decays, roll dice, check uniformity. */
static void simulate(const char* name, double mean_ticks, bool turbo, uint32_t sides, uint32_t rolls) {
    OracleExtractor e;
    OracleSampler s;
    uint32_t hist[100] = {0};
    uint64_t ones = 0, bits_total = 0;
    oracle_extractor_reset(&e);
    oracle_sampler_init(&s, sides);
    uint32_t done = 0;
    while(done < rolls) {
        uint8_t out[4];
        uint8_t n = oracle_extract(&e, decay_interval(mean_ticks), turbo, out);
        for(uint8_t i = 0; i < n && done < rolls; i++) {
            ones += out[i];
            bits_total++;
            int32_t v = oracle_sampler_feed(&s, out[i]);
            if(v != ORACLE_PENDING) {
                CHECK(v >= 0 && (uint32_t)v < sides);
                hist[v]++;
                done++;
            }
        }
    }
    float chi2 = oracle_chi2_uniform(hist, sides);
    double ones_frac = (double)ones / (double)bits_total;
    /* Critical values at p = 0.001: df 5 -> 20.5, df 19 -> 43.8, df 1 -> 10.8 */
    float limit = sides == 6 ? 20.5f : sides == 20 ? 43.8f : 10.8f;
    printf("  %-28s rolls %-7u bits %-8llu ones %.4f chi2 %6.2f (limit %.1f)\n", name, rolls,
           (unsigned long long)bits_total, ones_frac, chi2, limit);
    CHECK(chi2 < limit);
    CHECK(fabs(ones_frac - 0.5) < 0.005);
}

static void test_statistics(void) {
    /* 64 MHz ticks: 25 CPM background -> 2.4 s mean; hot source -> 2 ms mean */
    simulate("PURE D6, background", 2.4 * 64e6, false, 6, 200000);
    simulate("PURE D20, background", 2.4 * 64e6, false, 20, 200000);
    simulate("PURE yes/no, hot source", 0.002 * 64e6, false, 2, 200000);
    simulate("TURBO D6, background", 2.4 * 64e6, true, 6, 200000);
    simulate("TURBO D20, hot source", 0.002 * 64e6, true, 20, 200000);
    /* PURE stays fair even with a coarse 1 ms clock (fallback mode). */
    simulate("PURE D6, 1 ms ticks", 2400.0, false, 6, 200000);
}

int main(void) {
    test_bits_for_range();
    test_sampler();
    test_extractor_pure();
    test_extractor_turbo();
    test_chi2();
    test_statistics();
    if(failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }
    printf("All tests passed\n");
    return 0;
}
