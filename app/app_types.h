/*
 * Types shared by the app's worker, its GUI and the screen emulator.
 * No firmware dependencies.
 *
 * SPDX-License-Identifier: MIT
 */
#pragma once

#include "../core/generator.h"
#include "../core/health.h"
#include "../core/pool.h"
#include "../core/selftest.h"
#include "../sources/sources.h"

#include <stdbool.h>
#include <stdint.h>

/* ---- Settings ------------------------------------------------------------- */

typedef enum {
    OutUsb = 0,
    OutSd1M,
    OutSd16M,
    OutSd128M,
    OutCount,
} OutChoice;


typedef struct {
    uint16_t magic;
    uint8_t out;
    uint8_t mode; /* GenMode */
} Settings;


typedef enum {
    RunIdle,
    RunUsbWaitHost, /* port not opened on the computer */
    RunUsbBlocked, /* host opened the port but is not reading */
    RunActive,
    RunNoEntropy, /* the credited source is failed or disabled */
    RunDone,
    RunError,
} RunState;

typedef struct {
    GuardState src_state[SrcCount];
    uint64_t src_samples[SrcCount];
    uint64_t src_credit_mbits[SrcCount];
    uint32_t pool_credit_mbits;
    uint64_t pool_blocks;
    bool drbg_seeded;
    uint32_t reseeds;
    RunState run;
    OutChoice out;
    GenMode mode;
    uint64_t out_bytes;
    uint64_t out_target;
    char file_name[40];
} Stats;

/* SD file size for an output choice, 0 for USB */
uint32_t out_choice_sd_mb(OutChoice out);
const char* out_choice_name(OutChoice out);

/* Everything the screen shows, copied under the app mutex. */
typedef struct {
    SelftestResult selftest;
    Stats stats;
    Settings settings;
    uint8_t row; /* focused settings row */
    uint32_t out_rate; /* bytes/s */
    uint32_t credit_rate; /* credited bits/s */
} UiModel;

typedef struct Canvas Canvas;
void ui_draw(Canvas* canvas, const UiModel* m);
