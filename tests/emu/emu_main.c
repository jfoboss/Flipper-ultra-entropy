/*
 * Renders every screen of the app to PBM files with the firmware's own
 * u8g2 library and fonts. Usage: emu_screens <outdir>
 *
 * SPDX-License-Identifier: MIT
 */
#include "../../app/app_types.h"

#include <gui/canvas.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

Canvas* emu_canvas_alloc(void);
int emu_canvas_pixel(Canvas* c, int x, int y);

static Canvas* canvas;
static const char* outdir;

static void shot(const UiModel* m, const char* name) {
    ui_draw(canvas, m);
    char path[256];
    snprintf(path, sizeof(path), "%s/%s.pbm", outdir, name);
    FILE* f = fopen(path, "w");
    if(!f) {
        perror(path);
        exit(1);
    }
    fprintf(f, "P1\n128 64\n");
    for(int y = 0; y < 64; y++) {
        for(int x = 0; x < 128; x++) fputc(emu_canvas_pixel(canvas, x, y) ? '1' : '0', f);
        fputc('\n', f);
    }
    fclose(f);
}

static UiModel base(void) {
    UiModel m;
    memset(&m, 0, sizeof(m));
    m.selftest = SelftestOk;
    m.settings.out = OutUsb;
    m.settings.mode = GenModeTrng;
    m.stats.src_state[SrcRng] = GuardOk;
    m.stats.src_state[SrcJitter] = GuardOk;
    m.stats.pool_credit_mbits = 256000;
    m.stats.run = RunIdle;
    m.credit_rate = 1920000;
    return m;
}

int main(int argc, char** argv) {
    outdir = argc > 1 ? argv[1] : ".";
    canvas = emu_canvas_alloc();

    UiModel m = base();
    shot(&m, "01_idle_usb");

    m.row = 1;
    m.settings.mode = GenModeDrbg;
    m.settings.out = OutSd128M;
    shot(&m, "02_idle_sd_drbg");

    m = base();
    m.stats.run = RunUsbWaitHost;
    m.stats.src_state[SrcRng] = GuardStartup;
    m.credit_rate = 0;
    shot(&m, "03_usb_wait_host");

    m = base();
    m.stats.run = RunActive;
    m.stats.out_bytes = 123456789ull;
    m.out_rate = 187000;
    shot(&m, "04_usb_running");

    m = base();
    m.settings.out = OutSd16M;
    m.settings.mode = GenModeDrbg;
    m.stats.drbg_seeded = true;
    m.stats.run = RunActive;
    m.stats.out_target = 16u * 1024u * 1024u;
    m.stats.out_bytes = m.stats.out_target * 42u / 100u;
    m.out_rate = 96000;
    shot(&m, "05_sd_running");

    m = base();
    m.settings.out = OutSd1M;
    m.stats.run = RunDone;
    shot(&m, "06_sd_done");

    m = base();
    m.stats.src_state[SrcRng] = GuardFailed;
    m.stats.src_state[SrcJitter] = GuardDisabled;
    m.stats.run = RunNoEntropy;
    m.stats.pool_credit_mbits = 0;
    m.credit_rate = 0;
    shot(&m, "07_no_entropy");

    m = base();
    m.selftest = SelftestFailDrbg;
    shot(&m, "08_selftest_failed");

    printf("8 screens\n");
    return 0;
}
