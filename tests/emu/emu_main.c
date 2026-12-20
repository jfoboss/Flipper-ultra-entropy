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
    m.settings.radio = Radio433;
    m.settings.dump_src = SrcSubGhz;
    m.settings.geiger = GeigerAuto;
    m.settings.clicks = 1;
    m.stats.geiger = GeigerNoBoard;
    m.settings.esp = BoardAuto;
    m.settings.esp_noise = EspModeWifi;
    m.stats.esp.state = LinkNoBoard;
    for(int i = 0; i < SrcCount; i++) {
        m.stats.src_state[i] = GuardOk;
        m.stats.src_active[i] = i != SrcIr && i != SrcGeiger && i != SrcEspRng && i != SrcEspWifi;
    }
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
    m.stats.src_state[SrcAdc] = GuardStartup;
    m.stats.run = RunNoEntropy;
    m.stats.pool_credit_mbits = 0;
    m.credit_rate = 0;
    shot(&m, "07_no_entropy");

    m = base();
    m.selftest = SelftestFailDrbg;
    shot(&m, "08_selftest_failed");

    m = base();
    m.settings.out = OutRaw;
    m.settings.dump_src = SrcSubGhz;
    m.row = RowMode;
    shot(&m, "09_raw_dump_idle");

    m = base();
    m.settings.out = OutRaw;
    m.stats.out = OutRaw;
    m.settings.dump_src = SrcRssi;
    m.stats.dump_src = SrcRssi;
    m.stats.run = RunActive;
    m.stats.out_target = 1000000u;
    m.stats.out_bytes = 270000u;
    m.out_rate = 980;
    shot(&m, "10_raw_dump_running");

    m = base();
    m.settings.ir = 1;
    m.row = RowIr;
    m.stats.src_active[SrcSubGhz] = false;
    m.stats.src_active[SrcIr] = true;
    m.stats.src_state[SrcIr] = GuardStartup;
    m.stats.run = RunActive;
    m.stats.out_bytes = 5u * 1024u * 1024u;
    m.out_rate = 160000;
    shot(&m, "11_ir_mode_running");

    m = base();
    m.settings.radio = RadioOff;
    m.row = RowRadio;
    m.stats.src_active[SrcSubGhz] = false;
    m.stats.src_active[SrcRssi] = false;
    shot(&m, "12_radio_off");

    m = base();
    m.settings.out = OutRaw;
    m.settings.dump_src = SrcIr;
    m.stats.out = OutRaw;
    m.stats.dump_src = SrcIr;
    m.stats.run = RunActive;
    m.stats.out_target = 1000000u;
    m.row = RowIr;
    shot(&m, "13_raw_dump_ir_off");

    m = base();
    m.row = RowGeiger;
    m.stats.geiger = GeigerConnected;
    m.stats.src_active[SrcGeiger] = true;
    m.stats.src_state[SrcGeiger] = GuardStartup;
    m.stats.geiger_pulses = 342;
    m.stats.geiger_cpm = 19;
    shot(&m, "14_geiger_connected");

    m = base();
    m.row = RowGeiger;
    shot(&m, "15_geiger_no_board");

    m = base();
    m.row = RowClicks;
    m.stats.geiger = GeigerSearching;
    shot(&m, "16_geiger_searching");

    m = base();
    m.stats.geiger = GeigerLost;
    m.stats.src_active[SrcGeiger] = true;
    m.stats.src_state[SrcGeiger] = GuardOk;
    m.stats.run = RunActive;
    m.stats.out_bytes = 77u * 1024u * 1024u;
    m.out_rate = 187000;
    m.row = RowGeiger;
    shot(&m, "17_geiger_lost_running");

    m = base();
    m.row = RowWifi;
    m.stats.esp.state = LinkConnected;
    m.stats.esp.status.noise = EspNoiseWifi;
    m.stats.esp.rng_frames = 1503;
    m.stats.esp.rng_gated = 1502;
    m.stats.src_active[SrcEspRng] = true;
    m.stats.src_active[SrcEspWifi] = true;
    m.stats.src_state[SrcEspWifi] = GuardStartup;
    shot(&m, "18_wifi_board_connected");

    m = base();
    m.row = RowWifiNoise;
    m.settings.esp_noise = EspModeAdc;
    m.stats.esp.state = LinkConnected;
    m.stats.esp.status.noise = EspNoiseAdc;
    m.stats.esp.rng_frames = 88;
    m.stats.esp.rng_gated = 87;
    m.stats.src_active[SrcEspRng] = true;
    shot(&m, "19_wifi_board_adc");

    m = base();
    m.row = RowWifi;
    shot(&m, "20_wifi_no_board");

    m = base();
    m.row = RowWifi;
    m.stats.esp.state = LinkProbing;
    m.stats.geiger = GeigerSearching;
    m.stats.src_state[SrcRng] = GuardStartup;
    m.stats.pool_credit_mbits = 0;
    m.credit_rate = 0;
    shot(&m, "21_start_searching");


    m = base();
    m.settings.out = OutKey;
    m.stats.out = OutKey;
    shot(&m, "22_key_idle");

    m.stats.run = RunResult;
    m.settings.key_fmt = KeyHex256;
    strcpy(m.stats.result, "3f9a0c55e12b7d4419c8a0f2b6e3d71c5a08e94b2f61d3c7a9e04b15c82f6d0e");
    m.stats.result_decibits = 2560;
    shot(&m, "23_key_hex");

    m = base();
    m.settings.out = OutPassword;
    m.stats.out = OutPassword;
    m.stats.run = RunResult;
    m.settings.pw_len = 1;
    strcpy(m.stats.result, "q7#Lw!t2R{e9^Vx@");
    m.stats.result_decibits = 1049;
    shot(&m, "24_password");

    m = base();
    m.settings.out = OutDiceware;
    m.stats.out = OutDiceware;
    m.stats.run = RunResult;
    m.settings.dw_words = 2;
    strcpy(m.stats.result, "untidy glacier tamale overhand pebble mustiness");
    m.stats.result_decibits = 775;
    shot(&m, "25_diceware");

    m = base();
    m.settings.out = OutDice;
    m.stats.out = OutDice;
    m.stats.run = RunResult;
    m.settings.die = 6;
    strcpy(m.stats.result, "17");
    m.stats.result_decibits = 43;
    shot(&m, "26_dice_d20");

    m = base();
    m.settings.out = OutYesNo;
    m.stats.out = OutYesNo;
    m.stats.run = RunResult;
    strcpy(m.stats.result, "YES");
    m.stats.result_decibits = 10;
    shot(&m, "27_yes_no");

    m = base();
    m.settings.out = OutDiceware;
    m.stats.out = OutDiceware;
    m.stats.run = RunError;
    strcpy(m.stats.result, RESULT_ERR_NO_LIST);
    shot(&m, "28_no_word_list");

    m = base();
    m.settings.out = OutGamma;
    m.settings.gamma_keys = 1;
    m.row = RowMode;
    shot(&m, "29_gamma_idle");

    m = base();
    m.settings.out = OutGamma;
    m.settings.gamma_keys = 4;
    m.stats.out = OutGamma;
    m.stats.run = RunActive;
    m.stats.out_target = 2000u * 36u;
    m.stats.out_bytes = 740u * 36u;
    m.out_rate = 5400;
    strcpy(m.stats.file_name, "gamma_1a2b3c4d");
    shot(&m, "30_gamma_running");

    m = base();
    m.settings.out = OutGamma;
    m.stats.out = OutGamma;
    m.stats.run = RunDone;
    strcpy(m.stats.file_name, "gamma_1a2b3c4d");
    shot(&m, "31_gamma_done");

    printf("31 screens\n");
    return 0;
}
