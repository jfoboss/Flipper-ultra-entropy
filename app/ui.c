/* Screen drawing. No firmware dependencies beyond the Canvas API, so the
 * screen emulator in tests/emu renders it on a PC.
 * SPDX-License-Identifier: MIT */
#include "app_types.h"

#include <gui/canvas.h>
#include <stdio.h>

static const char* const out_names[OutCount] = {"USB stream", "SD 1 MB", "SD 16 MB", "SD 128 MB"};
static const uint32_t out_sd_mb[OutCount] = {0, 1, 16, 128};

uint32_t out_choice_sd_mb(OutChoice out) {
    return out < OutCount ? out_sd_mb[out] : 0;
}

const char* out_choice_name(OutChoice out) {
    return out < OutCount ? out_names[out] : "?";
}

static void fmt_bytes(char* buf, size_t len, uint64_t b) {
    if(b < 1024u) {
        snprintf(buf, len, "%luB", (unsigned long)b);
    } else if(b < 1024u * 1024u) {
        snprintf(buf, len, "%luK", (unsigned long)(b / 1024u));
    } else {
        uint64_t tenths = b * 10u / (1024u * 1024u);
        snprintf(buf, len, "%lu.%luM", (unsigned long)(tenths / 10u), (unsigned long)(tenths % 10u));
    }
}

static void fmt_rate(char* buf, size_t len, uint32_t per_s, const char* unit) {
    if(per_s < 10000u) {
        snprintf(buf, len, "%lu%s/s", (unsigned long)per_s, unit);
    } else {
        snprintf(buf, len, "%luk%s/s", (unsigned long)(per_s / 1000u), unit);
    }
}

static void draw_selftest_failure(Canvas* canvas, SelftestResult r) {
    canvas_set_font(canvas, FontPrimary);
    canvas_draw_str_aligned(canvas, 64, 12, AlignCenter, AlignBottom, "SELF-TEST FAILED");
    canvas_set_font(canvas, FontSecondary);
    canvas_draw_str_aligned(canvas, 64, 26, AlignCenter, AlignBottom, "Known-answer test:");
    canvas_draw_str_aligned(canvas, 64, 35, AlignCenter, AlignBottom, selftest_name(r));
    canvas_draw_str_aligned(canvas, 64, 48, AlignCenter, AlignBottom, "Output is disabled.");
    canvas_draw_str_aligned(canvas, 64, 61, AlignCenter, AlignBottom, "Back: exit");
}

static const char* run_text(RunState run) {
    switch(run) {
    case RunIdle:
        return "OK: start";
    case RunUsbWaitHost:
        return "USB: open the port";
    case RunUsbBlocked:
        return "USB: host paused";
    case RunActive:
        return NULL; /* drawn with numbers */
    case RunNoEntropy:
        return "Waiting for entropy";
    case RunDone:
        return "Done. OK: again";
    case RunError:
        return "SD error";
    }
    return "";
}

void ui_draw(Canvas* canvas, const UiModel* m) {
    canvas_clear(canvas);
    if(m->selftest != SelftestOk) {
        draw_selftest_failure(canvas, m->selftest);
        return;
    }

    const Stats st = m->stats;
    const Settings set = m->settings;
    const uint8_t row = m->row;
    const uint32_t out_rate = m->out_rate;
    const uint32_t credit_rate = m->credit_rate;

    const bool running = st.run != RunIdle && st.run != RunDone && st.run != RunError;
    char line[64], a[24], b[24];

    canvas_set_font(canvas, FontPrimary);
    canvas_draw_str(canvas, 0, 8, "ULTRA ENTROPY");
    canvas_set_font(canvas, FontSecondary);
    canvas_draw_str_aligned(canvas, 127, 8, AlignRight, AlignBottom, running ? "RUN" : "IDLE");
    canvas_draw_line(canvas, 0, 10, 127, 10);

    /* Sources */
    fmt_rate(a, sizeof(a), credit_rate, "b");
    snprintf(line, sizeof(line), "RNG     %s", guard_state_name(st.src_state[SrcRng]));
    canvas_draw_str(canvas, 0, 18, line);
    canvas_draw_str_aligned(canvas, 127, 18, AlignRight, AlignBottom, a);
    snprintf(line, sizeof(line), "JITTER  %s", guard_state_name(st.src_state[SrcJitter]));
    canvas_draw_str(canvas, 0, 26, line);
    canvas_draw_str_aligned(canvas, 127, 26, AlignRight, AlignBottom, "mix");

    /* Pool */
    snprintf(
        line,
        sizeof(line),
        "Pool %lu/%lub",
        (unsigned long)(st.pool_credit_mbits / 1000u),
        (unsigned long)(POOL_BLOCK_MBITS / 1000u));
    canvas_draw_str(canvas, 0, 34, line);
    if(set.mode == GenModeDrbg) {
        canvas_draw_str_aligned(
            canvas, 127, 34, AlignRight, AlignBottom, st.drbg_seeded ? "seeded" : "unseeded");
    }

    /* Settings rows: boxes at y 36..44 and 45..53 */
    const char* rows[2][2] = {
        {"Out", out_choice_name((OutChoice)set.out)},
        {"Mode", set.mode == GenModeTrng ? "TRNG" : "DRBG"},
    };
    for(uint8_t i = 0; i < 2; i++) {
        const int y = 43 + 9 * i;
        if(i == row && !running) {
            canvas_draw_box(canvas, 0, y - 8, 128, 9);
            canvas_set_color(canvas, ColorWhite);
        }
        canvas_draw_str(canvas, 2, y, rows[i][0]);
        snprintf(line, sizeof(line), running ? "%s" : "< %s >", rows[i][1]);
        canvas_draw_str_aligned(canvas, 126, y, AlignRight, AlignBottom, line);
        canvas_set_color(canvas, ColorBlack);
    }

    /* Status */
    const char* text = run_text(st.run);
    if(text) {
        canvas_draw_str(canvas, 0, 62, text);
    } else {
        fmt_bytes(a, sizeof(a), st.out_bytes);
        fmt_rate(b, sizeof(b), out_rate, "B");
        if(st.out_target) {
            unsigned pct = (unsigned)(st.out_bytes * 100u / st.out_target);
            snprintf(line, sizeof(line), "SD %u%% %s", pct, b);
        } else {
            snprintf(line, sizeof(line), "USB %s %s", a, b);
        }
        canvas_draw_str(canvas, 0, 62, line);
    }
}
