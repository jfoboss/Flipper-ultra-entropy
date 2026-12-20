/* Canvas API on top of the firmware's u8g2 (from Atomic Oracle).
 * SPDX-License-Identifier: MIT */
#include <gui/canvas.h>
#include <stdlib.h>
#include <u8g2.h>

struct Canvas {
    u8g2_t fb;
};

static uint8_t emu_buf[128 * 64 / 8];
static const u8x8_display_info_t emu_info = {
    .tile_width = 16, .tile_height = 8, .pixel_width = 128, .pixel_height = 64};

static uint8_t emu_display_cb(u8x8_t* u8x8, uint8_t msg, uint8_t arg_int, void* arg_ptr) {
    (void)arg_int;
    (void)arg_ptr;
    if(msg == U8X8_MSG_DISPLAY_SETUP_MEMORY) u8x8_d_helper_display_setup_memory(u8x8, &emu_info);
    return 1;
}
static uint8_t emu_noop_cb(u8x8_t* u8x8, uint8_t msg, uint8_t arg_int, void* arg_ptr) {
    (void)u8x8; (void)msg; (void)arg_int; (void)arg_ptr;
    return 1;
}

Canvas* emu_canvas_alloc(void) {
    Canvas* c = calloc(1, sizeof(Canvas));
    u8g2_SetupDisplay(&c->fb, emu_display_cb, emu_noop_cb, emu_noop_cb, emu_noop_cb);
    u8g2_SetupBuffer(&c->fb, emu_buf, 8, u8g2_ll_hvline_vertical_top_lsb, U8G2_R0);
    return c;
}

int emu_canvas_pixel(Canvas* c, int x, int y) {
    (void)c;
    return (emu_buf[(y / 8) * 128 + x] >> (y % 8)) & 1;
}

/* Same behaviour as applications/services/gui/canvas.c in the firmware */
void canvas_clear(Canvas* c) { u8g2_ClearBuffer(&c->fb); }
void canvas_set_color(Canvas* c, Color color) { u8g2_SetDrawColor(&c->fb, color); }
void canvas_set_font(Canvas* c, Font font) {
    u8g2_SetFontMode(&c->fb, 1);
    if(font == FontPrimary) u8g2_SetFont(&c->fb, u8g2_font_helvB08_tr);
    else if(font == FontSecondary) u8g2_SetFont(&c->fb, u8g2_font_haxrcorp4089_tr);
    else if(font == FontKeyboard) u8g2_SetFont(&c->fb, u8g2_font_profont11_mr);
    else u8g2_SetFont(&c->fb, u8g2_font_profont22_tn);
}
void canvas_draw_str(Canvas* c, int32_t x, int32_t y, const char* s) {
    if(s) u8g2_DrawUTF8(&c->fb, x, y, s);
}
void canvas_draw_str_aligned(Canvas* c, int32_t x, int32_t y, Align h, Align v, const char* s) {
    if(!s) return;
    if(h == AlignRight) x -= u8g2_GetUTF8Width(&c->fb, s);
    if(h == AlignCenter) x -= u8g2_GetUTF8Width(&c->fb, s) / 2;
    if(v == AlignTop) y += u8g2_GetAscent(&c->fb);
    if(v == AlignCenter) y += u8g2_GetAscent(&c->fb) / 2;
    u8g2_DrawUTF8(&c->fb, x, y, s);
}
uint16_t canvas_string_width(Canvas* c, const char* s) { return s ? u8g2_GetUTF8Width(&c->fb, s) : 0; }
void canvas_draw_dot(Canvas* c, int32_t x, int32_t y) { u8g2_DrawPixel(&c->fb, x, y); }
void canvas_draw_box(Canvas* c, int32_t x, int32_t y, size_t w, size_t h) { u8g2_DrawBox(&c->fb, x, y, w, h); }
void canvas_draw_frame(Canvas* c, int32_t x, int32_t y, size_t w, size_t h) { u8g2_DrawFrame(&c->fb, x, y, w, h); }
void canvas_draw_rframe(Canvas* c, int32_t x, int32_t y, size_t w, size_t h, size_t r) { u8g2_DrawRFrame(&c->fb, x, y, w, h, r); }
void canvas_draw_rbox(Canvas* c, int32_t x, int32_t y, size_t w, size_t h, size_t r) { u8g2_DrawRBox(&c->fb, x, y, w, h, r); }
void canvas_draw_line(Canvas* c, int32_t x1, int32_t y1, int32_t x2, int32_t y2) { u8g2_DrawLine(&c->fb, x1, y1, x2, y2); }
void canvas_draw_circle(Canvas* c, int32_t x, int32_t y, size_t r) { u8g2_DrawCircle(&c->fb, x, y, r, U8G2_DRAW_ALL); }
void canvas_draw_disc(Canvas* c, int32_t x, int32_t y, size_t r) { u8g2_DrawDisc(&c->fb, x, y, r, U8G2_DRAW_ALL); }
