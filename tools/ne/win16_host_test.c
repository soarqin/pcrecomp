/* Game-free Win16 host regression. From the project root on Windows:
 * zig cc -std=c11 -Wall -Wextra -Werror tools/ne/win16_host_test.c -luser32 -o host-test.exe
 * Run host-test.exe with assertions enabled. No desktop windows are created. */
#include <assert.h>
#include <stdio.h>
#include <windows.h>
#include "../../runtime/win16/host/guest_palette.h"

static void palettes(void) {
    GuestPalette table[GUEST_PAL_COUNT] = {0};
    assert(!guest_palette_handle(GUEST_PAL_FIRST - 1));
    assert(!guest_palette_handle(GUEST_PAL_FIRST + GUEST_PAL_COUNT));
    assert(!guest_palette_new(table, 0));
    assert(!guest_palette_new(table, 257));
    assert(!guest_palette_free(table, 0));
    assert(!guest_palette_find(table, 0));
    assert(guest_palette_nearest(NULL, 0) == UINT16_MAX);
    for (int i = 0; i < GUEST_PAL_COUNT; i++) {
        GuestPalette *p = guest_palette_new(table, 2);
        assert(p == &table[i] && p->h == GUEST_PAL_FIRST + i);
        p->rgbq[2] = 255;     /* red */
        p->rgbq[4] = 255;     /* blue */
        assert(guest_palette_nearest(p, RGB(244, 0, 1)) == 0);
        assert(guest_palette_nearest(p, RGB(0, 0, 253)) == 1);
        assert(guest_palette_nearest(p, 0) == 0);  /* tie, no padded entries */
    }
    assert(!guest_palette_new(table, 1));
    const uint16_t middle = table[7].h;
    for (int i = 0; i < 1024; i++) {
        assert(guest_palette_free(table, middle));
        assert(!guest_palette_free(table, middle));
        assert(!guest_palette_find(table, middle));
        assert(guest_palette_nearest(&table[7], 0) == UINT16_MAX);
        GuestPalette *p = guest_palette_new(table, 256);
        assert(p == &table[7] && p->h == middle && !p->rgbq[2] && !p->rgbq[1020]);
        p->rgbq[1020] = 255;
        assert(guest_palette_nearest(p, RGB(0, 0, 255)) == 255);
        assert(guest_palette_nearest(&table[6], RGB(0, 0, 255)) == 1);
        assert(guest_palette_nearest(&table[8], RGB(0, 0, 255)) == 1);
        assert(!guest_palette_new(table, 2));
    }
}

/* Exercise the same PASCAL adapters as the host, with checked guest memory
 * and handle slots. UnionRect itself is the native Windows function. */
typedef struct {
    uint16_t args[7], ax, purge;
    RECT rects[3];
} CPU;

static uint16_t b_a16(CPU *c, unsigned off) {
    assert(!(off & 1) && off < sizeof c->args);
    return c->args[off / 2];
}
static void b_ret(CPU *c, uint16_t bytes) { c->purge = bytes; }
static RECT *rect(CPU *c, uint16_t s, uint16_t o) {
    assert(s == 42 && !(o & 7) && o < 24);
    return &c->rects[o / 8];
}
static void b_rect_read(CPU *c, uint16_t s, uint16_t o, RECT *r) { *r = *rect(c, s, o); }
static void b_rect_write(CPU *c, uint16_t s, uint16_t o, const RECT *r) { *rect(c, s, o) = *r; }

static HWND g_dc_owner[2], released;
static int frees, scrolls, expected;
static HWND get_hwnd(uint16_t g) { return g == 7 ? (HWND)(uintptr_t)7 : NULL; }
static HDC get_hdc(uint16_t g) { return g == 1 ? (HDC)(uintptr_t)1 : NULL; }
static void free_hdc(uint16_t g) { assert(g == 1); frees++; }
static int fake_release(HWND h, HDC dc) {
    assert(dc == get_hdc(1));
    released = h;
    return 1;
}
static BOOL fake_scroll(HWND h, int x, int y, const RECT *area, const RECT *clip) {
    assert(h == get_hwnd(7) && x == -5 && y == 12);
    assert(!!area == !!(expected & 1) && !!clip == !!(expected & 2));
    if (area) assert(area->left == -3);
    if (clip) assert(clip->top == -2);
    scrolls++;
    return TRUE;
}

#define ReleaseDC fake_release
#define ScrollWindow fake_scroll
#include "../../runtime/win16/host/win16_user_ops.h"
#undef ReleaseDC
#undef ScrollWindow

static void windows(void) {
    CPU c = {.args = {8,42,0,42,0,42}, .rects = {{-3,1,4,8},{2,-2,5,6}}};
    win16_union_rect(&c);  /* destination aliases source 1 */
    RECT result = {-3,-2,5,8};
    assert(c.ax && c.purge == 12 && EqualRect(&result, &c.rects[0]));
    for (int i = 1; i < 6; i += 2) {
        c.args[i] = 0;
        win16_union_rect(&c);
        assert(!c.ax && c.purge == 12 && EqualRect(&result, &c.rects[0]));
        c.args[i] = 42;
    }
    c.args[5] = (uint16_t)-5;
    c.args[4] = 12;
    c.args[6] = 7;
    for (expected = 0; expected < 4; expected++) {
        c.args[3] = (expected & 1) ? 42 : 0;
        c.args[1] = (expected & 2) ? 42 : 0;
        win16_scroll_window(&c);
        assert(c.ax && c.purge == 14);
    }
    c.args[6] = 8;
    win16_scroll_window(&c);
    assert(!c.ax && c.purge == 14 && scrolls == 4);
    c = (CPU){.args = {0,42,8,42,16,42}, .rects = {{0},{0},{1,2,3,4}}};
    win16_union_rect(&c);
    assert(!c.ax && c.purge == 12 && IsRectEmpty(&c.rects[2]));

    c = (CPU){.args = {1,0}};
    win16_release_dc(&c);
    assert(c.ax == 1 && c.purge == 4 && !released && frees == 1);
    g_dc_owner[1] = get_hwnd(7);
    win16_release_dc(&c);
    assert(c.ax && released == get_hwnd(7) && frees == 2);
    c.args[1] = 9;
    win16_release_dc(&c);
    assert(!c.ax && frees == 2);
    c.args[0] = 65535;
    c.args[1] = 7;
    win16_release_dc(&c);
    assert(!c.ax && frees == 2);
    c.args[0] = 1;
    win16_release_dc(&c);
    assert(c.ax && released == get_hwnd(7) && frees == 3);
}

int main(void) {
    palettes();
    windows();
    puts("Win16 palette, rectangle, scroll and DC checks passed");
    return 0;
}
