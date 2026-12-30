/* Win16 logical palettes have their own small handle range. Native GDI
 * allocations must skip it even when the corresponding slot is free. */
#ifndef RECOMP_GUEST_PALETTE_H
#define RECOMP_GUEST_PALETTE_H

#include <stdint.h>
#include <string.h>

#define GUEST_PAL_FIRST 0x0E01
#define GUEST_PAL_COUNT 16

typedef struct {
    uint16_t h, count;
    uint8_t rgbq[256 * 4];
} GuestPalette;

static inline int guest_palette_handle(unsigned h) {
    return h >= GUEST_PAL_FIRST && h < GUEST_PAL_FIRST + GUEST_PAL_COUNT;
}

static inline GuestPalette *guest_palette_find(GuestPalette *table, uint16_t h) {
    if (!guest_palette_handle(h)) return NULL;
    GuestPalette *p = &table[h - GUEST_PAL_FIRST];
    return p->h == h ? p : NULL;
}

static inline GuestPalette *guest_palette_new(GuestPalette *table, unsigned count) {
    if (!count || count > 256) return NULL;
    for (unsigned i = 0; i < GUEST_PAL_COUNT; i++) {
        GuestPalette *p = &table[i];
        if (p->h) continue;
        memset(p, 0, sizeof *p);
        p->h = (uint16_t)(GUEST_PAL_FIRST + i);
        p->count = (uint16_t)count;
        return p;
    }
    return NULL;
}

static inline int guest_palette_free(GuestPalette *table, uint16_t h) {
    GuestPalette *p = guest_palette_find(table, h);
    if (!p) return 0;
    p->h = 0;
    return 1;
}

/* Compare a COLORREF against BGR quads. Padding beyond palNumEntries is
 * not a colour and a tie goes to the first matching entry. */
static inline uint16_t guest_palette_nearest(const GuestPalette *p, uint32_t color) {
    unsigned best = UINT32_MAX;
    uint16_t result = UINT16_MAX;
    if (!p || !p->h) return result;
    for (uint16_t i = 0; i < p->count; i++) {
        const uint8_t *q = &p->rgbq[4 * i];
        int r = (int)(color & 255) - q[2];
        int g = (int)((color >> 8) & 255) - q[1];
        int b = (int)((color >> 16) & 255) - q[0];
        unsigned distance = (unsigned)(r * r + g * g + b * b);
        if (distance < best) { best = distance; result = i; }
    }
    return result;
}

#endif
