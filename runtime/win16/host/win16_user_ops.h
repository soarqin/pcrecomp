/* Win16 PASCAL arguments. The backend supplies the CPU, rectangle and
 * handle adapters. Read all sources before writing an aliased destination. */
#ifndef RECOMP_WIN16_USER_OPS_H
#define RECOMP_WIN16_USER_OPS_H

static void win16_union_rect(CPU *cpu) {
    uint16_t as = b_a16(cpu, 6), bs = b_a16(cpu, 2), ds = b_a16(cpu, 10);
    cpu->ax = 0;
    if (as && bs && ds) {
        RECT a, b, result;
        b_rect_read(cpu, as, b_a16(cpu, 4), &a);
        b_rect_read(cpu, bs, b_a16(cpu, 0), &b);
        cpu->ax = (uint16_t)UnionRect(&result, &a, &b);
        b_rect_write(cpu, ds, b_a16(cpu, 8), &result);
    }
    b_ret(cpu, 12);
}

static void win16_scroll_window(CPU *cpu) {
    HWND h = get_hwnd(b_a16(cpu, 12));
    uint16_t rs = b_a16(cpu, 6), cs = b_a16(cpu, 2);
    cpu->ax = 0;
    if (h) {
        RECT scroll, clip;
        if (rs) b_rect_read(cpu, rs, b_a16(cpu, 4), &scroll);
        if (cs) b_rect_read(cpu, cs, b_a16(cpu, 0), &clip);
        cpu->ax = (uint16_t)ScrollWindow(h, (int16_t)b_a16(cpu, 10), (int16_t)b_a16(cpu, 8),
                                         rs ? &scroll : NULL, cs ? &clip : NULL);
    }
    b_ret(cpu, 14);
}

static void win16_release_dc(CPU *cpu) {
    uint16_t id = b_a16(cpu, 0), window = b_a16(cpu, 2);
    HWND h = get_hwnd(window);
    HDC dc = get_hdc(id);
    /* GetDC(NULL) can redirect to a host window. Remember it per DC.
     * An unknown nonzero guest window
     * must never be interpreted as the desktop. */
    cpu->ax = 0;
    if (dc && (!window || h)) {
        if (!window) h = g_dc_owner[id];
        cpu->ax = (uint16_t)ReleaseDC(h, dc);
        free_hdc(id);
    }
    b_ret(cpu, 4);
}

#endif
