/* Synthetic guest. From runtime/dos32 on Windows:
 * clang-cl /I../recomp32 dos32.c test_interrupt.c /link winmm.lib
 * On Linux: cc -I../recomp32 dos32.c test_interrupt.c -pthread -lm
 */
#include <assert.h>
#include "recomp_types.h"
#include "dos32.h"

static int seen;

static int service(int vector, dos32_regs* r) {
    if (vector != 0x60) return 0;    /* the host still handles DPMI and exit */
    assert(r->eax == 0x1234);
    seen |= r->rm ? 2 : 1;
    r->eax = 0x5678;
    r->flags |= 1;
    return 1;
}

static void video(uint32_t ax, uint32_t bx, uint32_t cx, uint32_t dx, int ok) {
    g_eax = ax; g_ebx = bx; g_ecx = cx; g_edx = dx;
    recomp_int(0x10);
    assert((uint16_t)g_eax == (ok ? 0x004f : 0x014f));
}

static void scanlines(void) {
    static uint32_t pixels[640 * 480];
    int w, h;
    video(0x4f02, 0x101, 0, 0, 1);
    video(0x4f06, 0, 1024, 0, 1);
    assert(g_ebx == 1024 && g_ecx == 1024 && g_edx == 4096);
    video(0x4f06, 0, 639, 0, 0);
    video(0x4f06, 2, 9000, 0, 0);
    video(0x4f06, 4, 640, 0, 0);
    video(0x4f06, 3, 0, 0, 1);
    assert(g_ebx == 4194304 / 480 && g_ecx == g_ebx && g_edx == 480);
    video(0x4f06, 1, 0, 0, 1);
    assert(g_ebx == 1024 && g_ecx == 1024 && g_edx == 4096);

    /* Row 64 starts at the next bank, while the visible width stays 640. */
    recomp_out8(0x3c8, 1);
    recomp_out8(0x3c9, 63); recomp_out8(0x3c9, 0); recomp_out8(0x3c9, 0);
    video(0x4f05, 0, 0, 1, 1);
    MEM8(0xa0000) = 1;
    video(0x4f05, 0, 0, 0, 1);
    assert(dos32_frame(pixels, 640, 480, &w, &h));
    assert(w == 640 && h == 480 && pixels[64 * w] == 0xff0000);

    video(0x4f02, 0x4101, 0, 0, 1);
    video(0x4f06, 1, 0, 0, 1);
    assert(g_ebx == 640 && g_ecx == 640);
    g_edi = 0x22000;
    video(0x4f01, 0, 0x101, 0, 1);
    uint32_t lfb = MEM32(0x22000 + 40);
    video(0x4f06, 2, 800, 0, 1);
    assert(g_ebx == 800 && g_ecx == 800);
    MEM8(lfb + 800) = 1;
    assert(dos32_frame(pixels, 640, 480, &w, &h) && pixels[w] == 0xff0000);
    g_eax = 3;
    recomp_int(0x10);
    video(0x4f06, 1, 0, 0, 0);
}

static void entry(void) {
    uint32_t limit;
    assert(dos32_selector_limit(g_seg_ds, &limit) && limit == UINT32_MAX);
    assert(!dos32_selector_limit(0xFFFF, &limit));
    assert(MEM16(0x44A) == 80 && MEM8(0x484) == 24);

    g_eax = 0x1234;
    recomp_int(0x60);
    assert(g_eax == 0x5678 && g_flag_cf);
    recomp_set_seg(0, g_seg_ds);
    g_edi = 0x20000;
    MEM32(g_edi + 28) = 0x1234;
    g_eax = 0x300;
    g_ebx = 0x60;
    g_ecx = 0;
    recomp_int(0x31);
    assert(!g_flag_cf && MEM32(g_edi + 28) == 0x5678);
    assert(MEM16(g_edi + 32) & 1);

    scanlines();
    g_eax = 0x4C00;
    recomp_int(0x21);
}

const recomp_dispatch_entry_t recomp_dispatch_table[] = {{0x400000, entry}};
const uint32_t recomp_dispatch_count = 1;

int main(void) {
    static const uint8_t image[4096] = {0};
    dos32_config cfg = {
        .root = ".", .cwd = "\\", .progname = "C:\\TEST.EXE", .args = "",
        .image = image, .image_base = 0x400000, .image_size = sizeof image,
        .entry = 0x400000, .stack = 0x401000, .interrupt = service
    };
    int rc = dos32_run(&cfg);
    return rc || seen != 3;
}
