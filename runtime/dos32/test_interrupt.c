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
