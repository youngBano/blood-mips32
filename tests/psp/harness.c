/*
 * PSP runtime test harness for Blood (`mipsel-sony-psp`).
 *
 * Compiled once per test run by `tools/test_psp.py` via:
 *   psp-gcc -O2 -G0 -c tests/psp/harness.c -o harness.o
 */
#include <pspkernel.h>
#include <stdint.h>
#include <stdio.h>

PSP_MODULE_INFO("BLOOD_TEST", 0, 1, 0);
PSP_MAIN_THREAD_ATTR(THREAD_ATTR_USER | THREAD_ATTR_VFPU);

extern int32_t blood_test_main(void);
extern int32_t psp_call_with_canary(int32_t (*fn)(void), uint32_t *fail_mask);

/* Mutable global cell in `.data` for cross-object relocation tests. */
static int32_t g_psp_test_cell = 100;

void psp_test_log_i32(int32_t tag, int32_t val) {
    printf("LOG %ld %ld\n", (long)tag, (long)val);
    fflush(stdout);
}

/* Implemented in O32 assembly in canary.S so 5th/6th stack args at 16($sp)/20($sp) are verified. */
extern int32_t psp_test_sum6(int32_t a, int32_t b, int32_t c, int32_t d, int32_t e, int32_t f);

/* Called via the O32->EABI32 trampoline `psp_test_f64_mul_add` in canary.S. */
double psp_test_f64_mul_add_eabi(double a, double b, double c) {
    return a * b + c;
}

int32_t psp_test_cell_add(int32_t delta) {
    g_psp_test_cell += delta;
    return g_psp_test_cell;
}

int main(void) {
    uint32_t fail_mask = 0;
    int32_t rc = psp_call_with_canary(blood_test_main, &fail_mask);
    if (fail_mask != 0u) {
        printf("CANARY_FAIL:0x%08lx\n", (unsigned long)fail_mask);
        fflush(stdout);
    }
    printf("BLOOD_EXIT:%ld\n", (long)rc);
    fflush(stdout);
    sceKernelExitGame();
    return 0;
}
