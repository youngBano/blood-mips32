/*
 * Software libatomic implementation for Sony PSP (MIPS32 Allegrex).
 *
 * Allegrex has no hardware `ll`/`sc` instructions; critical sections are guarded
 * by `sceKernelCpuSuspendIntr()` / `sceKernelCpuResumeIntr()`.
 * MUST be compiled with: `-G0 -O2 -fno-builtin` so GCC/Clang never turns these
 * into self-recursive libcalls.
 */
#include <pspkernel.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define DEFINE_ATOMIC_OPS(N, T)                                                    \
    T __atomic_load_##N(const volatile void *ptr, int memorder) {                  \
        (void)memorder;                                                            \
        int intr = sceKernelCpuSuspendIntr();                                      \
        T val = *(const volatile T *)ptr;                                          \
        sceKernelCpuResumeIntr(intr);                                              \
        return val;                                                                \
    }                                                                              \
                                                                                   \
    void __atomic_store_##N(volatile void *ptr, T val, int memorder) {             \
        (void)memorder;                                                            \
        int intr = sceKernelCpuSuspendIntr();                                      \
        *(volatile T *)ptr = val;                                                  \
        sceKernelCpuResumeIntr(intr);                                              \
    }                                                                              \
                                                                                   \
    T __atomic_exchange_##N(volatile void *ptr, T val, int memorder) {             \
        (void)memorder;                                                            \
        int intr = sceKernelCpuSuspendIntr();                                      \
        T prev = *(volatile T *)ptr;                                               \
        *(volatile T *)ptr = val;                                                  \
        sceKernelCpuResumeIntr(intr);                                              \
        return prev;                                                               \
    }                                                                              \
                                                                                   \
    bool __atomic_compare_exchange_##N(                                            \
        volatile void *ptr,                                                        \
        void *expected,                                                            \
        T desired,                                                                 \
        int success_memorder,                                                      \
        int failure_memorder                                                       \
    ) {                                                                            \
        (void)success_memorder;                                                    \
        (void)failure_memorder;                                                    \
        int intr = sceKernelCpuSuspendIntr();                                      \
        T cur = *(volatile T *)ptr;                                                \
        T exp = *(T *)expected;                                                    \
        bool ok = (cur == exp);                                                    \
        if (ok) {                                                                  \
            *(volatile T *)ptr = desired;                                          \
        } else {                                                                   \
            *(T *)expected = cur;                                                  \
        }                                                                          \
        sceKernelCpuResumeIntr(intr);                                              \
        return ok;                                                                 \
    }                                                                              \
                                                                                   \
    T __atomic_fetch_add_##N(volatile void *ptr, T val, int memorder) {            \
        (void)memorder;                                                            \
        int intr = sceKernelCpuSuspendIntr();                                      \
        T prev = *(volatile T *)ptr;                                               \
        *(volatile T *)ptr = (T)(prev + val);                                      \
        sceKernelCpuResumeIntr(intr);                                              \
        return prev;                                                               \
    }                                                                              \
                                                                                   \
    T __atomic_fetch_sub_##N(volatile void *ptr, T val, int memorder) {            \
        (void)memorder;                                                            \
        int intr = sceKernelCpuSuspendIntr();                                      \
        T prev = *(volatile T *)ptr;                                               \
        *(volatile T *)ptr = (T)(prev - val);                                      \
        sceKernelCpuResumeIntr(intr);                                              \
        return prev;                                                               \
    }                                                                              \
                                                                                   \
    T __atomic_fetch_and_##N(volatile void *ptr, T val, int memorder) {            \
        (void)memorder;                                                            \
        int intr = sceKernelCpuSuspendIntr();                                      \
        T prev = *(volatile T *)ptr;                                               \
        *(volatile T *)ptr = (T)(prev & val);                                      \
        sceKernelCpuResumeIntr(intr);                                              \
        return prev;                                                               \
    }                                                                              \
                                                                                   \
    T __atomic_fetch_or_##N(volatile void *ptr, T val, int memorder) {             \
        (void)memorder;                                                            \
        int intr = sceKernelCpuSuspendIntr();                                      \
        T prev = *(volatile T *)ptr;                                               \
        *(volatile T *)ptr = (T)(prev | val);                                      \
        sceKernelCpuResumeIntr(intr);                                              \
        return prev;                                                               \
    }                                                                              \
                                                                                   \
    T __atomic_fetch_xor_##N(volatile void *ptr, T val, int memorder) {            \
        (void)memorder;                                                            \
        int intr = sceKernelCpuSuspendIntr();                                      \
        T prev = *(volatile T *)ptr;                                               \
        *(volatile T *)ptr = (T)(prev ^ val);                                      \
        sceKernelCpuResumeIntr(intr);                                              \
        return prev;                                                               \
    }

DEFINE_ATOMIC_OPS(1, uint8_t)
DEFINE_ATOMIC_OPS(2, uint16_t)
DEFINE_ATOMIC_OPS(4, uint32_t)
DEFINE_ATOMIC_OPS(8, uint64_t)

bool __atomic_is_lock_free(size_t size, const volatile void *ptr) {
    (void)size;
    (void)ptr;
    return false;
}
