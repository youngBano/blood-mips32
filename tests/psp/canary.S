/*
 * O32 callee-saved register & stack-pointer canary trampoline for Sony PSP (Allegrex).
 *
 * int32_t psp_call_with_canary(int32_t (*fn)(void), uint32_t *fail_mask);
 *
 * Frame layout (112 bytes, 8-byte aligned):
 *   0($sp) .. 15($sp) : 16-byte O32 argument home area
 *  16($sp)            : stashed fail_mask pointer ($a1)
 *  20($sp)            : stashed pre-call $sp
 *  24($sp) .. 63($sp) : caller's $s0-$s7, $fp, $ra (10 * 4 = 40 bytes)
 *  64($sp) .. 107($sp): caller's $f20-$f30 single-precision FPRs (11 * 4 = 44 bytes)
 * 108($sp) .. 111($sp): 4-byte alignment padding
 *
 * fail_mask bits:
 *   bit  0     : $sp mismatch
 *   bits 1..8  : $s0..$s7 clobbered
 *   bit  9     : $fp clobbered
 *   bits 10..20: $f20..$f30 clobbered
 */
    .text
    .set noreorder
    .set noat
    .globl psp_call_with_canary
    .ent psp_call_with_canary

.macro LOAD_CONST32 reg, hi, lo
    lui   \reg, \hi
    ori   \reg, \reg, \lo
.endm

.macro CHECK_GPR reg, hi, lo, bit
    LOAD_CONST32 $t1, \hi, \lo
    beq   \reg, $t1, 1f
    nop
    ori   $t0, $t0, \bit
1:
.endm

.macro CHECK_FPR fpr, hi, lo, bit_hi, bit_lo
    mfc1  $t2, \fpr
    LOAD_CONST32 $t1, \hi, \lo
    beq   $t2, $t1, 1f
    nop
    LOAD_CONST32 $t3, \bit_hi, \bit_lo
    or    $t0, $t0, $t3
1:
.endm

psp_call_with_canary:
    addiu $sp, $sp, -112

    /* Save caller's GPRs ($s0-$s7, $fp, $ra). */
    sw    $a1,  16($sp)
    sw    $sp,  20($sp)
    sw    $s0,  24($sp)
    sw    $s1,  28($sp)
    sw    $s2,  32($sp)
    sw    $s3,  36($sp)
    sw    $s4,  40($sp)
    sw    $s5,  44($sp)
    sw    $s6,  48($sp)
    sw    $s7,  52($sp)
    sw    $fp,  56($sp)
    sw    $ra,  60($sp)

    /* Save caller's single-precision COP1 FPRs ($f20-$f30) via swc1 (NO sdc1!). */
    swc1  $f20, 64($sp)
    swc1  $f21, 68($sp)
    swc1  $f22, 72($sp)
    swc1  $f23, 76($sp)
    swc1  $f24, 80($sp)
    swc1  $f25, 84($sp)
    swc1  $f26, 88($sp)
    swc1  $f27, 92($sp)
    swc1  $f28, 96($sp)
    swc1  $f29, 100($sp)
    swc1  $f30, 104($sp)

    /* Load distinct magic canary constants into $s0-$s7 and $fp. */
    LOAD_CONST32 $s0, 0xCAFE, 0x0000
    LOAD_CONST32 $s1, 0xCAFE, 0x1111
    LOAD_CONST32 $s2, 0xCAFE, 0x2222
    LOAD_CONST32 $s3, 0xCAFE, 0x3333
    LOAD_CONST32 $s4, 0xCAFE, 0x4444
    LOAD_CONST32 $s5, 0xCAFE, 0x5555
    LOAD_CONST32 $s6, 0xCAFE, 0x6666
    LOAD_CONST32 $s7, 0xCAFE, 0x7777
    LOAD_CONST32 $fp, 0xCAFE, 0x8888

    /* Load distinct magic bit patterns into single-precision $f20-$f30 via mtc1. */
    LOAD_CONST32 $t0, 0x3F80, 0x0020
    mtc1  $t0, $f20
    LOAD_CONST32 $t0, 0x3F80, 0x0021
    mtc1  $t0, $f21
    LOAD_CONST32 $t0, 0x3F80, 0x0022
    mtc1  $t0, $f22
    LOAD_CONST32 $t0, 0x3F80, 0x0023
    mtc1  $t0, $f23
    LOAD_CONST32 $t0, 0x3F80, 0x0024
    mtc1  $t0, $f24
    LOAD_CONST32 $t0, 0x3F80, 0x0025
    mtc1  $t0, $f25
    LOAD_CONST32 $t0, 0x3F80, 0x0026
    mtc1  $t0, $f26
    LOAD_CONST32 $t0, 0x3F80, 0x0027
    mtc1  $t0, $f27
    LOAD_CONST32 $t0, 0x3F80, 0x0028
    mtc1  $t0, $f28
    LOAD_CONST32 $t0, 0x3F80, 0x0029
    mtc1  $t0, $f29
    LOAD_CONST32 $t0, 0x3F80, 0x002A
    mtc1  $t0, $f30

    /* Invoke Blood test entry point; $v0 holds return value on return. */
    jalr  $a0
    nop

    /* Accumulate canary failure bitmask in $t0 without disturbing $v0. */
    addu  $t0, $zero, $zero

    /* Check $sp first (bit 0). */
    lw    $t1,  20($sp)
    beq   $sp, $t1, .Lsp_ok
    nop
    ori   $t0, $t0, 0x0001
    /* Restore $sp so we can still safely read our frame and return. */
    addu  $sp, $t1, $zero
.Lsp_ok:

    /* Check $s0-$s7 and $fp (bits 1..9). */
    CHECK_GPR $s0, 0xCAFE, 0x0000, 0x0002
    CHECK_GPR $s1, 0xCAFE, 0x1111, 0x0004
    CHECK_GPR $s2, 0xCAFE, 0x2222, 0x0008
    CHECK_GPR $s3, 0xCAFE, 0x3333, 0x0010
    CHECK_GPR $s4, 0xCAFE, 0x4444, 0x0020
    CHECK_GPR $s5, 0xCAFE, 0x5555, 0x0040
    CHECK_GPR $s6, 0xCAFE, 0x6666, 0x0080
    CHECK_GPR $s7, 0xCAFE, 0x7777, 0x0100
    CHECK_GPR $fp, 0xCAFE, 0x8888, 0x0200

    /* Check $f20-$f30 (bits 10..20). */
    CHECK_FPR $f20, 0x3F80, 0x0020, 0x0000, 0x0400
    CHECK_FPR $f21, 0x3F80, 0x0021, 0x0000, 0x0800
    CHECK_FPR $f22, 0x3F80, 0x0022, 0x0000, 0x1000
    CHECK_FPR $f23, 0x3F80, 0x0023, 0x0000, 0x2000
    CHECK_FPR $f24, 0x3F80, 0x0024, 0x0000, 0x4000
    CHECK_FPR $f25, 0x3F80, 0x0025, 0x0000, 0x8000
    CHECK_FPR $f26, 0x3F80, 0x0026, 0x0001, 0x0000
    CHECK_FPR $f27, 0x3F80, 0x0027, 0x0002, 0x0000
    CHECK_FPR $f28, 0x3F80, 0x0028, 0x0004, 0x0000
    CHECK_FPR $f29, 0x3F80, 0x0029, 0x0008, 0x0000
    CHECK_FPR $f30, 0x3F80, 0x002A, 0x0010, 0x0000

    /* Store fail_mask to *fail_mask_ptr. */
    lw    $t1,  16($sp)
    sw    $t0,  0($t1)

    /* Restore caller's single-precision COP1 FPRs ($f20-$f30). */
    lwc1  $f20, 64($sp)
    lwc1  $f21, 68($sp)
    lwc1  $f22, 72($sp)
    lwc1  $f23, 76($sp)
    lwc1  $f24, 80($sp)
    lwc1  $f25, 84($sp)
    lwc1  $f26, 88($sp)
    lwc1  $f27, 92($sp)
    lwc1  $f28, 96($sp)
    lwc1  $f29, 100($sp)
    lwc1  $f30, 104($sp)

    /* Restore caller's GPRs ($s0-$s7, $fp, $ra) and return $v0 unchanged. */
    lw    $s0,  24($sp)
    lw    $s1,  28($sp)
    lw    $s2,  32($sp)
    lw    $s3,  36($sp)
    lw    $s4,  40($sp)
    lw    $s5,  44($sp)
    lw    $s6,  48($sp)
    lw    $s7,  52($sp)
    lw    $fp,  56($sp)
    lw    $ra,  60($sp)
    addiu $sp, $sp, 112
    jr    $ra
    nop

    .end psp_call_with_canary

/*
 * int32_t psp_test_sum6(int32_t a, int32_t b, int32_t c, int32_t d, int32_t e, int32_t f)
 *
 * True MIPS O32 callee: reads a..d from $a0..$a3 and e, f from 16($sp), 20($sp),
 * returning a + 2*b + 3*c + 4*d + 5*e + 6*f in $v0.
 */
    .globl psp_test_sum6
    .ent   psp_test_sum6
psp_test_sum6:
    move  $v0, $a0
    sll   $t0, $a1, 1
    addu  $v0, $v0, $t0
    sll   $t0, $a2, 1
    addu  $t0, $t0, $a2
    addu  $v0, $v0, $t0
    sll   $t0, $a3, 2
    addu  $v0, $v0, $t0
    lw    $t1, 16($sp)
    sll   $t0, $t1, 2
    addu  $t0, $t0, $t1
    addu  $v0, $v0, $t0
    lw    $t1, 20($sp)
    sll   $t0, $t1, 2
    addu  $t0, $t0, $t1
    addu  $t0, $t0, $t1
    addu  $v0, $v0, $t0
    jr    $ra
    nop
    .end psp_test_sum6

/*
 * double psp_test_f64_mul_add(double a, double b, double c)
 *
 * O32 -> EABI32 trampoline: O32 passes 3rd double `c` at 16($sp):20($sp), while
 * psp-gcc's EABI32 C function `psp_test_f64_mul_add_eabi` expects `c` in $t0:$t1.
 */
    .globl psp_test_f64_mul_add
    .ent   psp_test_f64_mul_add
psp_test_f64_mul_add:
    lw    $t0, 16($sp)
    lw    $t1, 20($sp)
    j     psp_test_f64_mul_add_eabi
    nop
    .end psp_test_f64_mul_add
