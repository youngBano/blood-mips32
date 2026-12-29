/* Minimal relocatable Sony PSP PRX linker script for `ld.lld -m elf32ltsmip -q`. */
OUTPUT_FORMAT("elf32-tradlittlemips")
OUTPUT_ARCH(mips)
ENTRY(module_start)

SECTIONS
{
    . = 0x0;

    .text : ALIGN(4) {
        *(.text .text.*)
    }

    .sceStub.text : ALIGN(4) {
        KEEP(*(.sceStub.text .sceStub.text.*))
    }

    .lib.ent.top : ALIGN(4) {
        __lib_ent_top = .;
        KEEP(*(.lib.ent.top))
    }
    .lib.ent : ALIGN(4) {
        KEEP(*(.lib.ent))
    }
    .lib.ent.btm : ALIGN(4) {
        KEEP(*(.lib.ent.btm))
        __lib_ent_bottom = .;
    }

    .lib.stub.top : ALIGN(4) {
        __lib_stub_top = .;
        KEEP(*(.lib.stub.top))
    }
    .lib.stub : ALIGN(4) {
        KEEP(*(.lib.stub))
    }
    .lib.stub.btm : ALIGN(4) {
        KEEP(*(.lib.stub.btm))
        __lib_stub_bottom = .;
    }

    .rodata.sceModuleInfo : ALIGN(4) {
        KEEP(*(.rodata.sceModuleInfo))
    }

    .rodata.sceResident : ALIGN(4) {
        KEEP(*(.rodata.sceResident .rodata.sceResident.*))
    }

    .rodata.sceNid : ALIGN(4) {
        KEEP(*(.rodata.sceNid .rodata.sceNid.*))
    }

    .rodata : ALIGN(16) {
        *(.rodata .rodata.*)
    }

    .data : ALIGN(16) {
        *(.data .data.*)
    }

    .bss : ALIGN(16) {
        *(.bss .bss.*)
        *(COMMON)
    }

    PROVIDE(_gp = 0);

    /* Bridge reserved libc symbol names to pure-Blood bare-metal exports (`psp_rt.blood`). */
    PROVIDE(malloc = psp_bare_malloc);
    PROVIDE(calloc = psp_bare_calloc);
    PROVIDE(free = psp_bare_free);
    PROVIDE(realloc = psp_bare_realloc);
    PROVIDE(posix_memalign = psp_bare_posix_memalign);
    PROVIDE(memset = psp_bare_memset);
    PROVIDE(memcpy = psp_bare_memcpy);
    PROVIDE(memmove = psp_bare_memmove);
    PROVIDE(memcmp = psp_bare_memcmp);
    PROVIDE(strlen = psp_bare_strlen);
    PROVIDE(memchr = psp_bare_memchr);
    PROVIDE(write = psp_bare_write);
    PROVIDE(_exit = psp_bare__exit);
    PROVIDE(__errno_location = psp_bare_errno_location);
    PROVIDE(getenv = psp_bare_getenv);
    PROVIDE(fflush = psp_bare_fflush);
    PROVIDE(dup2 = psp_bare_dup2);
    PROVIDE(printf = psp_bare_printf);
    PROVIDE(dprintf = psp_bare_dprintf);
    PROVIDE(snprintf = psp_bare_snprintf);
    PROVIDE(putchar = psp_bare_putchar);

    /DISCARD/ : {
        *(.MIPS.abiflags)
        *(.reginfo)
        *(.comment)
        *(.note*)
        *(.eh_frame*)
        *(.pdr)
    }
}
