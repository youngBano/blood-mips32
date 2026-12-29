# Fork Changes: MIPS32 / Sony PSP (Allegrex) Target & Native Backend

This document summarizes the changes introduced on `stage/mips32-psp-upstream` relative to upstream `anomalyco/blood` (`origin/dev`).

## Locked Architectural & Hardware Invariants

1. **Five-Axis Target Separation (`compiler/codegen/target_profile.blood`, `abi.blood`):**
   - **ISA / Arch:** `TargetArch.Mips32` (`PtrWidth.B32`, little-endian).
   - **CPU / Subtarget (`MipsCpu` + `MipsFeatures`):**
     - `MipsCpu.Generic`: standard MIPS32r2 (`has_3op_mul = true`, `single_float_only = false`, `has_allegrex_ext = false`, `no_gp_rel = false`).
     - `MipsCpu.Allegrex`: PSP Allegrex (`has_3op_mul = false`, `single_float_only = true`, `has_allegrex_ext = true`, `no_gp_rel = true`, `max_atomic_width = 0`, `elf_flags = 0x1000_1001` = `EF_MIPS_ARCH_2 | EF_MIPS_ABI_O32 | EF_MIPS_NOREORDER`, `EF_MIPS_MACH=0` for direct `ld.lld -m elf32ltsmip` linking with stock Clang C11 objects).
   - **Calling Convention:** `CAbi.MipsO32` (`$a0–$a3`, 16-byte caller arg home area, 8-byte `$sp` alignment, 64-bit pair alignment on `$a0:$a1`/`$a2:$a3`, leading-float `$f12`/`$f14`, hidden `sret` in `$a0`, by-value aggregate word packing, callee-saved `$s0–$s7`/`$fp`/`$ra`/`$f20–$f30`).
   - **Object Format:** `ObjFormat.Elf32Mips` (`ELFCLASS32`, `ELFDATA2LSB`, `EM_MIPS`, `SHT_REL`, strictly paired `R_MIPS_HI16`/`R_MIPS_LO16`, zero `R_MIPS_GOT16`/`R_MIPS_GPREL16`, valid `.symtab` `sh_info`, dynamic custom sections and alignments up to 4096 bytes).
   - **OS & Privilege Profiles:** `mipsel-unknown-none` (`Os.None`), `mipsel-sony-psp` / `psp` (`Os.PspUser`, `mod_attribute = 0x0000`), and `mipsel-sony-psp-kernel` / `psp-kernel` (`Os.PspKernel`, `mod_attribute = 0x1000`).
2. **Strict Boundary Invariants:**
   - `compiler/asm/{mips32,lower_mips32,obj_elf32_mips}.blood`: **0** PSP-specific references (`ASM_PSP_LEAK_HITS=0`), **0** EABI32 `$f13` hacks (`F13_HITS=0`).
   - `compiler/` and `std/`: **0** Layer 2/3 homebrew SDK/UI references (`L2_LEAK_HITS=0`).
   - FPU and soft-FP64 bans are enforced externally in `tools/psp_elf_audit.py` (`--forbid-fpu`, `--forbid-soft-fp64`, `--min-section-align`), not via frontend compiler attributes.

---

## Commit Stack & Subsystem Map

### 1. Target Profiles & ABI (`target: add MIPS32 and Allegrex target profiles`)
- **Modified:** `compiler/codegen/target_profile.blood`, `compiler/codegen/abi.blood`, `compiler/codegen/c_ffi.blood`, `compiler/codegen/codegen_tests.blood`, `compiler/drive_core/target.blood`, `compiler/drive_core/why_summary.blood`, `compiler/drive/profile/{asm,static}.blood`, `compiler/dev/adapt.blood`, `compiler/emit/cc.blood`, `compiler/emit/cc/{flags,probe}.blood`, `compiler/emit/cc_tests.blood`, `compiler/emit/libllvm/load.blood`, `compiler/emit/link_proof/{inspect,prove}.blood`, `.gitignore`.
- **Summary:** Adds `Mips32` / `MipsCpu` / `MipsFeatures` / `CAbi.MipsO32` / `ObjFormat.Elf32Mips` and `mipsel-unknown-none`, `psp` (`mipsel-sony-psp`), and `psp-kernel` (`mipsel-sony-psp-kernel`) profiles, plus stock Clang MIPS2 O32 `-msingle-float -mfp32 -mno-abicalls -fno-pic -G0` flags for the LLVM differential oracle.

### 2. Language, Attributes & LLVM IR Plumbing (`lang/ffi: add declarative @import_stub and const @align/@section/@used`)
- **Modified:** `compiler/syntax/surface.blood`, `compiler/syntax/parse/{attr,item}.blood`, `compiler/check/foreign.blood`, `compiler/def.blood`, `compiler/resolve/items.blood`, `compiler/codec/codec.blood`, `compiler/ir/unit.blood`, `compiler/query/close.blood`, `compiler/query/stage/expand.blood`, `compiler/print/items/members.blood`, `compiler/drive_core/workspace/native_link.blood`, `compiler/link/prepare_direct.blood`, `compiler/emit/shard/plan/{cache,scan}.blood`, `compiler/llvm/{ir,llvm_body,llvm_crash_unwind,llvm_rt_glue,llvm_rt_prelude,llvm_unit,llvm_unit_entry,llvm_unit_input,llvm_unit_rt,loop_idioms}.blood`, `compiler/llvm/crypto/sha256.blood`, `compiler/llvm/ffi/{caggregate,ccall}.blood`, `compiler/llvm/ir/{preamble,unit_consts}.blood`, `compiler/llvm/runtime/{export_frame,libc,sigs,trap_sites,wasm_math}.blood`, `compiler/llvm/simd/movemask.blood`.
- **Summary:** Adds declarative `@import_stub("Lib", 0xNID)` on `extern service` methods (eliminating hardcoded NID tables), propagates `@align(N)` / `@section(".name")` / `@used` on `const` items through expansion/IR/LLVM/native, skips unused `std.rt.print_f64` roots on `EntryAbi.Library` builds, and adds 32-bit MIPS O32 LLVM IR support.

### 3. OS-Agnostic Native MIPS32 / Allegrex Backend (`asm/mips32: add OS-agnostic MIPS32/Allegrex assembler, native BIR lowering, and ELF32 writer`)
- **New:** `compiler/asm/mips32.blood`, `compiler/asm/lower_mips32.blood`, `compiler/asm/obj_elf32_mips.blood`, `compiler/asm/mips32_tests.blood`.
- **Modified:** `compiler/asm/native.blood`, `compiler/asm/native/{emit,gap}.blood`, `compiler/asm/obj_elf64.blood`, `compiler/asm/obj_elf64_tests.blood`, `compiler/asm/obj_macho64.blood`.
- **Summary:** Implements the MIPS32 + Allegrex instruction encoder (`min`/`max`/`wsbw`/`bitrev`/`clz`/`rotrv`/`seb`/`seh`/`wsbh`/`sync`/COP1 `f32`), full O32 BIR lowering (32/64-bit ALU, checked arithmetic traps, hardware `f32`, soft-float `f64`, aggregates, strings/slices, C callbacks, inline `Acquire`/`Release`/`SeqCst` 32-bit atomics, biased-`$fp` large frames), and dynamic-section ELF32 `SHT_REL` writer.

### 4. Native Emission, CLI & Data-Driven PRX Tables (`emit/cli: wire native MIPS32 object emission, --backend=native --emit=obj, and data-driven PRX tables`)
- **New:** `compiler/emit/mips32_native.blood`, `compiler/emit/os/psp_prx.blood`, `compiler/drive_core/toolchain/pspdev.blood`, `compiler/drive_core/toolchain/psp_prx.ld`.
- **Modified:** `compiler/emit/entry.blood`, `compiler/drive/cli_parse.blood`, `compiler/drive/cli/resolve.blood`, `compiler/drive/qv2/artifacts.blood`, `compiler/drive/session/execute.blood`, `compiler/drive/session/checkout/workspace_paths.blood`, `compiler/drive_core/link_policy.blood`, `compiler/drive_core/toolchain/{direct_ld,link_apple,link_exec,link_toolchain,musl,win_lld}.blood`.
- **Summary:** Wires `--target psp --backend=native --emit=obj` directly to `emit_mips32_native_object`, emits PRX metadata (`.rodata.sceModuleInfo`, `.lib.ent`, `.lib.stub`, `.rodata.sceResident`, `.rodata.sceNid.*`, `.sceStub.text.*`) data-driven from `@import_stub` declarations in both LLVM and native backends, and routes PSP linking through `ld.lld -m elf32ltsmip -q -T psp_prx.ld`.

### 5. Standard Library PAL & Pure-Blood PSP Runtime (`std/runtime: add pure-Blood PSP PAL and zero-libgcc/libm O32 soft-FP64 & atomics runtime`)
- **New:** `std/sys/pal/psp.blood`, `std/sys/pal/psp_bare.blood`, `runtime/psp_blood/{package.blood,psp_rt.blood,softfp_math.blood}`, `runtime/psp/{blood_psp_rt.h,build_rt.sh,psp_atomics.c,psp_fs.c,psp_rt.c}`.
- **Modified:** `std/os.blood`, `std/rt/args.blood`, `std/sys.blood`, `std/sys/host.blood`.
- **Summary:** Provides a minimal 17-NID pure-Blood PSP PAL (`std.sys.Stdio`, `std.sys.Clock`, bare heap/thread startup, `Kernel_Library` atomics) and pure-Blood IEEE-754 O32 soft-FP64 / 64-bit integer helpers so PSP executables link with zero `libm.a` and zero `libgcc.a`.

### 6. ELF Auditor, Starter Parity Suite & Documentation (`tests/tools: add MIPS32/PSP ELF auditor, starter parity suite (01-11), and FORK_CHANGES.md`)
- **New:** `tools/psp_elf_audit.py`, `tools/test_psp.py`, `tests/psp/harness.c`, `tests/psp/canary.S`, `tests/psp/cases/{01_const_ret..11_checked_arith}.{blood,expected}`, `tests/psp/bare_hello/{package.blood,main.blood,psp_rt.blood}`, `FORK_CHANGES.md`.
- **Summary:** Zero-dependency Python ELF32/Allegrex auditor (with `--forbid-fpu`, `--forbid-soft-fp64`, `--min-section-align`, and 14 self-tests), O32 callee-saved register canary harness, and 11-case native-vs-LLVM parity suite verified under PPSSPP interpreter mode.
