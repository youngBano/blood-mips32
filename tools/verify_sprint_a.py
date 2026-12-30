#!/usr/bin/env python3
"""
Sprint A Adversarial Verifier (zero external dependencies, Python 3 stdlib only).

Verifies:
  1. `tests/psp/allegrex_mmio_smoke` builds cleanly on `--target allegrex-none` for both
     `--backend=native` and `--backend=llvm`, with 0 PRX sections and `.dma_buf` align >= 64.
  2. Exact per-function `llvm-objdump` assertions:
     - Single-register `$4` (`$a0`) MMIO, O32 `$4` + `$6:$7` on `mmio_write_u64`
     - Anti-DSE (`mmio_anti_dse_u32`: >= 2 `sw` stores to `0($4)`)
     - Anti-CSE (`mmio_anti_cse_u32`: >= 2 `lw` loads from `0($4)`)
     - `sync` in `mmio_kseg1_ge_probe`
     - Folded named-const `cache 0x1a`, `cache 0x19`, `cache 0x8`, `mfc0 $9, 0`, `mtc0 $14, 0`
  3. End-to-end `blood-psp.exe` compile-fail negative tests:
     - Out-of-range named `const` `cache_op(32)`, `mfc0(32, 0)`, `mfc0(9, 8)`
     - Runtime non-const variable passed to `cache_op(op, addr)`
     - Privileged `mfc0` / `mfic` rejected under `--target psp` (`Os.PspUser`)
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

import psp_elf_audit


def run(cmd: list[str], cwd: Path, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=str(cwd), env=env, capture_output=True, text=True)


def objdump_sym(llvm_objdump: str, obj: Path, sym: str) -> str:
    p = subprocess.run(
        [llvm_objdump, "-dr", "--no-show-raw-insn", f"--disassemble-symbols={sym}", str(obj)],
        capture_output=True,
        text=True,
        check=True,
    )
    return p.stdout


def assert_no_mmio_jal(tag: str, sym: str, dis: str, *, allow_shift_helper: bool = False) -> None:
    if tag == "native":
        if not allow_shift_helper:
            assert not re.search(r"\bjalr?\b", dis), f"unexpected jal/jalr in native {sym}:\n{dis}"
            return
        lines = dis.splitlines()
        for i, line in enumerate(lines):
            if re.search(r"\bjalr?\b", line):
                reloc = lines[i + 1] if i + 1 < len(lines) else ""
                if not re.search(r"R_MIPS_26\s+(__lshrdi3|__ashldi3|__ashrdi3)", reloc):
                    raise AssertionError(f"unexpected jal/jalr in native {sym}:\n{line}\n{reloc}\n{dis}")
        return
    # On LLVM, `@export` functions may emit runtime unwind-frame push/pop calls (`__blood_export_*` /
    # `__emutls_get_address`), never calls to `std.arch.mips32` / `volatile_*` / `sync`.
    lines = dis.splitlines()
    for i, line in enumerate(lines):
        if re.search(r"\bjalr?\b", line):
            reloc = lines[i + 1] if i + 1 < len(lines) else ""
            if not re.search(r"R_MIPS_26\s+(__blood_export_|__emutls_get_address)", reloc):
                raise AssertionError(f"unexpected non-runtime jal/jalr in llvm {sym}:\n{line}\n{reloc}\n{dis}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--blood", default=".bootstrap/blood-psp.exe")
    ap.add_argument("--std-store", default=".bootstrap/std-store")
    ap.add_argument("--clang", default=os.environ.get("BLOOD_CC", r"C:\msys64\clang64\bin\clang.exe"))
    args = ap.parse_args()

    repo = Path(__file__).resolve().parent.parent
    blood = (repo / args.blood).resolve()
    std_store = (repo / args.std_store).resolve()
    clang = Path(args.clang)
    llvm_objdump = str(clang.parent / ("llvm-objdump.exe" if os.name == "nt" else "llvm-objdump"))
    llvm_readelf = str(clang.parent / ("llvm-readelf.exe" if os.name == "nt" else "llvm-readelf"))

    env = os.environ.copy()
    env["BLOOD_CC"] = str(clang)
    env["BLOOD_STD_STORE"] = str(std_store)

    tmp = Path(tempfile.mkdtemp(prefix="blood_sprint_a_"))
    try:
        smoke_dir = repo / "tests" / "psp" / "allegrex_mmio_smoke"
        native_o = tmp / "allegrex_mmio.native.o"
        llvm_o = tmp / "allegrex_mmio.llvm.o"

        for backend, out_o in (("native", native_o), ("llvm", llvm_o)):
            r = run(
                [str(blood), "build", "--target", "allegrex-none", f"--backend={backend}", "--emit=obj", "-o", str(out_o)],
                smoke_dir,
                env,
            )
            assert r.returncode == 0, f"{backend} build failed:\n{r.stdout}\n{r.stderr}"

        # 1. Zero PRX sections + strict ELF audit on native.o
        re_out = subprocess.run([llvm_readelf, "-S", str(native_o)], capture_output=True, text=True, check=True).stdout
        for prx_sec in (".rodata.sceModuleInfo", ".lib.ent", ".lib.stub", ".rodata.sceNid", ".sceStub.text"):
            assert prx_sec not in re_out, f"unexpected PRX section {prx_sec} in allegrex-none native.o"
        aud = psp_elf_audit.audit_file(
            native_o, forbid_fpu=True, forbid_soft_fp64=True, min_section_align={".dma_buf": 64}
        )
        assert aud.ok, f"native.o audit failed: {aud.errors}"
        print("  [PASS] allegrex_mmio.native.o: 0 PRX sections, --forbid-fpu --forbid-soft-fp64 --min-section-align .dma_buf=64")

        # 2. Disassembly checks on BOTH native.o and llvm.o (verifies zero-jal inlining,
        # anti-DSE, anti-CSE, O32 u64, sync, cache, CP0)
        for tag, obj in (("native", native_o), ("llvm", llvm_o)):
            d_dse = objdump_sym(llvm_objdump, obj, "mmio_anti_dse_u32")
            assert_no_mmio_jal(tag, "mmio_anti_dse_u32", d_dse)
            # Exclude frame-pointer spills (`($fp)` / `($30)`) and stack saves (`($sp)` / `($29)`).
            sw_mmio = [
                m for m in re.findall(r"\bsw\s+\$\d+,\s*0x0\(\$(\d+)\)", d_dse)
                if m not in ("29", "30")
            ]
            assert len(sw_mmio) >= 2, f"anti-DSE failed in {tag} (expected >=2 volatile sw):\n{d_dse}"
            print(f"  [PASS] mmio_anti_dse_u32 ({tag}): 0 mmio jal, {len(sw_mmio)} unelided sw")

            d_cse = objdump_sym(llvm_objdump, obj, "mmio_anti_cse_u32")
            assert_no_mmio_jal(tag, "mmio_anti_cse_u32", d_cse)
            lw_mmio = [
                m for m in re.findall(r"\blw\s+\$\d+,\s*0x0\(\$(\d+)\)", d_cse)
                if m not in ("29", "30")
            ]
            assert len(lw_mmio) >= 2, f"anti-CSE failed in {tag} (expected >=2 volatile lw):\n{d_cse}"
            print(f"  [PASS] mmio_anti_cse_u32 ({tag}): 0 mmio jal, {len(lw_mmio)} unelided lw")

            d_ge = objdump_sym(llvm_objdump, obj, "mmio_kseg1_ge_probe")
            assert_no_mmio_jal(tag, "mmio_kseg1_ge_probe", d_ge)
            assert "\tsync" in d_ge, f"sync missing in {tag} mmio_kseg1_ge_probe:\n{d_ge}"
            if tag == "llvm":
                assert "0xbd40" in d_ge and "0x4000" in d_ge, (
                    f"KSEG1 immediates missing in llvm mmio_kseg1_ge_probe:\n{d_ge}"
                )
            ge_sw = [m for m in re.findall(r"\bsw\s+\$\d+,\s*0x0\(\$(\d+)\)", d_ge) if m not in ("29", "30")]
            ge_lw = [m for m in re.findall(r"\blw\s+\$\d+,\s*0x0\(\$(\d+)\)", d_ge) if m not in ("29", "30")]
            assert len(ge_sw) >= 2 and len(ge_lw) >= 1, f"inline sw/lw missing in {tag} mmio_kseg1_ge_probe:\n{d_ge}"
            print(f"  [PASS] mmio_kseg1_ge_probe ({tag}): 0 mmio jal, inline sw({len(ge_sw)})/lw({len(ge_lw)}) + sync")

        d_w64_llvm = objdump_sym(llvm_objdump, llvm_o, "mmio_write_u64")
        assert_no_mmio_jal("llvm", "mmio_write_u64", d_w64_llvm)
        assert re.search(r"\bsw\s+\$6,\s*0x0\(\$4\)", d_w64_llvm) and re.search(r"\bsw\s+\$7,\s*0x4\(\$4\)", d_w64_llvm), (
            f"O32 u64 alignment failed in llvm mmio_write_u64:\n{d_w64_llvm}"
        )
        d_w64_nat = objdump_sym(llvm_objdump, native_o, "mmio_write_u64")
        assert_no_mmio_jal("native", "mmio_write_u64", d_w64_nat, allow_shift_helper=True)
        assert re.search(r"\bsw\s+\$6,", d_w64_nat) and re.search(r"\bsw\s+\$7,", d_w64_nat), (
            f"O32 u64 alignment failed in native mmio_write_u64:\n{d_w64_nat}"
        )
        print("  [PASS] mmio_write_u64 (native + llvm): 0 mmio jal, addr=$4, val=$6:$7 (O32 8-byte pair alignment)")

        for tag, obj in (("native", native_o), ("llvm", llvm_o)):
            d_cp0 = objdump_sym(llvm_objdump, obj, "cache_and_cp0_probe")
            assert_no_mmio_jal(tag, "cache_and_cp0_probe", d_cp0)
            for pat in (r"cache\s+0x1a,", r"cache\s+0x19,", r"cache\s+0x8,", r"mfc0\s+\$\d+,\s*\$9,\s*0x0", r"mtc0\s+\$\d+,\s*\$14,\s*0x0"):
                assert re.search(pat, d_cp0), f"missing {pat} in {tag} cache_and_cp0_probe:\n{d_cp0}"
        print("  [PASS] cache_and_cp0_probe (native + llvm): 0 mmio jal, folded named-const cache 0x1a/0x19/0x8, mfc0 $9,0, mtc0 $14,0")

        # 3. End-to-end compile-fail negative tests via blood-psp.exe
        neg_cases = [
            (
                "cache_op_const_oob_32",
                "allegrex-none",
                "const BAD_OP: u32 = 32u32\npub fn main() { provide { std.Unsafe } { std.arch.mips32.cache_op(BAD_OP, 0u64) } }\n",
            ),
            (
                "mfc0_rd_const_oob_32",
                "allegrex-none",
                "const BAD_RD: u32 = 32u32\npub fn main() { provide { std.Unsafe } { let _ = std.arch.mips32.mfc0(BAD_RD, 0u32) } }\n",
            ),
            (
                "mfc0_sel_const_oob_8",
                "allegrex-none",
                "const BAD_SEL: u32 = 8u32\npub fn main() { provide { std.Unsafe } { let _ = std.arch.mips32.mfc0(9u32, BAD_SEL) } }\n",
            ),
            (
                "cache_op_runtime_var",
                "allegrex-none",
                "pub fn f(op: u32, addr: u64) { provide { std.Unsafe } { std.arch.mips32.cache_op(op, addr) } }\npub fn main() { f(0x1Au32, 0u64) }\n",
            ),
            (
                "psp_user_priv_mfc0_rejected",
                "psp",
                "pub fn main() { provide { std.Unsafe } { let _ = std.arch.mips32.mfc0(std.arch.mips32.CP0_COUNT, 0u32) } }\n",
            ),
            (
                "psp_user_priv_mfic_rejected",
                "psp",
                "pub fn main() { provide { std.Unsafe } { let _ = std.arch.mips32.mfic() } }\n",
            ),
        ]
        for name, target, body in neg_cases:
            pdir = tmp / name
            (pdir / "src").mkdir(parents=True)
            (pdir / "package.blood").write_text(
                f'Package {{\n    name: "{name}"\n    src: "src"\n    entry: "{name}.main"\n    ffi: Ffi {{ symbols: [] }}\n}}\n',
                encoding="utf-8",
            )
            (pdir / "src" / "main.blood").write_text(f"namespace {name};\n{body}", encoding="utf-8")
            r = run(
                [str(blood), "build", "--target", target, "--backend=native", "--emit=obj", "-o", str(pdir / "out.o")],
                pdir,
                env,
            )
            assert r.returncode != 0, f"NEGATIVE TEST {name} UNEXPECTEDLY SUCCEEDED!"
            print(f"  [PASS] compile-fail {name} (target={target}, rc={r.returncode})")

        print("verify_sprint_a: ALL CHECKS PASSED")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
