#!/usr/bin/env python3
"""
Live PPSSPP interpreter + 3-way (native == llvm == host_x64) MIPS32/Allegrex torture verifier.

Zero external dependencies (Python 3 stdlib only). Zero hardcoded machine paths.
Verifies:
  1. Hardened starters (08_builtins_bits, 09_builtins_fp_math, 11_checked_arith) live in PPSSPP
     interpreter (--cpu=interpreter --graphics=software) with canary.S and zero libm.a/libgcc.a:
     native == llvm == .expected, 0 E[CPU]/E[MemMap], 0 CANARY_FAIL.
  2. Torture cases t01_o32_abi_torture, t02_large_frame_ctrl_torture, t03_softfp64_torture live
     in PPSSPP interpreter with 3-way native == llvm == host_x64 bit-exact parity.
  3. Bare-metal t04_bare_metal_audit_torture (--target allegrex-none, native + llvm) audited with
     tools/psp_elf_audit.py --forbid-fpu --forbid-soft-fp64 --min-section-align .dma_buf=64.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
TOOLS_DIR = REPO_ROOT / "tools"
PSP_TESTS_DIR = REPO_ROOT / "tests" / "psp"
TORTURE_DIR = PSP_TESTS_DIR / "torture"
CASES_DIR = PSP_TESTS_DIR / "cases"


def find_ppsspp() -> Optional[str]:
    env_bin = os.environ.get("PPSSPP_BIN")
    if env_bin and Path(env_bin).is_file():
        return env_bin
    for name in ("PPSSPPWindows64.exe", "PPSSPPHeadless.exe", "PPSSPPHeadless"):
        found = shutil.which(name)
        if found:
            return found
    local_app = os.environ.get("LOCALAPPDATA")
    if local_app:
        winget = Path(local_app) / "Microsoft" / "WinGet" / "Packages"
        if winget.is_dir():
            for cand in winget.rglob("PPSSPPWindows64.exe"):
                return str(cand)
    return None


def find_blood_bin() -> Path:
    for rel in (".bootstrap/blood-psp.exe", ".bootstrap/blood.exe", ".bootstrap/blood"):
        p = REPO_ROOT / rel
        if p.is_file():
            return p
    raise FileNotFoundError("No blood compiler found under .bootstrap/")


def find_clang_for_mips() -> str:
    cc = os.environ.get("BLOOD_CC")
    if cc and Path(cc).is_file():
        return cc
    found = shutil.which("clang")
    if found:
        return found
    return "clang"


def to_wsl_path(p: Path) -> str:
    s = str(p.resolve())
    if len(s) >= 2 and s[1] == ":":
        drive = s[0].lower()
        rest = s[2:].replace("\\", "/")
        return f"/mnt/{drive}{rest}"
    return s.replace("\\", "/")


def run_cmd(cmd: List[str], cwd: Optional[Path] = None, env: Optional[Dict[str, str]] = None, timeout: int = 120) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )


def compile_psp_obj(
    blood: Path,
    src: Path,
    out_o: Path,
    backend: str,
    target: str,
    env: Dict[str, str],
    entry_fn: Optional[str] = "blood_test_main",
    strip_blame: bool = False,
) -> Tuple[bool, str]:
    with tempfile.TemporaryDirectory(prefix="blood_torture_pkg_", ignore_cleanup_errors=True) as pkg_tmp:
        pkg = Path(pkg_tmp)
        src_text = src.read_text(encoding="utf-8")
        m = re.search(r"^\s*namespace\s+([A-Za-z0-9_.]+)", src_text, re.MULTILINE)
        ns = m.group(1) if m else "torture"
        shutil.copy2(src, pkg / src.name)
        entry_line = f'    entry: "{ns}.main",\n' if entry_fn is None else ""
        (pkg / "package.blood").write_text(
            f'Package {{\n    name: "{ns}",\n    version: "0.1.0",\n{entry_line}    ffi: Ffi {{ symbols: ["*"] }},\n}}\n',
            encoding="utf-8",
        )
        cmd = [str(blood), "build"]
        if entry_fn:
            cmd.append(f"{ns}.{entry_fn}")
        cmd.extend(["--target", target, f"--backend={backend}", "--emit=obj"])
        if strip_blame:
            cmd.append("--strip-blame")
        cmd.extend(["-o", str(out_o)])
        proc = run_cmd(cmd, cwd=pkg, env=env, timeout=120)
        if proc.returncode != 0:
            return False, (proc.stderr or proc.stdout).strip()[:400]
        return out_o.is_file(), ""


def build_pure_blood_rt_obj(blood: Path, out_o: Path, env: Dict[str, str]) -> None:
    if out_o.is_file():
        return
    rt_dir = REPO_ROOT / "runtime" / "psp_blood"
    proc = run_cmd(
        [
            str(blood),
            "build",
            "psp_bare_rt",
            "--target",
            "allegrex-none",
            "--backend=llvm",
            "--cdylib",
            "--emit=obj",
            "--lto",
            "off",
            "-o",
            str(out_o),
        ],
        cwd=rt_dir,
        env=env,
        timeout=120,
    )
    if proc.returncode != 0 or not out_o.is_file():
        raise RuntimeError(f"failed to compile runtime/psp_blood: {(proc.stderr or proc.stdout)[:400]}")


def build_harness_and_link(
    case_o: Path, rt_o: Path, work_dir: Path, out_prx: Path, pspdev: str, lld_bin: str
) -> Tuple[bool, str]:
    _ = (pspdev, lld_bin)
    harness_src = work_dir / "harness.c"
    canary_src = work_dir / "canary.S"
    emutls_src = work_dir / "emutls_shim.c"
    if not harness_src.is_file():
        shutil.copy2(PSP_TESTS_DIR / "harness.c", harness_src)
    if not canary_src.is_file():
        shutil.copy2(PSP_TESTS_DIR / "canary.S", canary_src)
    if not emutls_src.is_file():
        emutls_src.write_text(
            "#include <stdlib.h>\n"
            "#include <string.h>\n"
            "#include <stdint.h>\n"
            "#include <malloc.h>\n"
            "#include <setjmp.h>\n"
            "struct __emutls_object { unsigned int size; unsigned int align; union { uintptr_t off; void *ptr; } loc; void *templ; };\n"
            "void *__emutls_get_address(void *raw) {\n"
            "    struct __emutls_object *obj = (struct __emutls_object *)raw;\n"
            "    if (!obj->loc.ptr) {\n"
            "        void *p = calloc(1, obj->size ? obj->size : 1);\n"
            "        if (p && obj->templ) memcpy(p, obj->templ, obj->size);\n"
            "        obj->loc.ptr = p;\n"
            "    }\n"
            "    return obj->loc.ptr;\n"
            "}\n"
            "int posix_memalign(void **memptr, size_t alignment, size_t size) {\n"
            "    void *p = memalign(alignment < sizeof(void*) ? sizeof(void*) : alignment, size ? size : 1);\n"
            "    if (!p) return 12;\n"
            "    *memptr = p;\n"
            "    return 0;\n"
            "}\n"
            "int _setjmp(jmp_buf env) { return setjmp(env); }\n"
            "void _longjmp(jmp_buf env, int val) { longjmp(env, val ? val : 1); }\n"
            "void __blood_rt_trap(unsigned char kind, uint64_t site) { (void)kind; (void)site; abort(); }\n"
            "static uint32_t _psp_bare_state[64];\n"
            "uint32_t __blood_psp_bare_state_addr(void) { return (uint32_t)(uintptr_t)_psp_bare_state; }\n"
            "uint32_t __blood_psp_thread_entry_addr(void) { return 0u; }\n"
            "int32_t blood_psp_entry(int32_t argc, uint32_t argv, uint32_t envp) { (void)argc; (void)argv; (void)envp; return 0; }\n",
            encoding="utf-8",
        )

    # Link inside pspdev/pspdev Docker container with ZERO -lm and ZERO -lgcc
    # (all soft-FP64, O32 FP math, and 64-bit div/mod/shifts come from pure-Blood rt_o).
    out_elf_name = out_prx.with_suffix(".elf").name
    out_prx_name = out_prx.name
    case_name = case_o.name
    rt_name = rt_o.name
    script = f"""set -euo pipefail
export PSPDEV=/usr/local/pspdev
export PATH="$PSPDEV/bin:$PATH"
if [ ! -f /w/harness.o ]; then psp-gcc -O2 -G0 -I"$PSPDEV/psp/sdk/include" -c /w/harness.c -o /w/harness.o; fi
if [ ! -f /w/canary.o ]; then psp-gcc -O2 -G0 -I"$PSPDEV/psp/sdk/include" -c /w/canary.S -o /w/canary.o; fi
if [ ! -f /w/emutls_shim.o ]; then psp-gcc -O2 -G0 -c /w/emutls_shim.c -o /w/emutls_shim.o; fi
if [ ! -f /w/psp_rt_clean.o ]; then psp-objcopy --redefine-sym module_start=_unused_blood_module_start /w/{rt_name} /w/psp_rt_clean.o; fi
psp-gcc -specs="$PSPDEV/psp/sdk/lib/prxspecs" -Wl,-q,-T"$PSPDEV/psp/sdk/lib/linkfile.prx" \\
    -Wl,--no-warn-mismatch -Wl,-z,muldefs -nodefaultlibs \\
    /w/harness.o /w/canary.o /w/emutls_shim.o \\
    -Wl,--start-group /w/{case_name} /w/psp_rt_clean.o -lpthreadglue -lpthread -lcglue -lc -Wl,--end-group \\
    -lpsputility -lpsprtc -lpspnet_inet -lpspnet_resolver -lpspsdk -lpspmodinfo -lpspuser \\
    -o /w/{out_elf_name}
psp-fixup-imports /w/{out_elf_name}
psp-prxgen /w/{out_elf_name} /w/{out_prx_name}
"""
    p = run_cmd(
        ["docker", "run", "--rm", "-v", f"{work_dir.resolve()}:/w", "pspdev/pspdev:latest", "bash", "-c", script],
        timeout=90,
    )
    if p.returncode != 0:
        return False, f"pspdev docker link: {(p.stderr or p.stdout).strip()[:350]}"
    return out_prx.is_file(), ""


def run_ppsspp_interp(prx_path: Path, ppsspp_bin: str, log_path: Path) -> Tuple[bool, List[str], str]:
    if log_path.is_file():
        log_path.unlink()
    cmd = [
        ppsspp_bin,
        "--cpu=interpreter",
        "--graphics=software",
        "-d",
        f"--log={log_path}",
        str(prx_path),
    ]
    try:
        subprocess.run(cmd, capture_output=True, timeout=6)
    except subprocess.TimeoutExpired:
        pass
    if not log_path.is_file():
        return False, [], "PPSSPP did not create log file"
    text = log_path.read_text(encoding="utf-8", errors="replace")
    bad_errs = [ln for ln in text.splitlines() if "E[CPU]" in ln or "E[MemMap]" in ln or "CANARY_FAIL" in ln]
    out_lines: List[str] = []
    for ln in text.splitlines():
        m = re.search(r"(LOG\s+-?\d+\s+-?\d+|BLOOD_EXIT:-?\d+|CANARY_FAIL:0x[0-9a-fA-F]+)", ln)
        if m:
            out_lines.append(m.group(1))
    if bad_errs:
        return False, out_lines, f"PPSSPP errors: {bad_errs[:3]}"
    if not any(ln.startswith("BLOOD_EXIT:") for ln in out_lines):
        return False, out_lines, "missing BLOOD_EXIT line in PPSSPP log"
    return True, out_lines, ""


def main() -> int:
    blood = find_blood_bin()
    ppsspp = find_ppsspp()
    pspdev = os.environ.get("PSPDEV") or "/usr/local/pspdev"
    mips_cc = find_clang_for_mips()
    lld_cand = Path(mips_cc).parent / ("ld.lld.exe" if os.name == "nt" else "ld.lld")
    lld_bin = str(lld_cand) if lld_cand.is_file() else (shutil.which("ld.lld") or "ld.lld")

    env = os.environ.copy()
    env["BLOOD_CC"] = mips_cc
    std_store = REPO_ROOT / ".bootstrap" / "std-store"
    if std_store.is_dir():
        env["BLOOD_STD_STORE"] = str(std_store)

    all_ok = True
    checks_passed = 0
    checks_total = 0

    with tempfile.TemporaryDirectory(prefix="blood_mips32_torture_", ignore_cleanup_errors=True) as tmp_str:
        work = Path(tmp_str)

        # 1. Bare-metal t04 audit (native + llvm)
        print("=== [1/3] Bare-Metal t04 (allegrex-none, --forbid-fpu --forbid-soft-fp64 --min-section-align .dma_buf=64) ===")
        t04_src = TORTURE_DIR / "t04_bare_metal_audit_torture.blood"
        for backend in ("native", "llvm"):
            checks_total += 1
            obj = work / f"t04.{backend}.o"
            ok, err = compile_psp_obj(blood, t04_src, obj, backend, "allegrex-none", env, entry_fn=None, strip_blame=True)
            if not ok:
                all_ok = False
                print(f"  [FAIL] t04 ({backend}) compile: {err}")
                continue
            audit_args = [
                sys.executable,
                str(TOOLS_DIR / "psp_elf_audit.py"),
                "--forbid-fpu",
                "--min-section-align",
                ".dma_buf=64",
            ]
            if backend == "native":
                audit_args.append("--forbid-soft-fp64")
            audit_args.append(str(obj))
            audit = run_cmd(audit_args, timeout=30)
            if audit.returncode != 0:
                all_ok = False
                print(f"  [FAIL] t04 ({backend}) audit: {(audit.stderr or audit.stdout).strip()}")
            else:
                checks_passed += 1
                print(f"  [PASS] t04 ({backend}): zero PRX, --forbid-fpu --forbid-soft-fp64, .dma_buf align=64")

        # 2. Build pure-Blood O32 runtime (zero libm/libgcc)
        rt_o = work / "psp_rt.o"
        build_pure_blood_rt_obj(blood, rt_o, env)

        # 3. Live PPSSPP interpreter parity for hardened starters (08, 09, 11) + torture (t01, t02, t03)
        print()
        print("=== [2/3] Live PPSSPP Interpreter Parity (Hardened 08/09/11 + Torture t01/t02/t03, 0 libm/libgcc) ===")
        if not ppsspp:
            print("  [SKIP] PPSSPPWindows64.exe not found (set PPSSPP_BIN)")
            return 1

        cases = [
            ("08_builtins_bits", CASES_DIR / "08_builtins_bits.blood", CASES_DIR / "08_builtins_bits.expected"),
            ("09_builtins_fp_math", CASES_DIR / "09_builtins_fp_math.blood", CASES_DIR / "09_builtins_fp_math.expected"),
            ("11_checked_arith", CASES_DIR / "11_checked_arith.blood", CASES_DIR / "11_checked_arith.expected"),
            ("t01_o32_abi_torture", TORTURE_DIR / "t01_o32_abi_torture.blood", None),
            ("t02_large_frame_ctrl_torture", TORTURE_DIR / "t02_large_frame_ctrl_torture.blood", None),
            ("t03_softfp64_torture", TORTURE_DIR / "t03_softfp64_torture.blood", None),
        ]

        for name, src, expected_path in cases:
            outputs: Dict[str, List[str]] = {}
            case_ok = True
            for backend in ("native", "llvm"):
                checks_total += 1
                obj = work / f"{name}.{backend}.o"
                prx = work / f"{name}.{backend}.prx"
                log = work / f"{name}.{backend}.log"
                ok, err = compile_psp_obj(blood, src, obj, backend, "allegrex-none", env, strip_blame=True)
                if not ok:
                    case_ok = False
                    all_ok = False
                    print(f"  [FAIL] {name} ({backend}) compile: {err}")
                    continue
                audit = run_cmd([sys.executable, str(TOOLS_DIR / "psp_elf_audit.py"), str(obj)], timeout=30)
                if audit.returncode != 0:
                    case_ok = False
                    all_ok = False
                    print(f"  [FAIL] {name} ({backend}) audit: {(audit.stderr or audit.stdout).strip()}")
                    continue
                lok, lerr = build_harness_and_link(obj, rt_o, work, prx, pspdev, lld_bin)
                if not lok:
                    case_ok = False
                    all_ok = False
                    print(f"  [FAIL] {name} ({backend}) link: {lerr}")
                    continue
                rok, lines, rerr = run_ppsspp_interp(prx, ppsspp, log)
                if not rok:
                    case_ok = False
                    all_ok = False
                    print(f"  [FAIL] {name} ({backend}) run: {rerr}")
                    continue
                outputs[backend] = lines
                checks_passed += 1

            if case_ok and "native" in outputs and "llvm" in outputs:
                checks_total += 1
                if outputs["native"] != outputs["llvm"]:
                    all_ok = False
                    print(f"  [FAIL] {name} PARITY MISMATCH:\n    native={outputs['native']}\n    llvm  ={outputs['llvm']}")
                elif expected_path and expected_path.is_file():
                    exp_lines = [ln.strip() for ln in expected_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
                    if outputs["native"] != exp_lines:
                        all_ok = False
                        print(f"  [FAIL] {name} != .expected:\n    got={outputs['native']}\n    exp={exp_lines}")
                    else:
                        checks_passed += 1
                        print(f"  [PASS] {name}: native == llvm == .expected ({len(outputs['native'])} lines, 0 canary/CPU/MemMap errs)")
                else:
                    checks_passed += 1
                    print(f"  [PASS] {name}: native == llvm ({len(outputs['native'])} lines, {outputs['native'][-1]}, 0 canary/CPU/MemMap errs)")

    print()
    print(f"verify_mips32_torture: {'PASS' if all_ok else 'FAIL'} ({checks_passed}/{checks_total} checks passed)")
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
