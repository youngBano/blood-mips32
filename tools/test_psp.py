#!/usr/bin/env python3
"""
Automated three-layer runtime test runner for the Sony PSP (`mipsel-sony-psp`) backend.

Zero external dependencies (Python 3 standard library only).
Orchestrates:
  1. Compile `tests/psp/cases/<name>.blood` -> `<tmp>/<name>.o`
  2. Tier 1 Audit via `tools/psp_elf_audit.py`
  3. Link via `psp-gcc` + `psp-fixup-imports` + `psp-prxgen` (unless `--audit-only`)
  4. Tier 2 Execution via `PPSSPPHeadless` and diff against `<name>.expected`
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import difflib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Dict, List, Optional, Sequence, Tuple

TOOLS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TOOLS_DIR.parent
PSP_TESTS_DIR = REPO_ROOT / "tests" / "psp"
CASES_DIR = PSP_TESTS_DIR / "cases"

sys.path.insert(0, str(TOOLS_DIR))
import psp_elf_audit  # noqa: E402

OUTPUT_LINE_RE = re.compile(r"^(LOG |CANARY_FAIL:|BLOOD_EXIT:)")


@dataclass
class CaseOutcome:
    name: str
    backend: str
    compile_ok: bool = False
    audit_ok: bool = False
    link_ok: Optional[bool] = None
    run_ok: Optional[bool] = None
    diff_ok: Optional[bool] = None
    detail: str = ""
    filtered_output: str = ""

    @property
    def passed(self) -> bool:
        if not (self.compile_ok and self.audit_ok):
            return False
        for flag in (self.link_ok, self.run_ok, self.diff_ok):
            if flag is False:
                return False
        return True


def _to_wsl_path(p: Path) -> str:
    res = subprocess.run(
        ["wsl", "wslpath", "-a", "-u", str(p.resolve())],
        capture_output=True,
        text=True,
        check=True,
    )
    return res.stdout.strip()


def _run_cmd(
    cmd: Sequence[str],
    *,
    cwd: Optional[Path] = None,
    env: Optional[Dict[str, str]] = None,
    timeout: Optional[int] = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(cmd),
        cwd=str(cwd) if cwd else None,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def _discover_cases(flt: Optional[str] = None) -> List[Path]:
    if not CASES_DIR.is_dir():
        return []
    cases = sorted(CASES_DIR.glob("*.blood"))
    if flt:
        cases = [c for c in cases if flt in c.stem]
    return cases


def _auto_detect_blood(explicit: Optional[str]) -> Optional[str]:
    if explicit:
        return explicit
    found = shutil.which("blood")
    if found:
        return found
    for candidate in (
        REPO_ROOT / ".bootstrap" / "blood-psp.exe",
        REPO_ROOT / "blood.exe",
        REPO_ROOT / "blood",
        Path.home() / "AppData" / "Local" / "Programs" / "Blood" / "bin" / "blood.exe",
    ):
        if candidate.is_file():
            return str(candidate)
    return None


def _compile_blood_case(
    blood_bin: str,
    case_path: Path,
    obj_out: Path,
    backend: str,
) -> Tuple[bool, str]:
    pkg_dir = obj_out.parent / f"pkg_{case_path.stem}_{backend}"
    if pkg_dir.exists():
        shutil.rmtree(pkg_dir)
    pkg_dir.mkdir(parents=True, exist_ok=True)
    src_text = case_path.read_text(encoding="utf-8")
    ns_match = re.search(r"^\s*namespace\s+([A-Za-z0-9_.]+)", src_text, re.MULTILINE)
    ns = ns_match.group(1) if ns_match else f"psp_{case_path.stem}"
    (pkg_dir / "package.blood").write_text(
        f'Package {{\n'
        f'    name: "{ns}",\n'
        f'    version: "0.1.0",\n'
        f'    ffi: Ffi {{ symbols: ["blood_test_main", "psp_test_*"] }},\n'
        f'}}\n',
        encoding="utf-8",
    )
    shutil.copy2(case_path, pkg_dir / case_path.name)
    cmd = [
        blood_bin,
        "build",
        f"{ns}.blood_test_main",
        "--target",
        "psp",
        f"--backend={backend}",
        "--emit=obj",
        "-o",
        str(obj_out),
    ]
    env = os.environ.copy()
    try:
        proc = _run_cmd(cmd, cwd=pkg_dir, env=env, timeout=120)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"compile error: {exc}"
    if proc.returncode != 0:
        msg = (proc.stderr or proc.stdout).strip()
        return False, f"compile exited {proc.returncode}: {msg[:300]}"
    if not obj_out.is_file():
        return False, f"compiler succeeded but did not produce {obj_out}"
    return True, ""


def _tool_cmd(tool: str, pspdev: Optional[str], use_wsl: bool) -> List[str]:
    if use_wsl:
        if pspdev:
            return ["wsl", f"{pspdev.rstrip('/')}/bin/{tool}"]
        return ["wsl", tool]
    if pspdev:
        p = Path(pspdev) / "bin" / (f"{tool}.exe" if os.name == "nt" else tool)
        if p.is_file():
            return [str(p)]
        return [str(Path(pspdev) / "bin" / tool)]
    return [tool]


def _fmt_path(p: Path, use_wsl: bool) -> str:
    return _to_wsl_path(p) if use_wsl else str(p.resolve())


def _build_harness_objs(
    tmp_dir: Path, pspdev: Optional[str], use_wsl: bool
) -> Tuple[Path, Path]:
    harness_o = tmp_dir / "harness.o"
    canary_o = tmp_dir / "canary.o"
    gcc = _tool_cmd("psp-gcc", pspdev, use_wsl)
    for src, dst in (
        (PSP_TESTS_DIR / "harness.c", harness_o),
        (PSP_TESTS_DIR / "canary.S", canary_o),
    ):
        if dst.is_file():
            continue
        cmd = [*gcc, "-O2", "-G0", "-c", _fmt_path(src, use_wsl), "-o", _fmt_path(dst, use_wsl)]
        proc = _run_cmd(cmd, timeout=60)
        if proc.returncode != 0:
            raise RuntimeError(
                f"failed to compile {src.name}: {(proc.stderr or proc.stdout).strip()}"
            )
    return harness_o, canary_o


def _link_prx(
    case_o: Path,
    harness_o: Path,
    canary_o: Path,
    out_elf: Path,
    out_prx: Path,
    pspdev: str,
    use_wsl: bool,
) -> Tuple[bool, str]:
    root = pspdev.rstrip("/\\")
    specs = f"{root}/psp/sdk/lib/prxspecs"
    linkfile = f"{root}/psp/sdk/lib/linkfile.prx"
    gcc = _tool_cmd("psp-gcc", pspdev, use_wsl)
    fixup = _tool_cmd("psp-fixup-imports", pspdev, use_wsl)
    prxgen = _tool_cmd("psp-prxgen", pspdev, use_wsl)

    link_cmd = [
        *gcc,
        f"-specs={specs}",
        f"-Wl,-q,-T{linkfile}",
        _fmt_path(harness_o, use_wsl),
        _fmt_path(canary_o, use_wsl),
        _fmt_path(case_o, use_wsl),
        "-lpspsdk",
        "-lc",
        "-lpspuser",
        "-lpspkernel",
        "-o",
        _fmt_path(out_elf, use_wsl),
    ]
    for step_name, cmd in (
        ("psp-gcc", link_cmd),
        ("psp-fixup-imports", [*fixup, _fmt_path(out_elf, use_wsl)]),
        ("psp-prxgen", [*prxgen, _fmt_path(out_elf, use_wsl), _fmt_path(out_prx, use_wsl)]),
    ):
        try:
            proc = _run_cmd(cmd, timeout=60)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return False, f"{step_name} error: {exc}"
        if proc.returncode != 0:
            return False, f"{step_name} exited {proc.returncode}: {(proc.stderr or proc.stdout).strip()[:300]}"
    return True, ""


def _ppsspp_interp_flags(ppsspp_bin: str, use_wsl: bool) -> List[str]:
    """Return CPU interpreter + software graphics flags for PPSSPP 2.0+ or 1.x."""
    cmd = ["wsl", ppsspp_bin, "--version"] if (use_wsl and ppsspp_bin.startswith("/")) else [ppsspp_bin, "--version"]
    major = 2
    try:
        proc = _run_cmd(cmd, timeout=5)
        out = (proc.stdout or "") + "\n" + (proc.stderr or "")
        m = re.search(r"v?(\d+)\.(\d+)", out)
        if m:
            major = int(m.group(1))
    except (OSError, subprocess.TimeoutExpired):
        major = 2
    if major >= 2:
        return ["--cpu=interpreter", "--graphics=software"]
    return ["-i", "--graphics=software"]


def _run_ppsspp(
    prx_path: Path,
    ppsspp_bin: str,
    use_wsl: bool,
    root_dir: Optional[Path] = None,
) -> Tuple[bool, str, str]:
    flags = _ppsspp_interp_flags(ppsspp_bin, use_wsl)
    if root_dir is not None:
        rpath = _to_wsl_path(root_dir) if (use_wsl and ppsspp_bin.startswith("/")) else str(root_dir.resolve())
        flags.append(f"--root={rpath}")
    if use_wsl and ppsspp_bin.startswith("/"):
        cmd = [
            "wsl",
            ppsspp_bin,
            *flags,
            "--timeout-wall=5",
            "--timeout-emulated=5",
            _to_wsl_path(prx_path),
        ]
    else:
        cmd = [
            ppsspp_bin,
            *flags,
            "--timeout-wall=5",
            "--timeout-emulated=5",
            str(prx_path.resolve()),
        ]
    try:
        proc = _run_cmd(cmd, timeout=15)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, "", f"PPSSPPHeadless error: {exc}"

    combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
    kept = [line.strip() for line in combined.splitlines() if OUTPUT_LINE_RE.match(line.strip())]
    filtered = "\n".join(kept) + ("\n" if kept else "")

    if proc.returncode != 0:
        return False, filtered, f"PPSSPPHeadless exited {proc.returncode}"
    if any(line.startswith("CANARY_FAIL:") for line in kept):
        canary_line = next(l for l in kept if l.startswith("CANARY_FAIL:"))
        return False, filtered, f"O32 register canary failed: {canary_line}"
    if not any(line.startswith("BLOOD_EXIT:") for line in kept):
        return False, filtered, "missing BLOOD_EXIT: line (crash or hang)"
    return True, filtered, ""


def _status_str(val: Optional[bool]) -> str:
    if val is None:
        return "SKIP"
    return "PASS" if val else "FAIL"


def _print_summary(outcomes: Sequence[CaseOutcome]) -> None:
    print(f"\n{'CASE':<24} {'BACKEND':<8} {'AUDIT':<6} {'LINK':<6} {'RUN':<6} {'DIFF':<6} DETAIL")
    print("-" * 86)
    for o in outcomes:
        print(
            f"{o.name:<24} {o.backend:<8} "
            f"{_status_str(o.audit_ok):<6} "
            f"{_status_str(o.link_ok):<6} "
            f"{_status_str(o.run_ok):<6} "
            f"{_status_str(o.diff_ok):<6} "
            f"{o.detail}"
        )


def _run_self_test() -> int:
    print("Running psp_elf_audit --self-test...")
    rc = psp_elf_audit.run_self_test()
    if rc != 0:
        return rc
    cases = _discover_cases()
    print(f"Discovered {len(cases)} PSP test cases in {CASES_DIR}:")
    missing_expected = []
    for c in cases:
        exp = c.with_suffix(".expected")
        ok = exp.is_file()
        print(f"  [{'OK' if ok else 'MISSING .expected'}] {c.name}")
        if not ok:
            missing_expected.append(c.name)
    if len(cases) < 7 or missing_expected:
        print(
            f"FAIL: expected >=7 test cases with .expected files (found {len(cases)}, missing={missing_expected})",
            file=sys.stderr,
        )
        return 1
    print("test_psp self-test: PASS")
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Three-layer PSP runtime test runner for Blood (mipsel-sony-psp)."
    )
    parser.add_argument(
        "--backend",
        choices=("llvm", "native", "both"),
        default="llvm",
        help="Codegen backend to test (default: llvm)",
    )
    parser.add_argument("--blood", help="Path to blood compiler binary")
    parser.add_argument(
        "--pspdev",
        default=os.environ.get("PSPDEV", ""),
        help="Path to PSPDEV root (defaults to $PSPDEV)",
    )
    parser.add_argument(
        "--ppsspp",
        default=os.environ.get("PPSSPP_HEADLESS", "PPSSPPHeadless"),
        help="Path to PPSSPPHeadless (defaults to $PPSSPP_HEADLESS or PATH)",
    )
    parser.add_argument(
        "--wsl",
        action="store_true",
        help="Invoke psp-gcc / psp-fixup-imports / psp-prxgen (and Linux PPSSPPHeadless) via WSL",
    )
    parser.add_argument(
        "--audit-only",
        action="store_true",
        help="Run Compile + Tier 1 ELF/ISA audit only (no pspdev or PPSSPP required)",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run psp_elf_audit self-test and validate test case discovery",
    )
    parser.add_argument("--filter", help="Run only cases whose stem contains this substring")
    parser.add_argument("--keep-tmp", action="store_true", help="Keep temporary build directory")
    args = parser.parse_args(argv)

    if args.self_test:
        return _run_self_test()

    blood_bin = _auto_detect_blood(args.blood)
    if not blood_bin:
        print(
            "ERROR: could not locate `blood` binary. Pass --blood <path> or add it to PATH.",
            file=sys.stderr,
        )
        return 2

    cases = _discover_cases(args.filter)
    if not cases:
        print(f"ERROR: no test cases found in {CASES_DIR}", file=sys.stderr)
        return 2

    if not args.audit_only and not args.pspdev:
        print(
            "ERROR: $PSPDEV is not set. Pass --pspdev <path> or use --audit-only.",
            file=sys.stderr,
        )
        return 2

    tmp_obj = tempfile.TemporaryDirectory(prefix="blood_psp_test_")
    tmp_dir = Path(tmp_obj.name)
    backends = ["llvm", "native"] if args.backend == "both" else [args.backend]
    outcomes: List[CaseOutcome] = []
    outputs_by_case: Dict[str, Dict[str, str]] = {}

    try:
        harness_o: Optional[Path] = None
        canary_o: Optional[Path] = None
        if not args.audit_only:
            harness_o, canary_o = _build_harness_objs(tmp_dir, args.pspdev, args.wsl)

        for case_path in cases:
            expected_path = case_path.with_suffix(".expected")
            expected_text = expected_path.read_text(encoding="utf-8") if expected_path.is_file() else ""

            for backend in backends:
                out = CaseOutcome(name=case_path.stem, backend=backend)
                work = tmp_dir / f"{case_path.stem}_{backend}"
                work.mkdir(parents=True, exist_ok=True)
                obj_path = work / f"{case_path.stem}.o"

                ok, err = _compile_blood_case(blood_bin, case_path, obj_path, backend)
                out.compile_ok = ok
                if not ok:
                    out.detail = err
                    outcomes.append(out)
                    continue

                audit_res = psp_elf_audit.audit_file(obj_path)
                out.audit_ok = audit_res.ok
                if not audit_res.ok:
                    out.detail = "; ".join(audit_res.errors[:2])
                    outcomes.append(out)
                    continue

                if args.audit_only:
                    outcomes.append(out)
                    continue

                assert harness_o is not None and canary_o is not None
                elf_path = work / f"{case_path.stem}.elf"
                prx_path = work / f"{case_path.stem}.prx"
                link_ok, link_err = _link_prx(
                    obj_path, harness_o, canary_o, elf_path, prx_path, args.pspdev, args.wsl
                )
                out.link_ok = link_ok
                if not link_ok:
                    out.detail = link_err
                    outcomes.append(out)
                    continue

                run_ok, filtered, run_err = _run_ppsspp(prx_path, args.ppsspp, args.wsl)
                out.run_ok = run_ok
                out.filtered_output = filtered
                outputs_by_case.setdefault(case_path.stem, {})[backend] = filtered
                if not run_ok:
                    out.detail = run_err
                    outcomes.append(out)
                    continue

                if filtered == expected_text:
                    out.diff_ok = True
                else:
                    out.diff_ok = False
                    diff = "".join(
                        difflib.unified_diff(
                            expected_text.splitlines(keepends=True),
                            filtered.splitlines(keepends=True),
                            fromfile=expected_path.name,
                            tofile="actual",
                        )
                    )
                    out.detail = f"output mismatch:\n{diff.strip()}"
                outcomes.append(out)

        # Differential check when --backend both
        diff_mismatch = False
        if args.backend == "both" and not args.audit_only:
            for stem, by_be in outputs_by_case.items():
                if "llvm" in by_be and "native" in by_be and by_be["llvm"] != by_be["native"]:
                    diff_mismatch = True
                    print(f"DIFFERENTIAL FAIL [{stem}]: llvm vs native outputs diverged!", file=sys.stderr)

        _print_summary(outcomes)
        if args.keep_tmp:
            print(f"\nKept temporary artifacts in: {tmp_dir}")
            tmp_obj._finalizer.detach()  # type: ignore[attr-defined]
        return 0 if (all(o.passed for o in outcomes) and not diff_mismatch) else 1
    finally:
        if not args.keep_tmp:
            tmp_obj.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
