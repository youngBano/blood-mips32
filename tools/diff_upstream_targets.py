#!/usr/bin/env python3
"""
True upstream-vs-fork differential test and cross-target IR runner for x64, arm64, and wasm32.

Zero external dependencies (Python 3 stdlib only). Zero hardcoded machine paths.

Compares:
  1. Per-test verdicts across unmodified compiler suites run on clean upstream (`~/repo/blood`
     at BASE_SHA, cached per BASE_SHA + suite) vs. the fork (`~/repo/blood-mips32`).
     - UPSTREAM=PASS & FORK=FAIL|REFUSED -> FORK_REGRESSION (HARD FAIL, printed verbatim)
     - UPSTREAM=FAIL|REFUSED & FORK=FAIL|REFUSED -> PREEXISTING_UPSTREAM (counted separately)
     - UPSTREAM=PASS & FORK=PASS -> PARITY_OK
  2. Cross-target LLVM IR & cdylib header differential check on x86_64, aarch64, and wasm32
     using a shared neutral Blood fixture.
"""

from __future__ import annotations

import argparse
import difflib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

# Keep in sync with tools/audit_upstream_integrity.py
ALLOWLISTED_UPSTREAM_TESTS: Set[str] = {
    "compiler/asm/obj_elf64_tests.blood",
    "compiler/bir/local_operands_tests.blood",
    "compiler/cfg/cfg_tests.blood",
    "compiler/cfg/emit_bir_tests.blood",
    "compiler/codegen/codegen_tests.blood",
    "compiler/codegen/target_profile_tests.blood",
    "compiler/drive_core/target_tests.blood",
    "compiler/emit/cc_tests.blood",
    "compiler/emit/dev_routes_tests.blood",
    "compiler/ir/intrinsics_tests.blood",
    "compiler/link/op_operands_tests.blood",
    "compiler/llvm/target_profile_tests.blood",
    "compiler/resolve/items_tests.blood",
}

FAST_SUITES: Dict[str, List[str]] = {
    "bir": ["compiler/bir"],
    "ir": ["compiler/ir"],
    "cfg": ["compiler/cfg"],
    "codegen": ["compiler/codegen"],
    "asm": ["compiler/asm"],
    "emit_core": [
        "compiler/emit/cc_tests.blood",
        "compiler/emit/cdylib_header_tests.blood",
        "compiler/emit/direct_tests.blood",
        "compiler/emit/dev_routes_tests.blood",
    ],
    "link": ["compiler/link"],
    "drive_core": ["compiler/drive_core"],
    "resolve": ["compiler/resolve"],
    "llvm_core": [
        "compiler/llvm/llvm_consts_tests.blood",
        "compiler/llvm/llvm_const_struct_tests.blood",
        "compiler/llvm/llvm_ccall_tests.blood",
        "compiler/llvm/llvm_caggregate_tests.blood",
        "compiler/llvm/llvm_abi_tests.blood",
        "compiler/llvm/llvm_body_tests.blood",
        "compiler/llvm/llvm_aapcs64_hfa_align_tests.blood",
        "compiler/llvm/llvm_wasm32_tests.blood",
        "compiler/llvm/llvm_wasm32_gep_tests.blood",
        "compiler/llvm/llvm_wasm_rt_tests.blood",
        "compiler/llvm/freestanding_tests.blood",
        "compiler/llvm/cdylib_trap_abi_tests.blood",
        "compiler/llvm/dual_target_tear_tests.blood",
        "compiler/llvm/target_profile_tests.blood",
        "compiler/llvm/volatile_tests.blood",
    ],
    "query_core": [
        "compiler/query/stage/expand_tests.blood",
        "compiler/query/session/close_tests.blood",
        "compiler/query/stage_unit_tests.blood",
        "compiler/query/wire_variant_lock_tests.blood",
        "compiler/query/close/target_prune_tests.blood",
        "compiler/query/stage/export_sig_tests.blood",
    ],
    "prove": ["compiler/prove"],
    "syntax": ["compiler/syntax"],
}

FULL_SUITES: Dict[str, List[str]] = {
    "bir": ["compiler/bir"],
    "ir": ["compiler/ir"],
    "cfg": ["compiler/cfg"],
    "codegen": ["compiler/codegen"],
    "asm": ["compiler/asm"],
    "emit": ["compiler/emit"],
    "link": ["compiler/link"],
    "drive_core": ["compiler/drive_core"],
    "resolve": ["compiler/resolve"],
    "llvm": ["compiler/llvm"],
    "query": ["compiler/query"],
    "prove": ["compiler/prove"],
    "syntax": ["compiler/syntax"],
}

CROSS_IR_TARGETS: List[str] = [
    "x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-gnu",
    "wasm32-unknown-unknown",
]

NEUTRAL_PACKAGE_BLOOD = """Package {
    name: "diff_probe"
    entry: "diff_probe.main"
    ffi: Ffi {
        symbols: ["ext_*", "diff_probe_*"]
    }
}
"""

NEUTRAL_LIB_BLOOD = """namespace diff_probe;

@repr(C)
pub struct ProbePair {
    pub a: i32,
    pub b: i32,
}

pub enum ProbeOpt<T> {
    None,
    Some(T),
}

const DEFAULT_PAIR: ProbePair = ProbePair { a: 17, b: 25 }

extern service ExtProbe {
    fn ext_mix(x: i32, y: i32) -> i32 = "ext_mix"
}

priv fn unwrap_or(o: ProbeOpt<i32>, fallback: i32) -> i32 {
    match o {
        .Some(v) => v,
        .None => fallback,
    }
}

@export("diff_probe_entry")
pub fn diff_probe_entry(x: i32, f: f32, d: f64) -> i64 {
    let bx = std.i32.black_box(x)
    let bf = std.f32.black_box(f)
    let bd = std.f64.black_box(d)
    std.sync.fence(std.sync.Ordering.SeqCst)
    let base = DEFAULT_PAIR.a + DEFAULT_PAIR.b
    let opt: ProbeOpt<i32> = if bx > 0 { ProbeOpt.Some(bx + base) } else { ProbeOpt.None }
    let v = unwrap_or(opt, base)
    let fi = bf.to_i32()
    let di = bd.to_i64()
    (v + fi).to_i64() + di
}

@export("diff_probe_ext_call")
pub fn diff_probe_ext_call(a: i32, b: i32) -> i32 {
    provide { ExtProbe } {
        ExtProbe.ext_mix(a, b) + DEFAULT_PAIR.a
    }
}

pub fn main() -> u8 {
    let r = diff_probe_entry(5, 1.5, 2.25) + diff_probe_ext_call(3, 4).to_i64()
    (r & 0xFFi64).to_u8()
}
"""


def run_git(repo: Path, args: List[str]) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(repo),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed in {repo}: {proc.stderr.strip()}")
    return proc.stdout.strip()


def find_vcvars64() -> Optional[Path]:
    if os.name != "nt":
        return None
    if os.environ.get("VCINSTALLDIR"):
        return None  # Already in MSVC environment.
    pf86 = os.environ.get("ProgramFiles(x86)") or os.environ.get("ProgramFiles")
    if not pf86:
        return None
    vswhere = Path(pf86) / "Microsoft Visual Studio" / "Installer" / "vswhere.exe"
    if vswhere.is_file():
        proc = subprocess.run(
            [
                str(vswhere),
                "-latest",
                "-products",
                "*",
                "-requires",
                "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
                "-property",
                "installationPath",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        if proc.returncode == 0 and proc.stdout.strip():
            cand = Path(proc.stdout.strip().splitlines()[0]) / "VC" / "Auxiliary" / "Build" / "vcvars64.bat"
            if cand.is_file():
                return cand
    vs_root = Path(pf86) / "Microsoft Visual Studio"
    if vs_root.is_dir():
        for cand in sorted(vs_root.glob("*/*/VC/Auxiliary/Build/vcvars64.bat"), reverse=True):
            if cand.is_file():
                return cand
    return None


def build_host_env() -> Dict[str, str]:
    env = dict(os.environ)
    vcvars = find_vcvars64()
    if vcvars is not None:
        proc = subprocess.run(
            f'call "{vcvars}" >nul && set',
            shell=True,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        if proc.returncode != 0:
            raise RuntimeError(f"vcvars64.bat failed: {proc.stderr.strip()}")
        env = {}
        for line in proc.stdout.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                env[k] = v
    # Always unset BLOOD_CC for host MSVC runs so MSYS2 clang never intercepts MSVC tests.
    for key in list(env.keys()):
        if key.upper() == "BLOOD_CC":
            del env[key]
    return env


def locate_compiler(repo: Path, preferred: List[str]) -> Path:
    for rel in preferred:
        cand = repo / rel
        if cand.is_file():
            return cand
    raise FileNotFoundError(f"No compiler binary found in {repo} (tried: {', '.join(preferred)})")


def normalize_test_status(choice: Dict[str, Any]) -> Tuple[str, str]:
    refusal = str(choice.get("refusal") or "").strip()
    if refusal:
        return "REFUSED", refusal
    obs = choice.get("observation") or {}
    stop = str(obs.get("stop") or "").strip()
    if stop == "Complete":
        return "PASS", ""
    if stop in ("Skipped", "Skip"):
        return "SKIP", str(obs.get("detail") or "")
    detail_parts = []
    if stop:
        detail_parts.append(f"stop={stop}")
    for field in ("detail", "stderr", "stdout"):
        val = str(obs.get(field) or "").strip()
        if val:
            detail_parts.append(f"{field}: {val[:600]}")
    return "FAIL", " | ".join(detail_parts) if detail_parts else "unknown failure"


def parse_blood_test_json(raw_stdout: str) -> Dict[str, Any]:
    # blood test --json emits one JSON object on stdout (possibly preceded by blank lines).
    text = raw_stdout.strip()
    start = text.find("{")
    end = text.rfind("}")
    if start < 0 or end < start:
        raise ValueError(f"No JSON object found in blood test output (len={len(raw_stdout)}): {text[:400]}")
    return json.loads(text[start : end + 1])


def run_suite(
    repo: Path,
    compiler: Path,
    targets: List[str],
    base_env: Dict[str, str],
) -> Dict[str, Any]:
    env = dict(base_env)
    std_store = repo / ".bootstrap" / "std-store"
    if std_store.is_dir():
        env["BLOOD_STD_STORE"] = str(std_store)
    t0 = time.monotonic()
    cmd = [str(compiler), "test", "--json", *targets]
    proc = subprocess.run(
        cmd,
        cwd=str(repo),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    elapsed = round(time.monotonic() - t0, 2)
    try:
        payload = parse_blood_test_json(proc.stdout)
    except Exception as exc:
        return {
            "parse_error": str(exc),
            "exit_code": proc.returncode,
            "elapsed_s": elapsed,
            "stderr": proc.stderr[-1000:],
            "tests": {},
            "refusals": [],
        }

    tests: Dict[str, Dict[str, str]] = {}
    parsed_counts = {"PASS": 0, "FAIL": 0, "SKIP": 0, "REFUSED": 0}
    for ch in payload.get("choices") or []:
        rel_path = str(ch.get("path") or "").replace("\\", "/")
        name = str(ch.get("name") or "")
        key = f"{rel_path}::{name}"
        status, detail = normalize_test_status(ch)
        parsed_counts[status] = parsed_counts.get(status, 0) + 1
        tests[key] = {"path": rel_path, "name": name, "status": status, "detail": detail}

    top_refusals = payload.get("refusals") or []
    summary_passed = int(payload.get("passed", 0))
    summary_failed = int(payload.get("failed", 0))
    summary_skipped = int(payload.get("skipped", 0))
    summary_refused = int(payload.get("refused", 0))

    # Cross-check parsed counts against JSON summary counters and top-level refusals.
    counter_mismatch: List[str] = []
    if parsed_counts["PASS"] != summary_passed:
        counter_mismatch.append(f"PASS parsed={parsed_counts['PASS']} vs summary={summary_passed}")
    if parsed_counts["FAIL"] != summary_failed:
        counter_mismatch.append(f"FAIL parsed={parsed_counts['FAIL']} vs summary={summary_failed}")
    if parsed_counts["SKIP"] != summary_skipped:
        counter_mismatch.append(f"SKIP parsed={parsed_counts['SKIP']} vs summary={summary_skipped}")
    if parsed_counts["REFUSED"] + len(top_refusals) < summary_refused:
        counter_mismatch.append(
            f"REFUSED parsed={parsed_counts['REFUSED']}+top={len(top_refusals)} vs summary={summary_refused}"
        )

    return {
        "exit_code": proc.returncode,
        "elapsed_s": elapsed,
        "passed": summary_passed,
        "failed": summary_failed,
        "skipped": summary_skipped,
        "refused": summary_refused,
        "refusals": top_refusals,
        "counter_mismatch": "; ".join(counter_mismatch),
        "tests": tests,
    }


def norm_digits(s: str) -> str:
    return re.sub(r"\d+", "<N>", s)


def diff_suite_results(
    suite_name: str,
    up: Dict[str, Any],
    fk: Dict[str, Any],
) -> Dict[str, Any]:
    up_tests: Dict[str, Dict[str, str]] = up.get("tests") or {}
    fk_tests: Dict[str, Dict[str, str]] = fk.get("tests") or {}

    counts = {
        "PARITY_OK": 0,
        "PARITY_SKIP": 0,
        "PREEXISTING_UPSTREAM": 0,
        "FORK_FIXED": 0,
        "ADDITIVE_RENAMED": 0,
        "FORK_ONLY_PASS": 0,
        "FORK_ONLY_FAIL": 0,
        "FORK_MISSING": 0,
        "FORK_REGRESSION": 0,
    }
    regressions: List[Dict[str, str]] = []
    preexisting: List[Dict[str, str]] = []
    additive_renamed: List[Dict[str, str]] = []
    missing: List[Dict[str, str]] = []
    fork_only_fails: List[Dict[str, str]] = []

    if up.get("parse_error") or fk.get("parse_error") or up.get("counter_mismatch") or fk.get("counter_mismatch"):
        counts["FORK_REGRESSION"] += 1
        regressions.append(
            {
                "key": f"{suite_name}::<runner>",
                "detail": (
                    f"up_err={up.get('parse_error')} fk_err={fk.get('parse_error')} "
                    f"up_mismatch={up.get('counter_mismatch')} fk_mismatch={fk.get('counter_mismatch')} "
                    f"fk_stderr={fk.get('stderr', '')}"
                ),
            }
        )
        return {
            "suite": suite_name,
            "counts": counts,
            "regressions": regressions,
            "preexisting": preexisting,
            "additive_renamed": additive_renamed,
            "missing": missing,
            "fork_only_fails": fork_only_fails,
            "up_s": up.get("elapsed_s", 0),
            "fk_s": fk.get("elapsed_s", 0),
        }

    # Check top-level refusals (e.g. module-level parse/check refusal preventing tests from running).
    up_top_ref = up.get("refusals") or []
    fk_top_ref = fk.get("refusals") or []
    if len(fk_top_ref) > len(up_top_ref):
        counts["FORK_REGRESSION"] += 1
        regressions.append(
            {
                "key": f"{suite_name}::<top-level-refusal>",
                "detail": f"fork had {len(fk_top_ref)} top-level refusals vs upstream {len(up_top_ref)}: {fk_top_ref[:3]}",
            }
        )

    matched_fk_keys: Set[str] = set()
    # Build lookup by (path, norm_digits(name)) for allowlisted additive tests.
    fk_by_norm: Dict[Tuple[str, str], List[str]] = {}
    for fk_key, fk_item in fk_tests.items():
        fk_by_norm.setdefault((fk_item["path"], norm_digits(fk_item["name"])), []).append(fk_key)

    for key, up_item in sorted(up_tests.items()):
        up_st = up_item["status"]
        fk_item = fk_tests.get(key)
        if fk_item is None:
            # Check strictly additive rename in allowlisted upstream test file.
            if up_item["path"] in ALLOWLISTED_UPSTREAM_TESTS:
                cands = [
                    k
                    for k in fk_by_norm.get((up_item["path"], norm_digits(up_item["name"])), [])
                    if k not in matched_fk_keys and k not in up_tests
                ]
                if len(cands) == 1:
                    fk_key = cands[0]
                    fk_item = fk_tests[fk_key]
                    matched_fk_keys.add(fk_key)
                    if up_st == "PASS" and fk_item["status"] == "PASS":
                        counts["ADDITIVE_RENAMED"] += 1
                        additive_renamed.append(
                            {"upstream": key, "fork": fk_key}
                        )
                        continue
            counts["FORK_MISSING"] += 1
            missing.append({"key": key, "up_status": up_st})
            continue

        matched_fk_keys.add(key)
        fk_st = fk_item["status"]
        if up_st == "PASS" and fk_st == "PASS":
            counts["PARITY_OK"] += 1
        elif up_st == "SKIP" and fk_st == "SKIP":
            counts["PARITY_SKIP"] += 1
        elif up_st == "PASS" and fk_st in ("FAIL", "REFUSED"):
            counts["FORK_REGRESSION"] += 1
            regressions.append({"key": key, "status": fk_st, "detail": fk_item["detail"]})
        elif up_st in ("FAIL", "REFUSED") and fk_st in ("FAIL", "REFUSED"):
            if up_st == fk_st:
                counts["PREEXISTING_UPSTREAM"] += 1
                preexisting.append({"key": key, "up_detail": up_item["detail"], "fk_detail": fk_item["detail"]})
            else:
                # Require exact status match so FAIL -> REFUSED (or REFUSED -> FAIL) is caught as a regression.
                counts["FORK_REGRESSION"] += 1
                regressions.append(
                    {"key": key, "status": f"{up_st}->{fk_st}", "detail": fk_item["detail"]}
                )
        elif up_st in ("FAIL", "REFUSED") and fk_st == "PASS":
            counts["FORK_FIXED"] += 1
        elif up_st == "SKIP" and fk_st == "PASS":
            counts["PARITY_OK"] += 1
        else:
            counts["FORK_REGRESSION"] += 1
            regressions.append(
                {"key": key, "status": f"{up_st}->{fk_st}", "detail": fk_item["detail"]}
            )

    for key, fk_item in sorted(fk_tests.items()):
        if key in matched_fk_keys:
            continue
        if fk_item["status"] in ("PASS", "SKIP"):
            counts["FORK_ONLY_PASS"] += 1
        else:
            counts["FORK_ONLY_FAIL"] += 1
            fork_only_fails.append({"key": key, "status": fk_item["status"], "detail": fk_item["detail"]})

    return {
        "suite": suite_name,
        "counts": counts,
        "regressions": regressions,
        "preexisting": preexisting,
        "additive_renamed": additive_renamed,
        "missing": missing,
        "fork_only_fails": fork_only_fails,
        "up_s": up.get("elapsed_s", 0),
        "fk_s": fk.get("elapsed_s", 0),
    }


def normalize_ll(text: str, temp_root: str) -> str:
    # Normalize only ephemeral temp directory paths and line endings.
    s = text.replace("\r\n", "\n")
    s = s.replace(temp_root.replace("\\", "/"), "<TMP>")
    s = s.replace(temp_root, "<TMP>")
    return s


def run_cross_target_ir_diff(
    upstream_repo: Path,
    fork_repo: Path,
    up_compiler: Path,
    fk_compiler: Path,
    base_env: Dict[str, str],
) -> Tuple[bool, List[str]]:
    lines: List[str] = ["=== Cross-Target LLVM IR Differential Check (x86_64 / aarch64 / wasm32) ==="]
    all_ok = True

    with tempfile.TemporaryDirectory(prefix="blood_diff_ir_", ignore_cleanup_errors=True) as tmp_str:
        tmp = Path(tmp_str)
        pkg_dir = tmp / "probe"
        pkg_dir.mkdir(parents=True, exist_ok=True)
        (pkg_dir / "package.blood").write_text(NEUTRAL_PACKAGE_BLOOD, encoding="utf-8")
        (pkg_dir / "lib.blood").write_text(NEUTRAL_LIB_BLOOD, encoding="utf-8")

        for triple in CROSS_IR_TARGETS:
            up_out = tmp / f"up_{triple}"
            fk_out = tmp / f"fk_{triple}"
            up_db = tmp / f"up_db_{triple}"
            fk_db = tmp / f"fk_db_{triple}"

            results: Dict[str, Tuple[int, str, Path]] = {}
            for label, repo, comp, out_dir, db_dir in [
                ("upstream", upstream_repo, up_compiler, up_out, up_db),
                ("fork", fork_repo, fk_compiler, fk_out, fk_db),
            ]:
                env = dict(base_env)
                std_store = repo / ".bootstrap" / "std-store"
                if std_store.is_dir():
                    env["BLOOD_STD_STORE"] = str(std_store)
                proc = subprocess.run(
                    [
                        str(comp),
                        "build",
                        "lib.blood",
                        "--target",
                        triple,
                        "--emit",
                        "ir",
                        "-o",
                        str(out_dir),
                        "--db",
                        str(db_dir),
                    ],
                    cwd=str(pkg_dir),
                    env=env,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                )
                results[label] = (proc.returncode, (proc.stdout + "\n" + proc.stderr).strip(), out_dir)

            up_rc, up_log, _ = results["upstream"]
            fk_rc, fk_log, _ = results["fork"]
            if up_rc != 0 or fk_rc != 0:
                all_ok = False
                lines.append(f"  FAIL  {triple}: build failed (upstream rc={up_rc}, fork rc={fk_rc})")
                if up_rc != 0:
                    lines.append(f"        upstream: {up_log[:400]}")
                if fk_rc != 0:
                    lines.append(f"        fork:     {fk_log[:400]}")
                continue

            up_files = {p.relative_to(up_out).as_posix(): p for p in sorted(up_out.rglob("*.ll"))}
            fk_files = {p.relative_to(fk_out).as_posix(): p for p in sorted(fk_out.rglob("*.ll"))}
            all_names = sorted(set(up_files.keys()) | set(fk_files.keys()))
            if len(all_names) == 0:
                all_ok = False
                lines.append(f"  FAIL  {triple}: 0 .ll shards emitted (silent empty-output failure)")
                continue
            drifts: List[str] = []
            for rel in all_names:
                if rel not in up_files:
                    drifts.append(f"extra shard in fork: {rel}")
                    continue
                if rel not in fk_files:
                    drifts.append(f"missing shard in fork: {rel}")
                    continue
                up_txt = normalize_ll(up_files[rel].read_text(encoding="utf-8", errors="replace"), tmp_str)
                fk_txt = normalize_ll(fk_files[rel].read_text(encoding="utf-8", errors="replace"), tmp_str)
                if up_txt != fk_txt:
                    diff_lines = list(
                        difflib.unified_diff(
                            up_txt.splitlines(),
                            fk_txt.splitlines(),
                            fromfile=f"upstream/{rel}",
                            tofile=f"fork/{rel}",
                            n=2,
                        )
                    )
                    drifts.append(f"drift in {rel} ({len(diff_lines)} diff lines):")
                    drifts.extend(f"        {dl}" for dl in diff_lines[:30])

            if drifts:
                all_ok = False
                lines.append(f"  DRIFT {triple} ({len(all_names)} .ll shards):")
                lines.extend(f"        {d}" if not d.startswith("        ") else d for d in drifts[:40])
            else:
                lines.append(f"  PASS  {triple}: {len(all_names)} .ll shard(s) 100% byte-identical")

            # Also diff --emit cdylib --emit-header <hdr> C header across x86_64/aarch64/wasm32.
            hdr_results: Dict[str, Tuple[int, str, Path]] = {}
            for label, repo, comp, suffix in [
                ("upstream", upstream_repo, up_compiler, "up"),
                ("fork", fork_repo, fk_compiler, "fk"),
            ]:
                env = dict(base_env)
                std_store = repo / ".bootstrap" / "std-store"
                if std_store.is_dir():
                    env["BLOOD_STD_STORE"] = str(std_store)
                hdr_dir = tmp / suffix
                hdr_dir.mkdir(parents=True, exist_ok=True)
                hdr_path = hdr_dir / f"{triple}.h"
                out_lib = hdr_dir / f"cdylib_{triple}.a"
                db_cdylib = tmp / f"{suffix}_cdylib_db_{triple}"
                proc = subprocess.run(
                    [
                        str(comp),
                        "build",
                        "diff_probe",
                        "--target",
                        triple,
                        "--emit",
                        "staticlib",
                        "--emit-header",
                        str(hdr_path),
                        "-o",
                        str(out_lib),
                        "--db",
                        str(db_cdylib),
                    ],
                    cwd=str(pkg_dir),
                    env=env,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                )
                hdr_results[label] = (proc.returncode, (proc.stdout + "\n" + proc.stderr).strip(), hdr_path)

            up_hrc, up_hlog, up_hdr = hdr_results["upstream"]
            fk_hrc, fk_hlog, fk_hdr = hdr_results["fork"]
            if triple.startswith("wasm32") and up_hrc != 0 and fk_hrc == up_hrc and up_hlog == fk_hlog:
                lines.append(f"  PASS  {triple} staticlib header refusal: 100% identical upstream/fork refusal")
            elif up_hrc != 0 or fk_hrc != 0 or not up_hdr.is_file() or not fk_hdr.is_file():
                all_ok = False
                lines.append(
                    f"  FAIL  {triple} cdylib header: up_rc={up_hrc} (exists={up_hdr.is_file()}), "
                    f"fk_rc={fk_hrc} (exists={fk_hdr.is_file()})"
                )
                if up_hrc != 0:
                    lines.append(f"        upstream: {up_hlog[:300]}")
                if fk_hrc != 0:
                    lines.append(f"        fork:     {fk_hlog[:300]}")
            else:
                up_htxt = normalize_ll(up_hdr.read_text(encoding="utf-8", errors="replace"), tmp_str)
                fk_htxt = normalize_ll(fk_hdr.read_text(encoding="utf-8", errors="replace"), tmp_str)
                if not up_htxt.strip():
                    all_ok = False
                    lines.append(f"  FAIL  {triple} cdylib header: empty .h emitted")
                elif up_htxt != fk_htxt:
                    all_ok = False
                    hdiff = list(
                        difflib.unified_diff(
                            up_htxt.splitlines(),
                            fk_htxt.splitlines(),
                            fromfile=f"upstream/{triple}.h",
                            tofile=f"fork/{triple}.h",
                            n=2,
                        )
                    )
                    lines.append(f"  DRIFT {triple} cdylib header ({len(hdiff)} diff lines):")
                    lines.extend(f"        {dl}" for dl in hdiff[:30])
                else:
                    lines.append(f"  PASS  {triple} cdylib header: 100% byte-identical ({len(up_htxt.splitlines())} lines)")

    return all_ok, lines


def main() -> int:
    default_upstream = os.environ.get("BLOOD_UPSTREAM_DIR") or str(Path.home() / "repo" / "blood")
    default_fork = os.environ.get("BLOOD_FORK_DIR") or str(Path(__file__).resolve().parent.parent)
    default_cache = str(Path.home() / "repo" / ".blood-upstream-cache")

    parser = argparse.ArgumentParser(
        description="Run upstream-vs-fork differential tests and cross-target IR checks."
    )
    parser.add_argument("--upstream", default=default_upstream, help="Clean upstream repo directory")
    parser.add_argument("--fork", default=default_fork, help="Fork repo directory")
    parser.add_argument("--cache-dir", default=default_cache, help="Upstream verdict cache directory")
    parser.add_argument("--mode", choices=["fast", "full"], default="fast", help="Suite coverage mode")
    parser.add_argument("--suite", action="append", default=[], help="Specific suite name(s) to run")
    parser.add_argument("--no-cache", action="store_true", help="Ignore cached upstream suite results")
    parser.add_argument("--skip-tests", action="store_true", help="Skip compiler test suites")
    parser.add_argument("--skip-codegen-diff", action="store_true", help="Skip cross-target IR diff")
    args = parser.parse_args()

    upstream_repo = Path(args.upstream).resolve()
    fork_repo = Path(args.fork).resolve()
    cache_root = Path(args.cache_dir).resolve()

    up_sha = run_git(upstream_repo, ["rev-parse", "HEAD"])
    fk_sha = run_git(fork_repo, ["rev-parse", "HEAD"])
    up_compiler = locate_compiler(upstream_repo, [".bootstrap/blood.exe", ".bootstrap/blood"])
    fk_compiler = locate_compiler(fork_repo, [".bootstrap/blood-psp.exe", ".bootstrap/blood.exe", ".bootstrap/blood"])

    base_env = build_host_env()

    print("=== Upstream-vs-Fork Differential Verification ===")
    print(f"Upstream: {upstream_repo.name} @ {up_sha[:12]} ({up_compiler.name})")
    print(f"Fork:     {fork_repo.name} @ {fk_sha[:12]} ({fk_compiler.name})")
    print(f"Mode:     {args.mode}")
    print()

    suite_map = FULL_SUITES if args.mode == "full" else FAST_SUITES
    if args.suite:
        selected = []
        for s in args.suite:
            if s not in suite_map:
                # Allow selecting from either map if explicitly named.
                alt = FULL_SUITES if args.mode == "fast" else FAST_SUITES
                if s in alt:
                    suite_map = {**suite_map, s: alt[s]}
                else:
                    print(f"ERROR: unknown suite '{s}' (available: {', '.join(sorted(suite_map))})", file=sys.stderr)
                    return 2
            selected.append(s)
    else:
        selected = list(suite_map.keys())

    overall_ok = True
    t_total = time.monotonic()

    if not args.skip_tests:
        cache_dir = cache_root / up_sha
        cache_dir.mkdir(parents=True, exist_ok=True)

        header = (
            f"{'Suite':<12} {'PARITY_OK':>9} {'SKIP':>5} {'PREEXIST':>8} "
            f"{'ADD_REN':>7} {'FK_ONLY':>7} {'REGRESS':>7} {'MISS':>5} {'Up(s)':>6} {'Fk(s)':>6}"
        )
        print(header)
        print("-" * len(header))

        totals: Dict[str, int] = {}
        all_regressions: List[Tuple[str, Dict[str, str]]] = []
        all_preexisting: List[Tuple[str, Dict[str, str]]] = []
        all_renamed: List[Tuple[str, Dict[str, str]]] = []
        all_missing: List[Tuple[str, Dict[str, str]]] = []
        all_fk_only_fails: List[Tuple[str, Dict[str, str]]] = []

        for sname in selected:
            targets = suite_map[sname]
            cache_file = cache_dir / f"{sname}.json"
            if cache_file.is_file() and not args.no_cache:
                up_res = json.loads(cache_file.read_text(encoding="utf-8"))
            else:
                up_res = run_suite(upstream_repo, up_compiler, targets, base_env)
                if not up_res.get("parse_error"):
                    cache_file.write_text(json.dumps(up_res, indent=2), encoding="utf-8")

            fk_res = run_suite(fork_repo, fk_compiler, targets, base_env)
            diff = diff_suite_results(sname, up_res, fk_res)
            c = diff["counts"]
            for k, v in c.items():
                totals[k] = totals.get(k, 0) + v

            print(
                f"{sname:<12} {c['PARITY_OK']:>9} {c['PARITY_SKIP']:>5} {c['PREEXISTING_UPSTREAM']:>8} "
                f"{c['ADDITIVE_RENAMED']:>7} {c['FORK_ONLY_PASS']:>7} {c['FORK_REGRESSION']:>7} "
                f"{c['FORK_MISSING']:>5} {diff['up_s']:>6.1f} {diff['fk_s']:>6.1f}",
                flush=True,
            )

            for r in diff["regressions"]:
                all_regressions.append((sname, r))
            for p in diff["preexisting"]:
                all_preexisting.append((sname, p))
            for a in diff["additive_renamed"]:
                all_renamed.append((sname, a))
            for m in diff["missing"]:
                all_missing.append((sname, m))
            for f in diff["fork_only_fails"]:
                all_fk_only_fails.append((sname, f))

        print("-" * len(header))
        print(
            f"{'TOTAL':<12} {totals.get('PARITY_OK', 0):>9} {totals.get('PARITY_SKIP', 0):>5} "
            f"{totals.get('PREEXISTING_UPSTREAM', 0):>8} {totals.get('ADDITIVE_RENAMED', 0):>7} "
            f"{totals.get('FORK_ONLY_PASS', 0):>7} {totals.get('FORK_REGRESSION', 0):>7} "
            f"{totals.get('FORK_MISSING', 0):>5}"
        )
        print()

        if all_renamed:
            print(f"=== ADDITIVE_RENAMED ({len(all_renamed)}) ===")
            for sname, item in all_renamed:
                print(f"  [{sname}] {item['upstream']} -> {item['fork']}")
            print()

        if all_preexisting:
            print(f"=== PREEXISTING_UPSTREAM ({len(all_preexisting)}) ===")
            for sname, item in all_preexisting:
                print(f"  [{sname}] {item['key']}")
            print()

        if all_missing:
            overall_ok = False
            print(f"=== FORK_MISSING ({len(all_missing)}) [HARD FAIL] ===")
            for sname, item in all_missing:
                print(f"  [{sname}] {item['key']} (upstream={item['up_status']})")
            print()

        if all_fk_only_fails:
            overall_ok = False
            print(f"=== FORK_ONLY_FAIL ({len(all_fk_only_fails)}) [HARD FAIL] ===")
            for sname, item in all_fk_only_fails:
                print(f"  [{sname}] {item['key']} [{item['status']}]: {item['detail']}")
            print()

        if all_regressions:
            overall_ok = False
            print(f"=== FORK_REGRESSION ({len(all_regressions)}) [HARD FAIL] ===")
            for sname, item in all_regressions:
                print(f"  [{sname}] {item['key']}")
                print(f"      {item['detail']}")
            print()

    if not args.skip_codegen_diff:
        ir_ok, ir_lines = run_cross_target_ir_diff(
            upstream_repo, fork_repo, up_compiler, fk_compiler, base_env
        )
        overall_ok = overall_ok and ir_ok
        for ln in ir_lines:
            print(ln)
        print()

    print(f"Wall time: {time.monotonic() - t_total:.1f}s")
    print("OVERALL:", "PASS" if overall_ok else "FAIL")
    return 0 if overall_ok else 1


if __name__ == "__main__":
    sys.exit(main())
