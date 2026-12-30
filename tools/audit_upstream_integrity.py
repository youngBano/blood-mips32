#!/usr/bin/env python3
"""
Upstream-integrity and cross-target leak auditor for the MIPS32 / Allegrex / PSP fork.

Zero external dependencies (Python 3 stdlib only).
Checks against `merge-base(HEAD, <upstream-ref>)`:
  1. Upstream test guard (allowlisted additive exhaustiveness tests only; zero deleted tests
     or weakened 0..181 intrinsic / 0..127 BirOp wire assertions).
  2. Append-only wire-tag guard (`IntrinsicId` 0..181 and `BirOp` 0..127 byte-identical order).
  3. Bidirectional static leak guard:
     - Forward: ASM_PSP_LEAK_HITS=0, L2_LEAK_HITS=0, F13_HITS=0, HARDCODED_PATH_HITS=0.
     - Reverse: 0 MIPS/Allegrex/PSP hits in x64/arm64/obj_coff; only exhaustive enum arms
       (zero Psp/Allegrex/Elf32Mips/MipsO32) in obj_elf64/obj_macho64/wasm_math.
     - Predicate hygiene: 0 `!.*is_psp` / `!.*is_mips` negation predicates in non-test compiler/.
  4. Shared-file allowlist check (fails if an unreviewed upstream file outside mips*/psp* is dirtied).
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Set, Tuple

# Strictly additive upstream test files allowlisted for modification vs origin/dev.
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
    "compiler/resolve/items_tests.blood",
}

# Reviewed shared upstream files outside mips*/psp* paths.
ALLOWLISTED_SHARED_FILES: Set[str] = {
    ".gitignore",
    "README.md",
    "compiler/asm/native.blood",
    "compiler/asm/native/emit.blood",
    "compiler/asm/native/gap.blood",
    "compiler/asm/native/regalloc.blood",
    "compiler/asm/obj_elf64.blood",
    "compiler/asm/obj_macho64.blood",
    "compiler/bir/bir_ops_gen.blood",
    "compiler/bir/operands.blood",
    "compiler/cfg/emit_bir_ops/intrinsics.blood",
    "compiler/cfg/lower_bir.blood",
    "compiler/check/foreign.blood",
    "compiler/codec/codec.blood",
    "compiler/codegen/abi.blood",
    "compiler/codegen/c_ffi.blood",
    "compiler/codegen/heap_alloc.blood",
    "compiler/codegen/ownership.blood",
    "compiler/codegen/target_profile.blood",
    "compiler/comptime/nondet.blood",
    "compiler/def.blood",
    "compiler/dev/adapt.blood",
    "compiler/drive/cli/resolve.blood",
    "compiler/drive/cli_parse.blood",
    "compiler/drive/profile/asm.blood",
    "compiler/drive/profile/static.blood",
    "compiler/drive/qv2/artifacts.blood",
    "compiler/drive/session/checkout/workspace_paths.blood",
    "compiler/drive/session/execute.blood",
    "compiler/drive_core/link_policy.blood",
    "compiler/drive_core/target.blood",
    "compiler/drive_core/toolchain/direct_ld.blood",
    "compiler/drive_core/toolchain/link_apple.blood",
    "compiler/drive_core/toolchain/link_exec.blood",
    "compiler/drive_core/toolchain/link_toolchain.blood",
    "compiler/drive_core/toolchain/musl.blood",
    "compiler/drive_core/toolchain/win_lld.blood",
    "compiler/drive_core/why_summary.blood",
    "compiler/drive_core/workspace/manifest/parse.blood",
    "compiler/drive_core/workspace/native_link.blood",
    "compiler/emit/cc.blood",
    "compiler/emit/cc/flags.blood",
    "compiler/emit/cc/probe.blood",
    "compiler/emit/dev/routes.blood",
    "compiler/emit/entry.blood",
    "compiler/emit/inline_opt.blood",
    "compiler/emit/libllvm/load.blood",
    "compiler/emit/link_proof/inspect.blood",
    "compiler/emit/link_proof/prove.blood",
    "compiler/emit/native/compile.blood",
    "compiler/emit/native/flags.blood",
    "compiler/emit/shard/plan/cache.blood",
    "compiler/emit/shard/plan/scan.blood",
    "compiler/eval/interp.blood",
    "compiler/ir/intrinsics.blood",
    "compiler/ir/unit.blood",
    "compiler/link/plan_unit.blood",
    "compiler/link/prepare.blood",
    "compiler/link/prepare_direct.blood",
    "compiler/link/rt.blood",
    "compiler/llvm/crypto/sha256.blood",
    "compiler/llvm/ffi/caggregate.blood",
    "compiler/llvm/ffi/ccall.blood",
    "compiler/llvm/ir.blood",
    "compiler/llvm/ir/preamble.blood",
    "compiler/llvm/ir/unit_consts.blood",
    "compiler/llvm/llvm_body.blood",
    "compiler/llvm/llvm_crash_unwind.blood",
    "compiler/llvm/llvm_rt_glue.blood",
    "compiler/llvm/llvm_rt_prelude.blood",
    "compiler/llvm/llvm_unit.blood",
    "compiler/llvm/llvm_unit_entry.blood",
    "compiler/llvm/llvm_unit_input.blood",
    "compiler/llvm/llvm_unit_rt.blood",
    "compiler/llvm/loop_idioms.blood",
    "compiler/llvm/runtime/export_frame.blood",
    "compiler/llvm/runtime/libc.blood",
    "compiler/llvm/runtime/needs.blood",
    "compiler/llvm/runtime/sigs.blood",
    "compiler/llvm/runtime/trap_sites.blood",
    "compiler/llvm/runtime/wasm_math.blood",
    "compiler/llvm/simd/movemask.blood",
    "compiler/own/plan/s2_prune/xfer.blood",
    "compiler/print/items/members.blood",
    "compiler/prove/bir/cfg.blood",
    "compiler/prove/bir/effects.blood",
    "compiler/prove/bir/op_types.blood",
    "compiler/prove/domain/check.blood",
    "compiler/prove/verify_bir_own.blood",
    "compiler/query/close.blood",
    "compiler/query/stage/expand.blood",
    "compiler/query/stage_inst.blood",
    "compiler/resolve/items.blood",
    "compiler/syntax/parse/attr.blood",
    "compiler/syntax/parse/item.blood",
    "compiler/syntax/surface.blood",
    "std/os.blood",
    "std/rt/args.blood",
    "std/sys.blood",
    "std/sys/host.blood",
}

INTRINSIC_WIRE_DIGEST_V1 = "fd6b79968d1814b47be197f7ff78830308f110df5c40be32302f43c3c5315a68"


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
        raise RuntimeError(f"git {' '.join(args)} failed ({proc.returncode}): {proc.stderr.strip()}")
    return proc.stdout


def extract_enum_variants(source: str, enum_name: str) -> List[str]:
    """Extract top-level variant names of `pub enum <enum_name> { ... }` in source order."""
    m = re.search(rf"pub\s+enum\s+{re.escape(enum_name)}\s*\{{", source)
    if not m:
        raise RuntimeError(f"enum {enum_name} not found")
    pos = m.end()
    depth = 1
    body_chars: List[str] = []
    while pos < len(source) and depth > 0:
        ch = source[pos]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                break
        if depth == 1:
            body_chars.append(ch)
        else:
            # Replace nested struct payload braces with spaces so only top-level variants remain.
            body_chars.append(" ")
        pos += 1
    body = "".join(body_chars)
    # Strip line comments.
    body = re.sub(r"//[^\n]*", "", body)
    variants: List[str] = []
    for raw in body.split(","):
        tok = raw.strip()
        if not tok:
            continue
        # Strip leading attributes if any.
        tok = re.sub(r"@\w+(?:\([^)]*\))?\s*", "", tok).strip()
        vm = re.match(r"([A-Z][A-Za-z0-9_]*)", tok)
        if vm:
            variants.append(vm.group(1))
    return variants


def is_mips_or_psp_path(path: str) -> bool:
    p = path.lower()
    return (
        "mips" in p
        or "psp" in p
        or p == "fork_changes.md"
        or p == "tools/audit_upstream_integrity.py"
        or p == "tools/diff_upstream_targets.py"
        or p == "tools/verify_sprint_a.py"
    )


def is_upstream_test_path(path: str) -> bool:
    if path == "compiler/asm/mips32_tests.blood" or path.startswith("tests/psp/"):
        return False
    return path.endswith("_tests.blood") or path.startswith("tests/")


def check_upstream_tests(repo: Path, merge_base: str) -> Tuple[bool, List[str]]:
    lines: List[str] = ["[1/4] Upstream Test Alteration Guard"]
    ok = True
    name_status = run_git(repo, ["diff", "--name-status", merge_base]).splitlines()
    numstat_raw = run_git(repo, ["diff", "--numstat", merge_base]).splitlines()
    numstat: Dict[str, Tuple[str, str]] = {}
    for row in numstat_raw:
        parts = row.split("\t")
        if len(parts) >= 3:
            numstat[parts[2]] = (parts[0], parts[1])

    altered_tests: List[str] = []
    for row in name_status:
        parts = row.split("\t")
        if len(parts) < 2:
            continue
        status, path = parts[0], parts[-1]
        if status.startswith("M") and is_upstream_test_path(path):
            altered_tests.append(path)

    for path in sorted(altered_tests):
        ins, dels = numstat.get(path, ("?", "?"))
        diff_txt = run_git(repo, ["diff", "-U3", merge_base, "--", path])
        in_allowlist = path in ALLOWLISTED_UPSTREAM_TESTS
        problems: List[str] = []
        if not in_allowlist:
            problems.append("NOT in allowlist")
        # Check no `test "..."` declaration was deleted (unless renamed purely for count update like 182->191 or 20->24).
        deleted_tests = re.findall(r'^-\s*test\s+"([^"]+)"', diff_txt, re.MULTILINE)
        added_tests = re.findall(r'^\+\s*test\s+"([^"]+)"', diff_txt, re.MULTILINE)
        for dt in deleted_tests:
            # Allow strictly count-only title updates (e.g. 182->191, 20->24) where an added test matches after normalizing digits.
            norm_dt = re.sub(r"\d+", "<N>", dt)
            if not any(re.sub(r"\d+", "<N>", at) == norm_dt for at in added_tests):
                problems.append(f"deleted test: {dt}")
        # Check intrinsic wire digest untouched in cfg_tests.blood.
        if path == "compiler/cfg/cfg_tests.blood":
            cur_text = (repo / path).read_text(encoding="utf-8", errors="replace")
            if INTRINSIC_WIRE_DIGEST_V1 not in cur_text:
                problems.append("missing historical 0..181 intrinsic BLAKE3 wire digest")
        # Check no existing lo_case / BirOp fixture lines were deleted.
        if path in ("compiler/bir/local_operands_tests.blood", "compiler/link/op_operands_tests.blood"):
            for dline in diff_txt.splitlines():
                if dline.startswith("-") and not dline.startswith("---"):
                    if "lo_case(" in dline or "lo_place_case(" in dline:
                        problems.append(f"deleted fixture: {dline.strip()}")

        if problems:
            ok = False
            lines.append(f"  FAIL  {path} (+{ins}/-{dels}): {'; '.join(problems)}")
        else:
            lines.append(f"  PASS  {path} (+{ins}/-{dels}) [ALLOWLISTED ADDITIVE]")

    lines.append(f"  Total altered upstream test files: {len(altered_tests)}")
    return ok, lines


def check_wire_tables(repo: Path, merge_base: str) -> Tuple[bool, List[str]]:
    lines: List[str] = ["[2/4] Append-Only Wire-Tag Guard"]
    ok = True

    for rel_path, enum_name in [
        ("compiler/ir/intrinsics.blood", "IntrinsicId"),
        ("compiler/bir/bir_ops_gen.blood", "BirOp"),
    ]:
        base_src = run_git(repo, ["show", f"{merge_base}:{rel_path}"])
        cur_src = (repo / rel_path).read_text(encoding="utf-8", errors="replace")
        base_vars = extract_enum_variants(base_src, enum_name)
        cur_vars = extract_enum_variants(cur_src, enum_name)

        if len(cur_vars) < len(base_vars):
            ok = False
            lines.append(
                f"  FAIL  {enum_name}: shrunk from {len(base_vars)} to {len(cur_vars)} variants"
            )
            continue

        mismatch = None
        for idx, bv in enumerate(base_vars):
            if cur_vars[idx] != bv:
                mismatch = (idx, bv, cur_vars[idx])
                break
        if mismatch is not None:
            ok = False
            idx, bv, cv = mismatch
            lines.append(
                f"  FAIL  {enum_name}[{idx}]: upstream={bv}, current={cv} (mid-table mutation!)"
            )
        else:
            appended = cur_vars[len(base_vars) :]
            lines.append(
                f"  PASS  {enum_name}: 0..{len(base_vars) - 1} identical ({len(base_vars)} upstream); "
                f"appended {len(appended)}: {', '.join(appended) if appended else '(none)'}"
            )
    return ok, lines


def check_static_leaks(repo: Path, merge_base: str) -> Tuple[bool, List[str]]:
    lines: List[str] = ["[3/4] Bidirectional Static Leak & Predicate Hygiene Guard"]
    ok = True

    # 3a. Forward: ASM_PSP_LEAK_HITS (0 in mips32/lower_mips32/obj_elf32_mips)
    asm_mips_files = [
        "compiler/asm/mips32.blood",
        "compiler/asm/lower_mips32.blood",
        "compiler/asm/obj_elf32_mips.blood",
    ]
    psp_re = re.compile(r"Psp|psp|0x10841001|blood_psp_entry|Deltarune|gm_rt|(?<!mars)hal_")
    asm_psp_hits: List[str] = []
    for rel in asm_mips_files:
        p = repo / rel
        if not p.exists():
            continue
        for lineno, line in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            if psp_re.search(line):
                asm_psp_hits.append(f"{rel}:{lineno}: {line.strip()}")
    if asm_psp_hits:
        ok = False
        lines.append(f"  FAIL  ASM_PSP_LEAK_HITS={len(asm_psp_hits)}")
        lines.extend(f"        {h}" for h in asm_psp_hits[:10])
    else:
        lines.append("  PASS  ASM_PSP_LEAK_HITS=0")

    # 3b. Forward: L2_LEAK_HITS (0 across compiler/ and std/)
    l2_re = re.compile(r"sceDisplay|sceGe|sceCtrl|UtilsForUser|psp_term|libpspdebug|pack-pbp|mksfoex")
    l2_hits: List[str] = []
    for root_dir in ("compiler", "std"):
        for p in sorted((repo / root_dir).rglob("*.blood")):
            rel = p.relative_to(repo).as_posix()
            for lineno, line in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                if l2_re.search(line):
                    l2_hits.append(f"{rel}:{lineno}: {line.strip()}")
    if l2_hits:
        ok = False
        lines.append(f"  FAIL  L2_LEAK_HITS={len(l2_hits)}")
        lines.extend(f"        {h}" for h in l2_hits[:10])
    else:
        lines.append("  PASS  L2_LEAK_HITS=0")

    # 3c. Forward: F13_HITS (0 in compiler/asm/mips32.blood and lower_mips32.blood)
    f13_re = re.compile(r"\$f13|\bf13\b")
    f13_hits: List[str] = []
    for rel in ("compiler/asm/mips32.blood", "compiler/asm/lower_mips32.blood"):
        p = repo / rel
        if not p.exists():
            continue
        for lineno, line in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            if f13_re.search(line):
                f13_hits.append(f"{rel}:{lineno}: {line.strip()}")
    if f13_hits:
        ok = False
        lines.append(f"  FAIL  F13_HITS={len(f13_hits)}")
        lines.extend(f"        {h}" for h in f13_hits[:10])
    else:
        lines.append("  PASS  F13_HITS=0")

    # 3d. Forward: HARDCODED_PATH_HITS (0 across all fork-modified/added/untracked files vs merge-base)
    hc_re = re.compile(r"C:\\Users\\lenovo|C:/Users/lenovo|C:\\msys64|C:/msys64", re.IGNORECASE)
    fork_files = set(run_git(repo, ["diff", "--name-only", merge_base]).splitlines())
    untracked = run_git(repo, ["ls-files", "--others", "--exclude-standard"]).splitlines()
    fork_files.update(untracked)
    hc_hits: List[str] = []
    for rel in sorted(fork_files):
        if rel == "tools/audit_upstream_integrity.py":
            continue
        p = repo / rel
        if not p.is_file():
            continue
        try:
            text = p.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for lineno, line in enumerate(text.splitlines(), 1):
            if hc_re.search(line):
                hc_hits.append(f"{rel}:{lineno}: {line.strip()}")
    if hc_hits:
        ok = False
        lines.append(f"  FAIL  HARDCODED_PATH_HITS={len(hc_hits)}")
        lines.extend(f"        {h}" for h in hc_hits[:10])
    else:
        lines.append("  PASS  HARDCODED_PATH_HITS=0")

    # 3e. Reverse: 0 MIPS/Allegrex/PSP hits in x64/arm64/obj_coff files;
    #     and 0 Psp/Allegrex/Elf32Mips/MipsO32 hits in obj_elf64/obj_macho64/wasm_math.
    strict_rev_re = re.compile(r"Mips|mips|Allegrex|allegrex|Psp|psp|Elf32Mips|MipsO32")
    strict_rev_files: List[Path] = []
    for pat in ("x64*", "arm64*", "obj_coff*"):
        strict_rev_files.extend(sorted((repo / "compiler/asm").glob(pat)))
    rev_strict_hits: List[str] = []
    for p in strict_rev_files:
        if not p.is_file():
            continue
        rel = p.relative_to(repo).as_posix()
        for lineno, line in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            if strict_rev_re.search(line):
                rev_strict_hits.append(f"{rel}:{lineno}: {line.strip()}")

    enum_bridge_re = re.compile(r"Allegrex|allegrex|Psp|psp|Elf32Mips|MipsO32")
    bridge_files = [
        "compiler/asm/obj_elf64.blood",
        "compiler/asm/obj_macho64.blood",
        "compiler/llvm/runtime/wasm_math.blood",
    ]
    rev_bridge_hits: List[str] = []
    for rel in bridge_files:
        p = repo / rel
        if not p.is_file():
            continue
        for lineno, line in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            if enum_bridge_re.search(line):
                rev_bridge_hits.append(f"{rel}:{lineno}: {line.strip()}")

    if rev_strict_hits or rev_bridge_hits:
        ok = False
        lines.append(
            f"  FAIL  REVERSE_LEAK_HITS={len(rev_strict_hits) + len(rev_bridge_hits)}"
        )
        lines.extend(f"        {h}" for h in (rev_strict_hits + rev_bridge_hits)[:10])
    else:
        lines.append(
            "  PASS  REVERSE_LEAK_HITS=0 (x64/arm64/obj_coff strictly 0; obj_elf64/obj_macho64/wasm_math enum-arms only)"
        )

    # 3f. Predicate hygiene: 0 `!.*is_psp` or `!.*is_mips` in non-test compiler/ files.
    pred_re = re.compile(r"!\s*[A-Za-z0-9_.]*(?:is_psp|is_mips)\b")
    pred_hits: List[str] = []
    for p in sorted((repo / "compiler").rglob("*.blood")):
        rel = p.relative_to(repo).as_posix()
        if rel.endswith("_tests.blood"):
            continue
        for lineno, line in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            if pred_re.search(line):
                pred_hits.append(f"{rel}:{lineno}: {line.strip()}")
    if pred_hits:
        ok = False
        lines.append(f"  FAIL  NEGATION_PREDICATE_HITS={len(pred_hits)}")
        lines.extend(f"        {h}" for h in pred_hits[:10])
    else:
        lines.append("  PASS  NEGATION_PREDICATE_HITS=0")

    return ok, lines


def check_shared_files(repo: Path, merge_base: str) -> Tuple[bool, List[str]]:
    lines: List[str] = ["[4/4] Shared Upstream File Allowlist Check"]
    ok = True
    name_status = run_git(repo, ["diff", "--name-status", merge_base]).splitlines()
    modified_shared: List[str] = []
    unreviewed: List[str] = []
    for row in name_status:
        parts = row.split("\t")
        if len(parts) < 2:
            continue
        status, path = parts[0], parts[-1]
        if not status.startswith("M"):
            continue
        if is_mips_or_psp_path(path) or is_upstream_test_path(path):
            continue
        modified_shared.append(path)
        if path not in ALLOWLISTED_SHARED_FILES:
            unreviewed.append(path)

    if unreviewed:
        ok = False
        lines.append(f"  FAIL  {len(unreviewed)} unreviewed shared upstream file(s) modified:")
        for p in sorted(unreviewed):
            lines.append(f"        - {p}")
    else:
        lines.append(
            f"  PASS  all {len(modified_shared)} modified shared upstream files are in the reviewed allowlist"
        )
    return ok, lines


def main() -> int:
    parser = argparse.ArgumentParser(description="Audit upstream integrity and cross-target leaks.")
    parser.add_argument(
        "--repo",
        default=str(Path(__file__).resolve().parent.parent),
        help="Path to the blood git repository root",
    )
    parser.add_argument(
        "--upstream-ref",
        default="origin/dev",
        help="Upstream git ref to compute merge-base against (default: origin/dev)",
    )
    args = parser.parse_args()

    repo = Path(args.repo).resolve()
    merge_base = run_git(repo, ["merge-base", "HEAD", args.upstream_ref]).strip()
    head_short = run_git(repo, ["rev-parse", "--short", "HEAD"]).strip()
    up_short = run_git(repo, ["rev-parse", "--short", args.upstream_ref]).strip()

    print(f"=== Upstream Integrity Audit ({repo.name}) ===")
    print(f"HEAD={head_short}  {args.upstream_ref}={up_short}  merge-base={merge_base[:12]}")
    print()

    checks = [
        check_upstream_tests(repo, merge_base),
        check_wire_tables(repo, merge_base),
        check_static_leaks(repo, merge_base),
        check_shared_files(repo, merge_base),
    ]

    all_ok = True
    for passed, out_lines in checks:
        all_ok = all_ok and passed
        for line in out_lines:
            print(line)
        print()

    print("OVERALL:", "PASS" if all_ok else "FAIL")
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
