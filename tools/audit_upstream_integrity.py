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
    "compiler/llvm/target_profile_tests.blood",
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


def extract_enum_variant_defs(source: str, enum_name: str) -> List[Tuple[str, str]]:
    """Extract (variant_name, normalized_full_definition) for every top-level variant in `pub enum <enum_name>`."""
    m = re.search(rf"pub\s+enum\s+{re.escape(enum_name)}\s*\{{", source)
    if not m:
        raise RuntimeError(f"enum {enum_name} not found")
    pos = m.end()
    depth = 1
    buf: List[str] = []
    entries: List[str] = []
    in_line_comment = False
    while pos < len(source) and depth > 0:
        ch = source[pos]
        nxt = source[pos + 1] if pos + 1 < len(source) else ""
        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
                buf.append(" ")
            pos += 1
            continue
        if ch == "/" and nxt == "/":
            in_line_comment = True
            pos += 2
            continue
        if ch == "{":
            depth += 1
            buf.append(ch)
        elif ch == "}":
            depth -= 1
            if depth == 0:
                break
            buf.append(ch)
        elif ch == "," and depth == 1:
            entries.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
        pos += 1
    if buf:
        entries.append("".join(buf))

    variants: List[Tuple[str, str]] = []
    for raw in entries:
        tok = re.sub(r"\s+", " ", raw).strip()
        if not tok:
            continue
        tok_no_attr = re.sub(r"@\w+(?:\([^)]*\))?\s*", "", tok).strip()
        vm = re.match(r"([A-Z][A-Za-z0-9_]*)", tok_no_attr)
        if vm:
            variants.append((vm.group(1), tok_no_attr))
    return variants


def extract_intrinsic_rows(source: str) -> List[str]:
    """Extract normalized `Row { ... }` entries from `pub const ROWS` in intrinsics.blood."""
    m = re.search(r"pub\s+const\s+ROWS\s*:[^=]*=\s*\[", source)
    if not m:
        raise RuntimeError("pub const ROWS not found in intrinsics.blood")
    pos = m.end()
    depth = 1
    rows: List[str] = []
    in_line_comment = False
    cur: List[str] = []
    brace_depth = 0
    while pos < len(source) and depth > 0:
        ch = source[pos]
        nxt = source[pos + 1] if pos + 1 < len(source) else ""
        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
            pos += 1
            continue
        if ch == "/" and nxt == "/":
            in_line_comment = True
            pos += 2
            continue
        if ch == "[" and brace_depth == 0:
            depth += 1
        elif ch == "]" and brace_depth == 0:
            depth -= 1
            if depth == 0:
                break
        if ch == "{":
            brace_depth += 1
            cur.append(ch)
        elif ch == "}":
            brace_depth -= 1
            cur.append(ch)
        elif ch == "," and depth == 1 and brace_depth == 0:
            entry = re.sub(r"\s+", " ", "".join(cur)).strip()
            if entry:
                rows.append(entry)
            cur = []
        else:
            cur.append(ch)
        pos += 1
    tail = re.sub(r"\s+", " ", "".join(cur)).strip()
    if tail:
        rows.append(tail)
    return rows


def is_mips_or_psp_path(path: str) -> bool:
    p = path.lower()
    return (
        "mips" in p
        or "psp" in p
        or p.startswith("compiler/emit/dev_mips32/")
        or p == "fork_changes.md"
        or p == "tools/audit_upstream_integrity.py"
        or p == "tools/diff_upstream_targets.py"
        or p == "tools/verify_sprint_a.py"
        or p == "tools/verify_mips32_torture.py"
        or p == "tools/verify_mips32_isa_oracle.py"
    )


def is_upstream_test_path(path: str) -> bool:
    if (
        path.startswith("tests/psp/")
        or path.startswith("compiler/emit/dev_mips32/")
        or "mips32" in path.lower()
    ):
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

    altered_tests: List[Tuple[str, str]] = []
    for row in name_status:
        parts = row.split("\t")
        if len(parts) < 2:
            continue
        status = parts[0]
        paths = parts[1:]
        # Catch M, D, and R (deleted or renamed upstream tests are hard failures).
        if status.startswith(("M", "D", "R")):
            for p in paths:
                if is_upstream_test_path(p):
                    altered_tests.append((status, p))
                    break

    for status, path in sorted(altered_tests, key=lambda x: x[1]):
        ins, dels = numstat.get(path, ("?", "?"))
        problems: List[str] = []
        if status.startswith("D"):
            problems.append("DELETED upstream test file")
        elif status.startswith("R"):
            problems.append(f"RENAMED upstream test file ({status})")
        else:
            diff_txt = run_git(repo, ["diff", "-U3", merge_base, "--", path])
            in_allowlist = path in ALLOWLISTED_UPSTREAM_TESTS
            if not in_allowlist:
                problems.append("NOT in allowlist")
            # Check no `test "..."` declaration was deleted (unless renamed purely for count update).
            deleted_tests = re.findall(r'^-\s*test\s+"([^"]+)"', diff_txt, re.MULTILINE)
            added_tests = re.findall(r'^\+\s*test\s+"([^"]+)"', diff_txt, re.MULTILINE)
            for dt in deleted_tests:
                norm_dt = re.sub(r"\d+", "<N>", dt)
                if not any(re.sub(r"\d+", "<N>", at) == norm_dt for at in added_tests):
                    problems.append(f"deleted test: {dt}")
            # Flag any deleted/modified `assert ` line in allowlisted upstream tests except explicit count-only
            # or additive freestanding-target updates.
            deleted_asserts = re.findall(r'^-\s*(assert\b.*)$', diff_txt, re.MULTILINE)
            added_asserts = re.findall(r'^\+\s*(assert\b.*)$', diff_txt, re.MULTILINE)
            for da in deleted_asserts:
                norm_da = re.sub(r"\d+", "<N>", da.strip())
                is_count_only = any(re.sub(r"\d+", "<N>", aa.strip()) == norm_da for aa in added_asserts)
                is_additive_freestanding = (
                    (
                        path == "compiler/llvm/target_profile_tests.blood"
                        and da.strip() == "assert p.is_freestanding() == (p.target is LlvmTarget.Wasm32Unknown)"
                        and any("Wasm32Unknown || p.target is LlvmTarget.MipselNone" in aa for aa in added_asserts)
                    )
                    or (
                        path == "compiler/codegen/codegen_tests.blood"
                        and "ObjFormat.Wasm" in da
                        and any("ObjFormat.Elf32Mips" in aa for aa in added_asserts)
                    )
                )
                if not is_count_only and not is_additive_freestanding:
                    problems.append(f"modified/deleted assert: {da.strip()[:80]}")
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
            lines.append(f"  FAIL  {path} ({status}, +{ins}/-{dels}): {'; '.join(problems)}")
        else:
            lines.append(f"  PASS  {path} (+{ins}/-{dels}) [ALLOWLISTED ADDITIVE]")

    lines.append(f"  Total altered upstream test files: {len(altered_tests)}")
    return ok, lines


def check_wire_tables(repo: Path, merge_base: str) -> Tuple[bool, List[str]]:
    lines: List[str] = ["[2/4] Append-Only Wire-Tag Guard (Full Payloads & Rows)"]
    ok = True

    for rel_path, enum_name in [
        ("compiler/ir/intrinsics.blood", "IntrinsicId"),
        ("compiler/bir/bir_ops_gen.blood", "BirOp"),
    ]:
        base_src = run_git(repo, ["show", f"{merge_base}:{rel_path}"])
        cur_src = (repo / rel_path).read_text(encoding="utf-8", errors="replace")
        base_vars = extract_enum_variant_defs(base_src, enum_name)
        cur_vars = extract_enum_variant_defs(cur_src, enum_name)

        if len(cur_vars) < len(base_vars):
            ok = False
            lines.append(
                f"  FAIL  {enum_name}: shrunk from {len(base_vars)} to {len(cur_vars)} variants"
            )
            continue

        mismatch = None
        for idx, (bname, bdef) in enumerate(base_vars):
            cname, cdef = cur_vars[idx]
            if cname != bname or cdef != bdef:
                mismatch = (idx, bdef, cdef)
                break
        if mismatch is not None:
            ok = False
            idx, bdef, cdef = mismatch
            lines.append(
                f"  FAIL  {enum_name}[{idx}] payload/order drift: upstream={bdef[:80]} vs current={cdef[:80]}"
            )
        else:
            appended = [n for n, _ in cur_vars[len(base_vars) :]]
            lines.append(
                f"  PASS  {enum_name}: 0..{len(base_vars) - 1} payload-identical ({len(base_vars)} upstream); "
                f"appended {len(appended)}: {', '.join(appended) if appended else '(none)'}"
            )

    # Also verify full `pub const ROWS` entries 0..181 in compiler/ir/intrinsics.blood.
    base_intr = run_git(repo, ["show", f"{merge_base}:compiler/ir/intrinsics.blood"])
    cur_intr = (repo / "compiler/ir/intrinsics.blood").read_text(encoding="utf-8", errors="replace")
    base_rows = extract_intrinsic_rows(base_intr)
    cur_rows = extract_intrinsic_rows(cur_intr)
    if len(cur_rows) < len(base_rows):
        ok = False
        lines.append(f"  FAIL  IntrinsicId ROWS shrunk: {len(base_rows)} -> {len(cur_rows)}")
    else:
        row_mismatch = None
        for idx, br in enumerate(base_rows):
            if cur_rows[idx] != br:
                row_mismatch = (idx, br, cur_rows[idx])
                break
        if row_mismatch is not None:
            ok = False
            idx, br, cr = row_mismatch
            lines.append(f"  FAIL  ROWS[{idx}] mutated: upstream={br[:80]} vs current={cr[:80]}")
        else:
            lines.append(
                f"  PASS  IntrinsicId ROWS: 0..{len(base_rows) - 1} row-identical ({len(cur_rows) - len(base_rows)} appended)"
            )
    return ok, lines


def check_static_leaks(repo: Path, merge_base: str) -> Tuple[bool, List[str]]:
    lines: List[str] = ["[3/4] Bidirectional Static Leak & Predicate Hygiene Guard"]
    ok = True

    # 3a. Forward: ASM_PSP_LEAK_HITS (0 across ALL of compiler/asm/** and compiler/codegen/**,
    #     excluding only the target registry target_profile*.blood and c_ffi.blood's TargetOsKind enum arm).
    psp_re = re.compile(r"Psp|psp|0x10841001|blood_psp_entry|Deltarune|gm_rt|(?<!mars)hal_")
    asm_psp_hits: List[str] = []
    for scan_dir in ("compiler/asm", "compiler/codegen"):
        for p in sorted((repo / scan_dir).rglob("*.blood")):
            rel = p.relative_to(repo).as_posix()
            if rel in (
                "compiler/asm/mips32_tests.blood",
                "compiler/codegen/target_profile.blood",
                "compiler/codegen/target_profile_tests.blood",
                "compiler/codegen/mips32_codegen_tests.blood",
            ):
                continue
            for lineno, line in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                if rel == "compiler/codegen/c_ffi.blood" and ".PspUser | .PspKernel =>" in line:
                    continue
                if psp_re.search(line):
                    asm_psp_hits.append(f"{rel}:{lineno}: {line.strip()}")
    if asm_psp_hits:
        ok = False
        lines.append(f"  FAIL  ASM_PSP_LEAK_HITS={len(asm_psp_hits)}")
        lines.extend(f"        {h}" for h in asm_psp_hits[:10])
    else:
        lines.append("  PASS  ASM_PSP_LEAK_HITS=0 (all compiler/asm/** + compiler/codegen/**)")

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

    # 3c. Forward: F13_HITS (0 across ALL of compiler/asm/**)
    f13_re = re.compile(r"\$f13|\bf13\b")
    f13_hits: List[str] = []
    for p in sorted((repo / "compiler/asm").rglob("*.blood")):
        rel = p.relative_to(repo).as_posix()
        for lineno, line in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            if f13_re.search(line):
                f13_hits.append(f"{rel}:{lineno}: {line.strip()}")
    if f13_hits:
        ok = False
        lines.append(f"  FAIL  F13_HITS={len(f13_hits)}")
        lines.extend(f"        {h}" for h in f13_hits[:10])
    else:
        lines.append("  PASS  F13_HITS=0 (all compiler/asm/**)")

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

    # 3e. Reverse: recursive scan across compiler/asm/**, compiler/llvm/**, compiler/emit/**
    #     for x64/arm64/wasm/obj_elf64/obj_macho/obj_coff files.
    strict_rev_re = re.compile(r"Mips|mips|Allegrex|allegrex|Psp|psp|Elf32Mips|MipsO32")
    other_target_name_re = re.compile(r"(?:^|/)(?:x64|arm64|wasm|obj_elf64|obj_macho|obj_coff)", re.IGNORECASE)
    bridge_files = {
        "compiler/asm/obj_elf64.blood",
        "compiler/asm/obj_elf64_tests.blood",
        "compiler/asm/obj_macho64.blood",
        "compiler/llvm/runtime/wasm_math.blood",
    }
    enum_bridge_re = re.compile(r"Allegrex|allegrex|Psp|psp|Elf32Mips|MipsO32")
    rev_strict_hits: List[str] = []
    rev_bridge_hits: List[str] = []
    for root_dir in ("compiler/asm", "compiler/llvm", "compiler/emit"):
        for p in sorted((repo / root_dir).rglob("*.blood")):
            rel = p.relative_to(repo).as_posix()
            if not other_target_name_re.search(rel):
                continue
            text_lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
            if rel in bridge_files:
                for lineno, line in enumerate(text_lines, 1):
                    if enum_bridge_re.search(line):
                        rev_bridge_hits.append(f"{rel}:{lineno}: {line.strip()}")
                    elif strict_rev_re.search(line):
                        # Only exhaustive match arms or shared ObjTarget/RelocKind enum definitions may mention Mips*.
                        is_shared_enum = (
                            rel == "compiler/asm/obj_elf64.blood"
                            and (
                                "pub enum ObjTarget" in line
                                or "pub enum RelocKind" in line
                                or line.lstrip().startswith("///")
                            )
                        )
                        if "=>" not in line and "|" not in line and not is_shared_enum:
                            rev_bridge_hits.append(f"{rel}:{lineno} (non-arm): {line.strip()}")
            else:
                for lineno, line in enumerate(text_lines, 1):
                    if strict_rev_re.search(line):
                        rev_strict_hits.append(f"{rel}:{lineno}: {line.strip()}")

    if rev_strict_hits or rev_bridge_hits:
        ok = False
        lines.append(
            f"  FAIL  REVERSE_LEAK_HITS={len(rev_strict_hits) + len(rev_bridge_hits)}"
        )
        lines.extend(f"        {h}" for h in (rev_strict_hits + rev_bridge_hits)[:10])
    else:
        lines.append(
            "  PASS  REVERSE_LEAK_HITS=0 (recursive x64/arm64/wasm/obj_elf64/obj_macho/obj_coff scan)"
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
        status = parts[0]
        path = parts[-1]
        if not status.startswith(("M", "D", "R")):
            continue
        if is_mips_or_psp_path(path) or is_upstream_test_path(path):
            continue
        modified_shared.append(path)
        if status.startswith(("D", "R")) or path not in ALLOWLISTED_SHARED_FILES:
            unreviewed.append(f"{status} {path}")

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
