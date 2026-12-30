#!/usr/bin/env python3
"""
Independent Clang/LLVM golden-bytes oracle for MIPS32 / Allegrex instruction encodings.

Zero external dependencies (Python 3 stdlib only). Zero hardcoded machine paths.
Assembles real MIPS32r2 assembly via `clang -target mipsel-unknown-none -march=mips32r2 -mabi=32 -c`
and compares every emitted 32-bit machine word against the exact bitfield encoding formulas used
by `compiler/asm/mips32.blood`.
"""

from __future__ import annotations

import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import List, Tuple


def find_mips_clang() -> str:
    cc = os.environ.get("BLOOD_CC") or shutil.which("clang") or "clang"
    return cc


def extract_text_words(elf_bytes: bytes) -> List[int]:
    if len(elf_bytes) < 52 or elf_bytes[:4] != b"\x7fELF":
        raise RuntimeError("not an ELF32 file")
    e_shoff, = struct.unpack_from("<I", elf_bytes, 32)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", elf_bytes, 46)
    shstr_off, = struct.unpack_from("<I", elf_bytes, e_shoff + e_shstrndx * e_shentsize + 16)
    for i in range(e_shnum):
        sh = e_shoff + i * e_shentsize
        name_off, _, _, _, sh_offset, sh_size = struct.unpack_from("<IIIIII", elf_bytes, sh)
        end = elf_bytes.index(b"\x00", shstr_off + name_off)
        name = elf_bytes[shstr_off + name_off : end].decode("ascii", errors="replace")
        if name == ".text":
            return list(struct.unpack_from(f"<{sh_size // 4}I", elf_bytes, sh_offset))
    raise RuntimeError(".text section not found")


# (mnemonic, expected_word_from_mips32_blood)
GOLDEN_CASES: List[Tuple[str, int]] = [
    ("nop", 0x0000_0000),
    ("break", 0x0000_000D),
    ("sync", 0x0000_000F),
    ("ehb", 0x0000_00C0),
    ("eret", 0x4200_0018),
    ("addu $8, $4, $5", (0 << 26) | (4 << 21) | (5 << 16) | (8 << 11) | 0x21),
    ("subu $9, $5, $6", (0 << 26) | (5 << 21) | (6 << 16) | (9 << 11) | 0x23),
    ("and $10, $4, $5", (0 << 26) | (4 << 21) | (5 << 16) | (10 << 11) | 0x24),
    ("or $11, $5, $6", (0 << 26) | (5 << 21) | (6 << 16) | (11 << 11) | 0x25),
    ("xor $12, $6, $7", (0 << 26) | (6 << 21) | (7 << 16) | (12 << 11) | 0x26),
    ("nor $13, $16, $17", (0 << 26) | (16 << 21) | (17 << 16) | (13 << 11) | 0x27),
    ("slt $2, $4, $5", (0 << 26) | (4 << 21) | (5 << 16) | (2 << 11) | 0x2A),
    ("sltu $3, $6, $7", (0 << 26) | (6 << 21) | (7 << 16) | (3 << 11) | 0x2B),
    ("addiu $29, $29, -24", (0x09 << 26) | (29 << 21) | (29 << 16) | (0xFFE8)),
    ("slti $8, $4, -1", (0x0A << 26) | (4 << 21) | (8 << 16) | 0xFFFF),
    ("sltiu $9, $5, 100", (0x0B << 26) | (5 << 21) | (9 << 16) | 100),
    ("andi $10, $6, 0x00ff", (0x0C << 26) | (6 << 21) | (10 << 16) | 0x00FF),
    ("ori $11, $7, 0xbeef", (0x0D << 26) | (7 << 21) | (11 << 16) | 0xBEEF),
    ("xori $12, $16, 0x55aa", (0x0E << 26) | (16 << 21) | (12 << 16) | 0x55AA),
    ("lui $1, 0xdead", (0x0F << 26) | (0 << 21) | (1 << 16) | 0xDEAD),
    ("sll $8, $4, 7", (0 << 26) | (0 << 21) | (4 << 16) | (8 << 11) | (7 << 6) | 0x00),
    ("srl $9, $5, 15", (0 << 26) | (0 << 21) | (5 << 16) | (9 << 11) | (15 << 6) | 0x02),
    ("sra $10, $6, 31", (0 << 26) | (0 << 21) | (6 << 16) | (10 << 11) | (31 << 6) | 0x03),
    ("sllv $2, $4, $5", (0 << 26) | (5 << 21) | (4 << 16) | (2 << 11) | 0x04),
    ("srlv $3, $6, $7", (0 << 26) | (7 << 21) | (6 << 16) | (3 << 11) | 0x06),
    ("srav $8, $16, $17", (0 << 26) | (17 << 21) | (16 << 16) | (8 << 11) | 0x07),
    ("rotr $11, $4, 13", (0 << 26) | (1 << 21) | (4 << 16) | (11 << 11) | (13 << 6) | 0x02),
    ("rotrv $12, $5, $6", (0 << 26) | (6 << 21) | (5 << 16) | (12 << 11) | (1 << 6) | 0x06),
    ("movz $2, $4, $5", (0 << 26) | (4 << 21) | (5 << 16) | (2 << 11) | 0x0A),
    ("movn $3, $6, $7", (0 << 26) | (6 << 21) | (7 << 16) | (3 << 11) | 0x0B),
    ("mult $4, $5", (0 << 26) | (4 << 21) | (5 << 16) | 0x18),
    ("multu $6, $7", (0 << 26) | (6 << 21) | (7 << 16) | 0x19),
    ("div $zero, $4, $5", (0 << 26) | (4 << 21) | (5 << 16) | 0x1A),
    ("divu $zero, $6, $7", (0 << 26) | (6 << 21) | (7 << 16) | 0x1B),
    ("mflo $2", (0 << 26) | (2 << 11) | 0x12),
    ("mfhi $3", (0 << 26) | (3 << 11) | 0x10),
    ("lb $8, -1($29)", (0x20 << 26) | (29 << 21) | (8 << 16) | 0xFFFF),
    ("lbu $9, 0($29)", (0x24 << 26) | (29 << 21) | (9 << 16) | 0),
    ("lh $10, 2($30)", (0x21 << 26) | (30 << 21) | (10 << 16) | 2),
    ("lhu $11, 4($4)", (0x25 << 26) | (4 << 21) | (11 << 16) | 4),
    ("lw $31, 20($29)", (0x23 << 26) | (29 << 21) | (31 << 16) | 20),
    ("sb $8, 1($4)", (0x28 << 26) | (4 << 21) | (8 << 16) | 1),
    ("sh $9, 4($5)", (0x29 << 26) | (5 << 21) | (9 << 16) | 4),
    ("sw $31, 28($29)", (0x2B << 26) | (29 << 21) | (31 << 16) | 28),
    ("lwl $8, 3($4)", (0x22 << 26) | (4 << 21) | (8 << 16) | 3),
    ("lwr $8, 0($4)", (0x26 << 26) | (4 << 21) | (8 << 16) | 0),
    ("swl $9, 3($5)", (0x2A << 26) | (5 << 21) | (9 << 16) | 3),
    ("swr $9, 0($5)", (0x2E << 26) | (5 << 21) | (9 << 16) | 0),
    ("jr $31", (0 << 26) | (31 << 21) | 0x08),
    ("jalr $31, $25", (0 << 26) | (25 << 21) | (31 << 11) | 0x09),
    ("lwc1 $f12, 16($29)", (0x31 << 26) | (29 << 21) | (12 << 16) | 16),
    ("swc1 $f0, 0($30)", (0x39 << 26) | (30 << 21) | (0 << 16) | 0),
    ("mfc1 $2, $f0", (0x11 << 26) | (0 << 21) | (2 << 16) | (0 << 11)),
    ("mtc1 $4, $f12", (0x11 << 26) | (4 << 21) | (4 << 16) | (12 << 11)),
    ("add.s $f0, $f12, $f14", (0x11 << 26) | (16 << 21) | (14 << 16) | (12 << 11) | (0 << 6) | 0x00),
    ("sub.s $f2, $f12, $f14", (0x11 << 26) | (16 << 21) | (14 << 16) | (12 << 11) | (2 << 6) | 0x01),
    ("mul.s $f4, $f12, $f14", (0x11 << 26) | (16 << 21) | (14 << 16) | (12 << 11) | (4 << 6) | 0x02),
    ("div.s $f6, $f12, $f14", (0x11 << 26) | (16 << 21) | (14 << 16) | (12 << 11) | (6 << 6) | 0x03),
    ("sqrt.s $f0, $f12", (0x11 << 26) | (16 << 21) | (12 << 11) | (0 << 6) | 0x04),
    ("abs.s $f2, $f14", (0x11 << 26) | (16 << 21) | (14 << 11) | (2 << 6) | 0x05),
    ("mov.s $f4, $f16", (0x11 << 26) | (16 << 21) | (16 << 11) | (4 << 6) | 0x06),
    ("neg.s $f6, $f18", (0x11 << 26) | (16 << 21) | (18 << 11) | (6 << 6) | 0x07),
    ("trunc.w.s $f0, $f12", (0x11 << 26) | (16 << 21) | (12 << 11) | (0 << 6) | 0x0D),
    ("cvt.s.w $f2, $f14", (0x11 << 26) | (20 << 21) | (14 << 11) | (2 << 6) | 0x20),
    ("c.eq.s $f12, $f14", (0x11 << 26) | (16 << 21) | (14 << 16) | (12 << 11) | 0x32),
    ("c.lt.s $f12, $f14", (0x11 << 26) | (16 << 21) | (14 << 16) | (12 << 11) | 0x3C),
    ("c.le.s $f12, $f14", (0x11 << 26) | (16 << 21) | (14 << 16) | (12 << 11) | 0x3E),
    ("cfc1 $2, $31", (0x11 << 26) | (2 << 21) | (2 << 16) | (31 << 11)),
    ("ctc1 $4, $31", (0x11 << 26) | (6 << 21) | (4 << 16) | (31 << 11)),
    ("seb $2, $4", (0x1F << 26) | (4 << 16) | (2 << 11) | (0x10 << 6) | 0x20),
    ("seh $3, $5", (0x1F << 26) | (5 << 16) | (3 << 11) | (0x18 << 6) | 0x20),
    ("wsbh $8, $6", (0x1F << 26) | (6 << 16) | (8 << 11) | (0x02 << 6) | 0x20),
    ("ext $2, $4, 8, 12", (0x1F << 26) | (4 << 21) | (2 << 16) | (11 << 11) | (8 << 6) | 0x00),
    ("ins $2, $4, 4, 8", (0x1F << 26) | (4 << 21) | (2 << 16) | (11 << 11) | (4 << 6) | 0x04),
    ("clz $2, $4", (0x1C << 26) | (4 << 21) | (2 << 16) | (2 << 11) | 0x20),
    ("cache 0x1a, 64($4)", (0x2F << 26) | (4 << 21) | (0x1A << 16) | 64),
    ("cache 0x08, 0($4)", (0x2F << 26) | (4 << 21) | (0x08 << 16) | 0),
    ("mfc0 $2, $9, 0", (0x10 << 26) | (0 << 21) | (2 << 16) | (9 << 11) | 0),
    ("mtc0 $4, $14, 0", (0x10 << 26) | (4 << 21) | (4 << 16) | (14 << 11) | 0),
    ("mfc0 $2, $15, 1", (0x10 << 26) | (0 << 21) | (2 << 16) | (15 << 11) | 1),
]


def main() -> int:
    cc = find_mips_clang()
    asm_lines = [".set noreorder", ".set noat", ".text"]
    for mnem, _ in GOLDEN_CASES:
        asm_lines.append(f"  {mnem}")

    with tempfile.TemporaryDirectory(prefix="mips_oracle_") as tmp:
        s_path = Path(tmp) / "oracle.S"
        o_path = Path(tmp) / "oracle.o"
        s_path.write_text("\n".join(asm_lines) + "\n", encoding="utf-8")
        proc = subprocess.run(
            [
                cc,
                "--target=mipsel-unknown-none",
                "-march=mips32r2",
                "-mabi=32",
                "-msingle-float",
                "-mfp32",
                "-mno-abicalls",
                "-fno-pic",
                "-G0",
                "-c",
                str(s_path),
                "-o",
                str(o_path),
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        if proc.returncode != 0:
            print(f"FAIL: clang oracle failed ({proc.returncode}):\n{proc.stderr}", file=sys.stderr)
            return 1

        words = extract_text_words(o_path.read_bytes())
        if len(words) != len(GOLDEN_CASES):
            print(f"FAIL: expected {len(GOLDEN_CASES)} words, got {len(words)}", file=sys.stderr)
            return 1

        mismatches = 0
        for (mnem, want), got in zip(GOLDEN_CASES, words):
            if got != want:
                mismatches += 1
                print(f"  MISMATCH {mnem:<28}: expected 0x{want:08X}, clang emitted 0x{got:08X}")

        if mismatches:
            print(f"verify_mips32_isa_oracle: FAIL ({mismatches}/{len(GOLDEN_CASES)} mismatches)")
            return 1

        print(f"verify_mips32_isa_oracle: PASS ({len(GOLDEN_CASES)}/{len(GOLDEN_CASES)} opcodes match clang-mips32r2 bit-for-bit)")
        return 0


if __name__ == "__main__":
    sys.exit(main())
