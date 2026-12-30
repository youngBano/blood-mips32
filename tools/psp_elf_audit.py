#!/usr/bin/env python3
"""
Tier 1 ELF32 & Allegrex ISA Auditor for Sony PSP (`mipsel-sony-psp`).

Zero external dependencies (Python 3 standard library only).
Validates relocatable ELF32 MIPS objects (`.o`) for PRX compatibility and
scans every executable section for instructions that trap on PSP Allegrex hardware.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
from pathlib import Path
import struct
import sys
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

# ELF32 constants
ELF_MAGIC = b"\x7fELF"
ELFCLASS32 = 1
ELFDATA2LSB = 1
ET_REL = 1
ET_EXEC = 2
EM_MIPS = 8

# MIPS e_flags
EF_MIPS_NOREORDER = 0x00000001
EF_MIPS_PIC = 0x00000002
EF_MIPS_CPIC = 0x00000004
EF_MIPS_ABI_O32 = 0x00001000
EF_MIPS_MACH_ALLEGREX = 0x00840000
EF_MIPS_ARCH_MASK = 0xF0000000
EF_MIPS_ARCH_2 = 0x10000000
EF_MIPS_ARCH_32R6 = 0x90000000

# Section types & flags
SHT_NULL = 0
SHT_PROGBITS = 1
SHT_SYMTAB = 2
SHT_STRTAB = 3
SHT_RELA = 4
SHT_NOBITS = 8
SHT_REL = 9

SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4

STB_LOCAL = 0
STB_GLOBAL = 1

# MIPS relocation types
R_MIPS_NONE = 0
R_MIPS_32 = 2
R_MIPS_26 = 4
R_MIPS_HI16 = 5
R_MIPS_LO16 = 6
R_MIPS_GPREL16 = 7
R_MIPS_GOT16 = 9
R_MIPS_CALL16 = 11
R_MIPS_PC32 = 248  # Static link-time PC-relative offset in `.rodata` only (resolved by psp-ld)

ALLOWED_RELOCS = {
    R_MIPS_NONE: "R_MIPS_NONE",
    R_MIPS_32: "R_MIPS_32",
    R_MIPS_26: "R_MIPS_26",
    R_MIPS_HI16: "R_MIPS_HI16",
    R_MIPS_LO16: "R_MIPS_LO16",
}

FORBIDDEN_RELOC_NAMES = {
    R_MIPS_GPREL16: "R_MIPS_GPREL16",
    R_MIPS_GOT16: "R_MIPS_GOT16",
    R_MIPS_CALL16: "R_MIPS_CALL16",
}

EHDR_FMT = "<16sHHIIIIIHHHHHH"
SHDR_FMT = "<IIIIIIIIII"
SYM_FMT = "<IIIBBH"
REL_FMT = "<II"


@dataclass
class AuditResult:
    errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    allegrex_ops: Dict[str, int] = field(
        default_factory=lambda: {"max": 0, "min": 0, "wsbw": 0, "bitrev": 0, "mfic": 0, "mtic": 0}
    )

    @property
    def ok(self) -> bool:
        return len(self.errors) == 0


def _read_cstr(buf: bytes, off: int) -> str:
    if off < 0 or off >= len(buf):
        return ""
    end = buf.find(b"\x00", off)
    if end == -1:
        end = len(buf)
    return buf[off:end].decode("ascii", errors="replace")


def _check_instruction(word: int) -> Optional[str]:
    """Return a diagnostic string if `word` is forbidden on Allegrex, else None."""
    op = (word >> 26) & 0x3F
    rs = (word >> 21) & 0x1F
    rt = (word >> 16) & 0x1F
    funct = word & 0x3F

    # 3-operand mul rd, rs, rt (SPECIAL2 0x02) — traps on Allegrex
    if op == 0x1C and funct == 0x02:
        return "forbidden 3-operand `mul` (SPECIAL2 funct=0x02)"

    # Double-precision / 64-bit / paired-single COP1
    if op == 0x11:
        if rs in (0x11, 0x15, 0x16):
            fmt_name = {0x11: "FMT.D", 0x15: "FMT.L", 0x16: "FMT.PS"}[rs]
            return f"forbidden COP1 {fmt_name} instruction"
        if rs in (0x10, 0x14) and funct in (0x21, 0x25, 0x26):
            cvt_name = {0x21: "cvt.d.*", 0x25: "cvt.l.*", 0x26: "cvt.ps.*"}[funct]
            return f"forbidden COP1 conversion `{cvt_name}`"

    if op == 0x35:
        return "forbidden 64-bit FPU load `ldc1`"
    if op == 0x3D:
        return "forbidden 64-bit FPU store `sdc1`"
    if op == 0x13:
        return "forbidden `COP1X` instruction (FMA/indexed FP)"
    if op == 0x10 and rs == 0x0B:
        return "forbidden `di`/`ei` instruction (COP0 MFMC0)"
    if op == 0x1F and funct == 0x3B:
        return "forbidden `rdhwr` instruction"
    if op == 0x01 and rt == 0x1F:
        return "forbidden `synci` instruction"
    # MIPS II conditional trap instructions are absent on Sony PSP Allegrex
    if op == 0x00 and funct in (0x30, 0x31, 0x32, 0x33, 0x34, 0x36):
        tname = {0x30: "tge", 0x31: "tgeu", 0x32: "tlt", 0x33: "tltu", 0x34: "teq", 0x36: "tne"}[funct]
        return f"forbidden MIPS II trap `{tname}` (compile with -mno-check-zero-division)"
    if op == 0x01 and rt in (0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0E):
        tname = {0x08: "tgei", 0x09: "tgeiu", 0x0A: "tlti", 0x0B: "tltiu", 0x0C: "teqi", 0x0E: "tnei"}[rt]
        return f"forbidden MIPS II immediate trap `{tname}`"

    return None


def _classify_allegrex_op(word: int) -> Optional[str]:
    """Identify Allegrex-specific ISA extensions (verified against pspdev/binutils-gdb)."""
    op = (word >> 26) & 0x3F
    rs = (word >> 21) & 0x1F
    shamt = (word >> 6) & 0x1F
    funct = word & 0x3F

    if op == 0x00 and shamt == 0:
        if funct == 0x2C:
            return "max"
        if funct == 0x2D:
            return "min"
    if op == 0x1F and rs == 0 and funct == 0x20:
        if shamt == 0x03:
            return "wsbw"
        if shamt == 0x14:
            return "bitrev"
    if op == 0x1C and rs == 0 and ((word >> 11) & 0x1F) == 0 and shamt == 0:
        if funct == 0x24:
            return "mfic"
        if funct == 0x26:
            return "mtic"
    return None


SOFT_FP64_NAMES = frozenset({"fmod", "sqrt", "floor", "ceil", "trunc"})

def _is_fpu_or_vfpu_instruction(word: int) -> Optional[str]:
    op = (word >> 26) & 0x3F
    if op == 0x11:
        return "COP1 FPU instruction (forbidden by --forbid-fpu)"
    if op in (0x31, 0x39, 0x35, 0x3D):
        return f"COP1 FPU load/store op=0x{op:02x} (forbidden by --forbid-fpu)"
    if op == 0x13:
        return "COP1X instruction (forbidden by --forbid-fpu)"
    # Allegrex VFPU opcodes (COP2 / lv.s / lv.q / sv.s / sv.q / vprefix / vfpu0..7)
    if op in (0x12, 0x18, 0x19, 0x1A, 0x1B, 0x32, 0x34, 0x36, 0x37, 0x3A, 0x3C, 0x3E, 0x3F):
        return f"VFPU instruction op=0x{op:02x} (forbidden by --forbid-fpu)"
    return None


def _is_soft_fp64_symbol(name: str) -> bool:
    if name in SOFT_FP64_NAMES:
        return True
    if name.startswith("__") and "df" in name:
        return True
    return False


def audit_bytes(
    data: bytes,
    label: str = "<memory>",
    *,
    forbid_fpu: bool = False,
    forbid_soft_fp64: bool = False,
    min_section_align: Optional[dict[str, int]] = None,
) -> AuditResult:
    res = AuditResult()
    if len(data) < struct.calcsize(EHDR_FMT):
        res.errors.append(f"{label}: truncated ELF32 header ({len(data)} bytes)")
        return res

    (
        e_ident,
        e_type,
        e_machine,
        e_version,
        _e_entry,
        _e_phoff,
        e_shoff,
        e_flags,
        e_ehsize,
        _e_phentsize,
        _e_phnum,
        e_shentsize,
        e_shnum,
        e_shstrndx,
    ) = struct.unpack_from(EHDR_FMT, data, 0)

    if e_ident[0:4] != ELF_MAGIC:
        res.errors.append(f"{label}: bad ELF magic {e_ident[0:4]!r}")
        return res
    if e_ident[4] != ELFCLASS32:
        res.errors.append(f"{label}: expected ELFCLASS32 (1), got {e_ident[4]}")
    if e_ident[5] != ELFDATA2LSB:
        res.errors.append(f"{label}: expected ELFDATA2LSB (1), got {e_ident[5]}")
    if e_type not in (ET_REL, ET_EXEC):
        res.errors.append(f"{label}: expected ET_REL (1) or ET_EXEC (2), got {e_type}")
    if e_machine != EM_MIPS:
        res.errors.append(f"{label}: expected EM_MIPS (8), got {e_machine}")
    if e_version != 1:
        res.errors.append(f"{label}: expected e_version=1, got {e_version}")
    if e_ehsize < 52:
        res.errors.append(f"{label}: invalid e_ehsize={e_ehsize}")

    # e_flags checks
    if (e_flags & EF_MIPS_ABI_O32) == 0:
        res.errors.append(
            f"{label}: e_flags=0x{e_flags:08x} missing EF_MIPS_ABI_O32 (0x1000)"
        )
    if e_flags & EF_MIPS_PIC:
        res.errors.append(
            f"{label}: e_flags=0x{e_flags:08x} has forbidden EF_MIPS_PIC (0x2); compile with -fno-pic -mno-abicalls"
        )
    if e_flags & EF_MIPS_CPIC:
        res.errors.append(
            f"{label}: e_flags=0x{e_flags:08x} has forbidden EF_MIPS_CPIC (0x4); compile with -mno-abicalls"
        )
    if (e_flags & EF_MIPS_ARCH_MASK) == EF_MIPS_ARCH_32R6:
        res.errors.append(
            f"{label}: e_flags=0x{e_flags:08x} indicates forbidden EF_MIPS_ARCH_32R6"
        )

    if e_shnum == 0 or e_shoff == 0:
        res.errors.append(f"{label}: missing section header table")
        return res
    if e_shentsize < 40:
        res.errors.append(f"{label}: invalid e_shentsize={e_shentsize}")
        return res
    if e_shoff + e_shnum * e_shentsize > len(data):
        res.errors.append(f"{label}: section header table extends past EOF")
        return res

    sections = []
    for i in range(e_shnum):
        sh = struct.unpack_from(SHDR_FMT, data, e_shoff + i * e_shentsize)
        sections.append(sh)

    shstr_bytes = b""
    if e_shstrndx < e_shnum:
        shstr_off = sections[e_shstrndx][4]
        shstr_size = sections[e_shstrndx][5]
        if shstr_off + shstr_size <= len(data):
            shstr_bytes = data[shstr_off : shstr_off + shstr_size]

    symtabs_checked = 0
    seen_section_aligns: dict[str, int] = {}
    for idx, sh in enumerate(sections):
        (
            sh_name,
            sh_type,
            sh_flags,
            _sh_addr,
            sh_offset,
            sh_size,
            sh_link,
            sh_info,
            sh_addralign,
            sh_entsize,
        ) = sh
        name = _read_cstr(shstr_bytes, sh_name)
        seen_section_aligns[name] = sh_addralign

        if sh_type == SHT_RELA:
            res.errors.append(
                f"{label}: section [{idx}] '{name}' has forbidden type SHT_RELA (4); MIPS O32 requires SHT_REL (9)"
            )
            continue

        if name in (".sdata", ".sbss"):
            res.errors.append(
                f"{label}: forbidden small-data section '{name}' (violates -G0)"
            )

        if sh_type != SHT_NOBITS and sh_offset + sh_size > len(data):
            res.errors.append(
                f"{label}: section [{idx}] '{name}' extends past EOF"
            )
            continue

        # `.symtab` checks
        if sh_type == SHT_SYMTAB:
            symtabs_checked += 1
            entsize = sh_entsize if sh_entsize else 16
            if entsize < 16 or sh_size < 16 or (sh_size % entsize) != 0:
                res.errors.append(
                    f"{label}: invalid .symtab size={sh_size} entsize={entsize}"
                )
                continue
            nsyms = sh_size // entsize
            sym0 = data[sh_offset : sh_offset + 16]
            if sym0 != b"\x00" * 16:
                res.errors.append(f"{label}: .symtab[0] (STN_UNDEF) is not all zeros")
            first_non_local = nsyms
            seen_non_local = False
            strtab_bytes = b""
            if sh_link < len(sections):
                st_off = sections[sh_link][4]
                st_sz = sections[sh_link][5]
                if st_off + st_sz <= len(data):
                    strtab_bytes = data[st_off : st_off + st_sz]
            for si in range(1, nsyms):
                st_name, _st_val, _st_sz, st_info, _st_other, st_shndx = (
                    struct.unpack_from(SYM_FMT, data, sh_offset + si * entsize)
                )
                bind = (st_info >> 4) & 0xF
                if bind == STB_LOCAL:
                    if seen_non_local:
                        res.errors.append(
                            f"{label}: .symtab[{si}] is STB_LOCAL after a non-local symbol"
                        )
                else:
                    if not seen_non_local:
                        first_non_local = si
                        seen_non_local = True
                if forbid_soft_fp64 and st_shndx == 0 and strtab_bytes:
                    sname = _read_cstr(strtab_bytes, st_name)
                    if _is_soft_fp64_symbol(sname):
                        res.errors.append(
                            f"{label}: forbidden soft-FP64 symbol reference '{sname}' (--forbid-soft-fp64)"
                        )
            if sh_info != first_non_local:
                res.errors.append(
                    f"{label}: .symtab sh_info={sh_info} does not equal first non-STB_LOCAL index {first_non_local}"
                )

        # `SHT_REL` checks
        if sh_type == SHT_REL:
            entsize = sh_entsize if sh_entsize else 8
            if entsize != 8 or (sh_size % 8) != 0:
                res.errors.append(
                    f"{label}: section '{name}' invalid SHT_REL size={sh_size} entsize={entsize}"
                )
                continue
            nrel = sh_size // 8
            # Track pending R_MIPS_HI16 relocations by symbol index (multiple consecutive HI16 allowed).
            pending_hi16: Dict[int, List[int]] = {}
            for ri in range(nrel):
                r_offset, r_info = struct.unpack_from(
                    REL_FMT, data, sh_offset + ri * 8
                )
                r_sym = r_info >> 8
                r_type = r_info & 0xFF
                if r_type not in ALLOWED_RELOCS:
                    rname = FORBIDDEN_RELOC_NAMES.get(r_type, f"type={r_type}")
                    res.errors.append(
                        f"{label}: {name}[{ri}] @0x{r_offset:x}: forbidden relocation {rname} (type {r_type})"
                    )
                    continue
                if r_type == R_MIPS_HI16:
                    pending_hi16.setdefault(r_sym, []).append(r_offset)
                elif r_type == R_MIPS_LO16:
                    pending_hi16.pop(r_sym, None)
            for sym_idx, offs in pending_hi16.items():
                for off in offs:
                    res.errors.append(
                        f"{label}: {name} @0x{off:x}: orphaned R_MIPS_HI16 for sym {sym_idx} with no matching R_MIPS_LO16"
                    )

        # Executable instruction scanner
        if (sh_flags & SHF_EXECINSTR) and sh_type != SHT_NOBITS:
            if (sh_size % 4) != 0:
                res.errors.append(
                    f"{label}: executable section '{name}' size {sh_size} is not 4-byte aligned"
                )
            limit = sh_size - (sh_size % 4)
            for off in range(0, limit, 4):
                (word,) = struct.unpack_from("<I", data, sh_offset + off)
                err = _check_instruction(word)
                if err is not None:
                    res.errors.append(
                        f"{label}: {name}+0x{off:x}: 0x{word:08x}: {err}"
                    )
                if forbid_fpu:
                    ferr = _is_fpu_or_vfpu_instruction(word)
                    if ferr is not None:
                        res.errors.append(
                            f"{label}: {name}+0x{off:x}: 0x{word:08x}: {ferr}"
                        )
                al_op = _classify_allegrex_op(word)
                if al_op is not None:
                    res.allegrex_ops[al_op] += 1

    if min_section_align:
        for req_sec, req_align in min_section_align.items():
            if req_sec not in seen_section_aligns:
                res.errors.append(
                    f"{label}: required section '{req_sec}' not found (--min-section-align)"
                )
            elif seen_section_aligns[req_sec] < req_align:
                res.errors.append(
                    f"{label}: section '{req_sec}' sh_addralign={seen_section_aligns[req_sec]} < required {req_align}"
                )

    if symtabs_checked == 0:
        res.errors.append(f"{label}: missing .symtab section")

    return res


def audit_file(
    path: str | Path,
    *,
    forbid_fpu: bool = False,
    forbid_soft_fp64: bool = False,
    min_section_align: Optional[dict[str, int]] = None,
) -> AuditResult:
    p = Path(path)
    return audit_bytes(
        p.read_bytes(),
        str(p),
        forbid_fpu=forbid_fpu,
        forbid_soft_fp64=forbid_soft_fp64,
        min_section_align=min_section_align,
    )


# ---------------------------------------------------------------------------
# Synthetic ELF32 builder for `--self-test`
# ---------------------------------------------------------------------------


def _build_synthetic_elf32(
    *,
    text_words: Sequence[int] = (0x03E00008, 0x00000000),  # jr $ra; nop
    e_flags: int = EF_MIPS_ARCH_2 | EF_MIPS_MACH_ALLEGREX | EF_MIPS_ABI_O32 | EF_MIPS_NOREORDER,
    relocs: Sequence[Tuple[int, int, int]] = (),  # (r_offset, sym_idx, r_type)
    use_rela: bool = False,
    bad_symtab_sh_info: Optional[int] = None,
    add_sdata: bool = False,
    extra_undef_syms: Sequence[str] = (),
    extra_sections: Sequence[Tuple[str, bytes, int]] = (),  # (name, data, sh_addralign)
) -> bytes:
    text_bytes = b"".join(struct.pack("<I", w) for w in text_words)
    if use_rela:
        rel_bytes = b"".join(
            struct.pack("<III", off, (sym << 8) | rtype, 0) for off, sym, rtype in relocs
        )
    else:
        rel_bytes = b"".join(
            struct.pack("<II", off, (sym << 8) | rtype) for off, sym, rtype in relocs
        )

    # .strtab: \0blood_test_main\0ext_sym\0...
    strtab_ba = bytearray(b"\x00blood_test_main\x00ext_sym\x00")
    sym_name_main = 1
    sym_name_ext = 1 + len(b"blood_test_main") + 1
    extra_sym_offs = []
    for s in extra_undef_syms:
        extra_sym_offs.append(len(strtab_ba))
        strtab_ba.extend(s.encode("ascii") + b"\x00")
    strtab = bytes(strtab_ba)

    # .symtab: [0]=UNDEF, [1]=blood_test_main (GLOBAL), [2]=ext_sym (GLOBAL UNDEF), ...
    symtab_ba = bytearray(
        b"\x00" * 16
        + struct.pack("<IIIBBH", sym_name_main, 0, len(text_bytes), (STB_GLOBAL << 4) | 2, 0, 1)
        + struct.pack("<IIIBBH", sym_name_ext, 0, 0, (STB_GLOBAL << 4) | 0, 0, 0)
    )
    for so in extra_sym_offs:
        symtab_ba.extend(struct.pack("<IIIBBH", so, 0, 0, (STB_GLOBAL << 4) | 0, 0, 0))
    symtab = bytes(symtab_ba)
    symtab_sh_info = 1 if bad_symtab_sh_info is None else bad_symtab_sh_info

    rel_name = b".rela.text" if use_rela else b".rel.text"
    shstrtab = bytearray(b"\x00")

    def add_shname(b: bytes) -> int:
        o = len(shstrtab)
        shstrtab.extend(b + b"\x00")
        return o

    n_text = add_shname(b".text")
    n_rel = add_shname(rel_name)
    n_symtab = add_shname(b".symtab")
    n_strtab = add_shname(b".strtab")
    n_shstrtab = add_shname(b".shstrtab")
    n_sdata = add_shname(b".sdata") if add_sdata else 0
    extra_sec_names = [add_shname(nm.encode("ascii")) for nm, _, _ in extra_sections]

    def align4(v: int) -> int:
        return (v + 3) & ~3

    buf = bytearray(52)  # placeholder ehdr

    def append_sec(sec: bytes) -> int:
        pad = align4(len(buf)) - len(buf)
        buf.extend(b"\x00" * pad)
        off = len(buf)
        buf.extend(sec)
        return off

    off_text = append_sec(text_bytes)
    off_rel = append_sec(rel_bytes)
    off_symtab = append_sec(symtab)
    off_strtab = append_sec(strtab)
    off_shstrtab = append_sec(bytes(shstrtab))
    off_sdata = append_sec(b"\x00" * 4) if add_sdata else 0
    extra_sec_offs = [append_sec(sdata) for _, sdata, _ in extra_sections]

    pad = align4(len(buf)) - len(buf)
    buf.extend(b"\x00" * pad)
    shoff = len(buf)

    shdrs = [
        (0, SHT_NULL, 0, 0, 0, 0, 0, 0, 0, 0),
        (n_text, SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, 0, off_text, len(text_bytes), 0, 0, 4, 0),
        (
            n_rel,
            SHT_RELA if use_rela else SHT_REL,
            0,
            0,
            off_rel,
            len(rel_bytes),
            3,
            1,
            4,
            12 if use_rela else 8,
        ),
        (n_symtab, SHT_SYMTAB, 0, 0, off_symtab, len(symtab), 4, symtab_sh_info, 4, 16),
        (n_strtab, SHT_STRTAB, 0, 0, off_strtab, len(strtab), 0, 0, 1, 0),
        (n_shstrtab, SHT_STRTAB, 0, 0, off_shstrtab, len(shstrtab), 0, 0, 1, 0),
    ]
    if add_sdata:
        shdrs.append((n_sdata, SHT_PROGBITS, SHF_ALLOC, 0, off_sdata, 4, 0, 0, 4, 0))
    for i, (_nm, sdata, salign) in enumerate(extra_sections):
        shdrs.append((extra_sec_names[i], SHT_PROGBITS, SHF_ALLOC, 0, extra_sec_offs[i], len(sdata), 0, 0, salign, 0))

    for sh in shdrs:
        buf.extend(struct.pack(SHDR_FMT, *sh))

    e_ident = ELF_MAGIC + bytes([ELFCLASS32, ELFDATA2LSB, 1, 0]) + b"\x00" * 8
    ehdr = struct.pack(
        EHDR_FMT,
        e_ident,
        ET_REL,
        EM_MIPS,
        1,
        0,
        0,
        shoff,
        e_flags,
        52,
        0,
        0,
        40,
        len(shdrs),
        5,
    )
    buf[0:52] = ehdr
    return bytes(buf)


def run_self_test() -> int:
    cases = []

    # 1. Valid minimal ELF32 object with paired HI16/LO16 and Allegrex ops
    valid = _build_synthetic_elf32(
        text_words=[
            0x3C020000,  # lui $v0, 0
            0x24420000,  # addiu $v0, $v0, 0
            0x0085102C,  # max $v0, $a0, $a1
            0x0085182D,  # min $v1, $a0, $a1
            0x7C0410E0,  # wsbw $v0, $a0
            0x7C041520,  # bitrev $v0, $a0
            0x03E00008,  # jr $ra
            0x00000000,  # nop
        ],
        relocs=[(0, 2, R_MIPS_HI16), (4, 2, R_MIPS_LO16)],
    )
    r = audit_bytes(valid, "valid")
    assert r.ok, f"valid failed: {r.errors}"
    assert r.allegrex_ops == {"max": 1, "min": 1, "wsbw": 1, "bitrev": 1, "mfic": 0, "mtic": 0}, r.allegrex_ops
    cases.append(("valid_minimal_and_allegrex_ops", True))

    # 2. SHT_RELA rejected
    r = audit_bytes(_build_synthetic_elf32(use_rela=True, relocs=[(0, 2, R_MIPS_32)]), "rela")
    assert not r.ok and any("SHT_RELA" in e for e in r.errors), r.errors
    cases.append(("reject_sht_rela", True))

    # 3. Bad symtab sh_info rejected
    r = audit_bytes(_build_synthetic_elf32(bad_symtab_sh_info=0), "bad_sh_info")
    assert not r.ok and any("sh_info" in e for e in r.errors), r.errors
    cases.append(("reject_bad_symtab_sh_info", True))

    # 4. R_MIPS_GOT16 rejected
    r = audit_bytes(_build_synthetic_elf32(relocs=[(0, 2, R_MIPS_GOT16)]), "got16")
    assert not r.ok and any("R_MIPS_GOT16" in e for e in r.errors), r.errors
    cases.append(("reject_got16", True))

    # 5. Orphaned R_MIPS_HI16 rejected
    r = audit_bytes(_build_synthetic_elf32(relocs=[(0, 2, R_MIPS_HI16)]), "orphan_hi16")
    assert not r.ok and any("orphaned R_MIPS_HI16" in e for e in r.errors), r.errors
    cases.append(("reject_orphan_hi16", True))

    # 6. 3-operand mul rejected (SPECIAL2 funct=0x02)
    r = audit_bytes(_build_synthetic_elf32(text_words=[0x70851002, 0x03E00008, 0]), "mul3")
    assert not r.ok and any("3-operand `mul`" in e for e in r.errors), r.errors
    cases.append(("reject_3op_mul", True))

    # 7. add.d rejected (COP1 FMT.D = 0x11)
    r = audit_bytes(_build_synthetic_elf32(text_words=[0x46220800, 0x03E00008, 0]), "add_d")
    assert not r.ok and any("FMT.D" in e for e in r.errors), r.errors
    cases.append(("reject_add_d", True))

    # 8. ldc1 rejected (op = 0x35)
    r = audit_bytes(_build_synthetic_elf32(text_words=[0xD7A00000, 0x03E00008, 0]), "ldc1")
    assert not r.ok and any("ldc1" in e for e in r.errors), r.errors
    cases.append(("reject_ldc1", True))

    # 9. .sdata rejected
    r = audit_bytes(_build_synthetic_elf32(add_sdata=True), "sdata")
    assert not r.ok and any(".sdata" in e for e in r.errors), r.errors
    cases.append(("reject_sdata", True))

    # 10. EF_MIPS_PIC rejected
    r = audit_bytes(
        _build_synthetic_elf32(e_flags=EF_MIPS_ARCH_2 | EF_MIPS_ABI_O32 | EF_MIPS_PIC),
        "pic",
    )
    assert not r.ok and any("EF_MIPS_PIC" in e for e in r.errors), r.errors
    cases.append(("reject_pic_flag", True))

    # 11. MIPS II conditional trap `teq` rejected (absent on Allegrex)
    r = audit_bytes(_build_synthetic_elf32(text_words=[0x006001F4, 0x03E00008, 0]), "teq")
    assert not r.ok and any("`teq`" in e for e in r.errors), r.errors
    cases.append(("reject_teq", True))

    # 12. R_MIPS_PC32 rejected (mangled by psp-prxgen into unsupported PRX reloc type=8)
    r = audit_bytes(_build_synthetic_elf32(relocs=[(0, 2, R_MIPS_PC32)]), "pc32")
    assert not r.ok and any("248" in e for e in r.errors), r.errors
    cases.append(("reject_pc32", True))

    # 13. --forbid-fpu rejects COP1 add.s (`0x4600_0000`)
    r = audit_bytes(_build_synthetic_elf32(text_words=[0x46000000, 0x03E00008, 0]), "fpu", forbid_fpu=True)
    assert not r.ok and any("--forbid-fpu" in e for e in r.errors), r.errors
    cases.append(("forbid_fpu", True))

    # 14. --min-section-align rejects .text align=4 when 64 is required
    r = audit_bytes(_build_synthetic_elf32(), "align", min_section_align={".text": 64})
    assert not r.ok and any("sh_addralign" in e for e in r.errors), r.errors
    cases.append(("min_section_align", True))

    # 15. Bare-metal privileged/cache/sync/mfic/mtic ops pass --forbid-fpu
    bm_words = [
        0xBC9A0000,  # cache 0x1A, 0($a0)
        0x0000000F,  # sync
        0x40026000,  # mfc0 $v0, $12, 0
        0x40846000,  # mtc0 $a0, $12, 0
        0x42000018,  # eret
        0x70180024,  # mfic $t8
        0x70000026,  # mtic $zero
        0x03E00008,  # jr $ra
        0x00000000,  # nop
    ]
    r = audit_bytes(_build_synthetic_elf32(text_words=bm_words), "bare_metal_ops", forbid_fpu=True)
    assert r.ok, f"bare_metal_ops failed: {r.errors}"
    assert r.allegrex_ops["mfic"] == 1 and r.allegrex_ops["mtic"] == 1, r.allegrex_ops
    cases.append(("bare_metal_cache_sync_cp0_mfic_mtic_pass_forbid_fpu", True))

    # 16. cfc1 / ctc1 pass default audit and are flagged as COP1 under --forbid-fpu
    fcsr_words = [0x4442F800, 0x44C4F800, 0x03E00008, 0x00000000]  # cfc1 $v0,$31; ctc1 $a0,$31
    r_ok = audit_bytes(_build_synthetic_elf32(text_words=fcsr_words), "fcsr_ok", forbid_fpu=False)
    assert r_ok.ok, f"fcsr_ok failed: {r_ok.errors}"
    r_bad = audit_bytes(_build_synthetic_elf32(text_words=fcsr_words), "fcsr_forbid", forbid_fpu=True)
    assert not r_bad.ok and any("--forbid-fpu" in e for e in r_bad.errors), r_bad.errors
    cases.append(("cfc1_ctc1_flagged_by_forbid_fpu", True))

    # 17. --forbid-fpu catches full COP1 (0x11/0x31/0x35/0x39/0x3D/0x13) and Allegrex VFPU/COP2 matrix
    # (0x12 COP2, 0x18/0x19/0x1B/0x34/0x37/0x3C VFPU compute, 0x32/0x36/0x3A/0x3E lv.s/lv.q/sv.s/sv.q)
    fpu_vfpu_cases = [
        ("cop1_mfc1", 0x44020000),   # op=0x11 mfc1 $v0, $f0
        ("cop1_mtc1", 0x44840000),   # op=0x11 mtc1 $a0, $f0
        ("cop1_lwc1", 0xC4800000),   # op=0x31 lwc1 $f0, 0($a0)
        ("cop1_ldc1", 0xD4800000),   # op=0x35 ldc1 $f0, 0($a0)
        ("cop1_swc1", 0xE4800000),   # op=0x39 swc1 $f0, 0($a0)
        ("cop1_sdc1", 0xF4800000),   # op=0x3D sdc1 $f0, 0($a0)
        ("cop1x",     0x4C000000),   # op=0x13 COP1X
        ("cop2_mfv",  0x48620000),   # op=0x12 COP2 mfv/mtv/bvf/bvt
        ("vfpu_0",    0x60000000),   # op=0x18 VFPU0
        ("vfpu_1",    0x64000000),   # op=0x19 VFPU1
        ("vfpu_3",    0x6C000000),   # op=0x1B VFPU3
        ("vfpu_lvs",  0xC8800000),   # op=0x32 lv.s
        ("vfpu_4",    0xD0000000),   # op=0x34 VFPU4
        ("vfpu_lvq",  0xD8800000),   # op=0x36 lv.q
        ("vfpu_6",    0xDC000000),   # op=0x37 VFPU6 / vpfxs
        ("vfpu_svs",  0xE8800000),   # op=0x3A sv.s
        ("vfpu_5",    0xF0000000),   # op=0x3C VFPU5
        ("vfpu_svq",  0xF8800000),   # op=0x3E sv.q
    ]
    for cname, word in fpu_vfpu_cases:
        rf = audit_bytes(_build_synthetic_elf32(text_words=[word, 0x03E00008, 0]), cname, forbid_fpu=True)
        assert not rf.ok and any("--forbid-fpu" in e for e in rf.errors), f"{cname}: {rf.errors}"
    cases.append(("forbid_fpu_cop1_and_vfpu_matrix", True))

    # 18. --forbid-soft-fp64 catches __adddf3, __unorddf2, fmod, sqrt, floor, ceil, trunc
    for sym in ("__adddf3", "__unorddf2", "__eqdf2", "fmod", "sqrt", "floor", "ceil", "trunc"):
        rs = audit_bytes(_build_synthetic_elf32(extra_undef_syms=[sym]), sym, forbid_soft_fp64=True)
        assert not rs.ok and any(sym in e and "--forbid-soft-fp64" in e for e in rs.errors), f"{sym}: {rs.errors}"
    cases.append(("forbid_soft_fp64_symbol_matrix", True))

    # 19. --min-section-align .dma_buf=64 rejects missing .dma_buf AND align=32, passes align=64
    r_miss = audit_bytes(_build_synthetic_elf32(), "dma_missing", min_section_align={".dma_buf": 64})
    assert not r_miss.ok and any("not found" in e for e in r_miss.errors), r_miss.errors
    r_32 = audit_bytes(
        _build_synthetic_elf32(extra_sections=[(".dma_buf", b"\x00" * 16, 32)]),
        "dma_32",
        min_section_align={".dma_buf": 64},
    )
    assert not r_32.ok and any("sh_addralign=32" in e for e in r_32.errors), r_32.errors
    r_64 = audit_bytes(
        _build_synthetic_elf32(extra_sections=[(".dma_buf", b"\x00" * 16, 64)]),
        "dma_64",
        min_section_align={".dma_buf": 64},
    )
    assert r_64.ok, f"dma_64 failed: {r_64.errors}"
    cases.append(("min_section_align_missing_32_64", True))

    for name, _ in cases:
        print(f"  [PASS] {name}")
    print(f"psp_elf_audit self-test: {len(cases)}/{len(cases)} passed")
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Tier 1 ELF32 & Allegrex ISA auditor for Sony PSP objects."
    )
    parser.add_argument("files", nargs="*", help="ELF32 .o files to audit")
    parser.add_argument(
        "--report-allegrex-ops",
        action="store_true",
        help="Print counts of Allegrex ISA extensions found (max, min, wsbw, bitrev)",
    )
    parser.add_argument(
        "--forbid-fpu",
        action="store_true",
        help="Fail if any COP1 or VFPU instruction appears in executable sections",
    )
    parser.add_argument(
        "--forbid-soft-fp64",
        action="store_true",
        help="Fail if any undefined symbol references soft-FP64 helpers (__*df*, fmod, sqrt, floor, ceil, trunc)",
    )
    parser.add_argument(
        "--min-section-align",
        action="append",
        default=[],
        metavar="SECTION=ALIGN",
        help="Require named section to exist with sh_addralign >= ALIGN (repeatable)",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run built-in synthetic ELF32 unit tests",
    )
    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_test()

    if not args.files:
        parser.error("provide at least one .o file or --self-test")

    min_aligns: dict[str, int] = {}
    for spec in args.min_section_align:
        if "=" not in spec:
            parser.error(f"invalid --min-section-align '{spec}'; expected SECTION=ALIGN")
        sec_name, align_s = spec.split("=", 1)
        min_aligns[sec_name] = int(align_s, 0)

    exit_code = 0
    for f in args.files:
        res = audit_file(
            f,
            forbid_fpu=args.forbid_fpu,
            forbid_soft_fp64=args.forbid_soft_fp64,
            min_section_align=min_aligns or None,
        )
        if res.ok:
            print(f"OK: {f}")
        else:
            exit_code = 1
            for err in res.errors:
                print(f"FAIL: {err}", file=sys.stderr)
        if args.report_allegrex_ops:
            ops = ", ".join(f"{k}={v}" for k, v in res.allegrex_ops.items())
            print(f"  allegrex_ops: {ops}")
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
