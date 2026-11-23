"""Identify artifact kind (EXE / TPU) and the Turbo Pascal version that made it."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional
from capstone.x86_const import (X86_INS_IRET, X86_INS_JB, X86_INS_LCALL, X86_INS_RET, X86_INS_RETF)

from ._accel import _enabled, _rust

# EXE signatures, all VERIFIED on real compiler output:
#   7.0: System unit embeds "Portions Copyright (c) 1983,92 Borland".
#   5.5: no copyright string at all; the only marker is the System unit's "Runtime error "
#        text. So 5.5 is a *heuristic*: Runtime-error text present, no Borland copyright.
#        Other compilers that also omit the copyright (5.0) would be misdetected as 5.5.
EXE_SIGNATURES = [
    (b"Portions Copyright (c) 1983,92 Borland", "7.0"),
]
RUNTIME_MARK = b"Runtime error "

# TPU: 'TPU' + one version byte.
#   VERIFIED on real compiler output: b"Q" == Turbo Pascal 7.0, b"6" == Turbo Pascal 5.5.
#   (Per INTRFC's docs, b"9" is Turbo Pascal 6.0 - out of scope here.)
TPU_VERSION_BYTES = {
    b"Q": ("7.0", True),
    b"6": ("5.5", True),
}


@dataclass(frozen=True)
class Artifact:
    kind: str                 # "exe" | "tpu"
    version: Optional[str]    # "7.0", "5.5" or None if unknown
    verified: bool            # signature confirmed against real compiler output
    detail: str = ""


#: The kept dataclass under its fallback name (the class keeps
#: its `Artifact` name, so reprs never change).
_Artifact_py = Artifact

#: Uniform artifact type: the Rust twin when the extension
#: has it (both paths construct the same class, so artifacts
#: always compare), else the kept dataclass.
Artifact = _rust.Artifact \
    if _rust is not None and hasattr(_rust, "Artifact") \
    else _Artifact_py


# System library builds, all MEASURED (see analysis-log 2026-10-03):
# (name, StackCheck helper offset in the linked System segment).
# Stock Borland 7.0 and 7.01 share this System layout (same
# offset; patch level needs shift-helper form analysis), so one
# entry covers both; BPL70N16 ships another System build.
KNOWN_SYSTEM_BUILDS = (
    ("7.0/7.01", 0x02CD),
    ("BPL70N16", 0x03C0),
)


def stackcheck_offset(data: bytes) -> Optional[int]:
    """Offset of the StackCheck helper in the input's System segment.

    Identified by shape: `push bp; mov bp,sp; xor ax,ax` calling
    into the System segment from a framed procedure prologue
    (verified spans, the main block, or the leading glue, which
    holds the main frame and its check). None when the input is
    not an EXE, has no framed procedures (e.g. $S- programs),
    or prologues disagree (ambiguous).
    """
    from .reconstruct import _verified_code, analyse
    if detect(data).kind != "exe":
        return None
    _, split, system_seg, _, relocs = analyse(data)
    code = list(split.prologue) + _verified_code(split, relocs)
    byaddr = {i.addr: i for i in code}
    found = set()
    for i in code:
        if i.id != X86_INS_LCALL or i.far_call is None \
                or i.far_call[0] != system_seg:
            continue
        frame = byaddr.get(i.addr - 5)
        mov = byaddr.get(i.addr - 4)
        xor = byaddr.get(i.addr - 2)
        if frame is not None and frame.text == "push bp" \
                and mov is not None and mov.text == "mov bp, sp" \
                and xor is not None and xor.text == "xor ax, ax":
            found.add(i.far_call[1])
    return next(iter(found)) if len(found) == 1 else None


def _system_range(data: bytes, system_seg: int):
    """(start, end) linear bounds of the System code segment: the
    relocation-delimited range starting at its paragraph."""
    from .mz import parse_mz
    mz = parse_mz(data)
    for start_para, end_para in mz.relocation_segment_ranges():
        if start_para == system_seg:
            return start_para * 16, min(end_para * 16, len(mz.image))
    return None


def shift_helper_form(data: bytes) -> Optional[str]:
    """"7.0" or "7.01" from the System LongInt shift helpers, or None.

    CPU-dispatched helpers (`cmp byte ptr [imm16], 2` + `jb`)
    whose bodies shift but never multiply/divide are the
    LongShl/LongShr routines: SHLD/SHRD bodies mean 7.0,
    66-prefixed shifts without mean 7.01. Arithmetic helpers
    share the dispatcher idiom in both builds and never vote.
    None when no classifiable shift helper is linked.
    """
    from .disasm import _has_pfx, disassemble
    from .mz import parse_mz
    from .reconstruct import analyse
    if detect(data).kind != "exe":
        return None
    _, _, system_seg, _, _ = analyse(data)
    if system_seg is None:
        return None
    bounds = _system_range(data, system_seg)
    if bounds is None:
        return None
    lo, hi = bounds
    image = parse_mz(data).image
    insns = disassemble(image[lo:hi], lo, set())
    byaddr = {i.addr: i for i in insns}
    votes = set()
    for i in insns:
        if len(i.raw) != 5 or i.raw[:2] != b"\x80\x3e" or i.raw[4:] != b"\x02":
            continue
        follower = byaddr.get(i.end)
        if follower is None or (follower.id != X86_INS_JB or _has_pfx(follower.raw, b"\xf2")):
            continue
        body = []
        addr = follower.end
        while len(body) < 16:
            insn = byaddr.get(addr)
            if insn is None or insn.addr >= hi:
                break
            body.append(insn.mnemonic)
            addr = insn.end
            if ((insn.id == X86_INS_RET and not _has_pfx(insn.raw, b"\xf2\xf3"))
                    or (insn.id == X86_INS_RETF and not _has_pfx(insn.raw, b"\xf2"))
                    or insn.id == X86_INS_IRET):
                break
        else:
            continue
        if not body or body[-1] not in ("ret", "retf", "iret"):
            continue
        if "imul" in body or "idiv" in body:
            continue
        shifts = {"shl", "shr", "shld", "shrd"} & set(body)
        if not shifts:
            continue
        votes.add("7.0" if shifts & {"shld", "shrd"} else "7.01")
    return next(iter(votes)) if len(votes) == 1 else None


def detect_build(data: bytes) -> Optional[str]:
    """TP build that linked the input's System unit, or None.

    The version strings cannot separate builds (7.0 and 7.01
    embed identical RTL text). Two independent evidences combine:
    the StackCheck offset names the System layout (see
    KNOWN_SYSTEM_BUILDS), and the LongInt shift-helper form
    names the patch (SHLD/SHRD bodies are 7.0, 66-prefixed
    shifts without are 7.01). A layout other than the stock
    one wins outright (unit identity beats helper style);
    within the stock layout, or with no layout evidence at
    all, unanimous shift votes decide. Conflicting or missing
    evidence reads unknown.
    """
    offset = stackcheck_offset(data)
    layout = next((build for build, stackcheck in KNOWN_SYSTEM_BUILDS
                   if stackcheck == offset), None)
    if layout is not None and layout != "7.0/7.01":
        return layout
    return shift_helper_form(data) or layout


def detect(data: bytes) -> Artifact:
    """Routes to Rust unless disabled; see `_detect_py`."""
    if not _enabled():
        return _detect_py(data)
    return _rust.detect(
        data, list(EXE_SIGNATURES), RUNTIME_MARK,
        [(key[0], ver, ok) for key, (ver, ok) in TPU_VERSION_BYTES.items()
         if isinstance(key, bytes) and len(key) == 1])


def _detect_py(data: bytes) -> Artifact:
    if data[:3] == b"TPU":
        vb = data[3:4]
        if vb in TPU_VERSION_BYTES:
            v, ok = TPU_VERSION_BYTES[vb]
            return Artifact("tpu", v, ok, f"magic TPU{vb.decode('latin1')}")
        return Artifact("tpu", None, False, f"unknown TPU magic {data[:4]!r}")
    if data[:2] in (b"MZ", b"ZM"):
        for sig, v in EXE_SIGNATURES:
            if sig in data:
                return Artifact("exe", v, True, sig.decode("latin1"))
        if RUNTIME_MARK in data and b"Borland" not in data:
            return Artifact("exe", "5.5", True, "heuristic: Runtime error text, no Borland copyright")
        return Artifact("exe", None, False, "MZ executable without a known Borland signature")
    raise ValueError("neither an MZ executable nor a TPU file")
