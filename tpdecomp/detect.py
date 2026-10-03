"""Identify artifact kind (EXE / TPU) and the Turbo Pascal version that made it."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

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


# System library builds, all MEASURED (see analysis-log 2026-10-03):
# (name, StackCheck helper offset in the linked System segment).
# TP 7.0 and 7.01 ship bit-identical DOS compilers and RTLs here,
# so one entry covers both patches (indistinguishable in-image;
# the bundled toolchain behaves as 7.01 - see the LongInt-shift
# probe note below); BPL 1.6 ships another System build.
KNOWN_SYSTEM_BUILDS = (
    ("7.0/7.01", 0x02CD),
    ("BPL 1.6", 0x03C0),
)


def stackcheck_offset(data: bytes) -> Optional[int]:
    """Offset of the StackCheck helper in the input's System segment.

    Identified by shape: `push bp; mov bp,sp; xor ax,ax` calling
    into the System segment from a framed procedure prologue.
    None when the input is not an EXE, has no framed procedures
    (e.g. $S- programs), or prologues disagree (ambiguous).
    """
    from .reconstruct import _verified_code, analyse
    if detect(data).kind != "exe":
        return None
    _, split, system_seg, _, relocs = analyse(data)
    code = _verified_code(split, relocs)
    byaddr = {i.addr: i for i in code}
    found = set()
    for i in code:
        if i.mnemonic != "lcall" or i.far_call is None \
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


def detect_build(data: bytes) -> Optional[str]:
    """TP build that linked the input's System unit, or None.

    The version strings cannot separate builds (7.0 and 7.01
    embed identical RTL text); the StackCheck offset can (see
    KNOWN_SYSTEM_BUILDS). None means unknown: no evidence, or
    no matching toolchain in this repo.
    """
    offset = stackcheck_offset(data)
    if offset is None:
        return None
    for name, stackcheck in KNOWN_SYSTEM_BUILDS:
        if stackcheck == offset:
            return name
    return None


def detect(data: bytes) -> Artifact:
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
