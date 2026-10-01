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
