"""Probe: TPC 7.x global alignment padding (synthetic).

PAD declares byte scalars, one- and two-byte arrays, LongInt, Real,
string and Word fields after odd-sized predecessors. The immediate
store addresses show which starts TPC pads to even. The neutral pair
then compiles the same byte/string source with and without an
unreferenced one-byte filler; identical EXEs prove that dropping an
exact padding filler from fully-Pascal output lets the compiler
regenerate the same pad.

Expected (7.0 and 7.01): byte scalars pack at 52h/53h/54h, the
one-byte array packs at 55h, the two-byte array starts at 58h (pad
57h), LongInt at 5Ah, and the with/without filler EXEs match. The
neutral pair runs on 5.5 too when that compiler is installed.
Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/pad_probe.py
"""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox
from tpdecomp.mz import parse_mz

SRC = """program PAD;
var
  W0: Word;
  B0, B1, B2: Byte;
  A1: array[0..0] of Byte;
  B3: Byte;
  A2: array[0..1] of Byte;
  L: LongInt;
  B4, B5: Byte;
  R: Real;
  S: string[3];
  W1: Word;
begin
  W0 := 100;
  B0 := 101;
  B1 := 102;
  B2 := 103;
  A1[0] := 104;
  B3 := 105;
  A2[0] := 106;
  A2[1] := 107;
  L := 108;
  B4 := 109;
  B5 := 110;
  R := 1.5;
  S := 'abc';
  W1 := 111;
end.
"""

WITH = """program PADF1;
var
  B: Byte;
  F: ShortInt;
  S: string[3];
begin
  B := 1;
  S := 'abc';
end.
"""

WITHOUT = """program PADF0;
var
  B: Byte;
  S: string[3];
begin
  B := 1;
  S := 'abc';
end.
"""

UNIT_WITH = """unit U1;
interface
var
  B: Byte;
  F: ShortInt;
  S: string[3];
implementation
end.
"""

UNIT_WITHOUT = """unit U0;
interface
var
  B: Byte;
  S: string[3];
implementation
end.
"""

UNIT_MAIN_WITH = """program PADU1;
uses U1;
begin
  B := 1;
  S := 'abc';
end.
"""

UNIT_MAIN_WITHOUT = """program PADU0;
uses U0;
begin
  B := 1;
  S := 'abc';
end.
"""


def _stores(code: bytes) -> tuple:
    """(byte-store offsets, word-store offsets) below the data end."""
    byte = {int.from_bytes(m.group(1), "little")
            for m in re.finditer(re.escape(b"\xc6\x06") + b"(..)", code)}
    word = {int.from_bytes(m.group(1), "little")
            for m in re.finditer(re.escape(b"\xc7\x06") + b"(..)", code)}
    return ({off for off in byte if off < 0x400},
            {off for off in word if off < 0x400})


def _dump(version: str) -> None:
    out = dosbox.compile_make(version, {"PAD": SRC}, "PAD", timeout=600)
    if "PAD.EXE" not in out:
        raise SystemExit(f"{version}: PAD rejected: "
                         + out.get("PAD.LOG", b"")[-400:].decode(
                             "latin1", "replace"))
    mz = parse_mz(out["PAD.EXE"])
    byte, word = _stores(bytes(mz.image[mz.cs * 16:]))
    print(f"{version}: byte stores {[f'{o:04X}h' for o in sorted(byte)]}")
    print(f"{version}: word stores {[f'{o:04X}h' for o in sorted(word)]}")
    # B0/B1/B2 pack at 52h/53h/54h; A1 (one byte) packs at 55h;
    # B3 at 56h; A2 pads to 58h/59h; L is even at 5Ah.
    assert {0x52, 0x53, 0x54, 0x55, 0x56, 0x58, 0x59} <= byte, byte
    assert 0x57 not in byte, byte
    assert {0x5A, 0x5C} <= word, word


def _neutral(version: str) -> None:
    sources = {
        "U1": UNIT_WITH, "U0": UNIT_WITHOUT,
        "PADF1": WITH, "PADF0": WITHOUT,
        "PADU1": UNIT_MAIN_WITH, "PADU0": UNIT_MAIN_WITHOUT,
    }
    out = dosbox.compile_all(version, sources)
    for name in sources:
        suffix = ".TPU" if name.startswith("U") else ".EXE"
        if name + suffix not in out:
            raise SystemExit(f"{version}: {name} rejected: "
                             + out.get(name + ".LOG", b"")[-400:].decode(
                                 "latin1", "replace"))
    same = out["PADF1.EXE"] == out["PADF0.EXE"]
    unit_same = out["PADU1.EXE"] == out["PADU0.EXE"]
    print(f"{version}: filler drop byte-neutral: {same}; "
          f"unit filler drop byte-neutral: {unit_same}")
    assert same and unit_same


if __name__ == "__main__":
    for ver in ("7.01", "7.0"):
        _dump(ver)
        _neutral(ver)
    if dosbox.compiler_dir("5.5") is not None \
            and dosbox.dosbox_cmd() is not None:
        _neutral("5.5")
