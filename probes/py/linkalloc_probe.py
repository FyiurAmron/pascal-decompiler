"""Probe linker data allocation order for unit vars (D4).

D4: where does the linker place a unit interface var that only
non-unit code references? BASE (all three sections unit-used)
controls measurement and declaration order; MAINONLY leaves the
middle Integer section to main; BIGMAINONLY makes the main-only
section a 256-byte array (the Text-sized plik shape);
MAINVARS adds a main-owned Integer. ALIGN-A- repeats
MAINONLY under $A- (the game packing). UNUSED-SECTION-SHIFT
compares stack ends with and without the unused middle
section (D2-style retention at section granularity). Each
var stores a unique constant, so its linked address reads
straight from the image bytes (C7 06 / C6 06 / B8+A3), no
disassembly. Reports the address table per case; asserts
measurement integrity only (unique site, in-DS, distinct).
Type-independence (Integer vs Text allocation) is assumed,
sizes are exact. Runs under 7.01 and 7.0.

Run: python3 probes/py/linkalloc_probe.py
"""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox

UBASE = """unit UORD;
interface
var UA: Integer;
var UB: Integer;
var UC: Integer;
procedure P;
implementation
procedure P;
begin
  UA := $1111;
  UC := $3333;
end;
begin
end.
"""

PBASE = """program PORD;
uses UORD;
begin
  P;
end.
"""

PMAINONLY = """program PORD;
uses UORD;
begin
  UB := $2222;
  P;
end.
"""

UBIG = """unit UORD;
interface
var UA: Integer;
var BIG: array[0..255] of Byte;
var UC: LongInt;
procedure P;
implementation
procedure P;
begin
  UA := $1111;
  UC := $33334444;
end;
begin
end.
"""

PBIG = """program PORD;
uses UORD;
begin
  BIG[7] := $55;
  P;
end.
"""

PMAINVARS = """program PORD;
uses UORD;
var M: Integer;
begin
  M := $4444;
  UB := $2222;
  P;
end.
"""


def sites(exe: bytes, const: int, width: int):
    """Image offsets of stores of const (width 1 or 2 bytes)."""
    out = []
    if width == 2:
        want = b"\xc7\x06" + b"." * 2 + const.to_bytes(2, "little")
        out += [m.start() + 2 for m in
                re.finditer(re.escape(want[:2]) + b"(..)" +
                            re.escape(want[4:]), exe)]
        # mov ax,const / mov [imm],ax spelling
        for m in re.finditer(re.escape(b"\xb8" +
                                       const.to_bytes(2, "little") +
                                       b"\xa3") + b"(..)", exe):
            out.append(m.start() + 5)
    else:
        for m in re.finditer(re.escape(b"\xc6\x06") + b"(..)" +
                             re.escape(bytes([const])), exe):
            out.append(m.start() + 2)
    return out


def addr_at(exe: bytes, site: int) -> int:
    return int.from_bytes(exe[site:site + 2], "little")


UALIGN = """unit UORD;
interface
{$A-}
var UA: Integer;
var UB: Integer;
var UC: Integer;
procedure P;
implementation
procedure P;
begin
  UA := $1111;
  UC := $3333;
end;
begin
end.
"""

UNOB = """unit UORD;
interface
var UA: Integer;
var UC: Integer;
procedure P;
implementation
procedure P;
begin
  UA := $1111;
  UC := $3333;
end;
begin
end.
"""

PNOB = """program PORD;
uses UORD;
begin
  P;
end.
"""


def build(version, unit_src, prog_src, tag):
    out = dosbox.compile_all(version, {"UORD": unit_src, "PORD": prog_src})
    assert "PORD.EXE" in out, (version, tag,
                               out.get("PORD.LOG", b"")[:300])
    return out["PORD.EXE"]


def stack_end(exe):
    from tpdecomp.mz import parse_mz
    mz = parse_mz(exe)
    return mz.ss * 16 + mz.sp


def measure(exe: bytes, specs, tag):
    """specs: [(name, const, width, adjust)]. Returns {name: addr}."""
    found = {}
    for name, const, width, adjust in specs:
        st = sites(exe, const, width)
        assert len(st) == 1, (tag, name, hex(const), len(st))
        found[name] = addr_at(exe, st[0]) + adjust
    addrs = sorted(found.values())
    assert len(set(addrs)) == len(addrs), (tag, found)
    assert all(0x40 <= a < 0x1000 for a in addrs), (tag, found)
    return found


if __name__ == "__main__":
    for version in ("7.01", "7.0"):
        exe = build(version, UBASE, PBASE, "base")
        base = measure(exe, [("UA", 0x1111, 2, 0),
                             ("UC", 0x3333, 2, 0)], "base")
        print(version, "BASE", {k: hex(v) for k, v in base.items()})
        exe = build(version, UBASE, PMAINONLY, "mainonly")
        mo = measure(exe, [("UA", 0x1111, 2, 0), ("UB", 0x2222, 2, 0),
                           ("UC", 0x3333, 2, 0)], "mainonly")
        print(version, "MAINONLY", {k: hex(v) for k, v in mo.items()})
        exe = build(version, UBIG, PBIG, "big")
        big = measure(exe, [("UA", 0x1111, 2, 0), ("BIG", 0x55, 1, -7),
                            ("UC0", 0x4444, 2, 0)], "big")
        print(version, "BIG", {k: hex(v) for k, v in big.items()})
        exe = build(version, UBASE, PMAINVARS, "mainvars")
        mv = measure(exe, [("M", 0x4444, 2, 0), ("UA", 0x1111, 2, 0),
                           ("UB", 0x2222, 2, 0), ("UC", 0x3333, 2, 0)],
                     "mainvars")
        print(version, "MAINVARS", {k: hex(v) for k, v in mv.items()})
        exe = build(version, UALIGN, PMAINONLY, "align")
        al = measure(exe, [("UA", 0x1111, 2, 0), ("UB", 0x2222, 2, 0),
                           ("UC", 0x3333, 2, 0)], "align")
        print(version, "ALIGN-A-", {k: hex(v) for k, v in al.items()})
        with_ub = build(version, UBASE, PBASE, "base")
        without_ub = build(version, UNOB, PNOB, "nob")
        print(version, "UNUSED-SECTION-SHIFT",
              stack_end(with_ub) - stack_end(without_ub))
    print("D4-PROBE-OK")
