"""Absolute overlay declaration and codegen (vision_absoverlay.md).

A1a (positive): `W0: Word absolute V;` aliases offset 0 -
the byte move into V[0] and the word move into W0 share
the target. A1b (negative): indexed `W2: Word absolute
V[2];` is rejected (Error 85), so overlays cannot reach
nonzero offsets; records cover that instead. R1 is the
13ED read twin: `ReadLn(F, W[I])` over a global Integer
array with a frame Text file and a byte index; it pins
the dx park encoding ($8B $D0). A4 is the overlay design:
a sequential anchor plus a symbol-anchored
`array[1..30] of Integer` over it; it pins the flat near
access both ways. N1 is the negative twin: the same array
declared `absolute $0:$3734` directly compiles its access
through ES, so the address form cannot spell the game's
flat bytes. A3 pins the second negative: absolute over an
absolute-addressed anchor resolves to the address and
goes through ES too. A2 is the normal-global control. H1
links A4's procs, proving the cross-unit overlay shape
links (the 13ED-to-0D57 direction).

Run: TMPDIR=build/tmp PYTHONPATH=. python3 probes/py/absoverlay_probe.py
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.mz import parse_mz
from tpdecomp.tpu import parse_tpu

R1 = """unit R1;
interface
var W: array[1..30] of Integer;
procedure P(I: Byte);
implementation
procedure P(I: Byte);
var F: Text;
begin
  Assign(F, 'x');
  Reset(F);
  ReadLn(F, W[I]);
  Close(F);
end;
end.
"""

A3 = """unit A3;
interface
var Anchor: array[0..5] of Byte absolute $0:$3734;
var W: array[1..30] of Integer absolute Anchor;
procedure PW(I: Byte);
procedure PR(I: Byte);
implementation
procedure PW(I: Byte);
var F: Text;
begin
  Assign(F, 'x');
  Rewrite(F);
  WriteLn(F, W[I]);
  Close(F);
end;
procedure PR(I: Byte);
var F: Text;
begin
  Assign(F, 'x');
  Reset(F);
  ReadLn(F, W[I]);
  Close(F);
end;
end.
"""

N1 = """unit N1;
interface
var W: array[1..30] of Integer absolute $0:$3734;
procedure PW(I: Byte);
procedure PR(I: Byte);
implementation
procedure PW(I: Byte);
var F: Text;
begin
  Assign(F, 'x');
  Rewrite(F);
  WriteLn(F, W[I]);
  Close(F);
end;
procedure PR(I: Byte);
var F: Text;
begin
  Assign(F, 'x');
  Reset(F);
  ReadLn(F, W[I]);
  Close(F);
end;
end.
"""

A2 = """unit A2;
interface
var W: array[1..30] of Integer;
procedure PW(I: Byte);
procedure PR(I: Byte);
implementation
procedure PW(I: Byte);
var F: Text;
begin
  Assign(F, 'x');
  Rewrite(F);
  WriteLn(F, W[I]);
  Close(F);
end;
procedure PR(I: Byte);
var F: Text;
begin
  Assign(F, 'x');
  Reset(F);
  ReadLn(F, W[I]);
  Close(F);
end;
end.
"""

A4 = """unit A4;
interface
var Tail: array[0..27] of Byte;
var Anchor: array[0..5] of Byte;
var W: array[1..30] of Integer absolute Anchor;
procedure PW(I: Byte);
procedure PR(I: Byte);
implementation
procedure PW(I: Byte);
var F: Text;
begin
  Assign(F, 'x');
  Rewrite(F);
  WriteLn(F, W[I]);
  Close(F);
end;
procedure PR(I: Byte);
var F: Text;
begin
  Assign(F, 'x');
  Reset(F);
  ReadLn(F, W[I]);
  Close(F);
end;
end.
"""

H1 = """program H1;
uses A4;
begin
  PW(3);
  PR(3);
end.
"""

U1A = """unit U1A;
interface
var V: array[0..17] of Byte;
implementation
var W0: Word absolute V;
begin
  V[0] := $77;
  W0 := $1111;
end.
"""

U1B = """unit U1B;
interface
var V: array[0..17] of Byte;
implementation
var W2: Word absolute V[2];
begin
  W2 := $2222;
end.
"""

PA = """program PA;
uses U1A;
begin
end.
"""

PB = """program PB;
uses U1B;
begin
end.
"""


def byte_moves(image, imm):
    return [m.start() for m in
            re.finditer(b"\\xc6\\x06.." + imm.to_bytes(1, "little"), image)]


def word_moves(image, imm):
    return [m.start() for m in
            re.finditer(b"\\xc7\\x06.." + imm.to_bytes(2, "little"), image)]


def show(tag, code):
    ins = list(disassemble(bytes(code), 0, set()))
    print("%s: %d insns" % (tag, len(ins)))
    for i in ins:
        print("   %04x %-28s %s" % (i.addr, i.raw.hex(" "), i.text))
    print("   --")
    return ins


def main():
    rc = 0
    for version in ("7.01", "7.0"):
        out = dosbox.compile_all(version, {"R1": R1, "A3": A3,
                                           "N1": N1, "A2": A2,
                                           "A4": A4, "H1": H1,
                                           "U1A": U1A, "U1B": U1B,
                                           "PA": PA, "PB": PB},
                                 timeout=600)
        for name in ("R1", "A3", "N1", "A2", "A4"):
            key = name + ".TPU"
            if key not in out:
                print(version, name, "COMPILE-FAILED")
                print(out.get(name + ".LOG", b"").decode("latin1",
                                                          "replace"))
                rc = 1
        if rc:
            continue
        blocks = {}
        for name in ("R1", "A3", "N1", "A2", "A4"):
            seen = []
            for b, block in enumerate(parse_tpu(out[name + ".TPU"]).blocks):
                seen.extend(show(
                    "%s %s block%d len=%d" % (version, name, b,
                                             len(block.code)),
                    block.code))
            blocks[(version, name)] = seen
        # R1: the value parks in dx across the shl index.
        ins = blocks[(version, "R1")]
        raws = [i.raw for i in ins]
        park = next((n for n, r in enumerate(raws)
                     if r == b"\x8b\xd0"), None)
        assert park is not None, (version, "R1 parks",
                                  [r.hex() for r in raws])
        window = raws[park:park + 8]
        assert b"\x8b\xf8" in window, (version, "R1 index",
                                      [r.hex() for r in window])
        assert b"\xd1\xe7" in window, (version, "R1 shl",
                                      [r.hex() for r in window])
        store = next((r for r in window
                      if r[:1] == b"\x89"
                      and len(r) == 4 and r[1] == 0x95), None)
        assert store is not None, (version, "R1 store",
                                   [r.hex() for r in window])
        # A3: absolute over an absolute-addressed anchor
        # resolves to the address (ES setup, override).
        ins = blocks[(version, "A3")]
        raws = [i.raw for i in ins]
        assert b"\x8e\xc6" in raws, (version, "A3 ES setup",
                                    [r.hex() for r in raws])
        assert not any(r == b"\x8b\x852\x37" for r in raws), \
            (version, "A3 flat load?!")
        # N1: the address form goes through ES (mov es,si
        # setup plus the 26h override), never flat.
        ins = blocks[(version, "N1")]
        raws = [i.raw for i in ins]
        assert b"\x8e\xc6" in raws, (version, "N1 ES setup",
                                    [r.hex() for r in raws])
        assert not any(r == b"\x8b\x852\x37" for r in raws), \
            (version, "N1 flat load?!")
        assert not any(r == b"\x89\x952\x37" for r in raws), \
            (version, "N1 flat store?!")
        # A4: the sequential-anchor overlay stays flat
        # (4-byte near forms; TPC assigns the address).
        ins = blocks[(version, "A4")]
        assert any(i.raw[:2] == b"\x8b\x85" and len(i.raw) == 4
                   for i in ins), (version, "A4 load",
                                   [i.raw.hex() for i in ins])
        assert any(i.raw[:2] == b"\x89\x95" and len(i.raw) == 4
                   for i in ins), (version, "A4 store",
                                   [i.raw.hex() for i in ins])
        # A2: the normal-global control spells the same
        # flat forms (the anchor changes no near bytes).
        ins = blocks[(version, "A2")]
        assert any(i.raw[:2] == b"\x8b\x85" and len(i.raw) == 4
                   for i in ins), (version, "A2 load")
        assert any(i.raw[:2] == b"\x89\x95" and len(i.raw) == 4
                   for i in ins), (version, "A2 store")
        if "H1.EXE" not in out:
            print(version, "H1 COMPILE-FAILED")
            print(out.get("H1.LOG", b"").decode("latin1", "replace"))
            rc = 1
        else:
            print(version, "H1 links", len(out["H1.EXE"]), "bytes")
        # A1a: the absolute alias shares the anchor target.
        assert "PA.EXE" in out, (version, "A1a",
                                 out.get("PA.LOG", b"")[:200])
        image = bytes(parse_mz(out["PA.EXE"]).image)
        b0 = byte_moves(image, 0x77)
        w0 = word_moves(image, 0x1111)
        assert len(b0) == len(w0) == 1, (version, b0, w0)
        t0 = int.from_bytes(image[b0[0] + 2:b0[0] + 4], "little")
        t1 = int.from_bytes(image[w0[0] + 2:w0[0] + 4], "little")
        print(version, "A1a targets %04X %04X" % (t0, t1))
        assert t0 == t1, (version, t0, t1)
        # A1b: an indexed anchor is rejected (Error 85).
        assert "PB.EXE" not in out, version
        assert "U1B.TPU" not in out, version
        log = out.get("U1B.LOG", b"").decode("latin1")
        errs = [ln for ln in log.splitlines() if "Error" in ln]
        print(version, "A1b:", errs)
        assert "Error 85" in log, (version, log[:300])
    if not rc:
        print("A1-PROBE-OK")
    return rc


if __name__ == "__main__":
    sys.exit(main())
