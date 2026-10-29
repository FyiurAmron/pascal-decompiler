"""Probe TPC codegen for scaled table indexing (dualmov open question).

Hypothesis (build/tmp/dualmov_vision.md): OTCHLAN's `8B F8` (mov di,ax),
`8B F7` (mov si,di) and long-imm `81 C7` (add di,imm16) bytes in computed
string-table addresses are code-generator output for scaled indexing, so
only Pascal-level rows can convert those sites. The assembler demonstrably
emits 89 C7 / shorted imm (dualmov_probe), which decides nothing about
codegen.

Cases mirror the game sites: CI1 stride-71 mul table (game 658/716),
CI2 word array shl index (game 5817), CI3 zero/small field offsets
(game 1254/1261 add-0/add-2E), CI4 frame string array with mul index
(game 575), CI5 stride-3 index (game 1270 mov si,di). CI6/CI7 put
the indexed and plain literal assigns in the MAIN block to pin
stock pooling: both toolchains pool at the head, while the game
body sites (8787/8812/8835) name out-of-line pool literals
(0xC6DC+; see vision_mainpool.md). CI8 repeats all three forms
in a realistic context (procedure with run, dead-pin pool):
both toolchains still pool at the head, pinning the tested
contexts. Untested axes remain: surrounding context,
declaration forms. Compiled
with 7.01 (the link's first toolchain); 7.0 on request.

Run: python3 probes/py/codegenidx_probe.py
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.mz import main_segment, parse_mz

CASES = {
    "CI1": """program CI1;
var Tab: array[0..2] of string[70];
    S: string;
    B: Byte;
procedure P;
begin
  S := Tab[B];
end;
begin
  P;
end.
""",
    "CI2": """program CI2;
var WT: array[0..5] of Word;
    W: Word;
    V: Word;
procedure P;
begin
  V := WT[W];
end;
begin
  P;
end.
""",
    "CI3": """program CI3;
type R2 = record
  A: Byte;
  C: Char;
end;
var RT: array[0..5] of R2;
    W: Word;
    B1: Byte;
    B2: Char;
procedure P;
begin
  B1 := RT[W].A;
  B2 := RT[W].C;
end;
begin
  P;
end.
""",
    "CI4": """program CI4;
var S: string;
    B: Byte;
procedure P;
var Arr: array[0..3] of string[8];
begin
  S := Arr[B];
end;
begin
  P;
end.
""",
    "CI6": """program CI6;
type R = record
  F0000: string[70];
end;
var Tab: array[1..5] of R;
    B: Byte;
begin
  B := 2;
  Tab[B].F0000 := '****';
end.
""",
    "CI7": """program CI7;
var S: string[100];
begin
  S := 'miasto.are';
end.
""",
    "CI8": """program CI8;
type R = record
  F0000: string[70];
end;
var Tab: array[1..5] of R;
    B: Byte;
    S: string[100];
procedure P;
begin
  WriteLn('procedure-run-literal-beta');
end;
begin
  B := 2;
  if False then Write('dead-pin-one-0123456789abcdef');
  if False then Write('dead-pin-two-0123456789abcdef0123456789');
  if False then Write('dead-pin-three-0123456789abcdef0123456789abcd');
  if False then Write('dead-pin-four-0123456789abcdef0123456789abcdef01');
  if False then Write('dead-pin-five-0123456789abcdef0123456789abcdef01234567');
  if False then Write('dead-pin-six-0123456789abcdef0123456789abcdef0123456789abcd');
  Tab[B].F0000 := '****';
  Tab[1].F0000 := '0001;1';
  S := 'miasto.are';
  P;
end.
""",
    "CI5": """program CI5;
type R3 = record
  A: Byte;
  B: Byte;
  C: Byte;
end;
var T3: array[0..5] of R3;
    W: Word;
    B0: Byte;
    B2: Byte;
procedure P;
begin
  B0 := T3[W].A;
  B2 := T3[W].C;
end;
begin
  P;
end.
""",
}


def main():
    import sys as _sys
    ver = _sys.argv[1] if len(_sys.argv) > 1 else "7.01"
    only = _sys.argv[2] if len(_sys.argv) > 2 else None
    cases = {k: v for k, v in CASES.items()
             if only is None or k == only}
    out = dosbox.compile_all(ver, cases, timeout=600)
    for name in cases:
        exe = out.get(name + ".EXE")
        if exe is None:
            print("=== %s REJECTED" % name)
            log = out.get(name + ".LOG", b"").decode("latin1", "replace")
            print(log[-500:])
            continue
        mz = parse_mz(exe)
        lo, hi = main_segment(mz)
        insns = list(disassemble(bytes(mz.image[lo:hi]), 0, set()))
        print("=== %s codegen (addr raw text)" % name)
        for ins in insns:
            print("  %04X %-20s %s" % (ins.addr, ins.raw.hex(" "), ins.text))
        blob = b"".join(i.raw for i in insns)
        for needle, label in ((b"\x8b\xf8", "8B F8 mov di,ax"),
                              (b"\x8b\xf7", "8B F7 mov si,di"),
                              (b"\x89\xc7", "89 C7 mov di,ax"),
                              (b"\x81\xc7", "81 C7 add di,imm16"),
                              (b"\x83\xc7", "83 C7 add di,imm8")):
            print("  has %-22s: %s" % (label, needle in blob))
        if name in ("CI6", "CI7", "CI8"):
            # Stock-pooling pin for the game body sites: these
            # probe EXEs are tiny (head pool below 0x80); the
            # game names out-of-line pool literals instead (see
            # vision_mainpool.md), so the immediates cannot meet.
            lits = [i for i in insns
                    if i.raw[:1] == b"\xbf" and len(i.raw) == 3
                    and not i.reloc]
            cspush = [n for n, i in enumerate(insns)
                      if i.raw == b"\x0e" and not i.reloc]
            for n in cspush:
                if n > 0 and insns[n - 1] in lits:
                    lit = int.from_bytes(insns[n - 1].raw[1:3],
                                         "little")
                    bound = 0x400 if name == "CI8" else 0x80
                    print("  main-block literal pools at %04X: %s"
                          % (lit, "HEAD" if lit < bound
                             else "BODY-LOCAL"))


if __name__ == "__main__":
    main()
