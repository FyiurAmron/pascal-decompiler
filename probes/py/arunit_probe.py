"""Probe 7.01 unit-context codegen for assignment operators.

ARTOP verified program-context shapes; units may differ (e.g. a
`W := 0` taking the C7 06 form). ARUNIT puts one statement per
far procedure and dumps each body for comparison against the
game unit sites.
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.disasm import disassemble

ARUNIT = """unit ARUNIT;
interface
procedure P01;
procedure P02;
procedure P03;
procedure P04;
procedure P05;
procedure P06;
implementation
var
  W, A: Word;
  I: Integer;
  L: LongInt;
procedure P01;
begin
  W := 0;
end;
procedure P02;
begin
  W := A + 1;
end;
procedure P03;
begin
  W := A + 10;
end;
procedure P04;
begin
  L := 0;
end;
procedure P05;
begin
  L := L + 10;
end;
procedure P06;
begin
  L := L + A;
end;
end.
"""
MAIN = """program MAIN;
uses ARUNIT;
begin
  P01; P02; P03; P04; P05; P06;
end.
"""

if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"ARUNIT": ARUNIT})
    if "ARUNIT.TPU" not in out:
        print("FAILED", out.get("ARUNIT.LOG", b"").decode("latin1"))
        raise SystemExit(1)
    from tpdecomp.tpu import parse_tpu
    unit = parse_tpu(out["ARUNIT.TPU"])
    print("code size:", len(unit.code))
    for i in disassemble(bytes(unit.code), 0, set()):
        it = i.text
        if any(k in it for k in ("xor ax", "mov word ptr", "inc ax", "dec ax",
                                "add ax", "sub ax", "mov dx", "adc dx",
                                "sbb dx", "inc word", "dec word",
                                "push bp", "pop bp", "ret")):
            print("  %04X %-22s %s" % (i.addr, i.raw.hex(" "), it))
    raise SystemExit(0)
    mz = parse_mz(out["MAIN.EXE"])
    img = bytes(mz.image)
    # Find unit code: scan for P01 frame + xor/c7 patterns near globals.
    # Simpler: dump all code, grep the statement shapes.
    from tpdecomp.mapfile import parse_map
    lm = parse_map(out["MAIN.MAP"].decode("latin1"))
    print("segments:", {hex(s): n for s, n in sorted(lm.segments.items())})
    useg = next(s for s, n in lm.segments.items() if n == "ARUNIT")
    # unit size unknown; dump 0x400 bytes
    code = img[useg * 16:useg * 16 + 0x400]
    for i in disassemble(code, 0, set()):
        t = i.text
        if any(k in t for k in ("xor ax", "mov word ptr", "inc ax", "dec ax",
                                "add ax", "sub ax", "mov dx", "adc dx",
                                "sbb dx", "inc word", "dec word")):
            print("  %04X %-22s %s" % (i.addr, i.raw.hex(" "), t))
