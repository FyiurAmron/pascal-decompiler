"""Probe 7.01 word/long assignment-operator codegen (expression step 1).

ARTOP compiles every candidate source spelling for the game
body's straight-line arithmetic stores: `W := 0`, `W := A +/- C`,
`W := A +/- B`, `W := W +/- 1` vs `Inc/Dec(W)`, `I := ...`, and
the long forms `L := 0`, `L := L +/- C`, `L := L + W`. The game
sites stay bytes iff TPC emits the identical instruction
sequence; only matching spellings become recognizers.

ARTOPB pins byte/boolean `Inc`/`Dec`: each must compile to one
memory inc/dec (`FE /0` byte, `/1` for Dec), the shape the
lone-inc row recognizer converts.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/artop_probe.py
"""
import sys
sys.path.insert(0, "tests")
import emu
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

ARTOP = """program ARTOP;
var
  W, A, B: Word;
  I: Integer;
  L: LongInt;
begin
  W := 0;
  W := A + 1;
  W := A - 1;
  W := A + 10;
  W := A - 10;
  W := A + 200;
  W := A + B;
  W := A - B;
  W := W + 1;
  W := W - 1;
  Inc(W);
  Dec(W);
  W := W + 10;
  W := W - 10;
  I := 0;
  I := I + 10;
  L := 0;
  L := L + 10;
  L := L - 10;
  L := L + 5000;
  L := L - 100;
  L := L + W;
  L := L + A;
end.
"""

ARTOPB = """program ARTOPB;
var
  B2: Byte;
  Bl: Boolean;
begin
  Inc(B2);
  Dec(B2);
  Inc(Bl);
  Dec(Bl);
end.
"""

if __name__ == "__main__":
    out = emu.compile_all("7.01", {"ARTOP": ARTOP})
    if "ARTOP.EXE" not in out:
        print("FAILED", out.get("ARTOP.LOG", b"").decode("latin1"))
        raise SystemExit(1)
    mz = parse_mz(out["ARTOP.EXE"])
    lo, hi = main_segment(mz)
    main = bytes(mz.image[lo:hi])
    insns = disassemble(main, 0, set())
    # Skip entry glue (lcall + push bp ...); statements start at first mov.
    started = False
    for i in insns:
        if not started:
            if i.mnemonic == "mov" and i.raw[:1] in (b"\xa3", b"\xc7"):
                started = True
            elif i.raw.hex() == "31c0":
                started = True
            else:
                continue
        print("  %04X %-22s %s" % (i.addr, i.raw.hex(" "), i.text))
    for ver in ("7.01", "7.0"):
        out = emu.compile_all(ver, {"ARTOPB": ARTOPB}, timeout=240)
        if "ARTOPB.EXE" not in out:
            print("FAILED", ver,
                  out.get("ARTOPB.LOG", b"").decode("latin1"))
            raise SystemExit(1)
        mz = parse_mz(out["ARTOPB.EXE"])
        lo, hi = main_segment(mz)
        body = disassemble(bytes(mz.image[lo:hi]), 0, set())
        incs = [i for i in body if i.mnemonic == "inc"
                and i.raw[:1] == b"\xfe"]
        decs = [i for i in body if i.mnemonic == "dec"
                and i.raw[:1] == b"\xfe"]
        assert len(incs) == 2 and len(decs) == 2, \
            (ver, [i.text for i in body])
        for i in incs:
            assert (i.raw[1] >> 3) & 7 == 0, i.raw.hex()
            assert "byte ptr" in i.text, i.text
        for i in decs:
            assert (i.raw[1] >> 3) & 7 == 1, i.raw.hex()
            assert "byte ptr" in i.text, i.text
        print("ARTOPB %s: byte/boolean Inc/Dec are lone mem inc/dec" % ver)
