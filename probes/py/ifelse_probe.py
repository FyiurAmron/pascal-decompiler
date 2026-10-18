"""Probe 7.01 if/else and then-only-plus-goto lowerings.

V1 compiles `if W = 0 then <big body> end else <single> end`
(begin/end on both arms); V2 the same with a bare single
statement else (`else G := 0;`); V3 a then-only if followed
by an explicit source goto over a labeled single statement
(the BOMBKI 0F5D gap-1 shape: `if W = 0 then begin <big>
end; goto LJ; L1: G := 0; LJ: ...` with an earlier guard
goto keeping L1 labeled). The game bytes are `cmp; jne +35h
(onto the tail jmp); <then>; eb 05 (tail over 5 bytes);
xor; mov (else 5 bytes); <join>` - V3 must reproduce the
skip displacement and the EB tail exactly; V1/V2 show what a
true else lowers to instead.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/ifelse_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

BIG = "\n".join([
    "  R := Random(20);",
    "  if R < 7 then begin",
    "    W := I;",
    "    WriteLn('loot');",
    "  end;",
])

CANDS = {
    "IE1": """program IE1;
var W, G, R, I: Word;
begin
  if W = 0 then begin
%s
  end else begin
    G := 0;
  end;
  I := I + 1;
end.
""" % BIG,
    "IE2": """program IE2;
var W, G, R, I: Word;
begin
  if W = 0 then begin
%s
  end else
    G := 0;
  I := I + 1;
end.
""" % BIG,
    "IE3": """program IE3;
label L1, LJ;
var W, G, R, I: Word;
begin
  if G <> 0 then goto L1;
  if W = 0 then begin
%s
  end;
  goto LJ;
L1:
  G := 0;
LJ:
  I := I + 1;
end.
""" % BIG,
}

if __name__ == "__main__":
    out = dosbox.compile_all("7.01", CANDS)
    for name in CANDS:
        print("=" * 20, name)
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1")
            print("COMPILE-FAIL", [l for l in log.splitlines()
                                   if "rror" in l][:2])
            continue
        mz = parse_mz(out[name + ".EXE"])
        lo, hi = main_segment(mz)
        allins = list(disassemble(bytes(mz.image[lo:hi]), 0, set()))
        for n, i in enumerate(allins):
            if i.mnemonic == "cmp" and not i.reloc:
                for c in allins[n:n + 6]:
                    print("  %04X %-14s %s"
                          % (c.addr, c.raw.hex(" "), c.text))
                print("---")
