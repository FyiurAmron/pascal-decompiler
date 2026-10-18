"""Probe 7.01 then-block near/far boundary plus far-then idioms.

THENFARxxx compiles `if W = C then <N-pad body>;` for body
sizes around the short-jump range to find where TPC switches
the then-block from near form (`cmp; jcc JOIN`, no transfer)
to far form (`cmp; taken BODY; jmp JOIN`, E9 transfer). The
flip rule for guard-gotos needs bodies strictly on the far
side: a short-body goto flipped to a then-block would
recompile transferless.

STRFAR compiles string far-then (`if S = 'lit'` and
`if S <> 'lit'` over ~250-byte bodies): the taken jump and
transfer shape the guard-to-then flip must reproduce.

INTFAR compiles signed far-then (`if I > 0`, `if I <= 0`
over ~150-byte bodies): the jg/jle threading for signed
far-then singles.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/thenfar_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble


def pads(n, var="W"):
    return "\n".join(f"  {var} := {var} + {100 + i};" for i in range(n))


CANDS = {}
for n in (8, 11, 12, 13, 15):
    CANDS["TF%d" % n] = """program TF%d;
var W: Word;
begin
  if W = 14 then begin
%s
  end;
  W := W + 1;
end.
""" % (n, pads(n))
CANDS["STRFAR"] = """program STRFAR;
var S: string; I: Integer;
begin
  if S = 'abc' then begin
    I := I + 100;
    I := I + 101;
    I := I + 102;
    I := I + 103;
    I := I + 104;
    I := I + 105;
    I := I + 106;
    I := I + 107;
    I := I + 108;
    I := I + 109;
    I := I + 110;
    I := I + 111;
    I := I + 112;
    I := I + 113;
    I := I + 114;
    I := I + 115;
    I := I + 116;
    I := I + 117;
    I := I + 118;
    I := I + 119;
  end;
  if S <> 'b' then begin
    I := I + 200;
    I := I + 201;
    I := I + 202;
    I := I + 203;
    I := I + 204;
    I := I + 205;
    I := I + 206;
    I := I + 207;
    I := I + 208;
    I := I + 209;
    I := I + 210;
    I := I + 211;
    I := I + 212;
    I := I + 213;
    I := I + 214;
    I := I + 215;
    I := I + 216;
    I := I + 217;
    I := I + 218;
    I := I + 219;
  end;
  WriteLn('done');
end.
"""
CANDS["INTFAR"] = """program INTFAR;
var I, J: Integer;
begin
  if I > 0 then begin
%s
  end;
  if I <= 0 then begin
%s
  end;
  J := J + 1;
end.
""" % (pads(15, "J"), pads(15, "J"))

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
        for x, i in enumerate(allins):
            if i.mnemonic == "cmp" and not i.reloc:
                for c in allins[x:x + 4]:
                    print("  %04X %-14s %s"
                          % (c.addr, c.raw.hex(" "), c.text))
                print("---")
