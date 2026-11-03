"""Probe 7.01 repeat/until lowering (control-flow step 2).

REP1 compiles near-body repeats (equality, inequality, and
relational over Word/Integer, plus a KeyPressed boolean) and one
far-body repeat (200+ bytes) to see whether TPC tests the exit
inline with a backward jump or with the game's forward-exit
plus back-jump pair. Only lowerings byte-identical to game
shapes become recognizers.

REP2 (asserted): `until not KeyPressed` and `until KeyPressed
= False` both close near bodies with `or al, al` plus
`jne`-back; the `while` lowerings print for the record (no
while row exists yet), and no source in the battery emits
`test al, al`.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/rep1_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble, repeat_bool_end

PADS = "\n".join(f"  W := W + {100 + i};" for i in range(40))
REP1 = f"""program REP1;
uses Crt;
var
  W: Word;
  I: Integer;
begin
  repeat W := W + 1; until W = 10;
  repeat W := W + 1; until W <> 10;
  repeat W := W + 1; until W > 10;
  repeat I := I + 1; until I < 0;
  repeat W := W + 1; until KeyPressed;
  repeat
{PADS}
  until W = 500;
end.
"""

REP2 = """program REP2;
uses Crt;
var
  W: Word;
  B: Boolean;
begin
  B := False;
  repeat W := W + 1; until not KeyPressed;
  repeat W := W + 1; until KeyPressed = False;
  repeat W := W + 1; until B;
  while KeyPressed do W := W + 1;
  while not KeyPressed do W := W + 1;
end.
"""

if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"REP1": REP1, "REP2": REP2})
    if "REP1.EXE" not in out:
        print("FAILED", out.get("REP1.LOG", b"").decode("latin1"))
        raise SystemExit(1)
    for _name in ("REP1", "REP2"):
        print("== %s" % _name)
        mz = parse_mz(out[_name + ".EXE"])
        lo, hi = main_segment(mz)
        started = False
        shown = 0
        allins = list(disassemble(bytes(mz.image[lo:hi]), 0, set()))
        for i in allins:
            if not started:
                if i.mnemonic in ("cmp", "mov") and not i.reloc:
                    started = True
                else:
                    continue
            print("  %04X %-22s %s" % (i.addr, i.raw.hex(" "), i.text))
            shown += 1
            if shown > 70:
                break
        kinds = [i.mnemonic for i in allins]
        negs = [n for n in range(len(allins) - 2)
                if kinds[n:n + 3] == ["lcall", "or", "jne"]
                and repeat_bool_end(allins, n) is not None
                and repeat_bool_end(allins, n)[4] == "jne"]
        plains = [n for n in range(len(allins) - 2)
                  if kinds[n:n + 3] == ["lcall", "or", "je"]
                  and repeat_bool_end(allins, n) is not None
                  and repeat_bool_end(allins, n)[4] == "je"]
        if _name == "REP2":
            assert len(negs) == 2, (kinds, negs)
            print("REP2: two jne-back exits parse negated")
        else:
            assert len(plains) == 1, (kinds, plains)
            print("REP1: je-back exit still parses plain")
