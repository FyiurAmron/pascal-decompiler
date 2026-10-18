"""Induction round 2: single-body jne-terminal forms.

Round 1: plain `or` ends `je`-terminal; else-if and sequential
ifs end `jne`-terminal but DUPLICATE the body (plus a `jmp` for
else-if). The game has ONE body and no `jmp`, so candidates are
forms where the else is empty (nothing to skip): else-if with
empty block / empty statement else, or-with-empty-statement
else, plus the full 2-disjunct `or` shape and an 8-disjunct
else-if for the F11A count dimension. F7 fixed (`T` not `B`).

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/ormatrix2_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

HEAD = "program %s;\nvar S: string; A, B: Word;\nbegin\n  S := 'x';\n"
TAIL = "\nend.\n"
BODY = "  A := B;"
JOIN = "  A := A + 1;"
DISJ = ["'AA'", "'BB'", "'CC'", "'DD'", "'EE'", "'FF'", "'GG'", "'HH'"]


def seq_ifs(n):
    parts = []
    for lit in DISJ[:n]:
        parts.append(f"  if S = {lit} then begin\n{BODY}\n  end;")
    return "\n".join(parts) + "\n" + JOIN


def elseif_chain(n, else_tail):
    parts = []
    for i, lit in enumerate(DISJ[:n]):
        kw = "  if" if i == 0 else "  else if"
        parts.append(f"{kw} S = {lit} then begin\n{BODY}\n  end")
    return "\n".join(parts) + "\n" + else_tail + "\n" + JOIN


FORMS = {
    "R1OR2": "  if (S = 'AA') or (S = 'BB') then begin\n%s\n  end;\n%s",
    "R2ELSEBLK": None,  # else-if + empty block else
    "R3ELSESEMI": None,  # else-if + empty statement else
    "R5ORSEMI": "  if (S = 'AA') or (S = 'BB') then begin\n%s\n  end else;\n%s",
    "R4ELSE8": None,  # 8-disjunct else-if
    "R6DEMORGAN": "  if not ((S <> 'AA') and (S <> 'BB')) then begin\n%s\n  end;\n%s",
    "R7BOOLVAR": "  T := (S = 'AA') or (S = 'BB');\n  if T then begin\n%s\n  end;\n%s",
}

sources = {}
sources["R1OR2"] = (HEAD % "R1OR2") + FORMS["R1OR2"] % (BODY, JOIN) + TAIL
sources["R2ELSEBLK"] = (HEAD % "R2ELSEBLK") + elseif_chain(2, "  else begin\n  end;") + TAIL
sources["R3ELSESEMI"] = (HEAD % "R3ELSESEMI") + elseif_chain(2, "  else;") + TAIL
sources["R5ORSEMI"] = (HEAD % "R5ORSEMI") + FORMS["R5ORSEMI"] % (BODY, JOIN) + TAIL
sources["R4ELSE8"] = (HEAD % "R4ELSE8") + elseif_chain(8, "  else begin\n  end;") + TAIL
sources["R6DEMORGAN"] = (HEAD % "R6DEMORGAN") + FORMS["R6DEMORGAN"] % (BODY, JOIN) + TAIL
head7 = "program R7BOOLVAR;\nvar S: string; A, B: Word; T: Boolean;\nbegin\n  S := 'x';\n"
sources["R7BOOLVAR"] = head7 + FORMS["R7BOOLVAR"] % (BODY, JOIN) + TAIL

out = dosbox.compile_all("7.01", sources, timeout=900)
for name in sources:
    exe = out.get(name + ".EXE")
    if exe is None:
        log = out.get(name + ".LOG", b"").decode("latin1", "replace")
        print(f"== {name}: REJECTED")
        print("   " + "\n   ".join(log.splitlines()[-6:]))
        continue
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    code = bytes(mz.image[lo:hi])
    insns = list(disassemble(code, 0, set()))
    print(f"== {name}:")
    started = False
    shown = 0
    for ins in insns:
        if ins.mnemonic == "lcall":
            started = True
        if started:
            print(f"   {ins.addr:04x} {ins.raw.hex(' '):16s} {ins.text}")
            shown += 1
            if shown > 30:
                break
print("ORMATRIX2-OK")
