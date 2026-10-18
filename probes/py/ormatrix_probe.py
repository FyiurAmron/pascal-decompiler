"""Induction matrix: which Pascal form lowers to jne-terminal or-chains.

The game (F57F 2-chain, F11A 8-chain, both over strings) shows:
  setup; lcall str_eq; je BODY
  setup; lcall str_eq; jne JOIN
  BODY ... JOIN ...
but stock TPC `if A or B then Body` ends every disjunct with `je`
(probe ORCHAIN). Each program below holds the skeleton constant
(string var S, word-copy body, word-inc join) and varies only the
condition form. Shapes print as jump sequences with target roles.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/ormatrix_probe.py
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

FORMS = {
    "F1OR": "  if (S = 'AA') or (S = 'BB') then begin\n%s\n  end;\n%s",
    "F2ELSEIF": "  if S = 'AA' then begin\n%s\n  end\n  else if S = 'BB' then begin\n%s\n  end;\n%s",
    "F3SEQ": "  if S = 'AA' then begin\n%s\n  end;\n  if S = 'BB' then begin\n%s\n  end;\n%s",
    "F4DEMORGAN": "  if not ((S <> 'AA') and (S <> 'BB')) then begin\n%s\n  end;\n%s",
    "F6ELSEEMPTY": "  if (S = 'AA') or (S = 'BB') then begin\n%s\n  end else begin\n  end;\n%s",
    "F7BOOLVAR": "  B := (S = 'AA') or (S = 'BB');\n  if B then begin\n%s\n  end;\n%s",
    "F8REV": "  if (S = 'BB') or (S = 'AA') then begin\n%s\n  end;\n%s",
    "F93DISJ": "  if (S = 'AA') or (S = 'BB') or (S = 'CC') then begin\n%s\n  end;\n%s",
}


def build(name, template):
    if name == "F7BOOLVAR":
        head = "program %s;\nvar S: string; A, B: Word; T: Boolean;\nbegin\n  S := 'x';\n" % name
        return head + template % (BODY, JOIN) + TAIL
    return (HEAD % name) + template % ((BODY,) * (template.count("%s") - 1)
                                       + (JOIN,)) + TAIL


sources = {}
for name, template in FORMS.items():
    n = template.count("%s")
    args = (BODY,) * (n - 1) + (JOIN,)
    if name == "F7BOOLVAR":
        head = "program %s;\nvar S: string; A, B: Word; T: Boolean;\nbegin\n  S := 'x';\n" % name
        sources[name] = head + template % args + TAIL
    else:
        sources[name] = (HEAD % name) + template % args + TAIL

out = dosbox.compile_all("7.01", sources, timeout=900)
for name in FORMS:
    exe = out.get(name + ".EXE")
    if exe is None:
        log = out.get(name + ".LOG", b"").decode("latin1", "replace")
        print(f"== {name}: REJECTED",
              [ln.strip() for ln in log.splitlines() if "Error" in ln][:2])
        continue
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    code = bytes(mz.image[lo:hi])
    insns = list(disassemble(code, 0, set()))
    # chain region: from first str_eq lcall to second jne/je past it
    print(f"== {name}:")
    started = False
    shown = 0
    for ins in insns:
        if ins.mnemonic == "lcall":
            started = True
        if started:
            print(f"   {ins.addr:04x} {ins.raw.hex(' '):16s} {ins.text}")
            shown += 1
            if shown > 22:
                break
print("ORMATRIX-OK")
