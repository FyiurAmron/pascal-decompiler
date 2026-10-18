"""Verify the var section places identically when declared
after procedure declarations (as in the listing), with
procedures containing asm blocks like the real listing."""
import re
import sys
from pathlib import Path

sys.path.insert(0, "tests")
sys.path.insert(0, "build/tmp")
from dosbox import compile_all
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
from var_gen import (build_layout, emit_var_section,
                     expected_refs, S_IO)

items = build_layout()
section = emit_var_section(items)

# mimic the listing: program, {$S-}, asm procedures,
# then the var section, {$S+}, main block with I/O
body = []
for kind, off, size, decl in items:
    if kind == "word":
        body.append("  %s := 1;" % ("G%04X" % off))
    elif kind == "longint":
        body.append("  %s := 1;" % ("G%04X" % off))
    elif kind == "string":
        body.append("  if %s = 'XY' then G0052 := 1;"
                    % ("G%04X" % off))
    elif kind == "text":
        body.append("  Assign(%s, '');" % ("G%04X" % off))
    elif kind == "bytes":
        for i in range(size):
            body.append("  B%04X[%d] := %d;"
                        % (off, i, (i % 7) + 1))
body.append("  writeln(G07A2, G0264);")
body.append("  Close(G07A2);")

src = (
    "program STRUCT;\n"
    "{$S-}\n"
    "procedure _C0;\n"
    "begin\n"
    "  asm\n"
    "    db 0C3h\n"
    "  end;\n"
    "end;\n"
    "procedure _C1;\n"
    "begin\n"
    "  asm\n"
    "    db 0C3h\n"
    "  end;\n"
    "end;\n"
    + section +
    "{$S+}\n"
    "begin\n"
    "  _C0;\n"
    "  _C1;\n"
    + "\n".join(body) +
    "\nend.\n")

res = compile_all("7.0", {"STRUCT": src})
if "STRUCT.EXE" not in res:
    for k, v in res.items():
        print(k, v[:600])
    sys.exit(1)

mz = parse_mz(res["STRUCT.EXE"])
lo, hi = main_segment(mz)
image = mz.image
frame = image.find(b"\x55\x89\xe5", lo, hi)
assert frame >= 0
insns = disassemble(image[frame:hi], frame,
                    mz.reloc_linear())
refs = set()
for i, ins in enumerate(insns):
    t = ins.text
    m = re.search(r"\[(0x[0-9a-f]+)\]", t)
    if m and "ss:" not in t:
        a = int(m.group(1), 16)
        if a >= S_IO:
            refs.add(a)
    m = re.match(r"^mov di, (0x[0-9a-f]+)$", t)
    if m and i + 1 < len(insns) \
            and insns[i + 1].text == "push ds":
        a = int(m.group(1), 16)
        if a >= S_IO:
            refs.add(a)

exp = expected_refs(items)
missing = sorted(exp - refs)
extra = sorted(refs - exp)
print("expected %d, observed %d" % (len(exp), len(refs)))
print("missing:", ["%04X" % a for a in missing])
print("extra:  ", ["%04X" % a for a in extra])
if not missing and not extra:
    print("STRUCTURE VERIFIED: var section after"
          " procedures places identically")
