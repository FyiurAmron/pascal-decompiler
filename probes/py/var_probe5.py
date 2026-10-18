"""Probe: does the System library segment layout depend on the program's
usage set? Compile 4 variants; report compare/WriteStr/writeln-end offsets
and the System segment size for each."""
import sys
from pathlib import Path

sys.path.insert(0, "tests")
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
from dosbox import compile_all

COMMON_HEAD = """program %s;
var
  x, y: string;
  w, v: word;
  f: Text;
begin
  if x = 'LIT' then w := 1;
"""

VARIANTS = {
    # C1: compare only
    "C1": COMMON_HEAD % "C1" + "end.\n",
    # C2: compare + ordering compare
    "C2": (COMMON_HEAD % "C2"
           + "  if x < 'AAA' then w := 2;\nend.\n"),
    # C3: compare + writeln
    "C3": (COMMON_HEAD % "C3"
           + "  writeln(f, 'BBB');\nend.\n"),
    # C4: compare + Str + Move
    "C4": (COMMON_HEAD % "C4"
           + "  Str(w, y);\n  Move(x, y, 4);\nend.\n"),
}

res = compile_all("7.0", VARIANTS)
for name in VARIANTS:
    key = name + ".EXE"
    if key not in res:
        print(name, "FAILED", res.get(name + ".LOG", b"")[:300])
        continue
    mz = parse_mz(res[key])
    lo, hi = main_segment(mz)
    insns = disassemble(mz.image[lo:hi], lo, mz.reloc_linear())
    calls = [i.text for i in insns if i.mnemonic == "lcall"]
    # System segment = segment of the compare call (first lcall whose offset
    # is not 2cd/116/0 startup)
    import re
    syscalls = []
    for t in calls:
        m = re.match(r"lcall (0x[0-9a-f]+), (0x[0-9a-f]+)", t)
        if m and int(m.group(2), 16) not in (0x2CD, 0x116, 0x0):
            syscalls.append((int(m.group(1), 16), int(m.group(2), 16)))
    segs = sorted({s for s, _ in syscalls})
    print("%s: main=%06X..%06X sys-segs=%s calls=%s"
          % (name, lo, hi, ["%04X" % s for s in segs],
             ["%04X:%04X" % (s, o) for s, o in syscalls]))
    # System segment size: next segment after min seg... use ss
    print("    ss=%04X cs=%04X ip=%04X" % (mz.ss, mz.cs, mz.ip))
