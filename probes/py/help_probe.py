"""Probe (TODO item 4): entry shapes of the internal runtime helpers.

BOMBKI's System calls (from the relist histogram) carry no symbol
entries, so each candidate statement is compiled on its own and the
emitted helper offset plus its argument pushes are recorded. Matching
an offset against BOMBKI's 09D7/0701/05DD/0291/... names the helper.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.reconstruct import analyse, _procedure_spans
from tpdecomp.disasm import disassemble

PRELUDE = """program HELPS;
var G1, G2: string;
    GW: Word;
"""

# name -> procedure body
CASES = [
    ("EQ", "if G1 = 'HELLO' then GW := 1;"),
    ("NE", "if G1 <> 'HELLO' then GW := 1;"),
    ("ASGLIT", "G1 := 'HELLO';"),
    ("ASGVAR", "G1 := G2;"),
    ("WR", "Write('HELLO');"),
    ("WRLN", "Writeln('HELLO');"),
    ("WRLN2", "Writeln('HELLO', GW);"),
    ("LEN", "GW := Length(G1);"),
    ("POS", "GW := Pos('HELLO', G1);"),
    ("CONCAT", "G1 := Concat(G1, 'HELLO');"),
    ("VAL", "Val('123', GW, GW);"),
    ("STR_", "Str(GW, G1);"),
    ("COPY", "G1 := Copy(G1, 1, 2);"),
]

src = PRELUDE
for name, body in CASES:
    src += f"procedure P_{name};\nbegin\n  {body}\nend;\n"
src += "begin\n"
for name, _ in CASES:
    src += f"  P_{name};\n"
src += "end.\n"

out = dosbox.compile_all("7.0", {"HELPS": src}, timeout=600)
exe = out.get("HELPS.EXE")
if exe is None:
    log = out.get("HELPS.LOG", b"").decode("latin1", "replace")
    print(log)
    raise SystemExit("HELPS rejected")

from tpdecomp.mz import parse_mz
mz = parse_mz(exe)
art, split, _, _, relocs = analyse(exe)
spans = _procedure_spans(split.pre_entry)
pe = split.pre_entry
print(f"HELPS: ip={mz.ip:#x}, pre_entry {len(pe)} B, {len(spans)} spans")
for i, (s, e) in enumerate(spans):
    insns = disassemble(pe[s:e], s, set(relocs))
    name = CASES[i][0] if i < len(CASES) else "?"
    # Collect pushes before each far call, and the call targets.
    seq = []
    pending = []
    for x in insns:
        if x.mnemonic == "lcall":
            tgt = f"{x.op_str}"
            seq.append(f"[{' '.join(pending)}] -> {tgt}")
            pending = []
        elif x.mnemonic in ("push",) or x.text.startswith("mov di") \
                or x.text.startswith("mov ax") or x.text.startswith("mov si"):
            pending.append(x.text)
    print(f"  {name:8} {insns[0].addr:#06x}..{insns[-1].end:#06x}")
    for line in seq:
        print(f"      {line}")
