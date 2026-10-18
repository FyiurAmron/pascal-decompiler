"""Probe (TODO item 4), series 3: emitted bytes per statement kind,
so the metric charge can be separated into bytes + line + statement.

Measured so far (crossing statement index, all inside one `{$S-}`
plain procedure):
  `G := N`      (word global, 6 bytes assumed)  2719 -> 12.049 each
  `GL := 100000`(LongInt global)                1768 -> 18.530 each
  one nop per `asm nop end;` block               3828 ->  8.557 each
The bytes are dumped here so the byte term is measured, not assumed.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.reconstruct import analyse, _procedure_spans

HEAD = "program {key};\n{{$S-}}\nvar G: Word;\n    GW: Word;\n    GL: LongInt;\nprocedure P;\nbegin\n"


def one(key, stmt):
    return HEAD.format(key=key) + f"  asm\n    nop\n  end;\n  {stmt}\n" \
        "  asm\n    nop\n  end;\nend;\nbegin\n  P;\nend.\n"


def repeat(key, stmt, count):
    body = "\n".join([f"  {stmt}"] * count)
    return HEAD.format(key=key) + body + "\nend;\nbegin\n  P;\nend.\n"


SRCS = {
    "K1": one("K1", "G := 5;"),
    "K2": one("K2", "GL := 100000;"),
    "K3": one("K3", "G := GW;"),
    "K4": one("K4", "GL := GW;"),
    "K5": one("K5", "GL := G;"),
    "K6": one("K6", "GL := GL + 1;"),
    # word := word crosses near 32760 / (bytes + 1.5 + S)
    "W3600": repeat("W3600", "G := GW;", 3600),
    "W3800": repeat("W3800", "G := GW;", 3800),
    "W4000": repeat("W4000", "G := GW;", 4000),
}

out = dosbox.compile_all("7.0", SRCS, timeout=1200)
for key in SRCS:
    exe = out.get(f"{key}.EXE")
    if exe is None:
        log = out.get(f"{key}.LOG", b"").decode("latin1", "replace")
        err = [l.strip() for l in log.splitlines() if "Error" in l]
        print(f"FAIL {key:6s} {err[:1] or [log[-160:].replace(chr(10), ' | ')]}")
        continue
    print(f"OK   {key:6s}")
    _, split, _, _, relocs = analyse(exe)
    for s, e in _procedure_spans(split.pre_entry):
        raw = split.pre_entry[s:e]
        print(f"    {raw.hex()}")
        print(f"    {' ; '.join(i.text for i in disassemble(raw, s, set(relocs)))}")
