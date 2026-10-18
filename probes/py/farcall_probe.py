"""Probe 7.01 Pascal far-call lowering to a used unit's procedure.

Main calls a used unit's procedures two ways: Pascal `P;`
vs inline `call Q`. If both emit the identical far transfer
(`9A` + exact offset + segment fixup), main's asm unit-entry
calls could spell Pascal (stage 9); else they stay bytes.
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.disasm import disassemble

UNIT = ("unit UU;\ninterface\nprocedure P;\nprocedure Q;\n"
        "implementation\nprocedure P;\nbegin\nend;\n"
        "procedure Q;\nbegin\nend;\nbegin\nend.\n")
MAIN = ("program M;\nuses UU;\nbegin\n  P;\n  asm\n    call Q\n  end;\nend.\n")

out = dosbox.compile_all("7.01", {"UU": UNIT, "M": MAIN}, timeout=600)
exe = out.get("M.EXE")
if exe is None:
    print("REJECTED", out.get("M.LOG", b"").decode("latin1", "replace")[-400:])
    raise SystemExit(1)
Path("build/tmp/FARCALL.EXE").write_bytes(exe)
img = parse_mz(exe).image
for ins in disassemble(img, 0, set()):
    if ins.mnemonic in ("call", "lcall") and ins.far_call is not None:
        print(f"  @{ins.addr:04X} {ins.raw.hex(' '):16s} {ins.text}")
print("FARCALL-PROBE-OK")
