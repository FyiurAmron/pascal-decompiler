"""WriteLn(F, (I + 1) * 1000 - L) codegen (game OTCHLAN 3984).

Pins the `mov ax, [I] ; inc ax ; mov dx, K ; mul dx ; cwd ;
sub ax, [L] ; sbb dx, [L+2]` chain a Word/Integer-plus-one
times a constant minus a LongInt compiles to inside a Write.
Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/wwidemulsub_probe.py
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.disasm import disassemble

src = "\r\n".join([
    "program WMULSUB;",
    "var F: Text; I: Integer; L: LongInt;",
    "begin",
    "  Assign(F, 'X');",
    "  Rewrite(F);",
    "  WriteLn(F, (I + 1) * 1000 - L);",
    "end.",
]) + "\r\n"
out = dosbox.compile_all("7.01", {"WMULSUB": src}, timeout=240)
print("keys:", sorted(out.keys()))
if "WMULSUB.EXE" not in out:
    print(out.get("WMULSUB.LOG", b"").decode("latin1")[:500])
    raise SystemExit
mz = parse_mz(out["WMULSUB.EXE"])
seg = bytes(mz.image[mz.cs * 16 + mz.ip:mz.cs * 16 + mz.ip + 0x700])
for ins in disassemble(seg, mz.ip, set()):
    print(f"  {ins.addr:04X} {bytes(ins.raw).hex(chr(32))} {ins.text}")
