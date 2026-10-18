import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.disasm import disassemble

src = "\r\n".join([
    "program WWIDE2;",
    "var F: Text; I, J: Integer;",
    "begin",
    "  Assign(F, 'X');",
    "  Rewrite(F);",
    "  WriteLn(F, I + J);",
    "  WriteLn(F, I + 12);",
    "  WriteLn(F, I - 150);",
    "  WriteLn(F, I - 24);",
    "  WriteLn(F, I * 4);",
    "  WriteLn(F, I + 2);",
    "  WriteLn(F, I * 10);",
    "  WriteLn(F, (I + J) * 4);",
    "end.",
]) + "\r\n"
out = dosbox.compile_all("7.01", {"WWIDE2": src}, timeout=240)
print("keys:", sorted(out.keys()))
if "WWIDE2.EXE" not in out:
    print(out.get("WWIDE2.LOG", b"").decode("latin1")[:500])
    raise SystemExit
mz = parse_mz(out["WWIDE2.EXE"])
seg = bytes(mz.image[mz.cs * 16 + mz.ip:mz.cs * 16 + mz.ip + 0x700])
for ins in disassemble(seg, mz.ip, set()):
    print(f"  {ins.addr:04X} {bytes(ins.raw).hex(chr(32))} {ins.text}")
