import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.disasm import disassemble

src = "\r\n".join([
    "program WWIDE;",
    "var F: Text; I, J: Integer; B: ShortInt; U: Byte;",
    "begin",
    "  Assign(F, 'X');",
    "  Rewrite(F);",
    "  WriteLn(F, 25 - I);",
    "  WriteLn(F, I * 2);",
    "  WriteLn(F, I - J);",
    "  WriteLn(F, (I - J) * 10);",
    "  WriteLn(F, I:10);",
    "  WriteLn(F, B);",
    "  WriteLn(F, U);",
    "end.",
]) + "\r\n"
out = dosbox.compile_all("7.01", {"WWIDE": src}, timeout=240)
print("keys:", sorted(out.keys()))
if "WWIDE.LOG" in out:
    print([l.strip() for l in out["WWIDE.LOG"].decode("latin1").splitlines()
           if "rror" in l][:4])
    raise SystemExit
mz = parse_mz(out["WWIDE.EXE"])
seg = bytes(mz.image[mz.cs * 16:mz.cs * 16 + 0x600])
for ins in disassemble(seg, 0, set()):
    print(f"  {ins.addr:04X}: {ins.text}")
