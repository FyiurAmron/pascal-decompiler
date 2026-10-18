import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import os
os.environ["TP70_DIR"] = "tools/tp70"
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.disasm import disassemble
counts = [0, 1, 7, 8, 15, 16, 17, 23, 24, 31]
lines = ["program BSH;", "var x: LongInt; c: Byte;", "begin", "  x := 1;"]
for n in counts:
    lines.append(f"  Writeln(x shl {n});")
    lines.append(f"  Writeln(x shr {n});")
lines += ["  c := 17;", "  Writeln(x shl c);", "  Writeln(x shr c);", "end."]
out = dosbox.compile_all("7.0", {"BSH": "\n".join(lines) + "\n"}, timeout=600)
exe = out.get("BSH.EXE")
if exe is None:
    print("FAILED"); sys.exit()
mz = parse_mz(exe)
insns = {i.addr: i for i in disassemble(mz.image, 0, set(mz.reloc_linear()))}
from collections import Counter
calls = Counter(i.far_call[1] for i in insns.values()
                if i.far_call is not None and i.raw[0] == 0x9A and i.addr < 2000)
print("far-call offsets in user code:", {f"{k:04X}": v for k, v in sorted(calls.items())})
# dump each distinct non-writeln helper fully (writeln triad is 691/5DD/291)
for off in sorted({o for o in calls if o not in (0x691, 0x5DD, 0x291, 0)}):
    site = next(a for a, i in insns.items()
                if i.far_call is not None and i.far_call[1] == off and i.raw[0] == 0x9A)
    seg = next(i.far_call[0] for i in insns.values() if i.far_call is not None and i.far_call[1] == off)
    base = seg * 16 + off
    print(f"--- helper {seg:04X}:{off:04X}:")
    a = base
    for _ in range(18):
        i = insns.get(a)
        if i is None:
            print("   (gap)"); break
        print(f"  {i.addr:04x} {i.raw.hex():12s} {i.text}")
        a = i.end
        if i.mnemonic in ("ret", "retf", "iret"):
            break
