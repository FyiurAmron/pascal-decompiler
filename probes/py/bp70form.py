import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import os
os.environ["TP70_DIR"] = "tools/tp70"
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.disasm import disassemble
from tpdecomp.reconstruct import analyse
assert str(dosbox.compiler_dir("7.0")) == "tools/tp70", dosbox.compiler_dir("7.0")
srcs = {"BVSH": "program BVSH;\nvar x: LongInt;\nbegin\n  x := 1;\n  Writeln(x shl 17);\n  Writeln(x shr 17);\nend.\n"}
out = dosbox.compile_all("7.0", srcs, timeout=600)
open("build/tmp/BVSH.EXE", "wb").write(out["BVSH.EXE"])
mz = parse_mz(out["BVSH.EXE"])
art, split, sys_seg, _, _ = analyse(out["BVSH.EXE"])
print("linked sys seg:", hex(sys_seg))
insns = {i.addr: i for i in disassemble(mz.image, 0, set(mz.reloc_linear()))}
targets = sorted({i.far_call[1] for i in insns.values()
                  if i.far_call is not None and i.far_call[0] == sys_seg and i.raw[0] == 0x9A
                  and i.addr < 2000 and i.far_call[1] not in (0x691, 0x5DD, 0x291, 0, 0x2CD, 0x116)})
print("shift-helper offsets:", [hex(t) for t in targets])
for off in targets:
    base = sys_seg * 16 + off
    print(f"--- helper {sys_seg:04X}:{off:04X} body:")
    a = base
    for _ in range(14):
        i = insns.get(a)
        if i is None:
            print("   (gap)"); break
        print(f"  {i.addr:04x} {i.raw.hex():12s} {i.text}")
        a = i.end
        if i.mnemonic in ("ret", "retf", "iret"):
            break
