import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.disasm import disassemble
src = ("program SHF70;\nvar L, R: LongInt;\nprocedure P(a: Integer);\nvar X, Y: Integer;\n"
       "begin\n  X := a + 1;\n  Y := X * 2;\n  if Y > 100 then X := Y;\nend;\n"
       "begin\n  L := $12345678;\n  R := L shl 17;\n  R := L shr 17;\n  P(5);\nend.\n")
for ver, tag in (("7.0", "genuine"), ("7.01", "7.01-grade")):
    out = dosbox.compile_all(ver, {"FRM": src}, timeout=600)
    mz = parse_mz(out["FRM.EXE"])
    insns = disassemble(mz.image, 0, set())
    # find P: first 'push bp' after entry with following mov bp,sp, or its absence: print first 12 user insns
    started = False
    shown = 0
    for i in insns:
        if i.addr < mz.ip:
            continue
        if not started and i.text == "push bp":
            started = True
        if started and shown < 8:
            print(f"  {tag} {i.addr:04x} {i.raw.hex():10s} {i.text}")
            shown += 1
    print()
