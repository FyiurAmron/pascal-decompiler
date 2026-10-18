import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.detect import stackcheck_offset, shift_helper_form
from tpdecomp.mz import parse_mz
from tpdecomp.reconstruct import analyse, _verified_code
src = ("program SHF70;\nvar L, R: LongInt;\nprocedure P(a: Integer);\nvar X, Y: Integer;\n"
       "begin\n  X := a + 1;\n  Y := X * 2;\n  if Y > 100 then X := Y;\nend;\n"
       "begin\n  L := $12345678;\n  R := L shl 17;\n  R := L shr 17;\n  P(5);\nend.\n")
out = dosbox.compile_all("7.0", {"SHF70": src}, timeout=600)
exe = out["SHF70.EXE"]
print("stackcheck:", stackcheck_offset(exe))
print("shift form:", shift_helper_form(exe))
art, split, sys_seg, _, relocs = analyse(exe)
print("sys_seg:", hex(sys_seg) if sys_seg is not None else None, "pre_len:", len(split.pre_entry))
code = _verified_code(split, relocs)
addrs = [i.addr for i in code if i.mnemonic == "lcall" and i.far_call is not None and i.far_call[0] == sys_seg]
print("verified sys far-calls at:", [hex(a) for a in addrs][:8])
