import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
from tpdecomp.reconstruct import recover_params, frame_of
CANDS = {
    "V1": "program V1;\nprocedure F(S1: string; S2: string; var W: Word); far;\nbegin\n  W := Length(S1) + Length(S2);\nend;\nvar W: Word;\nbegin\n  W := 0;\n  F('aaa', 'b', W);\nend.\n",
}
out = dosbox.compile_all("7.01", CANDS)
mz = parse_mz(out["V1.EXE"])
lo, hi = main_segment(mz)
seg = bytes(mz.image[lo:hi])
ins = disassemble(seg, 0, set())
# F starts after init lcall? find 'sub sp'
for n, i in enumerate(ins):
    if i.mnemonic == "sub" and "sp" in i.text:
        print("frame at", hex(i.addr))
        body = ins[n:]
        print("frame:", frame_of(body))
        print("recover:", recover_params(body, 0xC, True, [], {}, {}))
        break
