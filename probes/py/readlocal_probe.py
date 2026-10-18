"""Local-destination ReadLn codegen (file sweep evidence).

RL1: `ReadLn(F, S)` with global Text F and a frame-local
`string` S - expect the global FileSetup, a lea dest arm,
maxlen FF, and the text_read_str/readln/io triple.
RL2: same into `string[20]` - expect maxlen 20.
Game demand: OTCHLAN 0D57:20C9 (file 0x2B32, dest
[bp-0x306], maxlen FF).
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
CANDS = {
    "RL1": "program RL1;\\nvar F: Text;\\n"
           "procedure P; far;\\nvar S: string;\\n"
           "begin\\n  ReadLn(F, S);\\nend;\\n"
           "begin\\n  P;\\nend.\\n",
    "RL2": "program RL2;\\nvar F: Text;\\n"
           "procedure P; far;\\nvar S: string[20];\\n"
           "begin\\n  ReadLn(F, S);\\nend;\\n"
           "begin\\n  P;\\nend.\\n",
}
if __name__ == "__main__":
    out = dosbox.compile_all("7.01", CANDS)
    for name in CANDS:
        print("=" * 20, name)
        if name + ".EXE" not in out:
            print("COMPILE-FAIL")
            continue
        mz = parse_mz(out[name + ".EXE"])
        lo, hi = main_segment(mz)
        seg = bytes(mz.image[lo:hi])
        for ins in disassemble(seg, 0, set()):
            print("  %04X %-16s %s" % (ins.addr, ins.raw.hex(" "),
                                       ins.text))
