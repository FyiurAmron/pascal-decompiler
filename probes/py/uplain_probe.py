import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.tpu import parse_tpu
from tpdecomp.disasm import disassemble
CANDS = {
    "UP": "unit UP;\ninterface\nprocedure P;\nvar G: Integer;\nimplementation\nprocedure P;\nbegin\n  G := G - Random(3) - 3;\nend;\nbegin\nend.\n",
}
if __name__ == "__main__":
    out = dosbox.compile_all("7.01", CANDS)
    print(sorted(out.keys()))
    tpu = parse_tpu(out["UP.TPU"])
    code = tpu.code if isinstance(tpu.code, bytes) else tpu.code()
    for i in disassemble(code, 0, set()):
        if i.mnemonic in ("mov", "cwd", "xor", "sub", "sbb", "push"):
            print("  %04X %-14s %s" % (i.addr, i.raw.hex(" "), i.text))
