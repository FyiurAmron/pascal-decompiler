import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.tpu import parse_tpu
from tpdecomp.disasm import disassemble
CANDS = {
    "UF1": "unit UF1;\ninterface\nprocedure P;\nvar G: Integer;\nimplementation\nprocedure P;\nbegin\n  G := LongInt(G) - LongInt(Random(3)) - 3;\nend;\nbegin\nend.\n",
    "UORMIX": "unit UORMIX;\ninterface\nprocedure P;\nvar W: Word;\nvar X: Integer;\nvar Y: Word;\nimplementation\nprocedure P;\nbegin\n  if (X < -1) or ((X <= -1) and (Y <= -10)) then begin\n    W := W + 100;\n    W := W + 101;\n    W := W + 102;\n    W := W + 103;\n    W := W + 104;\n    W := W + 105;\n    W := W + 106;\n    W := W + 107;\n    W := W + 108;\n    W := W + 109;\n    W := W + 110;\n    W := W + 111;\n    W := W + 112;\n    W := W + 113;\n    W := W + 114;\n  end;\n  W := 0;\nend;\nbegin\nend.\n",
}
out = dosbox.compile_all("7.01", CANDS)
for name in CANDS:
    print("=" * 20, name)
    tpu = parse_tpu(out[name + ".TPU"])
    code = tpu.code if isinstance(tpu.code, bytes) else tpu.code()
    print("code len:", len(code))
    allins = list(disassemble(code, 0, set()))
    for i in allins:
        if i.mnemonic in ("mov", "cwd", "cbw", "xor", "sub", "sbb", "push", "pop", "add", "adc", "cmp", "jl", "jle", "jbe", "ja", "jb", "je", "jne", "jmp"):
            print("  %04X %-14s %s" % (i.addr, i.raw.hex(" "), i.text))
    print("---")
