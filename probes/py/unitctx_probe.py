"""Unit-procedure context (129D 1347/1610 battery).

UF1: F1-text (`G := LongInt(G) - LongInt(Random(3)) - 3`, G
Integer) inside a unit procedure - cwd like game, or sloppy
like main?
UORMIX: or(and) (`(X < -1) or ((X <= -1) and (Y <= -10))`,
X Integer Y Word) inside a unit procedure - mem-direct Y
like game, or long like main?
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
CANDS = {
    "UF1": "unit UF1;\ninterface\nprocedure P;\nvar G: Integer;\nimplementation\nprocedure P;\nbegin\n  G := LongInt(G) - LongInt(Random(3)) - 3;\nend;\nbegin\nend.\n",
    "UORMIX": "unit UORMIX;\ninterface\nprocedure P;\nvar W: Word;\nvar X: Integer;\nvar Y: Word;\nimplementation\nprocedure P;\nbegin\n  if (X < -1) or ((X <= -1) and (Y <= -10)) then begin\n    W := W + 100;\n    W := W + 101;\n    W := W + 102;\n    W := W + 103;\n    W := W + 104;\n    W := W + 105;\n    W := W + 106;\n    W := W + 107;\n    W := W + 108;\n    W := W + 109;\n    W := W + 110;\n    W := W + 111;\n    W := W + 112;\n    W := W + 113;\n    W := W + 114;\n  end;\n  W := 0;\nend;\nbegin\nend.\n",
}
if __name__ == "__main__":
    out = dosbox.compile_all("7.01", CANDS)
    print(sorted(out.keys()))
