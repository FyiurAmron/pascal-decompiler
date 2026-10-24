"""Probe 7.01: frames TPC adds around a parameterised procedure.

Context: a pre-entry span ending `pop bp ; ret N` can be cut into its own
procedure whose header declares the parameters, so TPC regenerates the
`55 89 E5` head and the callee-cleaned `5D C2 N 00` tail. A value `string`
parameter makes TPC copy the string into a local in its own prologue,
which would double the copy the original body already carries. Cases
(all `{$S-}`, one far-pointer string and one var Word where used):
  APASM   assembler;  (const S: string; var W: Word), body `nop`
  APBEG   begin ... end;  same header, body `asm nop end;`
  APVAL   assembler;  (S: string; var W: Word)      value string
  APVALB  begin ... end;  (S: string; var W: Word)  value string
  APINT   assembler;  (A: Integer; B: Byte; C: Boolean)
Prints `P` (the first procedure, offset 0) through its `ret`; the main\nblock calls it so the linker keeps it.
Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/asmparam_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

CASES = {
    "APASM": ("(const S: string; var W: Word); assembler;",
              "asm\n  nop\nend;", "P(T, V);"),
    "APBEG": ("(const S: string; var W: Word);",
              "begin\n  asm nop end;\nend;", "P(T, V);"),
    "APVAL": ("(S: string; var W: Word); assembler;",
              "asm\n  nop\nend;", "P(T, V);"),
    "APVLB": ("(S: string; var W: Word);",
              "begin\n  asm nop end;\nend;", "P(T, V);"),
    "APINT": ("(A: Integer; B: Byte; C: Boolean); assembler;",
              "asm\n  nop\nend;", "P(1, 2, True);"),
}

TEMPLATE = """program %s;
{$S-}
var T: string; V: Word;
procedure P%s
%s
begin
  %s
end.
"""

if __name__ == "__main__":
    srcs = {n: TEMPLATE % (n, h, b, c) for n, (h, b, c) in CASES.items()}
    out = dosbox.compile_all("7.01", srcs)
    for name in CASES:
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1").strip().splitlines()
            print(name, "FAILED:", log[-3:])
            continue
        mz = parse_mz(out[name + ".EXE"])
        lo, hi = main_segment(mz)
        print(name)
        for i in disassemble(bytes(mz.image[lo:hi]), 0, set()):
            print("  %04X %-22s %s" % (i.addr, i.raw.hex(" "), i.text))
            if i.mnemonic in ("ret", "retf"):
                break
