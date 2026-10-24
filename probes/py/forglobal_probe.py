"""Probe 7.01: a global `for` control variable inside a procedure.

Hypothesis: TPC accepts a program-level variable as the control
variable of a `for` statement inside a procedure (the OTCHLAN loops
count a global), and the loop lowers to the same init/jmp/inc/cmp/jne
shape as in the main block. Cases:
  PGLOB   global Word, loop inside a procedure
  PGBYTE  global Byte, loop inside a procedure
  PGDOWN  global Word, downto, inside a procedure
  PGBODY  global Word with an `asm` block body (the decompiler's body)
Prints each build's loop instructions, or the compiler error.
Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/forglobal_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

CASES = {
    "PGLOB": ("W: Word", "for W := 1 to 210 do G := G + 1;"),
    "PGBYT": ("W: Byte", "for W := 1 to 20 do G := G + 1;"),
    "PGDWN": ("W: Word", "for W := 210 downto 1 do G := G + 1;"),
    "PGBDY": ("W: Word", "for W := 1 to 210 do begin\n"
              "    asm\n      mov ax, 1\n      add word ptr [G], ax\n    end;\n  end;"),
}

TEMPLATE = """program %s;
var %s; G: Word;
procedure P;
begin
  %s
end;
begin
  P;
end.
"""

if __name__ == "__main__":
    srcs = {n: TEMPLATE % (n, v, b) for n, (v, b) in CASES.items()}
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
            if i.mnemonic in ("jmp", "jne", "inc", "dec", "cmp", "je") or \
                    (i.mnemonic == "mov" and "word ptr [0x5" in i.text):
                print("  %04X %-22s %s" % (i.addr, i.raw.hex(" "), i.text))
