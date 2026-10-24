"""Probe 7.01: `for` over a global Word versus the goto spelling.

Hypothesis: the init/jmp/inc/cmp-jne loop shape seen in the original
(`mov [W], 1 ; jmp T ; L: inc [W] ; T: body ; cmp [W], N ; jne L`)
is TPC's own lowering of `for W := 1 to N do`, and the goto spelling
`W := 1; goto T; L: W := W + 1; T: body; if W <> N then goto L` is
not byte-equal (the conditional goto lowers to `jcc-over-jmp`).
Cases:
  FORUP    for W := 1 to 210 do <body>
  FORDOWN  for W := 210 downto 1 do <body>
  GOTO     the goto spelling of FORUP
  FORB     for B := 1 to 20 do <body> with a Byte counter
Prints the main-segment instructions around the loop of each build.
Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/forword_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

BODY = "    G := G + 1;"

CASES = {
    "FORUP": ("var W: Word; G: Word;",
              "  for W := 1 to 210 do begin\n%s\n  end;" % BODY),
    "FORDN": ("var W: Word; G: Word;",
              "  for W := 210 downto 1 do begin\n%s\n  end;" % BODY),
    "FORGO": ("label L1, T1; var W: Word; G: Word;",
              "  W := 1;\n  goto T1;\n  L1: W := W + 1;\n  T1:\n%s\n"
              "  if W <> 210 then goto L1;" % BODY),
    "FORBY": ("var B: Byte; G: Word;",
              "  for B := 1 to 20 do begin\n%s\n  end;" % BODY),
}

TEMPLATE = """program %s;
%s
begin
%s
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
            if 0x0F <= i.addr <= 0x40:
                print("  %04X %-22s %s" % (i.addr, i.raw.hex(" "), i.text))
