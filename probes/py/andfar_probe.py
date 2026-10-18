"""Probe 7.01 `and`-chain lowering with a far body.

AFAR compiles `if (A = 3) and (B < 1) and (C <= -10) and
(D > 0) then <~125-byte body>;` over Integers (the BOMBKI
0F5D gap-2 relations verbatim). AFARNEST compiles the same
condition as three nested then-only ifs around the same far
body. The game threading is per-rung `cmp; taken-short-jcc
to NEXT/BODY; jmp JOIN(E9)` - including an E9 transfer at
displacement 125 where EB would fit (context over distance).
Whichever source reproduces the rung opcodes and the E9-125
tail owns the decompiler row.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/andfar_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

BODY = "\n".join([
    "    WriteLn('AAAAA BARDZO MI MILO');",
    "    WriteLn(' ------ OTRZYMUJESZ -----');",
    "    I := I + 425;",
    "    J := J - 1;",
    "    K := K - 1;",
    "    A := 0;",
    "    B := 0;",
    "    C := C + 10;",
    "    E := E - 1;",
    "    F := F - 10;",
])

CANDS = {
    "AFAR": """program AFAR;
var A, B, C, D, E, F, I, J, K: Integer;
begin
  if (A = 3) and (B < 1) and (C <= -10) and (D > 0) then begin
%s
  end;
  I := I + 1;
end.
""" % BODY,
    "AFARNEST": """program AFARNEST;
var A, B, C, D, E, F, I, J, K: Integer;
begin
  if A = 3 then begin
    if B < 1 then begin
      if C <= -10 then begin
        if D > 0 then begin
%s
        end;
      end;
    end;
  end;
  I := I + 1;
end.
""" % BODY,
}

if __name__ == "__main__":
    out = dosbox.compile_all("7.01", CANDS)
    for name in CANDS:
        print("=" * 20, name)
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1")
            print("COMPILE-FAIL", [l for l in log.splitlines()
                                   if "rror" in l][:2])
            continue
        mz = parse_mz(out[name + ".EXE"])
        lo, hi = main_segment(mz)
        allins = list(disassemble(bytes(mz.image[lo:hi]), 0, set()))
        for n, i in enumerate(allins):
            if i.mnemonic == "cmp" and not i.reloc:
                for c in allins[n:n + 4]:
                    print("  %04X %-14s %s"
                          % (c.addr, c.raw.hex(" "), c.text))
                print("---")
