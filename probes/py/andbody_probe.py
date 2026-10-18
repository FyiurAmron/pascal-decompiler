"""And-body, guard-pair, and near not-equal goto (BOMBKI compounds).

Game 0xECE9: `str_eq ; jne END ; cmp ; jg TAKEN==END ;
BODY... ; END` (and-shape with a body, taken falls
through). Game 0xF1BE: same open, NO body, taken past
the end. All and/nest GOTO probes terminal-transfer,
but and-with-BODY can never need a terminal jmp
(taken falls through) and was never probed; likewise
`if S <> lit then goto NEAR` (GOTOP2 probed far only -
near may lower to bare `jne TAKEN`, making both game
sites plain guard pairs). Battery:

  A: if (S = L) and (G <= C) then begin BODY end;
  B: if S <> L then goto N1; if G > C then goto T1; (near)
  C: standalone `if S <> L then goto NEAR` (GOTOP2-near)
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
PADS = ["Q%03d" % i for i in range(60)]
SRC = ("\r\n".join(
    ["program ANDBODY;",
     "var S: string;",
     "var G: Integer;",
     "var F: Text;",
     "label N1, T1, N2;",
     "begin",
     "  Assign(F, 'x');",
     "  Rewrite(F);",
     "  S := 'POWROT';",
     "  G := 3;",
     "  if (S = 'POWROT') and (G <= -10) then begin",
     "    G := G + 10;",
     "    WriteLn(F, 'inA');",
     "  end;",
     "  WriteLn(F, 'afterA');",
     "  if S <> 'POWROT' then goto N1;",
     "  if G > 0 then goto T1;",
     "N1:",
     "  WriteLn(F, 'guard');",
     "T1:",
     "  WriteLn(F, 'taken');",
     "  if S <> 'POWROT' then goto N2;",
     "  WriteLn(F, 'afterC');",
     "N2:",
     "  WriteLn(F, 'done');",
     "end.",
    ]) + "\r\n")
if __name__ == "__main__":
    import sys as _sys
    ver = _sys.argv[1] if len(_sys.argv) > 1 else "7.01"
    out = dosbox.compile_all(ver, {"ANDBODY": SRC}, timeout=240)
    print("keys:", sorted(out.keys()))
    if "ANDBODY.EXE" not in out:
        log = out.get("ANDBODY.LOG", b"").decode("latin1")
        print("COMPILE-FAIL",
              [l for l in log.splitlines() if "rror" in l][:2])
        raise SystemExit
    mz = parse_mz(out["ANDBODY.EXE"])
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    ins = disassemble(seg, 0, set())
    for n, insn in enumerate(ins):
        if insn.mnemonic in ("je", "jne", "jle", "jg", "jmp"):
            for c in ins[max(0, n - 10):n + 3]:
                print("  %04X %-14s %s" % (
                    c.addr, c.raw.hex(" "), c.text))
            print("  --")
