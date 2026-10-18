"""Mixed string+numeric and-goto threading (BOMBKI 09D7 residue).

Game BOMBKI 0xF1BE: str_eq, jne JOIN, cmp [78],0,
jg FAR with no terminal jmp - the putative source
`if (S = 'lit') and (G > 0) then goto LFAR`. Battery:
near and far LFAR - does TPC thread both rungs
directly (false-to-JOIN, true-to-FAR) with no terminal
transfer, byte-exact?
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
PADS = ["Q%03d" % i for i in range(60)]
SRC = ("\r\n".join(
    ["program ANDGOTO;",
     "var S: string;",
     "var G: Integer;",
     "var F: Text;",
     "label LN, LF;",
     "begin",
     "  Assign(F, 'x');",
     "  Rewrite(F);",
     "  S := 'POWROT';",
     "  G := 3;",
     "  if (S = 'POWROT') and (G > 0) then goto LN;",
     "  WriteLn(F, 'no');",
     "LN:",
     "  WriteLn(F, 'near');",
     ] + ["  WriteLn(F, '%s');" % p for p in PADS] + [
     "  if (S = 'POWROT') and (G > 0) then goto LF;",
     "  WriteLn(F, 'skip');",
     "LF:",
     "  WriteLn(F, 'far');",
     "end.",
    ]) + "\r\n")
if __name__ == "__main__":
    import sys as _sys
    ver = _sys.argv[1] if len(_sys.argv) > 1 else "7.01"
    out = dosbox.compile_all(ver, {"ANDGOTO": SRC}, timeout=240)
    print("keys:", sorted(out.keys()))
    if "ANDGOTO.EXE" not in out:
        log = out.get("ANDGOTO.LOG", b"").decode("latin1")
        print("COMPILE-FAIL",
              [l for l in log.splitlines() if "rror" in l][:2])
        raise SystemExit
    mz = parse_mz(out["ANDGOTO.EXE"])
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    ins = disassemble(seg, 0, set())
    for n, insn in enumerate(ins):
        if insn.mnemonic in ("je", "jne", "jg", "jle", "jmp"):
            ctx = ins[max(0, n - 10):n + 2]
            txt = " ".join(c.mnemonic for c in ctx)
            if "lcall" in txt:
                print("  ----")
                for c in ctx:
                    print("  %04X %-14s %s" % (
                        c.addr, c.raw.hex(" "), c.text))
