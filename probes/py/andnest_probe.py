"""Nested-if goto threading vs and-goto (BOMBKI 0xF1BE).

The game shape `jne JOIN ; cmp ; jg TAKEN` (no terminal
jmp) matches neither plain `and`+goto (probe ANDGOTO:
always terminal-transfers). Battery: nested
`if A then if B then goto` near and far - does nesting
thread the inner taken-branch directly?
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
PADS = ["Q%03d" % i for i in range(60)]
NEAR = ("\r\n".join(
    ["program ANDNEST;",
     "var S: string;",
     "var G: Integer;",
     "var F: Text;",
     "label LN;",
     "begin",
     "  Assign(F, 'x');",
     "  Rewrite(F);",
     "  S := 'POWROT';",
     "  G := 3;",
     "  if S = 'POWROT' then if G > 0 then goto LN;",
     "  WriteLn(F, 'no');",
     "LN:",
     "  WriteLn(F, 'near');",
     "end.",
    ]) + "\r\n")
FAR = ("\r\n".join(
    ["program ANDNESTF;",
     "var S: string;",
     "var G: Integer;",
     "var F: Text;",
     "label LF;",
     "begin",
     "  Assign(F, 'x');",
     "  Rewrite(F);",
     "  S := 'POWROT';",
     "  G := 3;",
     ] + ["  WriteLn(F, '%s');" % p for p in PADS] + [
     "  if S = 'POWROT' then if G > 0 then goto LF;",
     "  WriteLn(F, 'skip');",
     "LF:",
     "  WriteLn(F, 'far');",
     "end.",
    ]) + "\r\n")
if __name__ == "__main__":
    import sys as _sys
    ver = _sys.argv[1] if len(_sys.argv) > 1 else "7.01"
    out = dosbox.compile_all(ver, {"ANDNEST": NEAR,
                                   "ANDNESTF": FAR}, timeout=240)
    print("keys:", sorted(out.keys()))
    for name in ("ANDNEST", "ANDNESTF"):
        print("=" * 12, name)
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1")
            print("COMPILE-FAIL",
                  [l for l in log.splitlines() if "rror" in l][:2])
            continue
        mz = parse_mz(out[name + ".EXE"])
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
