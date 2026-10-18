"""Begin/end nested-if goto threading (BOMBKI 09D7 compounds).

Game BOMBKI 0xECE9: str_eq `jne JOIN ; cmp [7C],-10 ;
jg TAKEN` with no terminal jmp, outer body running on
(a Word add, a WriteLn, dec/add stores). Putative source
the begin/end nest the single-line probes falsified
(probes ANDGOTO/ANDNEST: single-line `and`/nested forms
always terminal-transfer `jne ; cmp ; jle ; jmp`):

  if S = 'lit' then begin
    if G > C then goto LNEAR;
    ...
  end;

Battery: near and far inner targets - does TPC keep the
rungs independent (false-to-JOIN, true direct), byte-exact?
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
PADS = ["Q%03d" % i for i in range(60)]
SRC = ("\r\n".join(
    ["program NESTGOTO;",
     "var S: string;",
     "var G: Integer;",
     "var F: Text;",
     "label LN, LF;",
     "begin",
     "  Assign(F, 'x');",
     "  Rewrite(F);",
     "  S := 'POWROT';",
     "  G := 3;",
     "  if S = 'POWROT' then begin",
     "    if G > 0 then goto LN;",
     "    G := G + 10;",
     "    WriteLn(F, 'in');",
     "  end;",
     "LN:",
     "  WriteLn(F, 'near');",
     ] + ["  WriteLn(F, '%s');" % p for p in PADS] + [
     "  if S = 'POWROT' then begin",
     "    if G > 0 then goto LF;",
     "    G := G + 10;",
     "    WriteLn(F, 'in');",
     "  end;",
     "  WriteLn(F, 'skip');",
     "LF:",
     "  WriteLn(F, 'far');",
     "end.",
    ]) + "\r\n")
if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"NESTGOTO": SRC}, timeout=240)
    print("keys:", sorted(out.keys()))
    if "NESTGOTO.EXE" not in out:
        log = out.get("NESTGOTO.LOG", b"").decode("latin1")
        print("COMPILE-FAIL",
              [l for l in log.splitlines() if "rror" in l][:2])
        raise SystemExit
    mz = parse_mz(out["NESTGOTO.EXE"])
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    ins = disassemble(seg, 0, set())
    for n, insn in enumerate(ins):
        if insn.mnemonic in ("je", "jne", "jle", "jg", "jmp"):
            for c in ins[max(0, n - 10):n + 3]:
                print("  %04X %-14s %s" % (
                    c.addr, c.raw.hex(" "), c.text))
            print("  --")
