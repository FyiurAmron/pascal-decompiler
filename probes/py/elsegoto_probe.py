"""If-goto-else and rest-less nested if-goto (BOMBKI compounds).

Game 0xECE9: `str_eq ; jne END ; cmp ; jg TAKEN==END ;
BODY... ; END` - inner goto with an else-body, taken at
the outer end. Game 0xF1BE: same open but NO else-body
and taken past the outer end. All tried bare forms fold
to terminal-transfer (ANDGOTO/ANDNEST/NESTGOTO/NESTEX):
the else-body / rest-less variants were never probed.
Battery, each near and far:

  P1: if S = L then if G > C then goto T else begin BODY end;
  P2: if S = L then begin if G > C then goto T; end;
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
PADS = ["Q%03d" % i for i in range(60)]
SRC = ("\r\n".join(
    ["program ELSEGOTO;",
     "var S: string;",
     "var G: Integer;",
     "var F: Text;",
     "label T1, T2, T3, T4;",
     "begin",
     "  Assign(F, 'x');",
     "  Rewrite(F);",
     "  S := 'POWROT';",
     "  G := 3;",
     "  if S = 'POWROT' then",
     "    if G > -10 then goto T1",
     "    else begin",
     "      G := G + 10;",
     "      WriteLn(F, 'in1');",
     "    end;",
     "T1:",
     "  WriteLn(F, 'p1near');",
     "  if S = 'POWROT' then begin",
     "    if G > -10 then goto T2;",
     "  end;",
     "  WriteLn(F, 'mid');",
     "T2:",
     "  WriteLn(F, 'p2near');",
     ] + ["  WriteLn(F, '%s');" % p for p in PADS] + [
     "  if S = 'POWROT' then",
     "    if G > -10 then goto T3",
     "    else begin",
     "      G := G + 10;",
     "      WriteLn(F, 'in3');",
     "    end;",
     "  WriteLn(F, 'skip3');",
     "T3:",
     "  WriteLn(F, 'p1far');",
     "  if S = 'POWROT' then begin",
     "    if G > -10 then goto T4;",
     "  end;",
     "  WriteLn(F, 'skip4');",
     "T4:",
     "  WriteLn(F, 'p2far');",
     "end.",
    ]) + "\r\n")
if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"ELSEGOTO": SRC}, timeout=240)
    print("keys:", sorted(out.keys()))
    if "ELSEGOTO.EXE" not in out:
        log = out.get("ELSEGOTO.LOG", b"").decode("latin1")
        print("COMPILE-FAIL",
              [l for l in log.splitlines() if "rror" in l][:2])
        raise SystemExit
    mz = parse_mz(out["ELSEGOTO.EXE"])
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    ins = disassemble(seg, 0, set())
    for n, insn in enumerate(ins):
        if insn.mnemonic in ("je", "jne", "jle", "jg", "jmp"):
            for c in ins[max(0, n - 10):n + 3]:
                print("  %04X %-14s %s" % (
                    c.addr, c.raw.hex(" "), c.text))
            print("  --")
