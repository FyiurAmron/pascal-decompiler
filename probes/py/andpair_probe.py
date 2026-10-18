"""Label-sharing goto-pair fusion lowering (byte-fight, BOMBKI main).

The reconstruction renders an original `if (A) and (B) then S`
as `if A' then goto L; if B then begin S end; L:` (A' = NOT A).
TPC compiles the pair's first line as an inverted skip plus
`jmp L`, while the original threads every false branch DIRECTLY
to L. The fusion back to the parenthesized `and` form must
regenerate the original bytes. Battery, each shape compiled and
checked for the direct-false-branch pattern (jcc to the common
end, no skip+jmp): numeric `<`/`<=` ladders, equality pairs,
string-compare pairs, and a triple chain.
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

SRC = "\r\n".join([
    "program ANDPAIR;",
    "var G: Integer;",
    "var H: Integer;",
    "var S: string;",
    "var F: Text;",
    "begin",
    "  Assign(F, 'x');",
    "  Rewrite(F);",
    "  G := 3;",
    "  H := 1;",
    "  S := 'A';",
    "  if (G > 10) and (G < 13) then begin",
    "    H := 11;",
    "  end;",
    "  if (G = 1) and (H = -100) then begin",
    "    H := 12;",
    "  end;",
    "  if (S <> 'WYJSCIE') and (S = 'DOL') then begin",
    "    H := 13;",
    "  end;",
    "  if (G <= 10) and (G < 16) and (H > 0) then begin",
    "    H := 14;",
    "  end;",
    "  WriteLn(F, H);",
    "end.",
]) + "\r\n"


if __name__ == "__main__":
    ver = sys.argv[1] if len(sys.argv) > 1 else "7.01"
    out = dosbox.compile_all(ver, {"ANDPAIR": SRC}, timeout=240)
    if "ANDPAIR.EXE" not in out:
        log = out.get("ANDPAIR.LOG", b"").decode("latin1")
        print("COMPILE-FAIL",
              [l for l in log.splitlines() if "rror" in l][:3])
        raise SystemExit(1)
    mz = parse_mz(out["ANDPAIR.EXE"])
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    ins = disassemble(seg, 0, set())
    print("branch encodings after each compare (want jcc direct to the "
          "common end, never jcc-skip + jmp):")
    for n, i in enumerate(ins):
        if i.mnemonic in ("jle", "jg", "jne", "je", "jge", "jl", "jmp"):
            ctx = ins[max(0, n - 3):n]
            print(f"  {i.addr:04X} {i.raw.hex():<8} {i.text:22s} "
                  f"after {' '.join(c.mnemonic for c in ctx)}")
