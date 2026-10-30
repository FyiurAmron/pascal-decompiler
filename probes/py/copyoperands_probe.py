"""Reconstruction probes for the computed-operand Copy chain.

Context: OTCHLAN main 7728 lowers
  L1024 := Copy(TEMP, Length(L768) + 8,
                Length(TEMP) - 6 - Length(L768))
with a Copy-fn result moved through a bounded insert
(cap 255) into an open frame temp, but the chain row
declines it while the constant-operand 0399 shells and
the L2843/L2844 main rows convert. Question: does the
chain row accept computed index/count operands (SUB with
length bytes) when every operand names a declared
variable, isolating the operand shape from the unnamed
[bp-100h] temp question?
Cases (all open strings unless noted):
  R1  T := Copy(S, Length(U) + 8, Length(S) - 6 - Length(U));
  R2  T := Copy(S, 1, Length(S));            (length count)
  R3  T := Copy(S, K + 8, 20);               (computed index)
  R4  T := Copy(S, K + 8, Length(S) - K);    (computed both)
Run: TMPDIR=build/tmp PYTHONPATH=. python3 probes/py/copyoperands_probe.py
(structural verdicts printed; bodies print whole)
"""
import sys
sys.path.insert(0, "tests")
from tpdecomp import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
from tpdecomp import project as P

TEMPLATE = """program %s;
var S, T, U: string; K: Word;
procedure P;
begin
  S := 'abcdefghij'; U := 'xy'; K := 3;
  %s
end;
begin
  S := 'abcdefghij'; U := 'xy'; K := 3; P;
end.
"""

CASES = {
    "R1": "  T := Copy(S, Length(U) + 8, Length(S) - 6 - Length(U));",
    "R2": "  T := Copy(S, 1, Length(S));",
    "R3": "  T := Copy(S, K + 8, 20);",
    "R4": "  T := Copy(S, K + 8, Length(S) - K);",
}


if __name__ == "__main__":
    srcs = {name: TEMPLATE % (name, stmt)
            for name, stmt in CASES.items()}
    out = dosbox.compile_all("7.0", srcs, timeout=240)
    good = True
    for name in CASES:
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1").strip()
            lines = log.splitlines()
            print(name, "COMPILE FAILED:", lines[-3:] if lines else "?")
            good = False
            continue
        text = P.reconstruct_bundle(out[name + ".EXE"], name + ".EXE")
        main = text[name + ".PAS"]
        hit = [l.strip() for l in main.splitlines()
               if "Copy(" in l and not l.strip().startswith("{")
               and not l.strip().startswith("}")]
        print(name, "copy rows:", hit if hit else ["NONE"])
    sys.exit(0 if good else 1)
