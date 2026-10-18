"""Apply one logged correction in place (folded into its unit commit)."""
import sys
from pathlib import Path
p = Path("docs/analysis-log.md")
t = p.read_text()
which = sys.argv[1]
if which == "arith":
    old = """  (1) the 25Dh cell block - `B024C[17] := B024C[17] + G018C*3 - 9`
  (the *3 strength-reduced via si/shift), blocked by the missing
  byte-var kind AND by the original's reverse-ModRM encodings
  (8B F0 / 8B D0 / 03 C2; our assembler canonicalizes to
  89 C6 / 89 C2 / 01 D0) that no probed 7.01 spelling reproduces
  (the 2026-10-05 different-compiler attribution is a working
  theory, not a fact; bytes stay db'd inline);"""
    new = """  (1) the 25Dh cell block - `B024C[17] := B024C[17] + G018C*3 - 9`
  (the *3 strength-reduced via si/shift), then blocked by the
  missing byte-var kind and the original's reverse-ModRM
  encodings (8B F0 / 8B D0 / 03 C2). CORRECTED 2026-10-18: the
  encoding half was wrong, not merely unproven - probes
  AR1/AR7 (probes/py/vn_modrm_probe.py) emit exactly these
  bytes from `B := B + W * 3 op C` and `B := B + W op C`
  (ShortInt destination, Integer addend); the
  different-compiler attribution is falsified and the assign
  sites now convert through byte_expr_word (see the
  Reverse-ModRM entry below). The byte-kind half was resolved
  earlier by the scalar byte cells;"""
elif which == "rung":
    old = """  dispatch piece changed its folded and-goto chains: the
  original threads `if (A) and (B) then goto L` with the last
  conjunct's true jump folded into its own conditional (direct
  `je L`, probe ANDGOTO), while the nested spelling costs an
  inverted skip plus a short jmp per rung (`jne +2; eb`), two
  bytes each. Blocker recorded in TODO: the rungs need the
  and-goto fold for nested ifs (`if A then begin if B then
  goto L; end;` -> `if (A) and (B) then goto L;`) before the
  wrapper conversion can be net-positive there."""
    new = """  dispatch piece changed its folded and-goto chains: the
  original threads `if (A) and (B) then goto L` with the last
  conjunct's true jump folded into its own conditional (the
  direct `je L`; probes ANDGOTO/ANDNEST banked TPC's forms
  there falsifying), while the nested spelling costs an
  inverted skip plus a short jmp per rung (`jne +2; eb`), two
  bytes each. CORRECTED 2026-10-18 by the later VN_ANDGOTO2
  probe: the and-goto fold is NOT the blocker - the folded
  spelling compiles the same `jne +2; eb`, so the rungs await
  an unprobed source form (see the dispatch entry below), not
  another fusion."""
else:
    raise SystemExit("unknown correction")
assert t.count(old) == 1, which
t = t.replace(old, new, 1)
p.write_text(t)
print("applied", which)
