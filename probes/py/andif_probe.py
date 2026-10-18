"""Nested-if vs and-if codegen equivalence probe (fresh, TPC 7.01)."""
import sys
sys.path.insert(0, ".")
from tpdecomp.dosbox import compile_all

NESTED = """program Nested;
var
  A, B, G: Integer;
begin
  A := 1;
  B := 2;
  if A = 1 then
  begin
    if B = 2 then
      G := 3;
  end;
end.
"""

ANDD = """program Andd;
var
  A, B, G: Integer;
begin
  A := 1;
  B := 2;
  if (A = 1) and (B = 2) then
    G := 3;
end.
"""

NESTEDS = """program Nesteds;
var
  S, T: string;
  G: Integer;
begin
  S := 'AAAA';
  T := 'BBBB';
  if S = 'AAAA' then
  begin
    if T = 'BBBB' then
      G := 3;
  end;
end.
"""

ANDDS = """program Andds;
var
  S, T: string;
  G: Integer;
begin
  S := 'AAAA';
  T := 'BBBB';
  if (S = 'AAAA') and (T = 'BBBB') then
    G := 3;
end.
"""

out = compile_all("7.01", {"NESTED": NESTED, "ANDD": ANDD,
                            "NESTEDS": NESTEDS, "ANDDS": ANDDS},
                  timeout=300)
for name in ("NESTED", "ANDD", "NESTEDS", "ANDDS"):
    exe = out.get(name + ".EXE")
    log = out.get(name + ".LOG", b"").decode("latin1")
    errs = [l.strip() for l in log.splitlines() if "rror" in l]
    print(f"{name}: EXE={'yes' if exe else 'no'} "
          f"size={len(exe) if exe else '-'} errors={errs[:2] or None}")
if "NESTED.EXE" in out and "ANDD.EXE" in out:
    a, b = out["NESTED.EXE"], out["ANDD.EXE"]
    print("int pair sizes:", len(a), len(b))
if "NESTEDS.EXE" in out and "ANDDS.EXE" in out:
    a, b = out["NESTEDS.EXE"], out["ANDDS.EXE"]
    print("str pair sizes:", len(a), len(b))
