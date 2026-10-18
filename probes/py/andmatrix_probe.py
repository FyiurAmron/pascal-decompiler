"""AND-IF codegen matrix: parens, polarity, relations, strings, triples."""
import sys
sys.path.insert(0, ".")
from tpdecomp.dosbox import compile_all
from tpdecomp.mz import parse_mz

CASES = {
    # nested baselines (braced, as the decompiler emits them)
    "N2": """program N2;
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
""",
    # and, parenthesized per conjunct
    "A2P": """program A2P;
var
  A, B, G: Integer;
begin
  A := 1;
  B := 2;
  if (A = 1) and (B = 2) then
    G := 3;
end.
""",
    # and, bare
    "A2B": """program A2B;
var
  A, B, G: Integer;
begin
  A := 1;
  B := 2;
  if A = 1 and B = 2 then
    G := 3;
end.
""",
    # mixed polarity, bare
    "A2M": """program A2M;
var
  A, B, G: Integer;
begin
  A := 1;
  B := 2;
  if A <> 0 and B = 2 then
    G := 3;
end.
""",
    # relational pair, bare
    "A2R": """program A2R;
var
  A, B, G: Integer;
begin
  A := 1;
  B := 2;
  if A > 0 and B <= 2 then
    G := 3;
end.
""",
    # nested relational baseline
    "N2R": """program N2R;
var
  A, B, G: Integer;
begin
  A := 1;
  B := 2;
  if A > 0 then
  begin
    if B <= 2 then
      G := 3;
  end;
end.
""",
    # string <> plus = , bare
    "A2S": """program A2S;
var
  S, T: string;
  G: Integer;
begin
  S := 'AAAA';
  T := 'BBBB';
  if S <> 'ZZZZ' and T = 'BBBB' then
    G := 3;
end.
""",
    # nested string baseline
    "N2S": """program N2S;
var
  S, T: string;
  G: Integer;
begin
  S := 'AAAA';
  T := 'BBBB';
  if S <> 'ZZZZ' then
  begin
    if T = 'BBBB' then
      G := 3;
  end;
end.
""",
    # triple nest baseline
    "N3": """program N3;
var
  A, B, C, G: Integer;
begin
  A := 1;
  B := 2;
  C := 3;
  if A = 1 then
  begin
    if B = 2 then
    begin
      if C = 3 then
        G := 4;
    end;
  end;
end.
""",
    # triple and, bare
    "A3": """program A3;
var
  A, B, C, G: Integer;
begin
  A := 1;
  B := 2;
  C := 3;
  if A = 1 and B = 2 and C = 3 then
    G := 4;
end.
""",
}

out = compile_all("7.01", CASES, timeout=300)
images = {}
for name in CASES:
    exe = out.get(name + ".EXE")
    log = out.get(name + ".LOG", b"").decode("latin1")
    errs = [l.strip() for l in log.splitlines() if "rror" in l]
    print(f"{name}: EXE={'yes' if exe else 'no'} "
          f"size={len(exe) if exe else '-'} errors={errs[:2] or None}")
    if exe:
        mz = parse_mz(exe)
        img = bytearray(mz.image)
        for seg, off in mz.relocs:
            img[seg * 16 + off:seg * 16 + off + 2] = b"\x00\x00"
        images[name] = bytes(img)
pairs = [("N2", "A2P"), ("N2", "A2B"), ("A2B", "A2M"), ("N2R", "A2R"),
         ("N2S", "A2S"), ("N3", "A3")]
for a, b in pairs:
    if a in images and b in images:
        print(f"{a} vs {b}:",
              "IDENTICAL" if images[a] == images[b] else "DIFFER")
