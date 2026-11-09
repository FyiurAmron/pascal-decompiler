"""Probe TPC's *generated* reg-reg mov encoding (vs its BASM one).

The games carry `8B F8` (mov di,ax) / `8B C8` (mov cx,ax) exclusively
(OTCHLAN 385/96, DIGIWARR 187/250, BOMBKI 2/14; zero 89-direction),
while TPC 7.01 BASM assembles the other direction (probes DU/DU8 in
probes/py/dualmov_probe.py). MGI compiles Pascal index math whose
generated code holds `mov di,ax` / `mov cx,ax` under 7.0 and 7.01
plus the BASM spellings under 7.0, and reports which direction
each emits: if the code generator emits 8B, Pascal conversion of
the computed-index sites is byte-safe and only user BASM keeps
the db rule.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/movgen_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz

MGI = """program MGI;
var
  T: array[0..210] of Word;
  U: array[0..15] of Word;
  I, J, W: Word;
  B: Byte;
begin
  I := 3; J := 5;
  W := T[I * 15];
  W := T[U[I] + J];
  W := T[U[B] * 15];
  W := T[I] + U[J];
end.
"""

MGB = """program MGB;
var W: Word;
begin
  W := 1;
  asm
    mov di, ax
    mov cx, ax
  end;
end.
"""

if __name__ == "__main__":
    for version in ("7.0", "7.01"):
        out = dosbox.compile_all(version, {"MGI": MGI, "MGB": MGB})
        for name in ("MGI.EXE", "MGB.EXE"):
            if name not in out:
                print(version, name, "FAILED",
                      out.get(name.replace(".EXE", ".LOG"), b"").decode("latin1")[:200])
                continue
            img = parse_mz(out[name]).image
            counts = {}
            for tag, seq in (("8BF8", b"\x8b\xf8"), ("89C7", b"\x89\xc7"),
                             ("8BC8", b"\x8b\xc8"), ("89C1", b"\x89\xc1")):
                counts[tag] = img.count(seq)
            print(version, name, counts)
