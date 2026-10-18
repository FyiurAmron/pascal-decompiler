"""Probe: TPC 7.01 frame-size formula (locals + string temps).

Fallback headers declare a byte-array for the non-temp
locals and let TPC regenerate `sub sp, N` plus the sized
epilogue. This must pin how N derives from declarations:
open/capped/var string params, byte arrays (odd sizes,
additivity), and plain words - read straight from the
linked TPU code blocks.
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox
UNIT = """unit FRMU;
interface
procedure POpen(S: string);
procedure PCap(S: string[20]);
procedure PVar(var S: string; X: Word);
procedure PMix(X: Word; S: string; Y: Byte);
procedure PArr(X: Word; B: array[0..9] of Byte);
procedure PBoth(S: string; B: array[0..9] of Byte);
procedure POdd(B: array[0..8] of Byte);
procedure PWords(A: Word; B: Word; C: Byte);
implementation
procedure POpen(S: string);
begin S := S; end;
procedure PCap(S: string[20]);
begin S := S; end;
procedure PVar(var S: string; X: Word);
begin X := X; S := S; end;
procedure PMix(X: Word; S: string; Y: Byte);
begin X := X; Y := Y; end;
procedure PArr(X: Word; B: array[0..9] of Byte);
begin X := X; B[0] := 0; end;
procedure PBoth(S: string; B: array[0..9] of Byte);
begin B[0] := 0; end;
procedure POdd(B: array[0..8] of Byte);
begin B[0] := 0; end;
procedure PWords(A: Word; B: Word; C: Byte);
begin A := B; end;
end.
"""
PROG = """program FRMP;
uses FRMU;
begin
  POpen('a'); PCap('b'); PVar('c', 1); PMix(1, 'd', 2);
  PArr(1, 2); PBoth('e', 3); POdd(4); PWords(1, 2, 3);
end.
"""
out = dosbox.compile_all("7.01", {"FRMU": UNIT, "FRMP": PROG},
                         timeout=600)
for k in ("FRMU.TPU", "FRMP.EXE"):
    if out.get(k):
        Path(f"build/tmp/{k}").write_bytes(out[k])
        print(k, "saved", len(out[k]))
    else:
        print(k, "MISSING")
