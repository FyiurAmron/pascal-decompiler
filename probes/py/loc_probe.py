"""Probe: TPC 7.01 local-variable layout (order, packing, sizes).

The variable model partitions frames into named locals plus
pad arrays, so it must mirror TPC's layout exactly: which
declared var lands at which [bp-N], how odd sizes round,
and what string locals reserve. Distinctive uses leak the
numeric addresses; sub-sp plus epilogue pin the totals.
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox
UNIT = """unit LOCU;
interface
type S20 = string[20];
type A9 = array[0..8] of Byte;
procedure LWW;
procedure LWB;
procedure LBW;
procedure LBB;
procedure LS;
procedure LSC;
procedure LSW;
procedure LARR;
implementation
procedure LWW;
var A, B: Word;
begin A := 1; B := 2; end;
procedure LWB;
var W: Word; B: Byte;
begin W := 1; B := 2; end;
procedure LBW;
var B: Byte; W: Word;
begin B := 2; W := 1; end;
procedure LBB;
var B1, B2: Byte;
begin B1 := 1; B2 := 2; end;
procedure LS;
var S: string;
begin S := 'x'; end;
procedure LSC;
var S: S20;
begin S := 'y'; end;
procedure LSW;
var S: string; W: Word;
begin S := 'z'; W := 3; end;
procedure LARR;
var A: A9; W: Word;
begin A[0] := 4; W := 5; end;
end.
"""
PROG = """program LOCP;
uses LOCU;
begin
  LWW; LWB; LBW; LBB; LS; LSC; LSW; LARR;
end.
"""
out = dosbox.compile_all("7.01", {"LOCU": UNIT, "LOCP": PROG},
                         timeout=600)
for k in ("LOCU.TPU", "LOCP.EXE"):
    if out.get(k):
        Path(f"build/tmp/{k}").write_bytes(out[k])
        print(k, "saved", len(out[k]))
    else:
        print(k, "MISSING")
