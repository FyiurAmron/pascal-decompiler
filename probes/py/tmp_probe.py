"""Probe: string-param temp placement vs locals (TPC 7.01).

The variable model partitions declared locals by absolute
depth, so it must know where TPC puts value-string
temporaries: above locals (depths starting past them) or
below. Distinctive uses leak every numeric address.
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox
UNIT = """unit TMPU;
interface
procedure PT(S: string; X: Word);
implementation
procedure PT(S: string; X: Word);
var W: Word; L: string;
begin W := X; L := S; end;
end.
"""
PROG = """program TMPP;
uses TMPU;
var G: string;
begin
  G := 'q'; PT(G, 7);
end.
"""
out = dosbox.compile_all("7.01", {"TMPU": UNIT, "TMPP": PROG},
                         timeout=600)
for k in ("TMPU.TPU", "TMPP.EXE"):
    if out.get(k):
        Path(f"build/tmp/{k}").write_bytes(out[k])
        print(k, "saved", len(out[k]))
    else:
        print(k, "MISSING")
