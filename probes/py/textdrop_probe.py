"""Probe linker retention of unused Text/file variables (D3).

D3: a unit carrying an unused Integer plus an unused Text (and a
variant with an unused untyped file) links beside a variant without
them; D3 reports the stack-segment shift. D2 keeps Integer/string
(shift >= unused size); Text/file may drop (shift near zero).
Runs under $A+ and $A-.

Run: python3 probes/py/textdrop_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.mz import parse_mz

UA = """unit UTA;
interface
var
  USEDA: Integer;
  UNUSEDT: Text;
implementation
end.
"""

UB = """unit UTB;
interface
var
  USEDB: Integer;
implementation
end.
"""

UAM = """unit UTA;
interface
{$A-}
var
  USEDA: Integer;
  UNUSEDT: Text;
implementation
end.
"""

UBM = """unit UTB;
interface
{$A-}
var
  USEDB: Integer;
implementation
end.
"""

UFA = """unit UFA;
interface
var
  USEDA: Integer;
  UNUSEDF: file;
implementation
end.
"""

UFAM = """unit UFA;
interface
{$A-}
var
  USEDA: Integer;
  UNUSEDF: file;
implementation
end.
"""

PA = """program DTA;
uses UTA;
begin
  USEDA := 1;
end.
"""

PB = """program DTB;
uses UTB;
begin
  USEDB := 1;
end.
"""

PFA = """program DFA;
uses UFA;
begin
  USEDA := 1;
end.
"""


def stack_end(exe):
    mz = parse_mz(exe)
    return mz.ss * 16 + mz.sp


def shift(version, with_src, with_prog, base_src, base_prog, tag):
    a = dosbox.compile_all(version, with_src)
    b = dosbox.compile_all(version, base_src)
    pa, pb = with_prog + ".EXE", base_prog + ".EXE"
    assert pa in a, (version, tag, a.get(with_prog + ".LOG", b"")[:300])
    assert pb in b, (version, tag, b.get(base_prog + ".LOG", b"")[:300])
    return stack_end(a[pa]) - stack_end(b[pb])


if __name__ == "__main__":
    for version in ("7.01", "7.0"):
        dt = shift(version, {"UTA": UA, "DTA": PA}, "DTA",
                   {"UTB": UB, "DTB": PB}, "DTB", "text")
        dtm = shift(version, {"UTA": UAM, "DTA": PA}, "DTA",
                    {"UTB": UBM, "DTB": PB}, "DTB", "text-A-")
        df = shift(version, {"UFA": UFA, "DFA": PFA}, "DFA",
                   {"UTB": UB, "DTB": PB}, "DTB", "file")
        dfm = shift(version, {"UFA": UFAM, "DFA": PFA}, "DFA",
                    {"UTB": UBM, "DTB": PB}, "DTB", "file-A-")
        print(version, f"D3 text shift {dt}/{dtm} file shift {df}/{dfm}")
    print("D3-PROBE-OK")
