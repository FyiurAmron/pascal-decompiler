"""TPC file-push battery: implicit, own, and absolute Text files.

Reference shapes for Write/WriteLn file operands: a varless unit
and a unit with vars (both push (System,0,256)-relocated Output
for the implicit file - TPC never emits a bare file push), an
absolute-addressed Text (segment in AX, no push ds), and an owned
Text (own-block reloc). Dumps each file-push site plus its reloc.

Run: python3 probes/py/varlessfile_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.tpu import parse_tpu

VARLESS = """unit VL;
interface
procedure P;
implementation
procedure P;
begin
  WriteLn('hi');
end;
begin
end.
"""

WITHVARS = """unit WV;
interface
var X: Integer;
procedure P;
implementation
procedure P;
begin
  WriteLn('hi');
end;
begin
end.
"""

ABSOLUTE = """unit AB;
interface
procedure P;
implementation
var F: Text absolute $0000:$0000;
procedure P;
begin
  WriteLn(F, 'hi');
end;
begin
end.
"""

ABSCREEN = """unit AS_;
interface
procedure P;
implementation
var F: Text absolute $B800:$0000;
procedure P;
begin
  WriteLn(F, 'hi');
end;
begin
end.
"""

OWNTEXT = """unit OT;
interface
procedure P;
implementation
var F: Text;
procedure P;
begin
  WriteLn(F, 'hi');
end;
begin
end.
"""


def dump(name, tpu_bytes):
    t = parse_tpu(tpu_bytes)
    print(f"== {name}: var_blocks="
          f"{[(vb.size, vb.in_interface) for vb in t.var_blocks]}")
    for b in t.blocks:
        for r in b.relocs:
            ref, tgt = (r.rtype >> 4) & 3, r.rtype >> 6
            if ref == 1 and tgt in (2, 3):
                unit = t.units.get(r.unit_num)
                print(f"  block {b.index}+{r.offset}: data "
                      f"({unit},{r.rblock},{r.roffset})")
    code = t.blocks[0].code if t.blocks else b""
    pos = bytes(code).find(b"\xbf")
    while pos >= 0:
        print(f"  mov di site @{pos}: "
              f"{bytes(code[pos:pos + 6]).hex()}")
        pos = bytes(code).find(b"\xbf", pos + 1)


def main():
    out = dosbox.compile_all("7.0", {"VL": VARLESS, "WV": WITHVARS,
                               "AB": ABSOLUTE, "AS_": ABSCREEN,
                               "OT": OWNTEXT})
    for name, tpu_bytes in sorted(out.items()):
        dump(name, tpu_bytes)


if __name__ == "__main__":
    main()
