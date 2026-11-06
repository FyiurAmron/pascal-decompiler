"""TPC-asm spelling battery for the PRINTER.TPU round trip.

PRINTER's init is hand-style asm (framed, IOCTL, far calls to System
entries 69/71). The round trip needs TPC-accepted spellings that
reproduce each byte: `mov di` offset immediates, `mov bx` memrefs,
`db` literals, and far calls to another unit. The ASSIGN/REWRITE
cases test whether TPC's own intrinsic codegen matches PRINTER's
push sequences (hand-asm vs TPC-codegen question).

Run: python3 probes/py/printer_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.tpu import parse_tpu

OFFIMM = """unit OI;
interface
var Lst: Text;
implementation
procedure P; assembler;
asm
  mov di, offset Lst
end;
begin
end.
"""

MEMREF = """unit MR;
interface
var Lst: Text;
implementation
procedure P; assembler;
asm
  mov bx, word ptr [Lst]
end;
begin
end.
"""

DBLIT = """unit DB;
interface
implementation
procedure P; assembler;
asm
  db 04h,'L','P','T','1'
end;
begin
end.
"""

FARCALL = """unit FC;
interface
implementation
procedure P; assembler;
asm
  call Randomize
end;
begin
end.
"""

FARCALL_QUAL = """unit FQ;
interface
implementation
procedure P; assembler;
asm
  call System.Randomize
end;
begin
end.
"""

FARCALL_FARPTR = """unit FF;
interface
implementation
procedure P; assembler;
asm
  call far ptr Randomize
end;
begin
end.
"""

ASSIGN = """unit AS;
interface
var Lst: Text;
implementation
begin
  Assign(Lst, 'LPT1');
end.
"""

REWRITE = """unit RW;
interface
var Lst: Text;
implementation
begin
  Rewrite(Lst);
end.
"""

NOCHECK = """unit NC;
interface
var Lst: Text;
implementation
begin {$I-}
  Assign(Lst, 'LPT1');
  Rewrite(Lst);
end.
"""

NOSTACK = """unit NS;
{$S-}{$I-}
interface
var Lst: Text;
implementation
begin
  Assign(Lst, 'LPT1');
  Rewrite(Lst);
end.
"""

SAMEDIR = """unit SD;
interface
implementation
procedure Q; begin end;
procedure P; assembler;
asm
  call Q
end;
begin
end.
"""

PASCALEXT = """unit PE;
interface
implementation
procedure P;
begin
  Randomize;
end;
begin
end.
"""


def tpu(version, name, src):
    out = dosbox.compile_all(version, {name: src})
    assert name + ".TPU" in out, (version, out.get(name + ".LOG", b"")[:300])
    return parse_tpu(out[name + ".TPU"])


def show(t, block=0):
    b = t.blocks[block]
    return b.code.hex(" "), [(r.offset, r.ref, r.target, r.unit_num,
                               r.rblock, r.roffset) for r in b.relocs]


if __name__ == "__main__":
    versions = [v for v in ("7.01", "7.0")
                if dosbox.compiler_dir(v) is not None]
    assert versions, "no toolchain installed"
    for version in versions:
        code, rel = show(tpu(version, "OI", OFFIMM))
        print(version, "OFFIMM:", code, rel)
        assert code.startswith("bf"), code
        assert any(r[:3] == (1, "offset", "var") for r in rel), rel
        code, rel = show(tpu(version, "MR", MEMREF))
        print(version, "MEMREF:", code, rel)
        assert code.startswith("8b 1e"), code
        assert any(r[:3] == (2, "offset", "var") for r in rel), rel
        code, _ = show(tpu(version, "DB", DBLIT))
        print(version, "DBLIT:", code)
        assert code.startswith("04 4c 50 54 31"), code
        for nm, src in (("FC", FARCALL), ("FF", FARCALL_FARPTR),
                          ("FQ", FARCALL_QUAL)):
            try:
                code, rel = show(tpu(version, nm, src))
            except AssertionError as err:
                print(version, nm, "REJECTED:", err.args[0][1][:120])
            else:
                print(version, nm, ":", code, rel)
        code, rel = show(tpu(version, "AS", ASSIGN))
        print(version, "ASSIGN:", code, rel)
        code, rel = show(tpu(version, "RW", REWRITE))
        print(version, "REWRITE:", code, rel)
        code, rel = show(tpu(version, "NC", NOCHECK))
        print(version, "NOCHECK:", code, rel)
        code, rel = show(tpu(version, "NS", NOSTACK))
        print(version, "NOSTACK:", code, rel)
        code, rel = show(tpu(version, "SD", SAMEDIR))
        print(version, "SAMEDIR:", code, rel)
        code, rel = show(tpu(version, "PE", PASCALEXT))
        print(version, "PASCALEXT:", code, rel)
    print("PRINTER-PROBE-OK")
