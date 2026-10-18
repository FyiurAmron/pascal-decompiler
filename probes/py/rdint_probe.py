"""What TPC 7.01 emits for Read/ReadLn(Input, intvar): shape + length check."""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
from tpdecomp.helpers import shape_offsets

SRC = """program RDINT;
var
  i: Integer;
  l: LongInt;
begin
  ReadLn(Input, i);
  Read(Input, i);
  ReadLn(Input, l);
end.
"""
if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"RDINT": SRC})
    if "RDINT.EXE" not in out:
        print("FAILED", out.get("RDINT.LOG", b"").decode("latin1"))
        raise SystemExit(1)
    mz = parse_mz(out["RDINT.EXE"])
    bounds = dict(mz.relocation_segment_ranges())
    best, bestn = None, 0
    for s, e in bounds.items():
        n = len(shape_offsets(bytes(mz.image[s*16:e*16])))
        if n > bestn: best, bestn = s, n
    print("system seg:", hex(best))
    code = bytes(mz.image[best*16:bounds[best]*16])
    print("fingerprints:", sorted(s.name for s in shape_offsets(code).values()))
    lo, hi = main_segment(mz)
    main = bytes(mz.image[lo:hi])
    for i in disassemble(main, 0, set()):
        print("  %04X %-24s %s" % (i.addr, i.raw.hex(" "), i.text))
