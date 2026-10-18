"""Probe 7.01 Read/Eof/LongInt codegen (unknown-helper step 1).

P8 (read_probe2, 7.0 build) routes every numeric `Read(f, x)`
through the 06C6 string arm, but BOMBKI (7.01 link) reads numbers
through 072D with the identical skeleton (file setup, arm call,
word/byte store, closer-or-terminator, IOResult). RD701 repeats
the full matrix under 7.01 to find which construct owns 072D:
Byte/Word/Integer/LongInt/ShortInt/Real/Char reads, both
closer-terminated (Read) and terminator-terminated (ReadLn)
forms, plus Close/Eof/Eoln/SeekEof (03BE candidacy: file setup,
call, IOResult, no store) and LongInt mul/div/scaled-Random
expressions (07BD/07FA candidacy: dx:ax operand protocol).
The linked helpers' bodies identify the fingerprints; the call
sites give the recognizer shapes.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/rd701_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.mapfile import parse_map
from tpdecomp.disasm import disassemble

RD701 = """program RD701;
var
  f: Text;
  b: Byte;
  w: Word;
  i: Integer;
  l: LongInt;
  s: ShortInt;
  r: Real;
  c: Char;
begin
  Assign(f, 'A');
  Reset(f);
  Read(f, b);
  Read(f, w);
  Read(f, i);
  Read(f, l);
  Read(f, s);
  Read(f, r);
  Read(f, c);
  ReadLn(f, i);
  ReadLn(f, b);
  Close(f);
  if Eof(f) then w := 1;
  if Eoln(f) then w := 2;
  if SeekEof(f) then w := 3;
  l := i * l;
  l := l div i;
end.
"""

if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"RD701": RD701})
    if "RD701.EXE" not in out:
        print("FAILED", out.get("RD701.LOG", b"").decode("latin1"))
        raise SystemExit(1)
    data = out["RD701.EXE"]
    mz = parse_mz(data)
    from tpdecomp.helpers import shape_offsets
    from tpdecomp.mz import main_segment
    bounds = dict(mz.relocation_segment_ranges())
    sys_seg = max(
        bounds,
        key=lambda s: len(shape_offsets(bytes(mz.image[s * 16:bounds[s] * 16]))))
    print("system seg:", hex(sys_seg))
    code = bytes(mz.image[sys_seg * 16:sys_seg * 16 + 0x1000])
    print("System code head:", code[:64].hex(" "))
    lo, hi = main_segment(mz)
    main = bytes(mz.image[lo:hi])
    for i in disassemble(main, lo - mz.cs * 16, set()):
        print("  %04X %-22s %s" % (i.addr, i.raw.hex(" "), i.text))
