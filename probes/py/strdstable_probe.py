"""As-written probe for docs/visions/vision_streqdstable.md.

Compiles the vision (ds string[1] table indexed by a byte
counter in a 1..23 for-to loop, two str_eq sites, Val tail)
under 7.01 and 7.0, then dumps the P body plus the TABLE
data placement for each. Compares the index addressing
(`mov di, ax` direction, `add di, base` form), the loop
skeleton, and the Val tail against the game bytes.

Outcome: T1 (array[0..23]) reproduces the body except
the table addend (`add di, 2`, table at ds:2 behind the
ds:0 word). T2 (array[1..23]) reproduces the site bytes
(`8B F8; D1 E7; 81 C7 0000`, game site present) plus
the ds:0..47 image (`00 00` + 23 letters) under both
7.01 and 7.0. The compiler emits the 8B direction and
the unshortened 81 form directly; the dualmov/imm16form
findings cover the assembler only.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests
     python3 probes/py/strdstable_probe.py
"""
import struct
import sys
sys.path.insert(0, "tests")
from tpdecomp import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

T1 = """program T1;

const
  TABLE: array[0..23] of string[1] = (
    '', 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j',
    'k', 'l', 'm', 'n', 'o', 'p', 'r', 's', 't', 'u', 'w',
    'y', 'z');

procedure P(A0, A1, A2: string; var A3, A4, A5: Word);
var
  I: Byte;
  Code: Word;
begin
  for I := 1 to 23 do
  begin
    if A0 = TABLE[I] then
      A3 := I;
    if A1 = TABLE[I] then
      A4 := I;
  end;
  Val(A2, A5, Code);
end;

var
  S0, S1, S2: string;
  W0, W1, W2: Word;

begin
  S0 := 'a';
  S1 := 'b';
  S2 := '12';
  P(S0, S1, S2, W0, W1, W2);
end.
"""

T2 = T1.replace("array[0..23] of string[1] = (\n    '', ",
                      "array[1..23] of string[1] = (")

CANDS = {"T1": T1, "T2": T2}

GAME_SITE = ("8d be 00 ff 16 57 8a 86 ff fc 30 e4 8b f8 d1 e7 "
             "81 c7 00 00 1e 57").replace(" ", "")


def dump(exe, tag):
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    print("=" * 20, tag, "main size", len(seg))
    for ins in disassemble(seg, 0, set()):
        print("  %04X %-24s %s" % (ins.addr, ins.raw.hex(" "),
                                   ins.text))
    cpar = struct.unpack("<H", exe[8:10])[0]
    img0 = cpar * 16
    t = mz.reloc_targets()
    ds_para = max(t)
    base = img0 + ds_para * 16
    size = (mz.ss - ds_para) * 16
    print("  ss=%04X ds_para=%04X data fileoff=%X size=%X" %
          (mz.ss, ds_para, base, size))
    data = exe[base:base + min(size, len(exe) - base)]
    alpha = bytes([1, 0x61, 1, 0x62, 1, 0x63])
    at = data.find(alpha)
    print("  alphabet at ds:%04X" % at if at >= 0 else "  no alphabet")
    print("  ds head:", data[:64].hex(" "))
    flat = seg.hex()
    print("  game site bytes present:", GAME_SITE in flat)


if __name__ == "__main__":
    only = sys.argv[1] if len(sys.argv) > 1 else None
    for ver in ("7.01", "7.0"):
        names = [n for n in CANDS if only is None or n == only]
        out = dosbox.compile_all(ver, {n: CANDS[n] for n in names})
        for name in names:
            if name + ".EXE" not in out:
                log = out.get(name + ".LOG", b"").decode("latin1")
                print("=" * 20, ver, name, "COMPILE-FAIL",
                      [l for l in log.splitlines() if "rror" in l][:3])
                continue
            dump(out[name + ".EXE"], ver + "/" + name)
