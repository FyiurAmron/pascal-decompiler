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
findings cover the assembler only. T3 adds string
literals around T2 and asserts the const TABLE still
pools at ds:2 ahead of them, which the main-const
layout relies on.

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

T3 = T2.replace("""begin
  S0 := 'a';""", """begin
  WriteLn('first-literal');
  S0 := 'a';""").replace("""  P(S0, S1, S2, W0, W1, W2);
end.""", """  P(S0, S1, S2, W0, W1, W2);
  WriteLn('last-literal');
end.""")

CANDS = {"T1": T1, "T2": T2, "T3": T3}

GAME_SITE = ("8d be 00 ff 16 57 8a 86 ff fc 30 e4 8b f8 d1 e7 "
             "81 c7 00 00 1e 57").replace(" ", "")

ALPHA = bytes([1, 0x61, 1, 0x62, 1, 0x63])


def layout(exe):
    """(code image, data image) for the main segment."""
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    cpar = struct.unpack("<H", exe[8:10])[0]
    img0 = cpar * 16
    t = mz.reloc_targets()
    ds_para = max(t)
    base = img0 + ds_para * 16
    size = (mz.ss - ds_para) * 16
    data = exe[base:base + min(size, len(exe) - base)]
    return seg, data


def dump(exe, tag):
    seg, data = layout(exe)
    print("=" * 20, tag, "main size", len(seg))
    for ins in disassemble(seg, 0, set()):
        print("  %04X %-24s %s" % (ins.addr, ins.raw.hex(" "),
                                   ins.text))
    print("  ds head:", data[:64].hex(" "))


def check(name, exe):
    """Assert the pinned placement and site bytes, print them."""
    seg, data = layout(exe)
    at = data.find(ALPHA)
    site = GAME_SITE in seg.hex()
    print("%s: alphabet at ds:%04X ds0=%s site=%s" % (
        name, at, data[:2].hex(" "), site))
    if name.split("/")[1].startswith("T1"):
        assert at == 4, "T1 alphabet at %d, want 4" % at
        assert not site, "T1 carries the game site bytes"
        return
    assert at == 2, "%s alphabet at %d, want ds:2" % (name, at)
    assert data[:2] == b"\x00\x00", "%s ds:0 is %s" % (
        name, data[:2].hex(" "))
    assert site, "%s lacks the game site bytes" % name


if __name__ == "__main__":
    args = sys.argv[1:]
    full = "--dump" in args
    only = next((a for a in args if not a.startswith("--")), None)
    failed = False
    for ver in ("7.01", "7.0"):
        names = [n for n in CANDS if only is None or n == only]
        out = dosbox.compile_all(ver, {n: CANDS[n] for n in names})
        for name in names:
            tag = ver + "/" + name
            if name + ".EXE" not in out:
                log = out.get(name + ".LOG", b"").decode("latin1")
                print("=" * 20, tag, "COMPILE-FAIL",
                      [l for l in log.splitlines() if "rror" in l][:3])
                failed = True
                continue
            if full:
                dump(out[name + ".EXE"], tag)
            try:
                check(tag, out[name + ".EXE"])
            except AssertionError as err:
                print(tag, "MISMATCH:", err)
                if not full:
                    dump(out[name + ".EXE"], tag)
                failed = True
    print("STRDSTABLE-PROBE-FAILED" if failed else "STRDSTABLE-PROBE-OK")
