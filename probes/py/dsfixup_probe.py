"""Probe 7.01: can a linked OBJ get a relocated data-segment word?

Hypothesis: an OMF segment-base fixup framed by an EXTDEF that names
a Pascal global (`W`) resolves to the program's data segment, so the
OBJ word in `mov dx, <ds> ; mov ds, dx` becomes a real relocation
pointing at the data segment instead of a stale literal. A bare
literal (no fixup) is the control. Cases:
  PROG   OBJ linked from the program, EXTDEF names a program global
  UNIT   OBJ linked from a unit, EXTDEF names an interface global of
         another unit
  PLAIN  control: same OBJ, word left literal
  CONST  like UNIT, but the owner unit holds a typed constant
         (`const W: Word = 5`) instead of a var and has no code,
         like the bundle's TPDLOW leaf
  NOUSES like UNIT, but the OBJ's unit does not `uses` the unit that
         owns the global (the program lists the owner after it), to
         see whether the linker needs a uses edge for the EXTDEF
  INPUT  like NOUSES, but the EXTDEF names System's Input (always
         linked, always data-resident, implicitly used): the
         no-low-unit fallback for linked-OBJ ds loads
  LOW-INPUT compares the actual EXEs with TPDLOW present when the OBJ
         names TPDLOW.Low or System.Input, on both TP 7.0 and 7.01.
For each build prints whether the word at +1 is a relocation site and
which paragraph it holds, next to the image's data segment (the
highest relocation target other than this site).
Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/dsfixup_probe.py
"""
import sys
sys.path.insert(0, "tests")
import emu
from tpdecomp.omf import make_binary_object
from tpdecomp.mz import parse_mz

CODE = bytes([0xBA, 0xDD, 0x1C, 0x8E, 0xDA, 0xCB])

PROG = """program DSP;
{$F+}
var W: Word;
procedure Ld; external;
{$L LD.OBJ}
begin
  W := 1;
  Ld;
end.
"""

UNIT_A = """unit DSA;
interface
var W: Word;
implementation
begin
  W := 0;
end.
"""

UNIT_B = """unit DSB;
interface
procedure Ld;
implementation
uses DSA;
{$F+}
procedure Ld; external;
{$L LD.OBJ}
end.
"""

UNIT_B2 = """unit DSB;
interface
procedure Ld;
implementation
{$F+}
procedure Ld; external;
{$L LD.OBJ}
end.
"""

UNIT_MAIN2 = """program DSN;
uses DSB, DSA;
begin
  W := 1;
  Ld;
end.
"""

UNIT_MAIN = """program DSU;
uses DSA, DSB;
begin
  W := 1;
  Ld;
end.
"""

UNIT_MAIN3 = """program DSI;
uses DSB;
begin
  Ld;
end.
"""


def report(label, out, main):
    key = main + ".EXE"
    if key not in out:
        log = out.get(main + ".LOG", b"").decode("latin1").strip().splitlines()
        print(label, "FAILED:", log[-3:])
        return
    mz = parse_mz(out[key])
    img = bytes(mz.image)
    sites = {h * 16 + o for h, o in mz.relocs}
    at = img.find(bytes([0xBA]) + b"\xDD\x1C\x8E\xDA")
    word_at = None
    if at < 0:
        for i in range(len(img) - 5):
            if img[i] == 0xBA and img[i + 3:i + 5] == b"\x8E\xDA" \
                    and img[i + 5] == 0xCB:
                at = i
                break
    if at < 0:
        print(label, "OBJ code not found in image")
        return
    word_at = at + 1
    value = int.from_bytes(img[word_at:word_at + 2], "little")
    data_seg = max(t for t in mz.reloc_targets())
    print("%-6s word=%04X reloc_site=%s  data segment (max target)=%04X"
          % (label, value, word_at in sites, data_seg))


def compare_low_carriers():
    low = "unit TPDLOW;\ninterface\nconst Low: Word = 5;\nimplementation\nend.\n"
    main = "program DSP;\nuses TPDLOW, DSB;\nbegin\n  if Low <> 5 then Halt(1);\n  Ld;\nend.\n"
    for version in ("7.0", "7.01"):
        results = []
        for carrier, holder in (
            ("Low", UNIT_B.replace("uses DSA;", "uses TPDLOW;")),
            ("Input", UNIT_B2),
        ):
            obj = make_binary_object(CODE, "Ld", segment_relocations={1: carrier})
            out = emu.compile_make(
                version, {"DSP": main, "TPDLOW": low, "DSB": holder},
                "DSP", objects={"LD.OBJ": obj}, timeout=30,
            )
            assert "DSP.EXE" in out, out.get("DSP.LOG")
            raw = out["DSP.EXE"]
            mz = parse_mz(raw)
            sites = {para * 16 + offset for para, offset in mz.relocs}
            words = [
                int.from_bytes(mz.image[site:site + 2], "little")
                for site in sites
                if mz.image[site - 1:site] == b"\xba"
                and mz.image[site + 2:site + 5] == b"\x8e\xda\xcb"
            ]
            assert words == [max(mz.reloc_targets())], (version, carrier, words)
            results.append(raw)
        assert results[0] == results[1], version
        print(f"{version} LOW-INPUT: same EXE with TPDLOW linked")


if __name__ == "__main__":
    for label, name, fix in (("PROG", "W", True), ("PLAIN", None, False)):
        obj = make_binary_object(CODE, "Ld", segment_relocations=(
            {1: name} if fix else None))
        out = emu.compile_make("7.01", {"DSP": PROG}, "DSP",
                                  objects={"LD.OBJ": obj})
        report(label, out, "DSP")
    obj = make_binary_object(CODE, "Ld", segment_relocations={1: "W"})
    out = emu.compile_make(
        "7.01", {"DSA": UNIT_A, "DSB": UNIT_B, "DSU": UNIT_MAIN}, "DSU",
        objects={"LD.OBJ": obj})
    report("UNIT", out, "DSU")
    out = emu.compile_make(
        "7.01", {"DSA": UNIT_A, "DSB": UNIT_B2, "DSN": UNIT_MAIN2}, "DSN",
        objects={"LD.OBJ": obj})
    report("NOUSES", out, "DSN")
    ucst = UNIT_A.replace("var W: Word;", "const W: Word = 5;").replace(
        "begin\n  W := 0;\nend.", "end.")
    main_c = UNIT_MAIN.replace("  W := 1;\n", "")
    out = emu.compile_make(
        "7.01", {"DSA": ucst, "DSB": UNIT_B, "DSU": main_c}, "DSU",
        objects={"LD.OBJ": obj})
    report("CONST", out, "DSU")
    obj_in = make_binary_object(CODE, "Ld",
                                segment_relocations={1: "Input"})
    out = emu.compile_make(
        "7.01", {"DSB": UNIT_B2, "DSI": UNIT_MAIN3}, "DSI",
        objects={"LD.OBJ": obj_in})
    report("INPUT", out, "DSI")
    compare_low_carriers()
