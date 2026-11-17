"""Probe TPC zero-store codegen (DIGIWARR 0176 C7-imm0 diffs).

Finding: no single-word zero spells C7 on either toolchain.
Word zeros (global, frame local, {$G+} or not, record
field, Word-cast half, LongInt whole, small set) all take
`xor; mov`; only LongInt-const HALVES spell C7-imm0
(`L := 65536`/`L := 256`). Byte zeros spell C6-imm0, so
byte const arms keep accepting 0. A lone C7-imm0 word
store is therefore hand asm (the game sites sit in
VGA segment-twiddling BASM) and must stay bytes.

Cases: LZLONG/LZSET/LZG (long/set/G+ zeros), LZGLOB
(global word/byte plus local byte zeros), LZLONG2
(LongInt consts with a zero half), LZPRES (Word-cast
zero/nonzero), LZREC (record field zero/nonzero).

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/longzero_probe.py
"""
import sys
sys.path.insert(0, "tests")
import emu
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

CASES = {
    "LZLONG": ("program LZLONG;\n"
               "procedure P;\nvar L: LongInt;\nbegin\n"
               "  L := 0;\nend;\nbegin\n  P;\nend.\n"),
    "LZSET": ("program LZSET;\n"
              "procedure P;\nvar S: set of 0..15;\nbegin\n"
              "  S := [];\nend;\nbegin\n  P;\nend.\n"),
    "LZG": ("program LZG;\n{$G+}\n"
            "procedure P;\nvar W: Word;\nbegin\n"
            "  W := 0;\nend;\nbegin\n  P;\nend.\n"),
    "LZGLOB": ("program LZGLOB;\n"
               "var G: Word;\nvar B: Byte;\n"
               "procedure P;\nvar L: Byte;\nbegin\n"
               "  G := 0;\n"
               "  B := 0;\n"
               "  L := 0;\nend;\nbegin\n  P;\nend.\n"),
    "LZLONG2": ("program LZLONG2;\n"
               "var L: LongInt;\nbegin\n"
               "  L := 65536;\n"
               "  L := 256;\n"
               "  L := 100000;\nend.\n"),
    "LZPRES": ("program LZPRES;\n"
              "var L: LongInt;\nbegin\n"
              "  Word(L) := 0;\n"
              "  Word(L) := 5;\nend.\n"),
    "LZREC": ("program LZREC;\n"
             "type R = record F: Word; end;\n"
             "var V: R;\nbegin\n"
             "  V.F := 0;\n"
             "  V.F := 5;\nend.\n"),
}

if __name__ == "__main__":
    for version in ("7.01", "7.0"):
        out = emu.compile_all(version, CASES)
        for name in CASES:
            print("=" * 10, version, name)
            if name + ".EXE" not in out:
                print("FAILED", out.get(name + ".LOG", b"")[-300:].decode("latin1"))
                continue
            mz = parse_mz(out[name + ".EXE"])
            lo, hi = main_segment(mz)
            for i in disassemble(bytes(mz.image[lo:hi]), 0, set()):
                print("  %04X %-22s %s" % (i.addr, i.raw.hex(" "), i.text))
