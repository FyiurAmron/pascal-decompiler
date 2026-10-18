"""Probe 7.01 relational idiom lowerings outside plain numeric ifs.

ORREL compiles `if (A > 10) or (B > 20) then`: TPC threads a
relational `or` like the equality chains (probes JEOR/JEOR3) -
taken-jump-to-body per rung (`ja BODY`) with a final
skip-to-join (`jbe JOIN`) and no trailing jump.

LENREL compiles Length() equality and unsigned relationals:
`Length(S) > 3` skips with jbe, `<= 3` with ja, `= 3` with jne -
the same unsigned jumps as a Word compare.

BYTEREL compiles Byte equality and unsigned relationals:
`B > 5` skips with jbe, `B <= 5` with ja, `B = 5` with jne -
plain Byte rendering, never a ShortInt cast (casts only spell
the signed rows, probes BYTECAST/RPT).

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/condidiom_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

CANDS = {
    "ORREL": """program ORREL;
var A, B: Word;
begin
  if (A > 10) or (B > 20) then WriteLn('x');
end.
""",
    "LENREL": """program LENREL;
var S: string;
begin
  if Length(S) > 3 then WriteLn('a');
  if Length(S) <= 3 then WriteLn('b');
  if Length(S) = 3 then WriteLn('c');
end.
""",
    "BYTEREL": """program BYTEREL;
var B: Byte;
begin
  if B > 5 then WriteLn('a');
  if B <= 5 then WriteLn('b');
  if B = 5 then WriteLn('c');
end.
""",
}

if __name__ == "__main__":
    out = dosbox.compile_all("7.01", CANDS)
    for name in CANDS:
        print("=" * 20, name)
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1")
            print("COMPILE-FAIL", [l for l in log.splitlines()
                                   if "rror" in l][:2])
            continue
        mz = parse_mz(out[name + ".EXE"])
        lo, hi = main_segment(mz)
        for i in disassemble(bytes(mz.image[lo:hi]), 0, set()):
            if i.mnemonic in ("cmp", "je", "jne", "jbe", "ja",
                              "jb", "jae", "jg", "jge", "jl", "jle",
                              "jmp"):
                print("  %04X %-14s %s"
                      % (i.addr, i.raw.hex(" "), i.text))
