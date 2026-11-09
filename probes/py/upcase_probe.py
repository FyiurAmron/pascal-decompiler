"""Probe 7.0: the source spelling of `mov al, [c] ; push ax ; call UpCase ; mov [c], al`.

Context: OTCHLAN holds 16 raw `call TPDR1BAE + 12CAh` sites (System
block 44, UpCase) on string characters: globals `[0D39h]` (the first
char of the string at 0D38h) and frame locals (`[bp-407h]`, the first
char of a local string at bp-408h). They must become Pascal statements
for the extracted System to stop linking (probes/py/sysname_probe.py:
source cannot name a System helper). Cases:
  UC1  S[1] := UpCase(S[1]);    (global string)
  UC2  L[1] := UpCase(L[1]);    (local string)
  UC3  C := UpCase(C);          (global Char)
  UC4  B := Byte(UpCase(Char(B)));  (global Byte)
  UC5  I := ShortInt(UpCase(Char(I)));  (global ShortInt)
  UC6  S[B] := UpCase(S[B]);    (variable global-byte index)
  UC7  S[i] := UpCase(S[i]);    (variable local-byte index)
For each build prints the main/procedure instructions around the call.
Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/upcase_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

CASES = {
    "UC1": ("", "S[1] := UpCase(S[1]);"),
    "UC2": ("var L: string;\n", "L := 'a';\n  L[1] := UpCase(L[1]);"),
    "UC3": ("", "C := UpCase(C);"),
    "UC4": ("", "B := Byte(UpCase(Char(B)));"),
    "UC5": ("", "I := ShortInt(UpCase(Char(I)));"),
    "UC6": ("", "B := 1;\n  S[B] := UpCase(S[B]);"),
    "UC7": ("var i: Byte;\n", "i := 1;\n  S[i] := UpCase(S[i]);"),
}

TEMPLATE = """program %s;
var S: string; C: Char; B: Byte; I: ShortInt;
procedure P;
%sbegin
  %s
end;
begin
  P;
end.
"""

if __name__ == "__main__":
    srcs = {n: TEMPLATE % (n, decl, body)
            for n, (decl, body) in CASES.items()}
    out = dosbox.compile_all("7.0", srcs)
    for name in CASES:
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1").strip()
            print(name, "FAILED:", [l for l in log.splitlines()
                                   if "rror" in l][:1])
            continue
        mz = parse_mz(out[name + ".EXE"])
        lo, hi = main_segment(mz)
        seg = bytes(mz.image[lo:hi])
        frame = seg.find(b"\x55\x89\xe5")
        end = seg.find(b"\x5d\xc3", frame) + 2
        print(name)
        for i in disassemble(seg[frame:end], frame, set()):
            print("    %04X %-20s %s" % (i.addr, i.raw.hex(" "), i.text))
