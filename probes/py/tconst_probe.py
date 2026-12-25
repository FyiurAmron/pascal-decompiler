"""Typed constants of a program and indexed byte arrays.

Hypotheses (TP 7.0 and 7.01, default options):
- DROP/NOREF: test whether TPC drops individual unused constants or
  their whole section. DROP keeps both A and B, NOREF drops both.
- KEEP: an assembler operand that names the constant keeps it.
- ALIGN: typed constants are word aligned like variables; after a Byte,
  a Word starts at the next even offset.
- STR: `string[5] = 'abc'` stores the length, the characters and zeros up
  to the declared size.
- ORDER: the constants of the program come first, in declaration order,
  before the initialized data of System.
- CHARIX/BYTEIX: `E[C] := Ord(C) - 97` over `array['a'..'z'] of Byte`
  with a Char counter compiles like `E[C] := C - 97` over
  `array[97..122] of Byte` with a Byte counter: the lower bound folds
  into the displacement. RANGE adds both range and overflow checks.
- UPD/UPR: the UpCase store repeats the index load, including the
  range check with R+; CL saves the result across that check.

Run: TMPDIR=$PWD/build/tmp TPDECOMP_EMU=dosbox python3 probes/py/tconst_probe.py
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

import emu
from tpdecomp.disasm import disassemble
from tpdecomp.mz import main_segment, parse_mz

CASES = {
    "DROP": "program T; const A: Word = 1; B: Word = 2; var X: Word;\nbegin X := B end.\n",
    "KEEP": "program T; const A: Word = 1; B: Word = 2; var X: Word;\nbegin asm mov ax, word ptr A end; X := B end.\n",
    "ALIGN": "program T; const A: Byte = 1; B: Word = 2; var X: Word;\nbegin X := A + B end.\n",
    "STR": "program T; const N: string[5] = 'abc'; K: Word = 7; var S: string;\nbegin S := N; Inc(K) end.\n",
    "ORDER": "program T; const K: Word = 7; N: string[5] = 'abc';\nbegin Inc(K); WriteLn(N) end.\n",
    "CHARIX": "program T; var E: array['a'..'z'] of Byte; C: Char;\n"
              "begin for C := 'a' to 'z' do E[C] := Ord(C) - 97 end.\n",
    "BYTEIX": "program T; var E: array[97..122] of Byte; C: Byte;\n"
              "begin for C := 97 to 122 do E[C] := C - 97 end.\n",
    "NOREF": "program T; const A: Word = 1; B: string[5] = 'abc'; var X: Word;\nbegin X := 5 end.\n",
    "RANGE": "program T; var E: array[97..122] of Byte; C: Byte;\n"
             "begin for C := 97 to 122 do begin {$R+,Q+} E[C] := C - 97; {$R-,Q-} end end.\n",
    "UPR": "program T; function U(S: string): string; var I: Integer;\n"
           "begin for I := 1 to Length(S) do begin {$R+} S[I] := UpCase(S[I]); {$R-} end; U := S end;\n"
           "var Z: string; begin Z := U(Z) end.\n",
    "UPD": "program T; function U(S: string): string; var I: Integer;\n"
           "begin for I := 1 to Length(S) do S[I] := UpCase(S[I]); U := S end;\n"
           "var Z: string; begin Z := U(Z) end.\n",
}


def show(version, name, exe):
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    code = bytes(mz.image[lo:hi])
    data = max(mz.reloc_targets()) * 16
    print(f"== {version} {name} ds:0000 {bytes(mz.image[data:data + 24]).hex(' ')}")
    # Procedures start with `push bp`; the bytes before the first one, and
    # between them, are the pool of literals and range bounds.
    starts = [at for at in range(len(code) - 2) if code[at:at + 3] == b"\x55\x89\xe5"]
    first = starts[0] if starts else mz.ip
    print(f"  pool {code[:first].hex(' ')}")
    for insn in disassemble(code[first:], first, set()):
        if insn.raw == b"\x00\x00":
            break
        print(f"  {insn.addr:04X} {insn.raw.hex():14} {insn.text}")


def main():
    for version in ("7.0", "7.01"):
        outputs = emu.compile_all(version, CASES, timeout=100)
        for name in CASES:
            exe = outputs.get(name + ".EXE")
            if exe is None:
                print(version, name, outputs.get(name + ".LOG", b"").decode("latin1")[-200:])
                continue
            show(version, name, exe)


if __name__ == "__main__":
    main()
