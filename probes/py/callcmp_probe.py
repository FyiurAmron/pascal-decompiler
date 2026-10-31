"""Call-result operands to string compares (game 0D57:P4468).

Superseded by probes/py/callres_probe.py: its "dead end" verdict
below was refuted on the probe's own axis (program, far F,
`if S = F(X)`, 7.0 emits the bare thread; the detector here
requires an lcall/lcall adjacency the game shape never has).

Context: 0D57:P4468 compares a frame temp against a string
function's result with the result pointer left on the stack
(`lea; lea; push A0; push cs; call P6912; call str_eq`), no
temp assignback. Hypothesis: some source form threads the
result into the compare. Battery: every reasonable form - `if
S = F(X)`, reversed, in a while condition, in an until, as a
call argument, nested calls. Falsification: TPC assigns every
call result into a frame temp before comparing (K1/K2/K3/K5/K7
all show the temp assignback; K4 does not even parse and K6
shows the call result is only ever an assignback source). No
Pascal source form produces the game shape, so the two P4468
sites stay raw BASM. Compiled with 7.0.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.mz import main_segment, parse_mz

FUN = ("function F(X: Word): string; far;\n"
       "begin\n"
       "  F := 'q';\n"
       "end;\n")

CASES = {
    # K1: if S = F(X) then
    "K1": ("program K1;\n" + FUN +
           "procedure P(X: Word); far;\n"
           "var S: string;\n"
           "begin\n"
           "  S := 'a';\n"
           "  if S = F(X) then S := 'b';\n"
           "end;\n"
           "begin\n"
           "  P(3);\n"
           "end.\n"),
    # K2: reversed: if F(X) = S then
    "K2": ("program K2;\n" + FUN +
           "procedure P(X: Word); far;\n"
           "var S: string;\n"
           "begin\n"
           "  S := 'a';\n"
           "  if F(X) = S then S := 'b';\n"
           "end;\n"
           "begin\n"
           "  P(3);\n"
           "end.\n"),
    # K7: while F(X) = S do
    "K7": ("program K7;\n" + FUN +
           "procedure P(X: Word); far;\n"
           "var S: string;\n"
           "begin\n"
           "  S := 'a';\n"
           "  while F(X) = S do S := 'b';\n"
           "end;\n"
           "begin\n"
           "  P(3);\n"
           "end.\n"),
    # K9: nested call as argument: W := F(G(1))
    "K9": ("program K9;\n"
           "function G(X: Word): string; far;\n"
           "begin\n"
           "  G := 'g';\n"
           "end;\n"
           "function F(A: string): Word; far;\n"
           "begin\n"
           "  F := Length(A);\n"
           "end;\n"
           "procedure P; far;\n"
           "var W: Word;\n"
           "begin\n"
           "  W := F(G(1));\n"
           "end;\n"
           "begin\n"
           "  P;\n"
           "end.\n"),
}


def has_bare_thread(exe):
    """True if a call result feeds str_eq with no temp assignback."""
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    ins = disassemble(bytes(mz.image[lo:hi]), 0, set())
    for n, insn in enumerate(ins):
        if insn.mnemonic == "lcall" and insn.far_call is not None \
                and n + 1 < len(ins) and ins[n + 1].mnemonic == "lcall" \
                and ins[n + 1].far_call is not None:
            first = ins[n - 1] if n > 0 else None
            # A near call directly followed by the equality
            # helper with no intervening temp arm is the game
            # thread; a temp assignback (lea/push/maxlen/call
            # bounded-copy) between them is TPC's form.
            if first is not None and first.mnemonic == "call":
                window = ins[max(0, n - 8):n]
                if not any(i.mnemonic == "lea" and b"\x00\xff" in i.raw
                           or i.raw[:1] == b"\xb8" for i in window):
                    return True
    return False


def main():
    out = dosbox.compile_all("7.0", CASES, timeout=600)
    for name in CASES:
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1", "replace")
            print("COMPILE-FAIL", name,
                  [line.strip() for line in log.splitlines()
                   if "Error" in line][:2])
            raise SystemExit(1)
    # Every form assigns the call result into a temp first;
    # none threads it into the compare.
    for name in CASES:
        assert not has_bare_thread(out[name + ".EXE"]), name
    print("CALLCMP-OK (no source form threads a call result into str_eq)")


if __name__ == "__main__":
    main()
