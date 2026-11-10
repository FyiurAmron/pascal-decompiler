"""While-and search loop (vision_whileand.md) - parked, no
reproducing spelling found.

V1 is the vision as-written: unit, far P with (Byte, open
string x3) params, `K := 1; while (T[K]^.F0000 <> A2) and
(K <> 100) do Inc(K)` over a 0-based pointer table. TPC
lowers it test-first (C1 je-forward plus fall, C2 je-forward
plus fall, body, back-jump); the game shows body-first
entry-jump with C1 jne-forward plus jmp-exit. The matrix
covers W2 (polarity twin), V1B (trailing code), S1/S2
(single-cond), R1 (repeat-or twin: body-first, entryless),
G1-G5 (goto mixes: entry jump present, C1 threads je), N1
(sequential), N2 (compound body), N5 (nested in if), N6
(while-or), N7 (three rungs), N8 (nested whiles), BPLUS
($B+ materializes booleans), XORW (xor operator); V1/V1B
under 7.0 match 7.01. None of the 19 reproduces the game
shape, so the agent parked the item after finding no
source form to build on; the site stays BASM. The checks
below pin TPC's observed behavior for these spellings; a
spelling that reproduces the game bytes violates a check
and reopens the item.

Run: TMPDIR=build/tmp PYTHONPATH=. python3 probes/py/whileand_probe.py
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.tpu import parse_tpu

V1 = """unit V1;

interface

type
  PEntry = ^TEntry;
  TEntry = record
    F0000: string;
  end;

var
  T: array[0..100] of PEntry;

procedure P(A0: Byte; A1, A2: string; A3: string);

implementation

procedure P(A0: Byte; A1, A2: string; A3: string);
var
  K: Word;
begin
  K := 1;
  while (T[K]^.F0000 <> A2) and (K <> 100) do
    Inc(K);
end;

end.
"""

W2 = V1.replace("unit V1;", "unit W2;").replace(
    "while (T[K]^.F0000 <> A2) and (K <> 100) do",
    "while (T[K]^.F0000 = A2) and (K = 100) do")

V1B = V1.replace("unit V1;", "unit V1B;").replace(
    "  while (T[K]^.F0000 <> A2) and (K <> 100) do\n"
    "    Inc(K);\nend;",
    "  while (T[K]^.F0000 <> A2) and (K <> 100) do\n"
    "    Inc(K);\n  K := K + 1;\nend;")

CASES = {"V1": V1, "W2": W2}
BCASES = {"V1B": V1B, "V1": V1}

S1 = V1.replace("unit V1;", "unit S1;").replace(
    "while (T[K]^.F0000 <> A2) and (K <> 100) do",
    "while (K <> 100) do")
S2 = V1.replace("unit V1;", "unit S2;").replace(
    "while (T[K]^.F0000 <> A2) and (K <> 100) do",
    "while (T[K]^.F0000 <> A2) do")
R1 = V1.replace("unit V1;", "unit R1;").replace(
    "  K := 1;\n"
    "  while (T[K]^.F0000 <> A2) and (K <> 100) do\n"
    "    Inc(K);",
    "  K := 1;\n"
    "  repeat\n"
    "    Inc(K);\n"
    "  until (T[K]^.F0000 = A2) or (K = 100);")
G1 = V1.replace("unit V1;", "unit G1;").replace(
    "var\n  K: Word;\nbegin\n  K := 1;\n"
    "  while (T[K]^.F0000 <> A2) and (K <> 100) do\n"
    "    Inc(K);",
    "label Again, Test, Done;\n"
    "var\n  K: Word;\nbegin\n  K := 1;\n"
    "  goto Test;\n"
    "Again: Inc(K);\n"
    "Test: if (T[K]^.F0000 = A2) or (K = 100) then\n"
    "    goto Done\n"
    "  else\n"
    "    goto Again;\n"
    "Done:")

B2CASES = {"S1": S1, "S2": S2, "R1": R1, "G1": G1}

_LOOP = ("  while (T[K]^.F0000 <> A2) and (K <> 100) do\n"
         "    Inc(K);")
G2 = V1.replace("unit V1;", "unit G2;").replace(
    "var\n  K: Word;\nbegin\n  K := 1;\n" + _LOOP,
    "label Again, Test, Done;\n"
    "var\n  K: Word;\nbegin\n  K := 1;\n"
    "  goto Test;\n"
    "Again: Inc(K);\n"
    "Test: " + _LOOP.replace("    Inc(K);", "    goto Again;") + "\n"
    "Done:")
G3 = V1.replace("unit V1;", "unit G3;").replace(
    "var\n  K: Word;\nbegin\n  K := 1;\n" + _LOOP,
    "label Again, Test, Done;\n"
    "var\n  K: Word;\nbegin\n  K := 1;\n"
    "  goto Test;\n"
    "Again: Inc(K);\n"
    "Test: if (T[K]^.F0000 = A2) or (K = 100) then\n"
    "    goto Done;\n"
    "  goto Again;\n"
    "Done:")
N1 = V1.replace("unit V1;", "unit N1;").replace(
    _LOOP, _LOOP + "\n" + _LOOP)
N2 = V1.replace("unit V1;", "unit N2;").replace(
    _LOOP,
    "  while (T[K]^.F0000 <> A2) and (K <> 100) do begin\n"
    "    Inc(K);\n"
    "    Inc(K);\n"
    "  end;")
N5 = V1.replace("unit V1;", "unit N5;").replace(
    _LOOP,
    "  if A0 = 1 then\n" + _LOOP)
N6 = V1.replace("unit V1;", "unit N6;").replace(
    "while (T[K]^.F0000 <> A2) and (K <> 100) do",
    "while (T[K]^.F0000 = A2) or (K = 100) do")
N7 = V1.replace("unit V1;", "unit N7;").replace(
    "while (T[K]^.F0000 <> A2) and (K <> 100) do",
    "while (T[K]^.F0000 <> A2) and (K <> 100) and (K <> 50) do")

B3CASES = {"G2": G2, "G3": G3, "N1": N1, "N2": N2, "N5": N5,
           "N6": N6, "N7": N7}

G4 = V1.replace("unit V1;", "unit G4;").replace(
    "var\n  K: Word;\nbegin\n  K := 1;\n" + _LOOP,
    "label Again, Test, Test2, Done;\n"
    "var\n  K: Word;\nbegin\n  K := 1;\n"
    "  goto Test;\n"
    "Again: Inc(K);\n"
    "Test: if T[K]^.F0000 <> A2 then goto Test2;\n"
    "  goto Done;\n"
    "Test2: if K <> 100 then goto Again else goto Done;\n"
    "Done:")

B4CASES = {"G4": G4}

G5 = V1.replace("unit V1;", "unit G5;").replace(
    "var\n  K: Word;\nbegin\n  K := 1;\n" + _LOOP,
    "label Again, Test, Done;\n"
    "var\n  K: Word;\nbegin\n  K := 1;\n"
    "  goto Test;\n"
    "Again: Inc(K);\n"
    "Test: if (T[K]^.F0000 <> A2) and (K <> 100) then\n"
    "    goto Again\n"
    "  else\n"
    "    goto Done;\n"
    "Done:")
N8 = V1.replace("unit V1;", "unit N8;").replace(
    _LOOP,
    "  while (T[K]^.F0000 <> A2) and (K <> 100) do\n"
    "    while (K <> 50) do\n"
    "      Inc(K);")

B5CASES = {"G5": G5, "N8": N8}

BPLUS = V1.replace("unit V1;", "unit BPLUS;\n\n{$B+}")
XORW = V1.replace("unit V1;", "unit XORW;").replace(
    "while (T[K]^.F0000 <> A2) and (K <> 100) do",
    "while (T[K]^.F0000 <> A2) xor (K <> 100) do")

B6CASES = {"BPLUS": BPLUS, "XORW": XORW}

E1 = V1.replace("unit V1;", "unit E1;").replace(
    "var\n  K: Word;\nbegin\n  K := 1;\n" + _LOOP,
    "label Mid, Exit;\n"
    "var\n  K: Word;\nbegin\n  K := 1;\n"
    "  if T[K]^.F0000 = A2 then goto Mid;\n"
    "  goto Exit;\n"
    "Mid: Inc(K);\n"
    "Exit: Inc(K);")
E2 = V1.replace("unit V1;", "unit E2;").replace(
    "var\n  K: Word;\nbegin\n  K := 1;\n" + _LOOP,
    "label Mid, Exit;\n"
    "var\n  K: Word;\nbegin\n  K := 1;\n"
    "  if A0 = 1 then\n"
    "    if T[K]^.F0000 = A2 then goto Mid;\n"
    "  goto Exit;\n"
    "Mid: Inc(K);\n"
    "Exit: Inc(K);")
E3 = V1.replace("unit V1;", "unit E3;").replace(
    "while (T[K]^.F0000 <> A2) and (K <> 100) do",
    "while (T[K]^.F0000 = A2) and (K <> 100) do")

# E5: a bare `if C then goto` (no leading goto, no
# label before the if) still emits the lcall+jne+jmp
# pair, so the pair is TPC's default if-goto threading
# and P22FD's source is goto-form: E3 proves while-and
# lowers both tests to single exit jumps, which can
# never pair. DIFFERS with pair=1 is the positive
# result here (as for E1/E2); entry=1 is the
# fall-through Inc after the true-arm jmp, a window
# artifact, not an entry jump.
E5 = V1.replace("unit V1;", "unit E5;").replace(
    "var\n  K: Word;\nbegin\n  K := 1;\n" + _LOOP,
    "label Mid;\n"
    "var\n  K: Word;\nbegin\n  K := 1;\n"
    "  if T[K]^.F0000 = A2 then goto Mid;\n"
    "  Inc(K);\n"
    "Mid: Inc(K);")

B7CASES = {"E1": E1, "E2": E2, "E3": E3, "E5": E5}


def show_tpu(tag, blob):
    print("%s:" % tag)
    for b, block in enumerate(parse_tpu(blob).blocks):
        ins = list(disassemble(bytes(block.code), 0, set()))
        print("  block%d: len=%d" % (b, len(block.code)))
        for i in ins:
            print("    %04x %-24s %s" % (i.addr, i.raw.hex(" "), i.text))


def loop_marks(blob):
    """(entry_jmps, jne_jmp_pairs) over the TPU's code blocks.

    entry_jmps counts memory-`inc` loop bodies immediately
    preceded by a `jmp` (P22FD's entry jump over its body);
    jne_jmp_pairs counts lcall sites immediately followed by
    `jne` plus `jmp` (P22FD's C1 threading). In these
    spellings tools-TPC emits the first only for explicit
    source gotos; both checks pin the observed counts, the
    second at zero.
    """
    entries = pairs = 0
    for block in parse_tpu(blob).blocks:
        ins = list(disassemble(bytes(block.code), 0, set()))
        for n, insn in enumerate(ins):
            if insn.mnemonic == "inc" and insn.raw[:1] == b"\xff" \
                    and n > 0 and ins[n - 1].mnemonic == "jmp":
                entries += 1
            if insn.mnemonic == "lcall" and n + 2 < len(ins) \
                    and ins[n + 1].mnemonic == "jne" \
                    and ins[n + 2].mnemonic == "jmp":
                pairs += 1
    return entries, pairs


GOTO_CASES = frozenset({"G1", "G2", "G3", "G4", "G5"})


def check_case(name, blob):
    """Verdict line for one compiled case."""
    entries, pairs = loop_marks(blob)
    want_entry = name in GOTO_CASES
    ok = pairs == 0 and (entries >= 1) == want_entry
    status = "holds" if ok else "DIFFERS"
    detail = "entry=%d want-entry=%s jne+jmp=%d" % (
        entries, want_entry, pairs)
    return ok, "%s %s (%s)" % (name, status, detail)


def _run_batch(cases, tag, version="7.01", dump=False):
    out = dosbox.compile_all(version, cases, timeout=600)
    rc = 0
    for name in sorted(cases):
        key = name + ".TPU"
        if key not in out:
            print(name, "COMPILE-FAILED")
            print(out.get(name + ".LOG", b"").decode("latin1",
                                                      "replace"))
            rc = 1
            continue
        ok, verdict = check_case(name, out[key])
        print("%s-%s %s" % (name, tag, verdict))
        if dump or not ok:
            show_tpu("%s-%s" % (name, tag), out[key])
        rc |= not ok
    return rc


ALL701 = dict(list(CASES.items()) + [("V1B", V1B)]
              + list(B2CASES.items()) + list(B3CASES.items())
              + list(B4CASES.items()) + list(B5CASES.items())
              + list(B6CASES.items()))
ALL70 = {"V1": V1, "V1B": V1B}


def main():
    dump = "--dump" in sys.argv
    if "--only-b7" in sys.argv:
        return _run_batch(B7CASES, "7.01", dump=dump)
    if "--only-b6" in sys.argv:
        return _run_batch(B6CASES, "7.01", dump=dump)
    if "--only-b5" in sys.argv:
        return _run_batch(B5CASES, "7.01", dump=dump)
    if "--only-b4" in sys.argv:
        return _run_batch(B4CASES, "7.01", dump=dump)
    if "--only-b3" in sys.argv:
        return _run_batch(B3CASES, "7.01", dump=dump)
    if "--only-b2" in sys.argv:
        return _run_batch(B2CASES, "7.01", dump=dump)
    if "--only-b" in sys.argv:
        rc = _run_batch(BCASES, "7.01", "7.01", dump=dump)
        rc |= _run_batch(BCASES, "7.0", "7.0", dump=dump)
        return rc
    rc = _run_batch(ALL701, "7.01", dump=dump)
    rc |= _run_batch(ALL70, "7.0", "7.0", dump=dump)
    return rc


if __name__ == "__main__":
    sys.exit(main())
