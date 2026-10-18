"""Probe 7.01 string-`or` lowering (boolean-logic step).

The body holds two `or` chains over G0564: 8 disjuncts at F11Ah
(`je` to the F1A2 body, terminal short `jne` to the F1BE join)
and 2 at F57Fh (body F5A1, join F5A7). TPC rule (proved below on
7.01 for 2- and 8-disjunct chains): every `=` disjunct but the
last ends `je`-to-body, and the terminal `=` disjunct ends
`jne`-to-join with fallthrough into the single body - exactly
the game shape. (The earlier negative read of this probe tested
a `<>`-terminal chain, whose equal-outcome is the join, so its
`je`-to-join terminal is the same rule, not a mismatch.) The
F57F chain fits the 127-column limit (43 cols); the F11A chain
folds (223 cols, `_fold_call` precedent).

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/orchain_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

BODY = "  A := B;"
JOIN = "  A := A + 1"


def prog(name, disjuncts):
    cond = " or ".join(f"(S = '{lit}')" for lit in disjuncts)
    return (f"program {name};\nvar S: string; A, B: Word;\nbegin\n"
            f"  S := 'x';\n  if {cond} then begin\n{BODY}\n  end;\n{JOIN}\nend.\n")


CASES = {
    "ORCHAIN2": ["AA", "BB"],
    "ORCHAIN8": ["AA", "BB", "CC", "DD", "EE", "FF", "GG", "HH"],
}

out = dosbox.compile_all("7.01", {n: prog(n, d) for n, d in CASES.items()},
                         timeout=900)
for name, disjuncts in CASES.items():
    exe = out.get(name + ".EXE")
    if exe is None:
        log = out.get(name + ".LOG", b"").decode("latin1", "replace")
        print("REJECTED", [line.strip() for line in log.splitlines()
                           if "Error" in line][:2] or log[-300:])
        raise SystemExit(1)
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    code = bytes(mz.image[lo:hi])
    insns = list(disassemble(code, 0, set()))
    kinds = [ins.mnemonic for ins in insns]
    seq = ["mov", "push", "push", "mov", "push", "push", "lcall"]
    at = 0
    found = []
    for _ in disjuncts:
        while at + len(seq) < len(insns) \
                and kinds[at:at + len(seq)] != seq:
            at += 1
        assert at + len(seq) < len(insns), "no str_eq setup in probe"
        jcc = insns[at + len(seq)]
        found.append((jcc.mnemonic, len(jcc.raw), jcc.branch_target))
        at += len(seq) + 1
    # Non-terminal `=` disjuncts end short `je` to one shared body;
    # the terminal ends short `jne` to the join with fallthrough.
    bodies = {t for m, ln, t in found[:-1]}
    assert all(m == "je" and ln == 2 for m, ln, t in found[:-1]), found
    assert len(bodies) == 1, found
    last, llen, join = found[-1]
    assert (last, llen) == ("jne", 2), found
    assert join != bodies, found
    body = next(iter(bodies))
    # Single body, fallthrough join, no bridging jmp.
    after = insns[at]
    assert after.addr == body, (name, hex(after.addr), hex(body))
    assert after.mnemonic == "mov", after.text
    jmps = [i for i in insns if i.mnemonic == "jmp"]
    assert not jmps, [(hex(i.addr), i.text) for i in jmps]
    print(f"{name}: {len(disjuncts) - 1}x je {body:#x} + jne {join:#x}, "
          f"single body, no jmp - game shape")
print("ORCHAIN-OK")
