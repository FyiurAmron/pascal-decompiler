"""Probe {$G+} constant-push spellings in string shapes (7.01 and 7.0).

The statement matchers were probed under {$G-} only, where a
word constant argument compiles to `mov ax, imm; push ax`.
Under {$G+} the same argument is a single `push imm`. Cases:

  SPA/SPB  S := 'lit' into string[21] and string globals
           under {$G+}/{$G-}: the bounded-copy argument
           sequence incl. the maxlen push spelling.
  SPW      WriteLn('lit') under {$G+}: its record/maxlen
           pushes.
  PAC/PAD  P(1, $1234) call under {$G+}/{$G-}: the const
           actual-argument push spellings (imm8 vs imm16
           vs mov/push).
  PAB      P(3) call against a Byte param under {$G+}:
           whether a byte-sized actual still rides one
           push-imm (the stack slot stays a word).

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/gpluspush_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

CASES = {
    "SPA": "program SPA;\n{$G+}{$S-}\nvar S: string[21]; T: string;\n"
           "begin\n  S := 'abc'; T := 'de';\nend.\n",
    "SPB": "program SPB;\n{$G-}{$S-}\nvar S: string[21]; T: string;\n"
           "begin\n  S := 'abc'; T := 'de';\nend.\n",
    "SPW": "program SPW;\n{$G+}{$S-}\nbegin\n  WriteLn('abc');\nend.\n",
    "PAC": "program PAC;\n{$G+}{$S-}\nprocedure P(a, b: Word);\n"
           "begin\nend;\nbegin\n  P(1, $1234);\nend.\n",
    "PAD": "program PAD;\n{$G-}{$S-}\nprocedure P(a, b: Word);\n"
           "begin\nend;\nbegin\n  P(1, $1234);\nend.\n",
    "PAB": "program PAB;\n{$G+}{$S-}\nprocedure P(b: Byte);\n"
           "begin\nend;\nbegin\n  P(3);\nend.\n",
}

for version in ("7.01", "7.0"):
    out = dosbox.compile_all(version, CASES, timeout=300)
    seqs = {}
    for name in CASES:
        exe = out.get(name + ".EXE")
        assert exe is not None, (version, name,
                                 out.get(name + ".LOG", b"")[-200:])
        mz = parse_mz(exe)
        lo, hi = main_segment(mz)
        seg = bytes(mz.image[lo:hi])
        relocs = {l - lo for l in mz.reloc_linear() if lo <= l < hi}
        body = disassemble(seg[mz.ip:], mz.ip, relocs)
        seqs[name] = [(i.raw.hex(), i.text) for i in body]
        print(version, name, seqs[name])
    plus = [raw for raw, _ in seqs["SPA"]]
    minus = [raw for raw, _ in seqs["SPB"]]
    # Under G+ the maxlen word rides one push-imm, not mov/push.
    assert "6a15" in plus and "68ff00" in plus, (version, plus)
    assert "b81500" in minus and "b8ff00" in minus, (version, minus)
    # Const actual arguments: G+ pushes imm8/imm16 directly,
    # G- spells mov ax, imm plus push ax, both in order.
    for name, want in (("PAC", ["6a01", "683412"]),
                       ("PAD", ["b80100", "50", "b83412", "50"])):
        raws = [raw for raw, _ in seqs[name]]
        call_at = next(k for k, raw in enumerate(raws)
                       if raw[:2] == "e8")
        assert raws[call_at - len(want):call_at] == want, \
            (version, name, raws)
    # A byte-sized actual still rides one push-imm: the stack
    # slot stays a word, so Byte and Word decls share the
    # call-site spelling (fold rows must accept both).
    raws = [raw for raw, _ in seqs["PAB"]]
    call_at = next(k for k, raw in enumerate(raws) if raw[:2] == "e8")
    assert raws[call_at - 1:call_at] == ["6a03"], (version, raws)
print("GPLUSPUSH-PROBE-OK")
