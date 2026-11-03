"""Probe string-cond `Exit` in the main program (7.01 and 7.0).

Main-body string compares whose jne jumps exactly over a
near transfer to the body end (8 BOMBKI sites, see
docs/visions/vision_exitgoto.md) read as early exits. Cases:

  XG1  `if S = 'lit' then Exit;` in main with a far tail:
       must lower to the str_eq setup plus `jne`-over-`E9`
       to the epilogue (the GOTOP shape, probe GOTOP in
       probes/py/goto_probe.py, with the exit spelling).
  XG2  `if S <> 'lit' then Exit;` in main with a far tail:
       the `je`-over mirror.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/exitgoto_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

TAIL = "\n".join(f"  WriteLn('pad line {i:03d} "
                 f"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxx');"
                 for i in range(30))


def src(cond):
    return ("program XG%s;\nvar S: string;\nbegin\n  S := 'a';\n"
            "  if S %s 'WYJSCIE' then Exit;\n%s\nend.\n"
            % ("1" if cond == "=" else "2", cond, TAIL))


CASES = {"XG1": src("="), "XG2": src("<>")}

for version in ("7.01", "7.0"):
    out = dosbox.compile_all(version, CASES, timeout=300)
    for name, want in (("XG1", "jne"), ("XG2", "je")):
        exe = out.get(name + ".EXE")
        assert exe is not None, (version, name,
                                 out.get(name + ".LOG", b"")[-500:])
        mz = parse_mz(exe)
        lo, hi = main_segment(mz)
        seg = bytes(mz.image[lo:hi])
        relocs = {l - lo for l in mz.reloc_linear() if lo <= l < hi}
        body = disassemble(seg[mz.ip:], mz.ip, relocs)
        # The str_eq call plus jcc-over-E9 to the epilogue.
        found = None
        for i in range(len(body) - 1):
            jcc, jmp = body[i], body[i + 1]
            if jcc.mnemonic == want and len(jcc.raw) == 2 \
                    and jmp.mnemonic == "jmp" \
                    and jmp.raw[:1] == b"\xe9" \
                    and jcc.branch_target == jmp.end:
                found = (jcc, jmp)
                break
        assert found is not None, (version, name,
                                   [(i.addr, i.mnemonic)
                                    for i in body[:12]])
        jcc, jmp = found
        # The transfer reaches past the whole tail (far form).
        assert jmp.branch_target is not None \
            and jmp.branch_target - jmp.end > 127, (version, name)
        print(f"{version} {name}: {want}-over-E9 to "
              f"{jmp.branch_target:#x}")
print("exitgoto: OK")
