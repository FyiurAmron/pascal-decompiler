"""Probe frame-local string-OR threading (lea arms, je-H plus jne-T).

The global form is pinned by ORN/ORE in probes/py/bool_probe.py; LOR
checks a two-disjunct `or` over a caller-frame string local threads
the same way with `lea` variable arms. Run: TMPDIR=build/tmp
PYTHONPATH=.:tests python3 probes/py/localor_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.mz import parse_mz

LOR = """program LOR;
var G: Integer;
procedure P;
var L: string;
begin
  L := 'aa';
  if (L = 'aa') or (L = 'bb') then G := 1 else G := 2;
end;
begin
  P;
end.
"""

if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"LOR": LOR})
    if "LOR.EXE" not in out:
        print("LOR FAILED:",
              out.get("LOR.LOG", b"").decode("latin1").splitlines()[:3])
        sys.exit(1)
    mz = parse_mz(out["LOR.EXE"])
    code = bytes(mz.image[mz.cs * 16:])
    insns = disassemble(code, 0, set())
    rungs = []
    for n, ins in enumerate(insns):
        if ins.mnemonic != "lcall" or n < 6:
            continue
        setup = insns[n - 6:n]
        if [i.mnemonic for i in setup] != ["lea", "push", "push",
                                           "mov", "push", "push"]:
            continue
        if setup[0].raw[:1] != b"\x8d" or setup[1].raw != b"\x16":
            continue
        rungs.append(n)
    assert len(rungs) == 2, len(rungs)
    j1, j2 = insns[rungs[0] + 1], insns[rungs[1] + 1]
    assert (j1.mnemonic, j2.mnemonic) == ("je", "jne"), (j1.text, j2.text)
    assert j1.branch_target == j2.end, (j1.text, j2.text)
    assert j2.branch_target is not None and j2.branch_target > j1.branch_target
    print("LOR-PROBE-OK")
