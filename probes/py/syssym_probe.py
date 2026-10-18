"""Probe 7.01 references to the implicit System segment (phantom drop).

The 1865 `call TPDR1C71 + xxxx` sites must repoint at the
implicitly linked System once the phantom demotes to doc-only
(Crt precedent: underscore OBJ, never linked). This tests
which BASM spellings TPC accepts for a segment-relative call
into System and what fixups they emit. Compile-only; nothing
runs.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/syssym_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz

CANDS = {
    "SYSADD": """program SYSADD;
begin
  asm
    call System + $10
  end;
end.
""",
    "SYSSEG": """program SYSSEG;
begin
  asm
    call System:$10
  end;
end.
""",
}
if __name__ == "__main__":
    out = dosbox.compile_all("7.01", CANDS)
    for name in CANDS:
        print("=" * 20, name)
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1")
            errs = [l for l in log.splitlines() if "rror" in l][:3]
            print("COMPILE-FAIL", errs)
            continue
        print("LINKED-OK")
        mz = parse_mz(out[name + ".EXE"])
        print("relocs:", [(hex(h), hex(o)) for h, o in mz.relocs][:6])
