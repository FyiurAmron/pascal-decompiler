"""Probe for the Random(limit) runtime helper (item 4 family).

RND1: `G := Random(15)` - expect `mov ax, imm; push ax; lcall helper;
mov [G], ax`. The helper body should match BOMBKI System 0BE4h
(call; mul/mul/add/adc; retf 2) outside call displacements.

RNDB: bare `Random(15);` (game OTCHLAN TPD0D57 nop sites) - expect
Error 122: TPC rejects a discarded Random result, which drops
the planned bare-call split for the patched nop sites.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/random_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.disasm import disassemble
from tpdecomp.segments import qualify_segments

RND1 = """program RND1;
var G: Word; H: Word;
begin
  G := Random(15);
  H := Random(7) + 1;
end.
"""

RND_FORMS = """unit RNDF;
interface
procedure P; far;
implementation
var G: Word; V: Word;
procedure P;
begin
  G := Random(20);
  G := Random(V);
  G := Random(20) + 1;
  G := Random(20) + 2;
end;
end.
"""

RNDB = """program RNDB;
var G: Word;
begin
  G := 1;
  Random(15);
  G := G + 1;
end.
"""

if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"RND1": RND1, "RNDF": RND_FORMS,
                                      "RNDB": RNDB})
    if "RND1.EXE" not in out:
        print("FAILED", out.get("RND1.LOG", b"").decode("latin1"))
    else:
        data = out["RND1.EXE"]
        mz = parse_mz(data)
        for seg in qualify_segments(data):
            print("%04X size=%d kind=%s" % (seg.paragraph, seg.size, seg.kind))
        for seg, off in mz.relocs:
            site = seg * 16 + off
            if site >= 3 and data and mz.image[site - 3] == 0x9A:
                tgt = int.from_bytes(mz.image[site - 2:site], "little")
                print("far caller %04X+%04X -> %04X:%04X"
                      % (seg, off, mz.word(site), tgt))
    if "RNDF.TPU" not in out:
        print("RNDF FAILED", out.get("RNDF.LOG", b"").decode("latin1"))
    else:
        from tpdecomp.tpu import parse_tpu
        for block in parse_tpu(out["RNDF.TPU"]).blocks:
            print("RNDF block", len(block.code), block.code.hex(" "))
    log = out.get("RNDB.LOG", b"").decode("latin1")
    if "RNDB.EXE" in out or "Error 122" not in log:
        print("RNDB UNEXPECTED:", log[:300])
    else:
        print("RNDB-OK: bare Random rejected (Error 122)")
