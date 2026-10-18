"""Probe 7.01 mixed Integer/Word equality lowering (dispatch compares).

Unit 129D compares Integer vars against Word G01D6 with plain
16-bit `mov`/`cmp`/`jcc` (no widening). ARTOP3 proved TPC
widens mixed word/integer STORES; this battery fixes equality:
both orders, both relations. Plain 7-byte lowering means the
same-kind rule can go kind-free for equality; 15-byte widened
means mixed stays bytes.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/mixeq_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

TMPL = """program %s;
var I: Integer; W: Word;
begin
  I := 1; W := 2;
  %s
  W := W + 1;
end.
"""
CANDS = {
    "MXIW": TMPL % ("MXIW", "if I = W then W := W + 12;"),
    "MXWI": TMPL % ("MXWI", "if W = I then W := W + 12;"),
    "MXNW": TMPL % ("MXNW", "if I <> W then W := W + 12;"),
    "MXWN": TMPL % ("MXWN", "if W <> I then W := W + 12;"),
}
if __name__ == "__main__":
    out = dosbox.compile_all("7.01", CANDS)
    for name in CANDS:
        print("=" * 20, name, CANDS[name].split(";")[2].strip())
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1")
            print("COMPILE-FAIL", [l for l in log.splitlines()
                                   if "rror" in l][:2])
            continue
        mz = parse_mz(out[name + ".EXE"])
        lo, hi = main_segment(mz)
        for i in disassemble(bytes(mz.image[lo:hi]), 0, set()):
            print("  %04X %-16s %s" % (i.addr, i.raw.hex(" "), i.text))
