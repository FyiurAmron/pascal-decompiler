"""Copy-tail closer maxlen: dest capacity or not (TP 7.01).

Context: OTCHLAN closes `G0142 := Copy(L256, L + 1,
Length(L256))` with maxlen 0x64 (game 0xA975), which sized
G0142 as string[100] - but the PREFIX_22 P5EBF site passes
ds:0x142 to a provably open `var` parameter (A3's own
assign closes at 0xFF), which VS1 forbids for a sized
actual. Question: does a Copy tail into an OPEN dest close
at 0xFF (maxlen is the dest capacity, so G0142 is sized
and the call is the puzzle) or at something else?
Cases (S open, D open, D100 string[100], I Byte):
  C1 D := Copy(S, I, Length(S)) (open, var count)
  C2 D100 := Copy(S, I, Length(S)) (sized control)
  C3 D := Copy(S, 1, 5) (open, const count)
  C4 D100 := Copy(S, 1, 5) (sized control)
PASS prints each closer's maxlen; the battery itself only
fails to compile.
Run: TMPDIR=build/tmp PYTHONPATH=. python3 probes/py/copytailmax_probe.py
"""
import sys
sys.path.insert(0, "tests")
from tpdecomp import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
from tpdecomp.helpers import shape_offsets

TEMPLATE = """program %s;
var S: string;
var D: string;
var D100: string[100];
var I: Byte;
begin
  S := 'abcdefghij'; I := 2;
  %s
end.
"""

CASES = {
    "C1": "  D := Copy(S, I, Length(S));",
    "C2": "  D100 := Copy(S, I, Length(S));",
    "C3": "  D := Copy(S, 1, 5);",
    "C4": "  D100 := Copy(S, 1, 5);",
}


def show(name, exe):
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    body = list(disassemble(seg, 0, set()))
    calls = [i for i in body if i.far_call is not None]
    system_seg = max({i.far_call[0] for i in calls},
                     key=lambda s: sum(1 for i in calls
                                       if i.far_call[0] == s))
    bounds = dict(mz.relocation_segment_ranges())
    helpers = shape_offsets(
        bytes(mz.image[system_seg * 16:bounds[system_seg] * 16]))
    for n, ins in enumerate(body):
        if ins.mnemonic != "lcall" or ins.far_call is None:
            continue
        shape = helpers.get(ins.far_call[1])
        cname = shape.name if shape else "?"
        if cname not in ("str_copy_fn", "str_insert"):
            continue
        for pre in body[max(0, n - 8):n + 1]:
            extra = ""
            if pre.mnemonic == "lcall" and pre.far_call is not None:
                ps = helpers.get(pre.far_call[1])
                extra = " << " + (ps.name if ps else "?")
            print(name, hex(pre.addr), pre.mnemonic,
                  (pre.op_str or ""), pre.raw.hex(), extra)
        print(name, "------")


if __name__ == "__main__":
    srcs = {name: TEMPLATE % (name, stmt)
            for name, stmt in CASES.items()}
    out = dosbox.compile_all("7.01", srcs, timeout=240)
    good = True
    for name in CASES:
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1").strip()
            lines = log.splitlines()
            print(name, "FAILED:", lines[-3:] if lines else "?")
            good = False
            continue
        show(name, out[name + ".EXE"])
    sys.exit(0 if good else 1)
