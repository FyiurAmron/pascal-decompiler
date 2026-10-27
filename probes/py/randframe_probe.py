"""Frame-local Random stores (TP 7.0).

`L := Random(N)` with L a frame local compiles to the same call
head as the global-store form (probe random_probe.py RND1), then
a direct `mov [bp-N], ax` (Word/Integer) or `mov [bp-N], al`
(Byte) store; the limit may be an immediate, a value parameter at
`bp+N`, or a global variable. RF1 also pins `L := Random(N) + C`
for the immediate addend, and the limit parameter spelling.
Compiled with 7.01.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.helpers import shape_offsets
from tpdecomp.mz import main_segment, parse_mz

SOURCE = """program RF1;
var W: Word; B: Byte; N: Word;
procedure P(L: Word);
var X: Word; Y: Byte; Z: Word;
begin
  X := Random(100);
  Y := Random(10);
  Z := Random(N) + 3;
  X := Random(L);
end;
begin
  N := 7;
  P(5);
end.
"""


def dump_calls(exe):
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    insns = list(disassemble(bytes(mz.image[lo:hi]), 0, set()))
    seg = max({i.far_call[0] for i in insns if i.far_call is not None})
    bounds = dict(mz.relocation_segment_ranges())
    helpers = shape_offsets(bytes(mz.image[seg * 16:bounds[seg] * 16]))
    calls = []
    for n, ins in enumerate(insns):
        if ins.mnemonic != "lcall" or ins.far_call is None:
            continue
        shape = helpers.get(ins.far_call[1])
        if shape is None or shape.name != "random_limit":
            continue
        calls.append(([x.text for x in insns[max(0, n - 2):n]],
                      [x.text for x in insns[n + 1:n + 4]]))
    return calls


def main():
    out = dosbox.compile_all("7.01", {"RF1": SOURCE}, timeout=600)
    if "RF1.EXE" not in out:
        print(out.get("RF1.LOG", b"").decode("latin1", "replace"))
        print("RANDFRAME-PROBE-FAILED")
        return 1
    calls = dump_calls(out["RF1.EXE"])
    want = [
        (["mov ax, 0x64", "push ax"],
         ["mov word ptr [bp - 2], ax"]),
        (["mov ax, 0xa", "push ax"],
         ["mov byte ptr [bp - 3], al"]),
        (["push word ptr [0x54]"],
         ["add ax, 3", "mov word ptr [bp - 6], ax"]),
        (["push word ptr [bp + 4]"],
         ["mov word ptr [bp - 2], ax"]),
    ]
    good = len(calls) >= len(want)
    for n, (head, tail) in enumerate(want):
        got = calls[n] if n < len(calls) else None
        if got is None or got[0][-len(head):] != head \
                or got[1][:len(tail)] != tail:
            good = False
            print("mismatch", n, "wanted", head, tail, "got", got)
        else:
            print("==", n, head, "|", tail)
    print("RANDFRAME-PROBE-OK" if good else "RANDFRAME-PROBE-FAILED")
    return 0 if good else 1


if __name__ == "__main__":
    raise SystemExit(main())
