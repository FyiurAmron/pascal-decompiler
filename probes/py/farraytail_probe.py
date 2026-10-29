"""Frame-array tail chain codegen (TP 7.01).

Context: OTCHLAN PREFIX_04 576 lowers
`L692[L4] := Copy(L332, 1, L3 - 1)` as a plain Copy chain
closing into a scaled frame string-array element
(vision_chainfarraytail.md): a copyfn definer into its own
temp, then the element address plus `push ss ; push di`,
the element capacity (stride minus one) as maxlen, and the
bounded-copy call.
Cases (A: local array[1..14] of string[8]; I, N: Byte;
J: Word):
  F1  A[I] := Copy(S, 1, N - 1) (the 576 shape)
  F2  A[I] := Copy(S, 1, 3) (constant-count control)
  F3  A[I] := Copy(S, 1, Length(S)) (Length-count control)
  F4  A[J] := Copy(S, 1, N - 1) (word-counter control)
  F5  A[I] := S (plain-pair boundary control)
For each build prints the core calls plus the raw bytes from
the chain definer through the assignback.
Run: TMPDIR=build/tmp PYTHONPATH=. python3 probes/py/farraytail_probe.py
"""
import sys
sys.path.insert(0, "tests")
from tpdecomp import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
from tpdecomp.helpers import shape_offsets

TEMPLATE = """program %s;
%s
begin
  %s
end.
"""

PREFIX = """var S: string; N: Byte;
procedure P;
var A: array[1..14] of string[8]; I: Byte; J: Word;
begin
  %s
end;
"""

CASES = {
    "F1": "A[I] := Copy(S, 1, N - 1);",
    "F2": "A[I] := Copy(S, 1, 3);",
    "F3": "A[I] := Copy(S, 1, Length(S));",
    "F4": "A[J] := Copy(S, 1, N - 1);",
    "F5": "A[I] := S;",
}

MAIN = "  S := 'abcdefgh'; N := 4; P;"


def show(name, exe):
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    body = list(disassemble(seg, 0, set()))
    calls = [i for i in body if i.far_call is not None]
    system_seg = max({i.far_call[0] for i in calls},
                     key=lambda seg_: sum(1 for i in calls
                                          if i.far_call[0] == seg_))
    bounds = dict(mz.relocation_segment_ranges())
    helpers = shape_offsets(
        bytes(mz.image[system_seg * 16:bounds[system_seg] * 16]))
    kinds = []
    for n, ins in enumerate(body):
        if ins.mnemonic != "lcall" or ins.far_call is None:
            continue
        shape = helpers.get(ins.far_call[1])
        kinds.append((ins.addr, shape.name if shape else "?"))
    print(name, "cores:", [(hex(a), k) for a, k in kinds
                           if k.startswith(("str_", "concat"))])
    # raw window: from the copyfn definer through the str_insert tail
    first = next((n for n, ins in enumerate(body)
                  if ins.mnemonic == "lcall" and ins.far_call is not None
                  and getattr(helpers.get(ins.far_call[1]), "name", "")
                  == "str_copy_fn"), None)
    last = next((n for n in range(len(body) - 1, -1, -1)
                 if body[n].mnemonic == "lcall"
                 and body[n].far_call is not None
                 and getattr(helpers.get(body[n].far_call[1]), "name", "")
                 == "str_insert"), None)
    if first is None and name != "F5":
        print(name, "NO CHAIN FOUND")
        return
    if name == "F5":
        first = next((n for n, ins in enumerate(body)
                      if ins.mnemonic == "lcall" and ins.far_call is not None
                      and getattr(helpers.get(ins.far_call[1]), "name", "")
                      in ("str_copy", "str_insert")), None)
    if first is None or last is None:
        print(name, "NO TAIL FOUND")
        return
    # back up to the definer temp arm (up to 3 insns before)
    first = max(0, first - 3)
    for ins in body[first:last + 1]:
        extra = ""
        if ins.mnemonic == "lcall" and ins.far_call is not None:
            shape = helpers.get(ins.far_call[1])
            extra = " << " + (shape.name if shape else "?")
        print(name, hex(ins.addr), ins.mnemonic,
              (ins.op_str or ""), ins.raw.hex(), extra)
    print(name, "------")


if __name__ == "__main__":
    srcs = {name: TEMPLATE % (name, PREFIX % stmt, MAIN)
            for name, stmt in CASES.items()}
    out = dosbox.compile_all("7.01", srcs)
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
