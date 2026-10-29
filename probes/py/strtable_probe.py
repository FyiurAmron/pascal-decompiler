"""Str from an indexed word-table element (TP 7.01).

Context: OTCHLAN PREFIX_09 feeds `Str(W3F82[L80], L10)`
from a runtime-filled word table (vision_strtablechain.md):
`mov di, [bp-I] ; shl di, 1 ; mov ax, [di+D] ; cdq ;
push dx ; push ax`, width 0, lea frame-temp dest plus
maxlen, and the str_of_long core.
Cases (W: global array[0..700] of Word; D: string local):
  W1  Str(W[I], D) with I: Word (the game shape)
  W2  Str(W[I], D) with I: Byte (counter-width control)
  W3  Str(W[I], D) with D sized string[8] (dest-cap control)
  W4  Str(L, D) with L: Word local (plain-word sanity control)
  W5  Str(Integer(W[I]), D) (explicit-cast control: the game shape)
For each build prints the str_of_long core plus the raw
bytes from the value load through the call.
Run: TMPDIR=build/tmp PYTHONPATH=. python3 probes/py/strtable_probe.py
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

PREFIX = """var W: array[0..700] of Word; N: Word; B: Byte;
procedure P;
var I: Word; J: Byte; D: string; E: string[8]; L: Word;
begin
  %s
end;
"""

CASES = {
    "W1": "D := 'x'; N := 3; Str(W[I], D);",
    "W2": "D := 'x'; B := 3; Str(W[J], D);",
    "W3": "E := 'x'; N := 3; Str(W[I], E);",
    "W4": "D := 'x'; L := 41; Str(L, D);",
    "W5": "D := 'x'; N := 3; Str(Integer(W[I]), D);",
}

MAIN = "  N := 3; B := 3; P;"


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
    first = next((n for n, ins in enumerate(body)
                  if ins.mnemonic == "mov" and not ins.reloc
                  and ins.raw[:1] in (b"\x8b", b"\x8a")
                  and n + 12 < len(body)
                  and any(getattr(helpers.get(b.far_call[1]), "name", "")
                          == "str_of_long"
                          for b in body[n:n + 12]
                          if b.mnemonic == "lcall"
                          and b.far_call is not None)), None)
    last = next((n for n in range(len(body) - 1, -1, -1)
                 if body[n].mnemonic == "lcall"
                 and body[n].far_call is not None
                 and getattr(helpers.get(body[n].far_call[1]), "name", "")
                 == "str_of_long"), None)
    if first is None or last is None:
        print(name, "NO STR FOUND")
        return
    # back up to the counter load (up to 3 insns before)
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
