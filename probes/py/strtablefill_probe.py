"""Runtime-filled word table: store side and loop-bound forms (TP 7.01).

Context: OTCHLAN pre-entry 0x7f44 fills W3F82 with its own
counter (`for I := 1 to 700 do W[I] := I`, vision_strtablefill.md):
`mov di, [bp-2] ; shl di, 1 ; mov [di+D], ax` closed by
`cmp word [bp-2], 0x2bc`.
Cases (W: global array[0..700] of Word; I: Word local):
  F1  for I := 1 to 700 do W[I] := I (the game fill shape)
  F2  for I := 1 to 4 do W[I] := I (small-bound control)
  F3  for I := 1 to 700 do W[I] := 0 (const-value control)
  F4  for I := 1 to 700 do B[I] := I, B byte table (width control)
  F5  I := 7; W[I] := I (no-loop control: no cmp expected)
For each build prints the scaled store plus the loop-closing cmp.
Run: TMPDIR=build/tmp PYTHONPATH=. python3 probes/py/strtablefill_probe.py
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

PREFIX = """var W: array[0..700] of Word; B: array[0..700] of Byte; N: Word;
procedure P;
var I: Word;
begin
  %s
end;
"""

CASES = {
    "F1": "N := 0; for I := 1 to 700 do W[I] := I;",
    "F2": "N := 0; for I := 1 to 4 do W[I] := I;",
    "F3": "N := 0; for I := 1 to 700 do W[I] := 0;",
    "F4": "N := 0; for I := 1 to 700 do B[I] := I;",
    "F5": "N := 0; I := 7; W[I] := I;",
    "F6": "N := 0; for I := 1 to 5 do W[I] := I;",
}

PREFIX_DEEP = """var W: array[0..700] of Word; N: Word;
procedure P;
var Pad: array[0..150] of Word; I: Word;
begin
  %s
end;
"""

MAIN = "  N := 0; P;"


def show(name, exe):
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    body = list(disassemble(seg, 0, set()))
    # scaled stores: shl di,1 followed by mov [di+D],r within 3 insns
    for n, ins in enumerate(body):
        if ins.raw == b"\xd1\xe7" and not ins.reloc:
            for m in range(n, min(n + 4, len(body))):
                cand = body[m]
                if cand.mnemonic == "mov" and not cand.reloc \
                        and cand.raw[:1] in (b"\x88", b"\x89"):
                    lo2 = max(0, n - 3)
                    print(name, "store window:")
                    for ins2 in body[lo2:m + 4]:
                        print("   ", name, hex(ins2.addr), ins2.mnemonic,
                              (ins2.op_str or ""), ins2.raw.hex())
                    print(name, "------")
                    break


if __name__ == "__main__":
    srcs = {name: TEMPLATE % (name, (PREFIX_DEEP if name == "F6"
                                           else PREFIX) % stmt, MAIN)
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
