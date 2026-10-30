"""Threaded Copy-operand chain codegen (TP 7.01).

Context: OTCHLAN PREFIX_04 659/717 twins lower
`G := G + Copy(FElem, 3, Length(FElem))` as a `str_copy`-opened
chain whose second operand is a Copy-function result threaded
through a bare append (vision_chainthreaded.md): the Copy
writes its own scratch temp, the bare append consumes the
result pointer, the assignback closes the accumulator. The
count rides the source element's own length byte.
Cases (globals; A: local array[1..14] of string[8]):
  T1  D := S + Copy(F, 3, Length(F)) (open strings)
  T2  D := S + Copy(F, 3, 5) (constant-count control)
  T3  D := S + Copy(A[I], 3, Length(A[I])) (frame-array source)
  T4  GA[GI] := GA[GI] + Copy(A[I], 3, Length(A[I])) (the 659 shape)
  T5  D := Copy(A[I], 3, Length(A[I])) alone (576-family control)
  T6  GA[GI] := Concat(GA[GI], Copy(A[I], 3, Length(A[I])))
      (self-append Concat spelling vs T4's plus)
  T7  D := Concat(S, Copy(F, 3, Length(F))) (non-self Concat
      vs T1's plus)
  T8  T4 under a goto loop head (context control)
  T9  T6 under a goto loop head (context control)
  T10 twin plus-adds under a goto loop (twin control)
  T11 record-field acc plus-add (single)
  T12 record-field acc Concat-add (single)
  T13 T1 under repeat plus trailing T4 (retention control)
  T14 twin plus-adds with for-loop carrier
  T15 twin plus-adds with goto-loop carrier
  T16 ReadLn alone (retention baseline)
  T17 ReadLn plus trailing T4
  T18 repeat/ReadLn plus trailing T4
  T19 twin plus-adds in repeat plus trailing twin
  T22 twin record-field plus-adds (pools both slots)
  T23 Copy-assign plus trailing record-field plus-add
  T24/T25 one-expression twin adds (deepen, rejected)
  T26 global-string threading (frame drops one temp)
For each build prints the frame size, the core calls plus
the raw bytes from the chain opener through the assignback.
Run: TMPDIR=build/tmp PYTHONPATH=. python3 probes/py/threadcopy_probe.py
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

PREFIX = """type TRec = record F0000: string[70]; end;
var D, S, F: string;
var GA: array[1..5] of string[70]; GI: Byte;
var GT: array[1..5] of TRec;
procedure P;
var A: array[1..14] of string[8]; I: Byte;
var L1, L2: Byte;
var TF: Text;
label L08F2;
begin
  %s
end;
"""

CASES = {
    "T26": 'S := Copy(A[I], 3, Length(A[I]));\n  GT[GI].F0000 := GT[GI].F0000 + S;\n  S := Copy(A[I], 2, Length(A[I]));\n  GT[GI].F0000 := GT[GI].F0000 + S;',
    "T24": 'GT[GI].F0000 := GT[GI].F0000 + Copy(A[I], 3, Length(A[I])) + Copy(A[I], 2, Length(A[I]));',
    "T25": 'GA[GI] := GA[GI] + Copy(A[I], 3, Length(A[I])) + Copy(A[I], 2, Length(A[I]));',
    "T22": 'GT[GI].F0000 := GT[GI].F0000 + Copy(A[I], 3, Length(A[I]));\n  GT[GI].F0000 := GT[GI].F0000 + Copy(A[I], 2, Length(A[I]));',
    "T23": 'GT[GI].F0000 := Copy(A[I], 3, Length(A[I]));\n  GT[GI].F0000 := GT[GI].F0000 + Copy(A[I], 2, Length(A[I]));',
    "T16": "ReadLn(TF, S);",
    "T17": "ReadLn(TF, S);\n  GA[GI] := GA[GI] + Copy(A[I], 3, Length(A[I]));",
    "T18": "repeat\n    ReadLn(TF, S);\n  until S = '';\n  GA[GI] := GA[GI] + Copy(A[I], 3, Length(A[I]));",
    "T19": "repeat\n    GA[GI] := GA[GI] + Copy(A[I], 3, Length(A[I]));\n    L1 := L1 + 1;\n  until L1 = 5;\n  GA[GI] := GA[GI] + Copy(A[I], 2, Length(A[I]));",
    "T14": "L1 := 1;\n  for L1 := 1 to 5 do begin\n    GA[GI] := GA[GI] + Copy(A[I], 3, Length(A[I]));\n  end;\n  GA[GI] := GA[GI] + Copy(A[I], 2, Length(A[I]));",
    "T15": "L1 := 1;\n  goto L08F2;\n  L08F2:\n  GA[GI] := GA[GI] + Copy(A[I], 3, Length(A[I]));\n  L1 := L1 + 1;\n  if L1 <> 5 then goto L08F2;\n  GA[GI] := GA[GI] + Copy(A[I], 2, Length(A[I]));",
    "T10": "L1 := 1;\n  goto L08F2;\n  L08F2:\n  GA[GI] := GA[GI] + Copy(A[I], 3, Length(A[I]));\n  GA[GI] := GA[GI] + Copy(A[I], 2, Length(A[I]));\n  L1 := L1 + 1;",
    "T11": "GT[GI].F0000 := GT[GI].F0000 + Copy(A[I], 3, Length(A[I]));",
    "T12": "GT[GI].F0000 := Concat(GT[GI].F0000, Copy(A[I], 3, Length(A[I])));",
    "T13": "L1 := 1;\n  repeat\n  D := S + Copy(F, 1, 2);\n  L1 := L1 + 1;\n  until L1 = 5;\n  GA[GI] := GA[GI] + Copy(A[I], 3, Length(A[I]));",
    "T8": "L1 := 1; goto L08F2; L08F2: GA[GI] := GA[GI] + Copy(A[I], 3, Length(A[I])); L1 := L1 + 1;",
    "T9": "L1 := 1; goto L08F2; L08F2: GA[GI] := Concat(GA[GI], Copy(A[I], 3, Length(A[I]))); L1 := L1 + 1;",
    "T1": "D := S + Copy(F, 3, Length(F));",
    "T2": "D := S + Copy(F, 3, 5);",
    "T3": "D := S + Copy(A[I], 3, Length(A[I]));",
    "T4": "GA[GI] := GA[GI] + Copy(A[I], 3, Length(A[I]));",
    "T5": "D := Copy(A[I], 3, Length(A[I]));",
    "T6": "GA[GI] := Concat(GA[GI], Copy(A[I], 3, Length(A[I])));",
    "T7": "D := Concat(S, Copy(F, 3, Length(F)));",
}

MAIN = "  S := 'abcdefgh'; F := 'xy'; GI := 3; P;"


def show(name, exe):
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    body = list(disassemble(seg, 0, set()))
    for n, ins in enumerate(body):
        if ins.raw == b"\x55" and n + 3 < len(body) \
                and body[n + 1].raw == b"\x89\xe5" \
                and body[n + 2].raw[:1] == b"\xb8":
            print(name, "frame",
                  int.from_bytes(body[n + 2].raw[1:3], "little"))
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
    # raw window: from first str_copy through the str_insert tail
    first = next((n for n, ins in enumerate(body)
                  if ins.mnemonic == "lcall" and ins.far_call is not None
                  and getattr(helpers.get(ins.far_call[1]), "name", "")
                  == "str_copy"), None)
    last = next((n for n in range(len(body) - 1, -1, -1)
                 if body[n].mnemonic == "lcall"
                 and body[n].far_call is not None
                 and getattr(helpers.get(body[n].far_call[1]), "name", "")
                 == "str_insert"), None)
    if first is None or last is None:
        print(name, "NO CHAIN FOUND")
        return
    # back up to the opener temp arm (up to 3 insns before)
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
    srcs = {}
    for name, stmt in CASES.items():
        srcs[name] = TEMPLATE % (name, PREFIX % stmt, MAIN)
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
