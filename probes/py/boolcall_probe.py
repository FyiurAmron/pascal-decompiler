"""Boolean call conditions with a scaled string-table argument.

17C6:273F tests `P3645('a', G457B[L514 - 200])` and branches on
the Boolean result. The call argument row now accepts the same
scaled table arm a string expression source uses, and the
condition row consumes `or al, al ; je/jne`. BCT2 pins the
short-circuit `if F('a', S) or F('Z', S) then` chain whose
first call branches to the body and whose second branches to
the join (17C6:1AD0 at 215Eh). BCT3 pins the Break tail the
0D57:0C13/0FC7 bodies use (`if B > 0 then Break` out of the
enclosing for: `cmp B, 0 ; jbe JOIN ; jmp PAST-JOIN`); BCT4
pins the `<> 0` polarity for contrast. Both run under 7.01
and 7.0 to rule out version skew.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/boolcall_probe.py
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.tpu import parse_tpu

SRC = """unit BCT;
interface
function F(A, B: string): Boolean; far;
procedure P;
implementation
var T: Text;
    I: Word;
    A: array[0..10] of string[30];
function F(A, B: string): Boolean;
begin
  F := A = B;
end;
procedure P;
begin
  if F('a', A[I - 200]) then WriteLn(T, 'x');
end;
end.
"""

SRC2 = """unit BCT2;
interface
function F(A, B: string): Boolean; far;
procedure P;
implementation
var T: Text;
    S: string;
function F(A, B: string): Boolean;
begin
  F := A = B;
end;
procedure P;
begin
  if F('a', S) or F('Z', S) then WriteLn(T, 'x');
end;
end.
"""

SRC3 = """unit BCT3;
interface
function F(A, B: string): Boolean; far;
procedure P;
implementation
var B: Byte;
    J: Word;
    S: string;
function F(A, B: string): Boolean;
begin
  F := A = B;
end;
procedure P;
var K: Word;
begin
  for K := 1 to 300 do begin
    if F('s', S) then begin
      for J := 1 to 30 do
        if J = K then S := 'x';
      if B > 0 then Break;
    end;
  end;
end;
end.
"""

SRC4 = """unit BCT4;
interface
function F(A, B: string): Boolean; far;
procedure P;
implementation
var B: Byte;
    S: string;
function F(A, B: string): Boolean;
begin
  F := A = B;
end;
procedure P;
var K: Word;
begin
  for K := 1 to 300 do begin
    if F('s', S) then begin
      S := 'x';
      if B <> 0 then Break;
    end;
  end;
end;
end.
"""

def _check_break_tail(code, skip_op):
    """Assert the Break-past-join skeleton in P's block.

    `or al, al ; je JOIN`, then a body, then `cmp B, 0 ;
    <skip> JOIN ; jmp PAST-JOIN` where the jump lands on
    the for-exit (right past the backward loop-back test).
    skip_op is 0x76 (`> 0`, BCT3) or 0x74 (`<> 0`, BCT4).
    """
    hits = [b for b in parse_tpu(code).blocks
            if b"\x08\xc0" in b.code]
    assert len(hits) == 1, "want one or-al block"
    insns = list(disassemble(hits[0].code, 0, set()))
    assert sum(i.raw == b"\x08\xc0" for i in insns) == 1
    i = next(n for n, ins in enumerate(insns)
             if ins.raw == b"\x08\xc0")
    head = insns[i + 1]
    assert head.raw[:1] == b"\x74" and head.branch_target is not None
    join = head.branch_target
    j = next(n for n in range(i + 2, len(insns))
             if insns[n].raw[:1] == bytes((skip_op,))
             and insns[n].branch_target == join)
    out = insns[j + 1]
    assert out.raw[:1] in (b"\xeb", b"\xe9")
    assert out.branch_target is not None and out.branch_target > join
    k = next(n for n in range(j + 2, len(insns))
             if insns[n].raw[:3] == b"\x81\x7e\xfe"
             and insns[n].raw[3:5] == b"\x2c\x01")
    back = insns[k + 1]
    assert back.raw[:1] == b"\x75" \
        and back.branch_target is not None \
        and back.branch_target < insns[k].addr
    assert out.branch_target == back.end


if __name__ == "__main__":
    sources = {"BCT": SRC, "BCT2": SRC2}
    out = dosbox.compile_all("7.01", sources, timeout=600)
    for name in sources:
        if name + ".TPU" not in out:
            print("FAILED", name, out.get(name + ".LOG", b"").decode("latin1"))
            continue
        print("=" * 20, name)
        for block in parse_tpu(out[name + ".TPU"]).blocks:
            print("block", len(block.code))
            for ins in disassemble(block.code, 0, set()):
                print("  %04X %-14s %s" % (ins.addr, ins.raw.hex(" "),
                                           ins.text))
    for version in ("7.01", "7.0"):
        out = dosbox.compile_all(version, {"BCT3": SRC3, "BCT4": SRC4},
                                 timeout=600)
        for name in ("BCT3", "BCT4"):
            if name + ".TPU" not in out:
                print("FAILED", version, name,
                      out.get(name + ".LOG", b"").decode("latin1"))
                continue
            print("=" * 20, name, version)
            for block in parse_tpu(out[name + ".TPU"]).blocks:
                print("block", len(block.code))
                for ins in disassemble(block.code, 0, set()):
                    print("  %04X %-14s %s" % (ins.addr, ins.raw.hex(" "),
                                               ins.text))
            _check_break_tail(out[name + ".TPU"],
                              0x76 if name == "BCT3" else 0x74)
            print("OK", name, version)
