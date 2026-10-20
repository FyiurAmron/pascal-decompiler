"""Indexed far-pointer tables and far var parameter stores.

A routine walks `Tab[I]^.Name` / `Tab[I]^.Data` through a
100-element array of far pointers, and writes far var parameters
`A1: Byte` / `A2: Word` through `les`. Compile the matching source
shapes and compare the pointer table load, the field accesses, the
empty-string test, the string chain, and the parameter stores.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/ptrfield_probe.py
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.tpu import parse_tpu

PT1 = """unit PT1;
interface
type
  TRec = record
    Name: string[8];
    Data: string[28];
  end;
var
  Tab: array[0..100] of ^TRec;
  I: Word;
procedure P(A: string);
implementation
procedure P(A: string);
begin
  for I := 1 to 100 do
    if Tab[I]^.Name = '' then begin
      Tab[I]^.Name := A;
      Tab[I]^.Data := Tab[I]^.Data + 'x;';
      Break;
    end else if Tab[I]^.Name = A then begin
      Tab[I]^.Data := Tab[I]^.Data + 'y;';
      Break;
    end;
end;
end.
"""

PT2 = """unit PT2;
interface
procedure P(var B: Byte; var W: Word);
implementation
procedure P(var B: Byte; var W: Word);
begin
  B := 0;
  W := 0;
  B := 1;
  W := 2;
end;
end.
"""

if __name__ == "__main__":
    sources = {"PT1": PT1, "PT2": PT2}
    out = dosbox.compile_all("7.0", sources)
    for name in sources:
        if name + ".TPU" not in out:
            print("FAILED", name, out.get(name + ".LOG", b"").decode("latin1"))
            continue
        print("=" * 20, name)
        for block in parse_tpu(out[name + ".TPU"]).blocks:
            print("block", len(block.code))
            for ins in disassemble(block.code, 0, set()):
                print("  %04X %-16s %s" % (ins.addr, ins.raw.hex(" "),
                                           ins.text))
