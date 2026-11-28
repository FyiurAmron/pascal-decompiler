"""Compare Str and Val(ParamStr(...)) lowering under {$G+} and {$G-}.

The width and destination capacity on Str should use immediate pushes
under {$G+}. The two capacities distinguish imm8 from imm16. The
concatenation tests the assignment capacity under the same directive.
The Val call exposes the order and frame depth of the ParamStr result.
Run at the repo root with either installed Turbo Pascal 7.x toolchain.
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import emu
from tpdecomp.disasm import disassemble
from tpdecomp.helpers import shape_offsets
from tpdecomp.mz import parse_mz
from tpdecomp.reconstruct import analyse


BODY = """
procedure Convert;
var N, Code: Integer;
    Wide: string;
    Small: string[20];
begin
  N := 42;
  Str(N, Wide);
  Str(N, Small);
  Wide := 'd;' + Wide;
  Val(ParamStr(1), N, Code);
  WriteLn(Wide, Small, N, Code)
end;
begin
  Convert
end.
"""

if __name__ == "__main__":
    for version in ("7.0", "7.01"):
        programs = {name: f"program {name};\n{{$G{mode}}}{{$S-}}\n{BODY}"
                    for name, mode in [("SVGON", "+"), ("SVGOFF", "-")]}
        outputs = emu.compile_all(version, programs)
        for name in programs:
            raw = outputs.get(name + ".EXE")
            if raw is None:
                raise SystemExit(outputs)
            exe = parse_mz(raw)
            _, split, system, _, relocations = analyse(raw)
            stop = dict(exe.relocation_segment_ranges())[system]
            helpers = shape_offsets(exe.image[system * 16:stop * 16])
            print(version, name)
            for ins in disassemble(split.pre_entry, 0, relocations):
                shape = helpers.get(ins.far_call[1]) if ins.far_call else None
                print(f"{ins.addr:04X} {ins.raw.hex():12} {ins.text}",
                      shape.name if shape else "")
