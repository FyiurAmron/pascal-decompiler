"""TPC 7.0: compare a nonvirtual object method (METHOD) with a far
procedure taking a final var argument (GLOBAL), and check virtual calls
with range checking enabled (CHECK)."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

import emu
from tpdecomp.mz import parse_mz

CASES = {
    "METHOD": """program METHOD; type O=object X:Integer; procedure S(A:Integer); end;
procedure O.S; begin X:=A end; var Y:O; begin Y.S(2); WriteLn(Y.X) end.""",
    "GLOBAL": """program GLOBAL; procedure S(A:Integer; var X:Integer); far;
begin X:=A end; var Y:Integer; begin S(2,Y); WriteLn(Y) end.""",
    "CHECK": """program CHECK; {$R+} type O=object X:Integer; constructor I; procedure S; virtual; end;
constructor O.I; begin X:=1 end; procedure O.S; begin WriteLn(X) end;
var Y:O; begin Y.I; Y.S end.""",
}


if __name__ == "__main__":
    outputs = emu.compile_all("7.0", CASES, timeout=100)
    for name in CASES:
        image = parse_mz(outputs[name + ".EXE"])
        system = int.from_bytes(image.image[image.ip + 3:image.ip + 5], "little") * 16
        print(name, image.image[:system].hex())
    print("identical EXEs:", outputs["METHOD.EXE"] == outputs["GLOBAL.EXE"])
