"""How BASM names the methods of an object.

A unit whose methods keep assembly bodies, and a program that still calls
them from assembly, must name the methods there.

UA: TO2.Show calls the inherited method as `push cs; call near ptr
TO1.Show` in an asm block (BU of A7 does it from Pascal).
NEAR: the same with `call TO1.Show` without `near ptr`.
FAR: the program calls the constructor as `call TO1.Init` and a virtual
method as `call TO1.Show`.
OFS: `mov ax, offset TO1.Show` in the program.
SELF: TO1.Show reads the field X from assembly as `les di, Self` and
`mov ax, es:[di].TO1.X`.
Print each compiler log, or the bytes of the code before System.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

import emu
from tpdecomp.mz import parse_mz

UNIT = """unit {name}; interface type TO1=object X:Integer;
constructor Init(A:Integer); procedure Show; virtual; destructor Done; virtual; end;
TO2=object(TO1) procedure Show; virtual; end;
implementation constructor TO1.Init; begin X:=A end;
procedure TO1.Show; begin {show} end; destructor TO1.Done; begin end;
procedure TO2.Show; begin asm les di, [bp + 6]; push es; push di; push cs; call {call} end; WriteLn('o2',X) end;
end.
"""

CASES = {
    "UA": UNIT.format(name="UA", show="WriteLn(X)", call="near ptr TO1.Show"),
    "UN": UNIT.format(name="UN", show="WriteLn(X)", call="TO1.Show"),
    "US": UNIT.format(name="US", show="asm les di, Self; mov ax, es:[di].TO1.X end; WriteLn(X)",
                      call="near ptr TO1.Show"),
    "PUA": "program PUA; uses UA; var O: TO2; begin O.Init(4); O.Show end.\n",
    "PUN": "program PUN; uses UN; var O: TO2; begin O.Init(4); O.Show end.\n",
    "PUS": "program PUS; uses US; var O: TO2; begin O.Init(4); O.Show end.\n",
    "FAR": """program FAR; uses UA; var O: TO2;
begin O.Init(1); asm mov ax, 4; push ax; mov ax, 12h; push ax; mov di, offset O; push ds; push di; call TO1.Init
  mov di, offset O; push ds; push di; call TO1.Show end end.
""",
    "OFS": "program OFS; uses UA; var O: TO2; begin O.Init(1); asm mov ax, offset TO1.Show end end.\n",
}


def main():
    outputs = emu.compile_all("7.0", CASES, timeout=120)
    for name in CASES:
        if name + ".TPU" in outputs:
            print(name, "TPU")
            continue
        if name + ".EXE" not in outputs:
            print(name, outputs.get(name + ".LOG", b"").decode("latin1")[-240:].strip().replace("\r\n", " | "))
            continue
        mz = parse_mz(outputs[name + ".EXE"])
        word = lambda at: int.from_bytes(mz.image[at:at + 2], "little")
        system = 16 * word(16 * mz.cs + mz.ip + 3)
        print(name, bytes(mz.image[:system]).rstrip(b"\0").hex())


if __name__ == "__main__":
    main()
