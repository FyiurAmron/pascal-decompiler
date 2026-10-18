"""Probe TPC 7.01 multi-procedure unit code layout (TODO 5b).

MU has three far procedures, each using two distinct string literals
in WriteLn(T, ...) plus a word store. The question is whether the
linked unit code segment lays out as [run0, PA, run1, PB, run2, PC]
with per-procedure hoisted literals, entry offsets, epilogue bytes,
and TPC's appended RETF per procedure - the layout the generalized
unit emitter must reproduce for BOMBKI 0F5Dh (12 spans).

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/unit_multi_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.mapfile import parse_map
from tpdecomp.disasm import disassemble

MU = """unit MU;
interface
procedure PA; far;
procedure PB; far;
procedure PC; far;
implementation
var T: Text;
{$S-}
procedure PA;
begin
  WriteLn(T, 'alpha-one');
  WriteLn(T, 'alpha-two');
end;
procedure PB;
begin
  WriteLn(T, 'beta-one');
  WriteLn(T, 'beta-two');
end;
procedure PC;
begin
  WriteLn(T, 'gamma-one');
  WriteLn(T, 'gamma-two');
end;
{$S+}
end.
"""

DRIVER = """program MUD;
uses MU;
begin
  PA; PB; PC;
end.
"""

if __name__ == "__main__":
    # A dummy object forces /GD, so the linker MAP is produced.
    from tpdecomp.omf import make_binary_object
    obj = {"DUMMY.OBJ": make_binary_object(b"\x90", "DUMMY")}
    out = dosbox.compile_make("7.01", {"MU": MU, "MUD": DRIVER}, "MUD",
                              objects=obj, timeout=600)
    if "MUD.EXE" not in out:
        print("FAILED", out.get("MUD.LOG", b"").decode("latin1"))
        raise SystemExit(1)
    data = out["MUD.EXE"]
    mz = parse_mz(data)
    link_map = parse_map(out["MUD.MAP"].decode("latin1"))
    print("segments:", {hex(s): n for s, n in link_map.segments.items()})
    mu_seg = next(s for s, n in link_map.segments.items()
                  if n.upper() == "MU")
    print("MU segment:", hex(mu_seg))
    pubs = {off: name for (seg, off), name in link_map.publics.items()
            if seg == mu_seg}
    print("MU publics:", {hex(o): n for o, n in sorted(pubs.items())})
    code = bytes(mz.image[mu_seg * 16:mu_seg * 16 + 0x400])
    # Show string bytes vs code: print raw hex in 16-byte rows with
    # printable ASCII annotated.
    for row in range(0, 0x300, 16):
        chunk = code[row:row + 16]
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        print("%04X %-47s %s" % (row, chunk.hex(" "), asc))
