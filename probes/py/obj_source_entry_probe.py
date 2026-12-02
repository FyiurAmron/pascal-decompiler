"""Probe TP 7.0/7.01 OBJ far CALL/JMP into a Pascal source unit.

An OBJ transfer should follow its named entry when smart linking moves it.
Keep or drop the preceding Pad procedure and compare a segment-only fixup
with paired offset and segment fixups against a Pascal reference call.

Run: TMPDIR="$PWD/build/tmp" python3 probes/py/obj_source_entry_probe.py
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

import emu
from tpdecomp.mz import parse_mz
from tpdecomp.omf import make_binary_object

CALLEE = """unit Callee;
interface
procedure Pad;
procedure Target;
implementation
procedure Pad;
begin
end;
procedure Target;
begin
end;
end.
"""

CALLER = """unit Caller;
interface
procedure Invoke;
implementation
uses Callee;
{$L CALLER.OBJ}
procedure Invoke; external;
end.
"""


def build(version, pad, opcode, paired):
    main = ("program Probe;\nuses Caller, Callee;\nbegin\n"
            + ("  Pad;\n" if pad else "") + "  Invoke;\n  Target;\nend.\n")
    # The marker lets us find the transfer independent of unit placement.
    code = bytes.fromhex("90 90 90") + bytes((opcode,)) + bytes(4) + b"\xcb"
    obj = make_binary_object(
        code, "Invoke", segment_relocations={6: "Target"},
        offset_relocations={4: "Target"} if paired else None,
    )
    out = emu.compile_make(
        version, {"PROBE": main, "CALLEE": CALLEE, "CALLER": CALLER},
        "PROBE", objects={"CALLER.OBJ": obj}, timeout=30,
    )
    assert "PROBE.EXE" in out, out.get("PROBE.LOG")
    mz = parse_mz(out["PROBE.EXE"])
    sites = {para * 16 + offset for para, offset in mz.relocs}
    start = mz.image.index(code[:4])
    assert start + 6 in sites
    assert start + 4 not in sites
    # Find the final far call in the program, before the call to System.Halt.
    main_calls = sorted(
        site for site in sites
        if mz.cs * 16 + mz.ip <= site and mz.image[site - 3] == 0x9A
        and site < start
    )
    assert len(main_calls) >= 2, main_calls
    target_site = main_calls[-2]
    return bytes(mz.image[start + 4:start + 8]), bytes(mz.image[target_site - 2:target_site + 2])


if __name__ == "__main__":
    for version in ("7.0", "7.01"):
        for pad in (False, True):
            for opcode in (0x9A, 0xEA):
                for paired in (False, True):
                    actual, expected = build(version, pad, opcode, paired)
                    assert (actual == expected) == (paired or not pad)
                    print(version, pad, hex(opcode), paired, actual.hex(), expected.hex(), flush=True)
