"""Probe $L OBJ fixup to TPU reloc mapping (7.01, 7.0).

CRT block 2 carries 84 relocs (offset to var/cs_const/ds_const, relative to
code, segment to var); the byte-perfect rebuild synthesizes its OBJ, so each
FIXUPP spelling must map to its TPU reloc exactly. Each case $Ls one small
hand-built OBJ (see make_binary_object offset/relative forms) and reports
the embedded block's bytes plus reloc records.

Cases: FX-SELF (self offset/segment, resolved on-disk), FX-VAR (EXTDEF unit
vars, zero on-disk), FX-VARNZ (EXTDEF var, nonzero on-disk: kept or
rewritten), FX-SYS (EXTDEF System var), FX-CALL (near call to a Pascal
proc), FX-TC (EXTDEF typed const), FX-TCNZ (EXTDEF const, nonzero
on-disk: ro = on-disk + symbol offset), FX-DATA (BSS DATA segment
refs), FX-EMPTY (zero-length DATA SEGDEF with a segment fixup:
imports as an empty var block).

Mapping (both toolchains): self offset/segment fixups become cs_const
relocs with on-disk roffset; EXTDEF var/typed-const fixups become var
resp. ds_const relocs with ro = on-disk + symbol offset; EXTDEF
System-var/typed-const fixups become ds_const; near calls to Pascal
procs become entry-relative; DATA SEGDEF imports as the next var
block (rblock 8), empty ones included.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/tpufixup_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.omf import make_binary_object
from tpdecomp.tpu import parse_tpu


def mkext(uname, head, uses=""):
    return (f"unit {uname};\ninterface\n{uses}{head}procedure P;\n"
            f"implementation\n{{$L {uname}.OBJ}}\nprocedure P; external;\n"
            f"end.\n")


CASES = {
    "FXSELF": mkext("FXSELF", ""),
    "FXVAR": mkext("FXVAR", "var VW: Word; VB: Byte;\n"),
    "FXVARNZ": mkext("FXVARNZ", "var VW: Word; VB: Byte;\n"),
    "FXSYS": mkext("FXSYS", ""),
    "FXCALL": ("unit FXCALL;\ninterface\nprocedure P;\nimplementation\n"
               "{$L FXCALL.OBJ}\nprocedure P; external;\n"
               "procedure Break;\nbegin\nend;\nend.\n"),
    "FXTYC": mkext("FXTYC",
                   "const TC: array[0..3] of Byte = (1,2,3,4);\n"),
    "FXTCNZ": mkext("FXTCNZ",
                    "const TA: Word = 7;\n  TB: Word = 9;\n"),
    "FXDATA": mkext("FXDATA", "var VW: Word;\n"),
    "FXEMPTY": mkext("FXEMPTY", ""),
}

LIT = b"LIT!"
SELF_CODE = b"\xb8\x08\x00\xbb\x00\x00\x90\x90" + LIT + b"\xcb"
VAR_CODE = b"\xa1\x00\x00\xbb\x00\x00\x8b\x0e\x00\x00\xc3"
VARNZ_CODE = b"\xa1\x34\x12\xbb\x00\x00\xc3"
SYS_CODE = b"\xa1\x00\x00\xc3"
CALL_CODE = b"\xe8\x00\x00\xc3"
TC_CODE = b"\xa1\x00\x00\xc3"

OBJECTS = {
    "FXSELF.OBJ": make_binary_object(SELF_CODE, "P",
                                     segment_relocations={4: None},
                                     offset_relocations={1: None}),
    "FXVAR.OBJ": make_binary_object(VAR_CODE, "P",
                                    segment_relocations={4: "VW"},
                                    offset_relocations={1: "VW", 8: "VB"}),
    "FXVARNZ.OBJ": make_binary_object(VARNZ_CODE, "P",
                                      offset_relocations={1: "VW"}),
    "FXSYS.OBJ": make_binary_object(SYS_CODE, "P",
                                    offset_relocations={1: "Seg0040"}),
    "FXCALL.OBJ": make_binary_object(CALL_CODE, "P",
                                     relative_relocations={1: "Break"}),
    "FXTYC.OBJ": make_binary_object(TC_CODE, "P",
                                    offset_relocations={1: "TC"}),
    "FXTCNZ.OBJ": make_binary_object(b"\xa1\x00\x00\xbb\x02\x00\xc3", "P",
                                     offset_relocations={1: "TA",
                                                         4: "TB"}),
    "FXDATA.OBJ": make_binary_object(b"\xa1\x04\x00\xbb\x00\x00\xc3", "P",
                                     data_size=8, data_offsets=[1],
                                     data_segments=[4]),
    "FXEMPTY.OBJ": make_binary_object(b"\xb8\x00\x00\xc3", "P",
                                      data_segments=[1]),
}


def _obj_block(t):
    for p in t.procs:
        if p.name == "P" and t.block_of(p) is not None:
            return t.block_of(p)
    raise AssertionError("no P block")


def _relocs(t):
    blk = _obj_block(t)
    return [(r.offset, r.ref, r.target, r.rblock, r.roffset)
            for r in blk.relocs]


for version in ("7.01", "7.0"):
    out = dosbox.compile_all(version, CASES, timeout=600,
                             objects=OBJECTS)
    for uname in CASES:
        assert uname + ".TPU" in out, (version, uname,
                                       out.get(uname + ".LOG", b"")[-300:])
    got = {}
    for uname in CASES:
        t = parse_tpu(out[uname + ".TPU"])
        got[uname] = _relocs(t)
        print(f"{version} {uname}: {got[uname]}")
    assert got["FXSELF"] == [(1, "offset", "cs_const", 0, 8),
                             (4, "segment", "cs_const", 0, 0)], got
    assert got["FXVAR"] == [(1, "offset", "var", 0, 0),
                            (4, "segment", "var", 0, 0),
                            (8, "offset", "var", 0, 2)], got
    assert got["FXVARNZ"] == [(1, "offset", "var", 0, 0x1234)], got
    assert got["FXSYS"] == [(1, "offset", "ds_const", 0, 0x42)], got
    t = parse_tpu(out["FXCALL.TPU"])
    bent = next(p.entry for p in t.procs if p.name == "Break")
    assert got["FXCALL"] == [(1, "relative", "code", bent * 8, 0)], got
    assert got["FXTYC"] == [(1, "offset", "ds_const", 0, 0)], got
    assert got["FXTCNZ"] == [(1, "offset", "ds_const", 0, 0),
                             (4, "offset", "ds_const", 0, 4)], got
    assert got["FXDATA"] == [(1, "offset", "var", 8, 4),
                             (4, "segment", "var", 8, 0)], got
    sizes = sorted(vb.size for vb in
                   parse_tpu(out["FXDATA.TPU"]).var_blocks)
    assert sizes == [2, 8], (version, sizes)
    assert got["FXEMPTY"] == [(1, "segment", "var", 0, 0)], got
    sizes = sorted(vb.size for vb in
                   parse_tpu(out["FXEMPTY.TPU"]).var_blocks)
    assert sizes == [0], (version, sizes)
print("tpufixup: OK")
