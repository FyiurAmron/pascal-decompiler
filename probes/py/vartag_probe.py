"""Probe TPU variable type tags (T1).

A unit with variables of known types compiles under 7.01 and 7.0; T1 dumps
the type tag of each variable symbol plus block sizes, mapping tags to kinds
(byte/word/longint/string/file/array/record) and showing pad bytes (blocks
are even-sized). Run: TMPDIR=build/tmp PYTHONPATH=.:tests
python3 probes/py/vartag_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.tpu import parse_tpu, _hash_objects, _r16

UNIT = """unit U1;
interface
var
  VB: Byte;
  VC: Char;
  VO: Boolean;
  VSI: ShortInt;
  VW: Word;
  VI: Integer;
  VL: LongInt;
  VR: Real;
  VP: Pointer;
  VS255: string[255];
  VS100: string[100];
  VS10: string[10];
  VS: string;
  VA: array[0..9] of Byte;
  FT: Text;
  FF: file;
  FR: file of Byte;
implementation
var
  IMPLB: Byte;
end.
"""

UNIT2 = """unit U2;
interface
var
  A, B, C: Byte;
  S: string[255];
implementation
end.
"""

UNIT3 = """unit U3;
interface
var
  T: Text;
  G: string[255];
  H: file;
implementation
end.
"""

UNIT4 = """unit U4;
interface
{$A-}
var
  A, B, C: Byte;
  S: string[255];
implementation
end.
"""


def dump(version, name, src):
    out = dosbox.compile_all(version, {name: src})
    if name + ".TPU" not in out:
        print(version, name, "FAILED:",
              out.get(name + ".LOG", b"").decode("latin1").splitlines()[:3])
        sys.exit(1)
    data = out[name + ".TPU"]
    t = parse_tpu(data)
    objs = _hash_objects(data, t.hdr["full_hash"] or t.hdr["hashtable"])
    print(f"== {version} {name}: blocks={[v.size for v in t.var_blocks]}")
    tags = {}
    for _, ty, var, info in objs:
        if ty != 0x51 or data[info] & ~1:
            continue
        idx = _r16(data, info + 3) // 8
        tail = bytes(data[info + 5:info + 11]).hex(" ")
        print(f"    {var} blk={idx} off={_r16(data, info + 1)} "
              f"tail=[{tail}]")
        tags[var] = (data[info + 7], idx, _r16(data, info + 1))
    return t, tags


def check(version):
    t, tags = dump(version, "U1", UNIT)
    assert [v.size for v in t.var_blocks] == [1170, 2]
    assert tags["VSI"][0] == 0x02
    assert tags["VI"][0] == 0x2A
    assert tags["VL"][0] == 0x52
    assert tags["FT"][0] == 0x96
    _, u2 = dump(version, "U2", UNIT2)
    assert tags["VS255"][0] != u2["S"][0]
    _, u3 = dump(version, "U3", UNIT3)
    assert u3["T"][0] == 0x96
    assert u3["G"][0] != tags["VS255"][0]
    t4, u4 = dump(version, "U4", UNIT4)
    assert u4["S"][2] == 3
    assert [v.size for v in t4.var_blocks] == [260]


if __name__ == "__main__":
    check("7.01")
    check("7.0")
    print("T1-PROBE-OK")
