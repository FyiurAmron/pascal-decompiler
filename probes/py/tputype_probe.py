"""Probe 7.0 interface type records and slot tags (DOS.TPU vision).

Compiles small units exercising string/array/record types,
untyped var params, and open-string params; reports the raw
0x50 record layout, the sig slot rule, and the field
grouping verdict. Type refs are (tag, scope-link) pairs
where the link is the owning unit's 0x53 record offset, so
every assert resolves the two unit records first.

Cases: TYSTR (string[79], open string), TYARR (char/byte
arrays), TYREC (grouped fields, nested array, string
field), TYREC2 (same fields split), TYFILE (untyped/file
var params).

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/tputype_probe.py
"""
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.tpu import _hash_objects, parse_tpu

CASES = {
    "TYSTR": ("{$D-}\nunit TYSTR;\ninterface\ntype S79 = string[79];\n"
              "procedure P(X: S79);\n"
              "function F(Y: string): string;\n"
              "implementation\nprocedure P(X: S79);\nbegin\nend;\n"
              "function F(Y: string): string;\nbegin\nF := Y;\nend;\n"
              "end.\n"),
    "TYARR": ("{$D-}\nunit TYARR;\ninterface\ntype B = array[0..127] of Char;\n"
              "C = array[1..21] of Byte;\n"
              "procedure P(var X: B; Y: C);\n"
              "implementation\nprocedure P(var X: B; Y: C);\n"
              "begin\nend;\nend.\n"),
    "TYREC": ("{$D-}\nunit TYREC;\ninterface\ntype R = record\n"
              "AX, BX: Word;\nC: Byte;\nF: array[1..3] of Byte;\n"
              "N: string[12];\nT: LongInt;\nend;\n"
              "procedure P(var X: R);\n"
              "implementation\nprocedure P(var X: R);\n"
              "begin\nend;\nend.\n"),
    "TYREC2": ("{$D-}\nunit TYREC2;\ninterface\ntype R = record\n"
               "AX: Word;\nBX: Word;\nC: Byte;\n"
               "F: array[1..3] of Byte;\nN: string[12];\nT: LongInt;\n"
               "end;\nprocedure P(var X: R);\n"
               "implementation\nprocedure P(var X: R);\n"
               "begin\nend;\nend.\n"),
    "TYFILE": ("{$D-}\nunit TYFILE;\ninterface\n"
               "procedure P(var F; X: Word);\n"
               "procedure Q(var G: file; var T: Text);\n"
               "implementation\nprocedure P(var F; X: Word);\n"
               "begin\nend;\nprocedure Q(var G: file; var T: Text);\n"
               "begin\nend;\nend.\n"),
}


def objects(data, t):
    return {n: (o, y, i) for o, y, n, i in
            _hash_objects(data, t.hdr["full_hash"] or t.hdr["hashtable"])}


def scopes(data, t, uname):
    objs = objects(data, t)
    syslink = objs["System"][2]
    ownlink = objs[uname][2]
    assert objs["System"][1] == 0x53 and objs[uname][1] == 0x53
    return objs, syslink, ownlink


def typerec(data, info):
    return struct.unpack_from("<HHH", data, info)


out = dosbox.compile_all("7.0", CASES, timeout=600)
for uname in CASES:
    assert uname + ".TPU" in out, (uname,
                                   out.get(uname + ".LOG", b"")[-300:])

# TYSTR: string[79] record shape, slot rule, open-string tag.
data = out["TYSTR.TPU"]
t = parse_tpu(data)
objs, syslink, ownlink = scopes(data, t, "TYSTR")
o, y, info = objs["S79"]
assert y == 0x50, hex(y)
selfp, link, kind = typerec(data, info)
assert (link, kind) == (ownlink, 0x020C), \
    (hex(link), hex(ownlink), hex(kind))
assert struct.unpack_from("<H", data, info + 24)[0] == 79
print("TYSTR S79: self=%04x scope=own(%04x) maxlen=79 kind=0c02" %
      (selfp, ownlink))
o, y, info = objs["P"]
slot, pscope = struct.unpack_from("<HH", data, info + 24)
assert (slot, pscope) == (selfp, ownlink), (hex(slot), hex(pscope))
print("TYSTR P param slot=%04x scope=own (names S79)" % slot)
o, y, info = objs["F"]
rtag, rscope = struct.unpack_from("<HH", data, info + 18)
assert (rtag, rscope) == (0xBA, syslink), (hex(rtag), hex(rscope))
ptag, pscope = struct.unpack_from("<HH", data, info + 24)
assert (ptag, pscope) == (0xBA, syslink), (hex(ptag), hex(pscope))
print("TYSTR F result+param tag=ba scope=sys(%04x)" % syslink)

# TYARR: array kinds and bounds.
data = out["TYARR.TPU"]
t = parse_tpu(data)
objs, syslink, ownlink = scopes(data, t, "TYARR")
for name, want in (("B", (127, 0)), ("C", (21, 1))):
    o, y, info = objs[name]
    assert y == 0x50, (name, hex(y))
    selfp, link, kind = typerec(data, info)
    assert (link, kind) == (ownlink, 0x000C), \
        (name, hex(link), hex(kind))
    hi, lo = struct.unpack_from("<HH", data, info + 24)
    assert (hi, lo) == (want[0], want[1]), (name, hi, lo)
    print("TYARR %s: self=%04x scope=own bounds %d..%d kind=0c00" %
          (name, selfp, lo, hi))

# TYREC/TYREC2: field chains and the grouping verdict.
fields = {}
for uname in ("TYREC", "TYREC2"):
    data = out[uname + ".TPU"]
    t = parse_tpu(data)
    objs, syslink, ownlink = scopes(data, t, uname)
    o, y, info = objs["R"]
    assert y == 0x50, (uname, hex(y))
    selfp, link, kind = typerec(data, info)
    assert (link, kind) == (ownlink, 0x0002), (uname, hex(link))
    size = struct.unpack_from("<H", data, info + 6)[0]
    assert size == 2 + 2 + 1 + 3 + 13 + 4, (uname, size)
    flds = []
    for nm in ("AX", "BX", "C", "F", "N", "T"):
        key = bytes((0x51, len(nm))) + nm.encode("latin1")
        pos = data.index(key, info + 28)
        assert data[pos + 2 + len(nm)] == 0x08, (uname, nm)
        off = struct.unpack_from("<H", data, pos + 3 + len(nm))[0]
        tag, scope = struct.unpack_from("<HH", data, pos + 7 + len(nm))
        flds.append((nm, off, tag, scope == ownlink))
    fields[uname] = flds
    print(uname, "R: size=%d fields=%s" % (size, flds))
norm = {u: [(n, o, g) for n, o, g, _ in f] for u, f in fields.items()}
print("grouping verdict: grouped == split is",
      norm["TYREC"] == norm["TYREC2"])
for nm in ("AX", "BX", "C", "T"):
    f1 = next(f for f in fields["TYREC"] if f[0] == nm)
    f2 = next(f for f in fields["TYREC2"] if f[0] == nm)
    assert f1[1:3] == f2[1:3] and f1[3] and f2[3], (nm, f1, f2)
print("TYREC scalar fields match split form, all sys-scoped")

# TYFILE: untyped var tag, file/text tags in sigs.
data = out["TYFILE.TPU"]
t = parse_tpu(data)
objs, syslink, ownlink = scopes(data, t, "TYFILE")
o, y, info = objs["P"]
tag, scope = struct.unpack_from("<HH", data, info + 24)
assert (tag, scope, data[info + 28]) == (0x82, syslink, 0x06), \
    (hex(tag), hex(scope))
print("TYFILE P untyped var tag=82 scope=sys passing=var")
o, y, info = objs["Q"]
for k, want in enumerate((0x8A, 0x96)):
    tag, scope = struct.unpack_from("<HH", data, info + 24 + 5 * k)
    assert (tag, scope, data[info + 28 + 5 * k]) == (want, syslink, 0x06), \
        (k, hex(tag), hex(scope))
    print("TYFILE Q param%d tag=%02x scope=sys passing=var" % (k, want))
print("tputype: OK")
