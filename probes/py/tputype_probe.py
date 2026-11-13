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
var params), TYPTR (named/anonymous ^array), TYVAR
(variant tag type/labels bytes-free across Integer,
Byte, relabeled forms), TYPROC (procedural kind 0d06:
result/nargs/5-byte params).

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
    "TYPTR": ("{$D-}\nunit TYPTR;\ninterface\n"
              "type TB = array[0..7] of Char;\nP = ^TB;\n"
              "R = record\nB: ^TB;\nend;\n"
              "procedure Q(var X: P; var Y: R);\n"
              "implementation\nprocedure Q(var X: P; var Y: R);\n"
              "begin\nend;\nend.\n"),
    "TYVAR": ("{$D-}\nunit TYVAR;\ninterface\n"
              "type R = record\nA: Word;\ncase Integer of\n"
              "0: (X, Y: Word);\n1: (L: LongInt);\nend;\n"
              "R2 = record\nA: Word;\ncase Byte of\n"
              "0: (X, Y: Word);\n1: (L: LongInt);\nend;\n"
              "R3 = record\nA: Word;\ncase Integer of\n"
              "5: (X, Y: Word);\n7: (L: LongInt);\nend;\n"
              "procedure Q(var X: R; var Y: R2; var Z: R3);\n"
              "implementation\n"
              "procedure Q(var X: R; var Y: R2; var Z: R3);\n"
              "begin\nend;\nend.\n"),
    "TYPROC": ("{$D-}\nunit TYPROC;\ninterface\n"
               "type F1 = function(X: Word): Integer;\n"
               "F2 = function(var X: Word; Y: Byte): LongInt;\n"
               "P3 = procedure(X: Word);\n"
               "procedure Q(A: F1; B: F2; C: P3);\n"
               "implementation\n"
               "procedure Q(A: F1; B: F2; C: P3);\n"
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
assert struct.unpack_from("<H", data, info + 16)[0] == 79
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
    lo = struct.unpack_from("<H", data, info + 12)[0]
    hi = struct.unpack_from("<H", data, info + 16)[0]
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
        tag, scope = struct.unpack_from("<HH", data, pos + 9 + len(nm))
        flds.append((nm, off, tag, scope == syslink))
    fields[uname] = flds
    print(uname, "R: size=%d fields=%s" % (size, flds))
norm = {u: [(n, o, g if s else "slot") for n, o, g, s in f]
        for u, f in fields.items()}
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

# TYPTR: named vs anonymous pointer-to-array descriptors.
data = out["TYPTR.TPU"]
t = parse_tpu(data)
objs, syslink, ownlink = scopes(data, t, "TYPTR")
o, y, info = objs["TB"]
tbself = struct.unpack_from("<H", data, info)[0]
o, y, info = objs["P"]
assert y == 0x50, hex(y)
selfp, link, kind = typerec(data, info)
assert (link, kind) == (ownlink, 0x0D08), \
    (hex(link), hex(kind))
assert struct.unpack_from("<H", data, info + 6)[0] == 4
tself, tscope = struct.unpack_from("<HH", data, info + 12)
assert (tself, tscope) == (tbself, ownlink), \
    (hex(tself), hex(tbself))
print("TYPTR P: self=%04x kind=0d08 size=4 target=TB(%04x)" %
      (selfp, tbself))
o, y, info = objs["R"]
rsize = struct.unpack_from("<H", data, info + 6)[0]
assert rsize == 4
key = b"\x51\x01B"
pos = data.index(key, info + 28)
ln = data[pos + 1]
tag, scope = struct.unpack_from("<HH", data, pos + 9 + ln)
assert scope == ownlink, hex(scope)
base = pos + 9 + ln
assert struct.unpack_from("<H", data, base + 4)[0] == 0x0D08
assert struct.unpack_from("<H", data, base + 6)[0] == 4
tself, tscope = struct.unpack_from("<HH", data, base + 12)
assert (tself, tscope) == (tbself, ownlink)
print("TYPTR R.B: slot=%04x embedded ^TB kind=0d08 size=4" % tag)

# TYVAR: what a variant case keeps in the 0x50 (tag type?
# labels? arm grouping?) across an Integer vs Byte tag.
data = out["TYVAR.TPU"]
t = parse_tpu(data)
objs, syslink, ownlink = scopes(data, t, "TYVAR")
chains = {}
for nm in ("R", "R2", "R3"):
    o, y, info = objs[nm]
    assert y == 0x50, (nm, hex(y))
    selfp, link, kind = typerec(data, info)
    size = struct.unpack_from("<H", data, info + 6)[0]
    print("TYVAR %s: self=%04x kind=%04x size=%d hdr=%s" % (
        nm, selfp, kind, size, data[info:info + 28].hex(" ")))
    flds = []
    for fnm in ("A", "X", "Y", "L"):
        key = bytes((0x51, len(fnm))) + fnm.encode("latin1")
        pos = data.index(key, info + 28)
        ln = data[pos + 1]
        off = struct.unpack_from("<H", data, pos + 3 + ln)[0]
        tag, scope = struct.unpack_from("<HH", data, pos + 9 + ln)
        fself = struct.unpack_from("<H", data, pos + 7 + ln)[0]
        trail = struct.unpack_from("<H", data, pos + 13 + ln)[0]
        flds.append((fnm, off, tag, scope == syslink, fself, trail))
    chains[nm] = flds
    print("TYVAR %s fields=%s" % (nm, [(n, o, hex(g), s) for n, o, g, s, _, _ in flds]))
flat = {u: [(n, o, g if s else "slot") for n, o, g, s, _, _ in f]
        for u, f in chains.items()}
assert flat["R"] == flat["R2"] == flat["R3"], \
    (flat["R"], flat["R2"], flat["R3"])
print("variant verdict: tag type and labels bytes-free is True")
assert [f[1] for f in chains["R"]] == [0, 2, 4, 2]
print("TYVAR overlap preserved (L@2 over X@2), tag type bytes-free")

# TYPROC: procedural type records (kind, result, nargs, params).
data = out["TYPROC.TPU"]
t = parse_tpu(data)
objs, syslink, ownlink = scopes(data, t, "TYPROC")
offs = sorted({o for o, _, _, _ in
               _hash_objects(data, t.hdr["full_hash"]
                             or t.hdr["hashtable"])})
want = {"F1": (0x012A, 1, [(0x013E, 0x02)]),
        "F2": (0x0152, 2, [(0x013E, 0x06), (0x0116, 0x02)]),
        "P3": (0, 1, [(0x013E, 0x02)])}
for name, (res, nargs, params) in want.items():
    o, y, info = objs[name]
    assert y == 0x50, (name, hex(y))
    selfp, link, kind = typerec(data, info)
    assert (link, kind) == (ownlink, 0x0D06), (name, hex(kind))
    assert struct.unpack_from("<H", data, info + 6)[0] == 4
    assert struct.unpack_from("<H", data, info + 8)[0] == o, \
        (name, hex(o))
    rtag, rscope = struct.unpack_from("<HH", data, info + 12)
    if res == 0:
        assert (rtag, rscope) == (0, 0), name
    else:
        assert (rtag, rscope) == (res, syslink), (name, hex(rtag))
    assert struct.unpack_from("<H", data, info + 16)[0] == nargs, name
    for k, (ptag, passing) in enumerate(params):
        base = info + 18 + 5 * k
        tag, scope = struct.unpack_from("<HH", data, base)
        assert (tag, scope, data[base + 4]) == \
            (ptag, syslink, passing), (name, k)
    bound = next(x for x in offs if x > info)
    assert bound - info == 18 + 5 * nargs, (name, bound - info)
    print("TYPROC %s: procedural result=%04x nargs=%d" %
          (name, res, nargs))
print("tputype: OK")
