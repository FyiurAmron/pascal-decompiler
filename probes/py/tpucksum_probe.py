"""Probe the $D- interface-checksum model (7.01, 7.0).

CRT rebuilds to 2 bytes (the 0x53 self-record checksum); the gap
is legitimate only if the model pins exactly what feeds it.
Every case is a $D- micro-unit under one shared unit name (so
names never confound); asserts compare checksums across
controlled pairs (filenames are checksum-free, CK-FILE).

Feeds: param lengths on non-last procs (CK-LEN), const names
and values (CK-CONST), types (CK-TYPE), unit name (CK-UNIT).
Free: param content (CK-CONTENT), last-proc params (CK-LAST),
comments, blanks, code, mtime, directives, grouping, impl
externals (CK-FREE*), filenames (CK-FILE).

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/tpucksum_probe.py
"""
import datetime
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.omf import make_binary_object
from tpdecomp.tpu import _hash_objects, parse_tpu


def cksum(blob, uname="CKU"):
    t = parse_tpu(blob)
    for _, typ, nm, info in _hash_objects(
            blob, t.hdr["full_hash"] or t.hdr["hashtable"]):
        if typ == 0x53 and nm.lower() == uname.lower():
            return blob[info + 2] | (blob[info + 3] << 8)
    raise AssertionError("no unit record")


IMPL = "procedure P;\nbegin\nend;\nfunction Q;\nbegin\nend;"


def mk(iface, unit="CKU", head="{$D-}", impl=None):
    return (f"unit {unit};\n{head}\ninterface\n{iface}\n"
            f"implementation\n{impl if impl is not None else IMPL}\nend.\n")


P = "procedure P(Bb: Word);\nfunction Q: Byte;"
CASES = {
    "K00": mk(P),
    "K01": mk(P.replace("Bb", "Cc")),
    "K02": mk(P.replace("Bb", "F")),
    "K03": mk("procedure P(Bb: Word);\nfunction Q(Xx: Byte): Byte;"),
    "K04": mk("procedure P(Bb: Word);\nfunction Q(Xxx: Byte): Byte;"),
    "K05": mk("const K = 5;\n" + P),
    "K06": mk("const J = 5;\n" + P),
    "K07": mk("const K = 6;\n" + P),
    "K08": mk(P.replace("Word", "Byte")),
    "K09": mk(P, unit="CKV"),
    "K10": mk(P, impl=IMPL.replace("begin\nend;",
                                   "begin\n  { c }\nend;", 1)),
    "K11": mk(P, impl=IMPL.replace("begin\nend;", "begin\n\nend;", 1)),
    "K12": mk(P, impl=IMPL.replace(
        "begin\nend;", "begin\n  asm\n    nop\n  end;\nend;", 1)),
    "K13": mk("procedure P(Bb, Cc: Byte);\nfunction Q: Byte;"),
    "K14": mk("procedure P(Bb: Byte; Cc: Byte);\nfunction Q: Byte;"),
    "K15": mk(P, head="{$D-}\n{$I-}"),
    "K16": mk(P),
    "K17": ("unit CKU;\n{$D-}\ninterface\nprocedure P;\n"
            "implementation\n{$L E17.OBJ}\nprocedure P; external;\n"
            "procedure P0000; external;\nend.\n"),
    "K18": ("unit CKU;\n{$D-}\ninterface\nprocedure P;\n"
            "implementation\n{$L E18.OBJ}\nprocedure P; external;\n"
            "procedure P21; external;\nend.\n"),
}
OBJ17 = make_binary_object(b"\x90" * 32, "P", extra_publics={"P0000": 8})
OBJ18 = make_binary_object(b"\x90" * 32, "P", extra_publics={"P21": 8})

for version in ("7.01", "7.0"):
    out = dosbox.compile_all(version, CASES, timeout=600,
                             objects={"E17.OBJ": OBJ17,
                                      "E18.OBJ": OBJ18},
                             mtimes={"K00": datetime.datetime(1992, 8, 8)})
    for name in CASES:
        assert name + ".TPU" in out, (version, name,
                                      out.get(name + ".LOG", b"")[-200:])
    h = {n: cksum(out[n + ".TPU"], "CKV" if n == "K09" else "CKU")
         for n in CASES}
    print(version, {k: hex(v) for k, v in sorted(h.items())})
    assert h["K01"] == h["K00"], version
    assert h["K02"] != h["K00"], version
    assert h["K04"] == h["K03"], version
    assert h["K06"] != h["K05"] and h["K07"] != h["K05"], version
    assert h["K08"] != h["K00"], version
    assert h["K09"] != h["K00"], version
    assert h["K10"] == h["K00"] and h["K11"] == h["K00"], version
    assert h["K12"] == h["K00"] and h["K14"] == h["K13"], version
    assert h["K15"] == h["K00"], version
    assert h["K16"] == h["K00"], version
    assert h["K17"] == h["K18"], version
print("tpucksum: OK")
