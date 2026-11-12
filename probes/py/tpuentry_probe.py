"""Probe BASM call/jmp shapes against TPU relocs (7.01, 7.0).

CRT's bodies need six spellings the row engine must emit:
far System calls, own-far calls, far entry records, jumps
to routines, return appending, and the push-cs protocol.
Each case reports raw code bytes plus reloc records; the
run fails if any case's verdict line is missing.

Cases: EQ1 (BASM call Reset: rejected, Error 160),
EQ2B (own far/near/Pascal calls: all far-direct; far kept
from the interface decl; code_type bits), EQ2C (impl-only
far assembler: legal), EQ4 (BASM jmp to a routine: far
jmp), EQ4B (jmp near/far ptr), EQ5 (assembler bodies
without ret / with ret / with jmp tail: TPC appends CB),
EQ5C (near-jmp tail: CB appended too), EQ6B (push cs +
call far keeps both; call near ptr far goes E8).

Pinned code_type bits: 0x01 far, 0x08 external, 0x80
assembler (CRT's 0x09 is far+external, ours 0x81
far+assembler). `far` cannot be restated in the
implementation (Error 36, found via dropped EQ2/EQ6).

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/tpuentry_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.tpu import _hash_objects, parse_tpu

CASES = {
    "EQ1": ("unit EQ1;\ninterface\nprocedure Q;\nimplementation\n"
            "procedure Q; assembler;\nasm\n  call Reset\nend;\n"
            "end.\n"),
    "EQ4": ("unit EQ4;\ninterface\nprocedure F;\nprocedure Q;\n"
            "implementation\nprocedure F; assembler;\nasm\n  mov ax, 1\n"
            "end;\nprocedure Q; assembler;\nasm\n  jmp F\nend;\n"
            "end.\n"),
    "EQ5": ("unit EQ5;\ninterface\nprocedure R1;\nprocedure R2;\n"
            "procedure JTX;\nprocedure F;\nimplementation\n"
            "procedure R1; assembler;\nasm\n  mov ax, 1\nend;\n"
            "procedure R2; assembler;\nasm\n  mov ax, 1\n  ret\nend;\n"
            "procedure F; assembler;\nasm\n  mov ax, 2\nend;\n"
            "procedure JTX; assembler;\nasm\n  mov ax, 1\n  jmp F\nend;\n"
            "end.\n"),
    "EQ2B": ("unit EQ2B;\ninterface\nprocedure F; far;\nprocedure N;\n"
             "procedure P;\nprocedure Q;\nimplementation\n"
             "procedure F; assembler;\nasm\n  mov ax, 1\nend;\n"
             "procedure N; assembler;\nasm\n  mov ax, 2\nend;\n"
             "procedure P;\nbegin\nend;\n"
             "procedure Q; assembler;\nasm\n  call F\n  call N\n"
             "  call P\nend;\n"
             "end.\n"),
    "EQ2C": ("unit EQ2C;\ninterface\nprocedure Q;\nimplementation\n"
             "procedure G; far; assembler;\nasm\n  mov ax, 1\nend;\n"
             "procedure Q; assembler;\nasm\n  call G\nend;\n"
             "end.\n"),
    "EQ4B": ("unit EQ4B;\ninterface\nprocedure F;\nprocedure Q;\n"
             "procedure Q2;\nimplementation\n"
             "procedure F; assembler;\nasm\n  mov ax, 1\nend;\n"
             "procedure Q; assembler;\nasm\n  jmp near ptr F\nend;\n"
             "procedure Q2; assembler;\nasm\n  jmp far ptr F\nend;\n"
             "end.\n"),
    "EQ5C": ("unit EQ5C;\ninterface\nprocedure F;\nprocedure Q;\n"
             "implementation\nprocedure F; assembler;\nasm\n  mov ax, 1\n"
             "end;\nprocedure Q; assembler;\nasm\n  mov ax, 2\n"
             "  jmp near ptr F\nend;\n"
             "end.\n"),
    "EQ6B": ("unit EQ6B;\ninterface\nprocedure F; far;\nprocedure Q;\n"
             "procedure Q2;\nimplementation\n"
             "procedure F; assembler;\nasm\n  mov ax, 1\nend;\n"
             "procedure Q; assembler;\nasm\n  push cs\n  call F\nend;\n"
             "procedure Q2; assembler;\nasm\n  call near ptr F\nend;\n"
             "end.\n"),
}


def report(version, uname, blob):
    t = parse_tpu(blob)
    byentry = {p.entry: p.name for p in t.procs}
    print("== %s %s" % (version, uname))
    for b in t.blocks:
        starts = sorted((e.offset, e.index) for e in t.entries
                        if e.block == b.index)
        print("  blk%d code=%s" % (b.index, b.code.hex(" ")))
        for r in b.relocs:
            print("    +%x %s %s rb=%d ro=%#x u=%d" % (
                r.offset, r.ref, r.target, r.rblock, r.roffset,
                r.unit_num))
        print("    entries:", [(hex(o), byentry.get(i, "?"))
                               for o, i in starts])
    objs = {n: (o, y, i) for o, y, n, i in
            _hash_objects(blob, t.hdr["full_hash"] or t.hdr["hashtable"])}
    for n in ("F", "N", "P", "G", "Q", "R1", "R2", "JTX", "Q2"):
        if n in objs and objs[n][1] == 0x52:
            print("    proc %s code_type=%02x" % (n, blob[objs[n][2]]))


def check(version, uname, blob):
    t = parse_tpu(blob)
    byentry = {p.entry: p.name for p in t.procs}
    entryof = {p.name: p.entry for p in t.procs}
    own = t.self_unit_num

    def code(name):
        return t.blocks[t.entries[entryof[name]].block].code

    def relocs(name):
        return t.blocks[t.entries[entryof[name]].block].relocs

    def ctype(name):
        objs = {n: (o, y, i) for o, y, n, i in
                _hash_objects(blob,
                              t.hdr["full_hash"] or t.hdr["hashtable"])}
        assert objs[name][1] == 0x52, (version, uname, name)
        return blob[objs[name][2]]

    def one_reloc(rs, ref, target, entry, tag):
        assert len(rs) == 1, (version, uname, tag, len(rs))
        r = rs[0]
        assert (r.ref, r.target, r.rblock, r.roffset,
                r.unit_num) == (ref, target, entry * 8, 0, own), \
            (version, uname, tag, r.ref, r.target, r.rblock,
             r.roffset, r.unit_num)

    if uname == "EQ2B":
        assert code("Q") == bytes.fromhex("9a00000000" * 3 + "cb"), \
            (version, code("Q").hex(" "))
        rs = relocs("Q")
        assert len(rs) == 3, (version, len(rs))
        for r, want in zip(rs, (1, 2, 3)):
            assert (r.ref, r.target, r.rblock, r.unit_num) == \
                ("pointer", "code", want * 8, own), (version, want)
        assert ctype("F") == 0x81, version
        assert ctype("N") == 0x81, version
        assert ctype("P") == 0x01, version
        assert ctype("Q") == 0x81, version
    elif uname == "EQ2C":
        assert code("Q") == bytes.fromhex("9a00000000cb"), version
        one_reloc(relocs("Q"), "pointer", "code", entryof["G"], "Q")
        assert ctype("G") == 0x81, version
    elif uname == "EQ4":
        assert code("Q") == bytes.fromhex("ea00000000cb"), version
        one_reloc(relocs("Q"), "pointer", "code", entryof["F"], "Q")
        assert ctype("F") == 0x81 and ctype("Q") == 0x81, version
    elif uname == "EQ4B":
        assert code("Q") == bytes.fromhex("e90000cb"), version
        one_reloc(relocs("Q"), "relative", "code", entryof["F"],
                  "Q")
        assert code("Q2") == bytes.fromhex("ea00000000cb"), version
        one_reloc(relocs("Q2"), "pointer", "code", entryof["F"],
                  "Q2")
    elif uname == "EQ5":
        assert code("R1") == bytes.fromhex("b80100cb"), version
        assert code("R2") == bytes.fromhex("b80100cbcb"), version
        assert code("JTX") == bytes.fromhex("b80100ea00000000cb"), \
            version
        one_reloc(relocs("JTX"), "pointer", "code", entryof["F"],
                  "JTX")
    elif uname == "EQ5C":
        assert code("Q") == bytes.fromhex("b80200e90000cb"), version
        one_reloc(relocs("Q"), "relative", "code", entryof["F"],
                  "Q")
    elif uname == "EQ6B":
        assert code("Q") == bytes.fromhex("0e9a00000000cb"), version
        one_reloc(relocs("Q"), "pointer", "code", entryof["F"], "Q")
        assert code("Q2") == bytes.fromhex("e80000cb"), version
        one_reloc(relocs("Q2"), "relative", "code", entryof["F"],
                  "Q2")
    print(version, uname, "pinned")


for version in ("7.01", "7.0"):
    out = dosbox.compile_all(version, CASES, timeout=600)
    for uname in CASES:
        blob = out.get(uname + ".TPU")
        if blob is None:
            print("== %s %s COMPILE-FAIL" % (version, uname))
            print("   LOG:", out.get(uname + ".LOG", b"")[-300:])
            assert uname == "EQ1", (version, uname)
            assert b"Error 160" in out.get(uname + ".LOG", b""), \
                (version, uname)
            print(version, uname, "BASM-name rejection pinned")
            continue
        report(version, uname, blob)
        check(version, uname, blob)
print("verdicts: EQ1_EQ2B_EQ2C_EQ4_EQ4B_EQ5_EQ5C_EQ6B reported")
print("tpuentry: OK")
