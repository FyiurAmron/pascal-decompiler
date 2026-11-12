"""Probe TPU proc spellings: code_type byte, entries, signature records (7.01, 7.0).

CRT.TPU carries far frameless bodies with code_type 0x09 and arg counts but
no recovered params; byte-perfect rebuild needs the spelling that produces
that byte plus the signature-record encoding params come back from. Each
case compiles one unit with one probe proc; the report reads back code_type,
nargs, entry block/offset, code bytes, and the raw symbol-record bytes.

Cases (P = proc spelling, S = signature shape):
  P-PLAIN: begin/end body. P-ASMBODY: begin asm/end body.
  P-ASM: assembler directive. P-FAR-*: {$F+} variants of each.
  P-FDIR-*: `far` directive variants (far is not repeated in the
  implementation header: Error 36; the model bit stays clear).
  P-INLINE: inline bytes (no entry, no code). P-EXT: external plus
  $L OBJ (the CRT shape: code_type 0x9, OBJ bytes embedded as a
  code block, undeclared OBJ publics leaking in as 0x8).
  S-ARGS: value/var/const params plus a function
  result (the record bytes are the finding, asserted only for shape).

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/tpuproc_probe.py
"""
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.omf import make_binary_object
from tpdecomp.tpu import _hash_objects, parse_tpu


def mkunit(uname, decl, body="", impl_decl=None):
    return (f"unit {uname};\ninterface\n{decl}\n"
            f"implementation\n{impl_decl or decl}\n{body}\nend.\n")


CASES = {
    "PPLAIN": mkunit("PPLAIN", "procedure P;", "begin\nend;"),
    "PPBODY": mkunit("PPBODY", "procedure P;",
                     "begin\n  asm\n    mov ax, bx\n  end;\nend;"),
    "PPASM": mkunit("PPASM", "procedure P;",
                    "asm\n  mov ax, bx\nend;",
                    impl_decl="procedure P; assembler;"),
    "PFARPL": "{$F+}\n" + mkunit("PFARPL", "procedure P;", "begin\nend;"),
    "PFARAB": "{$F+}\n" + mkunit(
        "PFARAB", "procedure P;",
        "begin\n  asm\n    mov ax, bx\n  end;\nend;"),
    "PFARAS": "{$F+}\n" + mkunit("PFARAS", "procedure P;",
                                  "asm\n  mov ax, bx\nend;",
                                  impl_decl="procedure P; assembler;"),
    "PPINLN": ("unit PPINLN;\ninterface\nprocedure P; inline($8B/$D8);\n"
                   "implementation\nend.\n"),
    "PEXT": ("unit PEXT;\ninterface\nprocedure P(A: Word);\n"
             "implementation\n{$L E.OBJ}\nprocedure P; external;\n"
             "procedure Break;\nbegin\nend;\nbegin\nend.\n"),
    "PFDIRP": mkunit("PFDIRP", "procedure P; far;", "begin\nend;",
                    impl_decl="procedure P;"),
    "PFDIRB": mkunit("PFDIRB", "procedure P; far;",
                     "begin\n  asm\n    mov ax, bx\n  end;\nend;",
                    impl_decl="procedure P;"),
    "PFDIRA": mkunit("PFDIRA", "procedure P; far;",
                     "asm\n  mov ax, bx\nend;",
                     impl_decl="procedure P; assembler;"),
    "SARGS": mkunit("SARGS", "procedure P(A: Word; var B: Byte; const C: Integer);\n"
                              "function F(X: Char): Boolean;",
                    "begin\nend;\n"
                    "function F(X: Char): Boolean;\nbegin\n  F := True;\nend;",
                    impl_decl="procedure P(A: Word; var B: Byte; const C: Integer);"),
}


def _proc_record(data, t, name):
    from tpdecomp.tpu import PROC_ID
    objs = _hash_objects(data, t.hdr["full_hash"] or t.hdr["hashtable"])
    for off, typ, nm, info in objs:
        if typ == PROC_ID[t.version] and nm == name:
            return off, info
    return None, None


EXT_OBJ = make_binary_object(b"\x90" * 32, "P",
                             extra_publics={"F": 16})

for version in ("7.01", "7.0"):
    out = dosbox.compile_all(version, CASES, timeout=600,
                             objects={"E.OBJ": EXT_OBJ})
    for uname, want in (("PPLAIN", "P"), ("PPBODY", "P"), ("PPASM", "P"),
                        ("PFARPL", "P"), ("PFARAB", "P"), ("PFARAS", "P"),
                        ("PFDIRP", "P"), ("PFDIRB", "P"), ("PFDIRA", "P"),
                        ("PPINLN", "P")):
        blob = out.get(uname + ".TPU")
        assert blob is not None, (version, uname,
                                  out.get(uname + ".LOG", b"")[-300:])
        t = parse_tpu(blob)
        assert len(t.procs) == 1, (version, uname, t.procs)
        p = t.procs[0]
        entries = [(e.block, hex(e.offset)) for e in t.entries]
        codes = " ".join(b.code.hex(" ") for b in t.blocks)
        print(f"{version} {uname}: code_type={p.code_type:#x} "
              f"nargs={p.num_args} asm={p.assembler} entries={entries}")
        print(f"  code: {codes}")
    blob = out.get("PEXT.TPU")
    assert blob is not None, (version, out.get("PEXT.LOG", b"")[-300:])
    t = parse_tpu(blob)
    got = {p.name: p.code_type for p in t.procs}
    # Undeclared OBJ publics leak in as impl-only externals.
    assert got == {"P": 0x09, "Break": 0x00, "F": 0x08}, (version, got)
    sizes = sorted(len(b.code) for b in t.blocks)
    assert sizes[-1] == 32, (version, sizes)
    print(f"{version} PEXT: {got}, OBJ block embedded")
    blob = out.get("SARGS.TPU")
    assert blob is not None, (version, out.get("SARGS.LOG", b"")[-300:])
    t = parse_tpu(blob)
    for pname in ("P", "F"):
        off, info = _proc_record(blob, t, pname)
        assert off is not None, (version, pname)
        print(f"{version} SARGS.{pname}: rec={blob[info:info + 24].hex(' ')}")
print("tpuproc: OK")
