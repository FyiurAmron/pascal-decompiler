"""Probe {$G+} shell regeneration and wrapper layout (7.01 and 7.0).

Vision docs/visions/vision_gplusconvert.md: the conversion
gates drop a span's frame and let TPC regenerate it from the
recovered header/locals, today only for the {$G-} spellings.
Battery:

  GPA/GPB/GPC/GPD - parameterized heads under regeneration:
    assembler; and begin-mode procedures with parameters
    (and locals) under {$G+}{$S-}, {$G+}{$S+}, {$G-}{$S-}.
    Pins the head/tail bytes TPC emits from a header alone.
  GWU/GWP - PAS+OBJ wrapper layout: a unit whose only code
    is a {$L} OBJ (marker routine at offset 0) plus one own
    far procedure and an initialization section. Pins where
    TPC places OBJ bytes, own code, and the compiled init
    routine inside the unit segment, and what the startup
    init call targets.
  GPE/GPF - constant-argument and multiply/shift spellings
    under {$G+} vs {$G-} (push imm vs register forms).

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/gplusregen_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
from tpdecomp.omf import make_binary_object

FRAMES = {
    "GPA": "program GPA;\n{$G+}{$S-}\nvar G: Word;\n"
           "procedure P(A: Word; B: Byte); assembler;\n"
           "asm\n  nop\nend;\nbegin\n  P(1, 2);\nend.\n",
    "GPB": "program GPB;\n{$G+}{$S-}\nvar G: Word;\n"
           "procedure P(A: Word);\nvar L1, L2: Integer;\nbegin\n"
           "  L1 := A; L2 := L1 + 1; G := L2;\nend;\n"
           "begin\n  P(1);\nend.\n",
    "GPC": "program GPC;\n{$G+}{$S+}\nvar G: Word;\n"
           "procedure P(A: Word);\nvar L1, L2: Integer;\nbegin\n"
           "  L1 := A; L2 := L1 + 1; G := L2;\nend;\n"
           "begin\n  P(1);\nend.\n",
    "GPD": "program GPD;\n{$G-}{$S-}\nvar G: Word;\n"
           "procedure P(A: Word; B: Byte); assembler;\n"
           "asm\n  nop\nend;\nbegin\n  P(1, 2);\nend.\n",
}

PADS = {
    "GPG": "program GPG;\n{$G+}{$S-}\nvar G: Word;\n"
           "procedure P;\nvar Frame: array[0..129] of Byte;\nbegin\n"
           "  asm nop end;\n  G := Frame[3];\nend;\n"
           "begin\n  P;\nend.\n",
    "GPH": "program GPH;\n{$G+}{$S-}\nvar G: Word;\n"
           "procedure P(A: Word);\nvar Frame: array[0..3] of Byte;\n"
           "begin\n  asm nop end;\n  G := A + Frame[1];\nend;\n"
           "begin\n  P(1);\nend.\n",
}

ARGS = {
    "GPE": "program GPE;\n{$G+}{$S-}\nvar W: Word;\n"
           "procedure P(A: Word);\nbegin\n  W := W + A;\nend;\n"
           "begin\n  P(3); P(300); W := W * 5; W := W shl 3;\nend.\n",
    "GPF": "program GPF;\n{$G-}{$S-}\nvar W: Word;\n"
           "procedure P(A: Word);\nbegin\n  W := W + A;\nend;\n"
           "begin\n  P(3); P(300); W := W * 5; W := W shl 3;\nend.\n",
}

MARKER = b"\x55\x89\xe5\x90\xc9\xcb"          # push/mov/nop/leave/retf
WRAP = {
    "GWU": "unit GWU;\n{$G+}{$S-}\ninterface\n"
           "procedure GWOBJ; far;\nprocedure GWOWN; far;\n"
           "{$L GWU.OBJ}\nimplementation\n"
           "procedure GWOBJ; external;\n"
           "procedure GWOWN;\nbegin\nend;\n"
           "begin\n  GWOWN;\nend.\n",
    "GWP": "program GWP;\n{$G+}{$S-}\nuses GWU;\nbegin\n"
           "  GWOBJ; GWOWN;\nend.\n",
}


def load(out, name):
    exe = out.get(name + ".EXE")
    if exe is None:
        log = out.get(name + ".LOG", b"").decode("latin1", "replace")
        raise SystemExit(f"{name} rejected: {log[-300:]}")
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    relocs = {l - lo for l in mz.reloc_linear() if lo <= l < hi}
    used = max(len(seg.rstrip(b"\x00")),
               max((r + 2 for r in relocs), default=0))
    return mz, seg, disassemble(seg[:used], 0, relocs)


def check_frames(version):
    out = dosbox.compile_all(version, FRAMES, timeout=300)
    for name in FRAMES:
        mz, seg, insns = load(out, name)
        head = [i.text for i in insns[:3]]
        tail = next(i for i in insns if i.mnemonic in ("ret", "retf"))
        prev = insns[insns.index(tail) - 1]
        print(version, name, "head", head, "tail", prev.text, tail.text,
              tail.raw.hex())
        return_bytes = {"GPA": 4, "GPB": 2, "GPC": 2, "GPD": 4}[name]
        assert int.from_bytes(tail.raw[1:3], "little") == return_bytes
        if name in ("GPA", "GPB", "GPC"):
            assert prev.text == "leave", (version, name, prev.text)
        else:
            assert prev.text == "pop bp", (version, name, prev.text)
    mz, seg, insns = load(out, "GPB")
    assert insns[0].text == "enter 4, 0", (version, insns[0].text)
    mz, seg, insns = load(out, "GPC")
    assert [i.text for i in insns[:2]] == ["push bp", "mov bp, sp"]
    print(version, "parameterized regeneration heads pinned")


def check_pads(version):
    out = dosbox.compile_all(version, PADS, timeout=300)
    for name, want in (("GPG", 130), ("GPH", 4)):
        mz, seg, insns = load(out, name)
        assert insns[0].mnemonic == "enter" \
            and int.from_bytes(insns[0].raw[1:3], "little") == want, \
            (version, name, insns[0].text)
        tail = next(i for i in insns if i.mnemonic in ("ret", "retf"))
        assert insns[insns.index(tail) - 1].text == "leave"
        print(version, name, "pad decl sizes enter to", want)


def check_args(version):
    out = dosbox.compile_all(version, ARGS, timeout=300)
    texts = {}
    for name in ARGS:
        mz, seg, insns = load(out, name)
        body = [i for i in insns if i.addr >= mz.ip]
        texts[name] = [(i.raw.hex(), i.text) for i in body]
        print(version, name, texts[name])
    plus = {raw for raw, _ in texts["GPE"]}
    minus = {raw for raw, _ in texts["GPF"]}
    print(version, "G+-only raws:", sorted(plus - minus))
    print(version, "G--only raws:", sorted(minus - plus))


GPOS = {
    "GUA": "{$G+}{$S-}\nunit GUA;\ninterface\nprocedure PA;\n"
           "implementation\nprocedure PA;\nvar X, Y: Integer;\n"
           "begin\n  X := 1; Y := X;\nend;\nend.\n",
    "GUB": "unit GUB;\n{$G+}{$S-}\ninterface\nprocedure PB;\n"
           "implementation\nprocedure PB;\nvar X, Y: Integer;\n"
           "begin\n  X := 1; Y := X;\nend;\nend.\n",
    "GUC": "unit GUC;\ninterface\nprocedure PC;\nimplementation\n"
           "{$G+}{$S-}\nprocedure PC;\nvar X, Y: Integer;\n"
           "begin\n  X := 1; Y := X;\nend;\nend.\n",
    "GUD": "unit GUD;\ninterface\nprocedure PD;\nprocedure PE;\n"
           "implementation\nprocedure PD;\nvar X, Y: Integer;\n"
           "begin\n  X := 1; Y := X;\nend;\n{$G+}{$S-}\n"
           "procedure PE;\nvar X, Y: Integer;\n"
           "begin\n  X := 1; Y := X;\nend;\nend.\n",
}


def check_gpos(version):
    out = dosbox.compile_all(version, GPOS, timeout=300)
    for name, ok in (("GUA", True), ("GUB", True),
                     ("GUC", False), ("GUD", False)):
        got = out.get(name + ".TPU") is not None
        log = out.get(name + ".LOG", b"").decode("latin1", "replace")
        assert got == ok, (version, name, log[-200:])
        if not ok:
            assert "Error 17" in log, (version, name, log[-200:])
    print(version, "{$G} is global: header-adjacent only")


def check_wrap(version):
    obj = make_binary_object(MARKER, "GWU0",
                             extra_publics={"GWOBJ": 0})
    out = dosbox.compile_all(version, WRAP, timeout=300,
                             objects={"GWU.OBJ": obj})
    exe = out.get("GWP.EXE")
    if exe is None:
        for k, v in out.items():
            if k.endswith(".LOG"):
                print(k, v.decode("latin1", "replace")[-250:])
        raise SystemExit("GWP rejected")
    mz = parse_mz(exe)
    mapa = out.get("GWP.MAP", b"").decode("latin1", "replace")
    print(version, "ranges:", [(hex(a), hex(b))
                                for a, b in mz.relocation_segment_ranges()])
    for line in mapa.splitlines():
        if any(k in line for k in ("GWU", "GWOBJ", "GWOWN")):
            print("  MAP:", line.strip())
    pos = mz.image.find(MARKER)
    print(version, f"marker at image {pos:#x} (para {pos//16:#x} "
                   f"off {pos%16:#x})")
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    relocs = {l - lo for l in mz.reloc_linear() if lo <= l < hi}
    insns = disassemble(seg[mz.ip:], mz.ip, relocs)
    for i in insns[:8]:
        print(f"  entry {i.addr:04X} {i.raw.hex():12s} {i.text} far={i.far_call}")


for v in ("7.01", "7.0"):
    check_frames(v)
    check_pads(v)
    check_gpos(v)
    check_args(v)
    check_wrap(v)
print("GPLUSREGEN-PROBE-OK")
