"""Probe two-op chains, shl multiply-adds, and word div (7.01, 7.0).

Leftover BOMBKI arithmetic (visions vision_arithchain.md,
vision_shladd.md, vision_worddiv.md). Cases:

  AC1  `G := G - 25 + H` (Integer): must thread
       mov/sub-imm16/add-var/mov (left-associative order).
  SH1  `G := H * 2 + G` (Integer): must thread
       mov/shl-1/add-var/mov (multiplicand loads first).
  SH1b `G := G + H * 2` (Integer): must take the SAME
       threading as SH1 (TPC evaluates the multiply term
       first either way) - either spelling reproduces the
       bytes, so the row renders the threading order.
  DV1  `I := I div 4` (Integer): must thread
       mov/cwd/mov-cx-imm/idiv-cx/mov.
  DV0  `W := W div 4` (Word): must never emit cwd/idiv
       (a power-of-two Word quotient takes shr pairs) -
       pins the row's Integer-only gate.
  AI2  `D := D + S + 2` (Integer): must thread
       mov/add-var/inc/inc/mov (constant tail through
       inc mid-chain).
  AI1  `D := D + S + 1` (Integer): single inc mid-chain.
  SH4/SH8/SH16 `G := H * N + G`: repeats below 3,
       `mov cl` plus `shl ax, cl` at/above.
  SHR2/4/8/16 `W := W div K` (Word): shr repeats
       below 3, cl form at/above; SHRNS off-destination.
  DV2/3/8/16 `I := I div K` (Integer): idiv
       threading; DVNS off-destination; MOD4 the
       remainder twin (`idiv` plus `xchg ax, dx`).
  AI3  `D := D + S + 3` (Integer): must take add-imm3,
       never inc thrice - pins the inc range.
  AID1 `D := D + S - 1` (Integer): single dec mid-chain.
  AID2 `D := D + S - 2` (Integer): dec pair mid-chain.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/arithchain_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

CASES = {
    "AC1": "program AC1;\nvar G, H: Integer;\nbegin\n  G := 50;\n"
           "  H := 3;\n  G := G - 25 + H;\nend.\n",
    "SH1": "program SH1;\nvar G, H: Integer;\nbegin\n  G := 50;\n"
           "  H := 3;\n  G := H * 2 + G;\nend.\n",
    "SH1b": "program SH1b;\nvar G, H: Integer;\nbegin\n  G := 50;\n"
            "  H := 3;\n  G := G + H * 2;\nend.\n",
    "DV1": "program DV1;\nvar I: Integer;\nbegin\n  I := 100;\n"
           "  I := I div 4;\nend.\n",
    "DV0": "program DV0;\nvar W: Word;\nbegin\n  W := 100;\n"
           "  W := W div 4;\nend.\n",
    "SH4": "program SH4;\nvar G, H: Integer;\nbegin\n  G := 50;\n"
           "  H := 3;\n  G := H * 4 + G;\nend.\n",
    "SH8": "program SH8;\nvar G, H: Integer;\nbegin\n  G := 50;\n"
           "  H := 3;\n  G := H * 8 + G;\nend.\n",
    "SHR4": "program SHR4;\nvar W: Word;\nbegin\n  W := 100;\n"
            "  W := W div 4;\nend.\n",
    "SHR8": "program SHR8;\nvar W: Word;\nbegin\n  W := 100;\n"
            "  W := W div 8;\nend.\n",
    "DV8": "program DV8;\nvar I: Integer;\nbegin\n  I := 100;\n"
           "  I := I div 8;\nend.\n",
    "DV3": "program DV3;\nvar I: Integer;\nbegin\n  I := 100;\n"
           "  I := I div 3;\nend.\n",
    "DVNS": "program DVNS;\nvar I, J: Integer;\nbegin\n  I := 100;\n"
            "  J := I div 4;\nend.\n",
    "SH16": "program SH16;\nvar G, H: Integer;\nbegin\n  G := 50;\n"
            "  H := 3;\n  G := H * 16 + G;\nend.\n",
    "SHR2": "program SHR2;\nvar W: Word;\nbegin\n  W := 100;\n"
            "  W := W div 2;\nend.\n",
    "SHR16": "program SHR16;\nvar W: Word;\nbegin\n  W := 100;\n"
             "  W := W div 16;\nend.\n",
    "SHRNS": "program SHRNS;\nvar V, W: Word;\nbegin\n  W := 100;\n"
             "  V := W div 4;\nend.\n",
    "DV2": "program DV2;\nvar I: Integer;\nbegin\n  I := 100;\n"
           "  I := I div 2;\nend.\n",
    "DV16": "program DV16;\nvar I: Integer;\nbegin\n  I := 100;\n"
            "  I := I div 16;\nend.\n",
    "MOD4": "program MOD4;\nvar I: Integer;\nbegin\n  I := 100;\n"
            "  I := I mod 4;\nend.\n",
    "AI2": "program AI2;\nvar D, S: Integer;\nbegin\n  D := 50;\n"
           "  S := 3;\n  D := D + S + 2;\nend.\n",
    "AI1": "program AI1;\nvar D, S: Integer;\nbegin\n  D := 50;\n"
           "  S := 3;\n  D := D + S + 1;\nend.\n",
    "AI3": "program AI3;\nvar D, S: Integer;\nbegin\n  D := 50;\n"
           "  S := 3;\n  D := D + S + 3;\nend.\n",
    "AID1": "program AID1;\nvar D, S: Integer;\nbegin\n  D := 50;\n"
            "  S := 3;\n  D := D + S - 1;\nend.\n",
    "AID2": "program AID2;\nvar D, S: Integer;\nbegin\n  D := 50;\n"
            "  S := 3;\n  D := D + S - 2;\nend.\n",
}


def body_of(exe):
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    relocs = {l - lo for l in mz.reloc_linear() if lo <= l < hi}
    return disassemble(seg[mz.ip:], mz.ip, relocs)


def mnems(insns):
    return [(i.mnemonic, i.raw.hex()) for i in insns]


for version in ("7.01", "7.0"):
    out = dosbox.compile_all(version, CASES, timeout=300)
    for name in CASES:
        exe = out.get(name + ".EXE")
        assert exe is not None, (version, name,
                                 out.get(name + ".LOG", b"")[-500:])
    ac1 = body_of(out["AC1.EXE"])
    # mov ax,[G]; sub ax,25; add ax,[H]; mov [G],ax
    shape = [i for i in ac1 if i.mnemonic == "mov"
             and i.raw[:1] == b"\xa1"]
    assert shape, (version, mnems(ac1))
    stmt = ac1[ac1.index(shape[-1]):ac1.index(shape[-1]) + 4]
    assert [i.mnemonic for i in stmt] == ["mov", "sub", "add", "mov"], \
        (version, mnems(stmt))
    assert stmt[1].raw == b"\x2d\x19\x00", (version, mnems(stmt))
    assert stmt[2].raw[:1] == b"\x03" and len(stmt[2].raw) == 4, \
        (version, mnems(stmt))
    print(f"{version} AC1: " + " ".join(r for _, r in mnems(stmt)))

    sh1 = body_of(out["SH1.EXE"])
    shape = [i for i in sh1 if i.mnemonic == "mov"
             and i.raw[:1] == b"\xa1"]
    stmt = sh1[sh1.index(shape[-1]):sh1.index(shape[-1]) + 4]
    assert [i.mnemonic for i in stmt] == ["mov", "shl", "add", "mov"], \
        (version, mnems(stmt))
    assert stmt[1].raw == b"\xd1\xe0", (version, mnems(stmt))
    assert stmt[2].raw[:1] == b"\x03" and len(stmt[2].raw) == 4, \
        (version, mnems(stmt))
    # The multiplicand (H, higher cell) loads first.
    haja = int.from_bytes(stmt[0].raw[1:3], "little")
    gaja = int.from_bytes(stmt[2].raw[2:4], "little")
    assert haja > gaja, (version, mnems(stmt))
    print(f"{version} SH1: " + " ".join(r for _, r in mnems(stmt)))

    sh1b = body_of(out["SH1b.EXE"])
    shape = [i for i in sh1b if i.mnemonic == "mov"
             and i.raw[:1] == b"\xa1"]
    stmt = sh1b[sh1b.index(shape[-1]):sh1b.index(shape[-1]) + 4]
    assert [i.mnemonic for i in stmt] == ["mov", "shl", "add", "mov"], \
        (version, mnems(stmt))
    assert stmt[1].raw == b"\xd1\xe0", (version, mnems(stmt))
    print(f"{version} SH1b: same threading as SH1")

    dv1 = body_of(out["DV1.EXE"])
    shape = [i for i in dv1 if i.raw == b"\x99"]
    assert len(shape) == 1, (version, mnems(dv1))
    k = dv1.index(shape[0])
    stmt = dv1[k - 1:k + 4]
    assert [i.mnemonic for i in stmt] == ["mov", shape[0].mnemonic,
                                          "mov", "idiv", "mov"], \
        (version, mnems(stmt))
    assert stmt[0].raw[:1] == b"\xa1" and stmt[2].raw[:1] == b"\xb9" \
        and stmt[3].raw == b"\xf7\xf9" \
        and stmt[4].raw[:1] == b"\xa3", (version, mnems(stmt))
    print(f"{version} DV1: " + " ".join(r for _, r in mnems(stmt)))

    dv0 = body_of(out["DV0.EXE"])
    assert not any(i.raw == b"\x99" for i in dv0), \
        (version, mnems(dv0))
    assert not any(i.mnemonic == "idiv" for i in dv0), \
        (version, mnems(dv0))
    print(f"{version} DV0: never cwd/idiv")

    skel = {
        "SH4": [b"\xa1", b"\xd1\xe0", b"\xd1\xe0", b"\x03\x06",
                b"\xa3"],
        "SH8": [b"\xa1", b"\xb1\x03", b"\xd3\xe0", b"\x03\x06",
                b"\xa3"],
        "SH16": [b"\xa1", b"\xb1\x04", b"\xd3\xe0", b"\x03\x06",
                 b"\xa3"],
        "SHR2": [b"\xa1", b"\xd1\xe8", b"\xa3"],
        "SHR4": [b"\xa1", b"\xd1\xe8", b"\xd1\xe8", b"\xa3"],
        "SHR8": [b"\xa1", b"\xb1\x03", b"\xd3\xe8", b"\xa3"],
        "SHR16": [b"\xa1", b"\xb1\x04", b"\xd3\xe8", b"\xa3"],
        "SHRNS": [b"\xa1", b"\xd1\xe8", b"\xd1\xe8", b"\xa3"],
        "DV2": [b"\xa1", b"\x99", b"\xb9\x02\x00", b"\xf7\xf9",
                b"\xa3"],
        "DV8": [b"\xa1", b"\x99", b"\xb9\x08\x00", b"\xf7\xf9",
                b"\xa3"],
        "DV16": [b"\xa1", b"\x99", b"\xb9\x10\x00", b"\xf7\xf9",
                 b"\xa3"],
        "DV3": [b"\xa1", b"\x99", b"\xb9\x03\x00", b"\xf7\xf9",
                b"\xa3"],
        "DVNS": [b"\xa1", b"\x99", b"\xb9\x04\x00", b"\xf7\xf9",
                 b"\xa3"],
        "MOD4": [b"\xa1", b"\x99", b"\xb9\x04\x00", b"\xf7\xf9",
                 b"\x92", b"\xa3"],
    }
    for _nm, _want in skel.items():
        _b = body_of(out[_nm + ".EXE"])
        _uses = [i for i in _b if i.mnemonic == "mov"
                 and i.raw[:1] == b"\xa1"]
        assert _uses, (version, _nm, mnems(_b))
        _stmt = _b[_b.index(_uses[-1]):_b.index(_uses[-1])
                   + len(_want)]
        assert [i.raw[:len(w)] == w
                for i, w in zip(_stmt, _want)] == [True] * len(_want) \
            and len(_stmt) == len(_want), (version, _nm, mnems(_stmt))
        if _nm in ("DVNS", "SHRNS"):
            assert _stmt[0].raw[1:3] != _stmt[-1].raw[1:3], \
                (version, _nm, mnems(_stmt))
        print(f"{version} {_nm}: skeleton like game")

    tails = {"AI2": ["inc", "inc"], "AI1": ["inc"], "AID1": ["dec"],
             "AID2": ["dec", "dec"]}
    for name, tail in tails.items():
        insns = body_of(out[name + ".EXE"])
        shape = [i for i in insns if i.mnemonic == "mov"
                 and i.raw[:1] == b"\xa1"]
        stmt = insns[insns.index(shape[-1]):
                     insns.index(shape[-1]) + 3 + len(tail)]
        assert [i.mnemonic for i in stmt] == ["mov", "add", *tail,
                                              "mov"], (version, name,
                                                       mnems(stmt))
        assert stmt[1].raw[:1] == b"\x03" and len(stmt[1].raw) == 4, \
            (version, name, mnems(stmt))
        want = b"\x40" if tail[0] == "inc" else b"\x48"
        assert all(i.raw == want for i in stmt[2:2 + len(tail)]), \
            (version, name, mnems(stmt))
        print(f"{version} {name}: +{tail}")

    ai3 = body_of(out["AI3.EXE"])
    shape = [i for i in ai3 if i.mnemonic == "mov"
             and i.raw[:1] == b"\xa1"]
    stmt = ai3[ai3.index(shape[-1]):ai3.index(shape[-1]) + 4]
    assert [i.mnemonic for i in stmt] == ["mov", "add", "add", "mov"], \
        (version, mnems(stmt))
    assert stmt[2].raw == b"\x05\x03\x00", (version, mnems(stmt))
    print(f"{version} AI3: add-imm3 (never inc thrice)")
print("arithchain: OK")
