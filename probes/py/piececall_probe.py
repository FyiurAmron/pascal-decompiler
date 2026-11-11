"""Probe Pascal `Callee;` codegen to an earlier procedure (7.01 and 7.0).

Main-procedure spans call sibling span starts with a bare
near call (`E8 rel16`, no setup pushes - 12 BOMBKI sites,
see docs/visions/vision_piececall.md). Cases:

  PC1  `Callee;` from a later procedure: must compile to
       the 3-byte `E8 rel16` form targeting the callee's
       first code byte (entry past its pooled literals).

Caller arg-setup batteries (see docs/visions/vision_pieceargs.md):

  PCA1 `P17(Byte(G));` (Byte param, Integer cell): must emit
       `mov al, [G] ; push ax ; call` with no AH cleaning.
  PCA1B `P17(B);` control (Byte param, Byte cell).
  PCA1C `P17(Byte(L));` (Byte param, frame Word local):
       must emit `mov al, [bp-N] ; push ax ; call` with
       no AH cleaning.
  PC1S `P26(L);` self-call (recursion): must emit a
       backward `E8 rel16` to the caller's own frame
       head.
  PCA2 `P26(S);` (value string param, global): must emit
       `mov di, imm ; push ds ; push di ; call` adjacently.
  PCA3 `P1F(L, L);` (value+var string, one frame local):
       must emit `lea di, [bp-X] ; push ss ; push di`
       twice, adjacently, then `call`.
  PCA3B `P1F(P, P);` (value+var string, one value-string
       param): must emit the same double lea-push - the
       callee-side temp copy's address - then `call`.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/piececall_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

CASES = {
    "PC1": "program PC1;\n{$S-}\n"
           "procedure Callee;\nbegin\n  WriteLn('x');\nend;\n"
           "procedure Caller;\nbegin\n  WriteLn('y');\n  Callee;\nend;\n"
           "begin\n  Caller;\nend.\n",
    "PCA1": "program PCA1;\n{$S-}\nvar G: Integer;\n"
            "procedure P17(A0: Byte);\nbegin\n  G := A0;\nend;\n"
            "procedure Caller;\nbegin\n  P17(Byte(G));\nend;\n"
            "begin\n  Caller;\nend.\n",
    "PCA1B": "program PCA1B;\n{$S-}\nvar B: Byte;\n"
             "procedure P17(A0: Byte);\nbegin\n  B := A0;\nend;\n"
             "procedure Caller;\nbegin\n  P17(B);\nend;\n"
             "begin\n  Caller;\nend.\n",
    "PCA1C": "program PCA1C;\n{$S-}\n"
             "procedure P17(A0: Byte);\nbegin\nend;\n"
             "procedure Caller;\nvar L: Word;\n"
             "begin\n  L := 300;\n  P17(Byte(L));\nend;\n"
             "begin\n  Caller;\nend.\n",
    "PC1S": "program PC1S;\n{$S-}\n"
            "procedure P26(A0: string);\nvar L: string;\n"
            "begin\n  L := A0;\n"
            "  if L = '' then P26(L);\nend;\n"
            "begin\n  P26('x');\nend.\n",
    "PCA2": "program PCA2;\n{$S-}\nvar S: string;\n"
            "procedure P26(A0: string);\nbegin\n  S := A0;\nend;\n"
            "procedure Caller;\nbegin\n  P26(S);\nend;\n"
            "begin\n  Caller;\nend.\n",
    "PCA3": "program PCA3;\n{$S-}\n"
            "procedure P1F(A0: string; var A1: string);\n"
            "begin\n  A1 := A0;\nend;\n"
            "procedure Caller;\nvar L: string;\n"
            "begin\n  P1F(L, L);\nend;\n"
            "begin\n  Caller;\nend.\n",
    "PCA3B": "program PCA3B;\n{$S-}\n"
             "procedure P1F(A0: string; var A1: string);\n"
             "begin\n  A1 := A0;\nend;\n"
             "procedure Caller(P: string);\n"
             "begin\n  P1F(P, P);\nend;\n"
             "begin\n  Caller('x');\nend.\n",
}


def _skeleton(insns):
    """First bytes of each instruction (shape without addresses)."""
    return [i.raw[:2].hex(" ") for i in insns]


def _check_pca1(insns, tag):
    """`mov al, moffs ; push ax ; call` adjacent, AH uncleaned."""
    raws = [i.raw for i in insns]
    for n in range(len(raws) - 2):
        if raws[n][:1] == b"\xa0" and raws[n + 1] == b"\x50" \
                and raws[n + 2][:1] == b"\xe8":
            print(f"{tag}: mov al / push ax / call at {insns[n].addr:#x}")
            return
    raise AssertionError((tag, _skeleton(insns)))


def _check_pca2(insns, tag):
    """`mov di, imm ; push ds ; push di ; call` adjacent."""
    raws = [i.raw for i in insns]
    for n in range(len(raws) - 3):
        if raws[n][:1] == b"\xbf" and raws[n + 1] == b"\x1e" \
                and raws[n + 2] == b"\x57" \
                and raws[n + 3][:1] == b"\xe8":
            print(f"{tag}: far-ptr push / call at {insns[n].addr:#x}")
            return
    raise AssertionError((tag, _skeleton(insns)))


def _check_pca1c(insns, tag):
    """`mov al, [bp-N] ; push ax ; call` adjacent, AH uncleaned."""
    raws = [i.raw for i in insns]
    for n in range(len(raws) - 2):
        if raws[n][:1] == b"\x8a" and raws[n + 1] == b"\x50" \
                and raws[n + 2][:1] == b"\xe8":
            print(f"{tag}: mov al frame / push ax / call "
                  f"at {insns[n].addr:#x}")
            return
    raise AssertionError((tag, _skeleton(insns)))


def _check_pc1s(insns, tag):
    """A backward `E8 rel16` to the caller's own frame head."""
    by_addr = {i.addr: i for i in insns}
    for i in insns:
        if i.mnemonic == "call" and i.raw[:1] == b"\xe8" \
                and len(i.raw) == 3 and i.branch_target is not None \
                and i.branch_target < i.addr:
            head = by_addr.get(i.branch_target)
            if head is not None and head.raw[:1] == b"\x55":
                print(f"{tag}: self e8 at {i.addr:#x} "
                      f"-> {i.branch_target:#x}")
                return
    raise AssertionError((tag, _skeleton(insns)))


def _check_pca3(insns, tag):
    """`lea ; push ss ; push di` twice adjacent, then `call`."""
    raws = [i.raw for i in insns]
    for n in range(len(raws) - 6):
        if raws[n][:2] == b"\x8d\xbe" and raws[n + 1] == b"\x16" \
                and raws[n + 2] == b"\x57" \
                and raws[n + 3][:2] == b"\x8d\xbe" \
                and raws[n + 4] == b"\x16" \
                and raws[n + 5] == b"\x57" \
                and raws[n + 6][:1] == b"\xe8":
            print(f"{tag}: double lea-push / call at {insns[n].addr:#x}")
            return
    raise AssertionError((tag, _skeleton(insns)))


CHECKS = {"PCA1": _check_pca1, "PCA1B": _check_pca1,
          "PCA1C": _check_pca1c, "PC1S": _check_pc1s,
          "PCA2": _check_pca2, "PCA3": _check_pca3,
          "PCA3B": _check_pca3}

for version in ("7.01", "7.0"):
    out = dosbox.compile_all(version, CASES, timeout=300)
    for name in CASES:
        exe = out.get(name + ".EXE")
        assert exe is not None, (version, name,
                                 out.get(name + ".LOG", b"")[-500:])
        mz = parse_mz(exe)
        lo, hi = main_segment(mz)
        seg = bytes(mz.image[lo:hi])
        relocs = {l - lo for l in mz.reloc_linear() if lo <= l < hi}
        insns = list(disassemble(seg, 0, relocs))
        if name in CHECKS:
            CHECKS[name](insns, f"{version} {name}")
            continue
        calls = [i for i in insns if i.mnemonic == "call"
                 and i.raw[:1] == b"\xe8" and len(i.raw) == 3]
        # Main -> Caller plus Caller -> Callee.
        assert len(calls) == 2, (version, name,
                                 [(i.addr, i.raw.hex()) for i in calls])
        # The intra-procedure call (below the main entry) is the
        # `Callee;` statement: 3-byte E8 to the callee entry.
        inner = [i for i in calls if i.addr < mz.ip]
        assert len(inner) == 1, (version, name, mz.ip,
                                 [(i.addr, i.raw.hex()) for i in calls])
        assert inner[0].branch_target is not None, (version, name)
        print(f"{version} {name}: Callee; -> e8 "
              f"(entry {inner[0].branch_target:#x})")
print("piececall: OK")
