"""Longint compare threading (129D 1610 battery).

LL264: `if L <= -264 then <~360B body>` with L LongInt - hi
`cmp;jl;jle` plus lo `cmp;jbe` like game (taken-first far)?

BOMBKI main-body rows (vision_longcmp.md):

  LT0    `if L < 0 then L := 0`: must thread
         cmp-hi-0/jl-body/jg-past/cmp-lo-0/jae-past.
  LT200  `if L < 200 then W := 1`: same taken-first
         threading with a nonzero lo imm.
  GT199N `if L > 199 then W := 2` (near join): pins the
         short-join threading for the spelling.
  GT199F `if L > 199 then <~360B body>` (far join): must
         thread cmp-hi-0/jg-body/jge-mid/jmp-past/
         cmp-lo-199/ja-body/jmp-past.
  LT40000 `if L < 40000 then W := 1`: the lt threading
         with a high-bit lo imm (unsigned low half).
  GT40000F `if L > 40000 then <~360B body>`: the far gt
         threading with a high-bit lo imm.
  LT199F `if L < 199 then <~360B body>`: the far lt
         mirror (jl/jle/jb plus twin transfers).
  GE199F `if L >= 199 then <~360B body>`: far-gt hi
         prefix with a jae low terminal.
  EQ199F `if L = 199 then <~360B body>`: hi je into
         the lo test, each half jumping past.
  NE199F `if L <> 199 then <~360B body>`: either half
         taking the body, one transfer past.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/longcmp_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble, long_cond
BIG = "\n".join("  W := W + %d;" % (100 + i) for i in range(40))
CANDS = {
    "LL264": "program LL264;\nvar L: LongInt;\nvar W: Word;\nbegin\n  if L <= -264 then begin\n%s\n  end;\n  W := 0;\nend.\n" % BIG,
}
CASES = {
    "LT0": "program LT0;\nvar L: LongInt;\nbegin\n  L := 500;\n"
           "  if L < 0 then L := 0;\n  L := 1;\nend.\n",
    "LT200": "program LT200;\nvar L: LongInt;\nvar W: Word;\nbegin\n"
             "  L := 500;\n  if L < 200 then W := 1;\n  W := 0;\nend.\n",
    "GT199N": "program GT199N;\nvar L: LongInt;\nvar W: Word;\nbegin\n"
              "  L := 500;\n  if L > 199 then W := 2;\n  W := 0;\nend.\n",
    "GT199F": "program GT199F;\nvar L: LongInt;\nvar W: Word;\nbegin\n"
              "  L := 500;\n  if L > 199 then begin\n%s\n  end;\n"
              "  W := 0;\nend.\n" % BIG,
    "LT40000": "program LT40000;\nvar L: LongInt;\nvar W: Word;\nbegin\n"
               "  L := 500;\n  if L < 40000 then W := 1;\n  W := 0;\nend.\n",
    "GT40000F": "program GT40000F;\nvar L: LongInt;\nvar W: Word;\nbegin\n"
                "  L := 500;\n  if L > 40000 then begin\n%s\n  end;\n"
                "  W := 0;\nend.\n" % BIG,
    "LT199F": "program LT199F;\nvar L: LongInt;\nvar W: Word;\nbegin\n"
              "  L := 500;\n  if L < 199 then begin\n%s\n  end;\n"
              "  W := 0;\nend.\n" % BIG,
    "GE199F": "program GE199F;\nvar L: LongInt;\nvar W: Word;\nbegin\n"
              "  L := 500;\n  if L >= 199 then begin\n%s\n  end;\n"
              "  W := 0;\nend.\n" % BIG,
    "EQ199F": "program EQ199F;\nvar L: LongInt;\nvar W: Word;\nbegin\n"
              "  L := 500;\n  if L = 199 then begin\n%s\n  end;\n"
              "  W := 0;\nend.\n" % BIG,
    "NE199F": "program NE199F;\nvar L: LongInt;\nvar W: Word;\nbegin\n"
              "  L := 500;\n  if L <> 199 then begin\n%s\n  end;\n"
              "  W := 0;\nend.\n" % BIG,
}
def body_of(exe):
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    relocs = {l - lo for l in mz.reloc_linear() if lo <= l < hi}
    return disassemble(seg[mz.ip:], mz.ip, relocs)


def mnems(insns):
    return [(i.mnemonic, i.raw.hex()) for i in insns]


if __name__ == "__main__":
    out = dosbox.compile_all("7.01", CANDS)
    for name in CANDS:
        print("=" * 20, name)
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1")
            print("COMPILE-FAIL", [l for l in log.splitlines() if "rror" in l][:2])
            continue
        mz = parse_mz(out[name + ".EXE"])
        lo, hi = main_segment(mz)
        allins = list(disassemble(bytes(mz.image[lo:hi]), 0, set()))
        cmps = [n for n, i in enumerate(allins) if i.mnemonic == "cmp" and not i.reloc]
        for n in cmps[:2]:
            for c in allins[n:n + 5]:
                print("  %04X %-14s %s" % (c.addr, c.raw.hex(" "), c.text))
            print("---")

    for version in ("7.01", "7.0"):
        out = dosbox.compile_all(version, CASES, timeout=300)
        for name in CASES:
            exe = out.get(name + ".EXE")
            assert exe is not None, (version, name,
                                     out.get(name + ".LOG", b"")[-500:])

        lt0 = body_of(out["LT0.EXE"])
        heads = [n for n, i in enumerate(lt0)
                 if i.mnemonic == "cmp" and i.raw[:2] == b"\x83\x3e"]
        assert heads, (version, mnems(lt0))
        head = lt0[heads[0]:heads[0] + 5]
        assert [i.mnemonic for i in head] == ["cmp", "jl", "jg",
                                              "cmp", "jae"], \
            (version, mnems(head))
        assert head[0].raw[4:] == b"\x00" and head[3].raw[4:] == b"\x00", \
            (version, mnems(head))
        assert head[1].branch_target == head[4].end, (version, mnems(head))
        assert head[2].branch_target == head[4].branch_target, \
            (version, mnems(head))
        print(f"{version} LT0: jl-first lt-0 like game")

        lt200 = body_of(out["LT200.EXE"])
        heads = [n for n, i in enumerate(lt200)
                 if i.mnemonic == "cmp" and i.raw[:2] == b"\x83\x3e"]
        assert heads, (version, mnems(lt200))
        head = lt200[heads[0]:heads[0] + 5]
        assert [i.mnemonic for i in head] == ["cmp", "jl", "jg",
                                              "cmp", "jae"], \
            (version, mnems(head))
        assert head[3].raw == b"\x81\x3e" + head[3].raw[2:4] \
            + b"\xc8\x00", (version, mnems(head))
        assert head[1].branch_target == head[4].end, (version, mnems(head))
        assert head[2].branch_target == head[4].branch_target, \
            (version, mnems(head))
        print(f"{version} LT200: jl-first lt-imm like game")

        gtn = body_of(out["GT199N.EXE"])
        heads = [n for n, i in enumerate(gtn)
                 if i.mnemonic == "cmp" and i.raw[:2] == b"\x83\x3e"]
        assert heads, (version, mnems(gtn))
        head = gtn[heads[0]:heads[0] + 5]
        print(f"{version} GT199N: "
              + " ".join(r for _, r in mnems(head)))

        gtf = body_of(out["GT199F.EXE"])
        heads = [n for n, i in enumerate(gtf)
                 if i.mnemonic == "cmp" and i.raw[:2] == b"\x83\x3e"]
        assert heads, (version, mnems(gtf))
        head = gtf[heads[0]:heads[0] + 7]
        assert [i.mnemonic for i in head] == ["cmp", "jg", "jge",
                                              "jmp", "cmp", "ja",
                                              "jmp"], (version, mnems(head))
        assert head[3].raw[:1] == b"\xe9" \
            and head[6].raw[:1] == b"\xe9", (version, mnems(head))
        assert head[3].branch_target == head[6].branch_target, \
            (version, mnems(head))
        assert head[1].branch_target == head[6].end \
            and head[5].branch_target == head[6].end, \
            (version, mnems(head))
        assert head[2].branch_target == head[4].addr, \
            (version, mnems(head))
        print(f"{version} GT199F: jge-mid far gt like game")

        lt40k = body_of(out["LT40000.EXE"])
        heads = [n for n, i in enumerate(lt40k)
                 if i.mnemonic == "cmp" and i.raw[:2] == b"\x83\x3e"]
        assert heads, (version, mnems(lt40k))
        head = lt40k[heads[0]:heads[0] + 5]
        assert [i.mnemonic for i in head] == ["cmp", "jl", "jg",
                                              "cmp", "jae"], \
            (version, mnems(head))
        assert head[3].raw == b"\x81\x3e" + head[3].raw[2:4] \
            + b"\x40\x9c", (version, mnems(head))
        print(f"{version} LT40000: jl-first lt, high-bit lo")

        gt40k = body_of(out["GT40000F.EXE"])
        heads = [n for n, i in enumerate(gt40k)
                 if i.mnemonic == "cmp" and i.raw[:2] == b"\x83\x3e"]
        assert heads, (version, mnems(gt40k))
        head = gt40k[heads[0]:heads[0] + 7]
        assert [i.mnemonic for i in head] == ["cmp", "jg", "jge",
                                              "jmp", "cmp", "ja",
                                              "jmp"], (version, mnems(head))
        assert head[4].raw == b"\x81\x3e" + head[4].raw[2:4] \
            + b"\x40\x9c", (version, mnems(head))
        assert head[3].raw[:1] == b"\xe9" \
            and head[6].raw[:1] == b"\xe9", (version, mnems(head))
        print(f"{version} GT40000F: jge-mid far gt, high-bit lo")

        far = {"LT199F": (["cmp", "jl", "jle", "jmp", "cmp",
                                    "jb", "jmp"], "lt"),
               "GE199F": (["cmp", "jg", "jge", "jmp", "cmp",
                                    "jae", "jmp"], "ge"),
               "EQ199F": (["cmp", "je", "jmp", "cmp", "je",
                                    "jmp"], "eq"),
               "NE199F": (["cmp", "jne", "cmp", "jne",
                                    "jmp"], "ne")}
        for _nm, (_want, _rel) in far.items():
            _b = body_of(out[_nm + ".EXE"])
            _h = [n for n, i in enumerate(_b)
                  if i.mnemonic == "cmp" and i.raw[:2] == b"\x83\x3e"]
            assert _h, (version, _nm, mnems(_b))
            head = _b[_h[0]:_h[0] + len(_want)]
            assert [i.mnemonic for i in head] == _want, \
                (version, _nm, mnems(head))
            _e9 = [i for i in head if i.mnemonic == "jmp"]
            assert _e9 and all(i.raw[:1] == b"\xe9" for i in _e9), \
                (version, _nm, mnems(head))
            assert len({i.branch_target for i in _e9}) == 1, \
                (version, _nm, mnems(head))
            _lo = next(i for i in head
                       if i.mnemonic == "cmp" and i is not head[0])
            assert _lo.raw[4:] == b"\xc7\x00", \
                (version, _nm, mnems(head))
            got = long_cond(_b, _h[0])
            assert got is not None and got[0] == "long" \
                and got[2] == 199 and got[5] == _rel, \
                (version, _nm, got)
            print(f"{version} {_nm}: far {_rel} like game")
    print("longcmp: OK")
