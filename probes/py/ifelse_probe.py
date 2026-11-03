"""Probe 7.01 if/else and then-only-plus-goto lowerings.

V1 compiles `if W = 0 then <big body> end else <single> end`
(begin/end on both arms); V2 the same with a bare single
statement else (`else G := 0;`); V3 a then-only if followed
by an explicit source goto over a labeled single statement
(the BOMBKI 0F5D gap-1 shape: `if W = 0 then begin <big>
end; goto LJ; L1: G := 0; LJ: ...` with an earlier guard
goto keeping L1 labeled). The game bytes are `cmp; jne +35h
(onto the tail jmp); <then>; eb 05 (tail over 5 bytes);
xor; mov (else 5 bytes); <join>` - V3 must reproduce the
skip displacement and the EB tail exactly; V1/V2 show what a
true else lowers to instead.

BOMBKI main-body rows (vision_ifelse.md): the loot-flag
if/else triplets thread je-over-jmp with a trailing
skip over the else. Cases:

  IE4  `if I = 0 then begin <~360B body> end else I := 0`:
       must thread cmp/je-mid/jmp-else/body/jmp-join/
       else/join with a near header transfer.
  IE5  Same with a two-statement else: pins the else
       block threading past one statement.
  IE6  `if I = 5 then I := 6 else I := 7` (near
       short-head else): must thread cmp/jcc-else/
       then/jmp-join/else/join with short transfers.
  IE7  `if B > I then W := 1 else W := 2` (B ShortInt,
       I Integer): the cbw-fed instance of the same
       template (vision_cbwelse.md).
  AE1  `if (A > 0) and (B < 85) then W := 1 else W := 2`:
       both and-legs skip to the same else start
       (vision_andelse.md).

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/ifelse_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

BIG = "\n".join([
    "  R := Random(20);",
    "  if R < 7 then begin",
    "    W := I;",
    "    WriteLn('loot');",
    "  end;",
])

CANDS = {
    "IE1": """program IE1;
var W, G, R, I: Word;
begin
  if W = 0 then begin
%s
  end else begin
    G := 0;
  end;
  I := I + 1;
end.
""" % BIG,
    "IE2": """program IE2;
var W, G, R, I: Word;
begin
  if W = 0 then begin
%s
  end else
    G := 0;
  I := I + 1;
end.
""" % BIG,
    "IE3": """program IE3;
label L1, LJ;
var W, G, R, I: Word;
begin
  if G <> 0 then goto L1;
  if W = 0 then begin
%s
  end;
  goto LJ;
L1:
  G := 0;
LJ:
  I := I + 1;
end.
""" % BIG,
}

FARBIG = "\n".join("  W := W + %d;" % (100 + i) for i in range(40))
CASES = {
    "IE4": "program IE4;\nvar I: Integer;\nvar W: Word;\nbegin\n"
           "  I := 0;\n  if I = 0 then begin\n%s\n  end else I := 0;\n"
           "  W := 1;\nend.\n" % FARBIG,
    "IE5": "program IE5;\nvar I: Integer;\nvar W: Word;\nbegin\n"
           "  I := 0;\n  if I = 0 then begin\n%s\n  end else begin\n"
           "  I := 0;\n  W := 1;\n  end;\n  W := 2;\nend.\n" % FARBIG,
    "IE6": "program IE6;\nvar I: Integer;\nbegin\n"
           "  I := 0;\n  if I = 5 then I := 6 else I := 7;\n"
           "  I := 8;\nend.\n",
    "IE7": "program IE7;\nvar B: ShortInt;\nvar I: Integer;\n"
           "var W: Word;\nbegin\n  B := 3;\n  I := 60;\n"
           "  if B > I then W := 1 else W := 2;\n  W := 0;\nend.\n",
    "AE1": "program AE1;\nvar A: Integer;\nvar B: Integer;\n"
           "var W: Word;\nbegin\n  A := 3;\n  B := 60;\n"
           "  if (A > 0) and (B < 85) then W := 1 else W := 2;\n"
           "  W := 0;\nend.\n",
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
            print("COMPILE-FAIL", [l for l in log.splitlines()
                                   if "rror" in l][:2])
            continue
        mz = parse_mz(out[name + ".EXE"])
        lo, hi = main_segment(mz)
        allins = list(disassemble(bytes(mz.image[lo:hi]), 0, set()))
        for n, i in enumerate(allins):
            if i.mnemonic == "cmp" and not i.reloc:
                for c in allins[n:n + 6]:
                    print("  %04X %-14s %s"
                          % (c.addr, c.raw.hex(" "), c.text))
                print("---")

    for version in ("7.01", "7.0"):
        out = dosbox.compile_all(version, CASES, timeout=300)
        for name in CASES:
            exe = out.get(name + ".EXE")
            assert exe is not None, (version, name,
                                     out.get(name + ".LOG", b"")[-500:])
        for name in ("IE4", "IE5"):
            insns = body_of(out[name + ".EXE"])
            heads = [n for n, i in enumerate(insns)
                     if i.mnemonic == "cmp"
                     and i.raw[:2] == b"\x83\x3e"]
            assert heads, (version, name, mnems(insns))
            h = heads[0]
            cmpi, jei, tr = insns[h:h + 3]
            assert cmpi.mnemonic == "cmp" and jei.mnemonic == "je" \
                and tr.mnemonic == "jmp", (version, name,
                                           mnems(insns[h:h + 3]))
            assert jei.branch_target == tr.end, (version, name,
                                                 mnems(insns[h:h + 3]))
            assert tr.raw[:1] == b"\xe9" and len(tr.raw) == 3, \
                (version, name, mnems(insns[h:h + 3]))
            els = tr.branch_target
            # The trailing skip ends exactly at the else start.
            eidx = next(k for k, i in enumerate(insns)
                        if i.addr == els)
            trail = insns[eidx - 1]
            assert trail.mnemonic == "jmp" and trail.end == els, \
                (version, name, mnems(insns[eidx - 1:eidx + 3]))
            join = trail.branch_target
            assert join is not None and join > els, \
                (version, name, mnems(insns[eidx - 1:eidx + 3]))
            jidx = next(k for k, i in enumerate(insns)
                        if i.addr == join)
            elser = insns[eidx:jidx]
            assert elser and all(i.mnemonic in ("mov", "xor")
                                 for i in elser), \
                (version, name, mnems(elser))
            want = 1 if name == "IE4" else 2
            stores = [i for i in elser
                      if i.raw[:1] == b"\xa3"
                      or i.raw[:2] == b"\xc7\x06"]
            assert len(stores) == want, (version, name, mnems(elser))
            print(f"{version} {name}: je-mid/E9-else/trail-"
                  f"{trail.raw[:1].hex()}")

        ie6 = body_of(out["IE6.EXE"])
        heads = [n for n, i in enumerate(ie6)
                 if i.mnemonic == "cmp" and i.raw[:2] == b"\x83\x3e"]
        assert heads, (version, mnems(ie6))
        head = ie6[heads[0]:heads[0] + 3]
        assert [i.mnemonic for i in head] == ["cmp", "jne", "mov"], \
            (version, mnems(head))
        els = head[1].branch_target
        eidx = next(k for k, i in enumerate(ie6) if i.addr == els)
        trail = ie6[eidx - 1]
        assert trail.mnemonic == "jmp" and trail.raw[:1] == b"\xeb" \
            and trail.end == els, (version, mnems(ie6[eidx - 1:eidx + 2]))
        print(f"{version} IE6: cmp/jne-else/then/EB-join")

        ie7 = body_of(out["IE7.EXE"])
        loads = [n for n, i in enumerate(ie7)
                 if i.mnemonic == "mov" and i.raw[:1] == b"\xa0"]
        assert loads, (version, mnems(ie7))
        head = ie7[loads[0]:loads[0] + 5]
        assert [i.mnemonic for i in head] == ["mov", "cwde", "cmp",
                                              "jle", "mov"], \
            (version, mnems(head))
        assert head[1].raw == b"\x98", (version, mnems(head))
        assert head[3].raw[:1] == b"\x7e", (version, mnems(head))
        els = head[3].branch_target
        eidx = next(k for k, i in enumerate(ie7) if i.addr == els)
        trail = ie7[eidx - 1]
        assert trail.mnemonic == "jmp" and trail.raw[:1] == b"\xeb" \
            and trail.end == els, (version, mnems(ie7[eidx - 1:eidx + 2]))
        print(f"{version} IE7: cbw-fed jle-else/EB-join like game")

        ae1 = body_of(out["AE1.EXE"])
        cmps = [n for n, i in enumerate(ae1)
                if i.mnemonic == "cmp" and i.raw[:2] == b"\x83\x3e"]
        assert len(cmps) >= 2, (version, mnems(ae1))
        first, second = ae1[cmps[0]:cmps[0] + 2], ae1[cmps[1]:cmps[1] + 2]
        assert [i.mnemonic for i in first] == ["cmp", "jle"], \
            (version, mnems(first))
        assert first[0].raw == b"\x83\x3e" + first[0].raw[2:4] + b"\x00", \
            (version, mnems(first))
        assert [i.mnemonic for i in second] == ["cmp", "jge"], \
            (version, mnems(second))
        assert second[0].raw[-1:] == b"\x55", (version, mnems(second))
        assert first[1].branch_target == second[1].branch_target, \
            (version, mnems(first), mnems(second))
        els = first[1].branch_target
        eidx = next(k for k, i in enumerate(ae1) if i.addr == els)
        trail = ae1[eidx - 1]
        assert trail.mnemonic == "jmp" and trail.end == els, \
            (version, mnems(ae1[eidx - 1:eidx + 2]))
        print(f"{version} AE1: and-legs share the else start")
    print("ifelse: OK")
