"""Or-of-ands with a BODY (the level-up shape at 872Eh).

Hypothesis (vision rewrite): the 872Eh region is ONE compound if -
  if ((G >= 700) and (B = 1)) or ((G >= 725) and (B = 2)) ...
     then begin <level-up> end;
- whose or-chain threads the disjunct TRUE to the body as a direct
  conditional and lets both failures fall to the next disjunct. If so
  the artifact's `jl NEXT ; ... ; je BODY` pair is plain or-chain
  codegen and no jump fold is involved.
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble, or_ands_chain, byte_arith_test

BASE = ["program %s;", "var B: ShortInt;", "var G, H: Integer;",
        "var F: Text;", "label LEVEL;", "begin", "  Assign(F, 'x');",
        "  Rewrite(F);", "  B := 1;", "  G := 1;", "  H := 1;"]
TAIL = ["LEVEL:", "  H := H + 3;", "end."]


def build(name, body):
    return "\r\n".join([BASE[0] % name] + BASE[1:] + body + TAIL)


CASES = {
    # single disjunct (and), body
    "OR1": build("OR1", ["  if (G >= 700) and (B = 1) then begin",
                         "    H := H + 9;", "  end;"]),
    # two disjuncts, the artifact's shape
    "OR2": build("OR2", ["  if ((G >= 700) and (B = 1))",
                         "     or ((G >= 725) and (B = 2)) then begin",
                         "    H := H + 9;", "  end;"]),
    # three disjuncts
    "OR3": build("OR3", ["  if ((G >= 700) and (B = 1))",
                         "     or ((G >= 725) and (B = 2))",
                         "     or ((G >= 730) and (B = 3)) then begin",
                         "    H := H + 9;", "  end;"]),
    # disjunct with a computed threshold
    "OR4": build("OR4", ["  if ((G >= 700) and (B = 1))",
                         "     or ((G >= B + 735) and (B > 3)) then begin",
                         "    H := H + 9;", "  end;"]),
    # the artifact's doubled term spellings
    "OR5": build("OR5", ["  if ((B > 8) and (G >= 2 * B + 735)) then begin",
                         "    H := H + 9;", "  end;"]),
    "OR6": build("OR6", ["  if ((B > 8) and (G >= B + B + 735)) then begin",
                         "    H := H + 9;", "  end;"]),
    "OR7": build("OR7", ["  if ((B > 8) and (G >= B + (B + 735))) then begin",
                         "    H := H + 9;", "  end;"]),
    "OR8": build("OR8", ["  if ((B > 8) and (G >= B + 735 + B)) then begin",
                         "    H := H + 9;", "  end;"]),
    "OR9": build("OR9", ["  if ((B > 8) and (G >= ((B + 735) + B))) then begin",
                         "    H := H + 9;", "  end;"]),
    # asserted mixed case: or_ands_chain must read the
    # arith leg with its taken role into the body
    "OR10": build("OR10", ["  if ((G >= 700) and (H = 1))",
                           "     or ((H > 8) and (G >= B + 735)) then begin",
                           "    H := H + 9;", "  end;"]),
}

if __name__ == "__main__":
    versions = sys.argv[1:] or ["7.01", "7.0"]
    for ver in versions:
        out = dosbox.compile_all(ver, CASES, timeout=300)
        for name in sorted(CASES):
            exe = out.get(name + ".EXE")
            if exe is None:
                log = out.get(name + ".LOG", b"").decode("latin1")
                err = [l for l in log.splitlines() if "rror" in l]
                print(ver, name, "COMPILE-FAIL", err[:1])
                continue
            mz = parse_mz(exe)
            lo, hi = main_segment(mz)
            seg = bytes(mz.image[lo:hi])
            print("== %s %s:" % (ver, name))
            allins = list(disassemble(seg, 0, set()))
            for i in allins:
                if 0x38 <= i.addr <= 0x80 and i.mnemonic not in (
                        "push", "pop"):
                    print("   %04X %-14s %s" % (i.addr, i.raw.hex(" "),
                                                i.text))
            if name != "OR10":
                continue
            hits = []
            for n in range(len(allins)):
                try:
                    site = or_ands_chain(allins, n)
                except Exception:
                    site = None
                if site is not None:
                    hits.append(site)
            kinds = [[[k for k, _, _, _ in run] for run in s[0]]
                     for s in hits]
            full = [s for s in hits
                    if [[k for k, _, _, _ in run] for run in s[0]]
                    == [["num", "num"], ["num", "arith"]]]
            assert full, (ver, kinds)
            disj, body, end, _ln = full[0]
            _k, agot, arole, _l = disj[1][1]
            assert arole == "false" and agot[0] == "add" \
                and agot[2] == 735, (ver, disj[1][1])
            assert agot[5] == end, (ver, agot)
            _k1, _g1, role1, _l1 = disj[0][1]
            assert role1 == "true" and _g1[6] == body, \
                (ver, disj[0][1])
            got = byte_arith_test(
                allins, next(
                    n for n in range(len(allins))
                    if allins[n].raw[:1] == b"\xa0"
                    and n + 1 < len(allins)
                    and allins[n + 1].raw == b"\x98"))
            assert got is not None and got[0] == "add" \
                and got[2] == 735, (ver, got)
            assert body < end, (ver, body, end)
            print("%s OR10: arith leg parses with roles"
                  % ver)
