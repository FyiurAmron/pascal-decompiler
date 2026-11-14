"""Probe: param-name visibility rules (all-but-last, shift, length-only).

Single-proc param names are invisible; with 2+ procs every proc but
the last sees its params hashed, attributed to the NEXT proc header
(stale scope). Stale names hash by LENGTH only (contents free).
Last-skip is param-names-only (const/var/type/func-shape visible).
"""
import json
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox
from tpdecomp.tpu import _hash_objects, parse_tpu


def cksum(blob):
    t = parse_tpu(blob)
    for _, typ, nm, info in _hash_objects(
            blob, t.hdr["full_hash"] or t.hdr["hashtable"]):
        if typ == 0x53 and nm.lower() == "cku":
            return blob[info + 2] | (blob[info + 3] << 8)
    raise AssertionError("no unit record")


def U(iface, impl=""):
    return ("unit CKU;\n{$D-}\ninterface\n%s\nimplementation\n%s\nend.\n"
            % (iface, impl))


def procs(*hs):
    iface = "\n".join(h + ";" for h in hs)
    impl = "\n".join(h + ";\nbegin\nend;" for h in hs)
    return U(iface, impl)


CASES = {}
NAMES = ["A", "AB", "ABC", "ABCD", "ABCDE", "ABCDEF", "ABCDEFG",
         "ABCDEFGH"]
for i, nm in enumerate(NAMES):
    h = "procedure P(%s: Byte)" % nm
    CASES["Q_PL%d" % (i + 1)] = U(h, h + "\nbegin\nend;")
for t in ("Word", "Integer", "Char"):
    h = "procedure P(A: %s)" % t
    CASES["Q_PT%s" % t[0]] = U(h, h + "\nbegin\nend;")
h = "procedure P(A, B: Byte)"
CASES["Q_PGRP"] = U(h, h + "\nbegin\nend;")
h = "procedure P(A: Byte; B: Byte)"
CASES["Q_PSEP"] = U(h, h + "\nbegin\nend;")
h = "procedure Q(A: Byte)"
CASES["Q_PN"] = U(h, h + "\nbegin\nend;")
h = "function F(A: Byte): Byte"
CASES["Q_F1"] = U(h, h + "\nbegin\nF := 0;\nend;")
CASES["W_PW1"] = procs("procedure P(A: Word)")
CASES["W_PW2"] = procs("procedure P(AB: Word)")
CASES["W_2P1"] = procs("procedure P(A: Byte)", "procedure Q(B: Byte)")
CASES["W_2P2"] = procs("procedure P(AB: Byte)", "procedure Q(B: Byte)")
CASES["W_PAA"] = procs("procedure P(AA: Byte)")
CASES["W_USED"] = U("procedure P(A: Byte);",
                    "procedure P(A: Byte);\nbegin\nif A = 0 then;\nend;")
CASES["X_PL1"] = procs("procedure P(A: Byte)")
CASES["X_PL2"] = procs("procedure P(AB: Byte)")
CASES["X_2P1"] = procs("procedure P(A: Byte)", "procedure Q(B: Byte)")
CASES["X_2P2"] = procs("procedure P(AB: Byte)", "procedure Q(B: Byte)")
CASES["X_2P3"] = procs("procedure P(A: Byte)", "procedure Q(BC: Byte)")
CASES["X_CP1"] = U("const C = 0;\nprocedure P(A: Byte);",
                   "procedure P(A: Byte);\nbegin\nend;")
CASES["X_CP2"] = U("const C = 0;\nprocedure P(AB: Byte);",
                   "procedure P(AB: Byte);\nbegin\nend;")
CASES["X_REC1"] = U("type R = record A: Byte; end;")
CASES["X_REC2"] = U("type R = record B: Byte; end;")
CASES["X_TP1"] = U("type T = Byte;\nprocedure P(A: Byte);",
                   "procedure P(A: Byte);\nbegin\nend;")
CASES["X_TP2"] = U("type T = Byte;\nprocedure P(AB: Byte);",
                   "procedure P(AB: Byte);\nbegin\nend;")


def case3(p, q, r):
    return procs("procedure P(%s: Byte)" % p, "procedure Q(%s: Byte)" % q,
                 "procedure R(%s: Byte)" % r)


CASES["Y_3P"] = case3("A", "B", "C")
CASES["Y_3PP"] = case3("AB", "B", "C")
CASES["Y_3PQ"] = case3("A", "BB", "C")
CASES["Y_3PR"] = case3("A", "B", "CC")
CASES["Y_SW"] = procs("procedure Q(B: Byte)", "procedure P(A: Byte)")
CASES["Y_SWQ"] = procs("procedure Q(BB: Byte)", "procedure P(A: Byte)")
CASES["Y_SWP"] = procs("procedure Q(B: Byte)", "procedure P(AB: Byte)")
CASES["Z_PC1"] = U("procedure P(A: Byte);\nconst C = 0;",
                   "procedure P(A: Byte);\nbegin\nend;")
CASES["Z_PC2"] = U("procedure P(AB: Byte);\nconst C = 0;",
                   "procedure P(AB: Byte);\nbegin\nend;")
CASES["Z_PQC1"] = procs("procedure P(A: Byte)", "procedure Q(B: Byte)")
CASES["Z_PQC1"] = U("procedure P(A: Byte);\nprocedure Q(B: Byte);\n"
                    "const C = 0;",
                    "procedure P(A: Byte);\nbegin\nend;\n"
                    "procedure Q(B: Byte);\nbegin\nend;")
CASES["Z_PQC2"] = U("procedure P(A: Byte);\nprocedure Q(BB: Byte);\n"
                    "const C = 0;",
                    "procedure P(A: Byte);\nbegin\nend;\n"
                    "procedure Q(BB: Byte);\nbegin\nend;")
CASES["Z_SWP1"] = U("procedure P(A: Byte);\nprocedure Q(B: Byte);",
                    "procedure Q(B: Byte);\nbegin\nend;\n"
                    "procedure P(A: Byte);\nbegin\nend;")
CASES["Z_SWP2"] = U("procedure P(AB: Byte);\nprocedure Q(B: Byte);",
                    "procedure Q(B: Byte);\nbegin\nend;\n"
                    "procedure P(AB: Byte);\nbegin\nend;")
CASES["K_C2A"] = U("const A = 1;\nconst B = 2;")
CASES["K_C2B"] = U("const A = 1;\nconst B = 99;")
CASES["K_C2C"] = U("const A = 99;\nconst B = 2;")
CASES["K_V2A"] = U("var A: Byte;\nvar B: Byte;")
CASES["K_V2B"] = U("var A: Byte;\nvar B: Word;")
CASES["K_T2A"] = U("type A = Byte;\ntype B = Byte;")
CASES["K_T2B"] = U("type A = Byte;\ntype B = Word;")
CASES["K_F2A"] = U("function F: Byte;\nfunction G: Byte;",
                   "function F: Byte;\nbegin\nF := 0;\nend;\n"
                   "function G: Byte;\nbegin\nG := 0;\nend;")
CASES["K_F2B"] = U("function F: Byte;\nfunction G: Word;",
                   "function F: Byte;\nbegin\nF := 0;\nend;\n"
                   "function G: Word;\nbegin\nG := 0;\nend;")
CASES["K_PFA"] = U("procedure P(A: Byte);\nfunction F: Byte;",
                   "procedure P(A: Byte);\nbegin\nend;\n"
                   "function F: Byte;\nbegin\nF := 0;\nend;")
CASES["K_PFB"] = U("procedure P(AB: Byte);\nfunction F: Byte;",
                   "procedure P(AB: Byte);\nbegin\nend;\n"
                   "function F: Byte;\nbegin\nF := 0;\nend;")
CASES["S_S1"] = procs("procedure P(Z: Byte)", "procedure Q(A: Byte)")
CASES["S_S2"] = procs("procedure P(A: Byte)", "procedure Q(A: Byte)")
CASES["S_S3"] = procs("procedure P(Z: Byte)", "procedure Q(AB: Byte)")
CASES["S_S4"] = procs("procedure P(Z: Byte)", "procedure Q(A: Byte)",
                      "procedure R(B: Byte)")
CASES["S_S5"] = U("const B = 0;\nprocedure P;",
                  "procedure P;\nbegin\nend;")
CASES["S_S6"] = U("const B = 1;\nprocedure P;",
                  "procedure P;\nbegin\nend;")
CASES["S_S7"] = procs("procedure P(A: Word)", "procedure Q(B: Byte)")
CASES["T_PM"] = procs("procedure P(M: Byte)", "procedure Q(A: Byte)")
CASES["T_PN"] = procs("procedure P(N: Byte)", "procedure Q(A: Byte)")
CASES["C_AA"] = procs("procedure P(AA: Byte)", "procedure Q(B: Byte)")
CASES["C_ZZ"] = procs("procedure P(ZZ: Byte)", "procedure Q(B: Byte)")
CASES["C_MN"] = procs("procedure P(MN: Byte)", "procedure Q(B: Byte)")

out = dosbox.compile_all("7.0", CASES, timeout=600)
ck = {}
for t in CASES:
    blob = out.get("%s.TPU" % t)
    ck[t] = cksum(blob) if blob else None
    print("  %-8s ck=%s" % (t, "%04x" % ck[t] if blob else None))


def verdict(name, cond):
    print("%s %s" % ("HIT " if cond else "MISS", name))


pls = [ck["Q_PL%d" % i] for i in range(1, 9)]
verdict("single-proc param invisible", len(set(pls)) == 1)
verdict("word single invisible", ck["W_PW1"] == ck["W_PW2"])
verdict("2-proc first +0x400",
        (ck["X_2P2"] - ck["X_2P1"]) % 0x10000 == 0x400)
verdict("2-proc last invisible", ck["X_2P3"] == ck["X_2P1"])
verdict("3-proc last invisible", ck["Y_3PR"] == ck["Y_3P"])
verdict("positional not nominal",
        ck["Y_SWQ"] != ck["Y_SW"] and ck["Y_SWP"] == ck["Y_SW"])
verdict("const/type + proc invisible",
        ck["X_CP1"] == ck["X_CP2"] and ck["X_TP1"] == ck["X_TP2"])
verdict("trailing const no flush",
        ck["Z_PC1"] == ck["Z_PC2"] and ck["Z_PQC1"] == ck["Z_PQC2"])
verdict("impl order irrelevant",
        ck["Z_SWP1"] == ck["X_2P1"] and ck["Z_SWP2"] == ck["X_2P2"])
verdict("last const/var/type/func visible",
        ck["K_C2B"] != ck["K_C2A"] and ck["K_V2B"] != ck["K_V2A"]
        and ck["K_T2B"] != ck["K_T2A"] and ck["K_F2B"] != ck["K_F2A"])
verdict("func follower flushes +0x100",
        (ck["K_PFB"] - ck["K_PFA"]) % 0x10000 == 0x100)
verdict("shift equalities",
        ck["S_S1"] == ck["S_S2"] == ck["X_2P1"]
        and ck["S_S3"] == ck["X_2P1"] and ck["S_S4"] == ck["Y_3P"])
verdict("stale content free",
        ck["T_PM"] == ck["T_PN"] == ck["X_2P1"]
        and ck["C_AA"] == ck["C_ZZ"] == ck["C_MN"] == ck["X_2P2"])
verdict("scope double +0x8001",
        (ck["S_S6"] - ck["S_S5"]) % 0x10000 == 0x8001)
verdict("stale type doubles +0xA0",
        (ck["S_S7"] - ck["X_2P1"]) % 0x10000 == 0xa0)
verdict("record fields visible", ck["X_REC1"] != ck["X_REC2"])
verdict("grouping invisible", ck["Q_PGRP"] == ck["Q_PSEP"])

Path("build/tmp").mkdir(parents=True, exist_ok=True)
json.dump({t: ("%04x" % v if v is not None else None)
           for t, v in ck.items()},
          open("build/tmp/stat_ck_visibility.json", "w"))
