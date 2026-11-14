"""Probe: stale-length laws (linearity, additivity, follower, scales).

Stale lengths are linear-additive (+0x400 here); multi-param
additive; follower param-count multiplies weight (x4/x8
alternation); pairs are flat indicators (+-0x4000); self-slopes
piecewise; small const values linear (+0x200 in 2-const).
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
    CASES["T_SL%d" % (i + 1)] = procs("procedure P(%s: Byte)" % nm,
                                      "procedure Q(B: Byte)")
for a, b in [(1, 1), (2, 1), (1, 2), (2, 2)]:
    CASES["I_I%d%d" % (a, b)] = procs(
        "procedure P(%s: Byte)" % ("A" * a),
        "procedure Q(%s: Byte)" % ("B" * b), "procedure R(C: Byte)")
for i in range(1, 5):
    CASES["I_W%d" % i] = procs("procedure P(%s: Word)" % ("A" * i),
                               "procedure Q(B: Word)")
CASES["T_MP1"] = procs("procedure P(A: Byte; B: Byte)",
                       "procedure Q(C: Byte)")
CASES["T_MP2"] = procs("procedure P(A: Byte; B: Byte)",
                       "procedure Q(CC: Byte)")
CASES["M_MP21"] = procs("procedure P(AA: Byte; B: Byte)",
                        "procedure Q(C: Byte)")
CASES["M_MP12"] = procs("procedure P(A: Byte; BB: Byte)",
                        "procedure Q(C: Byte)")
CASES["M_MP22"] = procs("procedure P(AA: Byte; BB: Byte)",
                        "procedure Q(C: Byte)")
CASES["T_PQ0A"] = procs("procedure P(A: Byte)", "procedure Q")
CASES["T_PQ0B"] = procs("procedure P(AB: Byte)", "procedure Q")
CASES["F_PQ21"] = procs("procedure P(A: Byte)",
                        "procedure Q(B: Byte; C: Byte)")
CASES["F_PQ22"] = procs("procedure P(AB: Byte)",
                        "procedure Q(B: Byte; C: Byte)")
CASES["Q3_PA"] = procs("procedure P(A: Byte)",
                       "procedure Q(B: Byte; C: Byte; D: Byte)")
CASES["Q3_PB"] = procs("procedure P(AB: Byte)",
                       "procedure Q(B: Byte; C: Byte; D: Byte)")
CASES["Q4_PA"] = procs(
    "procedure P(A: Byte)",
    "procedure Q(B: Byte; C: Byte; D: Byte; E: Byte)")
CASES["Q4_PB"] = procs(
    "procedure P(AB: Byte)",
    "procedure Q(B: Byte; C: Byte; D: Byte; E: Byte)")
CASES["G_Q5A"] = procs(
    "procedure P(A: Byte)",
    "procedure Q(B: Byte; C: Byte; D: Byte; E: Byte; F: Byte)")
CASES["G_Q5B"] = procs(
    "procedure P(AB: Byte)",
    "procedure Q(B: Byte; C: Byte; D: Byte; E: Byte; F: Byte)")
CASES["QB_A"] = procs("procedure P(A: Byte)", "procedure Q(BB: Byte)")
CASES["QB_B"] = procs("procedure P(AB: Byte)", "procedure Q(BB: Byte)")
CASES["F_PCQ1"] = U(
    "procedure P(A: Byte);\nconst C = 0;\nprocedure Q(B: Byte);",
    "procedure P(A: Byte);\nbegin\nend;\n"
    "procedure Q(B: Byte);\nbegin\nend;")
CASES["F_PCQ2"] = U(
    "procedure P(AB: Byte);\nconst C = 0;\nprocedure Q(B: Byte);",
    "procedure P(AB: Byte);\nbegin\nend;\n"
    "procedure Q(B: Byte);\nbegin\nend;")
CASES["F_L32"] = procs("procedure P(AAA: Byte)",
                       "procedure Q(BB: Byte)", "procedure R(C: Byte)",
                       "procedure S(D: Byte)")
CASES["F_L33"] = procs("procedure P(AAA: Byte)",
                       "procedure Q(BBB: Byte)", "procedure R(C: Byte)",
                       "procedure S(D: Byte)")
CASES["G_31"] = procs("procedure P(AAA: Byte)", "procedure Q(B: Byte)",
                      "procedure R(C: Byte)", "procedure S(D: Byte)")
CASES["G_13"] = procs("procedure P(A: Byte)",
                      "procedure Q(BBB: Byte)", "procedure R(C: Byte)",
                      "procedure S(D: Byte)")
CASES["G_23"] = procs("procedure P(AA: Byte)",
                      "procedure Q(BBB: Byte)", "procedure R(C: Byte)",
                      "procedure S(D: Byte)")
CASES["L6P3"] = procs("procedure P(AAA: Byte)", "procedure Q(B: Byte)",
                      "procedure R(C: Byte)", "procedure S(D: Byte)",
                      "procedure T(E: Byte)", "procedure U(F: Byte)")
CASES["L6Q3"] = procs("procedure P(A: Byte)",
                      "procedure Q(BBB: Byte)", "procedure R(C: Byte)",
                      "procedure S(D: Byte)", "procedure T(E: Byte)",
                      "procedure U(F: Byte)")
CASES["L6R3"] = procs("procedure P(A: Byte)", "procedure Q(B: Byte)",
                      "procedure R(CCC: Byte)", "procedure S(D: Byte)",
                      "procedure T(E: Byte)", "procedure U(F: Byte)")
CASES["L6P4"] = procs("procedure P(AAAA: Byte)", "procedure Q(B: Byte)",
                      "procedure R(C: Byte)", "procedure S(D: Byte)",
                      "procedure T(E: Byte)", "procedure U(F: Byte)")
CASES["G_P5"] = procs("procedure P(AAAAA: Byte)", "procedure Q(B: Byte)",
                      "procedure R(C: Byte)", "procedure S(D: Byte)",
                      "procedure T(E: Byte)", "procedure U(F: Byte)")
CASES["G_P6"] = procs("procedure P(AAAAAA: Byte)",
                      "procedure Q(B: Byte)", "procedure R(C: Byte)",
                      "procedure S(D: Byte)", "procedure T(E: Byte)",
                      "procedure U(F: Byte)")
for v in (3, 63, 64, 255, 256):
    CASES["I_B%d" % v] = U("const A = 1;\nconst B = %d;" % v)
CASES["I_C30"] = U("const B = 0;\nprocedure P;\nprocedure Q;\n"
                    "procedure R;",
                    "procedure P;\nbegin\nend;\nprocedure Q;\nbegin\nend;\n"
                    "procedure R;\nbegin\nend;")
CASES["I_C31"] = U("const B = 1;\nprocedure P;\nprocedure Q;\n"
                    "procedure R;",
                    "procedure P;\nbegin\nend;\nprocedure Q;\nbegin\nend;\n"
                    "procedure R;\nbegin\nend;")
CASES["I_PBP0"] = U("procedure P;\nconst B = 0;\nprocedure Q;",
                    "procedure P;\nbegin\nend;\n"
                    "procedure Q;\nbegin\nend;")
CASES["I_PBP1"] = U("procedure P;\nconst B = 1;\nprocedure Q;",
                    "procedure P;\nbegin\nend;\n"
                    "procedure Q;\nbegin\nend;")
CASES["T_2C0"] = U("const B = 0;\nprocedure P;\nprocedure Q;",
                   "procedure P;\nbegin\nend;\n"
                   "procedure Q;\nbegin\nend;")
CASES["T_2C1"] = U("const B = 1;\nprocedure P;\nprocedure Q;",
                   "procedure P;\nbegin\nend;\n"
                   "procedure Q;\nbegin\nend;")
CASES["T_PC0"] = U("procedure P;\nconst B = 0;",
                   "procedure P;\nbegin\nend;")
CASES["T_PC1"] = U("procedure P;\nconst B = 1;",
                   "procedure P;\nbegin\nend;")

out = dosbox.compile_all("7.0", CASES, timeout=600)
ck = {}
for t in CASES:
    blob = out.get("%s.TPU" % t)
    ck[t] = cksum(blob) if blob else None
    print("  %-8s ck=%s" % (t, "%04x" % ck[t] if blob else None))


def verdict(name, cond):
    print("%s %s" % ("HIT " if cond else "MISS", name))


sl = [ck["T_SL%d" % i] for i in range(1, 9)]
verdict("stale linear +0x400 x8",
        [((b - a) % 0x10000) for a, b in zip(sl, sl[1:])]
        == [0x400] * 7)
verdict("2-stale additive",
        (ck["I_I22"] - ck["I_I11"]
         - (ck["I_I21"] - ck["I_I11"])
         - (ck["I_I12"] - ck["I_I11"])) % 0x10000 == 0)
verdict("word stale +0x400",
        (ck["I_W2"] - ck["I_W1"]) % 0x10000 == 0x400)
verdict("multi-param additive +8",
        (ck["M_MP21"] - ck["T_MP1"]) % 0x10000 == 8
        and (ck["M_MP12"] - ck["T_MP1"]) % 0x10000 == 8
        and (ck["M_MP22"] - ck["T_MP1"]) % 0x10000 == 0x10)
verdict("follower x4/x8",
        (ck["T_PQ0B"] - ck["T_PQ0A"]) % 0x10000 == 0x100
        and (ck["F_PQ22"] - ck["F_PQ21"]) % 0x10000 == 0x2004
        and (ck["Q3_PB"] - ck["Q3_PA"]) % 0x10000 == 0x8010
        and (ck["Q4_PB"] - ck["Q4_PA"]) % 0x10000 == 0x84
        and (ck["G_Q5B"] - ck["G_Q5A"]) % 0x10000 == 0x210)
verdict("follower count not length",
        ck["QB_A"] == ck["T_SL1"] and ck["QB_B"] == ck["T_SL2"])
verdict("const transparent +8",
        (ck["F_PCQ2"] - ck["F_PCQ1"]) % 0x10000 == 8)
verdict("small values +0x200",
        (ck["I_B3"] - 0xac8b) % 0x10000 == 0x200
        and (ck["I_B64"] - ck["I_B63"]) % 0x10000 == 0x200)

Path("build/tmp").mkdir(parents=True, exist_ok=True)
json.dump({t: ("%04x" % v if v is not None else None)
           for t, v in ck.items()},
          open("build/tmp/stat_ck_stale_laws.json", "w"))
