"""Probe: trivial-case interface checksums (empty unit, single decls).

Builds up from zero: empty unit baseline, implementation/debug
invisibility, const value/name/length responses, order dependence,
type/var spellings, case handling. Establishes the end-term facts the
stale-scope work builds on (see ck_visibility, ck_stale_n).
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


CASES = {
    "M_EMPTY": U(""),
    "M_CONST": U("const A = 1;"),
    "M_CONST2": U("const AB = 1;"),
    "M_CVAL": U("const A = 2;"),
    "M_CNAME": U("const B = 1;"),
    "M_TYPE": U("type A = Byte;"),
    "M_VAR": U("var A: Byte;"),
    "M_2C": U("const A = 1;\nconst B = 2;"),
    "M_2CSW": U("const B = 2;\nconst A = 1;"),
    "M_IMPL": U("", "var Z: Byte;"),
    "M_DBG": ("unit CKU;\n{$D+}\ninterface\nconst A = 1;\n"
              "implementation\nend.\n"),
}
for v in range(9):
    CASES["V_CV%d" % v] = U("const A = %d;" % v)
for ch in "ABCDEFGH":
    CASES["V_CN%c" % ch] = U("const %c = 1;" % ch)
for n in ("A", "AB", "ABC", "ABCD"):
    CASES["V_NL%d" % len(n)] = U("const %s = 1;" % n)
CASES["V_PROC"] = U("procedure P;", "procedure P;\nbegin\nend;")
CASES["V_FUNC"] = U("function F: Byte;",
                    "function F: Byte;\nbegin\nF := 0;\nend;")
CASES["V_P1"] = U("procedure P(A: Byte);",
                  "procedure P(A: Byte);\nbegin\nend;")
for t in ("Byte", "Word", "Integer", "Char", "Boolean"):
    CASES["V_T%s%d" % (t[0], len(t))] = U("type A = %s;" % t)
for t in ("Byte", "Word", "Integer"):
    CASES["V_V%s" % t[0]] = U("var A: %s;" % t)
for v in range(5):
    CASES["W_CB%d" % v] = U("const B = %d;" % v)
for v in range(3):
    CASES["W_CAB%d" % v] = U("const AB = %d;" % v)
for ch in "IJK":
    CASES["W_C%c0" % ch] = U("const %c = 0;" % ch)
CASES["L_A"] = U("const a = 0;")
CASES["L_AA0"] = U("const AA = 0;")
CASES["L_AA1"] = U("const AA = 1;")
CASES["L_BA0"] = U("const BA = 0;")
CASES["L_BA1"] = U("const BA = 1;")
CASES["L_ABC0"] = U("const ABC = 0;")
CASES["L_ABC1"] = U("const ABC = 1;")
CASES["L_ABCD0"] = U("const ABCD = 0;")
CASES["L_ABCD1"] = U("const ABCD = 1;")
CASES["L_A0"] = U("const A0 = 0;")
CASES["L_AU"] = U("const A_ = 0;")

out = dosbox.compile_all("7.0", CASES, timeout=600)
ck = {}
for t in CASES:
    blob = out.get("%s.TPU" % t)
    ck[t] = cksum(blob) if blob else None
    print("  %-8s ck=%s" % (t, "%04x" % ck[t] if blob else None))


def verdict(name, cond):
    print("%s %s" % ("HIT " if cond else "MISS", name))


verdict("empty==impl (f29c)", ck["M_EMPTY"] == ck["M_IMPL"] == 0xf29c)
verdict("debug invisible", ck["M_DBG"] == ck["M_CONST"])
verdict("value slope +2 (A)",
        [ck["V_CV%d" % v] for v in range(9)] ==
        [0xd7c3 + 2 * v for v in range(9)])
verdict("value slope +2 (B)",
        [ck["W_CB%d" % v] for v in range(5)] ==
        [0xa883 + 2 * v for v in range(5)])
verdict("AB slope +512", ck["W_CAB2"] - ck["W_CAB0"] == 0x400)
verdict("ABC slope +2", ck["L_ABC1"] - ck["L_ABC0"] == 2)
verdict("ABCD slope +512", ck["L_ABCD1"] - ck["L_ABCD0"] == 0x200)
verdict("order matters", ck["M_2C"] != ck["M_2CSW"])
verdict("lowercase distinct", ck["L_A"] != ck["V_CV0"])
verdict("BA != AB base", ck["L_BA0"] != ck["W_CAB0"])

Path("build/tmp").mkdir(parents=True, exist_ok=True)
json.dump({t: ("%04x" % v if v is not None else None)
           for t, v in ck.items()},
          open("build/tmp/stat_ck_trivial.json", "w"))
