"""Probe: stale-length N-series (2-12 procs) singles, pairs, triples.

Per-proc stale length-1->2 deviations across N: clean small-N
weights ([7,3,1] at N4), wild N5+ with leading runs, residues in
runs only, trailing [-9,3,1,0] stable N8+. Pair residuals at
+-0x4000 scale with fencepost pattern; triple fencepost.
"""
import itertools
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
PN = ["P", "Q", "R", "S", "T", "U", "V", "W", "X", "Y", "Z", "A"]
CH = "ABCDEFGHIJKL"
for n in range(2, 13):
    pn, ch = PN[:n], CH[:n]
    hs = ["procedure %s(%s: Byte)" % (p, c) for p, c in zip(pn, ch)]
    CASES["N%dB" % n] = procs(*hs)
    for i in range(n):
        hs2 = ["procedure %s(%s: Byte)" % (p, c * (2 if x == i else 1))
               for x, (p, c) in enumerate(zip(pn, ch))]
        CASES["N%dS%d" % (n, i)] = procs(*hs2)
    if 4 <= n <= 7:
        for k, (i, j) in enumerate(itertools.combinations(range(n), 2)):
            L = [1] * n
            L[i] = L[j] = 2
            hs3 = ["procedure %s(%s: Byte)" % (p, ch[x] * L[x])
                   for x, p in enumerate(pn)]
            CASES["N%dP%02d" % (n, k)] = procs(*hs3)
for i in range(7):
    L = ["ABCDEFG"[x] for x in range(7)]
    L[i] = "ABCDEFG"[i] + chr(ord("ABCDEFG"[i]) + 1)
    hs = ["procedure %s(%s: Byte)" % (p, L[x])
          for x, p in enumerate(["P", "Q", "R", "S", "T", "U", "V"])]
    CASES["N7Q%d" % i] = procs(*hs)
CASES["C_N4P"] = procs("procedure P(AB: Byte)", "procedure Q(B: Byte)",
                       "procedure R(C: Byte)", "procedure S(D: Byte)")
PN5 = ["P", "Q", "R", "S", "T"]
CASES["C_N5P"] = procs(
    "procedure P(AB: Byte)",
    *["procedure %s(%s: Byte)" % (p, c)
      for p, c in zip(PN5[1:], "ABCDE"[1:])])
PN6 = ["P", "Q", "R", "S", "T", "U"]
CASES["C_N6P"] = procs(
    "procedure P(AB: Byte)",
    *["procedure %s(%s: Byte)" % (p, c)
      for p, c in zip(PN6[1:], "ABCDEF"[1:])])
CASES["C_N6Q"] = procs(
    "procedure P(A: Byte)", "procedure Q(BC: Byte)",
    *["procedure %s(%s: Byte)" % (p, c)
      for p, c in zip(PN6[2:], "ABCDEF"[2:])])
CASES["N6T012"] = procs("procedure P(AA: Byte)",
                        "procedure Q(BB: Byte)",
                        "procedure R(CC: Byte)",
                        *["procedure %s(%s: Byte)" % (p, c)
                          for p, c in zip(PN6[3:], "ABCDEF"[3:])])
CASES["N6T345"] = procs(
    *["procedure %s(%s: Byte)" % (p, c)
      for p, c in zip(PN6[:3], "ABCDEF"[:3])],
    "procedure S(DD: Byte)", "procedure T(EE: Byte)",
    "procedure U(FF: Byte)")
CASES["G_N11Q"] = procs(
    "procedure P(A: Byte)", "procedure Q(BC: Byte)",
    *["procedure %s(%s: Byte)" % (p, c)
      for p, c in zip(PN[:11][2:], CH[:11][2:])])


def s16(x):
    return x - 0x10000 if x >= 0x8000 else x


ck = {}
tags = sorted(CASES)
for bi in range(0, len(tags), 100):
    chunk = {t: CASES[t] for t in tags[bi:bi + 100]}
    out = dosbox.compile_all("7.0", chunk, timeout=600)
    for t in chunk:
        blob = out.get("%s.TPU" % t)
        ck[t] = cksum(blob) if blob else None
for t in tags:
    print("  %-7s ck=%s" % (t, "%04x" % ck[t] if ck[t] is not None else None))


def verdict(name, cond):
    print("%s %s" % ("HIT " if cond else "MISS", name))


verdict("N4 weights [7,3,1,0]",
        [s16((ck["N4S%d" % i] - ck["N4B"]) & 0xFFFF) // 0x400
         for i in range(4)] == [7, 3, 1, 0])
b4 = ck["N4B"]
s40 = s16((ck["N4S0"] - b4) & 0xFFFF)
s41 = s16((ck["N4S1"] - b4) & 0xFFFF)
verdict("N4 (P,Q) res +0x4000",
        s16((ck["N4P00"] - (b4 + s40 + s41)) & 0xFFFF) == 0x4000)
verdict("last skipped all N",
        all(ck["N%dS%d" % (n, n - 1)] == ck["N%dB" % n]
            for n in range(2, 13)))
verdict("content free N4-7,11",
        ck["C_N4P"] == ck["N4S0"] and ck["C_N5P"] == ck["N5S0"]
        and ck["C_N6P"] == ck["N6S0"] and ck["C_N6Q"] == ck["N6S1"]
        and all(ck["N7Q%d" % i] == ck["N7S%d" % i] for i in range(7))
        and ck["G_N11Q"] == ck["N11S1"])
b6 = ck["N6B"]
s6 = [s16((ck["N6S%d" % i] - b6) & 0xFFFF) for i in range(6)]
pr = {}
for k, (i, j) in enumerate(itertools.combinations(range(6), 2)):
    pr[(i, j)] = s16((ck["N6P%02d" % k] - (b6 + s6[i] + s6[j])) & 0xFFFF)
r012 = s16((ck["N6T012"] - (b6 + s6[0] + s6[1] + s6[2] + pr[(0, 1)]
            + pr[(0, 2)] + pr[(1, 2)])) & 0xFFFF)
r345 = s16((ck["N6T345"] - (b6 + s6[3] + s6[4] + s6[5] + pr[(3, 4)]
            + pr[(3, 5)] + pr[(4, 5)])) & 0xFFFF)
verdict("triple fencepost (+0x4000/0)", r012 == 0x4000 and r345 == 0)

Path("build/tmp").mkdir(parents=True, exist_ok=True)
json.dump({t: ("%04x" % v if v is not None else None)
           for t, v in ck.items()},
          open("build/tmp/stat_ck_stale_n.json", "w"))
