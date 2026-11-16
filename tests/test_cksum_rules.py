"""Checksum visibility + stale-length rules (probes ck_trivial..ck_stale).

Small batched pin of the headline laws: single-proc invisibility,
all-but-last, shift attribution, length-only stale, const value
slope, N4 weights, N4 pair indicator, follower count law, plus the
closed-form ^T law (predictor exact on caret cells).
"""
import sys
sys.path.insert(0, "tests")
import pytest

import emu
from tpdecomp.tpu import (_hash_objects, parse_tpu, predict_interface_ck)

pytestmark = [pytest.mark.dosbox, pytest.mark.slow]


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
    return U("\n".join(h + ";" for h in hs),
             "\n".join(h + ";\nbegin\nend;" for h in hs))


CASES = {
    "R_P1": procs("procedure P(A: Byte)"),
    "R_P2": procs("procedure P(AB: Byte)"),
    "R_2P1": procs("procedure P(A: Byte)", "procedure Q(B: Byte)"),
    "R_2P2": procs("procedure P(AB: Byte)", "procedure Q(B: Byte)"),
    "R_2P3": procs("procedure P(A: Byte)", "procedure Q(BC: Byte)"),
    "R_S1": procs("procedure P(Z: Byte)", "procedure Q(A: Byte)"),
    "R_AA": procs("procedure P(AA: Byte)", "procedure Q(B: Byte)"),
    "R_CV0": U("const A = 0;"),
    "R_CV1": U("const A = 1;"),
    "R_N4B": procs("procedure P(A: Byte)", "procedure Q(B: Byte)",
                   "procedure R(C: Byte)", "procedure S(D: Byte)"),
    "R_N4S0": procs("procedure P(AA: Byte)", "procedure Q(B: Byte)",
                    "procedure R(C: Byte)", "procedure S(D: Byte)"),
    "R_N4S1": procs("procedure P(A: Byte)", "procedure Q(BB: Byte)",
                    "procedure R(C: Byte)", "procedure S(D: Byte)"),
    "R_N4S2": procs("procedure P(A: Byte)", "procedure Q(B: Byte)",
                    "procedure R(CC: Byte)", "procedure S(D: Byte)"),
    "R_N4P": procs("procedure P(AA: Byte)", "procedure Q(BB: Byte)",
                   "procedure R(C: Byte)", "procedure S(D: Byte)"),
    "R_Q0A": procs("procedure P(A: Byte)", "procedure Q"),
    "R_Q0B": procs("procedure P(AB: Byte)", "procedure Q"),
}


def _run():
    out = emu.compile_all("7.0", CASES, timeout=600)
    ck = {}
    for t in CASES:
        blob = out.get("%s.TPU" % t)
        assert blob is not None, t
        ck[t] = cksum(blob)
    return ck


def test_visibility_rules():
    ck = _run()
    assert ck["R_P1"] == ck["R_P2"]
    assert (ck["R_2P2"] - ck["R_2P1"]) % 0x10000 == 0x400
    assert ck["R_2P3"] == ck["R_2P1"]
    assert ck["R_S1"] == ck["R_2P1"]
    assert ck["R_AA"] == ck["R_2P2"]


K_PQ = ("procedure P(A: Byte);\nprocedure Q(B: Byte);",
        "procedure P(A: Byte);\nbegin\nend;\n"
        "procedure Q(B: Byte);\nbegin\nend;")

K_CASES = {
    "K_PTR7": U("type\nTextBuf = array[0..127] of Char;\n"
               "R = record BufPtr: ^TextBuf; end;\n" + K_PQ[0], K_PQ[1]),
    "K_PTR8": U("type\nTextBufS = array[0..127] of Char;\n"
               "R = record BufPtr: ^TextBufS; end;\n" + K_PQ[0], K_PQ[1]),
    "K_PTRADD": U("type\nTextBuf = array[0..127] of Char;\n"
                 "ComStr = String[127];\n"
                 "R = record B1: ^TextBuf; B2: ^ComStr; end;\n"
                 + K_PQ[0], K_PQ[1]),
    "K_PTRMID": U("procedure P(A: Byte);\ntype\n"
                 "TextBuf = array[0..127] of Char;\n"
                 "R = record BufPtr: ^TextBuf; end;\n"
                 "procedure Q(B: Byte);", K_PQ[1]),
    "K_PTRVAR": U("type\nTextBuf = array[0..127] of Char;\n"
                 "var V: ^TextBuf;\n" + K_PQ[0], K_PQ[1]),
    "K_PTRARR": U("type\nA = array[0..3] of ^Byte;\n" + K_PQ[0], K_PQ[1]),
    "K_PTCON": U("const C: ^Byte = nil;\n" + K_PQ[0], K_PQ[1]),
}


def test_caret_law_absolute():
    out = emu.compile_all("7.0", K_CASES, timeout=600)
    for t in K_CASES:
        blob = out.get("%s.TPU" % t)
        assert blob is not None, t
        assert predict_interface_ck(blob, {"p": 1, "q": 1}) == cksum(blob)


def test_const_slope_and_n4():
    ck = _run()
    assert (ck["R_CV1"] - ck["R_CV0"]) % 0x10000 == 2
    b = ck["R_N4B"]
    assert (ck["R_N4S0"] - b) % 0x10000 == 0x1c00
    assert (ck["R_N4S1"] - b) % 0x10000 == 0x0c00
    assert (ck["R_N4S2"] - b) % 0x10000 == 0x0400
    s0 = (ck["R_N4S0"] - b) % 0x10000
    s1 = (ck["R_N4S1"] - b) % 0x10000
    assert (ck["R_N4P"] - b - s0 - s1) % 0x10000 == 0x4000
    assert (ck["R_Q0B"] - ck["R_Q0A"]) % 0x10000 == 0x100
