"""Probe `if IOResult <> 0 then P(N);` codegen (7.01 and 7.0).

The kept-System call census shows a test-and-branch tail after
file operations (`call <iores>; or ax, ax; je; push N;
lcall <unit entry>`) whose Pascal source must regenerate it
byte-identically. The unit cases compile the cross-unit far
call exactly as observed (a used unit's procedure called by
bare name); the program-only case shows the same-statement
shape TPC makes for a same-segment far callee (manual-far
`push cs` plus near call, never matched by the row).

  IOU   Unit exporting `P(N: Word)`.
  IOR1  `Reset(F, 1); if IOResult <> 0 then P(1);` under
        {$G+}: the IOResult call, the compare/branch pair,
        the imm8 actual-argument push, and the cross-unit
        far error call.
  IOR2  Same under {$G-}: the G- mov/push argument form.

The run also locates the IOResult read-and-clear core in
each linked System (`xor ax, ax; xchg [InOutRes], ax;
retf`) and prints its bytes: the skeleton must agree
across links with only the InOutRes data word moving,
which is what the masked helper fingerprint covers.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/ioresult_probe.py
"""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

UNIT = ("unit IOU;\ninterface\nprocedure P(N: Word);\n"
        "implementation\nprocedure P(N: Word);\nbegin\nend;\n"
        "begin\nend.\n")

CASES = {
    "IOU": UNIT,
    "IOR1": "program IOR1;\n{$G+}{$I-}{$S-}\nuses IOU;\nvar F: file;\n"
            "begin\n  Assign(F, 'x');\n  Reset(F, 1);\n"
            "  if IOResult <> 0 then P(1);\nend.\n",
    "IOR2": "program IOR2;\n{$G-}{$I-}{$S-}\nuses IOU;\nvar F: file;\n"
            "begin\n  Assign(F, 'x');\n  Reset(F, 1);\n"
            "  if IOResult <> 0 then P(1);\nend.\n",
}

for version in ("7.01", "7.0"):
    out = dosbox.compile_all(version, CASES, timeout=300)
    for name in ("IOR1", "IOR2"):
        exe = out.get(name + ".EXE")
        assert exe is not None, (version, name,
                                 out.get(name + ".LOG", b"")[-500:])
        mz = parse_mz(exe)
        lo, hi = main_segment(mz)
        seg = bytes(mz.image[lo:hi])
        relocs = {l - lo for l in mz.reloc_linear() if lo <= l < hi}
        body = disassemble(seg[mz.ip:], mz.ip, relocs)
        texts = [i.text for i in body]
        idx = next(i for i, t in enumerate(texts) if t == "or ax, ax")
        test, jump = body[idx], body[idx + 1]
        assert test.raw.hex() == "09c0", (version, name, test.raw.hex())
        assert jump.mnemonic == "je" and len(jump.raw) == 2, \
            (version, name, jump.text, jump.raw.hex())
        call = body[idx - 1]
        assert call.mnemonic == "lcall" and call.far_call is not None, \
            (version, name, call.text)
        push = body[idx + 2]
        if name == "IOR1":
            assert push.raw.hex() == "6a01", \
                (version, name, push.raw.hex(), push.text)
            err = body[idx + 3]
        else:
            nxt = body[idx + 3]
            assert push.raw.hex() == "b80100" \
                and nxt.raw == b"\x50", \
                (version, name, push.raw.hex(), nxt.raw.hex())
            err = body[idx + 4]
        assert err.mnemonic == "lcall" and err.far_call is not None, \
            (version, name, err.text)
        print(version, name, "shape ok:",
              call.raw.hex(), test.raw.hex(),
              jump.raw.hex(), push.raw.hex(), err.raw.hex(),
              err.far_call)
    img = parse_mz(out["IOR1.EXE"]).image
    hits = [m.start() for m in
            re.finditer(b"\x33\xc0\x87\x06", bytes(img))]
    assert hits, (version, "no ioresult core in link")
    for h in hits[:1]:
        core = bytes(img[h:h + 7]).hex()
        assert core.startswith("33c08706") and core.endswith("cb"), \
            (version, core)
        print(version, "ioresult core:", core)
print("IORESULT-PROBE-OK")
