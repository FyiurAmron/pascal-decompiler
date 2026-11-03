"""Probe untyped-file `Close(f)` codegen (7.01 and 7.0).

The kept-System census shows 17 calls to an unfingerprinted
close routine (`mov bx, sp; les di, ss:[bx+4]; call <chk>;
...; mov ah, 3Eh; int 21h; ...; retf 4`) after plain file
arms with no `{$I+}` auto-check. Cases (untyped file, so
`Reset(f, 1)`):

  CLS1  `Close(f)` under {$I-}: the file arm plus the bare
        close-core call, with no trailing check call.
  CLS2  `Close(f)` under {$I+}: the same arm and core plus
        the auto-check call (the already-handled form).

The run also scans each linked image for the 0xA96 entry
skeleton with its relative-call displacement masked: it
must occur in the stock link, proving the kept routine is
stock code placed by the link rather than a custom body.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/close_probe.py
"""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble, text_file_arm

CASES = {
    "CLS1": "program CLS1;\n{$I-}{$S-}\nvar F: file;\n"
            "begin\n  Assign(F, 'x');\n  Reset(F, 1);\n"
            "  Close(F);\nend.\n",
    "CLS2": "program CLS2;\n{$I+}{$S-}\nvar F: file;\n"
            "begin\n  Assign(F, 'x');\n  Reset(F, 1);\n"
            "  Close(F);\nend.\n",
}

SKELETON = re.compile(
    b"\x8b\xdc\x36\xc4\x7f\x04\xe8..\x75\x17\x26\x8b\x1d"
    b"\x83\xfb\x04")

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
        body = disassemble(seg[mz.ip:], mz.ip, relocs)
        # Last file arm feeds the Close call (Assign/Reset arms
        # precede it).
        arms = [i for i in range(len(body))
                if text_file_arm(body, i) is not None]
        assert arms, (version, name)
        idx = arms[-1]
        _, skip = text_file_arm(body, idx)
        call = body[idx + skip]
        assert call.mnemonic == "lcall" \
            and call.far_call is not None, (version, name, call.text)
        tail = body[idx + skip + 1]
        if name == "CLS1":
            assert tail.mnemonic != "lcall", \
                (version, name, tail.text)
        else:
            assert tail.mnemonic == "lcall", \
                (version, name, tail.text)
        print(version, name, "shape ok:", call.raw.hex(),
              tail.raw.hex(), tail.text)
    img = bytes(parse_mz(out["CLS1.EXE"]).image)
    hits = [m.start() for m in SKELETON.finditer(img)]
    assert hits, (version, "no untyped-close skeleton in link")
    print(version, "close skeleton at", [hex(h) for h in hits[:2]])
print("CLOSE-PROBE-OK")
