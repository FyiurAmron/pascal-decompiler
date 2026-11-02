"""Probe minted-TPU init repointing (7.01 and 7.0).

A verbatim (PAS+OBJ) unit cannot grow a source-level
`begin...end.` init section without shifting its segment
(+16 hop, measured on DIGIWARR), so its startup call never
regenerates. The minted alternative: patch entry 0 of the
compiled TPU to name the recovered init body's code block,
then let the main compile consume the patched TPU. Cases:
MU has no init section, only far procs MI (init-shaped) and
MP; the program calls MP alone. After patching entry 0 to
MI's (block, offset), a program-only recompile against the
patched TPU must (a) be accepted by TPC, (b) gain a startup
far call to MI, and (c) retain MI's block though no Pascal
call names it. IU1 (genuine init section) prints the raw
entry-0 bytes TPC itself writes, for flag comparison.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/mintinit_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.disasm import disassemble
from tpdecomp.tpu import parse_tpu

SRC = {
    "MU": ("unit MU;\n{$G+}{$S-}\ninterface\n"
           "procedure MI; far;\nprocedure MP; far;\n"
           "implementation\nvar G: Pointer;\n"
           "procedure QP;\nbegin\n  G := Ptr($1234, $5678);\nend;\n"
           "procedure MI;\nbegin\n  GetMem(G, $FFC);\n  QP;\nend;\n"
           "procedure MP;\nbegin\n  QP;\nend;\nend.\n"),
    "IU1": ("unit IU1;\n{$G+}{$S-}\ninterface\nprocedure PA; far;\n"
            "implementation\nvar G: Pointer;\n"
            "procedure QP;\nbegin\n  G := Ptr($1234, $5678);\nend;\n"
            "procedure PA;\nbegin\n  QP;\nend;\n"
            "begin\n  GetMem(G, $FFC);\n  QP;\nend.\n"),
    "MUP": "program MUP;\nuses MU, IU1;\nbegin\n  MP; PA;\nend.\n",
}

for version in ("7.01", "7.0"):
    out = dosbox.compile_all(version, SRC, timeout=300)
    assert out.get("MUP.EXE") is not None, out.get("MUP.LOG", b"")[-400:]
    for stem in ("MU", "IU1"):
        raw = out[stem + ".TPU"]
        t = parse_tpu(raw)
        ep = t.hdr["entry_pts"]
        print(version, stem, "entry0 raw:", raw[ep:ep + 8].hex(),
              "entries:", [(e.index, e.block, e.offset) for e in t.entries],
              "procs:", [(p.name, p.entry) for p in t.procs])
    raw = bytearray(out["MU.TPU"])
    t = parse_tpu(bytes(raw))
    mi = next(p for p in t.procs if p.name == "MI")
    ep = t.hdr["entry_pts"]
    src = ep + 8 * mi.entry
    print(version, "MI entry raw:", bytes(raw[src:src + 8]).hex())
    raw[ep + 4:ep + 8] = raw[src + 4:src + 8]
    print(version, "patched entry0:", bytes(raw[ep:ep + 8]).hex())
    t2 = parse_tpu(bytes(raw))
    print(version, "patched init block:",
          t2.init_block().code.hex() if t2.init_block() else None)
    out2 = dosbox.compile_all(version, {"MUP": SRC["MUP"]}, timeout=300,
                              objects={"MU.TPU": bytes(raw),
                                       "IU1.TPU": out["IU1.TPU"]})
    exe = out2.get("MUP.EXE")
    if exe is None:
        print(version, "RECOMPILE FAILED:", out2.get("MUP.LOG", b"")[-400:])
        continue
    mz = parse_mz(exe)
    print(version, "ranges:", [(hex(a), hex(b))
                                for a, b in mz.relocation_segment_ranges()])
    for start, end in mz.relocation_segment_ranges():
        size = (end - start) * 16
        if size > 0x100:
            continue
        seg = bytes(mz.image[start * 16:end * 16])
        used = len(seg.rstrip(b"\x00"))
        rel = {o for h, o in mz.relocs if h == start}
        insns = disassemble(seg[:used], 0, rel)
        print(f"  seg {start:04X} len={size}:",
              " | ".join(i.text for i in insns[:16]))
print("MINTINIT-PROBE-OK")
