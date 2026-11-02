"""Probe unit initialization-section codegen and placement (7.01/7.0).

DIGIWARR's startup-called unit init spans are all framed
`push bp; mov bp,sp; ...; leave; retf`, sit at their segment
tail (0BB0:0B8F, 19FF:010F), and a lone-init unit keeps its
string constants ahead of the init code (1A2A: consts at 0,
init at 002F). Cases: an init section calling a private proc
(IU1), an empty init section (IU2), a lone init section using
string literals (IU3), and a {$G-} control (IU4). Measure:
main program's leading startup calls, where each unit's init
block lands in its segment, and the init prologue/epilogue
bytes. TPU entry 0 records are printed via tpdecomp.tpu.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/initsec_probe.py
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
    "IU1": ("unit IU1;\n{$G+}{$S-}\ninterface\nprocedure PA; far;\n"
            "implementation\nvar G: Pointer;\n"
            "procedure QP;\nbegin\n  G := Ptr($1234, $5678);\nend;\n"
            "procedure PA;\nbegin\n  QP;\nend;\n"
            "begin\n  GetMem(G, $FFC);\n  QP;\nend.\n"),
    "IU2": ("unit IU2;\n{$G+}{$S-}\ninterface\nprocedure PB; far;\n"
            "implementation\n"
            "procedure PB;\nbegin\nend;\n"
            "begin\nend.\n"),
    "IU3": ("unit IU3;\n{$G+}{$S-}\ninterface\n"
            "implementation\nvar S: string;\n"
            "begin\n  S := 'Potrzebujesz o ';\n"
            "  S := ' bajtow wolnej pamieci wiecej.';\nend.\n"),
    "IU4": ("unit IU4;\n{$G-}{$S-}\ninterface\nprocedure PC; far;\n"
            "implementation\n"
            "procedure PC;\nbegin\nend;\n"
            "begin\n  PC;\nend.\n"),
    "IUP": ("program IUP;\nuses IU1, IU2, IU3, IU4;\n"
            "begin\n  PA; PB; PC;\nend.\n"),
}

for version in ("7.01", "7.0"):
    out = dosbox.compile_all(version, SRC, timeout=300)
    exe = out.get("IUP.EXE")
    assert exe is not None, out.get("IUP.LOG", b"")[-400:]
    for stem in ("IU1", "IU2", "IU3", "IU4"):
        tpu = parse_tpu(out[stem + ".TPU"])
        blk = tpu.init_block()
        print(version, stem, "TPU init block:",
              None if blk is None else (blk.index, tpu.entries[0].offset,
                                        len(blk.code),
                                        blk.code.hex()))
    mz = parse_mz(exe)
    print(version, "ranges:", [(hex(a), hex(b))
                                for a, b in mz.relocation_segment_ranges()])
    for start, end in mz.relocation_segment_ranges():
        size = (end - start) * 16
        if size > 0x400:
            continue
        seg = bytes(mz.image[start * 16:end * 16])
        used = len(seg.rstrip(b"\x00"))
        rel = {o for h, o in mz.relocs if h == start}
        insns = disassemble(seg[:used], 0, rel)
        print(f"  seg {start:04X} len={size} used={used}:")
        print("   ", " | ".join(i.text for i in insns[:24]))
print("INITSEC-PROBE-OK")
