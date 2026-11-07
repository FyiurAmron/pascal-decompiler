"""Probe TPC $D+ line-info degenerate records (LINEINFO3).

Compiles tiny 7.0 units with one-, two- and three-line bodies
and dumps each TPU's raw line section. Single-line bodies store
a bare 13-byte record header (no entries, no 02 terminator);
two-line bodies keep the 02 with zero entry bytes; three-line
bodies carry one entry byte. UNIT4 (tests/samples.py) shows the
all-degenerate three-record section.

Run: python3 probes/py/lineinfo_degenerate_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.tpu import parse_tpu

CASES = {
    "UO": "unit UO;\ninterface\nprocedure X;\nimplementation\n"
          "procedure X; begin end;\nend.\n",
    "UT": "unit UT;\ninterface\nprocedure X;\nimplementation\n"
          "procedure X;\nbegin\nend;\nend.\n",
    "UH": "unit UH;\ninterface\nprocedure X;\nimplementation\n"
          "procedure X;\nbegin\n  asm nop end;\nend;\nend.\n",
}

out = dosbox.compile_all("7.0", CASES)
for name, _ in CASES.items():
    raw = out[name + ".TPU"]
    t = parse_tpu(raw)
    sec = raw[t.hdr["line_count"]:t.hdr["sym_size"]]
    print(name, "len", len(sec), sec.hex())
