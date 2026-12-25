"""Probe the ds:0050/0052 program-data base trigger (7.01/7.0).

DIGIWARR's globals start at ds:0052 in the original but the
regenerated link places them at ds:0050 - every synthetic
cell lands 2 bytes early. The decompiler's model says file
I/O moves the base; what exactly pulls the extra System
bytes is unpinned. Cases, each with a sentinel first global
whose MAP offset is read back: plain program (DBP), Text
var declared only (DBT), Assign call in main (DBA), file
use only inside a uses-unit (DBU via DBUU), Write to Output
(DBW), Reset/Rewrite triad (DBR).
DBQ keeps I/O-like text inside an Assign filename and a comment.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/database_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import emu
from tpdecomp.mapfile import parse_map

SRC = {
    "DBP": "program DBP;\nvar FirstCell: Integer;\nbegin\n  FirstCell := 1;\nend.\n",
    "DBT": "program DBT;\nvar FirstCell: Integer;\nvar F: Text;\nbegin\n  FirstCell := 1;\nend.\n",
    "DBA": "program DBA;\nvar FirstCell: Integer;\nvar F: Text;\nbegin\n  Assign(F, 'x');\n  FirstCell := 1;\nend.\n",
    "DBQ": ("program DBQ;\nvar FirstCell: Integer;\nvar F: Text;\nbegin\n"
             "  Assign(F, 'WriteLn(');\n  { ReadLn; }\n  FirstCell := 1;\nend.\n"),
    "DBW": "program DBW;\nvar FirstCell: Integer;\nbegin\n  Write('x');\n  FirstCell := 1;\nend.\n",
    "DBR": "program DBR;\nvar FirstCell: Integer;\nvar F: Text;\nbegin\n  Assign(F, 'x');\n  Rewrite(F);\n  FirstCell := 1;\nend.\n",
    "DBUU": ("unit DBUU;\ninterface\nprocedure PP; far;\n"
             "implementation\nvar F: Text;\n"
             "procedure PP;\nbegin\n  Assign(F, 'x');\nend;\nend.\n"),
    "DBU": "program DBU;\nuses DBUU;\nvar FirstCell: Integer;\nbegin\n  PP;\n  FirstCell := 1;\nend.\n",
    "DBXU": ("unit DBXU;\ninterface\nprocedure PP; far;\n"
             "implementation\n"
             "procedure PP;\nbegin\n  Write('x');\nend;\nend.\n"),
    "DBX": "program DBX;\nuses DBXU;\nvar FirstCell: Integer;\nbegin\n  PP;\n  FirstCell := 1;\nend.\n",
    "DBF": "program DBF;\nvar FirstCell: Integer;\nbegin\n  if False then Write('x');\n  FirstCell := 1;\nend.\n",
    "DBI": "program DBI;\nvar FirstCell: Integer;\nbegin\n  FirstCell := IOResult;\nend.\n",
}

for version in ("7.01", "7.0"):
    out = emu.compile_all(version, SRC, timeout=300, objects={})
    for stem in ("DBP", "DBT", "DBA", "DBQ", "DBW", "DBR", "DBU", "DBX", "DBF", "DBI"):
        assert out.get(stem + ".EXE") is not None, \
            (stem, out.get(stem + ".LOG", b"")[-300:])
        m = parse_map(out[stem + ".MAP"])
        hits = [(seg, off) for (seg, off), name in m.publics.items()
                if name == "FirstCell"]
        if stem == "DBQ":
            assert [off for _, off in hits] == [0x50], (version, hits)
        print(version, stem, "FirstCell at", [(hex(s), hex(o)) for s, o in hits])
print("DATABASE-PROBE-OK")
