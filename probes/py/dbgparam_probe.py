"""Probe: $D+ debug param-name records (order, grouping).

Hypothesis: $D+ stores every interface param name as an unchained 0x51
record (next/type/len/name) in the full region past the interface range
([full_hash..entry_pts)), in file order; names group by proc in
declaration order (proc0 takes nargs0, proc1 takes nargs1, ...).
Cases: D1 single proc with 3 params (within-proc order), D2 P with 1
plus Q with 2 (across-proc order). Toolchain: 7.0.
"""
import json
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import emu
from tpdecomp.tpu import _hash_objects, parse_tpu, read_debug_param_names

CASES = {
    "D1": ("unit D1;\n{$D+}\ninterface\n"
           "procedure P(A: Byte; BB: Byte; CCC: Byte);\n"
           "implementation\nprocedure P(A: Byte; BB: Byte; CCC: Byte);\n"
           "begin\nend;\nend.\n"),
    "D2": ("unit D2;\n{$D+}\ninterface\n"
           "procedure P(QQ: Byte);\nprocedure Q(W: Byte; ER: Byte);\n"
           "implementation\nprocedure P(QQ: Byte);\nbegin\nend;\n"
           "procedure Q(W: Byte; ER: Byte);\nbegin\nend;\nend.\n"),
}
EXPECT = {"D1": {"P": ["A", "BB", "CCC"]},
          "D2": {"P": ["QQ"], "Q": ["W", "ER"]}}

out = emu.compile_all("7.0", CASES, timeout=600)
got = {}
for k in sorted(CASES):
    blob = out.get(k + ".TPU")
    assert blob is not None, out.get(k + ".LOG", b"")[-300:]
    got[k] = read_debug_param_names(blob)
    print("  %s: %s" % (k, got[k]))


def verdict(name, cond):
    print("%s %s" % ("HIT " if cond else "MISS", name))


verdict("D1 order A,BB,CCC", got["D1"] == EXPECT["D1"])
verdict("D2 order QQ | W,ER", got["D2"] == EXPECT["D2"])

Path("build/tmp").mkdir(parents=True, exist_ok=True)
json.dump(got, open("build/tmp/stat_dbgparam.json", "w"))
