import sys
sys.path.insert(0, ".")
import importlib
RC = importlib.import_module("tpdecomp.reconstruct")
var_call = (bytes.fromhex("a03412") + b"\x50"
            + b"\x9a\x63\x02\x4c\x1b")
segments, pre_insns, groups = RC._pre_entry_segments(var_call, set())
print("segments:", segments)
print("groups:", {k: [(i.addr, i.text) for i in v]
                  for k, v in groups.items()})
