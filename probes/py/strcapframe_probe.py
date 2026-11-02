"""Probe TPC capped value-string frame temps (7.01 and 7.0).

DIGIWARR TPD174C P23CB looks like a `string[12]` value parameter
copied into a 14-byte local. `frame_temp_bytes` currently declines
every capped string because only open strings are pinned. This
checks the hypothesized size, `(capacity + 1)` rounded up to even,
across representative capacities, plus the named-type headers the
capacity spellings require.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/strcapframe_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.reconstruct import _number
from tpdecomp.tpu import _block_insns, parse_tpu

CAPS = (1, 2, 12, 19, 20, 100, 255)
TYPES = "\n".join(f"  T{cap:03d} = string[{cap}];" for cap in CAPS)
PROCS = "\n".join(
    f"procedure PC{cap:03d}(S: T{cap:03d});\nbegin S := S; end;"
    for cap in CAPS)
CALLS = "\n".join(f"  PC{cap:03d}('a');" for cap in CAPS)
SRC = {
    "SCU": (f"unit SCU;\n{{$S-}}\ninterface\ntype\n{TYPES}\n"
             + "\n".join(f"procedure PC{cap:03d}(S: T{cap:03d});"
                         for cap in CAPS)
             + "\nimplementation\n" + PROCS + "\nend.\n"),
    "SCP": f"program SCP;\nuses SCU;\nbegin\n{CALLS}\nend.\n",
}

def copy_shape(insns, cap, temp):
    """Locate the clamped param-copy idiom in a procedure body.

    TPC copies a `string[N]` value parameter into its frame temp
    with a length clamp at the capacity (unlike the open-string
    shape, which needs none): `lea` the temp, `lds` the param,
    `lodsb`, clamp `al` to the capacity, then the length-first
    block move. Returns the temp depth the `lea` names.
    """
    raw = [ins.raw for ins in insns]
    for i in range(len(raw) - 9):
        if raw[i + 2] != b"\xac":
            continue
        if raw[i + 3] != bytes((0x3C, cap)):
            continue
        if raw[i + 4] != b"\x72\x02":
            continue
        if raw[i + 5] != bytes((0xB0, cap)):
            continue
        if raw[i + 6:i + 10] != [b"\xaa", b"\x91", b"\x30\xed",
                                 b"\xf3\xa4"]:
            continue
        lea, lds = insns[i], insns[i + 1]
        if lea.mnemonic != "lea" or lds.mnemonic != "lds":
            continue
        if len(lea.raw) not in (3, 4) or lea.raw[:1] != b"\x8d":
            continue
        if len(lds.raw) not in (3, 4) or lds.raw[:1] != b"\xc5":
            continue
        depth = -int.from_bytes(lea.raw[2:], "little", signed=True)
        if depth != temp:
            continue
        return depth
    return None


for version in ("7.01", "7.0"):
    out = dosbox.compile_all(version, SRC, timeout=300, objects={})
    assert out.get("SCU.TPU") is not None, out.get("SCU.LOG", b"")[-2000:]
    unit = parse_tpu(out["SCU.TPU"])
    by_entry = unit.proc_by_entry()
    names = {proc.name: proc for proc in by_entry.values()}
    for cap in CAPS:
        proc = names.get(f"PC{cap:03d}")
        assert proc is not None, sorted(names)
        block = unit.block_of(proc)
        assert block is not None
        body = list(_block_insns(unit, block))
        sub = next(ins for ins in body
                   if ins.mnemonic == "sub" and "sp," in ins.op_str)
        value = _number(sub.op_str.rsplit(",", 1)[1].strip())
        expected = (cap + 2) // 2 * 2
        assert value == expected, (cap, sub.op_str, expected)
        if cap == 255:
            # Capacity 255 compiles as the open shape: no clamp.
            raw = b"".join(ins.raw for ins in body)
            assert b"\xac\xaa" in raw, (cap, raw.hex())
            assert b"\x3c\xff" not in raw, (cap, raw.hex())
            print(version, f"PC{cap:03d}", sub.op_str, "open copy")
            continue
        depth = copy_shape(body, cap, expected)
        assert depth == expected, (cap, depth, expected)
        print(version, f"PC{cap:03d}", sub.op_str,
              f"copy depth {depth}")
print("STRCAPFRAME-PROBE-OK")
