"""Probe TPC link placement perturbants beyond uses order (7.01, 7.0).

linkorder_probe owns uses order (reverse uses links first);
this matrix owns everything else the section-3 pre-step asks:
$L OBJ order, OMF segment naming, and segment alignment in
our own OBJs. $L OBJ code merges into the holder unit's CODE
segment (no separate MAP entries), so OBJ placement reads
from distinct magic markers in the linked image bytes.

Cases (small/big units + $L OBJs with magic-headed fills):
  LPO-USES-AB/BA: control, swapped uses must swap UA/UB.
  LPO-DL-AB/BA: same uses, $L O1,O2 vs O2,O1 in the holder.
  LPO-NAME: CODEX SEGDEF name must FAIL (Error 51: TPC only
       links the canonical naming, so naming cannot perturb).
  LPO-ALIGN-*: acbp byte (0x28) vs word (0x48) vs para (0x68).

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/linkplace_probe.py
"""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.omf import make_binary_object


def mkunit(name, nprocs):
    head = "\n".join(
        f"procedure P{i};" for i in range(nprocs))
    impl = "\n".join(f"procedure P{i};\nbegin\nend;"
                     for i in range(nprocs))
    return (f"unit {name};\ninterface\n{head}\n"
            f"implementation\n{impl}\nbegin\nend.\n")


def mkholder(name, objs):
    """Unit $L-linking OBJs; each public gets a far call stub.

    `objs` maps OBJ filename -> public name; dict order is
    the $L order under test.
    """
    head = "\n".join(f"procedure P{pub}; far;" for pub in objs.values())
    lls = "\n".join(f"{{$L {obj}}}" for obj in objs)
    impl = "\n".join(
        f"procedure P{pub};\nbegin\n  asm\n    call {pub}"
        f"\n  end;\nend;" for pub in objs.values())
    calls = "\n".join(
        f"procedure {pub}; external;" for pub in objs.values())
    return (f"unit {name};\ninterface\n{head}\n{lls}\n"
            f"implementation\n{calls}\n{impl}\nbegin\nend.\n")


def mkmain(name, uses, calls):
    body = ";\n  ".join(calls) + ";"
    return f"program {name};\nuses {uses};\nbegin\n  {body}\nend.\n"


UA = mkunit("UA", 4)
UB = mkunit("UB", 12)

O1 = b"\x01OBJ1" + b"\x90" * 0x2B
O2 = b"\x02OBJ2" + b"\x91" * 0x14B

CASES = {
    "UAB": mkmain("UAB", "UA, UB", ["UA.P0", "UB.P0"]),
    "UBA": mkmain("UBA", "UB, UA", ["UA.P0", "UB.P0"]),
}

HOLDERS = {
    # name: {obj-file: public}
    "HAB": {"O1.OBJ": "PO1", "O2.OBJ": "PO2"},
    "HBA": {"O2.OBJ": "PO2", "O1.OBJ": "PO1"},
    "HPP": {"O1P.OBJ": "PO1P", "O2.OBJ": "PO2"},
    "HWW": {"O1W.OBJ": "PO1W", "O2.OBJ": "PO2"},
    "HXX": {"O1X.OBJ": "PO1X", "O2.OBJ": "PO2"},
}

MAINS = {"MAB": ("HAB", ["HAB.PPO1", "HAB.PPO2"]),
         "MBA": ("HBA", ["HBA.PPO1", "HBA.PPO2"]),
         "MPP": ("HPP", ["HPP.PPO1P", "HPP.PPO2"]),
         "MWW": ("HWW", ["HWW.PPO1W", "HWW.PPO2"]),
         "MXX": ("HXX", ["HXX.PPO1X", "HXX.PPO2"])}

SEG_LINE = re.compile(r"^ ([0-9A-F]+)H ([0-9A-F]+)H ([0-9A-F]+)H "
                      r"(\S+)\s+CODE", re.M)


def _obj_order(image, magics):
    """File offsets of each magic marker (each exactly once)."""
    found = {}
    for magic in magics:
        at = image.find(magic)
        assert at >= 0, magic
        assert image.find(magic, at + 1) < 0, magic
        found[magic] = at
    return found


for version in ("7.01", "7.0"):
    sources = {"UA": UA, "UB": UB, **CASES}
    for holder, objs in HOLDERS.items():
        sources[holder] = mkholder(holder, objs)
    for main, (holder, calls) in MAINS.items():
        sources[main] = mkmain(main, holder, calls)
    objects = {
        "O1.OBJ": make_binary_object(O1, "PO1"),
        "O2.OBJ": make_binary_object(O2, "PO2"),
        "O1X.OBJ": make_binary_object(O1, "PO1X",
                                      segment_name="CODEX"),
        "O1P.OBJ": make_binary_object(O1, "PO1P",
                                      segment_acbp=0x68),
        "O1W.OBJ": make_binary_object(O1, "PO1W",
                                      segment_acbp=0x48),
    }
    out = dosbox.compile_all(version, sources, timeout=600,
                             objects=objects)
    unit_order = {}
    for name in CASES:
        assert name + ".EXE" in out, (version, name,
                                      out.get(name + ".LOG", b"")[-300:])
        segs = {nm: (int(s, 16), int(ln, 16))
                for s, e, ln, nm in SEG_LINE.findall(
                    out[name + ".MAP"].decode("latin1"))}
        order = sorted(((v[0], k) for k, v in segs.items()
                        if k in ("UA", "UB")))
        print(version, name, "units:", [(k, hex(v)) for v, k in order])
        unit_order[name] = [k for _, k in order]
    assert unit_order["UAB"] == ["UB", "UA"], unit_order
    assert unit_order["UBA"] == ["UA", "UB"], unit_order
    obj_at = {}
    for name in ("MAB", "MBA", "MPP", "MWW"):
        assert name + ".EXE" in out, (version, name,
                                      out.get(name + ".LOG", b"")[-300:])
        image = bytes(parse_mz(out[name + ".EXE"]).image)
        found = _obj_order(image, [b"\x01OBJ1", b"\x02OBJ2"])
        first = min(found, key=found.get)
        print(version, name, "obj-order:",
              "O1,O2" if first == b"\x01OBJ1" else "O2,O1",
              {m.decode("latin1", "replace"): hex(o)
               for m, o in found.items()})
        obj_at[name] = found
    # $L order rules OBJ placement inside the holder segment.
    assert obj_at["MAB"][b"\x01OBJ1"] < obj_at["MAB"][b"\x02OBJ2"]
    assert obj_at["MBA"][b"\x02OBJ2"] < obj_at["MBA"][b"\x01OBJ1"]
    # Alignment is inert: word/para acbp link at identical offsets.
    assert obj_at["MPP"] == obj_at["MAB"], (obj_at["MPP"],
                                           obj_at["MAB"])
    assert obj_at["MWW"] == obj_at["MAB"], (obj_at["MWW"],
                                           obj_at["MAB"])
    assert "MXX.EXE" not in out, "renamed segment linked"
    log = out.get("HXX.LOG", out.get("MXX.LOG", b"")).decode("latin1")
    assert "Error 51" in log, log[-300:]
    print(version, "MXX rejected as expected -> Error 51")
print("linkplace: OK")
