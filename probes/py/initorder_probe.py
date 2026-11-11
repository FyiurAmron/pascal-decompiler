"""Probe TPC unit-init call order vs uses edges (7.01, 7.0).

Section-3 uses-order recovery reads the startup glue as the
uses post-order; these cases pin exactly which edges order it.
Each main's linked EXE is read back with the same tracer the
recovery uses (segments.unit_init_entries); init-less and
System entries are dropped before comparing.

  IO-MAIN2: main uses UA, UB (independent) -> [UA, UB].
  IO-MAIN2R: main uses UB, UA (independent) -> [UB, UA].
  IO-INTF: main uses UA; UA interface-uses UB -> [UB, UA].
  IO-IMPL: main uses UA; UA implementation-uses UB ->
       [UB, UA] iff implementation edges order inits.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/initorder_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.segments import unit_init_entries


def mkunit(name, marker, intf_uses=(), impl_uses=(), calls=()):
    intf = f"uses {', '.join(intf_uses)};\n" if intf_uses else ""
    impl = f"uses {', '.join(impl_uses)};\n" if impl_uses else ""
    proc = f"P{name}"
    body = ";\n  ".join(calls) + ";" if calls else ""
    return (f"unit {name};\ninterface\n{intf}procedure {proc};\n"
            f"implementation\n{impl}procedure {proc};\nbegin\n  {body}\nend;\n"
            f"begin\n  asm\n    mov ax, {marker}\n  end;\nend.\n")


def mkmain(name, units):
    uses = ", ".join(units)
    calls = ";\n  ".join(f"{u}.P{u}" for u in units) + ";"
    return (f"program {name};\nuses {uses};\nbegin\n  {calls}\nend.\n")


CASES = {
    "UB2": mkunit("UB2", "$B2"),
    "UA2": mkunit("UA2", "$A2"),
    "UBI": mkunit("UBI", "$B1"),
    "UAI": mkunit("UAI", "$A1", intf_uses=("UBI",),
                  calls=("UBI.PUBI",)),
    "UBM": mkunit("UBM", "$B0"),
    "UAM": mkunit("UAM", "$A0", impl_uses=("UBM",),
                  calls=("UBM.PUBM",)),
    "IOM2": mkmain("IOM2", ["UA2", "UB2"]),
    "IOM2R": mkmain("IOM2R", ["UB2", "UA2"]),
    "IO_INTF": mkmain("IO_INTF", ["UAI"]),
    "IO_IMPL": mkmain("IO_IMPL", ["UAM"]),
}

# main -> expected init order (unit names, System dropped).
EXPECT = {
    "IOM2": ["UA2", "UB2"],
    "IOM2R": ["UB2", "UA2"],
    "IO_INTF": ["UBI", "UAI"],
    "IO_IMPL": None,  # measured below; decides impl-edge semantics
}

IMPL_ORDERS = (
    ["UBM", "UAM"],  # implementation edges order inits
    ["UAM", "UBM"],  # only interface edges do
)


def _units_by_seg(map_text):
    """MAP publics segment -> unit name via distinct procedures."""
    import re
    found = {}
    for seg, off, name in re.findall(
            r"^ ([0-9A-F]+):([0-9A-F]+)\s+(\S+)", map_text, re.M):
        if name.startswith("P") and name[1:] in (
                "UA2", "UB2", "UAI", "UBI", "UAM", "UBM"):
            found[int(seg, 16)] = name[1:]
    return found


for version in ("7.01", "7.0"):
    out = dosbox.compile_all(version, CASES, timeout=600,
                             objects={})
    for main, want in EXPECT.items():
        assert main + ".EXE" in out, (version, main,
                                      out.get(main + ".LOG", b"")[-300:])
        inits = unit_init_entries(out[main + ".EXE"])
        segs = [s for s in inits if s != 0]
        by_seg = _units_by_seg(out[main + ".MAP"].decode("latin1"))
        got = [by_seg[s] for s in segs if s in by_seg]
        if want is None:
            assert got in [list(o) for o in IMPL_ORDERS], (version, got)
            print(version, main, "impl-edge order:", got)
            continue
        assert got == want, (version, main, got, want)
        print(version, main, "init order:", got)
print("initorder: OK")
