"""Empty System-alias object links at the next unit's address.

EA1: a SHIM unit ($L empty OBJ, one external procedure) with a
BASM caller. TPC must accept the zero-CODE object, place its
segment with zero length where the next CODE segment starts,
and resolve the public at that base under 7.01 and 7.0.

EA2: the caller without `uses SHIM` must fail (the uses edge
is the symbol's visibility scope; units compile against
their own uses lists only).

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/emptyalias_probe.py
"""
import re
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.omf import make_binary_object

SHIM = """unit SHIM;
interface
procedure PSHIM;
{$L EMPTY.OBJ}
implementation
procedure PSHIM; external;
end.
"""
USER = """unit USER;
interface
procedure P; far;
implementation
uses SHIM;
procedure P;
begin
  asm
    call SHIM.PSHIM
  end;
end;
end.
"""
MAIN = """program MAIN;
uses USER;
begin
  P;
end.
"""
USER2 = """unit USER2;
interface
procedure P2; far;
implementation
procedure P2;
begin
  asm
    call SHIM.PSHIM
  end;
end;
end.
"""
MAIN2 = """program MAIN2;
uses USER2, SHIM;
begin
  P2;
end.
"""

SEG_LINE = re.compile(r"^ ([0-9A-F]+)H ([0-9A-F]+)H ([0-9A-F]+)H "
                      r"(\S+)\s+CODE", re.M)


def _check_ea1(exe, map_text):
    """Zero-width SHIM at System's start, public at its base."""
    segs = {name: (int(start, 16), int(length, 16))
            for start, stop, length, name in SEG_LINE.findall(map_text)}
    assert segs.get("SHIM", (None, None))[1] == 0, segs.get("SHIM")
    assert segs["SHIM"][0] == segs["System"][0], (
        segs["SHIM"], segs["System"])
    pubs = re.findall(r"^ ([0-9A-F]+):([0-9A-F]+)\s+(\S+)",
                      map_text, re.M)
    pshim = [(seg, off) for seg, off, name in pubs
             if name == "PSHIM"]
    owned = {seg for _, seg in re.findall(
        r"segment (MAIN|USER)\r?\n\r?\n\s+\d+ ([0-9A-F]+):", map_text)}
    assert len(pshim) == 1, pshim
    assert pshim[0][1] == "0000", pshim
    assert pshim[0][0] not in owned, (pshim, owned)
    print("EA1 OK: SHIM 0-length at %04X, PSHIM at %s:%s"
          % (segs["SHIM"][0], pshim[0][0], pshim[0][1]))


if __name__ == "__main__":
    for version in ("7.01", "7.0"):
        out = dosbox.compile_all(
            version, {"SHIM": SHIM, "USER": USER, "MAIN": MAIN,
                      "USER2": USER2, "MAIN2": MAIN2},
            objects={"EMPTY.OBJ": make_binary_object(b"", "PSHIM")},
            timeout=600)
        for n in ("SHIM", "USER", "MAIN"):
            ok = (n + ".TPU" in out) or (n + ".EXE" in out)
            print(version, n, "OK" if ok else "FAIL")
            assert ok, out.get(n + ".LOG", b"").decode("latin1")[:300]
        _check_ea1(out["MAIN.EXE"],
                   out["MAIN.MAP"].decode("latin1"))
        assert "USER2.TPU" not in out, "EA2: uses-less caller compiled"
        log = out.get("USER2.LOG", b"").decode("latin1")
        err = [line.strip() for line in log.splitlines()
               if "rror" in line]
        print(version, "EA2 USER2 fails as expected ->", err[:1])
        print(version, "EA2 MAIN2 (closure) EXE:",
              "MAIN2.EXE" in out)
