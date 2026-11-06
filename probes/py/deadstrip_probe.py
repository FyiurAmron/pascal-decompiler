"""Probe dead stripping in linked units (D1 procedures, D2 data).

D1: a unit with two procedures (CALLED, invoked by the main program;
DEAD, never invoked) links under 7.01 and 7.0; D1 asserts the DEAD body
bytes are absent from the image while the CALLED body bytes are present,
i.e. TPUs may carry more procedures than the link keeps.

D2: a unit with an unused Integer plus an unused string[255] links beside
a variant without them; D2 asserts the stack segment (end of data) shifts
by at least the unused size (258), i.e. the link keeps unused globals.
Runs under $A+ and $A-. Marker constants diagnose unit data order.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/deadstrip_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.tpu import parse_tpu, _hash_objects, _r16

UNIT = """unit U1;
interface
procedure CALLED;
procedure DEAD;
implementation
procedure CALLED;
begin
  WriteLn('CALLED_MARKER_AAAAAAAA');
end;
procedure DEAD;
begin
  WriteLn('DEAD_MARKER_BBBBBBBB');
end;
end.
"""

PROG = """program D1;
uses U1;
begin
  CALLED;
end.
"""


U2A = """unit U2A;
interface
var
  USEDA: Integer;
  UNUSEDA: Integer;
  UNUSEDS: string[255];
implementation
end.
"""

U2B = """unit U2B;
interface
var
  USEDB: Integer;
implementation
end.
"""

U2AM = """unit U2AM;
interface
{$A-}
var
  USEDA: Integer;
  UNUSEDA: Integer;
  UNUSEDS: string[255];
implementation
end.
"""

U2BM = """unit U2BM;
interface
{$A-}
var
  USEDB: Integer;
implementation
end.
"""

U3 = """unit U3;
interface
const
  MAGIC: string = 'MAGIC0123456789AB';
implementation
end.
"""

U4 = """unit U4;
interface
const
  MAG2: string = 'SECOND0123456789ABCDEF';
implementation
end.
"""

DA = """program DA;
uses U2A, U3, U4;
begin
  USEDA := 1;
  WriteLn(MAGIC);
  WriteLn(MAG2);
end.
"""

DB = """program DB;
uses U2B, U3, U4;
begin
  USEDB := 1;
  WriteLn(MAGIC);
  WriteLn(MAG2);
end.
"""

DAM = """program DAM;
uses U2AM, U3, U4;
begin
  USEDA := 1;
  WriteLn(MAGIC);
  WriteLn(MAG2);
end.
"""

DBM = """program DBM;
uses U2BM, U3, U4;
begin
  USEDB := 1;
  WriteLn(MAGIC);
  WriteLn(MAG2);
end.
"""

U1T = """unit U1T;
interface
var
  VS255: string[255];
  VS100: string[100];
  VS10: string[10];
  VS: string;
implementation
end.
"""

MAGIC = b"\x11MAGIC0123456789AB"
MAGIC2 = b"\x16SECOND0123456789ABCDEF"


def _exe_image(out, version, name):
    if name + ".EXE" not in out:
        print(version, name, "FAILED:",
              out.get(name + ".LOG", b"").decode("latin1").splitlines()[:3])
        sys.exit(1)
    mz = parse_mz(out[name + ".EXE"])
    return bytes(mz.image), mz.ss


def check_d2(version):
    out = dosbox.compile_all(
        version, {"U2A": U2A, "U2B": U2B, "U2AM": U2AM, "U2BM": U2BM,
                  "U3": U3, "U4": U4, "DA": DA, "DB": DB, "DAM": DAM,
                  "DBM": DBM, "U1T": U1T})
    for with_unused, without in (("DA", "DB"), ("DAM", "DBM")):
        a, ss_a = _exe_image(out, version, with_unused)
        b, ss_b = _exe_image(out, version, without)
        assert a.count(MAGIC) == 1, (version, with_unused, a.count(MAGIC))
        assert b.count(MAGIC) == 1, (version, without, b.count(MAGIC))
        print(version, with_unused, "u3-shift:",
              a.index(MAGIC) - b.index(MAGIC))
        assert a.count(MAGIC2) == 1, (version, with_unused,
                                     a.count(MAGIC2))
        assert b.count(MAGIC2) == 1, (version, without, b.count(MAGIC2))
        shift = a.index(MAGIC2) - b.index(MAGIC2)
        print(version, with_unused, "u4-shift:", shift)
        mem = (ss_a - ss_b) * 16
        print(version, with_unused, "ss-shift:", mem)
        assert mem >= 258, (version, with_unused, mem)
    t = parse_tpu(out["U1T.TPU"])
    objs = _hash_objects(out["U1T.TPU"], t.hdr["full_hash"] or
                         t.hdr["hashtable"])
    tags = {}
    for _, ty, var, info in objs:
        if ty != 0x51 or out["U1T.TPU"][info] & ~1:
            continue
        data = out["U1T.TPU"]
        tags[var] = (data[info + 7], _r16(data, info + 1))
    print(version, "string tags:", tags)
    kinds = {tags[v][0] for v in ("VS255", "VS100", "VS10", "VS")}
    assert len(kinds) == 4, tags
    assert [tags[v][1] for v in ("VS255", "VS100", "VS10", "VS")] == \
        [0, 256, 358, 370], tags


if __name__ == "__main__":
    for version in ("7.01", "7.0"):
        out = dosbox.compile_all(version, {"U1": UNIT, "D1": PROG})
        if "D1.EXE" not in out:
            print(version, "FAILED:",
                  out.get("D1.LOG", b"").decode("latin1").splitlines()[:3])
            sys.exit(1)
        image = bytes(parse_mz(out["D1.EXE"]).image)
        called = image.count(b"CALLED_MARKER_AAAAAAAA")
        dead = image.count(b"DEAD_MARKER_BBBBBBBB")
        print(version, "called:", called, "dead:", dead)
        assert called == 1, (version, called)
        assert dead == 0, (version, dead)
    print("D1-PROBE-OK")
    for version in ("7.01", "7.0"):
        check_d2(version)
    print("D2-PROBE-OK")
