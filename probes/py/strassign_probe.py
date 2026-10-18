"""Probe sources for the string constant assignment shape (item 4 family).

ASGSTR: S := 'literal' in a far unit procedure. Its TPU code block is
the byte proof: hoisted literal first, then frame, StackCheck, the
17-byte (src, dst, maxlen) argument setup, the bounded-copy far call,
and the far epilogue.

MIXU: seven WriteLn(Text, literal) statements plus one S := 'literal'
in first-use order. Its TPU code block proves TPC hoists literals in
first-use order across statement kinds: the assign literal lands last,
exactly matching BOMBKI span05 36F4h (whose run ends in 36EBh).

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/strassign_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.tpu import parse_tpu

ASGSTR = """unit ASGSTR;
interface
procedure P; far;
implementation
var S: string;
procedure P;
begin
  S := 'PAMIETAJ';
end;
end.
"""

MIXU = """unit MIXU;
interface
procedure P; far;
implementation
var T: Text; S: string;
procedure P;
begin
  WriteLn(T, 'AJAJAJAJ TWOJA GLOWA');
  WriteLn(T, 'NIC NA TO NIE PORADZ');
  WriteLn(T, 'NAGLE REFLEKSJA - DO');
  WriteLn(T, 'NIESTETY WRAZ ZE SMI');
  WriteLn(T, 'POJAWISZ SIE W CENTR');
  WriteLn(T, 'P.S : AHA POTWORY SI');
  WriteLn(T, 'P.S.2 : Z OSTATNIEJ ');
  S := 'PAMIETAJ';
end;
end.
"""

if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"ASGSTR": ASGSTR, "MIXU": MIXU})
    for name in ("ASGSTR", "MIXU"):
        if name + ".TPU" not in out:
            print(name, "FAILED", out.get(name + ".LOG", b"").decode("latin1"))
            continue
        for block in parse_tpu(out[name + ".TPU"]).blocks:
            print(name, "block", len(block.code), block.code.hex(" "))
