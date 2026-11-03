"""Probe `forward` declarations for near private unit procedures (7.01, 7.0).

A same-unit near `call` to a later span hoists that span into the
interface today, and the interface forces TPC far: a `leave;
retn 4` tail regenerates `leave; retf 4` (1-byte diff per
proc). The fix keeps near forward-called privates out of the
interface and forward-declares them in the implementation
instead. This probe pins what TPC accepts and that the
regenerated epilogue stays near:

  FWU   Unit with full-forward + short-body proc (CalleeFP)
        and function (CalleeFF): both must end `retn 4`
        (near). Short-forward + full-body is rejected (Error
        85 at the call: the short forward declares zero
        params), so the fix spells full-forward + short-body.
  FWG   Same single proc under {$G+}: forward accepted, tail
        `leave; retn 4`.
  FWN   Negative control: the same proc declared in the
        interface ends `retf 4` (far), proving the interface
        is what forces far today.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/forward_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.tpu import parse_tpu
from tpdecomp.disasm import disassemble

FWU = """unit FWU;
interface
procedure Caller;
implementation
procedure CalleeFP(A0: Integer; A1: Word); forward;
function CalleeFF(A0: Integer; A1: Word): Integer; forward;
procedure Caller;
begin
  CalleeFP(1, 2);
  if CalleeFF(5, 6) = 0 then;
end;
procedure CalleeFP;
begin
end;
function CalleeFF;
begin
  CalleeFF := 1;
end;
begin
end.
"""

FWG = """unit FWG;
{$G+}
interface
procedure Caller;
implementation
procedure CalleeGP(A0: Integer; A1: Word); forward;
procedure Caller;
begin
  CalleeGP(1, 2);
end;
procedure CalleeGP;
begin
end;
begin
end.
"""

FWN = """unit FWN;
interface
procedure CalleeIF(A0: Integer; A1: Word);
implementation
procedure CalleeIF(A0: Integer; A1: Word);
begin
end;
begin
end.
"""


def epilogue(tpu_bytes: bytes, name: str) -> bytes:
    """Trailing `ret` bytes of one TPU procedure's code."""
    tpu = parse_tpu(tpu_bytes)
    by_entry = {}
    for proc in tpu.procs:
        entry = tpu.entries[proc.entry]
        assert entry.block is not None, proc.name
        by_entry[proc.name] = (entry.block, entry.offset)
    block, offset = next(v for k, v in by_entry.items()
                         if k.lower() == name.lower())
    code = tpu.blocks[block].code
    following = [off for b, off in by_entry.values()
                 if b == block and off > offset]
    end = min(following) if following else len(code)
    insns = disassemble(code[offset:end], offset, set())
    tail = next(i for i in insns if i.mnemonic in ("ret", "retf"))
    return tail.raw


for version in ("7.01", "7.0"):
    out = dosbox.compile_all(version, {"FWU": FWU, "FWG": FWG,
                                       "FWN": FWN}, timeout=300)
    assert "FWU.TPU" in out, (version, out.get("FWU.LOG", b"")[-500:])
    epi = epilogue(out["FWU.TPU"], "CalleeFP")
    assert epi.hex() == "c20400", (version, "CalleeFP", epi.hex())
    print(version, "CalleeFP full-forward + short-body:", epi.hex())
    epi = epilogue(out["FWU.TPU"], "CalleeFF")
    assert epi.hex() == "c20400", (version, "CalleeFF", epi.hex())
    print(version, "CalleeFF full-forward + short-body:", epi.hex())
    assert "FWG.TPU" in out, (version, out.get("FWG.LOG", b"")[-500:])
    epi = epilogue(out["FWG.TPU"], "CalleeGP")
    assert epi.hex() == "c20400", (version, "CalleeGP", epi.hex())
    print(version, "CalleeGP G+ full-forward + short-body:", epi.hex())
    assert "FWN.TPU" in out, (version, out.get("FWN.LOG", b"")[-500:])
    epi = epilogue(out["FWN.TPU"], "CalleeIF")
    assert epi.hex() == "ca0400", (version, "CalleeIF", epi.hex())
    print(version, "CalleeIF interface control (far):", epi.hex())
print("FORWARD-PROBE-OK")
