"""Probe (TODO item 4): the string-equality helper offset.

Two earlier probes reported System+058A and System+081D for the same
`if S = 'lit'` statement, so this compiles both sources side by side,
keeps the EXEs, and disassembles the candidate System routines to see
which one is the callee-popped equality helper BOMBKI calls at 09D7.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.reconstruct import analyse, _procedure_spans
from tpdecomp.disasm import disassemble

A = """program EQPA;
var G1: string;
    GW: Word;
procedure P;
begin
  if G1 = 'HELLO' then GW := 1;
end;
begin
  P;
end.
"""

B = """program EQPB;
var G1, G2: string;
    GW: Word;
procedure P;
begin
  if G1 = 'HELLO' then GW := 1;
end;
begin
  P;
end.
"""

out = dosbox.compile_all("7.0", {"EQPA": A, "EQPB": B}, timeout=600)
for name in ("EQPA", "EQPB"):
    exe = out.get(f"{name}.EXE")
    if exe is None:
        log = out.get(f"{name}.LOG", b"").decode("latin1", "replace")
        print(f"{name}: REJECTED {log}")
        continue
    Path(f"build/tmp/{name}.EXE").write_bytes(exe)
    mz = parse_mz(exe)
    art, split, _, _, relocs = analyse(exe)
    spans = _procedure_spans(split.pre_entry)
    print(f"{name}: file {len(exe)} image {len(mz.image):#x} "
          f"ip {mz.ip:#x} spans {len(spans)}")
    for s, e in spans:
        insns = disassemble(split.pre_entry[s:e], s, set(relocs))
        for i in insns:
            if i.mnemonic in ("lcall", "call") and i.far_call:
                print(f"    call {i.far_call[0]:#x}:{i.far_call[1]:#x}")
        print(f"    span hex {split.pre_entry[s:e].hex()}")
    # Where does System start (StackCheck target)?
    sysseg = None
    for i in split.body + split.prologue:
        if i.far_call and i.far_call[1] == 0x2CD:
            sysseg = i.far_call[0]
    if sysseg is None:
        for i in disassemble(mz.image[mz.ip:mz.ip + 0x100], mz.ip, set()):
            if i.far_call and i.far_call[1] == 0x2CD:
                sysseg = i.far_call[0]
                break
    print(f"    System paragraph {sysseg:#x} -> image {sysseg * 16:#x}")
    base = sysseg * 16
    for off in (0x58A, 0x81D, 0x9D7):
        chunk = mz.image[base + off: base + off + 0x30]
        if not chunk:
            print(f"      +{off:#x}: beyond image")
            continue
        insns = disassemble(chunk, 0, set())
        head = " ; ".join(i.text for i in insns[:6])
        print(f"      +{off:#x}: {chunk[:16].hex()}  {head}")
