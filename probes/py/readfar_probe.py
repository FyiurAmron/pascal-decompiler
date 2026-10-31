"""ReadLn into far var-string params (vision_readfarparam.md).

R1 is the vision as-written: `ReadLn(F, A3)` with a global
Text file and a var string param. R2 pins the Read (closer)
twin. H1 links R1 so the helpers identify by fingerprint. A
hit is the file arm plus a les dest arm plus maxlen plus the
read triple - the P1F34 game shape.

Run: TMPDIR=build/tmp PYTHONPATH=. python3 probes/py/readfar_probe.py
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.helpers import shape_offsets
from tpdecomp.mz import parse_mz
from tpdecomp.tpu import parse_tpu

R1 = """unit R1;
interface
var F: Text;
procedure P(var A3: string);
implementation
procedure P(var A3: string);
begin
  ReadLn(F, A3);
end;
end.
"""

R2 = """unit R2;
interface
var F: Text;
procedure P(var A3: string);
implementation
procedure P(var A3: string);
begin
  Read(F, A3);
end;
end.
"""

H1 = """program H1;
uses R1;
var S: string;
begin
  Assign(F, 'x');
  S := 'y';
  P(S);
end.
"""


def scan_shape(ins, shape_at, closer):
    hits = []
    for n, i in enumerate(ins):
        if n + 8 >= len(ins):
            continue
        a, b, c = ins[n:n + 3]
        if a.mnemonic != "mov" or a.reloc or len(a.raw) != 3 \
                or a.raw[:1] != b"\xbf" or b.raw != b"\x1e" \
                or c.raw != b"\x57":
            continue
        d, e, f = ins[n + 3:n + 6]
        if d.mnemonic != "les" or d.reloc or e.raw != b"\x06" \
                or f.raw != b"\x57":
            continue
        g, h = ins[n + 6:n + 8]
        if g.mnemonic != "mov" or g.raw[:1] != b"\xb8" \
                or len(g.raw) != 3 or h.raw != b"\x50":
            continue
        c1, c2, c3 = ins[n + 8:n + 11]
        if shape_at is not None:
            if shape_at(c1) != "text_read_str" \
                    or shape_at(c2) != closer \
                    or shape_at(c3) != "io_check":
                continue
        elif any(x.mnemonic != "lcall" for x in (c1, c2, c3)):
            continue
        hits.append((n, ins[n:n + 11]))
    return hits


def scan_exe(exe, closer):
    mz = parse_mz(exe)
    bounds = dict(mz.relocation_segment_ranges())
    helpers = None
    sysseg = None
    for seg, end in bounds.items():
        cand = shape_offsets(bytes(mz.image[seg * 16:end * 16]))
        if any(h.name == "text_read_str" for h in cand.values()):
            helpers = cand
            sysseg = seg
            break
    if helpers is None:
        return []

    def shape_at(i):
        if i.mnemonic != "lcall" or i.far_call is None:
            return None
        hit = helpers.get(i.far_call[1])
        return hit.name if hit is not None else None

    hits = []
    for seg, end in bounds.items():
        if seg == sysseg:
            continue
        ins = list(disassemble(bytes(mz.image[seg * 16:end * 16]),
                               0, set()))
        found = scan_shape(ins, shape_at, closer)
        if found:
            hits.append((seg, found))
    return hits


def show(tag, hits):
    print("%s: %d hit(s)" % (tag, len(hits)))
    for _, window in hits:
        for i in window:
            print("   %04x %-28s %s" % (i.addr, i.raw.hex(" "), i.text))
        print("   --")


def main():
    out = dosbox.compile_all("7.01", {"R1": R1, "R2": R2, "H1": H1},
                             timeout=600)
    rc = 0
    for name, closer in (("R1", "text_readln"), ("R2", None)):
        key = name + ".TPU"
        if key not in out:
            print(name, "COMPILE-FAILED")
            print(out.get(name + ".LOG", b"").decode("latin1", "replace"))
            rc = 1
            continue
        for b, block in enumerate(parse_tpu(out[key]).blocks):
            ins = list(disassemble(bytes(block.code), 0, set()))
            show("%s block%d len=%d" % (name, b, len(block.code)),
                 scan_shape(ins, None, closer))
    if "H1.EXE" not in out:
        print("H1 COMPILE-FAILED")
        print(out.get("H1.LOG", b"").decode("latin1", "replace"))
        return 1
    for seg, hits in scan_exe(out["H1.EXE"], "text_readln"):
        show("H1 linked seg %04X" % seg, hits)
    return rc


if __name__ == "__main__":
    sys.exit(main())
