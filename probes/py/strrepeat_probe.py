"""Probe 7.01: how does `repeat ... until (S = 'a') or (S = 'b')` lower?

Context: OTCHLAN 2FD7..3016 reads `TOP: ReadLn(S) ; str_eq S,'m' ;
je EXIT ; str_eq S,'k' ; jne TOP ; EXIT:`. The render has no repeat
loops in the pre-entry and spells the exit as an empty `if`, which loses
the backward target (`jne` +0 instead of back to TOP). Hypothesis:
`repeat BODY until (S = 'm') or (S = 'k')` lowers to exactly that shape
(early disjuncts `je EXIT`, the last `jne TOP`).
Cases (global `S: string`, `G: Word`):
  SRP2  repeat G := 1; until (S = 'm') or (S = 'k');
  SRP3  repeat G := 1; until (S = 'a') or (S = 'b') or (S = 'c');
  SRP1  repeat G := 1; until S = 'm';                   (single)
  SRPFAR 6-way or with a ~300B body: the top falls past
  short range, so the last rung cannot close with
  `jne TOP` (game POL-ELF site, BOMBKI piece 01).
For each build prints P's instructions.
Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/strrepeat_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

CASES = {
    "SRP2": "repeat\n    G := 1;\n  until (S = 'm') or (S = 'k');",
    "SRP3": "repeat\n    G := 1;\n  until (S = 'a') or (S = 'b') or (S = 'c');",
    "SRP1": "repeat\n    G := 1;\n  until S = 'm';",
}

PADS = ["  WriteLn('PAD%03d_%s');" % (i, "Z" * 20) for i in range(12)]
FAR_SRC = ("\r\n".join(
    ["program SRPFAR;",
     "{$S-}",
     "var S: string; G: Word;",
     "procedure P;",
     "begin",
     "  repeat",
     ] + PADS + [
     "  until (S = 'm') or (S = 'k') or (S = 'a') or "
     "    (S = 'b') or (S = 'c') or (S = 'd');",
     "  G := 2;",
     "end;",
     "begin",
     "  P;",
     "end.",
     ]) + "\r\n")

TEMPLATE = """program %s;
{$S-}
var S: string; G: Word;
procedure P;
begin
  %s
  G := 2;
end;
begin
  P;
end.
"""

if __name__ == "__main__":
    srcs = {n: TEMPLATE % (n, body) for n, body in CASES.items()}
    out = dosbox.compile_all("7.01", srcs)
    for name in CASES:
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1").strip()
            print(name, "FAILED:", log.splitlines()[-3:])
            continue
        mz = parse_mz(out[name + ".EXE"])
        lo, hi = main_segment(mz)
        seg = bytes(mz.image[lo:hi])
        frame = seg.find(b"\x55\x89\xe5")
        end = seg.find(b"\x5d\xc3", frame) + 2
        print(name)
        for i in disassemble(seg[frame:end], frame, set()):
            print("    %04X %-18s %s" % (i.addr, i.raw.hex(" "), i.text))
    for version in ("7.01", "7.0"):
        out = dosbox.compile_all(version, {"SRPFAR": FAR_SRC}, timeout=240)
        assert "SRPFAR.EXE" in out, \
            (version, out.get("SRPFAR.LOG", b"")[-300:])
        mz = parse_mz(out["SRPFAR.EXE"])
        lo, hi = main_segment(mz)
        seg = bytes(mz.image[lo:hi])
        frame = seg.find(b"\x55\x89\xe5")
        end = seg.find(b"\x5d\xc3", frame) + 2
        pins = list(disassemble(seg[frame:end], frame, set()))
        top = pins[2].addr
        jmps = [i for i in pins if i.mnemonic == "jmp"
                and i.raw[:1] == b"\xe9" and not i.reloc]
        assert len(jmps) == 1, \
            (version, [(i.mnemonic, i.raw.hex()) for i in pins])
        jmp = jmps[0]
        assert jmp.branch_target == top, \
            (version, jmp.branch_target, top)
        assert jmp.addr - top > 127, (version, jmp.addr - top)
        exit_ = jmp.end
        rungs = [i for i in pins if i.mnemonic == "je"
                 and i.branch_target == exit_ and not i.reloc]
        assert len(rungs) == 6, \
            (version, [(i.mnemonic, i.branch_target) for i in pins])
        print(version, "SRPFAR: 6x je %04X + E9 %04X" % (exit_, top))
    print("strrepeat: OK")
