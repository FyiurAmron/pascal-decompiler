"""Far affirmative string-if lowering (BOMBKI main 8C class).

FARSTR: `if S = 'EXIT' then begin <~200B body> end` - TPC
must trampoline past short range; the game bytes say it
jumps taken (`je`) over a skip transfer (`jmp` E9) into
the body. Pins the exact threading on both toolchains.
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

BODY = ["  WriteLn('PAD%03d_%s');" % (i, "Z" * 24) for i in range(10)]
SRC = ("\r\n".join(
    ["program FARSTR;",
     "var S: string;",
     "begin",
     "  S := 'ABCDEF';",
     "  if S = 'EXIT' then begin",
     ] + BODY + [
     "  end;",
     "  WriteLn(S);",
     "end.",
     ]) + "\r\n")


def _body(exe):
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    return list(disassemble(bytes(mz.image[lo:hi]), 0, set()))


if __name__ == "__main__":
    for version in ("7.01", "7.0"):
        out = dosbox.compile_all(version, {"FARSTR": SRC}, timeout=240)
        assert "FARSTR.EXE" in out, \
            (version, out.get("FARSTR.LOG", b"")[-300:])
        ins = _body(out["FARSTR.EXE"])
        jes = [n for n, i in enumerate(ins)
               if i.mnemonic == "je" and i.raw == b"\x74\x03"
               and not i.reloc
               and ins[n + 1].mnemonic == "jmp"
               and ins[n + 1].raw[:1] == b"\xe9"]
        assert len(jes) == 1, \
            (version, [(i.mnemonic, i.raw.hex()) for i in ins])
        n = jes[0]
        jmp = ins[n + 1]
        assert jmp.branch_target is not None
        disp = jmp.branch_target - jmp.end
        assert disp > 127, (version, disp)
        assert jmp.end == ins[n + 2].addr, (version, jmp.end)
        join = [i for i in ins if i.addr == jmp.branch_target]
        assert len(join) == 1, (version, jmp.branch_target)
        print(version, "FARSTR: je +3, E9 +%d to %04X" %
              (disp, jmp.branch_target))
    print("strfar: OK")
