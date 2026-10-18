"""Small-add immediate encoding across toolchains (BOMBKI).

Game carries `05 2800`-style imm16 adds for values
fitting a signed byte, where our 7.01 emits imm8. Probe
the same statements under both toolchains to test the
mixed-build theory (7.0 codegen with 7.01 RTL).
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
SRC = ("\r\n".join([
    "program ADDENC;",
    "var F: Text;",
    "var I: Integer;",
    "begin",
    "  Assign(F, 'x');",
    "  Rewrite(F);",
    "  I := 5;",
    "  WriteLn(F, I + 40);",
    "  WriteLn(F, I - 24);",
    "end.",
]) + "\r\n")
if __name__ == "__main__":
    import sys as _sys
    vers = _sys.argv[1:] or ["7.01"]
    for ver in vers:
        out = dosbox.compile_all(ver, {"ADDENC": SRC}, timeout=240)
        print("=" * 12, ver)
        if "ADDENC.EXE" not in out:
            log = out.get("ADDENC.LOG", b"").decode("latin1")
            print("COMPILE-FAIL",
                  [l for l in log.splitlines() if "rror" in l][:2])
            continue
        mz = parse_mz(out["ADDENC.EXE"])
        lo, hi = main_segment(mz)
        seg = bytes(mz.image[lo:hi])
        ins = disassemble(seg, 0, set())
        for n, insn in enumerate(ins):
            if insn.mnemonic in ("add", "sub") and len(insn.raw) == 3:
                print("  %04X %-14s %s" % (
                    insn.addr, insn.raw.hex(" "), insn.text))
