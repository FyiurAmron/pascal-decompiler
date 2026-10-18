"""Probe TPC 7.01 `and`-chain head lowering around the rel8 boundary.

Skill-driven (docs/visions/vision_292d_andchain.md): the render's first
asm block (BOMBKI 0x292D `e9 7d 00`) is hypothesized to be the
compiler-generated false exit of one natural `if (S = lit) and ...`
statement. Battery: fused and nested spellings of the same chain,
body size swept across the boundary where the head's inverted jcc
stops fitting rel8.

Run: PYTHONPATH=.:tests python3 probes/py/vn_chain_probe.py
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import importlib
dosbox = importlib.import_module("dosbox")
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

PADS = [0, 8, 14, 18, 22, 26, 30]


def source(name, pads, nested):
    body = "\r\n".join("    G := G + 1;" for _ in range(max(pads, 1)))
    if nested:
        head = ("  if S = 'POWROT' then\r\n"
                "    if G > 17 then\r\n"
                "      if H < 90 then\r\n"
                "        if I > 0 then begin")
        tail = "        end;"
    else:
        head = ("  if (S = 'POWROT') and (G > 17) and (H < 90) "
                "and (I > 0) then begin")
        tail = "  end;"
    lines = [
        "program %s;" % name,
        "var S: string;",
        "var G, H, I: Integer;",
        "var F: Text;",
        "begin",
        "  Assign(F, 'x');",
        "  Rewrite(F);",
        "  S := 'POWROT';",
        "  G := 1;",
        "  H := 1;",
        "  I := 1;",
        head,
        body,
        tail,
        "  WriteLn(F, 'z');",
        "end.",
    ]
    return "\r\n".join(lines) + "\r\n"


def main():
    sources = {}
    names = {}
    for pads in PADS:
        for nested in (False, True):
            name = "V%02d%s" % (pads, "N" if nested else "F")
            sources[name] = source(name, pads, nested)
            names[name] = (pads, nested)
    out = dosbox.compile_all("7.01", sources, timeout=300)
    for name in sorted(sources):
        pads, nested = names[name]
        exe = out.get(name + ".EXE")
        tag = "%s pads=%d %s" % (name, pads,
                                 "nested" if nested else "fused")
        if exe is None:
            log = out.get(name + ".LOG", b"").decode("latin1", "replace")
            err = [l.strip() for l in log.splitlines() if "rror" in l]
            print(tag, "COMPILE-FAIL", err[:2])
            continue
        mz = parse_mz(exe)
        lo, hi = main_segment(mz)
        seg = bytes(mz.image[lo:hi])
        ins = disassemble(seg, 0, set())
        print("==", tag)
        for n, i in enumerate(ins):
            if i.addr > 0x220:
                break
            if i.mnemonic in ("je", "jne", "jg", "jge", "jl", "jle",
                              "jmp", "ja", "jae", "jb", "jbe"):
                print("   %04X %-16s %s" % (i.addr, i.raw.hex(" "),
                                            i.text))
        print()


if __name__ == "__main__":
    main()
