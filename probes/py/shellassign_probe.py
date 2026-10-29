"""Shell-wrapped bounded record-field assigns (TP 7.01).

Context: OTCHLAN 0x2D6 evidences as array[0..20] of record
F10: string[10]; F100: string[100] (stride 112) only
through pre-entry wrapper procedures (vision_shellassign.md):
the shell at 0xC381 pushes `mov ax, 0xa` for an F10 dest,
the field capacity, not stride-1. Question: does stock
TPC 7.01 push the field capacity for the wrapped assign
too (value and const params), and does 0-based indexing
emit the same address compute as 1-based?
Cases (T0 0-based, T 1-based, both stride 112):
  D8   T0[I].F10 := V direct (expect 0x0A)
  D9   T0[I].F100 := W direct (expect 0x64)
  D10  wrapper value param over F100 (expect 0x64)
  D11  wrapper value param over F10 (expect 0x0A,
       the game 0xC381 shape)
  D12  wrapper const param over F100 (expect 0x64)
  D13  T[I].F100 := W 1-based control (expect 0x64)
Each main performs exactly one string op so the single
`b8 imm; 50; lcall` triple is the statement; bodies print
whole for byte comparison of the dest compute.
Run: TMPDIR=build/tmp PYTHONPATH=. python3 probes/py/shellassign_probe.py
"""
import sys
sys.path.insert(0, "tests")
from tpdecomp import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

HDR = ("program %s;\n"
       "var T: array[1..5] of record F10: string[10];\n"
       "                           F100: string[100]; end;\n"
       "    T0: array[0..4] of record F10: string[10];\n"
       "                            F100: string[100]; end;\n"
       "    V, W: string;\n"
       "procedure P(I: Word);\nbegin\n%s\nend;\n"
       "procedure Put(I: Word; S: string);\nbegin\n%s\nend;\n"
       "procedure PutC(I: Word; const S: string);\nbegin\n%s\nend;\n"
       "begin\n  V := 'abcdefgh'; W := V;\n  %s\nend.\n")

CASES = {
    "D8": ("  T0[I].F10 := V;", "", "", "  P(3);"),
    "D9": ("  T0[I].F100 := W;", "", "", "  P(3);"),
    "D10": ("", "  T0[I].F100 := S;", "", "  Put(3, W);"),
    "D11": ("", "  T0[I].F10 := S;", "", "  Put(3, W);"),
    "D12": ("", "", "  T0[I].F100 := S;", "  PutC(3, W);"),
    "D13": ("  T[I].F100 := W;", "", "", "  P(3);"),
}

EXPECTED_MAXLEN = {"D8": 0x0A, "D9": 0x64, "D10": 0x64,
                   "D11": 0x0A, "D12": 0x64, "D13": 0x64}


def show(name, exe):
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    body = list(disassemble(seg, 0, set()))
    print(name, "segment body:")
    for ins in body:
        print("   ", name, hex(ins.addr), ins.mnemonic,
              (ins.op_str or ""), ins.raw.hex())
    print(name, "------")
    return body


if __name__ == "__main__":
    srcs = {name: HDR % ((name,) + stmt)
            for name, stmt in CASES.items()}
    out = dosbox.compile_all("7.01", srcs, timeout=240)
    good = True
    for name in CASES:
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1").strip()
            lines = log.splitlines()
            print(name, "FAILED:", lines[-3:] if lines else "?")
            good = False
            continue
        body = show(name, out[name + ".EXE"])
        triples = []
        raws = [ins.raw.hex() for ins in body]
        for i, raw in enumerate(raws[:-2]):
            if raw.startswith("b8") and len(raw) == 6 \
                    and raws[i + 1] == "50" \
                    and raws[i + 2].startswith("9a"):
                triples.append(int.from_bytes(
                    bytes.fromhex(raw[2:6]), "little"))
        want = EXPECTED_MAXLEN[name]
        ok = triples.count(want) == 1 and all(
            t in (want, 0xFF) for t in triples)
        print(name, "maxlen triples:",
              [hex(v) for v in triples],
              "PASS" if ok else "FAIL")
        good = good and bool(ok)
    sys.exit(0 if good else 1)
