"""Read(file, char) lowering against the stock System scanner.

Game carries `mov di,file ; push ds ; push di ; call 0898h ;
mov [bp-1], al ; call text_readln ; call io_check` (OTCHLAN
1506, the key loop after 'czytut') - the putative source
`ReadLn(F, C)` with a Char dest (a Byte dest reads a number
through the wider 83 EC 20 core, RC3/RC4). Battery: Read vs
ReadLn, Char vs Byte dest, global vs local - full windows
plus the first 16 bytes of each System core the calls name,
so the 0898h body can be fingerprinted from a stock link.
RC5..RC7 pin the local-Char shapes: ReadLn, Read, and the
game's repeat-until-or plus single-arm case against char
literals.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/readchar_probe.py
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

CASES = {
    "RC1": "Read(F, C);",
    "RC2": "ReadLn(F, C);",
    "RC3": "Read(F, B);",
    "RC4": "ReadLn(F, L);",
    "RC5": "ReadLn(F, LC);",
    "RC6": "Read(F, LC);",
    "RC7": "repeat\n    ReadLn(LC);\n  until (LC = 't') or (LC = 'n');\n"
           "  case LC of\n    't': G := 1;\n  end;",
}
TEMPLATE = """program %s;
var F: Text; C: Char; B: Byte; G: Word;
procedure P;
var L: Byte; LC: Char; Pad: Byte;
begin
  Assign(F, 'x');
  Reset(F);
  %s
end;
begin
  P;
end.
"""

def proc_insns(exe):
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    frame = seg.find(b"\x55\x89\xe5")
    end = seg.find(b"\x5d\xc3", frame) + 2
    return disassemble(seg[frame:end], frame, set())


def raws(ins):
    return [i.raw for i in ins]


def check(name, ins):
    """Structural pins for the local-Char cases (RC5..RC7)."""
    seq = raws(ins)
    ok = True
    # A text_read_char store: lcall ; mov [bp-N], al (88 46 disp8)
    # ; lcall ; lcall.
    hits = [n for n in range(len(seq) - 3)
            if seq[n][:1] == b"\x9a"
            and seq[n + 1][:2] == b"\x88\x46"
            and seq[n + 2][:1] == b"\x9a"
            and seq[n + 3][:1] == b"\x9a"]
    if not hits:
        print(name, "FAIL: no read-char store window")
        return False
    disp = int.from_bytes(seq[hits[0] + 1][2:3], "little", signed=True)
    print(name, "read-char store disp", disp)
    if name == "RC7":
        # until-or: cmp [bp-N],'t' (80 7e disp 74) ; je ;
        # cmp [bp-N],'n' (80 7e disp 6e) ; jne, then the
        # case arm: mov al,[bp-N] (8a 46 disp) ; cmp al,'t'
        # (3c 74). An if-then here compares memory instead
        # (80 7e disp 74 ; jne), which the game bytes refute.
        d = seq[hits[0] + 1][2:3]
        want = [b"\x80\x7e" + d + b"\x74", None,
                b"\x80\x7e" + d + b"\x6e", None,
                b"\x8a\x46" + d, b"\x3c\x74"]
        pos = hits[0] + 4
        for step, raw in enumerate(want):
            if raw is None:
                raw_ok = seq[pos][:1] in (b"\x74", b"\x75")
            else:
                raw_ok = seq[pos] == raw
            if not raw_ok:
                print(name, "FAIL: until/if step", step,
                      seq[pos].hex(" "))
                ok = False
                break
            pos += 1
    print(name, "PASS" if ok else "FAIL")
    return ok


if __name__ == "__main__":
    srcs = {n: TEMPLATE % (n, body) for n, body in CASES.items()}
    out = dosbox.compile_all("7.0", srcs)
    for name in CASES:
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1").strip()
            print(name, "FAILED:", [l for l in log.splitlines()
                                   if "rror" in l][:1])
            continue
        mz = parse_mz(out[name + ".EXE"])
        lo, hi = main_segment(mz)
        seg = bytes(mz.image[lo:hi])
        frame = seg.find(b"\x55\x89\xe5")
        end = seg.find(b"\x5d\xc3", frame) + 2
        print(name)
        ins = disassemble(seg[frame:end], frame, set())
        for n, insn in enumerate(ins):
            if insn.mnemonic != "lcall" or insn.far_call is None:
                continue
            print("  ---- seg %04X off %04X" % insn.far_call)
            for c in ins[max(0, n - 8):n + 2]:
                print("  %04X %-14s %s" % (
                    c.addr, c.raw.hex(" "), c.text))
            segv, off = insn.far_call
            base = segv * 16 + off
            print("  core:", bytes(mz.image[base:base + 16]).hex(" "))
    good = True
    for name in ("RC5", "RC6", "RC7"):
        if name + ".EXE" not in out:
            print(name, "FAIL: no exe")
            good = False
            continue
        good = check(name, proc_insns(out[name + ".EXE"])) and good
    sys.exit(0 if good else 1)
