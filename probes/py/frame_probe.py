"""Item 6 probe: does bp-slot recovery reproduce declared params/locals?

Compiles one program whose procedures have known signatures, then recovers
each span's frame from bp-relative operands and compares it with the source
declarations. Also measures the StackCheck immediate against the layout.
"""
import re
import sys
from collections import Counter
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.reconstruct import analyse, _procedure_spans

SRC = """program FR;
var GW: Word;
procedure A;
begin GW := 1; end;
procedure B(x: Word);
begin GW := x; end;
procedure C(x, y: Word);
begin GW := x + y; end;
procedure D(x: Byte);
begin GW := x; end;
procedure E;
var a, b: Word;
begin a := 1; b := 2; GW := a + b; end;
procedure FS;
var s: string;
begin s := 'x'; GW := length(s); end;
function G(x: Word): Word;
begin G := x + 1; end;
procedure H(var x: Word);
begin x := 1; end;
begin
 A; B(1); C(1, 2); D(1); E; FS; GW := G(1); H(GW);
end.
"""

# expected shape from the source, in declaration order
EXPECT = {
    "A": {"params": [], "locals": []},
    "B": {"params": [("x", 2)], "locals": []},
    "C": {"params": [("x", 2), ("y", 2)], "locals": []},
    "D": {"params": [("x", 1)], "locals": []},
    "E": {"params": [], "locals": [("a", 2), ("b", 2)]},
    "FS": {"params": [], "locals": [("s", 256)]},
    "G": {"params": [("x", 2)], "locals": []},
    "H": {"params": [("x", 4)], "locals": []},   # var param = near pointer
}

BP = re.compile(r"\[bp\s*([+-][^\]]+?)\]")
BYTE_REG = re.compile(r"\b(al|ah|bl|bh|cl|ch|dl|dh)\b")


def width(ins):
    if "byte ptr" in ins.op_str:
        return 1
    if "word ptr" in ins.op_str:
        return 2
    if "dword ptr" in ins.op_str:
        return 4
    if BYTE_REG.search(ins.op_str):
        return 1
    return 2


def recover(insns):
    """(stack_check_bytes, params {off: [widths]}, locals {off: [widths]})."""
    check = None
    if len(insns) >= 4 and insns[0].text == "push bp" and insns[1].text == "mov bp, sp":
        if insns[2].text == "xor ax, ax" and insns[3].mnemonic == "lcall":
            check = 0
        elif insns[2].mnemonic == "mov" and insns[2].op_str.startswith("ax, ") \
                and insns[3].mnemonic == "lcall":
            check = int(insns[2].op_str.split("ax,")[1].strip(), 16)
    params, locals_ = {}, {}
    for ins in insns:
        m = BP.search(ins.op_str)
        if not m or any(r in m.group(1) for r in ("di", "si")):
            continue
        raw = m.group(1).replace(" ", "")
        if not raw or raw == "+0":
            continue
        off = int(raw, 16)
        (params if off > 0 else locals_).setdefault(off, set()).add(width(ins))
    return check, params, locals_


def main():
    out = dosbox.compile_all("7.0", {"FR": SRC}, timeout=600)
    exe = out.get("FR.EXE")
    if exe is None:
        print("COMPILE FAILED:")
        print(out.get("FR.LOG", b"").decode("latin1", "replace")[:2000])
        return
    art, split, _, _, _ = analyse(exe)
    spans = _procedure_spans(split.pre_entry)
    print(f"FR.EXE: {len(exe)} bytes, {len(spans)} procedure spans\n")
    names = list(EXPECT)
    for n, (s, e) in enumerate(spans):
        insns = disassemble(split.pre_entry[s:e], s, set())
        check, params, locals_ = recover(insns)
        name = names[n] if n < len(names) else f"span{n}"
        exp = EXPECT.get(name, {})
        print(f"{name:3s} [{s:04X}h..{e:04X}h] stack_check={check} "
              f"params={{{', '.join(f'{o}:{sorted(w)}' for o, w in sorted(params.items()))}}} "
              f"locals={{{', '.join(f'{o}:{sorted(w)}' for o, w in sorted(locals_.items()))}}}")
        if exp:
            print(f"      source: params={exp['params']} locals={exp['locals']}")


if __name__ == "__main__":
    main()
