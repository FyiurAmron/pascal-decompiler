"""Insert/Delete helper lowering and argument order (TP 7.0).

TPC lowers `Insert(Source, Dest, Index)` to a far helper call with
four stack words: source far pointer, destination far pointer,
destination max len, index. `Delete(Dest, Index, Count)` pushes the
destination far pointer, index and count. The destination max len
is the declared capacity (0xFF for an open string, N+1 for
string[N]).

IN1 pins the shapes and argument order for both helpers; the
renderer's Delete row rests on these bytes. The Insert row is not
needed for the game, but the helper is named so a site cannot be
mistaken for the copy core.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.helpers import shape_offsets
from tpdecomp.mz import main_segment, parse_mz

SOURCE = """program IN1;
var S: string; T: string[80]; I: Word;
begin
  S := 'hello';
  Insert('abc', S, 2);
  Insert(T, S, I);
  Insert(S, T, 1);
  Delete(S, 2, 3);
  Delete(T, I, 1);
end.
"""

EXPECTED = {
    "str_insert_stmt": [
        ["mov di, 6", "push cs", "push di",
         "mov di, 0x50", "push ds", "push di",
         "mov ax, 0xff", "push ax", "mov ax, 2", "push ax"],
        ["mov di, 0x150", "push ds", "push di",
         "mov di, 0x50", "push ds", "push di",
         "mov ax, 0xff", "push ax", "push word ptr [0x1a2]"],
        ["mov di, 0x50", "push ds", "push di",
         "mov di, 0x150", "push ds", "push di",
         "mov ax, 0x50", "push ax", "mov ax, 1", "push ax"],
    ],
    "str_delete": [
        ["mov di, 0x50", "push ds", "push di",
         "mov ax, 2", "push ax", "mov ax, 3", "push ax"],
        ["mov di, 0x150", "push ds", "push di",
         "push word ptr [0x1a2]", "mov ax, 1", "push ax"],
    ],
}


def dump_calls(exe):
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    insns = list(disassemble(bytes(mz.image[lo:hi]), 0, set()))
    seg = max({i.far_call[0] for i in insns if i.far_call is not None})
    bounds = dict(mz.relocation_segment_ranges())
    helpers = shape_offsets(bytes(mz.image[seg * 16:bounds[seg] * 16]))
    calls = []
    for n, ins in enumerate(insns):
        if ins.mnemonic != "lcall" or ins.far_call is None:
            continue
        shape = helpers.get(ins.far_call[1])
        if shape is None or shape.name not in EXPECTED:
            continue
        calls.append((shape.name,
                      [x.text for x in insns[max(0, n - 12):n]]))
    return calls


SOURCE2 = """program IN2;
procedure P(S: string; T: string);
begin
  S := T;
  if S[1] = ' ' then
    Delete(S, 1, 1);
end;
procedure Q(D: string; I: Word; T: string);
begin
  Delete(D, I - Length(T) + 1, Length(T));
end;
procedure R(var V: string);
begin
  if V[1] = ' ' then
    Delete(V, 1, 1);
end;
var V: string;
begin
  P('a', 'b');
  Q('c', 1, 'd');
  V := 'e';
  R(V);
end.
"""


def dump_proc(exe):
    mz = parse_mz(exe)
    img = bytes(mz.image)
    at = -1
    while True:
        at = img.find(b"\x55\x89\xe5", at + 1)
        if at < 0:
            return
        ends = [e for e in (img.find(b"\x5d\xc3", at),
                            img.find(b"\x5d\xcb", at),
                            img.find(b"\x5d\xca", at),
                            img.find(b"\x5d\xc2", at)) if e >= 0]
        if not ends:
            continue
        end = min(ends) + 2
        if end - at > 0x400:
            continue
        print("  -- frame at file+%X" % at)
        for ins in disassemble(img[at:end], 0, set()):
            print("  %04X %-16s %s" % (
                ins.addr, ins.raw.hex(" "), ins.text))


def main():
    out = dosbox.compile_all("7.01", {"IN1": SOURCE, "IN2": SOURCE2},
                             timeout=600)
    if "IN1.EXE" not in out:
        print(out.get("IN1.LOG", b"").decode("latin1", "replace"))
        print("INSERTDELETE-PROBE-FAILED")
        return 1
    if "IN2.EXE" in out:
        print("== IN2 value-param Delete")
        dump_proc(out["IN2.EXE"])
    calls = dump_calls(out["IN1.EXE"])
    good = True
    for name in EXPECTED:
        got = [window for call, window in calls if call == name]
        expected = EXPECTED[name]
        print("==", name, "found", len(got))
        for n, want in enumerate(expected):
            if n >= len(got) or got[n][-len(want):] != want:
                good = False
                print("  mismatch", n)
                print("  wanted", want)
                print("  got", got[n][-len(want):] if n < len(got) else None)
    print("INSERTDELETE-PROBE-OK" if good else "INSERTDELETE-PROBE-FAILED")
    return 0 if good else 1


if __name__ == "__main__":
    raise SystemExit(main())
