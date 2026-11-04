"""Probe: TPC 7.01 frame-size formula (locals + string temps).

Fallback headers declare a byte-array for the non-temp
locals and let TPC regenerate `sub sp, N` plus the sized
epilogue. This must pin how N derives from declarations:
open/capped/var string params, byte arrays (odd sizes,
additivity), and plain words - read straight from the
linked TPU code blocks. Capped and array parameters need
named types: an inline `string[20]` in a header is Error 89.

Three further groups pin what the unit frame model adds on
top of `frame_temp_bytes`:

  RES    a function's result slot sits closest to bp, above
         the value-string temps: two bytes for Word, one
         for Boolean (its 0x104 is 0x103 rounded up), four
         for LongInt/Pointer results (hence 0x104/0x106
         against a 0x102 procedure twin).
  CHAIN  one 0x100 workspace per live string temporary below
         the declared area: a function result keeps its own
         buffer, the accumulator reuses the first buffer when
         the chain starts with a function result - 0x200 for
         `S + F`, 0x100 for `F + S`, 0x200 for `F + G`,
         0x100 for `F`, 0x200 for `S + F + 'x'`, 0x100 for
         `F + 'x'`.
  COPY   `V := Copy(S, 1, 1)` takes one buffer (0x100).

Every frame is printed, so the claims above are reproducible
from one run.
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox
from tpdecomp.tpu import parse_tpu, _block_insns

UNIT = """unit FRMU;
interface
type TCap20 = string[20];
     TArr10 = array[0..9] of Byte;
     TArr9 = array[0..8] of Byte;
procedure POpen(S: string);
procedure PCap(S: TCap20);
procedure PVar(var S: string; X: Word);
procedure PMix(X: Word; S: string; Y: Byte);
procedure PArr(X: Word; B: TArr10);
procedure PBoth(S: string; B: TArr10);
procedure POdd(B: TArr9);
procedure PWords(A: Word; B: Word; C: Byte);
implementation
procedure POpen(S: string);
begin S := S; end;
procedure PCap(S: TCap20);
begin S := S; end;
procedure PVar(var S: string; X: Word);
begin X := X; S := S; end;
procedure PMix(X: Word; S: string; Y: Byte);
begin X := X; Y := Y; end;
procedure PArr(X: Word; B: TArr10);
begin X := X; B[0] := 0; end;
procedure PBoth(S: string; B: TArr10);
begin B[0] := 0; end;
procedure POdd(B: TArr9);
begin B[0] := 0; end;
procedure PWords(A: Word; B: Word; C: Byte);
begin A := B; end;
end.
"""
PROG = """program FRMP;
uses FRMU;
var s: string;
    a: TArr10;
    b: TArr9;
begin
  POpen('a'); PCap('b'); PVar(s, 1); PMix(1, 'd', 2);
  PArr(1, a); PBoth('e', a); POdd(b); PWords(1, 2, 3);
end.
"""

UNIT2 = """unit FRMV;
interface
function FWord(A0: string): Word;
function FBool(A0: string): Boolean;
function FLong(A0: string): LongInt;
function FPtr(A0: string): Pointer;
procedure PWord(A0: string);
procedure A1(var V: string);
procedure A2(var V: string);
procedure A3(var V: string);
procedure A4(var V: string);
procedure A5(var V: string);
procedure A6(var V: string);
procedure A7(var V: string);
implementation
var S: string;
function FWord(A0: string): Word;
var L: Word;
begin L := 0; FWord := L; end;
function FBool(A0: string): Boolean;
var L: Word;
begin L := 0; FBool := L = 0; end;
function FLong(A0: string): LongInt;
var L: Word;
begin L := 0; FLong := L; end;
function FPtr(A0: string): Pointer;
var L: Word;
begin L := 0; FPtr := nil; end;
procedure PWord(A0: string);
var L: Word;
begin L := 0; end;
function FSrc: string;
begin FSrc := S; end;
procedure A1(var V: string);
begin V := S + FSrc; end;
procedure A2(var V: string);
begin V := FSrc + S; end;
procedure A3(var V: string);
begin V := FSrc + FSrc; end;
procedure A4(var V: string);
begin V := FSrc; end;
procedure A5(var V: string);
begin V := S + FSrc + 'x'; end;
procedure A6(var V: string);
begin V := FSrc + 'x'; end;
procedure A7(var V: string);
begin V := Copy(S, 1, 1); end;
end.
"""
PROG2 = """program FRMPV;
uses FRMV;
var s: string;
begin
  FWord('a'); FBool('b'); FLong('c'); FPtr('d'); PWord('e');
  A1(s); A2(s); A3(s); A4(s); A5(s); A6(s); A7(s);
end.
"""


def frames(tpu: bytes) -> None:
    """Print every procedure's declared frame size."""
    unit = parse_tpu(tpu)
    for entry, proc in sorted(unit.proc_by_entry().items()):
        block = unit.block_of(proc)
        if block is None:
            continue
        frame = None
        for ins in _block_insns(unit, block)[:6]:
            if ins.mnemonic == "mov" and ins.op_str.startswith("ax, 0x"):
                frame = int(ins.op_str.split("ax, 0x")[1], 16)
                break
        print("%-8s frame %s" % (proc.name,
                                 "-" if frame is None else hex(frame)))


out = dosbox.compile_all("7.01", {"FRMU": UNIT, "FRMP": PROG},
                         timeout=600)
for k in ("FRMU.TPU", "FRMP.EXE"):
    if out.get(k):
        Path(f"build/tmp/{k}").write_bytes(out[k])
        print(k, "saved", len(out[k]))
    else:
        print(k, "MISSING")
if out.get("FRMU.TPU"):
    frames(out["FRMU.TPU"])

out2 = dosbox.compile_all("7.01", {"FRMV": UNIT2, "FRMPV": PROG2},
                          timeout=600)
for k in ("FRMV.TPU", "FRMPV.EXE"):
    if out2.get(k):
        Path(f"build/tmp/{k}").write_bytes(out2[k])
        print(k, "saved", len(out2[k]))
    else:
        print(k, "MISSING")
if out2.get("FRMV.TPU"):
    frames(out2["FRMV.TPU"])
