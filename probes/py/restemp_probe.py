"""Probe function-result temp sizes and string-temp depths (TP 7.0/7.01).

A Word result takes one word closest to bp, a Boolean result
one byte (near and far alike); odd frames round up with a
tail pad byte. Above value-string temps the result
accounts per shape: +2 for Word (R4), bare temp depth for
Boolean plus string[8] (R3: the result hides in the temp
box slack), +2 (result plus alignment pad) for Boolean
plus open string (R5). Run: TMPDIR=build/tmp
PYTHONPATH=.:tests python3 probes/py/restemp_probe.py
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import dosbox
from tpdecomp.mz import parse_mz

CASES = {
    # near/far x Word/Boolean, one byte local each
    "FWN": """program FWN;
function F(A: Word): Word;
var L: Byte;
begin
  L := 1; F := A;
end;
var W: Word;
begin
  W := F(1);
end.
""",
    "FWF": """program FWF;
function F(A: Word): Word; far;
var L: Byte;
begin
  L := 1; F := A;
end;
var W: Word;
begin
  W := F(1);
end.
""",
    "FBN": """program FBN;
function F(A: Word): Boolean;
var L: Byte;
begin
  L := 1; F := A = 1;
end;
var B: Boolean;
begin
  B := F(1);
end.
""",
    "FBF": """program FBF;
function F(A: Word): Boolean; far;
var L: Byte;
begin
  L := 1; F := A = 1;
end;
var B: Boolean;
begin
  B := F(1);
end.
""",
    # R1: Boolean, two byte locals (odd total)
    "R1": """program R1;
function F(A: Word): Boolean;
var B1, B2: Byte;
begin
  B1 := 1; B2 := 2; F := A = 1;
end;
var B: Boolean;
begin
  B := F(1);
end.
""",
    # R2: Word, one byte local (odd total)
    "R2": """program R2;
function F(A: Word): Word;
var B1: Byte;
begin
  B1 := 1; F := A;
end;
var W: Word;
begin
  W := F(1);
end.
""",
    # R3: Boolean plus string[8] value param
    "R3": """program R3;
type T8 = string[8];
function F(A: Word; S: T8): Boolean;
var B1: Byte;
begin
  B1 := 1; F := A = 1;
end;
var B: Boolean; S: T8;
begin
  S := 'x'; B := F(1, S);
end.
""",
    # R4: Word plus string[8] value param
    "R4": """program R4;
type T8 = string[8];
function F(A: Word; S: T8): Word;
var B1: Byte;
begin
  B1 := 1; F := A;
end;
var W: Word; S: T8;
begin
  S := 'x'; W := F(1, S);
end.
""",
    # R5: Boolean plus open-string value param
    "R5": """program R5;
function F(A: Word; S: string): Boolean;
var B1: Byte;
begin
  B1 := 1; F := A = 1;
end;
var B: Boolean; S: string;
begin
  S := 'x'; B := F(1, S);
end.
""",
    # R8: procedure, one byte local (odd total)
    "R8": """program R8;
procedure P;
var B1: Byte;
begin
  B1 := 1;
end;
begin
  P;
end.
""",
}

# name -> (frame size, hidden-copy lea disp or None,
#          first-local disp, result-store disp or None)
WANT = {
    "FWN": (4, None, -3, -2),
    "FWF": (4, None, -3, -2),
    "FBN": (2, None, -2, -1),
    "FBF": (2, None, -2, -1),
    "R1": (4, None, -2, -1),
    "R2": (4, None, -3, -2),
    "R3": (0xC, -0xA, -0xB, -1),
    "R4": (0xE, -0xC, -0xD, -2),
    "R5": (0x104, -0x102, -0x103, -1),
    "R8": (2, None, -1, None),
}


def head(code):
    """First function body bytes (every case defines it first)."""
    assert code[:1] == b"\x55", code[:8].hex()
    return code[:96]


def frame_size(body):
    if body[11:13] == b"\x83\xec":
        return body[13]
    assert body[11:13] == b"\x81\xec", body.hex()
    return int.from_bytes(body[13:15], "little")


def lea_disp(body):
    at = body.find(b"\x8d\x7e")
    if at >= 0:
        return int.from_bytes(body[at + 2:at + 3], "little",
                              signed=True), 3
    at = body.find(b"\x8d\xbe")
    assert at >= 0, "no lea di,[bp-D]"
    return int.from_bytes(body[at + 2:at + 4], "little",
                          signed=True), 4


def first_local_disp(body):
    """Disp of the first `mov byte [bp-D], 1` past the copy."""
    at = 0
    while True:
        at8 = body.find(b"\xc6\x46", at)
        at16 = body.find(b"\xc6\x86", at)
        if at16 >= 0 and (at8 < 0 or at16 < at8):
            if body[at16 + 4] == 1:
                return int.from_bytes(body[at16 + 2:at16 + 4],
                                      "little", signed=True)
            at = at16 + 1
            continue
        assert at8 >= 0, "no C6 byte store"
        if body[at8 + 3] == 1:
            return int.from_bytes(body[at8 + 2:at8 + 3], "little",
                                  signed=True)
        at = at8 + 1


def result_disp(body, word):
    """Disp of the result store (`mov [bp-D], ax/al`)."""
    if word:
        at = body.find(b"\x89\x46")
        assert at >= 0, "no word result store"
        return int.from_bytes(body[at + 2:at + 3], "little",
                              signed=True)
    at = body.find(b"\x88\x46")
    assert at >= 0, "no byte result store"
    return int.from_bytes(body[at + 2:at + 3], "little", signed=True)


def main():
    failed = False
    for version in ("7.0", "7.01"):
        out = dosbox.compile_all(version, CASES)
        for name in sorted(CASES):
            exe = f"{name}.EXE"
            if exe not in out:
                print(name, version, "COMPILE-FAIL",
                      out.get(f"{name}.LOG", b"")[:160])
                failed = True
                continue
            mz = parse_mz(out[exe])
            body = head(bytes(mz.image[mz.cs * 16:]))
            size, copy, local, result = WANT[name]
            got_size = frame_size(body)
            ok = got_size == size
            if copy is None:
                ok = ok and b"\x8d\x7e" not in body \
                    and b"\x8d\xbe" not in body
            else:
                got_copy, _ = lea_disp(body)
                ok = ok and got_copy == copy
            ok = ok and first_local_disp(body) == local
            if result is None:
                ok = ok and b"\x88\x46" not in body \
                    and b"\x89\x46" not in body
            else:
                word = name in ("FWN", "FWF", "R2", "R4")
                ok = ok and result_disp(body, word) == result
            print(name, version, "frame", hex(got_size),
                  "copy", copy, "local", local, "result", result,
                  "OK" if ok else "MISMATCH")
            failed = failed or not ok
    print("RESTEMP-PROBE-OK" if not failed else "RESTEMP-PROBE-FAILED")
    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
