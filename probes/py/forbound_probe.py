"""For-bound spelling vs temp layout (TP 7.01, no TP701_DIR override).

Vision: P4468's loops spell the bound through a named byte
local, and TPC tests the for-entry against it directly:
  L95 := Length(G14DA);
  for L1 := 1 to L95 do begin
    L92 := Copy(G14DA, L1, 1);
    ...
  end;
Game signature: limit store at [bp-5F] (L95's declared slot)
with the Copy temp at the frame bottom. The decompiler's
plain-for emission (L95/Pad5 decls dropped) links the Copy
temp 2 bytes shallower. PASS: VA matches the game signature
(store at named slot, temp at bottom) while VB reproduces
the link signature (temp 2 up). VC (plain for, decls kept)
separates "bound via named" from "extra named bytes".
Perturbations if VA fails: manual while/repeat spellings of
the same shape; bound via word local; nested outer loop.
Run: TMPDIR=build/tmp PYTHONPATH=. python3 probes/py/forbound_probe.py
"""
import sys
sys.path.insert(0, "tests")
from tpdecomp import dosbox
from tpdecomp.mz import parse_mz

DECLS_FULL = """var
  L1: Byte;
  L2: Byte;
  Pad1: Byte;
  L84: string[80];
  Pad2: array[0..1] of Byte;
  Pad3: Byte;
  L88: Byte;
  Pad4: Byte;
  L92: string[2];
  L94: Word;
  L95: Byte;
  Pad5: Byte;"""

DECLS_TRIM = """var
  L1: Byte;
  L2: Byte;
  Pad1: Byte;
  L84: string[80];
  Pad2: array[0..1] of Byte;
  Pad3: Byte;
  L88: Byte;
  Pad4: Byte;
  L92: string[2];
  L94: Word;"""

BODY = """    L92 := Copy(G14DA, L1, 1);
    if L92 = ';' then A3 := 1;
    L84 := L84 + L92;
    if L92 = ';' then L84 := '';"""

TEMPLATE = """program %s;
var G14DA: string;
var B9: Byte;
procedure P(A0: Boolean; A1: Boolean; A2: Word; var A3: Byte);
%s
begin
  L88 := 0;
  L84 := '';
  L92 := '';
  A3 := 0;
  asm db $DE, $AD, $BE, $EF end;
%s
end;
begin
  G14DA := 'abcdef';
  B9 := 0;
  P(True, False, 7, B9);
end.
"""

VA_LOOP = """  L95 := Length(G14DA);
  for L1 := 1 to L95 do begin
%s
  end;""" % BODY

VB_LOOP = """  for L1 := 1 to Length(G14DA) do begin
%s
  end;""" % BODY


def scan(exe):
    mz = parse_mz(exe)
    seg = bytes(mz.image)
    mark = seg.find(bytes.fromhex("deadbeef"))
    base = max(seg.rfind(bytes.fromhex("5589e5"), 0, mark),
               seg.rfind(bytes.fromhex("558bec"), 0, mark))
    tail = seg[base:base + 24]
    sub = tail.find(bytes.fromhex("81ec"))
    frame = int.from_bytes(tail[sub + 2:sub + 4], "little")
    epi = seg.find(bytes.fromhex("8be55d"), mark)
    code = seg[base:epi]
    stores = []
    cmps = []
    leas = []
    # mov [bp-disp8],al : 88 46 XX ; cmp al,[bp-disp8] : 3A 46 XX
    seg = code
    for i in range(len(code) - 3):
        if seg[i] == 0x88 and seg[i + 1] == 0x46:
            stores.append(seg[i + 2] - 256
                          if seg[i + 2] >= 0x80 else seg[i + 2])
        elif seg[i] == 0x3A and seg[i + 1] == 0x46:
            cmps.append(seg[i + 2] - 256
                        if seg[i + 2] >= 0x80 else seg[i + 2])
        elif seg[i] == 0x8D and seg[i + 1] == 0xBE:
            leas.append(int.from_bytes(seg[i + 2:i + 4], "little",
                                       signed=True))
    return frame, stores, cmps, leas


def main():
    srcs = {
        "VA": TEMPLATE % ("VA", DECLS_FULL, VA_LOOP),
        "VB": TEMPLATE % ("VB", DECLS_TRIM, VB_LOOP),
        "VC": TEMPLATE % ("VC", DECLS_FULL, VB_LOOP),
    }
    out = dosbox.compile_all("7.01", srcs, timeout=240)
    for name in ("VA", "VB", "VC"):
        exe = out.get(name + ".EXE")
        if exe is None:
            print(name, "COMPILE FAIL:",
                  out.get(name + ".LOG", b"").decode(
                      "cp437", "replace")[:300])
            continue
        frame, stores, cmps, leas = scan(exe)
        print("%s frame=%d limit_cmps=%s copy_leas=%s" % (
            name, frame,
            sorted(set(-c for c in cmps if -c > 0)),
            sorted(set(-l for l in leas if -l > 0))))
        print("   stores=%s" % sorted(set(-s for s in stores
                                          if -s > 0)))


if __name__ == "__main__":
    main()
