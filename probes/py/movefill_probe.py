"""Probe Move/FillChar codegen (7.01 and 7.0).

Two unfingerprinted memory cores keep their call sites
BASM: Move's overlap-checked `rep movsb` and FillChar's
`rep stosb`. Cases (all under {$S-}):

  M1  Move between global buffers, const count.
  M2  Move between frame-local buffers (in a procedure),
      const count.
  M3  Move from a Pointer deref to video memory
      (`Ptr($A000, 0)^`), wide const count.
  M4  Move between global buffers under {$G+} (wide and
      narrow push-immediate counts).
  F1  FillChar of a global buffer, const count and value.
  F2  FillChar of a frame-local buffer (in a procedure).
  F3  FillChar value spellings: Byte 128, `#$80`, `A`.
  F4  FillChar of video memory and of a global Pointer
      deref.
  F5  FillChar of a global buffer under {$G+}.

The run scans each linked image for the two skeletons
with no masked bytes (both cores are fully inline, so
the fingerprints are exact), locates every far call to
them in the whole main segment, and asserts each setup
window decodes exactly to its call: source far pointer,
destination far pointer, one count word (Move), or
destination far pointer, one count word, one value word
(FillChar).

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/movefill_probe.py
"""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.mz import parse_mz, main_segment

M1 = """program M1;
{$S-}
var Src: array[0..199] of Byte;
    Dst: array[0..199] of Byte;
begin
  Move(Src, Dst, 100);
end.
"""

M2 = """program M2;
{$S-}
procedure P;
var Src: array[0..99] of Byte;
    Dst: array[0..99] of Byte;
begin
  Move(Src, Dst, 100);
end;
begin
  P;
end.
"""

M3 = """program M3;
{$S-}
procedure P;
var Buf: Pointer;
begin
  Move(Buf^, Ptr($A000, 0)^, 64000);
end;
begin
  P;
end.
"""

M4 = """program M4;
{$S-}{$G+}
var Src: array[0..199] of Byte;
    Dst: array[0..199] of Byte;
begin
  Move(Src, Dst, 64000);
  Move(Src, Dst, 18);
end.
"""

F1 = """program F1;
{$S-}
var Dst: array[0..199] of Byte;
begin
  FillChar(Dst, 100, 0);
end.
"""

F2 = """program F2;
{$S-}
procedure P;
var Dst: array[0..99] of Byte;
begin
  FillChar(Dst, 100, 7);
end;
begin
  P;
end.
"""

F3 = """program F3;
{$S-}{$G+}
var Dst: array[0..199] of Byte;
begin
  FillChar(Dst, 4092, 128);
  FillChar(Dst, 4092, #$80);
  FillChar(Dst, 100, 'A');
end.
"""

F4 = """program F4;
{$S-}
var PtrG: Pointer;
begin
  FillChar(Ptr($A000, 0)^, 64000, 0);
  FillChar(PtrG^, 4092, 128);
end.
"""

F5 = """program F5;
{$S-}{$G+}
var Dst: array[0..199] of Byte;
begin
  FillChar(Dst, 64000, 0);
end.
"""

CASES = {"M1": M1, "M2": M2, "M3": M3, "M4": M4, "F1": F1,
         "F2": F2, "F3": F3, "F4": F4, "F5": F5}

SKELS = {
    # mov bx,sp; mov dx,ds; lds si,ss:[bx+0A];
    # les di,ss:[bx+06]; mov cx,ss:[bx+04]; cld;
    # cmp si,di; jnb +7 (Move entry: overlap check)
    "move": re.compile(
        b"\x8b\xdc\x8c\xda\x36\xc5\x77\x0a\x36\xc4\x7f\x06"
        b"\x36\x8b\x4f\x04\xfc\x3b\xf7\x73\x07"),
    # mov bx,sp; les di,ss:[bx+08]; mov cx,ss:[bx+06];
    # mov al,ss:[bx+04]; cld; rep stosb; retf 8
    "fillchar": re.compile(
        b"\x8b\xdc\x36\xc4\x7f\x08\x36\x8b\x4f\x06"
        b"\x36\x8a\x47\x04\xfc\xf3\xaa\xca\x08\x00"),
}

# Per case, per site: Move (src form, dst form, count),
# FillChar (dst form, count, value).
EXPECT = {
    "M1": [("global", "global", 100)],
    "M2": [("frame", "frame", 100)],
    "M3": [("fles", "abs", 64000)],
    "M4": [("global", "global", 64000),
           ("global", "global", 18)],
    "F1": [("global", 100, 0)],
    "F2": [("frame", 100, 7)],
    "F3": [("global", 4092, 128),
           ("global", 4092, 128),
           ("global", 100, 65)],
    "F4": [("abs", 64000, 0),
           ("gles", 4092, 128)],
    "F5": [("global", 64000, 0)],
}


def _back_word(body, end, byte_form):
    """(value, skip) for a pushed word ending at `end`, else None.

    Scans backward: push-immediate, or `mov ax, imm`
    staged before `push ax` - or `mov al, imm` when
    `byte_form` (FillChar values ride AL with AH stale
    under G- and push-immediate-byte under G+, so a
    wide value spelling declines).
    """
    if end < 1:
        return None
    last = body[end - 1]
    if last.reloc:
        return None
    if last.mnemonic == "push" and last.raw[:1] == b"\x6a" \
            and len(last.raw) == 2:
        value = last.raw[1]
        return (value - 0x100 if value > 0x7F else value, 1)
    if not byte_form and last.mnemonic == "push" \
            and last.raw[:1] == b"\x68" \
            and len(last.raw) == 3:
        return (int.from_bytes(last.raw[1:3], "little"), 1)
    if last.raw != b"\x50" or end < 2:
        return None
    stage = body[end - 2]
    if stage.reloc or stage.mnemonic != "mov":
        return None
    if not byte_form and stage.raw[:1] == b"\xb8" \
            and len(stage.raw) == 3:
        return (int.from_bytes(stage.raw[1:3], "little"), 2)
    if byte_form and stage.raw[:1] == b"\xb0" \
            and len(stage.raw) == 2:
        return (stage.raw[1], 2)
    return None


def _back_ptr(body, end):
    """(form, skip) for a buffer push ending at `end`, else None."""
    if end >= 4:
        window = body[end - 4:end]
        if not any(ins.reloc for ins in window):
            off_ins, seg_ins, push_seg, push_off = window
            if off_ins.raw[:1] == b"\xbf" \
                    and len(off_ins.raw) == 3 \
                    and seg_ins.raw[:1] == b"\xb8" \
                    and len(seg_ins.raw) == 3 \
                    and push_seg.raw == b"\x50" \
                    and push_off.raw == b"\x57":
                seg = int.from_bytes(seg_ins.raw[1:3], "little")
                off = int.from_bytes(off_ins.raw[1:3], "little")
                assert (seg, off) == (0xA000, 0)
                return ("abs", 4)
    if end < 3:
        return None
    window = body[end - 3:end]
    if any(ins.reloc for ins in window):
        return None
    if window[2].raw != b"\x57":
        return None
    first, second, _ = window
    if first.raw[:1] == b"\xbf" and len(first.raw) == 3 \
            and second.raw == b"\x1e":
        return ("global", 3)
    if first.mnemonic == "lea" \
            and first.raw[:2] in (b"\x8d\xbe", b"\x8d\x7e") \
            and len(first.raw) in (4, 3) and second.raw == b"\x16":
        disp = int.from_bytes(first.raw[2:], "little", signed=True)
        if disp < 0:
            return ("frame", 3)
        return None
    if first.mnemonic == "les" and second.raw == b"\x06" \
            and first.raw[:1] == b"\xc4":
        raw = first.raw
        if raw[1] == 0x3E and len(raw) == 4:
            return ("gles", 3)
        if raw[1] == 0x7E and len(raw) == 3:
            disp = int.from_bytes(raw[2:3], "little", signed=True)
            if disp < 0:
                return ("fles", 3)
            return None
        if raw[1] == 0xBE and len(raw) == 4:
            disp = int.from_bytes(raw[2:4], "little", signed=True)
            if disp < 0:
                return ("fles", 3)
            return None
    return None


def decode_move(body, pos):
    """(src form, dst form, count) ending at `pos`, else None."""
    count = _back_word(body, pos, False)
    if count is None:
        return None
    value, skip = count
    dst = _back_ptr(body, pos - skip)
    if dst is None:
        return None
    dst_form, dst_skip = dst
    src = _back_ptr(body, pos - skip - dst_skip)
    if src is None:
        return None
    return (src[0], dst_form, value)


def decode_fill(body, pos):
    """(dst form, count, value) ending at `pos`, else None."""
    value = _back_word(body, pos, True)
    if value is None:
        return None
    fill, fill_skip = value
    count = _back_word(body, pos - fill_skip, False)
    if count is None:
        return None
    number, count_skip = count
    dst = _back_ptr(body, pos - fill_skip - count_skip)
    if dst is None:
        return None
    return (dst[0], number, fill & 0xFF)


for version in ("7.01", "7.0"):
    out = dosbox.compile_all(version, CASES, timeout=600)
    img = bytes(parse_mz(out["M1.EXE"]).image)
    for skel, rx in SKELS.items():
        hits = [m.start() for m in rx.finditer(img)]
        assert hits, (version, skel, "skeleton missing from link")
        print(version, skel, "skeleton at",
              [hex(h) for h in hits[:2]])
    for name in sorted(CASES):
        exe = out.get(name + ".EXE")
        assert exe is not None, (version, name,
                                 out.get(name + ".LOG", b"")[-500:])
        mz = parse_mz(exe)
        lo, hi = main_segment(mz)
        seg = bytes(mz.image[lo:hi])
        relocs = {l - lo for l in mz.reloc_linear()
                  if lo <= l < hi}
        body = list(disassemble(seg, 0, relocs))
        want_core = "move" if name.startswith("M") else "fillchar"
        sites = []
        for i in range(len(body)):
            ins = body[i]
            if ins.far_call is None:
                continue
            seg_no, off = ins.far_call
            base = seg_no * 16
            target = bytes(mz.image[base + off:base + off + 24])
            if SKELS[want_core].match(target):
                sites.append(i)
        assert len(sites) == len(EXPECT[name]), \
            (version, name, len(sites))
        for pos, want in zip(sites, EXPECT[name]):
            if want_core == "move":
                decoded = decode_move(body, pos)
                assert decoded is not None, \
                    (version, name,
                     [i.text for i in body[pos - 10:pos]])
                assert decoded == want, \
                    (version, name, decoded)
            else:
                decoded = decode_fill(body, pos)
                assert decoded is not None, \
                    (version, name,
                     [i.text for i in body[pos - 10:pos]])
                assert decoded == want, \
                    (version, name, decoded)
            print(version, name, f"@{body[pos].addr:04X}h",
                  want_core, want, "ok")
print("MOVEFILL-PROBE-OK")
