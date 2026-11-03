"""Probe BlockRead/BlockWrite buffer-argument codegen (7.01 and 7.0).

Block calls keep BASM after plain setups: the buffer rides a
far pointer between the file arm and the count, and the
3-form pushes a nil result pointer after the count. Cases
(all with a 128-byte untyped file under {$I-}):

  B1  global array buffer, 3-form, const count.
  B2  frame-local array buffer (in a procedure), 3-form.
  B3  frame-local Pointer deref buffer, 3-form.
  B4  global Pointer deref buffer, 3-form.
  B5  global array buffer, 4-form with a global result word.
  B6  frame-local array buffer, 4-form with a frame result
      word (in a procedure).
  B7  absolute video buffer via Mem[seg:off] (an
      es-scratch dance, distinct from the Ptr push).
  B8  absolute video buffer via Ptr()^.
  B9  BlockWrite 3-form and 4-form with a global buffer
      (setup symmetry with BlockRead).
  B10 global array buffer under {$G+} (push-immediate
      counts, wide and narrow).

The run locates every far call to the BlockRead/BlockWrite
cores in the whole main segment, decodes each setup window
(file arm, buffer far pointer, one count word, nil or far
result pointer), and asserts the exact per-case spellings
plus the decoded count values.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/blockbuf_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.disasm import disassemble, text_file_arm
from tpdecomp.helpers import shape_offsets
from tpdecomp.mz import parse_mz, main_segment

B1 = """program B1;
{$I-}{$S-}
var F: file;
    Buf: array[0..199] of Byte;
begin
  Assign(F, 'KAPPA.DAT');
  Reset(F, 1);
  BlockRead(F, Buf, 100);
  Close(F);
end.
"""

B2 = """program B2;
{$I-}{$S-}
var F: file;
procedure P;
var Buf: array[0..99] of Byte;
begin
  BlockRead(F, Buf, 100);
end;
begin
  Assign(F, 'LAMBDA.DAT');
  Reset(F, 1);
  P;
  Close(F);
end.
"""

B3 = """program B3;
{$I-}{$S-}
var F: file;
procedure P;
var PtrB: Pointer;
begin
  BlockRead(F, PtrB^, 100);
end;
begin
  Assign(F, 'MU.DAT');
  Reset(F, 1);
  P;
  Close(F);
end.
"""

B4 = """program B4;
{$I-}{$S-}
var F: file;
    PtrG: Pointer;
begin
  Assign(F, 'NU.DAT');
  Reset(F, 1);
  BlockRead(F, PtrG^, 100);
  Close(F);
end.
"""

B5 = """program B5;
{$I-}{$S-}
var F: file;
    Buf: array[0..199] of Byte;
    Got: Word;
begin
  Assign(F, 'XI.DAT');
  Reset(F, 1);
  BlockRead(F, Buf, 100, Got);
  Close(F);
end.
"""

B6 = """program B6;
{$I-}{$S-}
var F: file;
procedure P;
var Buf: array[0..99] of Byte;
    Got: Word;
begin
  BlockRead(F, Buf, 100, Got);
end;
begin
  Assign(F, 'OMICRON.DAT');
  Reset(F, 1);
  P;
  Close(F);
end.
"""

B7 = """program B7;
{$I-}{$S-}
var F: file;
begin
  Assign(F, 'PI.DAT');
  Reset(F, 1);
  BlockRead(F, Mem[$A000:0], 64000);
  Close(F);
end.
"""

B8 = """program B8;
{$I-}{$S-}
var F: file;
begin
  Assign(F, 'RHO.DAT');
  Reset(F, 1);
  BlockRead(F, Ptr($A000, 0)^, 64000);
  Close(F);
end.
"""

B9 = """program B9;
{$I-}{$S-}
var F: file;
    Buf: array[0..199] of Byte;
    Got: Word;
begin
  Assign(F, 'SIGMA.DAT');
  Rewrite(F, 1);
  BlockWrite(F, Buf, 100);
  BlockWrite(F, Buf, 100, Got);
  Close(F);
end.
"""

B10 = """program B10;
{$I-}{$S-}{$G+}
var F: file;
    Buf: array[0..199] of Byte;
begin
  Assign(F, 'TAU.DAT');
  Reset(F, 1);
  BlockRead(F, Buf, 64000);
  BlockRead(F, Buf, 18);
  Close(F);
end.
"""

CASES = {"B1": B1, "B2": B2, "B3": B3, "B4": B4, "B5": B5,
         "B6": B6, "B7": B7, "B8": B8, "B9": B9, "B10": B10}

# Per case, per block site: (core, buf form, count, result form).
# Buf/result forms: "global" (mov di,imm; push ds),
# "frame" (lea di,[bp-N]; push ss), "gles"/"fles" (les
# di,[imm]/[bp-N]; push es), "abs" (mov di,off; mov
# ax,seg; push ax), "mem" (the Mem es-scratch dance),
# None (3-form nil result pair).
EXPECT = {
    "B1": [("file_block_read", "global", 100, None)],
    "B2": [("file_block_read", "frame", 100, None)],
    "B3": [("file_block_read", "fles", 100, None)],
    "B4": [("file_block_read", "gles", 100, None)],
    "B5": [("file_block_read", "global", 100, "global")],
    "B6": [("file_block_read", "frame", 100, "frame")],
    "B7": [("file_block_read", "mem", 64000, None)],
    "B8": [("file_block_read", "abs", 64000, None)],
    "B9": [("file_block_write", "global", 100, None),
           ("file_block_write", "global", 100, "global")],
    "B10": [("file_block_read", "global", 64000, None),
            ("file_block_read", "global", 18, None)],
}


def _far_ptr(body, pos):
    """(form, target, skip) for a pushed far pointer, else None.

    Accepts the global, frame, les-global, les-frame, and
    absolute-segment spellings; any relocation declines.
    """
    if pos + 3 > len(body):
        return None
    first, second, third = body[pos:pos + 3]
    if first.reloc or second.reloc or third.reloc:
        return None
    if third.mnemonic != "push" or third.raw != b"\x57":
        return None
    if first.mnemonic == "mov" and first.raw[:1] == b"\xbf" \
            and len(first.raw) == 3 and second.raw == b"\x1e":
        return ("global",
                int.from_bytes(first.raw[1:3], "little"), 3)
    if first.mnemonic == "lea" \
            and first.raw[:2] in (b"\x8d\xbe", b"\x8d\x7e") \
            and len(first.raw) in (4, 3) and second.raw == b"\x16":
        disp = int.from_bytes(first.raw[2:], "little", signed=True)
        if disp < 0:
            return ("frame", disp, 3)
        return None
    if first.mnemonic == "les" and second.raw == b"\x06":
        raw = first.raw
        if raw[:1] != b"\xc4":
            return None
        if raw[1] == 0x3E and len(raw) == 4:
            return ("gles",
                    int.from_bytes(raw[2:4], "little"), 3)
        if raw[1] == 0x7E and len(raw) == 3:
            disp = int.from_bytes(raw[2:3], "little", signed=True)
            if disp < 0:
                return ("fles", disp, 3)
            return None
        if raw[1] == 0xBE and len(raw) == 4:
            disp = int.from_bytes(raw[2:4], "little", signed=True)
            if disp < 0:
                return ("fles", disp, 3)
            return None
    return None


def _abs_ptr(body, pos):
    """(seg, off, skip) for an absolute far-pointer push, else None."""
    if pos + 4 > len(body):
        return None
    zero, seg, push_seg, push_off = body[pos:pos + 4]
    for ins in (zero, seg, push_seg, push_off):
        if ins.reloc:
            return None
    if zero.raw[:1] != b"\xbf" or len(zero.raw) != 3:
        return None
    if seg.raw[:1] != b"\xb8" or len(seg.raw) != 3:
        return None
    if push_seg.raw != b"\x50" or push_off.raw != b"\x57":
        return None
    return (int.from_bytes(seg.raw[1:3], "little"),
            int.from_bytes(zero.raw[1:3], "little"), 4)


def _mem_ptr(body, pos):
    """(seg, off, skip) for a Mem[seg:off] buffer push, else None.

    TPC cannot push es directly, so a Mem buffer rides a
    scratch dance: push the segment word, set di, pop
    es, push es:di.
    """
    if pos + 6 > len(body):
        return None
    window = body[pos:pos + 6]
    for ins in window:
        if ins.reloc:
            return None
    seg, push_seg, off, pop_es, push_es, push_di = window
    if seg.raw[:1] != b"\xb8" or len(seg.raw) != 3:
        return None
    if push_seg.raw != b"\x50":
        return None
    if off.raw in (b"\x31\xff", b"\x33\xff"):
        target = 0
    elif off.raw[:1] == b"\xbf" and len(off.raw) == 3:
        target = int.from_bytes(off.raw[1:3], "little")
    else:
        return None
    if pop_es.raw != b"\x07" or push_es.raw != b"\x06" \
            or push_di.raw != b"\x57":
        return None
    return (int.from_bytes(seg.raw[1:3], "little"), target, 6)


def _count_word(body, pos):
    """(value, skip) for one pushed count word, else None."""
    if pos >= len(body):
        return None
    first = body[pos]
    if first.reloc:
        return None
    if first.mnemonic == "push" and first.raw[:1] == b"\x6a" \
            and len(first.raw) == 2:
        return (first.raw[1], 1)
    if first.mnemonic == "push" and first.raw[:1] == b"\x68" \
            and len(first.raw) == 3:
        return (int.from_bytes(first.raw[1:3], "little"), 1)
    if first.mnemonic == "mov" and first.raw[:1] == b"\xb8" \
            and len(first.raw) == 3 and pos + 1 < len(body):
        second = body[pos + 1]
        if not second.reloc and second.raw == b"\x50":
            return (int.from_bytes(first.raw[1:3], "little"), 2)
    return None


def _nil_result(body, pos):
    """Skip for a 3-form nil result pair, else None."""
    if pos + 3 > len(body):
        return None
    zero, push_seg, push_off = body[pos:pos + 3]
    for ins in (zero, push_seg, push_off):
        if ins.reloc:
            return None
    if zero.raw in (b"\x31\xc0", b"\x33\xc0") \
            and push_seg.raw == b"\x50" \
            and push_off.raw == b"\x50":
        return 3
    return None


def decode_site(body, arm_at, call_at):
    """(buf, count, result, (seg, off)) for one block site, else None.

    buf/result are (form, target) far-pointer pairs with
    result None for the 3-form nil pair; (seg, off) is the
    absolute buffer for the abs spelling. The window must
    decode exactly to the call with no bytes left over; a
    global-shaped buffer arm ahead of the file arm fails
    here so the caller can try the next candidate back.
    """
    arm = text_file_arm(body, arm_at)
    if arm is None:
        return None
    _, skip = arm
    pos = arm_at + skip
    absolute = None
    got = _far_ptr(body, pos)
    if got is None:
        absolute = _abs_ptr(body, pos)
        if absolute is not None:
            seg, off, skip = absolute
            buf = ("abs", (seg, off))
            pos += skip
        else:
            mem = _mem_ptr(body, pos)
            if mem is None:
                return None
            seg, off, skip = mem
            absolute = mem
            buf = ("mem", (seg, off))
            pos += skip
    else:
        form, target, skip = got
        buf = (form, target)
        pos += skip
    count = _count_word(body, pos)
    if count is None:
        return None
    value, skip = count
    pos += skip
    nil = _nil_result(body, pos)
    if nil is not None:
        if pos + nil != call_at:
            return None
        return (buf, value, None, absolute)
    got = _far_ptr(body, pos)
    if got is None or pos + got[2] != call_at:
        return None
    form, target, _ = got
    return (buf, value, (form, target), absolute)


for version in ("7.01", "7.0"):
    out = dosbox.compile_all(version, CASES, timeout=600)
    for name in sorted(CASES):
        exe = out.get(name + ".EXE")
        assert exe is not None, (version, name,
                                 out.get(name + ".LOG", b"")[-500:])
        mz = parse_mz(exe)
        # Block cores from the linked System segment.
        lo, hi = main_segment(mz)
        seg = bytes(mz.image[lo:hi])
        relocs = {l - lo for l in mz.reloc_linear()
                  if lo <= l < hi}
        body = list(disassemble(seg, 0, relocs))
        targets = [i.far_call[0] for i in body
                   if i.far_call is not None]
        assert targets, (version, name)
        from collections import Counter
        system_seg = Counter(targets).most_common(1)[0][0]
        bounds = dict(mz.relocation_segment_ranges())
        shapes = shape_offsets(
            mz.image[system_seg * 16:bounds[system_seg] * 16])
        cores = {off for off, shape in shapes.items()
                 if shape.name in ("file_block_read",
                                   "file_block_write")}
        assert len(cores) == 2, (version, name, shapes)
        # Every block call pairs with the file arm ahead of
        # it; each setup window must decode exactly to the
        # call with no bytes left over.
        sites = [i for i in range(len(body))
                 if body[i].far_call is not None
                 and body[i].far_call[1] in cores]
        assert len(sites) == len(EXPECT[name]), \
            (version, name, len(sites))
        for pos, want in zip(sites, EXPECT[name]):
            want_core, want_buf, want_count, want_res = want
            off = body[pos].far_call[1]
            assert shapes[off].name == want_core, \
                (version, name, shapes[off].name)
            decoded = None
            arm_at = None
            for back in range(pos - 1, max(-1, pos - 20), -1):
                if text_file_arm(body, back) is None:
                    continue
                decoded = decode_site(body, back, pos)
                if decoded is not None:
                    arm_at = back
                    break
            assert decoded is not None, (version, name, pos,
                                         [i.text for i in
                                          body[pos - 12:pos]])
            buf, count, res, absolute = decoded
            assert buf[0] == want_buf, (version, name, buf)
            assert count == want_count, \
                (version, name, count)
            assert (res[0] if res else None) == want_res, \
                (version, name, res)
            if name in ("B7", "B8"):
                assert absolute[:2] == (0xA000, 0), \
                    (version, name, absolute)
            print(version, name, f"@{body[arm_at].addr:04X}h",
                  want_core, buf[0], count,
                  res[0] if res else "3-form",
                  ("" if absolute is None
                   else f"abs={absolute[0]:04X}:{absolute[1]:04X}"),
                  "ok")
print("BLOCKBUF-PROBE-OK")
