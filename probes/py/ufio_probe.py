"""Probe untyped/typed-file I/O codegen (7.01 and 7.0).

Kept-System calls hit an unfingerprinted file-core family
(assign/open/close/blockrw/seek) after plain file arms with
no `{$I+}` auto-check. Cases (all with a 128-byte buffer):

  U1  untyped `file` under {$I-}: Assign, Reset(f, 1),
      BlockWrite 3-form, BlockRead 4-form, Seek, Close.
  U2  untyped `file` under {$I-}: Assign, Rewrite(f, 1),
      BlockRead 3-form, Close.
  U3  untyped `file` under {$I+}: Assign, Reset(f, 1), Close
      (the auto-check tails).
  T1  typed `file of Byte` under {$I-}: Assign, Reset,
      Read, Close (same cores as untyped? BlockRead is
      untyped-only: TPC rejects it on typed files with
      Error 63 on both versions).
  U4  untyped `file` under {$I-}: Assign, Rewrite(f, 1),
      Truncate, Close.
  U5  untyped `file` under {$I-}: Assign, Reset(f, 512),
      Close (the wide record-size push form).
  U6  untyped `file` under {$I-}{$G+}: Assign, Reset(f, 1),
      Rewrite(f, 512), Seek(f, $12345), Close (286
      push-immediate forms).
  U7  untyped `file` under {$I-}: Assign, Seek(f, $12345),
      Seek(f, 0), Close (G- dx:ax staging forms).

The run prints each file-arm site's call target plus the
target core's head bytes, then scans each linked image for
the assign/open/blockrw/seek skeletons with relative-call
displacements masked: each must occur in the stock link,
proving the kept routines are stock code placed by the
link rather than custom bodies.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/ufio_probe.py
"""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.disasm import disassemble, text_file_arm
from tpdecomp.mz import parse_mz, main_segment

U1 = """program U1;
{$I-}{$S-}
var F: file;
    Buf: array[0..127] of Byte;
    N: Word;
begin
  Assign(F, 'ALPHA.DAT');
  Reset(F, 1);
  N := 7;
  BlockWrite(F, Buf, 1);
  BlockRead(F, Buf, 1, N);
  Seek(F, 3);
  Close(F);
end.
"""

U2 = """program U2;
{$I-}{$S-}
var G: file;
    Buf: array[0..127] of Byte;
begin
  Assign(G, 'BETA.DAT');
  Rewrite(G, 1);
  BlockRead(G, Buf, 1);
  Close(G);
end.
"""

U3 = """program U3;
{$I+}{$S-}
var F: file;
begin
  Assign(F, 'x');
  Reset(F, 1);
  Close(F);
end.
"""

T1 = """program T1;
{$I-}{$S-}
var T: file of Byte;
    B: Byte;
begin
  Assign(T, 'GAMMA.DAT');
  Reset(T);
  Read(T, B);
  Close(T);
end.
"""

U4 = """program U4;
{$I-}{$S-}
var F: file;
begin
  Assign(F, 'DELTA.DAT');
  Rewrite(F, 1);
  Truncate(F);
  Close(F);
end.
"""

U5 = """program U5;
{$I-}{$S-}
var F: file;
begin
  Assign(F, 'EPSILON.DAT');
  Reset(F, 512);
  Close(F);
end.
"""

U6 = """program U6;
{$I-}{$S-}{$G+}
var F: file;
begin
  Assign(F, 'ZETA.DAT');
  Reset(F, 1);
  Rewrite(F, 512);
  Seek(F, $12345);
  Close(F);
end.
"""

U7 = """program U7;
{$I-}{$S-}
var F: file;
begin
  Assign(F, 'ETA.DAT');
  Seek(F, $12345);
  Seek(F, 0);
  Close(F);
end.
"""

CASES = {"U1": U1, "U2": U2, "U3": U3, "T1": T1, "U4": U4,
         "U5": U5, "U6": U6, "U7": U7}

SKELS = {
    # xor dx,dx; mov bx,sp; push ds; les di,ss:[bx+8];
    # lds si,ss:[bx+4]; cld; xor ax,ax; stosw;
    # mov ax,0D7B0h; stosw
    "assign": re.compile(
        b"\x33\xd2\x8b\xdc\x1e\x36\xc4\x7f\x08\x36\xc5\x77\x04"
        b"\xfc\x33\xc0\xab\xb8\xb0\xd7\xab"),
    # mov al,[FileMode]; mov ah,3Dh; xor dx,dx; jmp +6
    "open_reset": re.compile(b"\xa0..\xb4\x3d\x33\xd2\xeb\x06"),
    # mov ax,3C00h; mov dx,1; push bp; mov bp,sp
    "open_rewrite": re.compile(b"\xb8\x00\x3c\xba\x01\x00\x55\x8b\xec"),
    # mov bl,3Fh; mov cx,64h; jmp +5 (BlockRead entry).
    # The 3Fh byte is regex-escaped: a raw ? would parse as
    # a quantifier, not the DOS-read function number.
    "block_read": re.compile(b"\xb3\\x3f\xb9\x64\x00\xeb\x05"),
    # mov bl,40h; mov cx,65h; push bp; mov bp,sp
    # les di,[bp+10h]; call <chk>; jne <fail>
    "block_write": re.compile(
        b"\xb3\x40\xb9\x65\x00\x55\x8b\xec\xc4\x7e\x10\xe8..\x75."),
    # push bp; mov bp,sp; les di,[bp+0Ah]; call <chk>;
    # jne <fail>; mov ax,[bp+8]; mul recsize
    "seek": re.compile(
        b"\x55\x8b\xec\xc4\x7e\x0a\xe8..\x75.\x8b\x46\x08"
        b"\x26\xf7\x65\x04"),
    # mov bx,sp; les di,ss:[bx+4]; call <chk>; jne <fail>;
    # xor cx,cx; mov bx,[di]; mov ah,40h (Truncate entry:
    # zero-length DOS write)
    "truncate": re.compile(
        b"\x8b\xdc\x36\xc4\x7f\x04\xe8..\x75.\x33\xc9"
        b"\x26\x8b\x1d"),
}

EXPECT = {
    "U1": ("assign", "open_reset", "block_write", "block_read",
           "seek", None),  # None = close core (probed already)
    "U2": ("assign", "open_rewrite", "block_read", None),
    "U3": ("assign", "open_reset", None),
    "T1": ("assign", "open_reset", None, None),
    "U4": ("assign", "open_rewrite", "truncate", None),
    "U5": ("assign", "open_reset", None),
    "U6": ("assign", "open_reset", "open_rewrite", "seek", None),
    "U7": ("assign", "seek", "seek", None),
}

# Sized opens push the record size between the file arm and
# the open call: `mov ax, N ; push ax` under G-, a bare
# push-immediate under G+ (case -> [(site index, raws)]).
SIZED = {"U1": [(1, (bytes.fromhex("b80100"), bytes.fromhex("50")))],
         "U2": [(1, (bytes.fromhex("b80100"), bytes.fromhex("50")))],
         "U5": [(1, (bytes.fromhex("b80002"), bytes.fromhex("50")))],
         "U6": [(1, (bytes.fromhex("6a01"),)),
                (2, (bytes.fromhex("680002"),))]}

# Const seeks push the long position high word first (case ->
# [(site index, (hi, lo))]); each word rides push-immediate
# under G+ or a staged push-ax/push-dx under G-.
SEEKS = {"U1": [(4, (0, 3))],
         "U6": [(3, (1, 0x2345))],
         "U7": [(1, (1, 0x2345)), (2, (0, 0))]}


def _push_words(body, start, count):
    """Decode `count` pushed words at `start`, else None.

    Accepts push-immediate (G+) plus mov-ax/dx-imm and
    xor-ax/dx staging with push-ax/push-dx (G-),
    interleaved freely; returns (words, insns consumed).
    """
    regs = {}
    words = []
    pos = start
    for _ in range(count):
        while pos < len(body):
            ins = body[pos]
            if ins.reloc:
                return None
            if ins.raw[:1] in (b"\xb8", b"\xba") \
                    and len(ins.raw) == 3:
                regs[ins.raw[0]] = int.from_bytes(ins.raw[1:3],
                                                  "little")
                pos += 1
            elif ins.raw in (b"\x31\xc0", b"\x33\xc0"):
                regs[0xB8] = 0
                pos += 1
            elif ins.raw in (b"\x31\xd2", b"\x33\xd2"):
                regs[0xBA] = 0
                pos += 1
            else:
                break
        if pos >= len(body):
            return None
        ins = body[pos]
        if ins.reloc:
            return None
        if ins.raw[:1] == b"\x6a" and len(ins.raw) == 2:
            words.append(ins.raw[1])
            pos += 1
        elif ins.raw[:1] == b"\x68" and len(ins.raw) == 3:
            words.append(int.from_bytes(ins.raw[1:3], "little"))
            pos += 1
        elif ins.raw == b"\x50" and 0xB8 in regs:
            words.append(regs[0xB8])
            pos += 1
        elif ins.raw == b"\x52" and 0xBA in regs:
            words.append(regs[0xBA])
            pos += 1
        else:
            return None
    return words, pos - start


def system_range(mz):
    from collections import Counter
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    relocs = {l - lo for l in mz.reloc_linear() if lo <= l < hi}
    body = list(disassemble(seg, lo - mz.cs * 16, relocs))
    targets = Counter(i.far_call[0] for i in body
                      if i.far_call is not None)
    system_seg = targets.most_common(1)[0][0]
    bounds = dict(mz.relocation_segment_ranges())
    return system_seg, bounds[system_seg]


for version in ("7.01", "7.0"):
    out = dosbox.compile_all(version, CASES, timeout=300)
    img = bytes(parse_mz(out["U1.EXE"]).image)
    for skel, rx in SKELS.items():
        hits = [m.start() for m in rx.finditer(img)]
        assert hits, (version, skel, "skeleton missing from link")
        print(version, skel, "skeleton at",
              [hex(h) for h in hits[:2]])
    cores = {}
    for name, src in CASES.items():
        exe = out.get(name + ".EXE")
        assert exe is not None, (version, name,
                                 out.get(name + ".LOG", b"")[-500:])
        mz = parse_mz(exe)
        system_seg, system_end = system_range(mz)
        sysbase = system_seg * 16
        sysbytes = bytes(mz.image[sysbase:system_end * 16])
        lo, hi = main_segment(mz)
        seg = bytes(mz.image[lo:hi])
        relocs = {l - lo for l in mz.reloc_linear()
                  if lo <= l < hi}
        body = list(disassemble(seg[mz.ip:], mz.ip, relocs))
        arms = [i for i in range(len(body))
                if text_file_arm(body, i) is not None]
        assert arms, (version, name)
        seen = []
        calls = {}
        for idx in arms:
            _, skip = text_file_arm(body, idx)
            for nxt in range(idx + skip, min(len(body), idx + 16)):
                if body[nxt].mnemonic == "lcall":
                    calls.setdefault(nxt, []).append(idx)
                    break
        assert calls, (version, name)
        site_tags = []
        for nxt in sorted(calls):
            call = body[nxt]
            assert call.far_call is not None, \
                (version, name, call.text)
            seg_no, off = call.far_call
            assert seg_no == system_seg, (version, name, call.text)
            head = sysbytes[off:off + 24].hex(" ")
            tags = [s for s, rx in SKELS.items()
                    if rx.match(sysbytes[off:off + 32])]
            first = calls[nxt][0]
            print(f"{version} {name} @{body[first].addr:04X}h"
                  f" -> {off:04X}h [{','.join(tags) or 'other'}]"
                  f" {head}")
            seen.append(off)
            site_tags.append(tags[0] if tags else None)
        cores[name] = seen
        assert site_tags == list(EXPECT[name]), \
            (version, name, site_tags)
        for want_idx, want_raws in SIZED.get(name, []):
            call_pos = sorted(calls)[want_idx]
            setup = body[call_pos - len(want_raws):call_pos]
            got = tuple(i.raw for i in setup)
            assert got == want_raws, \
                (version, name, [i.raw.hex() for i in setup],
                 [i.text for i in setup])
            print(version, name, "sized setup ok:",
                  " ; ".join(i.text for i in setup),
                  "->", hex(seen[want_idx]))
        for want_idx, (want_hi, want_lo) in SEEKS.get(name, []):
            call_pos = sorted(calls)[want_idx]
            arm_start = calls[call_pos][0]
            _, skip = text_file_arm(body, arm_start)
            decoded = _push_words(body, arm_start + skip, 2)
            assert decoded is not None, \
                (version, name,
                 [i.text for i in
                  body[arm_start + skip:call_pos]])
            (hi, lo), used = decoded
            assert (hi, lo) == (want_hi, want_lo), \
                (version, name, hi, lo)
            assert arm_start + skip + used == call_pos, \
                (version, name, used)
            print(version, name, "seek setup ok:",
                  f"{hi:#x}:{lo:#x}", "->", hex(seen[want_idx]))
    # Typed files lower through the same cores as untyped ones.
    for label, t_idx, u_idx in (("assign", 0, 0), ("reset", 1, 1),
                                ("close", 3, 5)):
        assert cores["T1"][t_idx] == cores["U1"][u_idx], \
            (version, label, cores)
        print(version, f"typed/untyped {label} core:",
              hex(cores["T1"][t_idx]), "match")
print("UFIO-PROBE-OK")
