"""Probe {$G+} frame shapes and multi-unit startup glue (7.01 and 7.0).

The decompiler's frame model was built on {$G-} programs only:
`push bp; mov bp,sp` heads, `[mov sp,bp] pop bp` tails, at most
one unit-init call in the startup glue, and unit inits assumed to
sit below offset 0x40 in their segment. Battery:

  GPSM/GMSP/GMSM/GMSP - one program text under {$G+}/{$G-} x
    {$S-}/{$S+}: near and far procedures with 0 and 4 local
    bytes, a nested procedure, and the main block. Pins every
    prologue/epilogue spelling TPC emits per combination.
  GU1/GU2/GU3 + GUP - program using three units plus Dos: GU1
    has a non-empty initialization section, GU2 an empty
    `begin end.`, GU3 none. Pins the startup call count/order
    and where an init routine sits inside its unit segment.
  GBP/GBM - BASM spellings `enter`/`leave`/`push imm`/`imul
    imm` under {$G+}/{$G-}: accepted byte-identically vs
    Error 159.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/gplusframe_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

PROCS = """var W: Word;
procedure NL;
var A, B: Integer;
begin
  A := 1; B := A + 2; W := W + B;
end;
procedure N0;
begin
  W := W + 1;
end;
procedure FL; far;
var A, B: Integer;
begin
  A := 3; B := A + 4; W := W + B;
end;
procedure F0; far;
begin
  W := W + 2;
end;
procedure OUTP;
var X: Integer;
  procedure INP;
  var Y: Integer;
  begin
    Y := X + 1; W := W + Y;
  end;
begin
  X := 5; INP;
end;
begin
  NL; N0; FL; F0; OUTP;
end.
"""

CASES = {
    "GPSM": "program GPSM;\n{$G+}{$S-}\n" + PROCS,
    "GPSP": "program GPSP;\n{$G+}{$S+}\n" + PROCS,
    "GMSM": "program GMSM;\n{$G-}{$S-}\n" + PROCS,
    "GMSP": "program GMSP;\n{$G-}{$S+}\n" + PROCS,
}

GU = {
    "GU1": "unit GU1;\n{$G+}{$S-}\ninterface\nvar V1: Word;\nprocedure P1;\n"
           "implementation\nprocedure P1;\nvar A, B: Integer;\nbegin\n"
           "  A := 1; B := A + 2; V1 := V1 + B;\nend;\n"
           "begin\n  V1 := 11;\nend.\n",
    "GU2": "unit GU2;\n{$G+}{$S-}\ninterface\nvar V2: Word;\nprocedure P2;\n"
           "implementation\nprocedure P2;\nbegin\n  V2 := V2 + 1;\nend;\n"
           "begin\nend.\n",
    "GU3": "unit GU3;\n{$G+}{$S-}\ninterface\nvar V3: Word;\nprocedure P3;\n"
           "implementation\nprocedure P3;\nbegin\n  V3 := V3 + 1;\nend;\n"
           "end.\n",
    "GUP": "program GUP;\n{$G+}{$S-}\nuses GU1, GU2, GU3, Dos;\n"
           "begin\n  P1; P2; P3;\nend.\n",
}

GB = {
    "GBP": "program GBP;\n{$G+}{$S-}\nbegin\n  asm\n    enter 82h, 0\n"
           "    push 3\n    push 1234h\n    imul ax, ax, 5\n"
           "    pop ax\n    pop ax\n    leave\n  end;\nend.\n",
    "GBM": "program GBM;\n{$G-}{$S-}\nbegin\n  asm\n    enter 82h, 0\n"
           "    leave\n  end;\nend.\n",
}


def load(out, name):
    exe = out.get(name + ".EXE")
    if exe is None:
        log = out.get(name + ".LOG", b"").decode("latin1", "replace")
        raise SystemExit(f"{name} rejected: {log[-300:]}")
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    relocs = {l - lo for l in mz.reloc_linear() if lo <= l < hi}
    used = max(len(seg.rstrip(b"\x00")),
               max((r + 2 for r in relocs), default=0))
    return mz, disassemble(seg[:used], 0, relocs)


def heads(insns):
    """Frame heads in layout order: (kind, head_texts, epilogue_head)."""
    out = []
    for idx, i in enumerate(insns):
        if i.mnemonic == "enter":
            out.append(("enter", i.text))
        elif i.text == "push bp" and idx + 1 < len(insns) \
                and insns[idx + 1].text == "mov bp, sp":
            out.append(("push", i.text))
    return out


def check_frames(version):
    out = dosbox.compile_all(version, CASES, timeout=300)
    # Layout order: NL N0 FL F0 INP OUTP, then main above ip.
    expect = {
        "GPSM": ["enter", "push", "enter", "push", "enter", "enter"],
        "GPSP": ["push"] * 6,
        "GMSM": ["push"] * 6,
        "GMSP": ["push"] * 6,
    }
    for name, kinds in expect.items():
        mz, insns = load(out, name)
        pre = [i for i in insns if i.addr < mz.ip]
        got = [k for k, _ in heads(pre)]
        assert got == kinds, (version, name, got)
        tail = "leave" if name.startswith("GP") else "pop bp"
        epis = [i.text for i in pre if i.text in ("pop bp", "leave")]
        assert epis == [tail] * 6, (version, name, epis)
        # Main glue: System init, push/mov frame (never enter),
        # optional check pair under $S+, leave/pop tail.
        entry = [i for i in insns if i.addr >= mz.ip]
        assert entry[0].far_call is not None and entry[0].far_call[1] == 0
        assert [i.text for i in entry[1:3]] == ["push bp", "mov bp, sp"]
        nxt = entry[3].text
        if name.endswith("SP"):
            assert nxt == "xor ax, ax", (version, name, nxt)
        assert entry[-3].text == tail and entry[-2].text == "xor ax, ax"
        assert entry[-1].far_call[1] == 0x116
        print(version, name, "heads", got, "main tail", tail)
    # $S+ sized head: push/mov, mov ax,N, call check, sub sp,N
    # (no enter even under $G+); $G+ $S- head is enter N,0 with
    # the same N; nested procedures keep level byte 0.
    mz, insns = load(out, "GPSP")
    assert [i.text for i in insns[:5]] == \
        ["push bp", "mov bp, sp", "mov ax, 4", insns[3].text, "sub sp, 4"]
    assert insns[3].far_call is not None
    mz, insns = load(out, "GPSM")
    assert insns[0].text == "enter 4, 0" and insns[0].raw == b"\xc8\x04\x00\x00"
    enters = [i for i in insns if i.mnemonic == "enter"]
    assert all(i.raw[3] == 0 for i in enters), [i.raw.hex() for i in enters]
    print(version, "sized/check heads pinned")


def check_units(version):
    out = dosbox.compile_all(version, GU, timeout=300)
    mz, insns = load(out, "GUP")
    entry = [i for i in insns if i.addr >= mz.ip]
    # Startup: System init + one call per init-bearing unit
    # (GU1 non-empty, GU2 empty begin-end), none for GU3/Dos.
    assert [i.text for i in entry[3:5]] == ["push bp", "mov bp, sp"], \
        [i.text for i in entry[:6]]
    calls = [i.far_call for i in entry[:3]]
    assert all(c is not None for c in calls), calls
    assert calls[0][1] == 0
    bounds = dict(mz.relocation_segment_ranges())
    seen = []
    for seg_para, off in calls[1:]:
        base, end = seg_para * 16, bounds[seg_para] * 16
        useg = mz.image[base:end]
        body = disassemble(useg[off:off + 32], off, set())
        assert [b.text for b in body[:2]] == ["push bp", "mov bp, sp"]
        # The init routine is the unit's LAST routine: its
        # offset exceeds the first procedure's (segment head).
        assert off > 0, (seg_para, off)
        assert any(b.text == "leave" for b in body[:6])
        seen.append((seg_para, off))
    print(version, "startup init calls (uses order):", seen)
    # The TPU path strips the same frames: GU1's P1 is
    # enter-headed (locals under {$G+} {$S-}), so its visible
    # body must show no frame instruction at all.
    from tpdecomp.tpu import reconstruct_unit, unit_body_texts
    tpu = out.get("GU1.TPU")
    assert tpu is not None, sorted(out)
    texts = unit_body_texts(tpu)
    flat = [t for body in texts.values() for t in body]
    assert not any(t.split()[0] in ("enter", "leave", "push", "pop")
                   and "bp" in t for t in flat), flat
    unit_text = reconstruct_unit(tpu, "GU1.TPU")
    assert "{$G+}" in unit_text and "{$S-}" in unit_text
    print(version, "TPU enter/leave frames stripped")


def check_basm(version):
    out = dosbox.compile_all(version, GB, timeout=300)
    exe = out.get("GBP.EXE")
    assert exe is not None, out.get("GBP.LOG", b"")[-200:]
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    for needle in (b"\xc8\x82\x00\x00", b"\x6a\x03", b"\x68\x34\x12",
                   b"\x6b\xc0\x05", b"\xc9"):
        assert needle in seg, (version, needle.hex())
    assert out.get("GBM.EXE") is None
    log = out.get("GBM.LOG", b"").decode("latin1", "replace")
    assert "Error 159" in log, log[-200:]
    print(version, "BASM 286 spellings need {$G+}")


for v in ("7.01", "7.0"):
    check_frames(v)
    check_units(v)
    check_basm(v)
print("GPLUSFRAME-PROBE-OK")
