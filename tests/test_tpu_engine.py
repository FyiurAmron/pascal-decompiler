"""Standalone TPU bodies lift through the linked-unit row engine.

A TPU carries ground truth the EXE path must infer (exact var sizes,
entry extents, symbolic imports). The engine driver forges an
in-memory link (real TPU bytes plus stock System/Crt code when the
toolchains are installed) and runs reconstruct_linked_unit over it,
so TPU-only input lifts like EXE-linked units.
"""
import pytest

from helpers import _require_toolchain, corpus, game_data
from tpdecomp.reconstruct import code_ratio
from tpdecomp.tpu import reconstruct_unit


def _text(name="MONSTRA.TPU"):
    data = corpus("BOMBKI", name).read_bytes()
    return reconstruct_unit(data, name)


def _printer_text():
    data = corpus("TP701", "TURBO.TPL", "PRINTER.TPU").read_bytes()
    return reconstruct_unit(data, "PRINTER.TPU")


def test_monstra_body_lifts_wstep():
    """WSTEP renders Pascal: frame converted, Crt calls by name."""
    text = _text()
    assert "procedure WSTEP;" in text
    assert "ClrScr;" in text
    assert "G0052 := 50;" in text or "MAXE := 50;" in text
    assert "until KeyPressed;" in text
    assert "NoSound;" in text


def test_monstra_body_has_no_asm_statements():
    """The lifted body keeps no BASM: zero asm lines, zero gotos."""
    import re
    text = _text()
    assert code_ratio(text)[1] == 0
    assert not re.findall(r"\bgoto L[0-9A-F]{4};", text)


def test_monstra_body_matches_exe_lift():
    """Standalone and EXE-linked WSTEP agree statement for statement."""
    import re
    from tpdecomp.project import reconstruct_bundle
    raw = game_data("MONSTRAM.EXE")
    linked = reconstruct_bundle(raw, "MONSTRAM.EXE",
                                tpu_dir=corpus("BOMBKI"))
    linked_body = _wstep_body(linked["MONSTRA.PAS"])
    solo_body = _wstep_body(_text())
    assert solo_body == linked_body


def _wstep_body(text):
    import re
    lines = text.splitlines()
    start = next(i for i, ln in enumerate(lines)
                 if ln == "procedure WSTEP;" and i > lines.index("implementation"))
    end = next(i for i in range(start, len(lines)) if lines[i] == "end;")
    body = lines[start:end + 1]
    norm = [re.sub(r" \{ ds:[0-9A-F]{4}h \}", "", ln) for ln in body]
    norm = [ln.replace("G0052", "MAXE") for ln in norm]
    return norm


def test_printer_init_lifts_file_intrinsics():
    """PRINTER init: Assign/Rewrite lifted, IOCTL asm with [Lst]."""
    text = _printer_text()
    assert "  Lst: Text;" in text
    assert "  Assign(Lst, 'LPT1');" in text
    assert "  Rewrite(Lst);" in text
    assert "    mov bx, word ptr [Lst]" in text
    assert "TPDR" not in text
    assert "{$I-}" in text
    assert "{$D-}" in text
    assert "{ build timestamp: 1992-08-08 16:58:40 }" in text
    assert text.count(
        "int 21h { non-liftable, no pure Pascal spelling }") == 2
    assert text.index("{$D-}") < text.index("{$I-}") \
        < text.index("unit Printer;")


def test_printer_output_lands_end_on_recorded_line():
    """The recorded line count pads end. onto line 36."""
    lines = _printer_text().splitlines()
    assert len(lines) == 36
    assert lines[35] == "end."


@pytest.mark.slow
@pytest.mark.dosbox
def test_printer_roundtrip_is_byte_perfect():
    """Recompiled PRINTER.TPU matches the original byte for byte.

    TPC stamps the source mtime into the file record, so the
    rebuild touches the recorded moment first (parsed from the
    original and carried in the output header comment).
    """
    import dosbox
    from tpdecomp.tpu import parse_tpu
    _require_toolchain("7.01")
    orig = corpus("TP701", "TURBO.TPL", "PRINTER.TPU").read_bytes()
    moment = parse_tpu(orig).build_time
    assert moment is not None
    out = dosbox.compile_all("7.01", {"PRINTER": _printer_text()},
                             mtimes={"PRINTER": moment})
    assert "PRINTER.TPU" in out, out.get("PRINTER.LOG", b"")[:500]
    rebuilt = out["PRINTER.TPU"]
    assert rebuilt == orig, [
        (hex(i), hex(a), hex(b))
        for i, (a, b) in enumerate(zip(orig, rebuilt)) if a != b][:10]
