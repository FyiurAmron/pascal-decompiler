"""TPL library splitting (de.py --extract-tpl)."""
from pathlib import Path

import pytest

from helpers import corpus_bytes, fx
from tpdecomp.cli import main
from tpdecomp.stockunits import extract_tpl_units
from tpdecomp.tpu import parse_tpu

TPL701 = Path(__file__).parent.parent / "tools" / "tp701" / "TURBO.TPL"


def _require_tp701():
    if not TPL701.is_file():
        pytest.skip("tp701 toolchain not installed")


def test_extract_tpl_units_splits_library():
    """tp701 TURBO.TPL splits into 5 re-parsing units at known offsets."""
    _require_tp701()
    units = extract_tpl_units(TPL701.read_bytes())
    assert [(name, off) for name, off, _ in units] == [
        ("System", 0x0), ("Overlay", 0x82E0), ("Crt", 0x9210),
        ("Dos", 0xA2C0), ("Printer", 0xBB70)]
    assert [len(blob) for _, _, blob in units] == [
        33504, 3888, 4272, 6320, 480]
    for name, _, blob in units:
        assert parse_tpu(blob).name == name
        assert blob == corpus_bytes("TP701", "TURBO.TPL",
                                    f"{name.upper()}.TPU")


def test_extract_tpl_units_rejects_non_library():
    """Bytes without a unit image fail loudly."""
    with pytest.raises(ValueError, match="no unit image"):
        extract_tpl_units(b"not a library" * 100)


def test_extract_single_tpu_input():
    """A lone TPU extracts to itself."""
    data = fx("tp70", "UNIT1.TPU")
    assert extract_tpl_units(data) == [("Unit1", 0, data)]


def test_cli_extract_tpl_writes_units(tmp_path, capsys):
    """The CLI takes input plus -p and writes one TPU per unit."""
    src = tmp_path / "lib.tpl"
    src.write_bytes(fx("tp70", "UNIT1.TPU"))
    out = tmp_path / "units"
    assert main([str(src), "-e", "-p", str(out)]) == 0
    assert (out / "UNIT1.TPU").read_bytes() == src.read_bytes()
    assert "UNIT1.TPU" in capsys.readouterr().out


def test_cli_extract_tpl_requires_project_dir(tmp_path):
    """-e without -p has nowhere to put the units."""
    src = tmp_path / "lib.tpl"
    src.write_bytes(fx("tp70", "UNIT1.TPU"))
    with pytest.raises(SystemExit):
        main([str(src), "-e"])


def test_cli_extract_tpl_rejects_duplicates(tmp_path):
    """Two same-named units collide instead of overwriting."""
    src = tmp_path / "dup.tpl"
    one = fx("tp70", "UNIT1.TPU")
    src.write_bytes(one + one)
    assert main([str(src), "-e", "-p", str(tmp_path / "u")]) == 2


def test_cli_extract_tpl_rejects_combo(tmp_path):
    """Extraction owns its output dir; -o makes no sense with it."""
    src = tmp_path / "lib.tpl"
    src.write_bytes(fx("tp70", "UNIT1.TPU"))
    with pytest.raises(SystemExit):
        main([str(src), "-e", "-p", str(tmp_path / "u"),
              "-o", str(tmp_path / "x.pas")])
