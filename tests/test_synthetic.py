"""Regression tests over the small generated programs in `corpus/synthetic`."""

import json
from pathlib import Path
import shutil
import sys

import pytest

import emu
from helpers import CORPUS

sys.path.insert(0, str(Path(__file__).parent / "native_corpus"))
import live_cli  # noqa: E402
import synthetic  # noqa: E402

SYNTHETIC = CORPUS / "synthetic"
DIRECTIVES = {"d": "", "g": "{$G+}", "s": "{$S-}", "r": "{$R+,Q+}"}


def same_build(name, expected, built):
    """Compare two builds, except for the source timestamp in a TPU."""
    changed = [at for at, pair in enumerate(zip(expected, built)) if pair[0] != pair[1]]
    span = changed[-1] - changed[0] + 1 if changed else 0
    return len(expected) == len(built) and span <= (4 if name.endswith(".TPU") else 0)


def test_synthetic_sources_and_binaries_pair_up():
    small = SYNTHETIC / "small"
    assert {p.stem for p in small.glob("*.PAS")} == {p.stem for p in small.glob("*.EXE")}
    for group, suffix in (("large", ".EXE"), ("units", ".TPU")):
        stems = {p.stem for p in (SYNTHETIC / group).glob("*.PAS")}
        builds = [p for p in (SYNTHETIC / group).iterdir() if p.is_dir()]
        assert len(builds) == 8
        assert all({p.stem for p in build.glob("*" + suffix)} == stems for build in builds)
    assert len(synthetic.inputs()) == 454


def test_link_ranking_puts_binaries_first():
    """Linked binary bytes outrank assembly; assembly decides only at equal bytes."""
    def state(asm, binaries, exact=True, diffs=0):
        return {"exact": exact, "diffs": diffs, "asm": asm, "binaries": binaries}

    def verdict(old, new):
        lines = synthetic.link_changes({"P.EXE": old}, {"P.EXE": new} if new else {})
        return lines[0].split(": ")[1] if lines else None

    system = {"SYSLINK.OBJ": 0, "SYSTEM.TPU": 3904}
    unit = {**system, "TPD0019.TPU": 624}
    assert verdict(state({"A.PAS": 99}, unit), state({"A.PAS": 104, "U.PAS": 127}, system)) == "better"
    assert verdict(state({"A.PAS": 99}, system), state({"A.PAS": 104}, system)) == "WORSE"
    assert verdict(state({"A.PAS": 99}, system), state({"A.PAS": 9}, {**system, "X.OBJ": 0})) == "WORSE"
    assert verdict(state({}, {"SYSTEM.TPU": 10}), state({}, {"SYSTEM.TPU": 11})) == "WORSE"
    assert verdict(state({"A.PAS": 9}, system), state({"A.PAS": 9}, system, diffs=1)) == "WORSE"
    assert verdict(state({"A.PAS": 9}, system), state({"A.PAS": 9}, system, exact=False)) == "WORSE"
    assert verdict(state({"A.PAS": 9}, system), None) == "better"
    assert verdict(state({}, {}), state({}, {})) is None


def test_tp5_ranking():
    """A project must decompile, then rebuild exactly, then compile, then lose assembly."""
    def state(asm=0, compiles=True, exact=False, dropped=0, pascal=9):
        return {"status": 0, "main": [pascal, asm], "units": [0, 0], "dropped": dropped,
                "compiles": compiles, "exact": exact}

    def verdict(old, new):
        lines = synthetic.changes_tp5({"P.EXE": old}, {"P.EXE": new})
        return lines[0].split(": ")[1] if lines else None

    assert verdict(state(asm=5), state(asm=4)) == "better"
    assert verdict(state(asm=4), state(asm=5)) == "WORSE"
    assert verdict(state(asm=4), state(compiles=False)) == "WORSE"
    assert verdict(state(asm=4), state(dropped=1)) == "WORSE"
    assert verdict(state(), state(asm=9, exact=True)) == "better"
    assert verdict(state(), {**state(), "main": None}) == "WORSE"
    assert verdict(state(), state(pascal=8)) == "changed"
    assert verdict(state(), state()) is None


def test_tp5_inputs_have_sources_and_a_baseline():
    names = synthetic.inputs_tp5()
    assert len(names) == 29
    assert all((SYNTHETIC / name).with_suffix(".PAS").exists() for name in names)
    assert names == list(json.loads(synthetic.TP5_BASELINE.read_text()))


def test_tp5_line_counts_treat_inline_as_assembly():
    text = "begin\n inline($90/\n  $91);\n asm\n  nop\n end;\n X := 1; { inline(1) }\nend.\n"
    assert synthetic.line_counts(text) == [3, 5]


def test_object_bytes_totals_segments():
    from tpdecomp.omf import make_binary_object
    assert synthetic.object_bytes(make_binary_object(bytes(300), "TPDR0019")) == 300
    assert synthetic.object_bytes(make_binary_object(b"", "TPDR0019")) == 0


@pytest.mark.extra
@pytest.mark.slow
def test_synthetic_rust_is_not_newly_worse(tmp_path, monkeypatch):
    """No finding may appear that `synthetic.json` does not list."""
    if shutil.which("cargo") is None:
        pytest.skip("cargo is not available")
    monkeypatch.chdir(synthetic.ROOT)
    live_cli.capture_directory().rmdir()  # builds the standalone binary
    expected = json.loads(synthetic.BASELINE.read_text())
    assert not synthetic.changes(expected, synthetic.sweep(tmp_path))


@pytest.mark.extra
@pytest.mark.slow
@pytest.mark.dosbox
def test_synthetic_projects_link_no_worse(tmp_path, monkeypatch):
    """Open link defects may only shrink; an improvement must be recorded."""
    if shutil.which("cargo") is None or emu.dosbox_cmd() is None \
            or None in map(emu.compiler_dir, ("7.0", "7.01")):
        pytest.skip("cargo, Turbo Pascal 7.0/7.01 or the emulator is not available")
    monkeypatch.chdir(synthetic.ROOT)
    live_cli.capture_directory().rmdir()
    expected = json.loads(synthetic.LINK_BASELINE.read_text())
    assert not synthetic.link_changes(expected, synthetic.link_sweep(tmp_path))


@pytest.mark.extra
@pytest.mark.slow
@pytest.mark.dosbox
def test_tp5_sources_build_the_binaries():
    for version in ("50", "55"):
        try:
            synthetic.tpc_command(synthetic.ROOT / f"tools/tp{version}", version)
        except FileNotFoundError as error:
            pytest.skip(str(error))
    for name in synthetic.inputs_tp5():
        path = SYNTHETIC / name
        files = [path.with_suffix(".PAS"), *path.with_suffix("").glob("*.PAS")]
        built, log = synthetic.compile_tp5(
            path.parent.name, {file.stem: file.read_text() for file in files}, path.stem, {})
        assert built == path.read_bytes(), f"{name}: {log}"


@pytest.mark.extra
@pytest.mark.slow
@pytest.mark.dosbox
@pytest.mark.parametrize("version,option", [("7.0", "small")] + [
    (version, option) for version in ("7.0", "7.01") for option in DIRECTIVES])
def test_synthetic_sources_build_the_binaries(version, option):
    if emu.compiler_dir(version) is None or emu.dosbox_cmd() is None:
        pytest.skip(f"Turbo Pascal {version} or its emulator is not available")

    def sources(group):
        return {p.stem: p.read_text() for p in (SYNTHETIC / group).glob("*.PAS")}

    if option == "small":
        programs, binaries = sources("small"), [SYNTHETIC / "small"]
    else:
        # Units take the directives after their heading, programs before it.
        directives = DIRECTIVES[option]
        programs = {name: text.replace(";", ";" + directives, 1)
                    for name, text in sources("units").items()}
        programs.update((name, directives + text) for name, text in sources("large").items())
        binaries = [SYNTHETIC / group / (version + option) for group in ("units", "large")]
    built = emu.compile_all(version, programs, timeout=240)
    expected = {p.name: p.read_bytes() for directory in binaries for p in directory.iterdir()
                if p.suffix in (".EXE", ".TPU")}
    assert len(expected) == len(programs)
    assert [name for name, data in expected.items() if not same_build(name, data, built.get(name, b""))] == []
