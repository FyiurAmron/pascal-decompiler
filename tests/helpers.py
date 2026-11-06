"""Shared test helpers (used by more than one test module)."""

from pathlib import Path

import pytest

import dosbox


FIX = Path(__file__).parent / "fixtures"

CORPUS = Path(__file__).parent.parent / "corpus"


def fx(sub, name):
    return (FIX / sub / name).read_bytes()


def corpus(*parts):
    """Path to a file under corpus/ (the real-world binary collection)."""
    return CORPUS.joinpath(*parts)


def corpus_bytes(*parts):
    """Raw bytes of a file under corpus/."""
    return corpus(*parts).read_bytes()


def _require_toolchain(version):
    if dosbox.compiler_dir(version) is None or dosbox.dosbox_cmd() is None:
        pytest.skip(f"DOSBox-X and/or Turbo Pascal {version} compiler not available")


def stable_text(text):
    """Reconstruction text with the volatile build stamp masked.

    The `{ build timestamp: ... }` header carries the input
    TPU's recorded source mtime, so two builds of one source
    differ in exactly that line. Stability and fixed-point
    comparisons mask it.
    """
    return "\n".join(
        "{ build timestamp: ... }"
        if line.startswith("{ build timestamp: ") else line
        for line in text.split("\n"))


def game_data(exe_name):
    """Raw bytes of a sample game: corpus/<STEM>/<EXE>, corpus/<EXE>,
    else the unique corpus file of that name (MONSTRAM nests by family)."""
    nested = CORPUS / exe_name.rsplit(".", 1)[0] / exe_name
    if nested.exists():
        return nested.read_bytes()
    flat = CORPUS / exe_name
    if flat.exists():
        return flat.read_bytes()
    hits = sorted(p for p in CORPUS.rglob(exe_name) if p.is_file())
    assert len(hits) == 1, f"{exe_name}: {len(hits)} corpus hits"
    return hits[0].read_bytes()


def assert_byte_perfect(exe_name, tpu_dir=None):
    """The byte-perfection contract for a completed reconstruction.

    Reconstruct the bundle, compile and link it with the binary's own
    detected toolchain, and demand the rebuilt file back byte for byte.
    Skips when the toolchain or DOSBox-X is unavailable.
    """
    from tpdecomp.detect import detect_build
    from tpdecomp.ledger import DEFAULT_TOOLCHAINS
    from tpdecomp.project import link_objects, reconstruct_bundle
    data = game_data(exe_name)
    version = detect_build(data)
    if version is None or dosbox.compiler_dir(version) is None:
        # No usable evidence (unknown layout, no shift helpers,
        # ambiguous build tag): first installed toolchain wins,
        # as in the link path.
        version = next((v for v in DEFAULT_TOOLCHAINS
                        if dosbox.compiler_dir(v) is not None), None)
    assert version is not None, f"unknown toolchain for {exe_name}"
    _require_toolchain(version)
    bundle = reconstruct_bundle(data, exe_name, tpu_dir=tpu_dir)
    sources = {filename[:-4]: contents
               for filename, contents in bundle.items()
               if filename.endswith(".PAS")}
    output = dosbox.compile_all(version, sources,
                                objects=link_objects(bundle))
    assert exe_name in output, (
        f"{exe_name} did not compile with TP {version}: "
        f"{output.get(exe_name[:-4] + '.LOG', b'')!r}")
    assert output[exe_name] == data
