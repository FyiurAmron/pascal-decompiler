import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
import emu  # noqa: E402
from samples import PROGRAMS, UNITS  # noqa: E402
from helpers import game_data  # noqa: E402

FIXTURES = Path(__file__).parent / "fixtures"
BUNDLE_CACHE = Path(__file__).parent.parent / "build" / "tmp" / "bundles"
_CACHE_FORMAT = b"bundle-cache-v1\n"


def pytest_addoption(parser):
    parser.addoption(
        "--native-alignment", action="store_true",
        help="Feed fresh Python oracle data to supported standalone Cargo tests.",
    )


@pytest.fixture
def native_alignment(request):
    if not request.config.getoption("--native-alignment"):
        return None
    from native_alignment import run_native_case
    return run_native_case


def _bundle_key(tag, data, name, tpu_dir):
    """Content key for a cached bundle (ccache-style).

    Covers every input of `reconstruct_bundle`: product
    sources, the Rust extension bytes (or its absence),
    image bytes, name, tpu_dir contents, interpreter, and
    the output-affecting env flags. TPDECOMP_JOBS only
    schedules (order-preserving), stats/TERM/DISPLAY never
    touch output, so they stay out. Bump _CACHE_FORMAT on
    scheme changes; when in doubt the miss path rebuilds.
    """
    import hashlib
    import sys
    key = hashlib.sha1()
    key.update(_CACHE_FORMAT)
    key.update(sys.version.encode())
    key.update(b"\n")
    key.update(os.environ.get("TPDECOMP_RUST", "1").encode())
    key.update(os.environ.get("TPDECOMP_PER_OWNER_LINK", "").encode())
    root = Path(__file__).parent.parent / "tpdecomp"
    for path in sorted(root.glob("*.py")):
        key.update(path.name.encode())
        key.update(path.read_bytes())
    exts = sorted(root.glob("tpdecomp_rs*.so"))
    if exts:
        key.update(exts[0].read_bytes())
    else:
        key.update(b"noext")
    key.update(bytes(data))
    key.update(name.encode())
    if tpu_dir is not None:
        for path in sorted(Path(tpu_dir).iterdir()):
            key.update(path.name.encode())
            if path.is_file():
                key.update(path.read_bytes())
    return tag + "-" + key.hexdigest()


def cached_bundle(tag, data, name, tpu_dir=None, want_census=False):
    """Session bundle dict, rebuilt only when inputs change.

    Deterministic builds (pinned by the determinism test)
    make content-keyed caching sound: identical inputs
    rebuild byte-identical bundles, so a hit equals a
    fresh build. Tests that must build for real (the
    determinism test itself) keep calling
    `reconstruct_bundle` directly.
    """
    import importlib
    import pickle
    from tpdecomp.project import reconstruct_bundle
    from tpdecomp.reconstruct import set_standard_files
    # importlib: tpdecomp/__init__ shadows the submodule name.
    _reconstruct_mod = importlib.import_module("tpdecomp.reconstruct")
    digest = _bundle_key(tag, bytes(data), name, tpu_dir)
    BUNDLE_CACHE.mkdir(parents=True, exist_ok=True)
    cached = BUNDLE_CACHE / (digest + ".pkl")
    if cached.is_file():
        with open(cached, "rb") as handle:
            found = pickle.load(handle)
        if found.get("tag") == tag and "standard" in found:
            # A hit skips the build that sets the standard
            # pair, so restore it: otherwise global-state
            # readers see whichever game built last in this
            # worker (or the import default on a fully warm
            # cache). Entries predating the field rebuild once.
            set_standard_files(found["standard"])
            return found["bundle"], found["census"]
    census = {}
    bundle = reconstruct_bundle(bytes(data), name,
                                **({"tpu_dir": tpu_dir}
                                   if tpu_dir is not None else {}),
                                **({"census": census}
                                   if want_census else {}))
    # Atomic publish: parallel xdist workers share the dir.
    tmp = cached.with_suffix(".tmp-%d.pkl" % os.getpid())
    with open(tmp, "wb") as handle:
        pickle.dump({"tag": tag, "bundle": bundle,
                     "census": census,
                     "standard": sorted(
                         set(_reconstruct_mod.STANDARD_FILES))},
                    handle, protocol=4)
    os.replace(tmp, cached)
    return bundle, census


@pytest.fixture(scope="session")
def fixture_bytes():
    return lambda sub, name: (FIXTURES / sub / name).read_bytes()


@pytest.fixture(scope="session")
def bombki_data():
    """Raw BOMBKI.EXE bytes, read once per session."""
    return game_data("BOMBKI.EXE")


@pytest.fixture(scope="session")
def bombki_bundle(bombki_data):
    """Default BOMBKI project bundle, built once per session.

    Read-only sharing: no test mutates it (the determinism
    test keeps its own local builds by design).
    """
    bundle, _ = cached_bundle("bombki", bombki_data, "BOMBKI.EXE")
    return bundle


@pytest.fixture(scope="session")
def bombki_tpu_bundle(bombki_data):
    """BOMBKI bundle with TPU names applied, built once per session.

    Read-only sharing: no test mutates it.
    """
    from helpers import corpus
    bundle, _ = cached_bundle("bombki-tpu", bombki_data, "BOMBKI.EXE",
                                tpu_dir=corpus("BOMBKI"))
    return bundle


@pytest.fixture(scope="session")
def bombki_text(bombki_bundle):
    """BOMBKI's main program as the bundle reconstructs it.

    The single-file output is the bundle's main file (see
    cli._main_program_text): one path, no separate mode.
    """
    return bombki_bundle["BOMBKI.PAS"]


@pytest.fixture(scope="session")
def bombki_analysis(bombki_data):
    """BOMBKI disassembly and analysis, run once per session."""
    from tpdecomp.reconstruct import analyse
    return analyse(bombki_data)


@pytest.fixture(scope="session")
def bombki_segments(bombki_data):
    """BOMBKI segment qualification, run once per session."""
    from tpdecomp.segments import qualify_segments
    return qualify_segments(bombki_data)


@pytest.fixture(scope="session")
def otchlan_data():
    """Raw OTCHLAN.EXE bytes, read once per session."""
    return game_data("OTCHLAN.EXE")


@pytest.fixture(scope="session")
def otchlan_text(otchlan_bundle):
    """OTCHLAN's main program as the bundle reconstructs it (see
    bombki_text)."""
    return otchlan_bundle["OTCHLAN.PAS"]


@pytest.fixture(scope="session")
def otchlan_analysis(otchlan_data):
    """OTCHLAN disassembly and analysis, run once per session."""
    from tpdecomp.reconstruct import analyse
    return analyse(otchlan_data)


@pytest.fixture(scope="session")
def otchlan_segments(otchlan_data):
    """OTCHLAN segment qualification, run once per session."""
    from tpdecomp.segments import qualify_segments
    return qualify_segments(otchlan_data)


@pytest.fixture(scope="session")
def digiwarr_data():
    """Raw DIGIWARR.EXE bytes, read once per session."""
    return game_data("DIGIWARR.EXE")


@pytest.fixture(scope="session")
def digiwarr_analysis(digiwarr_data):
    """DIGIWARR disassembly and analysis, run once per session."""
    from tpdecomp.reconstruct import analyse
    return analyse(digiwarr_data)


@pytest.fixture(scope="session")
def digiwarr_bundle(digiwarr_data):
    """Default DIGIWARR project bundle, built once per session.

    Read-only sharing: no test mutates it.
    """
    bundle, _ = cached_bundle("digiwarr", digiwarr_data, "DIGIWARR.EXE")
    return bundle


@pytest.fixture(scope="session")
def otchlan_bundle(otchlan_data):
    """Default OTCHLAN project bundle, built once per session.

    Read-only sharing: no test mutates it.
    """
    bundle, _ = cached_bundle("otchlan", otchlan_data, "OTCHLAN.EXE")
    return bundle


@pytest.fixture(scope="session")
def otchlan_census_bundle(otchlan_data):
    """OTCHLAN bundle plus its span census, built once per session.

    Read-only sharing: no test mutates either object. The census
    drive stays serial, so this is a separate build from the
    parallel otchlan_bundle, not a second view of it.
    """
    return cached_bundle("otchlan-census", otchlan_data, "OTCHLAN.EXE",
                         want_census=True)


@pytest.fixture(scope="session")
def cracked_data():
    """Raw OTCHLAN.CRACKED.EXE bytes, read once per session."""
    return game_data("OTCHLAN.CRACKED.EXE")


@pytest.fixture(scope="session")
def cracked_bundle(cracked_data):
    """Default cracked-OTCHLAN project bundle, built once per session.

    Read-only sharing: no test mutates it.
    """
    bundle, _ = cached_bundle("cracked", cracked_data, "OTCHLAN.CRACKED.EXE")
    return bundle


@pytest.fixture(scope="session", params=["7.0", "5.5"])
def tp(request):
    """(version, {file: bytes}) with every sample program and unit compiled by that compiler."""
    v = request.param
    if emu.compiler_dir(v) is None or emu.dosbox_cmd() is None:
        pytest.skip(f"DOSBox-X and/or Turbo Pascal {v} compiler not available "
                    f"(tools/extract_bpo70.sh, tools/extract_bpo701.sh, tools/fetch_tp55.sh)")
    srcs = {k: d[v] for k, d in {**PROGRAMS, **UNITS}.items()}
    return v, emu.compile_all(v, srcs)


# Heavy-tier selection (see [tool.pytest.ini_options] markers):
# the core gate stays minutes-long; corpus sweeps, lockstep
# replays, fuzz batteries, and decompile-capture suites run
# with `-m extra` (everything with `-m ""`). Rule by naming
# convention plus an explicit slow list, so new sweep tests
# tier correctly without further edits.
_HEAVY_MODULES = frozenset({
    "test_s1b_nest",
    "test_s2",
    "test_s3",
    "test_s4",
    "test_s5",
})
# Battery files whose *sweep tests scan whole corpus
# images (hand sweep tests elsewhere stay in core).
_SWEEP_MODULES = frozenset({
    "test_s1a_lib",
    "test_accel_m1",
    "test_s1b_helpers",
})
_HEAVY_TESTS = frozenset({
    ("test_s1b_rows", "test_lockstep_pilots"),
    ("test_s1b_helpers", "test_param_arg_text_real_spans"),
    ("test_s1b_helpers", "test_real_literal_fuzz"),
})


def pytest_collection_modifyitems(items):
    for item in items:
        module = getattr(getattr(item, "module", None),
                         "__name__", "")
        if module in _HEAVY_MODULES \
                or (module, item.name) in _HEAVY_TESTS \
                or (module in _SWEEP_MODULES
                    and "sweep" in item.name.lower()):
            item.add_marker(pytest.mark.extra)
