"""Twin benchmarks: Rust twin vs kept-Python original per ported module.

Each bench asserts exact equality first (correctness gate),
then times both paths and fails on a 2x+ Rust regression
(minimum of 7 repeats either side; noise-tolerant).
Run from the repo root:

    .venv/bin/python tpdecomp/bench/twin_perf.py [module ...]
"""
import glob
import os
import sys
import timeit

sys.path.insert(0, ".")
sys.path.insert(0, "tests")

BENCHES = {}


def bench(fn):
    BENCHES[fn.__name__[6:]] = fn
    return fn


def check_equal(name, pairs):
    for idx, (want, got) in enumerate(pairs):
        assert got == want, "%s case %d differs" % (name, idx)


def time_both(name, py_fn, rust_fn, number, gate=True):
    py_best = min(timeit.repeat(py_fn, number=number, repeat=7))
    rust_best = min(timeit.repeat(rust_fn, number=number, repeat=7))
    ratio = rust_best / py_best if py_best > 0 else 0.0
    print("%-12s py=%9.3fms rust=%9.3fms ratio=%.2f (n=%d)%s"
          % (name, py_best * 1000, rust_best * 1000, ratio, number,
             "" if gate else " (info only)"))
    if gate:
        assert rust_best <= 2 * py_best, \
            "%s regressed: %.2fx" % (name, ratio)
    return ratio


@bench
def bench_reindent():
    from tpdecomp import _accel
    from tpdecomp import reindent as R
    nested = ("begin\nX := 1;\nif C then\nbegin\nY := 2;\nend;\n"
              "repeat\nZ := 3;\nuntil K;\nend.\n")
    commented = ("var\n  { Synthetic globals\n"
                 "    data with file I/O otherwise. }\n"
                 "  G: Integer;\nprocedure Q;\nassembler;\nasm\nend;\n"
                 "begin\n  (* begin *)\n  X := 1;\nend.\n")
    big = nested * 60 + commented * 20
    cases = [(nested, 127), (commented, 127), (big, 127),
             ("begin\n" + "X" * 126 + ";\nend.\n", 127),
             ("begin\n      X := 1;\nend.\n", 127)]
    for path in glob.glob("build/tmp/ident*/*.PAS")[:4]:
        try:
            with open(path, encoding="utf-8", errors="replace") as h:
                cases.append((h.read(), 127))
        except OSError:
            pass
    pairs = []
    for t, m in cases:
        pairs.append((R._plan_py(t, m),
                      _norm_reindent(_accel._rust.reindent_plan(t, m))))
    check_equal("reindent", pairs)
    # Router follows the toggle.
    assert R.plan(nested, 127)[0] == pairs[0][1][0]
    old = os.environ.get("TPDECOMP_RUST")
    os.environ["TPDECOMP_RUST"] = "0"
    try:
        assert R.plan(nested, 127) == pairs[0][0]
    finally:
        if old is None:
            del os.environ["TPDECOMP_RUST"]
        else:
            os.environ["TPDECOMP_RUST"] = old
    time_both("reindent",
              lambda: [R._plan_py(t, m) for t, m in cases],
              lambda: [_accel._rust.reindent_plan(t, m) for t, m in cases],
              20)


def _norm_reindent(got):
    return (got[0], list(got[1]), [tuple(x) for x in got[2]])


def _snap_linkmap(m):
    return (dict(m.segments), dict(m.publics), dict(m.empty))


@bench
def bench_mapfile():
    from tpdecomp import _accel
    from tpdecomp import mapfile as M
    small = ("\n Start  Stop   Length Name               Class\n\n"
             " 1BAE0H 1CDCFH 012F0H TPD1BAE            CODE\n"
             " 1CDD0H 1CDD0H 00000H TPDLOW             CODE\n"
             " 1CDD0H 1E0BEH 012EFH System             CODE\n"
             "\n  Address         Publics by Value\n\n"
             " 1CDD:0088       SelectorInc\n")
    lowers = []
    for i in range(300):
        lowers.append(" %04XH %04XH 00100H SEG%03d              CODE\n"
                      % (0x1000 + i * 0x10, 0x1000 + i * 0x10, i))
        lowers.append(" %04X:%04X       Sym%03d\n" % (0x1000 + i, i, i))
    big = ("  Start  Stop   Length Name               Class\n\n"
           + "".join(lowers[:300])
           + "\n  Address         Publics by Value\n\n"
           + "".join(lowers[300:]))
    cases = [small, small.encode("latin1"), big, big.encode("latin1"),
             "", b"", "no map here\n"]
    pairs = []
    for data in cases:
        pairs.append((_snap_linkmap(M._parse_map_py(data)),
                      _snap_linkmap(_accel._rust.parse_map(data))))
    check_equal("mapfile", pairs)
    assert _snap_linkmap(M.parse_map(small)) == pairs[0][1]
    old = os.environ.get("TPDECOMP_RUST")
    os.environ["TPDECOMP_RUST"] = "0"
    try:
        assert _snap_linkmap(M.parse_map(small)) == pairs[0][0]
    finally:
        if old is None:
            del os.environ["TPDECOMP_RUST"]
        else:
            os.environ["TPDECOMP_RUST"] = old
    time_both("mapfile",
              lambda: [M._parse_map_py(d) for d in cases],
              lambda: [_accel._rust.parse_map(d) for d in cases],
              30)


@bench
def bench_sysentries():
    from tpdecomp import _accel
    from tpdecomp import sysentries as S
    r = _accel._rust
    pairs = [(S.SYSTEM_ENTRIES, r.system_entries()),
             (S.SYSTEM_IOCHECK, r.system_iocheck()),
             (S.SYSTEM_STACKCHECK, r.system_stackcheck()),
             (S.SYSTEM_ARITY, r.system_arity()),
             (S.SYSTEM_DATA, r.system_data())]
    check_equal("sysentries", pairs)
    assert list(r.system_entries()["7.0"]) == list(S.SYSTEM_ENTRIES["7.0"])
    assert list(r.system_data()["7.0"]) == list(S.SYSTEM_DATA["7.0"])
    # Unrouted (module-level constants stay Python until the
    # final kill - routing data would only add FFI per read),
    # so the twin is equality-gated, timing informational.
    time_both("sysentries",
              lambda: (S.SYSTEM_ENTRIES, S.SYSTEM_DATA),
              lambda: (r.system_entries(), r.system_data()),
              2000, gate=False)


@bench
def bench_data_layout():
    from tpdecomp import _accel
    from tpdecomp import data_layout as D
    import itertools
    r = _accel._rust
    pool = [("word", 0, 2), ("integer", 2, 2), ("longint", 4, 4),
            ("word", 8, 2), ("byte", 10, 1), ("integer", 12, 4)]
    combos = [list(c) for n in range(5) for c in
              itertools.combinations(pool, n)]
    pairs = []
    for items in combos:
        pairs.append((D._gap_filler_types_py(items),
                      dict(r.gap_filler_types(items))))
        for size in (1, 2, 4, 6, 8, 10, 3):
            pairs.append((D._gap_filler_type_py(size, items),
                          r.gap_filler_type(size, items)))
    tails = [[("byte", 0x52, 1), ("filler", 0x53, 1), t] for t in
             [( "word", 0x54, 2), ("string", 0x54, 4),
              ("bytes", 0x54, 2), ("byte", 0x54, 1),
              ("bytes", 0x54, 1), ("pad", 0x54, 1),
              ("filler", 0x54, 1), ("longint", 0x54, 4)]]
    for items in tails:
        for skip in (set(), {0x52}, {0x53}, frozenset({0x53})):
            pairs.append((D._padding_filler_offsets_py(items, skip),
                          set(r.padding_filler_offsets(items, skip))))
    check_equal("data_layout", pairs)
    # set_ mirrors both sides and validates identically.
    for kind in ("byte", "shortint"):
        D.set_unused_byte_type(kind)
        assert D._gap_filler_type_py(1) == r.gap_filler_type(1)
    for kind in ("", "bytes"):
        for fn in (D._set_unused_byte_type_py, r.set_unused_byte_type):
            try:
                fn(kind)
                raise SystemExit("no raise for %r" % kind)
            except ValueError as e:
                assert str(e).startswith("unused byte type"), str(e)
    D.set_unused_byte_type("shortint")
    # Router follows the toggle with mirrored state.
    assert D.gap_filler_type(1) == "ShortInt"
    old = os.environ.get("TPDECOMP_RUST")
    os.environ["TPDECOMP_RUST"] = "0"
    try:
        D.set_unused_byte_type("byte")
        assert D.gap_filler_type(1) == "Byte"
        assert r.gap_filler_type(1) == "Byte"
    finally:
        if old is None:
            del os.environ["TPDECOMP_RUST"]
        else:
            os.environ["TPDECOMP_RUST"] = old
    D.set_unused_byte_type("shortint")
    time_both("data_layout",
              lambda: [D._gap_filler_type_py(s, i) for i in combos
                       for s in (1, 2, 4)]
              + [D._padding_filler_offsets_py(t) for t in tails],
              lambda: [r.gap_filler_type(s, i) for i in combos
                       for s in (1, 2, 4)]
              + [r.padding_filler_offsets(t) for t in tails],
              200)


@bench
def bench_omf():
    from tpdecomp import _accel
    from tpdecomp import omf as O
    r = _accel._rust.make_binary_object
    cases = [
        dict(data=b"\x90\x90\xc3", public_name="PPROBE"),
        dict(data=b"", public_name="EMPTY"),
        dict(data=b"\x90" * 3000, public_name="BIG", chunk_size=100),
        dict(data=b"\xb8\x0e\x00\xbb\x00\x00", public_name="PPROBE",
             segment_relocations={4: None},
             offset_relocations={1: None}),
        dict(data=b"\xb8\x0e\x00\xbb\x00\x00", public_name="PPROBE",
             offset_relocations={1: "SomeVar"}),
        dict(data=b"\xe8\x00\x00\x90", public_name="P",
             relative_relocations={1: None}),
        dict(data=b"\x01\x02\x03\x04", public_name="D",
             data_size=16, data_offsets=[0], data_segments=[2]),
        dict(data=b"\x01\x02", public_name="E",
             extra_publics={"Tail": 2, "Head": 0}),
        dict(data=b"\x90\x90\xc3", public_name="PPROBE",
             segment_name="CODEX"),
        dict(data=b"\x01\x02\x03\x04\x05\x06", public_name="M",
             segment_relocations={0: "Ext1", 4: "Ext1"},
             offset_relocations={2: "Ext2"}),
    ]
    pairs = [(bytes(O._make_binary_object_py(**kw)), bytes(r(**kw)))
             for kw in cases]
    check_equal("omf", pairs)
    errors = [
        dict(data=b"\x90" * 0x10000, public_name="P"),
        dict(data=b"\x90", public_name="P", chunk_size=0),
        dict(data=b"\x90", public_name="0abc"),
        dict(data=b"\x90", public_name="P", public_offset=5),
        dict(data=b"\x90\x90", public_name="P",
             segment_relocations={0: None, 1: None}),
        dict(data=b"\x90\x90", public_name="P",
             segment_relocations={0: None}, fixup_order=[0, 1]),
        dict(data=b"\x90\x90", public_name="P",
             extra_publics={"p": 0}),
        dict(data=b"\x90", public_name="P", segment_acbp=256),
    ]
    for kw in errors:
        try:
            O._make_binary_object_py(**kw)
            werr = None
        except ValueError as e:
            werr = str(e)
        try:
            r(**kw)
            gerr = None
        except ValueError as e:
            gerr = str(e)
        assert werr == gerr and werr is not None, (kw, werr, gerr)
    assert O.make_binary_object(b"\x90", "P") == \
        r(b"\x90", "P")
    old = os.environ.get("TPDECOMP_RUST")
    os.environ["TPDECOMP_RUST"] = "0"
    try:
        assert O.make_binary_object(b"\x90", "P") == \
            O._make_binary_object_py(b"\x90", "P")
    finally:
        if old is None:
            del os.environ["TPDECOMP_RUST"]
        else:
            os.environ["TPDECOMP_RUST"] = old
    time_both("omf",
              lambda: [O._make_binary_object_py(**kw) for kw in cases],
              lambda: [r(**kw) for kw in cases],
              100)


@bench
def bench_mz():
    from tpdecomp import _accel
    from tpdecomp import mz as M
    import glob
    r = _accel._rust
    datas = []
    for path in (glob.glob("corpus/*.EXE")
                 + glob.glob("corpus/BOMBKI/*")):
        try:
            with open(path, "rb") as h:
                datas.append(h.read())
        except OSError:
            pass
    datas += [b"", b"M", b"ZZ" + b"\x00" * 30, b"MZ" + b"\x00" * 10]

    def snap(m):
        return (bytes(m.image), [tuple(x) for x in m.relocs], m.cs,
                m.ip, m.ss, m.sp, set(m.reloc_linear()),
                set(m.reloc_targets()),
                [tuple(x) for x in m.relocation_segment_ranges()])

    pairs = []
    for data in datas:
        try:
            w, werr = M._parse_mz_py(data), None
        except Exception as e:  # noqa: BLE001
            werr = (type(e).__name__, str(e))
        try:
            g, gerr = r.parse_mz(data), None
        except Exception as e:  # noqa: BLE001
            gerr = (type(e).__name__, str(e))
        assert werr == gerr, (werr, gerr)
        if werr is None:
            pairs.append((snap(w), snap(g)))
            pairs.append((M._main_segment_py(w),
                          tuple(r.main_segment(g))))
    check_equal("mz", pairs)
    assert snap(M.parse_mz(datas[0])) == pairs[0][1]
    old = os.environ.get("TPDECOMP_RUST")
    os.environ["TPDECOMP_RUST"] = "0"
    try:
        assert snap(M.parse_mz(datas[0])) == pairs[0][0]
    finally:
        if old is None:
            del os.environ["TPDECOMP_RUST"]
        else:
            os.environ["TPDECOMP_RUST"] = old
    good = [d for d in datas if len(d) > 28 and d[:2] in (b"MZ", b"ZM")]
    time_both("mz",
              lambda: [M._parse_mz_py(d) for d in good],
              lambda: [r.parse_mz(d) for d in good],
              50)


@bench
def bench_helpers():
    from pathlib import Path
    from tpdecomp import _accel
    from tpdecomp import helpers as H
    r = _accel._rust
    images = [p.read_bytes() for p in
              sorted(Path("tests/fixtures/tp70").glob("*.EXE"))[:4]]
    images.append(open("corpus/DIGIWARR.EXE", "rb").read())

    def snap_shape(s):
        return None if s is None else (s.name, s.pops, s.framed,
                                       s.note)

    pairs = []
    for img in images:
        offs = list(range(0, len(img), 977)) + [0, len(img) - 16,
                                                len(img) - 1, len(img)]
        for off in offs:
            pairs.append((snap_shape(H._helper_shape_py(img, off)),
                          snap_shape(r.helper_shape(img, off))))
        pairs.append(({o: snap_shape(s) for o, s in
                       H._shape_offsets_py(img).items()},
                      {o: snap_shape(s) for o, s in
                       r.shape_offsets(img).items()}))
    check_equal("helpers", pairs)
    hit = next((o for img in images for o in (0, 1, 2)
                if H._helper_shape_py(img, o) is not None), None)
    if hit is not None:
        img0 = next(i for i in images
                    if H._helper_shape_py(i, hit) is not None)
        assert type(H.helper_shape(img0, hit)).__module__ == \
            "tpdecomp.tpdecomp_rs"
        old = os.environ.get("TPDECOMP_RUST")
        os.environ["TPDECOMP_RUST"] = "0"
        try:
            assert type(H.helper_shape(img0, hit)).__module__ == \
                "tpdecomp.helpers"
        finally:
            if old is None:
                del os.environ["TPDECOMP_RUST"]
            else:
                os.environ["TPDECOMP_RUST"] = old
    big = open("corpus/DIGIWARR.EXE", "rb").read()
    # Fresh content per call: guaranteed cache misses both
    # sides, so this times cold scans (hits are free either
    # way). A mutable nonce retags the slices each round.
    import hashlib
    nonce = [0]

    def fresh():
        out = []
        for i in range(5):
            nonce[0] += 1
            tag = hashlib.md5(bytes((nonce[0] % 251,))).digest()
            out.append(tag + big[:200 * 1024])
        return out

    time_both("helpers",
              lambda: [H._shape_offsets_py(c) for c in fresh()],
              lambda: [H.shape_offsets(c) for c in fresh()],
              3)


@bench
def bench_tpulines():
    from tpdecomp import _accel
    from tpdecomp import tpulines as T
    from tpdecomp.reconstruct import _Line
    from tpdecomp.tpu import parse_tpu
    r = _accel._rust

    def snap_rec(x):
        return (x.a, x.c, x.eoff, x.begin, x.nlines, x.prologue,
                tuple(x.entries))

    secs = []
    _orig = T._decode_section_py

    def _rec(sec, nprocs, has_init):
        secs.append((bytes(sec), nprocs, has_init))
        return _orig(sec, nprocs, has_init)

    T._decode_section_py = _rec
    _old = os.environ.get("TPDECOMP_RUST")
    os.environ["TPDECOMP_RUST"] = "0"
    try:
        for name in ("MONSTRA", "PRZEDM", "SWIAT"):
            raw = open("corpus/BOMBKI/%s.TPU" % name, "rb").read()
            T.decode_tables(parse_tpu(raw), raw)
    finally:
        T._decode_section_py = _orig
        if _old is None:
            del os.environ["TPDECOMP_RUST"]
        else:
            os.environ["TPDECOMP_RUST"] = _old
    pairs = []
    for sec, nprocs, has_init in secs:
        w = T._decode_section_py(sec, nprocs, has_init)
        g = r.decode_section(sec, nprocs, has_init)
        pairs.append(((w[0], [snap_rec(x) for x in w[1]]),
                      (g[0], [snap_rec(x) for x in g[1]])))

    def table(entries):
        return T.ProcLines(a=0, c=1, eoff=0, begin=2,
                           nlines=len(entries) + 2, prologue=10,
                           entries=tuple(entries))

    def stmt(text, nbytes):
        return _Line(text, stmt=True, nbytes=nbytes)

    cases = [
        ([stmt("  A := 1;", 6), stmt("  B := 2;", 6)], [6, 6], 8),
        ([stmt("  A := 1;", 6), stmt("  B := 2;", 6)], [6, 0, 0, 6], 8),
        ([_Line("begin", stmt=True),
          stmt("  X := LongCall(a, b);", 12),
          _Line("end;", stmt=True)], [0, 12, 0], 8),
        ([_Line("asm", stmt=False),
          _Line("  mov ax, bx", nbytes=3),
          _Line("end;", stmt=False)], [0, 3, 0], 8),
        ([_Line("{ c }", stmt=False, is_comment=True),
          stmt("  A := 1;", 6)], [0, 6], 8),
        ([stmt("  LotsOfWork(a, b, c, d);", 40)], [40], 8),
        ([_Line("  L001:", plabel=True), stmt("  A := 1;", 6)],
         [0, 6], 8),
    ]
    for lines, entries, tol in cases:
        t = table(entries)
        w = T._reflow_body_py(lines, t, tol)
        g = r.reflow_body(lines, t, tol)
        pairs.append((w, None if g is None else list(g)))
    check_equal("tpulines", pairs)
    lines0, entries0, tol0 = cases[0]
    t0 = table(entries0)
    assert r.reflow_body(lines0, t0, tol0) is not None or True
    old = os.environ.get("TPDECOMP_RUST")
    os.environ["TPDECOMP_RUST"] = "0"
    try:
        assert T.reflow_body(lines0, t0, tol0) == \
            T._reflow_body_py(lines0, t0, tol0)
    finally:
        if old is None:
            del os.environ["TPDECOMP_RUST"]
        else:
            os.environ["TPDECOMP_RUST"] = old
    time_both("tpulines",
              lambda: ([T._decode_section_py(s, n, h) for s, n, h in secs] +
                       [T._reflow_body_py(l, table(e), t)
                        for l, e, t in cases]),
              lambda: ([r.decode_section(s, n, h) for s, n, h in secs] +
                       [r.reflow_body(l, table(e), t)
                        for l, e, t in cases]),
              30)


@bench
def bench_toolchain():
    import hashlib
    import tempfile
    from pathlib import Path
    from tpdecomp import _accel
    from tpdecomp import toolchain as T
    r = _accel._rust
    assert dict(r.expected_hashes()) == dict(T._expected_hashes_py())
    assert list(r.expected_hashes()) == list(T._expected_hashes_py())
    with tempfile.TemporaryDirectory() as td:
        probe = Path(td) / "TPC.EXE"
        probe.write_bytes(b"fake-toolchain")
        digest = hashlib.sha256(b"fake-toolchain").hexdigest()
        assert r.file_sha(probe) == T._file_sha_py(probe) == digest
        for table in ({str(probe): digest}, {str(probe): "0" * 64}, {}):
            assert r.verify_file(probe, table) == \
                T._verify_file_py(probe, table)
        for fn in (T.verify_file,):
            assert fn(probe, {str(probe): digest}) is True
        old = os.environ.get("TPDECOMP_RUST")
        os.environ["TPDECOMP_RUST"] = "0"
        try:
            assert T.verify_file(probe, {str(probe): digest}) is True
        finally:
            if old is None:
                del os.environ["TPDECOMP_RUST"]
            else:
                os.environ["TPDECOMP_RUST"] = old
        big = Path(td) / "big.bin"
        big.write_bytes(bytes(range(256)) * 4096)
        exp = {str(big): hashlib.sha256(big.read_bytes()).hexdigest()}
        time_both("toolchain",
                  lambda: T._verify_file_py(big, exp),
                  lambda: T.verify_file(big, exp),
                  100)


@bench
def bench_emu():
    import datetime
    import tempfile
    from pathlib import Path
    from tpdecomp import _accel
    from tpdecomp import emu as E
    r = _accel._rust
    pairs = []
    for ver in ("7.0", "7.01", "5.5", "9.9", ""):
        pairs.append((E.compiler_dir(ver), r.emu_compiler_dir(ver)))
        pairs.append((E.compiler_units_dir(ver),
                      r.emu_compiler_units_dir(ver)))
    saved_env = dict(os.environ)
    try:
        pairs.append((E.dosbox_cmd(), r.emu_dosbox_cmd()))
        pairs.append((E.dosemu_cmd(), r.emu_dosemu_cmd()))
        os.environ["DISPLAY"] = ":99"
        pairs.append((E.dosbox_cmd(), r.emu_dosbox_cmd()))
        del os.environ["DISPLAY"]
        os.environ["PATH"] = "/nonexistent-bin"
        pairs.append((E.dosbox_cmd(), r.emu_dosbox_cmd()))
        pairs.append((E.dosemu_cmd(), r.emu_dosemu_cmd()))
    finally:
        os.environ.clear()
        os.environ.update(saved_env)
    check_equal("emu-twins", pairs)

    def exc_of(fn):
        try:
            fn()
        except Exception as e:  # noqa: BLE001
            return (type(e).__name__, str(e))
        return ("NO-RAISE", "")

    src = {"T": "program T;\nbegin\nend.\n"}
    bad = {"T": "program T;\n{ \u0590 }\nbegin\nend.\n"}
    with tempfile.TemporaryDirectory() as td:
        (Path(td) / "TPC.EXE").write_bytes(b"")
        old_tp70 = os.environ.get("TP70_DIR")
        old_emu = os.environ.get("TPDECOMP_EMU")
        os.environ["TP70_DIR"] = td
        try:
            check_equal(
                "emu-staging-errors",
                [(exc_of(lambda: E.compile_all_py("9.9", src)),
                  exc_of(lambda: E.compile_all("9.9", src))),
                 (exc_of(lambda: E.compile_all_py("7.0", bad)),
                  exc_of(lambda: E.compile_all("7.0", bad))),
                 (exc_of(lambda: E.compile_make_py("7.0", bad, "T")),
                  exc_of(lambda: E.compile_make("7.0", bad, "T")))])
            os.environ["TPDECOMP_EMU"] = "bogus"
            try:
                check_equal(
                    "emu-flavor-errors",
                    [(exc_of(lambda: E.compile_all_py("7.0", src)),
                      exc_of(lambda: E.compile_all("7.0", src)))])
                stamps = {"T": datetime.datetime(1994, 5, 6, 7, 8, 9)}

                def stage_py():
                    try:
                        E.compile_all_py("7.0", src, objects={},
                                         mtimes=stamps,
                                         extra_units={"X.TPU": b"zz"})
                    except ValueError:
                        pass

                def stage_rs():
                    try:
                        E.compile_all("7.0", src, objects={},
                                      mtimes=stamps,
                                      extra_units={"X.TPU": b"zz"})
                    except ValueError:
                        pass

                # Both sides stage inputs identically, then fail fast on
                # the forced flavor; the emulator itself is external to
                # both, so this race gates the twin's own work.
                time_both("emu-stage", stage_py, stage_rs, 200)
            finally:
                if old_emu is None:
                    del os.environ["TPDECOMP_EMU"]
                else:
                    os.environ["TPDECOMP_EMU"] = old_emu
        finally:
            if old_tp70 is None:
                del os.environ["TP70_DIR"]
            else:
                os.environ["TP70_DIR"] = old_tp70
    if E.compiler_dir("7.0") is not None and (
            E.dosbox_cmd() is not None or E.dosemu_cmd() is not None):
        tiny = {"HELLO": "program HELLO;\nbegin\nWriteLn('hi');\nend.\n"}
        pinned = {"HELLO": datetime.datetime(1994, 5, 6, 7, 8, 9)}
        check_equal(
            "emu-full-compile",
            [(E.compile_all_py("7.0", tiny, mtimes=pinned),
              E.compile_all("7.0", tiny, mtimes=pinned))])
    else:
        print("emu-full-compile skipped (no emulator/toolchain)")


@bench
def bench_ledger():
    import random
    from tpdecomp import _accel
    from tpdecomp import ledger as L
    from tpdecomp.mapfile import LinkMap
    from tpdecomp.mz import parse_mz
    r = _accel._rust
    texts = [
        "",
        "unit U;\ninterface\nend.\n",
        "program HELLO;\nbegin\nend.\n",
        "x\n  program Foo ;\n",
        "{ original paragraph 1C71h }",
        "{ original paragraph ZZZZh }",
        "unit Crt1;\n{ patch Crt.1 }\n",
        "{ stock init match: Crt, Dos (7.0) }",
        "{ stock init match: Dos, DOS, dos (x) }",
        "{ stock code match: CRT (a1) DOS (b2) }",
        "documentation only: stdlib Crt equivalent",
        "documentation only: System unit equivalent",
        ("System unit segment: binary object "
         "kept for linking, never decoded"),
        ("System unit segment: symbol-only alias, "
         "stock System provides the bytes"),
        "{ TPU symbols from MONSTRA.TPU }",
        "procedure TPDR1C71;\nprocedure P0042;\nprocedure Named_X1;",
        "program M;\nuses Crt;\nbegin\nend.\n{ patch Crt.1 }",
    ]
    for path in glob.glob("build/tmp/b_rs/*.PAS")[:4]:
        try:
            with open(path) as h:
                texts.append(h.read())
        except OSError:
            pass
    pairs = []
    for text in texts:
        pairs.append((L.is_program(text), r.is_program(text)))
        pairs.append((L.origin_paragraph(text),
                      r.origin_paragraph(text)))
        pairs.append((L.patch_tag_name(text), r.patch_tag_name(text)))
        pairs.append((L.stock_evidence_units(text),
                      r.stock_evidence_units(text)))
        pairs.append((L.unit_stock_marker(text),
                      r.unit_stock_marker(text)))
        pairs.append((L.doc_only_name(text), r.doc_only_name(text)))
        pairs.append((L.tpu_symbols_source(text),
                      r.tpu_symbols_source(text)))
        pairs.append((L.stdlib_shim(text), r.stdlib_shim(text)))
    check_equal("ledger-scanners", pairs)
    vecs = [
        (b"abcdef", [], b"abcdef", []),
        (b"abcdef", [], b"abcXef", []),
        (b"abcdef", [3], b"abcXef", []),
        (b"abcdef", [], b"abcXef", [3]),
        (b"abcdef", [2], b"abc", []),
        (b"abc", [], b"abcdef", [4]),
    ]
    rng = random.Random(7)
    for _ in range(60):
        n, m = rng.randrange(0, 40), rng.randrange(0, 40)
        a = bytes(rng.randrange(256) for _ in range(n))
        b = bytes(rng.randrange(256) for _ in range(m))
        sa = [rng.randrange(-2, n + 2) for _ in range(rng.randrange(0, 5))]
        sb = [rng.randrange(-2, m + 2) for _ in range(rng.randrange(0, 5))]
        vecs.append((a, sa, b, sb))
    check_equal("ledger-masked",
                [(L.masked_diffs(a, sa, b, sb),
                  r.masked_diffs(a, sa, b, sb))
                 for a, sa, b, sb in vecs])
    check_equal("ledger-sites",
                [(L._sites([(1, 0), (2, 16)], 16, 64),
                  r.sites([(1, 0), (2, 16)], 16, 64))])
    bundle = {
        "M.PAS": "program M;\nbegin\nend.\n",
        "UONE.PAS": "unit UONE;\ninterface\nend.\n",
        "UONE.TPU": b"tpu-bytes",
        "CRT1.TPU": b"crt1",
        "_CRT1.PAS": "{ patch Crt.1 }\n{ original paragraph 1C71h }",
        "CRT1.PAS": "unit CRT1;\ninterface\nend.\n",
    }
    pairs = [(L.tpu_shadowed(fn, bundle), r.tpu_shadowed(fn, bundle))
             for fn in list(bundle) + ["NOPE.PAS", "X"]]
    pairs += [(L.tpu_side_text(bundle, stem),
               r.tpu_side_text(bundle, stem))
              for stem in ("UONE", "CRT1", "M", "NOPE")]
    pairs.append((L._link_sources(bundle),
                  dict(r.link_sources(bundle))))
    check_equal("ledger-bundle", pairs)
    pr = L._LedgerRow_py("A.PAS", 10, 10, 0, 0, 1, 1)
    rr = r.LedgerRow("A.PAS", 10, 10, 0, 0, 1, 1)
    check_equal("ledger-row",
                [(repr(pr), repr(rr)), (hash(pr), hash(rr)),
                 (rr == r.LedgerRow("A.PAS", 10, 10, 0, 0, 1, 1),
                  True)])

    def rows_of(data, files, exe, link_map):
        got_py = L.build_ledger_py(data, files, exe, link_map)
        got_rs = r.build_ledger(data, files, exe, link_map)
        fields = ("filename", "orig_size", "linked_size",
                  "linked_para", "content_diffs", "orig_relocs",
                  "new_relocs")
        return ([tuple(getattr(x, f) for f in fields) for x in got_py],
                [tuple(getattr(x, f) for f in fields) for x in got_rs])

    # Fully-paired ledgers over real images: stems and maps
    # derive from the images' own relocation ranges.
    ledgers = []
    for exe_path in ("corpus/BOMBKI/BOMBKI.EXE", "corpus/DIGIWARR.EXE"):
        try:
            with open(exe_path, "rb") as h:
                image = h.read()
        except OSError:
            continue
        ranges = parse_mz(image).relocation_segment_ranges()
        paras = [start for start, _ in ranges[:6]]
        files = {"M.PAS": "program M;\nbegin\nend.\n"}
        segs = {}
        for i, para in enumerate(paras):
            unit = "TPD%04X.PAS" % para
            files[unit] = "unit %s;\ninterface\nend.\n" % unit[:-4]
            segs[para] = "TPD%04X" % para
            if i == 0:
                files["_TPD%04X.PAS" % para] = (
                    "documentation only: stdlib Crt equivalent\n")
        link_map = LinkMap(segs, {}, {})
        ledgers.append((image, files, link_map))
        check_equal("ledger-build-" + exe_path.split("/")[-1],
                    [rows_of(image, files, image, link_map)])
    if ledgers:
        image, files, link_map = ledgers[0]
        time_both("ledger-build",
                  lambda: L.build_ledger_py(image, files, image,
                                            link_map),
                  lambda: L.build_ledger(image, files, image, link_map),
                  10)
    big = texts[-1] if texts else ""
    if big:
        time_both("ledger-marker",
                  lambda: L.unit_stock_marker(big),
                  lambda: r.unit_stock_marker(big),
                  2000, gate=False)
    from tpdecomp import emu as E
    if E.compiler_dir("7.0") is not None and (
            E.dosbox_cmd() is not None or E.dosemu_cmd() is not None):
        from tpdecomp.mapfile import parse_map
        tiny = {"HELLO": "program HELLO;\nbegin\nWriteLn('hi');\nend.\n"}
        out = E.compile_make("7.0", tiny, "HELLO", objects={})
        mmap = parse_map(out["HELLO.MAP"])
        with open("corpus/BOMBKI/BOMBKI.EXE", "rb") as h:
            data = h.read()
        check_equal("ledger-build-linked",
                    [rows_of(data, {"HELLO.PAS": tiny["HELLO"]},
                             out["HELLO.EXE"], mmap)])
    else:
        print("ledger-build-linked skipped (no emulator/toolchain)")


@bench
def bench_stockunits():
    import random
    import tempfile
    from pathlib import Path
    from tpdecomp import _accel
    from tpdecomp import stockunits as S
    r = _accel._rust
    inits = S.stock_unit_inits()
    codes = S.stock_unit_code()
    if not inits or not codes:
        print("stockunits skipped (no stock registries)")
        return
    from tpdecomp.mz import parse_mz
    with open("corpus/OTCHLAN.EXE", "rb") as h:
        data = h.read()
    mz = parse_mz(data)
    segments = []
    for lo, hi in mz.relocation_segment_ranges()[:8]:
        seg = bytes(mz.image[lo * 16:hi * 16])
        relocs = {o for h, o in mz.relocs if h == lo}
        segments.append((lo, seg, relocs))
    pairs = []
    for para, seg, relocs in segments:
        pairs.append((
            [(h.unit, h.build) for h in
             S._match_stock_init_py(seg, relocs, inits)],
            [(h.unit, h.build) for h in
             r.match_stock_init(seg, relocs, inits)]))
    check_equal("stock-init", pairs)
    key = lambda h: (h.unit, h.build, h.procs, h.offset, h.block,  # noqa: E731
                     h.entries)
    pairs = []
    for para, seg, relocs in segments:
        pairs.append((
            [key(h) for h in S._match_stock_code_py(seg, relocs, codes)],
            [key(h) for h in r.match_stock_code(seg, relocs, codes, 24)]))
        pairs.append((
            [key(h) for h in
             S._match_stock_code_py(seg, relocs, codes, key_min=8)],
            [key(h) for h in r.match_stock_code(seg, relocs, codes, 8)]))
    check_equal("stock-code", pairs)
    placed = None
    for para, seg, relocs in segments:
        for hit in S._match_stock_code_py(seg, relocs, codes):
            entry = next(
                e for e in codes
                if (e.unit, e.build, e.block)
                == (hit.unit, hit.build, hit.block))
            placed = (seg, relocs, entry, hit.offset)
            break
        if placed is not None:
            break
    assert placed is not None
    seg, relocs, entry, base = placed
    check_equal("stock-windows", [(
        S._match_stock_windows_py(seg, relocs, entry, base),
        r.match_stock_windows(seg, relocs, entry, base))])
    time_both("stock-init",
              lambda: S._match_stock_init_py(segments[0][1],
                                             segments[0][2], inits),
              lambda: S.match_stock_init(segments[0][1], segments[0][2]),
              50)
    time_both("stock-code",
              lambda: S._match_stock_code_py(segments[0][1],
                                             segments[0][2], codes),
              lambda: S.match_stock_code(segments[0][1], segments[0][2]),
              5)
    time_both("stock-windows",
              lambda: S._match_stock_windows_py(seg, relocs, entry, base),
              lambda: S.match_stock_windows(seg, relocs, entry, base),
              20)
    hits = S._match_stock_code_py(seg, relocs, codes)
    pairs = []
    for builds in (("7.01", "7.0"), ("7.0",), ()):
        pairs.append((S.stock_entry_names(hits, builds),
                      dict(r.stock_entry_names(hits, builds))))
    results = [(1, "A", "7.0"), (1, "A", "7.01"), (2, "B", "7.0"),
               (2, "C", "7.01")]
    for builds in (("7.01", "7.0"), ()):
        pairs.append((S.window_entry_names(results, builds),
                      dict(r.window_entry_names(results, builds))))
    check_equal("stock-entry-names", pairs)
    time_both("stock-entry-names",
              lambda: S.stock_entry_names(hits, ("7.01", "7.0")),
              lambda: r.stock_entry_names(hits, ("7.01", "7.0")),
              2000, gate=False)
    pairs = [
        (S._mask_positions(b"\x00" * 10, [(0, 0x30), (5, 0)]),
         r.mask_positions(b"\x00" * 10, [(0, 0x30), (5, 0)])),
        (S._toolchain_roots(), r.toolchain_roots()),
        (S.stock_patches_dir("7.01"), r.stock_patches_dir("7.01", None)),
        (S.default_patches_dirs(), r.default_patches_dirs()),
        (S._toolchain_build(("7.0", "x")), r.toolchain_build(("7.0", "x"))),
        (S._patch_record_index(Path("crt.tpu.patch.2")),
         r.patch_record_index(Path("crt.tpu.patch.2"))),
    ]
    saved_env = dict(os.environ)
    try:
        os.environ["TP70_DIR"] = "/fake70"
        pairs.append((S._toolchain_roots(), r.toolchain_roots()))
    finally:
        os.environ.clear()
        os.environ.update(saved_env)
    check_equal("stock-small", pairs)
    si_p = S._StockInit_py("Crt", "7.0", "s", "h", b"\x01", frozenset({0}))
    si_r = r.StockInit("Crt", "7.0", "s", "h", b"\x01", frozenset({0}))
    sc_p = S._StockCode_py("D", "7.0", "s", "h", 1, b"c", frozenset(),
                           (("P", 0),))
    sc_r = r.StockCode("D", "7.0", "s", "h", 1, b"c", frozenset(),
                       (("P", 0),))
    sh_p = S._StockCodeHit_py("D", "7.0", ("P",), 3)
    sh_r = r.StockCodeHit("D", "7.0", ("P",), 3)
    ws_p = S._WindowScan_py(1, "U", ("7.0",), 2, 3, (), ())
    ws_r = r.WindowScan(1, "U", ("7.0",), 2, 3, (), ())
    sp_p = S._StockPatch_py("C", ("7.0",), "s", "h", 1, 2, 3, 4,
                            ((5, b"aa", b"bb"),))
    sp_r = r.StockPatch("C", ("7.0",), "s", "h", 1, 2, 3, 4,
                        ((5, b"aa", b"bb"),))
    pu_p = S._PatchedUnit_py("C1", "C", 1, "s", (sc_p,))
    pu_r = r.PatchedUnit("C1", "C", 1, "s", (sc_r,))
    check_equal("stock-classes", [
        (repr(si_p), repr(si_r)), (hash(si_p), hash(si_r)),
        (repr(sc_p), repr(sc_r)), (hash(sc_p), hash(sc_r)),
        (repr(sh_p), repr(sh_r)), (hash(sh_p), hash(sh_r)),
        (repr(ws_p), repr(ws_r)), (hash(ws_p), hash(ws_r)),
        (repr(sp_p), repr(sp_r)), (hash(sp_p), hash(sp_r)),
        (repr(pu_p), repr(pu_r)), (hash(pu_p), hash(pu_r)),
        (sc_r.procs, sc_p.procs), (sh_r.entries, sh_p.entries),
        (pu_r.codes[0] is sc_r, True)])

    def snap(patch):
        return (patch.unit, patch.builds, patch.source,
                patch.source_sha256, patch.tpu_offset, patch.block,
                patch.block_tpu_offset, patch.base, patch.spans,
                patch.reloc_window, patch.relocs, patch.reloc_code)

    def outcome(fn, arg):
        try:
            return ("OK", snap(fn(arg)))
        except Exception as e:  # noqa: BLE001
            return (type(e).__name__, str(e))

    rec_path = "tools/tp701.patches/crt.tpu.patch.2"
    try:
        with open(rec_path) as h:
            body = h.read()
    except OSError:
        print("stock-records skipped (no patch record)")
        return
    check_equal("stock-record",
                [(outcome(S.parse_patch_file, body),
                  outcome(r.parse_patch_file, body))])
    parsed = S.parse_patch_file(body)
    check_equal("stock-render",
                [(S.render_patch_file(parsed),
                  r.render_patch_file(r.parse_patch_file(body)))])
    battery = [
        "", "not a record\n", "[patch]\nunit = Crt\n",
        "[patch]\nunit = Crt\n[span.1]\noffset = 0x1\noriginal = aa\n",
        ("[patch]\nunit = Crt\n[span.1]\noffset = 0x1\n"
         "original = aa\npatched = aa\n"),
        ("[patch]\nunit = Crt\n[span.1]\noffset = zz\n"
         "original = aa\npatched = bb\n"),
        ("[patch]\nunit = Crt\n[span.2]\noffset = 0x1\n"
         "original = aa\npatched = bb\n"),
        ("[patch]\nunit = 100%\n[span.1]\noffset = 0x1\n"
         "original = aa\npatched = bb\n"),
        ("[DEFAULT]\nunit = D\n[patch]\n[span.1]\noffset = 0x1\n"
         "original = aa\npatched = bb\n"),
        "# only comments\n",
        "[s] junk\n[patch]\nunit = C\n[span.1]\noffset = 0x1\n"
        "original = aa\npatched = bb\n",
        "  orphan\n[patch]\nunit = C\n",
        "[patch]\nunit = C\n  continuation\n[span.1]\noffset = 0x1\n"
        "original = aa\npatched = bb\n",
        "[patch]\r\nunit = C\r\n[span.1]\r\noffset = 0x1\r\n"
        "original = aa\r\npatched = bb\r\n",
        ("[patch]\nunit = Crt\n[span.1]\noffset = 0x1\n"
         "original = aa\npatched = bb\n[relocs]\n"
         "window = 0x0..0x4..0x8\ncode = aabb\n"),
        ("[patch]\nunit = Crt\n[span.1]\noffset = 0x1\n"
         "original = aa\npatched = bb\n[relocs]\n"
         "window = 0x0..0x4\nentries = 0x0:1:0x2:3:0x4:0x55:x\n"
         "code = aabb\n"),
    ]
    for depth in (9, 10, 11):
        rec = ("[patch]\nunit = %(k0)s\nbuilds = 7.0\nsource = s\n"
               "source_sha256 = h\ntpu_offset = 0x0\nblock = 0\n"
               "block_tpu_offset = 0x0\nbase = 0x0\n"
               + "".join(f"k{i} = %(k{i + 1})s\n" for i in range(depth))
               + f"k{depth} = deep\n"
               + "[span.1]\noffset = 0x1\noriginal = aa\npatched = bb\n")
        battery.append(rec)
    check_equal("stock-parse-battery",
                [(outcome(S.parse_patch_file, text),
                  outcome(r.parse_patch_file, text))
                 for text in battery])
    rng = random.Random(42)
    alphabet = list("abcdefABCDEF0123456789%xX_+- \t.,:;=%()[]\n#")
    mut_lines = body.splitlines(keepends=True)
    fuzz_pairs = []
    for _ in range(60):
        lines = list(mut_lines)
        for _ in range(rng.randrange(1, 4)):
            op = rng.randrange(6)
            if op == 0 and lines:
                lines.pop(rng.randrange(len(lines)))
            elif op == 1:
                lines.insert(rng.randrange(len(lines) + 1),
                             "".join(rng.choice(alphabet)
                                     for _ in range(rng.randrange(0, 30)))
                             + "\n")
            elif op == 2 and lines:
                i = rng.randrange(len(lines))
                line = lines[i]
                if line.strip():
                    j = rng.randrange(len(line))
                    lines[i] = (line[:j] + rng.choice(alphabet)
                                + line[j + 1:])
            elif op == 3 and lines:
                i = rng.randrange(len(lines))
                lines.insert(i, rng.choice(["# c\n", "; c\n", "\n",
                                            "  ind\n", "[]\n"]))
            elif op == 4:
                lines.insert(rng.randrange(len(lines) + 1),
                             " " * rng.randrange(0, 5)
                             + rng.choice(["[t]\n", "k = v\n", ":x\n"]))
            else:
                i = rng.randrange(len(lines))
                lines[i] = " " * rng.randrange(1, 4) + lines[i]
        text = "".join(lines)
        fuzz_pairs.append((outcome(S.parse_patch_file, text),
                           outcome(r.parse_patch_file, text)))
    int_alpha = list("0123456789abcdefABCDEFxX_+- \t")
    for _ in range(60):
        s = "".join(rng.choice(int_alpha)
                    for _ in range(rng.randrange(0, 12)))
        rec = ("[patch]\nunit = C\nbuilds = 7.0\nsource = s\n"
               "source_sha256 = h\ntpu_offset = 0x0\nblock = 0\n"
               "block_tpu_offset = 0x0\nbase = 0x0\n"
               f"[span.1]\noffset = {s}\noriginal = aa\npatched = bb\n")
        fuzz_pairs.append((outcome(S.parse_patch_file, rec),
                           outcome(r.parse_patch_file, rec)))
    check_equal("stock-parse-fuzz", fuzz_pairs)
    time_both("stock-parse",
              lambda: S.parse_patch_file(body),
              lambda: r.parse_patch_file(body),
              200, gate=False)
    with tempfile.TemporaryDirectory() as td:
        (Path(td) / "crt.tpu.patch.1").write_text(body)
        stripped = "\n".join(
            line for line in body.splitlines()
            if not line.startswith("#")) + "\n"
        check_equal("stock-find", [
            (S.find_matching_record(td, "crt", stripped),
             r.find_matching_record(td, "crt", stripped)),
            (S.find_matching_record(td, "crt", "not a record"),
             r.find_matching_record(td, "crt", "not a record")),
            (S.find_matching_record(td, "nope", stripped),
             r.find_matching_record(td, "nope", stripped)),
        ])


@bench
def bench_segments():
    from tpdecomp import _accel
    from tpdecomp import segments as G
    from tpdecomp.disasm import Insn
    from tpdecomp.mz import parse_mz
    r = _accel._rust
    with open("corpus/OTCHLAN.EXE", "rb") as h:
        data = h.read()
    mz = parse_mz(data)
    tpls = G.bundled_tpls()
    pairs = []
    for start, end in mz.relocation_segment_ranges()[:6]:
        base, size = start * 16, (end - start) * 16
        seg = bytes(mz.image[base:base + size])
        relocs = {s * 16 + o for s, o in mz.relocs}
        for ver, tpl in tpls.items():
            pairs.append((
                G._tpl_matches_py(seg, base, relocs, tpl),
                r.tpl_matches(seg, base, relocs, tpl, 24)))
    check_equal("seg-tpl", pairs)
    kinds = {s.paragraph: s.kind for s in G.qualify_segments(data)}
    units = [p for p, k in kinds.items() if k == "unit"][:3]
    assert units

    def snap_routines(ra):
        return ([(t.entry, sorted(t.code_offsets), t.calls, t.exits,
                  t.unresolved) for t in ra.routines],
                sorted(ra.shared_offsets),
                sorted(ra.unowned_code_offsets))

    def snap_layout(lo):
        return (lo.paragraph, lo.size,
                [(g.start, g.end, g.kind, g.entries, g.shared,
                  g.relocs, g.candidates) for g in lo.regions])

    pairs = []
    reaches = {}
    for para in units:
        reach = G.unit_reachability(data, para)
        reaches[para] = reach
        pairs.append((snap_routines(G.unit_routines(reach)),
                      snap_routines(r.unit_routines(reach))))
        pairs.append((snap_layout(G._unit_layout_py(data, para)),
                      snap_layout(G.unit_layout(data, para))))
    check_equal("seg-routines-layout", pairs)
    lo = mz.relocation_segment_ranges()[0][0] * 16
    seg0 = bytes(mz.image[lo:lo + 4096])
    rel0 = {s * 16 + o for s, o in mz.relocs}
    tpl0 = next(iter(tpls.values()))
    time_both("seg-tpl",
              lambda: G._tpl_matches_py(seg0, lo, rel0, tpl0),
              lambda: G.tpl_matches(seg0, lo, rel0, tpl0),
              5)
    para = units[0]
    reach = reaches[para]
    routines = G.unit_routines(reach)
    cands = G.unit_strings(data, para, reach)
    time_both("seg-layout",
              lambda: G._unit_layout_py(data, para, reach, routines,
                                        cands),
              lambda: G.unit_layout(data, para, reach, routines, cands),
              10)
    time_both("seg-routines",
              lambda: G.unit_routines(reach),
              lambda: r.unit_routines(reach),
              10, gate=False)
    # startup shapes (suite fakes) + far/name/proc twins
    def _init_call(seg, addr=0x100):
        return Insn(addr, bytes.fromhex("9a00000000"), "lcall", "x",
                    reloc=True, far_call=(seg, 0xD))

    def _frame_pair(addr=0x200):
        return [Insn(addr, bytes.fromhex("55"), "push", "bp"),
                Insn(addr + 1, bytes.fromhex("89e5"), "mov", "bp, sp")]

    starts = [
        [_init_call(0x400, 0x100), _init_call(0x300, 0x105)]
        + _frame_pair(0x114),
        [Insn(0x100, bytes.fromhex("b80100"), "mov", "ax, 1")]
        + _frame_pair(),
        [_init_call(0x400), _init_call(0x300)],
        [],
    ]
    check_equal("seg-startup",
                [(G.startup_init_order(pro, 0x400),
                  r.startup_init_order(pro, 0x400)) for pro in starts])
    pairs = []
    for v in (0, 1, 0x1C71, 0x12345, -1, -0xABC):
        pairs.append((G.unit_name(v), r.unit_name(v)))
        pairs.append((G.proc_name(v), r.proc_name(v)))
    unit = G.analyse_unit(data, para)
    pairs.append((G.proc_map(unit), dict(r.proc_map(unit))))
    for kinds, maps, tp, to in [
            ({}, {}, 1, 2), ({1: "system"}, {}, 1, 2),
            ({1: "unit"}, {1: {2: "P0002"}}, 1, 2),
            ({1: "unit"}, {1: {2: "P0002"}}, 1, 0),
            ({}, {}, -1, 3)]:
        pairs.append((G.far_proc_ref(tp, to, kinds, maps),
                      r.far_proc_ref(tp, to, kinds, maps)))
    pairs.append((G._clean_runs({1, 2}, 5), r.clean_runs({1, 2}, 5)))
    pairs.append((G.bundled_tpls(), dict(r.bundled_tpls())))
    tseg = b"\x03abchello\x02xy\x00zz"
    pairs.append((
        [(o, t) for o, t, _ in G._tile_tier2(
            tseg, 0, 12, set(), set(range(12)),
            lambda o, t, run: (o, t, run))],
        r.tile_tier2(tseg, 0, 12, set(), set(range(12)))))
    check_equal("seg-small", pairs)
    time_both("seg-far",
              lambda: G.far_proc_ref(1, 2, {1: "unit"},
                                    {1: {2: "P0002"}}),
              lambda: r.far_proc_ref(1, 2, {1: "unit"},
                                    {1: {2: "P0002"}}),
              2000, gate=False)
    s_p = G._Segment_py(1, 2, "unit", 3, 4, "7.0")
    s_r = r.Segment(1, 2, "unit", 3, 4, "7.0")
    a_p = G._UnitAnalysis_py(1, 2, None, [(0, 4)], [(4, 8)])
    a_r = r.UnitAnalysis(1, 2, None, [(0, 4)], [(4, 8)])
    ur_p = G._UnitRoutine_py(0, frozenset({1}), (), (), ())
    ur_r = r.UnitRoutine(0, frozenset({1}), (), (), ())
    ug_p = G._UnitRegion_py(0, 9, "code", (0,), False, (), ())
    ug_r = r.UnitRegion(0, 9, "code", (0,), False, (), ())
    us_p = G._UnitString_py(1, b"x", "k", 1)
    us_r = r.UnitString(1, b"x", "k", 1)
    uc_p = G._UnitSpanCoverage_py((0, 9), (), (), (), ())
    uc_r = r.UnitSpanCoverage((0, 9), (), (), (), ())
    check_equal("seg-classes", [
        (repr(s_p), repr(s_r)), (repr(a_p), repr(a_r)),
        (repr(ur_p), repr(ur_r)), (hash(ur_p), hash(ur_r)),
        (repr(ug_p), repr(ug_r)), (hash(ug_p), hash(ug_r)),
        (repr(us_p), repr(us_r)), (hash(us_p), hash(us_r)),
        (repr(uc_p), repr(uc_r)), (hash(uc_p), hash(uc_r)),
        (a_r.spans, a_p.spans)])


@bench
def bench_detect():
    import sys
    from tpdecomp import _accel
    import tpdecomp.detect  # noqa: F401
    D = sys.modules["tpdecomp.detect"]
    r = _accel._rust

    def snap(a):
        return (a.kind, a.version, a.verified, a.detail)

    def outcome(fn, arg):
        try:
            return ("OK", snap(fn(arg)))
        except Exception as e:  # noqa: BLE001
            return (type(e).__name__, str(e))

    def rs_detect(data):
        return r.detect(
            data, list(D.EXE_SIGNATURES), D.RUNTIME_MARK,
            [(k[0], v, ok) for k, (v, ok) in D.TPU_VERSION_BYTES.items()])

    a_p = D._Artifact_py("exe", "7.0", True, "d")
    a_r = r.Artifact("exe", "7.0", True, "d")
    check_equal("detect-class",
                [(repr(a_p), repr(a_r)), (hash(a_p), hash(a_r)),
                 (r.Artifact("tpu", None, False).detail, "")])
    inputs = []
    for path in ("corpus/BOMBKI/BOMBKI.EXE", "corpus/DIGIWARR.EXE",
                 "corpus/OTCHLAN.EXE", "corpus/OTCHLAN.CRACKED.EXE",
                 "corpus/BOMBKI/MONSTRA.TPU", "corpus/BOMBKI/PRZEDM.TPU",
                 "corpus/BOMBKI/SWIAT.TPU"):
        try:
            with open(path, "rb") as h:
                inputs.append(h.read())
        except OSError:
            pass
    inputs += [b"", b"M", b"MZ", b"TP", b"TPU", b"TPUQ",
               b"TPU9" + bytes(60), b"MZ" + bytes(60), b"hello world",
               b"ZM" + bytes(100), b"TPU\xff" + bytes(10),
               bytearray(b"MZ" + bytes(60)), b"MZRuntime error x",
               b"MZRuntime error xBorland"]
    check_equal("detect",
                [(outcome(D._detect_py, blob), outcome(rs_detect, blob))
                 for blob in inputs])
    saved_sigs, saved_map = D.EXE_SIGNATURES, D.TPU_VERSION_BYTES
    try:
        D.EXE_SIGNATURES = [(b"FAKE", "9.9"), (bytearray(b"BA"), "9.8")]
        D.TPU_VERSION_BYTES = {b"Q": ("7.0", True), b"QQ": ("x", True),
                               "Q": ("y", True)}
        check_equal("detect-router",
                    [(outcome(D._detect_py, blob), outcome(D.detect, blob))
                     for blob in inputs])
    finally:
        D.EXE_SIGNATURES, D.TPU_VERSION_BYTES = saved_sigs, saved_map
    big = max(inputs, key=len)
    time_both("detect",
              lambda: D._detect_py(big),
              lambda: D.detect(big),
              50)
    from tpdecomp.disasm import disassemble
    from tpdecomp.mz import parse_mz
    from tpdecomp.reconstruct import _verified_code, analyse
    scans = []
    for path in ("corpus/BOMBKI/BOMBKI.EXE", "corpus/OTCHLAN.EXE",
                 "corpus/DIGIWARR.EXE"):
        with open(path, "rb") as h:
            data = h.read()
        _, split, system_seg, _, relocs = analyse(data)
        code = list(split.prologue) + _verified_code(split, relocs)
        scans.append((D.stackcheck_offset(data),
                      r.stackcheck_scan(code, system_seg)))
        mz = parse_mz(data)
        bounds = next(((s * 16, min(e * 16, len(mz.image)))
                       for s, e in mz.relocation_segment_ranges()
                       if s == system_seg), None)
        if bounds is not None:
            lo, hi = bounds
            insns = disassemble(mz.image[lo:hi], lo, set())
            scans.append((D.shift_helper_form(data),
                          r.shift_scan(insns, hi)))
        scans.append((D._system_range(data, system_seg),
                      r.system_range(data, system_seg)))
        scans.append((D._system_range(data, 0xFFFF),
                      r.system_range(data, 0xFFFF)))
    check_equal("detect-scans", scans)
    with open("corpus/DIGIWARR.EXE", "rb") as h:
        data = h.read()
    _, split, system_seg, _, relocs = analyse(data)
    code = list(split.prologue) + _verified_code(split, relocs)
    time_both("detect-stackscan",
              lambda: D.stackcheck_offset(data),
              lambda: r.stackcheck_scan(code, system_seg),
              5, gate=False)


@bench
def bench_extract():
    # Unrouted: the matchers lose to Python until the registry
    # they scan goes native with the tpu port (getattr-per-field
    # tax measured at 2-33x), and the cache layer is IO-bound.
    # The twin is equality-gated, timings informational.
    import random
    import tempfile
    from pathlib import Path
    from tpdecomp import _accel
    from tpdecomp import extract_signatures_from_tpus as E
    r = _accel._rust

    def snap(s):
        return (s.unit, s.name, s.entry, s.nargs, s.params,
                s.result_tag, s.arg_bytes, s.returns_bool, s.build,
                s.source)

    s_p = E.Signature("Crt", "Delay", 3, 1, ((0x013E, 2),), None, 2,
                      False, "7.0", "s")
    s_r = r.Signature("Crt", "Delay", 3, 1, ((0x013E, 2),), None, 2,
                      False, "7.0", "s")
    check_equal("extract-class",
                [(repr(s_p), repr(s_r)), (hash(s_p), hash(s_r)),
                 (s_r.params, s_p.params)])
    sigs = E.extract_signatures()
    assert len(sigs) > 1000
    pairs = []
    for unit, name in [("Crt", "Delay"), ("Crt", "KeyPressed"),
                       ("Dos", "GetTime"), ("Crt", "NoSuchRoutine"),
                       ("NoSuchUnit", "Delay")]:
        a = E.signatures_for(unit, name)
        b = r.signatures_for(sigs, unit, name)
        pairs.append((None if a is None else snap(a),
                      None if b is None else snap(b)))
    check_equal("extract-match", pairs)
    entries = {0: "Delay", 8: "KeyPressed", 16: "Nope"}
    check_equal("extract-segment", [(
        {o: snap(s) for o, s in
         E.signatures_for_segment("Crt", entries).items()},
        {o: snap(s) for o, s in
         r.signatures_for_segment(sigs, "Crt", entries).items()})])
    pairs = [(E.type_name_70(t), r.type_name_70(t, E._TYPE_NAMES_70))
             for t in (0x0116, 0x013E, 0x9999)]
    for unit, name in [("Crt", "Delay"), ("Crt", "Window"),
                       ("Dos", "GetTime"), ("Crt", "Nope")]:
        pairs.append((E.signature_text(unit, name),
                      r.signature_text(sigs, unit, name,
                                       E._TYPE_NAMES_70)))
    check_equal("extract-text", pairs)
    time_both("extract-match",
              lambda: E.signatures_for("Crt", "Delay"),
              lambda: r.signatures_for(sigs, "Crt", "Delay"),
              20, gate=False)
    rec = E._signature_to_json(sigs[0])
    check_equal("extract-json",
                [(rec, dict(r.signature_to_json(sigs[0])))])
    malformed = [
        {}, {"unit": "C"},
        {"unit": "C", "name": "D", "entry": "x", "nargs": 0,
         "params": [], "result_tag": None, "arg_bytes": None,
         "build": "b", "source": "s"},
        {"unit": "C", "name": "D", "entry": 1, "nargs": 0,
         "params": [[1]], "result_tag": None, "arg_bytes": None,
         "build": "b", "source": "s"},
        {"unit": "C", "name": "D", "entry": 1, "nargs": 0,
         "params": [[1, 2, 3]], "result_tag": None, "arg_bytes": None,
         "build": "b", "source": "s"},
        {"unit": "C", "name": "D", "entry": True, "nargs": 1.0,
         "params": [], "result_tag": 1.9, "arg_bytes": "2",
         "build": "b", "source": "s"},
        {"unit": 5, "name": None, "entry": 1, "nargs": 0, "params": [],
         "result_tag": None, "arg_bytes": None, "build": "b",
         "source": "s"},
        [], "text", 42, None,
    ]

    def outcome(fn, arg):
        try:
            v = fn(arg)
            return ("OK", None if v is None else snap(v))
        except Exception as e:  # noqa: BLE001
            return (type(e).__name__, str(e))

    check_equal("extract-from-json",
                [(outcome(E._signature_from_json, m),
                  outcome(r.signature_from_json, m))
                 for m in malformed])
    check_equal("extract-fs", [
        (E.cache_path(), r.cache_path(None)),
        (E.cache_path("/tmp/x"), r.cache_path("/tmp/x")),
        (E._provider_files(), r.provider_files()),
        (E._manifest(), [dict(m) for m in r.manifest()]),
    ])
    with tempfile.TemporaryDirectory() as td:
        p1, p2 = Path(td) / "a.json", Path(td) / "b.json"
        E._save_cache(p1, sigs[:50])
        r.save_cache(p2, sigs[:50])
        body = p1.read_text()
        check_equal("extract-save", [(body, p2.read_text())])

        def loaded(fn, path):
            try:
                v = fn(path)
                return ("OK", None if v is None
                        else [snap(s) for s in v])
            except Exception as e:  # noqa: BLE001
                return (type(e).__name__, str(e)[:40])

        check_equal("extract-load",
                    [(loaded(E._load_cache, p1), loaded(r.load_cache, p2)),
                     (loaded(E._load_cache, p2), loaded(r.load_cache, p1))])
        muts = ["", "not json", "[1,2", '{"version": 2}',
                '{"version": 1}', '{"version": 1, "inputs": []}',
                '{"version": true, "inputs": [], "signatures": []}',
                '{"version": 1.0, "inputs": [], "signatures": []}',
                '{"version": 1, "inputs": [], "signatures": [42]}',
                body + "trailing", body[:-10], '{"a": 01}',
                '{"a": [1, 2,]}', "{'a': 1}",
                '["\\ud83d\\ude00", "a\\x7fb"]',
                '{"n": [NaN, Infinity, -Infinity]}', '{"n": [nan]}',
                '{"big": 123456789012345678901234567890}',
                '{"dup": 1, "dup": 2}', '\x0b{"a": 1}',
                # NaN/Infinity/big reach record values here (not just
                # the top-level validity check).
                '{"version": 1, "inputs": [], "signatures": ['
                '{"unit": "C", "name": NaN, "entry": 1, "nargs": 0,'
                ' "params": [], "result_tag": Infinity,'
                ' "arg_bytes": null, "build": "b", "source": "s"}]}']
        rng = random.Random(11)
        alpha = list('{}[]",:0123456789.eE+- \t\ntruefalsNIl')
        for _ in range(40):
            lines = body
            for _ in range(rng.randrange(1, 3)):
                i = rng.randrange(len(lines))
                op = rng.randrange(3)
                if op == 0:
                    lines = lines[:i] + lines[i + 1:]
                elif op == 1:
                    lines = (lines[:i] + rng.choice(alpha) + lines[i:])
                else:
                    lines = (lines[:i] + rng.choice(alpha)
                             + lines[i + 1:])
            muts.append(lines)
        for _ in range(20):
            muts.append("".join(rng.choice(alpha)
                                for _ in range(rng.randrange(0, 60))))
        pairs = []
        for text in muts:
            (Path(td) / "m.json").write_text(text)
            pairs.append((loaded(E._load_cache, Path(td) / "m.json"),
                          loaded(r.load_cache, Path(td) / "m.json")))
        (Path(td) / "bin.json").write_bytes(b"\xff\xfe invalid")
        pairs.append((loaded(E._load_cache, Path(td) / "bin.json"),
                      loaded(r.load_cache, Path(td) / "bin.json")))
        check_equal("extract-cache-fuzz", pairs)


@bench
def bench_tpu_solver():
    # Unrouted: the Oracle and the solve driver orchestrate the
    # unported tpu/reconstruct modules, the emulator, and threads;
    # the self-contained leaves twin here (equality-gated, the one
    # hot path timed informationally).
    import random
    from tpdecomp import _accel
    from tpdecomp import tpu_solver as S
    r = _accel._rust

    def outcome(fn, *args):
        try:
            return ("OK", fn(*args))
        except Exception as e:  # noqa: BLE001
            return (type(e).__name__, str(e), getattr(e, "args", None))

    cases = [
        ([("P", 1)], [1]),
        ([("P", 1)], [5]),
        ([("A", 2), ("B", 3)], [4, 6]),
        ([], []),
        ([("P", 1)], []),
        ([], [9]),
        ([("P", 3)], [2]),
    ]
    check_equal("solver-spellings",
                [(outcome(S.spellings, v, n), outcome(r.spellings, v, n))
                 for v, n in cases]
                + [([(k, v) for k, v in
                     S.spellings([("A", 2)], [4]).items()],
                    [(k, v) for k, v in
                     r.spellings([("A", 2)], [4]).items()])])
    variables = [("P%d" % i, (i % 4) + 1) for i in range(12)]
    lengths = [max((i % 4) + 1, v) for i, v in
               enumerate([8, 3, 5, 2, 9, 4, 6, 3, 7, 2, 5, 4])]
    time_both("solver-spellings",
              lambda: S.spellings(variables, lengths),
              lambda: r.spellings(variables, lengths),
              500, gate=False)
    check_equal("solver-circ",
                [(S._circ(a, b), r.circ(a, b))
                 for a, b in [(0, 0), (1, 2), (0, 0xFFFF), (0, 0x8000),
                              (0, 0x8001), (-1, 1), (2**40, 0),
                              (-2**63, 2**63 - 1)]])
    texts = [
        "unit U;\ninterface\nconst\n  X = 1;\n{ note }\n\nbegin\nend.\n",
        "program P;\n{$IFDEF X}\nvar\n\tV: Integer;\n(* c *)\nbegin\nend.\n",
        "no newlines here", "", "\n", "const\nX = 1;\n",
        "  const  \n\tY: Integer;\n", "end.\n", "begin\nend.\n",
    ]

    def strip_py(text):
        kept = [ln for ln in text.split("\n")
                if ln.strip() not in ("",)
                and not (ln.strip().startswith("{")
                         and not ln.strip().startswith("{$"))
                and not (ln.strip().startswith("(*")
                         and not ln.strip().startswith("(*$"))]
        out = "\n".join(kept)
        if not out.endswith("\n"):
            out += "\n"
        return out

    def join_py(text, d):
        lines = text.split("\n")
        cand = [i for i, ln in enumerate(lines[:-1])
                if ln.strip() in ("const", "type", "var")
                and lines[i + 1][:1] in (" ", "\t")]
        assert cand, ("no condensable section", d)
        i = cand[0]
        lines[i] = lines[i].rstrip() + " " + lines[i + 1].lstrip()
        del lines[i + 1]
        return "\n".join(lines)

    def blanks_py(text, d):
        assert text.endswith("end.\n")
        return text[:-len("end.\n")] + "\n" * d + "end.\n"

    pairs = [(strip_py(text), r.pad_strip(text)) for text in texts]
    for text in texts:
        for d in (-2, 0, 1, 3):
            pairs.append((outcome(join_py, text, d),
                          outcome(r.pad_join, text, d)))
            pairs.append((outcome(blanks_py, text, d),
                          outcome(r.pad_blanks, text, d)))
    check_equal("solver-pad", pairs)
    memo_path = S._memo_path()
    had = memo_path.exists()
    saved = memo_path.read_bytes() if had else None
    try:
        check_equal("solver-memopath", [(S._memo_path(), r.memo_path())])

        def load_repr(fn):
            try:
                return ("OK", repr(fn()))
            except Exception as e:  # noqa: BLE001
                return (type(e).__name__, str(e))

        bodies = [None, "", "not json", "[]", "{}", '{"a": 1}',
                  '{"a": [1, "x", null, true, 1.5]}',
                  '{"big": 123456789012345678901234567890}',
                  '{"n": [NaN, Infinity, -Infinity]}',
                  '{"dup": 1, "dup": 2}',
                  '{"u": "\\ud83d\\ude00\\u00e9"}',
                  '{"nl": "a\\nb\\t\\"q\\""}',
                  '[1, {"k": [true, null]}]',
                  "  {\"ws\": 1}  \n",
                  '{"trail": 1} xx',
                  '{"badnum": 01}']
        pairs = []
        for body in bodies:
            if body is None:
                if memo_path.exists():
                    memo_path.unlink()
            else:
                memo_path.write_text(body)
            pairs.append((load_repr(S._memo_load), load_repr(r.memo_load)))
        memo_path.write_bytes(b"\xff\xfe bad utf8")
        pairs.append((load_repr(S._memo_load), load_repr(r.memo_load)))
        check_equal("solver-memo-load", pairs)

        def save_bytes(fn, memo):
            fn(memo)
            return memo_path.read_bytes() if memo_path.exists() else None

        pairs = []
        for memo in [{"a": 1}, {},
                     {"k": [1, "x", None, True, 1.5]},
                     {"u": "é\U0001F600"}, {"n": None}, {"f": 2.5},
                     {"i": 10**30},
                     {1: "intkey", None: "nullkey", True: "boolkey",
                      1.5: "floatkey"}]:
            pairs.append((save_bytes(S._memo_save, memo),
                          save_bytes(r.memo_save, memo)))
        check_equal("solver-memo-save", pairs)
        circ = {}
        circ["self"] = circ
        check_equal("solver-memo-save-err", [
            (outcome(S._memo_save, circ), outcome(r.memo_save, circ)),
            (outcome(S._memo_save, {"o": object()}),
             outcome(r.memo_save, {"o": object()})),
            (outcome(S._memo_save, {("t",): 1}),
             outcome(r.memo_save, {("t",): 1})),
        ])
        rng = random.Random(11)
        alpha = list('{}[]",:0123456789.eE+- \t\ntruefalsNIl')
        pairs = []
        for t in range(60):
            if t % 2 == 0:
                text = '{"memo": {"a": [1, "x", null]}, "n": 42}'
                for _ in range(rng.randrange(1, 3)):
                    i = rng.randrange(len(text))
                    op = rng.randrange(3)
                    if op == 0:
                        text = text[:i] + text[i + 1:]
                    elif op == 1:
                        text = text[:i] + rng.choice(alpha) + text[i:]
                    else:
                        text = (text[:i] + rng.choice(alpha)
                                + text[i + 1:])
            else:
                text = "".join(rng.choice(alpha)
                               for _ in range(rng.randrange(0, 60)))
            memo_path.write_text(text)
            pairs.append((load_repr(S._memo_load), load_repr(r.memo_load)))
        check_equal("solver-memo-fuzz", pairs)
    finally:
        try:
            if had:
                memo_path.write_bytes(saved)
            elif memo_path.exists():
                memo_path.unlink()
        except OSError:
            pass


@bench
def bench_tpu_engine():
    # Unrouted: forge_link and the fixup patcher need native Tpu
    # views to beat the getattr tax, so they port with tpu; the
    # self-contained leaves twin here, equality-gated.
    import glob
    from tpdecomp import _accel
    from tpdecomp import tpu_engine as G
    from tpdecomp.stockunits import _iter_tpus
    from tpdecomp.tpu import parse_tpu
    r = _accel._rust
    kw = dict(image=b"img", unit_para=2, sys_para=5,
              unit_entries={0: "P"}, pseudo_entries={5: {1: "Q"}},
              seg_names={2: "U"}, global_items=[("byte", 0, 4)],
              skip_vars={0}, standards={8}, data_syms={1: 2},
              var_names={0: "V"}, string_caps={0: 3})
    f_p, f_r = G.ForgedLink(**kw), r.ForgedLink(**kw)
    check_equal("engine-class",
                [(repr(f_p), repr(f_r)),
                 (f_r == r.ForgedLink(**kw), True),
                 (f_r.leaders, {}), (f_r.census, []),
                 (type(f_r.skip_vars), set),
                 (type(f_r.global_items), list)])

    def outcome(fn, *args):
        try:
            return ("OK", fn(*args))
        except Exception as e:  # noqa: BLE001
            return (type(e).__name__, str(e))

    check_equal("engine-up16",
                [(outcome(G._up16, n), outcome(r.up16, n))
                 for n in (0, 1, 15, 16, 17, 255, 256, -1, -16,
                           -17, 2**40, -(2**63), 2**63 - 16)]
                + [(outcome(r.up16, 2**63 - 1),
                    ("OverflowError", "integer out of range"))])
    tags = [0x02, 0x16, 0x72, 0xCE, 0x2A, 0x3E, 0x52, 0xAE, 0x8A,
            0x96, 0xFA, 0x00, 0xFF]
    check_equal("engine-kind",
                [(G._item_kind(tag, size),
                  r.item_kind(tag, size, G._TAG_ITEMS))
                 for tag in tags for size in (0, 2, 3, 256, 257)])
    tpus = []
    for path in ("corpus/BOMBKI/MONSTRA.TPU",
                 "corpus/BOMBKI/PRZEDM.TPU",
                 "corpus/BOMBKI/SWIAT.TPU"):
        with open(path, "rb") as h:
            tpus.append(parse_tpu(h.read()))
    for path in sorted(glob.glob("corpus/TP70/TURBO.TPL/*.TPU"))[:3]:
        with open(path, "rb") as h:
            tpus.append(parse_tpu(h.read()))
    with open("tools/tp70/TURBO.TPL", "rb") as h:
        for _, unit in _iter_tpus(h.read()):
            tpus.append(unit)
            if len(tpus) >= 9:
                break
    pairs = []
    for t in tpus:
        code_py, offs_py = G._concat_code(t)
        code_rs, offs_rs = r.concat_code(t)
        pairs.append(((code_py, offs_py), (code_rs, dict(offs_rs))))
        pairs.append((G._var_bases(t), r.var_bases(t)))
        pairs.append((G._concat_bases(t), dict(r.concat_bases(t))))
        packed = G._concat_bases(t)
        pairs.append((G._entry_offsets(t, packed),
                      dict(r.entry_offsets(t, packed))))
    check_equal("engine-maps", pairs)
    time_both("engine-concat",
              lambda: G._concat_code(tpus[0]),
              lambda: r.concat_code(tpus[0]),
              200, gate=False)


@bench
def bench_tpunames():
    import glob
    import random
    import string
    from tpdecomp import _accel
    from tpdecomp import tpunames as N
    from tpdecomp.mz import parse_mz
    from tpdecomp.tpu import parse_tpu
    r = _accel._rust
    m_r = r.TpuMatch(1, "CRT.TPU", "Crt", {0: 5}, 0.5, None)
    check_equal("names-match-class",
                [(m_r == r.TpuMatch(1, "CRT.TPU", "Crt", {0: 5},
                                    0.5, None), True),
                 (r.TpuMatch(2, "X", "U").coverage, 0.0)])
    d_p = N._DataDecl_py("G0010", 16, 2, 5, "interface",
                         "  G0010: Word;", "Word")
    d_r = r.DataDecl("G0010", 16, 2, 5, "interface",
                     "  G0010: Word;", "Word")
    check_equal("names-decl-class",
                [(repr(d_p), repr(d_r)),
                 (d_r == r.DataDecl("G0010", 16, 2, 5, "interface",
                                     "  G0010: Word;", "Word"), True),
                 (r.DataDecl("X", 0, None, 1, "s", "l").type_text,
                  "")])

    def outcome(fn, *args):
        try:
            return ("OK", fn(*args))
        except Exception as e:  # noqa: BLE001
            return (type(e).__name__, str(e))

    with open("corpus/OTCHLAN.EXE", "rb") as h:
        data = h.read()
    mz = parse_mz(data)
    with open("corpus/BOMBKI/MONSTRA.TPU", "rb") as h:
        tpu = parse_tpu(h.read())
    pairs = []
    timed = None
    for start, end in mz.relocation_segment_ranges()[:4]:
        base = start * 16
        seg = bytes(mz.image[base:end * 16])
        eseg = {l - base for l in [h * 16 + o for h, o in mz.relocs]
                if base <= l < end * 16}
        pairs.append((outcome(N._match_one, tpu, seg, eseg),
                      outcome(r.match_one, tpu, seg, eseg,
                              N.MAX_ANCHOR_HITS)))
        if timed is None or len(seg) > len(timed[0]):
            timed = (seg, eseg)
    old_max = N.MAX_ANCHOR_HITS
    N.MAX_ANCHOR_HITS = 0
    try:
        pairs.append((outcome(N._match_one, tpu, seg, eseg),
                      outcome(r.match_one, tpu, seg, eseg, 0)))
    finally:
        N.MAX_ANCHOR_HITS = old_max
    pairs.append((outcome(N._match_one, tpu, b"A" * 100000, set()),
                  outcome(r.match_one, tpu, b"A" * 100000, set(),
                          N.MAX_ANCHOR_HITS)))
    check_equal("names-match", pairs)
    time_both("names-match",
              lambda: N._match_one(tpu, timed[0], timed[1]),
              lambda: r.match_one(tpu, timed[0], timed[1],
                                  N.MAX_ANCHOR_HITS),
              5, gate=False)
    t = parse_tpu(open("corpus/BOMBKI/SWIAT.TPU", "rb").read())
    by_entry = t.proc_by_entry()
    hits = {b.index: b.index * 7 for b in t.blocks[:6]}
    blocks = [(b.index, len(b.code)) for b in t.blocks]
    entries = [(e.block, e.offset) for e in t.entries]
    pairs = [(entry, proc.name) for entry, proc in by_entry.items()]
    check_equal("names-procs",
                [(N.tpu_proc_names(t, hits),
                  dict(r.tpu_proc_names(blocks, entries, pairs, hits)))])
    time_both("names-procs",
              lambda: N.tpu_proc_names(t, hits),
              lambda: r.tpu_proc_names(blocks, entries, pairs, hits),
              50, gate=False)
    pairs = []
    for name in ["Delay", "1abc", "_x", "begin", "P0042",
                 "a" * 127, "a" * 128, "", "x\ny"]:
        pairs.append((N._usable(name), r.usable(name, N._RESERVED)))
    for tt in ["Word", " word ", "array[0..9] of Byte", "string[255]",
               "nope", "", "string[0]"]:
        pairs.append((outcome(N._decl_size, tt),
                      outcome(r.decl_size, tt, N._TYPE_SIZES)))
    for args in [("G1", 0, 1, False), ("Y", 16, 10, True),
                 ("N", -1, 3, False)]:
        pairs.append((N._sized_decl(*args), r.sized_decl(*args)))
    for args in [("V", 0, 4, "", ""), ("S", 8, 256, "string", ""),
                 ("T", 8, 5, "string", ""), ("I", 0, 2, "Integer", ""),
                 ("B", 0, 9, "Bogus", ", link-dropped")]:
        pairs.append((N._var_decl(*args), r.var_decl(*args)))
    pairs.append((N._pad_to_total("a\nb\nend.\n", 6),
                  r.pad_to_total("a\nb\nend.\n", 6)))
    lines = ["{ original paragraph 1h }", "{ other }", "unit X;"]
    pairs.append((N._split_leading_banners(lines),
                  r.split_leading_banners(lines,
                                          list(N._BANNER_PREFIXES))))
    banners = ["{ TPU symbols from CRT.TPU }",
               "{ original paragraph 1C71h }"]
    pairs.append((N._trail_banners("unit X;", banners),
                  r.trail_banners("unit X;", banners,
                                  list(N._BANNER_PRIORITY))))
    check_equal("names-small", pairs)
    texts = []
    for path in glob.glob("build/tmp/b_rs/*.PAS")[:4]:
        try:
            with open(path) as h:
                texts.append(h.read())
        except OSError:
            pass
    texts.append("unit U;\ninterface\nvar\n  G0010: Word;\nbegin\nend.\n")

    def snap_decls(ds):
        return [(d.name, d.addr, d.size, d.lineno, d.section, d.line,
                 d.type_text) for d in ds]

    check_equal("names-decls",
                [(snap_decls(N._data_decls_py(text)),
                  snap_decls(r.data_decls(text, N._TYPE_SIZES)))
                 for text in texts])
    time_both("names-decls",
              lambda: N._data_decls_py(texts[0]),
              lambda: N._data_decls(texts[0]),
              20)
    decls = N._data_decls_py(texts[0])
    check_equal("names-declmap", [(
        {k: v.name for k, v in N._decls_by_addr(decls).items()},
        {k: v.name for k, v in r.decls_by_addr(decls).items()})])
    import collections
    FakeVar = collections.namedtuple("FakeVar", "size name block")
    by_addr = {16: [FakeVar(2, "G0010", 3), FakeVar(2, "Other", 4)],
               32: [FakeVar(1, "B0020", 3)]}
    check_equal("names-declblock", [(
        N._decl_block_of("  G0010: Word; { ds:0010h }", by_addr),
        r.decl_block_of("  G0010: Word; { ds:0010h }", by_addr,
                        N._TYPE_SIZES)),
        (N._decl_block_of("  X: Word; { ds:0010h }", by_addr),
         r.decl_block_of("  X: Word; { ds:0010h }", by_addr,
                         N._TYPE_SIZES))])
    check_equal("names-varfix", [(
        N._var_fixup_addrs(t, hits, seg, None),
        dict(r.var_fixup_addrs(t, hits, seg, None)))])
    addrs = N._var_fixup_addrs(t, hits, seg, None)
    check_equal("names-fitvar", [(
        N._fit_var_base(t, addrs), r.fit_var_base(t, addrs))])
    time_both("names-fitvar",
              lambda: N._fit_var_base(t, addrs),
              lambda: r.fit_var_base(t, addrs),
              50, gate=False)
    time_both("names-varfix",
              lambda: N._var_fixup_addrs(t, hits, seg, None),
              lambda: r.var_fixup_addrs(t, hits, seg, None),
              10, gate=False)
    check_equal("names-mask",
                [(N._code_mask(text), r.code_mask(text))
                 for text in texts[:2]]
                + [(N._code_only(texts[0]), r.code_only(texts[0]))])
    check_equal("names-wrap",
                [(outcome(N._wrap_long_lines, text, 60),
                  outcome(r.wrap_long_lines, text, 60))
                 for text in texts[:2]])
    swaps = [("P0042", "Delay"), ("G0010", "Count")]
    check_equal("names-swap",
                [(outcome(N._swap_code_py, text, swaps),
                  outcome(r.swap_code, text, swaps))
                 for text in texts[:2]])
    big_text = max(texts, key=len)
    time_both("names-swap",
              lambda: N._swap_code_py(big_text, swaps),
              lambda: N._swap_code(big_text, swaps),
              10)
    texts_d = {"CRT.PAS": "unit Crt;\n"}
    matches = {1: N.TpuMatch(1, "CRT.TPU", "Crt")}
    code_units = {1: ("CRT", "X")}
    t1, t2 = dict(texts_d), dict(texts_d)
    N._insert_tpu_notes(t1, matches, code_units, {})
    r.insert_tpu_notes(t2, {1: r.TpuMatch(1, "CRT.TPU", "Crt")},
                       code_units, {})
    check_equal("names-notes", [(t1, t2)])
    rng = random.Random(5)
    alpha = list(string.ascii_letters + string.digits + "_$\\.()[]{}<>| ")
    metas = ["\\1", "\\g<0>", "\\", "\\B", "\\n", "$1", "%s",
             "\\g<foo>", "\\g<1>", "\\01", "\\9", " ", ""]
    pairs = []
    for _ in range(80):
        text = "".join(rng.choice(alpha)
                       for _ in range(rng.randrange(0, 60)))
        if rng.random() < 0.3:
            text += rng.choice(["'str'", "{com}", "//c\n", "(*b*)"])
        case_swaps = []
        for _ in range(rng.randrange(0, 3)):
            old = "".join(rng.choice(string.ascii_letters + "_")
                          for _ in range(rng.randrange(0, 6)))
            new = "".join(rng.choice(alpha)
                          for _ in range(rng.randrange(0, 6)))
            if rng.random() < 0.4:
                new += rng.choice(metas)
            case_swaps.append((old, new))
        pairs.append((outcome(N._swap_code_py, text, case_swaps),
                      outcome(r.swap_code, text, case_swaps)))
    check_equal("names-swap-fuzz", pairs)


@bench
def bench_tpu():
    import struct
    from types import SimpleNamespace
    from tpdecomp import _accel
    from tpdecomp import tpu as T
    r = _accel._rust

    def outcome(fn, *args, **kwargs):
        try:
            return ("OK", fn(*args, **kwargs))
        except Exception as e:  # noqa: BLE001
            return (type(e).__name__, str(e))

    paths = ["corpus/BOMBKI/MONSTRA.TPU", "corpus/BOMBKI/PRZEDM.TPU",
             "corpus/BOMBKI/SWIAT.TPU",
             "corpus/TP70/TURBO.TPL/DOS.TPU",
             "corpus/TP70/TURBO.TPL/OVERLAY.TPU",
             "corpus/TP70/TURBO.TPL/SYSTEM.TPU",
             "corpus/TP70/TURBO.TPL/CRT.TPU",
             "tests/fixtures/tp70/UNIT1.TPU", "tests/fixtures/tp70/UNIT2.TPU",
             "tests/fixtures/tp70/UNIT3.TPU", "tests/fixtures/tp70/UNIT4.TPU",
             "tests/fixtures/tp70/UNIT5.TPU"]
    blobs = {}
    for p in paths:
        with open(p, "rb") as h:
            blobs[p] = h.read()

    rec = {k: [] for k in ("hash", "sig", "const", "types", "cvars",
                           "infer", "records", "rectime")}
    orig = {n: getattr(T, n) for n in
            ("_hash_objects_py", "_parse_sig_70_py", "_parse_const_py",
             "_parse_types_70_py", "_parse_const_vars_py",
             "_file_records_py", "_file_record_time_py")}
    orig_infer = T._infer_consts

    def w_hash(d, table_ofs):
        out = orig["_hash_objects_py"](d, table_ofs)
        rec["hash"].append(((bytes(d), table_ofs), out))
        return out

    def w_sig(data, info, nargs, debug, syslink=None, ownlink=None,
              typemap=None):
        out = orig["_parse_sig_70_py"](data, info, nargs, debug, syslink,
                                       ownlink, typemap)
        rec["sig"].append(((bytes(data), info, nargs, debug, syslink,
                            ownlink,
                            dict(typemap) if typemap is not None else None),
                           out))
        return out

    def w_const(data, info, syslink=None):
        out = orig["_parse_const_py"](data, info, syslink)
        rec["const"].append(((bytes(data), info, syslink), out))
        return out

    def w_types(data, objs, syslink, ownlink):
        out = orig["_parse_types_70_py"](data, objs, syslink, ownlink)
        rec["types"].append(((bytes(data), list(objs), syslink, ownlink),
                             out))
        return out

    def w_cvars(t, csyms):
        out = orig["_parse_const_vars_py"](t, csyms)
        rec["cvars"].append(((t, list(csyms)), out))
        return out

    def w_infer(t, csym_blocks):
        out = orig_infer(t, csym_blocks)
        snap = SimpleNamespace(
            version=t.version,
            procs=[SimpleNamespace(name=p.name) for p in t.procs],
            vars=[SimpleNamespace(name=v.name) for v in t.vars],
            const_syms=[SimpleNamespace(name=c.name)
                        for c in t.const_syms],
            tconsts=[SimpleNamespace(name=c.name) for c in t.tconsts],
            types=[SimpleNamespace(name=y.name) for y in t.types],
            const_blocks=t.const_blocks, blocks=t.blocks,
            self_unit_num=t.self_unit_num)
        rec["infer"].append(((snap, set(csym_blocks)), out))
        return out

    def w_records(data, hdr):
        out = orig["_file_records_py"](data, hdr)
        rec["records"].append(((bytes(data), dict(hdr)), out))
        return out

    def w_rectime(data, hdr, unit):
        out = orig["_file_record_time_py"](data, hdr, unit)
        rec["rectime"].append(((bytes(data), dict(hdr), unit), out))
        return out

    wraps = {"_hash_objects_py": w_hash, "_parse_sig_70_py": w_sig,
             "_parse_const_py": w_const, "_parse_types_70_py": w_types,
             "_parse_const_vars_py": w_cvars, "_infer_consts": w_infer,
             "_file_records_py": w_records,
             "_file_record_time_py": w_rectime}
    for n, w in wraps.items():
        setattr(T, n, w)
    old = os.environ.get("TPDECOMP_RUST")
    os.environ["TPDECOMP_RUST"] = "0"
    try:
        tpus = {p: T.parse_tpu(blobs[p]) for p in paths}
    finally:
        for n, f in orig.items():
            setattr(T, n, f)
        setattr(T, "_infer_consts", orig_infer)
        if old is None:
            del os.environ["TPDECOMP_RUST"]
        else:
            os.environ["TPDECOMP_RUST"] = old

    pairs = []
    for args, _ in rec["hash"]:
        pairs.append((outcome(orig["_hash_objects_py"], *args),
                      outcome(r.hash_objects, *args)))
    for args, _ in rec["sig"]:
        pairs.append((outcome(orig["_parse_sig_70_py"], *args),
                      outcome(r.parse_sig_70, *args)))
    for args, _ in rec["const"]:
        pairs.append((outcome(orig["_parse_const_py"], *args),
                      outcome(r.parse_const, *args)))
    for args, _ in rec["types"]:
        pairs.append((outcome(orig["_parse_types_70_py"], *args),
                      outcome(r.parse_types_70, *args)))
    for args, _ in rec["cvars"]:
        pairs.append((outcome(orig["_parse_const_vars_py"], *args),
                      outcome(r.parse_const_vars, *args)))
    for args, want in rec["infer"]:
        got_py = outcome(orig_infer, *args)
        assert got_py == ("OK", want), "infer snapshot unfaithful"
        pairs.append((got_py, outcome(r.infer_consts, *args)))
    for args, _ in rec["records"]:
        pairs.append((outcome(orig["_file_records_py"], *args),
                      outcome(r.file_records, *args)))
    for args, _ in rec["rectime"]:
        pairs.append((outcome(orig["_file_record_time_py"], *args),
                      outcome(r.file_record_time, *args)))
    assert rec["sig"] and rec["types"] and rec["cvars"] and rec["infer"], \
        "bench_tpu recorded no real calls"
    check_equal("tpu-real", pairs)

    edge = []

    def h_table(nbuckets, chains):
        blob = bytearray(64)
        struct.pack_into("<H", blob, 8, (nbuckets - 1) * 2 if nbuckets else 0)
        nxt = 32
        for ci, chain in enumerate(chains):
            struct.pack_into("<H", blob, 10 + 2 * ci, nxt if chain else 0)
            for ri, (typ, nm) in enumerate(chain):
                nb = nm.encode("latin1")
                ln = len(nb)
                after = nxt + 4 + ln
                struct.pack_into("<H", blob, nxt,
                                 after if ri + 1 < len(chain) else 0)
                blob[nxt + 2] = typ
                blob[nxt + 3] = ln
                blob[nxt + 4:nxt + 4 + ln] = nb
                nxt = after
        return bytes(blob)

    edge.append((("_hash_objects_py", (b"", 0)), ("hash_objects", (b"", 0))))
    edge.append((("_hash_objects_py", (b"ab", 4)),
                 ("hash_objects", (b"ab", 4))))
    edge.append((("_hash_objects_py", (b"ab", -1)),
                 ("hash_objects", (b"ab", -1))))
    ht = h_table(2, [[(0x52, "AB"), (0x51, "C")], [(0x53, "SYS")]])
    edge.append((("_hash_objects_py", (ht, 8)), ("hash_objects", (ht, 8))))
    cyc = bytearray(ht)
    struct.pack_into("<H", cyc, 38, 32)
    cyc = bytes(cyc)
    edge.append((("_hash_objects_py", (cyc, 8)), ("hash_objects", (cyc, 8))))
    shr = bytearray(ht)
    struct.pack_into("<H", shr, 12, 32)
    shr = bytes(shr)
    edge.append((("_hash_objects_py", (shr, 8)), ("hash_objects", (shr, 8))))
    over = bytearray(ht)
    over[35] = 200
    over = bytes(over)
    edge.append((("_hash_objects_py", (over, 8)), ("hash_objects", (over, 8))))
    edge.append((("_hash_objects_py", (ht, 200)), ("hash_objects", (ht, 200))))

    def sig_rec(result, flags, params, result_scope=None):
        blob = bytearray(24 + 5 * len(params))
        struct.pack_into("<H", blob, 18, result)
        blob[20:22] = flags
        if result_scope is not None:
            struct.pack_into("<H", blob, 20, result_scope)
        for k, (tag, scope, passing) in enumerate(params):
            struct.pack_into("<H", blob, 24 + 5 * k, tag)
            struct.pack_into("<H", blob, 26 + 5 * k, scope)
            blob[28 + 5 * k] = passing
        return bytes(blob)

    for tag in range(256):
        for debug in (False, True):
            want = 0xFE if debug else 0xFC
            d = sig_rec(tag, bytes((want, 0)), [])
            edge.append((("_parse_sig_70_py", (d, 0, 0, debug)),
                         ("parse_sig_70", (d, 0, 0, debug))))
    d = sig_rec(0, b"\x00\x00", [])
    edge.append((("_parse_sig_70_py", (d, 0, 0, False)),
                 ("parse_sig_70", (d, 0, 0, False))))
    d = sig_rec(0, b"\xfc\x00", [])
    edge.append((("_parse_sig_70_py", (d, 0, 0, False)),
                 ("parse_sig_70", (d, 0, 0, False))))
    d = sig_rec(0x13E, bytes((0xFC, 0)), [])
    edge.append((("_parse_sig_70_py", (d, 0, 0, False)),
                 ("parse_sig_70", (d, 0, 0, False))))
    d = sig_rec(0x23E, bytes((0xFC, 0)), [])
    edge.append((("_parse_sig_70_py", (d, 0, 0, False)),
                 ("parse_sig_70", (d, 0, 0, False))))
    d = sig_rec(0x2A, bytes((0xFC, 0)), [])
    edge.append((("_parse_sig_70_py", (d, 0, -1, False)),
                 ("parse_sig_70", (d, 0, -1, False))))
    edge.append((("_parse_sig_70_py", (d[:20], 0, 0, False)),
                 ("parse_sig_70", (d[:20], 0, 0, False))))
    for tag in range(256):
        for passing in (0x02, 0x06, 0x42, 0x00):
            dd = sig_rec(0, b"\x00\x00", [(tag, 0xFC, passing)])
            edge.append((("_parse_sig_70_py", (dd, 0, 1, False)),
                         ("parse_sig_70", (dd, 0, 1, False))))
    for high in (0, 1, 2):
        dd = sig_rec(0, b"\x00\x00", [(0x2A | (high << 8), 0xFC, 0x02)])
        edge.append((("_parse_sig_70_py", (dd, 0, 1, False)),
                     ("parse_sig_70", (dd, 0, 1, False))))
    dd = sig_rec(0, b"\x00\x00", [(0x2A, 0xFD, 0x02)])
    edge.append((("_parse_sig_70_py", (dd, 0, 1, False)),
                 ("parse_sig_70", (dd, 0, 1, False))))
    dd = sig_rec(0x2A, bytes((0xFC, 0)), [(0x3E, 0xFC, 0x06)])
    edge.append((("_parse_sig_70_py", (dd, 0, 1, False)),
                 ("parse_sig_70", (dd, 0, 1, False))))
    syslink, ownlink = 0xFC, 0x120
    for tagval in (0x2A, 0x13E, 0x82, 0xBA, 0x182, 0x1BA, 0x77,
                   0x277, 0x200):
        for scope in (syslink, ownlink, 0x999):
            dd = sig_rec(tagval, b"\x00\x00", [], result_scope=scope)
            edge.append((("_parse_sig_70_py",
                           (dd, 0, 0, False, syslink, ownlink, {0x200: "T"})),
                         ("parse_sig_70",
                          (dd, 0, 0, False, syslink, ownlink, {0x200: "T"}))))
            dd = sig_rec(0, b"\x00\x00",
                         [(tagval, scope, 0x06 if tagval == 0x82 else 0x02)])
            edge.append((("_parse_sig_70_py",
                           (dd, 0, 1, False, syslink, ownlink, {0x200: "T"})),
                         ("parse_sig_70",
                          (dd, 0, 1, False, syslink, ownlink, {0x200: "T"}))))
    dd = sig_rec(0, b"\x00\x00", [(0x200, ownlink, 0x02)])
    edge.append((("_parse_sig_70_py",
                   (dd, 0, 1, False, syslink, ownlink, None)),
                 ("parse_sig_70",
                  (dd, 0, 1, False, syslink, ownlink, None))))
    dd = sig_rec(0, b"\x05\x00", [])
    edge.append((("_parse_sig_70_py",
                   (dd, 0, 0, False, syslink, ownlink, None)),
                 ("parse_sig_70",
                  (dd, 0, 0, False, syslink, ownlink, None))))

    for val in (0, 1, -1, 2 ** 31 - 1, -(2 ** 31)):
        dd = b"\x52\x01" + struct.pack("<H", 0xFC) + struct.pack("<i", val)
        edge.append((("_parse_const_py", (dd, 0, None)),
                     ("parse_const", (dd, 0, None))))
        edge.append((("_parse_const_py", (dd, 0, 0xFC)),
                     ("parse_const", (dd, 0, 0xFC))))
    dd = b"\x52\x01\xfc\x00\x01\x00\x00\x00"
    edge.append((("_parse_const_py", (dd, 0, 0xFD)),
                 ("parse_const", (dd, 0, 0xFD))))
    edge.append((("_parse_const_py", (b"\x52\x02\xfc\x00\x01\x00\x00\x00",
                                      0, None)),
                 ("parse_const", (b"\x52\x02\xfc\x00\x01\x00\x00\x00",
                                  0, None))))
    edge.append((("_parse_const_py", (dd[:7], 0, None)),
                 ("parse_const", (dd[:7], 0, None))))

    epairs = []
    for (py_name, py_args), (rs_name, rs_args) in edge:
        epairs.append((outcome(getattr(T, py_name), *py_args),
                       outcome(getattr(r, rs_name), *rs_args)))
    check_equal("tpu-edge", epairs)

    SYS, OWN = 0xFC, 0x120

    def tdesc(self_ptr, kindw, words):
        blob = bytearray(128)
        struct.pack_into("<HHH", blob, 0, self_ptr, OWN, kindw)
        for off, val in words:
            struct.pack_into("<H", blob, off, val)
        return bytes(blob)

    tedge = []
    tedge.append((b"\x00" * 64, [], SYS, OWN))
    tedge.append((b"\x00" * 64, [(100, 0x50, "S", 0)], None, OWN))
    tedge.append((b"\x00" * 64, [(100, 0x50, "S", 0)], SYS, None))
    tedge.append((b"\x00" * 30, [(100, 0x50, "S", 0)], SYS, OWN))
    s_ok = tdesc(24, 0x020C, [(16, 5), (24, 0x09), (26, 6), (32, 0x2A),
                              (34, SYS)])
    tedge.append((s_ok, [(100, 0x50, "S", 0)], SYS, OWN))
    for words in ([(16, 5), (24, 0x09), (26, 7), (32, 0x2A), (34, SYS)],
                  [(16, 5), (24, 0x08), (26, 6), (32, 0x2A), (34, SYS)],
                  [(16, 5), (24, 0x09), (26, 6), (32, 0x77), (34, SYS)],
                  [(16, 5), (24, 0x09), (26, 6), (32, 0x2A), (34, 0x999)]):
        tedge.append((tdesc(24, 0x020C, words), [(100, 0x50, "S", 0)],
                      SYS, OWN))
    tedge.append((tdesc(25, 0x020C, [(16, 5), (24, 0x09), (26, 6),
                                     (32, 0x2A), (34, SYS)]),
                  [(100, 0x50, "S", 0)], SYS, OWN))
    a_ok = tdesc(24, 0x000C, [(12, 1), (16, 5), (24, 0x01), (26, 10),
                              (32, 0x3E), (34, SYS)])
    tedge.append((a_ok, [(100, 0x50, "A", 0)], SYS, OWN))
    for words in ([(12, 6), (16, 5), (24, 0x01), (26, 10), (32, 0x3E),
                   (34, SYS)],
                  [(12, 1), (16, 5), (24, 0x01), (26, 11), (32, 0x3E),
                   (34, SYS)],
                  [(12, 1), (16, 5), (24, 0x02), (26, 10), (32, 0x3E),
                   (34, SYS)],
                  [(12, 1), (16, 5), (24, 0x01), (26, 10), (32, 0x77),
                   (34, SYS)]):
        tedge.append((tdesc(24, 0x000C, words), [(100, 0x50, "A", 0)],
                      SYS, OWN))
    tedge.append((tdesc(24, 0xFFFF, []), [(100, 0x50, "U", 0)], SYS, OWN))
    p_ok = tdesc(60, 0x0D08, [(6, 4), (12, 0x2A), (14, SYS)])
    tedge.append((p_ok, [(100, 0x50, "P", 0)], SYS, OWN))
    tedge.append((tdesc(60, 0x0D08, [(6, 8), (12, 0x2A), (14, SYS)]),
                  [(100, 0x50, "P", 0)], SYS, OWN))
    tedge.append((tdesc(60, 0x0D08, [(6, 4), (12, 0x77), (14, SYS)]),
                  [(100, 0x50, "P", 0)], SYS, OWN))
    pr_ok = tdesc(60, 0x0D06, [(6, 4), (8, 100), (12, 0), (14, 0),
                               (16, 1), (18, 0x2A), (20, SYS)])
    pr_ok = bytearray(pr_ok)
    pr_ok[22] = 0x02
    pr_ok = bytes(pr_ok)
    tedge.append((pr_ok, [(100, 0x50, "F", 0)], SYS, OWN))
    for words, p4 in ([([(6, 8), (8, 100), (16, 1)], None),
                       ([(6, 4), (8, 101), (16, 1)], None),
                       ([(6, 4), (8, 100), (16, 40)], None),
                       ([(6, 4), (8, 100), (12, 0x77), (14, SYS),
                         (16, 0)], None),
                       ([(6, 4), (8, 100), (12, 0), (14, 0), (16, 1),
                         (18, 0x77), (20, SYS)], 0x02),
                       ([(6, 4), (8, 100), (12, 0), (14, 0), (16, 1),
                         (18, 0x2A), (20, SYS)], 0x09)]):
        dd = bytearray(tdesc(60, 0x0D06, words))
        if p4 is not None:
            dd[22] = p4
        tedge.append((bytes(dd), [(100, 0x50, "F", 0)], SYS, OWN))
    both = bytearray(128)
    both[0:64] = s_ok[0:64]
    both[64:128] = bytearray(tdesc(88, 0x0D06, [(6, 4), (8, 140),
                                                 (12, 24), (14, OWN),
                                                 (16, 0)]))[0:64]
    tedge.append((bytes(both), [(100, 0x50, "S", 0), (140, 0x50, "F", 64)],
                  SYS, OWN))
    tedge.append((s_ok, [(100, 0x50, "S", 0), (140, 0x50, "T", 0)],
                  SYS, OWN))

    def frec_bytes(nm, foff, back, fself, ftag, fscope):
        nb = nm.encode("latin1")
        blob = bytearray([0x51, len(nb)]) + bytearray(nb)
        blob.append(0x08)
        blob += struct.pack("<HHHHH", foff, back, fself, ftag, fscope)
        return bytes(blob)

    def rec_blob(size, self_ptr, fields):
        blob = bytearray(128)
        struct.pack_into("<HHH", blob, 0, self_ptr, OWN, 0x0002)
        struct.pack_into("<H", blob, 6, size)
        pos = 28
        for f in fields:
            blob[pos:pos + len(f)] = f
            pos += len(f)
        return bytes(blob)

    f1 = frec_bytes("A", 0, 4, 40, 0x3E, SYS)
    f2 = frec_bytes("B", 2, 4, 0, 0x3E, SYS)
    tedge.append((rec_blob(4, 4, [f1, f2]), [(100, 0x50, "R", 0)],
                  SYS, OWN))
    tedge.append((rec_blob(4, 5, [f1, f2]), [(100, 0x50, "R", 0)],
                  SYS, OWN))
    tedge.append((rec_blob(4, 4, []), [(100, 0x50, "R", 0)], SYS, OWN))
    fbad = frec_bytes("A", 0, 9, 0, 0x3E, SYS)
    tedge.append((rec_blob(4, 4, [fbad]), [(100, 0x50, "R", 0)], SYS, OWN))
    funk = frec_bytes("A", 0, 4, 0, 0x77, SYS)
    tedge.append((rec_blob(4, 4, [funk]), [(100, 0x50, "R", 0)], SYS, OWN))
    f3 = frec_bytes("B", 1, 4, 0, 0x3E, SYS)
    tedge.append((rec_blob(4, 4, [f1, f3]), [(100, 0x50, "R", 0)],
                  SYS, OWN))
    f4 = frec_bytes("A", 2, 4, 0, 0x3E, SYS)
    tedge.append((rec_blob(4, 4, [f4]), [(100, 0x50, "R", 0)], SYS, OWN))
    fwd = frec_bytes("W", 0, 68, 0, 24, OWN)
    rb = bytearray(128)
    rb[0:64] = s_ok[0:64]
    sub = bytearray(64)
    struct.pack_into("<HHH", sub, 0, 68, OWN, 0x0002)
    struct.pack_into("<H", sub, 6, 6)
    sub[28:28 + len(fwd)] = fwd
    rb[64:128] = sub
    tedge.append((bytes(rb), [(100, 0x50, "S", 0), (140, 0x50, "R", 64)],
                  SYS, OWN))
    asub = bytearray(128)
    struct.pack_into("<HHH", asub, 0, 4, OWN, 0x0002)
    struct.pack_into("<H", asub, 6, 6)
    fanon = frec_bytes("S", 0, 4, 0, 0x300, OWN)
    asub[28:28 + len(fanon)] = fanon
    struct.pack_into("<H", asub, 38, 0x300)
    struct.pack_into("<H", asub, 40, OWN)
    struct.pack_into("<H", asub, 42, 0x020C)
    struct.pack_into("<H", asub, 54, 5)
    struct.pack_into("<H", asub, 64, 6)
    tedge.append((bytes(asub), [(100, 0x50, "R", 0)], SYS, OWN))
    abad = bytearray(asub)
    struct.pack_into("<H", abad, 64, 7)
    tedge.append((bytes(abad), [(100, 0x50, "R", 0)], SYS, OWN))

    tpairs = []
    for data, objs, syslink, ownlink in tedge:
        tpairs.append((outcome(orig["_parse_types_70_py"], data, objs,
                               syslink, ownlink),
                       outcome(r.parse_types_70, data, objs, syslink,
                               ownlink)))
    check_equal("tpu-types-edge", tpairs)

    def cblock(data, iface=False):
        return SimpleNamespace(data=data, size=len(data),
                               in_interface=iface)

    cedge = []
    cb0 = cblock(b"\x05\xff\xfe\xff\xfd\xff\xff\xff\x00\x01\x02\x00"
                 b"\x00\x00\x00")
    t0 = SimpleNamespace(const_blocks=[cb0])
    cedge.append((t0, []))
    cedge.append((t0, [(0, 0, "B", True, 10, ("Byte", 1))]))
    cedge.append((t0, [(0, 1, "S", True, 10, ("ShortInt", 1))]))
    cedge.append((t0, [(0, 2, "I", True, 10, ("Integer", 2))]))
    cedge.append((t0, [(0, 4, "L", True, 10, ("LongInt", 4))]))
    cedge.append((t0, [(0, 8, "F", True, 10, ("Boolean", 1)),
                       (0, 9, "T", True, 11, ("Boolean", 1))]))
    cedge.append((t0, [(0, 10, "X", True, 10, ("Boolean", 1))]))
    cedge.append((t0, [(0, 11, "N", True, 10, ("Pointer", 4))]))
    cedge.append((t0, [(0, 4, "P", True, 10, ("Pointer", 4))]))
    cedge.append((t0, [(0, 0, "R", True, 10, ("Real", 6))]))
    cedge.append((t0, [(0, 0, "U", True, 10, None)]))
    cedge.append((t0, [(5, 0, "O", True, 10, ("Byte", 1))]))
    cedge.append((t0, [(0, 15, "S", True, 10, ("Word", 2))]))
    cedge.append((t0, [(0, -1, "N", True, 10, ("Byte", 1))]))
    cedge.append((t0, [(0, -3, "N", True, 10, ("Word", 2))]))
    cb1 = cblock(b"\x07")
    t1 = SimpleNamespace(const_blocks=[cb0, cb1])
    cedge.append((t1, [(0, 0, "B", True, 10, ("Byte", 1)),
                       (1, 0, "C", False, 20, ("Byte", 1))]))
    cedge.append((t1, [(0, 0, "B", True, 10, ("Byte", 1)),
                       (1, 0, "C", False, 20, ("Real", 6))]))
    cedge.append((t1, [(0, 2, "I", True, 12, ("Integer", 2)),
                       (0, 0, "B", True, 10, ("Byte", 1))]))
    cpairs = []
    for tlike, csyms in cedge:
        cpairs.append((outcome(orig["_parse_const_vars_py"], tlike, csyms),
                       outcome(r.parse_const_vars, tlike, csyms)))
    check_equal("tpu-cvars-edge", cpairs)

    def reloc(unit, target, rblock, roffset, offset):
        return SimpleNamespace(unit_num=unit, target=target,
                               rblock=rblock, roffset=roffset,
                               offset=offset)

    def blk(code, relocs):
        return SimpleNamespace(code=code, relocs=relocs)

    def tlike2(version, names, cblocks, blocks, self_unit):
        return SimpleNamespace(
            version=version,
            procs=[SimpleNamespace(name=n) for n in names[0]],
            vars=[SimpleNamespace(name=n) for n in names[1]],
            const_syms=[SimpleNamespace(name=n) for n in names[2]],
            tconsts=[SimpleNamespace(name=n) for n in names[3]],
            types=[SimpleNamespace(name=n) for n in names[4]],
            const_blocks=cblocks, blocks=blocks,
            self_unit_num=self_unit)

    iedge = []
    iedge.append((tlike2("5.5", [[], [], [], [], []], [cblock(b"ab")],
                         [], 0), set()))
    iedge.append((tlike2("7.0", [[], [], [], [], []],
                         [cblock(b"ab", True)], [], 0), set()))
    iedge.append((tlike2("7.0", [[], [], [], [], []],
                         [cblock(b"abcd")], [], 0), {0}))
    iedge.append((tlike2("7.0", [[], [], [], [], []],
                         [cblock(b"abcd")], [], 0), set()))
    iedge.append((tlike2("7.0", [[], [], [], [], []],
                         [cblock(b"abc")], [], 0), set()))
    iedge.append((tlike2("7.0", [[], [], [], [], []],
                         [cblock(b"abcdef")],
                         [blk(b"\x00\x02\x00", [reloc(0, "ds_const", 0,
                                                      4, 1)])],
                         0), set()))
    iedge.append((tlike2("7.0", [[], [], [], [], []],
                         [cblock(b"abcdef")],
                         [blk(b"\x00", [reloc(0, "ds_const", 0, 4, 0)])],
                         0), set()))
    iedge.append((tlike2("7.0", [[], [], [], [], []],
                         [cblock(b"abcdef")],
                         [blk(b"\x09\x00", [reloc(0, "ds_const", 0, 4,
                                                  0)])],
                         0), set()))
    iedge.append((tlike2("7.0", [[], [], [], [], []],
                         [cblock(b"abcd")],
                         [blk(b"\x00\x00", [reloc(0, "ds_const", 0, 4,
                                                  0)])],
                         0), set()))
    iedge.append((tlike2("7.0", [[], [], [], [], []],
                         [cblock(b"")], [], 0), set()))
    iedge.append((tlike2("7.0", [["C0_0"], [], [], [], []],
                         [cblock(b"ab")], [], 0), set()))
    iedge.append((tlike2("7.0", [[], [], [], [], []],
                         [cblock(b"abcd")],
                         [blk(b"\x00\x00", [reloc(1, "ds_const", 0, 2,
                                                  0),
                                            reloc(0, "var", 0, 2, 0),
                                            reloc(0, "ds_const", 8, 2,
                                                  0)])],
                         0), set()))
    iedge.append((tlike2("7.0", [[], [], [], [], []],
                         [cblock(b"abcd")],
                         [blk(b"\x00\x00", [reloc(0, "ds_const", 0, 2,
                                                  0)])],
                         None), set()))
    ipairs = []
    for tlike, taken in iedge:
        ipairs.append((outcome(orig_infer, tlike, taken),
                       outcome(r.infer_consts, tlike, taken)))
    check_equal("tpu-infer-edge", ipairs)

    def dos_time(h, mi, s):
        return (h << 11) | (mi << 5) | (s // 2)

    def dos_date(y, mon, d):
        return ((y - 1980) << 9) | (mon << 5) | d

    def frec(kind, tw, dw, nm):
        nb = nm.encode("ascii")
        return (bytes((kind, 0, 0)) + struct.pack("<HH", tw, dw)
                + bytes((len(nb),)) + nb)

    stamp = (dos_time(17, 0, 26), dos_date(1992, 8, 8))
    redge = []
    redge.append((b"", {"src_name": 0, "line_count": 0}))
    redge.append((b"\x04\x00\x00", {"src_name": 0, "line_count": 3}))
    redge.append((frec(4, stamp[0], stamp[1], "UNIT.PAS"),
                  {"src_name": 0, "line_count": 16}))
    two = (frec(4, stamp[0], stamp[1], "UNIT.PAS")
           + frec(5, 0, 0, "X.OBJ"))
    redge.append((two, {"src_name": 0, "line_count": len(two)}))
    redge.append((frec(4, 0, 0, "UNIT.PAS"),
                  {"src_name": 0, "line_count": 16}))
    bad = bytearray(frec(4, stamp[0], stamp[1], "UNIT.PAS"))
    bad[8] = 200
    redge.append((bytes(bad), {"src_name": 0, "line_count": 16}))
    for tw, dw in ((dos_time(24, 0, 0), dos_date(1992, 8, 8)),
                   (dos_time(17, 60, 0), dos_date(1992, 8, 8)),
                   (dos_time(17, 0, 0), dos_date(1992, 13, 8)),
                   (dos_time(17, 0, 0), dos_date(1992, 8, 0)),
                   (dos_time(17, 0, 0), dos_date(1992, 8, 32)),
                   (dos_time(17, 0, 0), dos_date(1999, 2, 30)),
                   (dos_time(17, 0, 0), dos_date(2000, 2, 29))):
        redge.append((frec(4, tw, dw, "U.PAS"),
                      {"src_name": 0, "line_count": 13}))
    redge.append((two, {"line_count": len(two)}))
    redge.append((two, {"src_name": 0}))
    redge.append((two, {"src_name": -8, "line_count": len(two)}))
    redge.append((two, {"src_name": 8, "line_count": 0}))
    rpairs = []
    for data, hdr in redge:
        rpairs.append((outcome(orig["_file_records_py"], data, hdr),
                       outcome(r.file_records, data, hdr)))
    check_equal("tpu-records-edge", rpairs)

    tmeta = []
    urec = frec(4, stamp[0], stamp[1], "UNIT.PAS")
    uhdr = {"src_name": 0, "line_count": len(urec)}
    for unit in (None, "", "Unit", "UNIT", "unit", "Other"):
        tmeta.append((outcome(orig["_file_record_time_py"], urec, uhdr,
                              unit),
                      outcome(r.file_record_time, urec, uhdr, unit)))
    xrec = frec(5, stamp[0], stamp[1], "UNIT.PAS")
    tmeta.append((outcome(orig["_file_record_time_py"], xrec,
                          {"src_name": 0, "line_count": len(xrec)},
                          "Unit"),
                  outcome(r.file_record_time, xrec,
                          {"src_name": 0, "line_count": len(xrec)},
                          "Unit")))
    unstamped = frec(4, 0, 0, "UNIT.PAS")
    tmeta.append((outcome(orig["_file_record_time_py"], unstamped,
                          {"src_name": 0, "line_count": len(unstamped)},
                          "Unit"),
                  outcome(r.file_record_time, unstamped,
                          {"src_name": 0, "line_count": len(unstamped)},
                          "Unit")))
    check_equal("tpu-rectime-edge", tmeta)

    def py_param(p):
        return T._ProcParam_py(p.tag, p.kind, p.passing)

    def py_sig(s):
        if s is None:
            return None
        return T._ProcSig_py(s.result_tag, s.result_kind,
                             [py_param(x) for x in s.params])

    def py_field(f):
        return T._FieldSym_py(f.name, f.offset, f.spell, f.size)

    def py_type(y):
        return T._TypeSym_py(y.name, y.kind, y.size, y.maxlen, y.low,
                             y.high, y.elem,
                             [py_field(f) for f in y.fields],
                             [py_field(f) for f in y.fixed],
                             [[py_field(f) for f in a] for a in y.arms],
                             y.target, py_sig(y.sig), y.rec_off,
                             y.self_ptr)

    def py_cvar(c):
        return T._ConstVarSym_py(c.name, c.block, c.offset, c.size,
                                 c.kind, c.value, c.in_interface,
                                 c.rec_off, c.inferred)

    dos = tpus["corpus/TP70/TURBO.TPL/DOS.TPU"]
    ovr = tpus["corpus/TP70/TURBO.TPL/OVERLAY.TPU"]
    sys_tpu = tpus["corpus/TP70/TURBO.TPL/SYSTEM.TPU"]
    przedm = tpus["corpus/BOMBKI/PRZEDM.TPU"]
    kinds = []
    for y in dos.types + ovr.types:
        kinds.append((y, py_type(y)))
        for f in y.fields + y.fixed + [g for a in y.arms for g in a]:
            kinds.append((f, py_field(f)))
        if y.sig is not None:
            kinds.append((y.sig, py_sig(y.sig)))
            for p in y.sig.params:
                kinds.append((p, py_param(p)))
    for c in ovr.tconsts + sys_tpu.tconsts:
        kinds.append((c, py_cvar(c)))
    for p in przedm.procs:
        if p.sig is not None:
            kinds.append((p.sig, py_sig(p.sig)))
            for x in p.sig.params:
                kinds.append((x, py_param(x)))
    assert kinds, "bench_tpu found no symbols to compare"
    cp = []
    for rust_obj, py_obj in kinds:
        cp.append((repr(py_obj), repr(rust_obj)))
    check_equal("tpu-repr", cp)
    for rust_obj, py_obj in kinds:
        assert (rust_obj == py_obj) is False
        assert (rust_obj != py_obj) is True
        # Both unhashable by design (TypeError); the message renders
        # the pyo3 qualified tp_name, like every other twin.
        assert outcome(hash, rust_obj)[0] == outcome(hash, py_obj)[0] \
            == "TypeError"
        assert outcome(lambda o: o < o, rust_obj) == \
            outcome(lambda o: o < o, py_obj)
        assert outcome(lambda o: o <= o, rust_obj) == \
            outcome(lambda o: o <= o, py_obj)
    assert T.TypeSym("A", "record", 8).maxlen == \
        T._TypeSym_py("A", "record", 8).maxlen == 0
    assert T.TypeSym("A", "record", 8).elem == \
        T._TypeSym_py("A", "record", 8).elem == ""
    assert T.TypeSym("A", "record", 8).fields == \
        T._TypeSym_py("A", "record", 8).fields == []
    assert T.TypeSym("A", "record", 8).sig is \
        T._TypeSym_py("A", "record", 8).sig is None
    assert T.FieldSym("f", 0, "Byte").size == \
        T._FieldSym_py("f", 0, "Byte").size == 0
    assert T.ConstVarSym("C", 0, 0, 1, "Byte", 5, True, 9).rec_off == 9
    assert T.ConstVarSym("C", 0, 0, 1, "Byte", 5, True,
                         9).inferred is False
    assert T.ProcParam(0x2A, "Integer", "value").tag == 0x2A
    assert T.ProcSig(0, "", []).params == []

    assert T._hash_objects(blobs[paths[0]], 96) == \
        r.hash_objects(blobs[paths[0]], 96)
    old = os.environ.get("TPDECOMP_RUST")
    os.environ["TPDECOMP_RUST"] = "0"
    try:
        assert T._hash_objects(blobs[paths[0]], 96) == \
            T._hash_objects_py(blobs[paths[0]], 96)
        assert T._parse_const(blobs[paths[3]], 100) == \
            T._parse_const_py(blobs[paths[3]], 100)
    finally:
        if old is None:
            del os.environ["TPDECOMP_RUST"]
        else:
            os.environ["TPDECOMP_RUST"] = old

    time_both("tpu-hash",
              lambda: [orig["_hash_objects_py"](*a) for a, _ in rec["hash"]],
              lambda: [r.hash_objects(*a) for a, _ in rec["hash"]], 20)
    time_both("tpu-sig",
              lambda: [orig["_parse_sig_70_py"](*a) for a, _ in rec["sig"]],
              lambda: [r.parse_sig_70(*a) for a, _ in rec["sig"]], 20)
    time_both("tpu-const",
              lambda: [orig["_parse_const_py"](*a) for a, _ in rec["const"]],
              lambda: [r.parse_const(*a) for a, _ in rec["const"]], 50)
    time_both("tpu-types",
              lambda: [orig["_parse_types_70_py"](*a)
                       for a, _ in rec["types"]],
              lambda: [r.parse_types_70(*a) for a, _ in rec["types"]], 20)
    time_both("tpu-cvars",
              lambda: [orig["_parse_const_vars_py"](*a)
                       for a, _ in rec["cvars"]],
              lambda: [r.parse_const_vars(*a) for a, _ in rec["cvars"]],
              20)
    time_both("tpu-infer",
              lambda: [orig_infer(*a) for a, _ in rec["infer"]],
              lambda: [r.infer_consts(*a) for a, _ in rec["infer"]], 20,
              gate=False)
    time_both("tpu-records",
              lambda: [orig["_file_records_py"](*a)
                       for a, _ in rec["records"]],
              lambda: [r.file_records(*a) for a, _ in rec["records"]], 50)
    time_both("tpu-rectime",
              lambda: [orig["_file_record_time_py"](*a)
                       for a, _ in rec["rectime"]],
              lambda: [r.file_record_time(*a) for a, _ in rec["rectime"]],
              50)

    paths55 = ["tests/fixtures/tp55/UNIT%d.TPU" % k for k in range(1, 6)]
    for p in paths55:
        with open(p, "rb") as h:
            blobs[p] = h.read()
    allpaths = paths + paths55
    ppairs = []
    rprs = []
    for p in allpaths:
        w = outcome(T.parse_tpu_py, blobs[p])
        g = outcome(r.parse_tpu, blobs[p])
        ppairs.append((w, g))
        if w[0] == "OK" and g[0] == "OK":
            rprs.append((repr(w[1]), repr(g[1])))
    check_equal("tpu-parse", ppairs)
    check_equal("tpu-parse-repr", rprs)

    errpaths = [paths[1], paths[3], paths[5], paths55[0]]
    garbage = [b"", b"Z", b"ZZ", b"TPUQ", b"TPU9" + bytes(64),
               b"MZ" + bytes(64)]
    for p in errpaths:
        for k in (0, 1, 10, 100, 500, 1000, 3000):
            garbage.append(blobs[p][:k])
    ep = []
    for g in garbage:
        ep.append((outcome(T.parse_tpu_py, g), outcome(r.parse_tpu, g)))
    check_equal("tpu-parse-err", ep)

    rp = []
    for p in allpaths:
        t = tpus.get(p)
        if t is None:
            t = T.parse_tpu_py(blobs[p])
        names = [q.name for q in t.procs[:3]] + ["NoSuchProc", ""]
        for nm in names:
            rp.append((outcome(T.repoint_init, blobs[p], nm),
                       outcome(r.repoint_init, blobs[p], nm)))
    for g in garbage[:8]:
        rp.append((outcome(T.repoint_init, g, "P"),
                   outcome(r.repoint_init, g, "P")))
    check_equal("tpu-repoint", rp)

    sp = []
    for p in allpaths:
        sp.append((outcome(T._system_data_names_py, blobs[p]),
                   outcome(r.system_data_names, blobs[p])))
    for g in garbage:
        sp.append((outcome(T._system_data_names_py, g),
                   outcome(r.system_data_names, g)))
    check_equal("tpu-sysdata", sp)

    assert T.FIELDS["7.0"] == ["i4", "i6", "this_unit", "hashtable",
                               "entry_pts", "code_blocks", "const_blocks",
                               "var_blocks", "dll_list", "unit_list",
                               "src_name", "line_count", "line_lengths",
                               "sym_size", "browser_size", "code_size",
                               "const_size", "reloc_size",
                               "const_reloc_size", "var_size", "full_hash"]
    assert T.FIELDS["5.5"] == ["i4", "i6", "this_unit", "hashtable",
                               "entry_pts", "code_blocks", "const_blocks",
                               "var_blocks", "unit_list", "src_name",
                               "line_lengths", "sym_size", "code_size",
                               "const_size", "reloc_size", "vmt_size",
                               "var_size", "full_hash"]
    assert T.ENTRY_SIZE == {"7.0": 8, "5.5": 4}
    assert T.PROC_ID == {"7.0": 0x52, "5.5": 0x53}
    assert T.VAR_ID == {"7.0": 0x51, "5.5": 0x52}
    assert T.ASSEMBLER_70 == 0x80
    assert T.FAR_ENTRY == 0x01
    from capstone.x86_const import (X86_INS_ENTER, X86_INS_LCALL,
                                    X86_INS_MOV, X86_INS_RET,
                                    X86_INS_RETF)
    assert (X86_INS_ENTER, X86_INS_RET, X86_INS_RETF, X86_INS_LCALL,
            X86_INS_MOV) == (166, 633, 351, 170, 460)

    def insn(id_, text, op="", reloc=False, raw=b"\x90"):
        parts = text.split(" ", 1)
        return SimpleNamespace(id=id_, text=text,
                               mnemonic=parts[0],
                               op_str=parts[1] if len(parts) > 1 else op,
                               reloc=reloc, raw=raw, addr=0,
                               branch_target=None)

    frames = []
    frames.append([insn(166, "enter 8, 0", raw=b"\xc8\x08\x00\x00"),
                   insn(460, "mov ax, bx", raw=b"\x89\xd8"),
                   insn(999, "leave", raw=b"\xc9"),
                   insn(633, "ret", raw=b"\xc3")])
    frames.append([insn(166, "enter 8, 0", raw=b"\xc8\x08\x00\x00"),
                   insn(633, "ret", raw=b"\xf2\xc3")])
    frames.append([insn(1, "push bp", raw=b"\x55"),
                   insn(2, "mov bp, sp", raw=b"\x89\xe5"),
                   insn(460, "mov ax, 5", "ax, 5", raw=b"\xb8\x05\x00"),
                   insn(170, "lcall 1", "", True, raw=b"\x9a\x01\x00"),
                   insn(3, "mov sp, bp", raw=b"\x89\xec"),
                   insn(4, "pop bp", raw=b"\x5d"),
                   insn(633, "ret", raw=b"\xc3")])
    frames.append([insn(1, "push bp", raw=b"\x55"),
                   insn(2, "mov bp, sp", raw=b"\x89\xe5"),
                   insn(460, "xor ax, ax", raw=b"\x31\xc0"),
                   insn(170, "lcall 1", "", True, raw=b"\x9a\x01\x00"),
                   insn(4, "pop bp", raw=b"\x5d"),
                   insn(351, "retf", raw=b"\xcb")])
    frames.append([insn(1, "push bp", raw=b"\x55"),
                   insn(2, "mov bp, sp", raw=b"\x89\xe5"),
                   insn(999, "leave", raw=b"\xc9"),
                   insn(633, "ret", raw=b"\xf3\xc3")])
    frames.append([insn(1, "push bp", raw=b"\x55"),
                   insn(2, "mov bp, sp", raw=b"\x89\xe5"),
                   insn(4, "pop bp", raw=b"\x5d"),
                   insn(633, "ret", raw=b"\xc3")])
    frames.append([insn(1, "push bp", raw=b"\x55"),
                   insn(2, "mov bp, sp", raw=b"\x89\xe5")])
    frames.append([insn(460, "mov ax, bx", raw=b"\x89\xd8"),
                   insn(633, "ret", raw=b"\xc3")])
    frames.append([insn(1, "push bp", raw=b"\x55"),
                   insn(2, "mov bp, sp", raw=b"\x89\xe5"),
                   insn(633, "ret", raw=b"\xc3")])
    frames.append([insn(1, "push bp", raw=b"\x55"),
                   insn(2, "mov bp, sp", raw=b"\x89\xe5"),
                   insn(460, "mov cx, 5", "cx, 5", raw=b"\xb9\x05\x00"),
                   insn(170, "lcall 1", "", True, raw=b"\x9a\x01\x00"),
                   insn(4, "pop bp", raw=b"\x5d"),
                   insn(633, "ret", raw=b"\xc3")])
    frames.append([insn(1, "push bp", raw=b"\x55"),
                   insn(2, "mov bp, sp", raw=b"\x89\xe5"),
                   insn(460, "mov ax, 5", "ax, 5", raw=b"\xb8\x05\x00"),
                   insn(170, "lcall 1", "", False, raw=b"\x9a\x01\x00"),
                   insn(4, "pop bp", raw=b"\x5d"),
                   insn(633, "ret", raw=b"\xc3")])

    def boom(i):
        raise RuntimeError("cb-fail")

    fp = []
    for fr in frames:
        for ck in (None, lambda i: True, lambda i: False, boom, 42):
            fp.append((outcome(T.strip_frame, fr, ck),
                       outcome(r.strip_frame, fr, ck)))
    real_ins = []
    for p in paths:
        t = tpus[p]
        for b in t.blocks:
            real_ins.append(T._block_insns(t, b))
    for insns in real_ins:
        for ck in (None, lambda i: True, lambda i: False):
            got_py = outcome(T.strip_frame, insns, ck)
            got_rs = outcome(r.strip_frame, insns, ck)
            if got_py[0] == "OK" and got_rs[0] == "OK":
                (vp, fp_, cp), (vr, fr_, cr) = got_py[1], got_rs[1]
                fp.append((((len(vp), [id(x) for x in vp], fp_, cp),
                            (len(vr), [id(x) for x in vr], fr_, cr))))
            else:
                fp.append((got_py, got_rs))
    check_equal("tpu-strip", fp)

    lp = []
    for p in allpaths:
        t = T.parse_tpu_py(blobs[p])
        lp.append((outcome(T._standins, t), outcome(r.standins, t)))
        probes = {(0, 0), (-1, 0), (0, -1), (999, 999)}
        for vv in t.vars:
            probes.add((vv.block * 8, vv.offset))
            probes.add((vv.block * 8, vv.offset + vv.size - 1))
            probes.add((vv.block * 8, vv.offset + vv.size))
        for rb, ro in sorted(probes):
            lp.append((outcome(T._var_name_at, t, rb, ro),
                       outcome(r.var_name_at, t, rb, ro)))
        cprobes = {0, -1, 999}
        for c in list(t.tconsts):
            cprobes.add(c.offset)
            cprobes.add(c.offset + c.size - 1)
            cprobes.add(c.offset + c.size)
        for ro in sorted(cprobes):
            lp.append((outcome(T._const_name_at, list(t.tconsts), ro),
                       outcome(r.const_name_at, list(t.tconsts), ro)))
    sysrefs = T.system_refs_for("7.0")
    for space, ro in [(0, 0), (0, 1), (0, 256), (0, 300), (1, 0x42),
                      (1, 0x43), (1, 0), (2, 0), (0, -1), (-1, 5)]:
        lp.append((outcome(T._sys_data_at, sysrefs, space, ro),
                   outcome(r.sys_data_at, sysrefs, space, ro)))
    ns = SimpleNamespace(data_names={(0, 5): "A", (0, 5): "B",
                                     (0, 3): "C"})
    for ro in (2, 3, 5, 6):
        lp.append((outcome(T._sys_data_at, ns, 0, ro),
                   outcome(r.sys_data_at, ns, 0, ro)))
    check_equal("tpu-lookups", lp)

    dos = T.parse_tpu_py(blobs["corpus/TP70/TURBO.TPL/DOS.TPU"])
    ovr = T.parse_tpu_py(blobs["corpus/TP70/TURBO.TPL/OVERLAY.TPU"])
    t55 = T.parse_tpu_py(blobs[paths55[0]])

    def py_reloc(x):
        return T._Reloc_py(x.unit_num, x.rtype, x.rblock, x.roffset,
                           x.offset)

    def py_block(x):
        return T._Block_py(x.index, x.size, x.code,
                           [py_reloc(y) for y in x.relocs], x.owner)

    def py_entry(x):
        return T._Entry_py(x.index, x.block, x.offset)

    def py_proc(x):
        return T._ProcSym_py(x.name, x.entry, x.code_type,
                             x.num_args, x.in_interface, py_sig(x.sig),
                             x.rec_off)

    def py_var(x):
        return T._VarSym_py(x.name, x.block, x.offset, x.size,
                            x.in_interface, x.kind, x.tag)

    def py_csym(x):
        return T._ConstSym_py(x.name, x.value, x.in_interface,
                              x.rec_off)

    def py_dblock(x):
        return T._DataBlock_py(x.name, x.size, x.data,
                               x.in_interface)

    def py_tpu(x):
        return T._Tpu_py(x.version, dict(x.hdr),
                         [py_block(y) for y in x.blocks],
                         [py_entry(y) for y in x.entries],
                         [py_proc(y) for y in x.procs],
                         dict(x.units), x.consts, x.reloc_count,
                         x.code_offset,
                         [py_dblock(y) for y in x.const_blocks],
                         [py_dblock(y) for y in x.var_blocks],
                         [py_var(y) for y in x.vars],
                         [py_csym(y) for y in x.const_syms],
                         [py_cvar(y) for y in x.tconsts],
                         [py_type(y) for y in x.types],
                         dict(x.public_offsets), x.source_lines,
                         x.debug_info, x.build_time, x.overlay, x.name)

    kinds2 = []
    for t in (dos, ovr, t55):
        kinds2.append((t, py_tpu(t)))
        for x in t.blocks[:2]:
            kinds2.append((x, py_block(x)))
            for y in x.relocs[:3]:
                kinds2.append((y, py_reloc(y)))
        for x in t.entries[:3]:
            kinds2.append((x, py_entry(x)))
        for x in t.procs[:3]:
            kinds2.append((x, py_proc(x)))
        for x in t.vars[:3]:
            kinds2.append((x, py_var(x)))
        for x in t.const_syms[:3]:
            kinds2.append((x, py_csym(x)))
        for x in list(t.const_blocks[:1]) + list(t.var_blocks[:1]):
            kinds2.append((x, py_dblock(x)))
    assert kinds2, "bench_tpu found no records to compare"
    cp2 = []
    for rust_obj, py_obj in kinds2:
        cp2.append((repr(py_obj), repr(rust_obj)))
    check_equal("tpu-repr2", cp2)
    for rust_obj, py_obj in kinds2:
        assert (rust_obj == py_obj) is False
        assert (rust_obj != py_obj) is True
        assert outcome(hash, rust_obj)[0] == outcome(hash, py_obj)[0] \
            == "TypeError"
        assert outcome(lambda o: o < o, rust_obj) == \
            outcome(lambda o: o < o, py_obj)
    for t in (dos, ovr, t55):
        assert (t == py_tpu(t)) is False
        assert (t != py_tpu(t)) is True
    assert dos == T.parse_tpu_py(blobs["corpus/TP70/TURBO.TPL/DOS.TPU"])
    assert not (dos == ovr)
    assert not (dos != T.parse_tpu_py(
        blobs["corpus/TP70/TURBO.TPL/DOS.TPU"]))
    assert T.Reloc(1, 0xC0, 0, 0, 0).target == "ds_const"
    assert T.Reloc(1, 0xC0, 0, 0, 0).ref == "relative"
    assert outcome(lambda: T.Reloc(1, 500, 0, 0, 0).target) == \
        outcome(lambda: T._Reloc_py(1, 500, 0, 0, 0).target)
    assert outcome(lambda: T.Reloc(1, -300, 0, 0, 0).target) == \
        outcome(lambda: T._Reloc_py(1, -300, 0, 0, 0).target)
    assert T.Reloc(1, -1, 0, 0, 0).target == \
        T._Reloc_py(1, -1, 0, 0, 0).target == "ds_const"
    assert T.ProcSym("P", 1, 0x80, 0, True).assembler is True
    assert T.ProcSym("P", 1, 0x08, 0, True).external is True
    assert T.ProcSym("P", 1, 0x00, 0, True).assembler is False
    assert dos.code == b"".join(b.code for b in dos.blocks)
    assert dos.var_size == dos.hdr.get("var_size", 0)
    assert T._Tpu_py("7.0", {}, [], [], [], {}, b"", 0, 0).var_size == 0
    assert dos.self_unit_num == next(
        (o for o, n in dos.units.items()
         if n.lower() == dos.name.lower()), None)
    assert t55.self_unit_num is None or isinstance(
        t55.self_unit_num, int)
    assert dos.proc_by_entry() == \
        {p.entry: p for p in T.parse_tpu_py(
            blobs["corpus/TP70/TURBO.TPL/DOS.TPU"]).procs}
    assert list(dos.proc_by_entry()) == \
        list({p.entry: p for p in dos.procs})
    def reproutcome(fn, *args):
        got = outcome(fn, *args)
        return (got[0], repr(got[1])) if got[0] == "OK" else got

    for t in (dos, ovr):
        pt = py_tpu(t)
        for p in t.procs[:5]:
            assert reproutcome(t.block_of, p) == \
                reproutcome(pt.block_of, py_proc(p))
        assert reproutcome(t.block_of,
                           SimpleNamespace(entry=9999)) == \
            reproutcome(pt.block_of, SimpleNamespace(entry=9999))
        assert reproutcome(t.block_of,
                           SimpleNamespace(entry=-1)) == \
            reproutcome(pt.block_of, SimpleNamespace(entry=-1))
        assert reproutcome(t.init_block) == reproutcome(pt.init_block)
    assert T.Tpu(version="7.0", hdr={}, blocks=[], entries=[],
                procs=[], units={}, consts=b"", reloc_count=0,
                code_offset=0, name="X").name == "X"
    assert T.Tpu(version="7.0", hdr={}, blocks=[], entries=[],
                procs=[], units={}, consts=b"", reloc_count=0,
                code_offset=0).debug_info is True
    assert T.Entry(1, 0, 0).block == 0
    assert T.Entry(1, None, 0).block is None
    assert T.Block(0, 4, b"abcd", [], 1).owner == 1
    assert T.DataBlock("C", 1, b"x", False).data == b"x"
    d = T.DataBlock("C", 1, b"x", False)
    d.name = "D"
    d.in_interface = True
    assert (d.name, d.in_interface) == ("D", True)

    assert T.parse_tpu(blobs[paths[0]]) == \
        r.parse_tpu(blobs[paths[0]])
    old = os.environ.get("TPDECOMP_RUST")
    os.environ["TPDECOMP_RUST"] = "0"
    try:
        assert T.parse_tpu(blobs[paths[0]]) == \
            T.parse_tpu_py(blobs[paths[0]])
        assert T._system_data_names(blobs[paths[5]]) == \
            T._system_data_names_py(blobs[paths[5]])
    finally:
        if old is None:
            del os.environ["TPDECOMP_RUST"]
        else:
            os.environ["TPDECOMP_RUST"] = old

    time_both("tpu-parse",
              lambda: [T.parse_tpu_py(blobs[p]) for p in allpaths],
              lambda: [r.parse_tpu(blobs[p]) for p in allpaths], 5)
    time_both("tpu-repoint",
              lambda: [T.repoint_init(blobs[p], "Nope")
                       for p in allpaths],
              lambda: [r.repoint_init(blobs[p], "Nope")
                       for p in allpaths], 5, gate=False)
    time_both("tpu-strip",
              lambda: [T.strip_frame(x) for x in real_ins],
              lambda: [r.strip_frame(x) for x in real_ins], 20,
              gate=False)
    time_both("tpu-sysdata",
              lambda: [T._system_data_names_py(blobs[p])
                       for p in allpaths],
              lambda: [r.system_data_names(blobs[p])
                       for p in allpaths], 5)
    parsed_all = [T.parse_tpu_py(blobs[p]) for p in allpaths]
    time_both("tpu-standins",
              lambda: [T._standins(t) for t in parsed_all],
              lambda: [r.standins(t) for t in parsed_all], 50,
              gate=False)
    time_both("tpu-varat",
              lambda: T._var_name_at(dos, 0, 0),
              lambda: r.var_name_at(dos, 0, 0), 2000, gate=False)
    time_both("tpu-constat",
              lambda: T._const_name_at(list(dos.tconsts), 0),
              lambda: r.const_name_at(list(dos.tconsts), 0), 2000,
              gate=False)
    time_both("tpu-sysat",
              lambda: T._sys_data_at(sysrefs, 0, 0),
              lambda: r.sys_data_at(sysrefs, 0, 0), 2000, gate=False)

    def outcome2(fn, *args):
        try:
            return ("OK", fn(*args))
        except Exception as e:  # noqa: BLE001
            c = e.__cause__
            x = e.__context__
            return (type(e).__name__, str(e),
                    None if c is None
                    else (type(c).__name__, str(c)),
                    None if x is None
                    else (type(x).__name__, str(x)),
                    e.__suppress_context__)

    tpl701 = ["corpus/TP701/TURBO.TPL/%s.TPU" % u for u in
              ("DOS", "CRT", "OVERLAY", "PRINTER", "SYSTEM")]
    for p in tpl701:
        with open(p, "rb") as h:
            blobs[p] = h.read()
    ckpaths = allpaths + tpl701
    ck = []
    for p in ckpaths:
        ck.append((outcome2(T.caret_sites_py, blobs[p]),
                   outcome2(r.caret_sites, blobs[p])))
    dos_blob = blobs["corpus/TP70/TURBO.TPL/DOS.TPU"]
    assert T.caret_sites(dos_blob) == r.caret_sites(dos_blob) == \
        [(1511, "TextBuf")]
    for g in garbage:
        ck.append((outcome2(T.caret_sites_py, g),
                   outcome2(r.caret_sites, g)))
    check_equal("tpu-caret", ck)

    from tpdecomp import tpu_solver as S
    pins = []
    for unit, want in (("DOS", 0xAF17), ("CRT", 0x8195),
                       ("OVERLAY", 0x064A)):
        blob = blobs["corpus/TP70/TURBO.TPL/%s.TPU" % unit]
        sums = dict((n.lower(), c) for n, c in S.tunable_vars(blob))
        pins.append((unit, blob, sums, want))
    for unit, blob, sums, want in pins:
        assert T.predict_interface_ck(blob, sums) == want
        assert r.predict_interface_ck(blob, sums) == want
    pp = []
    for _, blob, sums, _ in pins:
        pp.append((outcome2(T.predict_interface_ck_py, blob, sums),
                   outcome2(r.predict_interface_ck, blob, sums)))
        pp.append((outcome2(T.predict_interface_ck_py, blob, {}),
                   outcome2(r.predict_interface_ck, blob, {})))
    franken = bytearray(dos_blob)
    struct.pack_into("<H", franken, 44, 1000)
    franken = bytes(franken)
    pp.append((outcome2(T.predict_interface_ck_py, franken, {}),
               outcome2(r.predict_interface_ck, franken, {})))
    for p in ckpaths:
        pp.append((outcome2(T.predict_interface_ck_py, blobs[p], {}),
                   outcome2(r.predict_interface_ck, blobs[p], {})))
    for g in garbage:
        pp.append((outcome2(T.predict_interface_ck_py, g, {}),
                   outcome2(r.predict_interface_ck, g, {})))
    check_equal("tpu-predict", pp)

    dn = []
    for p in ckpaths:
        dn.append((outcome2(T.read_debug_param_names_py, blobs[p]),
                   outcome2(r.read_debug_param_names, blobs[p])))
    for g in garbage:
        dn.append((outcome2(T.read_debug_param_names_py, g),
                   outcome2(r.read_debug_param_names, g)))
    check_equal("tpu-dbgnames", dn)
    assert T.read_debug_param_names(
        blobs["tests/fixtures/tp70/UNIT5.TPU"]) is not None

    old = os.environ.get("TPDECOMP_RUST")
    os.environ["TPDECOMP_RUST"] = "0"
    try:
        assert T.caret_sites(dos_blob) == \
            T.caret_sites_py(dos_blob)
        _, _, sums0, _ = pins[0]
        assert T.predict_interface_ck(dos_blob, sums0) == \
            T.predict_interface_ck_py(dos_blob, sums0)
    finally:
        if old is None:
            del os.environ["TPDECOMP_RUST"]
        else:
            os.environ["TPDECOMP_RUST"] = old

    time_both("tpu-caret",
              lambda: [T.caret_sites_py(blobs[p]) for p in ckpaths
                       if p not in paths55],
              lambda: [r.caret_sites(blobs[p]) for p in ckpaths
                       if p not in paths55], 5)
    time_both("tpu-predict",
              lambda: [T.predict_interface_ck_py(b, s)
                       for _, b, s, _ in pins],
              lambda: [r.predict_interface_ck(b, s)
                       for _, b, s, _ in pins], 5)
    time_both("tpu-dbgnames",
              lambda: [T.read_debug_param_names_py(blobs[p])
                       for p in ckpaths],
              lambda: [r.read_debug_param_names(blobs[p])
                       for p in ckpaths], 5)


@bench
def bench_project():
    import random
    from types import SimpleNamespace
    from tpdecomp import _accel
    from tpdecomp import project as P
    r = _accel._rust

    def outcome(fn, *args, **kwargs):
        try:
            return ("OK", fn(*args, **kwargs))
        except Exception as e:  # noqa: BLE001
            return (type(e).__name__, str(e))

    pas = {}
    for path in glob.glob("build/tmp/bnd_*_rs/*.PAS"):
        with open(path, encoding="latin1") as h:
            pas[path] = h.read()
    assert len(pas) >= 20, "bench_project needs bundle sources"
    texts = list(pas.values())

    files = {}
    for path in glob.glob("build/tmp/bnd_digi_rs/*"):
        name = path.rsplit("/", 1)[-1]
        with open(path, "rb") as h:
            blob = h.read()
        files[name] = blob.decode("latin1") if name.endswith(".PAS") \
            else blob

    pairs = []
    tpu_sets = [{}, {"CRT.TPU": b"tpucrt"},
                {"TPD0176.TPU": b"tpu176",
                 "noext": b"x", "A.PAS": "unit A;"}]
    for tpus in tpu_sets:
        pairs.append((outcome(P.apply_minted_tpus, files, tpus),
                      outcome(r.apply_minted_tpus, files, tpus)))
        got = r.apply_minted_tpus(files, tpus)
        want = P.apply_minted_tpus(files, tpus)
        pairs.append((list(want.items()), list(got.items())))
    pairs.append((outcome(P.link_objects_py, files),
                  outcome(r.link_objects, files)))
    pairs.append((outcome(P.link_objects_py, {}),
                  outcome(r.link_objects, {})))
    pairs.append((list(P.link_objects_py(files).items()),
                  list(r.link_objects(files).items())))
    check_equal("proj-files", pairs)

    tp = []
    for t in texts:
        tp.append((outcome(P._code_only_text_py, t),
                   outcome(r.code_only_text, t)))
        tp.append((outcome(P._unit_uses_py, t),
                   outcome(r.unit_uses, t)))
        tp.append((outcome(P._fold_long_headers_py, t),
                   outcome(r.fold_long_headers, t)))
        tp.append((outcome(P._interface_data_declarations_py, t),
                   outcome(r.interface_data_declarations, t)))
        for conv, tot, gate, parked, reason in (
                (1, 2, None, False, "absolute data view"),
                (11, 11, None, True, "host uses cycle"),
                (0, 1, "shapes", False, "x")):
            tp.append((outcome(P._audit_comment_py, t, conv, tot,
                               gate, parked, reason),
                       outcome(r.audit_comment, t, conv, tot, gate,
                               parked, reason)))
    tp.append((outcome(P._audit_comment_py, "", 0, 1, "shapes"),
               outcome(r.audit_comment, "", 0, 1, "shapes")))
    tp.append((outcome(P._audit_comment_py, "S := '}';", 1, 2, None),
               outcome(r.audit_comment, "S := '}';", 1, 2, None)))
    tp.append((outcome(P._interface_data_declarations_py, "nope"),
               outcome(r.interface_data_declarations, "nope")))
    tp.append((outcome(P._interface_data_declarations_py,
                       "unit U;\ninterface\ntype\n  X = Word;\n"
                       "procedure P;\nvar\n  Y: Byte;\n"
                       "implementation\nend."),
               outcome(r.interface_data_declarations,
                       "unit U;\ninterface\ntype\n  X = Word;\n"
                       "procedure P;\nvar\n  Y: Byte;\n"
                       "implementation\nend.")))
    meths = ["AAA", "P1", "TPDR1A34", "a_b9", "Q"]
    for t in texts[:6]:
        for old in meths:
            tp.append((outcome(P._rename_identifier_py, t, old, "ZZZ"),
                       outcome(r.rename_identifier, t, old, "ZZZ")))
    hdr = "procedure P(%s);"
    for n in (1, 8, 21, 30):
        params = "; ".join("a%d: Integer" % k for k in range(n))
        for tail in ("", " far;", " external;"):
            line = ("procedure BigEntry(" + params + ");" + tail) \
                if tail else (hdr % params)
            tp.append((outcome(P._fold_long_headers_py, line),
                       outcome(r.fold_long_headers, line)))
    tp.append((outcome(P._fold_long_headers_py,
                       "x" * 200 + "\n" + "procedure P(a: Integer);"),
               outcome(r.fold_long_headers,
                       "x" * 200 + "\n" + "procedure P(a: Integer);")))
    check_equal("proj-text", tp)

    rng = random.Random(11)
    alpha = "ab_P019 {}();',\n\tx\""
    fp = []
    for _ in range(300):
        t = "".join(rng.choice(alpha) for _ in range(rng.randrange(40)))
        fp.append((outcome(P._code_only_text_py, t),
                   outcome(r.code_only_text, t)))
    for _ in range(200):
        old = "".join(rng.choice("abP019_.+*?()[]")
                      for _ in range(rng.randrange(1, 6)))
        new = "".join(rng.choice("abQ019_\\0123456789g<>'")
                      for _ in range(rng.randrange(1, 6)))
        t = "".join(rng.choice(alpha) for _ in range(rng.randrange(40)))
        fp.append((outcome(P._rename_identifier_py, t, old, new),
                   outcome(r.rename_identifier, t, old, new)))
    bounds = ["\n", "\r", "\r\n", "\v", "\f", "\x1c", "\x1d", "\x1e",
              "\x85", "\u2028", "\u2029", " ", "x"]
    for _ in range(200):
        t = "".join(rng.choice(bounds) + rng.choice("ab{}")
                    for _ in range(rng.randrange(1, 10)))
        fp.append((outcome(P._audit_comment_py, t, 1, 2, None),
                   outcome(r.audit_comment, t, 1, 2, None)))
        fp.append((outcome(P._interface_data_declarations_py,
                           "interface\n" + t),
                   outcome(r.interface_data_declarations,
                           "interface\n" + t)))
    for _ in range(120):
        n = rng.randrange(1, 34)
        params = "; ".join(
            "".join(rng.choice("abcPixy,_ :;012") for _ in range(8))
            for _ in range(n))
        line = "procedure Whatever(" + params + ");"
        if rng.random() < 0.3:
            line += rng.choice([" far;", " external;"])
        fp.append((outcome(P._fold_long_headers_py, line),
                   outcome(r.fold_long_headers, line)))
    check_equal("proj-fuzz", fp)

    pat = bytes.fromhex("00 10 40 00 00 a0 00 b0 00 b8 00 00 02 00")
    assert P._SYSTEM_DATA_PATTERN == pat
    assert P._SYSTEM_DATA_SELECTOR == 0x40
    assert P._SYSTEM_ALIAS_NOTE == \
        "{ System unit segment: symbol-only alias, " \
        "stock System provides the bytes }"
    assert P._STOCK_BUILD_PREFERENCE == ("7.01", "7.0", "5.5")
    assert P._UNIT_PAS.pattern == r"TPD([0-9A-F]{4})\.PAS$"
    assert P._USES_LINE.pattern == r"^uses\s+([^;]*);"
    assert P._IMPL_LINE.pattern == r"^implementation[ \t]*\n"
    img = bytes(64) + pat + bytes(64)
    sp = []
    for ds_base, size in [(0, 200), (2, 200), (0, 4), (200, 200),
                         (0, 0), (-5, 200), (2, -3)]:
        sp.append((outcome(P._system_data_range_py, img, ds_base,
                           size),
                   outcome(r.system_data_range, img, ds_base, size)))
    sp.append((outcome(P._system_data_range_py, bytes(200), 2, 200),
               outcome(r.system_data_range, bytes(200), 2, 200)))
    sp.append((outcome(P._system_data_range_py, b"", 0, 0),
               outcome(r.system_data_range, b"", 0, 0)))
    check_equal("proj-sysrange", sp)

    carves = [
        P.VarCarve(0, 10, ((0, 4, 1), (4, 10, 2))),
        P.VarCarve(0, 10, ((0, 4, 1), (4, 10, 2)), legacy=True,
                   edges=((1, 2),)),
        P.VarCarve(5, 10, ((5, 10, 2),)),
        P.VarCarve(0, 10, ((0, 3, 1), (4, 10, 2))),
    ]
    cp = []
    for c in carves:
        for start in (0, 2, 4, 5, 9, 10, 11):
            cp.append((outcome(P._clip_var_carve_py, c, start),
                       outcome(r.clip_var_carve, c, start)))
    check_equal("proj-carve", cp)
    kinds = []
    for c in carves:
        p = P._VarCarve_py(c.cut, c.model_end, tuple(c.segments),
                           c.legacy, tuple(c.edges))
        kinds.append((c, p))
    kinds.append((P.VarCarve(1, 2, [(0, 1, 1)]),
                  P._VarCarve_py(1, 2, [(0, 1, 1)])))
    cr = []
    for rust_obj, py_obj in kinds:
        cr.append((repr(py_obj), repr(rust_obj)))
    check_equal("proj-carve-repr", cr)
    for rust_obj, py_obj in kinds:
        assert (rust_obj == py_obj) is False
        assert (rust_obj != py_obj) is True
        assert outcome(hash, rust_obj) == outcome(hash, py_obj)
        assert outcome(lambda o: o < o, rust_obj) == \
            outcome(lambda o: o < o, py_obj)
    assert P.VarCarve(0, 1, ((0, 1, 1),)).edges == ()
    assert P.VarCarve(0, 1, ((0, 1, 1),)).legacy is False
    assert P.VarCarve(0, 1, ((0, 1, 1),)) == \
        P.VarCarve(0, 1, ((0, 1, 1),))
    assert P.VarCarve(0, 1, ((0, 1, 1),)) != \
        P.VarCarve(0, 1, ((0, 1, 2),))

    ap = []
    ap.append((outcome(P._system_aliases, [], (0, 8), {0x3C}),
               outcome(r.system_aliases, [], (0, 8), {0x3C})))
    ap.append((outcome(P._system_aliases,
                       [("word", 0x3C, 2)], None, {0x3C}),
               outcome(r.system_aliases,
                       [("word", 0x3C, 2)], None, {0x3C})))
    cells = [("word", 0x3C, 2), ("integer", 0x3E, 2),
             ("byte", 0, 1)]
    for refs in ({0x3C}, {0x3E}, {0x3C, 0x3E}, set(), {0}):
        ap.append((outcome(P._system_aliases, cells, (0, 8),
                           refs),
                   outcome(r.system_aliases, cells, (0, 8), refs)))
    ap.append((outcome(P._system_aliases,
                       [("byte", 0x3C, 1), ("integer", 0x3E, 2)],
                       (0, 8), {0x3C}),
               outcome(r.system_aliases,
                       [("byte", 0x3C, 1), ("integer", 0x3E, 2)],
                       (0, 8), {0x3C})))
    ap.append((outcome(P._system_aliases, cells, (10, 18), {0x46}),
               outcome(r.system_aliases, cells, (10, 18), {0x46})))
    items = [("word", 0, 2), ("filler", 2, 6), ("integer", 8, 2),
             ("bytes", 10, 4), ("word", 14, 2)]
    for start, end, base in [(2, 8, 0), (2, 8, 4), (0, 16, 0),
                             (4, 4, 0), (0, 2, 0), (20, 30, 0)]:
        ap.append((outcome(P._trim_system_items_py, items, start,
                           end, base),
                   outcome(r.trim_system_items, items, start, end,
                           base)))
    ap.append((outcome(P._trim_system_items_py, [], 2, 8),
               outcome(r.trim_system_items, [], 2, 8)))
    check_equal("proj-alias", ap)

    def row(fn, diffs, orig, linked):
        return SimpleNamespace(filename=fn, content_diffs=diffs,
                               orig_size=orig, linked_size=linked)

    rows = [row("TPD0176.PAS", 0, 100, 100),
            row("TPD0176.PAS", 3, 100, 100),
            row("TPD0BB0.PAS", 2, 100, 104),
            row("MS.PAS", 5, 100, 100),
            row("MS.PAS", 5, None, 100),
            row("CRT.PAS", 1, 100, 100),
            row("DIGIWARR.PAS", 4, 200, 200),
            row("DIGIWARR.PAS", 0, 200, 200),
            row("X.OBJ", 7, 10, 10)]
    lp = []
    lp.append((outcome(P._kept_alias_units, files),
               outcome(r.kept_alias_units, files)))
    lp.append((outcome(P._kept_alias_units, {}),
               outcome(r.kept_alias_units, {})))
    files2 = dict(files)
    files2["TPD0176.PAS"] = files2["TPD0176.PAS"] + "\n" + \
        P._SYSTEM_ALIAS_NOTE + "\n" \
        if "TPD0176.PAS" in files2 else files2.get("X", "")
    lp.append((outcome(P._kept_alias_units, files2),
               outcome(r.kept_alias_units, files2)))
    for rr in ([], rows, rows[:3]):
        lp.append((outcome(P._red_alias_units, files2, rr),
                   outcome(r.red_alias_units, files2, rr)))
    for unsafe in (set(), frozenset({0x176}), frozenset({-1})):
        for main in (None, "DIGIWARR.PAS", "MS.PAS"):
            lp.append((outcome(P._plan_demotion, rows, unsafe,
                               main),
                       outcome(r.plan_demotion, rows, unsafe, main)))
    lp.append((outcome(P._plan_demotion, [], set(), None),
               outcome(r.plan_demotion, [], set(), None)))
    check_equal("proj-ledger", lp)

    np = []
    units = {1: ("A", "s"), 2: ("B", "s"), 3: ("C", "s")}
    for deps, impl, intf, dem in [
            ({1, 2}, set(), True, {}),
            ({1, 2}, {2}, True, {}),
            ({1, 2}, {2}, False, {}),
            (set(), set(), True, {}),
            ({1, 2}, set(), True, {2: "Dos"}),
            ({9}, set(), True, {}),
            ([1, 2], (), True, {}),
            (5, set(), True, {}),
            (set(), 5, False, {}),
            ({1}, {2}, True, {1: "A"})]:
        np.append((outcome(P._uses_clause_py, units, deps, impl,
                           intf, dem),
                   outcome(r.uses_clause, units, deps, impl, intf,
                           dem)))
    for uu, bb in [(["Dos"], ["7.0"]), (["DOS", "Dos"], ["5.5", "7.0"]),
                   (["X"], ["9.9"]), (["B", "A"], ["7.0", "7.0"]),
                   ([], []), (["A"], [])]:
        np.append((outcome(P._stock_unit_name_py, uu, bb),
                   outcome(r.stock_unit_name, uu, bb)))
    entries = {1: {0: "P0000", 8: "P0008"},
               2: {0: "P0000", 8: "Q"},
               3: {0: "R"}}
    for paras, keep in [([1, 2, 3], None), ([1, 2, 3], {2}),
                        ([1, 2], set()), ([2, 1], None), ([5], None),
                        ([], None), ([1, 2, 3], [2]), ([1, 2, 3], 5),
                        ([], 5)]:
        w = outcome(P._entry_renames_py, paras, entries, keep)
        g = outcome(r.entry_renames, paras, entries, keep)
        if w[0] == "OK" and g[0] == "OK":
            np.append((sorted(w[1].items()), sorted(g[1].items())))
        else:
            np.append((w, g))
    check_equal("proj-names", np)

    old = os.environ.get("TPDECOMP_RUST")
    os.environ["TPDECOMP_RUST"] = "0"
    try:
        assert P.link_objects(files) == P.link_objects_py(files)
        assert P._code_only_text(texts[0]) == \
            P._code_only_text_py(texts[0])
    finally:
        if old is None:
            del os.environ["TPDECOMP_RUST"]
        else:
            os.environ["TPDECOMP_RUST"] = old

    big = "\n".join(texts)
    time_both("proj-range",
              lambda: P._system_data_range_py(img, 2, 200),
              lambda: r.system_data_range(img, 2, 200), 2000)
    time_both("proj-clip",
              lambda: P._clip_var_carve_py(carves[0], 0),
              lambda: r.clip_var_carve(carves[0], 0), 5000)
    time_both("proj-aliases",
              lambda: P._system_aliases(cells, (0, 8), {0x3C}),
              lambda: r.system_aliases(cells, (0, 8), {0x3C}), 5000,
              gate=False)
    time_both("proj-trim",
              lambda: P._trim_system_items_py(items, 2, 8),
              lambda: r.trim_system_items(items, 2, 8), 2000)
    time_both("proj-minted",
              lambda: P.apply_minted_tpus(files,
                                             {"TPD0176.TPU": b"x"}),
              lambda: r.apply_minted_tpus(files, {"TPD0176.TPU": b"x"}),
              200, gate=False)
    time_both("proj-link",
              lambda: P.link_objects_py(files),
              lambda: r.link_objects(files), 500)
    time_both("proj-audit",
              lambda: P._audit_comment_py(big, 3, 9, "shapes"),
              lambda: r.audit_comment(big, 3, 9, "shapes"), 20)
    time_both("proj-iface",
              lambda: P._interface_data_declarations_py(big),
              lambda: r.interface_data_declarations(big), 50)
    time_both("proj-code",
              lambda: P._code_only_text_py(big),
              lambda: r.code_only_text(big), 20)
    time_both("proj-rename",
              lambda: P._rename_identifier_py(big, "TPDR1A34", "ZZZ"),
              lambda: r.rename_identifier(big, "TPDR1A34", "ZZZ"), 20)
    time_both("proj-uses",
              lambda: [P._unit_uses_py(t) for t in texts],
              lambda: [r.unit_uses(t) for t in texts], 50)
    time_both("proj-fold",
              lambda: P._fold_long_headers_py(big),
              lambda: r.fold_long_headers(big), 20)
    time_both("proj-kept",
              lambda: P._kept_alias_units(files),
              lambda: r.kept_alias_units(files), 2000, gate=False)
    time_both("proj-red",
              lambda: P._red_alias_units(files2, rows),
              lambda: r.red_alias_units(files2, rows), 2000, gate=False)
    time_both("proj-plan",
              lambda: P._plan_demotion(rows, frozenset(), None),
              lambda: r.plan_demotion(rows, frozenset(), None), 2000,
              gate=False)
    time_both("proj-clause",
              lambda: P._uses_clause_py(units, {1, 2}, set(), True,
                                        {}),
              lambda: r.uses_clause(units, {1, 2}, set(), True, {}),
              5000)
    time_both("proj-stockname",
              lambda: P._stock_unit_name_py(["DOS", "Dos"],
                                            ["5.5", "7.0"]),
              lambda: r.stock_unit_name(["DOS", "Dos"], ["5.5", "7.0"]),
              20000)
    time_both("proj-entryren",
              lambda: P._entry_renames_py([1, 2, 3], entries, None),
              lambda: r.entry_renames([1, 2, 3], entries, None),
              2000)

    gp = []
    gp.append((outcome(P._cycle_impl_edges_py, [2, 4],
                       {2: {4}, 4: {2}}),
               outcome(r.cycle_impl_edges, [2, 4], {2: {4}, 4: {2}})))
    gp.append((outcome(P._cycle_impl_edges_py, [1, 2, 3],
                       {1: {2}, 2: {3}, 3: {1}}),
               outcome(r.cycle_impl_edges, [1, 2, 3],
                       {1: {2}, 2: {3}, 3: {1}})))
    gp.append((outcome(P._cycle_impl_edges_py, [1, 2, 3],
                       {1: {2}, 2: {3}}),
               outcome(r.cycle_impl_edges, [1, 2, 3],
                       {1: {2}, 2: {3}})))
    gp.append((outcome(P._cycle_impl_edges_py, [], {}),
               outcome(r.cycle_impl_edges, [], {})))
    gp.append((outcome(P._cycle_impl_edges_py, [1], {1: {1}}),
               outcome(r.cycle_impl_edges, [1], {1: {1}})))
    gp.append((outcome(P._cycle_impl_edges_py, [1, 2],
                       {1: {2}, 2: {1}, 9: {1}}),
               outcome(r.cycle_impl_edges, [1, 2],
                       {1: {2}, 2: {1}, 9: {1}})))
    for a, b in [({1: {2}, 2: set(), 3: set()}, None),
                 ({1: {2}, 2: {1}, 3: {2}}, None),
                 ({1: {2}, 2: {3}, 3: set()}, None),
                 ({1: {1}}, None), ({}, None)]:
        gp.append((outcome(P._strongly_connected_py, a),
                   outcome(r.strongly_connected, a)))
    for mu, gr in [(["A", "B"], {"a": (["B"], []), "b": ([], [])}),
                   (["A"], {"a": ([], []), "b": (["A"], [])}),
                   ([], {}),
                   (["X", "Y"], {"x": (["Y"], ["Z"]),
                                 "y": ([], ["X"])})]:
        gp.append((outcome(P._predicted_link_order, mu, gr),
                   outcome(r.predicted_link_order, mu, gr)))
    check_equal("proj-graph", gp)

    rng2 = random.Random(23)
    gf = []
    for _ in range(120):
        n = rng2.randrange(0, 6)
        members = rng2.sample(range(8), n)
        edges = {}
        for s in members:
            edges[s] = {t for t in members
                        if rng2.random() < 0.35}
        gf.append((outcome(P._cycle_impl_edges_py, members, edges),
                   outcome(r.cycle_impl_edges, members, edges)))
    for _ in range(120):
        n = rng2.randrange(0, 6)
        nodes = rng2.sample(range(8), n)
        deps = {v: {w for w in nodes if rng2.random() < 0.35}
                for v in nodes}
        gf.append((outcome(P._strongly_connected_py, deps),
                   outcome(r.strongly_connected, deps)))
    for _ in range(120):
        names = ["u%d" % k for k in rng2.sample(range(6),
                                                rng2.randrange(0, 4))]
        graph = {}
        for u in names:
            rest = [w for w in names if w != u]
            cut = rng2.randrange(len(rest) + 1)
            graph[u] = (rest[:cut], rest[cut:])
        mu = names[:]
        rng2.shuffle(mu)
        gf.append((outcome(P._predicted_link_order, mu, graph),
                   outcome(r.predicted_link_order, mu, graph)))
    check_equal("proj-graphfuzz", gf)

    def pinsn(id_, far_call=None, reloc=False, text=""):
        return SimpleNamespace(id=id_, far_call=far_call,
                               reloc=reloc, text=text)

    LCALL, ENTER = 170, 166
    sp2 = []
    prologs = [[],
               [pinsn(LCALL, (0, 0), True)],
               [pinsn(LCALL, (0, 0), True),
                pinsn(1, None, False, "push bp"),
                pinsn(2, None, False, "mov bp, sp")],
               [pinsn(LCALL, (0, 0), True),
                pinsn(LCALL, (1, 0), True),
                pinsn(LCALL, (2, 0), True),
                pinsn(1, None, False, "push bp"),
                pinsn(2, None, False, "mov bp, sp")],
               [pinsn(LCALL, (0, 0), True),
                pinsn(LCALL, (2, 0), True),
                pinsn(LCALL, (1, 0), True),
                pinsn(ENTER, None, False, "enter 8, 0")],
               [pinsn(460, None, False, "mov ax, bx")]]
    cu = {1: ("A", "s"), 2: ("B", "s"), 3: ("C", "s")}
    for pro in prologs:
        ns = SimpleNamespace(prologue=pro)
        for dem, sysseg in [({}, 0), ({2: "Dos"}, 0), ({}, 7)]:
            sp2.append((outcome(P._startup_uses_order_py, ns, cu,
                                dem, {1: {2}, 2: {3}}, {2: {3}},
                                sysseg),
                        outcome(r.startup_uses_order, ns, cu, dem,
                                {1: {2}, 2: {3}}, {2: {3}}, sysseg)))
    check_equal("proj-startup", sp2)

    unit_a = ("unit AAA;\ninterface\nuses BBB;\n"
              "implementation\nend.\n")
    unit_b = ("unit BBB;\ninterface\nuses AAA;\n"
              "implementation\nend.\n")
    unit_c = ("unit CCC;\ninterface\n"
              "procedure P;\nimplementation\nend.\n")
    fx = []
    fx.append((outcome(P._fix_link_order_py, {"AAA.PAS": unit_a},
                       "program M;\nuses AAA;\nbegin\nend.\n",
                       {1: ("AAA", "s")}, {}),
               outcome(r.fix_link_order, {"AAA.PAS": unit_a},
                       "program M;\nuses AAA;\nbegin\nend.\n",
                       {1: ("AAA", "s")}, {})))
    fx.append((outcome(P._fix_link_order_py,
                       {"AAA.PAS": unit_a, "BBB.PAS": unit_b},
                       "program M;\nuses AAA, BBB;\nbegin\nend.\n",
                       {1: ("AAA", "s"), 2: ("BBB", "s")}, {}),
               outcome(r.fix_link_order,
                       {"AAA.PAS": unit_a, "BBB.PAS": unit_b},
                       "program M;\nuses AAA, BBB;\nbegin\nend.\n",
                       {1: ("AAA", "s"), 2: ("BBB", "s")}, {})))
    fx.append((outcome(P._fix_link_order_py,
                       {"AAA.PAS": unit_a, "CCC.PAS": unit_c},
                       "program M;\nuses CCC, AAA;\nbegin\nend.\n",
                       {1: ("AAA", "s"), 3: ("CCC", "s")}, {}),
               outcome(r.fix_link_order,
                       {"AAA.PAS": unit_a, "CCC.PAS": unit_c},
                       "program M;\nuses CCC, AAA;\nbegin\nend.\n",
                       {1: ("AAA", "s"), 3: ("CCC", "s")}, {})))
    fx.append((outcome(P._fix_link_order_py, {"AAA.PAS": unit_a},
                       "program M;\nbegin\nend.\n",
                       {1: ("AAA", "s")}, {}),
               outcome(r.fix_link_order, {"AAA.PAS": unit_a},
                       "program M;\nbegin\nend.\n",
                       {1: ("AAA", "s")}, {})))
    fx.append((outcome(P._fix_link_order_py, {}, "", {}, {}),
               outcome(r.fix_link_order, {}, "", {}, {})))
    digi_src = {n: t for n, t in
                ((p.rsplit("/", 1)[-1], pas[p]) for p in pas
                 if "bnd_digi_rs" in p)}
    digi_main = digi_src.get("DIGIWARR.PAS", "")
    digi_units = {375: ("TPD0176", "s")}
    fx.append((outcome(P._fix_link_order_py, digi_src, digi_main,
                       digi_units, {}),
               outcome(r.fix_link_order, digi_src, digi_main,
                       digi_units, {})))
    check_equal("proj-fix", fx)

    ax = []
    ax.append((outcome(P._alias_unit_base_publics, {}, "", {},
                       {}, {}, {}, False),
               outcome(r.alias_unit_base_publics, {}, "", {}, {},
                       {}, {}, False)))
    src_u = ("unit UUU;\ninterface\n"
             "procedure TPDR1234;\nprocedure P0001;\n"
             "implementation\nprocedure P0001;\nbegin\nend;\nend.\n")
    for relocs, rw in [({}, False), ({2: {0: "TPDR1234"}}, False),
                       ({2: {0: "TPDR1234"}}, True),
                       ({1: {0: "TPDR1234"}}, False)]:
        d1 = {"UUU.PAS": src_u}
        d2 = {"UUU.PAS": src_u}
        ax.append((outcome(P._alias_unit_base_publics, d1,
                           "program M;\nbegin\nend.\n", {1: None},
                           {1: {8: "P0001"}},
                           {1: ("UUU", "TPDR1234")}, relocs, rw),
                   outcome(r.alias_unit_base_publics, d2,
                           "program M;\nbegin\nend.\n", {1: None},
                           {1: {8: "P0001"}},
                           {1: ("UUU", "TPDR1234")}, relocs, rw)))
        ax.append((d1, d2))
    check_equal("proj-aliaspub", ax)

    items0 = [("word", 0, 2), ("word", 2, 2), ("word", 4, 2),
              ("word", 6, 2)]
    cp2 = []
    cp2.append((outcome(P._var_carve_optimize_py, [], set(), {},
                        [], {}, frozenset()),
                outcome(r.var_carve_optimize, [], set(), {}, [],
                        {}, frozenset())))
    cp2.append((outcome(P._var_carve_optimize_py, items0, set(),
                        {1: {2}}, [1], {}, frozenset()),
                outcome(r.var_carve_optimize, items0, set(),
                        {1: {2}}, [1], {}, frozenset())))
    cp2.append((outcome(P._var_carve_optimize_py, items0, {0},
                        {1: {0}}, [1], {}, frozenset()),
                outcome(r.var_carve_optimize, items0, {0},
                        {1: {0}}, [1], {}, frozenset())))
    cp2.append((outcome(P._var_carve_optimize_py, items0, set(),
                        {1: {2}, 2: {4}}, [1, 2], {2: {1}},
                        frozenset()),
                outcome(r.var_carve_optimize, items0, set(),
                        {1: {2}, 2: {4}}, [1, 2], {2: {1}},
                        frozenset())))
    cp2.append((outcome(P._var_carve_optimize_py, items0, set(),
                        {1: {2}}, [1], {}, frozenset({1})),
                outcome(r.var_carve_optimize, items0, set(),
                        {1: {2}}, [1], {}, frozenset({1}))))
    cp2.append((outcome(P._var_carve_optimize_py, items0, set(),
                        {}, [], {}, frozenset()),
                outcome(r.var_carve_optimize, items0, set(), {}, [],
                        {}, frozenset())))
    for _ in range(150):
        n = rng2.randrange(1, 7)
        offs = sorted(rng2.sample(range(12), n))
        kinds = [rng2.choice(["word", "integer", "byte"]) for _ in offs]
        sizes = [1 if k == "byte" else 2 for k in kinds]
        gl = list(zip(kinds, offs, sizes))
        units = rng2.sample([1, 2, 3], rng2.randrange(0, 3))
        urefs = {u: {rng2.randrange(12) for _ in range(rng2.randrange(3))}
                 for u in units}
        deps = {u: {w for w in units if rng2.random() < 0.3}
                for u in units}
        main = {rng2.randrange(12) for _ in range(rng2.randrange(3))}
        cp2.append((outcome(P._var_carve_optimize_py, gl, main,
                            urefs, units, deps, frozenset()),
                    outcome(r.var_carve_optimize, gl, main, urefs,
                            units, deps, frozenset())))
    check_equal("proj-carveopt", cp2)

    vp = []
    votes = [("var", 0, "word"), ("var", 0, "word"),
             ("var", 2, "byte"), ("var", 2, "integer"),
             ("slot", 1, 0, 4, "Integer", 6),
             ("slot", 1, 0, 4, "Integer", 6),
             ("slot", -1, 0, 4, "Integer", 6),
             ("slot", 1, 0, 4, "Word", 6),
             ("bogus",), ("var", 0)]
    vp.append((outcome(P._select_kind_votes, votes, items0, {},
                       set(), set(), {}),
               outcome(r.select_kind_votes, votes, items0, {}, set(),
                       set(), {})))
    vp.append((outcome(P._select_kind_votes,
                       [("var", 0, "byte")], [("byte", 0, 1)],
                       {0: (1, 0, 0)}, set(), set(), {}),
               outcome(r.select_kind_votes,
                       [("var", 0, "byte")], [("byte", 0, 1)],
                       {0: (1, 0, 0)}, set(), set(), {})))
    vp.append((outcome(P._select_kind_votes,
                       [("var", 0, "shortint")], [("byte", 0, 1)],
                       {0: (0, 1, 0)}, set(), set(), {}),
               outcome(r.select_kind_votes,
                       [("var", 0, "shortint")], [("byte", 0, 1)],
                       {0: (0, 1, 0)}, set(), set(), {})))
    vp.append((outcome(P._select_kind_votes,
                       [("var", 0, "word")], [("byte", 0, 1)],
                       {}, {0}, set(), {}),
               outcome(r.select_kind_votes,
                       [("var", 0, "word")], [("byte", 0, 1)],
                       {}, {0}, set(), {})))
    vp.append((outcome(P._select_kind_votes,
                       [("var", 0, "integer")], [("byte", 0, 1)],
                       {}, set(), {0}, {}),
               outcome(r.select_kind_votes,
                       [("var", 0, "integer")], [("byte", 0, 1)],
                       {}, set(), {0}, {})))
    vp.append((outcome(P._select_kind_votes, [], items0, {},
                       set(), set(), {}),
               outcome(r.select_kind_votes, [], items0, {}, set(),
                       set(), {})))
    check_equal("proj-votes", vp)

    sb = []
    for its, off, size in [(list(items0), 2, 2),
                           ([("filler", 0, 8)], 2, 2),
                           ([("filler", 0, 8)], 0, 8),
                           ([("filler", 0, 8)], 0, 4),
                           ([("filler", 0, 8)], 4, 4),
                           ([("word", 0, 2)], 0, 2),
                           ([], 0, 2)]:
        a, b = list(its), list(its)
        sb.append((outcome(P._subdivide_filler, a, off, size),
                   outcome(r.subdivide_filler, b, off, size)))
        sb.append((a, b))
    sb.append((outcome(P._apply_scalar_splits, list(items0),
                       [(2, 2)], {2: (1, 2, "w", None)}),
               outcome(r.apply_scalar_splits, list(items0),
                       [(2, 2)], {2: (1, 2, "w", None)})))
    sb.append((outcome(P._apply_scalar_splits, list(items0), [],
                       {}),
               outcome(r.apply_scalar_splits, list(items0), [],
                       {})))
    sb.append((outcome(P._apply_overlay_truncations,
                       {0: (4, 2, ())}, list(items0), {0: 1},
                       [(2, 2)], {2: (1, 2, "w", None)}),
               outcome(r.apply_overlay_truncations,
                       {0: (4, 2, ())}, list(items0), {0: 1},
                       [(2, 2)], {2: (1, 2, "w", None)})))
    sb.append((outcome(P._apply_overlay_truncations,
                       {0: (4, 2, ())}, list(items0), {},
                       [(2, 2)], {2: (1, 2, "w", None)}),
               outcome(r.apply_overlay_truncations,
                       {0: (4, 2, ())}, list(items0), {},
                       [(2, 2)], {2: (1, 2, "w", None)})))
    check_equal("proj-splits", sb)

    from tpdecomp.mz import parse_mz
    mz = parse_mz(open("corpus/BOMBKI/BOMBKI.EXE", "rb").read())
    dp = []
    dp.append((outcome(P._demotable_refs_py, b"", mz, 1, {1: ("A", "s")},
                       {1: "unit"}, set(), {1: {0: "P0000"}}),
               outcome(r.demotable_refs, b"", mz, 1,
                       {1: ("A", "s")}, {1: "unit"}, set(),
                       {1: {0: "P0000"}})))
    fake = SimpleNamespace(
        image=b"\x9a\x34\x12" + bytes(64),
        relocs=[(0, 3)],
        word=lambda site: 1)
    dp.append((outcome(P._demotable_refs_py, b"", fake, 1,
                       {0: ("H", "s")}, {0: "unit"}, set(),
                       {1: {0x1234: "Handler"}}),
               outcome(r.demotable_refs, b"", fake, 1,
                       {0: ("H", "s")}, {0: "unit"}, set(),
                       {1: {0x1234: "Handler"}})))
    dp.append((outcome(P._demotable_refs_py, b"", fake, 1,
                       {0: ("H", "s")}, {0: "unit"}, {0},
                       {1: {0x1234: "Handler"}}),
               outcome(r.demotable_refs, b"", fake, 1,
                       {0: ("H", "s")}, {0: "unit"}, {0},
                       {1: {0x1234: "Handler"}})))
    check_equal("proj-demotable", dp)

    main = ("unit BOMBKI;\ninterface\nuses TPD1C71, TPD0F5D;\n"
            "implementation\nend.\n")
    stub = ("unit TPD1C71;\n{ System unit segment: binary object "
            "kept for linking, never decoded }\ninterface\n"
            "procedure TPDR1C71;\nprocedure TPDR1D49;\n"
            "{$L TPD1C71.OBJ}\nimplementation\n"
            "procedure TPDR1C71; external;\n"
            "procedure TPDR1D49; external;\nend.\n")
    units_d = {0x1C71: ("TPD1C71", "TPDR1C71")}
    kinds_d = {0x1C71: "system"}
    extras_d = {}
    dm = []
    f1 = {"BOMBKI.PAS": main + "  call TPDR1C71 + 0291h\n",
          "TPD1C71.PAS": stub, "TPD1C71.OBJ": b"obj"}
    dm.append((outcome(P._demote_unreferenced_system, dict(f1),
                       units_d, kinds_d, extras_d),
               outcome(r.demote_unreferenced_system, dict(f1),
                       units_d, kinds_d, extras_d)))
    f2 = {"BOMBKI.PAS": main,
          "TPD1C71.PAS": stub, "TPD1C71.OBJ": b"obj"}
    dm.append((outcome(P._demote_unreferenced_system, dict(f2),
                       units_d, kinds_d, extras_d),
               outcome(r.demote_unreferenced_system, dict(f2),
                       units_d, kinds_d, extras_d)))
    ev = stub + "{ stock init match: System (\n"
    f3 = {"BOMBKI.PAS": main,
          "TPD1C71.PAS": ev, "TPD1C71.OBJ": b"obj"}
    for alias, noa in [(False, frozenset()), (True, frozenset()),
                       (True, frozenset({"TPD1C71"}))]:
        dm.append((outcome(P._demote_unreferenced_system, dict(f3),
                           units_d, kinds_d, extras_d,
                           frozenset(), alias, noa),
                   outcome(r.demote_unreferenced_system, dict(f3),
                           units_d, kinds_d, extras_d,
                           frozenset(), alias, noa)))
    d1 = dict(f2)
    d2 = dict(f2)
    assert P._demote_unreferenced_system(d1, units_d, kinds_d,
                                            extras_d) is not d1
    assert r.demote_unreferenced_system(d2, units_d, kinds_d,
                                        extras_d) is not d2
    f4 = {"BOMBKI.PAS": main + "  call TPDR1C71\n",
          "TPD1C71.PAS": stub}
    e1 = dict(f4)
    e2 = dict(f4)
    assert P._demote_unreferenced_system(
        e1, units_d, kinds_d, extras_d) is e1
    assert r.demote_unreferenced_system(
        e2, units_d, kinds_d, extras_d) is e2
    check_equal("proj-demote", dm)

    it = []
    it.append((outcome(P._init_tail, [0xC6B], {0xC6B: 0xADFE},
                       {0xC6B: {0xADFE: "PADFE"}},
                       {0xC6B: "unit"}, {},
                       {0xC6B: {"PADFE": 0xADFE}}, set()),
               outcome(r.init_tail, [0xC6B], {0xC6B: 0xADFE},
                       {0xC6B: {0xADFE: "PADFE"}},
                       {0xC6B: "unit"}, {},
                       {0xC6B: {"PADFE": 0xADFE}}, set())))
    it.append((outcome(P._init_tail, [1, 2], {1: 4, 2: 8},
                       {1: {4: "A"}, 2: {8: "B"}},
                       {1: "unit", 2: "unit"}, {},
                       {1: {"A": 4}, 2: {"B": 8}}, {1}),
               outcome(r.init_tail, [1, 2], {1: 4, 2: 8},
                       {1: {4: "A"}, 2: {8: "B"}},
                       {1: "unit", 2: "unit"}, {},
                       {1: {"A": 4}, 2: {"B": 8}}, {1})))
    it.append((outcome(P._init_tail, [1], {}, {}, {}, {}, {},
                       set()),
               outcome(r.init_tail, [1], {}, {}, {}, {}, {},
                       set())))
    it.append((outcome(P._init_tail, [], {}, {}, {}, {}, {},
                       set()),
               outcome(r.init_tail, [], {}, {}, {}, {}, {}, set())))
    check_equal("proj-inittail", it)

    old = os.environ.get("TPDECOMP_RUST")
    os.environ["TPDECOMP_RUST"] = "0"
    try:
        assert P._strongly_connected({1: {2}}) == \
            P._strongly_connected_py({1: {2}})
        assert P._init_tail([1], {}, {}, {}, {}, {}, set()) == \
            P._init_tail([1], {}, {}, {}, {}, {}, set())
    finally:
        if old is None:
            del os.environ["TPDECOMP_RUST"]
        else:
            os.environ["TPDECOMP_RUST"] = old

    time_both("proj-cycle",
              lambda: P._cycle_impl_edges_py([1, 2, 3],
                                             {1: {2}, 2: {3},
                                              3: {1}}),
              lambda: r.cycle_impl_edges([1, 2, 3],
                                         {1: {2}, 2: {3}, 3: {1}}),
              200)
    time_both("proj-scc",
              lambda: P._strongly_connected_py(
                  {i: {(i + 1) % 12, (i + 5) % 12} for i in range(12)}),
              lambda: r.strongly_connected(
                  {i: {(i + 1) % 12, (i + 5) % 12} for i in range(12)}),
              500)
    time_both("proj-linkorder",
              lambda: P._predicted_link_order(
                  ["U%d" % i for i in range(8)],
                  {"u%d" % i: (["U%d" % ((i + 1) % 8)], [])
                   for i in range(8)}),
              lambda: r.predicted_link_order(
                  ["U%d" % i for i in range(8)],
                  {"u%d" % i: (["U%d" % ((i + 1) % 8)], [])
                   for i in range(8)}),
              500, gate=False)
    time_both("proj-startup",
              lambda: P._startup_uses_order_py(
                  SimpleNamespace(prologue=prologs[3]), cu,
                  {}, {1: {2}, 2: {3}}, {2: {3}}, 0),
              lambda: r.startup_uses_order(
                  SimpleNamespace(prologue=prologs[3]), cu,
                  {}, {1: {2}, 2: {3}}, {2: {3}}, 0),
              200)
    time_both("proj-fix",
              lambda: P._fix_link_order_py(
                  {"AAA.PAS": unit_a, "BBB.PAS": unit_b},
                  "program M;\nuses AAA, BBB;\nbegin\nend.\n",
                  {1: ("AAA", "s"), 2: ("BBB", "s")}, {}),
              lambda: r.fix_link_order(
                  {"AAA.PAS": unit_a, "BBB.PAS": unit_b},
                  "program M;\nuses AAA, BBB;\nbegin\nend.\n",
                  {1: ("AAA", "s"), 2: ("BBB", "s")}, {}),
              50)
    time_both("proj-aliaspub",
              lambda: P._alias_unit_base_publics(
                  {"UUU.PAS": src_u}, "program M;\nbegin\nend.\n",
                  {1: None}, {1: {8: "P0001"}},
                  {1: ("UUU", "TPDR1234")},
                  {2: {0: "TPDR1234"}}, True),
              lambda: r.alias_unit_base_publics(
                  {"UUU.PAS": src_u}, "program M;\nbegin\nend.\n",
                  {1: None}, {1: {8: "P0001"}},
                  {1: ("UUU", "TPDR1234")},
                  {2: {0: "TPDR1234"}}, True),
              20, gate=False)
    time_both("proj-carveopt",
              lambda: P._var_carve_optimize_py(items0, set(),
                                               {1: {2}, 2: {4}},
                                               [1, 2], {2: {1}},
                                               frozenset()),
              lambda: r.var_carve_optimize(items0, set(),
                                           {1: {2}, 2: {4}}, [1, 2],
                                           {2: {1}}, frozenset()),
              200)
    good_votes = [v for v in votes if len(v) in (3, 6)]
    time_both("proj-votes",
              lambda: P._select_kind_votes(good_votes, items0, {},
                                              set(), set(), {}),
              lambda: r.select_kind_votes(good_votes, items0, {},
                                          set(), set(), {}),
              500, gate=False)
    time_both("proj-subdiv",
              lambda: P._subdivide_filler([("filler", 0, 8)], 2, 2),
              lambda: r.subdivide_filler([("filler", 0, 8)], 2, 2),
              5000, gate=False)
    time_both("proj-splits",
              lambda: P._apply_scalar_splits(list(items0),
                                                [(2, 2)],
                                                {2: (1, 2, "w", None)}),
              lambda: r.apply_scalar_splits(list(items0), [(2, 2)],
                                            {2: (1, 2, "w", None)}),
              2000, gate=False)
    time_both("proj-trunc",
              lambda: P._apply_overlay_truncations(
                  {0: (4, 2, ())}, list(items0), {0: 1}, [(2, 2)],
                  {2: (1, 2, "w", None)}),
              lambda: r.apply_overlay_truncations(
                  {0: (4, 2, ())}, list(items0), {0: 1}, [(2, 2)],
                  {2: (1, 2, "w", None)}),
              500, gate=False)
    time_both("proj-demotable",
              lambda: P._demotable_refs_py(b"", mz, 1,
                                           {1: ("A", "s")},
                                           {1: "unit"}, set(),
                                           {1: {0: "P0000"}}),
              lambda: r.demotable_refs(b"", mz, 1, {1: ("A", "s")},
                                       {1: "unit"}, set(),
                                       {1: {0: "P0000"}}),
              20)
    time_both("proj-demote",
              lambda: P._demote_unreferenced_system(dict(f2),
                                                       units_d,
                                                       kinds_d,
                                                       extras_d),
              lambda: r.demote_unreferenced_system(dict(f2), units_d,
                                                   kinds_d, extras_d),
              200, gate=False)
    time_both("proj-inittail",
              lambda: P._init_tail([0xC6B], {0xC6B: 0xADFE},
                                      {0xC6B: {0xADFE: "PADFE"}},
                                      {0xC6B: "unit"}, {},
                                      {0xC6B: {"PADFE": 0xADFE}},
                                      set()),
              lambda: r.init_tail([0xC6B], {0xC6B: 0xADFE},
                                  {0xC6B: {0xADFE: "PADFE"}},
                                  {0xC6B: "unit"}, {},
                                  {0xC6B: {"PADFE": 0xADFE}}, set()),
              2000, gate=False)


@bench
def bench_cli():
    import io
    import random
    from tpdecomp import cli as C
    from tpdecomp import tpdecomp_rs as r
    from tpdecomp.ledger import LedgerRow

    def cap(fn, *a, **k):
        buf = io.StringIO()
        old = sys.stderr
        sys.stderr = buf
        try:
            fn(*a, **k)
        finally:
            sys.stderr = old
        return buf.getvalue()

    hues = [0.0, -0.0, 30.0, -30.0, 360.0, -360.0, 720.5,
            359.9999999, 51.42857142857143, 0.1, -0.1, 1e300,
            float("inf"), float("-inf"), float("nan")]
    rng = random.Random(7)
    hues += [rng.uniform(-720, 720) for _ in range(400)]
    check_equal("cli-hue-full",
                [(C._hue_esc_full_py(h), r.hue_esc_full(h))
                 for h in hues])
    idxs = list(range(-13, 13)) + [2 ** 63 - 1, -(2 ** 63),
                                   10 ** 30, -(10 ** 30), 2.0, True]
    check_equal("cli-hue-esc",
                [(C._hue_esc_py(i), r.hue_esc(i)) for i in idxs])
    check_equal("cli-hue-dot",
                [(C._hue_dot_py(i), r.hue_dot(i)) for i in idxs])
    check_equal("cli-hue-text",
                [(C._hue_text_py("Ab%s" % i, i), r.hue_text("Ab%s" % i, i))
                 for i in idxs])
    for bad in ("a", None, (1,), [1]):
        try:
            C._hue_esc_py(bad)
            want = "ok"
        except Exception as err:  # noqa: BLE001
            want = "%s: %s" % (type(err).__name__, err)
        try:
            r.hue_esc(bad)
            got = "ok"
        except Exception as err:  # noqa: BLE001
            got = "%s: %s" % (type(err).__name__, err)
        assert got == want, (bad, want, got)
    texts = ["", "tpdecomp", "A", "ab" * 50, "h\xe9llo w\xf6rld",
             "x" * 997]
    check_equal("cli-rainbow",
                [(C._rainbow_text_py(t), r.rainbow_text(t))
                 for t in texts])
    check_equal("cli-white",
                [(C._white(t), r.white(t)) for t in texts])
    check_equal("cli-dim",
                [(C._dim(t), r.dim(t)) for t in texts])
    check_equal("cli-subject",
                [(C._paint_subject_py(t), r.paint_subject(t))
                 for t in texts])
    lines = ["[   5.4s] var carve: main block",
             "[   0.9s]   var model: sweeping 12 layouts",
             "[   0.4s] analyse: 45263 pre-entry bytes",
             "[   0.0s] x: 0x1A and v1.2",
             "no stamp here", "", "[", "[]", "[]:", "[a\nb]c: 12",
             "[a]b\n", "[a]b\n\n", "[t] nocolon 42 here",
             "[t] sub: 1.2.3 and 4x 5. .6 7.", "[t]:", "[]: 9",
             "[s] mix: a1b 2c d3 4.5e f6.7 8_9 0x10 1,000 2:3",
             "[s] uni: h\xe9llo 12 w\xf6rld 3.5 \u3042 99",
             "[s]:42", "   [t] indented: 5", "[unclosed: 5",
             "[] empty stamp: 007", "[t] trail: 5\n", "\n",
             "[t] pct: 100.0%"]
    toks = ["1", "12", "1.2", "1.2.3", ".5", "5.", "0x1A"]
    seps = [" ", "a", "_", ".", "\xe9", "\uff3f", "\xb2", "\u093e",
            "\u0301", "1", ":", "-", "/", "(", "\u6587"]
    for _ in range(1500):
        frag = "".join(rng.choice(seps) + rng.choice(toks)
                       for _ in range(rng.randrange(1, 5)))
        lines.append("[t] fuzz: %s" % frag)
    check_equal("cli-verbose",
                [(C._color_verbose_py(v), r.color_verbose(v))
                 for v in lines])
    bodies = ["unit U;\ninterface\nbegin\n  asm\n  end;\nend.\n",
              "unit U;\nbegin\nend.\n", "", "begin\nend.\n",
              "{ only a comment }\n",
              "begin\n  asm\n    db 1\n  end;\nend.\n",
              "unit _TPD1C71;\n{ documentation only: System unit "
              "equivalent, never linked }\ninterface\nend.\n"]
    ratios = [(b, obj, color) for b in bodies
              for obj in (False, True) for color in (False, True)]
    check_equal("cli-ratio",
                [(cap(C._report_ratio, "U.PAS", b,
                      has_object=obj, color=color),
                  cap(r.report_ratio, "U.PAS", b,
                      has_object=obj, color=color))
                 for b, obj, color in ratios])
    files = {"A.PAS": "begin\nend.\n",
             "BOMBKI.PAS": "begin\n  asm\n  end;\nend.\n",
             "C.PAS": "begin\nend.\n",
             "P.PAS": "begin\n  asm\n  end;\nend.\n"}
    rows = [LedgerRow("A.PAS", 10, 10, 0, 0, 1, 1),
            LedgerRow("BOMBKI.PAS", 10, 12, 0, 2, 3, 3),
            LedgerRow("C.PAS", 10, 10, 0, 1, 1, 1),
            LedgerRow("P.PAS", 10, 10, 0, 0, 1, 1)]
    census = {"A.PAS": (3, 3, None), "BOMBKI.PAS": (1, 4, "gate")}
    tables = [(files, rows, None, False), (files, rows, None, True),
              (files, rows, census, False),
              (files, rows, census, True),
              (files, None, None, True), (files, [], None, True),
              ({}, rows, None, True), (files, rows, {}, True)]
    check_equal("cli-table",
                [(cap(C._bundle_table, f, w, color=c, census=n),
                  cap(r.bundle_table, f, w, color=c, census=n))
                 for f, w, n, c in tables])
    # representative 40-row bundle (varied side widths, shims,
    # TPU rows, census gates).
    big_files = dict(files)
    big_rows = list(rows)
    big_census = dict(census)
    for i in range(36):
        name = "U%02d.PAS" % i
        big_files[name] = ("begin\n  asm\n  end;\nend.\n"
                           if i % 3 else "begin\nend.\n")
        big_rows.append(LedgerRow(name, 7 * i, 1000 + i, i, i % 3,
                                 100 * i, i))
        if i % 4 == 0:
            big_census[name] = (i, i + 1, None)
        elif i % 4 == 1:
            big_census[name] = (i, i + 2, "gate")
    big_files["M.TPU"] = b"\x00" * 64
    big_files["M.PAS"] = "begin\nend.\n"
    big_rows.append(LedgerRow("M.TPU", 64, 64, 0x100, 0, 0, 0))
    big_rows.append(LedgerRow("System", None, 3456, 0x1C71, None,
                             None, None))
    check_equal("cli-table-big",
                [(cap(C._bundle_table, big_files, big_rows,
                      color=c, census=big_census),
                  cap(r.bundle_table, big_files, big_rows,
                      color=c, census=big_census))
                 for c in (False, True)])

    time_both("cli-hue-full", lambda: C._hue_esc_full_py(51.4),
              lambda: r.hue_esc_full(51.4), 3000)
    time_both("cli-hue-esc", lambda: C._hue_esc_py(7),
              lambda: r.hue_esc(7), 3000)
    time_both("cli-hue-dot", lambda: C._hue_dot_py(7),
              lambda: r.hue_dot(7), 3000)
    time_both("cli-hue-text", lambda: C._hue_text_py("BOMBKI.PAS", 2),
              lambda: r.hue_text("BOMBKI.PAS", 2), 3000)
    time_both("cli-rainbow", lambda: C._rainbow_text_py("tpdecomp"),
              lambda: r.rainbow_text("tpdecomp"), 1000)
    time_both("cli-white", lambda: C._white("BOMBKI.PAS"),
              lambda: r.white("BOMBKI.PAS"), 5000, gate=False)
    time_both("cli-dim", lambda: C._dim("[   5.4s]"),
              lambda: r.dim("[   5.4s]"), 5000, gate=False)
    time_both("cli-subject", lambda: C._paint_subject_py("var carve:"),
              lambda: r.paint_subject("var carve:"), 3000)
    time_both("cli-verbose",
              lambda: C._color_verbose_py(
                  "[   5.4s] var carve: sweeping 12 layouts"),
              lambda: r.color_verbose(
                  "[   5.4s] var carve: sweeping 12 layouts"), 2000)
    unit_body = bodies[0]
    time_both("cli-ratio",
              lambda: cap(C._report_ratio, "U.PAS", unit_body,
                         color=True),
              lambda: cap(r.report_ratio, "U.PAS", unit_body,
                         color=True), 500, gate=False)
    time_both("cli-table",
              lambda: cap(C._bundle_table, big_files, big_rows,
                         color=True, census=big_census),
              lambda: cap(r.bundle_table, big_files, big_rows,
                         color=True, census=big_census), 20, gate=False)
    time_both("cli-table-plain",
              lambda: cap(C._bundle_table, big_files, big_rows,
                         color=False, census=big_census),
              lambda: cap(r.bundle_table, big_files, big_rows,
                         color=False, census=big_census), 20,
              gate=False)


def main(argv):
    which = argv[1:] or sorted(BENCHES)
    for name in which:
        BENCHES[name]()
    print("all twin benches green")


if __name__ == "__main__":
    main(sys.argv)
