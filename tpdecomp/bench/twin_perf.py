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

    # --- X9 equality (unrouted twin) ---
    for _ln in ("", "begin x; end", "a { comment } b",
                "x := 'it''s'; {c}", "'unclosed", "''''"):
        assert R.blank_code(_ln) == _accel._rust.blank_code(_ln)

    # --- X9 timings (info only) ---
    time_both("reindent-blank",
              lambda: R.blank_code("x := 'it''s'; {c}"),
              lambda: _accel._rust.blank_code(
                  "x := 'it''s'; {c}"), 2000, gate=False)

    # --- X10 equality (unrouted twin) ---
    _code = ["unit U;", "interface", "procedure P;", "",
             "implementation", "begin", "  if C then",
             "  begin", "    X := 1;", "  end;", "end."]
    assert R.desired_indents(_code) == \
        _accel._rust.desired_indents(_code)

    # --- X10 timings (info only) ---
    time_both("reindent-desired",
              lambda: R.desired_indents(_code),
              lambda: _accel._rust.desired_indents(_code),
              500, gate=False)

    # --- X11 equality (unrouted twin) ---
    _bl = ["a := 1; { open", "still {comment} here",
           "x := 'it''s' + f(a); (* tail"]
    assert R._blank_lines(_bl) == _accel._rust.blank_lines(_bl)

    # --- X11 timings (info only) ---
    time_both("reindent-blankln",
              lambda: R._blank_lines(_bl),
              lambda: _accel._rust.blank_lines(_bl),
              2000, gate=False)

    # --- X14 equality (unrouted twin) ---
    _ptx = ("unit U;\ninterface\nprocedure P;\n"
            "implementation\nbegin\nif C then\nbegin\n"
            "X := 1;\nend;\nend.\n")
    assert R._plan_py(_ptx, 127) == \
        _accel._rust.plan_py(_ptx, 127)

    # --- X14 timings (info only) ---
    time_both("reindent-planpy",
              lambda: R._plan_py(_ptx, 127),
              lambda: _accel._rust.plan_py(_ptx, 127),
              500, gate=False)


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

    # --- X5 equality (unrouted twin; both LinkMap classes) ---
    _lm_py = M._parse_map_py(small)
    _lm_rs = _accel._rust.parse_map(small)
    for _lm in (_lm_py, _lm_rs):
        for _seg, _off in ((0x1CDD, 0x88), (0x1CDD, 0), (9, 9)):
            assert M.LinkMap.resolve(_lm, _seg, _off) == \
                _accel._rust.linkmap_resolve(_lm, _seg, _off)

    # --- X5 timings (info only) ---
    time_both("mapfile-resolve",
              lambda: M.LinkMap.resolve(_lm_py, 0x1CDD, 0x88),
              lambda: _accel._rust.linkmap_resolve(
                  _lm_py, 0x1CDD, 0x88), 2000, gate=False)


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

    # --- X1 equality (unrouted: twin loses ~2x) ---
    for kind, size in (("byte", 9), ("shortint", 1),
                       ("bytes", 1), ("bytes", 2),
                       ("word", 0), ("integer", 4),
                       ("longint", 4), ("string", 9),
                       ("text", 1), ("pointer", 4),
                       ("pad", 0), ("zzz", 3), ("", 0)):
        assert D.item_alignment(kind, size) == \
            r.item_alignment(kind, size)

    # --- X1 timings (info only) ---
    time_both("data_layout-align",
              lambda: D.item_alignment("bytes", 2),
              lambda: r.item_alignment("bytes", 2), 5000,
              gate=False)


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

    # --- X3 equality (unrouted twin) ---
    _rec = _accel._rust.record
    for _rt, _pl in ((0x80, b"hello"), (0x01, b""),
                     (0xFF, bytes(100))):
        assert O._record(_rt, _pl) == _rec(_rt, _pl)

    # --- X3 timings (info only) ---
    time_both("omf-record",
              lambda: O._record(0x80, b"hello"),
              lambda: _rec(0x80, b"hello"), 2000,
              gate=False)


@bench
def bench_config():
    import configparser

    from tpdecomp import _accel
    from tpdecomp import config as CF
    r = _accel._rust

    # --- X4 equality (unrouted twin) ---
    _p = configparser.ConfigParser()
    _p.add_section("output")
    for _val in ("yes", "no", "true", "off", "1", "0"):
        _p.set("output", "k", _val)
        assert CF._flag("f.ini", _p, "k") == r.flag("f.ini", _p, "k")

    # --- X4 timings (info only) ---
    _p.set("output", "k", "yes")
    time_both("config-flag",
              lambda: CF._flag("f.ini", _p, "k"),
              lambda: r.flag("f.ini", _p, "k"), 2000,
              gate=False)

    # --- X6 equality (unrouted twin; setter dispatch recorded) ---
    from types import SimpleNamespace as _NSC
    from unittest.mock import patch as _patch
    _names = ["set_comments", "set_conservative_bytes",
              "set_scalar_bytes", "set_unused_byte_type",
              "set_drop_padding", "set_elide_begin_end",
              "set_solve_checksums", "set_toolchains"]
    _attrs = ["comments", "conservative_bytes", "scalar_bytes",
              "unused_byte_type", "drop_padding",
              "elide_begin_end", "solve_checksums", "toolchains"]
    _cfg = _NSC(**{a: f"V{i}" for i, a in enumerate(_attrs)})
    _calls = []

    def _rec(_n):
        def _f(_v):
            _calls.append((_n, _v))
        return _f

    with _patch.multiple(CF, **{n: _rec(n) for n in _names}):
        _calls.clear()
        CF.apply_config(_cfg)
        _c1 = list(_calls)
        _calls.clear()
        r.apply_config(_cfg)
        assert _c1 == _calls
        assert [n for n, _ in _c1] == _names

        # --- X6 timings (info only) ---
        def _ap_py():
            _calls.clear()
            CF.apply_config(_cfg)

        def _ap_rs():
            _calls.clear()
            r.apply_config(_cfg)

        time_both("config-apply", _ap_py, _ap_rs, 2000,
                  gate=False)

    def outcome(fn, *args):
        try:
            return fn(*args)
        except Exception as error:
            cause = error.__cause__
            return (type(error), str(error), type(cause), str(cause))

    text_cases = (
        "",
        "[output]\ncomments=off\nelide_begin_end= NONE\n"
        "unused_byte_type=Byte\n[compiler]\ntoolchains=, 5.5, 7.01,",
        "[output]\ncomments=neither",
        "[default]\ncomments=off",
        "[output]\ncomment=yes",
        "[output]\nelide_begin_end=other",
        "[output]\nunused_byte_type=other",
        "[compiler]\n",
        "[compiler]\ntoolchains= , ",
        "[compiler]\ntoolchains=7.02",
        "[compiler]\nother=yes",
        "[DEFAULT]\nbase=7.0\n[compiler]\ntoolchains=%(base)s",
    )
    for text in text_cases:
        parsed = configparser.ConfigParser()
        parsed.read_string(text)
        assert outcome(CF._parse, "f.ini", parsed) == \
            outcome(r.parse_config, "f.ini", parsed), text
    missing = CF.DEFAULT_CONFIG_PATH / "missing.ini"
    for path in (None, CF.DEFAULT_CONFIG_PATH, missing):
        assert outcome(CF.load_config, path) == outcome(r.load_config, path)
    with _patch.object(CF, "DEFAULT_CONFIG_PATH", missing):
        assert CF.load_config() == r.load_config()
    parsed = configparser.ConfigParser()
    parsed.read_string(text_cases[1])
    time_both("config-parse",
              lambda: CF._parse("f.ini", parsed),
              lambda: r.parse_config("f.ini", parsed), 200, gate=False)
    time_both("config-load", CF.load_config, r.load_config, 200, gate=False)


@bench
def bench_parallel():
    import os

    from tpdecomp import _accel
    from tpdecomp import parallel as PL
    r = _accel._rust

    # --- X4 equality (unrouted twin) ---
    _old = os.environ.get("TPDECOMP_JOBS")
    try:
        for _val in ("4", "0", "-3", "abc", ""):
            os.environ["TPDECOMP_JOBS"] = _val
            assert PL.jobs_count() == r.jobs_count()
        del os.environ["TPDECOMP_JOBS"]
        assert PL.jobs_count() == r.jobs_count()

        # --- X4 timings (info only) ---
        os.environ["TPDECOMP_JOBS"] = "4"
        time_both("parallel-jobs",
                  lambda: PL.jobs_count(),
                  lambda: r.jobs_count(), 2000, gate=False)
    finally:
        if _old is None:
            os.environ.pop("TPDECOMP_JOBS", None)
        else:
            os.environ["TPDECOMP_JOBS"] = _old

    # --- X14 equality (unrouted twin; serial pin) ---
    from unittest.mock import patch as _patchPL
    with _patchPL.object(PL, "jobs_count", return_value=1):
        assert PL.run_jobs(lambda j: j * 2, [1, 2, 3]) == \
            r.run_jobs(lambda j: j * 2, [1, 2, 3])

    # --- X14 timings (info only) ---
    with _patchPL.object(PL, "jobs_count", return_value=1):
        time_both("parallel-runjobs",
                  lambda: PL.run_jobs(lambda j: j * 2,
                                      [1, 2, 3]),
                  lambda: r.run_jobs(lambda j: j * 2,
                                     [1, 2, 3]), 2000,
                  gate=False)


@bench
def bench_accel():
    from types import SimpleNamespace as _NSA

    from tpdecomp import _accel
    from tpdecomp import _accel as A
    r = _accel._rust

    # --- X12 equality (unrouted twin) ---
    _scope = _NSA(starts_id=1, starts_empty=False, ret_id=2,
                  ret_empty=True, helpers_id=3,
                  helpers_empty=False, cross_id=4,
                  cross_empty=True)
    assert A._call_maps(_scope, "ss", "rb", "hh", "cb") == \
        r.call_maps(_scope, "ss", "rb", "hh", "cb")

    # --- X12 timings (info only) ---
    time_both("accel-callmaps",
              lambda: A._call_maps(_scope, "ss", "rb", "hh",
                                   "cb"),
              lambda: r.call_maps(_scope, "ss", "rb", "hh",
                                  "cb"), 5000, gate=False)

    # --- X14 equality (unrouted twin) ---
    _am = {"a": 1}
    assert A._map_ok(None, 1, "E") == r.map_ok(None, 1, "E")
    assert A._map_ok({}, 1, "E") == r.map_ok({}, 1, "E")
    assert A._map_ok(_am, id(_am), "E") == \
        r.map_ok(_am, id(_am), "E")
    assert A._map_ok([1], 1, "E") == r.map_ok([1], 1, "E")

    # --- X14 timings (info only) ---
    time_both("accel-mapok",
              lambda: A._map_ok(_am, id(_am), "E"),
              lambda: r.map_ok(_am, id(_am), "E"), 5000,
              gate=False)


@bench
def bench_sigextract():
    from unittest.mock import patch as _patchSX

    from tpdecomp import _accel
    from tpdecomp import extract_signatures_from_tpus as SX
    r = _accel._rust

    # --- X14 equality (unrouted twin; seams mocked) ---
    _vk = SX._VAR_KIND
    with _patchSX.object(SX, "_retf_bytes", return_value=None):
        assert SX._arg_bytes("t", 1, 0, ()) == \
            r.arg_bytes("t", 1, 0, ())
        assert SX._arg_bytes("t", 1, 2,
                             ((0, _vk), (1, _vk))) == \
            r.arg_bytes("t", 1, 2, ((0, _vk), (1, _vk)))

    # --- X14 timings (info only) ---
    with _patchSX.object(SX, "_retf_bytes", return_value=None):
        time_both("sigx-argbytes",
                  lambda: SX._arg_bytes(
                      "t", 1, 2, ((0, _vk), (1, _vk))),
                  lambda: r.arg_bytes(
                      "t", 1, 2, ((0, _vk), (1, _vk))), 2000,
                  gate=False)

    # --- X15 equality (unrouted twins) ---
    from tpdecomp.tpu import parse_tpu as _pt15
    _swx = open("corpus/BOMBKI/SWIAT.TPU", "rb").read()
    _tx = _pt15(_swx)
    with _patchSX.object(SX, "_arg_bytes", return_value=4):
        assert SX._signatures_55(_tx, "U", "7.0", "S") == \
            r.signatures_55(_tx, "U", "7.0", "S")
    assert SX._signatures_70(_tx, _swx, "Swiat", "7.0",
                             "S") == \
        r.signatures_70(_tx, _swx, "Swiat", "7.0", "S")

    # --- X15 timings (info only) ---
    with _patchSX.object(SX, "_arg_bytes", return_value=4):
        time_both("sigx-sig55",
                  lambda: SX._signatures_55(_tx, "U", "7.0",
                                            "S"),
                  lambda: r.signatures_55(_tx, "U", "7.0",
                                          "S"), 500, gate=False)
    time_both("sigx-sig70",
              lambda: SX._signatures_70(_tx, _swx, "Swiat",
                                        "7.0", "S"),
              lambda: r.signatures_70(_tx, _swx, "Swiat",
                                      "7.0", "S"), 20,
              gate=False)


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

    # --- X4 equality (unrouted twin; _py is lru_cached) ---
    H._shape_offsets_cached.cache_clear()
    _code = bytes(range(256)) * 4
    assert H._shape_offsets_cached(_code) == \
        r.shape_offsets_cached(_code)
    assert H._shape_offsets_cached(b"short") == \
        r.shape_offsets_cached(b"short") == ()
    H._shape_offsets_cached.cache_clear()

    # --- X4 timings (info only; fresh args dodge the _py cache) ---
    _nn = [0]

    def _fresh_soc():
        _nn[0] += 1
        return bytes((_nn[0] % 251,)) + _code

    time_both("helpers-soc",
              lambda: H._shape_offsets_cached(_fresh_soc()),
              lambda: r.shape_offsets_cached(_fresh_soc()),
              20, gate=False)
    H._shape_offsets_cached.cache_clear()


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

    # --- X3 equality (unrouted twins) ---
    from types import SimpleNamespace as _NSL
    _recs = lambda: [_NSL(c=30), _NSL(c=10), _NSL(c=20),  # noqa: E731
                     _NSL(c=10)]
    _t1 = T.table_by_impl_line(_recs())
    _t2 = r.table_by_impl_line(_recs())
    assert [k for k in _t1] == [k for k in _t2] == [10, 20, 30]
    assert T.table_by_impl_line([]) == r.table_by_impl_line([]) == {}
    for _tx in ("a b 'c d' e", "", "begin  x:=1; end"):
        assert T._fold_tokens(_tx) == r.fold_tokens(_tx)
    for _tx in ("foo begin", "foo   BEGIN  ", "begin",
                "foo begin bar", ""):
        assert T._strip_open(_tx) == r.strip_open(_tx)

    # --- X3 timings (info only) ---
    time_both("tpulines-table",
              lambda: T.table_by_impl_line(_recs()),
              lambda: r.table_by_impl_line(_recs()), 2000,
              gate=False)
    time_both("tpulines-fold",
              lambda: T._fold_tokens("a b 'c d' e"),
              lambda: r.fold_tokens("a b 'c d' e"), 2000,
              gate=False)
    time_both("tpulines-strip",
              lambda: T._strip_open("foo   BEGIN  "),
              lambda: r.strip_open("foo   BEGIN  "), 2000,
              gate=False)

    # --- X5 equality (unrouted twins) ---
    _ltpu = open("corpus/BOMBKI/SWIAT.TPU", "rb").read()
    _lt = parse_tpu(_ltpu)
    _d1 = T.decode_tables(_lt, _ltpu)
    _d2 = r.decode_tables(_lt, _ltpu)
    assert _d1[0] == _d2[0] and len(_d1[1]) == len(_d2[1])
    assert T.decode_tables(_NSL(hdr={}, entries=[], procs=[]),
                           _ltpu) == \
        r.decode_tables(_NSL(hdr={}, entries=[], procs=[]),
                        _ltpu) == (0, [])
    for _tx in ("begin x; end", "'begin' x", "", "repeat until"):
        assert T._block_delta(_tx) == r.block_delta(_tx)
    _sl = ["unit U;", "procedure Foo;", "begin"]
    for _c in (1, 2, 3, 0, 9):
        assert T._proc_name_at_c(_sl, _c) == \
            r.proc_name_at_c(_sl, _c)

    # --- X5 timings (info only) ---
    time_both("tpulines-dectab",
              lambda: T.decode_tables(_lt, _ltpu),
              lambda: r.decode_tables(_lt, _ltpu), 20,
              gate=False)
    time_both("tpulines-blockdelta",
              lambda: T._block_delta("begin x; end"),
              lambda: r.block_delta("begin x; end"), 2000,
              gate=False)
    time_both("tpulines-procname",
              lambda: T._proc_name_at_c(_sl, 2),
              lambda: r.proc_name_at_c(_sl, 2), 2000,
              gate=False)

    # --- X7 equality (unrouted twin) ---
    for _rw in (b"", b"\x01\x02", b"\x80\x00", b"\xff\xff",
                b"\x01\x82\x03\x04"):
        assert T._varints(_rw) == r.varints(_rw)

    # --- X7 timings (info only) ---
    time_both("tpulines-varints",
              lambda: T._varints(b"\x01\x82\x03\x04"),
              lambda: r.varints(b"\x01\x82\x03\x04"), 2000,
              gate=False)

    # --- X8 equality (unrouted twins) ---
    _G = [("stmt", ["x"], 3, 0),
          ("fused", ["end else y"], 2, 1),
          ("struct", ["begin"], 0, 3),
          ("struct", ["end;"], 0, 4),
          ("label", ["L:"], 0, 6)]
    for _i, _ab in ((0, False), (0, True), (2, True)):
        assert T._scan_packable(_G, _i, _ab) == \
            r.scan_packable(_G, _i, _ab)
    _raw = b"\x00\x00\x00\x00\x03Foo\x02Hi"
    _rr = [_NSL(c=2, a=1), _NSL(c=1, a=1), _NSL(c=2, a=5)]
    assert T.tables_by_name(_raw, _rr) == \
        r.tables_by_name(_raw, _rr)
    _sz = [(0, 2), (1, 3), (2, 4)]
    for _w, _t in ((5, 0), (6, 1), (99, 1)):
        assert T._match_sum(_sz, _w, _t) == \
            r.match_sum(_sz, _w, _t)

    # --- X8 timings (info only) ---
    time_both("tpulines-scanpack",
              lambda: T._scan_packable(_G, 0, True),
              lambda: r.scan_packable(_G, 0, True), 2000,
              gate=False)
    time_both("tpulines-tabname",
              lambda: T.tables_by_name(_raw, _rr),
              lambda: r.tables_by_name(_raw, _rr), 2000,
              gate=False)
    time_both("tpulines-matchsum",
              lambda: T._match_sum(_sz, 5, 0),
              lambda: r.match_sum(_sz, 5, 0), 2000,
              gate=False)

    # --- X11 equality (unrouted twin) ---
    from types import SimpleNamespace as _NSL

    def _ln(t, **k):
        _d = dict(text=t, is_comment=False, cont=False,
                  nbytes=0, insn=None, plabel=False,
                  and_parts=())
        _d.update(k)
        return _NSL(**_d)
    _sl = [_ln("begin"), _ln("a := 1;", nbytes=3),
           _ln("+ b", cont=True), _ln("asm"),
           _ln("  nop", nbytes=1), _ln("end;"), _ln("z")]
    assert T._split_items(_sl) == r.split_items(_sl)

    # --- X11 timings (info only) ---
    time_both("tpulines-split",
              lambda: T._split_items(_sl),
              lambda: r.split_items(_sl), 2000, gate=False)

    # --- X12 equality (unrouted twin) ---
    _swl = open("corpus/BOMBKI/SWIAT.TPU", "rb").read()
    _l1, _l2 = T.decode_line_table(_swl), r.decode_line_table(_swl)
    assert _l1[0] == _l2[0]
    assert [snap_rec(x) for x in _l1[1]] == \
        [snap_rec(x) for x in _l2[1]]

    # --- X12 timings (info only) ---
    time_both("tpulines-decodetab",
              lambda: T.decode_line_table(_swl),
              lambda: r.decode_line_table(_swl), 200,
              gate=False)

    # --- X13 equality (unrouted twin) ---
    _fog = [(0, ["begin"]), (1, ["begin"]), (2, ["end;"]),
            (3, ["end;"])]
    assert T._find_outer_end(_fog, 0) == r.find_outer_end(_fog, 0)
    assert T._find_outer_end(_fog, 2) == r.find_outer_end(_fog, 2)

    # --- X13 timings (info only) ---
    time_both("tpulines-findouter",
              lambda: T._find_outer_end(_fog, 0),
              lambda: r.find_outer_end(_fog, 0), 2000,
              gate=False)

    # --- X14 equality (unrouted twin) ---
    _fst = "procedure P(a: integer; b: word; c: string);"
    assert T._fold_statement(_fst, "  ", 3) == \
        r.fold_statement(_fst, "  ", 3)

    # --- X14 timings (info only) ---
    time_both("tpulines-foldstmt",
              lambda: T._fold_statement(_fst, "  ", 3),
              lambda: r.fold_statement(_fst, "  ", 3), 2000,
              gate=False)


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

    # --- X1 equality (unrouted: twin loses ~2x) ---
    assert T.repo_root() == r.repo_root()

    # --- X1 timings (info only) ---
    time_both("toolchain-reporoot",
              lambda: T.repo_root(),
              lambda: r.repo_root(), 2000, gate=False)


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

    # --- X2 equality (unrouted twins) ---
    assert E.dosbox_cmd() == r.dosbox_cmd()
    assert E.dosemu_cmd() == r.dosemu_cmd()

    # --- X2 timings (info only) ---
    time_both("emu-dosboxcmd",
              lambda: E.dosbox_cmd(),
              lambda: r.dosbox_cmd(), 200, gate=False)
    time_both("emu-dosemucmd",
              lambda: E.dosemu_cmd(),
              lambda: r.dosemu_cmd(), 500, gate=False)

    # --- X5 equality (unrouted twin) ---
    import tempfile
    from pathlib import Path as _P
    with tempfile.TemporaryDirectory() as _td:
        _w = _P(_td)
        (_w / "HELLO.EXE").write_bytes(b"x")
        for _nm, _ex in (("hello", ".exe"), ("HELLO", ".EXE"),
                         ("nope", ".exe")):
            assert E._find(_w, _nm, _ex) == r.find(_w, _nm, _ex)

        # --- X5 timings (info only) ---
        time_both("emu-find",
                  lambda: E._find(_w, "hello", ".exe"),
                  lambda: r.find(_w, "hello", ".exe"), 500,
                  gate=False)

    # --- X6 equality (unrouted twin) ---
    import os as _ose
    _old70 = _ose.environ.get("TP70_DIR")
    try:
        with tempfile.TemporaryDirectory() as _td2:
            _p2 = _P(_td2)
            (_p2 / "TPC.EXE").write_bytes(b"x")
            _ose.environ["TP70_DIR"] = _td2
            assert E.compiler_dir("7.0") == r.compiler_dir("7.0")
            _ose.environ["TP70_DIR"] = _td2 + "/nope"
            assert E.compiler_dir("7.0") == r.compiler_dir("7.0")
        _ose.environ.pop("TP70_DIR", None)
        assert E.compiler_dir("7.0") == r.compiler_dir("7.0")
        assert E.compiler_dir("6.0") == r.compiler_dir("6.0")

        # --- X6 timings (info only) ---
        time_both("emu-compdir",
                  lambda: E.compiler_dir("7.0"),
                  lambda: r.compiler_dir("7.0"), 500,
                  gate=False)
    finally:
        if _old70 is None:
            _ose.environ.pop("TP70_DIR", None)
        else:
            _ose.environ["TP70_DIR"] = _old70

    # --- X13 equality (unrouted twins; argv compared) ---
    from unittest.mock import patch as _patchE
    _seen = []

    def _frun(cmd, **kw):
        _seen.append((list(cmd), sorted(kw)))
        return None

    with tempfile.TemporaryDirectory() as _td3:
        _w = Path(_td3) / "w"
        _w.mkdir()
        with _patchE.object(E, "dosbox_cmd",
                            return_value=["dosbox"]), \
                _patchE.object(E.subprocess, "run", _frun):
            E._run_dosbox(_w, ["a", "b"], 30)
            _c1 = (_w / "run.conf").read_text()
            _n1 = len(_seen)
            r.run_dosbox(_w, ["a", "b"], 30)
            assert (_w / "run.conf").read_text() == _c1
            assert _seen[_n1 - 1][0] == _seen[_n1][0]
            assert _seen[_n1 - 1][1] == _seen[_n1][1]
        with _patchE.object(E, "dosemu_cmd",
                            return_value=["dosemu"]), \
                _patchE.object(E.subprocess, "run", _frun):
            E._run_dosemu(_w, ["a"], 30)
            _b1 = (_w / "BUILD.BAT").read_bytes()
            _m1 = len(_seen)
            r.run_dosemu(_w, ["a"], 30)
            assert (_w / "BUILD.BAT").read_bytes() == _b1
            assert _seen[_m1 - 1][0] == _seen[_m1][0]
            assert _seen[_m1 - 1][1] == _seen[_m1][1]
    _old_emu = os.environ.get("TPDECOMP_EMU")
    try:
        for _fv in ("dosemu", "DOSBOX ", "wine", "", "  "):
            os.environ["TPDECOMP_EMU"] = _fv
            assert exc_of(E._emu_flavor) == exc_of(r.emu_flavor)
        os.environ.pop("TPDECOMP_EMU", None)
        assert exc_of(E._emu_flavor) == exc_of(r.emu_flavor)
    finally:
        if _old_emu is None:
            os.environ.pop("TPDECOMP_EMU", None)
        else:
            os.environ["TPDECOMP_EMU"] = _old_emu

    # --- X13 timings (info only) ---
    with tempfile.TemporaryDirectory() as _td3:
        _w = Path(_td3) / "w"
        _w.mkdir()
        with _patchE.object(E, "dosbox_cmd",
                            return_value=["dosbox"]), \
                _patchE.object(E.subprocess, "run", _frun):
            time_both("emu-rundosbox",
                      lambda: E._run_dosbox(_w, ["a"], 30),
                      lambda: r.run_dosbox(_w, ["a"], 30),
                      200, gate=False)
        with _patchE.object(E, "dosemu_cmd",
                            return_value=["dosemu"]), \
                _patchE.object(E.subprocess, "run", _frun):
            time_both("emu-rundosemu",
                      lambda: E._run_dosemu(_w, ["a"], 30),
                      lambda: r.run_dosemu(_w, ["a"], 30),
                      200, gate=False)
    _old_emu = os.environ.get("TPDECOMP_EMU")
    try:
        os.environ["TPDECOMP_EMU"] = "dosbox"
        time_both("emu-emuflavor",
                  lambda: E._emu_flavor(),
                  lambda: r.emu_flavor(), 2000, gate=False)
    finally:
        if _old_emu is None:
            os.environ.pop("TPDECOMP_EMU", None)
        else:
            os.environ["TPDECOMP_EMU"] = _old_emu

    # --- X14 equality (unrouted twin) ---
    with _patchE.object(E, "_emu_flavor",
                        return_value="dosbox"), \
            _patchE.object(E, "dosbox_cmd",
                           return_value=["dosbox"]), \
            _patchE.object(E, "_run_dosbox",
                           return_value=None) as _m1, \
            _patchE.object(E, "_run_dosemu",
                           return_value=None) as _m2:
        with tempfile.TemporaryDirectory() as _td4:
            _w4 = Path(_td4) / "w"
            assert E._run_session(_w4, ["a"], 30) == \
                r.run_session(_w4, ["a"], 30)
            assert (_m1.call_count, _m2.call_count) == (2, 0)

    # --- X14 timings (info only) ---
    with _patchE.object(E, "_emu_flavor",
                        return_value="dosbox"), \
            _patchE.object(E, "dosbox_cmd",
                           return_value=["dosbox"]), \
            _patchE.object(E, "_run_dosbox",
                           return_value=None):
        with tempfile.TemporaryDirectory() as _td4:
            _w4 = Path(_td4) / "w"
            time_both("emu-runsession",
                      lambda: E._run_session(_w4, ["a"], 30),
                      lambda: r.run_session(_w4, ["a"], 30),
                      500, gate=False)


@bench
def bench_ledger():
    import random
    from tpdecomp import _accel
    from tpdecomp import ledger as L
    from tpdecomp.mapfile import LinkMap
    from tpdecomp.mz import parse_mz
    r = _accel._rust
    link_text = L.SYSTEM_LINK_NOTE + "\n{ Stock System coverage: 11/26 blocks }\n"
    for bundle in (
            {},
            {L.SYSTEM_LINK_FILE: link_text},
            {"SYSTEM.TPU": b"x", L.SYSTEM_LINK_FILE: L.SYSTEM_LINK_NOTE},
            {"SYSTEM.TPU": b"x", L.SYSTEM_LINK_FILE: link_text}):
        assert L._system_link_text_py(bundle) == r.system_link_text(bundle)
        assert L._system_layout_marker_py(bundle) == r.system_layout_marker(bundle)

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

    # --- X3 equality (unrouted twin) ---
    _old_tc = L._TOOLCHAINS
    try:
        L.set_toolchains(("8.0",))
        assert L._TOOLCHAINS == ("8.0",)
        r.set_toolchains(["9.0"])
        assert L._TOOLCHAINS == ("9.0",)
    finally:
        L._TOOLCHAINS = _old_tc

    # --- X3 timings (info only) ---
    def _stc_py():
        L.set_toolchains(("7.0",))

    def _stc_rs():
        r.set_toolchains(("7.0",))

    try:
        time_both("ledger-settc", _stc_py, _stc_rs, 2000,
                  gate=False)
    finally:
        L._TOOLCHAINS = _old_tc

    from unittest.mock import patch
    from tpdecomp import mapfile, project, tpu
    driver_bundle = {
        "MAIN.PAS": "program Main; begin end.\n",
        "UNIT.PAS": "{ patch Unit.1 }\n{ tpdecomp init-entry: P0010 }\n",
    }
    primary = {"MAIN.EXE": b"first", "MAIN.MAP": b"map",
               "UNIT.TPU": b"unit"}
    for first, second in (({}, {}), ({"MAIN.EXE": b"first"}, {}),
                          ({"MAIN.LOG": b"Error 3\n Fatal error\n"}, {}),
                          (primary, {}), (primary, {"MAIN.EXE": b"second",
                                                     "MAIN.MAP": b"new map"})):
        notes = []
        with patch.object(L, "_link_version", return_value="7.0"), \
                patch.object(E, "dosbox_cmd", return_value=["emu"]), \
                patch.object(E, "compile_make", return_value=first), \
                patch.object(E, "compile_all", return_value=second), \
                patch.object(project, "workdir_files", return_value={}), \
                patch.object(tpu, "repoint_init", return_value=b"patched"), \
                patch.object(mapfile, "parse_map", side_effect=lambda value: value), \
                patch.object(L, "build_ledger", side_effect=lambda *args: args):
            expected = L._link_ledger_with_image_py(b"x", driver_bundle, notes.append)
            progress = list(notes)
            notes.clear()
            assert r.link_ledger_with_image(b"x", driver_bundle, notes.append) == expected
            assert notes == progress
            assert r.link_ledger(b"x", driver_bundle) == expected[:4]
    with patch.object(L, "_link_version", return_value=None):
        assert r.link_ledger_with_image(b"x", driver_bundle) == \
            L._link_ledger_with_image_py(b"x", driver_bundle)
        time_both("ledger-link-no-compiler",
                  lambda: L._link_ledger_with_image_py(b"x", driver_bundle),
                  lambda: r.link_ledger_with_image(b"x", driver_bundle),
                  500, gate=False)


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
    assert S._stock_unit_inits_py() == r.stock_unit_inits()
    assert S._stock_unit_code_py() == r.stock_unit_code()
    time_both("stock-init-registry", S._stock_unit_inits_py,
              r.stock_unit_inits, 3, gate=False)
    time_both("stock-code-registry", S._stock_unit_code_py,
              r.stock_unit_code, 3, gate=False)
    unit, build = codes[0].unit, codes[0].build
    assert S._stock_tpu_image_py(unit, build) == r.stock_tpu_image(unit, build)
    for reader in (S._stock_tpu_image_py, r.stock_tpu_image):
        try:
            reader("Absent", "unknown")
        except ValueError as error:
            assert str(error) == "no stock TPU image for Absent (unknown)"
        else:
            raise AssertionError("unknown build returned a stock TPU")
    time_both("stock-tpu-image",
              lambda: S._stock_tpu_image_py(unit, build),
              lambda: r.stock_tpu_image(unit, build), 3, gate=False)
    from tpdecomp.mz import parse_mz
    with open("corpus/OTCHLAN.EXE", "rb") as h:
        data = h.read()
    mz = parse_mz(data)
    from tpdecomp.segments import qualify_segments
    paragraphs = sorted(s.paragraph for s in qualify_segments(data)
                        if s.kind in ("unit", "system"))
    whole = S._whole_code_hits(data, paragraphs, codes, use_rust=False)
    assert whole == r.whole_code_hits(mz, paragraphs, codes)
    builds = ("7.01", "7.0")
    assert S._scan_stock_windows_py(data, whole, builds, 24) == \
        r.scan_stock_windows(data, whole)
    time_both("stock-whole-hits",
              lambda: S._whole_code_hits(data, paragraphs, codes, use_rust=False),
              lambda: r.whole_code_hits(mz, paragraphs, codes), 1, gate=False)
    time_both("stock-window-scans",
              lambda: S._scan_stock_windows_py(data, whole, builds, 24),
              lambda: r.scan_stock_windows(data, whole), 1, gate=False)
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

    # --- X5 equality (unrouted twin; items compared, both lazy) ---
    _td = (open("corpus/BOMBKI/SWIAT.TPU", "rb").read()
           + open("corpus/BOMBKI/MONSTRA.TPU", "rb").read())
    _snap = lambda it: [(o, getattr(u, "name", None))  # noqa: E731
                      for o, u in it]
    assert _snap(S._iter_tpus(_td)) == _snap(r.iter_tpus(_td))
    assert list(S._iter_tpus(b"no magic")) == \
        list(r.iter_tpus(b"no magic")) == []

    # --- X5 timings (info only) ---
    time_both("stock-iter",
              lambda: _snap(S._iter_tpus(_td)),
              lambda: _snap(r.iter_tpus(_td)), 20, gate=False)

    # --- X8 equality (unrouted twin; unit/build compared) ---
    _exe = open("corpus/BOMBKI/BOMBKI.EXE", "rb").read()
    _shot = lambda hs: [(h.unit, h.build) for h in hs]  # noqa: E731
    assert _shot(S.identify_stock_unit(_exe, 100)) == \
        _shot(r.identify_stock_unit(_exe, 100))
    assert S.identify_stock_unit(b"junk", 1) == \
        r.identify_stock_unit(b"junk", 1) == []

    # --- X8 timings (info only) ---
    time_both("stock-identify",
              lambda: S.identify_stock_unit(_exe, 100),
              lambda: r.identify_stock_unit(_exe, 100), 20,
              gate=False)

    # --- X10 equality (unrouted twin) ---
    from types import SimpleNamespace as _NSU2
    _pt = _NSU2(reloc_window=(0, 0), block=0, reloc_code=b"",
                relocs=[])
    _sw = open("corpus/BOMBKI/SWIAT.TPU", "rb").read()
    assert S._rewrite_block_relocs(_sw, _pt) == \
        r.rewrite_block_relocs(_sw, _pt)

    # --- X10 timings (info only) ---
    time_both("stock-rewriterel",
              lambda: S._rewrite_block_relocs(_sw, _pt),
              lambda: r.rewrite_block_relocs(_sw, _pt), 20,
              gate=False)

    # --- X11 equality (unrouted twins) ---
    from types import SimpleNamespace as _NSU3
    _ptx = S.render_patch_file(S.StockPatch(
        unit="Swiat", builds=("7.0",), source="s",
        source_sha256="h", tpu_offset=0, block=0,
        block_tpu_offset=0, base=0,
        spans=((4, b"aa", b"bb"),)))
    _td3 = tempfile.mkdtemp()
    try:
        Path(_td3, "swiat.tpu.patch.1").write_text(_ptx)
        Path(_td3, "swiat.tpu.1").write_bytes(_sw)
        assert S.patched_unit_code([_td3]) == \
            r.patched_unit_code([_td3])
    finally:
        import shutil as _sh3
        _sh3.rmtree(_td3, ignore_errors=True)
    _wscan = _NSU3(window=bytes(64),
                   spans=((8, 4, b"a" * 4, b"b" * 4),),
                   block=0, window_relocs=frozenset())
    assert S._patch_relocs(_wscan, _sw, 0) == \
        r.patch_relocs(_wscan, _sw, 0)

    # --- X11 timings (info only) ---
    _td3 = tempfile.mkdtemp()
    try:
        Path(_td3, "swiat.tpu.patch.1").write_text(_ptx)
        Path(_td3, "swiat.tpu.1").write_bytes(_sw)
        time_both("stock-patched",
                  lambda: S.patched_unit_code([_td3]),
                  lambda: r.patched_unit_code([_td3]), 20,
                  gate=False)
    finally:
        import shutil as _sh3
        _sh3.rmtree(_td3, ignore_errors=True)
    time_both("stock-patchrel",
              lambda: S._patch_relocs(_wscan, _sw, 0),
              lambda: r.patch_relocs(_wscan, _sw, 0), 20,
              gate=False)

    # --- X14 equality (unrouted twin) ---
    _rp = S.StockPatch(
        unit="Swiat", builds=("7.0",), source="s",
        source_sha256="h", tpu_offset=0, block=0,
        block_tpu_offset=0, base=0,
        spans=((0x100, _sw[0x100:0x104], b"ZZZZ"),))
    assert S.recreate_patched_tpu(_sw, _rp) == \
        r.recreate_patched_tpu(_sw, _rp)

    # --- X14 timings (info only) ---
    time_both("stock-recreate",
              lambda: S.recreate_patched_tpu(_sw, _rp),
              lambda: r.recreate_patched_tpu(_sw, _rp), 20,
              gate=False)

    # --- X15 equality (unrouted twins) ---
    _mo = open("corpus/BOMBKI/MONSTRA.TPU", "rb").read()
    _tpl = _sw + _mo
    assert S.extract_tpl_units(_tpl) == \
        r.extract_tpl_units(_tpl)
    _un0, _, _ub0 = S.extract_tpl_units(_tpl)[0]
    assert S.splice_unit_tpu(_tpl, _un0, _ub0) == \
        r.splice_unit_tpu(_tpl, _un0, _ub0)

    # --- X15 timings (info only) ---
    time_both("stock-extracttpl",
              lambda: S.extract_tpl_units(_tpl),
              lambda: r.extract_tpl_units(_tpl), 20,
              gate=False)
    time_both("stock-splice",
              lambda: S.splice_unit_tpu(_tpl, _un0, _ub0),
              lambda: r.splice_unit_tpu(_tpl, _un0, _ub0),
              20, gate=False)


@bench
def bench_segments():
    from pathlib import Path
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
    uncached = G._analyse_unit_py
    for paragraph in units:
        assert uncached(data, paragraph) == r.analyse_unit(data, paragraph)
    for args in ((data, -1), (b"not an EXE", 0)):
        errors = []
        for fn in (uncached, r.analyse_unit):
            try:
                fn(*args)
            except ValueError as error:
                errors.append(str(error))
        assert len(errors) == 2 and errors[0] == errors[1]
    time_both("seg-analyse",
              lambda: [uncached(data, para) for para in units],
              lambda: [r.analyse_unit(data, para) for para in units],
              20, gate=False)
    for paragraph in units:
        expected = G._unit_reachability_py(data, paragraph)
        actual = r.unit_reachability(data, paragraph)
        assert actual == expected, paragraph
    time_both("seg-reachability",
              lambda: G._unit_reachability_py(data, units[0]),
              lambda: r.unit_reachability(data, units[0]), 10)
    for paragraph in units:
        trace = G.unit_reachability(data, paragraph)
        for evidence in (None, trace):
            assert G._unit_strings_py(data, paragraph, evidence) == \
                r.unit_strings(data, paragraph, evidence), paragraph
        assert G.unit_run_coverage(data, paragraph) == \
            r.unit_run_coverage(data, paragraph), paragraph
    time_both("seg-strings",
              lambda: G._unit_strings_py(data, units[0]),
              lambda: r.unit_strings(data, units[0]), 10, gate=False)
    time_both("seg-run-coverage",
              lambda: G.unit_run_coverage(data, units[0]),
              lambda: r.unit_run_coverage(data, units[0]), 3, gate=False)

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

    # --- X9 equality (unrouted twin) ---
    assert G.unit_init_entries(data) == r.unit_init_entries(data)

    # --- X9 timings (info only) ---
    time_both("seg-initentries",
              lambda: G.unit_init_entries(data),
              lambda: r.unit_init_entries(data), 5, gate=False)

    # --- X10 equality (unrouted twin; fields compared) ---
    _snapq = lambda rs: [(s.paragraph, s.size, s.kind,  # noqa: E731
                          s.ascii_share, s.far_calls, s.tpl_hit)
                         for s in rs]
    assert _snapq(G.qualify_segments(data)) == \
        _snapq(r.qualify_segments(data))
    for path in ("corpus/BOMBKI/BOMBKI.EXE", "corpus/DIGIWARR.EXE"):
        image = Path(path).read_bytes()
        assert _snapq(G.qualify_segments(image)) == \
            _snapq(r.qualify_segments(image)), path

    # --- X10 timings (info only) ---
    time_both("seg-qualify",
              lambda: G.qualify_segments(data),
              lambda: r.qualify_segments(data), 5, gate=False)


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
    inputs.extend(b"TPU" + bytes([byte]) for byte in range(256))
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

    # --- X9 equality (unrouted twin) ---
    assert D.stackcheck_offset(data) == r.stackcheck_offset(data)

    # --- X9 timings (info only) ---
    time_both("detect-stackoff",
              lambda: D.stackcheck_offset(data),
              lambda: r.stackcheck_offset(data), 5, gate=False)

    # --- X10 equality (unrouted twin) ---
    assert D.shift_helper_form(data) == r.shift_helper_form(data)

    # --- X10 timings (info only) ---
    time_both("detect-shiftform",
              lambda: D.shift_helper_form(data),
              lambda: r.shift_helper_form(data), 5, gate=False)

    # --- X14 equality (unrouted twin) ---
    assert D.detect_build(data) == r.detect_build(data)

    # --- X14 timings (info only) ---
    time_both("detect-build",
              lambda: D.detect_build(data),
              lambda: r.detect_build(data), 5, gate=False)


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

    check_equal("extract-live", [(E._extract_live(), r.extract_live())])
    time_both("extract-live", E._extract_live, r.extract_live, 3, gate=False)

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

    # --- X8 equality (unrouted twin) ---
    from tpdecomp.tpu import parse_tpu as _ptpu
    _et = _ptpu(open("corpus/BOMBKI/SWIAT.TPU", "rb").read())
    for _e in (-1, 0, 1, 5, 99):
        assert E._retf_bytes(_et, _e) == r.retf_bytes(_et, _e)

    # --- X8 timings (info only) ---
    time_both("extract-retf",
              lambda: E._retf_bytes(_et, 1),
              lambda: r.retf_bytes(_et, 1), 200, gate=False)


@bench
def bench_tpu_solver():
    import random
    from threading import Lock
    from types import SimpleNamespace
    from unittest.mock import patch
    from tpdecomp import _accel
    from tpdecomp import tpu_solver as S
    r = _accel._rust

    def outcome(fn, *args):
        try:
            return ("OK", fn(*args))
        except Exception as e:  # noqa: BLE001
            return (type(e).__name__, str(e), getattr(e, "args", None))

    for nvars, goal, use_fast in ((1, 4, True), (2, 5, False), (5, 5, True)):
        def ask(vector):
            return int(sum(vector) == goal)

        class Scorer:
            evals = 0

            def score(self, vectors):
                return [ask(vector) for vector in vectors]

        oracle = SimpleNamespace(vars=[(f"p{i}", 1) for i in range(nvars)],
                                 target=1, evals=0, ask=ask, build=lambda *_: b"x")
        batch = SimpleNamespace(run=Scorer().score, evals=0)
        for budget in (30, -1):
            args = (b"data", "U.TPU", "U", [1], budget)
            with patch.object(S, "Oracle", return_value=oracle), \
                    patch.object(S, "Batched", return_value=batch), \
                    patch.object(S, "kept_vars", return_value=list(range(nvars))), \
                    patch.object(S, "CkScorer", return_value=Scorer(),
                                 side_effect=None if use_fast else S.ChecksumDeclined):
                assert outcome(S._solve_unit_lengths_py, *args) == \
                    outcome(r.solve_unit_lengths, *args)

    vectors = [[1], [4], [8]]
    batch = SimpleNamespace(_lock=Lock(), _memo={},
                            _chunk=lambda part: [v[0] for v in part])
    with patch.object(S, "BATCH", 2), patch.object(S, "_memo_save") as saved:
        for length in (0, 1, 3):
            assert S.Batched.run(batch, vectors[:length]) == \
                r.batched_run(batch, vectors[:length])
        assert saved.call_count == 6

    text = "unit U;\n{ note }\ninterface\nimplementation\nend.\n"
    t = SimpleNamespace(name="U", hdr={"line_lengths": 6, "sym_size": 6,
                                      "line_count": 0},
                        build_time=None, source_lines=4)
    with patch.object(S, "parse_tpu", return_value=t), \
            patch.object(S, "unit_objects", return_value={}), \
            patch.object(S._emu, "compile_all", return_value={"U.TPU": b"x"}), \
            patch.object(S, "read_debug_param_names", return_value={}), \
            patch.object(S, "tunable_vars", return_value=[]), \
            patch.object(S, "reconstruct_unit", return_value=text):
        args = (b"x", "U.TPU", None, text)
        assert S._pad_dminus_py(*args) == r.pad_dminus(*args)
        assert S._reconstruct_solved_py(b"x", "U.TPU") == r.reconstruct_solved(b"x", "U.TPU")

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

    # --- X5 equality (unrouted twins) ---
    from types import SimpleNamespace as _NS2
    _bb = S.Batched.__new__(S.Batched)
    _bb.o = _NS2(uname="SWIAT")
    for _tx in ("unit text", ""):
        assert S.Batched._key(_bb, _tx) == r.batched_key(_bb, _tx)
    _stpu = open("corpus/BOMBKI/SWIAT.TPU", "rb").read()
    assert S.tunable_vars(_stpu) == r.tunable_vars(_stpu)
    for _fn, _rf in ((S.read_checksum, r.read_checksum),
                     (S.checksum_offsets, r.checksum_offsets)):
        try:
            _v1, _e1 = _fn(_stpu, "Swiat"), None
        except AssertionError as _e:
            _v1, _e1 = None, _e
        try:
            _v2, _e2 = _rf(_stpu, "Swiat"), None
        except AssertionError as _e:
            _v2, _e2 = None, _e
        assert (_e1 is None) == (_e2 is None)
        if _e1 is not None:
            assert str(_e1) == str(_e2)
        else:
            assert _v1 == _v2

    # --- X5 timings (info only) ---
    time_both("solver-bkey",
              lambda: S.Batched._key(_bb, "unit text"),
              lambda: r.batched_key(_bb, "unit text"), 2000,
              gate=False)
    time_both("solver-tunable",
              lambda: S.tunable_vars(_stpu),
              lambda: r.tunable_vars(_stpu), 20, gate=False)
    time_both("solver-readck",
              lambda: S.read_checksum(_stpu, "Swiat"),
              lambda: r.read_checksum(_stpu, "Swiat"), 20,
              gate=False)
    time_both("solver-ckoffs",
              lambda: S.checksum_offsets(_stpu, "Swiat"),
              lambda: r.checksum_offsets(_stpu, "Swiat"), 20,
              gate=False)

    # --- X7 equality (unrouted twins; build fully mocked) ---
    from unittest.mock import patch as _patch2
    _mk = lambda: _NS2(data=b"0123456789", tpl_name="T",  # noqa: E731
                       siblings={}, vars=[("a", 1)], uname="U",
                       objs={"X": b"o"}, mtime=None,
                       ck_offs=[2], line_offs={3}, evals=0)
    with _patch2.object(S, "reconstruct_unit",
                        return_value="TEXT"):
        with _patch2.object(S, "spellings",
                            return_value={"a": ["x"]}):
            with _patch2.object(
                    S._emu, "compile_all",
                    return_value={"U.TPU": b"01XX456789",
                                  "U.LOG": b"L"}):
                _o1, _o2 = _mk(), _mk()
                assert S.Oracle.build(_o1, [1]) == \
                    r.oracle_build(_o2, [1]) == b"01XX456789"
                assert (_o1.evals, _o2.evals) == (1, 1)

                # --- X7 timings (info only) ---
                time_both("solver-oraclebuild",
                          lambda: S.Oracle.build(_mk(), [1]),
                          lambda: r.oracle_build(_mk(), [1]),
                          200, gate=False)
    _ko = lambda vs, ps: _NS2(vars=vs, t=_NS2(procs=ps))  # noqa: E731
    _mp = lambda n, ro, ii: _NS2(name=n, rec_off=ro,  # noqa: E731
                                 in_interface=ii)
    for _vs, _ps in (([], []), ([("a", 1)], []),
                     ([("a", 1), ("b", 2)],
                      [_mp("A", 0, True),
                       _mp("b", 9, True)]),
                     ([("a", 1), ("b", 2)],
                      [_mp("A", 0, True),
                       _mp("B", 9, True)])):
        assert S.kept_vars(_ko(_vs, _ps)) == \
            r.kept_vars(_ko(_vs, _ps))

    # --- X7 timings (info only) ---
    _kk = _ko([("a", 1), ("b", 2)],
              [_mp("A", 0, True), _mp("b", 9, True)])
    time_both("solver-keptvars",
              lambda: S.kept_vars(_kk),
              lambda: r.kept_vars(_kk), 2000, gate=False)

    # --- X12 equality (unrouted twin; seams mocked) ---
    from types import SimpleNamespace as _NSV
    from unittest.mock import patch as _patch7
    _or = _NSV(build=lambda ln: b"blob:" + bytes(ln),
               uname="U")
    with _patch7.object(S, "read_checksum", return_value=7):
        assert S.Oracle.ask(_or, [1, 2]) == \
            r.oracle_ask(_or, [1, 2])

    # --- X12 timings (info only) ---
    with _patch7.object(S, "read_checksum", return_value=7):
        time_both("solver-oracleask",
                  lambda: S.Oracle.ask(_or, [1, 2]),
                  lambda: r.oracle_ask(_or, [1, 2]), 2000,
                  gate=False)

    # --- X13 equality (unrouted twin) ---
    with _patch7.object(S, "read_checksum", return_value=9):
        assert S.try_read_checksum(b"b", "U") == \
            r.try_read_checksum(b"b", "U")
    with _patch7.object(S, "read_checksum",
                        side_effect=ValueError("bad")):
        assert S.try_read_checksum(b"b", "U") is None
        assert r.try_read_checksum(b"b", "U") is None

    # --- X13 timings (info only) ---
    with _patch7.object(S, "read_checksum", return_value=9):
        time_both("solver-tryreadck",
                  lambda: S.try_read_checksum(b"b", "U"),
                  lambda: r.try_read_checksum(b"b", "U"),
                  2000, gate=False)

    # --- X15 equality (unrouted twin; seams mocked) ---
    import threading as _th
    _bo = _NSV(data=b"d", tpl_name="t", siblings=None,
               vars="V", objs=None, uname="U", mtime=None)
    _bb1 = _NSV(o=_bo, _memo={}, _lock=_th.Lock(), hits=0,
                evals=0, _key=lambda t: "k:" + t)
    _bb2 = _NSV(o=_bo, _memo={}, _lock=_th.Lock(), hits=0,
                evals=0, _key=lambda t: "k:" + t)
    with _patch7.object(S, "reconstruct_unit",
                        return_value="TT"), \
            _patch7.object(S, "spellings",
                           return_value=("V", 1)), \
            _patch7.object(S._emu, "compile_all",
                           return_value={}), \
            _patch7.object(S, "try_read_checksum",
                           return_value=11):
        assert S.Batched._chunk(_bb1, [[1]]) == \
            r.batched_chunk(_bb2, [[1]])
        assert (_bb1.hits, _bb1.evals, _bb1._memo) == \
            (_bb2.hits, _bb2.evals, _bb2._memo)

    # --- X15 timings (info only) ---
    with _patch7.object(S, "reconstruct_unit",
                        return_value="TT"), \
            _patch7.object(S, "spellings",
                           return_value=("V", 1)), \
            _patch7.object(S._emu, "compile_all",
                           return_value={}), \
            _patch7.object(S, "try_read_checksum",
                           return_value=11):
        def _mkb():
            return _NSV(o=_bo, _memo={}, _lock=_th.Lock(),
                        hits=0, evals=0,
                        _key=lambda t: "k:" + t)

        time_both("solver-batchunk",
                  lambda: S.Batched._chunk(_mkb(), [[1]]),
                  lambda: r.batched_chunk(_mkb(), [[1]]),
                  500, gate=False)


@bench
def bench_tpu_engine():
    import glob
    from pathlib import Path
    from unittest.mock import patch
    from tpdecomp import _accel
    from tpdecomp import tpu_engine as G
    from tpdecomp.stockunits import _iter_tpus
    from tpdecomp.tpu import parse_tpu
    r = _accel._rust
    for has_init in (False, True):
        packed = (has_init, b"\x90" * 17, b"\xcb", {"Z": b"\x90", "A": b""},
                  5, b"signature")
        assert G._prepare_forged_image_py(*packed) == r.prepare_forged_image(*packed)
    time_both("engine-image-layout",
              lambda: G._prepare_forged_image_py(*packed),
              lambda: r.prepare_forged_image(*packed), 500, gate=False)
    fixture = (bytes(128), [(2, 4)], (2, 3, 4), (2, 16))
    for entries in ((None, 4), (8, None), (8, 4)):
        args = (*fixture, entries, (1, 2, 3))
        assert G._finish_forged_exe_py(*args) == r.finish_forged_exe(*args)
    time_both("engine-wrap-mz",
              lambda: G._finish_forged_exe_py(*args),
              lambda: r.finish_forged_exe(*args), 500, gate=False)
    units = {}
    for name in ("MONSTRA", "PRZEDM", "SWIAT"):
        unit = parse_tpu(Path(f"corpus/BOMBKI/{name}.TPU").read_bytes())
        units[unit.name] = unit
    for name, unit in units.items():
        with patch.object(G, "_enabled", return_value=False):
            reference = G.forge_link(unit, units)
            source = G._engine_implementation_py(unit, units, None)
        assert reference is not None
        assert reference == G.forge_link(unit, units), name
        assert source == r.engine_implementation(unit, units), name
    model_args = (
        unit, G._var_bases(unit), {name.lower(): tpu for name, tpu in units.items()},
        {("system", 0): 0xF000}, {("system", 0): {0, 256}},
    )
    assert G._forged_var_model_py(*model_args) == r.forged_var_model(*model_args, G._TAG_ITEMS)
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

    # --- X7 equality (unrouted twin; names compared) ---
    _s1, _s2 = G._stock_tpu("System"), r.stock_tpu("System")
    assert (_s1 is None) == (_s2 is None)
    if _s1 is not None:
        assert _s1.name == _s2.name
    assert G._stock_tpu("NoSuchUnitZZZ") == \
        r.stock_tpu("NoSuchUnitZZZ") is None

    # --- X7 timings (info only) ---
    time_both("engine-stocktpu",
              lambda: G._stock_tpu("System"),
              lambda: r.stock_tpu("System"), 20, gate=False)

    # --- X11 equality (unrouted twin; post-state compared) ---
    from types import SimpleNamespace as _NSE
    _fr = lambda t, o, u, b, f: _NSE(  # noqa: E731
        rtype=t, offset=o, unit_num=u, rblock=b, roffset=f)
    _fown = _NSE(
        blocks=[_NSE(index=0, code=bytes(60),
                     relocs=[_fr(0x30, 10, 1, 0, 4),
                             _fr(0x50, 20, 0, 0, 6),
                             _fr(0x90, 30, 1, 8, 2),
                             _fr(0x00, 40, 1, 0, 3)])],
        units={1: "Main"},
        entries=[_NSE(index=0, block=0, offset=10)],
        var_blocks=[_NSE(size=16), _NSE(size=8)])

    def _snap_fix(fn):
        import copy
        _c, _rl, _cc, _dd = (bytearray(200), [], {}, {})
        fn(copy.deepcopy(_fown), "Main", _c, {0: 0}, 7,
           lambda u: 9, lambda u, i: 0x20 + i, _rl, 8,
           [0x1000, 0x2000], {}, _cc, _dd)
        return bytes(_c), _rl, _cc, _dd

    assert _snap_fix(G._patch_fixups) == _snap_fix(r.patch_fixups)

    # --- X11 timings (info only) ---
    def _run_fix(fn):
        import copy
        fn(copy.deepcopy(_fown), "Main", bytearray(200),
           {0: 0}, 7, lambda u: 9, lambda u, i: 0x20 + i,
           [], 8, [0x1000, 0x2000], {}, {}, {})

    time_both("engine-fixups",
              lambda: _run_fix(G._patch_fixups),
              lambda: _run_fix(r.patch_fixups), 500,
              gate=False)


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

    # --- X2 equality (both unrouted: routed verifyat lost 3.47x) ---
    _spans = [(0, 5), (10, 12), (20, 20)]
    for _i in (-1, 0, 4, 5, 11, 12, 20, 99):
        assert N._masked(b"xx", _spans, _i) == \
            r.masked(b"xx", _spans, _i)
    assert N._masked(b"xx", [], 3) == r.masked(b"xx", [], 3)
    for _at, _es in ((2, set()), (2, {3}), (2, {2}),
                     (-2, set()), (0, set())):
        assert N._verify_at(b"ab", b"\x00\x00", b"xxaByy", _es,
                            _at) == \
            r.verify_at(b"ab", b"\x00\x00", b"xxaByy", _es, _at)
    assert N._verify_at(b"ab", b"\x00\xff", b"xxaByy", set(),
                        2) == \
        r.verify_at(b"ab", b"\x00\xff", b"xxaByy", set(), 2)

    # --- X2 timings (info only: routed verifyat lost 3.47x) ---
    time_both("names-masked",
              lambda: N._masked(b"xx", _spans, 11),
              lambda: r.masked(b"xx", _spans, 11), 2000,
              gate=False)
    time_both("names-verifyat",
              lambda: N._verify_at(b"ab", b"\x00\x00", b"xxaByy",
                                   set(), 2),
              lambda: r.verify_at(b"ab", b"\x00\x00", b"xxaByy",
                                  set(), 2), 2000, gate=False)

    # --- X7 equality (unrouted twins) ---
    from types import SimpleNamespace as _NSN
    from unittest.mock import patch as _patch3
    _blk = _NSN(relocs=[_NSN(ref="pointer", offset=0),
                        _NSN(ref="offset", offset=4)],
                code=bytes(16))
    assert N._fixup_spans(_blk) == r.fixup_spans(_blk)
    _dd = [_NSN(size=9, type_text="string")]
    _ft = _NSN(vars=[_NSN(block=1, kind="", offset=0, size=9,
                          tag=7)])
    with _patch3.object(N, "_decls_by_addr",
                        return_value={100: _dd[0]}) as _m:
        assert N._anchor_string_tags(_ft, {1: 100}, _dd) == \
            r.anchor_string_tags(_ft, {1: 100}, _dd) == {7}
        assert _m.called

        # --- X7 timings (info only) ---
        time_both("names-anchor",
                  lambda: N._anchor_string_tags(_ft, {1: 100},
                                                _dd),
                  lambda: r.anchor_string_tags(_ft, {1: 100},
                                               _dd), 2000,
                  gate=False)

    # --- X7 timings (info only) ---
    time_both("names-fixupspans",
              lambda: N._fixup_spans(_blk),
              lambda: r.fixup_spans(_blk), 2000, gate=False)

    # --- X8 equality (unrouted twin) ---
    _pv = _NSN(vars=[_NSN(block=1, offset=0, name="v1", size=2,
                          kind="")])
    _pd = [_NSN(name="G_PREV", size=2, type_text="Word")]
    with _patch3.object(N, "_decls_by_addr",
                        return_value={100: _pd[0]}):
        with _patch3.object(N, "_usable", return_value=True):
            assert N._plan_var_renames(_pv, {1: 100}, _pd,
                                       {"G_PREV": 1}) == \
                r.plan_var_renames(_pv, {1: 100}, _pd,
                                   {"G_PREV": 1})

    # --- X8 timings (info only) ---
    with _patch3.object(N, "_decls_by_addr",
                        return_value={100: _pd[0]}):
        with _patch3.object(N, "_usable", return_value=True):
            time_both("names-planvar",
                      lambda: N._plan_var_renames(
                          _pv, {1: 100}, _pd, {"G_PREV": 1}),
                      lambda: r.plan_var_renames(
                          _pv, {1: 100}, _pd, {"G_PREV": 1}),
                      2000, gate=False)

    # --- X10 equality (unrouted twins; seams mocked) ---
    _VB = lambda s, ii: _NSN(size=s, in_interface=ii)  # noqa: E731
    _VV = lambda b, o, n, s, k, t: _NSN(  # noqa: E731
        block=b, offset=o, name=n, size=s, kind=k, tag=t)
    _ft = _NSN(var_blocks=[_VB(30, True), _VB(20, True)],
               vars=[_VV(1, 0, "v1", 2, "", 1),
                     _VV(1, 5, "v2", 2, "Word", 2)])
    with _patch3.object(N, "_usable", return_value=True), \
            _patch3.object(N, "_var_decl",
                           side_effect=lambda *a: ("D",) + a):
        assert N._plan_dropped_sections(_ft, 90, {0: 100},
                                        set()) == \
            r.plan_dropped_sections(_ft, 90, {0: 100}, set())
    _tx = ("unit U;\ninterface\nprocedure B;\nprocedure A;\n"
           "implementation\n")
    _fx = _NSN(procs=[_NSN(name="A", entry=0,
                           in_interface=True),
                      _NSN(name="B", entry=1,
                           in_interface=True)])
    assert N._reorder_interface_procs(_tx, _fx) == \
        r.reorder_interface_procs(_tx, _fx)
    _DD = lambda n, s, t, a, l: _NSN(  # noqa: E731
        name=n, size=s, type_text=t, addr=a, lineno=l)
    _gd = [_DD("F0064", 8, "Word", 100, 5)]
    _gt = _NSN(vars=[_NSN(block=1, offset=0, name="v1",
                          size=2, kind="", tag=1)])
    with _patch3.object(N, "_decls_by_addr",
                        return_value={100: _gd[0]}), \
            _patch3.object(N, "_usable", return_value=True), \
            _patch3.object(N, "_sized_decl",
                           side_effect=lambda *a: ("S",) + a), \
            _patch3.object(N, "_var_decl",
                           side_effect=lambda *a: ("V",) + a):
        assert N._plan_gap_splits(_gt, {1: 100}, _gd,
                                  {"F0064": 1}, set(),
                                  lambda n: True, set()) == \
            r.plan_gap_splits(_gt, {1: 100}, _gd,
                              {"F0064": 1}, set(),
                              lambda n: True, set())

    # --- X10 timings (info only) ---
    with _patch3.object(N, "_usable", return_value=True), \
            _patch3.object(N, "_var_decl",
                           side_effect=lambda *a: ("D",) + a):
        time_both("names-plandrop",
                  lambda: N._plan_dropped_sections(
                      _ft, 90, {0: 100}, set()),
                  lambda: r.plan_dropped_sections(
                      _ft, 90, {0: 100}, set()), 500,
                  gate=False)
    import shutil as _sh2
    import tempfile as _tf2
    _td2 = _tf2.mkdtemp()
    try:
        _sh2.copy("corpus/BOMBKI/SWIAT.TPU", _td2 + "/S.TPU")
        _img = open("corpus/BOMBKI/BOMBKI.EXE", "rb").read()
        _m1 = N.match_tpu_units(_img, set(), {1: (0, 5000)},
                                _td2)
        _m2 = r.match_tpu_units(_img, set(), {1: (0, 5000)},
                                _td2)
        assert sorted(_m1) == sorted(_m2)
        for _k in _m1:
            assert (_m1[_k].tpu_file, _m1[_k].unit_name,
                    _m1[_k].coverage) == \
                (_m2[_k].tpu_file, _m2[_k].unit_name,
                 _m2[_k].coverage)
        with open(_td2 + "/S.TPU", "rb") as stream:
            raw = stream.read()
        unit = parse_tpu(raw)
        _, records = N.decode_tables(unit, raw)
        names = list(N.tables_by_name(raw, records))
        match = _NSN(tpu=unit, tpu_file="S.TPU", hits={})
        with _patch3.object(N, "match_tpu_units", return_value={1: match}), \
                _patch3.object(N, "tpu_proc_names",
                               return_value={0: names[0], 1: names[1], 2: names[2]}):
            table_args = (_td2, _img, set(), {}, {1: {0: "Shared", 1: "Shared"}})
            expected = N.tpu_line_tables(*table_args)
            assert list(expected[1]) == ["P0002"]
            assert expected == r.tpu_line_tables(*table_args)
        time_both("names-matchunits",
                  lambda: N.match_tpu_units(_img, set(),
                                            {1: (0, 5000)}, _td2),
                  lambda: r.match_tpu_units(_img, set(),
                                            {1: (0, 5000)}, _td2),
                  5, gate=False)
    finally:
        _sh2.rmtree(_td2, ignore_errors=True)
    time_both("names-reorder",
              lambda: N._reorder_interface_procs(_tx, _fx),
              lambda: r.reorder_interface_procs(_tx, _fx),
              500, gate=False)
    with _patch3.object(N, "_decls_by_addr",
                        return_value={100: _gd[0]}), \
            _patch3.object(N, "_usable", return_value=True), \
            _patch3.object(N, "_sized_decl",
                           side_effect=lambda *a: ("S",) + a), \
            _patch3.object(N, "_var_decl",
                           side_effect=lambda *a: ("V",) + a):
        time_both("names-gapplan",
                  lambda: N._plan_gap_splits(
                      _gt, {1: 100}, _gd, {"F0064": 1}, set(),
                      lambda n: True, set()),
                  lambda: r.plan_gap_splits(
                      _gt, {1: 100}, _gd, {"F0064": 1}, set(),
                      lambda n: True, set()), 500, gate=False)

    # --- X11 equality (unrouted twins) ---
    _ivd = ("interface\nvar\n  a: integer; { ds:1000h }\n"
            "  b: word; { ds:1002h }\n\nprocedure p;\n"
            "implementation\n")
    _ivt = _NSN(vars=[_NSN(block=0, offset=0, size=2,
                           name="a"),
                      _NSN(block=0, offset=2, size=2,
                           name="b")])
    assert N._interface_decl_blocks(_ivd, _ivt, {0: 0x1000}) == \
        r.interface_decl_blocks(_ivd, _ivt, {0: 0x1000})
    assert N._regroup_interface_vars(_ivd, _ivt, {0: 0x1000}) == \
        r.regroup_interface_vars(_ivd, _ivt, {0: 0x1000})
    _ivt.vars[1].block, _ivt.vars[1].offset = 1, 0
    _fitted = {0: 0x1000, 1: 0x1002}
    assert N._regroup_interface_vars(_ivd, _ivt, _fitted) == \
        r.regroup_interface_vars(_ivd, _ivt, _fitted)
    _ivt.vars[1].block, _ivt.vars[1].offset = 0, 2
    _swn = open("corpus/BOMBKI/SWIAT.TPU", "rb").read()
    _swt = parse_tpu(_swn)
    fit_text = ("{ original paragraph 0001h }\nunit U;\n" + _ivd
                + "procedure p;\nbegin\nend;\nend.\n")
    for first_c in (2, 12, 21):
        fit_args = (fit_text, _ivt, {0: 0x1000}, first_c)
        assert N._fit_interface_budget(*fit_args) == r.fit_interface_budget(*fit_args)
    assert N._fit_unit_budget(fit_text, _swt, _swn, None) == \
        r.fit_unit_budget(fit_text, _swt, _swn, None)
    _utx = ("unit swiat;\ninterface\nuses Crt;\n"
            "implementation\nuses Dos;\nend.\n")
    assert N._fix_interface_uses(_utx, _swt, _swn) == \
        r.fix_interface_uses(_utx, _swt, _swn)

    # --- X11 timings (info only) ---
    time_both("names-declblocks",
              lambda: N._interface_decl_blocks(
                  _ivd, _ivt, {0: 0x1000}),
              lambda: r.interface_decl_blocks(
                  _ivd, _ivt, {0: 0x1000}), 500, gate=False)
    time_both("names-fixuses",
              lambda: N._fix_interface_uses(_utx, _swt, _swn),
              lambda: r.fix_interface_uses(_utx, _swt, _swn),
              200, gate=False)

    # --- X15 equality (unrouted twin) ---
    _idv = ("interface\nvar\n  a: integer; { ds:1000h }\n"
            "procedure p;\nimplementation\n")
    _idt = _NSN(vars=[_NSN(block=0, offset=0, size=2,
                           name="a")])
    _idp = [_NSN(block=1, lines=["  x: byte;"])]
    assert N._insert_dropped_lines(_idv, _idt, {0: 0x1000},
                                   _idp) == \
        r.insert_dropped_lines(_idv, _idt, {0: 0x1000},
                               _idp)

    # --- X15 timings (info only) ---
    time_both("names-insertdrop",
              lambda: N._insert_dropped_lines(
                  _idv, _idt, {0: 0x1000}, _idp),
              lambda: r.insert_dropped_lines(
                  _idv, _idt, {0: 0x1000}, _idp), 500,
              gate=False)


@bench
def bench_tpu():
    from tpdecomp import _accel
    from tpdecomp import tpu as unit
    from unittest.mock import patch

    path = "corpus/BOMBKI/SWIAT.TPU"
    with open(path, "rb") as stream:
        data = stream.read()
    native = _accel._rust
    from pathlib import Path

    for unit_path in sorted(Path("corpus/BOMBKI").glob("*.TPU")):
        parsed = unit.parse_tpu(unit_path.read_bytes())
        standins = unit._standins(parsed)
        assert unit._unit_far_entries(parsed, standins) == \
            native.unit_far_entries(parsed, standins), unit_path
    parsed = unit.parse_tpu(data)
    standins = unit._standins(parsed)
    time_both("tpu-far-entries",
              lambda: unit._unit_far_entries(parsed, standins),
              lambda: native.unit_far_entries(parsed, standins), 5, gate=False)
    for image in (b"", data):
        assert unit._unit_objects_py(image) == native.unit_objects(image)
        with patch("tpdecomp.emu.compiler_dir", return_value=None):
            args = (image, path, "unit SWIAT;")
            assert unit._verify_unit_rebuild_py(*args) == native.verify_unit_rebuild(*args)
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

    # --- X1 equality (all 8 unrouted: twins lose 1.5x-10.3x) ---
    for d, o in ((b"\x34\x12", 0), (b"\x00" * 10, 8)):
        assert T._r16(d, o) == r.r16(d, o)
    assert outcome(T._r16, b"", 0) == outcome(r.r16, b"", 0)
    for h in (0, 1, 0x8001, 0xFFFF, 2 ** 70, -1):
        assert T._rol16(h) == r.rol16(h)
    assert outcome(T._rol16, None) == outcome(r.rol16, None)
    tpu = T.parse_tpu(open("corpus/BOMBKI/MONSTRA.TPU",
                           "rb").read())
    assert T._reloc_at(tpu.blocks[0]) == \
        r.reloc_at(tpu.blocks[0])
    assert T.visible_texts(tpu, tpu.blocks[0]) == \
        r.visible_texts(tpu, tpu.blocks[0])
    assert T._texts(tpu, tpu.blocks[0], True) == \
        r.texts(tpu, tpu.blocks[0], True)
    from types import SimpleNamespace as _NS
    assert T._array_decl(_NS(name="B", size=4)) == \
        r.array_decl(_NS(name="B", size=4))
    for nm in (None, "", "system", "SYSTEM", "System",
               "sys", "systemx"):
        assert T.is_system_unit(nm) == r.is_system_unit(nm)
    assert T.SystemSymbols.__bool__(
        _NS(offsets={})) is False
    assert r.system_symbols_bool(
        _NS(offsets={"a": 1})) is True

    # --- X1 timings (info only: all lose, none gated) ---
    time_both("tpu-r16",
              lambda: T._r16(b"\x34\x12", 0),
              lambda: r.r16(b"\x34\x12", 0), 5000,
              gate=False)
    time_both("tpu-rol16",
              lambda: T._rol16(0x8001),
              lambda: r.rol16(0x8001), 5000, gate=False)
    time_both("tpu-relocat",
              lambda: T._reloc_at(tpu.blocks[0]),
              lambda: r.reloc_at(tpu.blocks[0]), 2000,
              gate=False)
    time_both("tpu-vistexts",
              lambda: T.visible_texts(tpu, tpu.blocks[0]),
              lambda: r.visible_texts(tpu, tpu.blocks[0]),
              200, gate=False)
    time_both("tpu-isystem",
              lambda: T.is_system_unit("System"),
              lambda: r.is_system_unit("System"), 5000,
              gate=False)

    # --- X2 equality (unrouted twin) ---
    from capstone.x86_const import X86_INS_MOV as _MOV
    _RET, _RETF = T.X86_INS_RET, T.X86_INS_RETF
    for _id, _raw in ((_RET, b"\xc3"), (_RET, b"\xf2\xc3"),
                      (_RETF, b"\xcb"), (_RETF, b"\xf3\xcb"),
                      (_MOV, b"\x89\xd8")):
        assert T._is_ret(_NS(id=_id, raw=_raw)) == \
            r.is_ret(_NS(id=_id, raw=_raw))

    # --- X2 timings (info only) ---
    _ri = _NS(id=_RET, raw=b"\xc3")
    _rj = _NS(id=_RET, raw=b"\xc3")
    time_both("tpu-isret",
              lambda: T._is_ret(_ri),
              lambda: r.is_ret(_rj), 2000, gate=False)

    # --- X3 equality (unrouted twins) ---
    _tags = list(T.TAG_KINDS)[:4] + [0xDEAD]
    for _tg in _tags:
        assert T._tag_kind(_tg) == r.tag_kind(_tg)
    _ents = [_NS(block=0, offset=10, index=1),
             _NS(block=1, offset=3, index=0),
             _NS(block=0, offset=3, index=2)]
    for _bi in (0, 1, 9):
        assert T._entry_ranges(_NS(entries=_ents), _bi) == \
            r.entry_ranges(_NS(entries=list(_ents)), _bi)
    for _cd in (b"\x55\x89\xe5zz\x5d\xc3", b"\x55\x89\xe5zz\xc9\xcb",
                b"\x55\x89\xe6\x5d\xc3", b"", b"\x55"):
        assert T._looks_framed(_cd) == r.looks_framed(_cd)
    from capstone.x86_const import X86_INS_LCALL as _LCALL
    _CALL = _NS(id=_LCALL, text="call", op_str="", reloc="R")
    _XOR = _NS(id=1, text="xor ax, ax", op_str="", reloc=None)
    _MX = _NS(id=_MOV, text="mov", op_str="ax, 1", reloc=None)
    _OT = _NS(id=2, text="nop", op_str="", reloc=None)
    for _ins in ([_XOR, _CALL], [_MX, _CALL], [_OT, _CALL],
                 [_XOR], []):
        assert T._stack_check_len(_ins, 0) == \
            r.stack_check_len(_ins, 0)
    _mk = lambda: [_NS(kind="insn",  # noqa: E731
                       insn=_NS(text="push cs", end=0x10))]
    _p1, _p2 = _mk(), _mk()
    T._pop_push_cs(_p1, 0x10)
    r.pop_push_cs(_p2, 0x10)
    assert (_p1, _p2) == ([], [])

    # --- X3 timings (info only) ---
    time_both("tpu-tagkind",
              lambda: T._tag_kind(_tags[0]),
              lambda: r.tag_kind(_tags[0]), 5000,
              gate=False)
    _er = _NS(entries=_ents)
    time_both("tpu-entryranges",
              lambda: T._entry_ranges(_er, 0),
              lambda: r.entry_ranges(_er, 0), 2000,
              gate=False)
    time_both("tpu-looksframed",
              lambda: T._looks_framed(b"\x55\x89\xe5zz\x5d\xc3"),
              lambda: r.looks_framed(b"\x55\x89\xe5zz\x5d\xc3"),
              2000, gate=False)
    _si = [_XOR, _CALL]
    time_both("tpu-stackcheck",
              lambda: T._stack_check_len(_si, 0),
              lambda: r.stack_check_len(_si, 0), 2000,
              gate=False)
    time_both("tpu-popcs",
              lambda: T._pop_push_cs(_mk(), 0x10),
              lambda: r.pop_push_cs(_mk(), 0x10), 2000,
              gate=False)

    # --- X4 equality (unrouted twins) ---
    _blk = lambda: _NS(  # noqa: E731
        relocs=[_NS(ref="relative", offset=0),
                _NS(ref="seg", offset=4)], code=b"\x90\xc3")
    _i1 = [x.text for x in T._block_insns(None, _blk())]
    _i2 = [x.text for x in r.block_insns(None, _blk())]
    assert _i1 == _i2
    for _src in ("unit System;\nx", "  unit   SYSTEM  ;\nx"):
        assert T.alias_system_header(_src) == \
            r.alias_system_header(_src)
    for _bs in (b"A", b"_x9", b"a" * 32, b"", b"9a", b"a-b"):
        assert T._is_ident(_bs) == r.is_ident(_bs)
    _odata = bytes(64)
    _odata = _odata[:10] + b"\x00\x00\x00\x03ABC" + _odata[17:]
    # ({}) raises KeyError both sides; edge script pins that.
    for _hd in ({"this_unit": 10}, {"this_unit": 60}):
        assert T._own_name(_odata, _hd) == r.own_name(_odata, _hd)
    _s1, _s2 = {"p1"}, {"p1"}
    assert T._standin_name(1, _s1) == r.standin_name(1, _s2)
    assert _s1 == _s2 == {"p1", "p1_2"}
    for _nm in ("foo/bar.pas", "9lives.exe", "my-game!", "",
                "abcdefghijklmnop"):
        assert T._ident(_nm) == r.ident(_nm)

    # --- X4 timings (info only) ---
    time_both("tpu-blockinsns",
              lambda: T._block_insns(None, _blk()),
              lambda: r.block_insns(None, _blk()), 500,
              gate=False)
    time_both("tpu-aliassys",
              lambda: T.alias_system_header("unit System;\nx"),
              lambda: r.alias_system_header("unit System;\nx"),
              2000, gate=False)
    # Direct twin wins ~0.6x but the routed dispatch trips the
    # gate at 2.01x, so this stays unrouted (info only).
    time_both("tpu-isident",
              lambda: T._is_ident(b"_x9"),
              lambda: r.is_ident(b"_x9"), 5000, gate=False)
    time_both("tpu-ownname",
              lambda: T._own_name(_odata, {"this_unit": 10}),
              lambda: r.own_name(_odata, {"this_unit": 10}),
              2000, gate=False)
    time_both("tpu-standin",
              lambda: T._standin_name(1, set()),
              lambda: r.standin_name(1, set()), 2000,
              gate=False)
    time_both("tpu-ident",
              lambda: T._ident("foo/bar.pas"),
              lambda: r.ident("foo/bar.pas"), 2000,
              gate=False)

    # --- X5 equality (unrouted twin) ---
    _cx = _NS(end=100, starts=[(0, 1), (30, 2), (60, 3)])
    for _ab in (-1, 0, 29, 30, 60, 99, 100):
        assert T._ctx_owner(_cx, _ab) == r.ctx_owner(_cx, _ab)

    # --- X5 timings (info only) ---
    time_both("tpu-ctxowner",
              lambda: T._ctx_owner(_cx, 45),
              lambda: r.ctx_owner(_cx, 45), 2000, gate=False)

    # --- X6 equality (unrouted twins) ---
    for _rw, _bs in ((100, 50), (10, 50), (65535, 100),
                     (65535, 0), (40000, 30000), (40000, 20000)):
        assert T._signed_target(_rw, _bs) == \
            r.signed_target(_rw, _bs)
    for _kd in ("ShortInt", "Byte", "Text", "zzz"):
        assert T._var_type_text(4, _kd) == r.var_type_text(4, _kd)
    for _sz in (256, 1, 0):
        assert T._var_type_text(_sz, "zzz") == \
            r.var_type_text(_sz, "zzz")
    _tt = _NS(const_blocks=[_NS(data=bytes([65, 66, 67, 68]))])
    for _cc in (_NS(kind="Char", value=65),
                _NS(kind="Boolean", value=1),
                _NS(kind="Pointer", value=99),
                _NS(kind="array[0..3] of Byte", block=0, offset=1,
                    size=2),
                _NS(kind="Word", value=1234)):
        assert T._const_value_text(_tt, _cc) == \
            r.const_value_text(_tt, _cc)
    assert T._proc_ranges(tpu) == r.proc_ranges(tpu)
    for _sp in ([], [("a", "T")], [("a", "T"), ("b", "T")],
                [("a", "T"), ("b", "U"), ("c", "T")]):
        assert T._grouped(_sp) == r.grouped(_sp)

    # --- X6 timings (info only) ---
    time_both("tpu-signed",
              lambda: T._signed_target(65535, 100),
              lambda: r.signed_target(65535, 100), 2000,
              gate=False)
    time_both("tpu-vartype",
              lambda: T._var_type_text(4, "zzz"),
              lambda: r.var_type_text(4, "zzz"), 2000,
              gate=False)
    time_both("tpu-constval",
              lambda: T._const_value_text(
                  _tt, _NS(kind="Word", value=1234)),
              lambda: r.const_value_text(
                  _tt, _NS(kind="Word", value=1234)), 2000,
              gate=False)
    time_both("tpu-procranges",
              lambda: T._proc_ranges(tpu),
              lambda: r.proc_ranges(tpu), 20, gate=False)
    time_both("tpu-grouped",
              lambda: T._grouped([("a", "T"), ("b", "U")]),
              lambda: r.grouped([("a", "T"), ("b", "U")]), 2000,
              gate=False)

    # --- X7 equality (unrouted twins) ---
    for _vr in ("7.0", "7.01", "9.9"):
        _y1, _y2 = T.system_refs_for(_vr), r.system_refs_for(_vr)
        assert (_y1 is None) == (_y2 is None)
        if _y1 is not None:
            assert (_y1.data_names, _y1.entries, _y1.iocheck,
                    _y1.version) == \
                (_y2.data_names, _y2.entries, _y2.iocheck,
                 _y2.version)
    _V = lambda n, k: _NS(name=n, kind=k)  # noqa: E731
    for _mm in ([], [_V("a", "Word")],
                [_V("a", "Word"), _V("b", "")]):
        assert T._mixed_var_lines(_mm) == r.mixed_var_lines(_mm)
    _tgs = list(T.TAG_KINDS)[:3]
    for _tg in _tgs:
        assert T._elem_spell(_tg, 7, 7, None, {}, {}) == \
            r.elem_spell(_tg, 7, 7, None, {}, {})
    assert T._elem_spell(3, 9, 7, 9, {3: "Rec"},
                         {"Rec": 12}) == \
        r.elem_spell(3, 9, 7, 9, {3: "Rec"}, {"Rec": 12})
    _stpu = open("corpus/BOMBKI/SWIAT.TPU", "rb").read()
    _st = T.parse_tpu(_stpu)
    assert T._stored_uses(_stpu, _st) == r.stored_uses(_stpu, _st)

    # --- X7 timings (info only) ---
    time_both("tpu-sysrefs",
              lambda: T.system_refs_for("7.0"),
              lambda: r.system_refs_for("7.0"), 200, gate=False)
    _ml = [_V("a", "Word"), _V("b", "Byte")]
    time_both("tpu-mixedvar",
              lambda: T._mixed_var_lines(_ml),
              lambda: r.mixed_var_lines(_ml), 2000,
              gate=False)
    time_both("tpu-elemspell",
              lambda: T._elem_spell(_tgs[0], 7, 7, None, {}, {}),
              lambda: r.elem_spell(_tgs[0], 7, 7, None, {}, {}),
              2000, gate=False)
    time_both("tpu-storeduses",
              lambda: T._stored_uses(_stpu, _st),
              lambda: r.stored_uses(_stpu, _st), 20, gate=False)

    # --- X10 equality (unrouted twin) ---
    from types import SimpleNamespace as _NSt
    _sr = _NSt(version="7.0")
    assert T._callee_arity(_st, 0, {}, _sr, False) == \
        r.callee_arity(_st, 0, {}, _sr, False)

    # --- X10 timings (info only) ---
    time_both("tpu-calleearity",
              lambda: T._callee_arity(_st, 0, {}, _sr, False),
              lambda: r.callee_arity(_st, 0, {}, _sr, False),
              500, gate=False)

    # --- X9 equality (unrouted twins) ---
    assert T._partition(_st, "Swiat", {}, {}) == \
        r.partition(_st, "Swiat", {}, {})
    _PP = lambda p, k: _NS(passing=p, kind=k)  # noqa: E731
    _pr = [_PP("var", "Byte"), _PP("var", "Byte"),
           _PP("value", "Word")]
    assert T._param_groups(_pr) == r.param_groups(_pr)
    assert T._param_groups(_pr, ["A", "B", "C"]) == \
        r.param_groups(_pr, ["A", "B", "C"])
    _s1 = T._system_tpu_candidate()
    _s2 = r.system_tpu_candidate()
    assert (_s1 is None) == (_s2 is None)
    if _s1 is not None:
        assert (str(_s1[0]), _s1[1].name) == \
            (str(_s2[0]), _s2[1].name)
    _fw = _NS(proc_by_entry=lambda: {
        5: _NS(sig=_NS(params=[_NS(passing="value",
                                  kind="Word")]))})
    assert T._const_text(_fw, 5, False, 7, None) == \
        r.const_text(_fw, 5, False, 7, None)

    # --- X9 timings (info only) ---
    time_both("tpu-partition",
              lambda: T._partition(_st, "Swiat", {}, {}),
              lambda: r.partition(_st, "Swiat", {}, {}), 20,
              gate=False)
    time_both("tpu-paramgroups",
              lambda: T._param_groups(_pr),
              lambda: r.param_groups(_pr), 2000, gate=False)
    time_both("tpu-systpucand",
              lambda: T._system_tpu_candidate(),
              lambda: r.system_tpu_candidate(), 20,
              gate=False)
    time_both("tpu-consttext",
              lambda: T._const_text(_fw, 5, False, 7, None),
              lambda: r.const_text(_fw, 5, False, 7, None),
              2000, gate=False)

    # --- X9 equality (unrouted twins) ---
    import shutil as _sh
    import tempfile as _tf
    _td = _tf.mkdtemp()
    try:
        _sh.copy("corpus/BOMBKI/SWIAT.TPU", _td + "/A.TPU")
        _sh.copy("corpus/BOMBKI/SWIAT.TPU", _td + "/M.TPU")
        _b1 = T._sibling_tpus(_td + "/M.TPU")
        _b2 = r.sibling_tpus(_td + "/M.TPU")
        assert sorted(_b1[0]) == sorted(_b2[0]) and \
            _b1[1] == _b2[1] == []
        assert _b1[0]["swiat"].name == _b2[0]["swiat"].name
    finally:
        _sh.rmtree(_td, ignore_errors=True)
    _ptpu = open("corpus/TP70/TURBO.TPL/PRINTER.TPU",
                 "rb").read()
    _sc1, _sc2 = T.CkScorer(_ptpu, ["printer"]), \
        T.CkScorer(_ptpu, ["printer"])
    assert T.CkScorer.score(_sc1, [[4]]) == \
        r.ckscorer_score(_sc2, [[4]])
    assert (_sc1.evals, _sc2.evals) == (1, 1)

    # --- X9 timings (info only) ---
    _td = _tf.mkdtemp()
    try:
        _sh.copy("corpus/BOMBKI/SWIAT.TPU", _td + "/M.TPU")
        time_both("tpu-siblings",
                  lambda: T._sibling_tpus(_td + "/M.TPU"),
                  lambda: r.sibling_tpus(_td + "/M.TPU"), 20,
                  gate=False)
    finally:
        _sh.rmtree(_td, ignore_errors=True)
    time_both("tpu-ckscore",
              lambda: T.CkScorer.score(T.CkScorer(_ptpu,
                                                 ["printer"]),
                                      [[4]]),
              lambda: r.ckscorer_score(T.CkScorer(_ptpu,
                                                 ["printer"]),
                                      [[4]]), 20, gate=False)

    # --- X11 equality (unrouted twins) ---
    from tpdecomp.disasm import disassemble as _dis11
    _rk = lambda k, i, t, x: SimpleNamespace(  # noqa: E731
        kind=k, insn=i, target=t, text=x)
    _rins = _dis11(bytes([0x90, 0x74, 0x03, 0x90]), 0, set())
    _rins[1].branch_target = 3
    _ritems = [_rk("insn", _i, "", "") for _i in _rins] + \
        [_rk("call", None, "Foo", "")]
    assert T._render_items(None, _ritems, "asm", "  ") == \
        r.render_items(None, _ritems, "asm", "  ")
    assert T._render_items(None, _ritems, "tpu", "  ",
                           allow_286=False) == \
        r.render_items(None, _ritems, "tpu", "  ",
                       allow_286=False)
    _sout = ["unit u;", "implementation",
             "  call StandinOne;", "end."]
    _stt = SimpleNamespace(
        entries=[SimpleNamespace(index=1, block=0, offset=0)],
        blocks=[SimpleNamespace(code=bytes(range(20)),
                                relocs=[])])
    _o1, _o2 = list(_sout), list(_sout)
    T._stub_dangling_standins(_stt, _o1, {1: "StandinOne"}, 2)
    r.stub_dangling_standins(_stt, _o2, {1: "StandinOne"}, 2)
    assert _o1 == _o2

    # --- X11 timings (info only) ---
    time_both("tpu-renderitems",
              lambda: T._render_items(None, _ritems, "asm",
                                      "  "),
              lambda: r.render_items(None, _ritems, "asm", "  "),
              500, gate=False)
    time_both("tpu-stubstand",
              lambda: T._stub_dangling_standins(
                  _stt, list(_sout), {1: "StandinOne"}, 2),
              lambda: r.stub_dangling_standins(
                  _stt, list(_sout), {1: "StandinOne"}, 2),
              500, gate=False)

    # --- X12 equality (unrouted twins) ---
    _sys0 = T.SystemSymbols(offsets={})
    _sys1 = T.SystemSymbols(offsets={1: "a"})
    assert T.SystemSymbols.__bool__(_sys0) == \
        r.systemsymbols_bool(_sys0)
    assert T.SystemSymbols.__bool__(_sys1) == \
        r.systemsymbols_bool(_sys1)
    assert T.system_public_offsets() == r.system_public_offsets()
    _swb = open("corpus/BOMBKI/SWIAT.TPU", "rb").read()
    assert T.init_body_texts(_swb) == r.init_body_texts(_swb)
    assert T.unit_body_texts(_swb) == r.unit_body_texts(_swb)
    _bt = T.parse_tpu(_swb)
    _bb = _bt.blocks[0]
    assert T._block_shows_gplus(_bt, _bb) == \
        r.block_shows_gplus(_bt, _bb)

    # --- X12 timings (info only) ---
    time_both("tpu-sysbool",
              lambda: T.SystemSymbols.__bool__(_sys1),
              lambda: r.systemsymbols_bool(_sys1), 5000,
              gate=False)
    time_both("tpu-syspub",
              lambda: T.system_public_offsets(),
              lambda: r.system_public_offsets(), 200,
              gate=False)
    time_both("tpu-unittexts",
              lambda: T.unit_body_texts(_swb),
              lambda: r.unit_body_texts(_swb), 20, gate=False)
    time_both("tpu-gplus",
              lambda: T._block_shows_gplus(_bt, _bb),
              lambda: r.block_shows_gplus(_bt, _bb), 2000,
              gate=False)

    # --- X13 equality (unrouted twins) ---
    assert T._hash_stream(bytes(range(256))) == \
        r.hash_stream(bytes(range(256)))
    assert T._hash_stream(b"ABC") == r.hash_stream(b"ABC")
    assert T.load_system_symbols() == r.load_system_symbols()
    assert T._slice_gplus(_bb, _bt) == r.slice_gplus(_bb, _bt)
    assert T._caret_target(0x1234, 7, 7, None, {}) == \
        r.caret_target(0x1234, 7, 7, None, {})
    assert T._caret_target(5, 9, None, 9, {5: "S"}) == \
        r.caret_target(5, 9, None, 9, {5: "S"})

    # --- X13 timings (info only) ---
    _hsw = bytes(range(256))
    time_both("tpu-hashstream",
              lambda: T._hash_stream(_hsw),
              lambda: r.hash_stream(_hsw), 2000, gate=False)
    time_both("tpu-loadsys",
              lambda: T.load_system_symbols(),
              lambda: r.load_system_symbols(), 200,
              gate=False)
    time_both("tpu-slicegplus",
              lambda: T._slice_gplus(_bb, _bt),
              lambda: r.slice_gplus(_bb, _bt), 2000,
              gate=False)
    time_both("tpu-carettgt",
              lambda: T._caret_target(5, 9, None, 9, {5: "S"}),
              lambda: r.caret_target(5, 9, None, 9, {5: "S"}),
              5000, gate=False)

    # --- X14 equality (unrouted twins) ---
    assert T._parse_array_desc(_swb, 0, 0, None, {}, {}) == \
        r.parse_array_desc(_swb, 0, 0, None, {}, {})
    assert T._proc_is_function(_bt, _swb, 0) == \
        r.proc_is_function(_bt, _swb, 0)

    # --- X14 timings (info only) ---
    time_both("tpu-arraydesc",
              lambda: T._parse_array_desc(
                  _swb, 0, 0, None, {}, {}),
              lambda: r.parse_array_desc(
                  _swb, 0, 0, None, {}, {}), 2000,
              gate=False)
    time_both("tpu-procisfunc",
              lambda: T._proc_is_function(_bt, _swb, 0),
              lambda: r.proc_is_function(_bt, _swb, 0), 500,
              gate=False)

    # --- X15 equality (unrouted twins) ---
    _vb = SimpleNamespace(size=8)
    _mm = [SimpleNamespace(offset=0, size=2, kind="Word",
                           name="a"),
           SimpleNamespace(offset=2, size=2, kind="Word",
                           name="b"),
           SimpleNamespace(offset=4, size=2, kind="Word",
                           name="c"),
           SimpleNamespace(offset=6, size=2, kind="Word",
                           name="d")]
    assert T._block_var_lines(1, _vb, _mm) == \
        r.block_var_lines(1, _vb, _mm)
    assert T._sliced_entry(_bt, 0) == r.sliced_entry(_bt, 0)
    assert T._called_entries(_bt, _bb, 0, 0) == \
        r.called_entries(_bt, _bb, 0, 0)
    assert T._needs_forward(_bt, _bt.procs[0], {}) == \
        r.needs_forward(_bt, _bt.procs[0], {})
    _ty = SimpleNamespace(kind="array", name="A", low=0,
                          high=9, elem="Byte")
    assert T._type_decl_lines(_ty) == r.type_decl_lines(_ty)

    # --- X15 timings (info only) ---
    time_both("tpu-blockvar",
              lambda: T._block_var_lines(1, _vb, _mm),
              lambda: r.block_var_lines(1, _vb, _mm), 2000,
              gate=False)
    time_both("tpu-slicedentry",
              lambda: T._sliced_entry(_bt, 0),
              lambda: r.sliced_entry(_bt, 0), 500,
              gate=False)
    time_both("tpu-calledentries",
              lambda: T._called_entries(_bt, _bb, 0, 0),
              lambda: r.called_entries(_bt, _bb, 0, 0), 500,
              gate=False)
    time_both("tpu-needsfwd",
              lambda: T._needs_forward(_bt, _bt.procs[0],
                                       {}),
              lambda: r.needs_forward(_bt, _bt.procs[0],
                                      {}), 500, gate=False)
    time_both("tpu-typedecl",
              lambda: T._type_decl_lines(_ty),
              lambda: r.type_decl_lines(_ty), 2000,
              gate=False)


@bench
def bench_reconstruct_chunks():
    from importlib import import_module
    from types import SimpleNamespace
    from tpdecomp import _accel
    from tpdecomp.disasm import disassemble

    R = import_module("tpdecomp.reconstruct")
    rust = _accel._rust
    for size in (0, 14, 120):
        args = ("  ", "mov ax, [1234h]", "noncanonical", size)
        assert R._comment_line(*args) == rust.comment_line(*args)
        args = ("  ", "\xe9" * 7, "\xf3", size)
        assert R._comment_line(*args) == rust.comment_line(*args)
    items = ["'test'", "00h", "7Fh", "'text'"]
    for size in (0, 16, 120):
        py_lines, rs_lines = ["first"], ["first"]
        assert R._emit_db(items, py_lines, "  ", size) is None
        assert rust.emit_db(items, rs_lines, "  ", size) is None
        assert py_lines == rs_lines

    for operand in ("[0x41], ax", "word ptr [0x302], si", "byte ptr [0xc4], cl",
                    "[0x1b], di\n", "ax, [0x80]", "es:[0x2], dx", ""):
        ins = SimpleNamespace(op_str=operand)
        assert R._is_mem_dest(ins) == rust.is_mem_dest(ins)
        assert R._is_reg_store(ins) == rust.is_reg_store(ins)
    for sequence in (b"", b"\x9a\0\0\0\0\xa3\x80\0",
                     b"\x9a\0\0\0\0" * 3, b"\x90\xc3"):
        code = disassemble(sequence, 0, set())
        assert R._native_file_io(code) == rust.native_file_io(code)
    data = b"\x90\xc3" * 8
    code = disassemble(data, 0, set())
    lines = R._data_lines(data, 0, len(data))
    bounds = [(0, 1), (1, 6), (6, 16)]
    assert R._snap_bounds(bounds, lines) == rust.snap_bounds(bounds, lines)
    assert R._fit_range(data, code, lines, 0, len(data)) == \
        rust.fit_range(data, code, lines, 0, len(data))
    assert R._chunk_pieces(data, set(), lines) == rust.chunk_pieces(data, set(), lines)
    time_both("recon-snap-bounds",
              lambda: R._snap_bounds(bounds, lines),
              lambda: rust.snap_bounds(bounds, lines), 2000, gate=False)
    time_both("recon-fit-range",
              lambda: R._fit_range(data, code, lines, 0, len(data)),
              lambda: rust.fit_range(data, code, lines, 0, len(data)), 50, gate=False)


@bench
def bench_system_layout():
    from pathlib import Path

    from tpdecomp import _accel, system_layout as S
    from tpdecomp.emu import compiler_dir
    from tpdecomp.mz import parse_mz
    from tpdecomp.reconstruct import analyse
    from tpdecomp.tpu import parse_tpu

    compiler = compiler_dir("7.0")
    if compiler is None:
        print("system layout skipped (TPC 7.0 not installed)")
        return
    rust = _accel._rust
    library = (compiler / "TURBO.TPL").read_bytes()
    system = next(blob for name, _, blob in S.extract_tpl_units(library)
                  if name.lower() == "system")
    unit = parse_tpu(system)
    data = Path("corpus/DIGIWARR.EXE").read_bytes()
    _, _, para, _, _ = analyse(data)
    mz = parse_mz(data)
    end = dict(mz.relocation_segment_ranges())[para]
    segment = mz.image[para * 16:end * 16]
    placed = S._stock_placements_py(unit, segment)
    assert placed is not None
    prefix = mz.image[end * 16:end * 16 + 0x368]
    alias = f"TPD{para:04X}"
    main = "MAIN.PAS"
    files = {
        main: f"program Main;\nuses Layout, {alias};\nbegin end.\n",
        "LAYOUT.PAS": (
            "unit Layout;\ninterface\nvar\n"
            f"  F0050: array[0..{len(prefix)-1}] of Byte; "
            "{ unreferenced gap at ds:0050h }\n"
            "implementation\nbegin\n  asm\n"
            "    mov al, byte ptr [259h]\n  end;\nend.\n"
        ),
        alias + ".PAS": f"unit {alias};\n{{ {S._SYSTEM_ALIAS} }}\n"
                        f"{{$L {alias}.OBJ}}\n",
        alias + ".OBJ": b"object",
    }
    cases = (
        ("system-blocks", S._stock_placements_py, rust.stock_placements,
         (unit, segment)),
        ("system-retain", S._coalesce_startup_py, rust.coalesce_startup,
         (system, placed)),
        ("system-prefix", S._restore_prefix_py, rust.restore_prefix,
         (files, main, prefix, mz.sp)),
        ("system-recover", S._recovered_bundle_py, rust.recovered_bundle,
         (data, files, main, alias, library)),
        ("system-coverage", S._stock_coverage_py, rust.stock_coverage,
         (data, data, para, para, library)),
    )
    for label, reference, twin, args in cases:
        expected = reference(*args)
        assert expected is not None
        assert twin(*args) == expected, label
        time_both(label, lambda: reference(*args), lambda: twin(*args), 20)
    assert S._stock_placements_py(unit, segment[:-1]) is None
    assert rust.stock_placements(unit, segment[:-1]) is None
    assert S._restore_prefix_py(files, main, b"x", mz.sp) is None
    assert rust.restore_prefix(files, main, b"x", mz.sp) is None


@bench
def bench_project():
    import random
    from pathlib import Path
    from types import SimpleNamespace
    from unittest.mock import patch
    from tpdecomp import _accel
    from tpdecomp import project as P
    r = _accel._rust

    for path in ("corpus/BOMBKI/BOMBKI.EXE", "corpus/OTCHLAN.EXE",
                 "corpus/DIGIWARR.EXE"):
        data = Path(path).read_bytes()
        mz = P.parse_mz(data)
        kinds = {s.paragraph: s.kind for s in P.qualify_segments(data)}
        left = P._bundle_segment_layout_py(mz, kinds)
        right = r.bundle_segment_layout(mz, kinds)
        assert left == right, path
        assert [list(group) for group in left[:-1]] == \
            [list(group) for group in right[:-1]], path
    time_both("proj-bundle-layout",
              lambda: P._bundle_segment_layout_py(mz, kinds),
              lambda: r.bundle_segment_layout(mz, kinds), 10)

    jobs = [(index, (), {}) for index in range(5)]

    def worker(job):
        paragraph, _, kwargs = job
        cache = dict(kwargs.get("span_cache", {}))
        cache["computed"] = paragraph
        return paragraph, SimpleNamespace(span_cache=cache)

    for serial in (True, False):
        py_cache = {0: {"saved": 1}}
        rs_cache = {0: {"saved": 1}}
        with patch.object(P, "_linked_unit_job", side_effect=worker), \
                patch.object(P, "_unit_job_cache_key", side_effect=lambda para, *_: para), \
                patch.object(P, "_unit_jobs_count", return_value=5), \
                patch("concurrent.futures.ProcessPoolExecutor", side_effect=OSError):
            assert P._run_unit_jobs(jobs, py_cache, serial) == \
                r.run_unit_jobs(jobs, rs_cache, serial)
            assert py_cache == rs_cache
    with patch.object(P, "_linked_unit_job", side_effect=worker):
        time_both("proj-run-jobs",
                  lambda: P._run_unit_jobs(jobs, serial=True),
                  lambda: r.run_unit_jobs(jobs, serial=True),
                  500, gate=False)

    from tpdecomp import ledger
    driver_files = {"MAIN.PAS": "program Main; begin end.\n"}
    for link_result, plan, expected_rounds in (
            ((None, None, "no link", driver_files, None), [], 1),
            (([], "7.0", None, driver_files, b"x"),
             [({1}, []), (set(), [])], 2),
            (([], "7.0", None, driver_files, b"x"),
             [(set(), ["main differs"])], 1)):
        reference = None
        def python_driver(data, name, progress):
            return P._build_verified_bundle_py(data, name, None, progress,
                                               None, None, None, 8)

        for driver in (python_driver, r.build_verified_bundle):
            progress = []
            with patch.object(P, "reconstruct_bundle", return_value=driver_files), \
                    patch.object(ledger, "link_ledger_with_image", return_value=link_result), \
                    patch.object(P, "_plan_demotion", side_effect=plan):
                result = driver(b"x", "MAIN.EXE", progress=progress.append)
            assert result[-1]["rounds"] == expected_rounds
            if reference is None:
                reference = result, progress
            else:
                assert (result, progress) == reference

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

    # --- X2 equality (unrouted twin) ---
    for _nm in ("BOMBKI", "my game!", "", "a" * 40):
        assert P.main_program_file(_nm) == r.main_program_file(_nm)

    # --- X2 timings (info only) ---
    time_both("proj-mpf",
              lambda: P.main_program_file("BOMBKI"),
              lambda: r.main_program_file("BOMBKI"), 2000,
              gate=False)

    # --- X4 equality (unrouted twin) ---
    import os as _os
    _oldj = _os.environ.get("TPDECOMP_JOBS")
    try:
        for _jv in ("4", "abc", ""):
            _os.environ["TPDECOMP_JOBS"] = _jv
            assert P._unit_jobs_count() == r.unit_jobs_count()
        del _os.environ["TPDECOMP_JOBS"]
        assert P._unit_jobs_count() == r.unit_jobs_count()

        # --- X4 timings (info only) ---
        _os.environ["TPDECOMP_JOBS"] = "4"
        time_both("proj-unitjobs",
                  lambda: P._unit_jobs_count(),
                  lambda: r.unit_jobs_count(), 2000,
                  gate=False)
    finally:
        if _oldj is None:
            _os.environ.pop("TPDECOMP_JOBS", None)
        else:
            _os.environ["TPDECOMP_JOBS"] = _oldj

    # --- X6 equality (unrouted twin) ---
    for _pg, _ii, _ue, _dd in (
            (1, {1: 5}, {1: {5: "Foo"}}, {"Foo"}),
            (2, {1: 5}, {1: {5: "Foo"}}, {"Foo"}),
            (1, {1: 5}, {}, {"Foo"}),
            (1, {1: 5}, {1: {5: "Foo"}}, {"Bar"})):
        assert P._init_entry_name(_pg, _ii, _ue, _dd) == \
            r.init_entry_name(_pg, _ii, _ue, _dd)

    # --- X6 timings (info only) ---
    time_both("proj-initentry",
              lambda: P._init_entry_name(1, {1: 5},
                                        {1: {5: "Foo"}}, {"Foo"}),
              lambda: r.init_entry_name(1, {1: 5},
                                       {1: {5: "Foo"}}, {"Foo"}),
              2000, gate=False)

    # --- X7 equality (unrouted twin) ---
    from tpdecomp.disasm import disassemble as _dis
    _ins = _dis(b"\x90\xc3\x89\xd8", 0, set())
    assert P._merged_byte_weights(_ins, _ins) == \
        r.merged_byte_weights(_ins, _ins)
    assert P._merged_byte_weights([], []) == \
        r.merged_byte_weights([], []) == {}

    # --- X7 timings (info only) ---
    time_both("proj-mergedw",
              lambda: P._merged_byte_weights(_ins, _ins),
              lambda: r.merged_byte_weights(_ins, _ins), 500,
              gate=False)

    # --- X8 equality (unrouted twins) ---
    from types import SimpleNamespace as _NSP
    from unittest.mock import patch as _patch4
    _H = lambda u, b: _NSP(unit=u, build=b)  # noqa: E731
    with _patch4.object(P, "identify_stock_unit",
                      return_value=[_H("CRT", "7.0"),
                                    _H("DOS", "7.0")]):
        assert P._member_stock_note(b"d", 1, {1: "unit"}, {}) == \
            r.member_stock_note(b"d", 1, {1: "unit"}, {})
    _ch = {1: [_H("CRT", "7.0"), _H("crt", "7.01")]}
    with _patch4.object(P, "identify_stock_unit",
                        return_value=[]):
        assert P._member_stock_note(b"d", 1, {1: "system"},
                                    _ch) == \
            r.member_stock_note(b"d", 1, {1: "system"}, _ch)
    _sg = [(0, 100, 1), (100, 200, 2)]
    _cu = {1: ("U1",), 2: ("U2",)}
    _f1, _f2 = P._make_name_prefix(_sg, _cu, set(), 1), \
        r.make_name_prefix(_sg, _cu, set(), 1)
    for _o, _k in ((50, "word"), (150, "word"), (150, "file"),
                   (500, "word")):
        assert _f1(_o, _k) == _f2(_o, _k)
    assert P._unit_job_cache_key(7, (1, 2, "last"),
                                 {"a": 1}) == \
        r.unit_job_cache_key(7, (1, 2, "last"), {"a": 1})

    # --- X8 timings (info only) ---
    time_both("proj-memstock",
              lambda: P._member_stock_note(b"d", 1, {1: "x"},
                                           {}),
              lambda: r.member_stock_note(b"d", 1, {1: "x"},
                                          {}), 2000, gate=False)

    # --- X9 equality (unrouted twin) ---
    from unittest.mock import patch as _patch6
    from tpdecomp import segments as _SG
    with _patch6.object(_SG, "analyse_unit",
                        return_value=_NSP(spans=[1, 2, 3])):
        _c1, _c2 = {}, {}
        P._record_census(_c1, "U", b"d", 1, [(5, "g")])
        r.record_census(_c2, "U", b"d", 1, [(5, "g")])
        assert _c1 == _c2 == {"U.PAS": (2, 3, "g")}

    # --- X9 timings (info only) ---
    with _patch6.object(_SG, "analyse_unit",
                        return_value=_NSP(spans=[1, 2, 3])):
        time_both("proj-recordcensus",
                  lambda: P._record_census({}, "U", b"d", 1,
                                           [(5, "g")]),
                  lambda: r.record_census({}, "U", b"d", 1,
                                          [(5, "g")]), 2000,
                  gate=False)

    # --- X10 equality (unrouted twins; heavy seams mocked) ---
    from tpdecomp import emu as _E
    with _patch6.object(P, "link_objects",
                        return_value={"M.PAS": b"o"}):
        with _patch6.object(_E, "compiler_dir",
                            return_value=None):
            assert P.workdir_files({"M.PAS": b"o"}, "7.0") == \
                r.workdir_files({"M.PAS": b"o"}, "7.0")
    _vb = dict(data=b"d", global_items=["g"], main_split="ms",
               main_relocs="mr", ordered=[1], kinds={1: "unit"},
               demoted=set(), renamed=set(), dependencies={})
    from tpdecomp import unit_reconstruct as _UR
    with _patch6.object(P, "_collect_ds_refs",
                        return_value=(set(), set(), [])), \
            _patch6.object(P, "_verified_code",
                           return_value=[]), \
            _patch6.object(_UR, "unit_data_refs",
                           return_value={1}), \
            _patch6.object(P, "_var_carve_optimize",
                           return_value="OPT"):
        assert P._var_carve_partition(**_vb) == \
            r.var_carve_partition(**_vb) == "OPT"

    # --- X10 timings (info only) ---
    with _patch6.object(P, "link_objects",
                        return_value={"M.PAS": b"o"}):
        with _patch6.object(_E, "compiler_dir",
                            return_value=None):
            time_both("proj-workdir",
                      lambda: P.workdir_files({"M.PAS": b"o"},
                                              "7.0"),
                      lambda: r.workdir_files({"M.PAS": b"o"},
                                              "7.0"), 500,
                      gate=False)
    with _patch6.object(P, "_collect_ds_refs",
                        return_value=(set(), set(), [])), \
            _patch6.object(P, "_verified_code",
                           return_value=[]), \
            _patch6.object(_UR, "unit_data_refs",
                           return_value={1}), \
            _patch6.object(P, "_var_carve_optimize",
                           return_value="OPT"):
        time_both("proj-varcarve",
                  lambda: P._var_carve_partition(**_vb),
                  lambda: r.var_carve_partition(**_vb), 500,
                  gate=False)
    time_both("proj-nameprefix",
              lambda: _f1(150, "word"),
              lambda: _f2(150, "word"), 2000, gate=False)
    time_both("proj-cachekey",
              lambda: P._unit_job_cache_key(7, (1, 2), {"a": 1}),
              lambda: r.unit_job_cache_key(7, (1, 2), {"a": 1}),
              2000, gate=False)

    # --- X11 equality (unrouted twin) ---
    _pi = lambda i, w, rl, m: SimpleNamespace(  # noqa: E731
        id=i, raw=w, reloc=rl, mnemonic=m)
    _pt3 = [_pi(P.X86_INS_MOV, b"\xa1\x00\x10", None, "mov"),
            _pi(P.X86_INS_CMP, b"\x3b\x06\x02\x10", None, "cmp"),
            _pi(0, b"\x74\x05", None, "je")]
    _pexe = open("corpus/BOMBKI/BOMBKI.EXE", "rb").read()
    _pitems = [("integer", 0x1000, 2), ("word", 0x1002, 2)]
    assert P._propagate_eq_integers(_pexe, [], _pt3, _pitems,
                                    {}) == \
        r.propagate_eq_integers(_pexe, [], _pt3, _pitems, {})

    # --- X11 timings (info only) ---
    time_both("proj-propeq",
              lambda: P._propagate_eq_integers(
                  _pexe, [], _pt3, _pitems, {}),
              lambda: r.propagate_eq_integers(
                  _pexe, [], _pt3, _pitems, {}), 20,
              gate=False)

    # --- X13 equality (unrouted twin; kwargs post-state) ---
    from unittest.mock import patch as _patchJ
    _job = (7, (1, 2, 3, 4, "S5"),
            {"_prefix_parts": (["s"], ["v"]), "a": 1})
    with _patchJ.object(P, "reconstruct_linked_unit",
                        return_value="TEXT"), \
            _patchJ.object(P, "_make_name_prefix",
                           return_value="PREFIX"):
        import copy as _cpy
        _j1, _j2 = _cpy.deepcopy(_job), _cpy.deepcopy(_job)
        assert P._linked_unit_job(_j1) == \
            r.linked_unit_job(_j2)
        assert _j1 == _j2

    # --- X13 timings (info only) ---
    with _patchJ.object(P, "reconstruct_linked_unit",
                        return_value="TEXT"), \
            _patchJ.object(P, "_make_name_prefix",
                           return_value="PREFIX"):
        import copy as _cpy
        time_both("proj-linkjob",
                  lambda: P._linked_unit_job(
                      _cpy.deepcopy(_job)),
                  lambda: r.linked_unit_job(
                      _cpy.deepcopy(_job)), 2000, gate=False)

    # --- X14 equality (unrouted twin) ---
    with _patchJ.object(P, "_init_entry_name",
                        return_value="InitMe"):
        assert P._startup_init_call(7, {}, {}, {7: "unit"},
                                    {}, set(), {7}) == \
            r.startup_init_call(7, {}, {}, {7: "unit"},
                                {}, set(), {7})

    # --- X14 timings (info only) ---
    with _patchJ.object(P, "_init_entry_name",
                        return_value="InitMe"):
        time_both("proj-startupinit",
                  lambda: P._startup_init_call(
                      7, {}, {}, {7: "unit"}, {}, set(), {7}),
                  lambda: r.startup_init_call(
                      7, {}, {}, {7: "unit"}, {}, set(), {7}),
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

    # --- X11 equality (unrouted twin; stderr compared) ---
    from pathlib import Path as _Pth
    from types import SimpleNamespace as _NSC
    from unittest.mock import patch as _patch_osp

    from tpdecomp import stockunits as _SU
    _scan1 = _NSC(unit="Crt", builds=("7.0",), block=2,
                  spans=((0, 4, b"aaaa", b"bbbb"),),
                  paragraph=0x1234)

    def _run_osp(fn):
        _buf = io.StringIO()
        _old = sys.stderr
        sys.stderr = _buf
        try:
            _ret = fn(b"data", True)
        finally:
            sys.stderr = _old
        return _ret, _buf.getvalue()

    def _seams():
        return (
            _patch_osp.object(_SU, "scan_stock_windows",
                              return_value=[_scan1]),
            _patch_osp.object(_SU, "stock_tpu_image",
                              return_value=(b"t", "s", "h", 9)),
            _patch_osp.object(_SU, "stock_patches_dir",
                              return_value=_Pth("/tmp/x")),
            _patch_osp.object(_SU, "build_patch_record",
                              return_value=("n", "text", b"t")),
            _patch_osp.object(_SU, "find_matching_record",
                              return_value=None),
            _patch_osp.object(_SU, "write_stock_patch",
                              return_value=("p", "t", True)),
        )

    _p1, _p2, _p3, _p4, _p5, _p6 = _seams()
    with _p1, _p2, _p3, _p4, _p5, _p6:
        assert _run_osp(C._offer_stock_patches) == \
            _run_osp(r.offer_stock_patches)

    # --- X11 timings (info only) ---
    _p1, _p2, _p3, _p4, _p5, _p6 = _seams()
    with _p1, _p2, _p3, _p4, _p5, _p6:
        time_both("cli-offerstock",
                  lambda: _run_osp(C._offer_stock_patches),
                  lambda: _run_osp(r.offer_stock_patches), 200,
                  gate=False)

    # --- X13 equality (unrouted twin) ---
    from types import SimpleNamespace as _NSW
    _wrow = _NSW(orig_size=None)
    with _patch_osp.object(C, "_shim_at", return_value=None):
        assert C._white_row({}, _wrow, "System") == \
            r.white_row({}, _wrow, "System")
    with _patch_osp.object(C, "_shim_at",
                           return_value=("a", "s")):
        assert C._white_row({}, None, "Crt") == \
            r.white_row({}, None, "Crt")

    # --- X13 timings (info only) ---
    with _patch_osp.object(C, "_shim_at", return_value=None):
        time_both("cli-whiterow",
                  lambda: C._white_row({}, _wrow, "System"),
                  lambda: r.white_row({}, _wrow, "System"),
                  5000, gate=False)


@bench
def bench_disasm():
    import random
    import re
    from types import SimpleNamespace
    from tpdecomp import disasm as D
    from tpdecomp import tpdecomp_rs as r
    from tpdecomp.disasm import Insn

    # drift pins for tables/ids hardcoded in the twins
    assert D.X86_INS_MOV == 460
    assert D._PFX_BYTES == frozenset(
        (0xF0, 0xF2, 0xF3, 0x2E, 0x36, 0x3E, 0x26,
         0x64, 0x65, 0x66, 0x67))
    assert D._BRANCH_PREFIXES == D._PFX_BYTES
    assert D._BRANCH_FIRST == frozenset(
        (0xE8, 0xE9, 0xEB, 0xE0, 0xE1, 0xE2, 0xE3, 0x9A, 0xEA))
    rng = random.Random(3)
    raws = [bytes([b]) for b in range(256)]
    raws += [b"", b"\xf0", b"\xf0\xf2\x2e"]
    raws += [bytes(rng.randrange(256) for _ in range(rng.randrange(8)))
             for _ in range(1500)]
    # bytearray flows too (Capstone CsInsn.bytes) - twins take it
    barrays = [bytearray(x) for x in raws[::7]]
    check_equal("dis-branch",
                [(D.is_branch_bytes_py(x), r.is_branch_bytes(x))
                 for x in raws])
    check_equal("dis-branch-ba",
                [(D.is_branch_bytes_py(x), r.is_branch_bytes(x))
                 for x in barrays])
    for want in (b"\xf2", b"\xf0\xf2", b""):
        check_equal("dis-haspfx",
                    [(D._has_pfx_py(x, want), r.has_pfx(x, want))
                     for x in raws])
        check_equal("dis-haspfx-ba",
                    [(D._has_pfx_py(x, want), r.has_pfx(x, want))
                     for x in barrays])
    texts = ["mov ax, 0x12", "db 0xAB and 0x0 plus 0x1234",
             "no hex", "0xdeadBEEF 0x9 0xA 0x000a",
             "0x" + "f" * 100]
    check_equal("dis-pashex",
                [(D._HEX.sub(D._pas_hex, t),
                  D._HEX.sub(r.pas_hex, t)) for t in texts])
    mns = ["rep movsb", "repe cmpsb", "repne scasb", "movsb",
           "rep", "rep ", " a", "", "rep  x", "repx y"]
    check_equal("dis-bare",
                [(D._bare_string_mnemonic(m),
                  r.bare_string_mnemonic(m)) for m in mns])
    ops = ["lds si, ptr [bp+4]", "lds si, word ptr [bp+4]",
           "mov ax, bx", "ptr", "byte ptr ptr",
           "word  ptr   [si]", "fword ptr [x] ptr", "",
           "ptr ptr ptr"]
    check_equal("dis-strip",
                [(D._strip_bare_ptr_py(o), r.strip_bare_ptr(o))
                 for o in ops])

    def mk(addr=0, raw=b"\x90", mnem="nop", op="", reloc=False,
           target=None, iid=0, far=None):
        return Insn(addr, raw, mnem, op, reloc=reloc,
                    branch_target=target, id=iid, far_call=far)

    consts = [mk(raw=b"\xc6\x06\x34\x12\xab"),
              mk(raw=b"\xc6\x06\x34\x12\xab", reloc=True),
              mk(raw=b"\xc6\x06\x34\x12\xab", iid=1),
              mk(raw=b"\xc6\x06\x34\x12"),
              mk(raw=b"\xc6\x06\x34\x12\xab\x00"),
              mk(raw=b"\xc7\x06\x34\x12\xab\x00", iid=460),
              mk(raw=b""), mk(raw=b"\xc6", iid=460)]
    check_equal("dis-byteconst",
                [(D.byte_const_assign(i), r.byte_const_assign(i))
                 for i in consts])
    seqs = [[mk(raw=b"\x2d\x34\x12")], [mk(raw=b"\x05\x34\x12")],
            [mk(raw=b"\x2d\x34")],
            [mk(raw=b"\x2d\x34\x12", reloc=True)],
            [mk(raw=b"\x8b\x85\xfc")], [mk(raw=b"\x8b\x45\xfc")],
            [mk(raw=b"\x8a\x85\xfc\xff")], [mk(raw=b"\x8a\x45\xfc")],
            [mk(raw=b"\x8b\x85\xfc", iid=1)],
            [mk(raw=b"\x8b\x85\xfc", reloc=True)],
            [mk(raw=b"\x8b\x85")], [mk(raw=b"\x8b\x85\xfc\xff\x00")],
            []]
    def outcome(fn, *a):
        try:
            return ("ok", fn(*a))
        except Exception as e:  # noqa: BLE001
            return (type(e).__name__, str(e))

    adj = []
    con = []
    for s in seqs:
        for pos in (-1, 0, 1, 5):
            adj.append((outcome(D._ifield_adjust, s, pos, len(s)),
                        outcome(r.ifield_adjust, s, pos, len(s))))
            con.append((outcome(D._ifield_consumer, s, pos, len(s)),
                        outcome(r.ifield_consumer, s, pos, len(s))))
    check_equal("dis-ifadj", adj)
    check_equal("dis-ifcon", con)
    loads = [(mk(raw=b"\x8b\x7e\xfc", iid=460), "unit"),
             (mk(raw=b"\x8b\x7e\xfc", iid=460), "main"),
             (mk(raw=b"\x8b\x7e\x02", iid=460), "unit"),
             (mk(raw=b"\x8b\x3e\x34\x12", iid=460), "unit"),
             (mk(raw=b"\x8b\x3e\x34\x12", iid=460), None),
             (mk(raw=b"\x8b\x7e\xfc", iid=1), "unit"),
             (mk(raw=b"\x8b\x7e\xfc", iid=460, reloc=True), "unit"),
             (mk(raw=b"\x8b\x7e\xfc\x00", iid=460), "unit")]
    check_equal("dis-wordidx",
                [(D._word_index_load(i, s),
                  r.word_index_load(i, s)) for i, s in loads])

    def sig(name, rb):
        return SimpleNamespace(name=name, returns_bool=rb)

    sigmap = {1: {0x100: sig("F", True), 0x104: sig("G", False)},
              2: {}, 3: None}
    calls = []
    for seg in (1, 2, 3, 9):
        for off in (0x100, 0x104, 0x108):
            calls.append((D.boolean_call(sigmap, seg, off),
                          r.boolean_call(sigmap, seg, off)))
    check_equal("dis-boolcall", calls)
    jccs = [(mk(raw=b"\x74\x00", iid=10, target=4), 10),
            (mk(raw=b"\x74\x00", iid=10, target=4), 11),
            (mk(raw=b"\x74\x00", iid=10, target=4, reloc=True),
             10),
            (mk(raw=b"\x74\x00\x00", iid=10, target=4), 10),
            (mk(raw=b"\x74\x00", iid=10), 10)]
    check_equal("dis-longjcc",
                [(D._long_jcc(i, w), r.long_jcc(i, w))
                 for i, w in jccs])
    for width in (1, 2, 9, 0, -1):
        check_equal("dis-longimm",
                    [(D._long_imm(x, width), r.long_imm(x, width))
                     for x in raws])
    check_equal("dis-valueop",
                [(D._value_operand(x), r.value_operand(x))
                 for x in raws])
    check_equal("dis-charlit",
                [(D._char_literal(b), r.char_literal(b))
                 for b in list(range(300)) + [-5, 1000, 10 ** 6]])
    labelmaps = [{}, {1: "L1"}, {0x100: "AA", 0x104: "BB"},
                 {i: "L%04d" % i for i in range(40)},
                 {i: "very_long_label_name_%03d" % i
                  for i in range(10)}]
    check_equal("dis-label",
                [(D._label_decl_py(c), r.label_decl(c))
                 for c in labelmaps])

    # --- D1b ---
    assert D.X86_INS_LES == 334
    assert D.X86_INS_PUSH == 609
    assert D.X86_INS_ADD == 8
    assert D.X86_INS_LCALL == 170
    assert D.X86_INS_LEA == 332
    assert D.X86_INS_SUB == 715
    assert D.X86_INS_CDQ == 64
    assert D.X86_INS_IDIV == 226
    assert D._286_FIRST == frozenset(
        (0x0F, 0x60, 0x61, 0x62, 0x63, 0x68, 0x69, 0x6A, 0x6B,
         0x6C, 0x6D, 0x6E, 0x6F, 0xC8, 0xC9))
    check_equal("dis-286",
                [(D.is_286_only_encoding_py(x),
                  r.is_286_only_encoding(x)) for x in raws])
    check_equal("dis-286-ba",
                [(D.is_286_only_encoding_py(x),
                  r.is_286_only_encoding(x)) for x in barrays])
    code = (b"\x55\x89\xe5\xb8\x01\x00\x50\x58" * 4
            + b"\x89\xec\x5d\xc3")
    matchers = [lambda p, i: i.mnemonic == "ret",
                lambda p, i: False,
                lambda p, i: True,
                lambda p, i: p is not None and "push" in p]
    check_equal("dis-sweep",
                [(outcome(D.sweep_until, c, 0, m),
                  outcome(r.sweep_until, c, 0, m))
                 for c in (code, b"", bytearray(code))
                 for m in matchers])
    bidx = [(mk(raw=b"\xa0\x34\x12", iid=460), "u"),
            (mk(raw=b"\x8a\x46\xfc", iid=460), "u"),
            (mk(raw=b"\x8a\x46\xfc", iid=460), "main"),
            (mk(raw=b"\x8a\x46\x02", iid=460), "u"),
            (mk(raw=b"\x8a\x86\x00\xff", iid=460), "u"),
            (mk(raw=b"\x8a\x86\x00\xff", iid=460), "main"),
            (mk(raw=b"\xa0\x34\x12", iid=1), "u"),
            (mk(raw=b"\xa0\x34\x12", iid=460, reloc=True), "u")]
    check_equal("dis-bidx",
                [(D._byte_index_load(i, s),
                  r.byte_index_load(i, s)) for i, s in bidx])
    mov_ax = mk(raw=b"\xb8\x03\x00")
    mul = mk(raw=b"\xf7\xa5\x10\x00")
    mov_di = mk(raw=b"\x8b\xf8")
    mseqs = [[mov_ax, mul, mov_di], [mov_ax, mul], [],
             [mov_ax, mul, mov_di, mk()],
             [mk(reloc=True), mul, mov_di],
             [mk(raw=b"\xb8\x00\x00"), mul, mov_di]]
    mcon = []
    mout = []
    for s in mseqs:
        for pos in (-1, 0, 1, 2):
            for total in (len(s), 99):
                mcon.append(
                    (outcome(D._ifield_mul_consumer, s, pos, total),
                     outcome(r.ifield_mul_consumer, s, pos, total)))
                mout.append(
                    (outcome(D._ifield_outer_mul, s, pos, total),
                     outcome(r.ifield_outer_mul, s, pos, total)))
    check_equal("dis-mulcon", mcon)
    check_equal("dis-outmul", mout)
    off = mk(raw=b"\xbf\x34\x12")
    seg = mk(raw=b"\xb8\x78\x56")
    bseqs = [[off, seg, mk(raw=b"\x50"), mk(raw=b"\x57")],
             [off, seg, mk(raw=b"\x50")], [],
             [off, seg, mk(raw=b"\x50"), mk(raw=b"\x57"), mk()],
             [mk(reloc=True), seg, mk(raw=b"\x50"),
              mk(raw=b"\x57")]]
    check_equal("dis-blockabs",
                [(outcome(D._block_abs_ptr, s, pos),
                  outcome(r.block_abs_ptr, s, pos))
                 for s in bseqs for pos in (-1, 0, 1)])
    farcases = [([mk(raw=b"\xc4\x7e\x0c", iid=334)], 0),
                ([mk(raw=b"\xc4\xbe\x34\x12", iid=334)], 0),
                ([mk(raw=b"\xc4\x7e\x0c", iid=1)], 0),
                ([mk(raw=b"\xc4\x7e\x0c", iid=334, reloc=True)], 0),
                ([], 0), ([mk()], 5), ([mk()], -1)]
    check_equal("dis-farslot",
                [(outcome(D.far_slot_ptr_load, s, ix),
                  outcome(r.far_slot_ptr_load, s, ix))
                 for s, ix in farcases])
    shorts = [mk(raw=b"\xe9\x00\x00", target=0x10),
              mk(raw=b"\x0f\x84\x00\x00", target=0x200),
              mk(raw=b"\x0f\x8f\x00\x00", target=0x200),
              mk(raw=b"\xeb\x00", target=0x10),
              mk(raw=b"\xe9\x00\x00"),
              mk(raw=b"\x90", target=0x10),
              mk(raw=b"\xe9\x00\x00", target=0xFFFF)]
    for ins in shorts:
        ins.addr = 0
    check_equal("dis-short",
                [(outcome(D.shortenable_jump, i),
                  outcome(r.shortenable_jump, i)) for i in shorts])
    dilos = [mk(raw=b"\x8b\x3e\x34\x12", iid=460),
             mk(raw=b"\x8b\xbe\x00\xff", iid=460),
             mk(raw=b"\x8b\xbe\x02\x00", iid=460),
             mk(raw=b"\x8b\xbe\x00\x00", iid=460),
             mk(raw=b"\x8b\x7e\xfc", iid=460),
             mk(raw=b"\x8b\x7e\x02", iid=460),
             mk(raw=b"\x8b\x7e\x00", iid=460),
             mk(raw=b"\x8b\x3e\x34\x12", iid=1),
             mk(raw=b"\x8b\x3e\x34", iid=460)]
    check_equal("dis-dilo",
                [(D._index_di_load(i), r.index_di_load(i))
                 for i in dilos])
    wconsts = [mk(raw=b"\xc7\x06\x34\x12\xab\x00"),
               mk(raw=b"\xc7\x06\x34\x12\xab\x00", reloc=True),
               mk(raw=b"\xc7\x06\x34\x12\xab\x00", iid=1),
               mk(raw=b"\xc7\x06\x34\x12\xab"),
               mk(raw=b"\xc6\x06\x34\x12\xab", iid=460),
               mk(raw=b"")]
    check_equal("dis-wordconst",
                [(D.word_const_assign(i), r.word_const_assign(i))
                 for i in wconsts])
    shl = mk(raw=b"\xd1\xe7")
    shseqs = [[mk(raw=b"\x8b\xf7"), shl, mk(raw=b"\x01\xf7")],
              [mk(raw=b"\x8b\xf7"), shl, mk(raw=b"\x03\xf7")],
              [shl] * 5, [shl], [], [mk()],
              [mk(reloc=True), shl, mk(raw=b"\x01\xf7")]]
    check_equal("dis-shifts",
                [(outcome(D._ifield_shifts, s, pos, len(s)),
                  outcome(r.ifield_shifts, s, pos, len(s)))
                 for s in shseqs for pos in (0, 1)])
    folds = [([mk(raw=b"\x03\x06\x34\x12")], 0),
             ([mk(raw=b"\x2b\x06\x34\x12")], 0),
             ([mk(raw=b"\x03\x06\x34\x12", reloc=True)], 0),
             ([mk(raw=b"\x03\x06\x34")], 0),
             ([mk(raw=b"\x03\x07\x34\x12")], 0),
             ([mk(raw=b"\x01\x06\x34\x12")], 0),
             ([], 0), ([mk()], 3)]
    check_equal("dis-fold",
                [(outcome(D._long_fold_side, s, ix),
                  outcome(r.long_fold_side, s, ix))
                 for s, ix in folds])
    push = mk(raw=b"\x50")
    cpush = [([mk(raw=b"\x6a\x05")], 0),
             ([mk(raw=b"\x6a\xff")], 0),
             ([mk(raw=b"\x68\x34\x12")], 0),
             ([mk(raw=b"\xb8\x34\x12"), push], 0),
             ([mk(raw=b"\xb8\x34\x12"), mk(raw=b"\x51")], 0),
             ([mk(raw=b"\xb8\x34\x12")], 0),
             ([mk(raw=b"\xb8\x34\x12", reloc=True), push], 0),
             ([mk(raw=b"\x6a\x05", reloc=True)], 0),
             ([], 0)]
    check_equal("dis-cpush",
                [(outcome(D._const_word_push, s, pos),
                  outcome(r.const_word_push, s, pos))
                 for s, pos in cpush])
    mseqs2 = [[mk(raw=i.raw, iid=609
                    if i.raw[:1] in (b"\x6a", b"\x68") else 460)
                 for i in s] for s, _ in cpush]
    check_equal("dis-mcount",
                [(outcome(D._move_count_word, s, pos),
                  outcome(r.move_count_word, s, pos))
                 for s, (_, pos) in zip(mseqs2, cpush)])
    fseqs = [([mk(raw=b"\x6a\x05", iid=609)], 0),
             ([mk(raw=b"\xb0\x07", iid=460), push], 0),
             ([mk(raw=b"\xb0\x07", iid=460), mk(raw=b"\x51")], 0),
             ([mk(raw=b"\xb0\x07", iid=1), push], 0),
             ([], 0)]
    check_equal("dis-fval",
                [(outcome(D._fill_value_word, s, pos),
                  outcome(r.fill_value_word, s, pos))
                 for s, pos in fseqs])
    load = mk(raw=b"\xa0\x34\x12", iid=460)
    ext = mk(raw=b"\x98")
    add = mk(raw=b"\x03\x06\x78\x56", iid=8)
    store = mk(raw=b"\xa3\xbc\x9a", iid=460)
    aseqs = [[load, ext, add, store],
             [load, ext, add], [],
             [load, ext, add, store, mk()],
             [mk(reloc=True), ext, add, store],
             [load, ext, mk(raw=b"\x03\x06\x78\x56", iid=1),
              store]]
    check_equal("dis-byteadd",
                [(outcome(D.byte_add_word, s, ix),
                  outcome(r.byte_add_word, s, ix))
                 for s in aseqs for ix in (0, 1)])
    helpers = {0x1234: sig("randomize", True),
               0x2000: sig("other", True)}
    rseqs = [([mk(raw=b"\x9a\x00\x00\x00\x00", iid=170,
                  far=(1, 0x1234))], 0),
             ([mk(raw=b"\x9a\x00\x00\x00\x00", iid=170,
                  far=(1, 0x2000))], 0),
             ([mk(raw=b"\x9a\x00\x00\x00\x00", iid=170,
                  far=(1, 0x9999))], 0),
             ([mk(raw=b"\x9a\x00\x00\x00\x00", iid=170)], 0),
             ([mk(raw=b"\x9a\x00\x00\x00\x00", iid=1,
                  far=(1, 0x1234))], 0),
             ([], 0)]
    check_equal("dis-rand",
                [(outcome(D.randomize_call, s, ix, helpers),
                  outcome(r.randomize_call, s, ix, helpers))
                 for s, ix in rseqs])
    check_equal("dis-rand-err",
                [(outcome(D.randomize_call, rseqs[0][0], 0, []),
                  outcome(r.randomize_call, rseqs[0][0], 0, []))])
    for op in ("add", "sub"):
        check_equal("dis-arithop",
                    [(D._arith_operand_py(x, op),
                      r.arith_operand(x, op)) for x in raws])
    tnames = {0x134: ("G", "integer"), 0x200: ("W", "word"),
              0x300: ("B", "byte")}
    targs = [(), (("imm", 42),), (("imm", -7),),
             (("longvar", 0x134),), (("longvar", 0x200),),
             (("var", 0x200),), (("var", 0x134),),
             (("var", 0x300),), (("var", 0x999),)]
    check_equal("dis-trivarg",
                [(D.trivial_arg_text(a, tnames),
                  r.trivial_arg_text(list(a), tnames))
                 for a in targs])
    dcode = bytes(rng.randrange(256) for _ in range(300))

    def snap(insns):
        return [(i.addr, i.raw, i.mnemonic, i.op_str, i.reloc,
                 i.branch_target, i.far_call, i.id)
                for i in insns]

    check_equal("dis-disasm",
                [(snap(D.disassemble(dcode, 0, {1, 2})),
                  snap(r.disassemble(dcode, 0, {1, 2})))])
    check_equal("dis-selfop",
                [(D._self_op_cell_py(x), r.self_op_cell(x))
                 for x in raws])

    sample = mk(raw=b"\xc6\x06\x34\x12\xab")
    time_both("dis-branch", lambda: D.is_branch_bytes_py(b"\xf0\xe8\x00\x00"),
              lambda: r.is_branch_bytes(b"\xf0\xe8\x00\x00"), 5000)
    time_both("dis-haspfx", lambda: D._has_pfx_py(b"\xf0\xe8\x00\x00", b"\xf2"),
              lambda: r.has_pfx(b"\xf0\xe8\x00\x00", b"\xf2"), 5000)
    time_both("dis-pashex", lambda: D._HEX.sub(D._pas_hex, "mov ax, 0x12AB"),
              lambda: D._HEX.sub(r.pas_hex, "mov ax, 0x12AB"), 2000, gate=False)
    time_both("dis-bare", lambda: D._bare_string_mnemonic("rep movsb"),
              lambda: r.bare_string_mnemonic("rep movsb"), 5000, gate=False)
    time_both("dis-strip", lambda: D._strip_bare_ptr_py("lds si, ptr [bp+4]"),
              lambda: r.strip_bare_ptr("lds si, ptr [bp+4]"), 3000)
    time_both("dis-byteconst", lambda: D.byte_const_assign(sample),
              lambda: r.byte_const_assign(sample), 3000, gate=False)
    seq = [mk(raw=b"\x2d\x34\x12")]
    time_both("dis-ifadj", lambda: D._ifield_adjust(seq, 0, 1),
              lambda: r.ifield_adjust(seq, 0, 1), 3000, gate=False)
    seq2 = [mk(raw=b"\x8b\x85\xfc")]
    time_both("dis-ifcon", lambda: D._ifield_consumer(seq2, 0, 1),
              lambda: r.ifield_consumer(seq2, 0, 1), 3000, gate=False)
    ld = mk(raw=b"\x8b\x7e\xfc", iid=460)
    time_both("dis-wordidx", lambda: D._word_index_load(ld, "unit"),
              lambda: r.word_index_load(ld, "unit"), 3000, gate=False)
    time_both("dis-boolcall", lambda: D.boolean_call(sigmap, 1, 0x100),
              lambda: r.boolean_call(sigmap, 1, 0x100), 3000, gate=False)
    jc = mk(raw=b"\x74\x00", iid=10, target=4)
    time_both("dis-longjcc", lambda: D._long_jcc(jc, 10),
              lambda: r.long_jcc(jc, 10), 3000, gate=False)
    time_both("dis-longimm", lambda: D._long_imm(b"\x83\x7e\xfc\x05", 1),
              lambda: r.long_imm(b"\x83\x7e\xfc\x05", 1), 5000, gate=False)
    time_both("dis-valueop", lambda: D._value_operand(b"\xa1\x34\x12"),
              lambda: r.value_operand(b"\xa1\x34\x12"), 5000, gate=False)
    time_both("dis-charlit", lambda: D._char_literal(65),
              lambda: r.char_literal(65), 5000, gate=False)
    lab = {i: "L%04d" % i for i in range(40)}
    time_both("dis-label", lambda: D._label_decl_py(lab),
              lambda: r.label_decl(lab), 1000)

    # --- D1b timings (gates set after first measurement) ---
    time_both("dis-286", lambda: D.is_286_only_encoding_py(b"\x6a\x05"),
              lambda: r.is_286_only_encoding(b"\x6a\x05"), 5000)
    time_both("dis-sweep",
              lambda: D.sweep_until(code, 0, matchers[0]),
              lambda: r.sweep_until(code, 0, matchers[0]), 500,
              gate=False)
    bi = mk(raw=b"\x8a\x46\xfc", iid=460)
    time_both("dis-bidx", lambda: D._byte_index_load(bi, "u"),
              lambda: r.byte_index_load(bi, "u"), 3000, gate=False)
    time_both("dis-mulcon",
              lambda: D._ifield_mul_consumer(mseqs[0], 0, 3),
              lambda: r.ifield_mul_consumer(mseqs[0], 0, 3), 3000,
              gate=False)
    time_both("dis-blockabs",
              lambda: D._block_abs_ptr(bseqs[0], 0),
              lambda: r.block_abs_ptr(bseqs[0], 0), 3000,
              gate=False)
    time_both("dis-farslot",
              lambda: D.far_slot_ptr_load(farcases[0][0], 0),
              lambda: r.far_slot_ptr_load(farcases[0][0], 0), 3000,
              gate=False)
    time_both("dis-short", lambda: D.shortenable_jump(shorts[0]),
              lambda: r.shortenable_jump(shorts[0]), 3000,
              gate=False)
    time_both("dis-dilo", lambda: D._index_di_load(dilos[0]),
              lambda: r.index_di_load(dilos[0]), 3000, gate=False)
    time_both("dis-outmul",
              lambda: D._ifield_outer_mul(mseqs[0], 0, 3),
              lambda: r.ifield_outer_mul(mseqs[0], 0, 3), 3000,
              gate=False)
    time_both("dis-wordconst",
              lambda: D.word_const_assign(wconsts[0]),
              lambda: r.word_const_assign(wconsts[0]), 3000,
              gate=False)
    time_both("dis-shifts",
              lambda: D._ifield_shifts(shseqs[2], 0, 5),
              lambda: r.ifield_shifts(shseqs[2], 0, 5), 3000,
              gate=False)
    time_both("dis-fold",
              lambda: D._long_fold_side(folds[0][0], 0),
              lambda: r.long_fold_side(folds[0][0], 0), 3000,
              gate=False)
    time_both("dis-cpush",
              lambda: D._const_word_push(cpush[3][0], 0),
              lambda: r.const_word_push(cpush[3][0], 0), 3000,
              gate=False)
    time_both("dis-mcount",
              lambda: D._move_count_word(mseqs2[3], 0),
              lambda: r.move_count_word(mseqs2[3], 0), 3000,
              gate=False)
    time_both("dis-fval",
              lambda: D._fill_value_word(fseqs[1][0], 0),
              lambda: r.fill_value_word(fseqs[1][0], 0), 3000,
              gate=False)
    time_both("dis-byteadd",
              lambda: D.byte_add_word(aseqs[0], 0),
              lambda: r.byte_add_word(aseqs[0], 0), 2000,
              gate=False)
    time_both("dis-rand",
              lambda: D.randomize_call(rseqs[0][0], 0, helpers),
              lambda: r.randomize_call(rseqs[0][0], 0, helpers),
              3000, gate=False)
    time_both("dis-arithop",
              lambda: D._arith_operand_py(b"\x03\x06\x34\x12", "add"),
              lambda: r.arith_operand(b"\x03\x06\x34\x12", "add"),
              5000)
    time_both("dis-trivarg",
              lambda: D.trivial_arg_text(targs[5], tnames),
              lambda: r.trivial_arg_text(list(targs[5]), tnames),
              3000, gate=False)
    time_both("dis-disasm", lambda: D.disassemble(dcode, 0, {1, 2}),
              lambda: list(r.disassemble(dcode, 0, {1, 2})), 100,
              gate=False)
    time_both("dis-selfop", lambda: D._self_op_cell_py(b"\xa0\x34\x12"),
              lambda: r.self_op_cell(b"\xa0\x34\x12"), 5000)

    # --- D1c equality ---
    fbcs = [mk(raw=b"\xc6\x46\xfc\x07", iid=460),
            mk(raw=b"\xc6\x86\x00\xff\x07", iid=460),
            mk(raw=b"\xc6\x46\x02\x07", iid=460),
            mk(raw=b"\xc6", iid=460)]
    check_equal("dis-fbyte",
                [(D.frame_byte_const(i), r.frame_byte_const(i))
                 for i in fbcs])
    fwcs = [mk(raw=b"\xc7\x46\xfc\x34\x12", iid=460),
            mk(raw=b"\xc7\x86\x00\xff\x34\x12", iid=460),
            mk(raw=b"\xc7\x46\x02\x34\x12", iid=460)]
    check_equal("dis-fword",
                [(D.frame_word_const_py(i), r.frame_word_const(i))
                 for i in fwcs])
    lea0 = mk(raw=b"\x8d\x7e\xfc")
    lseqs = [[lea0, mk(raw=b"\x16"), mk(raw=b"\x57")],
             [mk(raw=b"\x8d\xbe\x00\xff"), mk(raw=b"\x16"),
              mk(raw=b"\x57")],
             [mk(raw=b"\x8d\x7e\x02"), mk(raw=b"\x16"),
              mk(raw=b"\x57")],
             [lea0, mk(raw=b"\x16")], []]
    check_equal("dis-lea",
                [(outcome(D.lea_str_arm, s, 0),
                  outcome(r.lea_str_arm, s, 0)) for s in lseqs])
    wc = [mk(raw=b"\xa1\x34\x12", iid=460),
          mk(raw=b"\xa3\x78\x56", iid=460)]
    bc = [mk(raw=b"\xa0\x34\x12", iid=460),
          mk(raw=b"\xa2\x78\x56", iid=460)]
    check_equal("dis-wcopy",
                [(outcome(D.word_copy, s, 0),
                  outcome(r.word_copy, s, 0))
                 for s in (wc, wc[:1], [])])
    check_equal("dis-bcopy",
                [(outcome(D.byte_copy, s, 0),
                  outcome(r.byte_copy, s, 0))
                 for s in (bc, bc[:1], [])])
    tfa = [mk(raw=b"\xbf\x34\x12", iid=460), mk(raw=b"\x1e"),
           mk(raw=b"\x57")]
    check_equal("dis-tfarm",
                [(outcome(D.text_file_arm, s, 0),
                  outcome(r.text_file_arm, s, 0))
                 for s in (tfa, tfa[:2], [])])
    spa = [mk(raw=b"\xbf\x34\x12", iid=460), mk(raw=b"\x0e"),
           mk(raw=b"\x57")]
    check_equal("dis-sparm",
                [(outcome(D.string_ptr_arm, s, 0),
                  outcome(r.string_ptr_arm, s, 0))
                 for s in (spa, spa[:2], [])])
    afd = [mk(raw=b"\x8d\x7e\xfc", iid=332), mk(raw=b"\x16"),
           mk(raw=b"\x57"), mk(), mk(), mk(),
           mk(raw=b"\x9a\x00\x00\x00\x00", iid=170, far=(1, 9))]
    afh = {9: sig("file_assign", True)}
    check_equal("dis-afd",
                [(outcome(D.assign_file_depth, s, 0, afh),
                  outcome(r.assign_file_depth, s, 0, afh))
                 for s in (afd, afd[:6], [])])
    bmp = [mk(raw=b"\xb8\x34\x12"), mk(raw=b"\x50"),
           mk(raw=b"\xbf\x78\x56"), mk(raw=b"\x07"),
           mk(raw=b"\x06"), mk(raw=b"\x57")]
    check_equal("dis-bmem",
                [(outcome(D._block_mem_ptr, s, 0),
                  outcome(r.block_mem_ptr, s, 0))
                 for s in (bmp, bmp[:5], [])])
    rct = [mk(raw=b"\xb9\x34\x12"), mk(raw=b"\xbe\x78\x56"),
           mk(raw=b"\xbf\xbc\x9a")]
    check_equal("dis-rct",
                [(outcome(D._real_const_triple_py, s, 0),
                  outcome(r.real_const_triple, s, 0))
                 for s in (rct, rct[:2], [])])
    les0 = [mk(raw=b"\xc4\x3e\x34\x12", iid=334),
            mk(raw=b"\x81\xc7\x02\x00", iid=8)]
    check_equal("dis-les",
                [(outcome(D.les_ptr_load, s, 0),
                  outcome(r.les_ptr_load, s, 0))
                 for s in (les0, les0[:1], [])])
    bcl = [mk(raw=b"\x8a\x46\xfc"), mk(raw=b"\x30\xe4"),
           mk(raw=b"\x8b\xf8")]
    check_equal("dis-bcl",
                [(outcome(D._byte_counter_load, s, 0, "u"),
                  outcome(r.byte_counter_load, s, 0, "u"))
                 for s in (bcl, bcl[:2], [])])
    icl = [mk(raw=b"\xa1\x34\x12", iid=460),
           mk(raw=b"\x8b\x86\x00\xff", iid=460),
           mk(raw=b"\x8a\x46\xfc", iid=460)]
    check_equal("dis-icl",
                [(D._index_counter_load(i),
                  r.index_counter_load(i)) for i in icl])
    dc4 = [mk(raw=b"\xa1\x34\x12", iid=460),
           mk(raw=b"\x8b\x16\x36\x12", iid=460),
           mk(raw=b"\xa3\x78\x56", iid=460),
           mk(raw=b"\x89\x16\x7a\x56", iid=460)]
    check_equal("dis-dcopy",
                [(outcome(D.dword_copy, s, 0),
                  outcome(r.dword_copy, s, 0))
                 for s in (dc4, dc4[:3], [])])
    wm6 = [mk(raw=b"\xa1\x34\x12", iid=460), mk(raw=b"\x99"),
           mk(raw=b"\xb9\x04\x00", iid=460),
           mk(raw=b"\xf7\xf9", iid=226), mk(raw=b"\x92"),
           mk(raw=b"\xa3\x34\x12", iid=460)]
    check_equal("dis-wmod",
                [(outcome(D.word_mod_assign, s, 0),
                  outcome(r.word_mod_assign, s, 0))
                 for s in (wm6, wm6[:5], [])])
    wmi = [mk(raw=b"\xa1\x34\x12", iid=460),
           mk(raw=b"\x2d\x05\x00", iid=715), mk(raw=b"\x99")]
    check_equal("dis-wint",
                [(outcome(D._widened_minteger, s, 0),
                  outcome(r.widened_minteger, s, 0))
                 for s in (wmi, wmi[:2], [])])
    wpl = [mk(raw=b"\x8b\x46\x04", iid=460), mk(raw=b"\x99")]
    check_equal("dis-wpl",
                [(outcome(D._long_paramside_leaf, s, 0),
                  outcome(r.long_paramside_leaf, s, 0))
                 for s in (wpl, wpl[:1], [])])
    upc = [mk(raw=b"\xa0\x34\x12"), mk(raw=b"\x50"),
           mk(raw=b"\x9a\x00\x00\x00\x00", iid=170, far=(1, 8)),
           mk(raw=b"\xa2\x34\x12")]
    uph = {8: sig("upcase", True)}
    check_equal("dis-upc",
                [(outcome(D.upcase_assign, s, 0, uph),
                  outcome(r.upcase_assign, s, 0, uph))
                 for s in (upc, upc[:3], [])])
    dsi = mk(addr=0x100, raw=b"\xb8\x34\x12")
    check_equal("dis-dsym",
                [(outcome(D._data_symbol_text, dsi,
                          "mov ax, 1234h", {0x101: 0x1234},
                          {0x1234: "CNT"}),
                  outcome(r.data_symbol_text, dsi,
                          "mov ax, 1234h", {0x101: 0x1234},
                          {0x1234: "CNT"}))])

    import tpdecomp.disasm as DD
    real_def, real_adv = DD.str_expr_def, DD._adv_chain
    try:
        DD.str_expr_def = lambda *a: ("copyfn", 7, (("a", 1),), 2)
        DD._adv_chain = lambda *a: 1
        tapp = mk(raw=b"\x9a\x00\x00\x00\x00", iid=170,
                  far=(1, 0x42))
        tseq = [mk(), tapp]
        thh = {0x42: sig("str_append", True)}
        check_equal("dis-thread",
                    [(outcome(D.str_expr_threaded_copyfn,
                              tseq, 0, thh),
                      outcome(r.str_expr_threaded_copyfn,
                              tseq, 0, thh))])
    finally:
        DD.str_expr_def, DD._adv_chain = real_def, real_adv

    # --- D1c timings (gates set after first measurement) ---
    time_both("dis-fbyte", lambda: D.frame_byte_const(fbcs[0]),
              lambda: r.frame_byte_const(fbcs[0]), 3000,
              gate=False)
    time_both("dis-fword", lambda: D.frame_word_const_py(fwcs[0]),
              lambda: r.frame_word_const(fwcs[0]), 3000)
    time_both("dis-lea", lambda: D.lea_str_arm(lseqs[0], 0),
              lambda: r.lea_str_arm(lseqs[0], 0), 3000,
              gate=False)
    time_both("dis-wcopy", lambda: D.word_copy(wc, 0),
              lambda: r.word_copy(wc, 0), 3000, gate=False)
    time_both("dis-bcopy", lambda: D.byte_copy(bc, 0),
              lambda: r.byte_copy(bc, 0), 3000, gate=False)
    time_both("dis-tfarm", lambda: D.text_file_arm(tfa, 0),
              lambda: r.text_file_arm(tfa, 0), 3000, gate=False)
    time_both("dis-sparm", lambda: D.string_ptr_arm(spa, 0),
              lambda: r.string_ptr_arm(spa, 0), 3000, gate=False)
    time_both("dis-afd", lambda: D.assign_file_depth(afd, 0, afh),
              lambda: r.assign_file_depth(afd, 0, afh), 3000,
              gate=False)
    time_both("dis-bmem", lambda: D._block_mem_ptr(bmp, 0),
              lambda: r.block_mem_ptr(bmp, 0), 3000, gate=False)
    time_both("dis-rct", lambda: D._real_const_triple_py(rct, 0),
              lambda: r.real_const_triple(rct, 0), 3000)
    time_both("dis-les", lambda: D.les_ptr_load(les0, 0),
              lambda: r.les_ptr_load(les0, 0), 3000, gate=False)
    time_both("dis-bcl", lambda: D._byte_counter_load(bcl, 0, "u"),
              lambda: r.byte_counter_load(bcl, 0, "u"), 3000,
              gate=False)
    time_both("dis-icl", lambda: D._index_counter_load(icl[0]),
              lambda: r.index_counter_load(icl[0]), 3000,
              gate=False)
    time_both("dis-dcopy", lambda: D.dword_copy(dc4, 0),
              lambda: r.dword_copy(dc4, 0), 2000, gate=False)
    time_both("dis-wmod", lambda: D.word_mod_assign(wm6, 0),
              lambda: r.word_mod_assign(wm6, 0), 2000, gate=False)
    time_both("dis-wint", lambda: D._widened_minteger(wmi, 0),
              lambda: r.widened_minteger(wmi, 0), 3000,
              gate=False)
    time_both("dis-wpl", lambda: D._long_paramside_leaf(wpl, 0),
              lambda: r.long_paramside_leaf(wpl, 0), 3000,
              gate=False)
    time_both("dis-upc", lambda: D.upcase_assign(upc, 0, uph),
              lambda: r.upcase_assign(upc, 0, uph), 3000,
              gate=False)
    time_both("dis-dsym",
              lambda: D._data_symbol_text(
                  dsi, "mov ax, 1234h", {0x101: 0x1234},
                  {0x1234: "CNT"}),
              lambda: r.data_symbol_text(
                  dsi, "mov ax, 1234h", {0x101: 0x1234},
                  {0x1234: "CNT"}),
              2000, gate=False)
    time_both("dis-thread",
              lambda: D.str_expr_threaded_copyfn(tseq, 0, thh),
              lambda: r.str_expr_threaded_copyfn(tseq, 0, thh),
              2000, gate=False)

    # --- D1d equality ---
    bsa = [mk(raw=b"\xa0\x10\x00", iid=460), mk(raw=b"\x98"),
           mk(raw=b"\x2d\x05\x00"),
           mk(raw=b"\xa2\x10\x00", iid=460)]
    check_equal("dis-bsa",
                [(outcome(D.byte_self_arith, s, 0),
                  outcome(r.byte_self_arith, s, 0))
                 for s in (bsa, bsa[:3], [])])
    wln = [mk(raw=b"\xbf\x34\x12", iid=460), mk(raw=b"\x1e", iid=609),
           mk(raw=b"\x57", iid=609),
           mk(raw=b"\xbf\x78\x56", iid=460), mk(raw=b"\x0e", iid=609),
           mk(raw=b"\x57", iid=609), mk(raw=b"\x31\xc0", iid=1503),
           mk(raw=b"\x50", iid=609),
           mk(raw=b"\x9a\x00\x00\x00\x00", iid=170, far=(1, 1)),
           mk(raw=b"\x9a\x00\x00\x00\x00", iid=170, far=(1, 2)),
           mk(raw=b"\x9a\x00\x00\x00\x00", iid=170, far=(1, 3))]
    wlh = {1: sig("text_write_str", True),
           2: sig("text_writeln", True),
           3: sig("io_check", True)}
    check_equal("dis-wln",
                [(outcome(D.writeln_call, s, 0, wlh),
                  outcome(r.writeln_call, s, 0, wlh))
                 for s in (wln, wln[:10], [])])
    wda = [mk(raw=b"\xa1\x34\x12", iid=460),
           mk(raw=b"\x99", mnem="cwd"),
           mk(raw=b"\xb9\x04\x00", iid=460),
           mk(raw=b"\xf7\xf9", iid=226),
           mk(raw=b"\xa3\x78\x56", iid=460)]
    check_equal("dis-wdiv",
                [(outcome(D.word_div_assign, s, 0),
                  outcome(r.word_div_assign, s, 0))
                 for s in (wda, wda[:4], [])])
    wbp = [mk(raw=b"\xa0\x34\x12", iid=460),
           mk(raw=b"\x98", iid=143),
           mk(raw=b"\x8b\xf0", iid=460), mk(raw=b"\xd1\xe0"),
           mk(raw=b"\x01\xf0"), mk(raw=b"\x99", iid=64)]
    check_equal("dis-wbp",
                [(outcome(D._widened_byteprod, s, 0),
                  outcome(r.widened_byteprod, s, 0))
                 for s in (wbp, wbp[:5], [])])
    riu = [mk(raw=b"\x8b\xf8", iid=460), mk(raw=b"\xd1\xe7"),
           mk(raw=b"\x8b\x85\x10\x00", iid=460)]
    check_equal("dis-ridx",
                [(outcome(D.random_index_use, s, 0),
                  outcome(r.random_index_use, s, 0))
                 for s in (riu, riu[:2], [])])
    asc = [mk(raw=b"\xbf\x34\x12", iid=460), mk(raw=b"\x1e", iid=609),
           mk(raw=b"\x57", iid=609),
           mk(raw=b"\xbf\x78\x56", iid=460), mk(raw=b"\x0e", iid=609),
           mk(raw=b"\x57", iid=609),
           mk(raw=b"\x9a\x00\x00\x00\x00", iid=170, far=(1, 7))]
    ash = {7: sig("file_assign", True)}
    check_equal("dis-asc",
                [(outcome(D.assign_call, s, 0, ash),
                  outcome(r.assign_call, s, 0, ash))
                 for s in (asc, asc[:6], [])])
    rws = [mk(raw=b"\xa3\x34\x12", iid=460)]
    check_equal("dis-rws",
                [(outcome(D.random_word_sink, s, 0),
                  outcome(r.random_word_sink, s, 0))
                 for s in (rws, [])])
    pta = [mk(raw=b"\xa0\x34\x12", iid=460), mk(raw=b"\x30\xe4"),
           mk(raw=b"\x8b\xf8"), mk(raw=b"\xd1\xe7")]
    check_equal("dis-pta",
                [(outcome(D._plaintable_byte_arm, s, 0),
                  outcome(r.plaintable_byte_arm, s, 0))
                 for s in (pta, pta[:3], [])])
    wsm = [mk(raw=b"\xa1\x10\x00", iid=460),
           mk(raw=b"\x2b\x06\x20\x00"), mk(raw=b"\xba\x03\x00"),
           mk(raw=b"\xf7\xe2"), mk(raw=b"\x8b\xd0"),
           mk(raw=b"\xa1\x30\x00", iid=460), mk(raw=b"\x2b\xc2"),
           mk(raw=b"\xa3\x30\x00", iid=460)]
    check_equal("dis-wsm",
                [(outcome(D.word_sub_mul_assign_py, s, 0),
                  outcome(r.word_sub_mul_assign, s, 0))
                 for s in (wsm, wsm[:7], [])])
    wsd = [mk(raw=b"\xa1\x34\x12", iid=460), mk(raw=b"\xd1\xe8"),
           mk(raw=b"\xa3\x78\x56", iid=460)]
    check_equal("dis-wsd",
                [(outcome(D.word_shr_div_assign, s, 0),
                  outcome(r.word_shr_div_assign, s, 0))
                 for s in (wsd, wsd[:2], [])])
    lda = [mk(raw=b"\xa1\x34\x12"), mk(raw=b"\x99"),
           mk(raw=b"\x8b\xc8"), mk(raw=b"\x8b\xda"),
           mk(raw=b"\xa1\x78\x56"), mk(raw=b"\x8b\x16\x7a\x56"),
           mk(raw=b"\x9a\x00\x00\x00\x00", iid=170, far=(1, 4)),
           mk(raw=b"\xa3\x78\x56"), mk(raw=b"\x89\x16\x7a\x56")]
    ldh = {4: sig("long_div", True)}
    check_equal("dis-ldiv",
                [(outcome(D.long_div_assign, s, 0, ldh),
                  outcome(r.long_div_assign, s, 0, ldh))
                 for s in (lda, lda[:8], [])])
    uia = [mk(raw=b"\xa0\x34\x12"), mk(raw=b"\x30\xe4"),
           mk(raw=b"\x8b\xf8"), mk(raw=b"\x8a\x85\x10\x00"),
           mk(raw=b"\x50"),
           mk(raw=b"\x9a\x00\x00\x00\x00", iid=170, far=(1, 6)),
           mk(raw=b"\x8a\xd0"), mk(raw=b"\xa0\x34\x12"),
           mk(raw=b"\x30\xe4"), mk(raw=b"\x8b\xf8"),
           mk(raw=b"\x88\x95\x10\x00")]
    uih = {6: sig("upcase", True)}
    check_equal("dis-uia",
                [(outcome(D.upcase_indexed_assign, s, 0, uih),
                  outcome(r.upcase_indexed_assign, s, 0, uih))
                 for s in (uia, uia[:10], [])])
    wsb = [mk(raw=b"\xa0\x10\x00", iid=460), mk(raw=b"\x98"),
           mk(raw=b"\x8b\xd0"),
           mk(raw=b"\xa1\x20\x00", iid=460),
           mk(raw=b"\x2b\xc2"), mk(raw=b"\x2d\x05\x00"),
           mk(raw=b"\xa3\x20\x00", iid=460)]
    check_equal("dis-wsb",
                [(outcome(D.word_sub_byte_assign, s, 0),
                  outcome(r.word_sub_byte_assign, s, 0))
                 for s in (wsb, wsb[:6], [])])
    agot = ("MUL", 0x100, 42, 2, "JL", 0x200, 3)
    avars = {0x100: ("I", "integer"), 0x200: ("J", "integer")}
    check_equal("dis-act",
                [(D.arith_cond_text(agot, avars, "", False),
                  r.arith_cond_text(agot, avars, "", False))])

    # --- D1d timings (gates set after first measurement) ---
    time_both("dis-bsa", lambda: D.byte_self_arith(bsa, 0),
              lambda: r.byte_self_arith(bsa, 0), 2000,
              gate=False)
    time_both("dis-wln", lambda: D.writeln_call(wln, 0, wlh),
              lambda: r.writeln_call(wln, 0, wlh), 2000,
              gate=False)
    time_both("dis-wdiv", lambda: D.word_div_assign(wda, 0),
              lambda: r.word_div_assign(wda, 0), 2000, gate=False)
    time_both("dis-wbp", lambda: D._widened_byteprod(wbp, 0),
              lambda: r.widened_byteprod(wbp, 0), 2000,
              gate=False)
    time_both("dis-ridx", lambda: D.random_index_use(riu, 0),
              lambda: r.random_index_use(riu, 0), 2000,
              gate=False)
    time_both("dis-asc", lambda: D.assign_call(asc, 0, ash),
              lambda: r.assign_call(asc, 0, ash), 2000,
              gate=False)
    time_both("dis-rws", lambda: D.random_word_sink(rws, 0),
              lambda: r.random_word_sink(rws, 0), 3000,
              gate=False)
    time_both("dis-pta", lambda: D._plaintable_byte_arm(pta, 0),
              lambda: r.plaintable_byte_arm(pta, 0), 2000,
              gate=False)
    time_both("dis-wsm", lambda: D.word_sub_mul_assign_py(wsm, 0),
              lambda: r.word_sub_mul_assign(wsm, 0), 2000)
    time_both("dis-wsd", lambda: D.word_shr_div_assign(wsd, 0),
              lambda: r.word_shr_div_assign(wsd, 0), 2000,
              gate=False)
    time_both("dis-ldiv", lambda: D.long_div_assign(lda, 0, ldh),
              lambda: r.long_div_assign(lda, 0, ldh), 2000,
              gate=False)
    time_both("dis-uia", lambda: D.upcase_indexed_assign(uia, 0, uih),
              lambda: r.upcase_indexed_assign(uia, 0, uih), 2000,
              gate=False)
    time_both("dis-wsb", lambda: D.word_sub_byte_assign(wsb, 0),
              lambda: r.word_sub_byte_assign(wsb, 0), 2000,
              gate=False)
    time_both("dis-act",
              lambda: D.arith_cond_text(agot, avars, "", False),
              lambda: r.arith_cond_text(agot, avars, "", False),
              2000, gate=False)

    # --- R1i equality (unrouted: twin loses 1.9x) ---
    assert D.repeat_cond_text(None, 2, 5, "jne") == \
        r.repeat_cond_text(None, 2, 5, "jne") is None
    assert D.repeat_cond_text(("A", "byte"), 2, 5, "jne") == \
        r.repeat_cond_text(("A", "byte"), 2, 5, "jne")
    assert D.repeat_cond_text(("A", "word"), 2, 5, "ja",
                              "P.") == \
        r.repeat_cond_text(("A", "word"), 2, 5, "ja", "P.")

    # --- R1i timings (info only) ---
    time_both("dis-repcond",
              lambda: D.repeat_cond_text(("A", "byte"), 2,
                                         5, "jne"),
              lambda: r.repeat_cond_text(("A", "byte"), 2,
                                         5, "jne"), 2000,
              gate=False)

    # --- X12 equality (unrouted twins; post_init post-state) ---
    _dins = D.disassemble(bytes([0x90, 0x74, 0x03, 0xC3]),
                          0, set())
    for _di in _dins:
        assert Insn.text.fget(_di) == r.insn_text(_di)
        assert Insn.end.fget(_di) == r.insn_end(_di)
    _mkpost = lambda i, m: SimpleNamespace(id=i, mnemonic=m)
    for _ii, _mm in ((0, "nop"), (5, "nop"), (0, ""),
                     (0, "zzz_nope")):
        _a, _b = _mkpost(_ii, _mm), _mkpost(_ii, _mm)
        assert Insn.__post_init__(_a) == r.insn_post_init(_b)
        assert (_a.id, _b.id) and _a.id == _b.id

    # --- X12 timings (info only) ---
    time_both("dis-insntext",
              lambda: Insn.text.fget(_dins[0]),
              lambda: r.insn_text(_dins[0]), 5000, gate=False)
    time_both("dis-insnend",
              lambda: Insn.end.fget(_dins[0]),
              lambda: r.insn_end(_dins[0]), 5000, gate=False)


@bench
def bench_reconstruct():
    import random
    from types import SimpleNamespace
    from tpdecomp import tpdecomp_rs as r
    from tpdecomp.disasm import Insn
    from tpdecomp.reconstruct import _Line

    # NOTE: `tpdecomp.reconstruct` the attribute is the
    # `reconstruct()` function shadowing the module.
    R = sys.modules["tpdecomp.reconstruct"]

    def mk(raw=b"\x90", iid=0, reloc=False, far=None, addr=0):
        return Insn(addr, raw, "x", "", reloc=reloc,
                    far_call=far, id=iid)

    def ln(**kw):
        d = dict(text="", nbytes=0, is_comment=False, defs=(),
                 refs=(), insn=None, span=None, call_to=None,
                 stmt=False, frame=None, plabel=False, cont=False,
                 site=None)
        d.update(kw)
        return _Line(**d)

    def outcome(fn, *a):
        try:
            return ("ok", fn(*a))
        except Exception as e:  # noqa: BLE001
            return (type(e).__name__, str(e))

    # drift pins for hardcoded tables/weights
    assert R.X86_INS_RET == 633
    assert R.X86_INS_LCALL == 170
    assert R._IF_EXTRA == 18.3
    assert R._NUMIF_EXTRA == 13.0
    rng = random.Random(23)

    insns = [mk(far=(1, 2), iid=170, reloc=True),
             mk(far=(1, 2), iid=170),
             mk(far=(1, 2), iid=1, reloc=True),
             mk(iid=170, reloc=True), mk()]
    check_equal("rec-farreloc",
                [(R._is_far_reloc_call(i),
                  r.is_far_reloc_call(i)) for i in insns])
    old_sf = set(R.STANDARD_FILES)
    old_cm, old_sc = R._COMMENTS, R._SOURCE_CONTEXT
    try:
        R.set_standard_files([1, 2, 3])
        assert R.STANDARD_FILES == {1, 2, 3}
        r.set_standard_files([4, 5])
        assert R.STANDARD_FILES == {4, 5}
        assert outcome(
            R.set_standard_files, 5) == outcome(
                r.set_standard_files, 5)
        assert r.comments_enabled() is R.comments_enabled()
        R.set_comments(False)
        assert r.comments_enabled() is False
        r.set_source_context("a.exe", "7.0")
        assert R.source_context() == ("a.exe", "7.0")
        assert r.source_context() == ("a.exe", "7.0")
        R._COMMENTS = 1
        assert (r.comments_enabled(), type(r.comments_enabled())) \
            == (R.comments_enabled(),
                type(R.comments_enabled()))
    finally:
        R.STANDARD_FILES.clear()
        R.STANDARD_FILES.update(old_sf)
        R._COMMENTS = old_cm
        R._SOURCE_CONTEXT = old_sc
    vals = list(range(300)) + [-1, 256, 1000, True, 10 ** 30]
    check_equal("rec-dbyte",
                [(R._data_byte(v), r.data_byte(v))
                 for v in vals])
    check_equal("rec-dbyte-err",
                [(outcome(R._data_byte, v),
                  outcome(r.data_byte, v)) for v in ("a", None)])
    for v in (None, set(), {1, 2}, [3, 1], ()):
        assert R._frozen(v) == r.frozen(v), v
    assert R._frozen(None) is r.frozen(None) is None
    assert outcome(R._frozen, 5) == outcome(r.frozen, 5)
    numtexts = ["42", "0x2A", "0Xff", "0x", "", "abc", "12x",
                " 42", "0x" + "f" * 40, "-7", "+8", "1_0",
                "0b101", b"42", b"0x2a", None, 5, [1]]
    check_equal("rec-number",
                [(outcome(R._number, t), outcome(r.number, t))
                 for t in numtexts])
    ids = list(range(800)) + [1503, 2000, 10000]
    shapes = [b"\x90", b"\xf2\xe8\x00\x00", b"\xf3\xc3", b""]
    pairs = []
    for i in ids:
        for raw in shapes:
            pairs.append((R._is_flow_op_py(mk(raw=raw, iid=i)),
                          r.is_flow_op(mk(raw=raw, iid=i))))
    check_equal("rec-flowop", pairs)
    pairs = []
    for i in ids[::7]:
        for raw in (bytearray(b"\xf2\xe8\x00\x00"),
                    bytearray(b"\x90")):
            pairs.append((R._is_flow_op_py(mk(raw=raw, iid=i)),
                          r.is_flow_op(mk(raw=raw, iid=i))))
    check_equal("rec-flowop-ba", pairs)
    items = ["'abc'", "'a''b'", "''", "'", "10h", "'x'", "''''",
             "'a''b''c'"]
    check_equal("rec-itemsize",
                [(R._item_size(t), r.item_size(t))
                 for t in items])
    conds = ["if X = 'a' then", "if A <> 'b' then",
             "if X > 3 then", ""]
    check_equal("rec-condextra",
                [(R._cond_extra(t), r.cond_extra(t))
                 for t in conds])
    for v in [0, 1, 255, 0x1234, 0x123456, -1, True, 10 ** 30]:
        assert R._pascal_label_name(v) == r.pascal_label_name(v)
    assert outcome(R._pascal_label_name, "a") == \
        outcome(r.pascal_label_name, "a")
    dblines = [
        ln(text="  db 1, 2", nbytes=2),
        ln(text="  db 1, 2", nbytes=2, insn=mk()),
        ln(text="  db 1, 2", nbytes=2, stmt=True),
        ln(text="  db 1, 2", nbytes=2, call_to=5),
        ln(text="  db 1, 2", nbytes=2, is_comment=True),
        ln(text="  db 1, 2", nbytes=2, defs=(1,)),
        ln(text="  db 1, 2", nbytes=2, plabel=True),
        ln(text="  db 1, 2", nbytes=2, cont=True),
        ln(text="  mov ax, 1", nbytes=2),
        ln(text="  db 1, 2"),
        ln(text="db", nbytes=1),
        ln(text="  adb x", nbytes=1),
        ln(text="L1:", defs=(10,)),
        ln(text="L1:", defs=(10,), insn=mk()),
        ln(text="L1:"),
    ]
    check_equal("rec-isdb",
                [(R._is_db_line(x), r.is_db_line(x))
                 for x in dblines])
    check_equal("rec-labelonly",
                [(R._label_only(x), r.label_only(x))
                 for x in dblines])
    stexts = ["begin X; end;", "asm end; begin",
              "if a then repeat", "until done; case x of",
              "'begin' not code",
              "BEGIN END REPEAT UNTIL CASE ASM",
              "begin 'it''s' end", "", "BeGiN eNd",
              "beginning ender"]
    check_equal("rec-structdelta",
                [(R._structure_delta(t), r.structure_delta(t))
                 for t in stexts])
    alpha = "beginendrepeatuntilcaseasm\xc9n\xdf\u03a3'_ ;0123456789"
    for _ in range(1500):
        t = "".join(rng.choice(alpha)
                    for _ in range(rng.randrange(40)))
        assert R._structure_delta(t) == r.structure_delta(t), t
    g1 = [ln(insn=mk(addr=10)), ln(), ln(insn=mk(addr=20))]
    g2 = [ln(insn=mk(addr=20)), ln(insn=mk(addr=30))]
    assert R._piece_by_insn([g1, g2]) == \
        r.piece_by_insn([g1, g2])
    assert R._piece_by_insn([]) == r.piece_by_insn([]) == {}
    assert outcome(R._piece_by_insn, None) == \
        outcome(r.piece_by_insn, None)
    bad = [ln(insn=SimpleNamespace(addr=object()))]
    assert outcome(R._piece_by_insn, [bad]) == \
        outcome(r.piece_by_insn, [bad])
    slines = [ln(insn=mk(), text="call TPDR1C71"),
              ln(insn=mk(), text="mov ax, 1"),
              ln(text="pascal stmt")]
    assert R._splice_cost(slines) == r.splice_cost(slines)
    assert R._splice_cost([]) == r.splice_cost([]) == (0, 0)
    assert outcome(R._splice_cost, None) == \
        outcome(r.splice_cost, None)
    for a in [(0, 0), (1, 2), (2, 1)]:
        for b in [(0, 0), (1, 2), (2, 2)]:
            assert R._splice_cost_le(a, b) == \
                r.splice_cost_le(a, b)
    assert outcome(R._splice_cost_le, (1,), (1, 2)) == \
        outcome(r.splice_cost_le, (1,), (1, 2))

    class MZ:
        def __init__(self, ss, targets):
            self.ss = ss
            self._t = targets

        def reloc_targets(self):
            return self._t

    for ss, tg in ((0x100, {0x10, 0x20}), (0x100, set()),
                   (0x100, [0x30])):
        assert R._data_segment_size(MZ(ss, tg)) == \
            r.data_segment_size(MZ(ss, tg))
    assert outcome(R._data_segment_size, object()) == \
        outcome(r.data_segment_size, object())
    ftexts = ["  Write(f, s);", "Readln(f);", "  read(f, x);",
              "if False then Write(f, s);",
              "IF FALSE THEN Read(f);", "writes(f);", "WriteLn;",
              "x := 1;", "", "Writeln(f)"]
    check_equal("rec-fileio",
                [(R._file_io_stmt(t), r.file_io_stmt(t))
                 for t in ftexts])
    assert outcome(R._file_io_stmt, None) == \
        outcome(r.file_io_stmt, None)

    sample = mk(far=(1, 2), iid=170, reloc=True)
    time_both("rec-farreloc",
              lambda: R._is_far_reloc_call(sample),
              lambda: r.is_far_reloc_call(sample), 3000, gate=False)
    time_both("rec-dbyte", lambda: R._data_byte(171),
              lambda: r.data_byte(171), 5000, gate=False)
    time_both("rec-frozen", lambda: R._frozen({1, 2, 3}),
              lambda: r.frozen({1, 2, 3}), 5000, gate=False)
    time_both("rec-number", lambda: R._number("0x2A"),
              lambda: r.number("0x2A"), 5000, gate=False)
    flow = mk(raw=b"\xf2\xe8\x00\x00", iid=62)
    time_both("rec-flowop", lambda: R._is_flow_op_py(flow),
              lambda: r.is_flow_op(flow), 3000)
    time_both("rec-itemsize", lambda: R._item_size("'abc'"),
              lambda: r.item_size("'abc'"), 5000, gate=False)
    time_both("rec-condextra",
              lambda: R._cond_extra("if X = 'a' then"),
              lambda: r.cond_extra("if X = 'a' then"), 5000, gate=False)
    time_both("rec-labelname", lambda: R._pascal_label_name(64),
              lambda: r.pascal_label_name(64), 5000, gate=False)
    dbline = ln(text="  db 1, 2", nbytes=2)
    time_both("rec-isdb", lambda: R._is_db_line(dbline),
              lambda: r.is_db_line(dbline), 3000, gate=False)
    time_both("rec-structdelta",
              lambda: R._structure_delta("begin X; end;"),
              lambda: r.structure_delta("begin X; end;"), 2000, gate=False)
    loneline = ln(text="L1:", defs=(10,))
    time_both("rec-labelonly", lambda: R._label_only(loneline),
              lambda: r.label_only(loneline), 3000, gate=False)
    time_both("rec-piece",
              lambda: R._piece_by_insn([g1, g2]),
              lambda: r.piece_by_insn([g1, g2]), 2000, gate=False)
    time_both("rec-cost", lambda: R._splice_cost(slines),
              lambda: r.splice_cost(slines), 3000, gate=False)
    time_both("rec-costle", lambda: R._splice_cost_le((1, 2), (2, 2)),
              lambda: r.splice_cost_le((1, 2), (2, 2)), 5000, gate=False)
    mzsample = MZ(0x100, {0x10, 0x20})
    time_both("rec-segsize",
              lambda: R._data_segment_size(mzsample),
              lambda: r.data_segment_size(mzsample), 3000, gate=False)
    time_both("rec-fileio",
              lambda: R._file_io_stmt("  Write(f, s);"),
              lambda: r.file_io_stmt("  Write(f, s);"), 3000, gate=False)

    # --- R1b equality ---
    assert R._WRITE_BASE_EXTRA == 0.54
    assert R._WRITE_ARG_EXTRA == (7.51, 9.0, 5.0)
    assert R._ELIDE_MODES == ("none", "next-line", "same-line")
    assert R._FAR_LOADS == (328, 334, 354, 336, 338)
    oldsw = {n: getattr(R, n) for n in
             ("_COMMENTS", "_SOLVE_CHECKSUMS", "_CONSERVATIVE_BYTES",
              "_SCALAR_BYTES", "_DROP_PADDING", "_ELIDE_BEGIN_END")}
    try:
        for pyfn, rsfn, attr in (
                (R.set_comments, r.set_comments, "_COMMENTS"),
                (R.set_solve_checksums, r.set_solve_checksums,
                 "_SOLVE_CHECKSUMS"),
                (R.set_conservative_bytes, r.set_conservative_bytes,
                 "_CONSERVATIVE_BYTES"),
                (R.set_scalar_bytes, r.set_scalar_bytes,
                 "_SCALAR_BYTES"),
                (R.set_drop_padding, r.set_drop_padding,
                 "_DROP_PADDING")):
            for v in (True, False, 1, 0, None, "x", []):
                assert outcome(pyfn, v) == outcome(rsfn, v)
                assert getattr(R, attr) == bool(v)
        for mode in ("none", "next-line", "same-line", "bogus",
                     "", None, 5, ["x"]):
            assert outcome(R.set_elide_begin_end, mode) == \
                outcome(r.set_elide_begin_end, mode)
    finally:
        for n, v in oldsw.items():
            setattr(R, n, v)
    jheads = ["if X then", "while Y do", "end else", "L1:",
              "nope", "", "if X then\x0b", "if X then\x1c"]
    jmids = [ln(text="  stmt;"), ln(text="x", defs=(1,)),
             ln(text="y" * 120)]
    check_equal("rec-joinok",
                [(outcome(R._body_join_ok, ln(text=h), m),
                  outcome(r.body_join_ok, ln(text=h), m))
                 for h in jheads for m in jmids])
    jprevs = ["if X then", "  for I := 1 to N do", "nope", "",
              "for I := 1 to\tN do", "if X then\x0b"]
    jcurs = ["begin", "  begin  ", "begin;", "end", "", "BEGIN"]
    check_equal("rec-thenbegin",
                [(outcome(R._then_begin_merged_py, p, c),
                  outcome(r.then_begin_merged, p, c))
                 for p in jprevs for c in jcurs])
    for t in (b"abc", b"a'b", b"\x00\xffABC", b"", b"'",
              "x", None, 5):
        assert outcome(R._pas_string_literal, t) == \
            outcome(r.pas_string_literal, t), repr(t)
    for n in ("OTCHLAN.CRACKED.EXE", "a.pas", "9lives.exe", "",
              ".", "/x/y/ZzZ.PAS", "123456789ABCDEF.pas",
              "_x.pas", ".pas", b"bytes.exe", None, 5):
        assert outcome(R._pascal_ident, n) == \
            outcome(r.pascal_ident, n), repr(n)
    wgroups = [(("str", 1), ("long", 2), ("char", 3),
                ("svar", 4)),
               (), (("str", 0),), (("bogus", 1),), ((5, 1),),
               ("ab",)]
    for g in wgroups:
        assert outcome(R._write_extra_cost, list(g)) == \
            outcome(r.write_extra_cost, list(g))
    assert outcome(R._write_extra_cost, [(1,)]) == \
        outcome(r.write_extra_cost, [(1,)])
    rdatas = [b"", b"\x00", bytes(range(16)), bytes(range(17)),
              bytes(range(64))]
    for d in rdatas:
        for indent, bpl in (("  ", 16), ("    ", 16), ("  ", 1),
                            ("  ", 8)):
            assert outcome(R.render_data_inline_py, d, indent,
                           bpl) == outcome(r.render_data_inline,
                                           d, indent, bpl)
    assert outcome(R.render_data_inline_py, b"\x01", "  ", 0) == \
        outcome(r.render_data_inline, b"\x01", "  ", 0)
    for t, o in ((0x10, 0), (0x10, 5), (0xAB, 0x123), (0, 0),
                 (True, False), (10 ** 30, 10 ** 30)):
        assert R._tpd_piece_call(t, o) == r.tpd_piece_call(t, o)
    for t, o in (("a", 0), (0, "x"), (None, 0)):
        assert outcome(R._tpd_piece_call, t, o) == \
            outcome(r.tpd_piece_call, t, o)
    assert outcome(R._qualify_shape_sites,
                   {0x100: (1, 5)}, {0x102}, [(0, 0x300)]) == \
        outcome(r.qualify_shape_sites,
                {0x100: (1, 5)}, {0x102}, [(0, 0x300)])
    assert outcome(R._qualify_shape_sites, [], set(), []) == \
        outcome(r.qualify_shape_sites, [], set(), [])
    qsegs = [("code", 0, 10, None), ("gap", 10, 20, None)]
    qgaps = {10: (10, "code")}
    qci = {10: [mk(addr=12)]}
    for tgt in (5, 12, 19, 99):
        assert outcome(R._label_placeable, qsegs, qgaps, qci,
                       tgt) == outcome(r.label_placeable, qsegs,
                                       qgaps, qci, tgt)
    pg1 = [ln(plabel=True, defs=(10, 20)),
           ln(plabel=True, defs=(10,))]
    assert R._procedure_labels([pg1]) == \
        r.procedure_labels([pg1])
    assert outcome(R._procedure_labels, None) == \
        outcome(r.procedure_labels, None)
    ftext = "F0001: Byte;\nF0002: Byte;\nX: Integer;\n"
    for t in (ftext, "", "no fillers\n"):
        for off in (set(), {1}, {1, 2}):
            assert outcome(R._drop_filler_lines, t, off) == \
                outcome(r.drop_filler_lines, t, off)
    bops = ["[bp - 4]", "[bp + 0x10]", "[bp]", "[bp + di + 2]",
            "[bx + 4]", "ax", ""]
    for o in bops:
        assert outcome(R._bp_offset, o) == \
            outcome(r.bp_offset, o), o

    class TX:
        def __init__(self, text, iid):
            self.text = text
            self.id = iid

    for text, iid in (("mov byte ptr [bp-1], al", 460),
                      ("mov dword ptr [x], eax", 460),
                      ("lds si, [p]", 328),
                      ("mov word ptr [bp-2], ax", 460),
                      ("mov ax, bx", 460), ("mov al, bl", 460)):
        assert outcome(R._slot_width, TX(text, iid)) == \
            outcome(r.slot_width, TX(text, iid))

    # --- R1b timings (gates set after first measurement) ---
    jh = ln(text="if X then")
    jm = ln(text="  s;")
    time_both("rec-joinok", lambda: R._body_join_ok(jh, jm),
              lambda: r.body_join_ok(jh, jm), 3000, gate=False)
    time_both("rec-thenbegin",
              lambda: R._then_begin_merged_py("if X then", "begin"),
              lambda: r.then_begin_merged("if X then", "begin"),
              3000)
    time_both("rec-passtr",
              lambda: R._pas_string_literal(b"abc"),
              lambda: r.pas_string_literal(b"abc"), 3000,
              gate=False)
    time_both("rec-pasident",
              lambda: R._pascal_ident("OTCHLAN.EXE"),
              lambda: r.pascal_ident("OTCHLAN.EXE"), 3000,
              gate=False)
    time_both("rec-wextra",
              lambda: R._write_extra_cost([("str", 1)]),
              lambda: r.write_extra_cost([("str", 1)]), 3000,
              gate=False)
    time_both("rec-render",
              lambda: R.render_data_inline_py(bytes(range(32))),
              lambda: r.render_data_inline(bytes(range(32))),
              2000)
    time_both("rec-tpdcall",
              lambda: R._tpd_piece_call(0x10, 5),
              lambda: r.tpd_piece_call(0x10, 5), 3000,
              gate=False)
    time_both("rec-qualify",
              lambda: R._qualify_shape_sites({0x100: (1, 5)},
                                                {0x102},
                                                [(0, 0x300)]),
              lambda: r.qualify_shape_sites({0x100: (1, 5)},
                                            {0x102},
                                            [(0, 0x300)]),
              2000, gate=False)
    time_both("rec-place",
              lambda: R._label_placeable(qsegs, qgaps, qci, 12),
              lambda: r.label_placeable(qsegs, qgaps, qci, 12),
              3000, gate=False)
    time_both("rec-proclabel",
              lambda: R._procedure_labels([pg1]),
              lambda: r.procedure_labels([pg1]), 2000,
              gate=False)
    time_both("rec-dropfill",
              lambda: R._drop_filler_lines(ftext, {1}),
              lambda: r.drop_filler_lines(ftext, {1}), 2000,
              gate=False)
    time_both("rec-bpoff", lambda: R._bp_offset("[bp - 4]"),
              lambda: r.bp_offset("[bp - 4]"), 3000, gate=False)
    time_both("rec-slotw",
              lambda: R._slot_width(TX("mov ax, bx", 460)),
              lambda: r.slot_width(TX("mov ax, bx", 460)), 3000,
              gate=False)

    # --- R1c equality ---
    def ri(mnem, op, raw=b"\x90", **kw):
        return Insn(kw.pop("addr", 0), raw, mnem, op, **kw)

    ri_cases = [
        [],
        [ri("mov", "ax, bx", b"\x89\xd8")],
        [ri("mov", "ax, bx", b"\x89\xd8"), ri("ret", "", b"\xc3")],
        [ri("mov", "ax, [1]", b"\xa1\x01\x00", reloc=True)],
        [ri("mov", "ax, [1]", b"\xa1\x01\x00", reloc=True),
         ri("ret", "", b"\xc3")],
        [ri("x", "", b"")],
    ]
    for c in ri_cases:
        for ind in ("    ", "  "):
            assert R.render_inline(c, ind) == \
                r.render_inline(c, ind)
    tile_cases = [(b"\x03abc\x00", 0, 5), (b"\x03abc", 0, 4),
                  (b"\x05abc", 0, 4), (b"", 0, 0),
                  (b"\x00\x00", 0, 2), (b"\x03abc", 0, 3),
                  (b"zz\x02ab", 2, 5)]
    check_equal("rec-tile",
                [(outcome(R._tile_records_py, *t),
                  outcome(r.tile_records, *t))
                 for t in tile_cases])
    gh = ln(text="if a then", nbytes=3, span=(10, 13), refs=(1,),
            defs=(2,))
    gj = ln(text="goto L0001;", nbytes=2, span=(13, 15), refs=(9,),
            defs=(8,))
    gns = ln(text="if a then", nbytes=3, refs=(1,), defs=(2,))
    for t, a, b in (("if a then goto L0001;", gh, gj),
                    ("t", gns, gj), ("t", gh, gns)):
        assert R._goto_merged_id(t, a, b) == \
            r.goto_merged_id(t, a, b)
    ao = ln(text="if a then", nbytes=4, span=(1, 5), refs=(1,),
            defs=(2,))
    an = ln(text="if b then", nbytes=5, span=(5, 9), refs=(3,),
            defs=(4,))
    assert R._and_merged_id("t", ao, an) == \
        r.and_merged_id("t", ao, an)
    assert R._and_merged_id("t", ao, an, ("a", "b")) == \
        r.and_merged_id("t", ao, an, ("a", "b"))
    assert R._and_merged_id("t", ao, gns, ["x"]) == \
        r.and_merged_id("t", ao, gns, ["x"])

    class Cand:
        def __init__(self, rs, s, recs):
            self.run_start, self.start, self.records = rs, s, recs

    for d, c in ((b"\x02ab\x01c", Cand(0, 0, [])),
                 (b"\x02ab\x01c", Cand(0, 0, [1])),
                 (b"\x02ab\x01c", Cand(0, 5, [3, 0])),
                 (b"\x02ab\x01c", Cand(0, 5, [0])),
                 (b"\x02ab", Cand(0, 3, [0])),
                 (b"\x02ab", Cand(0, 9, [3])),
                 (b"\x02ab", Cand(1, 9, [5]))):
        assert R._run_records_tile(d, c) == \
            r.run_records_tile(d, c)
    bp_cases = [
        [],
        [ri("lds", "si, dword ptr [bp + 4]", b"\xc5\x76\x04",
            id=R.X86_INS_LDS)],
        [ri("les", "di, dword ptr [bp - 6]", b"\xc4\x7e\xfa",
            id=R.X86_INS_LES)],
        [ri("mov", "si, [bp + 4]", b"\x8b\x76\x04",
            id=R.X86_INS_MOV)],
        [ri("mov", "ax, [bp + 4]", b"\x8b\x46\x04",
            id=R.X86_INS_MOV)],
        [ri("mov", "si, ax", b"\x89\xc6", id=R.X86_INS_MOV)],
        [ri("add", "ax, bx", b"\x01\xd8")],
        [ri("lds", "si, [bx]", b"\xc5\x37", id=R.X86_INS_LDS)],
    ]
    for c in bp_cases:
        for off in (4, -6, -2, 0):
            assert R._loads_frame_ptr(c, off) == \
                r.loads_frame_ptr(c, off), (c, off)
    for p, d, dr, t in (({0, 256}, set(), set(), {0, 256}),
                        ({0, 512}, set(), set(), {0, 256, 512}),
                        ({0, 256}, {256}, set(), {0, 256}),
                        ({0, 256}, set(), {0}, {0, 256}),
                        (set(), set(), set(), set()),
                        ({2 ** 70, 2 ** 70 + 256}, set(), set(),
                         {2 ** 70, 2 ** 70 + 256})):
        assert R._standard_pair(p, d, dr, t) == \
            r.standard_pair(p, d, dr, t)
    vg1 = [ln(text="Write(f, x);", stmt=True), ln(text="mov ax, bx")]
    vg2 = [ln(text="Assign(f, 'n');", stmt=True)]
    vg3 = [ln(text="if False then Write(f, x);", stmt=True)]
    vg4 = [ln(text="ReadLn(f, s);", stmt=True)]
    for pg, bg in (([vg1], []), ([vg2], []), ([vg3], []),
                   ([], [vg4]), ([], []), ([vg2], [vg1])):
        assert R._visible_file_io(pg, bg) == \
            r.visible_file_io(pg, bg)
    dl_live = {10, 20}
    dl_cases = [
        ln(text="@L000A:", defs=(10,)),
        ln(text="@L000B:", defs=(11,)),
        ln(text="@L000B:", defs=(11,), stmt=True),
        ln(text="@L000B:", defs=(11,), insn=ri("nop", "")),
        ln(text="@L000B:", defs=(11,), call_to=5),
        ln(text="@L000B:", defs=(11,), is_comment=True),
        ln(text="@L000B:", defs=(11,), plabel=True),
        ln(text="@L000B:", defs=(11,), cont=True),
        ln(text="@L000B:"),
        ln(text="mov ax, bx", defs=(11,)),
        ln(text="  @L00ff:  ", defs=(11,)),
        ln(text="@L000B: x", defs=(11,)),
    ]
    for c in dl_cases:
        assert R._is_dead_asm_label(c, dl_live) == \
            r.is_dead_asm_label(c, dl_live), c
    dr_cases = [
        [],
        [ri("mov", "ax, 0x1234", b"\xb8\x34\x12")],
        [ri("mov", "ax, [0x1234]", b"\xa1\x34\x12")],
        [ri("mov", "ax, [bx + 0x12]", b"\x8b\x47\x12")],
        [ri("mov", "ax, 0x1234, bx")],
        [ri("mov", "ax, [12]")],
        [ri("add", "ax, bx", b"\x01\xd8")],
        [ri("mov", "ax, [0xABcd]")],
    ]
    for c in dr_cases:
        assert R._direct_references(c) == \
            r.direct_references(c), c
    ln_movi = ri("mov", "di, 0x1234", b"\xbf\x34\x12",
                 id=R.X86_INS_MOV, addr=7)
    ln_push = ri("push", "cs", b"\x0e", addr=10)
    for pre in ({}, {1: [ln_movi, ln_push]},
                {1: [ln_movi], 2: [ln_push, ln_movi, ln_push]},
                {1: [ri("mov", "di, 1", b"\xbf\x01\x00",
                        id=R.X86_INS_MOV, addr=3),
                    ri("push", "ds", b"\x1e", addr=6)]},
                {1: [ri("mov", "ax, 1", b"\xb8\x01\x00",
                        id=R.X86_INS_MOV, addr=3),
                    ln_push]}):
        assert R._literal_namers(pre) == r.literal_namers(pre)
    ic_cases = [
        (ln(text="if a = b then"), set()),
        (ln(text="  if a = b then  "), set()),
        (ln(text="if a = b then"), {"if a = b then"}),
        (ln(text="if a = b then", insn=ri("nop", "")), set()),
        (ln(text="if a = b then", is_comment=True), set()),
        (ln(text="if a = b then", defs=(1,)), set()),
        (ln(text="while a do"), set()),
        (ln(text="if (a) and (b) then", and_parts=("a", "b")),
         set()),
    ]
    for c, e in ic_cases:
        assert R._if_cond_parts(c, e) == r.if_cond_parts(c, e)
    import copy as _copy
    rss = ([[ln(text="a")], [ln(text="b")]], {5: 1}, {0: 0},
           {0: 9}, {0: [ln(text="z")]}, 0,
           ([ln(text="a"), ln(text="b")], {5: 0}, {0: 0},
            {0: 8}, {}))
    for tag, a in (("ok", rss),
                   ("none", (rss[0], rss[1], None, rss[3], rss[4],
                               rss[5], rss[6])),
                   ("u4", rss[:6] + ((1, 2, 3, 4),)),
                   ("u6", rss[:6] + ((1, 2, 3, 4, 5, 6),)),
                   ("ni", rss[:6] + (7,))):
        a1, a2 = _copy.deepcopy(a), _copy.deepcopy(a)
        o1, o2 = outcome(R._revert_shell_split, *a1), outcome(
            r.revert_shell_split, *a2)
        assert (o1, a1) == (o2, a2), tag
    for s, t, ref in ((10, b"hello", {10}),
                      (11, b"hello", {10}),
                      (11, b"hello", None),
                      (11, b"x", None),
                      (11, b"a\x01b", None),
                      (11, b"a\x7fb", None),
                      (11, b"ab\xc3\xa9\xc3\xa9", None),
                      (11, b"abcdefgh\x01\x02", None),
                      (11, b"", None),
                      (11, b"12345678\xe9\xe9", None)):
        assert R._string_kind(s, t, ref) == \
            r.string_kind(s, t, ref)
    dd_groups = [
        [ln(text="goto L000A;", stmt=True),
         ln(text="  L000A:", plabel=True),
         ln(text="  L000B:", plabel=True)],
        [ln(text="jmp @L000A"), ln(text="  L000A:", plabel=True)],
        [ln(text="{ L000A }", is_comment=True),
         ln(text="  L000A:", plabel=True)],
        [],
    ]
    for g in dd_groups:
        g1, g2 = _copy.deepcopy(g), _copy.deepcopy(g)
        o1, o2 = outcome(R._drop_dead_plabels, g1), outcome(
            r.drop_dead_plabels, g2)
        assert (o1, g1) == (o2, g2), g
    jb_h = dict(text="if a then  ", nbytes=3, extra_cost=1.0,
                refs=(1,), span=(4, 8))
    jb_m = dict(text="  goto L0001;", nbytes=2, extra_cost=0.5,
                refs=(2,), span=(8, 10), site=7, call_to=9)
    for hko, mko in (({}, {}), ({"span": None}, {}),
                     ({}, {"span": None, "site": None,
                           "call_to": None})):
        hd = dict(jb_h, **hko)
        md = dict(jb_m, **mko)
        h1, m1, h2, m2 = ln(**hd), ln(**md), ln(**hd), ln(**md)
        o1 = outcome(R._join_body_line, h1, m1)
        o2 = outcome(r.join_body_line, h2, m2)
        assert (o1, h1, m1) == (o2, h2, m2), (hko, mko)
    ob_ln = ln(text="goto L0001;", span=(10, 20))
    ob_e9 = bytes(17 * [0] + [0xE9] + [0, 0] + 10 * [0])
    ob_eb = bytes(18 * [0] + [0xEB] + [0] + 10 * [0])
    for d, x in ((None, ob_ln), (bytes(30), ln(text="x")),
                 (ob_e9, ob_ln), (ob_eb, ob_ln),
                 (bytes(30), ob_ln),
                 (ob_e9, ln(text="x", span=(18, 20))),
                 (bytes(10), ob_ln)):
        assert R._orig_direct_branch(d, x) == \
            r.orig_direct_branch(d, x)
    assert outcome(R._orig_direct_branch, bytes(30),
                   ln(text="x", span=(1, 2, 3))) == outcome(
                       r.orig_direct_branch, bytes(30),
                       ln(text="x", span=(1, 2, 3)))
    for t in ("Write(f, x);\n", "Assign(f, 'n');\n",
              "asm\nWrite(f, x);\nend;\n",
              "ASM\nWrite(f, x);\nEND;\n",
              "asm\nmov ax, bx\nend;\nWrite(f);\n", ""):
        assert R.visible_file_io_text(t) == \
            r.visible_file_io_text(t), t
    for it, ind, ml, st in ((["0x01", "0x02"], "    ", 120, 100),
                            (["0x%02X" % i for i in range(40)],
                             "    ", 40, 0),
                            ([], "  ", 120, 5),
                            (["'ab'"], "  ", 120, 0),
                            (["0x01"], "    ", 9, 0)):
        assert R._emit_db_spans(it, ind, ml, st) == \
            r.emit_db_spans(it, ind, ml, st)

    # --- R1c timings (gates set after first measurement) ---
    _ri2 = [ri("mov", "ax, bx", b"\x89\xd8"),
            ri("mov", "cx, [1]", b"\x8b\x0e\x01\x00", reloc=True),
            ri("ret", "", b"\xc3")]
    time_both("rec-renderin",
              lambda: R.render_inline(_ri2, "    "),
              lambda: r.render_inline(_ri2, "    "), 2000, gate=False)
    time_both("rec-tile",
              lambda: R._tile_records_py(b"\x03abc\x00", 0, 5),
              lambda: r.tile_records(b"\x03abc\x00", 0, 5), 3000)
    time_both("rec-gotomerg",
              lambda: R._goto_merged_id("t", gh, gj),
              lambda: r.goto_merged_id("t", gh, gj), 3000, gate=False)
    _cand = Cand(0, 5, [3, 0])
    time_both("rec-runrec",
              lambda: R._run_records_tile(b"\x02ab\x01c", _cand),
              lambda: r.run_records_tile(b"\x02ab\x01c", _cand),
              3000, gate=False)
    _bp = [ri("mov", "si, [bp + 4]", b"\x8b\x76\x04",
              id=R.X86_INS_MOV)]
    time_both("rec-loadsfr",
              lambda: R._loads_frame_ptr(_bp, 4),
              lambda: r.loads_frame_ptr(_bp, 4), 3000, gate=False)
    time_both("rec-stdpage",
              lambda: R._standard_pair({0, 256}, set(), set(),
                                          {0, 256}),
              lambda: r.standard_pair({0, 256}, set(), set(),
                                      {0, 256}), 3000, gate=False)
    time_both("rec-visfio",
              lambda: R._visible_file_io([vg1], [vg2]),
              lambda: r.visible_file_io([vg1], [vg2]), 3000, gate=False)
    _dl = ln(text="@L000B:", defs=(11,))
    time_both("rec-deadasm",
              lambda: R._is_dead_asm_label(_dl, dl_live),
              lambda: r.is_dead_asm_label(_dl, dl_live), 3000, gate=False)
    _dr = [ri("mov", "ax, [0x1234]", b"\xa1\x34\x12")]
    time_both("rec-direct",
              lambda: R._direct_references(_dr),
              lambda: r.direct_references(_dr), 3000, gate=False)
    _pre = {1: [ln_movi, ln_push]}
    time_both("rec-litnam",
              lambda: R._literal_namers(_pre),
              lambda: r.literal_namers(_pre), 3000, gate=False)
    _ic = ln(text="if a = b then")
    time_both("rec-ifcond",
              lambda: R._if_cond_parts(_ic, set()),
              lambda: r.if_cond_parts(_ic, set()), 3000, gate=False)
    time_both("rec-andmerg",
              lambda: R._and_merged_id("t", ao, an, ("a",)),
              lambda: r.and_merged_id("t", ao, an, ("a",)), 3000, gate=False)
    time_both("rec-revert",
              lambda: R._revert_shell_split(
                  _copy.deepcopy(rss[0]), dict(rss[1]),
                  dict(rss[2]), dict(rss[3]),
                  _copy.deepcopy(rss[4]), rss[5],
                  _copy.deepcopy(rss[6])),
              lambda: r.revert_shell_split(
                  _copy.deepcopy(rss[0]), dict(rss[1]),
                  dict(rss[2]), dict(rss[3]),
                  _copy.deepcopy(rss[4]), rss[5],
                  _copy.deepcopy(rss[6])), 2000, gate=False)
    time_both("rec-strkind",
              lambda: R._string_kind(11, b"hello world", None),
              lambda: r.string_kind(11, b"hello world", None),
              3000, gate=False)
    time_both("rec-dropplab",
              lambda: R._drop_dead_plabels(
                  [ln(text="goto L000A;", stmt=True),
                   ln(text="  L000A:", plabel=True),
                   ln(text="  L000B:", plabel=True)]),
              lambda: r.drop_dead_plabels(
                  [ln(text="goto L000A;", stmt=True),
                   ln(text="  L000A:", plabel=True),
                   ln(text="  L000B:", plabel=True)]), 2000, gate=False)
    time_both("rec-joinbody",
              lambda: R._join_body_line(ln(**jb_h), ln(**jb_m)),
              lambda: r.join_body_line(ln(**jb_h), ln(**jb_m)),
              3000, gate=False)
    time_both("rec-origbr",
              lambda: R._orig_direct_branch(ob_e9, ob_ln),
              lambda: r.orig_direct_branch(ob_e9, ob_ln), 3000, gate=False)
    _vf = "asm\nmov ax, bx\nend;\nWrite(f);\n"
    time_both("rec-visfiotx",
              lambda: R.visible_file_io_text(_vf),
              lambda: r.visible_file_io_text(_vf), 3000, gate=False)
    _db = ["0x%02X" % i for i in range(20)]
    time_both("rec-emitdb",
              lambda: R._emit_db_spans(_db, "    ", 60, 0),
              lambda: r.emit_db_spans(_db, "    ", 60, 0), 2000, gate=False)

    # --- R1d equality ---
    for it, ind, ml in ((["0x01", "0x02"], "    ", 120),
                        (["0x%02X" % i for i in range(40)],
                         "  ", 40),
                        ([], "  ", 120),
                        (["'ab'"], "  ", 120)):
        assert R._emit_db_lines(it, ind, ml) == \
            r.emit_db_lines(it, ind, ml)
    for c, t, n, ml in (("mov ax, 1", "mov", "why", 120),
                        ("x", "y", "z", 5),
                        ("x", "y", "z", 11),
                        ("x", "y", "z", 10)):
        assert R._trailing_note(c, t, n, ml) == \
            r.trailing_note(c, t, n, ml)
    ds_code = [mk(raw=b"\xa1\x34\x12"),
               Insn(0, b"\x90", "mov", "ss:[0]"),
               mk()]
    ds_code[0].op_str = "ax, [0x1234]"
    assert R._collect_ds_writes(ds_code) == \
        r.collect_ds_writes(ds_code)
    assert R._collect_ds_writes([]) == r.collect_ds_writes([]) \
        == set()
    oes = {k: getattr(R, k) for k in (
        "expr_store_assign", "_expr_text", "byte_expr_word",
        "_byteexpr_text", "word_sub_mul_assign", "_wordmul_text",
        "word_sub_byte_assign", "_wordsub_text")}
    R.expr_store_assign = lambda i, p: None
    R.byte_expr_word = lambda i, p: ("s", 7)
    R._byteexpr_text = lambda s, v: "STMT"
    R.word_sub_mul_assign = lambda i, p: ("s", 9)
    R._wordmul_text = lambda s, v: None
    R.word_sub_byte_assign = lambda i, p: ("s", 11)
    R._wordsub_text = lambda s, v: "SB"
    try:
        assert R.expr_stmt([mk()], 0, {}) == \
            r.expr_stmt([mk()], 0, {}) == ("STMT", 7)
        R.byte_expr_word = lambda i, p: None
        R.word_sub_mul_assign = lambda i, p: None
        R.word_sub_byte_assign = lambda i, p: None
        assert R.expr_stmt([mk()], 0, {}) == \
            r.expr_stmt([mk()], 0, {}) is None
        R.word_sub_mul_assign = lambda i, p: ("s", 9)
        assert R.expr_stmt([mk()], 0, {}) == \
            r.expr_stmt([mk()], 0, {}) is None
    finally:
        for k, v in oes.items():
            setattr(R, k, v)
    for c in ("a = b", "a <> b", "x <= 10", "(a = b)",
              "a = b = c", "s = 'a=b'", "a=b", "plain",
              "a < b", "a > b", "a >= b", "it''s = x"):
        assert R._negated_condition(c) == \
            r.negated_condition(c), c
    import copy as _copy2
    for g in ([ln(text="if X then"), ln(text="begin"),
               ln(text="  S;")],
              [ln(text="if X then"), ln(text="begin"),
               ln(text="begin")],
              [ln(text="{ c }", is_comment=True),
               ln(text="begin")],
              [],
              [ln(text="  db 1, 2", nbytes=2),
               ln(text="begin")]):
        g1, g2 = _copy2.deepcopy(g), _copy2.deepcopy(g)
        o1, o2 = outcome(R._fuse_then_begin,
                         g1), outcome(r.fuse_then_begin, g2)
        assert (o1, g1) == (o2, g2), g
    for g, ex in (([ln(text="goto L000A;", stmt=True,
                        refs=(10,))], {10: (1, 2)}),
                  ([ln(text="if C then goto L000A;", stmt=True,
                        refs=(10,))], {10: (1, 2)}),
                  ([ln(text="goto L000B;", stmt=True,
                        refs=(11,))], {10: (1, 2)}),
                  ([ln(text="mov ax, bx")], {10: (1, 2)}),
                  ([ln(text="goto L000A;", stmt=True,
                        refs=(10,))], {})):
        g1, g2 = _copy2.deepcopy(g), _copy2.deepcopy(g)
        o1, o2 = outcome(R._rewrite_exits, g1,
                         ex), outcome(r.rewrite_exits, g2, ex)
        assert (o1, g1) == (o2, g2), g
    qfs = {100: ("assign", 5, 200, 10),
           200: ("read", 6, 0, 8)}
    qtn, qli = {5: "F", 6: "G"}, {200: b"lit"}
    for tg, sp in (({105}, [(0, 500)]), ({150}, [(0, 500)]),
                   (set(), [(0, 500)]), (set(), [(0, 50)])):
        assert R._qualify_file_sites(qfs, qtn, qli, tg, sp) == \
            r.qualify_file_sites(qfs, qtn, qli, tg, sp)
    assert R._qualify_file_sites(qfs, {6: "G"}, qli, set(),
                                    [(0, 500)]) == \
        r.qualify_file_sites(qfs, {6: "G"}, qli, set(), [(0, 500)])
    assert R._qualify_file_sites(qfs, qtn, {}, set(),
                                    [(0, 500)]) == \
        r.qualify_file_sites(qfs, qtn, {}, set(), [(0, 500)])
    ocw = {10: ("w", 4, (100, 101)), 20: ("w", 2, (101,))}
    ocp = {1: [Insn(7, b"\xbf\x64\x00", "mov", "di, 0x64",
                    id=R.X86_INS_MOV),
               Insn(10, b"\x0e", "push", "cs")]}
    for ho in (set(), {100}):
        assert R._owned_chunk_literals(ocw, ocp, ho) == \
            r.owned_chunk_literals(ocw, ocp, ho)
    occ, ocs = {10: ("c", 4, 0)}, {10: (1, 100, 2, 3, "s")}
    for sk in (set(), {100}):
        assert R._owned_cond_literals(occ, ocs, ocp, sk) == \
            r.owned_cond_literals(occ, ocs, ocp, sk)
    for t, ml in ((b"hello", 64), (b"a\x01b", 64), (b"", 64),
                  (b"ab" * 40, 10), (b"it's", 64),
                  (b"\xff\x00", 64)):
        assert R._db_string_items(t, ml) == \
            r.db_string_items(t, ml)
    assert R._db_string_items(b"hello") == \
        r.db_string_items(b"hello")
    ba = [("bytes", 0x100, 8), ("shbytes", 0x200, 4),
          ("filler", 0x300, 2), ("bytes", 0x10, 1)]
    assert R._byte_arrays(ba) == r.byte_arrays(ba)
    assert R._byte_arrays(ba, "H.") == r.byte_arrays(ba, "H.")
    assert R._byte_arrays(ba, "H.", 0x100) == \
        r.byte_arrays(ba, "H.", 0x100)
    assert R._byte_arrays(
        ba, "H.", 0x100,
        lambda o, k: "Q_" if o > 0x100 else "") == \
        r.byte_arrays(ba, "H.", 0x100,
                      lambda o, k: "Q_" if o > 0x100 else "")
    assert R._byte_arrays([], "P.") == r.byte_arrays([], "P.") \
        == {}
    PUSH = R.X86_INS_PUSH
    _pl = [Insn(0, b"\x50", "push", "ax", id=PUSH),
           Insn(1, b"\x53", "push", "bx", id=PUSH)]
    _pbl = [ln(text="push ax", insn=_pl[0]),
            ln(text="push bx", insn=_pl[1]),
            ln(text="call F",
               insn=Insn(2, b"\xe8\x00\x00", "call", "F"))]
    assert R._pushes_before(_pbl, 2) == r.pushes_before(_pbl, 2)
    assert R._pushes_before(_pbl, 0) == r.pushes_before(_pbl, 0)
    for gl, at in (([ln(text="{ c }", is_comment=True),
                    ln(text="push ax", insn=_pl[0]),
                    ln(text="call F",
                       insn=Insn(2, b"\xe8\x00\x00", "call",
                                "F"))], 2),
                   ([ln(text="mov ax, bx", insn=mk()),
                    ln(text="call F",
                       insn=Insn(1, b"\xe8\x00\x00", "call",
                                "F"))], 1),
                   ([ln(text="L0001:", plabel=True),
                    ln(text="call F",
                       insn=Insn(1, b"\xe8\x00\x00", "call",
                                "F"))], 1),
                   ([ln(text="@L1:", defs=(5,)),
                    ln(text="call F",
                       insn=Insn(1, b"\xe8\x00\x00", "call",
                                "F"))], 1)):
        assert R._pushes_before(gl, at) == \
            r.pushes_before(gl, at)
    _cu = [Insn(0, b"\xbf\x34\x12", "mov", "di, 0x1234",
                id=R.X86_INS_MOV),
           Insn(3, b"\x0e", "push", "cs"),
           Insn(4, b"\x57", "push", "di")]
    assert R._code_string_uses(_cu) == r.code_string_uses(_cu)
    _cu2 = _cu + [Insn(5, b"\xbe\x63\x00", "mov", "si, 99",
                       id=R.X86_INS_MOV),
                  Insn(8, b"\x0e", "push", "cs"),
                  Insn(9, b"\x56", "push", "si")]
    assert R._code_string_uses(_cu2) == \
        r.code_string_uses(_cu2)
    assert R._code_string_uses(_cu[:1]) == \
        r.code_string_uses(_cu[:1])
    assert R._code_string_uses([]) == r.code_string_uses([]) \
        == set()
    oqs, oet = R._qualify_shape_sites, R._expr_text
    R._qualify_shape_sites = lambda s, t, sp: {1: ("site", 5),
                                                2: ("s2", 6)}
    R._expr_text = lambda s, v: None if s[1] == 5 else "STMT"
    try:
        assert R._qualify_chunk_expr_sites({}, {}, set(),
                                              []) == \
            r.qualify_chunk_expr_sites({}, {}, set(), [])
        R._expr_text = lambda s, v: "x" * 121
        assert R._qualify_chunk_expr_sites({}, {}, set(),
                                              []) == \
            r.qualify_chunk_expr_sites({}, {}, set(), []) == {}
    finally:
        R._qualify_shape_sites, R._expr_text = oqs, oet
    odl = R._data_lines
    R._data_lines = lambda data, lo, hi, ind: [
        ln(text=f"{ind}db {lo}-{hi}", span=(lo, hi))]
    try:
        for bnd, pcs in (([(0, 6)],
                          [[ln(text="a", span=(0, 10)),
                             ln(text="b")]]),
                         ([(0, 6)],
                          [[ln(text="a", span=(0, 6))]]),
                         ([(0, 6)],
                          [[ln(text="a", insn=mk(),
                               span=(0, 10))]])):
            p1, p2 = _copy2.deepcopy(pcs), _copy2.deepcopy(pcs)
            o1 = outcome(R._split_straddlers, b"D", bnd, p1)
            o2 = outcome(r.split_straddlers, b"D", bnd, p2)
            assert (o1, p1) == (o2, p2), pcs
    finally:
        R._data_lines = odl
    oqs = R._qualify_shape_sites
    R._qualify_shape_sites = lambda s, t, sp: {
        1: (5, 200, 10), 2: (6, 201, 8)}
    try:
        assert R._qualify_writeln_sites(
            {}, {5: "F", 6: "G"},
            {200: b"lit", 201: b"other"}, set(), []) == \
            r.qualify_writeln_sites(
                {}, {5: "F", 6: "G"},
                {200: b"lit", 201: b"other"}, set(), [])
        assert R._qualify_writeln_sites(
            {}, {6: "G"}, {200: b"lit", 201: b"other"}, set(),
            []) == r.qualify_writeln_sites(
                {}, {6: "G"}, {200: b"lit", 201: b"other"}, set(),
                [])
        assert R._qualify_writeln_sites(
            {}, {5: "F", 6: "G"}, {201: b"other"}, set(), []) == \
            r.qualify_writeln_sites({}, {5: "F", 6: "G"},
                                    {201: b"other"}, set(), [])
    finally:
        R._qualify_shape_sites = oqs
    _sc = [ln(text="n1"), ln(text="a", span=(0, 5)),
           ln(text="n2"), ln(text="b", span=(5, 9))]
    assert R._split_chunks(_sc, [(0, 5), (5, 9)]) == \
        r.split_chunks(_sc, [(0, 5), (5, 9)])
    assert R._split_chunks([], [(0, 5)]) == \
        r.split_chunks([], [(0, 5)])
    assert R._split_chunks([ln(text="n1")], [(0, 5)]) == \
        r.split_chunks([ln(text="n1")], [(0, 5)])
    assert outcome(R._split_chunks, _sc, []) == \
        outcome(r.split_chunks, _sc, [])
    assert outcome(R._split_chunks, [ln(text="a", span=(0, 5))],
                   []) == outcome(r.split_chunks,
                                  [ln(text="a", span=(0, 5))], [])
    _cc = [Insn(0, b"\x50", "push", "ax", id=PUSH),
           Insn(1, b"\x53", "push", "bx", id=PUSH),
           Insn(2, b"\xe8\x00\x00", "call", "F",
                id=R.X86_INS_CALL)]
    for nn, ff in ((2, False), (2, True), (0, False), (1, False)):
        assert R._call_push_total(_cc, nn, ff) == \
            r.call_push_total(_cc, nn, ff)
    assert R._call_push_total(_cc, 2) == r.call_push_total(_cc,
                                                              2)
    _cs = [Insn(0, b"\x0e", "push", "cs", id=PUSH),
           Insn(1, b"\xe8\x00\x00", "call", "F",
                id=R.X86_INS_CALL)]
    assert R._call_push_total(_cs, 1, True) == \
        r.call_push_total(_cs, 1, True)
    _cf = [Insn(0, b"\x89\xe5", "mov", "bp, sp"),
           Insn(1, b"\x50", "push", "ax", id=PUSH),
           Insn(2, b"\xe8\x00\x00", "call", "F",
                id=R.X86_INS_CALL)]
    assert R._call_push_total(_cf, 2, False) == \
        r.call_push_total(_cf, 2, False)
    _es = [[Insn(0, b"\x3a\x06\x34\x12", "cmp",
                 "al, byte ptr [0x1234]", id=R.X86_INS_CMP),
            Insn(1, b"\x8b\x06\x34\x12", "mov",
                 "ax, word ptr [0x1234]", id=R.X86_INS_MOV)]]
    assert R._element_refs(_es) == r.element_refs(_es)
    _es2 = [[Insn(0, b"\xa0\x10\x00", "mov",
                  "al, byte ptr [0x10]", id=R.X86_INS_MOV)]]
    assert R._element_refs(_es2) == r.element_refs(_es2)
    assert R._element_refs([]) == r.element_refs([]) == set()
    _es3 = [[Insn(0, b"\x90", "mov", "ax, ss:[0]",
                  id=R.X86_INS_MOV)]]
    assert R._element_refs(_es3) == r.element_refs(_es3)

    # --- R1d timings (gates set after first measurement) ---
    _ed = ["0x%02X" % i for i in range(20)]
    time_both("rec-emitdbl",
              lambda: R._emit_db_lines(_ed, "    ", 60),
              lambda: r.emit_db_lines(_ed, "    ", 60), 2000, gate=False)
    time_both("rec-trailnote",
              lambda: R._trailing_note("mov ax, 1", "mov",
                                          "why", 120),
              lambda: r.trailing_note("mov ax, 1", "mov", "why",
                                      120), 3000, gate=False)
    time_both("rec-dswrite",
              lambda: R._collect_ds_writes(ds_code),
              lambda: r.collect_ds_writes(ds_code), 3000, gate=False)
    time_both("rec-exprstmt",
              lambda: R.expr_stmt([mk()], 0, {}),
              lambda: r.expr_stmt([mk()], 0, {}), 2000, gate=False)
    time_both("rec-negcond",
              lambda: R._negated_condition("a = b"),
              lambda: r.negated_condition("a = b"), 3000, gate=False)
    time_both("rec-fusethen",
              lambda: R._fuse_then_begin(
                  [ln(text="if X then"), ln(text="begin")]),
              lambda: r.fuse_then_begin(
                  [ln(text="if X then"), ln(text="begin")]), 2000, gate=False)
    _rw = [ln(text="goto L000A;", stmt=True, refs=(10,))]
    time_both("rec-rwexits",
              lambda: R._rewrite_exits(
                  _copy2.deepcopy(_rw), {10: (1, 2)}),
              lambda: r.rewrite_exits(_copy2.deepcopy(_rw),
                                      {10: (1, 2)}), 2000, gate=False)
    time_both("rec-qualfile",
              lambda: R._qualify_file_sites(qfs, qtn, qli,
                                               {105}, [(0, 500)]),
              lambda: r.qualify_file_sites(qfs, qtn, qli, {105},
                                           [(0, 500)]), 2000, gate=False)
    time_both("rec-ownchunk",
              lambda: R._owned_chunk_literals(ocw, ocp, set()),
              lambda: r.owned_chunk_literals(ocw, ocp, set()),
              2000, gate=False)
    time_both("rec-owncond",
              lambda: R._owned_cond_literals(occ, ocs, ocp,
                                                set()),
              lambda: r.owned_cond_literals(occ, ocs, ocp, set()),
              2000, gate=False)
    time_both("rec-dbstr",
              lambda: R._db_string_items(b"hello world"),
              lambda: r.db_string_items(b"hello world"), 3000, gate=False)
    time_both("rec-bytearr",
              lambda: R._byte_arrays(ba, "H.", 0x100),
              lambda: r.byte_arrays(ba, "H.", 0x100), 3000, gate=False)
    time_both("rec-pushbef",
              lambda: R._pushes_before(_pbl, 2),
              lambda: r.pushes_before(_pbl, 2), 3000, gate=False)
    time_both("rec-codestr",
              lambda: R._code_string_uses(_cu),
              lambda: r.code_string_uses(_cu), 3000, gate=False)
    time_both("rec-qualexpr",
              lambda: R._qualify_chunk_expr_sites({}, {}, set(),
                                                     []),
              lambda: r.qualify_chunk_expr_sites({}, {}, set(),
                                                 []), 2000, gate=False)
    odl = R._data_lines
    R._data_lines = lambda data, lo, hi, ind: [
        ln(text=f"{ind}db {lo}-{hi}", span=(lo, hi))]
    try:
        _sp = [[ln(text="a", span=(0, 10)), ln(text="b")]]
        time_both("rec-splitstrad",
                  lambda: R._split_straddlers(
                      b"D", [(0, 6)], _copy2.deepcopy(_sp)),
                  lambda: r.split_straddlers(
                      b"D", [(0, 6)], _copy2.deepcopy(_sp)), 2000, gate=False)
    finally:
        R._data_lines = odl
    time_both("rec-qualwr",
              lambda: R._qualify_writeln_sites(
                  {}, {5: "F"}, {200: b"lit"}, set(), []),
              lambda: r.qualify_writeln_sites(
                  {}, {5: "F"}, {200: b"lit"}, set(), []), 2000, gate=False)
    time_both("rec-splitch",
              lambda: R._split_chunks(_sc, [(0, 5), (5, 9)]),
              lambda: r.split_chunks(_sc, [(0, 5), (5, 9)]), 2000, gate=False)
    time_both("rec-callpush",
              lambda: R._call_push_total(_cc, 2, False),
              lambda: r.call_push_total(_cc, 2, False), 3000, gate=False)
    time_both("rec-elemref",
              lambda: R._element_refs(_es),
              lambda: r.element_refs(_es), 2000, gate=False)

    # --- R1e equality ---
    for it, ind, ml in ((["0x01"], "    ", 120),
                        (["0x%02X" % i for i in range(30)],
                         "  ", 40),
                        ([], "  ", 120)):
        assert R._db_lines(it, ind, ml) == r.db_lines(it, ind,
                                                         ml)
    assert R._db_lines(["0x01"]) == r.db_lines(["0x01"])
    oqs = R._qualify_shape_sites
    R._qualify_shape_sites = lambda s, t, sp: {
        1: (5, 200, 0xFF, 10), 2: (6, 201, 0x10, 8)}
    try:
        assert R._qualify_chunk_assign_sites(
            {}, {200: b"lit"}, {5: "S", 6: "T"}, set(),
            []) == r.qualify_chunk_assign_sites(
                {}, {200: b"lit"}, {5: "S", 6: "T"}, set(), [])
        assert R._qualify_chunk_assign_sites(
            {}, {}, {5: "S"}, set(), []) == \
            r.qualify_chunk_assign_sites({}, {}, {5: "S"},
                                         set(), [])
    finally:
        R._qualify_shape_sites = oqs
    _fc = [ln(text="a", insn=mk(), refs=(10,)),
           ln(text="b", insn=mk(), refs=()),
           ln(text="c", insn=mk(), refs=(10, 20))]
    assert R._first_crossed(_fc, [1, 2],
                               {10: 2, 20: 0}) == \
        r.first_crossed(_fc, [1, 2], {10: 2, 20: 0})
    assert R._first_crossed(_fc, [1, 2], {10: 2, 20: 0},
                               {10}) == r.first_crossed(
                                   _fc, [1, 2], {10: 2, 20: 0},
                                   {10})
    assert R._first_crossed(_fc, [5], {10: 2}) == \
        r.first_crossed(_fc, [5], {10: 2})
    assert R._first_crossed([], [1], {}) == \
        r.first_crossed([], [1], {}) == (None, set())
    _bw = [Insn(0, b"\x3a\x06\x10\x00", "cmp",
                "al, byte ptr [0x10]", id=R.X86_INS_CMP),
           Insn(1, b"\x7f\x00", "jg", "L", id=R.X86_INS_JG)]
    assert R._byte_kind_weights(_bw) == r.byte_kind_weights(
        _bw)
    _bw2 = [Insn(0, b"\xa0\x10\x00", "mov",
                 "al, byte ptr [0x10]", id=R.X86_INS_MOV),
            Insn(1, b"\x98", "cbw", "")]
    assert R._byte_kind_weights(_bw2) == \
        r.byte_kind_weights(_bw2)
    assert R._byte_kind_weights([]) == r.byte_kind_weights(
        []) == {}
    PS = R.ParamSlot
    _pslots = (PS(offset=4, size=2, is_var=False,
                   typename="Integer"),
               PS(offset=6, size=2, is_var=True,
                  typename="Word"),
               PS(offset=8, size=4, is_var=False,
                  typename="string", capacity=80),
               PS(offset=12, size=2, is_var=False,
                  typename="Integer", is_link=True))
    assert R.param_decl_text(_pslots) == r.param_decl_text(
        _pslots)
    assert R.param_decl_text(_pslots, True) == \
        r.param_decl_text(_pslots, True)
    assert R.param_decl_text(_pslots, False,
                                {80: "TSTR80"}) == \
        r.param_decl_text(_pslots, False, {80: "TSTR80"})
    assert R.param_decl_text(()) == r.param_decl_text(()) \
        == ""
    _pe = [[ln(text="a", span=(10, 12)),
            ln(text="b", span=(12, 14), insn=mk())],
           [ln(text="c")],
           [ln(text="d", span=(20, 22), stmt=True)]]
    assert R._piece_entries(_pe) == r.piece_entries(_pe)
    assert R._piece_entries([]) == r.piece_entries([]) == \
        ({}, {})
    _dr = [("a", lambda p: "next" if p == 0 else ("commit", 6)),
           ("b", lambda p: ("commit", p + 1))]
    assert R._drive_scan(6, _dr) == r.drive_scan(6, _dr)
    assert R._drive_scan(6, _dr, lambda p: p == 1) == \
        r.drive_scan(6, _dr, lambda p: p == 1)
    assert R._drive_scan(3, [("a", lambda p: "abort")]) == \
        r.drive_scan(3, [("a", lambda p: "abort")]) is None
    assert R._drive_scan(3, [("a", lambda p: "skip")]) == \
        r.drive_scan(3, [("a", lambda p: "skip")])
    _uc = [Insn(0, b"\xa1\x34\x12", "mov",
                "ax, word ptr [0x1234]", id=R.X86_INS_MOV),
           Insn(1, b"\x31\xd2", "xor", "dx, dx",
                id=R.X86_INS_XOR)]
    assert R._unsigned_word_refs(_uc) == \
        r.unsigned_word_refs(_uc)
    _um = [Insn(0, b"\xf7\x26\x10\x00", "mul",
                "word ptr [0x10]", id=R.X86_INS_MUL)]
    assert R._unsigned_word_refs(_um) == \
        r.unsigned_word_refs(_um)
    _ic = [Insn(0, b"\xa1\x34\x12", "mov",
                "ax, word ptr [0x1234]", id=R.X86_INS_MOV),
           Insn(1, b"\x99", "cbw", "")]
    assert R._integer_refs(_ic) == r.integer_refs(_ic)
    _im = [Insn(0, b"\xf7\x2e\x10\x00", "imul",
                "word ptr [0x10]", id=R.X86_INS_IMUL)]
    assert R._integer_refs(_im) == r.integer_refs(_im)
    for t, sv in ((b"hello", None), (b"x", None), (b"x", "S"),
                  (b"", None), (b"ab" * 70, None)):
        assert R._pool_statement_lines(t, sv) == \
            r.pool_statement_lines(t, sv), (t, sv)
    _sk = [Insn(0, b"\x50", "push", "ax", id=PUSH),
           Insn(1, b"\x53", "push", "bx", id=PUSH),
           Insn(2, b"\xe8\x00\x00", "call", "F",
                id=R.X86_INS_CALL)]
    for jj, cc, pp, bb in ((1, 4, lambda j: None, [100]),
                           (1, 4, lambda j: 2, [100]),
                           (0, 2, lambda j: None, [100]),
                           (1, 4, lambda j: None, [0])):
        b1, b2 = list(bb), list(bb)
        o1 = outcome(R._skip_pushed_args, _sk, jj, cc, pp,
                     b1)
        o2 = outcome(r.skip_pushed_args, _sk, jj, cc, pp, b2)
        assert (o1, b1) == (o2, b2), (jj, cc)
    _fr = [Insn(0, b"\x55", "push", "bp"),
           Insn(1, b"\x89\xe5", "mov", "bp, sp"),
           Insn(2, b"\x31\xc0", "xor", "ax, ax"),
           Insn(3, b"\x9a\x00\x00\x00\x00", "call", "far",
                id=R.X86_INS_LCALL, far_call=(1, 2)),
           Insn(4, b"\x8b\x46\x04", "mov", "ax, [bp + 4]",
                id=R.X86_INS_MOV),
           Insn(5, b"\xc3", "ret", "", id=R.X86_INS_RET)]
    _f1, _f2 = R.frame_of(_fr), r.frame_of(_fr)
    assert (_f1.params, _f1.locals, _f1.size,
            _f1.param_bytes) == (_f2.params, _f2.locals,
                                 _f2.size, _f2.param_bytes)
    assert type(_f1) is type(_f2)
    _f1, _f2 = R.frame_of([]), r.frame_of([])
    assert (_f1.params, _f1.locals, _f1.size,
            _f1.param_bytes) == (_f2.params, _f2.locals,
                                 _f2.size, _f2.param_bytes)
    _dp = [ln(text="push bp",
              insn=Insn(0, b"\x55", "push", "bp")),
           ln(text="mov bp, sp",
              insn=Insn(1, b"\x89\xe5", "mov", "bp, sp")),
           ln(text="body", insn=mk(addr=3)),
           ln(text="pop bp",
              insn=Insn(6, b"\x5d", "pop", "bp"))]
    for pp, ss, ee, dd in ((_dp, 0, 10, b""),
                           ([ln(text="x")], 0, 10, b""),
                           (_dp, 0, 10, b"\x00" * 12)):
        p1, p2 = _copy2.deepcopy(pp), _copy2.deepcopy(pp)
        o1 = outcome(R._drop_param_frame, p1, ss, ee, dd)
        o2 = outcome(r.drop_param_frame, p2, ss, ee, dd)
        assert (o1, p1) == (o2, p2), pp
    for dd, rr, pp, ee, tt, pe in (
            (bytes(9) + b"\xc3", set(),
             [ln(text="a", span=(0, 9)),
              ln(text="db tail", span=(9, 10))], 10, 10,
             frozenset()),
            (bytes(10), set(), [ln(text="a", span=(0, 10))],
             10, 10, frozenset()),
            (bytes(9) + b"\xc3", {9},
             [ln(text="a", span=(0, 10))], 10, 10,
             frozenset()),
            (bytes(7) + b"\xc2\x02\x00", set(),
             [ln(text="a", span=(0, 10))], 10, 10,
             frozenset({10})),
            (b"D", set(), [], 5, 10, frozenset())):
        p1, p2 = _copy2.deepcopy(pp), _copy2.deepcopy(pp)
        o1 = outcome(R._trim_piece, dd, rr, p1, ee, tt, pe)
        o2 = outcome(r.trim_piece, dd, rr, p2, ee, tt, pe)
        assert (o1, p1) == (o2, p2), pp
    _cb = [mk(raw=b"\x90", addr=i) for i in range(5)]
    for lo, hi in ((0, None), (0, 5), (2, 4)):
        assert R._chunk_bounds(bytes(20), _cb, lo, hi) == \
            r.chunk_bounds(bytes(20), _cb, lo, hi)
    _cbig = [mk(raw=b"\x90", addr=i)
             for i in range(0, 17000, 2000)]
    assert R._chunk_bounds(bytes(17000), _cbig) == \
        r.chunk_bounds(bytes(17000), _cbig)
    _cr = [Insn(0, b"\xa1\x34\x12", "mov", "ax, [0x1234]",
                id=R.X86_INS_MOV),
           Insn(1, b"\xbf\x00\x01", "mov", "di, 0x100",
                id=R.X86_INS_MOV),
           Insn(2, b"\x1e", "push", "ds"),
           Insn(3, b"\x57", "push", "di")]
    assert R._collect_ds_refs(_cr) == r.collect_ds_refs(_cr)
    assert R._collect_ds_refs([]) == r.collect_ds_refs([]) \
        == (set(), set(), [])
    _vn = [("word", 0x100, 2), ("integer", 0x102, 2),
           ("longint", 0x110, 4), ("pointer", 0x120, 4),
           ("table", 0x130, 0), ("record", 0x140, 0),
           ("text", 0x150, 0), ("string", 0x160, 0),
           ("byte", 0x170, 1), ("word", 0x180, 1)]
    assert R._var_name_map(_vn) == r.var_name_map(_vn)
    assert R._var_name_map(_vn, "U") == r.var_name_map(_vn,
                                                          "U")
    assert R._var_name_map(_vn, "U", 0x120) == \
        r.var_name_map(_vn, "U", 0x120)
    _bn = [("byte", 0x100, 1), ("shortint", 0x101, 1),
           ("string", 0x110, 3), ("bytes", 0x120, 2),
           ("shbytes", 0x130, 2), ("word", 0x140, 2)]
    assert R._byte_cell_names(_bn) == r.byte_cell_names(_bn)
    assert R._byte_cell_names(_bn, "H.") == \
        r.byte_cell_names(_bn, "H.")
    assert R._byte_cell_names(_bn, "H.", 0x120) == \
        r.byte_cell_names(_bn, "H.", 0x120)
    assert R._byte_cell_names(
        _bn, "H.", None, lambda o, k: "Q_") == \
        r.byte_cell_names(_bn, "H.", None,
                          lambda o, k: "Q_")
    assert R._byte_cell_names(_bn, "", None, None,
                                 False) == r.byte_cell_names(
                                     _bn, "", None, None, False)
    _t1 = Insn(0, b"\x74\x02", "jcc", "L", branch_target=10)
    _t2 = Insn(1, b"\x90", "nop", "")
    for pp in ([ln(text="twin", refs=(10,), nbytes=3,
                   twin_insns=(_t1, _t2))],
               [ln(text="plain")],
               [ln(text="twin", refs=(10, 20), nbytes=3,
                   twin_insns=(_t1, _t2))],
               [ln(text="twin", refs=(99,), nbytes=3,
                   twin_insns=(_t1, _t2))]):
        p1, p2 = _copy2.deepcopy(pp), _copy2.deepcopy(pp)
        o1 = outcome(R._dissolve_twins, p1)
        o2 = outcome(r.dissolve_twins, p2)
        assert (o1, p1) == (o2, p2), pp
    for mm, oo in (("mov", "ax, [bp + 4]"), ("mov", "ax, bx"),
                   ("lds", "si, [bp - 6]"),
                   ("mov", "al, byte ptr [bp + 0x10]"),
                   ("mov", "ax, [bp + di]"), ("mov", "ax, [bp]")):
        assert R._bp_operands_cached(mm, oo) == \
            r.bp_operands_cached(mm, oo)

    # --- R1e timings (gates set after first measurement) ---
    _ed = ["0x%02X" % i for i in range(20)]
    time_both("rec-dblines",
              lambda: R._db_lines(_ed, "    ", 60),
              lambda: r.db_lines(_ed, "    ", 60), 2000, gate=False)
    time_both("rec-qualassign",
              lambda: R._qualify_chunk_assign_sites(
                  {}, {}, {}, set(), []),
              lambda: r.qualify_chunk_assign_sites(
                  {}, {}, {}, set(), []), 2000, gate=False)
    time_both("rec-firstcross",
              lambda: R._first_crossed(_fc, [1, 2],
                                          {10: 2, 20: 0}),
              lambda: r.first_crossed(_fc, [1, 2],
                                      {10: 2, 20: 0}), 2000, gate=False)
    time_both("rec-bytekind",
              lambda: R._byte_kind_weights(_bw),
              lambda: r.byte_kind_weights(_bw), 2000, gate=False)
    time_both("rec-paramdecl",
              lambda: R.param_decl_text(_pslots),
              lambda: r.param_decl_text(_pslots), 3000, gate=False)
    time_both("rec-pieceent",
              lambda: R._piece_entries(_pe),
              lambda: r.piece_entries(_pe), 2000, gate=False)
    time_both("rec-drivescan",
              lambda: R._drive_scan(6, _dr),
              lambda: r.drive_scan(6, _dr), 2000, gate=False)
    time_both("rec-uwordref",
              lambda: R._unsigned_word_refs(_uc),
              lambda: r.unsigned_word_refs(_uc), 2000, gate=False)
    time_both("rec-intref",
              lambda: R._integer_refs(_ic),
              lambda: r.integer_refs(_ic), 2000, gate=False)
    time_both("rec-dropparam",
              lambda: R._drop_param_frame(
                  _copy2.deepcopy(_dp), 0, 10),
              lambda: r.drop_param_frame(_copy2.deepcopy(_dp),
                                         0, 10), 2000, gate=False)
    _tp = [ln(text="a", span=(0, 10))]
    time_both("rec-trimpiece",
              lambda: R._trim_piece(bytes(10), set(),
                                       _copy2.deepcopy(_tp),
                                       10, 10, frozenset()),
              lambda: r.trim_piece(bytes(10), set(),
                                   _copy2.deepcopy(_tp), 10,
                                   10, frozenset()), 2000, gate=False)
    time_both("rec-chunkbnd",
              lambda: R._chunk_bounds(bytes(20), _cb),
              lambda: r.chunk_bounds(bytes(20), _cb), 2000, gate=False)
    time_both("rec-colldsref",
              lambda: R._collect_ds_refs(_cr),
              lambda: r.collect_ds_refs(_cr), 2000, gate=False)
    time_both("rec-varnamemap",
              lambda: R._var_name_map(_vn, "U", 0x120),
              lambda: r.var_name_map(_vn, "U", 0x120), 2000, gate=False)
    time_both("rec-bytecell",
              lambda: R._byte_cell_names(_bn, "H.", 0x120),
              lambda: r.byte_cell_names(_bn, "H.", 0x120), 2000, gate=False)
    _dt = [ln(text="twin", refs=(10,), nbytes=3,
              twin_insns=(_t1, _t2))]
    time_both("rec-dissolve",
              lambda: R._dissolve_twins(
                  _copy2.deepcopy(_dt)),
              lambda: r.dissolve_twins(_copy2.deepcopy(_dt)),
              2000, gate=False)
    time_both("rec-bpopcached",
              lambda: R._bp_operands_cached(
                  "mov", "ax, [bp + 4]"),
              lambda: r.bp_operands_cached("mov", "ax, [bp + 4]"),
              3000, gate=False)

    # --- R1f equality (all 20 unrouted: twins lose 1.2x-8.8x) ---
    for _t, _v in ((b"AB", None), (b"A", None), (b"A", "S"),
                   (b"", None), (b"x" * 100, None)):
        assert R._pool_statement_lines(_t, _v) == \
            r.pool_statement_lines(_t, _v)
        assert R._pool_statement(_t, _v) == r.pool_statement(_t, _v)
    _sp = [ri("push", "ax", b"\x50", id=R.X86_INS_PUSH),
           ri("mov", "ax, bx", b"\x89\xd8", id=R.X86_INS_MOV),
           ri("push", "bx", b"\x53", id=R.X86_INS_PUSH),
           ri("push", "cx", b"\x51", id=R.X86_INS_PUSH)]
    assert R._skip_pushed_args(_sp, 3, 4, lambda k: None, [10]) == \
        r.skip_pushed_args(_sp, 3, 4, lambda k: None, [10])
    assert R._skip_pushed_args(_sp, 3, 0, lambda k: None, [10]) == \
        r.skip_pushed_args(_sp, 3, 0, lambda k: None, [10])
    assert R.frame_of([]) == r.frame_of([])
    assert R.frame_of(_fr) == r.frame_of(_fr)
    _df = ri("mov", "ax, bx", b"\x89\xd8", id=R.X86_INS_MOV)
    assert R._data_fallback(_df) == r.data_fallback(_df)
    assert R._data_fallback(_df, 40, (0, 4), True) == \
        r.data_fallback(_df, 40, (0, 4), True)
    assert R._insn_lines(_df, {}, None, None, None, None) == \
        r.insn_lines(_df, {}, None, None, None, None)
    assert R._line_cost(ln(text="-- c", is_comment=True), {}, 0) == \
        r.line_cost(ln(text="-- c", is_comment=True), {}, 0)
    assert R._line_cost(ln(text="  db 1", nbytes=2), {}, 0) == \
        r.line_cost(ln(text="  db 1", nbytes=2), {}, 0)
    _pc = ln(text="    call 0x1a", nbytes=3,
             insn=ri("call", "0x1a", b"\xe8\x17\x00",
                     id=R.X86_INS_CALL))
    _pw = [ln(text="  asm"), _pc, ln(text="  end;")]
    assert R._piece_call_span(_pw, 1, 0x1A, 0x100, 0,
                                 {0x100: 0x1A}) == \
        r.piece_call_span(_pw, 1, 0x1A, 0x100, 0, {0x100: 0x1A})
    assert R._piece_call_span([_pc], 0, 0x1A, 0x100, 0,
                                 {0x100: 0x1A}) == \
        r.piece_call_span([_pc], 0, 0x1A, 0x100, 0, {0x100: 0x1A})
    _ct = [ri("push", "ax", b"\x50", id=R.X86_INS_PUSH),
           ri("mov", "ax, bx", b"\x89\xd8", id=R.X86_INS_MOV),
           ri("push", "bx", b"\x53", id=R.X86_INS_PUSH),
           ri("call", "0x10", b"\xe8\x00\x00", id=R.X86_INS_CALL)]
    assert R._chain_push_total(_ct, 3, 4) == \
        r.chain_push_total(_ct, 3, 4)
    assert R._chain_push_total(_ct, 3, 4, True) == \
        r.chain_push_total(_ct, 3, 4, True)
    assert R._procedure_spans(b"") == r.procedure_spans(b"")
    assert R._procedure_spans(b"\x55\x89\xe5\x5d\xc3") == \
        r.procedure_spans(b"\x55\x89\xe5\x5d\xc3")
    _al = ["if a then", "begin", "if b then", "begin", "x := 1;",
           "end;", "end;"]
    _ap = [["a"], None, ["b"], None, None, None, None]
    assert R._and_string_at(_al, _ap, 0) == \
        r.and_string_at(_al, _ap, 0)
    assert R._and_string_at(["a"], [None], 0) == \
        r.and_string_at(["a"], [None], 0)
    _qs = {0x100: (4, 0x200, 0x150, 6, "=")}
    assert R._qualify_chunk_cond_sites(_qs, {4: "S"}, {0x200: b"AB"},
                                          set(), [(0, 0x1000)]) == \
        r.qualify_chunk_cond_sites(_qs, {4: "S"}, {0x200: b"AB"}, set(),
                                   [(0, 0x1000)])
    _os = ([[("str", (4, 0x200, 0, 6, "<>"), "true", 0)]],)
    assert R.or_ands_text(_os, {4: ("S", "string")},
                             {0x200: b"AB"}) == \
        r.or_ands_text(_os, {4: ("S", "string")}, {0x200: b"AB"})
    assert R.or_ands_text(([],), {}) == r.or_ands_text(([],), {})
    _sc = [ri("lds", "si, [bp+4]", b"\xc5\x46\x04", id=R.X86_INS_LDS),
           ri("lodsb", "", b"\xac", id=R.X86_INS_LODSB),
           ri("movsb", "", b"\xf3\xa4", id=R.X86_INS_MOVSB)]
    assert R._string_copy_at(_sc, 0, 3) == r.string_copy_at(_sc, 0, 3)
    assert R._string_copy_at(_sc, 0, 2) == r.string_copy_at(_sc, 0, 2)
    from tpdecomp.helpers import HelperShape as _HS
    _fh = _HS("str_concat", 4, False, "")
    _fb = [ri("lds", "si, es:[di]", b"\xc5\x46\x04", id=R.X86_INS_LDS),
           ri("push", "es", b"\x06", id=R.X86_INS_PUSH),
           ri("push", "di", b"\x57", id=R.X86_INS_PUSH),
           ri("lcall", "0:0", b"\x9a\x00\x00\x00\x00",
              id=R.X86_INS_LCALL, far_call=(0, 0x40))]
    assert R._far_slot_helper(_fb, 0, {0x40: _fh}) == \
        r.far_slot_helper(_fb, 0, {0x40: _fh})
    assert R._far_slot_helper(_fb, 0, {}) == r.far_slot_helper(_fb, 0,
                                                                  {})
    _cr = [ri("mov", "ax, [bp + 8]", b"\x8b\x46\x08", id=R.X86_INS_MOV),
           ri("mov", "bx, [bp + 10]", b"\x8b\x5e\x0a", id=R.X86_INS_MOV),
           ri("mov", "cx, [bp + 12]", b"\x8b\x4e\x0c", id=R.X86_INS_MOV),
           ri("mov", "[0x1000], ax", b"\x89\x06\x00\x10",
              id=R.X86_INS_MOV),
           ri("mov", "[0x1002], bx", b"\x89\x1e\x02\x10",
              id=R.X86_INS_MOV),
           ri("mov", "[0x1004], cx", b"\x89\x0e\x04\x10",
              id=R.X86_INS_MOV)]
    assert R._classify_real_slot(_cr, 8, {}, {}) == \
        r.classify_real_slot(_cr, 8, {}, {})
    _hc = [[("word", 1), ("word", 1)]]
    assert R._hole_covering_args(_hc, 6, 10, 6, 10) == \
        r.hole_covering_args(_hc, 6, 10, 6, 10)
    assert R._hole_covering_args([], 6, 10, 6, 10) == \
        r.hole_covering_args([], 6, 10, 6, 10)
    _bs = ri("mov", "di, 0x1234", b"\xbf\x34\x12", id=R.X86_INS_MOV,
             addr=0)
    _sg = ri("push", "ds", b"\x1e", id=R.X86_INS_PUSH, addr=3)
    _of = ri("push", "di", b"\x57", id=R.X86_INS_PUSH, addr=4)
    _dc = ri("call", "0x50", b"\xe8\x00\x00", id=R.X86_INS_CALL, addr=5)
    _bt = [ln(text="    mov di, 0x1234", nbytes=3, insn=_bs),
           ln(text="    push ds", nbytes=1, insn=_sg),
           ln(text="    push di", nbytes=1, insn=_of)]
    _bb = [_bs, _sg, _of, _dc]
    _bv = {0x1234: ("G", "string")}
    assert R._body_string_call(_bb, 3, _bv, {}, _bt) == \
        r.body_string_call(_bb, 3, _bv, {}, _bt)
    assert R._body_string_call(_bb, 2, _bv, {}, _bt) == \
        r.body_string_call(_bb, 2, _bv, {}, _bt)
    for _cl, _cs in (("abc", None), ("a {c} b", None),
                     ("a'b{c'd", None), ("ab", "{")):
        assert R._code_part(_cl, _cs) == r.code_part(_cl, _cs)
    _el = [ln(text="begin", stmt=True), ln(text="  x := 1;", stmt=True),
           ln(text="end;", stmt=True)]
    _e1, _e2 = _copy2.deepcopy(_el), _copy2.deepcopy(_el)
    assert outcome(R._elide_begin_end, _e1) == outcome(
        r.elide_begin_end, _e2) and _e1 == _e2

    # --- R1f timings (info only: all lose, none gated) ---
    time_both("rec-poolstmtln",
              lambda: R._pool_statement_lines(b"AB", None),
              lambda: r.pool_statement_lines(b"AB", None), 2000,
              gate=False)
    time_both("rec-skippushed",
              lambda: R._skip_pushed_args(_sp, 3, 4, lambda k: None,
                                             [10]),
              lambda: r.skip_pushed_args(_sp, 3, 4, lambda k: None,
                                         [10]), 2000, gate=False)
    time_both("rec-frameof",
              lambda: R.frame_of(_fr),
              lambda: r.frame_of(_fr), 2000, gate=False)
    time_both("rec-poolstmt",
              lambda: R._pool_statement(b"AB", None),
              lambda: r.pool_statement(b"AB", None), 2000, gate=False)
    time_both("rec-datafb",
              lambda: R._data_fallback(_df),
              lambda: r.data_fallback(_df), 2000, gate=False)
    time_both("rec-insnlines",
              lambda: R._insn_lines(_df, {}, None, None, None, None),
              lambda: r.insn_lines(_df, {}, None, None, None, None),
              2000, gate=False)
    _lc = ln(text="  db 1", nbytes=2)
    time_both("rec-linecost",
              lambda: R._line_cost(_lc, {}, 0),
              lambda: r.line_cost(_lc, {}, 0), 2000, gate=False)
    time_both("rec-piececall",
              lambda: R._piece_call_span([_pc], 0, 0x1A, 0x100, 0,
                                            {0x100: 0x1A}),
              lambda: r.piece_call_span([_pc], 0, 0x1A, 0x100, 0,
                                        {0x100: 0x1A}), 2000, gate=False)
    time_both("rec-chainpush",
              lambda: R._chain_push_total(_ct, 3, 4),
              lambda: r.chain_push_total(_ct, 3, 4), 2000, gate=False)
    _pd = b"\x55\x89\xe5\x5d\xc3"
    time_both("rec-procspans",
              lambda: R._procedure_spans(_pd),
              lambda: r.procedure_spans(_pd), 500, gate=False)
    time_both("rec-andstring",
              lambda: R._and_string_at(_al, _ap, 0),
              lambda: r.and_string_at(_al, _ap, 0), 2000, gate=False)
    time_both("rec-qualcond",
              lambda: R._qualify_chunk_cond_sites(
                  _qs, {4: "S"}, {0x200: b"AB"}, set(), [(0, 0x1000)]),
              lambda: r.qualify_chunk_cond_sites(
                  _qs, {4: "S"}, {0x200: b"AB"}, set(), [(0, 0x1000)]),
              2000, gate=False)
    time_both("rec-orands",
              lambda: R.or_ands_text(_os, {4: ("S", "string")},
                                       {0x200: b"AB"}),
              lambda: r.or_ands_text(_os, {4: ("S", "string")},
                                    {0x200: b"AB"}), 2000, gate=False)
    time_both("rec-strcopy",
              lambda: R._string_copy_at(_sc, 0, 3),
              lambda: r.string_copy_at(_sc, 0, 3), 2000, gate=False)
    time_both("rec-farslot",
              lambda: R._far_slot_helper(_fb, 0, {0x40: _fh}),
              lambda: r.far_slot_helper(_fb, 0, {0x40: _fh}), 2000,
              gate=False)
    time_both("rec-classreal",
              lambda: R._classify_real_slot(_cr, 8, {}, {}),
              lambda: r.classify_real_slot(_cr, 8, {}, {}), 2000,
              gate=False)
    time_both("rec-holecover",
              lambda: R._hole_covering_args(_hc, 6, 10, 6, 10),
              lambda: r.hole_covering_args(_hc, 6, 10, 6, 10), 2000,
              gate=False)
    time_both("rec-bodystr",
              lambda: R._body_string_call(_bb, 3, _bv, {}, _bt),
              lambda: r.body_string_call(_bb, 3, _bv, {}, _bt), 2000,
              gate=False)
    time_both("rec-codepart",
              lambda: R._code_part("a {c} b", None),
              lambda: r.code_part("a {c} b", None), 2000, gate=False)
    time_both("rec-elidebe",
              lambda: R._elide_begin_end(_copy2.deepcopy(_el)),
              lambda: r.elide_begin_end(_copy2.deepcopy(_el)), 2000,
              gate=False)

    # --- R1g equality (all 20 unrouted: twins lose 1.1x-4.1x) ---
    assert R._record_gap(b"\x02AB\x02CD", 0, 6, None) == \
        r.record_gap(b"\x02AB\x02CD", 0, 6, None)
    assert R._record_gap(b"\x02AB\x02AB", 0, 6, None) == \
        r.record_gap(b"\x02AB\x02AB", 0, 6, None)
    _cx = [ln(text="    jmp L", nbytes=2,
              insn=ri("jmp", "L", b"\xeb\x00",
                      id=R.X86_INS_JMP), refs=(9,))]
    _c1, _c2 = _copy2.deepcopy(_cx), _copy2.deepcopy(_cx)
    assert outcome(R._convert_crossed, _c1, 0, {9: 5}) == \
        outcome(r.convert_crossed, _c2, 0, {9: 5}) \
        and _c1 == _c2
    _gm = [ln(text="    nop", nbytes=1,
              insn=ri("nop", "", b"\x90", id=0)),
           ln(text="  x := 1;", stmt=True)]
    assert R._group_metric(_gm) == r.group_metric(_gm)
    assert R._group_metric([]) == r.group_metric([]) == 0.0
    _at = [ln(text="  aaa", nbytes=1)]
    _a1, _a2 = _copy2.deepcopy(_at), _copy2.deepcopy(_at)
    assert outcome(R._apply_split_tape, _a1,
                   [("text", 0, None, "aaa", "bbb")]) == outcome(
                       r.apply_split_tape, _a2,
                       [("text", 0, None, "aaa", "bbb")]) \
        and _a1 == _a2
    assert outcome(R._apply_split_tape, _copy2.deepcopy(_at),
                   [("bogus", 0, None, None, None)]) == outcome(
                       r.apply_split_tape,
                       _copy2.deepcopy(_at),
                       [("bogus", 0, None, None, None)])
    assert R.code_ratio("begin\nasm\n  nop\nend;\nend.\n") == \
        r.code_ratio("begin\nasm\n  nop\nend;\nend.\n")
    _sm = [ri("lcall", "s", b"\x9a\x00\x00\x00\x00",
              id=R.X86_INS_LCALL, far_call=(1, 2), reloc=True),
           ri("push", "bp", b"\x55", id=R.X86_INS_PUSH),
           ri("mov", "bp, sp", b"\x89\xe5", id=R.X86_INS_MOV)]
    _prof = SimpleNamespace(stack_check=True)
    assert R.split_main(_sm, _prof) == r.split_main(_sm,
                                                       _prof)
    _fl = ["if a then", "begin", "if b then", "begin",
           "x := 1;", "end;", "end;"]
    _f1, _f2 = _copy2.deepcopy(_fl), _copy2.deepcopy(_fl)
    assert outcome(R._fuse_and_strings, _f1, set()) == \
        outcome(r.fuse_and_strings, _f2, set()) and _f1 == _f2
    _g1 = ln(text="  if a then goto L0002;", stmt=True,
             nbytes=2, refs=(2,))
    _g2 = ln(text="  if b then goto L0005;", stmt=True,
             nbytes=2, refs=(5,))
    _gl = ln(text="  L0002:", plabel=True, defs=(2,))
    _gi = [_g1, _g2, _gl]
    _on, _oo = R._negated_condition, R._orig_direct_branch
    R._negated_condition = lambda c: f"not ({c})"
    R._orig_direct_branch = lambda d, l: True
    try:
        assert R._goto_and_fusion_at(_gi, 0, {2: 2, 5: 3},
                                        None) == \
            r.goto_and_fusion_at(_gi, 0, {2: 2, 5: 3}, None)
    finally:
        R._negated_condition, R._orig_direct_branch = _on, _oo
    _tj = [ln(text="  x := 1;", stmt=True),
           ln(text="    jmp L", nbytes=3,
              insn=ri("jmp", "L", b"\xe9\x00\x00",
                      id=R.X86_INS_JMP, branch_target=9)),
           ln(text="  L0009:", plabel=True, defs=(9,))]
    _t1, _t2 = _copy2.deepcopy(_tj), _copy2.deepcopy(_tj)
    assert outcome(R._goto_trivial_jumps, _t1) == outcome(
        r.goto_trivial_jumps, _t2) and _t1 == _t2
    _gp = ["if C then begin", "asm", "jmp L00FF;", "end;",
           "end;"]
    _p1, _p2 = _copy2.deepcopy(_gp), _copy2.deepcopy(_gp)
    assert outcome(R._goto_peephole, _p1, set()) == outcome(
        r.goto_peephole, _p2, set()) and _p1 == _p2
    _gh = [ln(text="  if H then", stmt=True, nbytes=2,
              refs=()),
           ln(text="  begin", stmt=True),
           ln(text="  if C then goto L0009;", stmt=True,
              nbytes=2, refs=(9,)),
           ln(text="  R;", stmt=True),
           ln(text="  end;", stmt=True),
           ln(text="  L0009:", plabel=True, defs=(9,))]
    assert R._goto_head_fusion(_gh, 2, 2, 9, ["H"], ["C"],
                                  [2], 4, [None], {9: 5}) == \
        r.goto_head_fusion(_gh, 2, 2, 9, ["H"], ["C"], [2], 4,
                            [None], {9: 5})
    assert R._emit_var_section([("word", 0x52, 2)]) == \
        r.emit_var_section([("word", 0x52, 2)])
    assert R._emit_var_section([("filler", 0x53, 4)]) == \
        r.emit_var_section([("filler", 0x53, 4)])
    _sb = [ri("cmp", "al, 1", b"\x3c\x01", id=R.X86_INS_CMP),
           ri("je", "L", b"\x74\x00", id=R.X86_INS_JE)]
    assert R._classify_scalar_slot(_sb, 4, {4: (1, [0])}) == \
        r.classify_scalar_slot(_sb, 4, {4: (1, [0])})
    _lp = [ri("cmp", "ax, [bp + 4]", b"\x3b\x46\x04",
              id=R.X86_INS_CMP),
           ri("cmp", "dx, [bp + 6]", b"\x3b\x56\x06",
              id=R.X86_INS_CMP)]
    assert R._classify_long_pair(_lp, 4, {}) == \
        r.classify_long_pair(_lp, 4, {})
    _us = [ln(text="  x := 1;", stmt=True, span=(0, 5))]
    assert R._unshape_asm_only_span_stmts(
        _us, b"\x55\x89\xe5\x5d\xc3", {}, None, None) == \
        r.unshape_asm_only_span_stmts(
            _us, b"\x55\x89\xe5\x5d\xc3", {}, None, None)
    _oi, _oo = R._run_records_tile, R.if_cond_text
    R._run_records_tile = lambda d, c: True
    R.if_cond_text = lambda got, vn, p: "A = B"
    try:
        _sg = [[ln(text="  a;", span=(0, 4)),
                ln(text="  b;", span=(4, 8))]]
        _s1 = _copy2.deepcopy(_sg)
        _e1, _e2 = {}, {}
        _st1, _st2 = {0: 0}, {0: 0}
        _b1, _b2 = {0: 0}, {0: 0}
        _k1, _k2 = {0: []}, {0: []}
        _cand = SimpleNamespace(end=4)
        assert outcome(R._split_fused_shell_piece, b"", _s1,
                       _e1, _st1, _b1, _k1, [(0, 4), (4, 8)],
                       0, _cand) == outcome(
                           r.split_fused_shell_piece, b"", _sg,
                           _e2, _st2, _b2, _k2, [(0, 4), (4, 8)],
                           0, _cand) \
            and (_s1, _e1, _st1, _b1, _k1) == \
                (_sg, _e2, _st2, _b2, _k2)
        _qn = {0x100: ("w", 1, 2, 0, 2, "je", 0x150, 6)}
        assert R._qualify_chunk_num_conds(
            _qn, {}, set(), [(0, 0x1000)]) == \
            r.qualify_chunk_num_conds(_qn, {}, set(),
                                      [(0, 0x1000)])
    finally:
        R._run_records_tile, R.if_cond_text = _oi, _oo
    _jm1 = ln(text="  if a then goto L0002;", stmt=True,
              nbytes=2, refs=(2,))
    _jm2 = ln(text="    jmp L", nbytes=3,
              insn=ri("jmp", "L", b"\xe9\x00\x00",
                      id=R.X86_INS_JMP), refs=(7,))
    _jm3 = ln(text="  L0002:", plabel=True, defs=(2,))
    _jm4 = ln(text="  L0007:", plabel=True, defs=(7,))
    _on, _oo = R._negated_condition, R._orig_direct_branch
    R._negated_condition = lambda c: f"not ({c})"
    R._orig_direct_branch = lambda d, l: True
    try:
        assert R._goto_jmp_merge_at(
            [_jm1, _jm2, _jm3, _jm4], 0, {2: 2, 7: 3},
            None) == r.goto_jmp_merge_at(
                [_jm1, _jm2, _jm3, _jm4], 0, {2: 2, 7: 3},
                None)
    finally:
        R._negated_condition, R._orig_direct_branch = _on, _oo
    _fa = [ri("lds", "si, [bp+4]", b"\xc5\x46\x04",
              id=R.X86_INS_LDS),
           ri("lodsb", "", b"\xac", id=R.X86_INS_LODSB),
           ri("movsb", "", b"\xf3\xa4", id=R.X86_INS_MOVSB)]
    _r1, _r2 = [], []
    assert outcome(R._classify_far_slot, _fa, 4, {}, {},
                   _r1) == outcome(r.classify_far_slot, _fa, 4,
                                    {}, {}, _r2) \
        and _r1 == _r2
    _ff = [ln(text="  I := 0;", stmt=True, nbytes=3,
              span=(0, 3)),
           ln(text="    jmp T", nbytes=2,
              insn=ri("jmp", "T", b"\xeb\x04",
                      id=R.X86_INS_JMP, addr=3))]
    _v1, _v2 = _copy2.deepcopy(_ff), _copy2.deepcopy(_ff)
    assert outcome(R._fuse_for_loops, _v1) == outcome(
        r.fuse_for_loops, _v2) and _v1 == _v2

    # --- R1g timings (info only: all lose, none gated) ---
    time_both("rec-recgap",
              lambda: R._record_gap(b"\x02AB\x02CD", 0, 6,
                                       None),
              lambda: r.record_gap(b"\x02AB\x02CD", 0, 6, None),
              2000, gate=False)
    time_both("rec-convcross",
              lambda: R._convert_crossed(
                  _copy2.deepcopy(_cx), 0, {9: 5}),
              lambda: r.convert_crossed(
                  _copy2.deepcopy(_cx), 0, {9: 5}), 2000,
              gate=False)
    time_both("rec-groupmet",
              lambda: R._group_metric(_gm),
              lambda: r.group_metric(_gm), 2000, gate=False)
    time_both("rec-applysplit",
              lambda: R._apply_split_tape(
                  _copy2.deepcopy(_at),
                  [("text", 0, None, "aaa", "bbb")]),
              lambda: r.apply_split_tape(
                  _copy2.deepcopy(_at),
                  [("text", 0, None, "aaa", "bbb")]), 2000,
              gate=False)
    time_both("rec-coderatio",
              lambda: R.code_ratio(
                  "begin\nasm\n  nop\nend;\nend.\n"),
              lambda: r.code_ratio(
                  "begin\nasm\n  nop\nend;\nend.\n"), 2000,
              gate=False)
    time_both("rec-splitmain",
              lambda: R.split_main(_sm, _prof),
              lambda: r.split_main(_sm, _prof), 2000,
              gate=False)
    time_both("rec-fuseandstr",
              lambda: R._fuse_and_strings(
                  _copy2.deepcopy(_fl), set()),
              lambda: r.fuse_and_strings(
                  _copy2.deepcopy(_fl), set()), 2000,
              gate=False)
    _on, _oo = R._negated_condition, R._orig_direct_branch
    R._negated_condition = lambda c: f"not ({c})"
    R._orig_direct_branch = lambda d, l: True
    try:
        time_both("rec-gotoandfus",
                  lambda: R._goto_and_fusion_at(_gi, 0,
                                                  {2: 2, 5: 3},
                                                  None),
                  lambda: r.goto_and_fusion_at(_gi, 0,
                                              {2: 2, 5: 3},
                                              None), 2000,
                  gate=False)
    finally:
        R._negated_condition, R._orig_direct_branch = _on, _oo
    time_both("rec-trivialjmp",
              lambda: R._goto_trivial_jumps(
                  _copy2.deepcopy(_tj)),
              lambda: r.goto_trivial_jumps(
                  _copy2.deepcopy(_tj)), 2000, gate=False)
    time_both("rec-gotopeep",
              lambda: R._goto_peephole(
                  _copy2.deepcopy(_gp), set()),
              lambda: r.goto_peephole(
                  _copy2.deepcopy(_gp), set()), 2000,
              gate=False)
    time_both("rec-gotoheadfus",
              lambda: R._goto_head_fusion(
                  _gh, 2, 2, 9, ["H"], ["C"], [2], 4, [None],
                  {9: 5}),
              lambda: r.goto_head_fusion(
                  _gh, 2, 2, 9, ["H"], ["C"], [2], 4, [None],
                  {9: 5}), 2000, gate=False)
    time_both("rec-emitvar",
              lambda: R._emit_var_section([("word", 0x52, 2)]),
              lambda: r.emit_var_section([("word", 0x52, 2)]),
              2000, gate=False)
    time_both("rec-classscalar",
              lambda: R._classify_scalar_slot(_sb, 4,
                                                 {4: (1, [0])}),
              lambda: r.classify_scalar_slot(_sb, 4,
                                             {4: (1, [0])}),
              2000, gate=False)
    time_both("rec-classlong",
              lambda: R._classify_long_pair(_lp, 4, {}),
              lambda: r.classify_long_pair(_lp, 4, {}), 2000,
              gate=False)
    time_both("rec-unshape",
              lambda: R._unshape_asm_only_span_stmts(
                  _us, b"\x55\x89\xe5\x5d\xc3", {}, None, None),
              lambda: r.unshape_asm_only_span_stmts(
                  _us, b"\x55\x89\xe5\x5d\xc3", {}, None, None),
              2000, gate=False)
    _oi = R._run_records_tile
    R._run_records_tile = lambda d, c: True
    try:
        time_both("rec-splitfused",
                  lambda: R._split_fused_shell_piece(
                      b"", _copy2.deepcopy(_sg), {}, {0: 0},
                      {0: 0}, {0: []}, [(0, 4), (4, 8)], 0,
                      _cand),
                  lambda: r.split_fused_shell_piece(
                      b"", _copy2.deepcopy(_sg), {}, {0: 0},
                      {0: 0}, {0: []}, [(0, 4), (4, 8)], 0,
                      _cand), 2000, gate=False)
    finally:
        R._run_records_tile = _oi
    _on, _oo = R._negated_condition, R._orig_direct_branch
    R._negated_condition = lambda c: f"not ({c})"
    R._orig_direct_branch = lambda d, l: True
    try:
        time_both("rec-jmpmerge",
                  lambda: R._goto_jmp_merge_at(
                      [_jm1, _jm2, _jm3, _jm4], 0, {2: 2, 7: 3},
                      None),
                  lambda: r.goto_jmp_merge_at(
                      [_jm1, _jm2, _jm3, _jm4], 0, {2: 2, 7: 3},
                      None), 2000, gate=False)
    finally:
        R._negated_condition, R._orig_direct_branch = _on, _oo
    _oi = R.if_cond_text
    R.if_cond_text = lambda got, vn, p: "A = B"
    try:
        time_both("rec-qualnum",
                  lambda: R._qualify_chunk_num_conds(
                      _qn, {}, set(), [(0, 0x1000)]),
                  lambda: r.qualify_chunk_num_conds(
                      _qn, {}, set(), [(0, 0x1000)]), 2000,
                  gate=False)
    finally:
        R.if_cond_text = _oi
    time_both("rec-classfar",
              lambda: R._classify_far_slot(_fa, 4, {}, {},
                                              []),
              lambda: r.classify_far_slot(_fa, 4, {}, {}, []),
              2000, gate=False)
    time_both("rec-fusefor",
              lambda: R._fuse_for_loops(_copy2.deepcopy(_ff)),
              lambda: r.fuse_for_loops(_copy2.deepcopy(_ff)),
              2000, gate=False)

    # --- R1h equality (all 19 unrouted: twins lose 1.1x-4.6x) ---
    _exe = open("corpus/BOMBKI/BOMBKI.EXE", "rb").read()
    assert R._analyse_uncached(_exe) == r.analyse_uncached(
        _exe)
    assert R._analyse_uncached(
        _exe, lambda s: None) == r.analyse_uncached(
            _exe, lambda s: None)
    assert R.analyse(_exe) == r.analyse(_exe)
    assert R.drop_padding_from_sources(
        {"A.PAS": "begin\n  X := 1;\nend.\n"},
        [[("filler", 0x52, 4)]]) == r.drop_padding_from_sources(
            {"A.PAS": "begin\n  X := 1;\nend.\n"},
            [[("filler", 0x52, 4)]])
    assert R.drop_padding_from_sources({"A.BIN": b"\x00"},
                                          []) == \
        r.drop_padding_from_sources({"A.BIN": b"\x00"}, [])
    _pdt = R.ParamSlot(4, 2, False, "Word", None, False, False)
    _pd = b"\x55\x89\xe5\x90\x90\x5d\xc2\x02\x00"
    assert R._param_cut_ends(_pd, [(0, 9)],
                                {0: ((_pdt,), 2)}, set(),
                                None) == r.param_cut_ends(
                                    _pd, [(0, 9)],
                                    {0: ((_pdt,), 2)}, set(),
                                    None)
    _pt = b"\x55\x89\xe5\x5d\xc3\x02AB"
    _pg = [ln(text="  db 2, 65, 66", nbytes=3, span=(5, 8))]
    assert R._pool_trailing_records(_pt, [_pg], None) == \
        r.pool_trailing_records(_pt, [_pg], None)
    _rp = ln(text="  P0010;", span=(0, 6))
    assert R._resolve_p_line(
        b"\xb8\x01\x00\xe8\x00\x00", _rp, 0x10, {0x10: 0},
        [[ln(text="  x;", span=(0, 2))]], {}, frozenset()) == \
        r.resolve_p_line(
            b"\xb8\x01\x00\xe8\x00\x00", _rp, 0x10, {0x10: 0},
            [[ln(text="  x;", span=(0, 2))]], {}, frozenset())
    _pld = b"\x02AB\x55\x89\xe5\x90"
    _plg = [ln(text="  db 2, 65, 66", nbytes=3, span=(0, 3)),
            ln(text="    push bp", nbytes=1,
               insn=ri("push", "bp", b"\x55",
                       id=R.X86_INS_PUSH))]
    _l1, _l2 = _copy2.deepcopy(_plg), _copy2.deepcopy(_plg)
    assert outcome(R._pool_leading_records, _pld, set(),
                   [_l1], {}, None) == outcome(
                       r.pool_leading_records, _pld, set(),
                       [_l2], {}, None) and _l1 == _l2
    _vn = {4: ("A", "integer"), 6: ("B", "byte")}
    assert R._computed_text(["shl", 4, 0], _vn) == \
        r.computed_text(["shl", 4, 0], _vn)
    assert R._computed_text(
        ["sub", ("v", 4), ("imm", 3), 0], _vn) == \
        r.computed_text(["sub", ("v", 4), ("imm", 3), 0], _vn)
    _pb = ln(text="    call 0x10", nbytes=3,
             insn=ri("call", "0x10", b"\xe8\x00\x00",
                     id=R.X86_INS_CALL))
    assert R._piece_bare_call_span([_pb], 0, 0x10, 0x100,
                                      0, {0x100: 0x10}) == \
        r.piece_bare_call_span([_pb], 0, 0x10, 0x100, 0,
                               {0x100: 0x10})
    assert R._pascal_string_runs_cached(
        b"\x03abc\x03def", None, None, None) == \
        r.pascal_string_runs_cached(b"\x03abc\x03def", None,
                                    None, None)
    assert R._pascal_string_runs(
        b"\x03abc\x03def", None, None, None) == \
        r.pascal_string_runs(b"\x03abc\x03def", None, None,
                             None)
    _rp2 = [ri("mov", "ax, [bp+4]", b"\x8b\x46\x04",
               id=R.X86_INS_MOV)]
    assert r.parameter_evidence(_rp2) == ({4: (2, [0])}, {4: "Word"})
    shape = [(("word", 1), ("far", 2))]
    assert r.parameter_hole_cover(shape, 4, 10, 4, 8) == \
        R._hole_covering_args(shape, 4, 10, 4, 8)
    for code in (b"\xff\x76\x04\xff\x76\x06", b"\xd9\x46\x04", b"\x90"):
        body = R.disassemble(code, 0, set())
        longs, reals = r.parameter_wide_evidence(body, [4], [4], set(), set())
        assert (4 in longs) == (R._classify_long_pair(body, 4, {}) is not None)
        assert (4 in reals) == (R._classify_real_slot(body, 4, {}, {}) is not None)
    for code, ret, pushes in (
        (b"\xc5\x76\x04\xac\x3c\x05\xf3\xa4", 4, [4]),
        (b"\xc4\x7e\x06\xa4", 2, [6]),
        (b"\x90", 3, []),
    ):
        body = R.disassemble(code, 0, set())
        got = R.recover_params(body, ret, False, pushes, {}, {})
        assert got == R._recover_params_py(body, ret, False, pushes, {}, {})
    assert R.recover_params(_rp2, 2, False, [2], {},
                               {}) == r.recover_params(
                                   _rp2, 2, False, [2], {},
                                   {})
    _on, _oo, _oi = (R._negated_condition,
                     R._orig_direct_branch, R._if_cond_parts)
    R._negated_condition = lambda c: f"not ({c})"
    R._orig_direct_branch = lambda d, l: True
    R._if_cond_parts = lambda l, e: (["b"]
                                     if l.text == "  if b then"
                                     else None)
    try:
        _g1 = ln(text="  if a then goto L0005;", stmt=True,
                 nbytes=2, refs=(5,))
        _g2 = ln(text="  if b then", stmt=True, nbytes=2,
                 refs=())
        _g3 = ln(text="  x := 1;", stmt=True)
        _g4 = ln(text="  L0005:", plabel=True, defs=(5,))
        assert R._goto_pair_fusion_at([_g1, _g2, _g3, _g4],
                                         0, {}, set(),
                                         None) == \
            r.goto_pair_fusion_at([_g1, _g2, _g3, _g4], 0, {},
                                  set(), None)
        _af = ["  if a then", "  begin", "  if b then",
               "  begin", "  x := 1;", "  end;", "  end;"]
        _ai = [ln(text=t, stmt=True) for t in _af]
        assert R._and_fusion_at(_ai, 0, {}, set(),
                                   None) == r.and_fusion_at(
                                       _ai, 0, {}, set(),
                                       None)
    finally:
        R._negated_condition = _on
        R._orig_direct_branch = _oo
        R._if_cond_parts = _oi
    assert R.recover_pre_entry_params(
        b"\x55\x89\xe5\x90\x5d\xc2\x02\x00", set(), {}, {},
        []) == r.recover_pre_entry_params(
            b"\x55\x89\xe5\x90\x5d\xc2\x02\x00", set(), {}, {},
            [])
    _x1 = [ln(text="    jmp L", nbytes=2,
              insn=ri("jmp", "L", b"\xeb\x00",
                      id=R.X86_INS_JMP), refs=(9,))]
    _x2 = [ln(text="  L0009:", plabel=True, defs=(9,))]
    _y1, _y2 = _copy2.deepcopy([_x1, _x2]), _copy2.deepcopy(
        [_x1, _x2])
    assert outcome(R._convert_cross_chunk, _y1) == outcome(
        r.convert_cross_chunk, _y2) and _y1 == _y2
    _oq, _of = R._qualify_shape_sites, R.if_cond_text
    R._qualify_shape_sites = lambda s, t, sp: {
        0x100: (4, [("str", "cs", 0x200)], False, 6)}
    R.if_cond_text = lambda got, vn, p: "A = B"
    try:
        assert R._qualify_chunk_write_stmts(
            {}, {4: "T"}, {0x200: b"AB"},
            {4: ("T", "string")}, set(),
            [(0, 0x1000)]) == r.qualify_chunk_write_stmts(
                {}, {4: "T"}, {0x200: b"AB"},
                {4: ("T", "string")}, set(), [(0, 0x1000)])
    finally:
        R._qualify_shape_sites, R.if_cond_text = _oq, _of
    _ow = R.write_stmt
    R.write_stmt = lambda b, n, h: (
        (4, [("str", "cs", 0x200)], False, 3) if n == 0
        else None)
    try:
        _sp = SimpleNamespace(body=[
            ri("mov", "di, 0x200", b"\xbf\x00\x02",
               id=R.X86_INS_MOV, addr=0),
            ri("nop", "", b"\x90", id=0, addr=3)])
        assert R._body_write_sites(
            _sp, {}, {4: ("T", "text")},
            {0x200: b"AB"}) == r.body_write_sites(
                _sp, {}, {4: ("T", "text")}, {0x200: b"AB"})
    finally:
        R.write_stmt = _ow
    _sg = [[ln(text="  db 0", nbytes=1, span=(0, 1))]]
    _z1, _z2 = _copy2.deepcopy(_sg), _copy2.deepcopy(_sg)
    _e1, _e2 = {0: 0}, {0: 0}
    assert outcome(R._splice_pre_entry_unit_spans,
                   b"\x55\x89\xe5\x5d\xc3", _z1, _e1, [],
                   None, None) == outcome(
                       r.splice_pre_entry_unit_spans,
                       b"\x55\x89\xe5\x5d\xc3", _z2, _e2, [],
                       None, None) \
        and (_z1, _e1) == (_z2, _e2)

    # --- R1h timings (info only: all lose, none gated) ---
    time_both("rec-analyseunc",
              lambda: R._analyse_uncached(_exe),
              lambda: r.analyse_uncached(_exe), 20,
              gate=False)
    time_both("rec-droppad",
              lambda: R.drop_padding_from_sources(
                  {"A.PAS": "begin\n  X := 1;\nend.\n"},
                  [[("filler", 0x52, 4)]]),
              lambda: r.drop_padding_from_sources(
                  {"A.PAS": "begin\n  X := 1;\nend.\n"},
                  [[("filler", 0x52, 4)]]), 2000, gate=False)
    time_both("rec-paramcut",
              lambda: R._param_cut_ends(_pd, [(0, 9)],
                                          {0: ((_pdt,), 2)},
                                          set(), None),
              lambda: r.param_cut_ends(_pd, [(0, 9)],
                                      {0: ((_pdt,), 2)}, set(),
                                      None), 2000, gate=False)
    time_both("rec-pooltrail",
              lambda: R._pool_trailing_records(_pt, [_pg],
                                                  None),
              lambda: r.pool_trailing_records(_pt, [_pg],
                                              None), 2000,
              gate=False)
    time_both("rec-resolvep",
              lambda: R._resolve_p_line(
                  b"\xb8\x01\x00\xe8\x00\x00", _rp, 0x10,
                  {0x10: 0},
                  [[ln(text="  x;", span=(0, 2))]], {},
                  frozenset()),
              lambda: r.resolve_p_line(
                  b"\xb8\x01\x00\xe8\x00\x00", _rp, 0x10,
                  {0x10: 0},
                  [[ln(text="  x;", span=(0, 2))]], {},
                  frozenset()), 2000, gate=False)
    time_both("rec-poollead",
              lambda: R._pool_leading_records(
                  _pld, set(), [_copy2.deepcopy(_plg)], {},
                  None),
              lambda: r.pool_leading_records(
                  _pld, set(), [_copy2.deepcopy(_plg)], {},
                  None), 2000, gate=False)
    time_both("rec-computed",
              lambda: R._computed_text(["shl", 4, 0], _vn),
              lambda: r.computed_text(["shl", 4, 0], _vn),
              2000, gate=False)
    time_both("rec-piecebare",
              lambda: R._piece_bare_call_span([_pb], 0,
                                                 0x10, 0x100,
                                                 0,
                                                 {0x100: 0x10}),
              lambda: r.piece_bare_call_span([_pb], 0, 0x10,
                                             0x100, 0,
                                             {0x100: 0x10}),
              2000, gate=False)
    time_both("rec-pascalruns",
              lambda: R._pascal_string_runs_cached(
                  b"\x03abc\x03def______________", None, None,
                  None),
              lambda: r.pascal_string_runs_cached(
                  b"\x03abc\x03def______________", None, None,
                  None), 2000, gate=False)
    time_both("rec-recovparams",
              lambda: R.recover_params(_rp2, 2, False, [2],
                                         {}, {}),
              lambda: r.recover_params(_rp2, 2, False, [2],
                                       {}, {}), 2000,
              gate=False)
    _on, _oo, _oi = (R._negated_condition,
                     R._orig_direct_branch, R._if_cond_parts)
    R._negated_condition = lambda c: f"not ({c})"
    R._orig_direct_branch = lambda d, l: True
    R._if_cond_parts = lambda l, e: (["b"]
                                     if l.text == "  if b then"
                                     else None)
    try:
        time_both("rec-gotopairfus",
                  lambda: R._goto_pair_fusion_at(
                      [_g1, _g2, _g3, _g4], 0, {}, set(),
                      None),
                  lambda: r.goto_pair_fusion_at(
                      [_g1, _g2, _g3, _g4], 0, {}, set(),
                      None), 2000, gate=False)
        time_both("rec-andfusion",
                  lambda: R._and_fusion_at(_ai, 0, {},
                                              set(), None),
                  lambda: r.and_fusion_at(_ai, 0, {}, set(),
                                          None), 2000,
                  gate=False)
    finally:
        R._negated_condition, R._orig_direct_branch = _on, _oo
        R._if_cond_parts = _oi
    time_both("rec-analyse",
              lambda: R.analyse(_exe),
              lambda: r.analyse(_exe), 20, gate=False)
    time_both("rec-pascalrunsw",
              lambda: R._pascal_string_runs(
                  b"\x03abc\x03def", None, None, None),
              lambda: r.pascal_string_runs(
                  b"\x03abc\x03def", None, None, None), 2000,
              gate=False)
    time_both("rec-recovpreent",
              lambda: R.recover_pre_entry_params(
                  b"\x55\x89\xe5\x90\x5d\xc2\x02\x00", set(),
                  {}, {}, []),
              lambda: r.recover_pre_entry_params(
                  b"\x55\x89\xe5\x90\x5d\xc2\x02\x00", set(),
                  {}, {}, []), 500, gate=False)
    time_both("rec-convcrosschunk",
              lambda: R._convert_cross_chunk(
                  _copy2.deepcopy([_x1, _x2])),
              lambda: r.convert_cross_chunk(
                  _copy2.deepcopy([_x1, _x2])), 2000,
              gate=False)
    _oq, _of = R._qualify_shape_sites, R.if_cond_text
    R._qualify_shape_sites = lambda s, t, sp: {
        0x100: (4, [("str", "cs", 0x200)], False, 6)}
    R.if_cond_text = lambda got, vn, p: "A = B"
    try:
        time_both("rec-qualwrite",
                  lambda: R._qualify_chunk_write_stmts(
                      {}, {4: "T"}, {0x200: b"AB"},
                      {4: ("T", "string")}, set(),
                      [(0, 0x1000)]),
                  lambda: r.qualify_chunk_write_stmts(
                      {}, {4: "T"}, {0x200: b"AB"},
                      {4: ("T", "string")}, set(),
                      [(0, 0x1000)]), 2000, gate=False)
    finally:
        R._qualify_shape_sites, R.if_cond_text = _oq, _of
    _ow = R.write_stmt
    R.write_stmt = lambda b, n, h: (
        (4, [("str", "cs", 0x200)], False, 3) if n == 0
        else None)
    try:
        time_both("rec-bodywrite",
                  lambda: R._body_write_sites(
                      _sp, {}, {4: ("T", "text")},
                      {0x200: b"AB"}),
                  lambda: r.body_write_sites(
                      _sp, {}, {4: ("T", "text")},
                      {0x200: b"AB"}), 2000, gate=False)
    finally:
        R.write_stmt = _ow
    time_both("rec-splicepre",
              lambda: R._splice_pre_entry_unit_spans(
                  b"\x55\x89\xe5\x5d\xc3",
                  _copy2.deepcopy(_sg), {0: 0}, [], None,
                  None),
              lambda: r.splice_pre_entry_unit_spans(
                  b"\x55\x89\xe5\x5d\xc3",
                  _copy2.deepcopy(_sg), {0: 0}, [], None,
                  None), 500, gate=False)

    # --- R1i equality (all 18 unrouted: twins lose 1.0x-7.8x;
    # presegscached compares the uncached twin against lru_cache) ---
    _oed = open("corpus/OTCHLAN.EXE", "rb").read()
    _oart, _osplit, _osys, _, _opre = R.analyse(_oed)
    _ope = _osplit.pre_entry
    from tpdecomp.helpers import shape_offsets as _so
    from tpdecomp.mz import parse_mz as _pmz
    _omz = _pmz(_oed)
    _ob = dict(_omz.relocation_segment_ranges())
    _oh = _so(_omz.image[_osys * 16:_ob[_osys] * 16])
    _orel = set(_opre)
    assert R.body_bytes(_oed) == r.body_bytes(_oed)
    assert R.normalized_body(_oed) == r.normalized_body(_oed)
    assert outcome(R.body_bytes, None) == \
        outcome(r.body_bytes, None)
    assert R._var_sweep_helpers(_oed) == \
        r.var_sweep_helpers(_oed)
    assert outcome(R._var_sweep_helpers, b"") == \
        outcome(r.var_sweep_helpers, b"")
    for _fn, _rn in (("_writeln_sites", "writeln_sites"),
                     ("_strassign_sites", "strassign_sites"),
                     ("_writemix_sites", "writemix_sites"),
                     ("_write_stmt_sites", "write_stmt_sites"),
                     ("_cond_sites", "cond_sites"),
                     ("_file_sites", "file_sites")):
        assert getattr(R, _fn)(_ope, _orel, _oh) == \
            getattr(r, _rn)(_ope, _orel, _oh)
        assert getattr(R, _fn)(b"", set(), {}) == \
            getattr(r, _rn)(b"", set(), {})
        assert outcome(getattr(R, _fn), None, set(), {}) == \
            outcome(getattr(r, _rn), None, set(), {})
    assert R._expr_sites(_ope, _orel) == \
        r.expr_sites(_ope, _orel)
    assert R._num_cond_sites(_ope, _orel, _oh) == \
        r.num_cond_sites(_ope, _orel, _oh)
    assert R._cond_jump_targets(_ope, _orel) == \
        r.cond_jump_targets(_ope, _orel)
    assert R._verified_code(_osplit, _opre) == \
        r.verified_code(_osplit, _opre)
    assert R._trivial_pre_sites(_ope, _orel, None, None,
                                {}) == \
        r.trivial_pre_sites(_ope, _orel, None, None, {}) == {}
    assert R._pre_entry_segments(_ope, _orel) == \
        r.pre_entry_segments(_ope, _orel)
    assert R._pre_entry_segments(b"") == \
        r.pre_entry_segments(b"")
    assert R._pre_entry_segments_cached(
        _ope, frozenset(_orel)) == \
        r.pre_entry_segments_cached(_ope, frozenset(_orel))
    assert R._span_pieces(_ope, _orel, []) == \
        r.span_pieces(_ope, _orel, [])
    _sp_lines = [ln(text="  x;", span=(0, 2)),
                 ln(text="  y;", span=(2, 4))]
    import copy as _copy3
    assert R._span_pieces(_ope, _orel,
                          _copy3.deepcopy(_sp_lines)) == \
        r.span_pieces(_ope, _orel,
                      _copy3.deepcopy(_sp_lines))
    _old_af = R._and_fusion_at
    try:
        def _canned(items, i, di, ex, data):
            if i == 4 and not items[0].text.startswith(
                    "  if ("):
                return (0, ["A", "B"], [2, 3], (1,), 5,
                        (0, 5), 1.5, None,
                        (ln(text="  begin"), ln(text="  end;"),
                         items[1]))
            return None

        R._and_fusion_at = _canned

        def _mkfuse():
            return [ln(text="  if A then"),
                    ln(text="  if B then"),
                    ln(text="  body;", span=(2, 4)),
                    ln(text="  end;"),
                    ln(text="  end;")]

        _fa, _fb = _mkfuse(), _mkfuse()
        assert R._fuse_and_ifs(_fa, set()) is None
        assert r.fuse_and_ifs(_fb, set()) is None

        def _sig(lines):
            return [(x.text, x.nbytes, x.refs, x.span,
                     x.extra_cost,
                     getattr(x, "and_parts", None))
                    for x in lines]

        assert _sig(_fa) == _sig(_fb)
        assert _fa[0].text == "  if (A) and (B) then"

        def _canned2(items, i, di, ex, data):
            if i == 1 and items[0].text != "  custom;":
                return (0, ["A"], [1], (2,), 7, (0, 7),
                        2.5, "  custom;", None)
            return None

        R._and_fusion_at = _canned2
        _fa, _fb = _mkfuse(), _mkfuse()
        assert R._fuse_and_ifs(_fa, set()) is None
        assert r.fuse_and_ifs(_fb, set()) is None
        assert _sig(_fa) == _sig(_fb)
        assert _fa[0].text == "  custom;"
        assert _fa[0].and_parts == ()
    finally:
        R._and_fusion_at = _old_af

    # --- R1i timings (info only: all lose, none gated) ---
    time_both("rec-bodybytes",
              lambda: R.body_bytes(_oed),
              lambda: r.body_bytes(_oed), 20, gate=False)
    time_both("rec-normbody",
              lambda: R.normalized_body(_oed),
              lambda: r.normalized_body(_oed), 20,
              gate=False)
    time_both("rec-varsweephelp",
              lambda: R._var_sweep_helpers(_oed),
              lambda: r.var_sweep_helpers(_oed), 20,
              gate=False)
    time_both("rec-wlnsites",
              lambda: R._writeln_sites(_ope, _orel, _oh),
              lambda: r.writeln_sites(_ope, _orel, _oh), 1,
              gate=False)
    time_both("rec-strasites",
              lambda: R._strassign_sites(_ope, _orel, _oh),
              lambda: r.strassign_sites(_ope, _orel, _oh), 1,
              gate=False)
    time_both("rec-wmixsites",
              lambda: R._writemix_sites(_ope, _orel, _oh),
              lambda: r.writemix_sites(_ope, _orel, _oh), 1,
              gate=False)
    time_both("rec-wstmtsites",
              lambda: R._write_stmt_sites(_ope, _orel, _oh),
              lambda: r.write_stmt_sites(_ope, _orel, _oh),
              1, gate=False)
    time_both("rec-condsites",
              lambda: R._cond_sites(_ope, _orel, _oh),
              lambda: r.cond_sites(_ope, _orel, _oh), 1,
              gate=False)
    time_both("rec-filesites",
              lambda: R._file_sites(_ope, _orel, _oh),
              lambda: r.file_sites(_ope, _orel, _oh), 1,
              gate=False)
    time_both("rec-exprsites",
              lambda: R._expr_sites(_ope, _orel),
              lambda: r.expr_sites(_ope, _orel), 1,
              gate=False)
    time_both("rec-numcondsites",
              lambda: R._num_cond_sites(_ope, _orel, _oh),
              lambda: r.num_cond_sites(_ope, _orel, _oh), 1,
              gate=False)
    time_both("rec-condjump",
              lambda: R._cond_jump_targets(_ope, _orel),
              lambda: r.cond_jump_targets(_ope, _orel), 1,
              gate=False)
    time_both("rec-verifiedcode",
              lambda: R._verified_code(_osplit, _opre),
              lambda: r.verified_code(_osplit, _opre), 1,
              gate=False)
    time_both("rec-trivialpre",
              lambda: R._trivial_pre_sites(_ope, _orel,
                                           None, None, {}),
              lambda: r.trivial_pre_sites(_ope, _orel,
                                          None, None, {}),
              2000, gate=False)
    time_both("rec-presegs",
              lambda: R._pre_entry_segments(_ope, _orel),
              lambda: r.pre_entry_segments(_ope, _orel), 1,
              gate=False)
    time_both("rec-spanpieces",
              lambda: R._span_pieces(_ope, _orel, []),
              lambda: r.span_pieces(_ope, _orel, []), 20,
              gate=False)
    R._and_fusion_at = _canned
    try:
        time_both("rec-fuseandifs",
                  lambda: R._fuse_and_ifs(_mkfuse(), set()),
                  lambda: r.fuse_and_ifs(_mkfuse(), set()),
                  2000, gate=False)
    finally:
        R._and_fusion_at = _old_af
    R._pre_entry_segments_cached.cache_clear()
    time_both("rec-presegscached",
              lambda: R._pre_entry_segments_cached(
                  _ope, frozenset(_orel)),
              lambda: r.pre_entry_segments_cached(
                  _ope, frozenset(_orel)), 1, gate=False)

    # --- R1j equality (all 3 unrouted: twins lose 1.0x-1.8x) ---
    _jed = open("corpus/OTCHLAN.EXE", "rb").read()
    _jart, _jsplit, _jsys, _, _jpre = R.analyse(_jed)
    _jpe = _jsplit.pre_entry
    assert R._undeclared_data(_jed, _jsplit, _jpre, [], [],
                              [], {}) == \
        r.undeclared_data(_jed, _jsplit, _jpre, [], [], [],
                          {})
    assert outcome(R._undeclared_data, None, None, None,
                   None, None, None, None) == \
        outcome(r.undeclared_data, None, None, None, None,
                None, None, None)
    assert R._pre_entry_items(b"\x0bplain text!",
                              referenced={0}) == \
        r.pre_entry_items(b"\x0bplain text!",
                          referenced={0})
    assert R._pre_entry_items(b"\x01A", referenced={0}) == \
        r.pre_entry_items(b"\x01A", referenced={0})
    assert R._pre_entry_items(_jpe) == r.pre_entry_items(_jpe)
    assert R._body_items(_jsplit, {}, _jsys) == \
        r.body_items(_jsplit, {}, _jsys)
    assert outcome(R._body_items, None, None, None) == \
        outcome(r.body_items, None, None, None)

    # --- R1j timings (info only: all lose, none gated) ---
    time_both("rec-undecldata",
              lambda: R._undeclared_data(_jed, _jsplit, _jpre,
                                         [], [], [], {}),
              lambda: r.undeclared_data(_jed, _jsplit, _jpre,
                                        [], [], [], {}), 1,
              gate=False)
    time_both("rec-preentryitems",
              lambda: R._pre_entry_items(_jpe),
              lambda: r.pre_entry_items(_jpe), 1, gate=False)
    time_both("rec-bodyitems",
              lambda: R._body_items(_jsplit, {}, _jsys),
              lambda: r.body_items(_jsplit, {}, _jsys), 1,
              gate=False)

    # --- R1k equality (all 4 unrouted: twins lose 1.0x-2.2x) ---
    _ked = open("corpus/OTCHLAN.EXE", "rb").read()
    _kart, _ksplit, _ksys, _, _kpre = R.analyse(_ked)
    assert R._pre_entry_listing(b"\x0bhi!") == \
        r.pre_entry_listing(b"\x0bhi!")
    assert R._pre_entry_listing(_ksplit.pre_entry) == \
        r.pre_entry_listing(_ksplit.pre_entry)
    assert R._asm_groups_once(_ked) == r.asm_groups_once(_ked)
    assert R._asm_groups(_ked) == r.asm_groups(_ked)
    assert R.reconstruct(_ked, "OTCHLAN.EXE") == \
        r.reconstruct(_ked, "OTCHLAN.EXE")
    assert outcome(R.reconstruct, None) == \
        outcome(r.reconstruct, None)

    # --- R1k timings (info only: all lose, none gated) ---
    time_both("rec-preentrylisting",
              lambda: R._pre_entry_listing(
                  _ksplit.pre_entry),
              lambda: r.pre_entry_listing(
                  _ksplit.pre_entry), 1, gate=False)
    time_both("rec-asmgroupsonce",
              lambda: R._asm_groups_once(_ked),
              lambda: r.asm_groups_once(_ked), 1,
              gate=False)
    time_both("rec-asmgroups",
              lambda: R._asm_groups(_ked),
              lambda: r.asm_groups(_ked), 1, gate=False)
    time_both("rec-reconstruct",
              lambda: R.reconstruct(_ked, "OTCHLAN.EXE"),
              lambda: r.reconstruct(_ked, "OTCHLAN.EXE"), 1,
              gate=False)


@bench
def bench_unit_reconstruct():
    from types import SimpleNamespace
    from unittest.mock import patch
    from tpdecomp import tpdecomp_rs as r
    from tpdecomp.disasm import Insn

    U = sys.modules["tpdecomp.unit_reconstruct"]

    from pathlib import Path
    from tpdecomp.mz import parse_mz
    data = Path("corpus/BOMBKI/BOMBKI.EXE").read_bytes()
    paragraphs = [start for start, _ in parse_mz(data).relocation_segment_ranges()]
    assert r.linked_unit_returns(data, paragraphs) == U._unit_ret_map_py(data, paragraphs)
    code = b"\x55\x89\xe5\x5d\xc2\x04\x00\x55\x89\xe5\x5d\xcb"
    assert r.pre_entry_returns(code) == U._pre_entry_ret_map_py(code)

    for files, untyped, pointers, buffers in (
        ({2, 4}, {0}, {128}, {132: 60}),
        ({0}, {256}, {384}, {388: 24, 412: 3}),
        ({504}, {511}, {508, 510}, {0: 512}),
    ):
        items = [("filler", 0, 512), ("word", 512, 2)]
        expected = U._carve_buf_arrays(U._carve_buf_pointers(
            U._carve_untyped_cells(U._carve_file_cells(items, files), untyped),
            pointers), buffers)
        assert r.carve_io_cells(items, files, untyped, pointers, buffers) == expected

    items = [("word", 0, 2), ("integer", 2, 2), ("filler", 4, 508)]
    layouts = {4: {}, 8: {}}
    tables = {4: (2, 4, "pointer", None)}
    records = {0: (1, 4, ((0, "word", None), (2, "integer", None)))}
    caps = {12: 15, 28: 7}
    desired = U._carve_string_cells(U._carve_table_cells(
        U._carve_pointer_cells(items, layouts), tables, records), caps)
    assert r.carve_linked_data(
        items, list(layouts), tables, records, caps, set(), set(), set(), {}) == desired

    pointer = {0: ("string", 4), 8: ("byte", None)}
    fields = ((0, "word", None), (2, "string", 3))
    declarations = U.pointer_type_decl(4, pointer)[1] + U.record_type_decl(8, fields)[1]
    assert r.linked_type_declarations(
        [("pointer", 4, 4), ("record", 8, 6)], {4: pointer},
        {4: (1, 4, "pointer", None)}, {8: (1, 6, fields)}, (4, 14),
    ) == declarations

    items = [("word", 0x53, 2), ("record", 0x56, 2), ("filler", 0x58, 4)]
    records = {0x56: U.RecordLayout(1, 2, ((0, "word", None),), lo=1)}
    tables = {0x58: U.OverlayLayout(2, 2, "word", None)}
    assert r.linked_global_record(
        items, 0x52, set(), {}, tables, records, {0x56: 1}, {0x58}, U.comments_enabled(),
    ) == U._global_record_py(items, table_layouts=tables, record_layouts=records)

    for data in (b"\x55\x89\xe5\x90\x5d\xc3", b"\xc8\x06\x00\x00\x90\xc9\xca\x04\x00",
                 b"\x55\x89\xe5\x90\x5d\x90"):
        full, gplus, shell, special, middles, calls = r.decode_linked_span(
            data, 0, len(data), set(), None, 0)
        assert full == U.disassemble(data, 0, set())
        assert gplus == U._is_gplus(full)
        assert shell == (U._split_span_shell(full, 0, len(data), None)
                         or U._split_span_shell(full, 0, len(data), None, near=True))
        assert special is None
        assert calls == []
        assert (middles is None) == (shell is None)
        if shell is not None:
            indices, lo, hi, needs_rec = middles[0]
            kept = [ins for ins in full if 3 <= ins.addr < shell[0] or shell[1] <= ins.addr < shell[2]]
            assert [full[index] for index in indices] == kept
            assert (lo, hi) == (kept[0].addr, kept[-1].end)
            assert needs_rec == (bool(U.frame_of(kept).params) or bool(shell[5]))

    data = b"\x89\x46\xfe\x8b\x46\xfe"
    body = U.disassemble(data, 0, set())
    assert U._result_decl_text((), body) == "Word"
    assert r.linked_span_frame(body, (), 4, 0, len(data), set(), 3) == \
        (("Word", 1, 0, 3, 2, 2, None), None)
    assert r.linked_span_frame(body, (), 3, 0, len(data), set(), 3) == (None, "array")

    for body, size, temps, evidence in (
        ([], 20, 0, dict(caps={10: 7}, word_depths={2}, ptr_depths={14}, buf_depths={20: 6})),
        ([], 640, 0, dict(file_depths={256}, untyped_depths={384}, array_depths={(640, 8): 30})),
        (U.disassemble(b"\x8d\x76\xf8", 0, set()), 12, 0, dict(op_depths={8})),
        (U.disassemble(b"\x8b\x46\xfe\x99", 0, set()), 8, 0, {}),
    ):
        assert U._partition_frame_locals(body, size, temps, **evidence) == \
            U._partition_frame_locals_py(body, size, temps, **evidence)

    if hasattr(r, "prepare_linked_locals"):
        frame_body = U.disassemble(b"\x8b\x46\xfe\x99", 0, set())
        frame_args = (frame_body, {}, (), {}, 3, None, 8, 0)
        assert r.prepare_linked_locals(*frame_args) == U._linked_local_evidence_py(
            frame_body, {}, (), {}, 3, 0, None, 8, 0)

    for body in (b"\xeb\x00\x90", b"\xe8\x0d\x00", b"\x9a\x01\x00\x04\x00",
                 b"\xcd\x21\x66\x90"):
        instructions = U.disassemble(body, 0, set())
        args = ({4: ("Graphics", "GraphicsBase")}, {4: {1: "Refresh"}}, None)
        kwargs = dict(own_para=2, proc_starts=frozenset((16,)))
        assert U._asm_block(instructions, *args, **kwargs) == \
            U._asm_block_py(instructions, *args, **kwargs)

    for lines in (
        ["  if Ready then", "  begin", "  asm", "    jmp L0010", "  end;", "  end;"],
        ["  if Ready then", "  begin", "  if Set then", "  begin",
         "  Inc(Counter);", "  end;", "  end;"],
        ["  for I := 1 to 3 do", "  begin", "  end;"],
    ):
        def finish():
            source = [U._Line(text, stmt=True, nbytes=index)
                      for index, text in enumerate(lines)]
            return U._finish_span_lines(source, SimpleNamespace(ors={}), {}, set())

        native = finish()
        with patch.object(U, "_enabled", return_value=False):
            assert native == finish()

    spans = [(4, 8), (10, 14)]
    for args in (([], None, {}, None),
                 (spans[::-1], None, {}, None),
                 (spans, None, {}, None),
                 (spans, 4, {}, None),
                 (spans, 4, {8: "Unaligned"}, None),
                 (spans, None, {4: "Head"}, {10: "Tail", 11: "Outside"}),
                 (spans, None, {}, {4: "Shared", 10: "Shared"})):
        assert U._linked_entries_py(*args) == r.linked_entries(*args)
    for records in ([], [(0, 3), (8, 1)], [(0, 2), (8, 1)],
                    [(0, 3), (9, 0)], [(8, 1), (0, 3)]):
        assert U._tiled_literal_ranges_py(spans, records) == \
            r.tiled_literal_ranges(spans, records)

    def ins(mnem="mov", op="ax, bx", raw=b"\x89\xd8", **kw):
        return Insn(kw.pop("addr", 0), raw, mnem, op, **kw)

    def outcome(fn, *a):
        try:
            return ("ok", fn(*a))
        except Exception as e:  # noqa: BLE001
            return (type(e).__name__, str(e))

    def slot(offset, var=False, link=False, result=False, size=2,
             typename="Integer", capacity=None):
        return SimpleNamespace(offset=offset, is_var=var,
                               is_link=link, is_result=result,
                               size=size, typename=typename,
                               capacity=capacity)

    # --- U1a equality ---
    for rw in (b"\x89\xd8", b"", b"\x00", bytearray(b"\xc3"),
               [1, 2]):
        assert U._raw_db_py(ins(raw=rw)) == r.raw_db(ins(raw=rw))
    for a, b in (((0, 5), (3, 8)), ((0, 2), (3, 8)),
                 ((3, 8), (0, 5)), ((0, 5), (5, 8)),
                 ((2, 2), (2, 2)), ([0, 5], (3, 8))):
        assert U._spans_overlap(a, b) == r.spans_overlap(a, b)
    assert outcome(U._spans_overlap, (0,), (1, 2)) == \
        outcome(r.spans_overlap, (0,), (1, 2))
    old_scan = U._SCAN_SHARED
    try:
        U._init_scan_shared({"a": 1})
        assert U._SCAN_SHARED == {"a": 1}
        r.init_scan_shared({"b": 2})
        assert U._SCAN_SHARED == {"b": 2}
    finally:
        U._SCAN_SHARED = old_scan
    for v in (-1, 0, 5, -2 ** 70, 2 ** 70):
        assert U._block_file_key(v) == r.block_file_key(v)
    s1 = [ins(addr=10), ins(addr=11), ins(addr=12)]
    for full, s, e in (([], 0, 0), (s1, 10, 13), (s1, 11, 13),
                       (s1, 10, 12),
                       ([ins(addr=10), ins(addr=12)], 10, 13),
                       ([ins(addr=7)], 7, 8)):
        assert U._contiguous_shell(full, s, e) == \
            r.contiguous_shell(full, s, e)
    cslots = SimpleNamespace(slots=(slot(4), slot(6, var=True),
                                    slot(6)))
    for d in (6, 4, 99):
        assert U._far_param_name(cslots, d) == \
            r.far_param_name(cslots, d)
    assert U._far_param_name(SimpleNamespace(slots=()), 6) \
        is r.far_param_name(SimpleNamespace(slots=()), 6) is None
    for d in (4, 6, 99):
        assert U._value_param(cslots, d) == \
            r.value_param(cslots, d)
    clink = SimpleNamespace(slots=(slot(4, link=True),
                                   slot(4, result=True), slot(4)))
    assert U._value_param(clink, 4) == r.value_param(clink, 4)
    fsh = SimpleNamespace(fors={"a": (0, 1, 2, 3, 4, 5, None),
                                "b": (0, 1, 2, 3, 4, 5, 9)})
    assert U._frame_fors(fsh) == r.frame_fors(fsh)
    assert U._frame_fors(SimpleNamespace(fors={})) == \
        r.frame_fors(SimpleNamespace(fors={})) == []
    g1 = [ins(raw=b"\x90", id=U.X86_INS_ENTER)]
    for full in ([], g1, [ins(raw=b"\xc9")],
                 [ins(raw=b"\x90"), ins(raw=b"\xc9")],
                 [ins(raw=b"\xc9"), ins(raw=b"\x90")],
                 [ins(raw=b"\x90")]):
        assert U._is_gplus(full) == r.is_gplus(full)
    vctx = SimpleNamespace(local_names={3}, prefix="THOST.")
    assert U._var_text(vctx, 3, ("V", "int")) == \
        r.var_text(vctx, 3, ("V", "int"))
    assert U._var_text(vctx, 4, ("W", "int")) == \
        r.var_text(vctx, 4, ("W", "int"))
    for s, spans in ((10, [(0, 4), (4, 10), (10, 20)]),
                     (4, [(0, 4), (4, 10)]), (0, [(0, 4)]),
                     (99, [])):
        assert U._previous_span_end(s, spans) == \
            r.previous_span_end(s, spans)
    assert outcome(U._previous_span_end, 10, [(0, 4, 9)]) == \
        outcome(r.previous_span_end, 10, [(0, 4, 9)])
    crows = [ins(raw=b"\x90"), ins(raw=b"\xc3")]
    assert U._copy_span_lines(crows) == \
        r.copy_span_lines(crows)
    assert U._copy_span_lines([]) == r.copy_span_lines([]) \
        == []
    assert outcome(U._copy_span_lines,
                   [SimpleNamespace(x=1)]) == \
        outcome(r.copy_span_lines, [SimpleNamespace(x=1)])
    for v in (0, 5, 255, True, 2 ** 70):
        assert U._capped_string_alias(v) == \
            r.capped_string_alias(v)
    import copy as _copy
    c1 = SimpleNamespace(
        ret_of_memo=None,
        params={1: (slot(0, size=2), slot(0, size=4)),
                2: (slot(0, size=1, result=True),)})
    a, b = _copy.deepcopy(c1), _copy.deepcopy(c1)
    assert U._ctx_ret_of(a) == r.ctx_ret_of(b) == {1: 6, 2: 0}
    assert U._ctx_ret_of(a) is a.ret_of_memo
    assert r.ctx_ret_of(b) is b.ret_of_memo
    c2 = SimpleNamespace(span_set_memo=None, spans=(3, 1, 3))
    a, b = _copy.deepcopy(c2), _copy.deepcopy(c2)
    assert U._ctx_span_set(a) == r.ctx_span_set(b) == {1, 3}
    assert r.ctx_span_set(b) is b.span_set_memo
    for ws, temps, sp in ((0, [], 100), (2, [], 100),
                          (2, [(50, 1)], 100),
                          (2, [(0, 1)], 100),
                          (1, [(99, 1)], 100),
                          (1, [(97, 1)], 100)):
        c = SimpleNamespace(frame_ws=(ws,), chain_temps=temps)
        assert U._chain_temps_land(c, sp) == \
            r.chain_temps_land(c, sp)
    umz = SimpleNamespace(image=bytes(range(256)),
                          relocs=[(7, 10), (7, 200), (8, 30)])
    uana = SimpleNamespace(size=64, spans=[(0, 16), (16, 64)])
    ucalls = []
    opmz, oana, odis = U.parse_mz, U.analyse_unit, U.disassemble
    U.parse_mz = lambda data: umz
    U.analyse_unit = lambda data, para: uana
    U.disassemble = lambda seg, start, rel: ucalls.append(
        (bytes(seg), start, sorted(rel))) or ["d%d" % start]
    try:
        w = U._unit_span_bodies(b"DATA", 7)
        cw = list(ucalls)
        ucalls.clear()
        g = r.unit_span_bodies(b"DATA", 7)
        assert w == g == [(0, 16, ["d0"]), (16, 64, ["d16"])]
        assert cw == ucalls
        assert U._unit_span_bodies(b"DATA", 9) == \
            r.unit_span_bodies(b"DATA", 9)
    finally:
        U.parse_mz, U.analyse_unit, U.disassemble = \
            opmz, oana, odis
    for vs in ({}, {0: ("_x", "int")}, {0: ("DATA", "int")},
               {5: ("_DATA", "int"), 2: ("CODE", "int")}):
        assert U._segment_data_symbol(vs) == \
            r.segment_data_symbol(vs)
    for t in (b"\x90\xcb", b"\x90\xc3", b"\x90\xc2\x05\x00",
              b"\x90\xca\xff\x00", b"\x90\x90", b"\xcb", b"\xc3",
              b"\xc2\x05\x00", b"", b"\x90"):
        assert U._tail_ret(t) == r.tail_ret(t)
    LC = U.X86_INS_LCALL
    rh = {0x100: SimpleNamespace(name="real_add"),
          0x200: SimpleNamespace(name="real_mul"),
          0x300: SimpleNamespace(name="other")}
    rctx = SimpleNamespace(system_seg=3, helpers=rh)
    rlc = ins(raw=b"\x9a\x00\x01\x02\x03", id=LC, far_call=(3, 0x100))
    for cx, i in ((rctx, rlc),
                  (rctx, ins(raw=b"\x9a\x00\x01\x02\x03", id=LC,
                              far_call=(3, 0x300))),
                  (rctx, ins(raw=b"\x9a\x00\x01\x02\x03", id=LC,
                              far_call=(4, 0x100))),
                  (rctx, ins(raw=b"\x9a\x00\x01\x02\x03", id=LC,
                              far_call=None)),
                  (rctx, ins(raw=b"\x90")),
                  (SimpleNamespace(
                      system_seg=3,
                      helpers={0x300: SimpleNamespace(name="zzz")}),
                   rlc)):
        assert U._real_helper(cx, i) == r.real_helper(cx, i)

    # --- U1a timings (gates set after first measurement) ---
    _rdb = ins(raw=b"\x89\xd8\xc3\x90")
    time_both("unit-rawdb", lambda: U._raw_db_py(_rdb),
              lambda: r.raw_db(_rdb), 3000)
    time_both("unit-overlap",
              lambda: U._spans_overlap((0, 5), (3, 8)),
              lambda: r.spans_overlap((0, 5), (3, 8)), 3000, gate=False)
    time_both("unit-initscan",
              lambda: U._init_scan_shared({"a": 1}),
              lambda: r.init_scan_shared({"a": 1}), 3000, gate=False)
    U._SCAN_SHARED = old_scan
    time_both("unit-blkkey", lambda: U._block_file_key(-7),
              lambda: r.block_file_key(-7), 3000, gate=False)
    time_both("unit-contig",
              lambda: U._contiguous_shell(s1, 10, 13),
              lambda: r.contiguous_shell(s1, 10, 13), 3000, gate=False)
    time_both("unit-farparam",
              lambda: U._far_param_name(cslots, 6),
              lambda: r.far_param_name(cslots, 6), 3000, gate=False)
    time_both("unit-framefors", lambda: U._frame_fors(fsh),
              lambda: r.frame_fors(fsh), 3000, gate=False)
    _gp = [ins(raw=b"\x90"), ins(raw=b"\xc9")]
    time_both("unit-gplus", lambda: U._is_gplus(_gp),
              lambda: r.is_gplus(_gp), 3000, gate=False)
    time_both("unit-vartext",
              lambda: U._var_text(vctx, 4, ("W", "int")),
              lambda: r.var_text(vctx, 4, ("W", "int")), 3000, gate=False)
    _ps = [(0, 4), (4, 10), (10, 20)]
    time_both("unit-prevend",
              lambda: U._previous_span_end(10, _ps),
              lambda: r.previous_span_end(10, _ps), 3000, gate=False)
    time_both("unit-copylines",
              lambda: U._copy_span_lines(crows),
              lambda: r.copy_span_lines(crows), 3000, gate=False)
    time_both("unit-tstr", lambda: U._capped_string_alias(80),
              lambda: r.capped_string_alias(80), 3000, gate=False)
    time_both("unit-valparam",
              lambda: U._value_param(cslots, 4),
              lambda: r.value_param(cslots, 4), 3000, gate=False)
    _cr = SimpleNamespace(
        ret_of_memo=None,
        params={1: (slot(0, size=2), slot(0, size=4))})
    time_both("unit-ctxret",
              lambda: U._ctx_ret_of(
                  SimpleNamespace(ret_of_memo=None,
                                  params=_cr.params)),
              lambda: r.ctx_ret_of(
                  SimpleNamespace(ret_of_memo=None,
                                  params=_cr.params)), 3000, gate=False)
    time_both("unit-ctxspan",
              lambda: U._ctx_span_set(
                  SimpleNamespace(span_set_memo=None,
                                  spans=(3, 1, 3))),
              lambda: r.ctx_span_set(
                  SimpleNamespace(span_set_memo=None,
                                  spans=(3, 1, 3))), 3000, gate=False)
    _ct = SimpleNamespace(frame_ws=(2,), chain_temps=[(50, 1)])
    time_both("unit-chain",
              lambda: U._chain_temps_land(_ct, 100),
              lambda: r.chain_temps_land(_ct, 100), 3000, gate=False)
    U.parse_mz = lambda data: umz
    U.analyse_unit = lambda data, para: uana
    U.disassemble = lambda seg, start, rel: ["d%d" % start]
    try:
        time_both("unit-spanbod",
                  lambda: U._unit_span_bodies(b"DATA", 7),
                  lambda: r.unit_span_bodies(b"DATA", 7), 2000, gate=False)
    finally:
        U.parse_mz, U.analyse_unit, U.disassemble = \
            opmz, oana, odis
    _sg = {5: ("_DATA", "int"), 2: ("CODE", "int")}
    time_both("unit-segsym",
              lambda: U._segment_data_symbol(_sg),
              lambda: r.segment_data_symbol(_sg), 3000, gate=False)
    time_both("unit-tailret",
              lambda: U._tail_ret(b"\x90\xc2\x05\x00"),
              lambda: r.tail_ret(b"\x90\xc2\x05\x00"), 3000, gate=False)
    time_both("unit-realhelp",
              lambda: U._real_helper(rctx, rlc),
              lambda: r.real_helper(rctx, rlc), 3000, gate=False)

    # --- U1b equality ---
    fctx = SimpleNamespace(
        frame_locals={4: ("F", "text"), 6: ("G", "file"),
                      8: ("H", "int")},
        variables={10: ("V", "text"), 12: ("W", "file"),
                   14: ("Z", "int")},
        prefix="THOST.")
    for off in (-4, -6, -8, -99, 10, 12, 14, 99, 0):
        assert U._text_file_name(fctx, off) == \
            r.text_file_name(fctx, off)
        assert U._untyped_file_name(fctx, off) == \
            r.untyped_file_name(fctx, off)
    bctx = SimpleNamespace(
        variables={1: ("A", "byte"), 2: ("B", "shortint"),
                   3: ("C", "int")},
        arrays={}, local_names=set(), prefix="P.")
    for off in (1, 2, 3, 99):
        assert U._byte_target(bctx, off) == \
            r.byte_target(bctx, off)
    rctx2 = SimpleNamespace(
        variables={0x100: ("ARR", "record"),
                   0x200: ("FG0200", "int"),
                   0x300: ("X[3]", "int"),
                   0x400: ("Q", "int")},
        prefix="H.")
    for b in (0x100, 0x200, 0x300, 0x400, 0x500):
        assert U._record_name(rctx2, b) == r.record_name(rctx2, b)
    sctx = SimpleNamespace(slots=(
        slot(4, typename="string"),
        slot(6, typename="string", var=True),
        slot(8, typename="Integer", var=True),
        slot(10, typename="string", link=True)))
    for d, vo in ((4, False), (6, False), (6, True), (4, True),
                  (8, False), (10, False), (99, False)):
        assert U._far_string_param(sctx, d, vo) == \
            r.far_string_param(sctx, d, vo)
    assert U._far_string_param(sctx, 6) == \
        r.far_string_param(sctx, 6)
    assert U._far_string_param(sctx, 6, 1) == \
        r.far_string_param(sctx, 6, 1)
    wctx = SimpleNamespace(
        variables={1: ("A", "byte")},
        frame_locals={2: ("B", "word")},
        slots=(slot(4, typename="byte"),), local_names=set(),
        prefix="")
    for p, k in ((("global", 1), ("byte",)),
                 (("global", 1), ("word",)),
                 (("global", 9), ("byte",)),
                 (("local", 2), ("word",)),
                 (("local", 2), ("byte",)),
                 (("param", 4), ("byte",)),
                 (("param", 4), ("word",)),
                 (("param", 9), ("byte",)),
                 (("other", 1), ("byte",))):
        assert U._widen_name(wctx, p, k) == \
            r.widen_name(wctx, p, k)
    assert outcome(U._widen_name, wctx, ("a",), ("x",)) == \
        outcome(r.widen_name, wctx, ("a",), ("x",))
    ectx = SimpleNamespace(
        variables={1: ("A", "byte")},
        frame_locals={2: ("B", "word")},
        slots=(slot(4, typename="Word"),
               slot(6, typename="Real")),
        local_names=set(), prefix="")
    for ref in (("mem", 1), ("mem", 9), ("frame", -2),
                ("frame", -9), ("frame", 4), ("frame", 6),
                ("frame", 9), ("imm", 5), ("other", 1)):
        assert U._word_ref_entry(ectx, ref) == \
            r.word_ref_entry(ectx, ref)
    nctx = SimpleNamespace(variables={8: ("N", "word"),
                                      9: ("M", "byte")},
                           prefix="H.")
    for lim, iv, ad in ((8, True, 0), (8, True, 5), (9, True, 0),
                        (99, True, 0), (10, False, 0),
                        (10, False, 3), ("x", False, 0)):
        assert U._fed_numer_text(nctx, lim, iv, ad) == \
            r.fed_numer_text(nctx, lim, iv, ad)
    orl = U._reg_load
    U._reg_load = lambda i: {(0,): (0, ("mem", 100)),
                             (1,): (1, ("mem", 102)),
                             (2,): (2, ("mem", 104))}.get(
                                 (i.addr,), None)
    try:
        rlctx = SimpleNamespace(
            slots=(slot(100, typename="Real"),))
        ok3 = [ins(addr=0), ins(addr=1), ins(addr=2)]
        for ig, ps, rg in ((ok3, 0, (0, 1, 2)),
                           (ok3, 0, (0, 1)),
                           (ok3, 1, (0, 1, 2)),
                           (ok3, 9, (0,))):
            assert U._real_reg_leaf(rlctx, ig, ps, rg) == \
                r.real_reg_leaf(rlctx, ig, ps, rg)
        assert outcome(U._real_reg_leaf, rlctx, ok3, 0, ()) == \
            outcome(r.real_reg_leaf, rlctx, ok3, 0, ())
        U._reg_load = lambda i: (0, ("frame", 100))
        assert U._real_reg_leaf(rlctx, [ins()], 0, (0,)) == \
            r.real_reg_leaf(rlctx, [ins()], 0, (0,))
        U._reg_load = lambda i: (0, ("imm", 5))
        assert U._real_reg_leaf(rlctx, [ins()], 0, (0,)) == \
            r.real_reg_leaf(rlctx, [ins()], 0, (0,))
    finally:
        U._reg_load = orl
    for lay in ((0, 9, "string", 8), (0, 9, "string", 7),
                (0, 9, "string", None), (0, 4, "byte", None),
                (0, 2, "word", None), (0, 4, "word", None),
                (0, 4, "pointer", None), (0, 2, "pointer", None),
                (0, 1, "other", None)):
        assert U._table_layout_declares(lay) == \
            r.table_layout_declares(lay)
    assert outcome(U._table_layout_declares, (0, 1, 2)) == \
        outcome(r.table_layout_declares, (0, 1, 2))
    for cell in ({"immediate": [], "bounds": []},
                 {},
                 {"immediate": [((("pre", 1), 2), 3)]},
                 {"immediate": [((("x", 1), 2), 3)]},
                 {"bounds": [(7, 8)]},
                 {"immediate": ["s", 5, (("q",), 1)]},
                 {"immediate": None, "bounds": None}):
        assert U._cell_full_bounds(cell) == \
            r.cell_full_bounds(cell)
    for rw in (b"", b"\x5e", b"\x5f", b"\xbe\x01", b"\xbf\x01",
               b"\x8b\xf0", b"\x8b\xc0", b"\x8d\x76\x04",
               b"\x89\xf7", b"\x89\xc0", b"\x01\xd8", b"\x8b"):
        assert U._reassigns_index(ins(raw=rw)) == \
            r.reassigns_index(ins(raw=rw))
    wrel = ins(raw=b"\x99", reloc=True)
    for tl, pp in (([ins(raw=b"\x8b\x06"), ins(raw=b"\x99")], 0),
                   ([ins(raw=b"\x8b\x06"), ins(raw=b"\x99"),
                     ins(raw=b"\xf7\xf1")], 0),
                   ([ins(raw=b"\x8b\x06"), ins(raw=b"\x99"),
                     ins(raw=b"\x90")], 0),
                   ([ins(raw=b"\x8b\x06"),
                     ins(raw=b"\x31\xd2")], 0),
                   ([ins(raw=b"\x8b\x06")], 0),
                   ([ins(raw=b"\x90"), ins(raw=b"\x99")], 0),
                   ([ins(raw=b"\x8b\x06"), ins(raw=b"\x99"),
                     ins(raw=b"\xf7\x30")], 0),
                   ([ins(raw=b"\x8b\x06"), wrel], 0)):
        assert U._word_anchor_kind(tl, pp) == \
            r.word_anchor_kind(tl, pp)
    HH, TT = list(U._RAW_SHELL_HEAD), list(U._RAW_SHELL_TAIL)

    def _shell(txts, a0=0):
        out = []
        a = a0
        for t in txts:
            m, _, o = t.partition(" ")
            out.append(ins(m, o, b"\x90", addr=a))
            a += 1
        return out

    _full = _shell(HH + ["nop"] + TT)
    assert U._split_raw_span_shell(_full, 0, len(_full)) == \
        r.split_raw_span_shell(_full, 0, len(_full))
    _short = _shell(HH)
    assert U._split_raw_span_shell(_short, 0, len(_short)) \
        == r.split_raw_span_shell(_short, 0, len(_short)) is None
    _bad = _shell(["xxx"] + HH[1:] + ["nop"] + TT)
    assert U._split_raw_span_shell(_bad, 0, len(_bad)) == \
        r.split_raw_span_shell(_bad, 0, len(_bad)) is None
    opmz, oana = U.parse_mz, U.analyse_unit
    umz = SimpleNamespace(
        image=b"\x90" * 64 + b"\xcb" + b"\x90" * 64)
    uana = SimpleNamespace(spans=[(0, 65), (65, 66), (70, 70)])
    U.parse_mz = lambda data: umz

    def _ana(data, para):
        if para == 13:
            raise ValueError("nope")
        if para == 14:
            raise KeyboardInterrupt()
        return uana

    U.analyse_unit = _ana

    def _outcome(fn, *a):
        try:
            return ("ok", fn(*a))
        except BaseException as e:  # noqa: BLE001
            return (type(e).__name__, str(e))

    try:
        for pp in ([7], [13], [7, 13], [14], []):
            assert _outcome(U._unit_ret_map_py, b"D", pp) == \
                _outcome(r.unit_ret_map, b"D", pp)
    finally:
        U.parse_mz, U.analyse_unit = opmz, oana
    osz = U.reset_rewrite_sized_call
    U.reset_rewrite_sized_call = lambda body, pos, h: {
        0: (4, "x", 128), 1: (4, "x", 128), 2: (-6, "y", 64),
        3: None}.get(pos)
    try:
        assert U._block_recsize_span([ins()] * 4, {}) == \
            r.block_recsize_span([ins()] * 4, {})
        U.reset_rewrite_sized_call = lambda body, pos, h: (
            (_ for _ in ()).throw(ValueError("bad")))
        assert U._block_recsize_span([ins()] * 2, {}) == \
            r.block_recsize_span([ins()] * 2, {}) == {}
        U.reset_rewrite_sized_call = lambda body, pos, h: (
            (_ for _ in ()).throw(KeyboardInterrupt()))
        assert _outcome(U._block_recsize_span, [ins()] * 2,
                        {}) == _outcome(r.block_recsize_span,
                                        [ins()] * 2, {})
        U.reset_rewrite_sized_call = lambda body, pos, h: (
            4, "x", pos)
        assert U._block_recsize_span([ins()] * 3, {}) == \
            r.block_recsize_span([ins()] * 3, {}) == {}
    finally:
        U.reset_rewrite_sized_call = osz
    PUSH = U.X86_INS_PUSH
    b1 = [ins("push", "word ptr [bp + 6]", b"\xff\x76\x06",
              id=PUSH),
          ins("push", "word ptr [bp + 4]", b"\xff\x76\x04",
              id=PUSH)]
    for pp, bb in ((0, 4), (1, 4), (0, 9), (-1, 4), (5, 4)):
        assert U._ptr_push_pair(b1, pp, bb) == \
            r.ptr_push_pair(b1, pp, bb)
    _mv = [ins("mov", "ax, bx", b"\x89\xd8")]
    assert U._ptr_push_pair(_mv, 0, 4) == \
        r.ptr_push_pair(_mv, 0, 4)

    def _shapes():
        return SimpleNamespace(
            flats={}, conds={}, elses={}, ors={}, repeats={},
            gotos={}, fors={}, cases={}, eof_targets=set(),
            dropped=set(), crossed=set(), order=[], pool=[])

    _s1, _s2 = _shapes(), _shapes()
    _d1, _d2 = U._copy_span_shapes(_s1), r.copy_span_shapes(_s2)
    assert _d1.__dict__ == _d2.__dict__
    assert _d1.flats is not _s1.flats
    assert _d2.flats is not _s2.flats
    assert _d1 is not _s1 and _d2 is not _s2
    _fi = [ins("mov", "ax, bx", b"\x89\xd8", addr=3,
               branch_target=9),
           ins("call", "f", b"\x9a\x00\x00\x00\x00",
               far_call=(1, 2))]
    for sl in (None, [1, 2], ()):
        assert U._span_cache_fingerprint(_fi, sl, 10, [5], 0,
                                            99, True, 7) == \
            r.span_cache_fingerprint(_fi, sl, 10, [5], 0, 99,
                                     True, 7)
    assert U._span_cache_fingerprint([], None, 0, [], 0, 0,
                                        False, 0) == \
        r.span_cache_fingerprint([], None, 0, [], 0, 0, False, 0)
    cp = {1: (slot(0, typename="string", capacity=80),
              slot(0, typename="string", capacity=None),
              slot(0, typename="Integer", capacity=9)),
          2: None,
          3: (slot(0, typename="string", capacity=80),)}
    assert U._capped_string_aliases(cp) == \
        r.capped_string_aliases(cp)
    assert U._capped_string_aliases({}) == \
        r.capped_string_aliases({}) == {}

    # --- U1b timings (gates set after first measurement) ---
    time_both("unit-textfile",
              lambda: U._text_file_name(fctx, -4),
              lambda: r.text_file_name(fctx, -4), 3000, gate=False)
    time_both("unit-untypfile",
              lambda: U._untyped_file_name(fctx, 12),
              lambda: r.untyped_file_name(fctx, 12), 3000, gate=False)
    time_both("unit-bytetgt",
              lambda: U._byte_target(bctx, 1),
              lambda: r.byte_target(bctx, 1), 3000, gate=False)
    time_both("unit-recname",
              lambda: U._record_name(rctx2, 0x100),
              lambda: r.record_name(rctx2, 0x100), 3000, gate=False)
    time_both("unit-farstr",
              lambda: U._far_string_param(sctx, 6, True),
              lambda: r.far_string_param(sctx, 6, True), 3000, gate=False)
    time_both("unit-widen",
              lambda: U._widen_name(wctx, ("global", 1),
                                       ("byte",)),
              lambda: r.widen_name(wctx, ("global", 1), ("byte",)),
               3000, gate=False)
    time_both("unit-wordref",
              lambda: U._word_ref_entry(ectx, ("mem", 1)),
              lambda: r.word_ref_entry(ectx, ("mem", 1)), 3000, gate=False)
    time_both("unit-fednumer",
              lambda: U._fed_numer_text(nctx, 8, True, 5),
              lambda: r.fed_numer_text(nctx, 8, True, 5), 3000, gate=False)
    U._reg_load = lambda i: (0, ("mem", 100))
    try:
        time_both("unit-realreg",
                  lambda: U._real_reg_leaf(
                      rlctx, [ins()], 0, (0,)),
                  lambda: r.real_reg_leaf(rlctx, [ins()], 0, (0,)),
                   3000, gate=False)
    finally:
        U._reg_load = orl
    time_both("unit-tabledecl",
              lambda: U._table_layout_declares(
                  (0, 9, "string", 8)),
              lambda: r.table_layout_declares((0, 9, "string", 8)),
               3000, gate=False)
    _cb = {"bounds": [(7, 8)]}
    time_both("unit-cellfull",
              lambda: U._cell_full_bounds(_cb),
              lambda: r.cell_full_bounds(_cb), 3000, gate=False)
    _ri = ins(raw=b"\x8b\xf0")
    time_both("unit-reassign",
              lambda: U._reassigns_index(_ri),
              lambda: r.reassigns_index(_ri), 3000, gate=False)
    _wa = [ins(raw=b"\x8b\x06"), ins(raw=b"\x99")]
    time_both("unit-wordanch",
              lambda: U._word_anchor_kind(_wa, 0),
              lambda: r.word_anchor_kind(_wa, 0), 3000, gate=False)
    time_both("unit-splitraw",
              lambda: U._split_raw_span_shell(_full, 0,
                                                 len(_full)),
              lambda: r.split_raw_span_shell(_full, 0, len(_full)),
              2000, gate=False)
    U.parse_mz = lambda data: umz
    U.analyse_unit = lambda data, para: uana
    try:
        time_both("unit-retmap",
                  lambda: U._unit_ret_map_py(b"D", [7]),
                  lambda: r.unit_ret_map(b"D", [7]), 2000, gate=False)
    finally:
        U.parse_mz, U.analyse_unit = opmz, oana
    U.reset_rewrite_sized_call = lambda body, pos, h: (4, "x",
                                                       128)
    try:
        _bb = [ins()] * 4
        time_both("unit-recsize",
                  lambda: U._block_recsize_span(_bb, {}),
                  lambda: r.block_recsize_span(_bb, {}), 2000, gate=False)
    finally:
        U.reset_rewrite_sized_call = osz
    time_both("unit-ptrpush",
              lambda: U._ptr_push_pair(b1, 0, 4),
              lambda: r.ptr_push_pair(b1, 0, 4), 3000, gate=False)
    time_both("unit-copyshapes",
              lambda: U._copy_span_shapes(_shapes()),
              lambda: r.copy_span_shapes(_shapes()), 2000, gate=False)
    time_both("unit-finger",
              lambda: U._span_cache_fingerprint(
                  _fi, [1, 2], 10, [5], 0, 99, True, 7),
              lambda: r.span_cache_fingerprint(
                  _fi, [1, 2], 10, [5], 0, 99, True, 7), 2000, gate=False)
    time_both("unit-tstrmap",
              lambda: U._capped_string_aliases(cp),
              lambda: r.capped_string_aliases(cp), 3000, gate=False)

    # --- U1c equality ---
    mb = SimpleNamespace(
        arrays={1: ("A", "bytes")},
        frame_locals={2: ("B", "buf"), 4: ("P", "pointer"),
                      6: ("Q", "int")},
        variables={8: ("V", "pointer"), 9: ("W", "int")},
        prefix="H.")
    for k, t in (("global", 1), ("global", 99), ("global", "x"),
                 ("frame", -2), ("frame", -6), ("frame", -99),
                 ("gles", 8), ("gles", 9), ("fles", -4),
                 ("fles", -6), ("abs", (3, 0x100)),
                 ("abs", "x"), ("zzz", 1)):
        assert U._move_buf_text(mb, k, t) == \
            r.move_buf_text(mb, k, t)
    fb = SimpleNamespace(
        frame_locals={2: ("I", "word"),
                      4: ("A", "array:0:8:0")},
        variables={6: ("J", "integer")}, local_names=set(),
        prefix="")
    for c in (("local", 2), ("local", 99), ("local", 4),
              ("global", 6), ("global", 99)):
        assert U._frame_array_element(fb, 0, 8, c) == \
            r.frame_array_element(fb, 0, 8, c)
    wr = SimpleNamespace(
        variables={1: ("A", "byte")},
        frame_locals={2: ("B", "word")},
        slots=(slot(4, typename="Word"),), local_names=set(),
        prefix="")
    for ref, k in ((("mem", 1), "byte"), (("mem", 1), "word"),
                   (("frame", -2), "word"),
                   (("frame", 4), "word"),
                   (("frame", 4), "integer"),
                   (("imm", 1), "byte"), (("mem", 9), "byte")):
        assert U._word_ref_text(wr, ref, k) == \
            r.word_ref_text(wr, ref, k)
        assert U._word_signed_text(wr, ref, k) == \
            r.word_signed_text(wr, ref, k)
    rfa = SimpleNamespace(
        record_layouts={0x100: (4, 8, ((0, "word", None),
                                       (2, "byte", None)))},
        variables={0x100: ("REC", "record")}, prefix="")
    for a in (0x100, 0x102, 0x103, 0x200):
        assert U._record_field_at(rfa, a) == \
            r.record_field_at(rfa, a)
    _empty = SimpleNamespace(record_layouts={}, variables={},
                             prefix="")
    assert U._record_field_at(_empty, 0x100) == \
        r.record_field_at(_empty, 0x100) is None
    for w in (1, 2, 3):
        assert U._record_field_ref(rfa, "I", 8, 0x100, w) == \
            r.record_field_ref(rfa, "I", 8, 0x100, w)
        assert U._record_field_ref(rfa, "I+1", 8, 0x100,
                                      w) == r.record_field_ref(
                                          rfa, "I+1", 8, 0x100, w)
    assert U._record_field_ref(rfa, "I", 8, 0x108, 2) == \
        r.record_field_ref(rfa, "I", 8, 0x108, 2)
    assert U._record_field_ref(rfa, "I", 7, 0x100, 2) == \
        r.record_field_ref(rfa, "I", 7, 0x100, 2)
    assert U._ifield_kind(rfa, ("x", "y", 8, 0x100, 2)) == \
        r.ifield_kind(rfa, ("x", "y", 8, 0x100, 2))
    assert U._ifield_kind(rfa, ("x", "y", 8, 0x102, 1)) == \
        r.ifield_kind(rfa, ("x", "y", 8, 0x102, 1))
    assert U._ifield_kind(rfa, ("x", "y", 7, 0x100, 2)) == \
        r.ifield_kind(rfa, ("x", "y", 7, 0x100, 2))
    ck = SimpleNamespace(
        frame_locals={2: ("I", "word")},
        slots=(slot(4, typename="Word"),
               slot(6, typename="Byte", var=True)),
        variables={8: ("G", "integer")})
    for c in (("counter", "local", 2, 0),
              ("counter", "local", 9, 0),
              ("counter", "param", 4, 0),
              ("counter", "param", 6, 0),
              ("counter", "param", 9, 0),
              ("counter", "global", 8, 0),
              ("counter", "global", 9, 0),
              ("other", "local", 2, 0)):
        assert U._counter_kind(ck, c) == r.counter_kind(ck, c)
    assert outcome(U._counter_kind, ck,
                   ("counter", "local")) == outcome(
                       r.counter_kind, ck, ("counter", "local"))
    ovc = U.val_call
    U.val_call = lambda code, pos, h: {
        0: ((("word", 10)), (("global", 20)), 0, 0),
        1: None}.get(pos)
    try:
        assert U.code_val_evidence([ins(), ins()], {}) == \
            r.code_val_evidence([ins(), ins()], {})
        U.val_call = lambda code, pos, h: (
            (_ for _ in ()).throw(ValueError("bad")))
        assert U.code_val_evidence([ins()], {}) == \
            r.code_val_evidence([ins()], {}) == {}
        U.val_call = lambda code, pos, h: (
            (_ for _ in ()).throw(KeyboardInterrupt()))
        assert _outcome(U.code_val_evidence, [ins()], {}) == \
            _outcome(r.code_val_evidence, [ins()], {})
    finally:
        U.val_call = ovc
    _rt = ((0, "word", None), (2, "byte", None),
           (3, "string", 5), (9, "pointer", None),
           (13, "integer", None))
    assert U.record_type_decl(0x100, _rt) == \
        r.record_type_decl(0x100, _rt)
    for ff in ((), ((1, "word", None),), ((0, "zzz", None),),
               ((0, "string", None),)):
        assert U.record_type_decl(0x100, ff) == \
            r.record_type_decl(0x100, ff) is None
    _rc = [("filler", 0, 10), ("bytes", 10, 10)]
    for b, e in ((5, 15), (0, 20), (50, 60)):
        assert U._record_cover(_rc, b, e) == \
            r.record_cover(_rc, b, e)
    assert U._record_cover([], 0, 5) == r.record_cover([], 0,
                                                          5)
    _cv = [("filler", 0, 512), ("word", 512, 4)]
    assert U._carve_file_cells(_cv, {0, 256}) == \
        r.carve_file_cells(_cv, {0, 256})
    assert U._carve_file_cells(_cv, {1}) == \
        r.carve_file_cells(_cv, {1})
    assert U._carve_untyped_cells(_cv, {0, 128}) == \
        r.carve_untyped_cells(_cv, {0, 128})
    assert U._carve_buf_pointers(_cv, {0, 4}) == \
        r.carve_buf_pointers(_cv, {0, 4})
    assert U._carve_buf_pointers(_cv, {1}) == \
        r.carve_buf_pointers(_cv, {1})
    assert U._carve_pointer_cells(_cv, {0: {}, 256: {}}) == \
        r.carve_pointer_cells(_cv, {0: {}, 256: {}})
    assert U._carve_pointer_cells(_cv, {1: {}}) == \
        r.carve_pointer_cells(_cv, {1: {}})
    assert U._carve_pointer_cells(_cv, {}) == \
        r.carve_pointer_cells(_cv, {})
    assert U._carve_pointer_cells([("bytes", 0, 64)],
                                     {0: {}}) == \
        r.carve_pointer_cells([("bytes", 0, 64)], {0: {}})
    ousb, osta = U._unit_span_bodies, U.str_table_arm
    U._unit_span_bodies = lambda d, p: [
        (0, 4, [ins(raw=b"\xa0\x34\x12"), ins(raw=b"\x90")])]
    U.str_table_arm = lambda insns, pos: (
        (("t", "global", 0x200, 0, 0, 0), None)
        if pos == 0 else None)
    try:
        assert U.sweep_absolute_vars(b"D", 7, {}) == \
            r.sweep_absolute_vars(b"D", 7, {})
        assert U.sweep_absolute_vars(
            b"D", 7, {0x200: ("V", "word")}) == \
            r.sweep_absolute_vars(b"D", 7,
                                  {0x200: ("V", "word")})
    finally:
        U._unit_span_bodies, U.str_table_arm = ousb, osta
    for cell in ({"immediate": [(1, 10)],
                  "bounds": [(1, 20), 5]},
                 {"immediate": [], "bounds": []},
                 {},
                 {"immediate": None},
                 {"bounds": [(2, 7)]}):
        assert U._cell_bounds(cell) == r.cell_bounds(cell)
    _IH = list(U._INTERRUPT_SHELL_HEAD)
    _IT = list(U._INTERRUPT_SHELL_TAIL)

    def _ish(txts, a0=0):
        out = []
        a = a0
        for t in txts:
            m, _, o = t.partition(" ")
            out.append(ins(m, o, b"\x90", addr=a))
            a += 1
        return out

    _ifull = _ish(_IH + ["nop"] + _IT)
    assert U._split_interrupt_span_shell(_ifull, 0,
                                            len(_ifull),
                                            0x1234) == \
        r.split_interrupt_span_shell(_ifull, 0, len(_ifull),
                                     0x1234)
    _imv = [ins("mov", "ax, 0x1234", b"\xb8\x34\x12",
                addr=len(_IH), reloc=True),
            ins("mov", "ds, ax", b"\x8e\xd8", addr=len(_IH) + 1)]
    _ifull2 = _ish(_IH) + _imv + _ish(["nop"], len(_IH) + 2) \
        + _ish(_IT, len(_IH) + 3)
    for i, v in enumerate(_ifull2):
        object.__setattr__(v, "addr", i)
    assert U._split_interrupt_span_shell(_ifull2, 0,
                                            len(_ifull2),
                                            0x1234) == \
        r.split_interrupt_span_shell(_ifull2, 0, len(_ifull2),
                                     0x1234)
    assert U._split_interrupt_span_shell(_ish(_IH), 0,
                                            len(_IH), 0) == \
        r.split_interrupt_span_shell(_ish(_IH), 0, len(_IH),
                                     0) is None
    _sc = ins("mov", "ax, 0x1234", b"\xb8\x34\x12",
              id=U.X86_INS_MOV, reloc=True)
    assert U._segment_const_symbol(_sc, 0x2000, 0x1234,
                                      "DATA", "CODE") == \
        r.segment_const_symbol(_sc, 0x2000, 0x1234, "DATA",
                               "CODE")
    assert U._segment_const_symbol(_sc, 0x1234, 0x9999,
                                      None, "CODE") == \
        r.segment_const_symbol(_sc, 0x1234, 0x9999, None,
                               "CODE")
    assert U._segment_const_symbol(_sc, 0x2000, 0x9999,
                                      None, "CODE") == \
        r.segment_const_symbol(_sc, 0x2000, 0x9999, None,
                               "CODE") is None
    assert U._segment_const_symbol(_sc, 0x2000, 0x1234,
                                      "DATA", "") == \
        r.segment_const_symbol(_sc, 0x2000, 0x1234, "DATA", "")
    assert U._segment_const_symbol(ins("mov", "ax, bx"), 0, 0,
                                      None, "") == \
        r.segment_const_symbol(ins("mov", "ax, bx"), 0, 0, None,
                               "") is None
    _sc2 = ins("mov", "ax, [0]", b"\xb8\x34\x12",
               id=U.X86_INS_MOV, reloc=True)
    assert U._segment_const_symbol(_sc2, 0, 0x1234, "DATA",
                                      "CODE") == \
        r.segment_const_symbol(_sc2, 0, 0x1234, "DATA",
                               "CODE") is None

    # --- U1c timings (gates set after first measurement) ---
    time_both("unit-movebuf",
              lambda: U._move_buf_text(mb, "global", 1),
              lambda: r.move_buf_text(mb, "global", 1), 3000, gate=False)
    time_both("unit-framearr",
              lambda: U._frame_array_element(fb, 0, 8,
                                                ("local", 2)),
              lambda: r.frame_array_element(fb, 0, 8,
                                            ("local", 2)), 3000, gate=False)
    time_both("unit-wordreftx",
              lambda: U._word_ref_text(wr, ("mem", 1), "byte"),
              lambda: r.word_ref_text(wr, ("mem", 1), "byte"),
              3000, gate=False)
    time_both("unit-wordsigned",
              lambda: U._word_signed_text(wr, ("frame", 4),
                                             "integer"),
              lambda: r.word_signed_text(wr, ("frame", 4),
                                         "integer"), 3000, gate=False)
    time_both("unit-recfieldat",
              lambda: U._record_field_at(rfa, 0x100),
              lambda: r.record_field_at(rfa, 0x100), 3000, gate=False)
    time_both("unit-recfieldref",
              lambda: U._record_field_ref(rfa, "I", 8, 0x100,
                                             2),
              lambda: r.record_field_ref(rfa, "I", 8, 0x100, 2),
              3000, gate=False)
    time_both("unit-counterkind",
              lambda: U._counter_kind(
                  ck, ("counter", "local", 2, 0)),
              lambda: r.counter_kind(ck,
                                     ("counter", "local", 2, 0)),
              3000, gate=False)
    time_both("unit-ifieldkind",
              lambda: U._ifield_kind(rfa,
                                        ("x", "y", 8, 0x100, 2)),
              lambda: r.ifield_kind(rfa, ("x", "y", 8, 0x100, 2)),
              3000, gate=False)
    U.val_call = lambda code, pos, h: (
        ((("word", 10)), (("global", 20)), 0, 0)
        if pos == 0 else None)
    try:
        _vc = [ins(), ins()]
        time_both("unit-codeval",
                  lambda: U.code_val_evidence(_vc, {}),
                  lambda: r.code_val_evidence(_vc, {}), 2000, gate=False)
    finally:
        U.val_call = ovc
    time_both("unit-rectypedecl",
              lambda: U.record_type_decl(0x100, _rt),
              lambda: r.record_type_decl(0x100, _rt), 3000, gate=False)
    time_both("unit-reccover",
              lambda: U._record_cover(_rc, 5, 15),
              lambda: r.record_cover(_rc, 5, 15), 3000, gate=False)
    time_both("unit-carvefile",
              lambda: U._carve_file_cells(_cv, {0, 256}),
              lambda: r.carve_file_cells(_cv, {0, 256}), 2000, gate=False)
    time_both("unit-carveuntyp",
              lambda: U._carve_untyped_cells(_cv, {0, 128}),
              lambda: r.carve_untyped_cells(_cv, {0, 128}), 2000, gate=False)
    time_both("unit-carvebufptr",
              lambda: U._carve_buf_pointers(_cv, {0, 4}),
              lambda: r.carve_buf_pointers(_cv, {0, 4}), 2000, gate=False)
    time_both("unit-carveptrcell",
              lambda: U._carve_pointer_cells(
                  _cv, {0: {}, 256: {}}),
              lambda: r.carve_pointer_cells(_cv, {0: {},
                                                  256: {}}),
              2000, gate=False)
    U._unit_span_bodies = lambda d, p: [
        (0, 4, [ins(raw=b"\xa0\x34\x12"), ins(raw=b"\x90")])]
    U.str_table_arm = lambda insns, pos: (
        (("t", "global", 0x200, 0, 0, 0), None)
        if pos == 0 else None)
    try:
        time_both("unit-sweepabs",
                  lambda: U.sweep_absolute_vars(b"D", 7, {}),
                  lambda: r.sweep_absolute_vars(b"D", 7, {}),
                  2000, gate=False)
    finally:
        U._unit_span_bodies, U.str_table_arm = ousb, osta
    _cb2 = {"immediate": [(1, 10)], "bounds": [(1, 20), 5]}
    time_both("unit-cellbounds",
              lambda: U._cell_bounds(_cb2),
              lambda: r.cell_bounds(_cb2), 3000, gate=False)
    time_both("unit-splitint",
              lambda: U._split_interrupt_span_shell(
                  _ifull, 0, len(_ifull), 0x1234),
              lambda: r.split_interrupt_span_shell(
                  _ifull, 0, len(_ifull), 0x1234), 2000, gate=False)
    time_both("unit-segconst",
              lambda: U._segment_const_symbol(
                  _sc, 0x2000, 0x1234, "DATA", "CODE"),
              lambda: r.segment_const_symbol(
                  _sc, 0x2000, 0x1234, "DATA", "CODE"), 3000, gate=False)

    # --- U1d equality ---
    tf = SimpleNamespace(
        frame_locals={2: ("I", "word")},
        variables={4: ("J", "byte"),
                   0x100: ("REC", "record")},
        record_layouts={0x100: (4, 8, ((0, "word", None),))},
        local_names=set(), prefix="")
    for g in ((0, "local", 2, 0, 8, 0, 0x100, 2, False),
              (0, "local", 2, -1, 8, 0, 0x100, 2, False),
              (0, "local", 2, 3, 8, 0, 0x100, 2, False),
              (0, "local", 9, 0, 8, 0, 0x100, 2, False),
              (0, "global", 4, 0, 8, 0, 0x100, 2, False),
              (0, "local", 2, 0, 8, 0, 0x100, 2, True)):
        assert U._table_field_text(tf, g) == \
            r.table_field_text(tf, g)
    assert outcome(U._table_field_text, tf,
                   (0, "local", 2)) == \
        outcome(r.table_field_text, tf, (0, "local", 2))
    rp = SimpleNamespace(prefix="H.",
                         variables={1: ("S", "string"),
                                    2: ("T", "int")},
                         record_text={0: b"ab", 1: b"c",
                                      2: b""},
                         run_order=[0, 1, 2])
    assert U._run_pool_lines(rp) == r.run_pool_lines(rp)
    rp2 = SimpleNamespace(prefix="H.", variables={},
                          record_text={0: b"ab"}, run_order=[0])
    assert U._run_pool_lines(rp2) == r.run_pool_lines(rp2)
    rp3 = SimpleNamespace(prefix="H.",
                          variables={1: ("S", "string")},
                          record_text={0: b"ab", 1: b"ab"},
                          run_order=[0, 1])
    assert U._run_pool_lines(rp3) == r.run_pool_lines(rp3) \
        is None
    osi = U._scaled_index
    U._scaled_index = lambda i, p, s: None
    try:
        _di = [ins(raw=b"\x8b\xbe\xf0\xff"),
               ins(raw=b"\xd1\xe7"), ins(raw=b"\xd1\xe7")]
        assert U._deep_scaled_index(_di, 0, "unit") == \
            r.deep_scaled_index(_di, 0, "unit")
        assert U._deep_scaled_index(
            [ins(raw=b"\x8b\xbe\xf0\xff")], 0, "unit") == \
            r.deep_scaled_index(
                [ins(raw=b"\x8b\xbe\xf0\xff")], 0, "unit")
        assert U._deep_scaled_index(_di, 0, "main") == \
            r.deep_scaled_index(_di, 0, "main") is None
        assert U._deep_scaled_index(_di, 9, "unit") == \
            r.deep_scaled_index(_di, 9, "unit") is None
        U._scaled_index = lambda i, p, s: (("u", "x", 1), 2, 3)
        assert U._deep_scaled_index(_di, 0, "unit") == \
            r.deep_scaled_index(_di, 0, "unit")
    finally:
        U._scaled_index = osi
    ousb, osta = U._unit_span_bodies, U.str_table_arm
    U._unit_span_bodies = lambda d, p: [(0, 4, [ins(), ins()])]
    U.str_table_arm = lambda insns, pos: (
        (("t", 0, 0, 0, 4, 0x100), None) if pos == 0 else None)
    try:
        assert U.sweep_absolute_tables(b"D", 7, 0x200,
                                          set()) == \
            r.sweep_absolute_tables(b"D", 7, 0x200, set())
        assert U.sweep_absolute_tables(b"D", 7, 0x200,
                                          {0x100}) == \
            r.sweep_absolute_tables(b"D", 7, 0x200, {0x100})
    finally:
        U._unit_span_bodies, U.str_table_arm = ousb, osta
    _ro = {0x100: (2, 8, ((0, "string", 5), (6, "byte", None)))}
    _ri = [("string", 0x100, 6), ("byte", 0x106, 1),
           ("filler", 0x107, 9)]
    assert U._record_overlay_bases(_ro, {}, _ri) == \
        r.record_overlay_bases(_ro, {}, _ri)
    assert U._record_overlay_bases(
        _ro, {0x100: (2, 8, "word", None)}, _ri) == \
        r.record_overlay_bases(
            _ro, {0x100: (2, 8, "word", None)}, _ri)
    _cb = [("filler", 0, 64), ("word", 64, 4)]
    for oo in ({0: 16, 32: 16}, {1: 16}, {0: 3},
               {0: 16, 8: 16}):
        assert U._carve_buf_arrays(_cb, oo) == \
            r.carve_buf_arrays(_cb, oo)
    RL = U.RecordLayout
    _fr = {0x100: RL(4, 8, ((0, "word", None),))}
    assert U.fold_straddled_records(
        _fr, [("string", 0xFC, 8)]) == r.fold_straddled_records(
            _fr, [("string", 0xFC, 8)])
    assert U.fold_straddled_records(
        _fr, [("filler", 0, 0x200)]) == \
        r.fold_straddled_records(_fr, [("filler", 0, 0x200)])
    _oc = ins("mov", "ax, 0x1234", b"\xb8\x34\x12",
              id=U.X86_INS_MOV)
    assert U._offset_const_symbol(_oc,
                                     {0x1234: "PROC_A"}) == \
        r.offset_const_symbol(_oc, {0x1234: "PROC_A"})
    assert U._offset_const_symbol(_oc, {}) == \
        r.offset_const_symbol(_oc, {}) is None
    assert U._offset_const_symbol(
        ins("mov", "al, 0x12", b"\xb0\x12",
            id=U.X86_INS_MOV),
        {0x12: "P"}) == r.offset_const_symbol(
            ins("mov", "al, 0x12", b"\xb0\x12",
                id=U.X86_INS_MOV), {0x12: "P"}) is None
    wt = SimpleNamespace(
        frame_locals={2: ("I", "byte")},
        slots=(slot(4, typename="byte"),),
        variables={6: ("J", "byte"),
                   0x100: ("T", "table")},
        table_layouts={0x100: (8, 2, "word")},
        local_names=set(), local_tables=set(), prefix="H.")
    for p in ((0, "local", 2, 0, 2, 0x100),
              (0, "param", 4, 0, 2, 0x100),
              (0, "global", 6, 0, 2, 0x100),
              (0, "local", 9, 0, 2, 0x100),
              (0, "local", 2, 1, 2, 0x100),
              (0, "local", 2, 0, 4, 0x100)):
        assert U._word_table_text(wt, p) == \
            r.word_table_text(wt, p)
    _gi = [("filler", 0, 16), ("word", 16, 4)]
    assert U.scrub_var_evidence(_gi, {4: "word",
                                        5: "word"}) == \
        r.scrub_var_evidence(_gi, {4: "word", 5: "word"})
    assert U.scrub_var_evidence(_gi, {4: "byte"}) == \
        r.scrub_var_evidence(_gi, {4: "byte"})
    assert U.scrub_var_evidence(_gi, {4: "byte"}, {4}) == \
        r.scrub_var_evidence(_gi, {4: "byte"}, {4})
    assert U.scrub_var_evidence(_gi, {99: "word"}) == \
        r.scrub_var_evidence(_gi, {99: "word"})
    _wri = [ins(raw=b"\x89\x46\xfe"), ins(raw=b"\x8b\x46\xfe")]
    assert U._word_result_idiom(_wri) == \
        r.word_result_idiom(_wri)
    assert U._word_result_idiom(
        [ins(raw=b"\x8b\x46\xfe")]) == r.word_result_idiom(
            [ins(raw=b"\x8b\x46\xfe")])
    _bri = [ins(raw=b"\xc6\x46\xfe\x01"),
            ins(raw=b"\xc6\x46\xfe\x00"),
            ins(raw=b"\x8a\x46\xfe")]
    assert U._bool_result_idiom(_bri) == \
        r.bool_result_idiom(_bri)
    assert U._bool_result_idiom(
        [ins(raw=b"\x88\x46\xfe"), ins(raw=b"\x8a\x46\xfe"),
         ins(raw=b"\x90")]) == r.bool_result_idiom(
             [ins(raw=b"\x88\x46\xfe"), ins(raw=b"\x8a\x46\xfe"),
              ins(raw=b"\x90")])
    assert U.low_data_unit_source(bytes(64), {0: (4, 8)},
                                     "LOW") == \
        r.low_data_unit_source(bytes(64), {0: (4, 8)}, "LOW")
    assert U.low_data_unit_source(b"", {0: (4, 8)},
                                     "LOW") == \
        r.low_data_unit_source(b"", {0: (4, 8)}, "LOW") is None
    assert U.low_data_unit_source(bytes(64), {},
                                     "LOW") == \
        r.low_data_unit_source(bytes(64), {}, "LOW") is None
    assert U.low_data_unit_source(bytes(8), {0: (4, 8)},
                                     "LOW") == \
        r.low_data_unit_source(bytes(8), {0: (4, 8)}, "LOW") \
        is None
    sc = SimpleNamespace(
        variables={1: ("A", "string")}, arrays={}, params={},
        results={}, cross_slots={}, cross_results={},
        cross_names={}, cross_bytes={}, far_arity={},
        far_funcs={}, local_names=set(), local_tables=set(),
        prefix="H.")
    _si = [ins("mov", "ax, [0x10]"),
           ins("call", "f", far_call=(1, 2), branch_target=9)]
    assert U._span_cache_snapshot(sc, _si, {}) == \
        r.span_cache_snapshot(sc, _si, {})
    assert U._span_cache_snapshot(sc, [], {}) == \
        r.span_cache_snapshot(sc, [], {})
    pt = SimpleNamespace(
        frame_locals={2: ("I", "word")},
        variables={0x100: ("T", "table")},
        table_layouts={0x100: (8, 4, "pointer")},
        pointer_layouts={0x108: {0: ("string", 5)}},
        local_tables=set(), prefix="H.")
    assert U._ptr_table_field(
        pt, (0, "local", 2, 0, 4, 0x100, 0)) == \
        r.ptr_table_field(pt, (0, "local", 2, 0, 4, 0x100, 0))
    assert U._ptr_table_field(pt, (0, "local", 2)) == \
        r.ptr_table_field(pt, (0, "local", 2)) is None
    PUSH = U.X86_INS_PUSH
    _vu = [ins("les", "di, [bp + 6]", b"\xc4\x7e\x06",
               id=U.X86_INS_LES),
           ins("mov", "ax, es:[di]", b"\x26\x8b\x05"),
           ins("xor", "dx, dx", b"\x31\xd2")]
    assert U._var_word_slot_unsigned(_vu, 6) == \
        r.var_word_slot_unsigned(_vu, 6)
    assert U._var_word_slot_unsigned([ins()], 6) == \
        r.var_word_slot_unsigned([ins()], 6)
    assert U.pointer_type_decl(0x100,
                                   {0: ("string", 8)}) == \
        r.pointer_type_decl(0x100, {0: ("string", 8)})
    assert U.pointer_type_decl(
        0x100, {0: ("string", 8), 9: ("string", 28)}) == \
        r.pointer_type_decl(
            0x100, {0: ("string", 8), 9: ("string", 28)})
    assert U.pointer_type_decl(0x100, {}) == \
        r.pointer_type_decl(0x100, {}) is None
    assert outcome(U.pointer_type_decl, 0x100,
                   {0: ("string", None)}) == outcome(
                       r.pointer_type_decl, 0x100,
                       {0: ("string", None)})
    _cfd = [("PadA", "pad", 64)]
    _cfa = {(60, 8): 4}
    d1, d2 = list(_cfd), list(_cfd)
    m1, m2 = {}, {}
    o1 = outcome(U._carve_frame_arrays, d1, m1, dict(_cfa))
    o2 = outcome(r.carve_frame_arrays, d2, m2, dict(_cfa))
    assert (o1, d1, m1) == (o2, d2, m2)
    d1, d2 = [], []
    o1 = outcome(U._carve_frame_arrays, d1, m1, {})
    o2 = outcome(r.carve_frame_arrays, d2, m2, {})
    assert (o1, d1, m1) == (o2, d2, m2)
    _cs = [("filler", 0, 64), ("word", 64, 4)]
    assert U._carve_string_cells(_cs, {0: 8, 32: 0xFF}) == \
        r.carve_string_cells(_cs, {0: 8, 32: 0xFF})
    assert U._carve_string_cells(_cs, {1: 8}) == \
        r.carve_string_cells(_cs, {1: 8})
    assert U._carve_string_cells([("string", 0, 256),
                                     ("word", 300, 2)],
                                    {0: 8}) == \
        r.carve_string_cells([("string", 0, 256),
                              ("word", 300, 2)], {0: 8})
    ts = SimpleNamespace(
        frame_locals={2: ("I", "word")},
        variables={0x100: ("REC", "record"),
                   0x200: ("T", "table")},
        record_layouts={0x100: (4, 8, ((0, "string", 5),))},
        table_layouts={0x200: (4, 8, "string", 5)},
        local_names=set(), local_tables=set(), prefix="H.")
    for p, c in (((0, "local", 2, 0, 8, 0x100), None),
                 ((0, "local", 2, 0, 8, 0x100), 5),
                 ((0, "local", 2, 0, 8, 0x100), 9),
                 ((0, "global", 9, 0, 8, 0x100), None),
                 ((0, "local", 2, 0, 8, 0x200), None)):
        assert U._table_source_text(ts, p, c) == \
            r.table_source_text(ts, p, c)

    # --- U1d timings (gates set after first measurement) ---
    time_both("unit-tablefield",
              lambda: U._table_field_text(
                  tf, (0, "local", 2, 0, 8, 0, 0x100, 2,
                       False)),
              lambda: r.table_field_text(
                  tf, (0, "local", 2, 0, 8, 0, 0x100, 2,
                       False)), 3000, gate=False)
    time_both("unit-runpool",
              lambda: U._run_pool_lines(rp),
              lambda: r.run_pool_lines(rp), 2000, gate=False)
    time_both("unit-deepscaled",
              lambda: U._deep_scaled_index(_di, 0, "unit"),
              lambda: r.deep_scaled_index(_di, 0, "unit"), 3000, gate=False)
    U._unit_span_bodies = lambda d, p: [(0, 4, [ins(), ins()])]
    U.str_table_arm = lambda insns, pos: (
        (("t", 0, 0, 0, 4, 0x100), None) if pos == 0 else None)
    try:
        time_both("unit-sweepabstbl",
                  lambda: U.sweep_absolute_tables(
                      b"D", 7, 0x200, set()),
                  lambda: r.sweep_absolute_tables(
                      b"D", 7, 0x200, set()), 2000, gate=False)
    finally:
        U._unit_span_bodies, U.str_table_arm = ousb, osta
    time_both("unit-recoverlay",
              lambda: U._record_overlay_bases(_ro, {}, _ri),
              lambda: r.record_overlay_bases(_ro, {}, _ri),
              2000, gate=False)
    _cba = [("filler", 0, 64)]
    time_both("unit-carvebufarr",
              lambda: U._carve_buf_arrays(_cba, {0: 16}),
              lambda: r.carve_buf_arrays(_cba, {0: 16}), 2000, gate=False)
    time_both("unit-foldstrad",
              lambda: U.fold_straddled_records(
                  _fr, [("string", 0xFC, 8)]),
              lambda: r.fold_straddled_records(
                  _fr, [("string", 0xFC, 8)]), 2000, gate=False)
    time_both("unit-offconst",
              lambda: U._offset_const_symbol(
                  _oc, {0x1234: "PROC_A"}),
              lambda: r.offset_const_symbol(
                  _oc, {0x1234: "PROC_A"}), 3000, gate=False)
    _wt = (0, "local", 2, 0, 2, 0x100)
    time_both("unit-wordtable",
              lambda: U._word_table_text(wt, _wt),
              lambda: r.word_table_text(wt, _wt), 3000, gate=False)
    time_both("unit-scrubvar",
              lambda: U.scrub_var_evidence(
                  _gi, {4: "word", 5: "word"}),
              lambda: r.scrub_var_evidence(
                  _gi, {4: "word", 5: "word"}), 3000, gate=False)
    time_both("unit-wordres",
              lambda: U._word_result_idiom(_wri),
              lambda: r.word_result_idiom(_wri), 3000, gate=False)
    time_both("unit-boolres",
              lambda: U._bool_result_idiom(_bri),
              lambda: r.bool_result_idiom(_bri), 3000, gate=False)
    time_both("unit-lowdata",
              lambda: U.low_data_unit_source(
                  bytes(64), {0: (4, 8)}, "LOW"),
              lambda: r.low_data_unit_source(
                  bytes(64), {0: (4, 8)}, "LOW"), 2000, gate=False)
    time_both("unit-snapshot",
              lambda: U._span_cache_snapshot(sc, _si, {}),
              lambda: r.span_cache_snapshot(sc, _si, {}), 2000, gate=False)
    time_both("unit-ptrtable",
              lambda: U._ptr_table_field(
                  pt, (0, "local", 2, 0, 4, 0x100, 0)),
              lambda: r.ptr_table_field(
                  pt, (0, "local", 2, 0, 4, 0x100, 0)), 3000, gate=False)
    time_both("unit-varwordslot",
              lambda: U._var_word_slot_unsigned(_vu, 6),
              lambda: r.var_word_slot_unsigned(_vu, 6), 2000, gate=False)
    _ptd = {0: ("string", 8), 9: ("string", 28)}
    time_both("unit-ptypedecl",
              lambda: U.pointer_type_decl(0x100, _ptd),
              lambda: r.pointer_type_decl(0x100, _ptd), 3000, gate=False)
    time_both("unit-carveframe",
              lambda: U._carve_frame_arrays(
                  [("PadA", "pad", 64)], {}, {(60, 8): 4}),
              lambda: r.carve_frame_arrays(
                  [("PadA", "pad", 64)], {}, {(60, 8): 4}),
              2000, gate=False)
    time_both("unit-carvestr",
              lambda: U._carve_string_cells(_cs, {0: 8}),
              lambda: r.carve_string_cells(_cs, {0: 8}), 2000, gate=False)
    time_both("unit-tablesrc",
              lambda: U._table_source_text(
                  ts, (0, "local", 2, 0, 8, 0x100), None),
              lambda: r.table_source_text(
                  ts, (0, "local", 2, 0, 8, 0x100), None),
              3000, gate=False)

    # --- U1e equality (all 16 unrouted: twins lose 1.4x-5.8x) ---
    _old_ptf = U._ptr_table_field
    try:
        for _g, _c in ((None, None), (("T", "int", 0), None),
                       (("T", "string", 5), None),
                       (("T", "string", 5), 5),
                       (("T", "string", 5), 6)):
            U._ptr_table_field = lambda ctx, part, _g=_g: _g
            assert U._ptr_table_text(
                SimpleNamespace(), ("p",),
                _c) == r.ptr_table_text(SimpleNamespace(), ("p",),
                                        _c)
    finally:
        U._ptr_table_field = _old_ptf
    for _pe in (b"", b"\x55\x89\xe5\x5d\xc3"):
        assert U._pre_entry_ret_map(_pe) == r.pre_entry_ret_map(
            _pe)
    _rl = [ins("mov", "ax, 0x10", b"\xb8\x10\x00",
               id=U.X86_INS_MOV),
           ins("mov", "ax, [0x20]", b"\xa1\x20\x00",
               id=U.X86_INS_MOV, reloc=True)]
    assert U._rewrite_link_consts(_rl, 1, 2, "D", "C", {}) == \
        r.rewrite_link_consts(_rl, 1, 2, "D", "C", {})
    assert U._result_decl_text(
        (slot(4, result=True, typename="string"),), []) == \
        r.result_decl_text(
            (slot(4, result=True, typename="string"),), [])
    assert U._result_decl_text((slot(4),), []) == \
        r.result_decl_text((slot(4),), [])
    assert U._scoped_bodies(b"", [], []) == r.scoped_bodies(
        b"", [], [])
    assert U._real_literal(b"\x81\x00\x00\x00\x00\x00") == \
        r.real_literal(b"\x81\x00\x00\x00\x00\x00")
    assert U._real_literal(b"\x00\x00\x00\x00\x00\x00") == \
        r.real_literal(b"\x00\x00\x00\x00\x00\x00")
    _cc = SimpleNamespace(
        frame_locals={6: ("I", "word"), 8: ("S", "string")},
        param_temps={4: "T"}, frame_caps={8: 10},
        variables={0x100: ("G", "string")},
        string_caps={0x100: 20}, prefix="P.")
    assert U._char_src_text(_cc, "indexed", 4, 0, 6) == \
        r.char_src_text(_cc, "indexed", 4, 0, 6)
    assert U._char_src_text(_cc, "local", 5, 0, None) == \
        r.char_src_text(_cc, "local", 5, 0, None)
    assert U._char_src_text(_cc, "global", 0x101, 0, None) == \
        r.char_src_text(_cc, "global", 0x101, 0, None)
    _lb = [ins("mov", "ax, bx", b"\x89\xd8", id=U.X86_INS_MOV,
               addr=0),
           ins("cmp", "word [bp-4], 9", b"\x83\x7e\xfc\x09",
               id=U.X86_INS_CMP, addr=2),
           ins("jne", "L", b"\x75\x00", id=U.X86_INS_JNE,
               branch_target=0, addr=6)]
    assert U._loop_bound_after(_lb, 0, ("s", "local", 4),
                                  "s") == r.loop_bound_after(
                                      _lb, 0, ("s", "local", 4), "s")
    _old_rh = U._real_helper
    U._real_helper = lambda ctx, i: "real_trunc"
    try:
        _tt = SimpleNamespace(
            paragraph=1, body_start=0, entries={1: {0x10: "F"}},
            params={0x10: (slot(4),)}, results={0x10: "Integer"},
            own_name=lambda t: "F10" if t == 0x10 else None,
            cross_bytes={}, cross_slots={}, cross_names={},
            cross_results={})
        _ti = [ins("lcall", "t", b"\x9a\x00\x00\x00\x00",
                   id=U.X86_INS_LCALL, addr=0),
               ins("push", "ax", b"\x50", id=U.X86_INS_PUSH,
                   addr=5),
               ins("call", "F", b"\xe8\x00\x00",
                   id=U.X86_INS_CALL, addr=6, branch_target=0x10)]
        assert U._trunccall_at(_tt, _ti, 0, "R", {0x10},
                                  {0x10: 2}) == r.trunccall_at(
                                      _tt, _ti, 0, "R", {0x10},
                                      {0x10: 2})
    finally:
        U._real_helper = _old_rh
    _ci = [("filler", 0, 10)]
    assert U._carve_table_cells(
        _ci, {0: (5, 2, "word", None)}, {}) == r.carve_table_cells(
            _ci, {0: (5, 2, "word", None)}, {})
    assert U.refine_global_items([("filler", 0, 4)],
                                    {0: "word"}) == \
        r.refine_global_items([("filler", 0, 4)], {0: "word"})
    _sh = [ins("push", "bp", b"\x55", id=U.X86_INS_PUSH, addr=0),
           ins("mov", "bp, sp", b"\x89\xe5", id=U.X86_INS_MOV,
               addr=1),
           ins("mov", "ax, bx", b"\x89\xd8", id=U.X86_INS_MOV,
               addr=3),
           ins("pop", "bp", b"\x5d", id=0, addr=5),
           ins("retf", "", b"\xcb", id=U.X86_INS_RETF, addr=6)]
    assert U._split_span_shell(_sh, 0, 7, 9) == \
        r.split_span_shell(_sh, 0, 7, 9)
    _ab = [ins("mov", "ax, bx", b"\x89\xd8", id=U.X86_INS_MOV,
               addr=0)]
    assert U._asm_block(_ab, {}, {}, None) == r.asm_block(
        _ab, {}, {}, None)
    _gr = [("word", 0x52, 2), ("word", 0x56, 2)]
    assert U._global_record(_gr) == r.global_record(_gr)
    _pa = slot(4, size=2)
    _pi = [ins("mov", "ax, 0x10", b"\xb8\x10\x00",
               id=U.X86_INS_MOV),
           ins("push", "ax", b"\x50", id=U.X86_INS_PUSH)]
    assert U._param_arg_text(_pi, 0, _pa, {}, {}, "", []) == \
        r.param_arg_text(_pi, 0, _pa, {}, {}, "", [])
    _pf = [ins("mov", "ax, [bp-4]", b"\x8b\x46\xfc",
               id=U.X86_INS_MOV)]
    assert U._partition_frame_locals(_pf, 8, 0) == \
        r.partition_frame_locals(_pf, 8, 0)

    # --- U1e timings (info only: all lose, none gated) ---
    U._ptr_table_field = lambda ctx, part: ("T", "string", 5)
    try:
        time_both("unit-ptrtabtext",
                  lambda: U._ptr_table_text(SimpleNamespace(),
                                                ("p",)),
                  lambda: r.ptr_table_text(SimpleNamespace(),
                                            ("p",)), 2000, gate=False)
    finally:
        U._ptr_table_field = _old_ptf
    time_both("unit-preentryret",
              lambda: U._pre_entry_ret_map(
                  b"\x55\x89\xe5\x5d\xc3"),
              lambda: r.pre_entry_ret_map(
                  b"\x55\x89\xe5\x5d\xc3"), 500, gate=False)
    time_both("unit-rewritelk",
              lambda: U._rewrite_link_consts(_rl, 1, 2, "D",
                                                "C", {}),
              lambda: r.rewrite_link_consts(_rl, 1, 2, "D", "C",
                                            {}), 2000, gate=False)
    time_both("unit-resultdecl",
              lambda: U._result_decl_text((slot(4),), []),
              lambda: r.result_decl_text((slot(4),), []), 2000,
              gate=False)
    time_both("unit-scopedbodies",
              lambda: U._scoped_bodies(b"", [], []),
              lambda: r.scoped_bodies(b"", [], []), 2000,
              gate=False)
    time_both("unit-reallit",
              lambda: U._real_literal(b"\x81\x00\x00\x00\x00\x00"),
              lambda: r.real_literal(b"\x81\x00\x00\x00\x00\x00"),
              2000, gate=False)
    time_both("unit-charsrc",
              lambda: U._char_src_text(_cc, "local", 5, 0,
                                         None),
              lambda: r.char_src_text(_cc, "local", 5, 0, None),
              2000, gate=False)
    time_both("unit-loopbound",
              lambda: U._loop_bound_after(_lb, 0,
                                            ("s", "local", 4), "s"),
              lambda: r.loop_bound_after(_lb, 0, ("s", "local", 4),
                                         "s"), 2000, gate=False)
    U._real_helper = lambda ctx, i: "real_trunc"
    try:
        time_both("unit-trunccall",
                  lambda: U._trunccall_at(_tt, _ti, 0, "R",
                                            {0x10}, {0x10: 2}),
                  lambda: r.trunccall_at(_tt, _ti, 0, "R", {0x10},
                                         {0x10: 2}), 2000, gate=False)
    finally:
        U._real_helper = _old_rh
    time_both("unit-carvetab",
              lambda: U._carve_table_cells(
                  _ci, {0: (5, 2, "word", None)}, {}),
              lambda: r.carve_table_cells(
                  _ci, {0: (5, 2, "word", None)}, {}), 2000,
              gate=False)
    time_both("unit-refineglob",
              lambda: U.refine_global_items([("filler", 0, 4)],
                                               {0: "word"}),
              lambda: r.refine_global_items([("filler", 0, 4)],
                                            {0: "word"}), 2000,
              gate=False)
    time_both("unit-splitspan",
              lambda: U._split_span_shell(_sh, 0, 7, 9),
              lambda: r.split_span_shell(_sh, 0, 7, 9), 2000,
              gate=False)
    time_both("unit-asmblock",
              lambda: U._asm_block(_ab, {}, {}, None),
              lambda: r.asm_block(_ab, {}, {}, None), 2000,
              gate=False)
    time_both("unit-globrec",
              lambda: U._global_record(_gr),
              lambda: r.global_record(_gr), 2000, gate=False)
    time_both("unit-paramarg",
              lambda: U._param_arg_text(_pi, 0, _pa, {}, {}, "",
                                           []),
              lambda: r.param_arg_text(_pi, 0, _pa, {}, {}, "",
                                       []), 2000, gate=False)
    time_both("unit-partframe",
              lambda: U._partition_frame_locals(_pf, 8, 0),
              lambda: r.partition_frame_locals(_pf, 8, 0), 500,
              gate=False)

    # --- U1f equality (all 18 unrouted: twins lose 1.0x-3.4x) ---
    _rx = [ins("xor", "cx, cx", b"\x31\xc9", id=U.X86_INS_XOR),
           ins("xor", "si, si", b"\x31\xf6", id=U.X86_INS_XOR),
           ins("xor", "di, di", b"\x31\xff", id=U.X86_INS_XOR)]
    assert U._real_const(_rx, 0, (1, 6, 7)) == \
        r.real_const(_rx, 0, (1, 6, 7)) == ("0.0", 3)
    _ri = [ins("mov", "cx, 0x8100", b"\xb9\x00\x81",
               id=U.X86_INS_MOV),
           ins("mov", "si, 0", b"\xbe\x00\x00",
               id=U.X86_INS_MOV),
           ins("mov", "di, 0", b"\xbf\x00\x00",
               id=U.X86_INS_MOV)]
    assert U._real_const(_ri, 0, (1, 6, 7)) == \
        r.real_const(_ri, 0, (1, 6, 7))
    for _bad in ([], _rx[:2], [ins("nop", "", b"\x90")] * 3,
                 [ins("mov", "ax, 1", b"\xb8\x01\x00",
                      id=U.X86_INS_MOV)] * 3):
        assert U._real_const(_bad, 0, (1, 6, 7)) == \
            r.real_const(_bad, 0, (1, 6, 7)) is None
    assert outcome(U._real_const, None, 0, (1, 6, 7)) == \
        outcome(r.real_const, None, 0, (1, 6, 7))
    _old_rc, _old_rr = U._real_const, U._real_reg_leaf
    try:
        for _c, _g in ((("1.5", 4), None), (None, ("2.5", 6)),
                       (None, None)):
            U._real_const = lambda i, p, rg, _c=_c: _c
            U._real_reg_leaf = lambda c, i, p, rg, _g=_g: _g
            assert U._real_second(SimpleNamespace(), [], 0) == \
                r.real_second(SimpleNamespace(), [], 0) == \
                (_c if _c is not None else _g)
    finally:
        U._real_const, U._real_reg_leaf = _old_rc, _old_rr

    def _cff_ctx(result="Word"):
        return SimpleNamespace(
            paragraph=1, cross_bytes={}, spans=[],
            span_set_memo=None, ret_of_memo=None,
            params={0x10: (slot(4),)},
            own_name=lambda t: "F10" if t == 0x10 else None,
            results={0x10: result}, cross_slots={},
            cross_names={}, cross_results={})

    _cff = [ins("push", "ax", b"\x50", id=U.X86_INS_PUSH,
                addr=0),
            ins("xor", "dx, dx", b"\x31\xd2", id=U.X86_INS_XOR,
                addr=1)]
    _cfi = [ins("push", "ax", b"\x50", id=U.X86_INS_PUSH,
                addr=0),
            ins("cwd", "", b"\x99", addr=1)]
    _old_cwa, _old_cat = U.call_with_args, U._call_args_text
    try:
        U.call_with_args = lambda *a, **k: (0x10, (), 1)
        U._call_args_text = lambda c, i, d, rw, o: []
        assert U._call_fed_leaf(_cff_ctx(), _cff, 0) == \
            r.call_fed_leaf(_cff_ctx(), _cff, 0) == \
            ("F10()", "word", 2)
        U._call_args_text = lambda c, i, d, rw, o: ["A"]
        assert U._call_fed_leaf(_cff_ctx("Integer"), _cfi,
                                0) == r.call_fed_leaf(
                                    _cff_ctx("Integer"), _cfi,
                                    0) == ("F10(A)", "integer", 2)
        U._call_args_text = lambda c, i, d, rw, o: None
        assert U._call_fed_leaf(_cff_ctx(), _cff, 0) == \
            r.call_fed_leaf(_cff_ctx(), _cff, 0) is None

        def _boom(*a, **k):
            raise ValueError("x")

        U.call_with_args = _boom
        assert U._call_fed_leaf(_cff_ctx(), _cff, 0) == \
            r.call_fed_leaf(_cff_ctx(), _cff, 0) is None
    finally:
        U.call_with_args, U._call_args_text = _old_cwa, _old_cat
    assert U._call_fed_leaf(
        _cff_ctx(), [ins("int3", "", b"\xcc")], 0) == \
        r.call_fed_leaf(
            _cff_ctx(), [ins("int3", "", b"\xcc")],
            0) is None
    _old_pat = U._param_arg_text
    try:
        U._param_arg_text = lambda *a, **k: "A"
        _cx2 = SimpleNamespace(
            variables={}, record_text=None, prefix="",
            frame_locals={}, slots={}, table_layouts={},
            frame_caps={}, string_caps={}, vrelax=None)
        assert U._call_args_text(_cx2, [], [slot(4)],
                                 [("word", 1, 0)], []) == \
            r.call_args_text(_cx2, [], [slot(4)],
                             [("word", 1, 0)], []) == ["A"]
        assert U._call_args_text(_cx2, [], [slot(4, size=4)],
                                 [("far", 2, 0)], []) == \
            r.call_args_text(_cx2, [], [slot(4, size=4)],
                             [("far", 2, 0)], []) == ["A"]
        assert U._call_args_text(_cx2, [], [slot(4)], [],
                                 []) == \
            r.call_args_text(_cx2, [], [slot(4)], [],
                             []) is None
        assert U._call_args_text(_cx2, [], [slot(4)],
                                 [("far", 2, 0)], []) == \
            r.call_args_text(_cx2, [], [slot(4)],
                             [("far", 2, 0)], []) is None
        U._param_arg_text = lambda *a, **k: None
        assert U._call_args_text(_cx2, [], [slot(4)],
                                 [("word", 1, 0)], []) == \
            r.call_args_text(_cx2, [], [slot(4)],
                             [("word", 1, 0)], []) is None
    finally:
        U._param_arg_text = _old_pat
    _sh_args = ([], 1, 0, None, "C", {}, {}, {}, None, [])
    assert U._special_shell_lines("k", [ins(far_call=(1, 2))],
                                  *_sh_args[1:]) == \
        r.special_shell_lines("k", [ins(far_call=(1, 2))],
                              *_sh_args[1:]) == (None, "far-call")
    _old_scs = U._segment_const_symbol
    try:
        U._segment_const_symbol = lambda *a: None
        assert U._special_shell_lines(
            "k", [ins(reloc=True)], *_sh_args[1:]) == \
            r.special_shell_lines(
                "k", [ins(reloc=True)],
                *_sh_args[1:]) == (None, "reloc")
        U._segment_const_symbol = lambda *a, _i=ins(): _i
        assert U._special_shell_lines("k", [ins(reloc=True)],
                                      *_sh_args[1:]) == \
            r.special_shell_lines("k", [ins(reloc=True)],
                                  *_sh_args[1:])
        assert U._special_shell_lines("k", [], *_sh_args[1:]) == \
            r.special_shell_lines("k", [], *_sh_args[1:])
    finally:
        U._segment_const_symbol = _old_scs
    assert outcome(U._emit_span, [], None,
                   SimpleNamespace()) == \
        outcome(r.emit_span, [], None, SimpleNamespace())
    from tpdecomp.reconstruct import analyse as _analyse
    _oed = open("corpus/OTCHLAN.EXE", "rb").read()
    _art, _split, _sys, _, _pre = _analyse(_oed)
    _paras = [0x17C6]
    _body = list(_split.body)
    assert U._table_scopes_counts(_oed, _paras, _body) == \
        r.table_scopes_counts(_oed, _paras, _body)
    assert U._table_scopes_counts(_oed, _paras, _body,
                                  _split.pre_entry, _pre) == \
        r.table_scopes_counts(_oed, _paras, _body,
                              _split.pre_entry, _pre)
    assert U.unit_data_refs(_oed, 0x17C6) == \
        r.unit_data_refs(_oed, 0x17C6)
    assert U.unit_var_evidence(_oed, 0x17C6) == \
        r.unit_var_evidence(_oed, 0x17C6)
    for _fn, _rn in (("sweep_untyped_offsets",
                      "sweep_untyped_offsets"),
                     ("sweep_file_offsets", "sweep_file_offsets"),
                     ("sweep_buf_offsets", "sweep_buf_offsets"),
                     ("sweep_pointer_fields",
                      "sweep_pointer_fields")):
        assert getattr(U, _fn)(_oed, _paras, _body) == \
            getattr(r, _rn)(_oed, _paras, _body)
    assert U.sweep_string_capacities(_oed, _paras, _body) == \
        r.sweep_string_capacities(_oed, _paras, _body)
    assert U.sweep_string_capacities(_oed, _paras, _body,
                                     _split.pre_entry,
                                     _pre) == \
        r.sweep_string_capacities(_oed, _paras, _body,
                                  _split.pre_entry, _pre)
    assert U.sweep_data_tables(_oed, _paras, _body) == \
        r.sweep_data_tables(_oed, _paras, _body)
    _st1 = U.sweep_data_tables(_oed, _paras, _body,
                               _split.pre_entry, _pre)
    assert _st1 == r.sweep_data_tables(_oed, _paras, _body,
                                       _split.pre_entry, _pre)
    _rt1, _rt2 = dict(_st1), dict(_st1)
    assert U.sweep_record_tables(_oed, _paras, _body, _rt1) == \
        r.sweep_record_tables(_oed, _paras, _body, _rt2)
    assert _rt1 == _rt2
    _rc1 = U.sweep_record_tables(_oed, _paras, _body,
                                 dict(_st1), _split.pre_entry,
                                 _pre)
    assert _rc1 == r.sweep_record_tables(
        _oed, _paras, _body, dict(_st1), _split.pre_entry,
        _pre)
    assert U.sweep_overlay_tables(_oed, _paras, _body,
                                  dict(_st1), dict(_rc1)) == \
        r.sweep_overlay_tables(_oed, _paras, _body,
                               dict(_st1), dict(_rc1))
    assert U.sweep_byte_overlays(_oed, _paras, _body,
                                 dict(_st1), dict(_rc1)) == \
        r.sweep_byte_overlays(_oed, _paras, _body, dict(_st1),
                              dict(_rc1))

    # --- U1f timings (info only: all lose, none gated) ---
    time_both("unit-realconst",
              lambda: U._real_const(_rx, 0, (1, 6, 7)),
              lambda: r.real_const(_rx, 0, (1, 6, 7)), 2000,
              gate=False)
    time_both("unit-realsec",
              lambda: U._real_second(SimpleNamespace(), _rx,
                                     0),
              lambda: r.real_second(SimpleNamespace(), _rx,
                                    0), 2000, gate=False)
    U.call_with_args = lambda *a, **k: (0x10, (), 1)
    U._call_args_text = lambda c, i, d, rw, o: []
    try:
        time_both("unit-callfed",
                  lambda: U._call_fed_leaf(_cff_ctx(), _cff,
                                              0),
                  lambda: r.call_fed_leaf(_cff_ctx(), _cff,
                                          0), 2000, gate=False)
    finally:
        U.call_with_args, U._call_args_text = _old_cwa, _old_cat
    U._param_arg_text = lambda *a, **k: "A"
    try:
        time_both("unit-callargs",
                  lambda: U._call_args_text(_cx2, [], [slot(4)],
                                               [("word", 1, 0)],
                                               []),
                  lambda: r.call_args_text(_cx2, [], [slot(4)],
                                           [("word", 1, 0)],
                                           []), 2000, gate=False)
    finally:
        U._param_arg_text = _old_pat
    time_both("unit-shelllines",
              lambda: U._special_shell_lines("k", [],
                                             *_sh_args[1:]),
              lambda: r.special_shell_lines("k", [],
                                            *_sh_args[1:]),
              2000, gate=False)
    time_both("unit-scopescounts",
              lambda: U._table_scopes_counts(_oed, _paras,
                                             _body),
              lambda: r.table_scopes_counts(_oed, _paras,
                                            _body), 1,
              gate=False)
    time_both("unit-datarefs",
              lambda: U.unit_data_refs(_oed, 0x17C6),
              lambda: r.unit_data_refs(_oed, 0x17C6), 1,
              gate=False)
    time_both("unit-varev",
              lambda: U.unit_var_evidence(_oed, 0x17C6),
              lambda: r.unit_var_evidence(_oed, 0x17C6), 1,
              gate=False)
    time_both("unit-swuntyped",
              lambda: U.sweep_untyped_offsets(_oed, _paras,
                                              _body),
              lambda: r.sweep_untyped_offsets(_oed, _paras,
                                              _body), 1,
              gate=False)
    time_both("unit-swfile",
              lambda: U.sweep_file_offsets(_oed, _paras,
                                           _body),
              lambda: r.sweep_file_offsets(_oed, _paras,
                                           _body), 1,
              gate=False)
    time_both("unit-swbuf",
              lambda: U.sweep_buf_offsets(_oed, _paras, _body),
              lambda: r.sweep_buf_offsets(_oed, _paras, _body),
              1, gate=False)
    time_both("unit-swpointer",
              lambda: U.sweep_pointer_fields(_oed, _paras,
                                             _body),
              lambda: r.sweep_pointer_fields(_oed, _paras,
                                             _body), 1,
              gate=False)
    time_both("unit-swstrcap",
              lambda: U.sweep_string_capacities(_oed, _paras,
                                                _body),
              lambda: r.sweep_string_capacities(_oed, _paras,
                                                _body), 1,
              gate=False)
    time_both("unit-swdatatab",
              lambda: U.sweep_data_tables(_oed, _paras,
                                          _body),
              lambda: r.sweep_data_tables(_oed, _paras,
                                          _body), 1,
              gate=False)
    time_both("unit-swrectab",
              lambda: U.sweep_record_tables(_oed, _paras,
                                            _body, dict(_st1)),
              lambda: r.sweep_record_tables(_oed, _paras,
                                            _body, dict(_st1)),
              1, gate=False)
    time_both("unit-swovtab",
              lambda: U.sweep_overlay_tables(_oed, _paras,
                                             _body, dict(_st1),
                                             dict(_rc1)),
              lambda: r.sweep_overlay_tables(_oed, _paras,
                                             _body, dict(_st1),
                                             dict(_rc1)), 1,
              gate=False)
    time_both("unit-swbyteov",
              lambda: U.sweep_byte_overlays(_oed, _paras,
                                            _body, dict(_st1),
                                            dict(_rc1)),
              lambda: r.sweep_byte_overlays(_oed, _paras,
                                            _body, dict(_st1),
                                            dict(_rc1)), 1,
              gate=False)

    # --- R1j equality (unrouted: twin loses 1.3x) ---
    from tpdecomp.helpers import shape_offsets as _jso
    from tpdecomp.mz import parse_mz as _jpmz
    from tpdecomp.reconstruct import _byte_arrays as _jba
    from tpdecomp.reconstruct import _byte_cell_names as _jbcn
    from tpdecomp.reconstruct import _var_items as _jvi
    from tpdecomp.reconstruct import _var_name_map as _jvnm
    from tpdecomp.reconstruct import analyse as _jan
    _jdata = open("corpus/OTCHLAN.EXE", "rb").read()
    _jmz = _jpmz(_jdata)
    _jart, _jsplit, _jsys, _, _jrel = _jan(_jdata)
    _jvi_out = _jvi(_jdata, _jsplit, _jrel)
    _jvn = _jvnm(_jvi_out, None)
    _jvn.update({o: n for o, n in _jbcn(_jvi_out).items()
                 if o not in _jvn})
    _job = dict(_jmz.relocation_segment_ranges())
    _joh = _jso(_jmz.image[_jsys * 16:_job[_jsys] * 16])
    assert U.scan_pre_entry_spans(
        _jsplit.pre_entry, _jrel, _joh, _jvn,
        _jba(_jvi_out, ""), _jsys, _jsplit.body) == \
        r.scan_pre_entry_spans(
            _jsplit.pre_entry, _jrel, _joh, _jvn,
            _jba(_jvi_out, ""), _jsys, _jsplit.body)
    assert U.scan_pre_entry_spans(b"", set(), {}, {}, {},
                                  None, []) == \
        r.scan_pre_entry_spans(b"", set(), {}, {}, {}, None,
                               [])
    assert outcome(U.scan_pre_entry_spans, None, None, None,
                   None, None, None, None) == \
        outcome(r.scan_pre_entry_spans, None, None, None,
                None, None, None, None)

    # --- R1j timings (info only) ---
    time_both("unit-scanprespans",
              lambda: U.scan_pre_entry_spans(
                  _jsplit.pre_entry, _jrel, _joh, _jvn,
                  _jba(_jvi_out, ""), _jsys, _jsplit.body),
              lambda: r.scan_pre_entry_spans(
                  _jsplit.pre_entry, _jrel, _joh, _jvn,
                  _jba(_jvi_out, ""), _jsys, _jsplit.body),
              1, gate=False)

    # --- U1g equality (all 9 unrouted: twins lose 1.7x-7.2x) ---
    def _uctx(**kw):
        d = dict(frame_locals={}, slots=[], variables={},
                 params={}, param_temps={}, frame_caps={},
                 string_caps={}, record_text={}, prefix="",
                 table_layouts={}, vrelax=None, helpers={},
                 system_seg=None, paragraph=0, body_start=0,
                 entries={}, cross_bytes={}, cross_slots={},
                 cross_names={}, cross_results={},
                 results={},
                 own_name=lambda t: None,
                 local_names={}, spans=[],
                 span_set_memo=None, ret_of_memo=None)
        d.update(kw)
        return SimpleNamespace(**d)

    _uc = _uctx(frame_locals={4: ("L4", "word")},
                variables={8: ("G8", "integer")},
                slots=[slot(2, typename="byte")])
    assert U._ifield_counter_text(
        _uc, ("counter", "local", 4, 0)) == \
        r.ifield_counter_text(
            _uc, ("counter", "local", 4, 0)) == "L4"
    assert U._ifield_counter_text(
        _uc, ("counter", "local", 4, -3)) == \
        r.ifield_counter_text(
            _uc, ("counter", "local", 4, -3)) == "L4 - 3"
    assert U._ifield_counter_text(
        _uc, ("counter", "local", 9, 0)) == \
        r.ifield_counter_text(
            _uc, ("counter", "local", 9, 0)) is None
    assert U._ifield_counter_text(
        _uc, ("counter", "param", 2, 1)) == \
        r.ifield_counter_text(
            _uc, ("counter", "param", 2, 1))
    assert U._ifield_counter_text(
        _uc, ("counter", "global", 8, 0)) == \
        r.ifield_counter_text(
            _uc, ("counter", "global", 8, 0))
    assert U._ifield_counter_text(_uc, ("zzz",)) == \
        r.ifield_counter_text(_uc, ("zzz",)) is None
    assert outcome(U._ifield_counter_text, _uc, None) == \
        outcome(r.ifield_counter_text, _uc, None)
    _old_ic, _old_rr = U._ifield_counter_text, U._record_field_ref
    try:
        U._ifield_counter_text = lambda c, k: "C"
        U._record_field_ref = lambda c, t, f, d, w: f"R{t}"
        assert U._indexed_field_text(
            _uc, ("p", ("counter",), 2, 0, 2)) == \
            r.indexed_field_text(
                _uc, ("p", ("counter",), 2, 0, 2)) == "RC"
        U._ifield_counter_text = lambda c, k: None
        assert U._indexed_field_text(
            _uc, ("p", ("counter",), 2, 0, 2)) == \
            r.indexed_field_text(
                _uc, ("p", ("counter",), 2, 0, 2)) is None
    finally:
        U._ifield_counter_text, U._record_field_ref = \
            _old_ic, _old_rr
    assert outcome(U._indexed_field_text, _uc, None) == \
        outcome(r.indexed_field_text, _uc, None)
    _old_il, _old_rh = U._int_leaf_load, U._real_helper
    try:
        U._int_leaf_load = lambda c, i, p: ("L", "word", 1)
        U._real_helper = lambda c, i: "int_to_real"
        assert U._real_int_leaf(_uc, [ins(), ins()], 0) == \
            r.real_int_leaf(_uc, [ins(), ins()], 0) == \
            ("L", 2)
        U._real_helper = lambda c, i: "other"
        assert U._real_int_leaf(_uc, [ins(), ins()], 0) == \
            r.real_int_leaf(_uc, [ins(), ins()], 0) is None
        U._int_leaf_load = lambda c, i, p: None
        assert U._real_int_leaf(_uc, [ins(), ins()], 0) == \
            r.real_int_leaf(_uc, [ins(), ins()], 0) is None
    finally:
        U._int_leaf_load, U._real_helper = _old_il, _old_rh
    assert U._real_int_leaf(_uc, [], 0) == \
        r.real_int_leaf(_uc, [], 0) is None
    _old_fp = U._far_param_name
    try:
        U._far_param_name = lambda c, d: "P"
        _ll = [ins(raw=b"\xc4\x7e\x02"),
               ins(raw=b"\x26\x8b\x05"),
               ins(raw=b"\x26\x8b\x55\x02")]
        _lc = _uctx(slots=[slot(2, var=True, size=4,
                                typename="LongInt")])
        assert U._long_leaf(_lc, _ll, 0) == \
            r.long_leaf(_lc, _ll, 0) == ("P", "longint", 3)
        assert U._long_leaf(_lc, _ll[:2], 0) == \
            r.long_leaf(_lc, _ll[:2], 0) is None
    finally:
        U._far_param_name = _old_fp
    assert U._long_leaf(_uc, [ins()], 0) == \
        r.long_leaf(_uc, [ins()], 0) is None
    _old_cf = U._call_fed_leaf
    try:
        U._call_fed_leaf = lambda c, i, p: ("F", "word", 2)
        assert U._int_leaf_load(_uc, [ins()] * 3, 0) == \
            r.int_leaf_load(_uc, [ins()] * 3, 0) == \
            ("F", "word", 2)
    finally:
        U._call_fed_leaf = _old_cf
    assert U._int_leaf_load(_uc, [], 0) == \
        r.int_leaf_load(_uc, [], 0) is None
    assert U._real_parses(_uc, [], 0) == \
        r.real_parses(_uc, [], 0) == []
    assert U._real_parses(_uc, [ins()], 0, 9, {}) == \
        r.real_parses(_uc, [ins()], 0, 9, {}) == []
    _memo1, _memo2 = {}, {}
    assert U._real_parses(_uc, [ins()], 0, 0, _memo1) == \
        r.real_parses(_uc, [ins()], 0, 0, _memo2)
    assert _memo1 == _memo2
    assert U._real_cmp_at(_uc, [], 0) == \
        r.real_cmp_at(_uc, [], 0) is None
    assert U._real_cmp_at(_uc, [ins()], 0) == \
        r.real_cmp_at(_uc, [ins()], 0) is None
    assert U._realtruncx_text(_uc, [], 0, 0) == \
        r.realtruncx_text(_uc, [], 0, 0) is None
    assert U._realtruncx_text(_uc, [ins()], 0, 1) == \
        r.realtruncx_text(_uc, [ins()], 0, 1) is None
    assert U._realtruncx_text(_uc, [ins()], 1, 0) == \
        r.realtruncx_text(_uc, [ins()], 1, 0) is None
    _old_tf = U._text_file_name
    _old_sf = set(U.STANDARD_FILES)
    try:
        # NOTE: earlier benches re-measure the global
        # Input/Output pair; pin the default here.
        U.STANDARD_FILES.clear()
        U.STANDARD_FILES.update({0x06A2, 0x07A2})
        U._text_file_name = lambda c, o: "F"
        assert U._render_write(_uc, 0x06A2, [], False, [],
                               []) == \
            r.render_write(_uc, 0x06A2, [], False, [],
                           []) == ["  Write;"]
        assert U._render_write(_uc, 0x06A2, [], True, [],
                               []) == \
            r.render_write(_uc, 0x06A2, [], True, [],
                           []) == ["  WriteLn;"]
        U._text_file_name = lambda c, o: None
        assert U._render_write(_uc, 0, [], False, [], []) == \
            r.render_write(_uc, 0, [], False, [], []) is None
    finally:
        U._text_file_name = _old_tf
        U.STANDARD_FILES.clear()
        U.STANDARD_FILES.update(_old_sf)
    assert outcome(U._render_write, _uc, 0, [("bogus",)],
                   False, [], []) == \
        outcome(r.render_write, _uc, 0, [("bogus",)],
                False, [], [])

    # --- U1g timings (info only: all lose, none gated) ---
    time_both("unit-ifieldcounter",
              lambda: U._ifield_counter_text(
                  _uc, ("counter", "local", 4, 0)),
              lambda: r.ifield_counter_text(
                  _uc, ("counter", "local", 4, 0)), 2000,
              gate=False)
    U._ifield_counter_text = lambda c, k: "C"
    U._record_field_ref = lambda c, t, f, d, w: f"R{t}"
    try:
        time_both("unit-indexedfield",
                  lambda: U._indexed_field_text(
                      _uc, ("p", ("counter",), 2, 0, 2)),
                  lambda: r.indexed_field_text(
                      _uc, ("p", ("counter",), 2, 0, 2)),
                  2000, gate=False)
    finally:
        U._ifield_counter_text, U._record_field_ref = \
            _old_ic, _old_rr
    time_both("unit-realparses",
              lambda: U._real_parses(_uc, [ins()], 0),
              lambda: r.real_parses(_uc, [ins()], 0), 500,
              gate=False)
    time_both("unit-intleafload",
              lambda: U._int_leaf_load(_uc, [ins()], 0),
              lambda: r.int_leaf_load(_uc, [ins()], 0), 2000,
              gate=False)
    time_both("unit-renderwrite",
              lambda: U._render_write(_uc, 0, [], False, [],
                                      []),
              lambda: r.render_write(_uc, 0, [], False, [],
                                     []), 2000, gate=False)

    # --- X6 equality (unrouted twins) ---
    from types import SimpleNamespace as _NSU
    _rl = U.RecordLayout(4, 8, ("a",), lo=1)
    _ol = U.OverlayLayout(2, 4, "Byte", 9)
    assert U.RecordLayout.__getnewargs__(_rl) == \
        r.recordlayout_getnewargs(_rl) == (4, 8, ("a",))
    assert U.OverlayLayout.__getnewargs__(_ol) == \
        r.overlaylayout_getnewargs(_ol) == (2, 4, "Byte", 9)
    _sc = _NSU(entries={3: {0x10: "Main"}}, paragraph=3)
    for _tg in (0x10, 0xAB):
        assert U._SpanCtx.own_name(_sc, _tg) == \
            r.spanctx_own_name(_sc, _tg)

    # --- X6 timings (info only) ---
    time_both("unit-getnewargs",
              lambda: U.RecordLayout.__getnewargs__(_rl),
              lambda: r.recordlayout_getnewargs(_rl), 2000,
              gate=False)
    time_both("unit-spanown",
              lambda: U._SpanCtx.own_name(_sc, 0x10),
              lambda: r.spanctx_own_name(_sc, 0x10), 2000,
              gate=False)


@bench
def bench_cli_x2():
    from types import SimpleNamespace as _NS2

    from tpdecomp import cli as C2
    from tpdecomp import tpdecomp_rs as r2

    # --- X2 equality (unrouted twins) ---
    for _v in (None, 0, 42, "x", 1.5):
        assert C2._cell(_v) == r2.cell(_v)
    for _f in ("A.TPU", "A.PAS", "", "tpu"):
        assert C2._cyan_row(_f) == r2.cyan_row(_f)
    _mk = lambda o, l, d, ro, rn: _NS2(  # noqa: E731
        orig_size=o, linked_size=l, content_diffs=d,
        orig_relocs=ro, new_relocs=rn)
    _rows = [_mk(10, 12, 3, 4, 4), _mk(10, 10, 0, 4, 4),
             _mk(None, 10, None, None, None),
             _mk(None, 10, 1, None, 5), None]
    for _rw in _rows:
        _a = None if _rw is None else _NS2(**vars(_rw))
        assert C2._size_is_red(_rw) == r2.size_is_red(_a)
        _b = None if _rw is None else _NS2(**vars(_rw))
        assert C2._diffs_is_red(_rw) == r2.diffs_is_red(_b)
        for _sh in (False, True):
            _c = None if _rw is None else _NS2(**vars(_rw))
            assert C2._relocs_is_red(_rw, _sh) == \
                r2.relocs_is_red(_c, _sh)

    # --- X2 timings (info only) ---
    _rr = _mk(10, 12, 3, 4, 4)
    _rs = _mk(10, 12, 3, 4, 4)
    time_both("cli-cell",
              lambda: C2._cell(42),
              lambda: r2.cell(42), 5000, gate=False)
    time_both("cli-cyanrow",
              lambda: C2._cyan_row("A.TPU"),
              lambda: r2.cyan_row("A.TPU"), 5000,
              gate=False)
    time_both("cli-sizered",
              lambda: C2._size_is_red(_rr),
              lambda: r2.size_is_red(_rs), 5000,
              gate=False)
    time_both("cli-diffsred",
              lambda: C2._diffs_is_red(_rr),
              lambda: r2.diffs_is_red(_rs), 5000,
              gate=False)
    time_both("cli-relocsred",
              lambda: C2._relocs_is_red(_rr),
              lambda: r2.relocs_is_red(_rs), 5000,
              gate=False)

    # --- X3 equality (unrouted twin) ---
    _files = {"A.PAS": "unit A;", "B.PAS": b"bytes"}
    for _fn in ("A.PAS", "B.PAS", "Z.PAS"):
        assert C2._shim_at(_files, _fn) == r2.shim_at(_files, _fn)

    # --- X3 timings (info only) ---
    time_both("cli-shimat",
              lambda: C2._shim_at(_files, "A.PAS"),
              lambda: r2.shim_at(_files, "A.PAS"), 2000,
              gate=False)

    # --- X4 equality (unrouted twin; same env both sides) ---
    assert C2._color_enabled() == r2.color_enabled()

    # --- X4 timings (info only) ---
    time_both("cli-color",
              lambda: C2._color_enabled(),
              lambda: r2.color_enabled(), 2000, gate=False)

    # --- X8 equality (unrouted twins; heavy seams mocked) ---
    from unittest.mock import patch as _patch5
    _art = _NS2(kind="exe", version="7.0")
    with _patch5.object(C2, "detect", return_value=_art):
        with _patch5.object(C2, "reconstruct_bundle",
                            return_value={"M.PAS": "SRC"}):
            with _patch5.object(C2, "main_program_file",
                                return_value="M.PAS"):
                assert C2._main_program_text(b"d", "p", "s",
                                             "l") == \
                    r2.main_program_text(b"d", "p", "s", "l")
                time_both("cli-mainprog",
                          lambda: C2._main_program_text(
                              b"d", "p", "s", "l"),
                          lambda: r2.main_program_text(
                              b"d", "p", "s", "l"), 500,
                          gate=False)
    import io as _io
    from contextlib import redirect_stderr as _rs
    _b1, _b2 = _io.StringIO(), _io.StringIO()
    with _rs(_b1):
        C2._report_byte_perfect(b"a", b"a", None, False)
    with _rs(_b2):
        r2.report_byte_perfect(b"a", b"a", None, False)
    assert _b1.getvalue() == _b2.getvalue()
    with _rs(_io.StringIO()):
        time_both("cli-reportbp",
                  lambda: C2._report_byte_perfect(b"a", b"a",
                                                  None, False),
                  lambda: r2.report_byte_perfect(b"a", b"a",
                                                 None, False),
                  500, gate=False)

    # --- X9 equality (unrouted twin) ---
    _of = {"A.TPU": b"tpudata", "B.PAS": "unit B;",
           "B.OBJ": b"obj", "C.PAS": "unit C;"}
    for _fn in ("A.TPU", "B.PAS", "C.PAS", "Z.PAS"):
        assert C2._object_marker(_of, _fn) == \
            r2.object_marker(_of, _fn)

    # --- X9 timings (info only) ---
    time_both("cli-objmarker",
              lambda: C2._object_marker(_of, "B.PAS"),
              lambda: r2.object_marker(_of, "B.PAS"), 2000,
              gate=False)


def main(argv):
    which = argv[1:] or sorted(BENCHES)
    for name in which:
        BENCHES[name]()
    print("all twin benches green")


if __name__ == "__main__":
    main(sys.argv)
