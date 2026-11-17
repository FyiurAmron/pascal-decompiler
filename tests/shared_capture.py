"""One instrumented BOMBKI+OTCHLAN run feeding all slice suites.

Installs every slice hook at once (S2 convert_span/sweep
epochs, S3 caller shapes, S4 splitter, S5 var census) so
the two decompiles happen once per session instead of
once per suite file. Pure-mode, serial: the flips would
starve the oracle hooks otherwise, and fork workers
swallow hook state.
"""
import copy
import os
import sys

_cache = None


def captured_all():
    """{"s2", "s3", "s4", "s5entries", "s5layouts"} per session."""
    global _cache
    if _cache is not None:
        return _cache
    from tpdecomp.cli import main
    import tpdecomp.project as P
    import tpdecomp.unit_reconstruct as U
    R = sys.modules["tpdecomp.reconstruct"]
    s2_epochs = []
    s3_epochs = []
    s4_epochs = []
    s5_entries = []
    s5_layouts = []

    # S2: convert_span sweep inputs.
    s2_current = {}
    s2_orig_convert = U.convert_span
    s2_sweeps = ("sweep_val_word_depths", "sweep_frame_chars",
                 "sweep_frame_caps", "sweep_frame_files",
                 "sweep_frame_untyped", "sweep_frame_bufs",
                 "sweep_frame_arrays", "sweep_callarg_strings",
                 "sweep_string_op_depths")
    s2_orig = {name: getattr(U, name) for name in s2_sweeps}

    def s2_hooked_convert(*args, **kwargs):
        s2_current.clear()
        s2_current["epoch"] = {}
        try:
            return s2_orig_convert(*args, **kwargs)
        finally:
            got = s2_current["epoch"].get("sweeps", {})
            if len(got) == len(s2_sweeps):
                s2_epochs.append(s2_current["epoch"])
            s2_current.clear()

    def s2_make_hooked(orig):
        def hooked(insns, *args, **kwargs):
            if s2_current.get("epoch") is not None:
                rec = s2_current["epoch"].setdefault("sweeps", {})
                if "insns" not in s2_current["epoch"]:
                    s2_current["epoch"]["insns"] = copy.deepcopy(
                        list(insns))
                rec[orig.__name__] = (copy.deepcopy(args),
                                      copy.deepcopy(kwargs))
            return orig(insns, *args, **kwargs)
        return hooked

    s2_patched = {name: s2_make_hooked(orig)
                  for name, orig in s2_orig.items()}

    # S3: caller-shapes inputs plus pops closure cells.
    s3_orig = U._unit_caller_shapes

    def s3_hooked(paragraph, bodies, ret_of, far_of, streams,
                  pops):
        names = pops.__code__.co_freevars
        cells = pops.__closure__ or ()
        assert len(names) == len(cells), names
        pins = []
        for kind, stream in streams:
            pins.append([pops(kind, ins)
                         if ins.mnemonic in ("call", "lcall")
                         else None
                         for ins in stream])
        s3_epochs.append({
            "paragraph": paragraph,
            "bodies": copy.deepcopy(bodies),
            "ret_of": copy.deepcopy(ret_of),
            "far_of": copy.deepcopy(far_of),
            "streams": copy.deepcopy(streams),
            "pops": {name: copy.deepcopy(cell.cell_contents)
                     for name, cell in zip(names, cells)},
            "pins": pins,
        })
        return s3_orig(paragraph, bodies, ret_of, far_of,
                       streams, pops)

    # S4: splitter inputs plus outcomes.
    s4_orig = R._split_statements

    def s4_hooked(items, progress=None, block_extra=0.0,
                  cap=None):
        snap = copy.deepcopy(items)
        consts = {
            "stmt_target": R._STMT_TARGET,
            "def_extra": R._DEF_EXTRA,
            "stmt_extra": R._STMT_EXTRA,
            "if_extra": R._IF_EXTRA,
            "numif_extra": R._NUMIF_EXTRA,
        }
        notes = []
        if progress is None:
            prog = None
        else:
            def prog(msg, _p=progress):
                notes.append(msg)
                _p(msg)

        def record(exc):
            by_id = {id(line): pos
                     for pos, line in enumerate(items)}
            if exc is None:
                ranges = []
                for group in out:
                    idx = tuple(by_id[id(line)] for line in group)
                    if not idx:
                        ranges.append((0, 0))
                        continue
                    assert list(idx) == list(range(
                        idx[0], idx[0] + len(idx))), idx[:5]
                    ranges.append((idx[0], idx[0] + len(idx)))
            else:
                ranges = None
            s4_epochs.append({
                "items": snap,
                "block_extra": block_extra,
                "cap": cap,
                "consts": consts,
                "notes": notes,
                "mutated": copy.deepcopy(items),
                "ranges": ranges,
                "exc": exc,
            })

        try:
            out = s4_orig(items, prog, block_extra, cap)
        except R._BlockedByFarGoto as err:
            record(("far", list(err.addrs)))
            raise
        except RuntimeError as err:
            record(("runtime", str(err)))
            raise
        record(None)
        return out

    # S5: var-census entries plus layout args.
    s5_orig_items = R._var_items
    s5_orig_anchored = R._var_items_unit_anchored
    s5_orig_layout = R._var_layout

    def s5_flags():
        return {
            "conservative": R._CONSERVATIVE_BYTES,
            "scalar": R._SCALAR_BYTES,
            "run_max": R._SCALAR_RUN_MAX,
        }

    def s5_hooked_items(data, split, pre_relocs, kind_code=()):
        out = s5_orig_items(data, split, pre_relocs, kind_code)
        s5_entries.append({
            "entry": "items",
            "data": bytes(data),
            "split": copy.deepcopy(split),
            "pre_relocs": set(pre_relocs),
            "kind_code": list(kind_code),
            "flags": s5_flags(),
            "out": copy.deepcopy(out),
        })
        return out

    def s5_hooked_anchored(data, unit_code):
        out = s5_orig_anchored(data, unit_code)
        s5_entries.append({
            "entry": "anchored",
            "data": bytes(data),
            "unit_code": list(unit_code),
            "flags": s5_flags(),
            "out": copy.deepcopy(out),
        })
        return out

    def s5_hooked_layout(base, data_size, word_refs, byte_refs,
                         push_offs, longints, strings, word_cells,
                         shortstrings=frozenset(), short_cells=frozenset(),
                         extra_bytes=frozenset(), elements=frozenset(),
                         caps=None, foreign_refs=frozenset()):
        args = (base, data_size, set(word_refs), set(byte_refs),
                set(push_offs),
                {k: set(v) for k, v in longints.items()},
                set(strings), set(word_cells), set(shortstrings),
                set(short_cells), set(extra_bytes), set(elements),
                dict(caps) if caps is not None else None,
                set(foreign_refs))
        out = s5_orig_layout(*args)
        s5_layouts.append({"args": copy.deepcopy(args),
                           "out": copy.deepcopy(out),
                           "scalar": R._SCALAR_BYTES,
                           "run_max": R._SCALAR_RUN_MAX})
        return out

    U.convert_span = s2_hooked_convert
    for name, fn in s2_patched.items():
        setattr(U, name, fn)
    U._unit_caller_shapes = s3_hooked
    R._split_statements = s4_hooked
    R._var_items = s5_hooked_items
    R._var_items_unit_anchored = s5_hooked_anchored
    R._var_layout = s5_hooked_layout
    P._var_items = s5_hooked_items
    P._var_items_unit_anchored = s5_hooked_anchored
    old_jobs = os.environ.get("TPDECOMP_JOBS")
    os.environ["TPDECOMP_JOBS"] = "1"
    old_rust = os.environ.get("TPDECOMP_RUST")
    os.environ["TPDECOMP_RUST"] = "0"
    old_argv = sys.argv
    try:
        for exe, out in (("corpus/BOMBKI/BOMBKI.EXE",
                          "build/tmp/cap_b.pas"),
                         ("corpus/OTCHLAN.EXE",
                          "build/tmp/cap_o.pas")):
            sys.argv = ["de.py", exe, "--only-main", "-o", out]
            main()
    finally:
        sys.argv = old_argv
        if old_jobs is None:
            del os.environ["TPDECOMP_JOBS"]
        else:
            os.environ["TPDECOMP_JOBS"] = old_jobs
        if old_rust is None:
            del os.environ["TPDECOMP_RUST"]
        else:
            os.environ["TPDECOMP_RUST"] = old_rust
        U.convert_span = s2_orig_convert
        for name, orig in s2_orig.items():
            setattr(U, name, orig)
        U._unit_caller_shapes = s3_orig
        R._split_statements = s4_orig
        R._var_items = s5_orig_items
        R._var_items_unit_anchored = s5_orig_anchored
        R._var_layout = s5_orig_layout
        P._var_items = s5_orig_items
        P._var_items_unit_anchored = s5_orig_anchored
    _cache = {"s2": s2_epochs, "s3": s3_epochs, "s4": s4_epochs,
              "s5entries": s5_entries, "s5layouts": s5_layouts}
    return _cache
