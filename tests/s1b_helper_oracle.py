"""Export the calls and Python answers from the original S1b helper tests."""

import inspect

from live_s1b_parity import encode, freeze, instruction


CONTEXT_CASES = {
    "far_param_name_sweep": ("_far_param_name",),
    "var_text_sweep": ("_var_text",),
    "value_param_sweep": ("_value_param",),
    "fed_numer_text_sweep": ("_fed_numer_text",),
    "record_name_sweep": ("_record_name",),
    "file_names_sweep": ("_text_file_name", "_untyped_file_name"),
    "far_string_param_sweep": ("_far_string_param",),
    "counter_kind_sweep": ("_counter_kind",),
    "char_src_text_sweep": ("_char_src_text",),
}

SPAN_CASES = {
    "ctx_memos": ("_ctx_ret_of", "_ctx_span_set"),
    "real_helper_sweep": ("_real_helper",),
    "deep_scaled_index_sweep": ("_deep_scaled_index",),
    "move_buf_text_sweep": ("_move_buf_text",),
    "move_buf_text_crashes": ("_move_buf_text",),
    **{name: ("_" + name,) for name in (
        "real_const", "real_reg_leaf", "real_second", "call_fed_leaf",
        "int_leaf_load", "long_leaf", "real_int_leaf", "real_parses",
        "real_cmp_at", "run_pool_lines",
    )},
}

ARG_CASES = (
    "param_arg_text_sweep", "param_arg_text_hand_slots",
    "param_arg_text_pos_edges", "param_arg_text_real_spans",
)

NO_CONTEXT = {"_real_const", "_deep_scaled_index"}
NO_STREAM = {"_ctx_ret_of", "_ctx_span_set", "_run_pool_lines", "_move_buf_text",
             *(method for methods in CONTEXT_CASES.values() for method in methods)}
RELAX = {"_call_fed_leaf", "_int_leaf_load", "_long_leaf"}


def buffer_input(kind, target):
    if isinstance(target, int):
        return kind, "integer", 0, int(target), ""
    if not isinstance(target, tuple):
        return kind, "unsupported", 0, None, ""
    if len(target) != 2:
        return kind, "tuple", len(target), None, ""
    segment, offset = target
    if isinstance(segment, int):
        return kind, "tuple", 2, int(segment), str(offset)
    reason = "ValueError" if isinstance(segment, (str, float)) else "TypeError"
    return kind, reason, 2, None, ""


class HelperOracle:
    def __init__(self, suite):
        self.suite = suite
        self.contexts = []
        self.context_ids = {}
        self.streams = {}
        self.stream_ids = {}
        self.cases = {}
        entries = [ctx for _, ctx, _ in suite.captured_spans()]
        self.entry_ids = {}
        for ctx in entries:
            snapshot = self.snapshot(ctx)
            index = len(self.contexts)
            self.entry_ids[id(ctx)] = index
            self.contexts.append(snapshot)
            self.context_ids.setdefault(snapshot, index)
        self.entry_count = len(entries)

    def snapshot(self, ctx):
        # Send the context fields read by these helpers and their argument
        # renderers. HelperShape may come from the extension or the Python RTL.
        fields = (
            "variables", "arrays", "prefix", "local_names", "frame_locals",
            "frame_caps", "string_caps", "param_temps", "record_text",
            "run_order", "spans", "entries", "own_entries", "system_seg",
            "paragraph", "body_start", "body_end", "table_layouts",
            "cross_bytes", "cross_names", "cross_results", "results",
            "ret_of_memo", "span_set_memo", "vrelax",
        )
        state = [(field, freeze(getattr(ctx, field))) for field in fields]
        slot = self.suite._slot_tuple
        state += [
            ("slots", [slot(item) for item in ctx.slots]),
            ("params", [(key, [slot(item) for item in items])
                        for key, items in ctx.params.items()]),
            ("cross_slots", [(key, [slot(item) for item in items])
                             for key, items in ctx.cross_slots.items()]),
            ("helpers", [(key, (item.name, item.pops, item.framed, item.note))
                         for key, item in ctx.helpers.items()]),
        ]
        return encode(state)

    def context(self, ctx):
        snapshot = self.snapshot(ctx)
        if snapshot not in self.context_ids:
            self.context_ids[snapshot] = len(self.contexts)
            self.contexts.append(snapshot)
        return self.context_ids[snapshot]

    def stream(self, data, *, raw_rows=False):
        key = (id(data), raw_rows)
        if key not in self.stream_ids:
            rows = data if raw_rows else self.suite._rows_of(data)
            serialized = "\n".join(map(instruction, rows))
            # Retain short-lived hand streams so their object IDs cannot be reused.
            self.stream_ids[key] = (data, self.streams.setdefault(serialized, len(self.streams)))
        return self.stream_ids[key][1]

    def record(self, method, ctx, stream, args, expected):
        self.rows.append("\t".join((method, str(ctx), str(stream),
                                    encode(freeze(args)), expected)))

    def observe(self, method, use_entry_id):
        run = getattr(self.suite.U, method)
        active = False

        def capture(*args):
            nonlocal active
            if active:
                # The Real parser recursively calls its own Python leaf.
                return run(*args)
            inputs = args
            ctx_id = stream_id = "-"
            if method not in NO_CONTEXT:
                ctx, *inputs = inputs
                ctx_id = self.entry_ids[id(ctx)] if use_entry_id else self.context(ctx)
            if method == "_real_helper":
                stream_id = self.stream(inputs)
                inputs = ()
            elif method not in NO_STREAM:
                stream, *inputs = inputs
                stream_id = self.stream(stream)
            if method == "_move_buf_text":
                inputs = buffer_input(*inputs)
            active = True
            try:
                result = run(*args)
            except (TypeError, ValueError) as error:
                if method == "_move_buf_text":
                    expected = encode((type(error).__name__, None))
                    self.record(method, ctx_id, stream_id, inputs, expected)
                raise
            finally:
                active = False
            expected = result
            if method == "_value_param" and result is not None:
                expected = (result[0], self.suite._slot_tuple(result[1]))
            elif method == "_ctx_ret_of":
                expected = (result, ctx.ret_of_memo)
            elif method == "_ctx_span_set":
                expected = (result, ctx.span_set_memo)
            elif method in RELAX:
                expected = (result, ctx.vrelax)
            elif method == "_move_buf_text":
                expected = ("ok", result)
            self.record(method, ctx_id, stream_id, tuple(inputs), encode(freeze(expected)))
            return result

        return capture

    def observe_arguments(self, patch):
        suite = self.suite
        pure = suite.U._param_arg_text
        bridge = suite._accel._rust.h_param_arg_text
        signature = inspect.signature(pure)
        expected = None

        def python(*args, **kwargs):
            nonlocal expected
            assert expected is None, "previous Python argument result had no bridge call"
            call = signature.bind(*args, **kwargs)
            call.apply_defaults()
            try:
                text = pure(*args, **kwargs)
            except IndexError:
                # The extension reports IndexError; the raw native leaf
                # panics at the same position. Both contracts are exercised.
                expected = "panic"
                raise
            a = call.arguments
            expected = encode(freeze((text, a["order"], a["sink"], a["vsink"])))
            return text

        def rust(rows, pos, slot, ctx, order, *switches):
            nonlocal expected
            assert expected is not None
            self.record("_param_arg_text", self.entry_ids[id(ctx)],
                        self.stream(rows, raw_rows=True), (pos, slot, order, *switches), expected)
            expected = None
            return bridge(rows, pos, slot, ctx, order, *switches)

        patch.setattr(suite.U, "_param_arg_text", python)
        patch.setattr(suite._accel._rust, "h_param_arg_text", rust)

    def capture(self, monkeypatch):
        methods = CONTEXT_CASES | SPAN_CASES
        for name in (*methods, *ARG_CASES):
            self.rows = []
            with monkeypatch.context() as patch:
                if name in ARG_CASES:
                    self.observe_arguments(patch)
                else:
                    for method in methods[name]:
                        patch.setattr(self.suite.U, method, self.observe(method, name in CONTEXT_CASES))
                getattr(self.suite, f"test_{name}")()
            assert self.rows, name
            self.cases[name] = self.rows

    def payload(self):
        sections = ["# Fresh S1b helper calls"]
        sections += [f"@ctx {index}\n{value}" for index, value in enumerate(self.contexts)]
        sections += [f"@insns {index}\n{value}" for value, index in self.streams.items()]
        sections += [f"@test {name} {len(rows)}\n" + "\n".join(rows)
                     for name, rows in self.cases.items()]
        return self.entry_count, "\n".join(sections) + "\n"

    def tests(self):
        prefix = "s1b_help::native_tpu_helpers::"
        return [prefix + ("arg_replay::" if name in ARG_CASES else "") + name
                for name in self.cases]
