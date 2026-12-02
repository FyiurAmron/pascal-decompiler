"""Compare corpus sweeps with current Python outside the standalone Cargo gate.

Run from the root with `.venv/bin/python tests/live_sweep_oracle.py [CASE ...]`.
CASE is the native test name (use --list to see the available names).
"""

import argparse
from collections import defaultdict
from functools import lru_cache
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from types import SimpleNamespace
from unittest.mock import patch
import zlib

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import test_accel_m1 as m1
import test_s1a_lib as s1a
import test_s5 as s5
from tpdecomp import _accel


FIXTURES = {
    "native_matcher_sweeps": "matcher-sweep-results.txt.zlib",
    "native_s1a_sweeps": "s1a-sweep-results.txt",
    "native_remaining_sweeps": "remaining-sweeps.txt.zlib",
}


def encode(value):
    """Same typed result syntax as Rust's SweepValue."""
    kind = type(value)
    if value is None:
        return "null"
    if kind is bool:
        return str(value).lower()
    if kind is int:
        return str(value)
    if kind is str:
        return f"s{len(value.encode('utf-8'))}:{value}"
    if kind is bytes:
        return "b:" + value.hex()
    if kind is tuple:
        return "(" + ",".join(map(encode, value)) + ")"
    if kind is list:
        return "[" + ",".join(map(encode, value)) + "]"
    if kind is dict:
        value = value.items()
    elif kind not in (set, frozenset):
        raise TypeError(kind)
    return "[" + ",".join(sorted(map(encode, value))) + "]"


def stream_header(game, insns):
    digest = hashlib.sha256()
    for i in insns:
        branch = "-" if i.branch_target is None else i.branch_target
        far = "-" if i.far_call is None else "%d,%d" % i.far_call
        digest.update((
            f"{i.addr}|{i.raw.hex()}|{i.mnemonic}|{i.op_str}|"
            f"{int(i.reloc)}|{branch}|{far}|{i.id}\n"
        ).encode())
    return f"# {game} {len(insns)} {digest.hexdigest()}\n"


def fixture_groups():
    cases = {}
    for target, filename in FIXTURES.items():
        data = (ROOT / "tests" / "fixtures" / filename).read_bytes()
        if filename.endswith(".zlib"):
            data = zlib.decompress(data)
        groups = defaultdict(lambda: defaultdict(list))
        for line in data.decode().splitlines():
            if line.startswith("@"):
                name, game, mode, _, _ = line[1:].split()
                groups[name][game].append(mode)
        for name, modes in groups.items():
            assert name not in cases, name
            cases[name] = (target, modes)
    return cases


def write_group(output, name, game, mode, records):
    records = list(records)
    output.write(f"@{name} {game} {mode} {len(records)} !unrecorded\n")
    for index, value in records:
        text = encode(value)
        if "\n" in text or "\r" in text:
            raise ValueError(f"{name}/{game}/{mode}/{index}: multiline result")
        output.write(f"{index}\t{text}\n")


def setting(name, tag, image_length):
    probe, _, variant = tag.partition(" ")
    if name == "long_jcc_sweep":
        from capstone import x86_const

        return {str(getattr(x86_const, "X86_INS_" + m.upper())): m
                for m in ("je", "jne", "jmp", "call", "mov")}[variant]
    if name in {"push_pop_acc_sweep", "read_local_wrappers_sweep"}:
        return probe
    if name == "goto_cond_sweep":
        forward, over_ok = variant.split()
        return ("forward" if forward == "True" else "back") + ("-over" if over_ok == "True" else "-tight")
    if name == "random_arith_tail_sweep":
        return {"None False": "full", "None True": "nonzero",
                f"{image_length // 2} False": "half"}[variant]
    if name in {"read_frame_array_call_sweep", "read_local_call_sweep"}:
        other = "text_readln" if name == "read_frame_array_call_sweep" else "io_check"
        return {str(("text_read_str",)): "one", str(("text_read_str", other)): "two"}[variant]
    return variant.strip("'").lower()


def record_checks(output, name, modes):
    """Run the original Python sweep, substituting a sink for its check hook."""
    module = m1 if name.startswith("m1_") else s1a
    test = getattr(module, "test_" + name.removeprefix("m1_"))
    groups = defaultdict(list)
    current_game = None
    image_length = None

    def image_of(path):
        nonlocal current_game, image_length
        current_game = Path(path).stem
        image_length = len(m1._images[path])
        return m1._images[path]

    def check(reference, _probe, calls, tag):
        records = []
        for ordinal, args in enumerate(calls):
            try:
                want = reference(*args)
            except Exception as err:
                raise RuntimeError(f"{name}/{current_game}/{tag}/{args!r}") from err
            records.append((args[0] if name not in INDEXED else ordinal, want))
        mode = "-" if modes[current_game] == ["-"] else setting(name, tag, image_length)
        groups[current_game].append((mode, records))

    with patch.object(module, "image_of", image_of), \
            patch.object(module, "view_of", lambda _insns: None), \
            patch.object(module, "check", check), \
            patch.object(m1, "ctx_of", lambda **_maps: None), \
            patch.object(_accel, "_rust", SimpleNamespace(
                read_str_local_call=None, readln_local_call=None)):
        test()

    for game, expected_modes in modes.items():
        assert sorted(mode for mode, _ in groups[game]) == sorted(expected_modes), (name, game, expected_modes)
        for mode, records in groups[game]:
            write_group(output, name, game, mode, records)


INDEXED = {
    "bare_string_mnemonic_sweep", "long_const_assign_sweep",
    "long_expr_chain_sweep", "m1_adv_chain_sweep", "or_ands_chain_sweep",
    "or_chain_sweep", "read_frame_array_call_sweep", "read_local_call_sweep",
    "read_local_wrappers_sweep", "str_callres_cmp_sweep", "str_eq_cmp_sweep",
    "str_expr_append_calldef_sweep", "str_expr_calldef_sweep", "str_expr_chain_sweep",
    "strip_bare_ptr_sweep", "trivial_call_sweep",
}


def branch_cases(disasm, insns, with_else):
    by_addr = {insn.addr: pos for pos, insn in enumerate(insns)}
    jumpers = defaultdict(list)
    for insn in insns:
        if insn.branch_target is not None and insn.mnemonic != "call":
            jumpers[insn.branch_target].append(insn.addr)
    labels = set(jumpers)
    end_offset = 6 if with_else else 5
    for pos in m1.positions(len(insns))[::47]:
        if pos + end_offset >= len(insns):
            continue
        end = insns[pos + end_offset].addr
        for offset in ((4,) if with_else else (3, 5)):
            target = insns[pos + offset].addr
            for ok in (False, True):
                args = (insns, pos, 2, target, end, by_addr, labels, jumpers, ok)
                if with_else:
                    yield disasm.check_then_else_body(*args)
                else:
                    yield disasm.check_then_body(*args, ok)


def direct_groups(disasm, name, insns):
    """Oracles for S1a sweeps whose assertions do not go through check()."""
    positions = m1.positions(len(insns))
    if name == "val_store_sweep":
        records = []
        for pos in positions:
            hit = disasm._val_store(insns, pos)
            if hit is None:
                records.append(None)
                continue
            dest, stores = hit
            rows = [(store.addr, store.raw) for store in stores]
            assert rows == [(i.addr, i.raw) for i in insns[pos:pos + len(stores)]], pos
            records.append((dest, rows))
        return [("-", records)]
    if name == "data_symbol_text_sweep":
        records = []
        for pos in positions:
            insn = insns[pos]
            symbols = {}
            if len(insn.raw) >= 2:
                site = insn.addr + len(insn.raw) - 2
                off = int.from_bytes(insn.raw[-2:], "little")
                symbols = {site: off, site - 1: (off + 1) & 0xFFFF}
            names = {off: f"S{off:X}" for off in symbols.values()}
            records.append(disasm._data_symbol_text(insn, insn.text, symbols, names))
        return [("-", records)]
    if name in {"check_then_body_sample", "check_then_else_body_sample"}:
        return [("-", branch_cases(disasm, insns, name == "check_then_else_body_sample"))]
    if name in {"sweep_table_uses_sweep", "sweep_table_bounds_sweep", "sweep_byte_uses_sweep"}:
        scan = getattr(disasm, name.removesuffix("_sweep"))
        return [("-", [scan(insns, scope) for scope in (None, "u1", "main")])]
    if name == "computed_value_sweep":
        return [("-", [disasm._computed_value(insns[pos:pos + width])
                       for pos in positions for width in range(1, 9)])]
    if name == "if_cond_text_sweep":
        kinds = ("word", "integer", "byte", "shortint", "string", "char", "longint")
        groups = [("plain", []), ("qualified", [])]
        for pos in positions:
            hit = disasm.num_cond(insns, pos)
            if hit is None:
                continue
            a, b = hit[1:3]
            addrs = {a, b} if isinstance(b, int) else {a}
            names = {addr: (f"V{addr:x}", kinds[addr % len(kinds)]) for addr in addrs}
            for (_, records), prefix in zip(groups, ("", "U.")):
                records.append((pos, hit, disasm.if_cond_text(hit, names, prefix)))
        return groups
    if name == "write_stmt_sweep":
        from tpdecomp.helpers import HelperShape

        names = ("text_write_long", "text_write_str", "text_write_char",
                 "text_write_close", "text_writeln", "io_check", "int_to_real",
                 "real_mul", "real_trunc", "random_limit", "long_mul", "str_copy_fn")
        offsets = {i.far_call[1] for i in insns if i.far_call is not None}
        helpers = {off: HelperShape(names[off % len(names)], 0, False, "") for off in offsets}
        starts = {i.branch_target for i in insns if i.branch_target is not None}
        rets = {start: 4 for start in starts}
        return [
            ("dense", [disasm.write_stmt(insns, pos, helpers) for pos in positions]),
            ("sparse", [disasm.write_stmt(insns, pos, helpers, starts, rets, None)
                        for pos in positions[::89]]),
        ]
    raise ValueError(f"No direct sweep oracle for {name}")


DIRECT = {
    "val_store_sweep", "data_symbol_text_sweep", "check_then_body_sample",
    "check_then_else_body_sample", "sweep_table_uses_sweep", "sweep_table_bounds_sweep",
    "sweep_byte_uses_sweep", "computed_value_sweep", "if_cond_text_sweep", "write_stmt_sweep",
}


S5_PREFIX = {
    "s5_native_file_io": s5.R._native_file_io,
    "s5_collect_ds_refs": s5.R._collect_ds_refs,
    "s5_longint_pairs": s5.R._longint_pairs,
    "s5_integer_refs": s5.R._integer_refs,
    "s5_unsigned_word_refs": s5.R._unsigned_word_refs,
    "s5_byte_kind_weights": s5.R._byte_kind_weights,
    "s5_element_refs": lambda window: s5.R._element_refs([window]),
}
S5_SITES = {
    "s5_classify_256": s5.R._classify_256,
    "s5_shortstring_cmps": s5.R._shortstring_cmps,
}
S5_HELPERS = {
    "s5_string_caps_sweep": s5.R._string_caps,
    "s5_streq_sweep": s5.R._streq_var_operands,
}


def record_s5(output, name):
    for path in m1.GAMES:
        insns = m1.image_of(path)
        game = Path(path).stem
        if name == "s5_site_is_string":
            step = max(1, len(insns) // 200)
            positions = [*range(0, len(insns), step), len(insns)]
            records = [(i, s5.R._site_is_string(insns, pos))
                       for i, pos in enumerate(positions)]
        else:
            step = max(1, len(insns) // 40)
            ends = [*range(0, len(insns) + 1, step), len(insns)]
            data = (ROOT / path).read_bytes() if name in S5_HELPERS else None
            if data is not None:
                helpers = {off: shape.name for off, shape in s5._sweep_helpers(data).items()}
                output.write(f"# input s5-helpers/{game}\t{json.dumps(helpers)}\n")
            records = []
            for i, end in enumerate(ends):
                window = insns[:end]
                if name in S5_SITES:
                    sites = s5.R._collect_ds_refs(window)[2]
                    output.write(f"# input s5-sites/{game}/{end}\t{json.dumps(sites)}\n")
                    want = (sites, S5_SITES[name](window, sites))
                elif name in S5_HELPERS:
                    want = S5_HELPERS[name](data, [window])
                else:
                    want = S5_PREFIX[name](window)
                records.append((i, want))
        write_group(output, name, game, "-", records)


def emit_oracle(output, cases, names):
    """Write all requested cases for one Cargo target to a text stream."""
    with patch.dict(os.environ, {"TPDECOMP_RUST": "0"}), \
            patch.object(m1, "_images", {}), \
            patch.object(_accel, "_rust", None), \
            patch.object(s5.R, "analyse", lru_cache(maxsize=3)(s5.R.analyse)):
        for path in m1.GAMES:
            image = m1.parse_mz((ROOT / path).read_bytes()).image
            insns = list(m1.disasm._disassemble_py(bytes(image), 0, frozenset()))
            m1._images[path] = insns
            output.write(stream_header(Path(path).stem, insns))
        for name in names:
            if name.startswith("s5_"):
                record_s5(output, name)
            elif name in DIRECT:
                for path, insns in m1._images.items():
                    groups = direct_groups(m1.disasm, name, insns)
                    if name == "if_cond_text_sweep":
                        conditions = [(pos, hit) for pos, hit, _ in groups[0][1]]
                        output.write(f"# input if-cond/{Path(path).stem}\t{json.dumps(conditions)}\n")
                    for mode, values in groups:
                        write_group(output, name, Path(path).stem, mode, enumerate(values))
            else:
                record_checks(output, name, cases[name][1])


def run_sweeps(names=()):
    """Run named native sweep tests with live oracle tapes, or all if empty."""
    cases = fixture_groups()
    selected = defaultdict(list)
    for name in dict.fromkeys(names or cases):
        if name not in cases:
            raise ValueError(f"no live sweep for {name}")
        selected[cases[name][0]].append(name)

    work = ROOT / "build" / "tmp"
    work.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="live-sweep-", dir=work) as directory:
        for target, names in selected.items():
            tape = Path(directory) / (target + ".txt")
            with tape.open("w", encoding="utf-8", newline="\n") as output:
                emit_oracle(output, cases, names)
            result = subprocess.run(
                ["cargo", "test", "--no-default-features", "--test", target,
                 "--", "--exact", *names],
                cwd=ROOT,
                env={**os.environ, "TPDECOMP_SWEEP_ORACLE": str(tape)},
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                timeout=210,
            )
            print(result.stdout, end="")
            if result.returncode or not re.search(rf"test result: ok\. {len(names)} passed;", result.stdout):
                raise AssertionError(f"{target}: did not pass all {len(names)} requested live cases\n{result.stdout}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--list", action="store_true")
    parser.add_argument("cases", nargs="*")
    args = parser.parse_args()
    if args.list:
        print(*sorted(fixture_groups()), sep="\n")
    else:
        run_sweeps(args.cases)


if __name__ == "__main__":
    main()
