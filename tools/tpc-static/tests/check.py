#!/usr/bin/env python3
"""Compare TPC.EXE under stock emu2 with OUTPUT built from OUTDIR.

Use --control TPC.EXE to repeat stock only. Run audit.py separately for
static checks; this test rejects traps on executed paths, including errors.
"""

import argparse
import os
from pathlib import Path
import re
import shutil
from statistics import median
import subprocess
from tempfile import TemporaryDirectory
from time import perf_counter


ROOT = Path(__file__).resolve().parents[3]
SCRATCH = ROOT / "build/tmp/static-check"
SYNTHETIC = ROOT / "corpus/synthetic"
STAMP = 946684800  # DOS date 2000-01-01 at midnight UTC


def cases(tp55):
    """Yield name, command tail, input sources and required output names."""
    yield "program", ["HELLO.PAS"], {
        "HELLO.PAS": b"program Hello;\nbegin\n  WriteLn('Hello')\nend.\n",
    }, {"HELLO.EXE"}
    yield "syntax", ["BAD.PAS"], {
        "BAD.PAS": b"program Bad;\nbegin\n  WriteLn(1 + );\nend.\n",
    }, set()
    unit = b"""unit MathU;
interface
function Twice(x: Integer): Integer;
implementation
function Twice(x: Integer): Integer;
begin Twice := x * 2 end;
end.
"""
    yield "unit", ["MATHU.PAS"], {"MATHU.PAS": unit}, {"MATHU.TPU"}
    yield "make", ["/M", "/GD", "APP.PAS"], {
        "MATHU.PAS": unit,
        "PRINTU.PAS": b"""unit PrintU;
interface
procedure Show(x: Integer);
implementation
uses MathU;
procedure Show(x: Integer);
begin WriteLn(Twice(x)) end;
end.
""",
        "APP.PAS": b"program App;\nuses PrintU;\nbegin Show(21) end.\n",
    }, {"APP.EXE", "APP.MAP", "MATHU.TPU", "PRINTU.TPU"}

    # A1, A5, A6 and BU use language features absent from TP 5.5.
    for i in ((2, 3, 4, 8) if tp55 else range(1, 9)):
        name = f"A{i}"
        main = name + ".PAS"
        sources = {main: (SYNTHETIC / "large" / main).read_bytes()}
        outputs = {name + ".EXE", name + ".MAP"}
        if i in (7, 8):
            dep = "BU" if i == 7 else "CU"
            source = dep + ".PAS"
            sources[source] = (SYNTHETIC / "units" / source).read_bytes()
            outputs.add(dep + ".TPU")
        yield name, ["/M", "/GD", main], sources, outputs


def run(runner, compiler, case, stock):
    name, args, sources, outputs = case
    env = {"TZ": "UTC", "LC_ALL": "C"}
    with TemporaryDirectory(dir=SCRATCH) as tmp:
        work = Path(tmp)
        shutil.copyfile(compiler.with_name("TURBO.TPL"), work / "TURBO.TPL")
        if stock:
            shutil.copyfile(compiler, work / "TPC.EXE")
            command = [runner, "TPC.EXE", *args]
        else:
            # The translated runner needs only the library and command tail.
            env["TPC_DIR"] = str(work)
            command = [runner, *args]
        for filename, data in sources.items():
            (work / filename).write_bytes(data.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))
        inputs = set(work.iterdir())
        # TPC embeds the source mtime in TPUs. Never mask output bytes.
        for path in inputs:
            os.utime(path, (STAMP, STAMP))
        start = perf_counter()
        proc = subprocess.run(
            command, cwd=work, env=env, stdin=subprocess.DEVNULL,
            capture_output=True, timeout=15,
        )
        ms = 1000 * (perf_counter() - start)
        created = set(work.iterdir()) - inputs
        files = {path.name.upper(): path.read_bytes() for path in created}

    log = proc.stdout
    invalid = name == "syntax"
    if (proc.returncode != int(invalid) or proc.stderr or b"untranslated" in log.lower()
            or files.keys() != outputs or len(files) != len(created) or not all(files.values())
            or not log.startswith(b"Turbo Pascal")
            or (b"Error 42:" if invalid else b" bytes code, ") not in log):
        raise ValueError(f"{runner}: exit {proc.returncode}, files={sorted(files)}, "
                         f"stdout={log!r}, stderr={proc.stderr!r}")
    if not invalid:
        # Only transient progress redraws and the optional elapsed time vary.
        # Preserve CRLF-terminated summaries and the full syntax diagnostic.
        log = re.sub(rb"[A-Z0-9]+\.PAS\(\d+\)\r(?!\n)", b"", log)
        log = re.sub(rb"(?<= lines, )\d+\.\d+ seconds, ", b"", log)
    return {"stdout": log, **files}, ms


def compare(expected, actual):
    for name, data in expected.items():
        other = actual[name]
        if data == other:
            continue
        if name == "stdout":
            raise ValueError(f"expected stdout={data!r}, got {other!r}")
        pos = next((i for i, pair in enumerate(zip(data, other)) if pair[0] != pair[1]),
                   min(len(data), len(other)))
        raise ValueError(f"{name} differs at 0x{pos:x}: "
                         f"expected {data[pos:pos+8].hex()} ({len(data)} bytes), "
                         f"got {other[pos:pos+8].hex()} ({len(other)} bytes)")


def check(reference, native, compiler, case, repeat):
    samples = ([], [])
    expected = None
    for i in range(repeat):
        # Alternate order to distribute cache effects. Check every timed run.
        for side in (i % 2, 1 - i % 2):
            stock = side == 0 or native is None
            result, ms = run(reference if stock else native, compiler, case, stock)
            samples[side].append(ms)
            if expected is None:
                expected = result
            else:
                compare(expected, result)
    return tuple(map(median, samples))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("compiler", metavar="TPC.EXE", type=Path)
    parser.add_argument("output", metavar="OUTPUT", type=Path, nargs="?")
    parser.add_argument("outdir", metavar="OUTDIR", type=Path, nargs="?")
    parser.add_argument("--case", help="one of program, syntax, unit, make or A1 through A8")
    parser.add_argument("--control", action="store_true", help="compare two stock runs only")
    parser.add_argument("--repeat", type=int, default=3, help="pairs per case (default: 3)")
    opts = parser.parse_args()
    if opts.repeat < 1:
        parser.error("--repeat must be positive")
    SCRATCH.mkdir(parents=True, exist_ok=True)
    reference = Path(os.getenv("EMU2_DIR") or ROOT / "tools/emu2").resolve() / "emu2"
    compiler = opts.compiler.resolve()
    if not compiler.is_file() or not reference.is_file():
        parser.error(f"need compiler {compiler} and stock emu2 {reference}")
    native = None
    if opts.control:
        if opts.output or opts.outdir:
            parser.error("--control takes only TPC.EXE")
    else:
        if not opts.output or not opts.outdir:
            parser.error("provide OUTPUT and OUTDIR or explicitly select --control")
        native = opts.output.resolve()
        if not native.is_file() or native.samefile(reference):
            parser.error(f"expected a separate static executable at {native}")
        if not (opts.outdir / "manifest.tsv").is_file():
            parser.error(f"missing generator manifest in {opts.outdir}")
    tp55 = b"Turbo Pascal Version 5.5" in compiler.read_bytes()
    tests = [case for case in cases(tp55) if not opts.case or case[0] == opts.case]
    if not tests:
        parser.error(f"unknown or unsupported case for {compiler}: {opts.case}")
    label = "control" if opts.control else "static"
    print(f"{opts.repeat} pairs per case; median subprocess wall time (ms), staging excluded")
    for case in tests:
        try:
            ref, test = check(reference, native, compiler, case, opts.repeat)
        except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
            raise SystemExit(f"{compiler} {case[0]}: {exc}") from exc
        print(f"{compiler.parent.name} {case[0]}: matched; emu2={ref:.3f} {label}={test:.3f}",
              flush=True)


if __name__ == "__main__":
    main()
