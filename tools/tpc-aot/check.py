"""Compare locally built emu2 runners with stock emu2. Run with --help for options."""

import argparse
import os
from pathlib import Path
import re
import shutil
from statistics import median
import subprocess
from tempfile import TemporaryDirectory
from time import perf_counter_ns


ROOT = Path(__file__).resolve().parents[2]
BUILD = ROOT / "build/tmp/tpc-aot"
VERSIONS = ("5.5", "7.0", "7.01")
STAMP = 946684800  # 2000-01-01 UTC, representable as a DOS file time


def catalog():
    """Exercise symbol lookup, record fields, branching, loops and string literals."""
    rows = range(1, 121)
    return (
        "program Catalog;\n"
        "type Item = record Name: String[24]; Price: Integer end;\n"
        "var Items: array[1..120] of Item;\n"
        + "".join(f"""procedure Load{i};
var j: Integer;
begin
  with Items[{i}] do begin
    Name := 'Product {i}';
    Price := {i};
    for j := 1 to 5 do
      if Odd(j) then Inc(Price, j) else Dec(Price);
    WriteLn(Name, ': ', Price)
  end
end;
""" for i in rows)
        + "begin\n" + "".join(f"  Load{i};\n" for i in rows) + "end.\n"
    )


SOURCES = {
    "CATALOG.PAS": catalog(),
    "SAMPLE.PAS": "program Sample;\nvar n: LongInt;\nbegin\n  n := 0;\n"
    + "".join(f"  n := n + {i};\n" for i in range(1, 501))
    + "  WriteLn(n)\nend.\n",
    "MATHU.PAS": """unit MathU;
interface
function Twice(x: Integer): Integer;
implementation
function Twice(x: Integer): Integer;
begin
  Twice := x * 2
end;
end.
""",
    "APP.PAS": "program App;\nuses MathU;\nbegin\n  WriteLn(Twice(21))\nend.\n",
    "BAD.PAS": "program Bad;\nvar n: Integer;\nbegin\n  n := ;\nend.\n",
}
CASES = {
    "program": (["SAMPLE.PAS"], {"SAMPLE.EXE"}),
    "unit": (["MATHU.PAS"], {"MATHU.TPU"}),
    "syntax": (["BAD.PAS"], set()),
    "make": (["/M", "/GD", "APP.PAS"], {"APP.EXE", "APP.MAP", "MATHU.TPU"}),
    "catalog": (["/GD", "CATALOG.PAS"], {"CATALOG.EXE", "CATALOG.MAP"}),
}
STATS = re.compile(rb"^TPC_AOT blocks=(\d+) fallback=(\d+)\n", re.MULTILINE)


def run(runner, compiler, case, stats=False):
    args, expected = CASES[case]
    env = {k: v for k, v in os.environ.items() if not k.startswith(("EMU2_", "TPC_AOT_"))}
    env.update(TZ="UTC", LC_ALL="C")
    if stats:
        env["TPC_AOT_STATS"] = "1"
    with TemporaryDirectory(dir=BUILD) as tmp:
        work = Path(tmp)
        for name in ("TPC.EXE", "TURBO.TPL"):
            shutil.copyfile(compiler / name, work / name)
        for name, source in SOURCES.items():
            (work / name).write_bytes(source.replace("\n", "\r\n").encode("ascii"))
        inputs = set(work.iterdir())
        for path in inputs:
            os.utime(path, (STAMP, STAMP))

        start = perf_counter_ns()
        proc = subprocess.run(
            [runner, "TPC.EXE", *args], cwd=work, env=env, stdin=subprocess.DEVNULL,
            capture_output=True, timeout=15,
        )
        ms = (perf_counter_ns() - start) / 1e6
        files = {p.name.upper(): p.read_bytes() for p in set(work.iterdir()) - inputs}

    stderr = proc.stderr
    counts = ""
    if stats:
        matches = STATS.findall(stderr)
        if len(matches) != 1 or int(matches[0][0]) == 0:
            raise ValueError(f"{runner}: missing translated execution evidence: {stderr!r}")
        blocks, fallback = map(int, matches[0])
        counts = f" blocks={blocks} fallback={fallback}"
        stderr = STATS.sub(b"", stderr)
    if (proc.returncode != int(case == "syntax") or files.keys() != expected
            or not all(files.values()) or not proc.stdout
            or (case == "syntax" and b"Error " not in proc.stdout)):
        raise ValueError(f"{runner}: exit {proc.returncode}, files {sorted(files)}, "
                         f"stdout={proc.stdout!r}, stderr={stderr!r}")
    # TPC redraws progress on timer ticks and may omit the elapsed field.
    stdout = proc.stdout
    if case != "syntax":
        stdout = re.sub(rb"[A-Z]+\.PAS\(\d+\)\r(?!\n)", b"", stdout)
        stdout = re.sub(rb"(?<= lines, )\d+\.\d+ seconds, ", b"", stdout)
    return {"stdout": stdout, "stderr": stderr, **files}, ms, counts


def check(reference, candidate, compiler, case, options):
    expected, _, _ = run(reference, compiler, case)

    def compare(runner, stats=False):
        actual, ms, counts = run(runner, compiler, case, stats)
        for name, data in expected.items():
            if actual[name] != data:
                if name in ("stdout", "stderr"):
                    raise ValueError(f"{runner}: {name} {actual[name]!r} differs from {data!r}")
                raise ValueError(f"{runner}: {name} differs from reference")
        return ms, counts

    _, counts = compare(candidate, stats=not options.control)
    runners = (reference, candidate)
    times = ([], [])
    for i in range(options.repeat):
        # Alternate order to distribute startup and cache effects.
        for j in (i % 2, 1 - i % 2):
            ms, _ = compare(runners[j])
            times[j].append(ms)
    label = "control" if options.control else "aot"
    print(f"{compiler.name} {case}: matched{counts}; median ms "
          f"reference={median(times[0]):.3f} {label}={median(times[1]):.3f}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", choices=VERSIONS, help="default: all three versions")
    parser.add_argument("--control", action="store_true",
                        help="run stock emu2 on each side, without translation checks")
    parser.add_argument("--repeat", type=int, default=5, help="timed pairs per case (default: 5)")
    options = parser.parse_args()
    if options.repeat < 1:
        parser.error("--repeat must be positive")
    BUILD.mkdir(parents=True, exist_ok=True)
    reference = Path(os.getenv("EMU2_DIR") or ROOT / "tools/emu2").resolve() / "emu2"
    print(f"{options.repeat} pairs per case; subprocess wall time, stats off; "
          f"{'reference control only' if options.control else 'separate AOT stats run'}")
    for version in ([options.version] if options.version else VERSIONS):
        tag = "tp" + version.replace(".", "")
        compiler = Path(os.getenv(tag.upper() + "_DIR") or ROOT / "tools" / tag)
        candidate = reference if options.control else BUILD / version / "emu2"
        for case in CASES:
            try:
                check(reference, candidate, compiler, case, options)
            except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
                raise SystemExit(f"TPC {version} {case}: {exc}") from exc


if __name__ == "__main__":
    main()
