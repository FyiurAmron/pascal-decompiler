# Static TPC runner for emu2

This experimental tool builds a separate Linux x86-64 executable for each
local Turbo Pascal compiler. Rust and Capstone decode the unrelocated MZ
image at build time. GCC compiles the translated blocks into emu2's CPU
loop. At run time emu2 still loads `TPC.EXE` and supplies DOS services.
The normal tpdecomp compiler selection is unchanged.

## Local build

Use your own `TPC.EXE` and `TURBO.TPL` in `tools/tp55`, `tools/tp70` or
`tools/tp701`. Override those directories with `TP55_DIR`, `TP70_DIR` or
`TP701_DIR`. Keep the generated C and runners local: they contain material
derived from the installed compiler. Rebuild after replacing `TPC.EXE`.

From the repository root, use Rust 1.85+, GCC, GNU Make, Bash, Git, tar and
patch. The build uses offline Cargo and exports the pinned emu2 Git commit
`9d8698d` from `EMU2_SRC` (default `build/tmp/emu2/src`). If the default
checkout is missing and `EMU2_SRC` is unset, it fetches that commit from
GitHub into a temporary directory. To build offline, provide the checkout
and cache the Cargo dependencies in advance:

```sh
cargo fetch --locked --manifest-path tools/tpc-aot/Cargo.toml
export EMU2_SRC="$PWD/build/tmp/emu2/src"
tools/tpc-aot/build.sh 5.5
tools/tpc-aot/build.sh 7.0
tools/tpc-aot/build.sh 7.01
```

Each build writes `build/tmp/tpc-aot/VERSION/emu2` and removes its temporary
source tree. Run the matching executable in a scratch directory containing
the compiler, library and Pascal sources. For example, with the current
directory at the repository root and the files staged in `build/tmp/dos`:

```sh
runner="$PWD/build/tmp/tpc-aot/7.0/emu2"
(cd build/tmp/dos && TPC_AOT_STATS=1 "$runner" TPC.EXE /M /GD APP.PAS)
```

The optional stderr line `TPC_AOT blocks=N fallback=N` counts successful
translated dispatches (including partial blocks) and interpreter entries.
A block can contain up to 16 instructions, so these counts cannot be used to
calculate the percentage of instructions translated.

## Checks

Use Python 3.9+ and stock emu2 in `tools/emu2` or `EMU2_DIR`. Install the
reference with `tools/fetch_emu2.sh` if needed. From the repository root:

```sh
cargo test --locked --offline --release --manifest-path tools/tpc-aot/Cargo.toml
python3 tools/tpc-aot/check.py --control
python3 tools/tpc-aot/check.py --repeat 5
python3 tools/tpc-aot/check.py --version 7.01 --repeat 5
```

`--control` compares two stock runs. The default comparison checks for
positive translated dispatch counts in a separate run per case. Each timed
pair alternates which executable runs first. Medians include process startup
and compilation, excluding staging, file comparison and stats collection.

The harness stages fresh files with fixed timestamps and CRLF sources. It
checks exit status, compiler logs and all EXE, TPU and MAP bytes for a
506-line program, a unit, a syntax error, a `/M /GD` build with a source
unit and a 1,445-line catalog program with `/GD`. Successful logs omit
timer-driven progress redraws and the elapsed field during comparison. The
syntax error log is compared in full.

## Local results, 2026-12-25

All 15 comparisons passed with positive dispatch counts. These are median
subprocess milliseconds for seven pairs on one shared Linux host, stock
emu2 / generated runner (GCC 15.2, `-O3`, LTO disabled for the runner).

| Case | TPC 5.5 | TPC 7.0 | TPC 7.01 |
| --- | ---: | ---: | ---: |
| Program | 72.7 / 54.0 | 78.1 / 57.2 | 82.6 / 63.3 |
| Unit | 13.8 / 11.2 | 6.9 / 8.3 | 4.8 / 7.3 |
| Syntax error | 9.6 / 9.8 | 5.4 / 6.0 | 6.8 / 8.9 |
| Make with map | 10.6 / 12.5 | 10.4 / 9.6 | 13.5 / 11.3 |
| Catalog | 178.2 / 123.4 | 204.3 / 122.3 | 215.8 / 159.6 |

The larger jobs were faster in this sample. Small jobs varied in either
direction. Building the runners took minutes per version and is excluded
from the table. These measurements do not establish an end-to-end speedup
for tpdecomp.

## Limits

Discovery follows direct control flow from the entry point. Indirect
destinations may be missed. Instructions touching relocation words,
unsupported forms and unrecognized addresses go through the interpreter.
Translated code checks the current bytes before each instruction and
declines blocks that could wrap IP or cross 1 MiB. CPU tracing, throttling,
trap mode, a pending IRQ or an active segment override bypass dispatch.
Only the tested compiler invocations have differential evidence. Check
other workloads against stock emu2 before relying on the output.
