# tpdecomp - Turbo Pascal 5.5 and 7.0 decompiler

`tpdecomp` reconstructs Pascal source from DOS executables (`.EXE`) and
compiled units (`.TPU`). It can also extract units from `.TPL` libraries.
For Turbo Pascal 7.0 executables, it can write a multi-file project, rebuild
it with the original compiler family and compare the result with the input.

The goal is readable Pascal that reproduces the original bytes. Where the
decompiler cannot safely recover a statement, it can retain assembly, raw
bytes or an object file. Even a byte-perfect rebuild can contain all three.

## Quick start

Run these commands from the repository root. The Python CLI requires
Python 3.9+ and Capstone 5 or later. In a virtual environment:

```sh
python3 -m pip install 'capstone>=5'
python3 de.py --detect corpus/BOMBKI/BOMBKI.EXE
mkdir -p build
python3 de.py corpus/BOMBKI/BOMBKI.EXE -m -v -o build/BOMBKI.PAS
```

For a complete TP 7.0 project, use `-p`. Choose a fresh output directory.
`--no-ledger` skips linking so you can inspect the generated sources
without running a DOS compiler.

```sh
python3 de.py corpus/BOMBKI/BOMBKI.EXE -p build/bombki-project --no-ledger
python3 de.py corpus/BOMBKI/MONSTRA.TPU -p build/monstra-unit --no-solve
```

### Standalone Rust CLI

Build with Rust 1.85+ and the Python bindings disabled. The executable
uses the same command-line options as `de.py`:

```sh
cargo build --release --no-default-features --bin tpdecomp
build/target/release/tpdecomp --detect corpus/BOMBKI/BOMBKI.EXE
build/target/release/tpdecomp corpus/BOMBKI/BOMBKI.EXE -p build/rust-project
```

Without a compiler, standalone Rust uses the same source recovery as
`--no-ledger`. When stock libraries are missing, it can identify known
TP 7.x code blocks using embedded fingerprints and recover calls from
their interface metadata. A byte-perfect result still requires a link
and comparison.

The standalone port is in progress. The Python CLI can also use an
optional Rust extension for selected operations. To build the extension,
install `maturin` in your virtual environment and run
`maturin develop --release`. Set `TPDECOMP_RUST=0` when running `de.py`
to use the pure Python implementation for comparison.

## Choosing the output

| Input | Options | Result |
| --- | --- | --- |
| EXE or TPU | `-d` | Detect the file kind and compiler version. |
| TP 7.0 EXE | `-p DIR` | Write the main program, units and companions. |
| EXE | `-m` | Print only the main program, without linking. |
| EXE or TPU | `-o FILE` | Write one Pascal file. Implies `-m`. |
| TPU | No output option | Print the unit source. |
| TPU | `-p DIR` | Write source under the unit name and any companions. |
| TPL | `-e -p DIR` | Extract the compiled units into `DIR`. |

For TP 7.0, main-only mode still analyzes the project to resolve names and
interfaces. The resulting file can depend on other units. Use `-p` if you
intend to rebuild it.

Progress and diagnostics go to stderr. Use `-v` for phase timings and
`--help` for all options. For unattended runs, `--no` declines recording
detected stock-unit patches and `--yes` accepts them.

## What can be recovered

- **EXE:** The decompiler reads the MZ image and relocations, identifies
  compiler startup and shutdown code, and analyzes the main program and
  linked units. It can recover procedures before the entry point, unit
  initialization, shared globals and calls across unit boundaries.
- **TPU:** Unit metadata supplies names, visibility, entry points, code,
  constants, variables, dependencies and relocation records. Matching
  sibling TPUs can restore names and debug line positions in EXE projects.
  TP 5.5 stores identifiers in uppercase, so original casing is lost.
- **Pascal:** Supported patterns include typed parameters and function
  results, locals, strings, arrays, records, pointer accesses, assignments,
  conditions, loops, file I/O and runtime calls. Missing names may be
  synthesized. Types and control flow inferred from code can be ambiguous.
- **Fallbacks:** TP 7.0 supports `asm ... end`, assembler procedures and
  `db` data. TP 5.5 uses `inline` byte lists with disassembly comments.
  A project can retain an `.OBJ` or `.TPU` alongside documentary Pascal.
  Check which files actually participate in the link.

For an oversized TP 7.0 main prefix, the standalone project can include
`TPDPFX.OBJ`. The native linker places its bytes before the executable
entry point and updates relocations. Single-file output lists those bytes
in Pascal source.

## Compiler verification

The repository provides `tools/extract_bpo70.sh`, `tools/extract_bpo701.sh`
and `tools/fetch_tp55.sh` to set up the compilers. To use existing compiler
directories, set `TP70_DIR`, `TP701_DIR` or `TP55_DIR`.

The compilers run in a DOS emulator. The first one found is used:

1. emu2: run `tools/fetch_emu2.sh` to build it into `tools/emu2`, put it on
   the PATH or set `EMU2_DIR`. It starts fastest.
2. DOSBox-X (`xvfb-run` for headless use).
3. DOSEMU2.

Set `TPDECOMP_EMU` to `emu2`, `dosbox` or `dosemu` to select one.

For a TP 7.0 project, omit `--no-ledger` to request a link when the
toolchain and emulator are available. Read the results at three levels:

1. **Source:** The table counts nonblank lines after removing comments.
   `asm` blocks count as assembly, including their delimiters and `db`
   lines. Other lines count as Pascal. `[PAS+OBJ]` flags object-backed
   units. Their source only declares the object, so a linked one counts
   0 Pascal and 0 assembly lines (0.0%), and a documentation-only one,
   which is never linked, shows dashes. The percentage measures source
   lines, not recovered machine code.
2. **Ledger:** Compare original and linked segment sizes, linked paragraphs,
   relocation counts and differing bytes after masking relocations. A dash
   indicates an unavailable measurement. Zero measured differences alone
   do not establish whole-file identity.
3. **Whole file:** An exact rebuild prints `Decompiled byte-perfect.` and
   writes the original and rebuilt SHA-256 digests to `byte-perfect.txt`
   in the output directory.

For eligible TP 7.0 TPU inputs, both CLIs automatically try the checksum
solver when TPC 7.0 and an emulator are available (Python also requires
DOSBox-X). Use `--no-solve` for plain
reconstruction. Check the reported verdict: a unit may compile successfully
and still differ from the input.

### Standalone port status

At `04a42cd`, Python and standalone Rust each rebuilt all five corpus EXEs
byte-for-byte. The CLIs matched exactly on 44 of 59 comparisons across six
modes. The published project files differed for all five EXEs. Strict
code parity remains open, including recovery of live Pascal in units that
fall back to objects. See the [port status and comparison results][parity].

[parity]: docs/rust-porting-todo.md#standalone-production-parity

## Configuration

`tpdecomp.ini` controls output policies. Use `--config PATH` to select
another INI file for one run. Omitted settings use built-in defaults.
The parser rejects unknown sections, keys, compiler versions and invalid
values.

```ini
[output]
comments = yes
system_names = yes
scalar_bytes = yes
conservative_bytes = no
unused_byte_type = shortint
drop_padding = yes
elide_begin_end = same-line
solve_checksums = no

[compiler]
toolchains = 7.01, 7.0
```

- `comments` and `system_names` control notes and System routine names.
- `scalar_bytes`, `conservative_bytes` and `unused_byte_type` control how
  byte runs and unused cells are declared.
- `drop_padding` omits alignment fillers that TPC can regenerate in
  fully Pascal source.
- `elide_begin_end` controls single-statement blocks: `none`, `next-line`
  or `same-line`.
- `solve_checksums` is the library default. The CLI applies the TPU policy
  above.
- `toolchains` lists the compilers to try for project links, in order.

## Tests

Install `pytest` and `pytest-xdist` for the Python tests. The default run
excludes the heavy tier. Run emulator tests serially.

```sh
pytest -v
pytest -v -m "extra and not dosbox" -n 4 --dist loadgroup
pytest -v -m "extra and dosbox"
```

Run the standalone tests with Python bindings disabled. The second command
runs the opt-in checks, including compiler and stock-library tests.

```sh
cargo test --release --no-default-features --tests
cargo test --release --no-default-features --tests -- --ignored --test-threads=1
```

For a direct comparison, run `python3 tests/native_corpus/live_cli.py`
with the compiler toolchains and emulator installed. The driver builds
the standalone release with Cargo in offline mode, so fetch dependencies
first. It saves results under `build/tmp/cli-parity-*/`, counts exact
matches, and exits nonzero if Rust output is worse than Python's or cannot
be classified.

To compare the small generated programs in `corpus/synthetic`, run
`python3 tests/native_corpus/synthetic.py`. It needs no compiler. Add
`--link` to rebuild each Rust project with TPC and compare the EXE.

See the [test census](docs/rust-test-census.tsv) for individual mappings
and the [analysis log](docs/analysis-log.md) for compiler experiments.
