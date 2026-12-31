# tpdecomp - Turbo Pascal 5.0, 5.5 and 7.0 decompiler

`tpdecomp` reconstructs Pascal source from DOS executables (`.EXE`) and
compiled units (`.TPU`). It can also extract units from `.TPL` libraries.
It can write a multi-file project for an executable, rebuild it with the
original compiler family and compare the result with the input.

The goal is readable Pascal that reproduces the original bytes. Where the
decompiler cannot safely recover a statement, it can retain assembly, raw
bytes or an object file. Even a byte-perfect rebuild can contain all three.

## Quick start

On Ubuntu, run `tools/setup_ubuntu.sh` as a regular user with sudo access.
It installs build tools, uses the existing Rust toolchain or installs stable
Rust via rustup, and fetches locked crates into your Cargo cache. Enable the
Ubuntu universe repository for rustup and DOSBox-X. Add `--verify` to set up
emu2, DOSBox-X and the three Turbo Pascal compilers for optional rebuilds.
The script keeps existing compiler files and checks the TP 7.x hashes.
After setup, add `--frozen` to the build command below to work offline.

Build it from the repository root with Rust 1.85+:

```sh
cargo build --release
build/target/release/tpdecomp --detect corpus/BOMBKI/BOMBKI.EXE
build/target/release/tpdecomp corpus/BOMBKI/BOMBKI.EXE -m -v -o build/BOMBKI.PAS
```

Each `-p` reconstruction includes a single `BUILD.BAT`. Run it from
the project directory in DOS with the matching compiler on `PATH`.
Keep the compiler installation separate from the generated files.
For Turbo Pascal, pass an optional unit path, for example
`BUILD /UD:\TP\UNITS` for a project that uses Graph. The batch uses
make mode for programs and compiles standalone TPU sources directly.
Provide any external dependencies of a standalone unit and preserve
its source timestamp when copying it. For the reserved unit name
`System`, the batch compiles a `Systex` copy for checking. A batch
file is also emitted for unverified listings, which can still need edits.

For Borland protected-mode DOS NE executables, `-m` lists the
main program. `-p` also follows calls and
callback addresses into the code segments and runs the linked-unit
lifter on the procedures it finds. A `TPDxxxx.PAS` groups routines by
NE segment; several original units can share one segment. The program
lists startup addresses in call order. The automatic data segment gets
its own file when the variable layout can be recovered.

The NE report separates bytes assigned to routines, main and literal
pools from unassigned ranges. Body counts exclude declarations, main
and System. The byte percentage measures how much of the detected
routine bodies lies outside assembly, excluding compiler frames. The
spans column counts successful conversions, which can include assembly.
A declined body is listed in assembly. `LIFT.TSV` breaks down the
listing by segment and entry address, with body byte and line counts.

### Protected-mode rebuilds

Run `tools/extract_bp.sh` to install BPC 7.0 and 7.01, the matching
`TPP.TPL`, protected units, RTM and DPMI host from the reference disks.
The script checks `tools/bp.sha256`. Install DOSBox-X or DOSEMU2
(`tools/setup_ubuntu.sh --verify` includes DOSBox-X).

Project mode tries `BPC /CP` in the configured 7.x toolchain order.
The compiler requires DPMI, so it runs under DOSBox-X or DOSEMU2.
An exact Pascal project includes `BUILD.BAT` with the compiler version
and command. Put that version's compiler directory on the DOS PATH.
The resident NE module name determines the main source filename.

For packed layouts the decompiler splits each segment into Pascal units.
`TPDxxxx.PAS` starts the segment's unit list; `TxxxYYYY.PAS` starts a
later unit at hexadecimal offset YYYY in segment xxx. `BUILD.BAT`
temporarily installs the recovered System library `PMRTL.LIB` as `TPP.TPL`.
The project needs no original EXE, application OBJ files or prebuilt units.
If the build stops after installing the library,
remove the generated `TPP.TPL` before retrying.

`BPCMAP.TSV` compares compiled blocks with the input before fixups.
This includes assembler procedures that hold indexed CS tables. The
placement plan can select matching parts of an instruction, for example
the opcode of a branch whose displacement changed.
`LinkFragments` in each affected unit supplies unmatched encodings and
literal data as inline assembly. `PMBIND.PAS` places the freshly compiled
code, entry points and linker references within each `.TPP` according to
`PMBIND.TXT`. BPC performs the final link. Edits must preserve the layout
and relocation order. Changes outside the selected ranges have no effect.
Compiled ranges include inline assembly; `LIFT.TSV` measures Pascal lifting.
For customized runtime names, `PMLOADER.PAS` updates the two filename
fields in the DOS stub after linking.

The CLI writes `byte-perfect.txt` only after comparing the entire file.
`--no-ledger` emits listings without running BPC.

TP 5.0 and 5.5 executables use the same options and the same pipeline.
`-p` writes the main program and one `TPDxxxx.PAS` for each of its own
units. The stock units `System`, `Crt` and `Graph` get reference copies
(`_TPDxxxx.PAS` and `.OBJ`) that are never linked. Machine code without a
Pascal form becomes `inline` bytes with the instructions in comments.
`inline` cannot hold a relocated segment word. NOPs replace such an
instruction, and its comment says `NOT encodable in inline()`. The CLI
links the project with the matching compiler and prints the same ledger as
for TP 7.0. `--no-ledger` skips the link.

The two versions are told apart by heuristics in the linked System code
and data. An input without that evidence is reported as 5.5. If TPC 5.0
is missing, a 5.0 input links with 5.5 and the ledger says so. For every
version, the `_TPDxxxx.PAS` rows compare the linked library segments with
the original ones. `differing` lines classify the bytes left in source
units of unchanged size.

For `corpus/BUBBLE.EXE`, run `./de.sh BUBBLE.EXE` from `tests/`.
The generated `build/BUBBLE.EXE/BUBBLE.PAS` and `TPD0449.PAS` compile
together with the stock TP 5.0 compiler and Graph unit. The result equals
the input. The opt-in compiler tests also check an
[independent Pascal control](tests/fixtures/tp55/bubble/README.md) with
TPC 5.0 and 5.5.

For a complete project, use `-p`. Choose a fresh output directory.
`--no-ledger` skips linking so you can inspect the generated sources
without running a DOS compiler.

```sh
build/target/release/tpdecomp corpus/BOMBKI/BOMBKI.EXE -p build/bombki-project --no-ledger
build/target/release/tpdecomp corpus/BOMBKI/MONSTRA.TPU -p build/monstra-unit --no-solve
```

Without a compiler, `tpdecomp` uses the same source recovery as
`--no-ledger`. When stock libraries are missing, it can identify known
TP 7.x code blocks using embedded fingerprints and recover calls from
their interface metadata. A byte-perfect result still requires a link
and comparison.

## Installation

Run `tools/install.sh` to install under `~/.local`, or pass `--prefix`
with an absolute directory. For a system installation, run
`tools/install.sh --prefix /usr/local --system` as a regular user. Only
the two file installation commands use sudo. Put `PREFIX/bin` on PATH.

Rerun the same command to upgrade. It replaces `bin/tpdecomp` and
`share/tpdecomp/tpdecomp.ini` under the prefix. Keep custom settings
separately and pass `--config`. Remove those two installed files to
uninstall. Work files, caches and patches live under
`$XDG_STATE_HOME/tpdecomp` (default `~/.local/state/tpdecomp`).

The installed CLI runs independently of the checkout. To use verification
tools from `tools/setup_ubuntu.sh --verify`, set these from the checkout:

```sh
export TP50_DIR="$PWD/tools/tp50" TP55_DIR="$PWD/tools/tp55"
export TP70_DIR="$PWD/tools/tp70" TP701_DIR="$PWD/tools/tp701" EMU2_DIR="$PWD/tools/emu2"
```

## Choosing the output

| Input | Options | Result |
| --- | --- | --- |
| EXE or TPU | `-d` | Detect the file kind and compiler version. |
| EXE | `-p DIR` | Write the main program, units and companions. |
| EXE | `-m` | Print only the main program, without linking. |
| EXE or TPU | `-o FILE` | Write one Pascal file. Implies `-m`. |
| TPU | No output option | Print the unit source. |
| TPU | `-p DIR` | Write source under the unit name and any companions. |
| TPL | `-e -p DIR` | Extract the compiled units into `DIR`. |

Main-only mode for an EXE still analyzes the project to resolve names and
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
  `db` data. TP 5.0 and 5.5 use `inline` byte lists with disassembly comments.
  A project can retain an `.OBJ` or `.TPU` alongside documentary Pascal.
  Check which files actually participate in the link.

For an oversized TP 7.0 main prefix, the project can include
`TPDPFX.OBJ`. The batch compiles a Pascal helper to place its bytes before
the executable entry point and update relocations. When the verified link
requires replacement library units, the project includes its own
`TURBO.TPL`. Single-file output lists the prefix bytes in Pascal source.

## Compiler verification

The repository provides `tools/extract_bpo70.sh`, `tools/extract_bpo701.sh`
and `tools/fetch_tp55.sh` to set up the compilers. To use existing compiler
directories, set `TP70_DIR`, `TP701_DIR`, `TP55_DIR` or `TP50_DIR`.
The TP 5.0 compiler is in `tools/tp50`.

Native Linux builds of the compilers need no emulator. With GCC 15+ or
Clang, build one for each compiler that you have:

```sh
cargo fetch --locked --manifest-path tools/tpc-static/Cargo.toml
for version in 5.0 5.5 7.0 7.01; do tools/tpc-static/build.sh $version; done
```

This puts the runner `tpc` and `tpc.sha256`, the SHA-256 of the translated
`TPC.EXE`, beside that `TPC.EXE`. A runner is only used while the digest
matches, so rebuild it after replacing the compiler. Set
`TPDECOMP_STATIC_DIR` only to use other runners instead: it names a
directory with the same two files in `50`, `55`, `70` and `701`.

The CLI prefers a matching runner and otherwise tries these emulators in
order:

1. emu2: run `tools/fetch_emu2.sh` to build it into `tools/emu2`, put it on
   the PATH or set `EMU2_DIR`. It starts fastest.
2. DOSBox-X (`xvfb-run` for headless use).
3. DOSEMU2.

Set `TPDECOMP_EMU` to `static`, `emu2`, `dosbox` or `dosemu` to force a
backend. Forced static verification requires an image match. A runner
failure is reported without retrying under an emulator.

For an EXE project, omit `--no-ledger` to request a link when the
toolchain and backend are available. Read the results at three levels:

1. **Source:** The table counts nonblank lines after removing comments.
   `asm` blocks count as assembly, including their delimiters and `db`
   lines. Other lines count as Pascal. `[PAS+OBJ]` flags object-backed
   units. Their source only declares the object, so a linked one counts
   0 Pascal and 0 assembly lines (0.0%), and a documentation-only one,
   which is never linked, shows dashes. The percentage measures source
   lines, not recovered machine code. A separate instruction count excludes
   labels and delimiters. `provable` counts rows marked `no known lifting
   exists`, including NOPs, matched saves and restores, `loop` and direct `int 21h`
   instructions. `likely` counts instructions whose context
   suggests a handwritten sequence. Each note explains the evidence.
   `unknown` counts the rest. The ledger shows the Pascal percentage
   in green for pure Pascal, yellow for mixed files with zero unknown
   instructions, and red for files with unknown instructions. Mixed files
   display at most 99.9% so that 100.0% always means pure Pascal.
   A `db` or `inline` data row counts
   once, even when instruction boundaries are unknown. Suppressing inline
   comments also hides their evidence from this count.
2. **Ledger:** Compare original and linked segment sizes, linked paragraphs,
   relocation counts and differing bytes after masking relocations. A dash
   indicates an unavailable measurement. The `Total` row sums the available
   counts in each column and computes `%pas` from the combined source lines.
   Paragraphs are addresses, so the total shows a dash in that column.
   Opposite discrepancies still show red when their sums agree. Zero
   measured differences alone do not establish whole-file identity.
3. **Whole file:** An exact rebuild prints `Decompiled byte-perfect.` and
   writes the original and rebuilt SHA-256 digests to `byte-perfect.txt`
   in the output directory. If only the file differs, for example in how
   relocation entries are written, the CLI reports an identical load image.

For eligible TP 7.0 TPU inputs, the CLI automatically tries the checksum
solver when TPC 7.0 and a backend are available. Use `--no-solve` for plain
reconstruction. Check the reported verdict: a unit may compile successfully
and still differ from the input.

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
word_type = auto
drop_padding = yes
elide_begin_end = same-line
line_width = 100
solve_checksums = no

[compiler]
toolchains = 7.01, 7.0
```

- `comments` and `system_names` control notes and System routine names.
- `scalar_bytes`, `conservative_bytes` and `unused_byte_type` control how
  byte runs and unused cells are declared.
- `word_type` declares a word whose own uses do not show whether it is
  signed. `auto` takes the type that prevails in the code of the program;
  with too few uses to tell, each word keeps the type it was recovered with.
  `integer` and `word` force one. A use that depends on the sign always
  decides for its variable.
- `drop_padding` omits alignment fillers that TPC can regenerate in
  fully Pascal source.
  Other unused locals are declared as whole strings, short strings like the
  one beside them, and `Integer` (or the `word_type`), where these explain the
  size. Only the size speaks for these types, so the locals keep their `Pad`
  names.
- `elide_begin_end` controls single-statement blocks: `none`, `next-line`
  or `same-line`. An `if` alone in an `else` joins it as `else if`,
  except with `none`.
- `line_width` is the column at which the sources of an EXE project wrap
  (default 100). A unit that follows the line table of its TPU keeps its lines.
- `solve_checksums` is the library default. The CLI applies the TPU policy
  above.
- `toolchains` lists the compilers to try for TP 7.x project links, in order.
  TP 5.0 and 5.5 inputs select their own compiler.

## Tests

The second command runs the opt-in checks, including compiler and stock-library tests.

```sh
cargo test --release
cargo test --release --tests -- --ignored --test-threads=1
```

The tests come in two programs and a set of data files:

- `tests/dev/` holds the tests under development. Start every new test here.
  `cargo dev` builds and runs only these, incrementally, in
  `build/target/quick`.
- `tests/` holds the stable tests. Move a file here once its feature is
  finished. Run one file with `cargo test --release native_config::`.
- `tests/data/` holds expected values as JSON, with a schema beside them. The
  tests read these files at run time, so a new value needs no build.

List a new test file in the `main.rs` beside it. `tests/data/complete.json`
lists the complete programs (see [CONTRIBUTING.md](CONTRIBUTING.md)).
An exact source rebuild with zero unknown instructions qualifies, including
programs with provable or likely machine code. After
an intended change of their sources, record the new digests with

```sh
TPDECOMP_RECORD=1 cargo test --release complete_programs
```

With TPC installed, `python3 tests/native_corpus/synthetic.py --link` links
the programs of `corpus/synthetic` and compares them with the original EXEs.
Use `--tp5` for the TP 5.0 and 5.5 programs.

`tests/de.sh NAME` builds the decompiler if needed and writes a project for
`corpus/NAME` to `build/NAME`.

The original Python decompiler was removed after the tag `last-python`.
See the [analysis log](docs/analysis-log.md) for compiler experiments.
