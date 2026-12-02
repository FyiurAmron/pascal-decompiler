# tpdecomp — minimal Turbo Pascal EXE/TPU → PAS (asm) reconstructor

```
python3 de.py --detect FOO.EXE        # kind + Turbo Pascal version (5.5 / 7.0)
python3 de.py FOO.EXE -p PROJ         # multi-file project bundle in PROJ/
python3 de.py FOO.EXE -m -o FOO.PAS   # main program only, single file
python3 de.py FOO.TPU -o FOO.PAS      # reconstructed unit (-o implies -m; bare TPU writes to stdout)
python3 de.py LIB.TPL -e -p UNITS  # split a TPL library into unit TPUs under UNITS/
```
Progress goes to stderr (stdout stays clean PAS): a `tpdecomp: <input>`
banner line leads (brand tinted, filename white), then one dot
per phase plus a summary with elapsed time; `-v` prints each
phase with its timing instead of dots. On a live terminal each
dot cycles hue (30 degrees per dot) and verbose lines paint
gray time, cyan step, yellow numbers; pipes, `NO_COLOR`, and
dumb terminals stay plain. In bundle mode (the default) the bundle is
linked first when a toolchain and DOSBox-X are available
(skipped otherwise, `--no-ledger` forces the skip), and one
combined table follows: per file, pascal/asm/%pas columns
plus the link ledger (original segment size, linked size
and paragraph, reloc-masked differing bytes, relocation
counts either side). A link that reproduces the input file
byte for byte prints `Decompiled byte-perfect.` below the
table and writes both SHA-256 digests to `byte-perfect.txt`
in the project directory.

For a TP 7 main prefix that exceeds a single statement part, the Rust
project output can include `TPDPFX.OBJ`. The native bundle linker places
its bytes before the executable entry point and updates the relocations.
Single-file output lists the bytes in Pascal source instead.

## Configuration
Decompiling is an inverted many-to-one problem - many equivalent
sources compile to the same bytes - so the output decisions are
policies, and they live in `tpdecomp.ini` next to the package
instead of the command line. `--config PATH` reads another file
for one run; keys left out there keep the built-in defaults, so a
checkout without the file behaves identically.

```ini
[output]
comments = yes               # `{ ... }` notes (they never carry bytes)
system_names = yes           # name System calls from the bundled symbols
scalar_bytes = yes           # small byte runs as per-cell scalars
conservative_bytes = no      # all-Byte cells instead of the evidence kinds
unused_byte_type = shortint  # ShortInt default; byte selects Byte
drop_padding = yes           # drop exact alignment fillers in pure-PAS output
elide_begin_end = same-line  # none | next-line | same-line
solve_checksums = no         # byte-identical TPU rebuilds via solver

[compiler]
toolchains = 7.01, 7.0       # what the bundle ledger links with, best first
```
Unknown sections or keys, non-boolean flags, and unknown toolchains
are errors naming the file.

## What it does
* **EXE**: MZ + relocations -> main code segment -> Capstone (16-bit) -> drop compiler glue
  (System init call and one linked-unit startup call per init-bearing uses-unit,
  `push bp/mov bp,sp`, 7.0's stack-check pair, `[mov sp,bp] pop bp` or its {$G+} `leave`
  spelling, `xor ax,ax / call Halt`) -> remaining code in `begin ... end.`.
  Pre-entry bytes are emitted at the start of the main block: TP 7.0 uses compilable `db`
  directives for data and BASM instructions (with `@Lxxxx` labels for in-range branches) for
  regions classified as code, while TP 5.5 uses `inline` byte lists. Likely Pascal
  short-string tables use length-prefixed records; printable ASCII (0x20-0x7E) is quoted,
  controls (1-31) and high bytes (≥0x80) are separate numeric `XXh` items. Records
  overlapping relocations are discarded. Unclassified bytes stay hexadecimal.
* **TPU**: decoded with the record layouts from INTRFC (HEAD/BLOCKS/RELOC/NAMETYPE.PAS):
  header, entry points, code/const/var blocks, relocation records, unit list and the symbol
  hash tables. Recovered: unit name, routine names (and interface vs implementation-only),
  the unit init section, argument *counts*, global variable / typed-constant names and sizes,
  calls between routines of the unit (`push cs; call` and near calls -> `call Name` / `Name;`).
* **Dialects**: 7.0 -> `asm ... end` (`assembler;` routines when the symbol table says so).
  5.5 has no assembler, so code is emitted as `inline($xx/$yy/...)` with the disassembly in
  comments; calls between routines become ordinary statements.
* Near branches inside a block become `@Lxxxx` labels. Far calls into other units (System
  runtime) are kept as comments naming the target unit and entry offset.

## Verified against real compilers (TPC 5.5 and 7.0 under DOSBox-X)
| | 7.0 | 5.5 |
|---|---|---|
| EXE detect | `Portions Copyright ... 1983,92` | heuristic: `Runtime error ` text, no Borland copyright |
| TPU magic | `TPUQ` (BP7 family) | `TPU6` |
| main glue | init (+ per-unit inits), frame, `xor/call StackCheck` (unless `{$S-}`), `pop bp` or `leave` ({$G+}) | init, frame, no check, `mov sp,bp / pop bp` |
| entry record | 8 bytes | 4 bytes |
| identifiers in symbol table | as written | UPPER-CASED (case is unrecoverable) |
| implementation-only routines | near (`ret`) | near (`ret`) |

Round-trip tests: TPU -> PAS -> TPU' gives identical names, entry table, code bytes,
relocation records and typed-constant bytes; EXE -> PAS -> EXE' gives identical main-block code.

## Decompilation metric
Every successful run reports, per emitted PAS unit, `(pascal lines, asm lines)`:
comments never count, anywhere - each line is stripped of `{ }` and `(* *)`
(string-aware, so `'{'` stays code) and a line left blank is ignored. Asm
lines run from an `asm` opener through its closing `end;` (inline
`asm ... end;` counts once); every other remaining line counts as
decompiled. `db` needs no rule of its own: it only occurs inside `asm`
blocks, so it counts as asm there like any other instruction. The goal is
asm == 0 with byte-accuracy held; data recognition is tracked separately
by string record counts, so data tables never pollute the code-conversion
number. Units backed by a linked binary object carry a `[PAS+OBJ]`
marker next to their numbers; documentation-only stubs name the standard
library they stand for (`[PAS+OBJ == Crt equiv]`).

## Not done
* Parameter names/types, result types, locals (argument *count* is detected and flagged),
  real types for variables/constants (shown as `array of byte`), record/object/type sections.
* Real Pascal statements beyond calls between routines; calls into other units are comments.
* Fixups for const blocks, TP 6.0 (`TPU9`), TPP/TPW, overlays, `{$D+}` line-number maps.

## Tests
* `tests/test_common.py` — no emulator; engine checks over checked-in compiler
  outputs in `tests/fixtures/` plus binary-agnostic mechanics.
* `tests/test_otchlan.py`, `tests/test_digiwarr.py` — no-emulator per-binary
  development pins; `tests/test_bombki.py` is the trivial contract only
  (pure Pascal, zero gotos; byte-perfection is proved in the slow suite).
* `tests/test_dosbox_common.py` — compiles `tests/samples.py` with each installed
  compiler: glue structure, source→binary equivalence, stability, and
  EXE→PAS→EXE′ / TPU→PAS→TPU′ round trips (identical code bytes, PAS is a fixed
  point); `tests/test_dosbox_otchlan.py` holds the link tests and
  `tests/test_dosbox_bombki.py` the byte-perfection proof.
* `tools/extract_bpo70.sh`, `tools/extract_bpo701.sh` (from the vendored
  `tools/bpo70.all`, `tools/bpo701.all` floppy archives) and `tools/fetch_tp55.sh`
  install the compilers; `tools/make_fixtures.py`
  regenerates fixtures. Env: `TP70_DIR`, `TP701_DIR`, `TP55_DIR`. Needs `dosbox-x` (+ `xvfb-run` headless), or `dosemu` as fallback (JIT, no KVM); `TPDECOMP_EMU=dosemu|dosbox` forces one.
* `cargo test --no-default-features --tests` runs the Rust-only checks.
  `tests/native_inputs.rs` uses synthetic inputs and compiler fixtures.
  Corpus pins live in the dedicated `tests/native_<program>.rs` and
  `tests/native_dosbox_<program>.rs` suites. Run the opt-in compiler and
  stock-library checks serially with
  `cargo test --no-default-features --tests -- --ignored --test-threads=1`.
