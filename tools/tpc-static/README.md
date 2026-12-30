# Static TPC runner

Build one Linux x86-64 executable per local DOS Turbo Pascal compiler image
(5.0, 5.5, 7.0 or 7.01). The Rust generator uses Capstone and shares code with
`tools/tpc-aot`. That hybrid runner executes inside emu2 and can fall back to
its CPU interpreter. Here the executable links only the generated C and the
native runtime with the host C library. It has no runtime decoder, interpreter
or JIT. tpdecomp prefers a runner installed beside its `TPC.EXE`.

## Build and run

Use Bash, GNU coreutils, Rust 1.85+ with Cargo, and a GNU C11 compiler with
enforced `musttail` support. `build.sh` tries Clang first and uses GCC if
Clang is absent. Set `CC=gcc` to select GCC 15+ explicitly. The build probes
tail-call support because ordinary calls could exhaust the host stack.

`build.sh VERSION` (5.0, 5.5, 7.0 or 7.01) builds the runner under
`build/tmp/tpc-static` and installs it with its `tpc.sha256` beside the
`TPC.EXE` in `tools/tp50`, `tools/tp55`, `tools/tp70` or `tools/tp701`, or
in `TP50_DIR`, `TP55_DIR`, `TP70_DIR` or `TP701_DIR`. For a separate output,
from the repository root, supply your own `TPC.EXE` and matching `TURBO.TPL`.
Fetch dependencies once if needed; the build itself uses locked, offline
Cargo. This form is `build.sh TPC.EXE OUTPUT` and installs nothing:

```sh
tool=tools/tpc-static
exe=tools/tp70/TPC.EXE
out="$PWD/build/tmp/tpc-static/70/tpc"
cargo fetch --locked --manifest-path "$tool/Cargo.toml"
"$tool/build.sh" "$exe" "$out"

work=$(mktemp -d build/tmp/tpc-work.XXXXXXXX)
printf 'program Hello;\r\nbegin WriteLn(42) end.\r\n' > "$work/HELLO.PAS"
(cd "$work" && "$out" HELLO.PAS)
```

For another version use its image, for example `tools/tp50/TPC.EXE`, and
a separate output path. Pass TPC switches and DOS filenames directly, for
example `"$out" /M /GD APP.PAS`. Drive `C:` is the working directory.
Drive `D:` defaults to the original compiler directory; set `TPC_DIR` to
an absolute directory containing the matching library to override it.

`OUTPUT` must be under `build/tmp/`. The build replaces `OUTPUT.gen` with
the generated blocks, relocated image and `manifest.tsv`. Keep the runner
and generated files local and untracked: they contain compiler bytes and
the original directory path. Rebuild after changing the compiler image.

Cargo uses its dev profile for the generator. The native runner defaults to
`-O0` and ignores `CFLAGS`. Set `TPC_STATIC_OPT` to one of `-O0`, `-O1`,
`-O2`, `-O3`, `-Og`, `-Os` or `-Oz` for the runtime and generated C:

```sh
CC=gcc TPC_STATIC_OPT=-O2 "$tool/build.sh" "$exe" "$out-O2"
```

All levels compile chunks serially under a 1 GiB virtual memory limit or
the existing lower limit. In `src/emit.rs`, `MAX_BLOCKS` and `MAX_INSNS`
bound each chunk at 512 blocks or 2,048 guest instructions, whichever comes
first.

## Translation boundaries

Discovery starts at the MZ entry point and follows direct transfers and call
continuations. It infers additional destinations from TPC-specific patterns
such as keyed option tables and paired builtin handlers. No execution traces
seed the graph. The generator relocates the image for segment `1010h` and
emits direct tail calls between blocks. Indirect transfers and returns use
the computed `CS:IP` to select among all compiled block starts. Inference
can miss destinations. Verification rejects unsupported instructions in the
discovered graph. An unknown destination at runtime traps with register
diagnostics and exit status 125.

Service seams are identified at decoded instructions. `src/seam.rs` walks
predecessors to identify enclosing call targets and possible `AH` values.
It replaces the interrupt instruction with `dos_interrupt(vector)` using
live registers, preserving guest setup, retries and result checks. A change
to `CS:IP` dispatches to the handler. For `mov ax,[006Ch]` with `DS` proven
to be `0040h`, the runtime refreshes BIOS ticks before the read.

## Checks

Use the variables above. The sanitizer run needs ASan and UBSan. The Python
checks use Python 3 and the audit needs GNU `readelf` and `objdump`. Only
the differential check needs stock emu2 in `tools/emu2` or `EMU2_DIR`.

```sh
CARGO_TARGET_DIR="$PWD/build/tmp/tpc-static/target" \
    cargo test --offline --locked --manifest-path "$tool/Cargo.toml" -- --include-ignored
"$tool/tests/runtime.sh"
SANITIZE=1 "$tool/tests/runtime.sh"
python3 "$tool/tests/audit.py" "$exe" "$out" "$out.gen"
python3 "$tool/tests/mutation.py" "$exe" "$out" "$out.gen"
python3 "$tool/tests/check.py" "$exe" "$out" "$out.gen"
```

`audit.py` checks the relocated image, generated graph, linked transfers
and dispatch controls. Its closure check covers reported sites only. It also
recompiles the C and requires a byte-identical link, allowing for inlined
successors in optimized builds. Use the same `CC` and `TPC_STATIC_OPT` as
the original build. For the optimized example above:

```sh
CC=gcc TPC_STATIC_OPT=-O2 python3 "$tool/tests/audit.py" \
    "$exe" "$out-O2" "$out-O2.gen"
```

`mutation.py` needs Python Capstone 5. It compares an independent walk of
known compiler images with the manifest, checking instruction starts and
required edges. It reports additional candidates separately. Its explicit
CS write check misses unresolved aliases and DOS writes. The ignored Rust
test enabled above requires all four installed images under `tools/` or
in `TP50_DIR`, `TP55_DIR`, `TP70_DIR` and `TP701_DIR`. Omit `-- --include-ignored`
to skip that test.

`check.py` compares exit status, compiler logs and output bytes against
stock emu2. Use `--case program --repeat 1` for a single Hello comparison
or `python3 "$tool/tests/check.py" --control "$exe"` to compare stock runs.
