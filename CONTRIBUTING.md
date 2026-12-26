# Contributing rules

## Implementation

Standalone Rust (`tpdecomp/src/`, `--no-default-features`) is the only
decompiler under active development. Implement features, fixes and
regression tests there and in the native Rust test suite.

The Python decompiler and its extension bindings are legacy references.
Leave them unchanged unless explicitly requested. Use comparisons to
investigate possible regressions. Preserve stronger Rust recovery and
judge correctness against the input and compiler evidence. Python remains
available for probes, test drivers and analysis.

## Docs

- `docs/analysis-log.md` records findings.
- `docs/analysis-errors.md` collects retracted log statements.
- `docs/implemented-features.md` lists implemented features.
- `docs/visions/` holds the construct and routine visions (the
  hypothesis first, the probe evidence behind it).
- `TODO.md` is the maintained active work queue; keep it current as work lands.

## Branch workflow

- **Work happens on `dev`.** `dev` is never deleted; it is the sole
  integration branch. `main` is a protected mirror that fast-forwards
  to `dev` only on explicit human confirmation.
- Squashes and amends on `dev` are allowed (unpushed: always; pushed:
  with `--force-with-lease` when the human says so).
- Squashes and amends on `main` **only if the human explicitly says so**.

## Commits

One line, Conventional Commit prefix (`docs: feat: fix: refactor: ci:` etc.), no bodies.
History rewrites on `main` need to be agreed first.

## Configuration

Decompiling is an inverted many-to-one problem: many equivalent sources
compile to the same bytes, so each such choice is a policy, not a
correctness matter. Output decisions live in `tpdecomp.ini` (the file
documents every key, the README documents the shape), never as new
command-line options: the CLI carries only what selects a run's mode
and targets, and `--config PATH` swaps the settings file. A new
decision gets a key with its built-in default in code, the default
spelled out in the shipped file, and one README line.

## Generality

This is a general-use Turbo Pascal decompiler for arbitrary
applications. Shipped code (`tpdecomp/`, `de.py`) names only
compiler concepts (units, segments, helpers, offsets as
structural roles); specific applications, binaries, and their
concrete offsets, paragraphs, or segments belong in `tests/`
and `build/tmp/` probes, which cite the probe behind each
shape or rule. Branching stays on structural properties, so
every application takes the same code paths.

## Probes

Compiler probes with synthetic inputs live in `probes/py/` and are
committed: the persistent archive of what was tested against the
real compilers, cited by `docs/analysis-log.md`,
`docs/implemented-features.md`, and the source docstrings. New
probes are written there, never under `build/`, and land in the
same commit as the feature or finding that cites them. A probe
that needs a specific test binary, or a render or rebuild of one,
is application-specific analysis and belongs in `tests/` or
`build/tmp/`, not in the committed archive.
- One script per probe battery; the docstring states the
  hypothesis, the case names, and the two toolchains when both
  matter. Batteries that needed their own working files keep a
  subdirectory (`probes/py/carve/`, `probes/py/q1probe/`, ...).
- Cite from shipped code and docs as `probes/py/<name>.py`; a
  probe must stay runnable from the repository root (`python3
  probes/py/<name>.py`), bootstrapping paths from
  `Path(__file__).resolve().parents[2]` (one more `parents` step
  per subdirectory) or the working directory, never absolute
  paths.
- Sweeps run in bounded batches through `probes/run_py_probes.py`
  (see its docstring). Runtime output (compiled EXEs, logs,
  renders, survey dumps) goes under `build/tmp/`, not into
  `probes/py/`.

## Text

Files always end with a newline.
Enforced locally by `.githooks/pre-commit`
(`git config core.hooksPath .githooks`).
