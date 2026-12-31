# Contributing rules

## Implementation

The decompiler is written in Rust (`tpdecomp/src/`). Implement features,
fixes and regression tests there and in the Rust test suite. Judge
correctness against the input and compiler evidence. Python is only for
probes, test drivers and analysis. The original Python decompiler ended
with the tag `last-python`.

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
applications. Shipped code (`tpdecomp/`) names only
compiler concepts (units, segments, helpers, offsets as
structural roles); specific applications, binaries, and their
concrete offsets, paragraphs, or segments belong in `tests/`
and `build/tmp/` probes. Branching stays on structural properties, so
every application takes the same code paths.

## Expected output

A corpus program is complete when its sources rebuild byte-for-byte with
zero unknown assembly instructions. Provable and likely machine code are
accepted. Application code retained in an OBJ or TPU is still unmeasured.
Mark complete programs in `tests/data/complete.json`.
Only these values are checked:

- the digest of the rebuilt executable, which has to match,
- zero unknown instructions and the numbers of gotos and assembly lines,
  which may only shrink,
- the digest of the sources, whose change is reported but does not fail.

Do not pin the text of a complete program. Pins of declarations and
statements are for programs with work left. They belong in the other files
of `tests/data/`, and go away once the program is complete.

New tests start in `tests/dev/` and move to `tests/` when their feature is
finished.

## Probes

A probe is a throwaway script that compiles small Pascal programs to
test one hypothesis about the compiler. Write it under `build/tmp/`;
probe scripts are not committed.

Keep what a probe shows as a program in `corpus/synthetic/probes/`,
where every sweep checks it, if that program

- does not reconstruct or link exactly yet, or
- reaches decompiler code that no other synthetic program reaches.

Store the source beside the EXE, as its README describes, and use the
smallest program that shows the point. State the compiler fact itself
in the code comment, test or log entry that relies on it. A program
that meets neither condition is not kept.

Older entries of `docs/` and code comments name scripts in
`probes/py/`. That archive ended with commit 2518cb6:
`git show 2518cb6:probes/py/<name>.py`. A few names were never
committed. `corpus/synthetic/probes/INDEX.tsv` lists the scripts that
the first programs came from.

## Text

Files always end with a newline.
Enforced locally by `.githooks/pre-commit`
(`git config core.hooksPath .githooks`).
