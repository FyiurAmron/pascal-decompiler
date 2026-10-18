# Contributing rules

## Docs

- `analysis-log.md` records findings.
- `implemented-features.md` lists implemented features.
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

## Text

Files always end with a newline.
Enforced locally by `.githooks/pre-commit`
(`git config core.hooksPath .githooks`).
