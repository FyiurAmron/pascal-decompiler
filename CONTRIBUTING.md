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

## Text

Files always end with a newline.
Enforced locally by `.githooks/pre-commit`
(`git config core.hooksPath .githooks`).
