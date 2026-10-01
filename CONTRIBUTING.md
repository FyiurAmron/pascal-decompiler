# Contributing rules

## Docs

- `analysis-log.md` records findings.
- `implemented-features.md` lists implemented features.
- `TODO.md` is the maintained active work queue; keep it current as work lands.

## Commits

One line, Conventional Commit prefix (`docs: feat: fix: refactor: ci:` etc.), no bodies.
History rewrites on `main` need to be agreed first.

## Text

Files always end with a newline.
Enforced locally by `.githooks/pre-commit`
(`git config core.hooksPath .githooks`).
