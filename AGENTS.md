# AGENTS.md - AI working notes

`CONTRIBUTING.md` is the project rules - read it in full before starting and
comply. This file is the operational layer for non-human contributors: the
concrete checks and procedures, not a restatement of the rules.

## Language

Always use English for communication. Tolerate input in other languages, but
respond and contribute entirely in English.

In documentation and user-facing text or output, prefer plain ASCII whenever
possible. Never use an em dash; write a regular ASCII hyphen-minus (`-`)
instead, except when reproducing a direct quotation verbatim.

## Task-start sequence

1. Read `README.md` for the project overview and documented build/test commands.
2. Read `CONTRIBUTING.md` in full to learn the project conventions and scope.
3. Establish the working baseline by checking the branch and worktree status,
   then identify the files and behavior relevant to the task.
4. Read `TODO.md` for the active work queue and the latest relevant findings in
   `docs/analysis-log.md`.
5. Refresh your view of any in-scope document changed during the task before
   relying on its updated contents.

## End-of-task verification

- Run the applicable Pascal conformance/compile checks and `git diff --check`;
  report only checks that actually ran.
- On Linux, prefer running the required compiler and checks directly. Do not
  use Docker or Podman when the needed functionality is available locally.
- For actual behavior tests, prefer a host-native executable when available.
  Drive it through an interactive PTY with expect-style synchronization: wait
  for expected output before sending each response. Synchronize on expected
  output.
- For DOSBox-X or DOSEMU2 runtime tests, track each process started by the
  session and bound its runtime. Before yielding or finishing, close every such
  instance and verify it has exited. Never leave an emulator running for the
  user or kill unrelated pre-existing instances; orphaned/repeated instances
  can crash WSL.
- Update `TODO.md` and the dated log as work is completed or priorities change.
- Report `time de.py corpus/BOMBKI/BOMBKI.EXE --only-main -o /tmp/x.pas` smoke-test time
  with every commit that modifies codegen (baseline 2026-10-05:
  BOMBKI 13.0s, OTCHLAN 5.1s). Run test suites with `pytest -v`
  and CLI checks with `de.py --only-main -v` so phase timings are visible.
  Test budget is 5 min: plain `pytest` runs the core gate
  (`extra`-marked heavy tests stay out; core is 731 tests in
  about 2 min); the heavy tier runs with `pytest -m extra`,
  and full verification of everything is `pytest -m ""`.
  Tiering lives in `tests/conftest.py` (sweep-name rule
  plus explicit slow list); new slow suites must tier
  themselves there instead of inflating core. Heavy tier
  runs parallel, emulator tests separately and serial:
  `pytest -m "extra and not dosbox" -n 4 --dist loadgroup`
  (xdist file-group pins keep each bundle/capture built
  once); `pytest -m "extra and dosbox"` runs serially.
- Verify the worktree, then commit and push when the current task is complete.

## Working practices

- Do not frame findings as coverage claims over the reconstructed
  binaries ("either game", "both games", "no such site in either
  game"). Scope every claim to what was actually verified, name
  the artifact, and leave everything else open. This has been
  asked repeatedly; keep it in mind for logs, docs and replies.

- Claims like "proven dead end", "cannot be reproduced by TPC",
  "was created using another toolchain" or "unconvertible" are wrong by
  definition. The possible combination space is endless, so those phrases
  only showcase the agent's failure to apply relevant skills and proper
  understanding. You can't prove a negative: you can prove your probes don't
  match the idiom. You can't prove no probe that would work exist.

- Never set a command timeout above 600 s (600000 ms) without the human's
  explicit approval; ask first.

## Autonomy

Do not stop after completing an intermediate task. Continue autonomously with
the next useful step. Only stop when the entire requested objective is
complete or you genuinely require information that cannot be obtained
independently.

Temporary build and analysis files belong under the project-local
`build/tmp/` directory. Do not use a shared/global `/tmp` location.
Compiler probes live in the committed `probes/py/` directory (see
`CONTRIBUTING.md`); `build/tmp/` only holds their runtime output and
other throwaway files.

## Installing software

- On Windows, prefer portable / temp-only solutions (download-and-extract into
  a temp dir, then run from there) over system installs whenever possible.
- On Windows, always ask the human for approval before installing software on
  the machine (e.g. winget/choco installs).

## Branch workflow

- **Work happens on `dev`.** `dev` is never deleted; it is the sole
  integration branch. `main` is a protected mirror that fast-forwards
  to `dev` only on explicit human confirmation.
- Squashes and amends on `dev` are allowed (unpushed: always; pushed:
  with `--force-with-lease` when the human says so).
- Squashes and amends on `main` **only if the human explicitly says so**.
- Commit coherent subject-sized work as it progresses, including incomplete
  TODO items. Keep these commits local until a significant milestone is done
  (for example, completing and thus removing one TODO item), then push to `dev`.
- Amend a local, unpushed commit if a previous commit was faulty. Do
  not amend merely to accumulate more changes on the same subject; commit
  those changes separately. This standing instruction pre-approves the
  specified amendments; never amend a pushed commit on `main`.
- Before pushing a completed milestone, review the local commits and squash
  very closely related commits so the final history has a reasonable number
  of commits, ideally one per subject. Use the affected-file sets and commit
  messages as a practical guide. These milestone squashes are pre-approved for
  local, unpushed commits on `dev`.
- Reviews happen on GitHub: push `dev` and open the PR against `dev`; `main`
  advances only through reviewed merges (fast-forward from `dev`), never by direct push.

## Committing

- Subject: one line, one idea, <= 60 chars, prefix from the CONTRIBUTING list,
  no body. Author: `FyiurAmron <spamove@gmail.com>`.
- Stage explicit paths only (`git add <files>`), never `git add -A`.
- Pre-commit checks: file is LF-only (no CR bytes), no trailing whitespace,
  `git diff --check` clean.
- Hook: enable `.githooks/pre-commit` with `git config core.hooksPath .githooks`
  - enforces newline at EOF, LF-only, no trailing whitespace

## History rewrites

1. Amendments and milestone squashes allowed under Branch workflow are
   pre-approved for local, unpushed commits. For other history rewrites,
   propose the amend/rebase to the human and wait for approval.
2. Push with `--force-with-lease`.
