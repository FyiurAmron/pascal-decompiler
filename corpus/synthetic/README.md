# Synthetic programs

Small Turbo Pascal programs that test the decompiler. Unlike the other corpus files, their sources are known.

- `small/`: 79 programs with one feature each, built with TPC 7.0 and
  default options.
- `large/`: 8 programs that combine features.
- `units/`: 2 units, used by `A7` and `A8`.
- `probes/`: 324 programs from compiler probes, in one directory per
  compiler version. `P001/` holds the units of `P001.PAS`. `INDEX.tsv` names
  the probe script of each program and why it is here: `defect` if it did not
  link exactly when it was added, `coverage` if it reaches decompiler code
  that no other synthetic program reaches. `P296` to `P321` are Turbo
  Pascal 5.5 programs, one code shape each, named in the comment of each
  source. `5.0/` repeats those whose own code differs under TPC 5.0. Most
  keep their statements in a procedure `Run`, because the first 5.x pipeline
  only lifted a main body of plain calls. `P296`, `P301` and `P304` have statements
  in main. `tests/native_corpus/synthetic.py --tp5` checks these programs.

`large/` and `units/` have one directory per build. Its name is the
compiler version and an option letter: `d` for defaults, `g` for `{$G+}`,
`s` for `{$S-}`, `r` for `{$R+,Q+}`. The directives go before a program
heading and after a unit heading.

`tests/dev/synthetic.rs` and `tests/native_corpus/synthetic.py` use these files.
Each program is either complete in `tests/data/complete.json` or open in
`tests/native_corpus/synthetic_link.json` (7.x) or `synthetic_tp5.json` (5.x).
