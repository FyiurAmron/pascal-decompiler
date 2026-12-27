# Synthetic programs

Small Turbo Pascal programs written to compare the Python and Rust
decompilers. Unlike the other corpus files, their sources are known.

- `small/`: 79 programs with one feature each, built with TPC 7.0 and
  default options.
- `large/`: 8 programs that combine features.
- `units/`: 2 units, used by `A7` and `A8`.
- `probes/`: 295 programs from former compiler probes, in one directory per
  compiler version. `P001/` holds the units of `P001.PAS`. `INDEX.tsv` names
  the probe script of each program and why it is here: `defect` if it did not
  link exactly when it was added, `coverage` if it reaches decompiler code
  that no other synthetic program reaches.

`large/` and `units/` have one directory per build. Its name is the
compiler version and an option letter: `d` for defaults, `g` for `{$G+}`,
`s` for `{$S-}`, `r` for `{$R+,Q+}`. The directives go before a program
heading and after a unit heading.

`tests/native_synthetic.rs` and `tests/test_synthetic.py` use these files.
