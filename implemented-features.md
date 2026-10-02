# Implemented features

## EXE pre-entry data listing

- The pre-entry byte listing recognizes likely Pascal short-string tables and emits them as
  compiled `db` directives in TP 7.0, with a length byte and quoted printable-ASCII spans.
  TP 5.5 uses equivalent `inline` byte lists. Apostrophes are escaped; high bytes (≥0x80) and
  control bytes (1-31) are emitted as separate numeric `XXh` items in the same `db` line.
  Candidates overlapping relocation fixups are discarded. Intervening regions are heuristically
  classified (relocation fixups, code, Pascal short-string table, zero-terminated strings, raw
  data) and annotated in comments. This is a readability heuristic, not an assertion that every
  candidate is a string. Directives are wrapped to stay within a 100-character source line.

## EXE startup glue

- TP 7.0 startup matching handles the extended linked-unit startup sequence present in BOMBKI,
  in addition to the standard init, frame, and stack-check patterns.
