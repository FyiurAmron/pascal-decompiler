# Implemented features

## EXE pre-entry data listing

- The pre-entry byte listing recognizes likely Pascal short-string tables and emits them as
  compiled `db` directives in TP 7.0, with a length byte and quoted printable-ASCII spans.
  TP 5.5 uses equivalent `inline` byte lists. Apostrophes are escaped; high bytes (≥0x80) and
  control bytes (1-31) are emitted as separate numeric `XXh` items in the same `db` line.
  Candidates overlapping relocation fixups are discarded. The likely-string records themselves
  are the string classification; remaining gap regions are heuristically annotated as
  relocation fixups, code, or unclassified - gaps the record detector rejected are never labeled
  as string tables, and region comments carry only the kind (the output header already states
  the bytes are pre-entry data). The code kind locates procedure spans (prologue to matching
  epilogue with a fully decodable sweep between them) over the whole pre-entry area and marks
  gaps majority-covered by a span as code, so fragments interrupted by string records are
  still covered by their enclosing procedure. This is a readability heuristic, not an
  assertion that every candidate is a string. Directives are wrapped to stay within a
  100-character source line.

## EXE startup glue

- TP 7.0 startup matching handles the extended linked-unit startup sequence present in BOMBKI,
  in addition to the standard init, frame, and stack-check patterns.
