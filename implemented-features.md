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
- Code-classified gaps are emitted as disassembled BASM instructions, not as hex dumps.
  Near branch targets that land on a decoded instruction start inside any code gap become
  shared `@Lxxxx:` labels across gaps. Instructions that cannot be assembled as written
  keep their exact bytes as `db` data with a comment saying why: undecodable bytes,
  segment-reloc operands, and far transfers. The instruction forms themselves are checked
  against TPC 7.0 (accepted/rejected forms are listed in `analysis-log.md`); numeric
  branch targets, which TP's assembler never accepts, still need label emission for
  targets inside emitted records and a separate device for cross-block jumps.

## EXE startup glue

- TP 7.0 startup matching handles the extended linked-unit startup sequence present in BOMBKI,
  in addition to the standard init, frame, and stack-check patterns.
