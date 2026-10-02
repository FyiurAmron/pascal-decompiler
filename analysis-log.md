# 2026-10-02

- TP executables store Pascal short strings as a one-byte length followed by the string bytes.
  BOMBKI's pre-entry area begins with a contiguous table in this format; OTCHLAN also contains
  string tables mixed with code and other data. The pre-entry listing renders strong chains
  (and long/leading standalone candidates) as compiled `db length, 'text'` directives for TP
  7.0 and equivalent `inline` byte lists for TP 5.5; a complete two-byte `Hi` short string is
  also recognized. Apostrophes are doubled; printable ASCII (0x20-0x7E) goes inside quoted
  literals, while controls (1-31) and high bytes (≥0x80) are emitted as separate numeric `XXh`
  items in the same `db` line. NUL is rejected inside a candidate string; other byte values are
  allowed by Pascal short-string boundaries. Candidates overlapping relocation fixups are
  discarded. Lines are wrapped at 100 characters. The current heuristic finds 736 records in
  BOMBKI and 847 in OTCHLAN after relocation filtering. Other bytes remain hexadecimal unless
  they form a plausible length-prefixed sequence. Tests cover both executables, controls, high
  bytes, escaped literals, and compiler acceptance of long DB strings.

- Pre-entry regions are classified into four kinds: likely strings (emitted individually by the
  record detector), relocation fixups, code, and unclassified. Gap regions that the record
  detector rejected are never re-labeled as string tables; they are annotated only as
  relocation fixups, code, or unclassified (the fallback makes no type claim). The top header
  already says the emitted bytes are pre-entry data, so region comments carry only the kind -
  repeating the prefix on every comment was noise. The code kind uses a linear-sweep
  heuristic: >= 32 bytes, 100% instruction decode except within 8 bytes of either edge
  (gaps are delimited by string-record adjacency, so edge bytes can be padding or an orphaned
  prefix byte; real code never fails to decode in its middle), plus either a TP procedure
  prologue (`push bp; mov bp,sp`) or >= 12% control-flow instructions. The prologue alone only
  covers ~20-30% of code gaps (most start mid-procedure), hence the OR. Calibrated on known
  unit code vs detected string payloads: BOMBKI 53/75 and OTCHLAN 144/225 gaps classified as
  code; the rest are below 32 bytes or lack evidence (e.g. `out`/`in`/`rcl` sequences that are
  data decoding as instructions). Relocations are embedded in code rather than forming dense
  fixup tables.
