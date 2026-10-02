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
  relocation fixups, code, or unclassified (the fallback makes no type claim, since code-like
  byte streams can fail the density test). BOMBKI's pre-entry area shows alternating string
  records and code/unclassified regions; OTCHLAN has string records interleaved with code-like
  and unclassified regions. Relocations are embedded in code rather than forming dense fixup
  tables.
