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
  repeating the prefix on every comment was noise. The code kind locates procedure spans over
  the whole pre-entry area first: a span runs from a prologue (`push bp; mov bp,sp`) to its
  matching epilogue (`[mov sp,bp] pop bp; ret*`), with the linear sweep in between required to
  decode without a single undecodable byte. A gap is code when a majority of its bytes lie
  inside a located span - so fragments split off by an interrupting string record need no
  prologue of their own; the span covers them. Every prologue occurrence traces successfully
  (BOMBKI 19/19, OTCHLAN 39/39 procedures), covering 74/75 and 225/225 gaps respectively;
  an earlier control-flow-ratio proxy was dropped because it classified no gap the spans did
  not already cover. The one uncovered BOMBKI fragment (43 bytes at 870Ch) has no prologue
  overhead and stays unclassified.
