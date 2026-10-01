# 2026-10-02

- TP executables store Pascal short strings as a one-byte length followed by the string bytes.
  BOMBKI's pre-entry area begins with a contiguous table in this format; OTCHLAN also contains
  string tables mixed with code and other data. The pre-entry listing now renders strong chains
  (and long/leading standalone candidates) as `db length, 'text'`; a complete two-byte `Hi`
  short string is also recognized. Apostrophes are doubled and non-ASCII codepage bytes remain
  numeric. The current heuristic finds 636 records in BOMBKI and 622 in OTCHLAN. Other bytes
  remain hexadecimal because they may be instructions, numeric tables, pointers, or
  non-Pascal/zero-terminated strings. Tests cover both executables, escaped literals, extended
  bytes, comment delimiters, and TP 7.0 BASM literal syntax.
