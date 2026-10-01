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

- BOMBKI's TP 7.0 startup has two relocated far calls before the main frame. After the usual
  `push bp; mov bp,sp` and `xor ax,ax; lcall System`, it emits `lcall System; call near; lcall`
  into the unit whose initializer ran before the frame. Those three calls are startup glue as
  well, not user code. OTCHLAN uses the standard init/frame/stack-check shape. The startup
  matcher now handles both patterns; BOMBKI's retained body begins at offset `B0F0h`.
