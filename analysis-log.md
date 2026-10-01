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

- BOMBKI's TP 7.0 startup has two relocated far calls before the main frame. After the usual
  `push bp; mov bp,sp` and `xor ax,ax; lcall System`, it emits `lcall System; call near; lcall`
  into the unit whose initializer ran before the frame. Those three calls are startup glue as
  well, not user code. OTCHLAN uses the standard init/frame/stack-check shape. The startup
  matcher now handles both patterns; BOMBKI's retained body begins at offset `B0F0h`.
