# Vision: byte-to-word widening spells `W := B`

Status: LANDED in the unit chain (byte sources convert;
Length arm parked on declaration inference, see below).

## The claim (structure, not text)

- `mov al, S; xor ah, ah; mov W, ax` spells `W := B`
  when S names a Byte cell and W a word/integer cell
  (ARTOPL probe; globals, frame locals and value params
  all take this shape).
- ShortInt takes cbw, not xor (measured); Char and
  Boolean mismatch `W :=` outright (Error 26, measured);
  `Ord()` takes cbw too. So the xor shape means Byte,
  and the row gates src kinds to byte/Byte only.
- The recognizer sits with the arithmetic fallbacks,
  before incdec; unnameable operands stay BASM.

## Boundaries (declined, unobserved or owned elsewhere)

- String length bytes (`W := Length(S)`, same bytes,
  probed local and global): parked - a first reference
  to the undeclared L288 slot triggered a 510-byte pad
  and broke the link (9 bytes). The arm waits on
  temp-aware declaration inference; its 0D57 sites were
  link-clean but cannot be told apart at row time.
- `Ord()`/ShortInt cbw sites: a future cbw row with cast
  disambiguation, not this one.
- Indexed (`[di+..]`) and far (`es:`) operands: table
  and far rows' territory.
- Dst params: zero sites - parked.
- Relocated insns, width/kind mismatches: standard gates.

## Gap

- None known: 3 sites convert (2 OTCHLAN record fields
  plus 1 global), the rest decline on naming (string
  sources, unnamed slots) or shape (far/indexed).

## The source, in plain terms (shapes only)

    L40A := L100;
