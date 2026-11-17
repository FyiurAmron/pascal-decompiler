# Vision: frame `mov/inc/mov` spells `V := V +/- 1`

Status: LANDED in the unit chain (all 32 sites convert, zero
declines; for-counts identical, OTCHLAN link 0 diffs).

## The claim (structure, not text)

- `mov ax, M; inc/dec ax; mov M, ax` with identical word
  cell M (`[bp-N]` frame local or `[bp+N]` value param)
  spells `V := V + 1` / `V := V - 1` when V names a
  word/integer var. ARTOP pins the shape for globals,
  ARTOPL (probes/py/artoparte_probe.py) for locals and
  params on 7.01; `Inc(V)`/`Dec(V)` instead take the lone
  mem op, so neither direction is ambiguous.
- The recognizer sits with the arithmetic fallbacks, just
  before incdec (which stays last): any specific
  multi-insn shape (for-rows included) wins first, so
  counted-loop fusion is untouched; unnameable operands
  stay BASM.
- Globals already convert through word_arith_assign, so the
  row matches frame movs (`8B`/`89` bp-based) only; the
  global path is unchanged.

## Boundaries (declined, unobserved or owned elsewhere)

- Mismatched src/dst (zero frame sites; off-destination is
  a different row's territory if it ever appears).
- Doubled inc/dec (`+2`/`-2`): the 3-insn matcher cannot
  misfire on the pair (middle insn must be followed by the
  store), and no frame pair was censused.
- Non-ax registers, byte width (`al`), relocated insns,
  width-mismatched kinds: zero sites each.
- Non-value params (`var`/link/result slots): `_value_param`
  gates them out.
- The `xor ax, ax; mov M, ax` twin (`V := 0`, same ARTOP
  run) is the parked next increment, not this one.

## Gap

- None known: all 32 censused OTCHLAN sites (25 in
  TPD_CODE_PREFIX_09, 7 in TPD0D57) flow through the unit
  engine, including the main-file procedures. The main
  BLOCK has zero sites, so no main twin is needed (unlike
  incdec's deferred twin).

## The source, in plain terms (shapes only)

    L104 := L104 + 1;
    A0C := A0C - 1;
