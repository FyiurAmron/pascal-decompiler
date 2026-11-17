# Vision: frame word const stores spell `V := C`

Status: LANDED as an arm of attempt_word_const (+78 Pascal
lines bundle-wide; for-counts identical, OTCHLAN link 0
diffs).

## The claim (structure, not text)

- `mov word ptr [bp-N], C` (C7 /0) spells `V := C`
  when the slot names a word/integer frame local
  (ARTOPL probe: locals take C7 like globals, Integer
  negatives two's-complement; globals already convert
  through word_const_assign). Twin of the existing
  frame_byte_const arm.
- The arm sits inside attempt_word_const after the
  global and RandSeed arms; unnameable slots stay BASM.
- Adjacent C7 pairs need no guard: halves kinded as one
  LongInt decline individually through the kind gate,
  while separately-kinded words convert singly (scan
  order preserves statement order).

## Boundaries (declined, unobserved or owned elsewhere)

- Params (`[bp+N]`): zero sites - parked.
- Indexed (`[di+..]`) and far (`es:`) zero/const stores:
  table/far rows' territory.
- Relocated insns, width/kind mismatches: standard gates.

## Gap

- If main-block sites exist (census says zero so far -
  recheck), they need the main twin.

## The source, in plain terms (shapes only)

    L2 := 1;
    I9 := -3;
