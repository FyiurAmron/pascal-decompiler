# Vision: frame `xor/mov` spells `V := 0`

Status: LANDED in the unit chain (all 25 named sites convert;
for-counts identical, OTCHLAN link 0 diffs).

## The claim (structure, not text)

- `xor ax, ax; mov [bp-N], ax` spells `V := 0` when the
  slot names a word/integer frame local (ARTOPL probe:
  TPC emits exactly this for locals; globals already
  convert through word_zero_assign).
- The recognizer sits with the arithmetic fallbacks,
  before incdec: specific multi-insn shapes (long rows
  included) win first; unnameable operands stay BASM.
- A following zero-store to the adjacent slot declines
  the pair (LongInt halves belong to the long rows, not
  to two word zeros).

## Boundaries (declined, unobserved or owned elsewhere)

- Params (`[bp+N]`): probed shape, zero corpus sites -
  parked.
- Globals (`A3` form): owned by word_zero_assign.
- Non-ax registers, relocated insns, width/kind
  mismatches: zero sites each.

## Gap

- None known: all 25 censused OTCHLAN sites flow through
  the unit engine. The main block has zero sites.

## The source, in plain terms (shapes only)

    L5A := 0;
