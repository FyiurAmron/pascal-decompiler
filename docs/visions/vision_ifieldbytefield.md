# Vision: scaled record byte fields spell `T[i].B <op> K`

Status: LANDED as attempt_ifield_byte_if/goto/const
(+23 Pascal bundle-wide, -104 asm; for-counts
identical, OTCHLAN link 0 diffs).

## The claim (structure, not text)

- Index setup (`_ifield_scaled`, flat counters only,
  width agreement like the word siblings), then a
  byte-field consumer - `cmp byte [di+D], K`,
  `mov byte [di+D], K`, zero store - spells the
  `T[i].B` compare/store when (stride, D) hits a
  carved byte record field (shared
  `_record_field_ref`, width 1). Jumps must be
  unsigned or equality (Byte never takes signed).
- Weak rows beside the ifield word twins; consumer
  spellings pinned by T583/T584 (stride-4 shl and
  stride-34 mul with byte fields).

## Boundaries (declined, unobserved or owned elsewhere)

- Word consumers on these layouts: the word twins.
- Byte reads (`mov al, [di+D]` into exprs): a read
  row, not this one.
- Nested counters: out, like the siblings.
- Non-record tables at D; relocated insns, width/kind
  mismatches: standard gates.

## Gap

- 15 statements convert (31C9-family cmps, const
  stores, and-chain folds, plus const stores inside
  the new bodies) plus goto/label knock-ons; the rest
  decline on branch shape (BASM targets prune),
  nested counters, or uncarved scopes.

## The source, in plain terms (shapes only)

    if G31EA[L259].F0001 > 100 then begin
    G31EA[L257].F0001 := 1;
