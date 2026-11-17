# Vision: scaled record-field reads spell `W := T[i].F`

Status: LANDED as attempt_ifield_word_read (+2 Pascal
bundle-wide, -18 asm; for-counts identical, OTCHLAN
link 0 diffs).

## The claim (structure, not text)

- Index setup (`_ifield_scaled`, flat counters only,
  width agreement like the sibling rows), then
  `mov ax, word ptr [di+D]`, then a plain word store
  (frame local or global) spells `W := T[i].F` when
  (stride, D) hits a carved word/integer record layout.
  Raw copy at this width, so any word/integer mix is
  accepted like the global word_copy row.
- Weak row beside the ifield twins; besides its own
  conversions it unblocks pruned ifield gotos whose
  targets start here.

## Boundaries (declined, unobserved or owned elsewhere)

- Param dests (`mov [bp+N], ax`): unprobed - parked.
- dx/cx loads (expression-threading): expr rows, not
  this one.
- Byte loads (`mov al, [di+D]`): the byte family.
- Nested counters: out, like the siblings.
- Non-record tables at D; relocated insns, width/kind
  mismatches: standard gates.

## Gap

- 2 sites convert (param-counter stride-15 reads into
  frame locals); a nested-counter twin and a
  plain-table global-counter twin decline by design
  (the latter is a word_table_read gap: global
  counters stay out there). No goto unblocks.

## The source, in plain terms (shapes only)

    L1554 := G46D0[A0].F0002;
