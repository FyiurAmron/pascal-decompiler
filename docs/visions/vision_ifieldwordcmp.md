# Vision: scaled record-field word compares spell `if T[i].F <op> K`

Status: LANDED as attempt_ifield_word_if plus
attempt_ifield_word_goto (+12 Pascal bundle-wide, -34
asm; for-counts identical, OTCHLAN link 0 diffs).

## The claim (structure, not text)

- Index setup (`_ifield_scaled`, flat counters only,
  width agreement like the zero-store row), then
  `cmp word ptr [di+D], imm`, then a conditional branch
  spells `if T[i].F <op> K then` / `then goto L`
  when (stride, D) hits a carved word/integer record
  layout, with the jump signedness matching the field
  kind (table_if/table_goto twins).
- Weak rows beside word_table_if; nested counters stay
  out (5 game sites).

## Boundaries (declined, unobserved or owned elsewhere)

- Byte compares (`cmp byte [di+D], K`, about 30 sites,
  incl. unscaled `mov ax; add; mov di, ax` setups the
  shared chain does not match): a separate family with
  its own layouts, not this row.
- Non-record tables at D; relocated insns, width/kind
  mismatches: standard gates.

## Gap

- 2 ifs convert (G46D0 param-counter guards); the goto
  twin commits 11 jcc-over-jmp sites but the
  forward-goto fixup prunes them all (targets still
  BASM) - it lights up as targets convert. Six
  loop-entry EB jumps resolve to bare gotos as a
  knock-on (headers of pruned gotos stay consumed,
  repartitioning the spans).
- Backward-jcc loop conditions (~7 sites) need a
  loop-test row, not this one; 81-imm16 compares are
  unobserved (all game sites take 83).
- The read row (`W := T[i].F`) and the reg-store row
  (`T[i].F := <reg>`) come after, not here.

## The source, in plain terms (shapes only)

    if G46D0[A0].F0004 <> 0 then begin
    if G46D0[A0].F0004 <> 0 then TPD0D57.P595B(L264, G01B0);
