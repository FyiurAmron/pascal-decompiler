# Vision: scaled record-field zero stores spell `T[i].F := 0`

Status: LANDED as attempt_ifield_zero_store (+18 Pascal
lines bundle-wide, -106 asm; for-counts identical, OTCHLAN
link 0 diffs).

## The claim (structure, not text)

- Index setup (`_ifield_scaled`: byte counter widened,
  word counter direct or imm-first, shl/mul scaled,
  `mov di, ax`), then `xor ax, ax`, then
  `mov word ptr [di+D], ax` spells `T[i].F := 0`
  when the counter names a byte/word/integer cell of the
  matching width (widened iff byte, like the table rows)
  and (stride, D) hits a carved word/integer record
  layout (shared `_record_field_ref`).
- The row sits with the table rows, after word_table_if;
  weak like them (every failure falls through).
- No main twin: the game sites are all unit spans.

## Boundaries (declined, unobserved or owned elsewhere)

- Nested (ifield-keyed) counters: the outer chain has no
  width agreement to check; zero game sites - parked.
- ShortInt counters (`cbw`, 3 game sites): the shared
  chain only widens through xor - parked.
- Const stores (`mov [di+D], K`) and reg stores
  (`mov [di+D], dx/cx`): separate rows, not this one.
- Non-record tables at D (plain stride layouts): the
  ref helper only reads record layouts.
- Relocated insns, width/kind mismatches: standard gates.

## Gap

- 15 sites convert (11 stride-4 local-byte on the 58CA
  pair, 4 TPD17C6 incl. stride-15 G46D0 with adjust and
  direct counters); the rest decline on layout (plain
  tables), counter kind, or nested chains.
- Splitting a run across a forward jump edge strands the
  target label: two `jne @L65AB` fell back to db (bytes
  identical, one fewer asm line each). Transient - the
  read+reg-cmp row will consume the jumpers.
- The cmp/if twin (`cmp word [di+D], K; jcc`, about 18
  sites) is the next row, not this one.

## The source, in plain terms (shapes only)

    G58CA[L1566].F0002 := 0;
