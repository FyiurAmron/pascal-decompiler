# Vision: frame word copies spell `D := S`

Status: LANDED as attempt_word_copy_frame (+21 Pascal lines
bundle-wide, -53 asm; for-counts identical, OTCHLAN link 0
diffs).

## The claim (structure, not text)

- `mov ax, S; mov D, ax` spells `D := S` when at least one
  side is a frame cell and both name word/integer cells
  (ARTOPL matrix: local, param and global on either side;
  A1/A3 absolutes plus 8B/89 frame moves, params at
  positive disp). Raw copy at this width, so any
  word/integer pair is accepted like the global row.
- The row sits with the arithmetic fallbacks, after
  byte_widen; global-global pairs return to word_copy
  earlier, unnameable operands stay BASM. No main twin:
  the main block has no frame.
- Converted targets let db-jumps resolve to Pascal labels
  (one `goto L290B` in TPD17C6), like the self-arith row.

## Boundaries (declined, unobserved or owned elsewhere)

- Params: probed both sides, accepted, zero game sites.
- Var/result slots at `[bp+N]`: _value_param declines
  them; zero sites either way.
- Indexed (`[di+..]`) and far (`es:`) operands: table
  and far rows' territory.
- Relocated insns, width/kind mismatches: standard gates.

## Gap

- None known: 19 sites convert (16 OTCHLAN.PAS main-file
  procedures, 3 TPD17C6), all local/global mixes; the
  rest decline on naming (unnamed slots) or shape
  (far/indexed).

## The source, in plain terms (shapes only)

    L258 := G02FA;
    G02FA := L2828;
    L1640 := L518;
