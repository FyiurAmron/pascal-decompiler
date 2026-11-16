# Vision: lone mem inc/dec spells Inc()/Dec()

Status: LANDED for unit bodies; main block deferred (see Gap).

## The claim (structure, not text)

- A lone `inc`/`dec` on a directly addressed byte or word cell
  (`FE/FF /0` and `/1`, `[bp-N]` frame local or `[disp16]`
  global) spells `Inc(V)`/`Dec(V)` when V names a var of the
  operand width (byte kinds Byte/ShortInt/Char/Boolean, word
  kinds Word/Integer). ARTOP shows the word shape, ARTOPB the
  byte/boolean shape; `W := W +/- 1` instead takes the 3-insn
  load/op/store, so the lone op is unambiguous.
- The recognizer sits LAST in the unit row chain: any specific
  multi-insn shape (for-rows included) wins first; unnameable
  operands stay BASM.
- Anything else declines: indexed forms (`[di+..]` table
  traffic), params above bp, unnamed scratch, relocated
  operands, and width-mismatched names.

## Gap

- The main block has no twin yet: its only lone-`inc`
  candidates sit under `\xEB\x04` jump-overs (for-fuse steps),
  so a main recognizer must decline the exact fused shape
  (4-byte op jumped over) to keep counted-loop fusion green.
  Re-add with a pin when a convertible main site appears.

## The source, in plain terms (shapes only)

    Inc(L257);
    Dec(G0C12);
