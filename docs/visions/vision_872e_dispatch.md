# Vision: BOMBKI 872Eh..87A2h level dispatch

Status: CONFIRMED (2026-10-18). The construct is an `if` with an
or of ands and a body. Probes OR1-OR4 (probes/py/vn_orofands_probe.py)
compile each disjunct as a direct false exit to the next disjunct plus
a DIRECT `je BODY` for the disjunct's true (the last disjunct's true
falls into the body), reproducing the artifact's pair on both recorded
toolchains. The earlier "no TPC form" readings came from never trying
this structure; the and/or/goto reading was the wrong one.

## The claim (structure, not text)

The region is ONE dispatch chain: a sequence of guarded transfers that
share a single destination (the level-up block at 87A2h). Each rung
tests a gold threshold (G01D4) and a level counter (B025C); a rung
transfers to 87A2h when both hold, and otherwise execution falls to the
next rung. Rung shape as read from the raw bytes:

    cmp [1d4], N ; jl NEXT ; cmp [25c], K ; je 87A2      (K = 1,2,3; N = 700,725,730)
    (arith rungs: computed thresholds, two more transfers)

The prologue at 872Eh (`55 89 e5 31 c0 9a ...`) and the destination
87A2h (the level-up WriteLn block) are given, not hypothesis.

## The source, in plain terms (confirmed by probes)

A level-gain check written as ONE compound condition:

    if ((G01D4 >= 700) and (B025C = 1))
       or ((G01D4 >= 725) and (B025C = 2))
       or ((G01D4 >= 730) and (B025C = 3))
       or ((G01D4 >= B025C + 735) and (B025C > 3) and (B025C < 9))
       or ((G01D4 >= 2 * B025C + 735) and (B025C > 8))
       then begin
         <level-up block at 87A2h>
       end;

Each disjunct is an and-chain; the or threads each disjunct's true
directly to the body and lets its false fall to the next disjunct.
The computed thresholds match the artifact's arith rungs (OR4).

## Allowed deviations

- And-fused (`if A and B then goto L`) vs nested (`if A then if B then
  goto L`) vs two separate statements (`if A then goto NEXT; if B then
  goto L; NEXT:`): all three are structurally the same claim. The
  artifact cannot distinguish them without the oracle.
- The exact threshold constants and the counter relation (equality
  tested here; arith rungs test a computed range).
- Whether the destination label is a source `goto` target or a
  compiler-generated join.

## What is at stake

The whole picture rests on ONE toolchain property: does the compiler
fold a conditioned transfer into a direct conditional at the target
(the artifact's `jl NEXT` and `je 87A2` are DIRECT conditionals, two
bytes each)? Our 7.01 probes so far say the transfer stays an inverted
skip plus a jmp (four bytes near), i.e. +2 per rung. If toolchain 7.0
(or any recorded oracle) folds, the region is plain guarded gotos and
the compiler choice, not the source form, was the open question.

## Ledger: likely source vs emittable (now equal)

- Source-likely: one or-of-ands if with a body.
- Emittable (7.0 and 7.01, identical): exactly the artifact's guard
  forms (`jl NEXT_DISJUNCT`, `je BODY`, the last true falling into the
  body).
- Gap: none for the guard forms. The renderer, however, reads these
  rows as goto ladders and cascades; the remaining work is the
  or-of-ands rendering family, not an oracle question.

## Closed questions

1. 7.0 does not fold `if C then goto L` (same as 7.01, VN1-VN8).
2. Neither toolchain folds the and-goto's last transfer - correctly so:
   the artifact has no and-goto, it has an or-of-ands if.
3. The structure producing `jl NEXT ; ... ; je J` with a shared J and
   no per-rung skip is the or-of-ands if (OR1-OR4); no compiler-level
   jump fold exists or is needed.

## Next implementation step

Add the or-of-ands family to the pre-entry rendering: recognise the
disjunct ladder (1..3 and-guards per disjunct, false to the next
disjunct, last guard's true to the body, next-disjunct fall-through),
render `if (a and b) or (c and d ...) then begin <body> end;`, and let
the compiler regenerate the guard forms. Then re-measure the
872Eh..8BA4h diff run.
