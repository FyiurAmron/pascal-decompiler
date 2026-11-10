# Vision: boolcall-if bodies that break past the join

Status: CONFIRMED (2026-11-10). The 0D57:P0C13/P0FC7
`TPD13ED.P3645` sites stay BASM because the then-body
ends in a forward jump past the if-join; the shared
validator declines and the whole header stays a call
statement plus `or al, al ; je` data. Probe BCT3
pins the Break lowering under 7.01 and 7.0.

## The claim (structure, not text)

- Each site is `if <memtest> and F('s', S) then begin
  <body> end` inside a `for K := 1 to 300` loop. The
  memtest rung (`cmp [di+37ADh], 0 ; je JOIN`) and the
  call rung (`call F ; or al, al ; je JOIN`) share one
  join, as in the already-converting 0D57:3F97 site.
- The body ends with a break out of the enclosing
  for-loop, conditional at 0C13 (`cmp B, 0 ; jbe
  JOIN ; jmp LOOP-EXIT ; JOIN:`) and unconditional
  at 0FC7 (`jmp LOOP-EXIT`). Both sites' crossing
  jumps name their for-loop exit (0C13: 0xd07 past
  join 0xcf3; 0FC7: 0x10e6 past join 0x10db), each
  fed by its `cmp counter, 12Ch ; je EXIT ; jmp back`
  test.
- The likely source of the tail is `if B > 0 then
  Break` (unsigned `>` lowers the skip to `jbe`); a
  `goto` to a label past the loop lowers identically
  and is not excluded.

## The source, in plain terms (shapes only)

    for K := 1 to 300 do begin
      ...
      if (T[...] <> 0) and F('s', S) then begin
        for I := 1 to 30 do ...
        if B > 0 then Break;
      end;
    end;

The memtest table, the inner loop, and the statement
order inside the body are not claimed.

## Probe evidence

- BCT3 in `probes/py/boolcall_probe.py` compiles the
  Break tail. Its raw output
  (`build/tmp/probe_boolcall.txt`) shows `or al,
  al ; je JOIN`, an opaque body, and `cmp B, 0 ;
  jbe JOIN ; jmp PAST-JOIN`. 0D57:0C13/0FC7 match
  that lowering up to relocation values. (The game
  outer for-test uses `je EXIT ; jmp back` where the
  probe's uses `jne back`; same semantics, and loop
  tails stay BASM either way.)
- BCT4 pins the `<> 0` polarity for contrast.

## Allowed deviations

- Body contents are opaque; the row folds only the
  if-header, as at 3F97.
- The crossing jump's target is not verified as a
  loop exit by the row: the jump emits as data, so
  the linked bytes are preserved regardless.
- Break vs goto-out is unexcluded; either lowers to
  the observed forward jump.

## Ledger: likely source vs emittable

- Source-likely: an AND-rung if with a Break tail.
- Emittable: the call-if header plus the opaque
  body; the AND rung and the crossing jump stay
  data, as at 3F97.
- Gap: the inner `for I := 1 to 30` loop and the
  memtest rung stay BASM (loop machinery and the
  and-chain family are separate items).
- Not claimed: which of Break/goto the original
  used; the memtest table's declaration.
