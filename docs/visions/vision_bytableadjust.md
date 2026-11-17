# Vision: byte tables take adjusted counters `T[i + K]`

Status: LANDED as adjust arms on the byte-table
store/goto/if rows (+2 Pascal bundle-wide, -47 asm;
nested ifs fold into and-chains, so Pascal drops
while structure rises; for-counts identical, OTCHLAN
link 0 diffs).

## The claim (structure, not text)

- `mov ax/mov al, C; [xor ah, ah;] add ax, K;
  mov di, ax` plus an unscaled byte-table use (cmp,
  imm store, zero store) spells the `T[C + K]` form
  (BTCA battery in bytetable_probe.py): the counter
  width must match the setup (widened iff byte), K is
  the imm16 as written, and the base hits an
  already-carved stride-1 byte layout. Double adds
  (`+1000+200`) spell one summed adjust iff the probe
  shows TPC folding them.
- Weak arms beside the plain byte-table shapes; the
  layout rule is unchanged (no carve, no convert).

## Boundaries (declined, unobserved or owned elsewhere)

- Sub adjusts (`T[W - K]`): unobserved - parked.
- Mul/immfirst-scaled byte uses (stride-34 family):
  separate shapes with their own layouts, not this one.
- Scopes whose carve lacks the table (17C6's 37AD,
  main-file 37AD): a carve-evidence trial, not this one.
- Relocated insns, width/kind mismatches: standard gates.

## Gap

- 7 sites convert (0D57's one fusible cmp, 17C6's two
  stores plus four and-chain folds); two 0D57 twins
  decline in check_then_body
  (a loop-entry jump escapes past their join - needs
  the inner loop fused first), four 17C6 jcc-over-jmp
  sites prune in the goto fixup (BASM targets), two
  double-add stores stay out (TPC folds +1200, so no
  byte-exact source is known), and main-file 37AD
  sites lack the global carve.
- Scopes whose carve lacks the table stay out by the
  layout rule; carve evidence for computed setups is
  the next trial, not this one.

## The source, in plain terms (shapes only)

    if (G46D0[L1546].F0006 = A4) and (G37AD[L1546 + 1000] <> 0) then
