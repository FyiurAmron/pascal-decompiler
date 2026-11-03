Vision: computed add legs (portal sites, BOMBKI main near 0xF290).

Site 1 is a fused (reg + computed) and-chain, not a nested
if: the outer `cmp ; jle LF29B` head and the leading
then-block skip `mov ax, [78h] ; add ax, 1Eh ;
cmp ax, [19Eh] ; jle LF29B` share the LF29B join, so
the source reads

  if (G019E > G0078) and ((G0078 + 30) > G019E) then begin
    WriteLn('NIE UDAJE CI SIE OTWORZYC MAGICZNEGO PORTALU');
    G01AC := G01AC - 5;
  end;

with the second leg's 4 asm lines folding away and
LF29B staying as the (now join-internal) target.

Site 2 right after is the standalone follow-up if:

  if (G0078 + 29) < G019E then begin
    WriteLn('OTWIERASZ MAGICZNY PORTAL ... INNEGO MIEJSCA');
    G01AC := G01AC - 10;
    G0180 := Random(100) + 1;
  end;

`mov ax, [78h] ; add ax, 1Dh ; cmp ax, [19Eh] ;
jge` with the jge's skip-meaning `<`.

Allowed deviations: the and-chain may instead be two
nested ifs (refuted if the probe lowers the and-form
as concatenated skips to one join); the addend may
commute (`add ax, [C]` first - refuted if the probe
emits `mov ax, [C] ; add ax, N` for `(C + N)`).
Both sites use signed jumps (jle/jge), so the probe
uses Integer pairs. Landing must not move the body
split (prior attempt re-homed pre-entry strings and
PREFIX_13, +16 bytes, 21k diffs).
