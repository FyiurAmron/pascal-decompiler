# Vision: BOMBKI pre-entry 0x291C..0x29AD region (the render's first asm block)

Status: hypothesis under probe. Region artifact: render lines with
`db 0E9h, 7Dh, 00h` inside
`if TPD129D.G0564 <> 'CWICZ POWROT' then begin ... end;`.

## The claim (structure, not text)

The original source is ONE statement:

    if (G0564 = 'CWICZ POWROT') and (G018C > 17) and (G0078 < 90)
            and (G0194 > 0) then begin
      <body: the reward math + WriteLn package>
    end;

with G018C/G0078/G0194 being TPD129D-owned words. It is not a
goto, not nested A-then-goto statements, and not several ifs.

Evidence read from the artifact (original BOMBKI bytes):

- 0x291B str_eq compare call, 0x292B `74 03` je +3, 0x292D
  `E9 7D 00` jmp +125 to 0x29AD; 0x2930/0x2937/0x293E direct
  inverted jccs (`7e 76`, `7d 6f`, `7e 68`) all to 0x29AD; body
  0x2945..0x29A8; 0x29AD starts the next string compare.
- The `je +3; E9 join` shape is TPC's own and-chain lowering:
  per-condition `Jcc +3; JMP Lfalse`, with a later pass folding
  `Jcc +3; JMP Lfalse` into a direct inverted `Jcc Lfalse` only
  when the inverted jcc fits rel8: at 0x292B the inverted form
  would sit disp 128, at 0x29C8/0x2A65 disp 130 - kept; converted
  cases measure <= 117. Whole-main scan: forward EB jmps max +56,
  forward E9 jmps min +125 (the kept chain forms), a clean gap.

## The open question the probe must close

Does TPC 7.01, compiling the natural chain at these distances,
reproduce `je +3; E9` for the head (and for a second rung when
its inverted form misses too), and do the fused (`... and ...`)
and nested (`if A then if B then ...`) spellings emit the same
bytes at this near-boundary distance? If yes, the renderer fix is
to emit the natural chain; no explicit near jump is needed and the
`jmp near ptr` route (parked, label-interplay blocked) stays unused.

## Allowed deviations from the vision

- The 0x29AD/0x2A4A/0x2AE7 regions are separate statements that
  share the same harmless shape; solving 0x291C first must not
  require solving them.
- The fused text TPC emits from may be `and`-fused or nested; only
  bytes are load-bearing.

## Why the current render is wrong

The renderer treats the head's `je +3; jmp` pair as a self-
contained `if <jump-taken cond> then begin <jmp as data> end;`
statement, ending the block right after the jmp (the tuple target
is the skip target). The jmp then cannot become a `goto` (it would
shorten), so it lands as `db` data. The natural chain rendering
dissolves the asm block entirely.
