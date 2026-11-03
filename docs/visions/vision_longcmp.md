{ BOMBKI main body: three LongInt compares over the
  money cell G021A (hi word at [21Ch]) that the
  pre-entry long_cond shapes already name but the
  main-body head scan never tries (0xc960, 0xd54d,
  0xd5d7). Game bytes:

    site 1 `if L < 0` (img 0xc960):
      cmp [21Ch], 0  ; 83 3E 1C 02 00
      jl +9          ; 7C (taken-first to BODY)
      jg +15         ; 7F (past)
      cmp [21Ah], 0  ; 83 3E 1A 02 00
      jae +8         ; 73 (past)
      BODY: xor ax, ax ; mov [21A], ax ; mov [21C], ax
    site 2 `if L < 200` (img 0xd54d):
      cmp [21Ch], 0  ; 83 3E 1C 02 00
      jl +10         ; 7C (taken-first to BODY)
      jg +63         ; 7F (past)
      cmp [21Ah], 200 ; 81 3E 1A 02 C8 00
      jae +5B        ; 73 (past)
      BODY: `if G007A = 0 then ...`
    site 3 `if L > 199` far skip (img 0xd5d7):
      cmp [21Ch], 0  ; 83 3E 1C 02 00
      jg +16         ; 7F (taken-first to BODY)
      jge +3         ; 7D (MID)
      jmp past       ; E9 (near: past is ~220 on)
      MID: cmp [21Ah], 199 ; 81 3E 1A 02 C7 00
      ja +3          ; 77 (BODY)
      jmp past       ; E9 (near)
      BODY: WriteLn ... (past = LD6C0, the inner end)

  Allowed deviations: compared LongInt cell, imm
  constant, skip distance (short joins thread
  transferless, far joins take the E9 pair). Site 1 is
  the existing `lt` arm (lov 0); site 2 extends it to
  nonzero lov; site 3 is a new far `gt` threading
  (jge MID plus twin near transfers). The hi-half
  `cmp;jcc` pair also matches the short mem form, so
  the caller must try long_cond before num_cond. }

program W1;

var
  L: LongInt;
  W: Word;

begin
  L := 500;
  W := 0;
  if L < 0 then L := 0;
  if L < 200 then W := 1;
  if L > 199 then W := 2;
  W := 3;
end.
