{$S-}program T; var A, B, C: Integer;
procedure P; begin asm cmp A, 0; je @1; cmp B, 0; @1: jne @2; inc C; @2: end end;
begin P; asm cmp A, 1; jne @3; inc C; @3: end end.
