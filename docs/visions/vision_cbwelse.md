{ BOMBKI main body: a ShortInt-fed if/else over the
  SCROLL compare (1 site at 0xF0B6). Game bytes:

    mov al, [25Dh]  ; A0 (B025D is ShortInt)
    cbw             ; 98
    cmp ax, [19Eh]  ; 3B 06
    jle ELSE        ; 7E 10 (skip-meaning `>`)
    THEN: P1F46; G01AC := G01AC - 10
    jmp JOIN        ; EB 25 (trailing skip)
    ELSE: WriteLn(...); G01AC := G01AC - 5
    JOIN: (next dispatch head)

  Allowed deviations: the head is the pinned breg
  shape (probes BFEQ/BFNE/BFLE - a plain Byte source
  zeroes ah instead, never taken here); the else
  threading is the near short-head template (probe IE6)
  with the cbw instance pinned as IE7. Both transfers
  currently emit as data (part split cuts between the
  head and its targets); the fold carries the join as
  its ref like every if, and dissolves back to bytes
  on split retry (see _BlockedByFarGoto). }

program W1;

var
  B: ShortInt;
  I: Integer;
  W: Word;

begin
  B := 3;
  I := 60;
  W := 0;
  if B > I then W := 1 else W := 2;
end.
