{ BOMBKI main block: an or-of-ands over mixed
  string/numeric guards (1 site at 0xF1BE). Game
  bytes:

    str_eq 'POWROT'          ; F1BE: call + ...
    jne DIS2                ; 75 07 (-> 0xF1D6)
    cmp word ptr [78h], 0   ; 83 3E (G0078 > 0 ?)
    jg BODY                 ; 7F 1E (-> 0xF1F4)
    DIS2: str_eq 'UZYJ SCROLL POWROT'
    je NUM2                 ; 74 03 (-> 0xF1EA)
    jmp OVER                ; E9 EF 00 (-> 0xF2D9)
    NUM2: cmp word ptr [7Ah], 0 ; (G007A < 0 ?)
    jl BODY                 ; 7C 03 (-> 0xF1F4)
    jmp OVER                ; E9 E5 00 (-> 0xF2D9)
    BODY (0xF1F4): portal block (Random, WriteLn)
    OVER (0xF2D9): join (LF2D9)

  Each disjunct's false edge reaches the next
  disjunct (last: the join through a transfer);
  each terminal true edge jumps taken into the
  shared body (probe SOA3). The main or-of-ands
  row takes str guards only today; the fold
  admits num legs with the shared role reading
  (or_ands_text's num arm). The jg tail, the
  `goto LF2D9` guard, and the `if G007A < 0`
  wrapper dissolve; LF2D9 stays (computed
  compares still target it). }

program W1;

var
  S: string;
  I: Integer;
  J: Integer;
  W: Word;

begin
  S := 'x';
  I := 3;
  J := -1;
  W := 0;
  if ((S = 'a') and (I > 0)) or ((S = 'bb') and (J < 0)) then
    W := 1;
end.
