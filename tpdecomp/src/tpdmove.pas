program TpdMove;
{ TPC appends the pre-entry object. Rotate it before the main program,
  restore the temporary reference and move the loader relocations. }
{$I+,R+,S+}
type
  TBuffer = array[0..65519] of Byte;
  TReloc = record Offs, Segm: Word end;
var
  F: File;
  Prefix, Anchor, Saved, ObjStart, ObjEnd, First, Last, Base, Size, AtPos: LongInt;
  Header: array[0..13] of Word;
  Buf: ^TBuffer;
  Cut, Trim, I, J, Target: Word;
  R, Prev: TReloc;

function Hex(S: string): LongInt;
var N: LongInt; Err: Integer;
begin
  Val('$' + S, N, Err);
  if Err <> 0 then Halt(2);
  Hex := N
end;

function Shift(S: Word): Word;
begin
  if LongInt(S) * 16 >= Last - Base then S := S - Trim div 16;
  Shift := S
end;

function Site: LongInt;
begin
  Site := Base + LongInt(R.Segm) * 16 + R.Offs
end;

function Row(N: Word): LongInt;
begin
  Row := Header[12] + LongInt(N) * 4
end;

begin
  if ParamCount <> 4 then Halt(1);
  Prefix := Hex(ParamStr(2));
  Anchor := Hex(ParamStr(3));
  Cut := 0;
  if ParamStr(4) = '-' then Cut := 2 else Saved := Hex(ParamStr(4));
  Assign(F, ParamStr(1) + '.EXE');
  Reset(F, 1);
  BlockRead(F, Header, SizeOf(Header));
  if (Header[0] <> $5A4D) or (Header[10] <> 0) then Halt(3);
  Base := LongInt(Header[4]) * 16;
  First := Base + LongInt(Header[11]) * 16;
  Size := FileSize(F);
  Seek(F, First + Anchor);
  BlockRead(F, Target, 2);
  ObjStart := Target;
  ObjEnd := ObjStart + Prefix;
  Last := First + ((ObjEnd + 15) div 16) * 16;
  if (Anchor + 2 > ObjStart) or (ObjEnd > SizeOf(TBuffer)) or
     (Last > Size) or (Row(Header[3]) > Base) then Halt(4);
  Trim := Last - First - ((ObjEnd - Cut + 15) div 16) * 16;
  New(Buf);
  Seek(F, First);
  BlockRead(F, Buf^, ObjEnd);
  Seek(F, First);
  BlockWrite(F, Buf^[ObjStart], Prefix);
  BlockWrite(F, Buf^, Anchor);
  if Cut = 0 then BlockWrite(F, Saved, 2);
  BlockWrite(F, Buf^[Anchor + 2], ObjStart - Anchor - 2);
  Saved := 0;
  while FilePos(F) < Last - Trim do BlockWrite(F, Saved, 1);
  if Trim <> 0 then begin
    AtPos := Last;
    while AtPos < Size do begin
      Seek(F, AtPos);
      BlockRead(F, Buf^, 16384, I);
      if I = 0 then Halt(5);
      Seek(F, AtPos - Trim);
      BlockWrite(F, Buf^, I);
      Inc(AtPos, I)
    end;
    Size := Size - Trim;
    Seek(F, Size);
    Truncate(F)
  end;
  Dispose(Buf);
  I := 0;
  while I < Header[3] do begin
    Seek(F, Row(I));
    BlockRead(F, R, 4);
    if R.Segm = Header[11] then begin
      if R.Offs >= ObjStart then R.Offs := R.Offs - ObjStart
      else if R.Offs >= Anchor + 2 then R.Offs := R.Offs + Prefix - Cut
      else R.Offs := R.Offs + Prefix
    end;
    R.Segm := Shift(R.Segm);
    if Trim <> 0 then begin
      Seek(F, Site);
      BlockRead(F, Target, 2);
      Target := Shift(Target);
      Seek(F, Site);
      BlockWrite(F, Target, 2)
    end;
    J := I;
    while J > 0 do begin
      Seek(F, Row(J - 1));
      BlockRead(F, Prev, 4);
      if (Prev.Segm < R.Segm) or
         ((Prev.Segm = R.Segm) and (Prev.Offs <= R.Offs)) then Break;
      Seek(F, Row(J));
      BlockWrite(F, Prev, 4);
      Dec(J)
    end;
    Seek(F, Row(J));
    BlockWrite(F, R, 4);
    Inc(I)
  end;
  Header[10] := Prefix;
  Header[7] := Shift(Header[7]);
  Header[1] := Size mod 512;
  Header[2] := (Size + 511) div 512;
  Seek(F, 0);
  BlockWrite(F, Header, SizeOf(Header));
  Close(F)
end.
