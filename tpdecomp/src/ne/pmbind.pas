program PMBind;
{ Place a freshly compiled unit's routines at the recovered offsets.
  Keep the compiler's symbols, unit references and linker records.
  PMBIND.TXT supplies block positions, code ranges and fixup indices. }
{$I+,R+,S+}
type
  TBytes = array[0..65519] of Byte;
  TFix = record
    Module, Kind: Byte;
    Target, Addend, Site: Word
  end;
  TFixups = array[0..8189] of TFix;
var
  Plan: Text;
  F: File;
  Name: string[8];
  H: array[0..23] of Word;
  Positions: array[0..8190] of Word;
  Source, Code: ^TBytes;
  Fixups: ^TFixups;
  Size, Init, Blocks, Base, Extra, S, D, N, Start, Count, AtPos: LongInt;
  I, Kept: Word;
  R: TFix;

function Aligned(X: LongInt): LongInt;
begin
  Aligned := ((X + 15) div 16) * 16
end;

procedure PutWord(Pos: LongInt; Value: Word);
begin
  Seek(F, Pos);
  BlockWrite(F, Value, 2)
end;

procedure Bind;
begin
  ReadLn(Plan, Size, Init, Blocks, Base, Extra);
  Assign(F, Name + '.TPP');
  Reset(F, 1);
  BlockRead(F, H, SizeOf(H));
  if (H[0] <> $5054) or (H[1] <> $5155) or (H[16] <> 0) or
     (H[18] <> 0) or (H[20] <> 0) or (H[17] > SizeOf(TBytes)) or
     (H[19] > SizeOf(TFixups)) or (Aligned(Size) > SizeOf(TBytes)) or
     (H[17] <> Base + Extra + Ord(Extra <> 0)) or
     (H[8] - H[7] <> (Blocks + Ord(Extra <> 0)) * 8) then Halt(2);
  Start := Aligned(H[15]);
  Seek(F, Start);
  BlockRead(F, Source^, H[17]);
  Seek(F, Start + Aligned(H[17]));
  BlockRead(F, Fixups^, H[19]);
  for I := 0 to Blocks - 1 do ReadLn(Plan, Positions[I]);
  FillChar(Code^, SizeOf(TBytes), 0);
  AtPos := 0;
  repeat
    ReadLn(Plan, S, D, N);
    if N <> 0 then begin
      if (S < 0) or (D <> AtPos) or (N < 0) or
         (S + N > H[17]) or (D + N > Size) then Halt(3);
      Move(Source^[S], Code^[D], N);
      Inc(AtPos, N)
    end
  until N = 0;
  if AtPos <> Size then Halt(4);
  { All entries now point into one contiguous code block. }
  AtPos := H[6] + 8;
  while AtPos < H[7] do begin
    Seek(F, AtPos);
    BlockRead(F, R, 8);
    if (R.Target = 0) and (R.Addend div 8 < Blocks) then begin
      PutWord(AtPos + 4, 0);
      PutWord(AtPos + 6, Positions[R.Addend div 8])
    end;
    Inc(AtPos, 8)
  end;
  if Init >= 0 then begin
    PutWord(H[6] + 4, 0);
    PutWord(H[6] + 6, Init)
  end;
  ReadLn(Plan, Count);
  Kept := 0;
  Seek(F, Start + Aligned(Size));
  while Count > 0 do begin
    ReadLn(Plan, I, D);
    if (I mod 8192 >= H[19] div 8) or (D < 0) or (D + 2 > Size) then Halt(5);
    R := Fixups^[I mod 8192];
    R.Site := D;
    if I >= 16384 then begin
      { Retain the compiler's displacement within the relocated pool. }
      if R.Kind <> $50 then Halt(6);
      ReadLn(Plan, S);
      R.Addend := S + R.Addend;
      Move(R.Addend, Code^[D], 2)
    end else if I >= 8192 then begin
      { The shared variable view is indexed from DS:0. }
      if R.Kind <> $90 then Halt(6);
      Move(R.Addend, Code^[D], 2)
    end else begin
      BlockWrite(F, R, 8);
      Inc(Kept, 8)
    end;
    Dec(Count)
  end;
  Seek(F, Start);
  BlockWrite(F, Code^, Aligned(Size));
  PutWord(34, Size);
  PutWord(38, Kept);
  AtPos := H[7];
  while AtPos < H[8] do begin
    PutWord(AtPos + 2, Size);
    PutWord(AtPos + 4, Kept);
    Size := 0;
    Kept := 0;
    Inc(AtPos, 8)
  end;
  Close(F)
end;

begin
  New(Source);
  New(Code);
  New(Fixups);
  Assign(Plan, 'PMBIND.TXT');
  Reset(Plan);
  while not Eof(Plan) do begin
    ReadLn(Plan, Name);
    Bind
  end;
  Close(Plan)
end.
