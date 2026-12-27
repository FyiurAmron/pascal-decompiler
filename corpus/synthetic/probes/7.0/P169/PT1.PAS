unit PT1;
interface
type
  TRec = record
    Name: string[8];
    Data: string[28];
  end;
var
  Tab: array[0..100] of ^TRec;
  I: Word;
procedure P(A: string);
implementation
procedure P(A: string);
begin
  for I := 1 to 100 do
    if Tab[I]^.Name = '' then begin
      Tab[I]^.Name := A;
      Tab[I]^.Data := Tab[I]^.Data + 'x;';
      Break;
    end else if Tab[I]^.Name = A then begin
      Tab[I]^.Data := Tab[I]^.Data + 'y;';
      Break;
    end;
end;
end.
