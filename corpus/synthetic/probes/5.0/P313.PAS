program Pointers;
{ New, Dispose, GetMem, FreeMem and a linked list. }
type
  Link = ^Node;
  Node = record Value: Integer; Next: Link; end;
  Bytes = array[0..99] of Byte;
var Head, Cur: Link; P: ^Bytes; I, Sum: Integer;
procedure Run;
begin
  Head := nil;
  for I := 1 to 3 do begin
    New(Cur);
    Cur^.Value := I;
    Cur^.Next := Head;
    Head := Cur;
  end;
  Sum := 0;
  while Head <> nil do begin
    Cur := Head;
    Sum := Sum + Cur^.Value;
    Head := Cur^.Next;
    Dispose(Cur);
  end;
  GetMem(P, 100);
  P^[5] := 8;
  Sum := Sum + P^[5];
  FreeMem(P, 100);
  WriteLn(Sum);
end;

begin
  Run;
end.
