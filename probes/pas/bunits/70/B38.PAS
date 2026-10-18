{$X+}
unit B38;
interface
function Test38: Boolean;
implementation
type
  Rec38 = record
    Age: Byte;
    Name: array[0..20] of Char;
  end;
var
  F38: Text;
procedure Show38(const R: Rec38);
begin
  Writeln(F38, R.Name);
end;
function Test38: Boolean;
var
  R: Rec38;
  S: String;
begin
  R.Age := 65;
  R.Name[0] := 'h';
  R.Name[1] := 'e';
  R.Name[2] := 'l';
  R.Name[3] := 'l';
  R.Name[4] := 'o';
  R.Name[5] := #0;
  Assign(F38, 'B38TMP.TXT');
  Rewrite(F38);
  Show38(R);
  Close(F38);
  Reset(F38);
  Readln(F38, S);
  Close(F38);
  Erase(F38);
  if S = 'hello' then
    Test38 := True
  else
    Test38 := False;
end;
end.
