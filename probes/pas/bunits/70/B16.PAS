unit B16;
interface
function Test16: Boolean;
implementation
function Test16: Boolean;
var
  SegVal: Word;
  SSegVal: Word;
procedure GetSegs;
var
  V: Word;
  S1, S2: Word;
begin
  V := 0;
  asm
    MOV AX, SEG V
    MOV S1, AX
    MOV AX, SS
    MOV S2, AX
  end;
  SegVal := S1;
  SSegVal := S2;
end;
begin
  GetSegs;
  if SegVal = SSegVal then
    Test16 := True
  else
    Test16 := False;
end;
end.
