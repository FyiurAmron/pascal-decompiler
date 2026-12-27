unit UORMIX;
interface
procedure P;
var W: Word;
var X: Integer;
var Y: Word;
implementation
procedure P;
begin
  if (X < -1) or ((X <= -1) and (Y <= -10)) then begin
    W := W + 100;
    W := W + 101;
    W := W + 102;
    W := W + 103;
    W := W + 104;
    W := W + 105;
    W := W + 106;
    W := W + 107;
    W := W + 108;
    W := W + 109;
    W := W + 110;
    W := W + 111;
    W := W + 112;
    W := W + 113;
    W := W + 114;
  end;
  W := 0;
end;
begin
end.
