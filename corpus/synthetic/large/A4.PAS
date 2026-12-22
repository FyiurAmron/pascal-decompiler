program A4; uses Crt; var C:Char; X,Y:Byte; S:string[40]; W:Word; D:Boolean;
I:Integer;
procedure Box(X1,Y1,X2,Y2:Byte); var I:Byte; begin for I:=X1 to X2 do begin GotoXY(I,Y1);
Write('-'); GotoXY(I,Y2); Write('-') end; for I:=Y1 to Y2 do begin GotoXY(X1,I);
Write('|') end end;
function Menu(S:string;N:Byte):Byte; var C:Char; B:Byte; begin B:=1; repeat C:=ReadKey;
case C of #72:if B>1 then Dec(B); #80:if B<N then Inc(B); #27:B:=0 end until (C=#13) or (B=0);
Menu:=B end;
begin TextColor(14); TextBackground(1); ClrScr; Box(1,1,40,10);
if Menu('ab',4)=2 then Sound(440); Delay(100); NoSound; X:=WhereX; Y:=WhereY;
D:=KeyPressed; Randomize; I:=Random(100)+1; if (I<50) and not D then Window(1,1,80,25);
W:=TextAttr; ReadLn(S); ReadLn(I) end.
