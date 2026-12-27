unit AnmSprt;
interface
procedure SetScale(d:Integer);
procedure LoadSprites(s:string);
procedure Sprite(n,x,y:Integer);
procedure SpriteBar(n,x,y,l,t,r,b:Integer);
procedure FreeLast;
procedure Shadow(x,y:Integer;c,d:Word;s:string);
procedure ScaledLine(x,y,u,v:Integer);
procedure ScaledBar(x,y,u,v:Integer);
procedure ScaledRect(x,y,u,v:Integer);
procedure ScaledText(x,y:Integer;s:string);
implementation
uses Graph;
type Image=array[1..518] of Byte;
     PImage=^Image;
var Reserved0704: Word;
    scale:Integer;
    Reserved0708: array[1..256] of Byte;
    images:array[1..32] of PImage;
    p:PImage;
procedure SetScale(d:Integer);
begin scale:=d end;
procedure LoadSprites(s:string);
var f:file of Image;i:Integer;
begin
 s:=s+'.dat';
 Assign(f,s);
 {$I-}Reset(f);{$I+}
 if IOResult=0 then begin
   for i:=1 to 32 do begin
     GetMem(p,SizeOf(Image));
     images[i]:=p;
     Read(f,p^)
   end;
   Close(f)
 end else begin
   SetFillStyle(1,0);
   Bar(0,0,300,10);
   OutTextXY(0,0,'ANMSPRT Error sprite file not found!');
   Halt
 end
end;
procedure Sprite(n,x,y:Integer);
begin PutImage(x,y div scale,images[n]^,0) end;
procedure SpriteBar(n,x,y,l,t,r,b:Integer);
begin
 y:=y div scale;
 PutImage(x,y,images[n]^,0);
 t:=t div scale;
 b:=b div scale;
 if ((y<>t) and (y<>b)) or ((x<>l) and (x<>r)) then Bar(l,t,r,b)
end;
procedure FreeLast;
begin FreeMem(p,SizeOf(Image)) end;
procedure Shadow(x,y:Integer;c,d:Word;s:string);
var i,j:Integer;
begin
 if scale=2 then OutTextXY(x,y div 2,s)
 else begin
   SetColor(c);
   for i:=x to x+2 do
     for j:=y to y+2 do OutTextXY(i,j,s);
   SetColor(d);
   OutTextXY(x+1,y+1,s)
 end
end;
procedure ScaledLine(x,y,u,v:Integer);
begin Line(x,y div scale,u,v div scale) end;
procedure ScaledBar(x,y,u,v:Integer);
begin Bar(x,y div scale,u,v div scale) end;
procedure ScaledRect(x,y,u,v:Integer);
begin Rectangle(x,y div scale,u,v div scale) end;
procedure ScaledText(x,y:Integer;s:string);
begin OutTextXY(x,y div scale,s) end;
end.
