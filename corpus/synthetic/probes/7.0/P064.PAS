program Test;
type TR=1..5; TN=-3..300; TS=set of Byte; PS=^TS;
procedure P;
begin {$R+} if False then TR(Mem[0:0]) := MemW[0:0]; asm db 90h,91h,92h end end;
begin P end.
