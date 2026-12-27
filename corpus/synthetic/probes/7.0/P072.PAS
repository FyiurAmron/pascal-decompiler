program Test;
procedure P; far;
begin end;
const
  Table: record
    B0: array[0..7] of Byte;
    P1: Pointer;
    B2: array[0..1] of Byte;
  end = (B0: (4, 0, 252, 255, 0, 0, 0, 0); P1: @P; B2: (1, 2));
begin asm mov ax, offset Table end end.
