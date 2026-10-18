{ rebuilt partner unit for AB_nolabel_main.pas: Sum is B's data cell,
  Q2's code comes from B.OBJ, linked by the program and here }
unit B;
interface
var Sum: Word;
procedure Q2;
implementation
{$L B.OBJ}
procedure Q2; external;
end.
