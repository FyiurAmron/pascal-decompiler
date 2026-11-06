{ BOMBKI PRZEDM.TPU: unit with uses MONSTRA, Crt, 15 interface
  var sections each holding one homogeneous declaration
  (Integers, LongInts, ShortInts, 3 strings, Text, string),
  33 interface far parameterless procedures plus 1
  implementation-only near dead procedure (SMIERC), no
  typed constants, no init section. Each code block holds
  one procedure: its string literals first, then its code
  at the entry offset. Game bytes: block 3 (SMIERC) 631B
  with 321B literals, block 12 vars 3x256B strings,
  block 13 plik Text 256B unreferenced.

  Allowed deviations: var grouping may be per-var-section
  or per-declaration (probe VSEC decides); proc order may
  differ between interface and implementation; literal
  order follows first use. }

unit PRZEDM;
interface
uses MONSTRA, Crt;
var MMIECZ, MIECHO2: Integer;
var FORSA: LongInt;
var DZIECKO: ShortInt;
var JAKIEUB: string;
var plik: Text;
procedure BRANIE;
implementation
procedure SMIERC;
begin
end;
procedure BRANIE;
begin
  WriteLn('x');
end;
end.
