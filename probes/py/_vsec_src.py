"""Shared source of the variable-section offset probes.

Declares one global of each data class (bytes, words, a LongInt,
short strings) so vsec_probe/2/3 can dump the ds offsets TPC
assigns. A `_`-prefix keeps the runner from executing this module
as a probe.
"""

SRC = """program VS;
var
  B1, B2: Byte;
  W: Word;
  S20: string[20];
  S: string;
  L: LongInt;
begin
  B1 := 1;
  B2 := 2;
  W := 3;
  S20 := 'abc';
  S := 'de';
  L := 4;
end.
"""
