"""Shared source of the global short-string layout battery.

shortstr_probe.py and shortstr_dump.py compile this exact program;
a `_`-prefix keeps the runner from executing this module as a
probe.
"""

SRC = """program SS;
var
  A: array[0..99] of Byte;
  S1: string[101];
  S2: string[101];
  W: Word;
  G: Word;
begin
  if S1 = 'xx' then G := 1;
  if S2 = 'yy' then G := 2;
  W := 3;
end.
"""
