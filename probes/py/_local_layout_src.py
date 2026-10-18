"""Shared source of the local-layout battery.

Declares one procedure per local-layout question (byte/word
orders, packing, string and array frames); local_layout_probe.py,
local_layout_probe2.py, and check70_probe.py compile this exact
source. A `_`-prefix keeps the runner from executing this module
as a probe.
"""

SRC = """program LP;
var G: Word;
procedure P1;
var B: Byte;
begin
  B := 7;
end;
procedure P2;
var W: Word;
begin
  W := 7;
end;
procedure P3;
var B: Byte;
    W: Word;
begin
  B := 7;
  W := 7;
end;
procedure P4;
var W: Word;
    B: Byte;
begin
  W := 7;
  B := 7;
end;
procedure P5;
var B1, B2: Byte;
begin
  B1 := 7;
  B2 := 8;
end;
procedure P6;
var S: string[10];
begin
  S := 'hi';
end;
procedure P7;
var A: array[1..3] of string[5];
begin
  A[2] := 'hi';
end;
begin
  P1; P2; P3; P4; P5; P6; P7;
  G := 1;
end.
"""
