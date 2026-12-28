# TPC 5.0, 5.5 and 7.0 code generation

Method: P296 to P320 plus four statement batteries (X1 to X4, about 300
statements, one per line; not kept) were compiled with both compilers (static
runner, `/M /GD`, default options, so 7.0 has G-, S+, Q-). X5 covers `case` and X6 is X3
without objects, for 5.0 (built with emu2). `=` means as 5.5. The bytes of each
statement were compared through the MAP line numbers. `lo hi` is a DS address,
`dd` a BP displacement. Only observed statements are covered.

## A. Differences

| # | Source construct | 5.0 bytes | 5.5 bytes | 7.0 bytes |
|---|---|---|---|---|
| 1 | Epilogue of a routine without locals (near, far, unit init, main) | = | `89EC 5D C3` / `CA nn nn` / `CB` | `5D C3` / `CA nn nn` / `CB` |
| 2 | Main begin with S+ | = | `9A System:0000 55 89E5 [83EC nn or 81EC nnnn]`, no check | `9A System:0000 55 89E5 (31C0 or B8 nnnn) 9A StackCheck [83EC nn]` |
| 3 | Unit init begin with S+ | = | `55 89E5`, no check | `55 89E5 31C0 9A StackCheck` |
| 4 | Main end | = | `89EC 5D 31C0 9A Halt` always | `5D 31C0 9A Halt` without main temporaries, else `89EC 5D 31C0 9A Halt` |
| 5 | Load LongInt or pointer, DS (`L:=M`, `P:=Q`, operands) | = | `C406 lo hi 8CC2` (les ax,[m]; mov dx,es) | `A1 lo hi 8B16 lo+2 hi` |
| 6 | Same, local, parameter or function result | locals and parameters as 5.5, but a LongInt or pointer function RESULT is loaded with `8B46 dd 8B56 dd+2` | `C446 dd 8CC2` | `8B46 dd 8B56 dd+2` |
| 7 | Same, through ES:DI | = | `26C445 02 8CC2` | `268B45 02 268B55 04` |
| 8 | Same, indexed array element | = | `C485 lo hi 8CC2` | `8B85 lo hi 8B95 lo+2 hi` |
| 9 | LongInt second operand in CX:BX (`L*M`, `L div M`) | = | `C40E lo hi 8CC3` (les cx; mov bx,es) | `8B0E lo hi 8B1E lo+2 hi` |
| 10 | `-L` (LongInt) | = | `F7D0 F7D2 050100 83D200` | `F7D2 F7D8 83DAFF` |
| 11 | `Abs(L)` | = | call to a System helper | inline `09D2 7907 F7D2 F7D8 83DAFF` |
| 12 | `Abs(I)` | = | `09C0 7902 F7D8` | `99 31D0 29D0` |
| 13 | `I+2`, `I-2`, also Byte operands | = | `050200` / `2D0200` | `40 40` / `48 48` (1 and 3 do not differ) |
| 14 | Integer * Integer, memory operand | = | `F72E lo hi`, `26F72D` (imul) | `F726 lo hi`, `26F725` (mul) |
| 15 | Integer * Integer, register operand | = | `F7EA`, `F7E9` (imul dx, cx) | `F7E2`, `F7E1` (mul dx, cx) |
| 16 | `I*10`, `10*I` | = | `A1 I B90A00 F7E9` | `B80A00 F726 I` |
| 17 | `W*10` | = | `A1 W B90A00 F7E1` | `B80A00 F726 W` |
| 18 | `I*3`, `B*3` | = | `B90300 F7E9` | `8BF0 D1E0 01F0` (si:=ax; shl; add ax,si) |
| 19 | `I*4` | = | `B90200 D3E0` | `D1E0 D1E0` |
| 20 | `W*8` | = | `B90300 D3E0` | `B103 D3E0` |
| 21 | `W div 2`, `W div 4`, `W div 256` | = | `31D2 B9 nnnn F7F1` | `D1E8`, `D1E8 D1E8`, `B108 D3E8` |
| 22 | `B div 2` (Byte widened) | = | `30E4 99 B90200 F7F9` | `30E4 D1E8` |
| 23 | 2D array row index, row of 10 bytes (`M[I,J]`) | = | `A1 I BA0A00 F7E2` | `B80A00 F726 I` |
| 24 | Array index times 6 (add di,si after `D1E7 8BF7 D1E7`) | = | `03FE` | `01F7` |
| 25 | Boolean value of one comparison (`F:=I=J`) | = | `74 04 B000 EB02 B001` (jump if true) | `B000 75 01 40` (jump if false) |
| 26 | Same for `not F`, `S=''`, `Odd(I)`, `I<J`, `I>3` | = | `cc 04 B000 EB02 B001` | `B000 !cc 01 40` |
| 27 | Repeated `les di` for one pointer in one statement (`A:=A+1` on a var parameter, `with` copy) | = | `C47E dd` before each access | second `C47E dd` dropped if ES:DI is still valid |
| 28 | `with P^ do`, `with R do` (var parameter) | = | `les di; 897E dd 8C46 dd+2`, then `C47E dd` before each field access | the 4-byte slot is still reserved in the frame, but no store and no reload in these programs |
| 29 | `with Arr[I] do` | = | `81C7 lo hi 897E dd 8C5E dd+2` (stores DS) then `C47E dd` per access | `81C7 lo hi 1E 07` (push ds; pop es), ES:DI kept |
| 30 | Nested procedure, second access to an outer local | = | `8B7E04` and `368B7D04` repeated for each access | the frame walk is dropped if DI is still valid |
| 31 | Value parameter `string[N]` copied on entry | = | `C47E dd 06 57 8D7E dd 16 57 B8 N 50 9A StrStore` | inline `8CD3 8EC3 8CDB FC 8D7E dd C576 dd AC 3C N 7202 B0 N AA 91 30ED F3A4 8EDB` |
| 32 | Value parameter record, array or 32-byte set copied on entry | = | `C47E dd 06 57 8D7E dd 16 57 B8 size 50 9A Move` (set: SetStore) | inline `8CD3 8EC3 8CDB FC 8D7E dd C576 dd B9 size F3A4 8EDB` (`8DBE dddd` for far slots) |
| 32a | Value parameter `string` (255) copied on entry | = | as row 31 with `B8FF00 50` | inline as row 31 without the clamp: `.. C576 dd AC AA 91 30ED F3A4 8EDB` |
| 33 | `C in ['a','b']`, `['0'..'9','c']` | = | `A0 C 50 BF set 0E 57 9A SetIn 74..` (32-byte literal in CS) | inline compares `3C61 720A 3C62 7706` |
| 34 | `C in D` (32-byte set variable, value parameter) | = | element and address pushed, `9A SetIn` | `A0 C B401 BA2000 9A SetMask 8BFA 8485 lo hi` (`8443 dd` local) |
| 35 | Small set (1 or 2 bytes): constant store | = | literal address, `B8 size 50 9A SetStore` | `C606 lo hi nn`, `C706 lo hi nnnn` |
| 36 | Small set: `S+[k]`, `S-[k]`, `*`, `<=` | = | SetLoad to a 32-byte temporary, union/difference/intersection helper, SetStore | `0C nn`/`0D nnnn`, `24 nn`/`25 nnnn`, `2306 lo hi`, `F7D0 2306 lo hi` in AL/AX |
| 37 | `k in S` with constant k, small set | = | `B0 k 50`, SetLoad, `9A SetIn` | `F606 lo hi mask` |
| 38 | `I in W`, 2-byte set variable | = | SetLoad, `9A SetIn` | `8A0E I 80F910 7311 B80100 D3C0 8506 lo hi` |
| 39 | 4-byte set: `I in L` | = | SetLoad to temporary, `9A SetIn` | `A0 I B401 BA0400 9A SetMask 8BFA 8485 lo hi` |
| 40 | `D:=[]` (32 bytes) | = | copies a 32-byte zero literal from CS with SetStore | `31C0 50 9A SetInit` on a temporary, then SetStore |
| 41 | Set constructor start `[H]` | = | `16 57 9A SetClear` (no argument) | `16 57 31C0 50 9A SetInit` (word argument) |
| 42 | Small set value parameter | = | address passed, 4 bytes (`BF lo hi 0E 57`), copied on entry, `ret 4` | value passed, 2 bytes (`B0 nn 50`), used in place, `ret 2` |
| 43 | R+: `I:=I+J`, `L*2`, `W+1`, `A[I]:=I`, `Y:=X` (same type) | = | widened and checked: `99 BF bounds 9A RangeCheck` | no range check (Q+ is separate in 7.0) |
| 44 | R+: `Chr(I)` stored to Char | = | `30E4 31D2 BF bounds 9A RangeCheck` | no check |
| 45 | VMT slots, no destructor (P318) | no objects | first virtual at `+4`: `FF5D 04` | first virtual at `+8`: `FF5D 08` |
| 46 | VMT slots, more methods (X3) | no objects | `FF5D 04`, `FF5D 08` | `FF5D 08`, `FF5D 0C` |
| 47 | `Dispose(P, Done)`, flag argument | no objects | `B0FF 50` | `B001 50` |
| 48 | VMT header in DS | no objects | 4 bytes (size, -size) | 8 bytes. Rows 45 and 46 follow from it |
| 49 | First program variable in DS, no typed constants | `003C` | `003E` | `0050` or `0052` in P296 to P315 and X1, higher if more of System is linked |
| 50 | `New(P)`, `GetMem(P,n)` | `BF p 1E 57 B8 n 50 9A` (address of P passed, helper stores) | `B8 n 50 9A A3 p 8916 p+2` (pointer returned in DX:AX) | as 5.5 |
| 51 | `Dispose(P)`, `FreeMem(P,n)` | `BF p 1E 57 B8 n 50 9A` (address of P) | `FF36 p+2 FF36 p B8 n 50 9A` (value of P) | as 5.5 |
| 52 | `case` on Byte, ShortInt, `Ord(..)`, Word ranges | see section D | see section D | as 5.5 |
| 53 | N+: real constants `D:=1.5`, `C:=5` in CS | 10-byte Extended: `CD3C 9B2E lo hi` | shortest exact form, here Single: `CD3C 9906 lo hi` | as 5.5 |

Rows 5 to 9 are the most frequent. In 5.5 `C4 /r` to AX or CX followed by `8CC2` or
`8CC3` is a 4-byte value load and not a pointer dereference. A bare `C43E`
or `C47E` remains the pointer load in both compilers.

## B. Same in 5.0, 5.5 and 7.0 (checked), unless a row above says otherwise

- Register moves: `mov dx,ax` is `8BD0`, `mov cx,ax` `8BC8`, `mov di,ax` `8BF8`,
  `mov ax,cx` after a LongInt mod `89C8`. The `8BD0` form is NOT a 5.5 marker
  in these programs. The `add di,si` form (row 24) is one.
- `shl`/`shr` by a constant: 1 is `D1E0`/`D1E8`, 2 and more is `B9 nnnn D3E0`.
  Only multiplication and division differ (rows 19 to 21).
- Entry of procedures: `55 89E5 B8 nnnn 9A StackCheck 83EC nn` with S+ and
  locals, `31C0 9A StackCheck` without, `55 89E5 83EC nn` with S-.
- Epilogue of routines with locals: `89EC 5D`.
- `Inc`/`Dec`, constant stores, zero stores, sign and zero extension, Word and
  Integer `mod`, signed `div`, and/or/xor/not, for, while, repeat, if, case.
- `A and B`, `A or B` as a stored value (several exits):
  `B000 EB02 B001` in BOTH. Row 25 applies to single comparisons only.
- Real: register triples AX:BX:DX and CX:SI:DI, constants, pushes and pops.
- String assignment, concatenation and comparison call sites, Str, Val, Copy.
- Text and file I/O call sites, `inline`; New, Dispose, GetMem, FreeMem only between 5.5 and 7.0.
- A constructor returns Self with `C446 06 8CC2` in BOTH (7.0 keeps the `les` here).
- N+ code (8087 emulator interrupts) in the 15 statements of X4.
- Constructor entry: `BF vmt 9A Construct 74 nn`. Static link: `55` before a
  nested call, access through `8B7E04 36..`.

## C. Consequences for a profile

- A 5.5 program is recognized by main without a stack check after `55 89E5`
  and by `89EC 5D 31C0 9A` in a main without temporaries.
- Both reserve the 4-byte `with` slot. Only 5.5 writes and reads it here, so
  `897E dd 8C46 dd+2` (or `8C5E`) marks a compiler temporary, not a variable.
- 5.5 needs 32-byte set temporaries for small sets too, so the frame differs.
- String and set literals: 5.5 stores every set literal as 32 bytes in CS and
  emits an empty one too, so the constant prefix of a routine is longer.
- System helper offsets depend on smart linking in both. Match by body.

## D. The `case` selector in BUBBLE.EXE

Checked with `emu2 TPC.EXE /B [/GD]`, stock TPC 5.0 in tools/tp50.
Before the selectors kept their type, all differing instructions in P024C, P0DFC, P0E86, P1228,
P2696 and P3203 had the same cause: the type of the `case` selector.

| Procedure | First difference (control / generated, 5.0) | Control source | Generated source |
|---|---|---|---|
| P024C +16 | `3C31` / `30E4 3D3100` | `case ReadKey of '1':` | `case Ord(Crt.ReadKey) of 49:` (3 cases) |
| P0DFC +6 | `3C79` / `30E4 3D7900` | `case ReadKey of 'y','Y':` | `case Ord(Crt.ReadKey) of 121, 89:` |
| P0E86 +4 | `3C00` / `30E4 3D0000` | `case <Boolean> of False:` | `case B067F of 0:` |
| P1228 +8 | `3C00` / `30E4 3D0000` | `case <Boolean> of False:` / `True:` | `case B067F of 0:`, `case L0001 of 1:` |
| P2696 +7 | `3C4B` / `30E4 3D4B00` | `case ReadKey of #75:` | `case Ord(Crt.ReadKey) of 75:` |
| P3203 +8 | `3C00` / `30E4 3D0000` | `case <Boolean> of False:` | `case B067F of 0:` (2 cases) |

What each compiler emits after loading the selector:

| `case` selector | 5.0 | 5.5 and 7.0 |
|---|---|---|
| Char, Char subrange, Boolean, enumeration, `Char(B)`, `Chr(B)`, `Boolean(B)`, Char or Boolean function | `3C nn`, ranges `72`/`77` | `3C nn`, ranges `72`/`77` (Char subrange type: `7C`/`7F`) |
| Byte variable, array element, `P^`, function, `Ord(Char)`, `Byte(Char)`, `Lo(W)`, `B and 7` | `30E4 3D nnnn`, ranges `7C`/`7F` | `3C nn`, ranges `72`/`77` |
| ShortInt, `1..9` subrange, `Ord(Boolean)`, `Ord(enum)` | `98 3D nnnn`, ranges `7C`/`7F` | `3C nn`, ranges `7C`/`7F` |
| Word | `3D nnnn`, ranges signed `7C`/`7F`. Label 40000 is error 112 | `3D nnnn`, ranges unsigned `72`/`77` |
| Integer, `B+1` | `3D nnnn`, `7C`/`7F` | same |

Ranges were tested for variables only; the other selector forms had single
labels.

So in a 5.0 program `A0/8A.. 3C nn` means a Char, Boolean or enumeration
selector, never a Byte or `Ord` one. `if` comparisons do not have this
difference: `if B=1`, `if Ord(F)=97` (F a Char function) give the same bytes in all three.

**Check.** Only this was changed in a copy of the generated source:
`case Ord(Crt.ReadKey) of 49:` to `case Crt.ReadKey of #49:`,
`case B067F of 0:` to `case Char(B067F) of #0:`, `case L0001 of 1:` to
`case Char(L0001) of #1:`. Results:
- TPC 5.0: the EXE is identical to the EXE of the control. The main segment
  (17549 bytes) equals corpus/BUBBLE.EXE including all DS addresses.
- TPC 5.0 with `/DORIGINALDS` (the switch already emitted in U0449): the whole
  load image equals corpus/BUBBLE.EXE, 0 differing bytes, same file size
  (41296). Only the MZ relocation table differs: the 473 entries have the
  same linear addresses but other segment:offset pairs and order.
- TPC 5.5: the EXE is identical to that of the control, so 5.5 is unaffected.
