# Vision: 0D57:55CA pointer-table dispatch

Status: CONFIRMED for the statement shapes (2026-10-20), PARKED for the
unit emission. The span is ordinary Pascal over a 101-element array of
record pointers, two far `var` parameters, and string-expression call
arguments. The unit also addresses absolute data below the modeled host
block, so the complete source stays an OBJ-backed audit copy.

## The claim (structure, not text)

- `G3048` is a 101-element array of pointers at ds:3048h, stride 4.
  Entry 0 is never read by this span; the loop reads entries 1..100.
- Every pointer points at a 38-byte record: `string[8]` at +0 and
  `string[28]` at +9. The host already names the first pointee type
  `T304C`; the array reuses it.
- `A0` is a value string. `A1` is a far `var` Byte and `A2` a far
  `var` Word; the far procedure passes both `var` parameters as
  four-byte far pointers, loaded with `les`.
- The loop looks for an empty `Name` or a matching `Name`, writes the
  fixed code into `Name`, appends a number and `';'` to `Data`, and
  records the hit index.
- The tail builds display strings with `'wstep' + L` and
  `P6912(...)`, passes them to `P1A17`/`P1F34`, and writes the far
  parameters through `WriteLn`.

## The source, in plain terms (shapes only)

    type
      PRec = ^TRec;
      TRec = record Name: string[8]; Data: string[28]; end;
    var
      Tab: array[0..100] of PRec;
      I: Word;
    procedure P(A0: string; var A1: Byte; var A2: Word);
    begin
      A1 := 0;
      A2 := 0;
      if A0 = 'p' then begin
        for I := 1 to 100 do
          if Tab[I]^.Name = '' then begin
            Tab[I]^.Name := Code;
            Tab[I]^.Data := Tab[I]^.Data + Str(...) + ';';
            Break;
          end else if Tab[I]^.Name = Code then begin
            Tab[I]^.Data := Tab[I]^.Data + Str(...) + ';';
            Break;
          end;
      end;
      P1A17('wstep' + L);
      P1F34(P6912(G31DC), 1, 1, L);
      A1 := P66A7(30) + 50;
      A2 := P66A7(20) + 20;
      WriteLn(G5A02, 'Zdobywasz ', A1, ' punkty doswiadczenia');
    end;

Literal spellings, routine names, and the surrounding dispatch are not
claimed.

## Probe evidence

- PT1 in `probes/py/ptrfield_probe.py` compiles a 101-element
  `array[0..100] of ^TRec`, a 1..100 loop, `Tab[I]^.Name = ''`,
  `Name := A`, and `Data := Data + 'x;'`. Its raw output
  (`build/tmp/probe_ptrfield.txt`) has the scaled `mov di,[I] ;
  shl di,1 ; shl di,1 ; les di,[di+BASE]` load, the length-byte
  `cmp byte ptr es:[di],0` empty test, the `+0` insert maxlen 8,
  the `+9` copy/append chain with maxlen 28, and the same branch
  layout as 0D57:55CA.
- PT2 compiles `procedure P(var B: Byte; var W: Word)` and pins the
  far-pointer stores: `les di,[bp+0Ah] ; mov byte ptr es:[di],0`
  for `B := 0`, `les ... ; xor ax,ax ; mov word ptr es:[di],ax`
  for `W := 0`, and immediate forms for other constants.
- The 0D57 sites at 5603h (empty compare), 5670h (data chain),
  56D0h (else-if match), 58C6h (Write of A1), and 589Dh (A1/A2
  stores) match those lowerings instruction for instruction up to
  relocation values.

## Allowed deviations

- Names, literal spellings, table contents, and the surrounding
  dispatch are not claimed.
- The array may be 1-based in the original source; the observed
  counter and base address `Tab[I]` directly, with entry 0 unused.
- `A1`/`A2` may be ordinary typed pointers passed by value; the
  `var` spelling is the recovered far-pointer form and reproduces
  the same `les` stores.
- The audit source uses host-bare `G....` names because the parked
  pass is hosted by the shared record; the final no-carve bundle
  would qualify them.

## Ledger: likely source vs emittable

- Source-likely: a pointer-table lookup, short-string field
  tests/chains, far `var` parameters, and string-expression call
  arguments.
- Emittable: every statement shape above (probes PT1/PT2); the
  0D57 span now reaches 49/49.
- Gap: the unit's low absolute data view. TPC accepts only
  `segment:offset` absolute declarations, which emit ES-relative
  accesses rather than the artifact's direct DS form. The typed-constant
  low unit now reproduces the direct DS form; 0D57 still stays
  OBJ-backed until the unit is wired in and its extra near public
  (P6877) is exported.
- Parked separately: 5DCF append-first live accumulators.
