# Vision: 17C6:1AD0 keyboard-map dispatch

Status: CONFIRMED for the statement shapes (2026-10-20), PARKED for the
unit emission. The span is ordinary Pascal over three one-dimensional
short-string tables, a 1-based record table, and four global counters.
The generated code also addresses absolute data below the modeled host
block; those views cannot link byte-identically under stock TPC, so the
complete source stays an OBJ-backed audit copy.

## The claim (structure, not text)

- `K0000` is 98 string[1] elements at ds:0000h, `K002E` is 75
  string[1] elements at ds:002Eh, and `K005B` is 35 string[2]
  elements at ds:005Bh. The code scales by 1, 1, and 2 and adds those
  bases.
- Word counters sit at ds:586Ah, 586Ch, and 5870h; ds:586Eh is a
  fourth counter. The first two are already named by the host model.
  5870h falls inside a host gap.
- The record table is the 210-element stride-15 array at ds:46D0h
  described in `vision_recordfold.md`; the code's folded field base
  is 46C7h.
- The routine builds a map character from the tables, compares the
  selected record string against a literal, and rewrites matches.

## The source, in plain terms (shapes only)

    var
      K0: array[0..97] of string[1];
      K1: array[0..74] of string[1];
      K2: array[0..34] of string[2];
      I, J, K: Word;
      T: array[1..210] of record A, B, C: Word; S: string[8]; end;
      M: string;
    begin
      M := K0[I] + K1[J] + Local + K2[K] + ';';
      if T[I].S = 'le345;' then T[I].S := 'ld345;';
      if F('a', M) or F('Z', M) then ...
    end;

The literal spellings, routine names, and surrounding dispatch are not
claimed.

## Probe evidence

- EXPR9 in `probes/py/strexpr_probe.py` compiles
  `L := KA[I] + KB[J] + M + KC[K] + ';'; T[I].S := L;`. Its raw
  output (`build/tmp/probe_strexpr.txt`) has the copy definer, four
  appends, factor-2 `shl di, 1` arms, the factor-3
  `mov si, di ; shl di, 1 ; add di, si` arm, and the record insert.
  17C6:202Bh matches that lowering instruction for instruction up to
  relocation values.
- EQB in `probes/py/tableidx_probe.py` compiles the folded 1-based
  record comparison. Its raw output
  (`build/tmp/probe_tableidx.txt`) has
  `mov ax, 0Fh ; mul word [I] ; mov di, ax ; add di, 47h`,
  the DS string arm, the CS literal arm, the equality helper, and
  `jne`. 17C6:1AD0's dispatch rows match.
- BCT2 in `probes/py/boolcall_probe.py` compiles the short-circuit
  Boolean or-chain. Its raw output (`build/tmp/probe_boolcall.txt`)
  has the first `or al, al ; jne body` and the second
  `or al, al ; je join`. 17C6:215Eh matches.

## Allowed deviations

- Names, literal spellings, table contents, bounds, and the dispatch
  body are not claimed.
- The absolute aliases `K0000`, `K002E`, `K005B`, and `W5870` are a
  reconstruction device, not the original declarations.
- The counters may be Integer rather than Word; the observed loads,
  stores, and table scaling are identical.

## Ledger: likely source vs emittable

- Source-likely: ordinary indexed short strings, a 1-based record
  array, a four-arm `+` chain, and literal equality dispatch.
- Emittable: every statement shape above (probes EXPR9, EQB, BCT2).
- Gap: the low absolute data view. TPC accepts only `segment:offset`
  absolute declarations, which emit ES-relative accesses rather than
  the artifact's direct DS form. A typed-constant prototype now
  reproduces the direct DS form (see `low_data_unit_source` and
  `probes/py/lowunit_probe.py`); 17C6 still stays OBJ-backed until that
  unit is wired into the per-owner link. See
  `docs/implemented-features.md`.
- Not claimed: the append-first live-accumulator shape at 5DCF.
