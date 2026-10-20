# Vision: folded 1-based record tables

Status: CONFIRMED (2026-10-20). The code is ordinary Pascal over a
1-based array of packed records. The compiler folds one stride into
every scaled field address, so the generated displacement is
`true_base + field_offset - stride`, not `true_base + field_offset`.
The source declares the array at its true base; the folded address is
a compiler choice, not a source-level array origin.

## The claim (structure, not text)

13ED keeps 40 records of 22h bytes at ds:31EAh. Code adds 31C8h,
31C9h, 31CAh, and 31E9h to `I*22h`. The true base is one stride past
each folded address, the fields are `A,B: Byte; S: string[30];
F: Byte`, and the 1-based source index becomes `I - 1` in the
declared `[0..39]` model.

17C6:0721 keeps 210 records of 0Fh bytes at ds:46D0h. The folded
addresses are 46C1h/46C3h/46C5h/46C7h; the fields are Words at
+0/+2/+4 and string[8] at +6. The first loop writes B, S, A, C in
that order for `I = 1..200`; a later loop writes `A := 20 * B` for
the same range and resets elements 200..209 elsewhere.

## The source, in plain terms (confirmed by probes)

    type TRec = record A, B, C: Word; S: string[8]; end;
    var T: array[1..210] of TRec;
        I: Byte;
    begin
      I := 1;
      while I <= 200 do begin
        T[I].B := 2;
        T[I].S := 'ks332;';
        T[I].A := 40;
        T[I].C := 0;
        I := I + 1;
      end;
      I := 1;
      while I <= 200 do begin
        T[I].A := 20 * T[I].B;
        I := I + 1;
      end;
    end;

Probe R3 in `probes/py/recordfold_probe.py` compiles this shape under
TP 7.01 and reproduces the artifact lowering: `mov dx, 0Fh ; mul dx`
for the stride, `[di + 41h]` for field A, `[di + 43h]` for B,
`[di + 45h]` for C, `add di, 47h` for the string destination, and the
immediate-first `mov ax, 14h ; mul word ptr [di + 43h]` read.

## Allowed deviations

- Literal spellings and the surrounding routine are not claimed.
- The array capacity and the loop bound may differ; only the field
  displacements, stride, and statement shapes are claimed.
- The source may use `for` or `while`; the emitted counter update and
  bound test are the same shape under this compiler.
- Direct field writes and indexed field writes are both ordinary
  record-element assignments; the artifact does not distinguish them
  beyond the address form.

## Ledger: likely source vs emittable (now equal)

- Source-likely: a 1-based packed-record array with scalar and string
  fields.
- Emittable: exactly the folded displacements and the `I - 1`
  element spelling plus one-stride subtraction.
- Gap: none for these rows. Word-only records still use scalar names
  in the main block because no string field forces the carve; a
  future word-only conversion can extend the same rule.
