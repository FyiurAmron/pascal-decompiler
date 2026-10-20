# Vision: pre-entry demand span 16CF

Status: CONFIRMED for the parameter frame and statement shapes
(2026-10-20), PARKED for unit emission. The span is the
102-byte-parameter procedure at 13ED:16CF. It converts whole, but
the host calls it and it names host globals, so the uses cycle keeps
the unit OBJ-backed. The full source rides the wrapper audit comment.

## The claim (structure, not text)

- `retf 66h` pops 102 argument bytes: 11 two-byte value slots and
  20 four-byte far pointers.
- The declaration order tiles `+0x06 .. +0x6B` from the caller
  pushes. The first eleven slots are `Byte`, `Integer`, and `Word`
  values; the rest are strings, far `var` scalars, and pointers.
- The two four-byte holes carry no scalar access. `+0x06` appears
  only as a far pointer loaded with `les` and passed to `P0573`;
  `+0x0A` is unaccessed. Caller evidence covers both with far
  pushes, so shape-only recovery emits `Pointer` for `+0x0A`.
- The body copies four string parameters into frame temporaries,
  rewrites strings through `P0573`/`P5DCF`, updates far `var`
  scalars, and branches on the trailing character. Some rows stay
  BASM because their destination types are not fully refined.

## Caller evidence

- A verified pre-entry stream contains a 51-word `lcall` to
  13ED:16CF at linear 4F33h. Its push total matches `retf 66h`.
- The push sequence covers every slot, including the two unused
  four-byte holes. This is the caller evidence that fixes the frame
  size; no kind is guessed from the `retf` immediate alone.
- Shape-only parsing accepts the scaled record-field pushes:
  `mov al,[bp+4] ; xor ah,ah ; mov dx,STRIDE ; mul dx ;
  mov di,ax ; push word [di+BASE]` and the matching
  `add di,BASE ; push ds ; push di`.

## Probe evidence

- R4 in `probes/py/recordfold_probe.py` compiles a Byte index over
  a stride-15 record array and a call taking a record Word field
  and a far record. Its raw output has both shape-only arms:
  `mov al,[bp-1] ; xor ah,ah ; mov dx,0Fh ; mul dx ; mov di,ax ;
  push word [di+41h]` and `add di,41h ; push ds ; push di`.
- The verified 16CF call site matches those lowerings up to its
  stride, base, and frame displacement.
- Census: 13ED 15/15. Before the caller shapes were parsed, 16CF
  stopped at the first scaled argument and the unit read 14/15
  with gate `recover`.

## Allowed deviations

- Names, literal spellings, table contents, and the surrounding
  dispatch are not claimed.
- The `+0x06` value slot currently emits as `var Word` because the
  slot is accessed. The body treats it as a far pointer passed to
  `P0573`; the exact source type is open and does not affect linked
  bytes while the unit is parked.

## Ledger: likely source vs emittable

- Source-likely: a far procedure with 11 value slots and 20 far
  pointers, four copied string parameters, string rewriting, and
  far `var` scalar stores.
- Emittable: every span statement shape; 13ED reaches 15/15 and
  its full source is preserved in the audit comment.
- Gap: the OBJ unit-base external. The host uses cycle blocks the
  fallback path, and a per-owner decode reaches the compiler but not
  the linker. The bytes at 13ED:0015 are P0015's `WriteLn` body: the
  20-byte literal occupies 13ED:0000..0014, and the prologue starts at
  0015. There is no separate init section, and the TPU entry 0 has no
  init block. 0D57.OBJ keeps an undefined external to `TPDR13ED`; a
  byte-neutral public alias (or equivalent unit-base symbol) is the
  next gate.
- Parked reason banner: `host uses cycle` (not the absolute-data
  reason used by 0D57 and 17C6).
