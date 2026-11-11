# Vision: caller args for parameterized splices

Status: CONFIRMED (2026-11-11); bare arm LANDED
(2026-11-11). Ten OTCHLAN.PAS sites push
arguments before a near call to a parameterized
`TPD_CODE_PREFIX_XX` splice and stay BASM; nine
bare calls convert to Pascal (the bare arm splits
their runs). The callee headers are recovered
(PREFIX_14/17/1F/26); the caller side renders
bare calls against them, args pending. Probes
PC1/PCA1/PCA1B/PCA2/PCA3 pin the lowerings under
7.01 and 7.0 (19 sites observed in both bundles;
the TODO's 20 is stale by one).

## The claim (structure, not text)

- A17 (4111/4125/5265): `mov al, [587Ch] ;
  push ax ; call PREFIX_17` is `PREFIX_17(Byte
  (G587C))` - a Byte param fed from an Integer
  cell (G587C is unit-owned; no byte view
  exists). The cast must lower without cleaning
  AH (probe PCA1).
- A26 (4897/6056/6245): `mov di, NNh ; push
  ds ; push di ; call PREFIX_26` is `PREFIX_26
  (G027C)` - a value string param fed from a
  unit-owned global, no caller-side copy loop
  (probe PCA2).
- A1F (4849/4975): `lea di, [bp-100h] ; push
  ss ; push di` twice + call is `PREFIX_1F
  (L256, L256)` - value and var string params
  aliased to the same frame local (probe PCA3).
- Bare (1800-1802/2566/2889/3302/4065/4936/
  4976): a lone `call` with no pushes is
  `PREFIX_NN;` regardless of wrapper position
  (PC1 pins the lowering; position is layout,
  not codegen). The arm splits the run around
  the call: content halves keep a block each,
  note-only halves unwrap, no line drops.

## The source, in plain terms (shapes only)

    PREFIX_17(Byte(G587C));
    PREFIX_26(G027C);
    PREFIX_1F(L256, L256);
    TPD_CODE_PREFIX_04;

## Probe evidence

- PCA1/PCA2/PCA3 in `probes/py/piececall_probe.py`
  compile the three caller shapes. Their raw
  output (`build/tmp/probe_piececall.txt`) must
  show the game skeletons (opcodes + addressing
  modes, addresses aside) with the pushes
  adjacent to the call.

## Allowed deviations

- Which cell each push names (main/frame/unit);
  the row resolves names, the probe pins shapes.
- Value/var aliasing (A1F passes one local
  twice); the row trusts the callee header.
- Call direction stays earlier-piece-only; the
  row never touches later pieces, offsets, or
  the 62 far main-to-unit calls.

## Ledger: likely source vs emittable

- Source-likely: plain calls with the recovered
  headers' arguments.
- Emittable: the same; the row consumes pushes
  plus call as one span.
- Gap: a bare call whose split would strand a
  label relationship stays BASM (DIGIWARR's
  PREFIX_01: jumps before, label after); same-side
  labels convert with their half (2566/3302
  link byte-perfect, so the label-adjacent park
  is lifted). PREFIX_14's computed and separated
  args stay BASM (a real store sits between its
  pushes).
- Not claimed: which of the 19 the row flips
  before the census runs; the probes decide per
  shape.
