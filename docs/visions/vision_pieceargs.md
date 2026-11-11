# Vision: caller args for parameterized splices

Status: CONFIRMED (2026-11-11); bare arm LANDED
(2026-11-11); args arm PARTIALLY LANDED
(2026-11-11: Byte actuals, main-body global
strings, self-recursion rename). Six of the ten
argument sites convert; PREFIX_14 stays BASM on
arity, PREFIX_1F on the frame model (see Gap).
The callee headers are recovered
(PREFIX_14/17/1F/26). Probes PC1/PC1S/PCA1/
PCA1B/PCA1C/PCA2/PCA3 pin the lowerings under
7.01 and 7.0 (19 sites observed in both bundles;
the TODO's 20 is stale by one).

## The claim (structure, not text)

- A17 (LANDED): `mov al, [cell] ; push ax ;
  call PREFIX_17` is `PREFIX_17(Byte(cell))` -
  a Byte param fed from an Integer global
  (G587C, unit-owned; no byte view exists) or a
  Word frame local (L2906). The cast lowers
  without cleaning AH (probes PCA1/PCA1C); the
  mid-run site splits and its orphaned jbe falls
  back to data.
- A26 (LANDED): `mov di, NNh ; push ds ; push
  di ; call PREFIX_26` (main body) is
  `PREFIX_26(G027C)` - a value string param fed
  from a global, no caller-side copy loop
  (probe PCA2); `lea di, [bp-600h] ; push ss ;
  push di ; call PREFIX_26` (self-recursion) is
  `PREFIX_26(L1536)` (probe PC1S pins the
  backward E8 to the frame head).
- A1F (PARKED): `lea di, [bp-100h] ; push ss ;
  push di` twice + call would be `PREFIX_1F
  (L256, L256)` - value and var string params
  aliased to the same frame local (probe PCA3
  pins the double lea-push) - but depth 256
  has no declared local, so both sites stay
  BASM until the frame model partitions it.
- Bare (LANDED): a lone `call` with no pushes
  is `PREFIX_NN;` regardless of wrapper
  position (PC1 pins the lowering; position is
  layout, not codegen). The arm splits the run
  around the call: content halves keep a block
  each, note-only halves unwrap, no line drops.

## The source, in plain terms (shapes only)

    PREFIX_17(Byte(G587C));
    PREFIX_26(G027C);
    PREFIX_1F(L256, L256);
    TPD_CODE_PREFIX_04;

## Probe evidence

- PCA1/PCA1B/PCA1C/PCA2/PCA3/PC1S in
  `probes/py/piececall_probe.py` compile the
  caller shapes. Their raw output must show the
  game skeletons (opcodes + addressing modes,
  addresses aside) with the pushes adjacent to
  the call.

## Allowed deviations

- Which cell each push names (main/frame/unit);
  the row resolves names, the probe pins shapes.
- Value/var aliasing (A1F passes one local
  twice); the row trusts the callee header.
- Call direction stays earlier-piece-or-self;
  the row never touches later pieces, offsets,
  or the 62 far main-to-unit calls.

## Ledger: likely source vs emittable

- Source-likely: plain calls with the recovered
  headers' arguments.
- Emittable: the same; the row consumes pushes
  plus call as one span.
- Gap: a bare call whose split would strand a
  label relationship stays BASM (DIGIWARR's
  PREFIX_01: jumps before, label after);
  same-side labels convert with their half.
  PREFIX_14's two sites stay BASM (they push 6
  bytes against `ret 8`: a partially-fed call
  no header can take). PREFIX_1F's two sites
  stay BASM (their depth-256 frame string has
  no declared local).
- Not claimed: which of the 19 the row flips
  before the census runs; the probes decide per
  shape.
