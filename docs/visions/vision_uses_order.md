# Vision: main uses order from startup init calls

Status: LANDED (2026-11-11). The startup init-call run is the link post-order,
so it constrains the program's uses order; the recovery adopts it only when the
raw-graph prediction reproduces the original paragraph map exactly, else the
descending-paragraph heuristic stands. BOMBKI and MONSTRAM adopt (order
identical to the heuristic); OTCHLAN and DIGIWARR decline for documented
structural reasons. Five of five corpus bundles are byte-identical before/after.

## The claim (structure, not text)

- TPC inits in uses order deps-first and links in reverse init order (probes
  ORD/ORDEXT, LINKORDER). The main prologue opens with the System init call,
  then one relocated far call per uses-unit with an init section, up to the main
  frame (segments.startup_init_order reads this run; init-less units get no
  call).
- The measured run outranks inferred edges: a relocation-derived dependency that
  contradicts it is spurious, not a uses edge, so placed pairs never constrain
  the merge. Both interface and implementation edges order inits (probe
  IO_IMPL), so both constrain; a deadlocked merge retries over interface edges
  only (implementation edges are the cycle-breakers).
- The prediction models what TPC sees: the raw emitted graph, unfiltered.
  Adoption needs the predicted link order to equal the original paragraph map
  exactly, plus the measured run preserved in the predicted post-order. Data
  safety is not modeled (no chain rule pinned); the trial link arbitrates bytes.
- Adoption implies the heuristic order: a predicted map match forces every
  non-cycle edge upward, which is exactly when the descending scan merges
  cleanly.
  The evidence can confirm the heuristic or decline it; it cannot beat it. The
  true textual order is already emitted today (heuristic plus _fix_link_order,
  and the data layout verifies it: data follows the uses clause per the Q1
  probe).

## Per-game verdicts (observed)

- BOMBKI: adopts. Chain is upward, merge is descending, prediction matches, no
  fixup reorder follows. End-to-end pin:
  test_bombki_main_uses_follows_evidence_order.
- MONSTRAM: adopts. Independent units, merge is descending, prediction matches.
- OTCHLAN (and CRACKED): declines. Full constraints deadlock on the
  17C6/D57/13ED cycle; the interface-only retry merges but mispredicts.
  Structural: the cycle pair carries no init signal (only Crt is placed), so no
  init evidence can order it; the raw graph needs the fixup edges.
- DIGIWARR: declines. Merge is descending, but the raw-graph prediction
  mispredicts: TPD1A2A's implementation edge to TPD0176 is a guest-host artifact
  (no relocation from 1A2A to 0176 exists; the emitted source names nothing from
  it). Follow-up: drop unreferenced guest edges (TODO section 3); the main order
  stays data-pinned, only synthetic unit edges go.

## Probe evidence

- `probes/py/linkplace_probe.py` (green under 7.01 and 7.0): reversed uses link
  first (control); $L order rules OBJ placement inside the holder CODE segment
  (MAP has no OBJ entries; image magic readout); renamed SEGDEF fails with Error
  51 (naming cannot perturb); ACBP byte/word/para link at identical offsets
  (alignment inert). Needs make_binary_object segment_name/acbp.
- `probes/py/initorder_probe.py` (green under 7.01 and 7.0): independent uses
  init in clause order both ways round; interface deps init first; IO_IMPL gives
  [UBM, UAM], so implementation edges order inits too.

## Deliberate boundaries

- No data-order model: adoption never changes bytes on corpus (adoptions
  coincide, declines fall back), and any future adopting deviation must pass the
  trial link.
- No edge surgery here: the DIGIWARR decline needs emission changes, gated
  separately.
- No cycle post-order semantics: OTCHLAN's pair is information-free from init
  evidence; fixups remain the mechanism.
