---
name: hypothesis-vision-reverse-engineering
description: Reverse-engineer unknown sources to exact outputs by guessing the
  source first (vision files), proving structure with experiments, and
  verifying with independent gates. Use when outputs must match a reference
  bit-for-bit and reasoning alone keeps failing.
---

# Hypothesis-Vision Reverse Engineering

When outputs must match an unknown reference exactly, guess the source first
and prove it with experiments, using reasoning to suggest, never to conclude.

1. **Read the artifact in its own language.** Describe what the output means,
   not how it is encoded. Encodings come later.
2. **Write the vision first.** A short file stating the hypothesized source in
   plain terms, with its allowed deviations marked. A vision is a structural
   claim of similarity, never an identity claim.
3. **Confirm the narrow hypothesis.** Test "this region is an X containing a
   Y", never "this exact text reproduces the bytes". A mismatch refutes text,
   not structure.
4. **Probe to decide, reason to suggest.** Reasoning proposes mechanisms and
   designs the experiments; only measurement closes them. Small batteries, raw
   outputs, no memory of what "should" happen.
5. **Treat near-misses as signal.** One unit off means almost there: perturb
   slightly along every axis (order, types, polarity, splits, versions,
   contexts) until bytes match or the space is exhausted.
6. **Use the oracle sparingly and precisely.** Confirm narrow structural
   claims; keep the deriving on your side.
7. **Verify with independent gates.** One check per invariant (content,
   linkage, regressions). No commit until all green.
8. **Record honestly.** Unreproduced is unreproduced, not falsified.
   Falsification closes the candidate space: it shows why each alternative is
   impossible, not just that the tried ones failed. Until then, park the item
   with its open question stated.

## Examples
- A control-flow nest resists all structural rows: write the flat membership
  test as a vision, confirm the shape with the reference-holder, reproduce its
  threading with a probe battery, then implement the row. The output matches
  the guess character-identical.
- A 1-byte miss against the vision: fuzz operand order, casts, types, and
  toolchain versions in small rounds instead of abandoning the hypothesis. The
  miss marks the exact open question (one widening byte, one relocation
  segment).
- A green gate that hides a real defect (masked relocations): only the full
  link arbitrates linkage, so every new call shape gets its entry in the
  verification harness alongside the row.

## Guidelines
- To widen the search space for the vision and its derivatives, consider
  previously unused and unexplored language constructs and keywords.
- Keep two ledgers apart: what the source likely is versus what the pipeline
  can emit, differing by measured units.
- Keep increments narrow (observed shapes only), weak (fail back to today's
  behavior), and proven (every gate green).
- Name each induced rule's evidence; distrust it beyond that set. The moment a
  probe contradicts the rule, shrink the rule, not the data.
- Audit negative results: check what was filtered, truncated, or assumed (raw
  bytes, not display mnemonics) before concluding absence.
- Answer literally and briefly; no extended actions or tangents. When
  corrected, state the failure in one sentence and continue.
