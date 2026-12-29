# Standalone Rust test alignment proposal

Historical: 787 of the 796 pairs below now have fully compatible tests. See
[the census section](rust-porting-todo.md#standalone-test-census).

This source review covers all 796 partially compatible pairs in the
[standalone test census](rust-test-census.tsv): 468 Python core cases and 328
Python extra cases. Each pair is listed once, in the order of the Python rows.
Parameterized cases retain their ledger IDs. The source links identify the test
definitions; where a test delegates to a fixture, macro, or shared runner, its
contract includes what that helper actually asserts.

## Implementation order

1. **Restore the test contract first.** Match inputs, entry point, configuration,
   and Python assertions. Retain useful Rust-only checks as separate assertions
   or tests. If an exact assertion fails, record the observed mismatch and mark
   the failing contract explicitly, with a reason and a way to run it. Do not
   make the test pass by weakening the assertion or changing the route under
   test. These proposals are based on source inspection; they do not establish
   new runtime failures or change the census grades.
2. **Keep standalone Cargo tests independent of Python.** Hand-written cases
   can use native fixtures with the same inputs and full expected results.
   Keep corpus replays for fast regression coverage. Where Python computes a
   fresh answer, add an opt-in comparison outside Cargo's standalone test run.
   Use one Python-side driver and shared test-only native runners by family.
   Evaluate both implementations on the same inputs and configuration, and
   compare full outputs, including misses, in the reference test's domain.
   Keep new native instrumentation under `#[cfg(test)]`. Exercise Python
   accelerator dispatch and extension argument conversion in the Python
   extension suite; a standalone test cannot cover those boundaries. If an
   entire mapped test is inapplicable to standalone, retain its explicit no-op
   with the reason in the test body.
3. **Keep source and compiler checks distinct.** A main-only source assertion
   must exercise that route with its reference defaults. A unit declaration or
   a byte-identical link cannot answer a main-source assertion. Keep compiler
   and emulator tests opt-in on Rust. Preserve cheap frozen replays in core and
   run new live corpus comparisons in the extra tier. Check selection and
   assertion parity separately when updating the census.

The tier columns differ for 334 of these pairs: 320 Python extra cases run in
Rust core, eight Python extra cases are Rust opt-ins, and six Python core cases
are Rust opt-ins. These differences are scheduling facts from the ledger. The
proposed live comparisons and compiler checks should run in explicit jobs
without moving the existing fast coverage out of core.

## Shared test work

- **Matcher and helper replay:** Use the existing replay layouts to pass
  arguments to Rust in batches. Have the external driver evaluate the current
  pure Python reference and native runner on the same invocation records.
  Preserve distinctions such as absent versus empty maps, bounds, offsets,
  flags, return values, mutations, and explicit misses where the reference
  observes them. Report the first mismatch with the test ID, fixture, and
  invocation index. Comparing only the number of hits or regenerating the
  oracle from Rust would lose the reference assertion. Where a recommendation
  calls for a live probe comparison, reuse the linked pytest case as the
  input and oracle producer. Compare the standalone native result as well as
  the extension result where the native operation exists. The extension leg
  alone verifies argument conversion and routing; rerunning it alone does
  not close a standalone coverage gap.
- **Stage capture:** Reuse the session-scoped
  [Python capture](../tests/shared_capture.py#L17) and the
  [Rust test capture](../tests/native_helpers/live_capture.rs#L38) where the
  reference runs the full reconstruction path. Separate replaying a stage on
  identical arguments from checking that the live pipeline supplies those
  arguments. For the latter, compare records keyed by their structural
  origin and context; report missing or extra invocations as differences.
  Share each corpus reconstruction across tests that use the same route.
- **Corpus source and compiler checks:** Restore literal, count, scope, and
  negative assertions against the same artifact and file section. Share
  bundle and main-only fixtures only within their matching input, config,
  sibling-TPU availability, and verification policy. For link tests, preserve
  the compiler version, the input-EXE comparison, and each required ledger,
  sidecar, or unit-artifact assertion at its original scope.

When implementing a batch, first run its reference tests, then run the
standalone tests and the opt-in paired driver where applicable. Change a grade
only once the replacement exercises the missing assertion, including its
configuration or failure case. Check Python collection and Rust test listing
for one-to-one coverage, including individual parameters and opt-ins.

## Reading the review

Jump to [accelerators](#accelerators-and-m1-1-76),
[general and compiler tests](#common-bombki-digiwarr-and-compiler-checks-77-164),
[OTCHLAN](#otchlan-source-checks-165-261),
[S1a](#s1a-cases-262-341),
[S1b helpers](#s1b-span-conversion-and-helpers-659-717), or
[nesting and S2-S6](#s1b-nesting-rows-and-stages-s2-s6-718-796).

The accelerator and S1a sweeps generally check native decode counts and
digests across three images, then the first 1,000 positions and every 13th
thereafter. Individual entries specify other sampling, distinct settings,
and whole-image comparisons. Native edge replays deserialize instruction
fields and compare typed outcomes or caught panics. The reference direct
probes exercise `Insn` to `SpanView` and, where used, `HelperShape` and map
conversion. Preserve recursive type and value equality where the Python
`check` helper requires it. Preserve an explicit Python exception at the
probe boundary independently of the corresponding native error or panic.

## Review by mapped test

### Accelerators and M1 (1-76)

Use the same inputs and require normal return except for explicit error pins.
Keep Python shim, environment, and stats checks in the extension job; those
components are absent from the standalone command. Corpus samples are the
first 1,000 positions then every 13th unless the row specifies otherwise.

1. [`test_word_const_assign_battery`](../tests/test_accel.py#L29) /
   [`word_const_assign_battery`](../tests/native_inputs.rs#L69):
   Rust pins all 12 outcomes. Compare the native leaf with current Python on the
   same stores and misses. Exercise the shim in explicit enabled and disabled
   runs as a separate routing check.

2. [`test_word_const_assign_corpus_sweep`](../tests/test_accel.py#L53) /
   [`word_const_assign_corpus_sweep`](../tests/native_corpus.rs#L113):
   Rust pins decode and hits. Use fresh streams from all three MZ images and
   compare native and Python at every instruction, including misses; require
   more than 10,000 comparisons.

3. [`test_accel_fallback_when_disabled`](../tests/test_accel.py#L70) /
   [`native_accel_routing::accel_fallback_when_disabled`](../tpdecomp/src/span.rs#L82):
   Native tests an injected `0`; set the actual env var with extension available
   and spy on fallback returning `(0x50, 5)`.

4. [`test_adv_chain_sweep`](../tests/test_accel_m1.py#L123) /
   [`m1_adv_chain_sweep`](../tests/native_remaining_sweeps.rs#L319):
   Frozen advance results; compare zero, one byte, and exact
   up-to-three-instruction lengths per sample.

5. [`test_adv_chain_edges`](../tests/test_accel_m1.py#L145) /
   [`m1_adv_chain_edges`](../tests/native_matcher_extended.rs#L105):
   Frozen 57 calls; compare negative/past-end positions, lengths through 1e9,
   and the empty zero-length case.

6. [`test_ifield_adjust_sweep`](../tests/test_accel_m1.py#L161) /
   [`m1_ifield_adjust_sweep`](../tests/native_matcher_sweeps.rs#L208):
   Frozen adjustment/next-index pairs; compare using the full stream length at
   each sample.

7. [`test_ifield_adjust_edges`](../tests/test_accel_m1.py#L176) /
   [`m1_ifield_adjust_edges`](../tests/native_matcher_edges.rs#L99):
   Frozen 24 calls; compare add/sub immediates, truncated sub and NOP across the
   position/limit grid.

8. [`test_ifield_consumer_sweep`](../tests/test_accel_m1.py#L190) /
   [`m1_ifield_consumer_sweep`](../tests/native_matcher_sweeps.rs#L209):
   Frozen consumer results; compare byte/word displacement and width with
   full-stream bounds.

9. [`test_ifield_consumer_edges`](../tests/test_accel_m1.py#L205) /
   [`m1_ifield_consumer_edges`](../tests/native_matcher_edges.rs#L100):
   Frozen consumers; compare 8/16-bit displacements, truncation, wrong mnemonic,
   relocation and short limits.

10. [`test_ifield_outer_mul_sweep`](../tests/test_accel_m1.py#L219) /
    [`m1_ifield_outer_mul_sweep`](../tests/native_matcher_sweeps.rs#L210):
    Frozen outer multiply results; compare multiplier, displacement and advance
    at sampled full-length windows.

11. [`test_ifield_outer_mul_edges`](../tests/test_accel_m1.py#L234) /
    [`m1_ifield_outer_mul_edges`](../tests/native_matcher_edges.rs#L101):
    Native pins the panic; also check probe exception at -1 and compare factor
    six, zero and short bounds.

12. [`test_index_di_load_sweep`](../tests/test_accel_m1.py#L253) /
    [`m1_index_di_load_sweep`](../tests/native_matcher_sweeps.rs#L218):
    Frozen DI loads; compare decoded classifications through the indexed probe
    at sampled positions.

13. [`test_index_di_load_edges`](../tests/test_accel_m1.py#L267) /
    [`m1_index_di_load_edges`](../tests/native_matcher_edges.rs#L88):
    Native uses singleton instructions; compare all ten DI loads through one
    view, including wrong mnemonic and reloc.

14. [`test_ifield_shifts_sweep`](../tests/test_accel_m1.py#L282) /
    [`m1_ifield_shifts_sweep`](../tests/native_matcher_sweeps.rs#L211):
    Frozen shift factors/end indices; compare sampled windows with the image
    length as limit.

15. [`test_ifield_shifts_edges`](../tests/test_accel_m1.py#L297) /
    [`m1_ifield_shifts_edges`](../tests/native_matcher_edges.rs#L102):
    Frozen shifts; compare both factor-three ADD spellings, five shifts, and
    cutoffs `(0, 2)` and `(6, 7)`.

16. [`test_word_push_cell_sweep`](../tests/test_accel_m1.py#L311) /
    [`m1_word_push_cell_sweep`](../tests/native_matcher_sweeps.rs#L220):
    Frozen push-cell results; compare byte/word local and absolute forms across
    sampled offsets.

17. [`test_word_push_cell_edges`](../tests/test_accel_m1.py#L325) /
    [`m1_word_push_cell_edges`](../tests/native_matcher_edges.rs#L17):
    Frozen cell cases; compare negative frame and absolute loads with malformed,
    relocated and out-of-range inputs.

18. [`test_lea_str_arm_sweep`](../tests/test_accel_m1.py#L340) /
    [`m1_lea_str_arm_sweep`](../tests/native_matcher_sweeps.rs#L221):
    Frozen LEA arm results; compare frame slot and consumed bytes across sampled
    windows.

19. [`test_lea_str_arm_edges`](../tests/test_accel_m1.py#L354) /
    [`m1_lea_str_arm_edges`](../tests/native_matcher_edges.rs#L18):
    Native pins the -1 panic; also check probe exception and compare
    disp8/disp16 LEA, positive slot and SI misses.

20. [`test_text_file_arm_sweep`](../tests/test_accel_m1.py#L383) /
    [`m1_text_file_arm_sweep`](../tests/native_matcher_sweeps.rs#L222):
    Frozen text-file arms; compare DS global versus SS frame matches and lengths
    at each sample.

21. [`test_text_file_arm_edges`](../tests/test_accel_m1.py#L397) /
    [`m1_text_file_arm_edges`](../tests/native_matcher_edges.rs#L19):
    Frozen file arms; compare global MOV, negative LEA, positive LEA decline and
    out-of-range positions.

22. [`test_word_push_adjust_sweep`](../tests/test_accel_m1.py#L415) /
    [`m1_word_push_adjust_sweep`](../tests/native_matcher_sweeps.rs#L223):
    Frozen push adjustments; compare immediate deltas and INC/DEC runs at all
    sampled positions.

23. [`test_word_push_adjust_edges`](../tests/test_accel_m1.py#L429) /
    [`m1_word_push_adjust_edges`](../tests/native_matcher_edges.rs#L20):
    Frozen adjustments; compare add/INC/DEC, sub/DEC, truncated immediate and
    relocated INC with boundary positions.

24. [`test_index_counter_load_sweep`](../tests/test_accel_m1.py#L442) /
    [`m1_index_counter_load_sweep`](../tests/native_matcher_sweeps.rs#L219):
    Frozen counter loads; compare global/local/param classifications through the
    indexed probe at each sample.

25. [`test_index_counter_load_edges`](../tests/test_accel_m1.py#L456) /
    [`m1_index_counter_load_edges`](../tests/native_matcher_edges.rs#L89):
    Native uses singleton instructions; compare all 14 counter loads through one
    view, including zero and reloc cases.

26. [`test_indexed_length_arg_sweep`](../tests/test_accel_m1.py#L473) /
    [`m1_indexed_length_arg_sweep`](../tests/native_matcher_sweeps.rs#L224):
    Frozen indexed Length results; compare typed farray/counter, byte length and
    instruction count at each sample.

27. [`test_indexed_length_arg_edges`](../tests/test_accel_m1.py#L487) /
    [`m1_indexed_length_arg_edges`](../tests/native_matcher_extended.rs#L76):
    Frozen Length hits/misses; compare byte/word counters and reject small
    stride, invalid fold, wrong MUL and reloc.

28. [`test_frame_array_arm_sweep`](../tests/test_accel_m1.py#L529) /
    [`m1_frame_array_arm_sweep`](../tests/native_matcher_sweeps.rs#L228):
    Frozen frame-array results; compare folded offset, stride, counter and
    advance at each sample.

29. [`test_frame_array_arm_edges`](../tests/test_accel_m1.py#L543) /
    [`m1_frame_array_arm_edges`](../tests/native_matcher_edges.rs#L21):
    Frozen array arms; compare word/DX and widened byte/CX cases plus bad
    stride, fold, LEA and widening.

30. [`test_str_char_operand_sweep`](../tests/test_accel_m1.py#L578) /
    [`m1_str_char_operand_sweep`](../tests/native_matcher_sweeps.rs#L229):
    Frozen character operands; compare indexed/local/global forms and consumed
    instructions at each sample.

31. [`test_str_char_operand_edges`](../tests/test_accel_m1.py#L592) /
    [`m1_str_char_operand_edges`](../tests/native_matcher_edges.rs#L22):
    Frozen operands; compare DI/CS8 and local/global cases plus bad ModR/M,
    missing push/load and nonnegative slot.

32. [`test_ptr_table_arm_sweep`](../tests/test_accel_m1.py#L625) /
    [`m1_ptr_table_arm_sweep`](../tests/native_matcher_sweeps.rs#L230):
    Frozen pointer-table arms; compare typed table parts and instruction count
    at each sample.

33. [`test_ptr_table_arm_edges`](../tests/test_accel_m1.py#L639) /
    [`m1_ptr_table_arm_edges`](../tests/native_matcher_edges.rs#L73):
    Frozen LES arms; compare disp8/disp16 and byte index; reject factors 2, 3, 8
    and no shift.

34. [`test_str_table_arm_sweep`](../tests/test_accel_m1.py#L675) /
    [`m1_str_table_arm_sweep`](../tests/native_matcher_sweeps.rs#L232):
    Frozen string-table arms; compare counter scope, adjustment, stride, table
    base and advance at each sample.

35. [`test_str_table_arm_edges`](../tests/test_accel_m1.py#L689) /
    [`m1_str_table_arm_edges`](../tests/native_matcher_edges.rs#L75):
    Frozen table arms; compare shift/multiply variants and reject zero factor,
    bad final push and no widening.

36. [`test_ifield_chain_sweep`](../tests/test_accel_m1.py#L750) /
    [`m1_ifield_chain_sweep`](../tests/native_matcher_sweeps.rs#L212):
    Frozen chains; compare counter, factor and end index with full-stream limits
    at each sample.

37. [`test_ifield_chain_edges`](../tests/test_accel_m1.py#L765) /
    [`m1_ifield_chain_edges`](../tests/native_matcher_edges.rs#L103):
    Native pins end-index panic; also check probe exception and compare
    DI/counter chains, no shift and short limits.

38. [`test_word_push_diff_sweep`](../tests/test_accel_m1.py#L803) /
    [`m1_word_push_diff_sweep`](../tests/native_matcher_sweeps.rs#L234):
    Frozen difference operands; compare width, adjustments and end index at each
    sample.

39. [`test_word_push_diff_edges`](../tests/test_accel_m1.py#L817) /
    [`m1_word_push_diff_edges`](../tests/native_matcher_edges.rs#L23):
    Frozen differences; compare adjusted word, widened byte, and
    missing-widening decline across edge positions.

40. [`test_ptr_table_field_arm_sweep`](../tests/test_accel_m1.py#L838) /
    [`m1_ptr_table_field_arm_sweep`](../tests/native_matcher_sweeps.rs#L235):
    Frozen field arms; compare table descriptor, optional field displacement and
    length at each sample.

41. [`test_ptr_table_field_arm_edges`](../tests/test_accel_m1.py#L852) /
    [`m1_ptr_table_field_arm_edges`](../tests/native_matcher_edges.rs#L77):
    Frozen field arms; compare imm8/imm16 ADD DI and no ADD, including field
    zero and range boundaries.

42. [`test_str_chain_arm_sweep`](../tests/test_accel_m1.py#L880) /
    [`m1_str_chain_arm_sweep`](../tests/native_matcher_sweeps.rs#L237):
    Frozen chain arms; compare literal/global/local/far tags and byte lengths at
    each sample.

43. [`test_str_chain_arm_edges`](../tests/test_accel_m1.py#L894) /
    [`m1_str_chain_arm_edges`](../tests/native_matcher_edges.rs#L24):
    Native pins -1 panic; also check probe exception and compare CS/DS/SS/far
    arms and zero LES slot decline.

44. [`test_call_with_args_sweep`](../tests/test_accel_m1.py#L928) /
    [`m1_call_with_args_sweep`](../tests/native_matcher_sweeps.rs#L344):
    Frozen call outcomes; compare empty, harvested full, lcall, shapes-only and
    bias-two contexts at each sample.

45. [`test_call_with_args_edges`](../tests/test_accel_m1.py#L962) /
    [`call_with_args_edges`](../tests/fixtures/shape-matcher-cases.rs#L4118):
    Frozen seven near-call hits plus bias and misses; compare ordered arg
    kinds/positions and target/cleanup/gap gates.

46. [`test_call_with_args_lcall`](../tests/test_accel_m1.py#L1039) /
    [`m1_call_with_args_lcall`](../tests/native_matcher_extended.rs#L343):
    Frozen lcall cases; compare local versus packed cross target, `None` versus
    empty cross map, and unknown offset.

47. [`test_call_with_args_shapes`](../tests/test_accel_m1.py#L1081) /
    [`m1_call_with_args_shapes`](../tests/native_matcher_extended.rs#L347):
    Frozen shape gates; compare imm8/imm16/BP pushes, relocated/computed setups,
    folded word and record-far arguments.

48. [`test_ifield_scaled_sweep`](../tests/test_accel_m1.py#L1168) /
    [`m1_ifield_scaled_sweep`](../tests/native_matcher_sweeps.rs#L213):
    Frozen scaled terms; compare nested field/counter types, factor and end
    index with full-stream bounds.

49. [`test_ifield_scaled_edges`](../tests/test_accel_m1.py#L1183) /
    [`m1_ifield_scaled_edges`](../tests/native_matcher_extended.rs#L103):
    Native pins end-index panic; also check probe exception and compare nested
    MUL, local/global/param and zero cases.

50. [`test_ptr_table_push_arm_sweep`](../tests/test_accel_m1.py#L1227) /
    [`m1_ptr_table_push_arm_sweep`](../tests/native_matcher_sweeps.rs#L238):
    Frozen pointer pushes; compare table field and consumed count at each
    sampled position.

51. [`test_ptr_table_push_arm_edges`](../tests/test_accel_m1.py#L1241) /
    [`m1_ptr_table_push_arm_edges`](../tests/native_matcher_edges.rs#L79):
    Frozen seven-insn ES:DI push hit and incomplete push; compare both through
    the probe including boundary indices.

52. [`test_word_push_arg_sweep`](../tests/test_accel_m1.py#L1261) /
    [`m1_word_push_arg_sweep`](../tests/native_matcher_sweeps.rs#L240):
    Frozen word arguments; compare typed payload, byte length and instruction
    count at each sample.

53. [`test_word_push_arg_edges`](../tests/test_accel_m1.py#L1275) /
    [`m1_word_push_arg_edges`](../tests/native_matcher_extended.rs#L80):
    Frozen args; compare immediate/local/global, adjustment, `sub2`/`sub2a`,
    Length passthrough and rejection cases.

54. [`test_str_table_eq_cmp_sweep`](../tests/test_accel_m1.py#L1366) /
    [`m1_str_table_eq_cmp_sweep`](../tests/native_matcher_sweeps.rs#L287):
    Frozen table comparisons; compare empty, `str_eq` and wrong `str_insert`
    helper maps at each sample.

55. [`test_str_table_eq_cmp_edges`](../tests/test_accel_m1.py#L1393) /
    [`m1_str_table_eq_cmp_edges`](../tests/native_matcher_extended.rs#L301):
    Frozen JE/JNE cases; compare operator inversion and reject wrong/empty maps,
    nonliteral, bad jumps and near call.

56. [`test_scaled_word_field_sweep`](../tests/test_accel_m1.py#L1444) /
    [`m1_scaled_word_field_sweep`](../tests/native_matcher_sweeps.rs#L241):
    Frozen scaled fields; compare nested factor, displacement, width and
    instruction count at each sample.

57. [`test_scaled_word_field_edges`](../tests/test_accel_m1.py#L1458) /
    [`m1_scaled_word_field_edges`](../tests/native_matcher_extended.rs#L81):
    Frozen scaled reads; compare word disp16 and byte disp8 (240) plus absent
    consumer and boundary indices.

58. [`test_str_operand_arm_sweep`](../tests/test_accel_m1.py#L1481) /
    [`m1_str_operand_arm_sweep`](../tests/native_matcher_sweeps.rs#L243):
    Frozen operand arms; compare normalized LEA/table/ptable payload and
    consumed count at each sample.

59. [`test_str_operand_arm_edges`](../tests/test_accel_m1.py#L1495) /
    [`m1_str_operand_arm_edges`](../tests/native_matcher_extended.rs#L83):
    Frozen operands; compare LEA/table/ptable hits and literal, NOP, reloc and
    empty-byte misses.

60. [`test_str_expr_append_sweep`](../tests/test_accel_m1.py#L1532) /
    [`m1_str_expr_append_sweep`](../tests/native_matcher_sweeps.rs#L292):
    Frozen append results; compare empty, `str_append` and wrong `str_insert`
    maps at each sample.

61. [`test_str_expr_append_edges`](../tests/test_accel_m1.py#L1560) /
    [`m1_str_expr_append_edges`](../tests/native_matcher_extended.rs#L303):
    Frozen append edges; compare literal and table inputs with correct/wrong
    helpers and missing call.

62. [`test_str_expr_tail_sweep`](../tests/test_accel_m1.py#L1592) /
    [`m1_str_expr_tail_sweep`](../tests/native_matcher_sweeps.rs#L297):
    Frozen tails; compare empty, `str_insert` and wrong `str_append` maps at
    each sample.

63. [`test_str_expr_tail_edges`](../tests/test_accel_m1.py#L1620) /
    [`m1_str_expr_tail_edges`](../tests/native_matcher_extended.rs#L305):
    Frozen tails; compare LEA/table/frame-array destinations at maxlen 255,
    wrong helper and DX instead of AX.

64. [`test_lea_str_assign_sweep`](../tests/test_accel_m1.py#L1666) /
    [`m1_lea_str_assign_sweep`](../tests/native_matcher_sweeps.rs#L302):
    Frozen assignments; compare empty, `str_insert` and wrong `str_append` maps
    at each sample.

65. [`test_lea_str_assign_edges`](../tests/test_accel_m1.py#L1694) /
    [`m1_lea_str_assign_edges`](../tests/native_matcher_extended.rs#L310):
    Frozen assignments; compare LEA-to-MOV/ptr/frame-array/table and reject
    both-near arms and wrong helper.

66. [`test_str_expr_def_sweep`](../tests/test_accel_m1.py#L1751) /
    [`m1_str_expr_def_sweep`](../tests/native_matcher_sweeps.rs#L311):
    Frozen definers; compare empty/copy/copyfn/char/wrong maps and typed inputs
    at each sample.

67. [`test_str_expr_def_edges`](../tests/test_accel_m1.py#L1783) /
    [`m1_str_expr_def_edges`](../tests/native_matcher_extended.rs#L316):
    Frozen definitions; compare copy/copyfn/char temporary and args; reject MOV
    temporary and wrong helper.

68. [`test_str_chain_arg_call_sweep`](../tests/test_accel_m1.py#L1832) /
    [`m1_str_chain_arg_call_sweep`](../tests/native_matcher_sweeps.rs#L316):
    Frozen all-miss samples; compare five helper variants with harvested starts
    and packed cleanup/cross maps.

69. [`test_str_chain_arg_call_edges`](../tests/test_accel_m1.py#L1869) /
    [`m1_str_chain_arg_call_edges`](../tests/native_matcher_extended.rs#L326):
    Frozen chain calls; compare one/two temp arguments, packed lcall target,
    missing definer and cleanup mismatch.

70. [`test_str_mixed_arg_call_sweep`](../tests/test_accel_m1.py#L1928) /
    [`m1_str_mixed_arg_call_sweep`](../tests/native_matcher_sweeps.rs#L324):
    Frozen all-miss samples; compare empty/copy/wrong helper modes with
    harvested starts and packed cleanup/cross maps.

71. [`test_str_mixed_arg_call_edges`](../tests/test_accel_m1.py#L1961) /
    [`m1_str_mixed_arg_call_edges`](../tests/native_matcher_extended.rs#L332):
    Frozen mixed calls; compare ordered tags and add cleanup-matched chain-only
    (4) and plain-only (2) declines to isolate the kind gate.

72. [`test_str_num_call_sweep`](../tests/test_accel_m1.py#L2008) /
    [`m1_str_num_call_sweep`](../tests/native_matcher_sweeps.rs#L329):
    Frozen number conversions; compare empty/`str_of_long`/wrong maps,
    preserving signedness and byte length.

73. [`test_str_num_call_edges`](../tests/test_accel_m1.py#L2036) /
    [`m1_str_num_call_edges`](../tests/native_matcher_extended.rs#L318):
    Frozen nine calls; compare seven numeric inputs (signedness and field
    widths), literal destination and wrong helper.

74. [`test_accel_path_pins_routing`](../tests/test_accel_m1.py#L2128) /
    [`native_accel_routing::accel_path_pins_routing`](../tpdecomp/src/span.rs#L99):
    Native tests source choice; in extension CI assert matching-scope probe
    count and absent/foreign-scope fallback counts.

75. [`test_route_falls_back_when_list_grows`](../tests/test_accel_m1.py#L2151) /
    [`native_accel_routing::route_falls_back_when_list_grows`](../tpdecomp/src/span.rs#L111):
    Native rejects stale length; in extension CI require a live scope and verify
    fallback reads the NOP-extended list.

76. [`test_span_context_fallback_without_rust`](../tests/test_accel_m1.py#L2168) /
    [`native_accel_routing::span_context_fallback_without_rust`](../tpdecomp/src/span.rs#L122):
    Native tests disabled snapshot and SI miss; in extension CI set
    `TPDECOMP_RUST=0` and assert empty scope and Python call.

### Common, BOMBKI, DIGIWARR, and compiler checks (77-164)

77. [`test_bombki_decompiles_to_pure_pascal`](../tests/test_bombki.py#L17) /
    [`bombki_decompiles_to_pure_pascal`](../tests/native_bombki.rs#L451):
    The purity and stub OBJ allowlist are checked after explicitly enabling
    splicing. Repeat the four game-source ratios, all-PAS zero-asm check and OBJ
    allowlist through the default bundle entry with the override unset. Rust's
    unset default also enables splice; this closes an entry-point gap without
    assuming that default source differs.

78. [`test_bombki_has_no_gotos`](../tests/test_bombki.py#L31) /
    [`bombki_has_no_gotos`](../tests/native_bombki.rs#L442):
    The forced bundle checks every source but never checks the independent
    main-only output. Run the same label-goto regex on default bundle sources
    and default main-only BOMBKI output.

79. [`test_scorer_matches_scalar`](../tests/test_cksum_closed.py#L48) /
    [`scorer_matches_scalar`](../tests/native_artifact_checks.rs#L618):
    Both Rust scorers already match the 64 frozen DOS vectors. Exercise fresh
    bounded DOS length vectors against the scalar in Rust; if live cross-
    language agreement is required, compare that same matrix in an optional
    external differential.

80. [`test_cli_tpu_skips_verify_without_toolchain`](../tests/test_common.py#L916) /
    [`cli_tpu_skips_verify_without_toolchain`](../tests/native_artifact_checks.rs#L137):
    An empty PATH can make both compiler and emulator disappear. Use an isolated
    CLI child with compiler discovery demonstrably available and emulator
    discovery disabled, then keep the success, skip diagnostic and no
    byte-perfect verdict checks.

81. [`test_analyse_progress_is_opt_in`](../tests/test_common.py#L1066) /
    [`analyse_progress_is_opt_in`](../tests/native_compiler_fixtures.rs#L24):
    The Rust no-callback call has no stderr assertion. Run that same HELLO
    analysis in a child with captured stderr and assert silence; keep the exact
    one-message callback check.

82. [`test_unit_span_census_reports_progress`](../tests/test_common.py#L1139) /
    [`splice_source::unit_span_census_reports_progress`](../tests/native_otchlan.rs#L588):
    The census comes from splice-enabled plans. Collect it at the default
    reconstruction boundary and pin whole/no-gate SWIAT and PRZEDM plus the
    OTCHLAN 1/49/15/11 converted totals; keep forced-plan counts separately if
    defaults decline.

83. [`test_solver_falls_back_to_full_domain`](../tests/test_common.py#L1362) /
    [`fallback_tests::solver_falls_back_to_full_domain`](../tpdecomp/src/tpu_solve.rs#L314):
    The native fake starts below scorer selection. Drive the outer solver with a
    test-only closed-scorer decline and synthetic scores/build validation, then
    assert the 64-candidate miss, second domain, and verified [2, 3, 5] result.
    A direct helper call cannot prove that routing.

84. [`test_large_executable_chunk_procedures_fit_metric[BOMBKI.EXE]`](../tests/test_common.py#L1869) /
    [`large_executable_chunk_procedures_fit_metric_bombki`](../tests/native_bombki.rs#L264):
    Bundle metrics and its PREFIX_00 header do not exercise plain main
    reconstruction. Check the no-argument PREFIX_00 declaration and every pre-
    entry/body cost below 32700 on the BOMBKI main-only path.

85. [`test_large_executable_chunk_procedures_fit_metric[OTCHLAN.EXE]`](../tests/test_common.py#L1869) /
    [`large_executable_chunk_procedures_fit_metric_otchlan`](../tests/native_otchlan.rs#L1556):
    Check the OTCHLAN const-string PREFIX_00 declaration and every pre-
    entry/body cost below 32700 on the main-only path. Keep the existing
    selected bundle as a separate coverage point.

86. [`test_probe_split_far_goto_pins_do_not_dissolve_with_spans`](../tests/test_common.py#L2005) /
    [`probe_split_far_goto_pins_do_not_dissolve_with_spans`](../tests/native_bombki.rs#L275):
    Rust has no throwaway combined split on the located-piece path. Test the
    architectural equivalent through reconstruction: a transfer that fits its
    located group survives; without spans the same far cut must propagate the
    B385 pin. The synthetic splitter check alone cannot show routing.

87. [`test_str_num_renders_conversion_call`](../tests/test_common.py#L2686) /
    [`str_num_renders_conversion_call`](../tests/fixtures/span-shape-cases.rs#L4):
    Replay already checks the exact Str(L201, L40E) flat. Python calls
    _span_shapes directly, too: these replay rows cover scanner behavior, and
    linked emission is additional coverage. For this case, pin the emitted call
    and byte range; use an optional external differential for live parity.

88. [`test_readln_local_renders_frame_dest`](../tests/test_common.py#L3027) /
    [`readln_local_renders_frame_dest`](../tests/fixtures/span-shape-cases.rs#L41):
    The flat already names F and L203. Feed that frame destination through
    linked recovery and check that final ReadLn keeps both names and consumes
    the I/O tail.

89. [`test_readln_frame_array_renders_element`](../tests/test_common.py#L3063) /
    [`readln_frame_array_renders_element`](../tests/fixtures/span-shape-cases.rs#L77):
    Replay includes both the L65E[L2] read and the reject variant. Carry both
    through linked recovery: render the indexed destination on the positive case
    and keep the rejected arm unconverted.

90. [`test_assign_names_file_and_literal`](../tests/test_common.py#L3150) /
    [`assign_names_file_and_literal`](../tests/fixtures/span-shape-cases.rs#L156):
    The F assignment and literal offset 42h are already replayed. Drive linked
    recovery and assert that Assign emits 'tn.dat' once and that literal
    ordering survives into the emitted body.

91. [`test_str_repeat_closes_loop`](../tests/test_common.py#L3180) /
    [`str_repeat_closes_loop`](../tests/fixtures/span-shape-cases.rs#L190):
    The repeat tuple and offset 42h are captured at scan time. Check linked
    emission of the repeat and its until condition, with the literal still in
    order and the back edge consumed.

92. [`test_assign_local_renders_frame_text`](../tests/test_common.py#L3251) /
    [`assign_local_renders_frame_text`](../tests/fixtures/span-shape-cases.rs#L226):
    The replay already names frame Text local LF. Check linked emission of
    Assign(LF, 'book.dat') and that its consumed literal is not separately re-
    emitted.

93. [`test_sized_reset_renders_frame_file`](../tests/test_common.py#L3382) /
    [`sized_reset_renders_frame_file`](../tests/fixtures/span-shape-cases.rs#L260):
    The replay pins the Reset line, local I/O directives and sink. Check the
    linked non-pure output still brackets just Reset(L128, 1) with the directive
    pair.

94. [`test_sized_reset_renders_bare_under_pure_header`](../tests/test_common.py#L3413) /
    [`sized_reset_renders_bare_under_pure_header`](../tests/fixtures/span-shape-cases.rs#L289):
    The replay pins bare Reset and i_minus together. Assert that the pure linked
    source uses its header-level I/O policy without inserting a second directive
    pair around Reset(L128, 1).

95. [`test_untyped_close_renders_frame_file`](../tests/test_common.py#L3442) /
    [`untyped_close_renders_frame_file`](../tests/fixtures/span-shape-cases.rs#L318):
    Both checked and unchecked Close calls are replayed. Check linked output
    preserves the I/O tail selection, bracketing the unchecked Close(L128) only.

96. [`test_untyped_assign_renders_frame_file`](../tests/test_common.py#L3487) /
    [`untyped_assign_renders_frame_file`](../tests/fixtures/span-shape-cases.rs#L371):
    The replay has both untyped Assign forms and empty I/O sinks. Check their
    linked source emits each exact L128 literal argument with no I/O directive
    changes.

97. [`test_seek_const_renders_frame_file`](../tests/test_common.py#L3581) /
    [`seek_const_renders_frame_file`](../tests/fixtures/span-shape-cases.rs#L435):
    The File Seek and Text rejection are replayed. Check linked output renders
    unchecked Seek(L128, 3) only for File and retains the original instruction
    arm on the Text veto.

98. [`test_blockrw_renders_frame_buf`](../tests/test_common.py#L3763) /
    [`blockrw_renders_frame_buf`](../tests/fixtures/span-shape-cases.rs#L491):
    The four replays cover stack, global, result-argument, and absolute-buffer
    arms. Run those same arms through linked formatting and pin each buffer
    name, the optional result argument and unchecked I/O boundaries.

99. [`test_blockrw_renders_abs_buf`](../tests/test_common.py#L3856) /
    [`blockrw_renders_abs_buf`](../tests/fixtures/span-shape-cases.rs#L621):
    Replay includes the absolute and Mem buffer successes and Text veto. Check
    linked output keeps the two distinct buffer spellings and never promotes the
    Text arm to BlockRead/BlockWrite.

100. [`test_move_fillchar_render_buffers`](../tests/test_common.py#L4007) /
     [`move_fillchar_render_buffers`](../tests/fixtures/span-shape-cases.rs#L723):
     The Move and FillChar flats and empty I/O sinks are replayed. Check emitted
     linked calls preserve buffer order and the fill count/value without adding
     I/O switches.

101. [`test_ioresult_near_renders_own_call`](../tests/test_common.py#L4064) /
     [`ioresult_near_renders_own_call`](../tests/fixtures/span-shape-cases.rs#L782):
     Three accepted argument shapes and four vetoes are already captured. Check
     linked output retains the named near-call forms and does not promote the
     wide, static-link, far-call, or two-argument controls.

102. [`test_ioresult_zero_opens_cond`](../tests/test_common.py#L4123) /
     [`ioresult_zero_opens_cond`](../tests/fixtures/span-shape-cases.rs#L968):
     Replay checks the zero-test condition and near-call negative. Test linked
     structuring of the far IoResult zero comparison and require the near case
     to remain unstructured as that condition.

103. [`test_str_eq_repeat_closes_loop`](../tests/test_common.py#L4156) /
     [`str_eq_repeat_closes_loop`](../tests/fixtures/span-shape-cases.rs#L1019):
     The string-equality repeat tuple and pool order are pinned. Check linked
     text closes the loop with equality rather than inequality and consumes the
     comparison and back edge.

104. [`test_chain_dead_slot_commits`](../tests/test_common.py#L4190) /
     [`chain_dead_slot_commits`](../tests/fixtures/span-shape-cases.rs#L1055):
     The dead-slot chain already commits LD := '*' + LD and tracks offset 42h.
     Check linked lowering emits one assignment without separately rendering the
     temporary or literal.

105. [`test_chain_live_temp_declines`](../tests/test_common.py#L4213) /
     [`chain_live_temp_declines`](../tests/fixtures/span-shape-cases.rs#L1099):
     Replay keeps the live temporary unconverted and reserves the dead pool
     literal. Check linked fallback preserves the live bytes and the if-False
     literal surrogate without emitting the concat flat.

106. [`test_str_repeat_tolerates_forward_exit`](../tests/test_common.py#L4244) /
     [`str_repeat_tolerates_forward_exit`](../tests/fixtures/span-shape-cases.rs#L1146):
     Replay retains the repeat tuple even with the forward exit. Assert linked
     restructuring produces the same until condition and keeps the separate
     forward transfer valid.

107. [`test_chain_conditional_entry_commits`](../tests/test_common.py#L4285) /
     [`chain_conditional_entry_commits`](../tests/fixtures/span-shape-cases.rs#L1185):
     Replay commits the conditional-entry concat at 300h. Test linked
     structuring keeps the incoming branch and visit to LD := '*' + LD while
     consuming the chain once.

108. [`test_param_call_names_const_arg`](../tests/test_common.py#L4318) /
     [`param_call_names_const_arg`](../tests/fixtures/span-shape-cases.rs#L1233):
     Replay pins P0400('pomoc') and offset 42h. Check linked output preserves
     the named callee and literal argument without also emitting the literal
     pool row.

109. [`test_frame_long_renders_integer`](../tests/test_common.py#L4404) /
     [`frame_long_renders_integer`](../tests/fixtures/span-shape-cases.rs#L1267):
     Replay already checks the frame-long flat and literal order. Run linked
     recovery on that pair of frame halves and pin the full integer expression
     in the emitted statements.

110. [`test_word_table_store_covers_value_and_zero`](../tests/test_common.py#L4623) /
     [`word_table_store_covers_value_and_zero`](../tests/fixtures/span-shape-cases.rs#L1313):
     The replay includes local-value write, zero write and missing-local
     control. Check linked output names G3732[L1538] and G3732[L257] on the
     positive arms and preserves the rejected store as bytes.

111. [`test_word_table_read_names_counter_and_dest`](../tests/test_common.py#L4662) /
     [`word_table_read_names_counter_and_dest`](../tests/fixtures/span-shape-cases.rs#L1397):
     The scanner already accepts L4 := G3732[L2] and declines the missing-name
     case. Check both outcomes after linked structuring, with no guessed
     destination in the veto arm.

112. [`test_word_table_sub_reads_and_writes`](../tests/test_common.py#L4688) /
     [`word_table_sub_reads_and_writes`](../tests/fixtures/span-shape-cases.rs#L1453):
     Replay already distinguishes the valid parameter subtract from the rejected
     context. Check linked emission reads and writes the same G3732[L2] element
     with A0 and preserves BASM for the veto.

113. [`test_word_table_goto_renders_break_jump`](../tests/test_common.py#L4724) /
     [`word_table_goto_renders_break_jump`](../tests/fixtures/span-shape-cases.rs#L1522):
     The word-table break tuple and veto are replayed. Check linked output
     retains the valid branch target for the break and does not invent a goto on
     the rejected case.

114. [`test_word_table_if_commits_short_join`](../tests/test_common.py#L4764) /
     [`word_table_if_commits_short_join`](../tests/fixtures/span-shape-cases.rs#L1588):
     The short-join condition tuple is pinned only before structuring. Check the
     word-table test opens the expected linked if at the same head and closes at
     the short join.

115. [`test_byte_table_store_covers_imm`](../tests/test_common.py#L4797) /
     [`byte_table_store_covers_imm`](../tests/fixtures/span-shape-cases.rs#L1623):
     Replay covers G37AD[L1538] := 1 and its veto. Check emitted linked text
     preserves the byte index and immediate in the positive case and leaves the
     veto arm unconverted.

116. [`test_byte_table_goto_renders_break_jump`](../tests/test_common.py#L4819) /
     [`byte_table_goto_renders_break_jump`](../tests/fixtures/span-shape-cases.rs#L1675):
     The byte-table break tuple is captured before label resolution. Check
     linked emission uses its intended destination and does not leave a second
     transfer for the consumed jump.

117. [`test_byte_table_if_commits_short_join`](../tests/test_common.py#L4850) /
     [`byte_table_if_commits_short_join`](../tests/fixtures/span-shape-cases.rs#L1710):
     The byte-table short-join condition is already captured. Check linked
     formatting puts the condition and body in one if with its original join,
     rather than producing a loop or goto.

118. [`test_calldef_chain_renders_call`](../tests/test_common.py#L4940) /
     [`calldef_chain_renders_call`](../tests/fixtures/span-shape-cases.rs#L1742):
     Replay has LD := P0400(7) + ';' and the literal order. Check that the
     linked emitter consumes the call-result setup and emits just the named
     assignment.

119. [`test_calldef_append_chain_renders_call_result`](../tests/test_common.py#L4992) /
     [`calldef_append_chain_renders_call_result`](../tests/fixtures/span-shape-cases.rs#L1787):
     The append-chain replay pins the expression and pool order. Check emitted
     linked text uses the call result rather than the scratch string and
     preserves operand order.

120. [`test_table_source_chain_renders_element`](../tests/test_common.py#L5061) /
     [`table_source_chain_renders_element`](../tests/fixtures/span-shape-cases.rs#L1841):
     Replay captures the indexed table operand and literal. Check linked text
     keeps that element as the concat source and emits neither its setup nor an
     extra literal surrogate.

121. [`test_bare_goto_converts_unpaired_transfer`](../tests/test_common.py#L5756) /
     [`bare_goto_converts_unpaired_transfer`](../tests/fixtures/span-shape-cases.rs#L1893):
     Both the bare Exit and the paired-jump negative are replayed. Check final
     linked text emits Exit once for the unpaired transfer and leaves the paired
     transfer to its owning structure.

122. [`test_guard_goto_flips_to_far_then`](../tests/test_common.py#L5785) /
     [`guard_goto_flips_to_far_then`](../tests/fixtures/span-shape-cases.rs#L1945):
     Replay has the far V <> 5 inversion and near-target rejection. Check linked
     text structures only the far form as the flipped then branch without a
     residual Pascal goto.

123. [`test_flipped_guard_with_tail_and_single_reads_else`](../tests/test_common.py#L5823) /
     [`flipped_guard_with_tail_and_single_reads_else`](../tests/fixtures/span-shape-cases.rs#L2312):
     Replay pins the inverted condition and the else tuple (200h, 203h, 1FEh).
     Check linked structuring places the else arm at that cut and does not emit
     either consumed goto.

124. [`test_no_comments_render_is_code_identical`](../tests/test_common.py#L7783) /
     [`no_comments_render_is_code_identical`](../tests/native_bombki.rs#L468):
     The comparison is a post-render clone of a spliced plan. Render the default
     BOMBKI bundle independently with comments on/off and compare stripped code
     for all files; preserve the OBJ link directive and drop DS notes and the
     redundant stack directive.

125. [`test_cli_ratio_marks_binary_objects`](../tests/test_common.py#L7832) /
     [`cli_ratio_marks_binary_objects`](../tests/native_artifact_checks.rs#L226):
     The CLI child forces splicing. Exercise ordinary BOMBKI detection, output
     and verification with that override removed; assert the PRZEDM ledger,
     stock Crt/System markers and digest file on the same invocation.

126. [`test_expr_chain_renders_concat_assign`](../tests/test_common.py#L9177) /
     [`expr_chain_renders_concat_assign`](../tests/fixtures/span-shape-cases.rs#L2587):
     Replay covers the complete concat and the truncated uncommitted chain with
     Write('xy') surrogate. Verify linked emission consumes only the complete
     chain and preserves the surrogate on fallback.

127. [`test_temp_rows_render_params`](../tests/test_common.py#L9235) /
     [`temp_rows_render_params`](../tests/fixtures/span-shape-cases.rs#L2671):
     The replays cover parameter-based temp comparisons, missing-param decline
     and the write path. Check linked text retains both named conditions and the
     formatted write, and does not guess names on the negative arm.

128. [`test_word_const_spells_longint_half`](../tests/test_common.py#L9426) /
     [`word_const_spells_longint_half`](../tests/fixtures/span-shape-cases.rs#L2773):
     Word(G0084) := 1 is already frozen at scan time. Check linked output
     retains the Word cast on the LongInt half, rather than overwriting the
     whole variable.

129. [`test_param_cond_spells_boolean_param`](../tests/test_common.py#L9466) /
     [`param_cond_spells_boolean_param`](../tests/fixtures/span-shape-cases.rs#L2797):
     Replay covers both Boolean polarities. Check linked formatting emits if A0
     and if not A0 on the corresponding arms with their join intact.

130. [`test_param_cond_spells_all_idioms`](../tests/test_common.py#L9494) /
     [`param_cond_spells_all_idioms`](../tests/fixtures/span-shape-cases.rs#L2853):
     All eight literal/polarity/type variants are replayed. Keep that matrix and
     check linked branch text for the word, Char and signed comparisons,
     including no converted condition on the rejected relation.

131. [`test_param_call_renders_pushed_literal`](../tests/test_common.py#L9557) /
     [`param_call_renders_pushed_literal`](../tests/fixtures/span-shape-cases.rs#L3057):
     The replay already emits the pushed-literal argument as P0100(5). Assert
     through linked emission that the call stays named and the literal push is
     consumed.

132. [`test_param_call_renders_caller_locals`](../tests/test_common.py#L9650) /
     [`param_call_renders_caller_locals`](../tests/fixtures/span-shape-cases.rs#L3086):
     The replay already pins P0100(L406, 1, 2, L406). Check linked output
     retains caller-local names and ordering for all four arguments rather than
     exposing their setup pushes.

133. [`test_alloc_rows_render_pointer_table`](../tests/test_common.py#L10190) /
     [`alloc_rows_render_pointer_table`](../tests/fixtures/span-shape-cases.rs#L3125):
     Replay has New and Dispose on G3048[L2] and the narrower rejection. Assert
     linked source emits both allocation calls and preserves the narrow arm
     without naming a pointer-table element.

134. [`test_eof_goto_row_renders_frame_text`](../tests/test_common.py#L10248) /
     [`eof_goto_row_renders_frame_text`](../tests/fixtures/span-shape-cases.rs#L3220):
     The Eof goto tuple and wrong-context veto are replayed. Assert linked text
     renders the frame Text operand with the proper transfer target; do not
     convert the wrong-context branch into Eof.

135. [`test_real_trunc_row_renders_var_param_store`](../tests/test_common.py#L10317) /
     [`real_trunc_row_renders_var_param_store`](../tests/fixtures/span-shape-cases.rs#L3286):
     Replay covers a Trunc store through a var parameter and the Real-
     destination veto. Check linked output keeps the converted assignment only
     in the supported destination context.

136. [`test_indexed_ptr_store_uses_table_counter`](../tests/test_common.py#L10440) /
     [`indexed_ptr_store_uses_table_counter`](../tests/fixtures/span-shape-cases.rs#L3352):
     The scanner already resolves G3048[L2]^.F0009. Check emitted linked
     assignment uses that table counter and field and consumes the original
     empty-string store bytes.

137. [`test_indexed_ptr_store_handles_zero_displacement`](../tests/test_common.py#L10457) /
     [`indexed_ptr_store_handles_zero_displacement`](../tests/fixtures/span-shape-cases.rs#L3384):
     Replay distinguishes no displacement as F0000. Check emitted linked text
     keeps the zero-offset field name rather than implicitly dropping it or
     reusing F0009.

138. [`test_indexed_ptr_store_reads_disp16_frame_counter`](../tests/test_common.py#L10469) /
     [`indexed_ptr_store_reads_disp16_frame_counter`](../tests/fixtures/span-shape-cases.rs#L3416):
     Rust also checks the unit table sweep is empty. Keep that guard and test
     that linked recovery still renders the disp16 frame counter L850 when
     supplied the table context.

139. [`test_param_copy_prologue_drops_for_tpc`](../tests/test_common.py#L10597) /
     [`param_copy_prologue_drops_for_tpc`](../tests/fixtures/span-shape-cases.rs#L3455):
     The replay pins all 19 dropped instructions and zero flats. Check linked
     emission actually omits the copy while keeping a parameter declaration that
     makes TPC regenerate it, using an opt-in compiler check if needed.

140. [`test_param_copy_outside_body_stays_bytes`](../tests/test_common.py#L10612) /
     [`param_copy_outside_body_stays_bytes`](../tests/fixtures/span-shape-cases.rs#L3499):
     The replay sees zero drops at body_start 107h. Check linked emission
     retains the copy instructions at that boundary rather than silently
     deleting or claiming them as a Pascal prologue.

141. [`test_param_copy_capped_word_drops`](../tests/test_common.py#L10648) /
     [`param_copy_capped_word_drops`](../tests/fixtures/span-shape-cases.rs#L3543):
     The replay pins all 15 dropped instructions for the capped word form. Check
     that the linked wrapper keeps the declared cap while omitting the copy,
     with an opt-in TPC byte check for prologue regeneration.

142. [`test_ledger_prefers_detected_toolchain`](../tests/test_common.py#L11058) /
     [`native_ledger_compiler_choice::ledger_prefers_detected_toolchain`](../tpdecomp/src/emu.rs#L98):
     The stub locator proves selection only. Run the native ledger entry with
     fake installed versions and a recording compiler, checking DIGIWARR
     actually reaches 7.0 and BOMBKI reaches 7.01 under defaults.

143. [`test_ledger_falls_back_without_detected_toolchain`](../tests/test_common.py#L11068) /
     [`native_ledger_compiler_choice::ledger_falls_back_without_detected_toolchain`](../tpdecomp/src/emu.rs#L104):
     The selector returns 7.01 for the OTCHLAN fallback. Verify the native
     ledger propagates it to the compiler call and reported version when the
     input has no detected build and both versions are available.

144. [`test_ledger_explicit_toolchains_win`](../tests/test_common.py#L11073) /
     [`native_ledger_compiler_choice::ledger_explicit_toolchains_win`](../tpdecomp/src/emu.rs#L109):
     The selector honors a 7.01-only list for DIGIWARR. Carry that setting
     through the ledger entry and assert the fake compiler sees 7.01 instead of
     7.0, with the same version reported back.

145. [`test_tpu_names_apply_to_bombki_bundle`](../tests/test_common.py#L11112) /
     [`tpu_names_apply_to_bombki_bundle`](../tests/native_bombki.rs#L107):
     Split plans can pass names and wrapper formatting independently. Assert the
     bare-path TPD129D control and all sibling-TPU filenames, origins,
     references and declarations on the corresponding default runs, without
     substituting a spliced body for the named one.

146. [`test_tpu_line_tables_relay_bundle_bodies`](../tests/test_common.py#L11165) /
     [`tpu_line_tables_relay_bundle_bodies`](../tests/native_bombki.rs#L379):
     The relayed FUKS branch and WriteLn line are only pinned on named forced
     splice. Check the same single-line PRZEDM sequence after ordinary sibling-
     TPU discovery and reconstruction.

147. [`test_tpu_bundle_matches_tpu_layout`](../tests/test_common.py#L11181) /
     [`tpu_bundle_matches_tpu_layout`](../tests/native_bombki.rs#L335):
     The interface/procedure layout checks only see named forced splice. Run the
     MONSTRA 3-var, PRZEDM 15-var/33-procedure and SWIAT order/uses pins on one
     default named bundle.

148. [`test_link_drops_unreferenced_var_section`](../tests/test_common.py#L11224) /
     [`link_drops_unreferenced_var_section`](../tests/native_bombki.rs#L366):
     Standalone PRZEDM is already checked. On the default named EXE path assert
     both plik: Text and the independent main G007E: Text cell so the unlinked
     section does not get counted in linked DS.

149. [`test_bombki_main_uses_follows_evidence_order`](../tests/test_common.py#L11532) /
     [`bombki_main_uses_follows_evidence_order`](../tests/native_bombki.rs#L437):
     The evidence-order uses clause is only checked in the spliced plan. Pin
     Crt, TPD1BC4, TPD129D, TPD0F5D on the ordinary unnamed BOMBKI bundle.

150. [`test_digiwarr_main_shell_procedures_keep_headers`](../tests/test_digiwarr.py#L789) /
     [`digiwarr_main_shell_procedures_keep_headers`](../tests/native_digiwarr.rs#L28):
     The DIGIWARR header list comes from forced splicing. Pin the exact ordered
     shell signatures on the ordinary bundle, keeping the forced-path check
     separate if default conversion declines.

151. [`test_bare_piece_call_across_label_declines`](../tests/test_digiwarr.py#L820) /
     [`bare_piece_call_across_label_declines`](../tests/native_digiwarr.rs#L49):
     Explicit booleans bypass the env gate. Spawn isolated default-entry runs
     with TPDECOMP_MAIN_PROCS_AS_UNITS=0 and =1 and assert the cross-label BASM
     calls versus the jne/Pascal-call/label sequence.

152. [`test_bombki_tpu_names_stay_byte_perfect`](../tests/test_dosbox_bombki.py#L15) /
     [`bombki_tpu_names_stay_byte_perfect`](../tests/native_dosbox_bombki.rs#L30):
     The exact BOMBKI rebuild is from a prepared named bundle. Verify the
     sibling-TPU input through default native reconstruction and link, and
     compare the resulting whole EXE directly with the original.

153. [`test_bombki_tpu_units_list_segment_rows`](../tests/test_dosbox_bombki.py#L22) /
     [`bombki_tpu_units_list_segment_rows`](../tests/native_dosbox_bombki.rs#L64):
     The tuple for the BOMBKI source and duplicate TPU rows is pinned only after
     prepared forced splice. Assert those same size, paragraph and difference
     fields on the returned default named link ledger.

154. [`test_common_unreferenced_gap_scalar_types_compile[7.0]`][py-154] /
     [`native_live_compiler::native_compiler_probes::common_unreferenced_gap_scalar_types_compile_tp70`][rs-154]:
     The 7.0 helper feeds record fields into both sources. Compile GAPVARS with
     the actual main variable emitter for the six fillers and keep the separate
     GAPTypes packed-record compile and 32-byte TPU check.

155. [`test_common_unreferenced_gap_scalar_types_compile[7.01]`][py-155] /
     [`native_live_compiler::native_compiler_probes::common_unreferenced_gap_scalar_types_compile_tp701`][rs-155]:
     Under 7.01, use the actual main declaration renderer for GAPVARS,
     independently of the packed-record fields used for GAPTypes, and keep the
     32-byte final variable-block pin.

156. [`test_link_ratchet_only_improves`](../tests/test_dosbox_common.py#L1060) /
     [`link_ratchet_only_improves`](../tests/native_dosbox_ratchet.rs#L41):
     The forced child tests the cyan status helper in isolation. Capture the
     ordinary verified report for the three inputs, assert DIGIWARR's actual
     table excludes SYSLINK and includes the cyan 11/26 marker, and retain every
     per-row cap. Any cross-language table comparison belongs in an optional
     external differential.

157. [`test_otchlan_bundle_links_split_units`](../tests/test_dosbox_otchlan.py#L32) /
     [`crt::otchlan_bundle_links_split_units`](../tests/native_dosbox_otchlan.rs#L160):
     The shared build uses forced splice and patches TURBO.TPL before compiling.
     Run the ordinary native artifact flow and check the emitted units, 74
     frames, startup, DOS resolution and linked bytes on its output; establish
     which Crt input TPC used instead of seeding success in the test.

158. [`test_otchlan_per_owner_13ed_links`](../tests/test_dosbox_otchlan.py#L166) /
     [`crt::otchlan_per_owner_13ed_links`](../tests/native_dosbox_otchlan.rs#L236):
     The prefix checks already match: Python explicitly slices to
     len(original_data), and both helpers zero-pad to SS. Keep that contract;
     compare the source and reported rows on the per-owner production path
     instead of substituting the shared forced plan. Full-length equality would
     be a new requirement.

159. [`test_linked_crt_carries_the_patched_code`](../tests/test_dosbox_otchlan.py#L290) /
     [`crt::linked_crt_carries_the_patched_code`](../tests/native_dosbox_otchlan.rs#L278):
     The preplaced CRT.TPU and patched TURBO.TPL can satisfy the Crt byte checks
     independently of the emitted sources. Build from the normal emitted patch
     inputs, assert the compiler used that Crt, and rerun the per-span and
     relocation-masked byte comparisons.

160. [`test_otchlan_minted_tpu_links_standalone`](../tests/test_dosbox_otchlan.py#L365) /
     [`crt::otchlan_minted_tpu_links_standalone`](../tests/native_dosbox_otchlan.rs#L333):
     The baseline already has its Crt in TURBO.TPL and excludes Crt.OBJ. Require
     a first compile from Crt PAS+OBJ without a preplaced patched TPU, capture
     its minted Crt.TPU, then relink without the source/object and compare EXEs.
     TPC's library precedence must be controlled in both passes.

161. [`test_otchlan_link_ledger_applies_tpu_bundle`](../tests/test_dosbox_otchlan.py#L397) /
     [`crt::otchlan_link_ledger_applies_tpu_bundle`](../tests/native_dosbox_otchlan.rs#L348):
     The recompile clones pre-verification sources and the already patched
     library. Materialize the returned ledger files, exclude audit shims by
     normal staging rules, and relink from that set against the independent
     PAS+OBJ reference EXE.

162. [`test_overlay_solver_finds_byte_perfect`][py-162] /
     [`native_live_compiler::native_compiler_probes::overlay_solver_finds_byte_perfect`][rs-162]:
     The probe compares plain and solved bytes but only calls
     reconstruct_solved, which returns source. Add the check beside private
     find_lengths: take its returned vector, apply it through Oracle::source,
     rebuild, and compare the complete TPU. No public lengths API is needed.

163. [`test_solved_reconstruct_is_byte_perfect`](../tests/test_dosbox_tpu.py#L93) /
     [`native_live_compiler::solved_reconstruct_is_byte_perfect`](../tests/native_helpers/live_compiler.rs#L365):
     The probe bypasses the checksum config route by calling reconstruct_solved.
     Drive the public native TPU CLI with solve_checksums enabled, capture its
     source, and rebuild with the original objects and timestamp before
     comparing full OVERLAY bytes.

164. [`test_batched_parallel_maps_full`](../tests/test_dosbox_tpu.py#L117) /
     [`compiler_tests::batched_maps_full`](../tpdecomp/src/tpu_solve.rs#L182):
     The Rust oracle evaluates 350 scores serially and has no cache-hit counter
     on this path. Keep the 350 nonmissing results and add sampled
     vector-to-score order checks if desired. Python parallel batching/cache
     accounting belongs in an optional external differential; this serial native
     path cannot exercise it.

### OTCHLAN source checks (165-261)

For the source entries below, default means the standalone unlinked bundle
entry (`reconstruct_exe_bundle_without_ledger` with the splice variable unset
in an isolated process), using the named EXE and local symbol evidence. Both
languages enable splicing by default. Rust's shared `splice_source::plan`
instead passes `true` and `Some(empty)` explicitly: the latter also opens
source dependencies and enables verifier-style alias handling. The plain
`reconstruct_exe_bundle` uses `None` and can keep dependency targets OBJ-backed;
using it blindly would change the contract. Keep exact strings and counts on the
ordinary source route, recording any routing mismatch rather than substituting
forced source or relaxing the assertion. This audit proposes standalone tests
with no Python dependency; TPC/link checks stay opt-in and separate.

165. [`test_large_executable_pre_entry_data_is_compiled_and_wrapped`](../tests/test_otchlan.py#L67) /
     [`splice_source::large_executable_pre_entry_data_is_compiled_and_wrapped`](../tests/native_otchlan.rs#L533):
     Move the dead `Write('****')` pool, `0F8h` spelling, and per-line
     127-character ceiling to default main source. The spelling and width checks
     do not compile the program.

166. [`test_body_calls_cover_pieces_and_begin_calls_the_rest`][py-166] /
     [`native_otchlan_piece_coverage::body_calls_cover_pieces_and_begin_calls_the_rest`][rs-166]:
     The hand-built tape counts entry-targeting BASM `E8` calls as `call_to` and
     infers the 26 begin entries from a fixed list. Drive the native grouping
     pipeline and distinguish the four 3-byte body markers from BASM; separately
     derive the begin calls from emitted output before asserting full coverage.
     The legacy 30-group partition is a stage pin, not the default spliced
     wrapper count.

167. [`test_pre_entry_unit_scan_pins`](../tests/test_otchlan.py#L119) /
     [`splice_source::pre_entry_unit_scan_pins`](../tests/native_otchlan.rs#L612):
     The finished plan exports candidate addresses and declines, but does not
     exercise the reference's isolated scan inputs. Invoke native
     `scan_pre_entry_spans` with relocation-qualified units, empty per-unit
     entries, inferred cell names and protected body literals; check the same
     ordered 39 starts and empty rejection tally before splice admission.

168. [`test_str_num_renders_param_values`](../tests/test_otchlan.py#L158) /
     [`splice_source::str_num_renders_param_values`](../tests/native_otchlan.rs#L1367):
     Check all three value-parameter `Str` calls on default source, keeping
     `L1838` in main and `L258`/`L256` in the host so one renderer cannot mask a
     miss in the other.

169. [`test_str_shortint_byte_renders_cast`](../tests/test_otchlan.py#L173) /
     [`splice_source::str_shortint_byte_renders_cast`](../tests/native_otchlan.rs#L1374):
     Move `Str(ShortInt(L2), L22)` to default main source; preserve the explicit
     signed cast from the Byte local.

170. [`test_otchlan_long_range_ifs_render`](../tests/test_otchlan.py#L251) /
     [`splice_source::otchlan_long_range_ifs_render`](../tests/native_otchlan.rs#L1379):
     Count the same eight range-folded `if` lines with the existing regex on
     default main output; counting all native `if` lines would lose the long-
     range condition pin.

171. [`test_file_call_rows`](../tests/test_otchlan.py#L266) /
     [`splice_source::file_call_rows`](../tests/native_otchlan.rs#L943):
     Move the main `book.dat` and local-file assign/reset/rewrite/close pins and
     host parameter-based file calls to default output, preserving the per-file
     split.

172. [`test_delete_statement_rows`](../tests/test_otchlan.py#L292) /
     [`splice_source::delete_statement_rows`](../tests/native_otchlan.rs#L702):
     Run the Delete matrix on default main, 0D57, 13ED and 17C6 source. Keep the
     combined length expression, the lost `lea` and both absent `0C12h`
     references alongside the positive statements.

173. [`test_far_param_string_assign_rows`](../tests/test_otchlan.py#L330) /
     [`splice_source::far_param_string_assign_rows`](../tests/native_otchlan.rs#L1385):
     Use default source for both directions of the main far-parameter string
     copy and `A2 := A1` in 0D57; a main-only check misses the unit renderer.

174. [`test_str_pair_rows`](../tests/test_otchlan.py#L346) /
     [`splice_source::str_pair_rows`](../tests/native_otchlan.rs#L721):
     Apply the string-pair matrix to default output, including main record-field
     equality and OR exits and the 0D57/17C6 compares, loop exits and surviving
     conditional goto.

175. [`test_str_chain_arg_call_rows`](../tests/test_otchlan.py#L386) /
     [`splice_source::str_chain_arg_call_rows`](../tests/native_otchlan.rs#L1392):
     Pin the two `Copy` arguments passed to `P4E87` together with the PREFIX_02
     header, pad and `L282: string[24]` on default main source.

176. [`test_str_mixed_arg_call_rows`](../tests/test_otchlan.py#L404) /
     [`splice_source::str_mixed_arg_call_rows`](../tests/native_otchlan.rs#L1399):
     On default main source retain `{$V-}`, the full mixed `P5EBF` actual list
     and the local string prepend; the directive is part of the call contract.

177. [`test_ptr_table_copy_source_rows`](../tests/test_otchlan.py#L422) /
     [`splice_source::ptr_table_copy_source_rows`](../tests/native_otchlan.rs#L957):
     Move the 0D57 `Copy(G3048[L782]^.F0009, L774, 1)` assignment to default
     source; retain the dereference and field rather than merely asserting a
     Copy call.

178. [`test_frame_array_read_rows`](../tests/test_otchlan.py#L434) /
     [`splice_source::frame_array_read_rows`](../tests/native_otchlan.rs#L962):
     On default main source retain the `ReadLn` into `L65E[L2]`, both local
     string-array bounds and the absence of the old `796h` frame address load.

179. [`test_frame_array_elements_as_call_args`](../tests/test_otchlan.py#L451) /
     [`splice_source::frame_array_elements_as_call_args`](../tests/native_otchlan.rs#L972):
     Use default main for all three calls using `L65E[L2]`; keep the `bp + di -
     665h` control to detect accidental conversion of the unrelated addressing
     form.

180. [`test_folded_string_table_rows`](../tests/test_otchlan.py#L468) /
     [`splice_source::folded_string_table_rows`](../tests/native_otchlan.rs#L743):
     Test default 0D57 declaration of the `G1270` one-based array and `T1270`
     element, plus main field writes, compare, Copy and file I/O; the source
     test does not verify physical record placement.

181. [`test_trivial_pre_sites_name_otchlan_textcolor`](../tests/test_otchlan.py#L550) /
     [`layout_evidence::trivial_pre_sites_name_otchlan_textcolor`](../tests/native_otchlan.rs#L133):
     Replace the test-local scan and jump qualifier with the native production
     path; obtain the Crt arity/cleanup pairs from stock signature evidence.
     Retain the 64 qualified sites, TextColor histogram, widths 5/8/9 and empty-
     map control. A Python-feature-only twin cannot close the standalone
     integration gap.

182. [`test_no_bare_gotos_in_reconstruction`](../tests/test_otchlan.py#L658) /
     [`splice_source::no_bare_gotos_in_reconstruction`](../tests/native_otchlan.rs#L306):
     Count 98 `goto Lxxxx;` tokens on default main output, including inline
     conditional tails; the test name does not imply a zero-goto requirement.
     Rust counts 107: its procedure decoder keeps nine conditional gotos to
     labels before assembly. It also pins the 93 bare gotos.

183. [`test_prefix_24_boolean_param_gotos`](../tests/test_otchlan.py#L775) /
     [`splice_source::prefix_24_boolean_param_gotos`](../tests/native_otchlan.rs#L1407):
     Check the exact negated A1 and A2 branches to `L98AD` and `L9A8D` under
     default main routing, retaining their Pascal goto tails.

184. [`test_no_multi_test_until_in_main`](../tests/test_otchlan.py#L787) /
     [`splice_source::no_multi_test_until_in_main`](../tests/native_otchlan.rs#L327):
     Move both the negative `until (...) and` check and the exact six ordered
     nontrivial exits to default main source, keeping the local-exit exclusion.

185. [`test_real_trunc_write_rows`](../tests/test_otchlan.py#L819) /
     [`splice_source::real_trunc_write_rows`](../tests/native_otchlan.rs#L1413):
     On default main source keep the two `Trunc(G1262 / 180.0)` hits and exact
     standalone/nested WriteLn renderings; a substring count alone misses the
     nesting.

186. [`test_val_rows_convert_unit_sites`](../tests/test_otchlan.py#L839) /
     [`splice_source::val_rows_convert_unit_sites`](../tests/native_otchlan.rs#L1173):
     Use default source for Val counts 26/4/4/11 across 0D57/13ED/17C6/main, the
     status-cell types and representative actuals; retain the two units'
     negative raw-helper pins.

187. [`test_otchlan_bundle_splits_cyclic_units`](../tests/test_otchlan.py#L874) /
     [`splice_source::otchlan_bundle_splits_cyclic_units`](../tests/native_otchlan.rs#L370):
     Use the ordinary unlinked bundle route that permits candidate source
     dependencies; a conservative pre-link plan can demote dependency targets.
     Assert all three source units/no OBJ, implementation-only cycle edges,
     follower uses order and absence of duplicate unit names. Keep the TPC
     split- unit link in its opt-in gate.

188. [`test_chunk_funcall_shapes`](../tests/test_otchlan.py#L1032) /
     [`splice_source::chunk_funcall_shapes`](../tests/native_otchlan.rs#L980):
     Keep the native synthetic Random/long-sub hits and miss and the live
     `3181h` hit in the `30E2h` pre-entry region. Route the six rendered
     expression pins and assignment count of 11 through default main source.

189. [`test_long_const_carve_join`](../tests/test_otchlan.py#L1111) /
     [`splice_source::long_const_carve_join`](../tests/native_otchlan.rs#L1311):
     Preserve the synthetic LongInt join/miss cases and inferred word
     boundaries; run the two G58A8 stores, long subtraction and neighboring
     nonjoin assertions on default main output.

190. [`test_otchlan_main_var_section`](../tests/test_otchlan.py#L1182) /
     [`splice_source::otchlan_main_var_section`](../tests/native_otchlan.rs#L346):
     Require the var header and exact `F0052`/`F0088` filler arrays plus the
     `G5888` assignment on default main; the source bounds alone do not measure
     linked DS.

191. [`test_otchlan_host_declares_the_unowned_gap`](../tests/test_otchlan.py#L1200) /
     [`splice_source::otchlan_host_declares_the_unowned_gap`](../tests/native_otchlan.rs#L1423):
     Check default 0D57 ownership of `F031C`, `G0346` and the `B0C06` ShortInt
     declaration; do not infer linked addresses from their presence.

192. [`test_cbw_far_ifelse_renders`](../tests/test_otchlan.py#L1238) /
     [`splice_source::cbw_far_ifelse_renders`](../tests/native_otchlan.rs#L554):
     Check default main for the complete `if G1262 >= 1260 then begin` line and
     removal of `goto LCBA6`, preserving the signed far-branch inversion pin.

193. [`test_strfar_inversion_renders`](../tests/test_otchlan.py#L1253) /
     [`splice_source::strfar_inversion_renders`](../tests/native_otchlan.rs#L1431):
     On default main require `G01B0 = 'le322;'` in the inverted if and no `db
     $E9, $7D, $00` branch residue.

194. [`test_folded_record_table_declares_one_based_array`](../tests/test_otchlan.py#L1927) /
     [`splice_source::folded_record_table_declares_one_based_array`](../tests/native_otchlan.rs#L1013):
     Check default 0D57 declaration of one-based `G31EA` and its 13ED consumer's
     `[1].F0000` write with no subtract-one index; both ownership and use
     matter.

195. [`test_linked_obj_data_segment_words_relocate_to_the_data_unit`](../tests/test_otchlan.py#L1941) /
     [`splice_source::linked_obj_data_segment_words_relocate_to_the_data_unit`](../tests/native_otchlan.rs#L462):
     On default output require `_TPD1BAE.PAS` to use TPDLOW and the documentary
     OBJ to contain the length-prefixed `LOW` marker. This checks emitted
     artifacts; relocation results require a linked-byte gate.

196. [`test_otchlan_counted_loops_render_as_for`](../tests/test_otchlan.py#L1956) /
     [`splice_source::otchlan_counted_loops_render_as_for`](../tests/native_otchlan.rs#L312):
     Move the four exact G104E `for` I/O loops and the count of two multiline
     numeric loops to default main source.

197. [`test_otchlan_pocket_literal_assigns_convert`](../tests/test_otchlan.py#L1973) /
     [`splice_source::otchlan_pocket_literal_assigns_convert`](../tests/native_otchlan.rs#L434):
     On default main pin both G1270 field literal stores, eleven `miasto.are`
     assignments and absence of the `0A84h` helper call.

198. [`test_0d57_varvar_streq_claims_operand`](../tests/test_otchlan.py#L1992) /
     [`splice_source::unit_0d57_varvar_streq_claims_operand`](../tests/native_otchlan.rs#L903):
     Require default 0D57 to declare G2F3A as a string, render the equality loop
     exit twice, and emit no `0B5Bh` call there.

199. [`test_0d57_callres_streq_threads_result`](../tests/test_otchlan.py#L2007) /
     [`splice_source::unit_0d57_callres_streq_threads_result`](../tests/native_otchlan.rs#L910):
     Check default 0D57 for two conditions threading `P6912(A2)` into the string
     comparison and zero raw `0B5Bh` calls.

200. [`test_0d57_charelem_streq_threads_char`](../tests/test_otchlan.py#L2021) /
     [`splice_source::unit_0d57_charelem_streq_threads_char`](../tests/native_otchlan.rs#L916):
     Check default 0D57 for both `Length(A1)` loop bound and `A1[L516] = A0`,
     with no string-equality helper residue.

201. [`test_0d57_p22fd_streq_demotes_via_param_goto`](../tests/test_otchlan.py#L2036) /
     [`splice_source::unit_0d57_p22fd_streq_demotes_via_param_goto`](../tests/native_otchlan.rs#L923):
     Run the P22FD string/parameter-goto pins against default 0D57, retaining
     the dereferenced field compare and all four A0 goto destinations as well as
     the no-`0B5Bh` check.

202. [`test_0d57_breakout_callconds_convert`](../tests/test_otchlan.py#L2077) /
     [`splice_source::unit_0d57_breakout_callconds_convert`](../tests/native_otchlan.rs#L827):
     On default 0D57 pin the two `TPD13ED.P3645('s', ...)` conditions with
     `L288` and `L1554` and no `or al, al` result-test residue.

203. [`test_0d57_val_char_source_materializes`](../tests/test_otchlan.py#L2094) /
     [`splice_source::unit_0d57_val_char_source_materializes`](../tests/native_otchlan.rs#L1198):
     On default 0D57 pin `Val(A0[L278], L280, G2D38)` and zero calls to `1299h`,
     preserving the Char element as the source actual.

204. [`test_0d57_readln_farparam_dest`](../tests/test_otchlan.py#L2107) /
     [`splice_source::readln_farparam_dest_0d57`](../tests/native_otchlan.rs#L469):
     Check default 0D57 for `ReadLn(G2B32, A3)` and both pointer-table fields
     read from L514, plus no `0929h` calls.

205. [`test_13ed_readln_tablecell_byte`](../tests/test_otchlan.py#L2123) /
     [`splice_source::unit_13ed_readln_tablecell_byte`](../tests/native_otchlan.rs#L1085):
     Run the 13ED Byte-cell `ReadLn(L514, G31EA[L257].F0001)` and no-`0990h`
     assertions on default unit output.

206. [`test_13ed_indexed_file_io_demotes_via_overlay`](../tests/test_otchlan.py#L2137) /
     [`splice_source::unit_13ed_indexed_file_io_demotes_via_overlay`](../tests/native_otchlan.rs#L1092):
     Check default 0D57 for `G31EA` and the absolute `G3732` overlay and default
     13ED for its indexed reads/writes and five absent helper offsets. Source
     pins do not establish the overlay's linked address.

207. [`test_otchlan_system_demotes_without_demand`](../tests/test_otchlan.py#L2163) /
     [`splice_source::otchlan_system_demotes_without_demand`](../tests/native_otchlan.rs#L443):
     Check default bundle placement for missing live `TPD1BAE` PAS/OBJ, the
     documentary stub note, exact main uses order and no live uses of that unit.
     Keep verifier retries separate: fallback may recover System under a
     different link policy.

208. [`test_cracked_bundle_stays_dos_83_linkable`](../tests/test_otchlan.py#L2191) /
     [`splice_source::cracked_bundle_stays_dos_83_linkable`](../tests/native_otchlan.rs#L1293):
     Use raw `OTCHLAN.CRACKED.EXE` via the default bundle route; retain
     `OTCHLAN_.PAS`, the matching program identifier and all PAS/OBJ/TPU stem
     checks. The separate opt-in cracked EXE test checks linked bytes.

209. [`test_sized_begin_piece_drops_its_raw_frame`](../tests/test_otchlan.py#L2210) /
     [`splice_source::sized_begin_piece_drops_its_raw_frame`](../tests/native_otchlan.rs#L1438):
     Scope the default-main check to the procedure containing the same marker;
     require its Byte local and pad and no raw frame prologue, stack allocation
     or pop.

210. [`test_begin_piece_pools_its_leading_records_through_dead_statements`](../tests/test_otchlan.py#L2234) /
     [`splice_source::begin_piece_pools_its_leading_records_through_dead_statements`](../tests/native_otchlan.rs#L1448):
     On default main find the wrapper with the `txrest` prepend; require its
     leading literal pool to avoid `db` before `repeat` and omit both raw frame
     pushes and pops.

211. [`test_recovered_ret_n_spans_cut_their_own_headered_pieces`](../tests/test_otchlan.py#L2256) /
     [`splice_source::recovered_ret_n_spans_cut_their_own_headered_pieces`](../tests/native_otchlan.rs#L754):
     In default main keep the two concrete recovered spans: first local-bearing
     with no frame or raw max-length push, second PREFIX_08 with the Word var
     parameter and all five comparisons. Preserve the negative dead-pool/helper
     pins on PREFIX_08.

212. [`test_main_block_pools_its_trailing_records`](../tests/test_otchlan.py#L2292) /
     [`splice_source::main_block_pools_its_trailing_records`](../tests/native_otchlan.rs#L543):
     Check the default main program block for the pool comment and ordering of
     `****` before `lekcja22`; keep `WriteLn('')` and reject the synthetic empty
     G01B0 store.

213. [`test_every_recovered_ret_n_span_owns_its_header`](../tests/test_otchlan.py#L2331) /
     [`splice_source::every_recovered_ret_n_span_owns_its_header`](../tests/native_otchlan.rs#L1457):
     Count the exact default main PREFIX headers (20 parameterized procedures
     and one parameterized function), ignoring call sites and bare wrappers.

214. [`test_string_or_chains_render_as_one_if`](../tests/test_otchlan.py#L2348) /
     [`splice_source::string_or_chains_render_as_one_if`](../tests/native_otchlan.rs#L1465):
     Check the complete multi-map OR chains in default main, including the final
     branch form for both the `kopalnia.are` and `ogrj.are` cases.

215. [`test_one_sided_boolean_result_declares_function`](../tests/test_otchlan.py#L2420) /
     [`splice_source::one_sided_boolean_result_declares_function`](../tests/native_otchlan.rs#L365):
     Default 0D57 must still declare `TPDR0D57(A0: string): Boolean`. The
     documented native/Python caller naming split (`P6710` vs `TPDR0D57`)
     warrants checking this exact declaration without substituting a caller or
     treating link equality as source equality.

216. [`test_char_arg_call_with_kind_votes`](../tests/test_otchlan.py#L2482) /
     [`splice_source::char_arg_call_with_kind_votes`](../tests/native_otchlan.rs#L505):
     In default main keep both unconditional and guarded `P55CA(G00DC[1], B0C08,
     G0C12)`; in 0D57 keep the matching var Byte/Integer signature and data
     kinds.

217. [`test_readln_char_local`](../tests/test_otchlan.py#L2507) /
     [`splice_source::readln_char_local`](../tests/native_otchlan.rs#L1473):
     Require `L1: Char`, `ReadLn(L1)` and the `t`/`n` loop exit together on
     default main source.

218. [`test_case_dispatches_render`](../tests/test_otchlan.py#L2524) /
     [`splice_source::case_dispatches_render`](../tests/native_otchlan.rs#L775):
     Move the Trunc-selector case and label 10 in 0D57 and the main
     `G0302`/`kicha` and `'t'` case pins to default source.

219. [`test_main_looptop_copy_chain`](../tests/test_otchlan.py#L2545) /
     [`splice_source::main_looptop_copy_chain`](../tests/native_otchlan.rs#L1481):
     Check `L512 := Copy(A0, Length(A0), 1)` on default main, keeping the loop-
     top length expression in the emitted statement.

220. [`test_main_threaded_copy_chain`](../tests/test_otchlan.py#L2561) /
     [`splice_source::main_threaded_copy_chain`](../tests/native_otchlan.rs#L1021):
     Pin both default-main Concat/Copy chains assigning `G1270[L1].F0000`,
     retaining the separate offsets and Length operands for `L692[L3]` and
     `L65E[L2]`.

221. [`test_main_farray_tail_copy_chain`](../tests/test_otchlan.py#L2580) /
     [`splice_source::main_farray_tail_copy_chain`](../tests/native_otchlan.rs#L1028):
     Check the default-main `L692[L4] := Copy(L332, 1, L3 - 1)` and absence of
     the raw `898h` destination address load.

222. [`test_main_strtable_append_chain`](../tests/test_otchlan.py#L2596) /
     [`splice_source::main_strtable_append_chain`](../tests/native_otchlan.rs#L885):
     Require the default-main signed Str conversion from G3F82 and the full L60
     low-table append; retain the host's `array[0..700] of Word` declaration.

223. [`test_main_byte_for_loop_over_param_length_borrows_temp`](../tests/test_otchlan.py#L2634) /
     [`splice_source::main_byte_for_loop_over_param_length_borrows_temp`](../tests/native_otchlan.rs#L1486):
     On default main check the Byte loop over `Length(A1)` and absence of both
     the extra `L515` local and `goto L8A70`.

224. [`test_randomize_statement_rows`](../tests/test_otchlan.py#L2668) /
     [`splice_source::randomize_statement_rows`](../tests/native_otchlan.rs#L1204):
     Run the indentation-sensitive Randomize counts 9/7/1/1 against the four
     default PAS files, keeping the deeper 0CFB statement indentation.

225. [`test_halt_rows`](../tests/test_otchlan.py#L2682) /
     [`splice_source::halt_rows`](../tests/native_otchlan.rs#L1494):
     Keep the native System+0116h helper identification and move both two-Halt
     counts and no-raw-offset pins to default main/0D57 source.

226. [`test_upcase_helper_and_sites`](../tests/test_otchlan.py#L2710) /
     [`splice_source::upcase_helper_and_sites`](../tests/native_otchlan.rs#L785):
     Keep the native UpCase fingerprint and run the global, local, parameter and
     loop render pins on default main plus the 0D57/17C6 sites. Retain the
     main's no-`12CAh` control.

227. [`test_string_or_of_ands_render_as_one_if`](../tests/test_otchlan.py#L2743) /
     [`splice_source::string_or_of_ands_render_as_one_if`](../tests/native_otchlan.rs#L355):
     Move both condition pins to default main and retain parentheses around the
     paired AND clauses under OR, including the `kr342;` control condition.

228. [`test_string_element_accesses_keep_their_string`](../tests/test_otchlan.py#L2758) /
     [`splice_source::string_element_accesses_keep_their_string`](../tests/native_otchlan.rs#L798):
     On default source require bounded G00DC and unbounded G0D38 strings in 0D57
     and the main `Length(G0142)` guard, rather than accepting byte-cell
     substitutions.

229. [`test_otchlan_main_names_linked_low_tables`](../tests/test_otchlan.py#L2793) /
     [`splice_source::otchlan_main_names_linked_low_tables`](../tests/native_otchlan.rs#L876):
     Check the default main uses list for TPDLOW as a distinct token and both
     qualified `K0000`/`K005B` lookups; this checks names, not the linked low-
     data bytes.

230. [`test_frame_array_copy_source_renders_element`](../tests/test_otchlan.py#L2809) /
     [`splice_source::frame_array_copy_source_renders_element`](../tests/native_otchlan.rs#L1034):
     On default main check direct `L65E[L2]` copy into L332 and no residual raw
     `14Ch` address load.

231. [`test_stride104_record_declares_and_converts`](../tests/test_otchlan.py#L2823) /
     [`splice_source::stride104_record_declares_and_converts`](../tests/native_otchlan.rs#L1040):
     Require default 0D57 to emit the stride-104 table as `G16E2[1..30]` over a
     record starting with `string[100]` and both element-field copies.

232. [`test_main_framepair_streq_converts_loop`](../tests/test_otchlan.py#L2841) /
     [`splice_source::main_framepair_streq_converts_loop`](../tests/native_otchlan.rs#L933):
     Check default main for the `L146` bound, the `P47F5` call constructing the
     comparator and the `until L74 = L146` exit with no raw equality helper.

233. [`test_main_prefix07_streq_demotes_via_kview`](../tests/test_otchlan.py#L2857) /
     [`splice_source::main_prefix07_streq_demotes_via_kview`](../tests/native_otchlan.rs#L894):
     Pin both PREFIX_07 comparisons through `TPDLOW.Low.K0000[L769]` and the
     recovered header on default main; keep the no-`G0000` control for the
     unwanted local view.

234. [`test_main_strempty_or_fuses_field_rungs`](../tests/test_otchlan.py#L2872) /
     [`splice_source::main_strempty_or_fuses_field_rungs`](../tests/native_otchlan.rs#L1512):
     On default main retain the fused empty-field OR plus the `cmp word ptr [bp
     - 0B08h], 14h` negative control that must stay BASM.

235. [`test_main_strpair_or_until_fuses_rungs`](../tests/test_otchlan.py#L2888) /
     [`splice_source::main_strpair_or_until_fuses_rungs`](../tests/native_otchlan.rs#L1520):
     Use default main for the two frame-pair OR exits and removal of the exact
     `L9793` and `L9D45` labels; do not weaken the count to one example.

236. [`test_parked_wrappers_carry_audit_reconstruction`](../tests/test_otchlan.py#L2905) /
     [`splice_source::parked_wrappers_carry_audit_reconstruction`](../tests/native_otchlan.rs#L407):
     On the ordinary source-dependency-capable plan keep 49/49, 15/15 and 11/11
     span counts and no parked markers, P16CF's wide signature, the
     implementation-only host edge and absence of local low views. A
     conservative pre-link plan can park units; the census is not a compiler
     verification result.

237. [`test_bundle_resolves_p_calls`](../tests/test_otchlan.py#L2948) /
     [`splice_source::bundle_resolves_p_calls`](../tests/native_otchlan.rs#L1528):
     Keep the default-main check for absence of `P30E2` and raw `+ 31h` calls
     and the Boolean PREFIX_0D declaration with at least six references.

238. [`test_fit_string_writeln`](../tests/test_otchlan.py#L3221) /
     [`splice_source::fit_string_writeln`](../tests/native_otchlan.rs#L855):
     Check default 17C6 for the exact `L1638: string[90]`, `P1F34` fit call and
     following WriteLn, so the temporary capacity is still covered.

239. [`test_standard_pair_drops_even_when_the_crt_opens_it`](../tests/test_otchlan.py#L3271) /
     [`splice_source::standard_pair_drops_even_when_the_crt_opens_it`](../tests/native_otchlan.rs#L1220):
     Native ownership is recalculated on a separate model, while Python reads
     the standard pair from the same bundle build/cache that renders 13ED. Check
     the actual default bundle's ownership evidence for `5902h`/`5A02h`
     alongside omitted Text declarations and implicit WriteLn; keep the native
     model check as a narrower supplement.

240. [`test_p66a7_declares_word_function`](../tests/test_otchlan.py#L3648) /
     [`splice_source::p66a7_declares_word_function`](../tests/native_otchlan.rs#L516):
     Check default 0D57 for both the Word-returning P66A7 declaration and `G31DC
     := P66A7(7) + 80;`.

241. [`test_unit_string_chain_game_sites`](../tests/test_otchlan.py#L3667) /
     [`splice_source::unit_string_chain_game_sites`](../tests/native_otchlan.rs#L650):
     Keep the string-result Concat cases, P3466 declaration/call, G31EA fields
     and G457B store across default 0D57/13ED/17C6; the conservative planner may
     keep dependent units object-backed.

242. [`test_55ca_pointer_table_and_far_params`](../tests/test_otchlan.py#L3725) /
     [`splice_source::unit_55ca_pointer_table_and_far_params`](../tests/native_otchlan.rs#L678):
     Keep the isolated native G3048 table sweep with `(101, 4, pointer, None)`
     and check default 0D57 for the pointee declaration, P55CA signature, field
     writes, far-var stores and expression actuals. The sweep does not prove
     source routing.

243. [`test_boolean_call_condition_game_sites`](../tests/test_otchlan.py#L3771) /
     [`splice_source::boolean_call_condition_game_sites`](../tests/native_otchlan.rs#L834):
     Check default 0D57 for its two P3645 Boolean condition forms, including the
     indexed flag conjunction, and reject a partial-reconstruction marker.

244. [`test_folded_record_table_game_site`](../tests/test_otchlan.py#L3791) /
     [`splice_source::folded_record_table_game_site`](../tests/native_otchlan.rs#L478):
     Carry the G46D0 field-store matrix into default 17C6 source and retain
     default host ownership/type, no stray G4966 scalar, and the main G58AC
     expression.

245. [`test_unit_1ad0_expression_chain_game_site`](../tests/test_otchlan.py#L3823) /
     [`splice_source::unit_1ad0_expression_chain_game_site`](../tests/native_otchlan.rs#L627):
     On default 17C6 pin the 11/11 unblocked census, TPDLOW view, G5870
     increment and string-field chain without parked output, an absolute low
     view or W5870.

246. [`test_word_refinement_declares_shared`](../tests/test_otchlan.py#L3890) /
     [`splice_source::word_refinement_declares_shared`](../tests/native_otchlan.rs#L1166):
     Assert the three shared Integer declarations `G31E4`, `G586A` and `G586C`
     on default 0D57; a successful standalone kind inference alone does not
     establish emitted ownership.

247. [`test_bare_piece_calls_render_pascal`](../tests/test_otchlan.py#L4047) /
     [`splice_source::bare_piece_calls_render_pascal`](../tests/native_otchlan.rs#L522):
     Count the bare Pascal PREFIX calls by exact trimmed line in default main;
     reject their raw calls while requiring the intentionally retained PREFIX_14
     BASM form.

248. [`test_piece_call_args_render`](../tests/test_otchlan.py#L4068) /
     [`splice_source::piece_call_args_render`](../tests/native_otchlan.rs#L561):
     Use default main to pin PREFIX_17/26/1F actuals with their counts, unit-
     qualified calls, and exactly two raw PREFIX_14 entries; those residual BASM
     calls are a positive control.

249. [`test_word_table_shapes_convert`](../tests/test_otchlan.py#L4098) /
     [`splice_source::word_table_shapes_convert`](../tests/native_otchlan.rs#L1104):
     Check default 13ED for each G3732 word-table statement once and the one
     remaining raw compare, plus default main's single G3F82 assignment.

250. [`test_lone_inc_spells_inc_call`](../tests/test_otchlan.py#L4121) /
     [`splice_source::lone_inc_spells_inc_call`](../tests/native_otchlan.rs#L821):
     Pin the adjacent `Inc(L257)`/`L0499`/G3732 store in default 13ED and
     `Inc(G31E4)` in default 0D57, preserving the dedicated Inc spelling.

251. [`test_word_self_arith_spells_self_add`](../tests/test_otchlan.py#L4135) /
     [`splice_source::word_self_arith_spells_self_add`](../tests/native_otchlan.rs#L805):
     In default main keep the consecutive L78/L90 self-adds and guarded L260
     self-add; also require the 0D57 A1 increment to remain an assignment.

252. [`test_word_zero_local_spells_zero`](../tests/test_otchlan.py#L4148) /
     [`splice_source::word_zero_local_spells_zero`](../tests/native_otchlan.rs#L1214):
     Keep zero-before-Copy for main L90 and zero-before-Val for host L1038 as
     adjacent lines in default output.

253. [`test_word_const_frame_spells_const`](../tests/test_otchlan.py#L4156) /
     [`splice_source::word_const_frame_spells_const`](../tests/native_otchlan.rs#L1049):
     Require the `L292 := 200` store immediately before the `L0FA3` goto in
     default main, preserving location as well as value.

254. [`test_byte_widen_spells_widen`](../tests/test_otchlan.py#L4162) /
     [`splice_source::byte_widen_spells_widen`](../tests/native_otchlan.rs#L496):
     Check both contextual default-source widening anchors, the main G58CA field
     assignment after L7 initialization and the 17C6 G587C store after WriteLn.

255. [`test_word_copy_frame_spells_copy`](../tests/test_otchlan.py#L4170) /
     [`splice_source::word_copy_frame_spells_copy`](../tests/native_otchlan.rs#L863):
     The current Rust body already has both main copy directions and all three
     TPD17C6 pins; the ledger's omission claim is stale. Move those existing
     checks to default source and keep the two-copy count and `L290B` goto.

256. [`test_ifield_zero_store_spells_zero`](../tests/test_otchlan.py#L4183) /
     [`splice_source::ifield_zero_store_spells_zero`](../tests/native_otchlan.rs#L1054):
     Run the consecutive G58CA field zeros and 5/4 store counts on default main
     along with all four indexed field-zero statements in default 0D57.

257. [`test_ifield_word_if_spells_if`](../tests/test_otchlan.py#L4199) /
     [`splice_source::ifield_word_if_spells_if`](../tests/native_otchlan.rs#L812):
     Keep both G46D0[A0].F0004 condition shapes in default main and the exact
     `L36FC` goto in default 17C6.

258. [`test_ifield_word_read_spells_read`](../tests/test_otchlan.py#L4211) /
     [`splice_source::ifield_word_read_spells_read`](../tests/native_otchlan.rs#L1068):
     Check both G46D0[A0] word-field loads into L1554 and L1564 in default main,
     preserving distinct F0002/F0000 fields.

259. [`test_byte_table_adjust_spells_adjust`](../tests/test_otchlan.py#L4218) /
     [`splice_source::byte_table_adjust_spells_adjust`](../tests/native_otchlan.rs#L843):
     On default 0D57/17C6 retain the +1000 adjusted Byte-table writes and
     corresponding compound conditions; require three hits for the `L770`
     condition with negated `P3645('w', L768)` in 17C6.

260. [`test_ifield_byte_field_spells_byte`](../tests/test_otchlan.py#L4233) /
     [`splice_source::ifield_byte_field_spells_byte`](../tests/native_otchlan.rs#L1074):
     Require all five default 13ED `G31EA` Byte-field lines, including the
     100/75 thresholds, `L33F0` branch, and the `F0021` zero store.

261. [`test_byte_table_shapes_convert`](../tests/test_otchlan.py#L4244) /
     [`splice_source::byte_table_shapes_convert`](../tests/native_otchlan.rs#L1114):
     Run the one-hit G37AD statements and remaining raw compare on default 13ED,
     together with the single absolute Byte overlay and neighboring ShortInt
     cell in default 0D57.

### S1a cases 262-341

262. [`test_long_jcc_sweep`](../tests/test_s1a_lib.py#L33) /
     [`long_jcc_sweep`](../tests/native_matcher_sweeps.rs#L90):
     Frozen booleans for JE/JNE/JMP/CALL/MOV over >50,000 calls replace live
     comparisons; run all five IDs through `probe_long_jcc` with the live view.

263. [`test_push_pop_acc_edges`](../tests/test_s1a_lib.py#L49) /
     [`push_pop_acc_edges`](../tests/fixtures/shape-matcher-cases.rs#L2355):
     Frozen booleans cover bytes `52 53 50 59 5e 5f 90` and positions -4 through
     7; run live `push_acc`/`pop_arg` via `SpanView`, keeping the True anchors
     at positions 0 and 3 respectively.

264. [`test_push_pop_acc_sweep`](../tests/test_s1a_lib.py#L64) /
     [`push_pop_acc_sweep`](../tests/native_matcher_sweeps.rs#L98):
     Frozen booleans are grouped by matcher; Rust counts both calls, Python
     counts each position once. Run both probes against the live helpers and
     preserve the >10,000 distinct-position floor in that gate.

265. [`test_bp_operands_sweep`](../tests/test_s1a_lib.py#L81) /
     [`bp_operands_sweep`](../tests/native_matcher_sweeps.rs#L73):
     Rust freezes displacement/width lists from instruction ID and operand text;
     compare the live Python list to `list(bp_operands(view, pos))`, including
     empty lists and tuple members.

266. [`test_bp_operands_edges`](../tests/test_s1a_lib.py#L95) /
     [`bp_operands_edges`](../tests/fixtures/shape-matcher-cases.rs#L2575):
     Fourteen frozen lists cover BP+DI and bare BP misses, byte/word/dword and
     LDS widths, two BP operands, and uppercase `0X10` yielding zero. Recheck
     all through the probe with synthetic mnemonic and operand text.

267. [`test_value_operand_battery`](../tests/test_s1a_lib.py#L124) /
     [`value_operand_battery`](../tests/native_operand_batteries.rs#L39):
     Seven byte slices pin memory/immediate hits (including `FFFFh`), empty,
     truncated, extra-byte and A0 misses. Every 97th corpus instruction also has
     frozen address, bytes and outcome; restore live `bytes` probe parity on
     both sets.

268. [`test_array_element_battery`](../tests/test_s1a_lib.py#L138) /
     [`native_render_helpers::array_element_battery`](../tests/native_helpers/render.rs#L45):
     Native `IndexMap` pins empty, boundary and overlap behavior; it bypasses
     ordered Python pair extraction. Compare pair-list probe calls with dict
     iteration in both A/B orders, especially at offsets 5, 7 and 9.

269. [`test_long_imm_battery`](../tests/test_s1a_lib.py#L157) /
     [`native_render_helpers::long_imm_battery`](../tests/native_helpers/render.rs#L27):
     All ten cases yield None: width 9 is unsupported and the width 1/2 buffers
     are short. Add signed-hit inputs to both gates (5 bytes at width 1 ending
     `80`, 6 at width 2 ending `00 80`) and compare the probe live.

270. [`test_param_slot_name_battery`](../tests/test_s1a_lib.py#L177) /
     [`native_render_helpers::param_slot_name_battery`](../tests/native_helpers/render.rs#L62):
     Native assertions pin `A{index}` at 0, 1, 25, 26, -1, 100 and 1000000.
     Retain a live Python/probe comparison for those same integer inputs.

271. [`test_char_literal_battery`](../tests/test_s1a_lib.py#L185) /
     [`native_render_helpers::char_literal_battery`](../tests/native_helpers/render.rs#L76):
     Rust computes expected quote doubling, printable literals and `#` forms for
     `1Eh..80h` and outliers including -1 and 1000; compare the Python probe
     live over the same range and outliers.

272. [`test_reg_zero_sweep`](../tests/test_s1a_lib.py#L193) /
     [`reg_zero_sweep`](../tests/native_s1a_sweeps.rs#L30):
     Frozen register indices/None replace live `_reg_zero` results; compare the
     single-instruction probe at each sampled index through `SpanView`.

273. [`test_reg_zero_edges`](../tests/test_s1a_lib.py#L207) /
     [`reg_zero_edges`](../tests/native_matcher_extended.rs#L69):
     Replay pins all 32 same-register SUB/XOR combinations plus mixed-register,
     overlong, truncated and relocated misses. Compare typed results live
     through the probe, including the relocation flag.

274. [`test_wordmul_text_battery`](../tests/test_s1a_lib.py#L221) /
     [`native_render_helpers::wordmul_text_battery`](../tests/native_helpers/render.rs#L88):
     Rust pins `G := G - (A - B) * 6;` and rejects a string or missing term;
     compare the live renderer and probe using the five-field site and names
     dict to cover conversion as well.

275. [`test_boolean_call_battery`](../tests/test_s1a_lib.py#L235) /
     [`native_render_helpers::boolean_call_battery`](../tests/native_helpers/render.rs#L96):
     Native `SigMin` checks FB, non-Boolean FX, unknown offset, empty segment
     and missing segment. Compare the probe's nested `(name, bool)` tuple maps
     live against Python's attribute-bearing signature objects.

276. [`test_word_index_load_sweep`](../tests/test_s1a_lib.py#L257) /
     [`word_index_load_sweep`](../tests/native_s1a_sweeps.rs#L108):
     Frozen optional scope/kind/offset tuples for unit, main and None cover
     >30,000 calls; run the live probe with all three scope arguments.

277. [`test_word_index_load_edges`](../tests/test_s1a_lib.py#L273) /
     [`word_index_load_edges`](../tests/native_matcher_edges.rs#L133):
     All 24 recorded calls cover negative/positive/zero BP, absolute DI,
     overlong bytes and NOP across four scopes. Compare live, preserving empty
     string as distinct from None.

278. [`test_real_prec_battery`](../tests/test_s1a_lib.py#L287) /
     [`native_render_helpers::real_prec_battery`](../tests/native_helpers/render.rs#L113):
     Eleven native pairs pin rendered text and precedence, including parentheses
     on equal-precedence right operands, `(a+b) * c`, and empty or unusual
     operators. Check probe tuple shape and values live.

279. [`test_byte_const_assign_sweep`](../tests/test_s1a_lib.py#L309) /
     [`byte_const_assign_sweep`](../tests/native_s1a_sweeps.rs#L31):
     Frozen optional destination/immediate pairs replace the live C6 store
     matcher comparison; run the indexed probe against the Python leaf.

280. [`test_byte_const_assign_edges`](../tests/test_s1a_lib.py#L323) /
     [`byte_const_assign_edges`](../tests/native_matcher_edges.rs#L90):
     Replay pins `(0x1234, 7)` and misses for short/long C6, C7, relocation and
     wrong mnemonic. Compare the six inputs through actual view conversion.

281. [`test_byte_index_load_sweep`](../tests/test_s1a_lib.py#L337) /
     [`byte_index_load_sweep`](../tests/native_s1a_sweeps.rs#L109):
     Frozen A0/byte-index results check optional scope/kind/offset tuples or
     None for unit/main/None; run all three scopes live through the probe.

282. [`test_byte_index_load_edges`](../tests/test_s1a_lib.py#L353) /
     [`byte_index_load_edges`](../tests/native_matcher_edges.rs#L134):
     Twenty-one replays cover A0 absolute and both widths/signs of BP
     displacement, wrong register width and wrong mnemonic across three scopes.
     Compare live, including local-load rejection in main scope.

283. [`test_file_argument_battery`](../tests/test_s1a_lib.py#L368) /
     [`native_render_helpers::file_argument_battery`](../tests/native_helpers/render.rs#L132):
     Rust mirrors the four set-membership matrices but hardcodes the final
     standard-file set. Pass the current Python `STANDARD_FILES` set through the
     probe and compare `06A2h` suppression and `1234h` formatting live.

284. [`test_ifield_mul_consumer_sweep`](../tests/test_s1a_lib.py#L383) /
     [`ifield_mul_consumer_sweep`](../tests/native_s1a_sweeps.rs#L103):
     Native uses stream length as `total` and freezes factor/displacement/end
     triples or None; run the live probe with that same explicit bound.

285. [`test_ifield_mul_consumer_edges`](../tests/test_s1a_lib.py#L398) /
     [`ifield_mul_consumer_edges`](../tests/native_matcher_edges.rs#L104):
     Replay pins `(6, 16, 2)` for MOV AX,6/MUL and misses at later positions
     with `total=5`. At -1 it checks a native panic; retain Python ValueError
     and probe raise checks in the live gate.

286. [`test_block_abs_ptr_sweep`](../tests/test_s1a_lib.py#L415) /
     [`block_abs_ptr_sweep`](../tests/native_s1a_sweeps.rs#L53):
     Replay compares frozen optional segment/offset/length triples for absolute
     pointer pushes; compare the live window probe at each sample.

287. [`test_block_abs_ptr_edges`](../tests/test_s1a_lib.py#L429) /
     [`block_abs_ptr_edges`](../tests/native_matcher_edges.rs#L25):
     MOV DI/AX and PUSH AX/DI pin `(0x2000, 0x134, 4)` plus misses. Recheck the
     window live and preserve the separate -1 Python ValueError and probe raise
     assertions; native checks a panic.

288. [`test_leaf_prec_battery`](../tests/test_s1a_lib.py#L446) /
     [`native_render_helpers::leaf_prec_battery`](../tests/native_helpers/render.rs#L145):
     Thirteen literal text/precedence pairs cover top-level `*`/`/`, nested
     index/call expressions, empty text and `)(`. Compare the live string probe
     over the same cases.

289. [`test_walk_stop_edges`](../tests/test_s1a_lib.py#L457) /
     [`walk_stop_edges`](../tests/fixtures/shape-matcher-cases.rs#L2593):
     The fixture pins stop index or None on 1/2/1-byte rows across positions
     -2..4 and byte budgets 0..5. Run all 42 through the live view, including
     valid negative positions and exact, split and overrun budgets.

290. [`test_far_slot_ptr_load_sweep`](../tests/test_s1a_lib.py#L470) /
     [`far_slot_ptr_load_sweep`](../tests/native_s1a_sweeps.rs#L54):
     Frozen unsigned BP displacement/byte-length pairs or None replace live
     far-slot LES results; compare the window probe at each sample.

291. [`test_far_slot_ptr_load_edges`](../tests/test_s1a_lib.py#L484) /
     [`far_slot_ptr_load_edges`](../tests/native_matcher_edges.rs#L26):
     Replay pins LES `(0xF0, 3)` and `(0xF000, 4)` plus MOV, overlong, negative
     and past-end misses. Compare these windows live via the probe.

292. [`test_wordsub_text_battery`](../tests/test_s1a_lib.py#L499) /
     [`native_render_helpers::wordsub_text_battery`](../tests/native_helpers/render.rs#L156):
     Rust pins doubled byte and plain shortint subtraction and rejects an
     integer or missing names. Compare live with the six-field tuple, boolean
     flags and typed names dict.

293. [`test_shortenable_jump_sweep`](../tests/test_s1a_lib.py#L516) /
     [`shortenable_jump_sweep`](../tests/native_s1a_sweeps.rs#L32):
     Rust pins the boolean with a false default and sparse true rows; run the
     live probe on sampled jump addresses, targets and raw bytes.

294. [`test_shortenable_jump_edges`](../tests/test_s1a_lib.py#L530) /
     [`shortenable_jump_edges`](../tests/native_matcher_edges.rs#L91):
     Seven frozen booleans include near JMP at `+0x100` versus `+0x7F`, long
     JE/JG, missing target, short JMP and SETO. Check live to cover address and
     optional branch-target extraction.

295. [`test_long_wordside_leaf_sweep`](../tests/test_s1a_lib.py#L555) /
     [`long_wordside_leaf_sweep`](../tests/native_s1a_sweeps.rs#L55):
     Replay freezes the optional displacement/length of a word load with cleared
     DX; run the live scan through `long_wordside_leaf(view, pos)`.

296. [`test_long_wordside_leaf_edges`](../tests/test_s1a_lib.py#L569) /
     [`long_wordside_leaf_edges`](../tests/native_matcher_edges.rs#L27):
     A1 memory load and XOR DX give `(0x1234, 5)`; -1, interior and end
     positions miss. Compare those four calls live via the view.

297. [`test_byte_load_sweep`](../tests/test_s1a_lib.py#L580) /
     [`byte_load_sweep`](../tests/native_s1a_sweeps.rs#L33):
     Frozen memory/frame tags with offsets or None replace live `_byte_load`;
     compare the indexed probe result's type and value at every sample.

298. [`test_byte_load_edges`](../tests/test_s1a_lib.py#L594) /
     [`byte_load_edges`](../tests/native_matcher_extended.rs#L71):
     Eight replays cover A0 and ModRM absolute loads, signed frame offsets,
     another register and overlong bytes. Recheck the memory/frame tags and
     offsets live.

299. [`test_long_fold_side_sweep`](../tests/test_s1a_lib.py#L606) /
     [`long_fold_side_sweep`](../tests/native_s1a_sweeps.rs#L56):
     Rust freezes optional plus/minus and displacement pairs; compare
     `probe_long_fold_side` to the live Python matcher at sampled positions.

300. [`test_long_fold_side_edges`](../tests/test_s1a_lib.py#L620) /
     [`long_fold_side_edges`](../tests/native_matcher_edges.rs#L28):
     Replay checks ADD/SUB absolute hits at `1234h` and frame-form, truncated
     and ADC misses. Compare the five inputs live through the window probe.

301. [`test_width_at_sweep`](../tests/test_s1a_lib.py#L632) /
     [`width_at_sweep`](../tests/native_s1a_sweeps.rs#L104):
     Rust supplies full stream length as `total` and freezes width/stop tuples
     or None; compare live with that explicit third argument.

302. [`test_width_at_edges`](../tests/test_s1a_lib.py#L647) /
     [`width_at_edges`](../tests/native_matcher_edges.rs#L105):
     Replay pins XOR/PUSH `(0, 2)`, MOV/PUSH `(10, 4)`, and false windows,
     including `pos=0,total=1`. Run both bounds live via `width_at`.

303. [`test_byteexpr_text_battery`](../tests/test_s1a_lib.py#L662) /
     [`native_render_helpers::byteexpr_text_battery`](../tests/native_helpers/render.rs#L169):
     Native strings pin the `I * 3 + 1` and no-multiplier `I - 5` forms, plus
     wrong kind or absent names. Compare the site's optional multiplier and
     names dict through the live renderer probe.

304. [`test_record_slot_vote_battery`](../tests/test_s1a_lib.py#L679) /
     [`native_render_helpers::record_slot_vote_battery`](../tests/native_helpers/render.rs#L398):
     Native `Val` checks appending the Integer slot vote to the var-8 provenance
     and leaves matching/missing kinds, malformed tuple, Boolean key and non-var
     slot alone. Compare the probe's returned list live to Python's in-place
     mutation, including tuple/slot conversion.

305. [`test_arith_operand_battery`](../tests/test_s1a_lib.py#L713) /
     [`native_render_helpers::arith_operand_battery`](../tests/native_helpers/render.rs#L183):
     Thirteen native rows pin memory/immediate tags, signed imm8, the
     `FF7Fh`/`FF80h` boundary and opcode mismatch. Compare live with the pure
     Python leaf; keep the Python KeyError and probe raise checks for `xor`,
     which the native test models as a panic.

306. [`test_const_word_push_sweep`](../tests/test_s1a_lib.py#L740) /
     [`const_word_push_sweep`](../tests/native_s1a_sweeps.rs#L57):
     Native snapshots optional word value/instruction-count pairs for constant
     pushes; compare the direct probe to the live Python window.

307. [`test_const_word_push_edges`](../tests/test_s1a_lib.py#L754) /
     [`const_word_push_edges`](../tests/native_matcher_edges.rs#L29):
     Replay pins PUSH imm8 5/FF (FF becomes `FFFFh`), PUSH imm16 and MOV/PUSH
     with counts 1/1/1/2, plus misses. Restore the live comparisons.

308. [`test_fill_value_word_sweep`](../tests/test_s1a_lib.py#L772) /
     [`fill_value_word_sweep`](../tests/native_s1a_sweeps.rs#L58):
     Rust freezes optional fill-value/next-index pairs; check the same windows
     live via `probe_fill_value_word`.

309. [`test_fill_value_word_edges`](../tests/test_s1a_lib.py#L786) /
     [`fill_value_word_edges`](../tests/native_matcher_edges.rs#L30):
     PUSH 7 and MOV AL,7/PUSH AX pin `(7, 1)` and `(7, 3)`; overlong MOV and
     boundary positions miss. Run the six position calls live.

310. [`test_long_constside_leaf_sweep`](../tests/test_s1a_lib.py#L801) /
     [`long_constside_leaf_sweep`](../tests/native_s1a_sweeps.rs#L59):
     Replay freezes optional low-word/byte-length pairs from constant DX:AX
     leaves; run the live probe over each sampled window.

311. [`test_long_constside_leaf_edges`](../tests/test_s1a_lib.py#L815) /
     [`long_constside_leaf_edges`](../tests/native_matcher_edges.rs#L31):
     XOR DX with AX=`1234h` and mov DX=`FFFFh` with AX=`8000h` pin lengths 5 and
     6; compare the seven calls live, including misses.

312. [`test_pas_string_parts_battery`](../tests/test_s1a_lib.py#L830) /
     [`native_render_helpers::pas_string_parts_battery`](../tests/native_helpers/render.rs#L570):
     The literal fixture checks nine exact encoded lists, including quote
     doubling, embedded NUL, high bytes, all 256 bytes and 100 repeats. Compare
     the live bytes probe's list to Python's parts.

313. [`test_string_chain_levels_battery`](../tests/test_s1a_lib.py#L842) /
     [`native_render_helpers::string_chain_levels_battery`](../tests/native_helpers/render.rs#L379):
     Eleven native `Val` cases cover source/call ordering, char/copyfn, threaded
     tags and singleton scalars. Compare live nested conversions; preserve
     Python IndexError for empty tuples and TypeError for two integers, with
     separate probe raise checks rather than native panics.

314. [`test_frame_temp_bytes_battery`](../tests/test_s1a_lib.py#L872) /
     [`native_render_helpers::frame_temp_bytes_battery`](../tests/native_helpers/render.rs#L210):
     Native mirrors pin open string's 256 bytes, bounded capacities 20/12/8/0/1,
     combined slots and excluded var/Word/link/result slots. Pass real Python
     `ParamSlot` objects through the probe for parity.

315. [`test_len_cond_sweep`](../tests/test_s1a_lib.py#L902) /
     [`len_cond_sweep`](../tests/native_s1a_sweeps.rs#L60):
     Rust freezes optional tagged length predicates, including the boolean, Jcc,
     target and bytes consumed. Compare the full live probe tuple.

316. [`test_len_cond_edges`](../tests/test_s1a_lib.py#L916) /
     [`len_cond_edges`](../tests/native_matcher_edges.rs#L32):
     Replay pins `("len", 0x144, 10, True, 0, "jne", 0x50, 7)` and JO rejection
     plus boundary misses. Run live, keeping bool distinct from int.

317. [`test_arith_guard_text_battery`](../tests/test_s1a_lib.py#L933) /
     [`native_render_helpers::arith_guard_text_battery`](../tests/native_helpers/render.rs#L295):
     Native text checks true/false roles for signed and unsigned Jcc, `THOST.`
     qualification, subtraction, JO/JMP and invalid variables. Compare literal
     text/None live through the site tuple and names dict.

318. [`test_layout_lo_battery`](../tests/test_s1a_lib.py#L962) /
     [`native_render_helpers::layout_lo_battery`](../tests/native_helpers/render.rs#L246):
     Native `Some(1)`, `Some(0)` and `None` pin only the normalized value.
     Exercise actual `RecordLayout` objects with lo 1 and 0 and a legacy
     three-tuple with no lo in the live gate.

319. [`test_move_count_word_sweep`](../tests/test_s1a_lib.py#L973) /
     [`move_count_word_sweep`](../tests/native_s1a_sweeps.rs#L61):
     Replay freezes optional count/next-index pairs for Move operands; check the
     same positions live via the window probe.

320. [`test_move_count_word_edges`](../tests/test_s1a_lib.py#L987) /
     [`move_count_word_edges`](../tests/native_matcher_edges.rs#L33):
     PUSH imm8/imm16 and MOV/PUSH pin `(5, 1)`, `(0x1234, 2)` and `(0x1234, 4)`,
     with overlong PUSH and boundary misses. Compare live.

321. [`test_result_temp_bytes_battery`](../tests/test_s1a_lib.py#L1004) /
     [`native_render_helpers::result_temp_bytes_battery`](../tests/native_helpers/render.rs#L227):
     Native pins optional sizes for Word/Boolean/Integer/None and Boolean with
     open, bounded, mixed, var and Word slots. Run the optional result type and
     actual `ParamSlot` lists through the probe live.

322. [`test_byte_add_word_sweep`](../tests/test_s1a_lib.py#L1036) /
     [`byte_add_word_sweep`](../tests/native_s1a_sweeps.rs#L62):
     Replay freezes optional destination, word source, byte source and length;
     compare the complete result through the live window probe.

323. [`test_byte_add_word_edges`](../tests/test_s1a_lib.py#L1050) /
     [`byte_add_word_edges`](../tests/native_matcher_edges.rs#L34):
     A0/CBW/ADD/A3 pins `(0x354, 0x244, 0x134, 11)` and interior/end misses.
     Compare live and retain -1 ValueError/probe raise separately from the
     native panic marker.

324. [`test_frame_byte_const_sweep`](../tests/test_s1a_lib.py#L1067) /
     [`frame_byte_const_sweep`](../tests/native_s1a_sweeps.rs#L34):
     Frozen optional frame displacement/immediate/length triples replace live
     comparisons; run `probe_frame_byte_const` on sampled instructions.

325. [`test_frame_byte_const_edges`](../tests/test_s1a_lib.py#L1081) /
     [`frame_byte_const_edges`](../tests/native_matcher_edges.rs#L92):
     Replay pins `(16, 7, 4)` and `(4096, 7, 5)`, plus positive BP, wrong ModRM,
     absolute, short/empty and relocation misses. Compare live using the same
     instruction metadata.

326. [`test_randomize_call_sweep`](../tests/test_s1a_lib.py#L1096) /
     [`randomize_call_sweep`](../tests/native_s1a_sweeps.rs#L136):
     Native reconstructs all far offsets as `randomize` names and freezes
     optional lengths. Run live with `HelperShape` values to check `.name`
     extraction by the probe.

327. [`test_randomize_call_edges`](../tests/test_s1a_lib.py#L1114) /
     [`randomize_call_edges`](../tests/native_matcher_edges.rs#L109):
     Replay pins length 5 for a relocated far call at offset `0200h`, misses at
     boundary positions, and rejection when the name is `str_insert`. Compare
     both `HelperShape` maps live through the probe.

328. [`test_word_zero_assign_sweep`](../tests/test_s1a_lib.py#L1132) /
     [`word_zero_assign_sweep`](../tests/native_s1a_sweeps.rs#L63):
     Frozen destination/length pairs or None cover the XOR/store matcher over
     the sample; run the live `word_zero_assign` probe on those windows.

329. [`test_word_zero_assign_edges`](../tests/test_s1a_lib.py#L1146) /
     [`word_zero_assign_edges`](../tests/native_matcher_edges.rs#L35):
     XOR AX and A3 pin `(0x1234, 5)`; -1, second instruction and end miss.
     Compare those typed results through the live window probe.

330. [`test_block_mem_ptr_sweep`](../tests/test_s1a_lib.py#L1158) /
     [`block_mem_ptr_sweep`](../tests/native_s1a_sweeps.rs#L64):
     Rust freezes optional segment/offset/length from the memory-pointer
     matcher; run the same sampled windows through the live probe.

331. [`test_block_mem_ptr_edges`](../tests/test_s1a_lib.py#L1172) /
     [`block_mem_ptr_edges`](../tests/native_matcher_edges.rs#L36):
     MOV/PUSH/MOV/POP ES/PUSH ES/PUSH DI pins `(0x2000, 0x134, 6)` and shifted
     or end misses. Recheck live, including Python ValueError and probe raise at
     -1; replay checks a panic there.

332. [`test_reg_load_sweep`](../tests/test_s1a_lib.py#L1190) /
     [`reg_load_sweep`](../tests/native_s1a_sweeps.rs#L35):
     Rust freezes register plus nested memory/immediate/frame operand or None.
     Compare the nested shape through the live indexed probe.

333. [`test_reg_load_edges`](../tests/test_s1a_lib.py#L1204) /
     [`reg_load_edges`](../tests/native_matcher_extended.rs#L70):
     Seven replays pin AX/DI absolute/immediate loads, AX frame -4096/-16, and
     an overlong miss. Restore live nested tuple parity via `reg_load`.

334. [`test_byte_copy_sweep`](../tests/test_s1a_lib.py#L1216) /
     [`byte_copy_sweep`](../tests/native_s1a_sweeps.rs#L65):
     Rust freezes destination/source/length of byte copies or None; check the
     live result through `probe_byte_copy` at every sampled position.

335. [`test_byte_copy_edges`](../tests/test_s1a_lib.py#L1230) /
     [`byte_copy_edges`](../tests/native_matcher_edges.rs#L37):
     A0/A2 pins `(0x254, 0x134, 6)` with three boundary/interior misses. Compare
     all four calls through the live view probe.

336. [`test_fold_call_battery`](../tests/test_s1a_lib.py#L1241) /
     [`native_render_helpers::fold_call_battery`](../tests/native_helpers/render.rs#L443):
     Native list assertions cover empty/200-character items, wrap caps and
     U+00E9/U+00E8 at cap 6. The final row passes explicit settings; check the
     live two-argument call so bound defaults and list conversion are exercised
     as well.

337. [`test_self_op_cell_battery`](../tests/test_s1a_lib.py#L1263) /
     [`self_op_cell_battery`](../tests/native_operand_batteries.rs#L52):
     Rust pins A0-A3 globals, negative disp8/disp16 locals, and positive BP,
     malformed and wrong-opcode misses. Every 97th corpus row also pins address,
     bytes and result. Compare both sets live to `_self_op_cell_py` through the
     bytes probe.

338. [`test_frame_word_const_sweep`](../tests/test_s1a_lib.py#L1280) /
     [`frame_word_const_sweep`](../tests/native_s1a_sweeps.rs#L36):
     Native freezes optional frame displacement/word value/length triples;
     compare the live probe to `frame_word_const_py` at each sample.

339. [`test_frame_word_const_edges`](../tests/test_s1a_lib.py#L1294) /
     [`frame_word_const_edges`](../tests/native_matcher_extended.rs#L72):
     Seven replays pin `(16, 0x1234, 5)` and `(4096, 0x1234, 6)` plus positive
     BP, wrong ModRM, absolute and short/empty misses. Keep live public helper
     anchors and probe parity against the pure Python leaf.

340. [`test_real_const_triple_sweep`](../tests/test_s1a_lib.py#L1311) /
     [`real_const_triple_sweep`](../tests/native_s1a_sweeps.rs#L66):
     Native pins an optional six-byte payload/instruction count; compare the
     live probe against `_real_const_triple_py`, checking bytes type.

341. [`test_real_const_triple_edges`](../tests/test_s1a_lib.py#L1325) /
     [`real_const_triple_edges`](../tests/native_matcher_extended.rs#L59):
     MOV CX/XOR SI/MOV DI pins bytes `34 12 00 00 78 56` and count 3, with four
     misses. Keep the public Python hit anchor and compare all five calls live
     via the probe and pure Python leaf.

### S1a cases 342-421

342. [`test_bytefed_cond_sweep`](../tests/test_s1a_lib.py#L1338) /
     [`bytefed_cond_sweep`](../tests/native_s1a_sweeps.rs#L67):
     Byte-fed compare windows pin 1/0/0 non-default results; compare each live
     `bytefed_cond` result through `SpanView` in the gate.

343. [`test_bytefed_cond_edges`](../tests/test_s1a_lib.py#L1352) /
     [`bytefed_cond_edges`](../tests/native_matcher_edges.rs#L38):
     Six calls pin the sign-extended byte load's `breg`/`jne` tuple (target
     `0x50`, 10 bytes) and a panic at -1; restore live `bytefed_cond` and Python
     `ValueError`.

344. [`test_word_copy_sweep`](../tests/test_s1a_lib.py#L1370) /
     [`word_copy_sweep`](../tests/native_s1a_sweeps.rs#L68):
     Word-copy windows pin 3/1/1 non-default results; compare live `word_copy`
     with `probe_word_copy` on the same sampled positions.

345. [`test_word_copy_edges`](../tests/test_s1a_lib.py#L1384) /
     [`word_copy_edges`](../tests/native_matcher_edges.rs#L39):
     The two MOVs pin `(0x254, 0x134, 6)` and boundary misses; compare
     `probe_word_copy` against the live Python leaf at -1 through one-past-end.

346. [`test_case_test_sweep`](../tests/test_s1a_lib.py#L1395) /
     [`case_test_sweep`](../tests/native_s1a_sweeps.rs#L69):
     Case compare/branch windows pin 0/27/44 non-default outcomes; rerun
     `_case_test` versus `case_test` against live decoded inputs in the gate.

347. [`test_case_test_edges`](../tests/test_s1a_lib.py#L1409) /
     [`case_test_edges`](../tests/native_matcher_edges.rs#L40):
     The imm16, sign-extended imm8 (-1), and char (`0x41`, fallthrough `0x104`)
     tuples are frozen; compare live `_case_test` and `case_test` at all 12
     calls.

348. [`test_string_ptr_arm_sweep`](../tests/test_s1a_lib.py#L1429) /
     [`string_ptr_arm_sweep`](../tests/native_s1a_sweeps.rs#L70):
     String-pointer windows pin 296/424/175 non-default results; compare the
     live Python leaf and `probe_string_ptr_arm` in the gate.

349. [`test_string_ptr_arm_edges`](../tests/test_s1a_lib.py#L1443) /
     [`string_ptr_arm_edges`](../tests/native_matcher_edges.rs#L41):
     CS/DS offsets `0x134` and SS frame slot 16 each consume three instructions;
     match live probe results through the end and check CS -1 exception behavior
     (Python `ValueError`, probe raises).

350. [`test_les_ptr_load_sweep`](../tests/test_s1a_lib.py#L1469) /
     [`les_ptr_load_sweep`](../tests/native_s1a_sweeps.rs#L71):
     LES pointer windows pin 0/3/6 non-default results; compare live
     `les_ptr_load` and `probe_les_ptr_load` on those sampled inputs.

351. [`test_les_ptr_load_edges`](../tests/test_s1a_lib.py#L1483) /
     [`les_ptr_load_edges`](../tests/native_matcher_edges.rs#L42):
     Plain LES and indexed LES plus add pin `(0x134, 0, false, 4)` and `(0x134,
     16, true, 8)`; compare the live probe, including the plain one-instruction
     hit at -1.

352. [`test_long_paramside_leaf_sweep`](../tests/test_s1a_lib.py#L1498) /
     [`long_paramside_leaf_sweep`](../tests/native_s1a_sweeps.rs#L72):
     Parameter widening windows pin 0/7/1 non-default outcomes; run the live
     `_long_paramside_leaf`/`probe_long_paramside_leaf` comparison.

353. [`test_long_paramside_leaf_edges`](../tests/test_s1a_lib.py#L1512) /
     [`long_paramside_leaf_edges`](../tests/native_matcher_edges.rs#L43):
     Bare BP+16 load/CDQ and adjusted `-5` forms pin 4- and 7-byte tuples;
     compare both windows and boundary positions through the live probe.

354. [`test_widened_minteger_sweep`](../tests/test_s1a_lib.py#L1527) /
     [`widened_minteger_sweep`](../tests/native_s1a_sweeps.rs#L73):
     Widened memory integer windows pin 25/3/0 non-default outcomes; rerun the
     live `_widened_minteger`/`probe_widened_minteger` comparison.

355. [`test_widened_minteger_edges`](../tests/test_s1a_lib.py#L1541) /
     [`widened_minteger_edges`](../tests/native_matcher_edges.rs#L44):
     Global `0x134` bare CDQ and `+5` variants pin `(offset, op, immediate,
     length)` at 4 and 7 bytes; compare live `probe_widened_minteger` at all
     nine calls.

356. [`test_and_head_sweep`](../tests/test_s1a_lib.py#L1557) /
     [`and_head_sweep`](../tests/native_s1a_sweeps.rs#L74):
     AND-head windows pin 7/2/0 non-default outcomes; compare live `_and_head`
     to `and_head` via the probe for each sampled window.

357. [`test_and_head_edges`](../tests/test_s1a_lib.py#L1571) /
     [`and_head_edges`](../tests/native_matcher_edges.rs#L45):
     The memory CMP plus JNE and near JMP pins the nested condition and targets
     `0x103` and `0x200`; compare live calls and the -1 rejection (`ValueError`
     in Python).

358. [`test_expr_text_battery`](../tests/test_s1a_lib.py#L1590) /
     [`native_render_helpers::expr_text_battery`](../tests/native_helpers/render.rs#L425):
     Eight native `Val`/name-map cases pin assignments or `None`, including
     chained shifts (`A * 2 * 8`), `0x8000` rejection, missing names and signed
     `-28672`; compare the live Python tuple/dict probe inputs in the gate.

359. [`test_widen_operand_battery`](../tests/test_s1a_lib.py#L1611) /
     [`native_render_helpers::widen_operand_battery`](../tests/native_helpers/render.rs#L253):
     Eleven native byte-slice/load-flag cases pin global/local/param results and
     zero-displacement, truncated, NOP and empty rejects. Compare Python `bytes`
     and flags through `widen_operand` with `same_shape`.

360. [`test_byte_self_arith_sweep`](../tests/test_s1a_lib.py#L1633) /
     [`byte_self_arith_sweep`](../tests/native_s1a_sweeps.rs#L75):
     In-place byte arithmetic pins 3/1/0 non-default results; compare live
     `byte_self_arith` and `probe_byte_self_arith` on the same windows.

361. [`test_byte_self_arith_edges`](../tests/test_s1a_lib.py#L1647) /
     [`byte_self_arith_edges`](../tests/native_matcher_edges.rs#L46):
     Byte load, sign extension, subtract 5 and same-cell store pin `(0x134, "-",
     5, 10)`; restore live probe comparison and the -1 rejection (`ValueError`
     in Python).

362. [`test_upcase_assign_sweep`](../tests/test_s1a_lib.py#L1664) /
     [`upcase_assign_sweep`](../tests/native_s1a_sweeps.rs#L137):
     Tagging every far-call offset `upcase` pins 0/1/0 hits; compare live
     `HelperShape` maps and `probe_upcase_assign`, since Rust passes native name
     strings.

363. [`test_upcase_assign_edges`](../tests/test_s1a_lib.py#L1682) /
     [`upcase_assign_edges`](../tests/native_matcher_edges.rs#L110):
     Global `0x134` and BP-16 forms pin 12-byte hits; wrong `str_insert` at
     `0x200` misses. Replay live `HelperShape` objects (including the wrong
     helper's size 10) and the -1 exception case.

364. [`test_near_call_pair_sweep`](../tests/test_s1a_lib.py#L1709) /
     [`near_call_pair_sweep`](../tests/native_matcher_sweeps.rs#L105):
     Branch-target sets and an empty Rust declined map pin 5/19/15 results;
     check live `near_call_pair` with the Python set and explicit probe `None`.

365. [`test_near_call_pair_edges`](../tests/test_s1a_lib.py#L1726) /
     [`near_call_pair_edges`](../tests/native_matcher_extended.rs#L234):
     Eight calls pin PUSH CS/CALL to `0x100`, absent start `0x999`, and
     remapping site `0x50` to `0x100` even when decoded target is `0x999`;
     compare live set and optional declined-dict conversion as well as result
     tuples.

366. [`test_dword_copy_sweep`](../tests/test_s1a_lib.py#L1756) /
     [`dword_copy_sweep`](../tests/native_s1a_sweeps.rs#L76):
     All sampled dword copy windows pin misses; restore live `probe_dword_copy`
     comparison and retain the positive edge replay for the copy shape.

367. [`test_dword_copy_edges`](../tests/test_s1a_lib.py#L1770) /
     [`dword_copy_edges`](../tests/native_matcher_edges.rs#L47):
     Paired AX/DX loads and stores pin `(0x254, 0x134, 14)`; compare live
     `probe_dword_copy` through the end of the window and check -1 rejection.

368. [`test_word_mod_assign_sweep`](../tests/test_s1a_lib.py#L1786) /
     [`word_mod_assign_sweep`](../tests/native_s1a_sweeps.rs#L77):
     The modulo matcher pins only misses; compare `word_mod_assign` live with
     `probe_word_mod_assign` while retaining the positive modulo edge.

369. [`test_word_mod_assign_edges`](../tests/test_s1a_lib.py#L1800) /
     [`word_mod_assign_edges`](../tests/native_matcher_edges.rs#L48):
     IDIV by 4 and the DX-to-AX remainder exchange pin `(0x134, 0x134, 4, 13)`;
     restore live probe and -1 `ValueError`/probe-raises checks.

370. [`test_byte_counter_load_sweep`](../tests/test_s1a_lib.py#L1817) /
     [`byte_counter_load_sweep`](../tests/native_s1a_sweeps.rs#L110):
     The three scopes `unit`, `main`, and `None` pin 43,335 calls; only `unit`
     and `None` have hits (0/24/8 each). Compare the live scope conversion and
     results through `probe_byte_counter_load`.

371. [`test_byte_counter_load_edges`](../tests/test_s1a_lib.py#L1833) /
     [`byte_counter_load_edges`](../tests/native_matcher_edges.rs#L135):
     Unit local 16 yields byte/word flags and counts 3/1; Rust also pins the
     word result at -1 with count 0. Compare live probe calls from -1 through
     `len + 1`, including scope and nested tuple types.

372. [`test_local_cmp_cond_sweep`](../tests/test_s1a_lib.py#L1849) /
     [`local_cmp_cond_sweep`](../tests/native_s1a_sweeps.rs#L78):
     Local compare windows pin 0/36/28 non-default outcomes; compare live local
     condition tuples and misses via `local_cmp_cond`.

373. [`test_local_cmp_cond_edges`](../tests/test_s1a_lib.py#L1863) /
     [`local_cmp_cond_edges`](../tests/native_matcher_edges.rs#L49):
     BP-16 imm8/JNE and BP-4096 imm16/JE pin widths 1/2, target `0x50` and
     lengths 6/8; compare live `local_cmp_cond` against these windows and their
     bounds.

374. [`test_random_index_use_sweep`](../tests/test_s1a_lib.py#L1881) /
     [`random_index_use_sweep`](../tests/native_s1a_sweeps.rs#L79):
     Index-use windows pin 0/1/0 non-default results; compare live
     `random_index_use` with `probe_random_index_use`.

375. [`test_random_index_use_edges`](../tests/test_s1a_lib.py#L1895) /
     [`random_index_use_edges`](../tests/native_matcher_edges.rs#L50):
     Scaled word and zero-extended byte table loads at `0x134` pin widths 2/1
     and length 8; compare all ten live `probe_random_index_use` calls.

376. [`test_word_div_assign_sweep`](../tests/test_s1a_lib.py#L1911) /
     [`word_div_assign_sweep`](../tests/native_s1a_sweeps.rs#L80):
     Word quotient windows pin only misses; restore the live
     `probe_word_div_assign` differential and retain the positive division edge.

377. [`test_word_div_assign_edges`](../tests/test_s1a_lib.py#L1925) /
     [`word_div_assign_edges`](../tests/native_matcher_edges.rs#L51):
     CWD/IDIV by 8 and word store pin `(0x254, 0x134, 8, 12)`; compare live
     `probe_word_div_assign` through negative and one-past-end positions.

378. [`test_random_word_sink_sweep`](../tests/test_s1a_lib.py#L1938) /
     [`random_word_sink_sweep`](../tests/native_s1a_sweeps.rs#L81):
     Word sink windows pin 271/280/133 non-default results; compare live
     `random_word_sink` with `probe_random_word_sink`.

379. [`test_random_word_sink_edges`](../tests/test_s1a_lib.py#L1952) /
     [`random_word_sink_edges`](../tests/native_matcher_edges.rs#L52):
     Global, frame, LES-based far, and push destinations pin width 2 and lengths
     3/3/6/1, with -1 hits on the single-instruction forms. Compare the live
     probe at each of the 13 calls.

380. [`test_plaintable_byte_arm_sweep`](../tests/test_s1a_lib.py#L1971) /
     [`plaintable_byte_arm_sweep`](../tests/native_s1a_sweeps.rs#L82):
     Plain table byte-index windows pin 0/9/0 non-default results; compare live
     `_plaintable_byte_arm` with `probe_plaintable_byte_arm`.

381. [`test_plaintable_byte_arm_edges`](../tests/test_s1a_lib.py#L1985) /
     [`plaintable_byte_arm_edges`](../tests/native_matcher_edges.rs#L53):
     Global `0x134`, local 16, and param 16 variants each consume four
     instructions; compare the live probe's nested source/count results at all
     18 calls.

382. [`test_word_sub_mul_assign_sweep`](../tests/test_s1a_lib.py#L2003) /
     [`word_sub_mul_assign_sweep`](../tests/native_s1a_sweeps.rs#L83):
     The subtraction/product matcher pins only misses; restore the live
     `probe_word_sub_mul_assign` sweep and retain its synthetic hit.

383. [`test_word_sub_mul_assign_edges`](../tests/test_s1a_lib.py#L2017) /
     [`word_sub_mul_assign_edges`](../tests/native_matcher_edges.rs#L54):
     The NOP-terminated window pins `(0x303, 0x101, 0x202, 6, 22)`, including
     the length beyond Python's explicit four-field prefix. Compare full live
     tuples and -1 rejection in the gate.

384. [`test_word_shr_div_assign_sweep`](../tests/test_s1a_lib.py#L2037) /
     [`word_shr_div_assign_sweep`](../tests/native_s1a_sweeps.rs#L84):
     Shift division windows pin 0/0/1 non-default results; compare live
     `word_shr_div_assign` and `probe_word_shr_div_assign`.

385. [`test_word_shr_div_assign_edges`](../tests/test_s1a_lib.py#L2051) /
     [`word_shr_div_assign_edges`](../tests/native_matcher_edges.rs#L55):
     Two SHR-by-one instructions and CL=3 produce divisors 4 and 8, both length
     10; compare all 12 live `probe_word_shr_div_assign` outcomes.

386. [`test_long_byteprod_leaf_sweep`](../tests/test_s1a_lib.py#L2067) /
     [`long_byteprod_leaf_sweep`](../tests/native_s1a_sweeps.rs#L85):
     Long byte product samples pin only misses; compare live
     `_long_byteprod_leaf` with the `long_byteprod_leaf` probe and retain the
     synthetic hit.

387. [`test_long_byteprod_leaf_edges`](../tests/test_s1a_lib.py#L2081) /
     [`long_byteprod_leaf_edges`](../tests/native_matcher_edges.rs#L56):
     CWDE, two shifts, add-back and CDQ pin `(0x134, 5, true, 13)`; compare live
     `long_byteprod_leaf` tuple types and boundary results.

388. [`test_long_div_assign_sweep`](../tests/test_s1a_lib.py#L2096) /
     [`long_div_assign_sweep`](../tests/native_s1a_sweeps.rs#L138):
     The `long_div` far-offset name map yields only frozen misses; compare live
     `HelperShape` conversion and `probe_long_div_assign`, retaining the edge
     hit.

389. [`test_long_div_assign_edges`](../tests/test_s1a_lib.py#L2114) /
     [`long_div_assign_edges`](../tests/native_matcher_edges.rs#L111):
     The `0x200:long_div` call and paired stores pin `(0x244, 0x134, 27)`;
     compare live `HelperShape`-backed probe calls, including -1 (`IndexError`
     in Python, probe raises, native replay pins a panic).

390. [`test_upcase_indexed_assign_sweep`](../tests/test_s1a_lib.py#L2136) /
     [`upcase_indexed_assign_sweep`](../tests/native_s1a_sweeps.rs#L139):
     All sampled indexed UpCase windows miss with far offsets tagged `upcase`;
     compare live `HelperShape` conversion and probe outcomes in the gate.

391. [`test_upcase_indexed_assign_edges`](../tests/test_s1a_lib.py#L2154) /
     [`upcase_indexed_assign_edges`](../tests/native_matcher_edges.rs#L112):
     A repeated index setup and indexed byte store pin `("mem", 0x134, 0x10,
     30)`; compare live `0x200` UpCase helper conversion and window bounds,
     including the intentional `None` at -1.

392. [`test_arith_cond_text_battery`](../tests/test_s1a_lib.py#L2177) /
     [`native_render_helpers::arith_cond_text_battery`](../tests/native_helpers/render.rs#L320):
     Ten native cases pin unsigned/signed multiplication text, integer addition,
     and declines such as `jo`, mixed types, `div`, and prefixed subtraction.
     Compare the live tuple, names dict, prefix and taken flag through the
     probe.

393. [`test_word_sub_byte_assign_sweep`](../tests/test_s1a_lib.py#L2200) /
     [`word_sub_byte_assign_sweep`](../tests/native_s1a_sweeps.rs#L86):
     Word minus byte windows pin 1/0/0 non-default outcomes; compare live the
     Python leaf and `probe_word_sub_byte_assign`.

394. [`test_word_sub_byte_assign_edges`](../tests/test_s1a_lib.py#L2214) /
     [`word_sub_byte_assign_edges`](../tests/native_matcher_edges.rs#L57):
     Signed and doubled byte subtracted after the immediate 5 pins `(0x244,
     0x134, true, 5, true, 19)`; compare live probe values and the -1 rejection.

395. [`test_byte_expr_word_sweep`](../tests/test_s1a_lib.py#L2233) /
     [`byte_expr_word_sweep`](../tests/native_s1a_sweeps.rs#L87):
     All sampled byte-expression windows pin misses; compare live
     `byte_expr_word` through `SpanView` and retain the positive plain and
     scaled edge fixtures.

396. [`test_byte_expr_word_edges`](../tests/test_s1a_lib.py#L2247) /
     [`byte_expr_word_edges`](../tests/native_matcher_edges.rs#L58):
     Plain `+1` with no multiplier and `3 * [0x555]` with `-1` pin lengths
     12/21; compare live typed tuples and both -1 exception cases.

397. [`test_random_add_call_sweep`](../tests/test_s1a_lib.py#L2271) /
     [`random_add_call_sweep`](../tests/native_s1a_sweeps.rs#L140):
     The `random_limit` map over all far offsets yields only frozen misses;
     compare live `HelperShape` conversion and `random_add_call` results.

398. [`test_random_add_call_edges`](../tests/test_s1a_lib.py#L2290) /
     [`random_add_call_edges`](../tests/native_matcher_edges.rs#L113):
     Two `random_limit` calls, upper limit 10, and word store pin `(0x244,
     0x134, 10, 26)`; compare live `0x200` helper mapping, tuple values and -1
     rejection.

399. [`test_byte_arith_test_sweep`](../tests/test_s1a_lib.py#L2316) /
     [`byte_arith_test_sweep`](../tests/native_s1a_sweeps.rs#L88):
     All sampled byte arithmetic compare windows pin misses; compare live
     `byte_arith_test` via `SpanView` and retain the positive edge cases.

400. [`test_byte_arith_test_edges`](../tests/test_s1a_lib.py#L2330) /
     [`byte_arith_test_edges`](../tests/native_matcher_edges.rs#L59):
     `add` and `dbl` variants compare against `0x244`, jump to `0x50`, and pin
     lengths 13/21; run live tuple comparisons and -1 rejection checks for both.

401. [`test_random_sub_call_sweep`](../tests/test_s1a_lib.py#L2359) /
     [`random_sub_call_sweep`](../tests/native_s1a_sweeps.rs#L141):
     Far offsets tagged `random_limit` yield only frozen misses; compare live
     `random_sub_call` and `HelperShape` conversion in the gate.

402. [`test_random_sub_call_edges`](../tests/test_s1a_lib.py#L2378) /
     [`random_sub_call_edges`](../tests/native_matcher_edges.rs#L114):
     Random limit 10 followed by widened subtraction and bias 5 pins `(0x134,
     10, 5, 32)`; compare the live `0x200` helper map and -1 rejection.

403. [`test_word_arith_assign_sweep`](../tests/test_s1a_lib.py#L2404) /
     [`word_arith_assign_sweep`](../tests/native_s1a_sweeps.rs#L89):
     Word arithmetic windows pin 25/9/0 non-default outcomes; compare live
     `word_arith_assign` probe outputs at the sampled positions.

404. [`test_word_arith_assign_edges`](../tests/test_s1a_lib.py#L2418) /
     [`word_arith_assign_edges`](../tests/native_matcher_edges.rs#L60):
     INC, ADD immediate 10, and ADD from `0x244` pin immediate flags
     true/true/false and lengths 7/9/10; compare the live probe at all 15 calls.

405. [`test_repeat_cond_end_sweep`](../tests/test_s1a_lib.py#L2439) /
     [`repeat_cond_end_sweep`](../tests/native_s1a_sweeps.rs#L90):
     Repeat-tail windows pin 5/0/0 non-default outcomes; compare live
     `repeat_cond_end` through the original `SpanView` calls.

406. [`test_repeat_cond_end_edges`](../tests/test_s1a_lib.py#L2453) /
     [`repeat_cond_end_edges`](../tests/native_matcher_edges.rs#L61):
     Memory compare to 10, JA exit `0x103`, and JMP back to `0xf3` pin the full
     10-byte result; compare the live probe at all five positions.

407. [`test_arith_test_sweep`](../tests/test_s1a_lib.py#L2468) /
     [`arith_test_sweep`](../tests/native_s1a_sweeps.rs#L91):
     Arithmetic compare windows pin 1/0/0 non-default outcomes; compare live
     `arith_test` probe outputs at the sampled positions.

408. [`test_arith_test_edges`](../tests/test_s1a_lib.py#L2482) /
     [`arith_test_edges`](../tests/native_matcher_edges.rs#L62):
     Multiply by 10 then compare and JL pins `("mul", 10, 0x144, 0x254, "jl",
     0x50, 13)`; compare live `arith_test` and -1 rejection.

409. [`test_val_store_sweep`](../tests/test_s1a_lib.py#L2500) /
     [`val_store_sweep`](../tests/native_remaining_sweeps.rs#L72):
     Rust derives the ordered `(addr, raw)` slice from destination/count and
     pins 64/68/62 hits. The live gate should keep the Python store-object
     byte/address checks against each input and separately compare probe
     destination/count.

410. [`test_val_store_edges`](../tests/test_s1a_lib.py#L2523) /
     [`val_store_edges`](../tests/native_matcher_extended.rs#L60):
     Nine global/local/far byte, word and long cases pin destination/count
     (including LES in far counts), with 33 calls including -1. Compare live
     `_val_store` destination and store-list length to the probe.

411. [`test_num_cond_sweep`](../tests/test_s1a_lib.py#L2557) /
     [`num_cond_sweep`](../tests/native_s1a_sweeps.rs#L122):
     Both `over_ok` booleans pin 106/28/10 non-default results each; compare
     live `num_cond` for both flags on all sampled windows.

412. [`test_num_cond_edges`](../tests/test_s1a_lib.py#L2572) /
     [`num_cond_edges`](../tests/native_matcher_edges.rs#L140):
     Register, immediate-memory and `je-over` windows pin both flags across 28
     calls; compare live probe values, including the `je-over` hit to `0x200`
     under both flags in this fixture.

413. [`test_upcase_text_battery`](../tests/test_s1a_lib.py#L2598) /
     [`native_render_helpers::upcase_text_battery`](../tests/native_helpers/render.rs#L340):
     Eleven native optional pairs pin scalar casts, numeric subscript
     unwrapping, symbolic subscript retention and `None` for words. Run the live
     Python `None`/tuple and returned string comparison through `upcase_text`.

414. [`test_bare_string_mnemonic_sweep`](../tests/test_s1a_lib.py#L2614) /
     [`bare_string_mnemonic_sweep`](../tests/native_remaining_sweeps.rs#L65):
     The compressed fixture pins sorted unique decoded mnemonics (101/102/131)
     and prefix/bare tuples; compare the live sorted strings and
     `_bare_string_mnemonic` versus its probe in the gate.

415. [`test_bare_string_mnemonic_edges`](../tests/test_s1a_lib.py#L2628) /
     [`native_render_helpers::bare_string_mnemonic_edges`](../tests/native_helpers/render.rs#L270):
     Ten native strings pin `rep`/`repe`/`repne` splitting, bare `rep`, empty
     suffix, leading space, `repx`, and extra words. Check the same explicit
     tuples through both Python and its probe in the gate.

416. [`test_strip_bare_ptr_sweep`](../tests/test_s1a_lib.py#L2642) /
     [`strip_bare_ptr_sweep`](../tests/native_remaining_sweeps.rs#L68):
     The compressed fixture pins 5,578/9,753/7,702 sorted unique operand strings
     and stripped results; compare live `_strip_bare_ptr_py` and the probe over
     the decoded operand strings.

417. [`test_strip_bare_ptr_edges`](../tests/test_s1a_lib.py#L2656) /
     [`native_render_helpers::strip_bare_ptr_edges`](../tests/native_helpers/render.rs#L282):
     Nine literals pin deletion of bare and repeated `ptr`, preserving typed
     `word ptr` and qualified `near/far/short ptr`. Assert those exact strings
     through `_strip_bare_ptr` and the direct probe externally.

418. [`test_long_cmp_sweep`](../tests/test_s1a_lib.py#L2672) /
     [`long_cmp_sweep`](../tests/native_s1a_sweeps.rs#L37):
     Single-instruction memory compare pins 87/10/0 non-default results; compare
     live Python `_long_cmp(insns[pos])` with probe `long_cmp(view, pos)`.

419. [`test_long_cmp_edges`](../tests/test_s1a_lib.py#L2686) /
     [`long_cmp_edges`](../tests/native_matcher_edges.rs#L93):
     Six singleton windows pin 10/-6/-32768 and relocated, truncated and
     register rejects. They omit the separate probe call at -1 on the original
     six-row view; restore that indexing assertion and the live six-position
     comparison in the gate. The native leaf has no positional argument.

420. [`test_label_decl_battery`](../tests/test_s1a_lib.py#L2704) /
     [`native_render_helpers::label_decl_battery`](../tests/native_helpers/render.rs#L358):
     Native maps pin empty/sorted declarations, 30- and 40-label wraps, and the
     92/93 repeated-character boundary; compare live dict conversion and exact
     declaration lines against `_label_decl_py`.

421. [`test_index_di_load_sweep`](../tests/test_s1a_lib.py#L2725) /
     [`index_di_load_sweep`](../tests/native_s1a_sweeps.rs#L38):
     Per-instruction DI index loading pins 0/12/224 non-default results; compare
     live Python `_index_di_load(insns[pos])` with `probe_index_di_load(view,
     pos)`.

### S1a cases 422-501

422. [`test_index_di_load_edges`](../tests/test_s1a_lib.py#L2739) /
     [`index_di_load_edges`](../tests/native_matcher_edges.rs#L94):
     Eight frozen single-instruction results cover global 0x134, signed BP
     locals and parameters, zero displacement, relocation, and a non-DI load.
     Gate the same exact expectations through the indexed view.

423. [`test_ptr_byte_store_sweep`](../tests/test_s1a_lib.py#L2757) /
     [`ptr_byte_store_sweep`](../tests/native_s1a_sweeps.rs#L92):
     Frozen pointer-byte store hits and misses omit the live tuple comparison.
     Gate slot, adjustment, field, immediate, and byte length at sampled
     positions.

424. [`test_ptr_byte_store_edges`](../tests/test_s1a_lib.py#L2771) /
     [`ptr_byte_store_edges`](../tests/native_matcher_edges.rs#L63):
     Frozen plain and ADD-adjusted LES stores at field 2, value 9, yield 9 and
     13 bytes. Gate both windows including negative and one-past-end positions.

425. [`test_far_slot_store_sweep`](../tests/test_s1a_lib.py#L2788) /
     [`far_slot_store_sweep`](../tests/native_s1a_sweeps.rs#L93):
     Frozen far-slot store outcomes omit the live slot, byte/word tag, value,
     and length comparison. Gate all sampled calls.

426. [`test_far_slot_store_edges`](../tests/test_s1a_lib.py#L2802) /
     [`far_slot_store_edges`](../tests/native_matcher_edges.rs#L64):
     Frozen slot-4 byte 7, XOR-zero word, immediate word 0x1234, and wide slot
     0x134 replay bypasses the view conversion. Gate all four windows and
     bounds.

427. [`test_long_helpcall_leaf_sweep`](../tests/test_s1a_lib.py#L2825) /
     [`long_helpcall_leaf_sweep`](../tests/native_s1a_sweeps.rs#L142):
     Native `ioresult` name map and frozen results bypass `HelperShape`
     extraction. Gate the live leaf return at every sampled far-call-map
     position.

428. [`test_long_helpcall_leaf_edges`](../tests/test_s1a_lib.py#L2843) /
     [`long_helpcall_leaf_edges`](../tests/native_matcher_edges.rs#L115):
     Frozen `(IOResult, +, 0x244, 10)` from call/ADD/CDQ uses a name at 0x200.
     Gate that `HelperShape` map and hit plus surrounding misses.

429. [`test_assign_file_depth_sweep`](../tests/test_s1a_lib.py#L2860) /
     [`assign_file_depth_sweep`](../tests/native_s1a_sweeps.rs#L143):
     Rust maps each far offset to `file_assign` and checks frozen depths/misses.
     Gate live depth comparison with the probe's `HelperShape` arguments.

430. [`test_assign_file_depth_edges`](../tests/test_s1a_lib.py#L2879) /
     [`assign_file_depth_edges`](../tests/native_matcher_edges.rs#L116):
     Replay pins depth 8 from BP-8 LEA/push/padded call and panic at -1. Gate
     map conversion, ordinary bounds, Python `ValueError`, and probe exception.

431. [`test_assign_variable_call_sweep`](../tests/test_s1a_lib.py#L2901) /
     [`assign_variable_call_sweep`](../tests/native_s1a_sweeps.rs#L144):
     Frozen `file_assign` outcomes omit the live segment-tagged filename
     comparison. Gate the map of actual `HelperShape` objects and result shape.

432. [`test_assign_variable_call_edges`](../tests/test_s1a_lib.py#L2920) /
     [`assign_variable_call_edges`](../tests/native_matcher_edges.rs#L117):
     Replay pins `(0x134, "cs", 0x555, 15)` and surrounding misses using a
     native helper name. Gate the same DS file/CS filename call through probes.

433. [`test_close_call_unchecked_sweep`](../tests/test_s1a_lib.py#L2938) /
     [`close_call_unchecked_sweep`](../tests/native_s1a_sweeps.rs#L145):
     Frozen file offset and span results use `file_close` name-only maps. Gate
     live unchecked Close results and `HelperShape` conversion.

434. [`test_close_call_unchecked_edges`](../tests/test_s1a_lib.py#L2957) /
     [`close_call_unchecked_edges`](../tests/native_matcher_edges.rs#L118):
     Replay pins a single `file_close` after a DS pointer push, `(0x134, 10)`.
     Gate that helper map and positions -1 through the window length.

435. [`test_data_symbol_text_sweep`](../tests/test_s1a_lib.py#L2973) /
     [`data_symbol_text_sweep`](../tests/native_remaining_sweeps.rs#L80):
     Rust derives text, last-word site and adjacent wrapped offset, and `S%X`
     names but compares frozen strings. Gate live text and both map conversions.

436. [`test_data_symbol_text_edges`](../tests/test_s1a_lib.py#L2997) /
     [`data_symbol_text_edges`](../tests/fixtures/shape-matcher-cases.rs#L2807):
     Nine fixed strings cover `offset Foo`, `[Foo]`, unchanged C7/empty-map/
     short/empty inputs, newline handling, and `F$o`. Gate the exact
     expectations with single-entry views and Python text/site/name arguments.

437. [`test_index_counter_load_sweep`](../tests/test_s1a_lib.py#L3030) /
     [`index_counter_load_sweep`](../tests/native_s1a_sweeps.rs#L39):
     Frozen per-instruction counter kind/offset/width and misses omit live
     indexed probe invocation. Gate sampled comparisons.

438. [`test_index_counter_load_edges`](../tests/test_s1a_lib.py#L3044) /
     [`index_counter_load_edges`](../tests/native_matcher_edges.rs#L95):
     Twelve frozen outcomes cover byte/word globals and BP locals/params with
     disp8/disp16, plus zero and relocated misses. Gate exact values using their
     original indices in a single view.

439. [`test_read_frame_array_call_sweep`](../tests/test_s1a_lib.py#L3070) /
     [`read_frame_array_call_sweep`](../tests/native_remaining_sweeps.rs#L101):
     Frozen `one` and `two` configurations preserve `text_read_str` alone and
     with `text_readln`. Gate both ordered names tuples and live maps.

440. [`test_read_frame_array_call_edges`](../tests/test_s1a_lib.py#L3094) /
     [`read_frame_array_call_edges`](../tests/fixtures/shape-matcher-cases.rs#L2838):
     Frozen hit `(0x134,16,4,("global",0x244),32,42)` and signed bounds use
     native strings for ReadStr/ReadLn/IOCheck. Gate the names tuple and
     `HelperShape` dictionary through the probe.

441. [`test_block_far_ptr_sweep`](../tests/test_s1a_lib.py#L3125) /
     [`block_far_ptr_sweep`](../tests/native_s1a_sweeps.rs#L94):
     Frozen pointer kind, signed offset, and instruction count omit live
     comparison. Gate all sampled positions through the pointer probe.

442. [`test_block_far_ptr_edges`](../tests/test_s1a_lib.py#L3139) /
     [`block_far_ptr_edges`](../tests/native_matcher_edges.rs#L65):
     Frozen global/frame and global/frame LES, including both BP displacement
     widths, replay checks -1 as panic. Gate the five windows and Python
     `ValueError` plus the probe exception.

443. [`test_move_buf_ptr_sweep`](../tests/test_s1a_lib.py#L3175) /
     [`move_buf_ptr_sweep`](../tests/native_s1a_sweeps.rs#L95):
     Frozen tagged Move pointer outcomes omit live shape checks for scalar
     offsets versus nested segment/offset pairs. Gate sampled positions.

444. [`test_move_buf_ptr_edges`](../tests/test_s1a_lib.py#L3189) /
     [`move_buf_ptr_edges`](../tests/native_matcher_edges.rs#L66):
     Replay pins global 0x134 and absolute `(0x3000,0x134)` with 3/4
     instructions and -1 panic. Gate both windows and Python `ValueError`/probe
     exception.

445. [`test_ptr_table_byte_store_sweep`](../tests/test_s1a_lib.py#L3211) /
     [`ptr_table_byte_store_sweep`](../tests/native_matcher_sweeps.rs#L48):
     Rust serializes the table part as `ptable` and checks frozen field/value/
     length outcomes. Gate live nested return conversion at sampled positions.

446. [`test_ptr_table_byte_store_edges`](../tests/test_s1a_lib.py#L3225) /
     [`ptr_table_byte_store_edges`](../tests/native_matcher_edges.rs#L81):
     Frozen scale-4 global LES table at displacement 0x10 returns field 2, byte
     9 and five instructions. Gate exact nested output and positional misses.

447. [`test_ptr_table_empty_cmp_sweep`](../tests/test_s1a_lib.py#L3241) /
     [`ptr_table_empty_cmp_sweep`](../tests/native_matcher_sweeps.rs#L50):
     Frozen `ptable`, field, target, and length outcomes bypass live nested
     return conversion for the empty comparison. Gate sampled calls.

448. [`test_ptr_table_empty_cmp_edges`](../tests/test_s1a_lib.py#L3255) /
     [`ptr_table_empty_cmp_edges`](../tests/native_matcher_edges.rs#L83):
     Frozen scale-4 global LES table comparison at field 2 pins zero and a
     five-instruction span. Gate the `ptable` tuple and signed bounds.

449. [`test_read_bare_call_sweep`](../tests/test_s1a_lib.py#L3271) /
     [`read_bare_call_sweep`](../tests/native_s1a_sweeps.rs#L146):
     Frozen results use `text_readln`/`io_check` selected by offset parity. Gate
     live file/length comparison with parity-built `HelperShape` maps.

450. [`test_read_bare_call_edges`](../tests/test_s1a_lib.py#L3291) /
     [`read_bare_call_edges`](../tests/native_matcher_edges.rs#L119):
     Replay pins file 0x134, 15 bytes for ReadLn then IOCheck. Gate names at
     0x200/0x201 as `HelperShape` objects and positions -1 through length.

451. [`test_close_call_sweep`](../tests/test_s1a_lib.py#L3310) /
     [`close_call_sweep`](../tests/native_s1a_sweeps.rs#L147):
     Frozen checked Close outcomes use offset-parity `file_close`/`io_check`
     names. Gate the live tuple and `HelperShape` conversion.

452. [`test_close_call_edges`](../tests/test_s1a_lib.py#L3330) /
     [`close_call_edges`](../tests/native_matcher_edges.rs#L120):
     Replay pins `(0x134,15)` for Close followed by IOCheck, plus positional
     misses. Gate that helper map and full window scan.

453. [`test_far_field_dest_sweep`](../tests/test_s1a_lib.py#L3349) /
     [`far_field_dest_sweep`](../tests/native_matcher_sweeps.rs#L80):
     Native replay passes full stream length and freezes nested counter/scale/
     displacement/adjustment plus count. Gate live comparison with that total.

454. [`test_far_field_dest_edges`](../tests/test_s1a_lib.py#L3364) /
     [`far_field_dest_edges`](../tests/native_matcher_extended.rs#L106):
     Replay covers scale 4 with and without ADD 6 and zero/oversized totals and
     invalid indices. Gate the full adjusted window and explicit probe misses;
     retain the unadjusted hit as a native pin and Python expectation.

455. [`test_byte_counter_load_adjust_sweep`](../tests/test_s1a_lib.py#L3393) /
     [`byte_counter_load_adjust_sweep`](../tests/native_s1a_sweeps.rs#L114):
     Frozen scope groups `None` and `main` omit probe option conversion. Gate
     scoped operand, byte flag, adjustment and consumed count.

456. [`test_byte_counter_load_adjust_edges`](../tests/test_s1a_lib.py#L3410) /
     [`byte_counter_load_adjust_edges`](../tests/native_matcher_edges.rs#L136):
     Replay pins direct BP load, word and zero-extended byte ADD 10, ADD 0
     rejection, and `main` rejection. Gate `None`/`u1` scans including -1 and
     retain the explicit `main`-scope expectation.

457. [`test_assign_local_call_sweep`](../tests/test_s1a_lib.py#L3444) /
     [`assign_local_call_sweep`](../tests/native_s1a_sweeps.rs#L148):
     Frozen local Assign outcomes use a uniform `file_assign` name map. Gate
     live frame depth, filename offset and byte length with `HelperShape`
     inputs.

458. [`test_assign_local_call_edges`](../tests/test_s1a_lib.py#L3463) /
     [`assign_local_call_edges`](../tests/native_matcher_edges.rs#L121):
     Replay pins BP-8 file and CS:0x555 filename, `(8,0x555,15)`, and -1 panic.
     Gate map conversion, normal bounds, and the Python/probe exceptions.

459. [`test_widened_byteprod_sweep`](../tests/test_s1a_lib.py#L3485) /
     [`widened_byteprod_sweep`](../tests/native_s1a_sweeps.rs#L96):
     Frozen source/multiplier/length results omit live indexed probe checks.
     Gate sampled outcomes including misses.

460. [`test_widened_byteprod_edges`](../tests/test_s1a_lib.py#L3499) /
     [`widened_byteprod_edges`](../tests/native_matcher_edges.rs#L67):
     Frozen CWDE/shift/add/CDQ sequence yields `(0x134,3,11)`. Gate typed return
     conversion and the scan from -1 through length.

461. [`test_assign_call_sweep`](../tests/test_s1a_lib.py#L3513) /
     [`assign_call_sweep`](../tests/native_s1a_sweeps.rs#L149):
     Frozen global file and filename offsets and span use name-only
     `file_assign` maps. Gate live comparisons with probe `HelperShape` inputs.

462. [`test_assign_call_edges`](../tests/test_s1a_lib.py#L3532) /
     [`assign_call_edges`](../tests/native_matcher_edges.rs#L122):
     Replay pins DS file and CS filename `(0x134,0x555,15)` and shifted-position
     misses. Gate the `file_assign` dictionary and signed position scan.

463. [`test_and_chain_sweep`](../tests/test_s1a_lib.py#L3549) /
     [`and_chain_sweep`](../tests/native_matcher_sweeps.rs#L52):
     Frozen encoded test list, body, join, and span omit the live list-of-tuples
     shape check. Gate all sampled chain calls.

464. [`test_and_chain_edges`](../tests/test_s1a_lib.py#L3563) /
     [`and_chain_edges`](../tests/native_matcher_extended.rs#L84):
     Replay checks both CMP/JE/JMP rungs, body 0x114, join 0x500, length 20,
     one-rung miss, and -1 panic. Gate the two-rung view, including Python
     `ValueError` and probe exception; retain the single-rung miss.

465. [`test_read_local_call_sweep`](../tests/test_s1a_lib.py#L3592) /
     [`read_local_call_sweep`](../tests/native_remaining_sweeps.rs#L104):
     Frozen `text_read_str` and `text_read_str`/`io_check` groups omit live
     ordered-name and map conversion. Gate both with per-position comparisons.

466. [`test_read_local_call_edges`](../tests/test_s1a_lib.py#L3616) /
     [`read_local_call_edges`](../tests/fixtures/shape-matcher-cases.rs#L3166):
     Frozen `(0x134,8,255,24)` and boundary misses use a native ReadStr/IOCheck
     vector. Gate the ordered names tuple and helper map through the view.

467. [`test_ptr_str_assign_sweep`](../tests/test_s1a_lib.py#L3640) /
     [`ptr_str_assign_sweep`](../tests/native_s1a_sweeps.rs#L150):
     Frozen pointer destination, adjustment, source, capacity, and span use
     `str_insert` names. Gate live comparisons with `HelperShape` maps.

468. [`test_ptr_str_assign_edges`](../tests/test_s1a_lib.py#L3659) /
     [`ptr_str_assign_edges`](../tests/native_matcher_edges.rs#L123):
     Replay pins CS:0x555 source, LES slot 0x134, zero adjustment, max 32 and 20
     bytes. Gate the `str_insert` helper and full signed position scan.

469. [`test_ptr_str_source_sweep`](../tests/test_s1a_lib.py#L3679) /
     [`ptr_str_source_sweep`](../tests/native_s1a_sweeps.rs#L151):
     Frozen pointer-source/global-destination results use the `str_insert` map.
     Gate live tuple shape and map conversion at sampled positions.

470. [`test_ptr_str_source_edges`](../tests/test_s1a_lib.py#L3698) /
     [`ptr_str_source_edges`](../tests/native_matcher_edges.rs#L124):
     Replay pins LES source 0x134, DS dest 0x244, max 32, length 20. Gate the
     view and `str_insert` map from -1 to one past the window.

471. [`test_check_then_body_battery`](../tests/test_s1a_lib.py#L3732) /
     [`check_then_body_battery`](../tests/fixtures/shape-matcher-cases.rs#L3314):
     Native assertions pin body indices, invalid targets, exit/past flags,
     ignored calls and inbound jumpers. The 18th Python case repeats a label
     using a list instead of a set; gate both container forms and map
     conversion, with the original exact results.

472. [`test_check_then_body_sample`](../tests/test_s1a_lib.py#L3783) /
     [`check_then_body_sample`](../tests/native_remaining_sweeps.rs#L140):
     Rust freezes every 47th sampled position, targets +3/+5, end +5, and paired
     false/true flags (>500 calls). Gate live address/label/non-call jumper maps
     and result equality on the same calls.

473. [`test_readln_frame_array_call_sweep`](../tests/test_s1a_lib.py#L3818) /
     [`readln_frame_array_call_sweep`](../tests/native_s1a_sweeps.rs#L152):
     Frozen outcomes use ReadStr/ReadLn/IOCheck by offset modulo 3. Gate live
     frame-array tuple results and `HelperShape` conversion.

474. [`test_readln_frame_array_call_edges`](../tests/test_s1a_lib.py#L3839) /
     [`readln_frame_array_call_edges`](../tests/native_matcher_edges.rs#L125):
     Replay pins depth 16, scale 4, global index 0x244, max 32, file 0x134 and
     length 42. Gate all three helper objects and signed window positions.

475. [`test_read_local_wrappers_sweep`](../tests/test_s1a_lib.py#L3869) /
     [`read_local_wrappers_sweep`](../tests/native_remaining_sweeps.rs#L108):
     Both local wrappers have frozen groups under the shared four-way
     ReadStr/ReadLn/WriteClose/IOCheck map. Gate both named probe invocations
     with the live helper objects and per-position outputs.

476. [`test_read_local_wrappers_edges`](../tests/test_s1a_lib.py#L3892) /
     [`read_local_wrappers_edges`](../tests/fixtures/shape-matcher-cases.rs#L3420):
     ReadLn and WriteClose tails both freeze `(0x134,8,255,29)` and positional
     misses. Gate each corresponding wrapper through its own `HelperShape` map
     and the original index range.

477. [`test_repeat_bool_end_sweep`](../tests/test_s1a_lib.py#L3931) /
     [`repeat_bool_end_sweep`](../tests/native_s1a_sweeps.rs#L97):
     Frozen far call, backward short JE target, length and sense omit live probe
     comparison. Gate hits and misses at all sampled positions.

478. [`test_repeat_bool_end_edges`](../tests/test_s1a_lib.py#L3945) /
     [`repeat_bool_end_edges`](../tests/native_matcher_edges.rs#L68):
     Replay covers backward JE to 0xFF after far call/OR, forward JE miss, and
     -1 panic. Gate the backward scan and Python/probe exceptions; preserve the
     forward rejection as a native pin and Python expectation.

479. [`test_read_str_call_sweep`](../tests/test_s1a_lib.py#L3967) /
     [`read_str_call_sweep`](../tests/native_s1a_sweeps.rs#L153):
     Frozen global string ReadStr outcomes use ReadStr/WriteClose/IOCheck by
     offset modulo 3. Gate the live helper map and output comparison.

480. [`test_read_str_call_edges`](../tests/test_s1a_lib.py#L3987) /
     [`read_str_call_edges`](../tests/native_matcher_edges.rs#L126):
     Replay pins `(0x134,0x555,255,29)` with WriteClose at 0x203 and IOCheck at
     0x202. Gate the exact helper mapping and signed positions.

481. [`test_repeat_bool_far_end_sweep`](../tests/test_s1a_lib.py#L4012) /
     [`repeat_bool_far_end_sweep`](../tests/native_s1a_sweeps.rs#L98):
     Frozen far call plus conditional-over-near-JMP results omit live tuple
     comparison. Gate sampled targets, sense, and length.

482. [`test_repeat_bool_far_end_edges`](../tests/test_s1a_lib.py#L4026) /
     [`repeat_bool_far_end_edges`](../tests/native_matcher_edges.rs#L69):
     Replay pins `(0x4000,0x1234,0x44,12,"jne")`, misses, and -1 panic. Gate the
     branch metadata and Python `ValueError`/probe exception.

483. [`test_fillchar_call_sweep`](../tests/test_s1a_lib.py#L4048) /
     [`fillchar_call_sweep`](../tests/native_s1a_sweeps.rs#L154):
     Frozen destination/count/value/span checks use `fill_char` name-only maps.
     Gate live outcomes and extraction of the probe's helper arguments.

484. [`test_fillchar_call_edges`](../tests/test_s1a_lib.py#L4067) /
     [`fillchar_call_edges`](../tests/native_matcher_edges.rs#L127):
     Replay pins immediate and register pushes for global 0x134, count 32, byte
     9, length 15/17, and -1 panics. Gate maps, miss positions, and exceptions.

485. [`test_move_call_sweep`](../tests/test_s1a_lib.py#L4095) /
     [`move_call_sweep`](../tests/native_s1a_sweeps.rs#L155):
     Frozen source/ destination/count/length use a uniform `move` name map. Gate
     the live compound result and map conversion.

486. [`test_move_call_edges`](../tests/test_s1a_lib.py#L4113) /
     [`move_call_edges`](../tests/native_matcher_edges.rs#L128):
     Replay pins two global 0x134 arms, immediate count 32, length 18, and -1
     panic. Gate actual helpers, normal positions, and Python/probe exceptions.

487. [`test_readln_farparam_call_sweep`](../tests/test_s1a_lib.py#L4135) /
     [`readln_farparam_call_sweep`](../tests/native_s1a_sweeps.rs#L156):
     Frozen far-parameter ReadLn results use offset-modulo-3 ReadStr/
     ReadLn/IOCheck names. Gate live outcomes with `HelperShape` objects.

488. [`test_readln_farparam_call_edges`](../tests/test_s1a_lib.py#L4156) /
     [`readln_farparam_call_edges`](../tests/native_matcher_edges.rs#L129):
     Replay pins LES BP+4 destination `(0x134,4,255,29)` with all three helpers.
     Gate that map and negative-through-end positions.

489. [`test_readln_call_sweep`](../tests/test_s1a_lib.py#L4182) /
     [`readln_call_sweep`](../tests/native_s1a_sweeps.rs#L157):
     Frozen global-destination ReadLn outcomes omit live `HelperShape`
     conversion for modulo-3 ReadStr/ReadLn/IOCheck. Gate each sampled result.

490. [`test_readln_call_edges`](../tests/test_s1a_lib.py#L4202) /
     [`readln_call_edges`](../tests/native_matcher_extended.rs#L110):
     Replay pins global file 0x134 and destination 0x555, max 255, span 29. Gate
     the ReadStr/ReadLn/IOCheck map and signed window positions.

491. [`test_far_slot_write_group_sweep`](../tests/test_s1a_lib.py#L4226) /
     [`far_slot_write_group_sweep`](../tests/native_s1a_sweeps.rs#L158):
     Frozen slot/width/span outcomes use only the `text_write_long` name. Gate
     probe helper conversion and live output comparison.

492. [`test_far_slot_write_group_edges`](../tests/test_s1a_lib.py#L4246) /
     [`far_slot_write_group_edges`](../tests/native_matcher_extended.rs#L111):
     Frozen byte and word reads from BP+4 write width 6 and 0, length 21 and 18.
     Gate the `text_write_long` helper and bounds for both windows.

493. [`test_scaled_index_sweep`](../tests/test_s1a_lib.py#L4274) /
     [`scaled_index_sweep`](../tests/native_s1a_sweeps.rs#L118):
     Frozen `None`/`u1`/`main` groups omit live scoped operand, scale, and count
     comparison. Gate all three scope arguments through the probe.

494. [`test_scaled_index_edges`](../tests/test_s1a_lib.py#L4289) /
     [`scaled_index_edges`](../tests/native_matcher_extended.rs#L174):
     Replay pins global MUL x4, BP-local SHL x2, byte widen/shift-add x3,
     truncated immediate and index-9 misses. Gate both `None`/`u1` scopes across
     each window and the explicit index-9 probe.

495. [`test_goto_cond_sweep`](../tests/test_s1a_lib.py#L4317) /
     [`goto_cond_sweep`](../tests/native_matcher_sweeps.rs#L123):
     Four frozen groups cover `forward` x `over_ok`. Gate each flag pair and
     live condition tuple, including boolean field types.

496. [`test_goto_cond_edges`](../tests/test_s1a_lib.py#L4335) /
     [`goto_cond_edges`](../tests/native_matcher_extended.rs#L219):
     Replay pins backward JNE to 0x80, backward JE requiring `over_ok`, and
     forward JNE to 0x300. Gate both flags, explicit default checks in Python,
     and every signed position for the three probe windows.

497. [`test_read_str_farfield_call_sweep`](../tests/test_s1a_lib.py#L4372) /
     [`read_str_farfield_call_sweep`](../tests/native_matcher_sweeps.rs#L146):
     Frozen tuple encodes the `ptable` destination and termination flag with the
     four-way helper-name map. Gate live nested return types and modulo-4
     ReadStr/ReadLn/WriteClose/IOCheck helper extraction.

498. [`test_read_str_farfield_call_edges`](../tests/test_s1a_lib.py#L4394) /
     [`read_str_farfield_call_edges`](../tests/native_matcher_extended.rs#L112):
     Replay pins scale 4, displacement 0x10, ADD 6, max 255 and span 44;
     ReadLn/WriteClose tails return true/false respectively. Gate the four
     helper objects and both positional scans.

499. [`test_check_then_else_body_battery`](../tests/test_s1a_lib.py#L4450) /
     [`check_then_else_body_battery`](../tests/fixtures/shape-matcher-cases.rs#L3762):
     Eight fixed results cover join indices 5/6, invalid header/else target,
     exit permission and a foreign jumper. Gate the exact results with
     address-map, label-set and jumper-list conversion.

500. [`test_check_then_else_body_sample`](../tests/test_s1a_lib.py#L4481) /
     [`check_then_else_body_sample`](../tests/native_remaining_sweeps.rs#L155):
     Rust freezes every 47th sampled position, else +4/end +6 and both exit
     flags (>500 calls). Gate the live comparison and address/label/ non-call
     jumper argument conversion.

501. [`test_scaled_word_mul_sweep`](../tests/test_s1a_lib.py#L4514) /
     [`scaled_word_mul_sweep`](../tests/native_matcher_sweeps.rs#L60):
     Frozen `ifield`-encoded inner index/factor/displacement/width, multiplier
     and length bypass the live nested return check. Gate sampled matches and
     misses through the probe.

### S1a cases 502-581

502. [`test_scaled_word_mul_edges`](../tests/test_s1a_lib.py#L4528) /
     [`scaled_word_mul_edges`](../tests/native_matcher_extended.rs#L86):
     Eight frozen calls pin `ifield(global counter $134,4,$46C3,2)`, multiplier
     20 and length 6; compare the constructed window live at positions -1
     through EOF, including nested result shape.

503. [`test_reset_rewrite_unchecked_sweep`](../tests/test_s1a_lib.py#L4543) /
     [`reset_rewrite_unchecked_sweep`](../tests/native_s1a_sweeps.rs#L159):
     Alternating reset/rewrite offset names yield 98 frozen hits across the
     three streams; compare live with the corresponding `HelperShape` maps and
     check the returned rewrite Boolean.

504. [`test_reset_rewrite_unchecked_edges`](../tests/test_s1a_lib.py#L4564) /
     [`reset_rewrite_unchecked_edges`](../tests/native_matcher_extended.rs#L114):
     Frozen `$134` hits distinguish reset `False` and rewrite `True`, both 10
     bytes. Run the reset position matrix live and add a direct rewrite probe
     assertion; Python currently pins the rewrite outcome on its own side only.

505. [`test_str_expr_threaded_copyfn_sweep`](../tests/test_s1a_lib.py#L4585) /
     [`str_expr_threaded_copyfn_sweep`](../tests/native_matcher_sweeps.rs#L149):
     Two frozen hits use offset-mod-4 Copy/Append/Copy-store/OfChar helper names
     and native `inputs_val`; compare the nested tuple from
     `probe_str_expr_threaded_copyfn` live on the same sampled positions.

506. [`test_str_expr_threaded_copyfn_edges`](../tests/test_s1a_lib.py#L4608) /
     [`str_expr_threaded_copyfn_edges`](../tests/native_matcher_extended.rs#L115):
     Frozen copy/append window pins source `$555`, arguments 1 and 4, local temp
     8 and 28 bytes. Compare live through the `probe_` adapter, including input
     tuple types and misses at shifted and boundary positions.

507. [`test_str_expr_threaded_append_sweep`](../tests/test_s1a_lib.py#L4634) /
     [`str_expr_threaded_append_sweep`](../tests/native_s1a_sweeps.rs#L171):
     Offset-mod-2 OfChar/Append is all misses in replay; check current
     `HelperShape` routing and tagged char/temp/length outcomes live and retain
     the positive synthetic case below.

508. [`test_str_expr_threaded_append_edges`](../tests/test_s1a_lib.py#L4656) /
     [`str_expr_threaded_append_edges`](../tests/native_matcher_extended.rs#L117):
     Frozen global char `$244`, temp 8 and length 19 include a -1 panic. Compare
     the live nonnegative matrix and preserve Python `ValueError` and the
     probe's separate `BaseException` check at -1.

509. [`test_reset_rewrite_call_sweep`](../tests/test_s1a_lib.py#L4682) /
     [`reset_rewrite_call_sweep`](../tests/native_s1a_sweeps.rs#L160):
     Offset-mod-3 reset/rewrite/IOCheck produces nine frozen hits; run live with
     the same helper assignment to compare checked open results.

510. [`test_reset_rewrite_call_edges`](../tests/test_s1a_lib.py#L4702) /
     [`reset_rewrite_call_edges`](../tests/native_matcher_extended.rs#L119):
     Frozen reset followed by IOCheck pins `($134,False,15)` and surrounding
     misses. Exercise the same helper keys and all seven calls live.

511. [`test_str_const_assign_sweep`](../tests/test_s1a_lib.py#L4721) /
     [`str_const_assign_sweep`](../tests/native_s1a_sweeps.rs#L161):
     Mapping every far offset to `str_insert` yields 21 frozen hits; compare
     live destination/source/max-length/consumed-byte tuples and misses.

512. [`test_str_const_assign_edges`](../tests/test_s1a_lib.py#L4740) /
     [`str_const_assign_edges`](../tests/native_matcher_extended.rs#L120):
     Frozen `str_insert` literal assignment pins `($134,$555,$FF,19)`; compare
     the constructed CS source/DS destination and all 11 calls live.

513. [`test_str_charelem_cmp_sweep`](../tests/test_s1a_lib.py#L4759) /
     [`str_charelem_cmp_sweep`](../tests/native_matcher_sweeps.rs#L152):
     OfChar/Eq offset-mod-2 sweep is all misses; compare live and retain the
     edge's positive operand-pair, branch and operator coverage.

514. [`test_str_charelem_cmp_edges`](../tests/test_s1a_lib.py#L4779) /
     [`str_charelem_cmp_edges`](../tests/native_matcher_extended.rs#L121):
     Frozen temp 8, global and MOV operands at `$244`, jump `$500`, length 26
     and `=` include a -1 panic. Verify the operand tuple and Python
     `ValueError`/probe `BaseException` boundary live.

515. [`test_repeat_cond_or_end_sweep`](../tests/test_s1a_lib.py#L4807) /
     [`repeat_cond_or_end_sweep`](../tests/native_matcher_sweeps.rs#L54):
     All sampled calls are frozen misses; compare the matcher live with its
     branch metadata and keep the two-rung list result covered by edges.

516. [`test_repeat_cond_or_end_edges`](../tests/test_s1a_lib.py#L4821) /
     [`repeat_cond_or_end_edges`](../tests/native_matcher_extended.rs#L88):
     Frozen two-`jl` chain pins two memory tests, top `$100`, exit `$211` and
     length 17; isolated rung misses. Compare the list shape and -1
     `ValueError`/probe error live; also probe the isolated-rung miss directly.

517. [`test_reset_rewrite_sized_call_sweep`](../tests/test_s1a_lib.py#L4848) /
     [`reset_rewrite_sized_call_sweep`](../tests/native_s1a_sweeps.rs#L162):
     Untyped Reset/Rewrite offset-mod-2 names give 102 frozen hits. Compare live
     through the helper map, including the record size and rewrite flag.

518. [`test_reset_rewrite_sized_call_edges`](../tests/test_s1a_lib.py#L4869) /
     [`reset_rewrite_sized_call_edges`](../tests/native_matcher_extended.rs#L123):
     Replay pins `push imm8` size 8/12 bytes and `mov ax; push ax` size 32/14
     bytes for reset on `$134`; run both windows at every position through the
     live probe.

519. [`test_random_byte_self_op_sweep`](../tests/test_s1a_lib.py#L4894) /
     [`random_byte_self_op_sweep`](../tests/native_s1a_sweeps.rs#L163):
     Uniform `random_limit` map gives frozen misses only. Compare the
     helper-driven byte store matcher live and use the edge cases for hits.

520. [`test_random_byte_self_op_edges`](../tests/test_s1a_lib.py#L4914) /
     [`random_byte_self_op_edges`](../tests/native_matcher_extended.rs#L124):
     Replay pins global `$134` addition and local 8 subtraction, both limit 10 /
     length 21, plus two -1 panics. Compare both result tuples and verify
     `ValueError`/probe exception behavior live.

521. [`test_read_int_plaintable_call_sweep`](../tests/test_s1a_lib.py#L4947) /
     [`read_int_plaintable_call_sweep`](../tests/native_matcher_sweeps.rs#L155):
     ReadInt/ReadLn/WriteClose/IOCheck offset-mod-4 replay is all misses.
     Compare that map live and retain the positive `table` shape edge.

522. [`test_read_int_plaintable_call_edges`](../tests/test_s1a_lib.py#L4970) /
     [`read_int_plaintable_call_edges`](../tests/native_matcher_extended.rs#L125):
     Frozen ReadLn on `$134` uses global byte counter `$244`, stride 2,
     displacement `$10` and length 35. Compare the `table` tuple, Boolean and
     boundary misses live via the three helper objects.

523. [`test_read_int_wordcell_call_sweep`](../tests/test_s1a_lib.py#L4999) /
     [`read_int_wordcell_call_sweep`](../tests/native_matcher_sweeps.rs#L158):
     Same four read/close/check names yield all misses for the word-cell
     matcher. Compare live and retain the positive nested `ifield` edge.

524. [`test_read_int_wordcell_call_edges`](../tests/test_s1a_lib.py#L5021) /
     [`read_int_wordcell_call_edges`](../tests/native_matcher_extended.rs#L127):
     Frozen ReadLn pins a global word counter `$134`, scale 4, displacement
     `$10`, width 2 and length 36. Compare the nested `ifield` result and
     non-hit positions through the live helper/probe conversion.

525. [`test_indexed_str_assign_sweep`](../tests/test_s1a_lib.py#L5050) /
     [`indexed_str_assign_sweep`](../tests/native_s1a_sweeps.rs#L164):
     Uniform `str_insert` maps yield five frozen hits. Re-run the sampled
     indexed assignments live with the same helper map and tuple comparison.

526. [`test_indexed_str_assign_edges`](../tests/test_s1a_lib.py#L5069) /
     [`indexed_str_assign_edges`](../tests/native_matcher_extended.rs#L129):
     Frozen literal `$555`, global counter `$134`, scale 4, displacement `$10`,
     max `$FF` and length 32 include a -1 panic. Compare the hit, misses and
     `ValueError`/probe exception contract live.

527. [`test_random_int_self_op_sweep`](../tests/test_s1a_lib.py#L5095) /
     [`random_int_self_op_sweep`](../tests/native_s1a_sweeps.rs#L165):
     Uniform `random_limit` maps yield all misses for the integer self-op,
     distinct from the byte matcher. Compare live and keep the add/adc hit in
     the synthetic gate.

528. [`test_random_int_self_op_edges`](../tests/test_s1a_lib.py#L5114) /
     [`random_int_self_op_edges`](../tests/native_matcher_extended.rs#L130):
     Frozen CWD/add/adc sequence stores to global `$134`, limit 10, `+`, length
     26. Compare the window live and preserve separate -1 `ValueError`/probe
     exception checks.

529. [`test_read_char_call_sweep`](../tests/test_s1a_lib.py#L5139) /
     [`read_char_call_sweep`](../tests/native_s1a_sweeps.rs#L166):
     ReadChar/ReadLn/WriteClose/IOCheck modulo 4 gives frozen misses only. Run
     this helper routing live and keep both positive store forms below.

530. [`test_read_char_call_edges`](../tests/test_s1a_lib.py#L5160) /
     [`read_char_call_edges`](../tests/native_matcher_extended.rs#L131):
     Frozen global `$134`/ReadLn and frame 8/WriteClose both consume 23 bytes,
     with opposite line flags. Compare all 18 calls live through the four-helper
     map.

531. [`test_string_op_text_sweep`](../tests/test_s1a_lib.py#L5192) /
     [`string_op_text_sweep`](../tests/native_s1a_sweeps.rs#L40):
     Replay indexes one native instruction and has 166 non-default results.
     Compare rendered strings or `None` live through the positional `SpanView`
     probe.

532. [`test_string_op_text_edges`](../tests/test_s1a_lib.py#L5206) /
     [`string_op_text_edges`](../tests/native_matcher_extended.rs#L65):
     Six singleton rows pin MOVSB, REP MOVSB, REPNE SCASB and mnemonic/
     prefix/NOP refusals. Input and invocation gap: replay indexes `[0]` on
     isolated rows and omits the original six-item view's `-1` lookup. Keep the
     six leaf pins; explicitly assert live `-1 == "repne scasb"`.

533. [`test_word_const_assign_sweep`](../tests/test_s1a_lib.py#L5222) /
     [`word_const_assign_sweep`](../tests/native_s1a_sweeps.rs#L41):
     The native single-instruction matcher has 68 frozen hits. Compare
     destination/value tuples or `None` live through `probe_word_const_assign`.

534. [`test_word_const_assign_edges`](../tests/test_s1a_lib.py#L5236) /
     [`word_const_assign_edges`](../tests/native_matcher_extended.rs#L66):
     Four singleton rows pin `$134 := 10` plus relocated, truncated and
     frame-store refusals. Use the live four-item indexed probe to check
     position selection and identical outcomes.

535. [`test_trivial_arg_text_battery`](../tests/test_s1a_lib.py#L5249) /
     [`native_render_helpers::trivial_arg_text_battery`](../tests/native_helpers/render.rs#L466):
     Nine native expectations cover empty, 42/-7, integer `G`, word `W`,
     rejected word `longvar`, byte `var` and unknown address. Keep the same
     literal expectations in pytest for Python tuple versus probe list arguments
     and the offset-to-(name,type) dictionary conversion.

536. [`test_str_expr_calldef_sweep`](../tests/test_s1a_lib.py#L5268) /
     [`str_expr_calldef_sweep`](../tests/native_remaining_sweeps.rs#L186):
     Eleven frozen hits use branch-target starts, synthetic 4/8/12-byte returns,
     empty helpers and no paragraph. Compare temp/target/argument list/length
     through that live set/map conversion.

537. [`test_str_expr_calldef_edges`](../tests/test_s1a_lib.py#L5288) /
     [`str_expr_calldef_edges`](../tests/native_matcher_extended.rs#L274):
     Frozen near call `$100` with ret 4 returns temp 8 and `[("far",2,0)]` in 8
     bytes. Compare that list, the boundary misses, and the -1
     `ValueError`/probe exception with live starts/returns maps.

538. [`test_str_pair_cmp_sweep`](../tests/test_s1a_lib.py#L5314) /
     [`str_pair_cmp_sweep`](../tests/native_matcher_sweeps.rs#L161):
     Uniform `str_eq` gives seven frozen hits encoded as operand pairs, target,
     length and operator. Compare that exact shape live.

539. [`test_str_pair_cmp_edges`](../tests/test_s1a_lib.py#L5332) /
     [`str_pair_cmp_edges`](../tests/native_matcher_extended.rs#L132):
     Frozen MOV operands `$134`/`$244`, `jne` to `$500`, length 17 and operator
     `=` cover the hit; compare the ten calls live through `str_eq`.

540. [`test_writeln_call_sweep`](../tests/test_s1a_lib.py#L5352) /
     [`writeln_call_sweep`](../tests/native_s1a_sweeps.rs#L167):
     WriteStr/WriteLn/IOCheck modulo 3 is all frozen misses. Compare using live
     `probe_writeln_call` helper conversion; exercise a hit in the edge.

541. [`test_writeln_call_edges`](../tests/test_s1a_lib.py#L5372) /
     [`writeln_call_edges`](../tests/native_matcher_extended.rs#L134):
     Replay pins file `$134`, literal `$555` and 28-byte checked WriteLn.
     Compare all positions live through `probe_writeln_call` rather than relying
     on the direct leaf tuple to validate the adapter.

542. [`test_word_table_idx_cmp_sweep`](../tests/test_s1a_lib.py#L5397) /
     [`word_table_idx_cmp_sweep`](../tests/native_s1a_sweeps.rs#L99):
     Only misses are recorded for indexed table branches. Compare live on
     sampled positions and keep byte versus word positive branch cases.

543. [`test_word_table_idx_cmp_edges`](../tests/test_s1a_lib.py#L5411) /
     [`word_table_idx_cmp_edges`](../tests/native_matcher_extended.rs#L55):
     Frozen word/near-jump and byte/short-jump cases pin frame 8, `$10`,
     constant 10, target `$300`, `=`, `jne`, and lengths 15/12. Compare both
     full tuples and boundary misses through the live view.

544. [`test_sweep_table_uses_sweep`](../tests/test_s1a_lib.py#L5438) /
     [`sweep_table_uses_sweep`](../tests/native_remaining_sweeps.rs#L225):
     Nine whole-image calls freeze ordered use lists for `None`, `u1` and
     `main`. Compare full ordered lists for the same scopes live, including
     optional scope fields.

545. [`test_sweep_table_uses_edges`](../tests/test_s1a_lib.py#L5449) /
     [`sweep_table_uses_edges`](../tests/fixtures/shape-matcher-cases.rs#L3830):
     Eight native assertions cover empty/MUL/SHL/NOP with and without `u1`. Only
     MUL yields the `$134`, stride 4, `$10`, length 6 use. Compare the ordered
     lists live through `SpanView`, including the empty view.

546. [`test_val_call_sweep`](../tests/test_s1a_lib.py#L5467) /
     [`val_call_sweep`](../tests/native_matcher_sweeps.rs#L163):
     OfChar/ValCore modulo 2 gives six frozen hits. Compare the live helper map
     and the status/destination/source/length tuples.

547. [`test_val_call_edges`](../tests/test_s1a_lib.py#L5487) /
     [`val_call_edges`](../tests/native_matcher_extended.rs#L135):
     Replay pins word status `$244`, global destination `$134`, literal `$555`
     (18 bytes) or char temp 8/global `$244` (27 bytes). Compare both windows
     and their -1 `ValueError`/probe exceptions live.

548. [`test_write_mixed_call_sweep`](../tests/test_s1a_lib.py#L5526) /
     [`write_mixed_call_sweep`](../tests/native_matcher_sweeps.rs#L164):
     Long/string/char/close/check modulo 5 gives frozen misses only. Compare the
     same live helper assignments and keep the mixed hit below.

549. [`test_write_mixed_call_edges`](../tests/test_s1a_lib.py#L5547) /
     [`write_mixed_call_edges`](../tests/native_matcher_extended.rs#L136):
     Frozen mixed write pins file `$134`, words `$244`/`$354`, string `$555`,
     char `$41` and 67 bytes, plus a -1 panic. Compare all positions live and
     preserve Python `IndexError` and probe `BaseException` at -1.

550. [`test_read_str_tablecell_call_sweep`](../tests/test_s1a_lib.py#L5597) /
     [`read_str_tablecell_call_sweep`](../tests/native_matcher_sweeps.rs#L166):
     ReadStr/ReadLn/WriteClose/IOCheck modulo 4 yields frozen misses. Compare
     that map live; the synthetic hit covers table and max-length return shape.

551. [`test_read_str_tablecell_call_edges`](../tests/test_s1a_lib.py#L5619) /
     [`read_str_tablecell_call_edges`](../tests/native_matcher_extended.rs#L137):
     Frozen file `$134`, global counter `$134` x4 plus `$10`, max `$FF`, ReadLn
     `True`, length 40. Compare all 17 calls live, including tagged `table`
     conversion.

552. [`test_write_int_plaintable_call_sweep`](../tests/test_s1a_lib.py#L5649) /
     [`write_int_plaintable_call_sweep`](../tests/native_matcher_sweeps.rs#L169):
     WriteLong/WriteLn/WriteClose/IOCheck modulo 4 yields only frozen misses.
     Compare live; leave width and both Boolean fields pinned on the synthetic
     table hit.

553. [`test_write_int_plaintable_call_edges`](../tests/test_s1a_lib.py#L5672) /
     [`write_int_plaintable_call_edges`](../tests/native_matcher_extended.rs#L139):
     Frozen `$134` file and `table` from global `$244` x2 plus `$10` pin
     `True,True,6,40`. Compare all 18 calls and exact field types live.

554. [`test_param_copy_sequence_sweep`](../tests/test_s1a_lib.py#L5703) /
     [`param_copy_sequence_sweep`](../tests/native_matcher_sweeps.rs#L68):
     Fourteen frozen hits encode the parameter copy sequence, including optional
     clamp. Compare live without helper settings, checking the full tuple at
     sampled positions.

555. [`test_param_copy_sequence_edges`](../tests/test_s1a_lib.py#L5717) /
     [`param_copy_sequence_edges`](../tests/native_matcher_extended.rs#L56):
     Frozen open `(6,8,14,7,None)` and clamped `(6,8,20,10,10)` shapes include
     -1 panics. Compare the two windows live, including Python `IndexError` and
     the probe's separate error assertion.

556. [`test_random_arith_tail_sweep`](../tests/test_s1a_lib.py#L5745) /
     [`random_arith_tail_sweep`](../tests/native_matcher_sweeps.rs#L131):
     Full, no-zero and half-stream stop configurations freeze lists of
     arithmetic operations and byte lengths. Pass the same optional `stop_at`
     and Boolean to the live probe and compare the list types.

557. [`test_random_arith_tail_edges`](../tests/test_s1a_lib.py#L5765) /
     [`random_arith_tail_edges`](../tests/native_matcher_extended.rs#L226):
     Replay includes full and stop-at-2 INC/ADD/SHL/MUL, zero-prefix skip, NOP
     and ADD-1 misses, and -1 tail wrap (MUL repeated, length 4). Compare the
     live argument matrix and explicit -1 probe result; native replay already
     includes the Python-only NOP and ADD-1 input pins.

558. [`test_read_int_call_sweep`](../tests/test_s1a_lib.py#L5801) /
     [`read_int_call_sweep`](../tests/native_matcher_sweeps.rs#L172):
     ReadInt/ReadLn/WriteClose/IOCheck modulo 4 gives frozen misses for direct
     stores. Compare live with those helper objects and keep the three positive
     store widths below.

559. [`test_read_int_call_edges`](../tests/test_s1a_lib.py#L5822) /
     [`read_int_call_edges`](../tests/native_matcher_extended.rs#L141):
     Frozen word, long and byte stores to `$244` from file `$134` all set
     ReadLn; lengths are 23, 27 and 23. Compare the tagged outputs and
     surrounding misses for all three windows live.

560. [`test_pas_text_sweep`](../tests/test_s1a_lib.py#L5856) /
     [`pas_text_sweep`](../tests/native_matcher_sweeps.rs#L69):
     Native single-instruction replay freezes the rendered text at sampled
     positions. Compare Python `_pas_text` and the positional `pas_text` probe
     live with the original mnemonics and operand strings.

561. [`test_pas_text_edges`](../tests/test_s1a_lib.py#L5870) /
     [`pas_text_edges`](../tests/native_matcher_extended.rs#L67):
     Singleton pins cover CDQ/CWDE/XLATB/INT3 normalization, REP MOVSB stripping
     operands, and unchanged BP-relative MOV text. Assert the same exact strings
     from positions in the live six-item view.

562. [`test_long_const_assign_sweep`](../tests/test_s1a_lib.py#L5888) /
     [`long_const_assign_sweep`](../tests/native_remaining_sweeps.rs#L77):
     Eleven frozen hits pin paired word stores. Compare signed long values,
     offsets, lengths and misses live on sampled positions.

563. [`test_long_const_assign_edges`](../tests/test_s1a_lib.py#L5902) /
     [`long_const_assign_edges`](../tests/native_matcher_extended.rs#L61):
     Native replay freezes signed 66536 and -1 from split words at `$134`, both
     12 bytes. Compare the two windows live across -1 through EOF.

564. [`test_str_expr_append_calldef_sweep`](../tests/test_s1a_lib.py#L5918) /
     [`str_expr_append_calldef_sweep`](../tests/native_remaining_sweeps.rs#L190):
     Branch-target starts, 4/8/12-byte returns, uniform `str_append` and no
     paragraph yield all frozen misses. Compare those actual map/set inputs live
     and retain the positive call/argument list edge.

565. [`test_str_expr_append_calldef_edges`](../tests/test_s1a_lib.py#L5942) /
     [`str_expr_append_calldef_edges`](../tests/native_matcher_extended.rs#L278):
     Replay pins near call `$100`, ret 4, then `str_append` at `$200`, returning
     `("call",$100,[("far",2,0)])` and 13 bytes. Compare list and tuple shape
     and boundary misses with live helper/start/return settings.

566. [`test_param_copy_prologue_sweep`](../tests/test_s1a_lib.py#L5967) /
     [`param_copy_prologue_sweep`](../tests/native_matcher_sweeps.rs#L66):
     Thirteen frozen hits encode a tuple of copy descriptors plus byte length.
     Compare that nested tuple and misses through the live probe.

567. [`test_param_copy_prologue_edges`](../tests/test_s1a_lib.py#L5981) /
     [`param_copy_prologue_edges`](../tests/native_matcher_extended.rs#L90):
     Frozen segment setup/CLD, LDS/LODSB/STOSB/REP MOVSB, and DS restore yield
     `(((6,8,None),),23)`. Compare the enclosing tuple and all 14 positions
     live.

568. [`test_str_callres_cmp_sweep`](../tests/test_s1a_lib.py#L6002) /
     [`str_callres_cmp_sweep`](../tests/native_remaining_sweeps.rs#L194):
     Uniform `str_eq`, branch-target starts and 4/8/12-byte returns with no
     paragraph yield frozen misses. Compare these settings live; retain the
     positive returned-argument list and comparison metadata edge.

569. [`test_str_callres_cmp_edges`](../tests/test_s1a_lib.py#L6025) /
     [`str_callres_cmp_edges`](../tests/native_matcher_extended.rs#L282):
     Frozen MOV `$134`, temp 8, call `$100`, `[("far",2,3)]`, call position 3,
     jump `$500`, length 20 and `=` pin the hit. Compare all positions live
     through the set/map and operand-pair conversions.

570. [`test_db_note_sweep`](../tests/test_s1a_lib.py#L6054) /
     [`db_note_sweep`](../tests/native_matcher_sweeps.rs#L113):
     Branch targets become `L%x` labels; System segment and far names are
     absent. Compare live annotation strings or `None` via the positional probe
     and its label dictionary.

571. [`test_db_note_edges`](../tests/test_s1a_lib.py#L6071) /
     [`db_note_edges`](../tests/native_matcher_extended.rs#L181):
     Eight frozen assertions cover normal/relocated NOP, generic/System.Halt far
     transfer (including an empty far map), labeled/unlabeled JNE, and SALC
     rejection. Verify those optional-map distinctions and exact strings through
     the live singleton-view probe.

572. [`test_basm_sweep`](../tests/test_s1a_lib.py#L6097) /
     [`basm_sweep`](../tests/native_matcher_sweeps.rs#L114):
     Native replay freezes full assembly strings with `L%x` target labels and
     all other context absent. Compare those strings live through the indexed
     probe with the same optional arguments.

573. [`test_basm_edges`](../tests/test_s1a_lib.py#L6114) /
     [`basm_edges`](../tests/native_matcher_extended.rs#L210):
     Ten frozen calls cover BP MOV, numeric hex, NOP note, labeled/outside JNE,
     Seg3000/System/CRT/Halt far formatting and `offset Foo`. Compare exact live
     strings with label, code-unit, unit-entry, symbol and name dictionaries
     passed through the probe.

574. [`test_form_db_reason_sweep`](../tests/test_s1a_lib.py#L6168) /
     [`form_db_reason_sweep`](../tests/native_matcher_sweeps.rs#L70):
     Frozen per-instruction reasons include data-emission strings or `None`.
     Compare live `_form_db_reason` against the indexed probe rather than
     treating recorded decode/operand strings as a live input comparison.

575. [`test_form_db_reason_edges`](../tests/test_s1a_lib.py#L6182) /
     [`form_db_reason_edges`](../tests/native_matcher_extended.rs#L68):
     Twenty-six singleton pins include SALC, AAM operand parsing variants,
     x87/CPU/G+ forms, noncanonical MOV and shortened encodings, and redundant
     versus meaningful segment prefixes. Assert the exact reasons and `None`
     cases live through the original 26-item view.

576. [`test_seek_const_call_sweep`](../tests/test_s1a_lib.py#L6247) /
     [`seek_const_call_sweep`](../tests/native_matcher_sweeps.rs#L173):
     Uniform `file_seek` yields 13 frozen hits. Compare the file, seek constant
     and length live through the helper-map probe.

577. [`test_seek_const_call_edges`](../tests/test_s1a_lib.py#L6266) /
     [`seek_const_call_edges`](../tests/native_matcher_extended.rs#L142):
     Frozen MOV/immediate push and XOR/push forms yield offsets 8 or 0 for file
     `$134`, both 16 bytes. Compare both full position matrices live with
     `file_seek` at `$200`.

578. [`test_delete_call_sweep`](../tests/test_s1a_lib.py#L6290) /
     [`delete_call_sweep`](../tests/native_matcher_sweeps.rs#L174):
     Uniform `str_delete` produces 18 frozen hits with flattened index and count
     tags. Compare those exact operand fields live through the helper adapter.

579. [`test_delete_call_edges`](../tests/test_s1a_lib.py#L6309) /
     [`delete_call_edges`](../tests/native_matcher_extended.rs#L143):
     Frozen LEA local 8 and split ES:DI destinations both take immediate index
     1/count 4; lengths are 18 and 15. Compare the flattened seven-field tuples
     and misses live in both windows.

580. [`test_sweep_table_bounds_sweep`](../tests/test_s1a_lib.py#L6334) /
     [`sweep_table_bounds_sweep`](../tests/native_remaining_sweeps.rs#L226):
     Nine whole-image calls compare sorted encodings of bound maps for `None`,
     `u1`, `main`. Compare the actual dictionaries live, including tuple keys
     and optional scopes.

581. [`test_sweep_table_bounds_edges`](../tests/test_s1a_lib.py#L6345) /
     [`sweep_table_bounds_edges`](../tests/fixtures/shape-matcher-cases.rs#L3872):
     Four native assertions cover empty input or CMP `$144`,10 plus JE, each
     with `None` and `u1`. Compare the actual live dictionary
     `{(scope,"global",$144):10}` or `{}`, preserving scope key types.

### S1a cases 582-658

582. [`test_read_int_tablecell_call_sweep`](../tests/test_s1a_lib.py#L6359) /
     [`read_int_tablecell_call_sweep`](../tests/native_matcher_sweeps.rs#L180):
     The four-way read/readln/close/check offset map yields only frozen misses.
     Compare live with the same map and retain the positive edge.

583. [`test_read_int_tablecell_call_edges`](../tests/test_s1a_lib.py#L6381) /
     [`read_int_tablecell_call_edges`](../tests/native_matcher_extended.rs#L149):
     Replay pins file `0x134`, table index `0x244` with stride 4, ReadLn and 38
     bytes. Compare live through the helper-map probe at `-1..=len`.

584. [`test_long_arith_assign_sweep`](../tests/test_s1a_lib.py#L6410) /
     [`long_arith_assign_sweep`](../tests/native_matcher_sweeps.rs#L71):
     The native sweep pins four assignment records and the default misses.
     Compare the destination, arithmetic operands and byte count live.

585. [`test_long_arith_assign_edges`](../tests/test_s1a_lib.py#L6424) /
     [`long_arith_assign_edges`](../tests/native_matcher_extended.rs#L57):
     Replay pins zero, `+10` and widened Integer forms, with panics for negative
     positions on the latter two and the `0xFFFE` wrap case. Compare live and
     retain Python's `ValueError` versus `OverflowError` assertions and the
     separate probe exception checks.

586. [`test_expr_store_assign_sweep`](../tests/test_s1a_lib.py#L6467) /
     [`expr_store_assign_sweep`](../tests/native_matcher_sweeps.rs#L62):
     Rust freezes 34 hits with tuple-encoded operation sequences. Compare
     destination, source, ordered operations and span length live.

587. [`test_expr_store_assign_edges`](../tests/test_s1a_lib.py#L6481) /
     [`expr_store_assign_edges`](../tests/native_matcher_extended.rs#L92):
     Replay pins `mul 0x244`, `addv 0x354` and two `inc` folded to `add 2` on
     the other window. Compare both position ranges live through `SpanView`.

588. [`test_real_trunc_group_sweep`](../tests/test_s1a_lib.py#L6504) /
     [`real_trunc_group_sweep`](../tests/native_matcher_sweeps.rs#L183):
     The eight-way conversion/arithmetic/output helper map has frozen misses
     only. Compare live on that map and keep the positive group edge.

589. [`test_real_trunc_group_edges`](../tests/test_s1a_lib.py#L6526) /
     [`real_trunc_group_edges`](../tests/native_matcher_extended.rs#L151):
     Replay pins widened Integer `0x134`, division by six literal bytes, zero
     field width and 38 bytes consumed. Compare the live helper-map probe,
     including bytes in the result and all sampled positions.

590. [`test_random_head_sweep`](../tests/test_s1a_lib.py#L6576) /
     [`random_head_sweep`](../tests/native_matcher_sweeps.rs#L185):
     Rust freezes 417 head records under the all-`random_limit` map. Compare
     bound form, adjustment, call target and length live.

591. [`test_random_head_edges`](../tests/test_s1a_lib.py#L6595) /
     [`random_head_edges`](../tests/native_matcher_extended.rs#L152):
     The 13 recorded heads cover immediate, shifted/biased memory, byte
     extensions, direct/frame/local/AX pushes, a result adjustment of 6, and
     helper/far/near/manual targets. Compare all positions live with explicit
     decoded targets and the real helper object.

592. [`test_long_random_leaf_sweep`](../tests/test_s1a_lib.py#L6651) /
     [`long_random_leaf_sweep`](../tests/native_matcher_sweeps.rs#L186):
     Under `random_limit` the clear-DX leaf has frozen misses only. Compare live
     at the same positions and keep the positive leaf edge.

593. [`test_long_random_leaf_edges`](../tests/test_s1a_lib.py#L6670) /
     [`long_random_leaf_edges`](../tests/native_matcher_extended.rs#L153):
     Replay pins immediate 10 plus DX zeroing as an 11-byte leaf. Compare the
     live helper-map probe at `-1..=len`.

594. [`test_stashed_random_sweep`](../tests/test_s1a_lib.py#L6684) /
     [`stashed_random_sweep`](../tests/native_matcher_sweeps.rs#L187):
     The `random_limit` sweep freezes only misses for the CX/BX stash. Compare
     live there and keep the synthetic hit.

595. [`test_stashed_random_edges`](../tests/test_s1a_lib.py#L6703) /
     [`stashed_random_edges`](../tests/native_matcher_extended.rs#L154):
     Replay pins the CX/BX stash of `Random(10)` as a 15-byte helper-tagged
     result. Compare all edge positions live with `HelperShape` conversion.

596. [`test_far_slot_random_sweep`](../tests/test_s1a_lib.py#L6718) /
     [`far_slot_random_sweep`](../tests/native_matcher_sweeps.rs#L188):
     The `random_limit` sweep freezes only misses for far-slot stores. Compare
     the same calls live and keep the synthetic LES store.

597. [`test_far_slot_random_edges`](../tests/test_s1a_lib.py#L6737) /
     [`far_slot_random_edges`](../tests/native_matcher_extended.rs#L155):
     Replay pins slot 4, word width and helper target on a 15-byte LES/ES write.
     Compare live through the helper-map probe at `-1..=len`.

598. [`test_random_call_sweep`](../tests/test_s1a_lib.py#L6753) /
     [`random_call_sweep`](../tests/native_matcher_sweeps.rs#L189):
     Rust freezes 13 Random-to-store records under the `random_limit` map.
     Compare destination, bound flags, target and size live.

599. [`test_random_call_edges`](../tests/test_s1a_lib.py#L6772) /
     [`random_call_edges`](../tests/native_matcher_extended.rs#L156):
     Replay pins `Random(10)` stored at `0x244` in 12 bytes, including the false
     flag. Compare result shape and misses through the live probe.

600. [`test_random_call_push_sweep`](../tests/test_s1a_lib.py#L6786) /
     [`random_call_push_sweep`](../tests/native_matcher_sweeps.rs#L190):
     The `random_limit` sweep freezes only misses for a pushed result. Compare
     live and keep the positive AX-push edge.

601. [`test_random_call_push_edges`](../tests/test_s1a_lib.py#L6805) /
     [`random_call_push_edges`](../tests/native_matcher_extended.rs#L157):
     Replay pins the post-call AX push as `("imm", 10, 0, 10)`. Compare all
     positions live with the instruction view and helper map.

602. [`test_random_cond_cmp_sweep`](../tests/test_s1a_lib.py#L6819) /
     [`random_cond_cmp_sweep`](../tests/native_matcher_sweeps.rs#L191):
     The `random_limit` sweep freezes one comparison result plus misses. Compare
     bound, comparison operand and length live.

603. [`test_random_cond_cmp_edges`](../tests/test_s1a_lib.py#L6838) /
     [`random_cond_cmp_edges`](../tests/native_matcher_extended.rs#L158):
     Replay pins `Random(10)` compared against 5 in 12 bytes. Compare that hit
     and neighboring misses through the live helper-map probe.

604. [`test_random_divmod_sweep`](../tests/test_s1a_lib.py#L6852) /
     [`random_divmod_sweep`](../tests/native_matcher_sweeps.rs#L192):
     The `random_limit` sweep freezes only misses for quotient/remainder.
     Compare live there and retain the div/mod edge variants.

605. [`test_random_divmod_edges`](../tests/test_s1a_lib.py#L6871) /
     [`random_divmod_edges`](../tests/native_matcher_extended.rs#L159):
     Replay pins divisor 6 for DIV and DIV/XCHG (16 and 17 bytes) and memory
     divisor `0x244` (13 bytes). Compare all three windows live.

606. [`test_random_feed_trunc_sweep`](../tests/test_s1a_lib.py#L6895) /
     [`random_feed_trunc_sweep`](../tests/native_matcher_sweeps.rs#L193):
     The `random_limit` sweep freezes only misses for the truncation input.
     Compare live and keep the DX-zeroing edge.

607. [`test_random_feed_trunc_edges`](../tests/test_s1a_lib.py#L6914) /
     [`random_feed_trunc_edges`](../tests/native_matcher_extended.rs#L160):
     Replay pins `(10, False, 0, 11)` for the widened Random result. Compare
     live with helper conversion and boolean shape checking.

608. [`test_random_frame_call_sweep`](../tests/test_s1a_lib.py#L6927) /
     [`random_frame_call_sweep`](../tests/native_matcher_sweeps.rs#L194):
     The `random_limit` sweep freezes one frame-store result plus misses.
     Compare frame displacement, width, bound and length live.

609. [`test_random_frame_call_edges`](../tests/test_s1a_lib.py#L6946) /
     [`random_frame_call_edges`](../tests/native_matcher_extended.rs#L161):
     Replay pins widths 2 and 1 for stores at `[bp-8]`, both 12 bytes. Compare
     both windows live through the instruction and helper probe.

610. [`test_random_rev_sub_sweep`](../tests/test_s1a_lib.py#L6965) /
     [`random_rev_sub_sweep`](../tests/native_matcher_sweeps.rs#L195):
     The `random_limit` sweep freezes only reverse-subtraction misses. Compare
     live and retain the positive `32 - Random(10)` edge.

611. [`test_random_rev_sub_edges`](../tests/test_s1a_lib.py#L6984) /
     [`random_rev_sub_edges`](../tests/native_matcher_extended.rs#L162):
     Replay pins immediate bound 10, left operand 32, minus and 16 bytes.
     Compare operand order and misses live through the helper-map probe.

612. [`test_random_seed_store_sweep`](../tests/test_s1a_lib.py#L7000) /
     [`random_seed_store_sweep`](../tests/native_matcher_sweeps.rs#L196):
     The `random_limit` sweep freezes only misses for paired seed stores.
     Compare live and keep the synthetic low/high word store.

613. [`test_random_seed_store_edges`](../tests/test_s1a_lib.py#L7019) /
     [`random_seed_store_edges`](../tests/native_matcher_extended.rs#L163):
     Replay pins the DX-zeroed result stored at `0x244/0x246` in 18 bytes.
     Compare the live helper-map probe at all edge positions.

614. [`test_random_two_call_sweep`](../tests/test_s1a_lib.py#L7034) /
     [`random_two_call_sweep`](../tests/native_matcher_sweeps.rs#L197):
     The `random_limit` sweep freezes only misses for paired calls. Compare live
     and keep the two-call addition case.

615. [`test_random_two_call_edges`](../tests/test_s1a_lib.py#L7053) /
     [`random_two_call_edges`](../tests/native_matcher_extended.rs#L164):
     Replay pins two ordered bounds (10, 20), `add` and 22 bytes across the
     stack save/restore. Compare live with the same helper and positions.

616. [`test_long_random_assign_sweep`](../tests/test_s1a_lib.py#L7074) /
     [`long_random_assign_sweep`](../tests/native_matcher_sweeps.rs#L198):
     Only misses are frozen for long Random addition under `random_limit`.
     Compare live and retain the shifted-memory bound edge.

617. [`test_long_random_assign_edges`](../tests/test_s1a_lib.py#L7093) /
     [`long_random_assign_edges`](../tests/native_matcher_extended.rs#L165):
     Replay pins shifted bound `0x134`, destination `0x244`, helper tag and 28
     bytes. Compare live through the helper-map probe.

618. [`test_long_sub_call_assign_sweep`](../tests/test_s1a_lib.py#L7112) /
     [`long_sub_call_assign_sweep`](../tests/native_matcher_sweeps.rs#L199):
     The `random_limit` sweep freezes only misses for paired SUB/SBB stores.
     Compare live and keep the positive call-subtraction window.

619. [`test_long_sub_call_assign_edges`](../tests/test_s1a_lib.py#L7132) /
     [`long_sub_call_assign_edges`](../tests/native_matcher_extended.rs#L166):
     Replay pins `0x244`, immediate bound 10, `random_limit` and 33 bytes for
     subtracting the stashed call result. Compare live at `-1..=len`.

620. [`test_long_sub_random_assign_sweep`](../tests/test_s1a_lib.py#L7151) /
     [`long_sub_random_assign_sweep`](../tests/native_matcher_sweeps.rs#L200):
     The `random_limit` sweep freezes only misses for the compound subtraction.
     Compare live and preserve the positive byte-bound edge.

621. [`test_long_sub_random_assign_edges`](../tests/test_s1a_lib.py#L7171) /
     [`long_sub_random_assign_edges`](../tests/native_matcher_extended.rs#L167):
     Replay pins destination `0x354`, addend `0x244`, immediate bound 10,
     doubled byte source `0x134` and a 43-byte span. Compare through the live
     probe with the same instruction mnemonics and helper object.

622. [`test_sweep_byte_uses_sweep`](../tests/test_s1a_lib.py#L7199) /
     [`sweep_byte_uses_sweep`](../tests/native_remaining_sweeps.rs#L227):
     Nine whole-image lists are frozen for `None`, `u1` and `main`. Compare each
     complete ordered result with the live scope-string probe.

623. [`test_sweep_byte_uses_edges`](../tests/test_s1a_lib.py#L7210) /
     [`sweep_byte_uses_edges`](../tests/fixtures/shape-matcher-cases.rs#L3890):
     The four encoded outcomes cover empty input and a byte use at displacement
     `0x10`, index 3, for both `None` and `u1`. Compare through the live view
     and optional-scope probe.

624. [`test_block_transfer_call_sweep`](../tests/test_s1a_lib.py#L7225) /
     [`block_transfer_call_sweep`](../tests/native_matcher_sweeps.rs#L201):
     Rust freezes three hits with even offsets labeled `file_block_read` and odd
     offsets `file_block_write`. Compare file/buffer, optional result and length
     live using the equivalent helper objects.

625. [`test_block_transfer_call_edges`](../tests/test_s1a_lib.py#L7246) /
     [`block_transfer_call_edges`](../tests/native_matcher_extended.rs#L168):
     Replay pins count 8 with no result on read and global result `0x354` on
     write (21 and 22 bytes). Compare both windows through the live probe.

626. [`test_case_chain_sweep`](../tests/test_s1a_lib.py#L7280) /
     [`case_chain_sweep`](../tests/native_matcher_sweeps.rs#L64):
     Rust freezes 57 hits with tuple-encoded arms. Compare arm ranges, common
     end, optional else and total span live.

627. [`test_case_chain_edges`](../tests/test_s1a_lib.py#L7294) /
     [`case_chain_edges`](../tests/native_matcher_extended.rs#L94):
     Replay pins cases 1 and 2, the first arm's JMP, common end `0x120`, no else
     and 32 bytes. Compare live with the original branch targets.

628. [`test_str_expr_chain_sweep`](../tests/test_s1a_lib.py#L7317) /
     [`str_expr_chain_sweep`](../tests/native_remaining_sweeps.rs#L233):
     The six-way string helper map and absent call context yield frozen misses
     only. Compare live with the same optional probe arguments and keep the
     literal-copy/insert edge.

629. [`test_str_expr_chain_edges`](../tests/test_s1a_lib.py#L7339) /
     [`str_expr_chain_edges`](../tests/native_matcher_extended.rs#L261):
     Replay pins temp 8, literal `0x555`, `mov` to `0x244`, max length 255 and
     29 bytes. Compare the nested list and destination fields live with
     `str_copy`/`str_insert` helpers and three `None` arguments.

630. [`test_str_eq_cmp_sweep`](../tests/test_s1a_lib.py#L7365) /
     [`str_eq_cmp_sweep`](../tests/native_remaining_sweeps.rs#L246):
     Rust freezes 95 results across both local flags with all offsets labeled
     `str_eq`. Compare live with the same flags and absent System argument to
     the probe.

631. [`test_str_eq_cmp_edges`](../tests/test_s1a_lib.py#L7385) /
     [`str_eq_cmp_edges`](../tests/native_matcher_extended.rs#L241):
     Replay pins global/JNE as `=` and frame/JE as `<>`, both targeting `0x500`
     in 17 bytes. Compare both local modes and the absent System argument
     through the live probe.

632. [`test_str_idx_char_cmp_sweep`](../tests/test_s1a_lib.py#L7439) /
     [`str_idx_char_cmp_sweep`](../tests/native_matcher_sweeps.rs#L202):
     The two-way `str_copy_fn`/`str_copy` map yields frozen misses only. Compare
     live using the same map and keep the synthetic hits.

633. [`test_str_idx_char_cmp_edges`](../tests/test_s1a_lib.py#L7459) /
     [`str_idx_char_cmp_edges`](../tests/native_matcher_extended.rs#L169):
     Replay pins global-index and `Copy` length arms comparing `'A'`, target
     `0x300`, lengths 17 and 42. Compare both shapes live, with the empty and
     `str_copy_fn` maps respectively.

634. [`test_computed_value_sweep`](../tests/test_s1a_lib.py#L7504) /
     [`computed_value_sweep`](../tests/native_remaining_sweeps.rs#L255):
     Rust freezes 33 hits over clipped windows of widths 1-8, supplying native
     slices. Compare Python slices to the live view/start/end probe to cover its
     bounds conversion.

635. [`test_computed_value_battery`](../tests/test_s1a_lib.py#L7521) /
     [`computed_value_battery`](../tests/fixtures/shape-matcher-cases.rs#L3912):
     Encoded assertions cover shifts, add/sub, div/div1, scaled and DX forms,
     immediate-add/NOP misses and the relocated-load decline. Compare live using
     the same zero-based bounds and relocation flag.

636. [`test_repeat_cond_near_end_sweep`](../tests/test_s1a_lib.py#L7566) /
     [`repeat_cond_near_end_sweep`](../tests/native_matcher_sweeps.rs#L56):
     Rust freezes 66 repeat-tail matches. Compare condition lists, back target,
     byte length and transfer flag live.

637. [`test_repeat_cond_near_end_edges`](../tests/test_s1a_lib.py#L7580) /
     [`repeat_cond_near_end_edges`](../tests/native_matcher_extended.rs#L96):
     Replay pins bare, expanded-branch and transfer tails (14/17/17 bytes, only
     the last transfer true). Compare polarity and branch targets through the
     live instruction view.

638. [`test_trivial_call_sweep`](../tests/test_s1a_lib.py#L7629) /
     [`trivial_call_sweep`](../tests/native_remaining_sweeps.rs#L259):
     Rust freezes 1,116 hits using sorted far offsets, `R{off:x}` names,
     alternating arity and both custom flags. Compare live with nested entry
     maps and Python `SimpleNamespace` signatures (`arg_bytes=None`).

639. [`test_trivial_call_edges`](../tests/test_s1a_lib.py#L7657) /
     [`trivial_call_edges`](../tests/native_inputs.rs#L839):
     Native assertions already cover custom bare Halt (including `-1`),
     immediate 10 with `(1, 2)` signature, and missing/wrong signatures. Retain
     those literals; exercise the live nested-map and signature object
     conversion with the same decoded far target.

640. [`test_num_or_chain_sweep`](../tests/test_s1a_lib.py#L7683) /
     [`num_or_chain_sweep`](../tests/native_matcher_sweeps.rs#L58):
     The sampled numeric OR ladder sweep freezes only misses. Compare live and
     keep the synthetic two-rung match.

641. [`test_num_or_chain_edges`](../tests/test_s1a_lib.py#L7697) /
     [`num_or_chain_edges`](../tests/native_matcher_extended.rs#L98):
     Replay pins the J(E/NE) rungs at `0x144` and `0x244`, body `0x10E`, join
     `0x120` and 14 bytes. Compare both typed rungs live.

642. [`test_if_cond_text_sweep`](../tests/test_s1a_lib.py#L7717) /
     [`if_cond_text_sweep`](../tests/native_remaining_sweeps.rs#L277):
     Rust derives `num_cond` hits natively and freezes 288
     position/condition/text records across empty and `U.` prefixes. Compare
     live from Python-produced condition tuples and its address-mod-seven
     variable types to exercise the renderer probe.

643. [`test_if_cond_text_battery`](../tests/test_s1a_lib.py#L7741) /
     [`native_render_helpers::if_cond_text_battery`](../tests/native_helpers/render.rs#L480):
     Direct native assertions cover signed Integer/ShortInt, byte, char, empty
     string, long comparison, qualification and mixed-type/JO declines. Retain
     the literals and run both Python-facing calls live with the condition tuple
     and variable dictionary.

644. [`test_long_expr_chain_sweep`](../tests/test_s1a_lib.py#L7771) /
     [`long_expr_chain_sweep`](../tests/native_remaining_sweeps.rs#L292):
     The `ioresult` map and native absent context yield frozen misses. Compare
     live with the probe's false flag, empty maps/set, zero boundaries and
     absent cross bytes; retain the synthetic add tree.

645. [`test_long_expr_chain_edges`](../tests/test_s1a_lib.py#L7792) /
     [`long_expr_chain_edges`](../tests/fixtures/shape-matcher-cases.rs#L3993):
     Native rows pin the 19-byte binary add of two `cwd`-tagged memory nodes
     stored at `0x354`, plus misses. Compare live with empty maps, disabled call
     context and the exact nested result shape.

646. [`test_longexpr_funccall_edges`](../tests/test_s1a_lib.py#L7813) /
     [`longexpr_funccall_edges`](../tests/native_longexpr.rs#L24):
     Native `FunccallCtx` pins observed/backward Word calls, the Integer add
     folded with `FMem(0x244)`, and an end-position panic. Compare the rebound
     `_span_shapes` closure against the live probe with params, results, entries
     and body boundaries; retain the Python `IndexError` and probe exception
     checks at `len`.

647. [`test_or_rung_text_battery`](../tests/test_s1a_lib.py#L7869) /
     [`native_render_helpers::or_rung_text_battery`](../tests/native_helpers/render.rs#L504):
     Direct assertions cover JE equality, JO decline, signed JL and `U.W = 10`.
     Exercise the same condition tuples, dictionary and prefixes through both
     Python-facing calls live.

648. [`test_repeat_exit_text_battery`](../tests/test_s1a_lib.py#L7886) /
     [`native_render_helpers::repeat_exit_text_battery`](../tests/native_helpers/render.rs#L518):
     Direct assertions cover `W = 10`, register-form `W > X`, invalid form and
     JO. Compare live with the original repeat-exit tuple layout and variable
     dictionary.

649. [`test_random_pushed_trunc_long_sweep`](../tests/test_s1a_lib.py#L7903) /
     [`random_pushed_trunc_long_sweep`](../tests/native_matcher_sweeps.rs#L203):
     The four-way `int_to_real`/`real_mul`/`real_trunc`/`random_limit` offset
     map yields frozen misses. Compare live and keep the 85-byte edge.

650. [`test_random_pushed_trunc_long_edges`](../tests/test_s1a_lib.py#L7926) /
     [`random_pushed_trunc_long_edges`](../tests/native_matcher_extended.rs#L170):
     Replay pins two identical six-byte constants, increment 1 and 85 bytes,
     with a panic at `-1`. Compare the live typed result at `0..=len` and retain
     Python `ValueError` and probe raise checks at `-1`.

651. [`test_or_ands_chain_sweep`](../tests/test_s1a_lib.py#L7965) /
     [`or_ands_chain_sweep`](../tests/native_remaining_sweeps.rs#L78):
     Rust freezes three grouped condition results with no helper map. Compare
     live through the probe with `None`, including nested list shape, body, join
     and length.

652. [`test_or_ands_chain_edges`](../tests/test_s1a_lib.py#L7980) /
     [`or_ands_chain_edges`](../tests/native_matcher_extended.rs#L253):
     Replay pins two one-condition groups tagged `true`, body `0x111`, end
     `0x130` and 17 bytes. Compare through the live no-helper probe.

653. [`test_or_chain_sweep`](../tests/test_s1a_lib.py#L8004) /
     [`or_chain_sweep`](../tests/native_remaining_sweeps.rs#L247):
     Rust freezes five string OR results across both `local` flags. Compare
     operand lists and branch joins live using `str_eq` helper maps.

654. [`test_or_chain_edges`](../tests/test_s1a_lib.py#L8024) /
     [`or_chain_edges`](../tests/native_matcher_extended.rs#L248):
     Replay pins two global/literal comparisons, body `0x122`, join `0x130` and
     34 bytes. Compare live with `local=False` and the fixture's explicit branch
     mnemonics and targets.

655. [`test_long_cond_sweep`](../tests/test_s1a_lib.py#L8052) /
     [`long_cond_sweep`](../tests/native_matcher_sweeps.rs#L72):
     Rust freezes four long comparison tuples. Compare operands, operator,
     target and length live at the same sampled positions.

656. [`test_long_cond_edges`](../tests/test_s1a_lib.py#L8066) /
     [`long_cond_edges`](../tests/native_matcher_extended.rs#L58):
     Replay pins the OR-based zero test (`eq`, `0x500`, 9 bytes) and split-word
     `gt 10` (`0x140`, 16 bytes). Compare both windows live.

657. [`test_write_stmt_sweep`](../tests/test_s1a_lib.py#L8130) /
     [`write_stmt_sweep`](../tests/native_remaining_sweeps.rs#L296):
     Both the no-context sample and every-89th-position wordcall sample freeze
     only misses. Compare both live with the 12 helper labels and, for the
     latter, branch-target starts and 4-byte returns.

658. [`test_write_stmt_edges`](../tests/test_s1a_lib.py#L8167) /
     [`write_stmt_edges`](../tests/native_matcher_extended.rs#L294):
     Replay pins 404 calls including empty, mixed WriteLn, frame file,
     table/record, real and Random forms, plus wordcall span `0x100` with 4-byte
     return cleanup and a `-1` panic. Compare the ordered output groups, file,
     WriteLn flag and length live with optional maps; retain the separate Python
     `ValueError` and probe raise checks.

### S1b span conversion and helpers (659-717)

659. [`test_span_shapes_ledger`](../tests/test_s1b_flip.py#L56) /
     [`native_nested_helpers::span_shapes_ledger`](../tests/native_helpers/nested.rs#L346):
     The 124 frozen calls run the native driver in both soft modes and compare
     ordered Found maps, order, pool and context sinks. Keep the opt-in bridge
     comparison on fresh TPU captures, and use native capture to check that
     standalone reaches the same spans. Compare verdicts and writebacks in both
     modes, including `param_temps` order.

660. [`test_param_slot_name`](../tests/test_s1b_helpers.py#L51) /
     [`native_render_helpers::s1b_param_slot_name`](../tests/native_helpers/render.rs#L69):
     Native pins `A{index}` throughout -2..29; keep the opt-in pytest comparison
     of `param_slot_name` with `h_param_slot_name` for the same signed range.

661. [`test_far_param_name_sweep`](../tests/test_s1b_helpers.py#L59) /
     [`native_tpu_helpers::far_param_name_sweep`](../tests/native_helpers/tpu_sweeps.rs#L127):
     The 248 depth queries replay saved contexts. Recompute slot offsets
     plus/minus two and sentinel depths on live TPU captures in opt-in pytest.

662. [`test_var_text_sweep`](../tests/test_s1b_helpers.py#L71) /
     [`native_tpu_helpers::var_text_sweep`](../tests/native_helpers/tpu_sweeps.rs#L131):
     Native checks 4,917 saved `(offset, entry)` queries. In opt-in pytest, feed
     current `ctx.variables` entries through both renderers, including entries
     whose spelling changes with the context prefix.

663. [`test_value_param_sweep`](../tests/test_s1b_helpers.py#L84) /
     [`native_tpu_helpers::value_param_sweep`](../tests/native_helpers/tpu_sweeps.rs#L135):
     Native serializes each optional name and seven-field slot against saved
     rows. Compare fresh depth hits and misses and all seven bridge slot fields
     in opt-in pytest.

664. [`test_ctx_memos`](../tests/test_s1b_helpers.py#L105) /
     [`native_tpu_helpers::ctx_memos`](../tests/native_helpers/tpu_sweeps.rs#L210):
     Native clones frozen fresh and memoized contexts, then checks return-map
     item order and span-set membership before comparing writebacks to the
     fixture. Keep opt-in pytest coverage of both live entry shapes and both
     returned values and memo contents through the probes.

665. [`test_real_helper_sweep`](../tests/test_s1b_helpers.py#L126) /
     [`native_tpu_helpers::real_helper_sweep`](../tests/native_helpers/tpu_sweeps.rs#L141):
     Native feeds one stored instruction per query. In opt-in pytest, resample
     up to 40 positions per current span, convert their row fields, and compare
     System Real helper recognition and declines.

666. [`test_fed_numer_text_sweep`](../tests/test_s1b_helpers.py#L140) /
     [`native_tpu_helpers::fed_numer_text_sweep`](../tests/native_helpers/tpu_sweeps.rs#L142):
     Native freezes the 3,000 limit/variable/addend combinations. In opt-in
     pytest, resample live variable keys plus 0, 1 and 255 and compare both
     variable modes and addends 0, 1 and -5.

667. [`test_record_name_sweep`](../tests/test_s1b_helpers.py#L157) /
     [`native_tpu_helpers::record_name_sweep`](../tests/native_helpers/tpu_sweeps.rs#L146):
     Native replays 5,065 saved base lookups. Keep opt-in pytest comparisons
     over current variable keys and the extra bases -1, 0 and FFFFh, checking
     both prefixed record names and misses.

668. [`test_file_names_sweep`](../tests/test_s1b_helpers.py#L170) /
     [`native_tpu_helpers::file_names_sweep`](../tests/native_helpers/tpu_sweeps.rs#L150):
     Native replays tagged text and untyped-file calls in one stream. In opt-in
     pytest, rebuild the offsets from live negated local depths, variable keys
     and sentinels, and compare each helper separately.

669. [`test_far_string_param_sweep`](../tests/test_s1b_helpers.py#L187) /
     [`native_tpu_helpers::far_string_param_sweep`](../tests/native_helpers/tpu_sweeps.rs#L158):
     Native replays both `var_only` settings at frozen depths. Compare both
     modes at live slot boundaries and sentinel depths in opt-in pytest.

670. [`test_counter_kind_sweep`](../tests/test_s1b_helpers.py#L201) /
     [`native_tpu_helpers::counter_kind_sweep`](../tests/native_helpers/tpu_sweeps.rs#L162):
     Replay passes tag, storage and identifier to the typed helper and drops the
     fixed zero adjustment. In opt-in pytest, resample current locals, slots and
     globals, checking full tuple conversion and bogus-tag/space declines across
     the same matrix.

671. [`test_move_buf_text_sweep`](../tests/test_s1b_helpers.py#L219) /
     [`native_tpu_helpers::move_buf_text_sweep`](../tests/native_helpers/tpu_sweeps.rs#L77):
     Replay shares three projected contexts across 6,370 calls, collapsing
     unsupported objects and preformatting tuple offsets. Keep opt-in pytest
     checks with live contexts and original objects, especially `(True, False)`,
     `(1, "b")`, floats and lists in `abs` and non-`abs` arms.

672. [`test_move_buf_text_crashes`](../tests/test_s1b_helpers.py#L239) /
     [`native_tpu_helpers::move_buf_text_crashes`](../tests/native_helpers/tpu_sweeps.rs#L93):
     Rust injects already-classified bad segments to check native error variants
     and non-`abs` declines. In opt-in pytest, keep actual malformed tuples to
     check arity, string/float `ValueError`, `None` segment `TypeError`, and
     `None` results for the tested non-`abs` arms.

673. [`test_deep_scaled_index_sweep`](../tests/test_s1b_helpers.py#L260) /
     [`native_tpu_helpers::deep_scaled_index_sweep`](../tests/native_helpers/tpu_sweeps.rs#L166):
     Native checks 46,902 saved position/scope calls. In opt-in pytest, generate
     positions from current instruction counts and compare row conversion and
     the complete recognition tuple for no scope, main and unit.

674. [`test_real_literal_targeted`](../tests/test_s1b_helpers.py#L276) /
     [`native_render_helpers::s1b_real_literal_targeted`](../tests/native_helpers/render.rs#L588):
     Native pins all 11 nonempty encodings and the empty-input panic. In opt-in
     pytest, compare live formatting including short and overlong byte strings,
     and check the wrapper's empty-input index error.

675. [`test_real_literal_fuzz`](../tests/test_s1b_helpers.py#L299) /
     [`native_render_helpers::s1b_real_literal_fuzz`](../tests/native_helpers/render.rs#L598):
     Native checks all 20,000 saved six-byte decimals. Keep the opt-in seeded
     pytest run comparing exact text against the current Python Real formatter.

676. [`test_char_src_text_sweep`](../tests/test_s1b_helpers.py#L313) /
     [`native_tpu_helpers::char_src_text_sweep`](../tests/native_helpers/tpu_sweeps.rs#L170):
     Native freezes the storage/identifier/adjustment/index matrix. In opt-in
     pytest, resample live globals, locals and parameter temps and compare
     adjustments 0 and 5 with absent or local indexes.

677. [`test_pas_string_literal`](../tests/test_s1b_helpers.py#L385) /
     [`native_render_helpers::s1b_pas_string_literal`](../tests/native_helpers/render.rs#L575):
     The 2,007 saved cases cover all bytes, quote/control cases and seeded
     random strings. Keep opt-in pytest comparing current quote and numeric
     escape spelling for the same byte inputs.

678. [`test_param_arg_text_sweep`](../tests/test_s1b_helpers.py#L399) /
     [`native_tpu_helpers::arg_replay::param_arg_text_sweep`](../tests/native_helpers/param_args.rs#L66):
     Replay compares text, order, relaxation and vote sinks across 3,138 frozen
     calls. In opt-in pytest, reselect own, callee and cross-unit slots from
     fresh spans and compare all four outputs under the original flag
     combinations, including disabled maps and sinks.

679. [`test_param_arg_text_hand_slots`](../tests/test_s1b_helpers.py#L433) /
     [`native_tpu_helpers::arg_replay::param_arg_text_hand_slots`](../tests/native_helpers/param_args.rs#L74):
     Native replays 576 all-flags-on calls. In opt-in pytest, use all twelve
     hand slots over the first four current captures and compare text, order and
     both sinks, including unsupported size and type cases.

680. [`test_param_arg_text_pos_edges`](../tests/test_s1b_helpers.py#L448) /
     [`native_tpu_helpers::arg_replay::param_arg_text_pos_edges`](../tests/native_helpers/param_args.rs#L81):
     Native exercises two wraps and two bounds panics at the stored length. In
     opt-in pytest, derive edges from the first nonempty current span and check
     wrapped outputs plus the probe's out-of-range exception.

681. [`test_param_arg_text_fixtures`](../tests/test_s1b_helpers.py#L504) /
     [`native_tpu_helpers::arg_replay::param_arg_text_fixtures`](../tests/native_helpers/param_args.rs#L87):
     The nine saved cases include LEA/DS relaxation, the DS sign vote and a
     frozen `PT[I]` instruction window. Keep opt-in pytest running the hand
     cases and decoding the five DIGIWARR instructions at index 37477 before
     comparing text, order and both sinks.

682. [`test_param_arg_text_real_spans`](../tests/test_s1b_helpers.py#L584) /
     [`native_tpu_helpers::arg_replay::param_arg_text_real_spans`](../tests/native_helpers/param_args.rs#L93):
     Native pins three frozen outcomes, including CS literal order growth and
     de-duplication. In opt-in pytest, compare positions 12 and 9 on the live
     first captured span with empty and preseeded order as applicable.

683. [`test_array_element`](../tests/test_s1b_helpers.py#L632) /
     [`native_span_helpers::array_element`](../tests/native_helpers/span.rs#L201):
     Native pins both arrays' boundaries and `("A", 7)` directly. Keep opt-in
     pytest converting the array map and comparing boundary hits and misses to
     Python.

684. [`test_own_name`](../tests/test_s1b_helpers.py#L644) /
     [`native_span_helpers::own_name`](../tests/native_helpers/span.rs#L215):
     Native pins `PROC` and placeholder spellings with hand-built entries. Keep
     the opt-in bridge test for entry lookup at paragraph 7 and fallback after
     changing the context to 9.

685. [`test_byte_target`](../tests/test_s1b_helpers.py#L656) /
     [`native_span_helpers::byte_target`](../tests/native_helpers/span.rs#L227):
     Native pins `GB`, array cells and word/string rejects. In opt-in pytest,
     compare those same offsets through conversion of the mixed scalar and array
     context.

686. [`test_widen_name`](../tests/test_s1b_helpers.py#L668) /
     [`native_span_helpers::widen_name`](../tests/native_helpers/span.rs#L239):
     The Rust scope/key/kinds matrix consumes an ordered output fixture. Keep
     opt-in pytest checking current context and part conversion with scope
     misses, empty kind lists and conflicting allowed kinds.

687. [`test_ifield_kind`](../tests/test_s1b_helpers.py#L682) /
     [`native_span_helpers::ifield_kind`](../tests/native_helpers/span.rs#L75):
     Native pins width/stride/offset results and checks arity separately. Keep
     opt-in pytest comparing complete indexed-field tuples and asserting the
     four-item tuple raises `ValueError` in the actual probe.

688. [`test_word_ref_entry`](../tests/test_s1b_helpers.py#L705) /
     [`native_span_helpers::word_ref_entry`](../tests/native_helpers/span.rs#L254):
     Rust pins typed offsets and a native integer tag. Keep opt-in pytest
     checking conversion of the numeric and string tags, positive slot offsets,
     negative local offsets, and prefixed memory names.

689. [`test_real_const`](../tests/test_s1b_helpers.py#L719) /
     [`native_tpu_helpers::real_const`](../tests/native_helpers/tpu_sweeps.rs#L174):
     Native replays the three register triples and the MOV/XOR/MOV hit. Keep
     opt-in pytest resampling positions on fresh captures and comparing literal
     spelling and consumed length for those triples and the hand hit.

690. [`test_real_reg_leaf`](../tests/test_s1b_helpers.py#L744) /
     [`native_tpu_helpers::real_reg_leaf`](../tests/native_helpers/tpu_sweeps.rs#L178):
     Replay pins `("A0", 3)`, two register-order misses and frozen span queries.
     In opt-in pytest, compare live `(AX,CX,DX)` probes and the hand Real
     parameter load against both alternative register tuples.

691. [`test_record_field_at`](../tests/test_s1b_helpers.py#L777) /
     [`native_span_helpers::record_field_at`](../tests/native_helpers/span.rs#L282):
     Native reuses the saved address matrix and pins names, kinds and caps. Keep
     opt-in pytest comparing conversion of zero- and one-based record layouts,
     including the capped string at 0104h.

692. [`test_frame_array_element`](../tests/test_s1b_helpers.py#L792) /
     [`native_span_helpers::frame_array_element`](../tests/native_helpers/span.rs#L301):
     Native replays folded offsets 6/7 and strides 2/3 with typed counters. Keep
     opt-in pytest comparing context and counter conversion for local, global
     and bogus indexes, including the `AR[L]` hit.

693. [`test_call_args_text`](../tests/test_s1b_helpers.py#L807) /
     [`native_span_helpers::call_args_text`](../tests/native_helpers/span.rs#L462):
     Native decodes the immediate pushes and pins `["5", "True"]` and untouched
     sinks on all cases. Keep opt-in pytest comparing probe slot and
     raw-argument conversion across the hit and all three gate failures.

694. [`test_record_field_ref`](../tests/test_s1b_helpers.py#L843) /
     [`native_span_helpers::record_field_ref`](../tests/native_helpers/span.rs#L320):
     Native replays stride-eight inputs and pins the parenthesized `I + 1`
     rebasing case. Keep opt-in pytest comparing reference spelling and declines
     across widths 1/2/3 for the same field/counter combinations.

695. [`test_word_table_text`](../tests/test_s1b_helpers.py#L859) /
     [`native_span_helpers::word_table_text`](../tests/native_helpers/span.rs#L92):
     Native covers the typed matrix and checks arity separately. Keep opt-in
     pytest comparing word, pointer and string bases and asserting an actual
     five-item table tuple raises `ValueError` in the wrapper.

696. [`test_ptr_table_field`](../tests/test_s1b_helpers.py#L878) /
     [`native_span_helpers::ptr_table_field`](../tests/native_helpers/span.rs#L114):
     Native pins the field matrix and separately rejects arity five. Keep opt-in
     pytest comparing the tuple-driven pointer dereference, type and capacity
     and checking the short tuple returns `None`.

697. [`test_table_source_text`](../tests/test_s1b_helpers.py#L896) /
     [`native_span_helpers::table_source_text`](../tests/native_helpers/span.rs#L336):
     Native consumes saved outputs for the capacity matrix and pins a backward
     record index. Keep opt-in pytest comparing capacity-dependent acceptance,
     `GR0[L - 1].F0004`, and misses through table-part conversion.

698. [`test_trunccall_at`](../tests/test_s1b_helpers.py#L915) /
     [`native_span_helpers::trunccall_at`](../tests/native_helpers/span.rs#L483):
     Native passes explicit start and return-size maps for `F(Trunc(X))` and two
     misses. Keep opt-in pytest comparing the wrapper path that derives those
     maps from `ctx.spans` and `ctx.params`, including the size mismatch.

699. [`test_ifield_counter_text`](../tests/test_s1b_helpers.py#L953) /
     [`native_span_helpers::ifield_counter_text`](../tests/native_helpers/span.rs#L136):
     Native pins typed flat and nested counters and checks two arities in
     isolation. Keep opt-in pytest comparing recursive tuple conversion and both
     malformed counter cases, including Python's malformed nested reject.

700. [`test_indexed_field_text`](../tests/test_s1b_helpers.py#L981) /
     [`native_span_helpers::indexed_field_text`](../tests/native_helpers/span.rs#L407):
     Native replays typed field parts. Keep opt-in pytest checking full part
     conversion for local, adjusted global and bogus counters at the four
     displacements and three widths, including the `GR0[L].F0000` hit.

701. [`test_real_second`](../tests/test_s1b_helpers.py#L998) /
     [`native_tpu_helpers::real_second`](../tests/native_helpers/tpu_sweeps.rs#L182):
     Native replays 1,204 results including the CX/SI/DI immediate hit. In
     opt-in pytest, resample current spans and compare both literal text and
     cursor after bridge row conversion.

702. [`test_word_ref_text`](../tests/test_s1b_helpers.py#L1022) /
     [`native_span_helpers::word_ref_text`](../tests/native_helpers/span.rs#L357):
     Native checks an ordered fixture for memory, frame, immediate and bogus
     references. Keep opt-in pytest comparing text or `None` across the four
     requested kinds with the live probe.

703. [`test_ptr_table_text`](../tests/test_s1b_helpers.py#L1035) /
     [`native_span_helpers::ptr_table_text`](../tests/native_helpers/span.rs#L387):
     Native pins the field/capacity matrix and `GP[L]^`. Keep opt-in pytest
     comparing tuple conversion with field 0/1 and both absent and 10-byte
     capacity requirements.

704. [`test_table_field_text`](../tests/test_s1b_helpers.py#L1052) /
     [`native_span_helpers::table_field_text`](../tests/native_helpers/span.rs#L169):
     Native replays the typed add-base/width/explicit matrix and checks arity
     alone. Keep opt-in pytest comparing actual tuple conversion for those cases
     and the missing-explicit-flag `ValueError`.

705. [`test_word_signed_text`](../tests/test_s1b_helpers.py#L1072) /
     [`native_span_helpers::word_signed_text`](../tests/native_helpers/span.rs#L371):
     Native compares saved output and pins `Integer(GW)` versus `GW`. Keep
     opt-in pytest running the same reference/kind matrix through the probe,
     including shortint, longint and bogus requested kinds.

706. [`test_call_fed_leaf`](../tests/test_s1b_helpers.py#L1097) /
     [`native_tpu_helpers::call_fed_leaf`](../tests/native_helpers/tpu_sweeps.rs#L260):
     Replay checks saved values and `vrelax`, including the hand `F(W)` hit. In
     opt-in pytest, compare the sampled live positions using freshly cleared
     relax sinks and keep the near Word-call widening hit.

707. [`test_int_leaf_load`](../tests/test_s1b_helpers.py#L1138) /
     [`native_tpu_helpers::int_leaf_load`](../tests/native_helpers/tpu_sweeps.rs#L265):
     Replay checks saved text/type/cursor and `vrelax`, with five hand widening
     arms. Keep opt-in pytest checking hit coverage on freshly sampled spans and
     both signed and unsigned casts, paired loads, and Byte/ShortInt widening.

708. [`test_long_leaf`](../tests/test_s1b_helpers.py#L1191) /
     [`native_tpu_helpers::long_leaf`](../tests/native_helpers/tpu_sweeps.rs#L270):
     Native replays 484 calls with their sink output, including the LES/ES
     LongInt hit. Keep opt-in pytest comparing text/type/cursor and relax
     changes at fresh sampled positions plus the hand far-var parameter case.

709. [`test_real_int_leaf`](../tests/test_s1b_helpers.py#L1250) /
     [`native_tpu_helpers::real_int_leaf`](../tests/native_helpers/tpu_sweeps.rs#L186):
     Native replays the System integer-to-Real hit, shifted miss and saved
     samples. In opt-in pytest, use fresh spans to compare optional leaf text
     and end position, with the hand `("I", 3)` control.

710. [`test_real_parses`](../tests/test_s1b_helpers.py#L1274) /
     [`native_tpu_helpers::real_parses`](../tests/native_helpers/tpu_sweeps.rs#L190):
     Native pins the ordered hand parses and the frozen `Random(50)` splice.
     Keep opt-in pytest rebuilding that splice from the current fifth capture,
     checking the added helper name and comparing full parse lists on fresh
     sampled spans.

711. [`test_real_cmp_at`](../tests/test_s1b_helpers.py#L1311) /
     [`native_tpu_helpers::real_cmp_at`](../tests/native_helpers/tpu_sweeps.rs#L196):
     Native pins the saved results including the compare-helper/JNE hand probe.
     In opt-in pytest, compare fresh sampled outputs and retain the hand check
     that the JNE skip branch yields `=` in the expression.

712. [`test_realtruncx_text`](../tests/test_s1b_helpers.py#L1338) /
     [`native_span_helpers::realtruncx_text`](../tests/native_helpers/span.rs#L502):
     Native decodes the hand program and passes a helper-name map to pin
     `Trunc(I)` and all five invalid windows. Keep opt-in pytest checking row
     and helper conversion with the same window endpoints.

713. [`test_computed_text`](../tests/test_s1b_helpers.py#L1361) /
     [`native_span_helpers::computed_text`](../tests/native_helpers/span.rs#L430):
     The Rust enum matrix and pre-prefixed variable map replay saved answers.
     Keep opt-in pytest testing tuple/prefix conversion, including unknown
     operands, signed immediates and returned destination offsets.

714. [`test_render_write`](../tests/test_s1b_helpers.py#L1401) /
     [`native_render_helpers::write_groups::render_write`](../tests/native_helpers/write_groups.rs#L36):
     Native pins render text and empty order with an explicit standard-file set.
     Keep opt-in pytest checking group conversion and the wrapper's
     `STANDARD_FILES` lookup, including decline before the text declaration and
     implicit file spelling after it.

715. [`test_render_write_arms`](../tests/test_s1b_helpers.py#L1453) /
     [`native_render_helpers::write_groups::render_write_arms`](../tests/native_helpers/write_groups.rs#L70):
     Native pins typed arms and exact two-line folding for 30 items. Keep opt-in
     pytest comparing full lines and order through tuple conversion for tables,
     far params, record fields, call declines and both length limits.

716. [`test_pool_statement_lines`](../tests/test_s1b_helpers.py#L1501) /
     [`native_render_helpers::s1b_pool_statement_lines`](../tests/native_helpers/render.rs#L603):
     Native replays 30 byte/name combinations. Keep opt-in pytest comparing
     current line splitting with absent, short and long names for escaped bytes
     and strings around the tested line and length limits.

717. [`test_run_pool_lines`](../tests/test_s1b_helpers.py#L1514) /
     [`native_tpu_helpers::run_pool_lines`](../tests/native_helpers/tpu_sweeps.rs#L202):
     Native replays 62 saved contexts and three hand outcomes. Keep opt-in
     pytest comparing live pool lines and the explicit string-target, duplicate
     literal and missing-record cases.

### S1b nesting, rows, and stages S2-S6 (718-796)

718. [`test_nest_note_literal`](../tests/test_s1b_nest.py#L106) /
     [`native_nested_helpers::nest_note_literal`](../tests/native_helpers/nested.rs#L339):
     Replay pins literal offsets and preloaded order deduplication from two
     spans. In pytest recapture both spans and compare closure return and
     ordered state after each offset, including the duplicate.

719. [`test_nest_slot_want`](../tests/test_s1b_nest.py#L129) /
     [`native_nested_helpers::nest_slot_want`](../tests/native_helpers/nested.rs#L339):
     Replay bypasses live extraction of `attempt_param_copy`'s two local
     functions. In pytest compare slot 12's `A2`/20 and the capacity sweep (10
     maps to 14) against the extracted functions and check post-call state.

720. [`test_nest_frame_string`](../tests/test_s1b_nest.py#L150) /
     [`native_nested_helpers::nest_frame_string`](../tests/native_helpers/nested.rs#L339):
     Replay fixes the frame-local and temp map at capture time. In pytest feed
     live context conversion and compare depth 30's `("temp", "P")`, string
     locals, misses, and state across the depth sweep.

721. [`test_nest_counter_text`](../tests/test_s1b_nest.py#L163) /
     [`native_nested_helpers::nest_counter_text`](../tests/native_helpers/nested.rs#L339):
     Replay pins local/global/bogus counter results. In pytest compare the live
     helper's text and state for the same IDs, including typed globals and
     unknown 99.

722. [`test_nest_pointer_dest`](../tests/test_s1b_nest.py#L176) /
     [`native_nested_helpers::nest_pointer_dest`](../tests/native_helpers/nested.rs#L340):
     Replay reads typed layouts directly. In pytest pass layout dictionaries
     through the probe and compare `P^`, field-qualified results, and rejected
     offsets.

723. [`test_nest_frame_disp`](../tests/test_s1b_nest.py#L195) /
     [`native_nested_helpers::nest_frame_disp`](../tests/native_helpers/nested.rs#L340):
     The 480 frozen calls skip current instruction-object to row conversion. In
     pytest sample the first eight fresh spans and compare each opcode/register
     pair, including `00h/0`, using Python instruction versus Rust position.

724. [`test_nest_real_parses`](../tests/test_s1b_nest.py#L216) /
     [`native_nested_helpers::nest_real_parses`](../tests/native_helpers/nested.rs#L340):
     Replay retains sessions for paired calls but takes both answers from the
     fixture. In pytest compare cold and immediate repeated parses on fresh span
     positions, synchronizing scan state without recreating the engine between
     calls.

725. [`test_nest_random_self_acc`](../tests/test_s1b_nest.py#L238) /
     [`native_nested_helpers::nest_random_self_acc`](../tests/native_helpers/nested.rs#L340):
     Replay fixes all self-accumulator matches and misses. In pytest compare
     live return/state for local/global IDs crossed with word, byte, integer,
     and bogus kinds, passing both tags through the probe.

726. [`test_nest_str_dst`](../tests/test_s1b_nest.py#L254) /
     [`native_nested_helpers::nest_str_dst`](../tests/native_helpers/nested.rs#L341):
     Replay fixes destination selection. In pytest compare `mov`/`lea`/bogus
     input against the live closure with the 10-byte frame and 12-byte global
     caps, `FFh` and zero lengths, and the temp at depth 30.

727. [`test_nest_frame_file_arm`](../tests/test_s1b_nest.py#L269) /
     [`native_nested_helpers::nest_frame_file_arm`](../tests/native_helpers/nested.rs#L341):
     Replay pins sampled positions and the hand `lea si; push ss; push si` hit.
     In pytest reharvest the first ten spans and compare those samples plus the
     explicit `(8, 3)` arm and state.

728. [`test_nest_temp_scratch`](../tests/test_s1b_nest.py#L298) /
     [`native_nested_helpers::nest_temp_scratch`](../tests/native_helpers/nested.rs#L341):
     Replay reads decoded optional cutoffs. In pytest compare the live scratch
     check on the BP-8 read plus NOP, sending `None` and stops 0, 1, and 2
     through the probe for each depth.

729. [`test_nest_str_src`](../tests/test_s1b_nest.py#L315) /
     [`native_nested_helpers::nest_str_src`](../tests/native_helpers/nested.rs#L341):
     The replay adapter rejects a short `ptable` tuple itself. In pytest compare
     the probe's handling of both pointer-table tuple lengths, scalar source
     tags, and literal-order changes with the live closure.

730. [`test_nest_str_side`](../tests/test_s1b_nest.py#L332) /
     [`native_nested_helpers::nest_str_side`](../tests/native_helpers/nested.rs#L342):
     Replay builds `TablePart` directly. In pytest send the table and
     pointer-table tuples (including pointer field 0) alongside scalar and bogus
     tags and compare side text and scan state.

731. [`test_nest_render_bool_call`](../tests/test_s1b_nest.py#L352) /
     [`native_nested_helpers::nest_render_bool_call`](../tests/native_helpers/nested.rs#L342):
     Replay uses typed slots and recorded rollback state. In pytest compare
     slot-tuple conversion for `F(5)` and the far-argument mismatch that
     preserves the preloaded literal order `[7]`.

732. [`test_nest_frame_upcase`](../tests/test_s1b_nest.py#L379) /
     [`native_nested_helpers::nest_frame_upcase`](../tests/native_helpers/nested.rs#L342):
     Replay pins rendering at nine depths. In pytest compare the live
     local/string/temp lookup at 8, 12, 24, 28, and 30 and its
     neighboring/missing depths.

733. [`test_nest_temp_slot_write`](../tests/test_s1b_nest.py#L391) /
     [`native_nested_helpers::nest_temp_slot_write`](../tests/native_helpers/nested.rs#L342):
     The 360 calls freeze instruction positions. In pytest resample 12 positions
     in each of the first ten live spans and compare the write test at depths 8,
     30, and 99 with state.

734. [`test_nest_temp_dead_slot`](../tests/test_s1b_nest.py#L409) /
     [`native_nested_helpers::nest_temp_dead_slot`](../tests/native_helpers/nested.rs#L343):
     Replay pins 20 depth/window outcomes for a BP-8 read. In pytest compare the
     live closure on empty and nonempty windows, including `(1, 2)`, which
     starts after the read.

735. [`test_nest_pointer_cell`](../tests/test_s1b_nest.py#L426) /
     [`native_nested_helpers::nest_pointer_cell`](../tests/native_helpers/nested.rs#L343):
     Replay serializes the native layout without the probe's list conversion. In
     pytest compare lookup hits and misses, `GPV` at `500h`, field values and
     their insertion order, and `Found` against the live helper.

736. [`test_nest_commit_upcase`](../tests/test_s1b_nest.py#L450) /
     [`native_nested_helpers::nest_commit_upcase`](../tests/native_helpers/nested.rs#L343):
     Replay installs the captured context rather than converting the live `502h`
     string update and tagged tuple. In pytest compare verdict, `Found`, and
     consumed indices, including `("commit", 1)` on the fresh hand engine.

737. [`test_nest_ifield_cmp_head`](../tests/test_s1b_nest.py#L480) /
     [`native_nested_helpers::nest_ifield_cmp_head`](../tests/native_helpers/nested.rs#L343):
     Replay pins the indexed-record compare and corpus samples. In pytest
     exercise `RecordLayout` conversion with widths 1/2/3 (`R[K].F0000` at width
     2) and compare width 2 at new first-ten-span positions.

738. [`test_nest_random_limit`](../tests/test_s1b_nest.py#L517) /
     [`native_nested_helpers::nest_random_limit`](../tests/native_helpers/nested.rs#L344):
     Replay fixes 168 renderings of the limit inputs. In pytest compare current
     rendering and state for immediate, memory, byte/CBW, local, frame, and
     bogus tags crossed with plain, addend, and computed forms.

739. [`test_nest_random_tail`](../tests/test_s1b_nest.py#L533) /
     [`native_nested_helpers::nest_random_tail`](../tests/native_helpers/nested.rs#L268):
     Replay covers tagged operations and native `ProbeArgsError::Index`. In
     pytest compare mixed tails such as ` + 1 * GW` and verify `[()]` raises
     `IndexError` through the probe rather than merely returning the native
     error.

740. [`test_nest_random_sink`](../tests/test_s1b_nest.py#L556) /
     [`native_nested_helpers::nest_random_sink`](../tests/native_helpers/nested.rs#L276):
     Replay covers widths 1/2/3, and a standalone arity check returns `Value`.
     In pytest compare valid-length sink tuples and require `ValueError` for
     `("global", 0x500)` at the actual probe boundary.

741. [`test_nest_resolve_bool_call`](../tests/test_s1b_nest.py#L573) /
     [`native_nested_helpers::nest_resolve_bool_call`](../tests/native_helpers/nested.rs#L344):
     Replay serializes native slots itself. In pytest recapture sampled spans
     and compare resolved fields, seven-field slot tuples, and `Found`, plus the
     hand near call to Boolean `F` at `40h`.

742. [`test_nest_alloc_element`](../tests/test_s1b_nest.py#L634) /
     [`native_nested_helpers::nest_alloc_element`](../tests/native_helpers/nested.rs#L283):
     Replay builds typed arguments and separately checks native arity. In pytest
     compare the valid `T[K]`, mismatched factor/base/size cases, and actual
     `ValueError` for the two-field `stbl` tuple.

743. [`test_nest_alloc_shape`](../tests/test_s1b_nest.py#L657) /
     [`native_nested_helpers::nest_alloc_shape`](../tests/native_helpers/nested.rs#L344):
     Replay pins allocation and disposal separately. In pytest regenerate both
     System getmem/freemem streams, compare both dispose flags at every
     position, and require `("T[K]", 7)` on each matching path.

744. [`test_nest_loop_ok`](../tests/test_s1b_nest.py#L705) /
     [`native_nested_helpers::nest_loop_ok`](../tests/native_helpers/nested.rs#L290):
     Replay pins the legal back edge and consumed-top rejection and checks a
     native index error. In pytest compare both states and require `IndexError`
     from the probe for test position 99.

745. [`test_nest_param_cond`](../tests/test_s1b_nest.py#L733) /
     [`native_nested_helpers::nest_param_cond`](../tests/native_helpers/nested.rs#L344):
     Replay stores each `cmp`/Jcc pair; it bypasses fresh instruction rows and
     slots. In pytest rebuild the six compare widths/types by eight jump
     mnemonics and compare rendering and state, including `A0 <> 5`.

746. [`test_nest_real_store`](../tests/test_s1b_nest.py#L781) /
     [`native_nested_helpers::nest_real_store`](../tests/native_helpers/nested.rs#L345):
     Replay covers 55 first-opcode/tail combinations with fixed outcomes. In
     pytest compare live recognition and state for direct, frame, and LES stores
     crossed with empty, DX, ES-prefixed, and NOP tails.

747. [`test_nest_else_tail`](../tests/test_s1b_nest.py#L811) /
     [`native_nested_helpers::nest_else_tail`](../tests/native_helpers/nested.rs#L345):
     Replay freezes the jump-at-1 hand span. In pytest compare the closure's
     `(4, 6, 1)` and rejection cases when the else target coincides with the
     join, is outside the span, or changes the first/body position.

748. [`test_nest_or_chain`](../tests/test_s1b_nest.py#L832) /
     [`native_nested_helpers::nest_or_chain`](../tests/native_helpers/nested.rs#L345):
     Replay fixes the four ranges on the NOP span. In pytest compare the live
     acceptance of `(0, 2, 0, 6, 0)` and the altered start/stop/join inputs with
     scan state.

749. [`test_nest_calldef_chain`](../tests/test_s1b_nest.py#L883) /
     [`native_nested_helpers::nest_calldef_chain`](../tests/native_helpers/nested.rs#L345):
     Replay pins the hidden string-result call plus `str_insert` carrier and
     sampled spans. In pytest compare the full chain tuple on the hand hit and
     rerun the position sample on live spans with current helper and slot maps.

750. [`test_nest_index_text`](../tests/test_s1b_nest.py#L910) /
     [`native_nested_helpers::nest_index_text`](../tests/native_helpers/nested.rs#L345):
     Replay parses fixture operands directly. In pytest send nested adjustment,
     subtraction and frame-array tuples through the probe and compare
     text/state, including `Succ(Succ(L))` and the length-enabled branches.

751. [`test_nest_far_then_body`](../tests/test_s1b_nest.py#L947) /
     [`native_nested_helpers::nest_far_then_body`](../tests/native_helpers/nested.rs#L346):
     Replay fixes the NOP boundary checks. In pytest compare `(0, 0, 12)` and
     the varied body/join addresses, including equal body/join and out-of-span
     99.

752. [`test_nest_longexpr_text`](../tests/test_s1b_nest.py#L967) /
     [`native_nested_helpers::nest_longexpr_text`](../tests/native_helpers/nested.rs#L346):
     Replay uses its own tuple-to-`LongNode` decoder. In pytest compare probe
     rendering of nested binary/adjustment trees, signed `8001h`, typed memory,
     and the bogus-node decline.

753. [`test_nest_longexpr_funccall`](../tests/test_s1b_nest.py#L1004) /
     [`native_nested_helpers::nest_longexpr_funccall`](../tests/native_helpers/nested.rs#L346):
     Replay calls the native matcher on frozen positions. In pytest recapture
     the span samples, compare returns and `Found`, and retain the hand Word
     result call followed by `xor dx, dx` as a positive case.

754. [`test_len_if_hand_commit`](../tests/test_s1b_rows.py#L224) /
     [`native_nested_helpers::lockstep_rows::len_if_hand_commit`](../tests/native_helpers/lockstep_rows.rs#L92):
     Replay pins `Commit(2)` and a post-state hash for the length-10 string
     compare. In pytest synchronize the hand context against the live row and
     compare the verdict, ordered `Found`, consumed indices, and sink values.

755. [`test_vsink_shapes`](../tests/test_s1b_rows.py#L253) /
     [`native_nested_helpers::vsink_shapes`](../tests/native_helpers/nested.rs#L314):
     Rust round-trips typed var/slot votes and catches a fixture-decoder panic
     for `bogus`. In pytest pass both votes through the probe constructor, check
     order, and require the constructor to reject the unknown tag.

756. [`test_lockstep_pilots`](../tests/test_s1b_rows.py#L319) /
     [`native_nested_helpers::lockstep_rows::lockstep_pilots`](../tests/native_helpers/lockstep_rows.rs#L117):
     Replay checks 4,121 recorded positions and the 156 recorded row names. In
     pytest recapture PRZEDM, SWIAT, and MONSTRA, follow Python's current scan
     trajectory, compare verdicts and per-position state, and retain the per-row
     diagnostic rerun.

757. [`test_ptr_empty_dead_shape`](../tests/test_s1b_rows.py#L2016) /
     [`native_nested_helpers::lockstep_rows::ptr_empty_dead_shape`](../tests/native_helpers/lockstep_rows.rs#L97):
     Replay pins `Next` on the hand LES/string-field shape. In pytest compare
     that decline with the live row; the parser's instruction count reaches the
     byte-count `take` path, so this fixture does not establish a commit.

758. [`test_bool_call_if_crossing_declines`][py-758] /
     [`native_nested_helpers::lockstep_rows::bool_call_if_crossing_declines`][rs-758]:
     Replay injects the recorded crossing condition. In pytest sync the live
     `Found.conds[50]` entry before testing the call to `FB` and require both
     rows to decline.

759. [`test_random_index_commits`](../tests/test_s1b_rows.py#L2084) /
     [`native_nested_helpers::lockstep_rows::random_index_commits`](../tests/native_helpers/lockstep_rows.rs#L107):
     Replay checks a frozen `Random(10)` indexed word-table store. In pytest
     build the `random_limit` helper and table context, then compare the live
     commit endpoint, ordered `Found`, consumed indices, and write-backs.

760. [`test_lockstep_commits_hand`](../tests/test_s1b_rows.py#L2129) /
     [`native_nested_helpers::lockstep_rows::lockstep_commits_hand`](../tests/native_helpers/lockstep_rows.rs#L112):
     Replay fixes the hand battery at 124 cases. In pytest regenerate
     `_commit_fixtures()`, sync each hand context/position, and compare the
     current commit endpoint and full state rather than a captured digest.

761. [`test_sweep_val_word_depths`](../tests/test_s2.py#L59) /
     [`sweep_val_word_depths`](../tests/native_s2_epochs.rs#L134):
     Replay pins local Val destinations and `lword` input depths. In pytest use
     fresh post-slice epochs and pass their helper maps and `SpanView`s to
     compare exact depth sets with the current Python sweep.

762. [`test_sweep_frame_chars`](../tests/test_s2.py#L64) /
     [`sweep_frame_chars`](../tests/native_s2_epochs.rs#L134):
     Replay fixes read-char frame destination sets. In pytest compare those sets
     on each fresh span using its captured helper map through the view bridge.

763. [`test_sweep_frame_files`](../tests/test_s2.py#L69) /
     [`sweep_frame_files`](../tests/native_s2_epochs.rs#L134):
     Replay freezes Assign frame depths from the local-call and fallback paths.
     In pytest compare exact sets on fresh spans with the per-call helper maps.

764. [`test_sweep_frame_untyped`](../tests/test_s2.py#L74) /
     [`sweep_frame_untyped`](../tests/native_s2_epochs.rs#L134):
     Replay pins untyped file helper arm depths. In pytest recapture the helper
     map and span and compare the set of positive frame depths selected by the
     live Python and bridge sweeps.

765. [`test_sweep_frame_caps`](../tests/test_s2.py#L79) /
     [`sweep_frame_caps`](../tests/native_s2_epochs.rs#L138):
     The replay parses depth-to-capacity pairs from the epoch file. In pytest
     compare the full capacity map given each newly harvested `SpanView` and
     helper map.

766. [`test_sweep_string_op_depths`](../tests/test_s2.py#L95) /
     [`sweep_string_op_depths`](../tests/native_s2_epochs.rs#L134):
     Replay pins string-operation depths, including comparison operands. In
     pytest compare fresh sets from the view bridge and Python with the same
     spans and helper identities.

767. [`test_sweep_frame_bufs`](../tests/test_s2.py#L100) /
     [`sweep_frame_bufs`](../tests/native_s2_epochs.rs#L145):
     Replay decodes an extent map and two sets from the fixture. In pytest
     compare all three outputs (buffer extents, pointer depths, transfer result
     depths) from the bridge and Python for each new helper-tagged span.

768. [`test_sweep_frame_arrays`](../tests/test_s2.py#L116) /
     [`sweep_frame_arrays`](../tests/native_s2_epochs.rs#L152):
     Replay uses a typed main-scope Boolean and frozen `(offset, stride)`
     bounds. In pytest pass each original captured scope through the bridge
     alongside the view and compare Python's whole bounds map.

769. [`test_sweep_bundle_ledger`](../tests/test_s2.py#L132) /
     [`sweep_bundle_ledger`](../tests/native_s2_epochs.rs#L85):
     Replay tests all nine typed fields. In pytest feed fresh instruction lists,
     helpers, starts, returns, paragraph, scope and optional cross-byte map
     through the bundle bridge and compare its ordered tuple with nine live
     sweeps.

770. [`test_sweep_callarg_strings`](../tests/test_s2.py#L165) /
     [`sweep_callarg_strings`](../tests/native_s2_epochs.rs#L159):
     Reversing Rust set insertion never exercises iterable conversion. In pytest
     pass the captured starts and `set(starts)` for the first three fresh
     epochs, retain return/paragraph/cross-byte inputs, and compare exact
     depths.

771. [`test_recorded_pops_matches_driver`](../tests/test_s3.py#L54) /
     [`recorded_pops_matches_driver`](../tests/native_caller_layout.rs#L64):
     Native resolves every recorded call against fixture pins. In an opt-in gate
     compare on newly captured driver pins with stream kind, paragraph,
     unit/pre-entry returns, and System helper pop counts preserved.

772. [`test_unit_caller_shapes_ledger`](../tests/test_s3.py#L69) /
     [`unit_caller_shapes_ledger`](../tests/native_caller_layout.rs#L82):
     Native fixes bodies, streams and maps at 12 captured units. In pytest pass
     fresh epochs through the bridge and compare full caller shapes with Python
     using the closure rebuilt from the same pop maps.

773. [`test_s4_data_byte_exhaustive`](../tests/test_s4.py#L46) /
     [`split_replay::s4_data_byte_exhaustive`](../tests/native_corpus/split_replay.rs#L197):
     All 256 spellings are already pinned. In pytest compare `s4_data_byte`
     through the extension against the current `_data_byte` for every value.

774. [`test_s4_db_split_corpus`](../tests/test_s4.py#L53) /
     [`split_replay::s4_db_split_corpus`](../tests/native_corpus/split_replay.rs#L206):
     Replay pins DB line byte counts for recorded instructions and four edges.
     In pytest reharvest raw instructions and compare bridge counts with
     `_db_lines(_data_byte(...))`, including empty, one zero, the byte ramp, and
     400 zero bytes.

775. [`test_s4_cond_extra_corpus`](../tests/test_s4.py#L76) /
     [`split_replay::s4_cond_extra_corpus`](../tests/native_corpus/split_replay.rs#L224):
     Replay uses hard-coded metric constants. In pytest pass each fresh epoch's
     constants through the cost bridge and check stripped statement `if` lines
     plus the char equality/inequality, numeric and bare cases.

776. [`test_s4_pascal_label_name_targets`](../tests/test_s4.py#L97) /
     [`split_replay::s4_pascal_label_name_targets`](../tests/native_corpus/split_replay.rs#L241):
     Replay fixes the target union and spellings. In pytest rebuild the union of
     live defs/refs plus 0, 1, `FFFFh`, and `10000h`, then compare exact bridge
     text against Python.

777. [`test_split_bundle_ledger`](../tests/test_s4.py#L109) /
     [`split_replay::split_bundle_ledger`](../tests/native_corpus/split_replay.rs#L281):
     Replay applies a Rust test tape applier to 103 frozen cases. In pytest
     apply the bridged tape with Python's `_apply_split_tape` to fresh `Line`s
     using captured constants/caps; compare mutations, ranges, far pins or raise
     kind, and the split-note prefix.

778. [`test_s4_line_cost_corpus`](../tests/test_s4.py#L143) /
     [`split_replay::s4_line_cost_corpus`](../tests/native_corpus/split_replay.rs#L258):
     Replay rebuilds definition indices but fixes lines, constants and costs. In
     pytest rebuild indices per live list and compare the bridge per-line cost
     with Python using the same index and captured constants.

779. [`test_s5_native_file_io`](../tests/test_s5.py#L66) /
     [`s5_native_file_io`](../tests/native_remaining_sweeps.rs#L327):
     Rust decodes the three images and pins the I/O Boolean for each prefix. In
     pytest compare the bridge Boolean with Python on those prefixes for
     consecutive far calls or a far call followed by a register store.

780. [`test_s5_collect_ds_refs`](../tests/test_s5.py#L71) /
     [`s5_collect_ds_refs`](../tests/native_remaining_sweeps.rs#L328):
     Rust checks two unordered reference sets and ordered sites against frozen
     results. In pytest compare the same three outputs from Python and the
     bridge on each fresh image prefix, retaining site order.

781. [`test_s5_longint_pairs`](../tests/test_s5.py#L76) /
     [`s5_longint_pairs`](../tests/native_remaining_sweeps.rs#L332):
     Rust normalizes push/load bit flags itself for the fixture. In pytest
     compare the bridge's pair-to-kind sets with Python for each prefix,
     including both flags together where present.

782. [`test_s5_integer_refs`](../tests/test_s5.py#L81) /
     [`s5_integer_refs`](../tests/native_remaining_sweeps.rs#L337):
     Rust pins signed-integer reference sets by prefix ordinal. In pytest rerun
     the prefix sweep on current image rows and compare the entire reference set
     through the bridge.

783. [`test_s5_unsigned_word_refs`](../tests/test_s5.py#L86) /
     [`s5_unsigned_word_refs`](../tests/native_remaining_sweeps.rs#L338):
     Unsigned word reference sets are fixture-backed. In pytest compare the
     bridge's full sets against `_unsigned_word_refs` on current prefixes,
     including the empty and terminal windows.

784. [`test_s5_byte_kind_weights`](../tests/test_s5.py#L91) /
     [`s5_byte_kind_weights`](../tests/native_remaining_sweeps.rs#L339):
     Rust checks the recorded byte-kind weight entries. In pytest compare exact
     weights as well as keys from the two scanners on freshly decoded prefixes.

785. [`test_s5_element_refs`](../tests/test_s5.py#L96) /
     [`s5_element_refs`](../tests/native_remaining_sweeps.rs#L340):
     Rust wraps the prefix in one slice internally. In pytest compare the
     single-view bridge with Python `_element_refs([window])` on every fresh
     prefix, including the zero-length window.

786. [`test_s5_classify_256`](../tests/test_s5.py#L133) /
     [`s5_classify_256`](../tests/native_remaining_sweeps.rs#L341):
     Rust derives sites with its own DS scan and pins sites plus classification.
     In pytest supply the live Python DS scan's ordered sites to both
     classifiers and compare the string-offset sets that distinguish strings
     from Text files.

787. [`test_s5_shortstring_cmps`](../tests/test_s5.py#L138) /
     [`s5_shortstring_cmps`](../tests/native_remaining_sweeps.rs#L347):
     Rust derives DS sites natively and pins both sites and matches. In pytest
     call the comparison bridge with the sites from the current Python DS scan
     and compare Python's short-string comparison results.

788. [`test_s5_string_caps_sweep`](../tests/test_s5.py#L143) /
     [`s5_string_caps_sweep`](../tests/native_remaining_sweeps.rs#L384):
     Rust finds and pins System helper names itself before checking frozen caps.
     In pytest derive helpers from each live image, pass them to the prefix
     bridge and compare the exact cap map with `_string_caps(data, [window])`.

789. [`test_s5_streq_sweep`](../tests/test_s5.py#L149) /
     [`s5_streq_sweep`](../tests/native_remaining_sweeps.rs#L385):
     Rust verifies System names and recorded string-equality operands. In pytest
     compare the bridge given fresh helper maps and views against
     `_streq_var_operands(data, [window])` for each prefix.

790. [`test_var_bundle_ledger`](../tests/test_s5.py#L204) /
     [`var_bundle_ledger`](../tests/native_corpus.rs#L166):
     Native rebuilds code from two recorded plans, pins input digests, and
     unwraps layouts under fixed flags. In pytest capture both entry paths,
     rebuild verified versus unit code, pass data size, helpers and flags
     through `var_bundle`, and compare optional ordered output.

791. [`test_s5_var_layout_harvested`](../tests/test_s5.py#L239) /
     [`s5_var_layout_harvested`](../tests/native_caller_layout.rs#L127):
     Replay fixes two layouts and converts optional caps to Rust defaults. In
     pytest use fresh `_var_layout` records and check the bridge's handling of
     the original evidence sets, optional caps, foreign refs, and flags.

792. [`test_s5_var_layout_fuzz`](../tests/test_s5.py#L259) /
     [`s5_var_layout_fuzz`](../tests/native_caller_layout.rs#L132):
     Replay pins 300 results and decodes longint flag bits. In pytest regenerate
     seed 20261120, including optional caps and scalar/run-max variations, and
     compare bridge layouts to live Python with its flags restored after each
     trial.

793. [`test_s5_site_is_string`](../tests/test_s5.py#L304) /
     [`s5_site_is_string`](../tests/native_remaining_sweeps.rs#L391):
     Rust pins string-site booleans by sample ordinal. In pytest sample the
     freshly decoded full view at `max(1, len / 200)` integer steps and compare
     with Python, including the one-past-end position.

794. [`test_s6_buffers_match`](../tests/test_s6.py#L42) /
     [`s6_buffers_match`](../tests/native_inputs.rs#L106):
     Rust checks full serialized instruction rows on all 18 fixed cases. In
     pytest compare extension tuples against `_disassemble_py` using the same
     raw buffers, bases and relocation sets, including truncated and last-byte
     cases.

795. [`test_s6_digiwarr_buffers_match`](../tests/test_s6.py#L127) /
     [`s6_digiwarr_buffers_match`](../tests/native_capstone.rs#L196):
     Replay checks row counts and digests for 621 recorded buffers. In opt-in
     pytest intercept live DIGIWARR bundle disassembly after clearing the cache,
     assert routing, and compare full rows on every observed call.

796. [`test_s6_has_pfx_twin`](../tests/test_s6.py#L171) /
     [`s6_has_pfx_twin`](../tests/native_capstone.rs#L75):
     Rust checks a local Boolean oracle for the 108 vectors. In pytest require
     the extension export and compare all leading-prefix and post-opcode bytes
     against `_has_pfx_py` on the same vectors.

[py-154]: ../tests/test_dosbox_common.py#L209
[rs-154]: ../tests/native_helpers/live_compiler_probes.rs#L197
[py-155]: ../tests/test_dosbox_common.py#L209
[rs-155]: ../tests/native_helpers/live_compiler_probes.rs#L198
[py-162]: ../tests/test_dosbox_tpu.py#L76
[rs-162]: ../tests/native_helpers/live_compiler_probes.rs#L272
[py-166]: ../tests/test_otchlan.py#L86
[rs-166]: ../tpdecomp/src/pre_entry_text.rs#L220
[py-758]: ../tests/test_s1b_rows.py#L2051
[rs-758]: ../tests/native_helpers/lockstep_rows.rs#L102
