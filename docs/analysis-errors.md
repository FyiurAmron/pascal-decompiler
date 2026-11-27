# Analysis errors

Retracted statements from `docs/analysis-log.md`, moved here in the 2026-11-04
doc cleanup plus the 2026-11-16 checksum cleanup. Each entry quotes the
original wording verbatim (fenced) and names the correction that supersedes
it. The log keeps a `[moved to analysis-errors.md]` pointer where each quote
stood. Entries follow the log's file order.

## Whole-image byte-perfection unreachable (log 2026-10-02)

Entry "Structural limit on the whole-image round trip". The segment-map
observation was true of the then-current pipeline, but the conclusion is
refuted: the maintainer's hand reconstruction is byte-perfect through stock TPC
(log correction 2026-10-09; the pipeline just did not know the recipe yet).

```
Whole-image byte-perfection is
therefore not reachable with stock TPC 7.0; the reachable
target is byte-perfection of the intended code stream
(already exact) plus correct in-segment placement.
```

## 7.01 DOS bits bit-identical to 7.0 (log 2026-10-03)

Entry "TP build detection". Refuted as measured: TPC.EXE md5 f85b.. vs dc68..,
TPL 48432 vs 48464 bytes (log addendum 2026-10-11); only the first 0x1300
System bytes are identical. The repo wires two distinct toolchains (tools/tp70,
tools/tp701). Second site, same session: "the two archives' DOS TPC.EXE and
TURBO.TPL are bit-identical" in the "settled behaviorally" entry (whose mix-up
conclusion is its own entry below).

```
The 7.01 floppy set (tools/tp701.all, vendored in git)
yields TPC.EXE and TURBO.TPL bit-identical to the 7.0
ones (same SHA-256, same banner, same 48464-byte TPL,
same 83-name dictionary): the 7.01 patch did not touch
the DOS compiler or RTL, so one entry covers both and
no separate 7.01 toolchain is wired (extract with two
unzips into tools/tp701 when needed: Disk10/TPC.ZIP,
Disk8/RTPL.ZIP).
```

## Our TPC predates the game's builder (log 2026-10-03)

Entry "Assembler note". The working theory is falsified: our own TPC emits the
dx-shape/cbw bytes from plain Pascal (probes AR1/AR7, DXDIR/DXSHL). The
falsifier sentence that followed the theory (any construct emitting dx-shapes
from our toolchain) stands as good method; this entry moves only the theory.

```
Working theory: our TPC predates BOMBKI's builder (mixed set:
7.0 compiler with 7.01 RTL);
```

## No 7.0/7.01 mix-up can hurt (log 2026-10-03)

Entry "7.0 vs 7.01, settled behaviorally". The bits and behavior are not the
same (see the bit-identical entry above): TPL sizes, shift-helper bodies and
linked offsets differ per toolchain, so a mix-up can hurt. The entry's
provenance point (the "7.0" label is upstream path plus family version, not a
verified release identity) stands.

```
so no mix-up can hurt (same bits, same behavior),
```

## System naming nondeterministic across installs (log 2026-10-03)

Entry "RET-aligned chunk procedures". Refuted by the next entry ("System
routine naming"): determinism holds two ways (names are comments only, loading
is explicit). The "zero byte value" half stands.

```
(nondeterministic across installs, zero byte value)
```

## Custom Text driver in the game unit (log 2026-10-06)

Entry "File identification for BOMBKI's Text variables". The hand-rolled
attribution is wrong: the unit is stock Crt code (1130/1130 non-reloc bytes
identical in 7.0 and 7.01; stock Crt's own init uses the same `push cs` plus
near-call convention, and its 033Ch is AssignCrt itself). The Reset/Rewrite
skeleton and the file identities (06A2h Input, 07A2h Output) stand; only the
custom-driver narrative moves.

```
opens both console files through a custom Text driver
```

```
That driver installs per-mode InOut functions (01CC-style bodies at
039Fh/044Ch/047Dh) handling backspace/enter/escape and control keys:
keyboard input and screen output with Polish glyphs
```

## Dead inits cost only the console driver (log 2026-10-06)

Entry "implicit standard files". Self-flagged stale 2026-10-09: the rebuilt
entry calls Crt init (1C0F:0x0D), so the driver installs and the cost is gone.

```
the only thing the dead inits still cost is the custom console
driver [stale 2026-10-09: the rebuilt entry calls Crt init
(1C0F:0x0D), so the driver installs and this cost is gone]
```

## Rebuilt entry runs no unit inits, blanket form (log 2026-10-06)

Supersession note over the entry "rebuilt EXE never runs unit inits".
Self-flagged superseded 2026-10-09: the rebuilt entry calls System and Crt
inits from TPL, so the blanket form is wrong; only game-unit init calls are
still dropped (the M1 item).

```
[Superseded 2026-10-09 in the blanket form: the rebuilt entry calls System
and Crt inits from TPL (only game-unit init calls, if those units even
have inits, are still dropped - see the M1 entry). The 105 abort below
is already fixed by implicit files (see the 2026-10-06 standard-files
entry); the remaining startup gap is tracked, not optional.]
```

## Rebuilt startup is System init plus frame plus body (log 2026-10-06)

Same entry. Self-flagged stale 2026-10-09: the rebuilt entry also calls Crt
init and the wrapper/body calls; the dropped game-unit calls are the open M1
item.

```
the rebuilt startup is just TPC's own System init
(`lcall 1D4Fh:0000h`), frame, StackCheck, and body [stale
2026-10-09: the rebuilt entry also calls Crt init and the
wrapper/body calls; the dropped calls are the open M1 item]
```

## Init restoration as maintainer decision (log 2026-10-06)

Same entry. Self-flagged stale 2026-10-09: with whole-image identity as the
target, restoring the startup calls is required work (M1), not an optional
variant. Only the decision framing moves; the paragraph-drift and heap-state
analysis below it stands.

```
for maintainer decision [stale 2026-10-09: with whole-image identity as the
target, restoring the startup calls is required work (M1), not an optional
variant]
```

## No structured spelling for L16FE (log 2026-11-04)

Entry "Far string guards invert; BOMBKI 100%". Refuted by the next landing: the
repeat-or row's far close reproduces the bytes (entry "Far repeat-or closes
race loop"; L16FE dissolves with the goto and BOMBKI keeps no label and no goto
anywhere). The smoke figure on the same line stands.

```
One label survives (piece-01 L16FE, structural
guard-goto - no structured spelling reproduces
those bytes).
```

## Single-op leftovers never come from TPC (log 2026-11-03)

Entry "Leftover arithmetic converts". Unprovable as stated: no finite probe
battery exhausts TPC's outputs. The scoped reading (match no probed TPC shape)
is all the evidence supports; the admission rule (word_arith owns the spellable
single-ops) stands.

```
the rest never come from TPC
```

## Helper rebinds unfixable statically (log 2026-11-04)

Entry "Ledger diffs to zero: forward fix plus verify loop". The "unfixable/can
never" terminality is wrong: the same entry lands the static fix
(build_verified_bundle loops reconstruct plus link and re-renders diffing
same-size units). The block-subset mechanism (stock offsets move with the used
set) stands as the diagnosis; only the terminal verdict moves.

```
The helper rebinds are unfixable statically: TPC links only referenced
System blocks (stock 7.01 System is 47 blocks, 22794 bytes; links carry
1344-4848), so stock helper offsets move with the used set and the
divergent 1A34 build can never agree with them.
```

The 2026-11-27 provenance check also removes the custom-runtime inference:
DIGIWARR's `1A34h` matches a subset of the stock 7.0 System, with all seven
loader relocation values reproduced by the exact link.

## DIGIWARR helper differences attributed to a custom System

The 2026-11-02 helper audit described `file_assign` at `0549h` (byte 38),
`file_open_reset` (40), `file_open_rewrite` (35), `file_close` (26),
`text_write_str` (23), and `text_write_long` (18) as divergent. It treated
the matching string and Random prefixes and masked text read/EOF differences
as a mix of stock and divergent helpers. Those comparisons did not establish
modified runtime code. The full 7.0 stock-block comparison and exact link in
the 2026-11-27 log supersede that inference. The worker at `09DAh` is the
stock untyped/typed-file Assign variant, distinct from the text-file worker.

The 2026-11-07 main-splicing entry called `1A34h` custom when lifted file
calls changed targets, and the 2026-11-10 symbol-only link entry described
its rejection as a divergence. Those link results stand. The unmodified
library's linker retained a different subset of stock blocks, and the
numeric assembly targets did not express the omitted block dependencies.
The old DIGIWARR TODO extended the prefix comparisons into a dormant
text-write divergence and a proposed segment gate for matching string and
Random helpers. That inference was removed along with the custom-System
premise.

## Every raw System call must become Pascal

The 2026-10-24 System helper entry inferred this from the failed probes for
naming System's internal routines in BASM. The naming probe results stand,
but a zero-code link unit can export the base of the implicit System, as
the cracked OTCHLAN link demonstrated. For the recovered DIGIWARR bundle,
some native references are still needed to keep each missing block or a
dependency that retains it; the raw call census does not measure that
minimum.

## Code-segment budget false choice (log 2026-10-08)

Entry "Body WriteLn/Write STAY BYTES". The correction (2026-10-09) calls it
out: the budget decision "was a false choice - there are no dead db records.
Every db byte is live original content." The pool-pressure measurements stand;
the pressure is a partition artifact (the original is 19 framed procedures plus
one inline body), and the work item is matching the partition.

```
Paths forward are maintainer decisions:
drop dead db records and re-pin the pre-entry (breaks item
2's original-offset invariant), or model the segment budget
for stable capacity-bounded subsets.
```

## Body or-chains match no TPC formulation (log 2026-10-08)

Entry "Body `or` chains STAY BYTES". The old negative proved artifactual: the
probe tested a `<>`-terminal chain, whose equal-outcome is the join, so its
`je`-terminal was the same rule as plain `or`, not a mismatch (or-chains landed
2026-10-09). The chain description and the `case`/KeyPressed notes stand.

```
Body `or` chains STAY BYTES: no TPC formulation matches.
```

## Main block carries no numeric ors (log 2026-10-09)

Entry "Unit numeric `or` chains landed". False: the main body carries the F1BE
mixed or-of-ands with numeric legs (`cmp [78],0; jg FAR`), which the main
or-of-ands row converts (landed 2026-11-03). The units-only verdict missed it
while it sat parked as the compound and-goto.

```
Main block carries no
numeric ors, so the family is units-only and whole.
```

## Drop/demote endgame language retired (log 2026-10-09)

Entry "TPD1C71 steady state". Retired wrongly: the next day's entry restores
the endgame to demand zero plus a mechanical drop ("cemented ... as REQUIRED
and retired the drop language, which blocks the engineering effort rather than
advancing it"), and demote/demotion/demoted is the live vocabulary since. The
SYSNAME probe facts (no `unit System`, no `uses System`) and the
stop-emitting-at-zero-refs mechanism stand.

```
Prior drop/demote endgame language retired;
```

## Range-ladder or-pairs unrepresentable (log 2026-10-10)

Entry "129D asm survey". Refuted: or-chain rows represent the shape
(num_or_chain, probes JEOR/JEOR3) and 129D reaches zero asm lines. The ORG70
probe finding (7.0 and 7.01 trampoline or-goto) stands and stays load-bearing -
it is why the shape needs chain rows rather than bare gotos.

```
so the shape is unrepresentable
```

## Unsigned rows unmodelable (log 2026-10-10)

Entry "Remainder verdicts". Refuted: the P64C5/P8BE7 mixed dispatch nests
converted through the else machinery on the way to 129D's zero asm. The
else-support half of the verdict stands.

```
plus unmodelable unsigned rows
```

## No TP unit pair spells a cycle (log 2026-10-11)

Entry "Cyclic unit merge". Explicitly wrong: "Turbo Pascal spells mutual
references with one direction in an implementation uses clause" (2026-10-12,
which supersedes the merge entry). The cycle census (6 sites one way, 18 the
other) stands.

```
which no pair of TP units can spell
```

## Cyclic segments cannot be separate units (log 2026-10-12)

Entry "OTCHLAN unit order + init call". Refuted: separate units with
implementation-uses edges link in original order with zero masked diffs
(link-order work 2026-10-22). The 39-call count and the Error-46/misorder
dilemma stand as then-true mechanics; only the cannot-verdict moves.

```
17C6's 39 direct far calls into D57/13ED
therefore prove those segments cannot be separate units
```

## Imm8-only encodings and the 7.0-codegen pocket (log 2026-10-12)

Entry "Additive Integer Write args". The encoding rule, the imm8 parenthetical
and the pocket attribution are all wrong: ADDENC shows both toolchains emitting
imm16 ("the imm8-only reading was a misrecording"), and AR1/AR7 show both
emitting the cbw bytes from plain Pascal. The decline facts and the
mov-ax/mul-mem observation for `I * 10` stand.

```
Operator immediates must use
TPC's own encoding (imm8 iff signed-byte range, else
imm16), validated per site: BOMBKI's `add ax, 000Ch`,
`add ax, 0028h` and `sub ax, 0018h` imm16 forms decline
(7.01 emits imm8), as does the `imul cx` site (7.01 gives
mov-ax/mul-mem for `I * 10`) - a 7.0-codegen pocket with
cbw, all open pending lowering designs.
```

## TPC is caller-cleaned, ret N unreproducible (log 2026-10-13)

Entry "Pseudo-unit pre-entry bridge, TODO 6 follow-up". Retracted in full the
same day: "the ret-N 'dead end' verdict of 2026-10-13 was false, and it is
withdrawn in full... callee cleanup IS the Turbo Pascal convention" (one probe
program, retconv_probe.py; frame_of() already knew the real ABI). The 54-call
measurement stands; only the convention verdict moves.

```
and TPC's Pascal convention is caller-
cleaned (push args; call; add sp, N) with a plain
appended RET, so a `ret N` epilogue cannot be
reproduced byte-faithfully by any TPC procedure
form (an assembler procedure gets a plain appended
RET; a regular procedure gets TPC's own epilogue).
```

## A803 overlap declined permanently (log 2026-10-13/14)

Entries "Param body triage" and "Per-span blocker table". Same verdict at two
sites; refuted when A803, 6B23 and 9029 all converted through the unit renderer
and the splice (2026-10-25). The overlap observations stand; only the
permanence verdicts move.

```
A803 aborts in str_eq on 0xDC (the
known live-byte-var overlap, declined permanently
with 6B23/9029).
```

```
A803 stays declined on the 0xDC overlap with 6B23/9029 (permanent).
```

## The original sources carry no casts (log 2026-10-18)

Entry "Every remaining cast analyzed". Casts are byte-unobservable (cast-free
spellings compile identically), so the original's cast count is unknowable;
zero casts is the style target, not a measured match. The minimizer results
(grep count 0, ledgers unchanged) stand.

```
BOMBKI's original sources carry no casts, so the five left after the
minimizer were dissected one by one.
```

```
(grep count 0; the original has none either)
```

## Original init at 13ED:0015 (log 2026-10-20)

Entry "13ED split-uses link probe". Explicitly wrong: "the 2026-10-20
split-uses entry's 'init at 13ED:0015' reading is wrong. The 13ED segment
starts with P0015's 20-byte `WriteLn` literal at 0000h..0014h; the P0015
prologue starts at 0015h. The TPU entry 0 has no init block, so there is no
separate init section to recover" (correction 2026-10-21).

```
The original
init at 13ED:0015 calls Crt1 helpers 0530h/0964h/0840h/04F4h
and sets up the G5A02 Text
```

## 5925 chain reads as L524 temporaries (log 2026-10-22)

Entry "literal refs". Superseded: "The earlier reading that the source was
`L524 := A0; L524 := L524 + ';'; A0 := L524;` is superseded" - the source is
`A0 := A0 + ';'`, which TPC lowers to exactly the three observed steps (a named
local would make the tail a plain copy). The three-step byte description
stands.

```
which is the Pascal `L524 := A0; L524 := L524 +
';'; A0 := L524;`
```

## Game Crt1 is not the recorded patch (log 2026-10-22)

Entry "Crt1 options, not yet decided". Explicitly wrong: "the earlier note in
this log ... is wrong. The game's region decodes to the same relocation mask
the record predicts... the game's Crt1 carries exactly the 33-byte recorded
patch at the same TPU offsets" (correction 2026-10-22). The 183-diff split
stands.

```
(the game's Crt1 is not the repo's patch: the game's
region is 40 bytes where the recorded TPU's is 33, so the
game's patch inserts bytes and cannot be expressed as the
equal-length substitutions the record format allows)
```

## Nobody used the replacement runtime (log 2026-10-22)

Entry "The alternate runtime is not a toolchain". Unprovable global negative,
and usage does not determine build-hood. The defensible scope is the entry's
own registry rule: keeps only records a game can be shown to have used. The
naming correction (BPL70N16 is the project's invention) and the registry
cleanup stand.

```
Nobody used the library in the wild, so it is not a build:
```

## System interface at 58B6h, program block 38h (log 2026-10-22)

Entries "Data-block boundaries split", "Order of blocks" and "Crt block".
Refuted: "Two earlier readings are refuted by this: the interface cannot start
at 58B6h (the Crt's own cells sit inside that span), and the program block's
measured size is 72h (587Ch..58EEh), not 38h"; "The log's earlier 'Input at
+4Ch, Output at +14Ch' reading is refuted" (actual: Input at +0, Output at
+100h of the 5902h interface block). The TPL var-block sizes, the overshoot
measurement and the duplicate-block conclusion (13ED's Texts are the System's
Input/Output) stand; only the decomposition readings and the 38h-sizing action
move.

```
System: interface block `SaveInt39`
(24Ch = 4Ch of System variables + Input at +4Ch + Output at
+14Ch)
```

```
The original's tail then decomposes exactly:
58B6h..5B50h is 29Ah = the System's 262h + a 38h program block,
and with Input at 5902h the System's interface block starts at
58B6h - where the host's last named cell (G58B4) ends. The
rebuild's overshoot is also exact: 5D70h - 5B50h = 220h, and
13ED's declared block is 24Ch while the original's tail also
carries 2Ch between 58B6h and 5902h, so 24Ch - 2Ch = 220h.
That identifies 13ED's block as a duplicate: its 5902h/5A02h
Texts are the System's Input/Output (interface block offsets
4Ch/14Ch), not 13ED's own variables.
```

```
Decomposing the tails
then closes exactly: the original runs [host record ends at
58B6h][System 262h: interface 58B6h..5B02h with Input at
4Ch, implementation 5B02h..5B18h][program 38h:
5B18h..5B50h]; the rebuild runs [13ED 24Ch:
58B6h..5B02h][System 262h][one 0Ch block]. The rebuild's
13ED block therefore *occupies* the System's interface
block position with the same bytes (its 20h head,
F58D6, Input, Output), and the overshoot is 24Ch - 2Ch =
220h, the 2Ch being the program block's shortfall (38h
against the 0Ch the rebuild carries there). Two actions
follow, with sizes now measured: drop 13ED's 24Ch block (the
linked System supplies those cells) and size the program
block to 38h.
```

```
the numbers now fixed are
the Crt's position, the 38h program block at 58B6h, and the
split of the tail's 24Eh.
```

## Dropping P4D1E blamed on the same-segment rule (log 2026-10-22)

Entry "linker drops". Wrong cause: "The cause is the unclaimed argument pushes
in front of `near_call_pair`'s pair, not the same-segment `lcall` rule the
earlier entry named" (next entry). The observation (P4D1E reached via
push-cs-call, rendered BASM, no symbolic reference survives) stands.

```
which the emitter's same-segment rule vetoes as a Pascal call
```

## P47F5 proven dead end (log 2026-10-28)

Entry "P47F5 frame-array call". The impossibility proof holds only under V+:
VS1 forbids sized-to-open `var` under strict checking, but the game builds with
`{$V-}`, where an open `var` accepts any sized actual without checks - so a
single spelling does accept both the 81-byte and the 256-byte actuals. The
VS1/VS3/VS5/VS7 battery and the frame-tiling facts stand as V+-only evidence;
only the proof and its terminality move.

```
P47F5 frame-array call: proven dead end
```

```
No single `var` parameter spelling
accepts 81-byte actuals at some sites and 256-byte
actuals at others; the two main calls (and the PREFIX_22
temp calls with their spans) stay raw BASM. TODO item
removed.
```

## Call-result compares proven dead end (log 2026-10-28)

Entry "Call-result compare operands". Refuted on its own axis: "the detector
required an lcall/lcall adjacency the shape never has" - the battery's
falsification was a detector artifact, and K1 in callres_probe.py reproduces
the shape on real TPC 7.0 while both sites fuse into `and` guards (2026-10-31).
The site-shape description stands; the battery claim and the verdict move.

```
Call-result compare operands: proven dead end
```

```
Probe callcmp_probe.py (K1/K2/K7/K9) falsifies
every reasonable source form against real TPC 7.0: `if
S = F(X)`, reversed, `while F(X) = S`, and nested calls all
assign the result into a frame temp before comparing. No
Pascal source produces the game shape, so both sites stay raw
BASM.
```

## Threaded char-append proven dead end (log 2026-10-28)

Entry "Threaded char-append chains". The battery stands (no probed form
reproduced the temps); the terminality was wrong - the `Concat` spelling (`D :=
Concat(D, S[K])`, temp order selects) converted the site the same day (next
entry). Only the verdict moves.

```
Threaded char-append chains: proven dead end
```

```
No probed source form
reproduces the game's copy-definer temps, so the row was
withdrawn and the site stays raw BASM
```

## 36F4 sites stay BASM (log 2026-11-01)

Entry "BOMBKI 36F4 parked". The site proof stands (W1 reproduces the 83-form
cmps, the jne/jle skips, and the A1/A3 copy byte-identically); the verdict is
superseded two days later - 10dfdbd shares the numeric family with plain pieces
and 817d259 converts main-body word copies, so current BOMBKI.PAS renders all
three sites natively with zero asm lines bundle-wide. Only the verdict and its
reopen clause move.

```
Main-piece rows cannot
take them (numeric-if-in-piece is future work; word_copy has no main caller,
and main-only rows retire). No row was written and the sites stay BASM. Reopen
with unit arithmetic, read, and call coverage for the span.
```

## Provided TPUs postdate the image (log 2026-11-05)

Entry "Provided TPUs postdate the image". The measurements stand (1510 TPU
bytes vs 1254 linked, the DS map, SMIERC unmatched); the verdict is superseded
- a same-revision link reproduces the image exactly, because the linker drops
plik's entirely-unreferenced section (probe D4, UNUSED-SECTION-SHIFT 0 under
7.0 and 7.01). Postdate is unnecessary; image bytes alone cannot exclude an
older revision either (dropped is identical to absent), but the _ref sources
carrying plik reproduce all three TPUs shape-identical
(build/tmp/ref_compile.py), so they are consistent originals. Only the verdict
moves.

```
Provided TPUs postdate the image
```

```
The linker keeps unused globals (probe D2, NOZYCE in-image), so the linked
source predates plik.
```

## Gap handler assumed incomplete (log 2026-11-05)

The "plik/SMIERC dispute" entry and two later sites assumed the gap handler was
at fault for leaving plik unplaced. The handler is correct that no linked bytes
exist to place (probe D4: plik's section links zero bytes); the real remainder
was source emission, now implemented (the bundle declares dropped sections
source-only, 15 PRZEDM sections). The same move takes the "not the TPUs newer"
clause: image bytes alone cannot date the TPU against the image (dropped is
identical to absent; see the postdate entry above).

```
the gap handler is assumed incomplete, not the TPUs newer
```

```
the gap handler stays incomplete as assumed
```

```
the slot stays open with gap handling incomplete as assumed
```

## Plik therefore linked DS bytes (log 2026-11-05)

Entries "Linker keeps unused Text/file" and "Plik DS slot audited empty". D3's
result stands (unused Text/file within a referenced section is kept); its
application to plik was wrong - D3's UNUSEDT shares its section with a used
variable, while plik's section is referenced by no linked code at all (zero
rblock-104 fixups in all 34 TPU blocks; main's ds:007Eh touches are main's own
Text by D4-elimination: a main-touched PRZEDM section would sit at cum). The
256-byte absence is the correct drop, not a contradiction. Only the verdicts
move.

```
PRZEDM plik (Text, unreferenced) is therefore linked DS bytes
```

```
so the 256-byte absence contradicts retention
```

## No offline solver follows (log 2026-11-12)

Entry "2026-11-12 CRT TPU reconstructs to a 2-byte checksum gap". Refuted by
construction: the closed form (log 2026-11-16) yields an offline predictor
(tpu.predict_interface_ck) exact on DOS/CRT/OVERLAY plus 135 saved cells, and
the solver scores through it with zero compiles. Length terms are nonlinear but
computable, not blocking.

```
(length terms interact, so no offline solver follows)
```

## Separability count law (log 2026-11-13)

Entry "2026-11-13 interface-checksum map, consolidated". No separability law
exists: the checksum is a nonlinear rol16 stream over message bytes, so
abstract per-declaration contributions neither combine nor separate in general;
SEP/INT grid patterns are carry artifacts of the fitted model (2-proc
single-param grids read SEP only because the last proc's lengths hash nowhere).
The E21 0/144 grid residuals stand as measured arithmetic.

```
Pair/triple separability holds exactly for proc counts {2,3,6,8}
(E21 12x12 grid 0/144 residuals; T1/T1b/T1c/T2/T4/T6/C8) and fails
otherwise (L1/T3/T5/T7/T9/C10-12/C16, CRT-20, DOS-33, OVERLAY-7)
```

## G period-16 table (log 2026-11-13)

Entry "2026-11-13 interface-checksum map, consolidated". No G function exists;
the length steps are rol-chain carry effects at those stream positions, not a
length table. The slope/step measurements stand.

```
G is an empirical period-16 table, anti-periodic-8, verified to
length 32
```

## Lottery hopeless for CRT/DOS (log 2026-11-13)

Entry "2026-11-13 T1-neighborhood plus density closeout". Refuted the same
session: CRT fell to a batched lottery collision (113K evals, log 2026-11-13
BATCHED BREAKTHROUGH) and DOS to sampling (430s, log 2026-11-14); collisions
are abundant, so lottery was slow but never hopeless. The 0/200 and 343-hood
densities stand as measured.

```
lottery hopeless for CRT/DOS
```

## S2 equality resonance (log 2026-11-13)

Entry "2026-11-13 S2 a==b RULE". No resonance mechanism exists; the residuals
are carry artifacts of the abstract model, and the W8-series INT observations
behind the rule later died as misrecords (log 2026-11-13 W8-ISLAND DEAD). The
SEP res=0 arithmetic stands (2-proc SEP follows from last-proc invisibility).

```
RULE: (1,1)/(2,2)/(3,3)/(4,4) all INT, (1,2)/(2,1) both SEP (res
EXACTLY 0), swap-invariant checksums (X1==X2 all-4) - CLEAN 6/6,
equality/alignment resonance, non-monotone in sum.
```

## INT-iff symmetric-equal (log 2026-11-13)

Entry "2026-11-13 S2 a==b CONFIRMED 12/12". No such law (same correction as the
S2 equality resonance above).

```
Rule: INT iff P-(a,a) AND Q-(a,a) symmetric-equal.
```

## Refined S2/S1 iff plus arity rules (log 2026-11-13)

Entry "2026-11-13 S1 vs S2 SPLIT". No such laws (same correction as the S2
equality resonance above).

```
SAME-a NECESSARY, not just both-equal. Refined S2: INT iff
P-(a,a)+Q-(a,a) same-a; S1: INT iff (1,1). Rules differ by arity
(2-param STRICT all-1, 4-param LOOSE all-equal).
```

## ONLY-S2-a==b (log 2026-11-13)

Entry "2026-11-13 O2 FLIP + O4/O5 HOLD". No such island (same correction as the
S2 equality resonance above).

```
ONLY-S2-a==b INT (4-total-special or P-arity-2-special).
```

## Two INT islands (log 2026-11-13)

Entry "2026-11-13 Arity sweep CLOSED". Neither island exists (same correction
as the S2 equality resonance above; the T1 +1 residual was a carry artifact of
that shape, not a TYPE effect).

```
ONLY-S2-symm-same-a-all-equal INT among arities 1-4 (2/5/6/8-total
SEP, only-4-total INT). TWO-INT-ISLANDS: S2-a==b (res -0x0201/-1)
and TYPE-T1-first/last (res +1).
```

## T1 suppression and dominance (log 2026-11-13)

Entry "2026-11-13 E1 SUPPRESSION" (the SUPPRESSION title word moved too). No
suppression or dominance mechanism exists (same correction as the S2 equality
resonance above).

```
T1 SUPPRESSES S2 (both -1 and -0x0201 -> 0), but CREATES INT on S1
(0 -> +1). T1 DOMINATES: S1+T1=+1, S2+T1=0.
```

## ONLY-S1+T1 (log 2026-11-13)

Entry "2026-11-13 G3/G4 SEP". No such island (same correction as the S2
equality resonance above).

```
ONLY-S1+T1 INT (+1)
```

## Prefix-extension hypothesis (log 2026-11-13)

Entry "2026-11-13 Offset ladder ALL SEP". Refuted by param-content invariance
(same session: names contribute lengths only): content never matters, so no
content pattern can gate anything. Proven by the closed form, where only name
lengths enter followers.

```
Prefix-extension hypothesis: INT needs Q-names containing P-names
(+internal-equal +asymmetric-vary).
```

## Checksum-hi linear in lengths (log 2026-11-13)

Entry "2026-11-13 PREDICTIVE HIT 6/6". The rol-chain is nonlinear (carries);
the linear fits held only carry-free on their cells. The 6/6 verified
predictions stand as measured.

```
Checksum-hi ~LINEAR in lengths!
```

## q-hi context-free (log 2026-11-13)

Entry "2026-11-13 q-hi=d CONTEXT-FREE". High-byte differentials are
stream-position/carry dependent, not context-free. The 13/13 cell fits stand as
measured.

```
q-hi=d CONTEXT-FREE (typeless B2/B4/B6: 02,04,06; 13/13 total).
```

## Flip law plus count model (log 2026-11-13)

Entry "2026-11-13 FLIP CONFIRMED 3/3". No flip law and no count-slope model
exist; both fit carry coincidences on their cells (the MODEL sentence was
already retracted in-log by (6-count) DEAD).

```
h_typ=-h_T1
```

```
MODEL: first->(6-count), middle->1, last->0 (sum 4; 1-proc 0).
```

## SHIFT c4/c3 (log 2026-11-13)

Entry "2026-11-13 (6-count) DEAD". The positional equality is a carry
coincidence on those cells, not a shift law; follower differentials are
stream-position dependent.

```
SHIFT: c4-pos2/3=c3-pos1/2.
```

## c4-Q SHIFT equality (log 2026-11-13)

Entry "2026-11-13 LAST->0 CONFIRMED param'd". Same correction as the SHIFT
c4/c3 above; the LAST->0 half of the entry stands (last-proc lengths hash
nowhere).

```
c4-Q=(6,28)=c3-P (SHIFT at d2+d4!)
```

## 4-proc SEP-iff plus P+Q rules (log 2026-11-13)

Entry "2026-11-13 checksum grind sequel". No SEP-iff law and no P+Q/S-count
rules exist (same correction as the S2 equality resonance above); the sentence
also reasserts the dead W8-INT (log 2026-11-13 W8-ISLAND DEAD).

```
pins 4-proc SEP iff P+Q counts sum to exactly 3 AND S-count < 3; S2
with P1Q1 (W8) INT off-by-1 like W3, so P+Q (not P+Q+S) rules and
S-count modulates residual size (S0:0x200, S1:0xBFFF, S2:+-1 given
INT).
```

## Separator size-4 and dominance (log 2026-11-13)

Entry "2026-11-13 separator-size sweep 5-8 plus two-separator tests". No size-4
uniqueness and no separator-dominance mechanism exist; the differentials are
stream-position/carry effects of those cells.

```
size-4 stays unique (dP-HIGH 0x40)
```

```
first-separator-dominates
```

```
(second-decl effect)
```

## TYPE parity and exactly-one-TYPE (log 2026-11-13)

Entry "2026-11-13 separator-size sweep 5-8 plus two-separator tests". No parity
or position laws exist; TYPE names are live interface bytes, so any
content/length change alters the stream directly and no INT/SEP pattern can
attach to kind or position.

```
TYPE-name-length parity: even-len (T1) INT+HIGH, odd-len (T/TTT)
SEP+LOW (/256); TYPE-MIDDLE SEP (like OB3), FIRST/LAST INT. VAR/PROC
middles SEP in 3-proc; L1+CONST-middle INT (separator does not rescue
proc-count rule).
```

```
exactly-one-TYPE uniquely INT among kind tests
```

## EXACTLY-2 TYPE length (log 2026-11-13)

Entry "2026-11-13 separator/type-name grind sequel". No such law (same
correction as the TYPE parity entry above).

```
TYPE-name length: EXACTLY-2 INT (T1), lengths 1/3/4/5/6/10 SEP
(mod-4 dead: LEN-6 SEP).
```

## EXACTLY-4 LongInt plus rules-stand (log 2026-11-13)

Entry "2026-11-13 separator/type-name grind sequel". No kind-based differential
law exists; the 0x40-class differentials are position/carry effects of those
cells, not a LongInt-kind rule, and the reaffirmed separator rules are void
with it.

```
size-12/20 confirm EXACTLY-4 for LongInt-0x40 (array-4 gives 00, so
LongInt-kind not size).
```

```
Two-separator and separator-size rules stand as measured.
```

## Solution uniqueness and hopeless lottery (log 2026-11-13)

Entry "2026-11-13 OVERLAY solution-density survey". Solutions are not unique
points: CRT closed through a lottery collision and DOS through sampling (same
correction as the lottery-hopeless entry above); only a universal formula or
deterministic control was ever needed, and the formula now exists. The hood
isolation stands as measured.

```
the solution is isolated, likely unique in 12^3. Lottery math is
therefore hopeless for CRT/DOS (unique points in 12^8/12^29 spaces);
only exploitable structure (universal formula or deterministic shift
control) can close their gaps.
```

## Stale doubling (log 2026-11-14)

Entry "Attribution shift (probe ck_visibility)". No doubling law exists: types
and consts enter only as live interface bytes, never through a stale scope, so
their differentials are position/carry effects of the rol-chain (the +0xA0
reading is one extra carry-free rol of +0x50 on that cell). The LENGTHS ONLY
half of the entry stands.

```
Stale types double (+0xA0 = 2x own +0x50); preceding const doubles
with +0x8001 slope under one trailing proc.
```

## N6 S-box atoms (log 2026-11-14)

Entry "N6 (P,Q) full 8x8 truth table (stat_truth.json)". No S-box or
per-character hash exists in TPC; the hash is a rol16 stream with no tables,
and the bit-field fits below overfit carry patterns of that one grid. The
minimization arithmetic and the death counts stand as computed.

```
bits 10-13 = sum-bits with C=(0,1,7,3), S-box fields 0-3/14-15 (RM
degree 5-6, no compact SOP or XOR form).
```

```
S-box per-char: affine/quadratic/cubic/ROL/2-step/mod-p/
nibble/XLAT-chain all dead; cubic+ needs 93 pts, 53 exist.
```

## Nibble-splice model plus no-compact-form (log 2026-11-14)

Entry "Synth deaths". The nibble-splice model overfits carry patterns of its 53
cells, and the no-compact-form inference is refuted by the rol16 closed form
(log 2026-11-16). The B16 zlib reading stands as a number.

```
nibble-ADD (46/53, misses all +0x10 carry kills -> nibble-splice
model 53/53).
```

```
(no compact form exists)
```
