# Implemented features

Entries that name `tpdecomp/*.py` or `tests/*.py` describe the former Python
decompiler, where the feature first landed (see the tag `last-python`). The `probes/py/*` scripts are in the git history
before `a81f41d00`. Files named under `build/tmp/` were temporary.

## DOS project builds

- Write a single `BUILD.BAT` for EXE and TPU project directories.
  Real-mode builds use TPC, with a project library when stock units
  have been replaced. For `TPDPFX.OBJ` the batch compiles the Pascal
  helper that moves the prefix and adjusts the MZ relocation table.
  Standalone units retain their source timestamp when available.
  `System` uses the same `Systex` alias as the compiler check.

## Protected-mode NE programs

- Detect the Borland PM stub with KERNEL imports as well as NE programs
  importing RTM. Read the segment table, automatic data allocation,
  internal fixups and ordinal imports. Resolve non-additive chains using
  logical segment numbers. The main splitter identifies
  startup and shutdown. Project mode follows near calls and relocated
  procedure addresses, recognizes interrupt frames and case vectors,
  and follows contiguous branches past early near returns. It resolves
  stored callback pointers and uses caller pushes, 32-bit loads and
  nested frame accesses to recover parameter slots before linked-unit
  rendering. The listing reports unassigned ranges and assembly fallbacks.
- Recover program stack and code switches, module names and descriptions.
  Split packed parameterless units at their initialization routines and
  check the proposed unit order by compiling with BPC 7.0 or 7.01 `/CP`.
  The compiler runs in an isolated DOSBox-X or DOSEMU2 directory.
- Recover a local System library from matching stock blocks. Infer the
  packed unit order from startup, code attributes and cross-unit fixups.
  Keep near calls within a unit and split the recovered Pascal at compatible
  routine boundaries. Emit unmatched encodings and pools as inline assembly.
  Place BPC's compiled ranges, entry points and symbolic fixups within each
  freshly built unit before linking.
  Recreate typed constants, uninitialized data and ordinal imports.
  BPC links the NE image. A Pascal utility can restore customized DOS
  runtime filenames. Compare the complete result before publishing the
  build. Report lifting and compiled block matches separately in
  `LIFT.TSV` and `BPCMAP.TSV`.

## EXE pre-entry data listing

- The pre-entry byte listing recognizes likely Pascal short-string tables and
  emits them as compiled `db` directives in TP 7.0, with a length byte and
  quoted printable-ASCII spans. TP 5.x uses equivalent `inline` byte lists.
  Apostrophes are escaped; high bytes (>=0x80) and control bytes (1-31) are
  emitted as separate numeric `XXh` items in the same `db` line. Candidates
  overlapping relocation fixups are discarded. Each recognized string record is
  classified into one of three kinds, stated in its comment. A code-referenced
  Pascal short string has an instruction naming its address directly: an
  immediate operand (`mov di, 0x28`, the idiomatic TP address load) or a
  register-free memory operand (`mov ax, [0x28]`); a displacement after a
  register (`[bx + 0x30]`) names no absolute address and does not count. A
  possible Pascal short string is one byte long, holds a control (1-31) or 127
  byte, or is under 80% printable ASCII - all unlikely to be strings but not
  impossible. Everything else keeps the plain Pascal short string name.
  Remaining gap regions are heuristically annotated as relocation fixups, code,
  or unclassified - gaps the record detector rejected are never labeled as
  string tables, and region comments carry only the kind (the output header
  already states the bytes are pre-entry data). The code kind locates procedure
  spans (prologue to matching epilogue with a fully decodable sweep between
  them; heads are `push bp; mov bp,sp` or the {$G+} {$S-} `enter N,0`, tails
  `[mov sp,bp] pop bp` or {$G+} `leave`) over the whole pre-entry area and marks
  gaps majority-covered by a span as code, so fragments interrupted by string
  records are still covered by their enclosing procedure. This is a readability
  heuristic, not an assertion that every candidate is a string. Directives are
  wrapped to stay within a 120-character source line.
- The EXE span renderer marks matched saves and restores with the same
  `no known lifting exists` note as NOPs. Pascal statements between the
  saves and restores stay lifted. Enclosed assembly is marked as likely
  machine code unless stronger evidence applies. The renderer identifies
  direct DOS interrupts and explains the register loads for disabling
  extended break checking. `LOOP` carries the explicit note. A counted
  port read and a write to the next port between two such delays receive
  contextual notes. Reports count provable, likely and unknown
  instructions separately. Mixed files with zero unknown instructions
  have a yellow Pascal percentage in the ledger.
- The ledger separates the `Total` row from the file list. Its percentage
  uses the combined Pascal and assembly line counts. A mismatch in a file
  stays red even if another file offsets the difference in the total.
- The protected-mode word scanner follows scaled indices, saved far pointers,
  byte and word fields, comparisons, and sums widened through DX:AX. It uses
  the file helper's argument order to distinguish a file, an untyped buffer
  and a `LongInt` position. A direct assembler result can feed a Pascal
  expression when the routine and its callers establish its type.
- Code-classified gaps are emitted as disassembled BASM instructions, not as hex
  dumps. Near branch targets that land on a decoded instruction start inside any
  code gap become shared `@Lxxxx:` labels across gaps. Instructions that cannot
  be assembled as written keep their exact bytes as `db` data with a comment
  saying why: undecodable bytes, segment-reloc operands, and far transfers. The
  instruction forms themselves are checked against TPC 7.0 (accepted/rejected
  forms are listed in `docs/analysis-log.md`); numeric branch targets, which
  TP's assembler never accepts, become shared `@Lxxxx` labels where they land on
  decoded instruction starts; targets inside emitted records split the record or
  gap at the offset, and cross-block jumps render against procedure-scoped
  Pascal labels.

## EXE pre-entry code compiles under TPC 7.0

- The whole pre-entry code-segment listing compiles under TPC 7.0 (BOMBKI links
  byte-perfect; OTCHLAN matches after reloc masking). TPC's Error 124 (statement
  part too large) bounds statement parts under a calibrated cost model (per-kind
  line bases plus statement, block, label-definition and if-header extras; see
  docs/analysis-log.md for the probe history), so the listing is cut into
  statement parts under the cap - each part becomes a `procedure` called from
  the main block in byte order - cutting before the line that would cross the
  cap. A cut never separates a label from one of its references (Error 82); a
  crossing instruction is re-emitted as `db` data instead.
- Standalone Rust uses a 32700 cost budget for a combined statement part and
  36800 for a separately generated main body. Located procedures split apart
  from the body, so only a cut required by the actual layout can undo a far
  `goto` conversion. `main_text::asm_group_metrics` measures the listing
  without inferred variables, matching the input to `_asm_groups(data)`.
- Capstone forms TPC 7.0 rejects are rewritten where a same-bytes spelling
  exists (`lds si, [bp + 4]` with `dword ptr`, bare string mnemonics, `int 3`,
  `cwd`/`cbw` for the bare 99/98 bytes); forms with no accepted spelling
  (fs:/gs: overrides, `salc`, 80186+/80286+/x87 forms under the default
  directives, far transfers, undecodable bytes, and instructions whose label
  reference would cross a statement-part cut) are kept as exact `db` data with a
  comment stating the reason.

## EXE startup glue

- TP 7.0 startup matching peels the System init call, then one far call per
  uses-unit with an initialization section (any run length, in uses order;
  init-less units such as Dos get none), the `push bp; mov bp,sp` frame, and the
  optional `xor ax,ax; call StackCheck` pair; the epilogue is `[mov sp,bp] pop
  bp` or its {$G+} `leave` spelling before `xor ax,ax; call Halt`
  (probes/py/gplusframe_probe.py, both toolchains). Calls after the frame are
  program statements (BOMBKI's leading `Randomize;` trio), never glue. The
  recovered directive facts - `leave` tail means {$G+}, missing check pair means
  {$S-} - are emitted so TPC regenerates the same glue.

## Synthetic global var section

- TP 7.0 `asm`-dialect listings emit a synthetic global `var` section before the
  wrapper procedures, derived from the image alone, so TPC places the program's
  data at the original data-segment offsets (a prerequisite for interleaving
  procedure-level constants with the globals). TP 7.0 starts the program's own
  data at ds:0052h once the program performs file I/O and at ds:0050h otherwise;
  the base is detected from the code (three consecutive far calls, or a far call
  whose result is stored straight into a variable, mark native file I/O). The
  data segment is the last segment in the image, immediately before the stack
  segment, so its size is (SS - largest relocated segment value) * 16, which
  also bounds the references. From the verified code stream (pre-entry procedure
  spans plus the main block): bare ds-relative memory operands are the
  referenced offsets (wide registers, `word ptr` and pushes of bare operands
  mark word references; narrow registers and `byte ptr` mark byte references);
  `mov di,<imm>` / `push ds` / `push di` triples mark far pointer pushes whose
  addresses are the 256-byte String/Text variables (a compare jump right after
  the consuming call, or a second pointer pushed inside the same statement,
  means a string; a lone first pointer of a file operation means a Text file);
  word references moving together in adjacent pairs (paired loads into two
  different registers, two bytes apart; push-only proves nothing) are 32-bit
  longint halves; word references default to Integer variables. Only airtight
  unsigned use forces Word: a `cmp word ptr [X], imm` feeding ja/jae/jb/jbe, a
  load feeding `xor dx,dx`, or an unsigned `mul`/`div` memory operand (a signed
  use - jl/jle/jg/jge, `cwd`, or `imul`/`idiv` - keeps Integer and outranks the
  unsigned note when both appear). This uses the main stream plus the decoded
  unit spans; equality-only and store-only cells stay Integer. Dense byte
  references form byte runs: runs up to 32 bytes split into per-cell ShortInt
  scalars (ShortInt by default; Byte only where unsigned compares and cbw
  widenings outweigh the signed evidence), and unreferenced holes inside a
  scalar run stay fillers; longer runs stay byte arrays bridging single
  unreferenced bytes. Gaps between variables become fillers. A gap prefers the
  most common inferred scalar type of the same size, with a conventional TP 7.0
  scalar as fallback for common sizes; a one-byte gap is ShortInt by default
  (`unused_byte_type` value `shortint` selects ShortInt, `byte` selects Byte);
  unknown sizes and odd-offset multi-byte gaps remain byte arrays because TPC
  word-aligns ordinary globals. This is a storage-only heuristic, not a
  recovered declaration. A one-byte filler at an odd offset directly before an
  even-aligned declaration is the compiler's own alignment pad: its comment
  gains `possibly padding`, and when every emitted PAS file is asm-free with
  `drop_padding = yes` (the default) the declaration is removed and TPC
  regenerates the same pad. Probe `pad_probe.py` shows 7.0/7.01 packing byte
  scalars and one-byte arrays, aligning words, LongInt, strings and multi-byte
  arrays, and compiling the with/without-filler pair byte-identically. The
  packed unit-global record needs no per-field alignment. The layout withdraws
  conflicting 256-byte and chained-longint claims instead of failing (references
  strictly inside a string-evidenced claim neither withdraw nor bound it, since
  element spellings are byte-neutral); the bundle main declares its below-cut
  extract while the surviving cells host in their owner units (`--only-main`
  emits the bundle's main file, so there is one flavor). A probe program
  declaring the model places every referenced offset at its original ds address
  under TPC 7.0, and the listing with and without the section rebuilds
  byte-identical executables (zero-initialized data is omitted from the MZ
  image).

- TPC 7.0 lays the user data out in a fixed order, probe-verified 2026-10-17
  against TPC 7.01 with the two-unit probe in `build/tmp/q1probe` (run twice
  with the uses list swapped): the System data blob first (OvrCodeList through
  FileMode, ds:0000h..004Eh), then the program's own globals from
  ds:0050h/0052h, then the used units' data in reverse uses order - the last
  unit named in the uses clause contributes first. Under `uses QPROBV, QPROBU`
  the map listed QPROBU's words at ds:0052h/0054h and QPROBV's at 0056h/0058h;
  swapping to `uses QPROBU, QPROBV` flipped the two blocks while the program's
  own `M` stayed at ds:0050h, so the order is driven by the uses clause, not by
  link order. The implicit Input/Output file cells (100h bytes each) and
  System's interrupt-save words follow all user data (Input at ds:005Ah in the
  probe). The inverse order (units' data before the program's own globals) is
  wrong; no repo document had previously stated either order. Consequence for
  the bundle: every per-owner var home must follow the order above, so the carve
  in the next bullet splits the unit-side record into ascending-paragraph blocks
  (mains the model rejects stay on the host lump with no main var section;
  OTCHLAN's main declares its filler prefix there). The direct two-unit probe
  shows the sibling order; the transitive case in `probes/py/linkorder_probe.py`
  confirms that unit-internal uses do not change it.

- Linked library data stays out of the application record (2026-10-23). A
  renamed unit keeps its verbatim bytes and links from the provided patched TPU,
  so its data block is supplied by that link exactly like a built-in library's:
  its references count as library references, never application ones. The
  application record can also end *inside* a single filler when a library's own
  block follows: the trailing filler splits at the first library reference, the
  application-owned prefix stays declared (TPC places the record's fields
  contiguously from the base, so the prefix must keep its size) and the
  foreign-owned suffix keeps the cursor in the model but emits no declaration.
  Dropping the filler whole would end the record short and pull every linked
  block behind it down; keeping it whole pushes them up by the library's block
  size. OTCHLAN: the game's Crt (paragraph 1B4Ch) owns 58EEh..5902h inside
  0D57's trailing 2Ch filler, so the record ends at 58EEh, the linked Crt's 14h
  block lands 58EEh..5902h, the System interface starts at 5902h (Input at +0,
  Output at +100h) and the data segment measures 5B50h, the original's size.

- The var carve lands those per-owner homes (2026-10-17; per-owner rule
  2026-10-19). `_var_carve_partition` in `tpdecomp/project.py` decides every
  cell's home before any emission: cells only the main references own the data
  prefix and stay main globals (bare names, declared in the main var section),
  and the remaining items are split into one contiguous block per candidate unit
  in data-segment order (ascending paragraph, the reverse of the main's uses
  list). A dynamic program picks the block boundaries that minimize each
  reference's cost: 0 when the declaring unit is the consumer, 1 through an
  existing uses edge, 2 through a new forward edge; ties prefer declaring fewer
  referenced cells in a unit that does not consume them. A new edge is allowed
  only from an earlier consumer to a later owner and only when it closes no
  cycle, so the original paragraph order stays fixed (probes LINKORDER for
  reverse uses, ORD for the user-first override; its transitive case shows
  unit-internal uses do not change the data order). Each owner's interface
  declares its block as plain var cells (`fields_range` filters
  `reconstruct_linked_unit`'s var and type emission to that window); guests gain
  the forward uses edges their references need (the owner is excluded from its
  own self-edge, the Error-4 fix), and name maps resolve each cell bare when its
  owner is the unit itself or one of its uses. The main block keeps a tail
  filler when the model window ends short of the carve cut. Vetoes leave the
  bundle on the historical single-host shape unchanged (a unit-referenced cell
  below the cut, a straddling cell, a host inside a referencing unit's
  dependency set, or undecodable references); an undecoded block owner reruns
  the reconstruction without the carve (`_no_carve=True`). BOMBKI cuts at
  ds:017Eh: the main owns ds:0050h..017Dh (Integers G0052h..G0062h, filler
  F0064, words 0066h..006Ah and Integers through 007Ch with filler F0072, one
  256-byte Text at 007Eh); TPD129D owns ds:017Eh..0663h (the consuming prefix,
  including the scalar byte cells), and TPD1BC4 owns ds:0664h..08A1h because its
  lowest reference at 0664h forces the suffix into its own block (129Dh gains
  the forward edge to 1BC4h, so the reverse edge would close a cycle). TPD0F5D
  owns no block and reads both through its uses. Every supplied unit keeps its
  original paragraph (0F5Dh/129Dh/1BC4h/1C71h), every reference is undecorated,
  and the rebuilt EXE matches the original file byte for byte (raw cmp: 0 of
  141264 bytes differ, 2026-10-19). Unit-render byte invisibility holds: which
  unit declares a cell does not move bytes as long as the tiling (offsets,
  extents, block order) is preserved.

## Native statements in pre-entry procedures (TP 7.0)

A pre-entry piece can become a plain Pascal procedure when every record in its
preceding literal run is regenerated by recognized `WriteLn(Text, literal)`,
string-assignment, mixed-arity Write, and string-compare statements, in the same
first-use order TPC hoists them across kinds; each variable must be a known
`Text`, string, or Integer, and the original frame and epilogue must match TPC's
plain procedure bytes under `{$S-}`. The original frame/epilogue are then
omitted, the compiler regenerates them, and the duplicate `db` records are
removed. Word constant stores to known word/Integer globals convert alongside,
exactly as in the main block. 1-arg `WriteLn(Text, literal)` also converts in
non-plain (mixed-chunk) pieces under per-site guards (known Text file and
record, in-span shape, 127-column render, literals disjoint from every other
family so no other site names a dropped record): each hoists only its own
literal like an Assign name, and mixed-chunk StackCheck prologues drop with
their TPC-regenerated frames. BOMBKI pieces meeting these conditions convert,
including span16 with 68 `if` conditions over `begin`/`end` bodies (uniform
wrapping is byte-transparent). Piece entries map before plain frames drop, or
body calls to span entries miss. Piece 0Bh makes file I/O visible to TPC, so the
synthetic data section needs no 2-byte base pad, and its declarations precede
procedures that refer to them.

Body `W := Random(N)` statements (20 BOMBKI sites, plus two `+ 1` forms) convert
the same way against known word/Integer globals: the limit helper is
fingerprinted, not offset-pinned, and the bundle gate counts each moved helper
fixup. General `+ C` adds (`add ax, imm16`, including the two-`inc` `+ 2`)
convert too (probe RNDADD); pre-entry sites convert through the mixed-piece path
(nine sites). Byte cells convert as scalars (probe ARRSTORE): the constant index
folds into the store address, so the bytes match a scalar store and only the
rendering changes (11 sites in 129D). Scaled results stay bytes.

`ReadLn(Text, s)` converts in the main block (30 sites) and in plain pre-entry
procedures (15 sites): file and string setups plus the 0FFh maxlen, the
fingerprinted string arm and terminator, and the IOResult check, each rebuilding
with TPC's helper targets (discovered per link for the Read pair). A few
db-poisoned Read shapes stay bytes (non-canonical index transfer, shortened
immediate, uncarved host).

Numeric `Read/ReadLn(f, x)` converts in the main block (3 sites) and in 129D (2
sites), all terminator-form word reads: file setup, the fingerprinted integer
arm, the word store, the terminator, and the IOResult check. TPC 7.01 lowers
integer reads through its own per-link arm in the same 23-byte shape, so the
gate substitutes the arm by fingerprint name; the arm's System-data pointer
moves per link and stays masked. Byte cells convert as scalars (probe ARRSTORE;
9 pre-entry sites, 8 `Read` plus 1 `ReadLn`), and the one LongInt destination
converts as `Read(f, L)` (probe RDLONG: same skeleton with the `mov [L], ax` +
`mov [L+2], dx` store pair, 27 bytes; the gate patches the trailing pair
length-relative). The 072Dh blob ref drops to zero.

Word and LongInt assignment operators convert in the main block (23 zero, 39
const-arithmetic, 5 var-arithmetic, 10 long-form sites) and in 0F5D/129D (28
zero, 196 const, 19 var, 22 long): `W := 0`, `W := A +/- C` (inc/dec spell
`+/-1`/`+/-2`, never `Inc`), `W := A +/- B`, `L := 0`, `L := L +/- C`, and `L :=
L + V` with `xor dx,dx` for Word and `cwd` for Integer addends (probes
ARTOP/ARTOP2). Constants never widen, but a mixed word/integer variable pair
widens to 32-bit (probes ARTOP3/ARTOP4) - so var-var pairs convert only
same-kind. LongInt destinations needed their names in `_var_name_map`. Runtime
proof: ARTRUN checks every operator's value end to end.

Then-only numeric `if` conditions convert in the main block (90 const-operand, 9
var-var): `cmp` plus skip jump with the body running to the join, rendered `if A
rel B then` with `begin`/`end` (probes COND1/COND2 map every row: equality is
kind-free, relationals skip unsigned for Word and signed for Integer, far thens
lower as je-over-jmp). Pre-entry chunks convert the same way through the shared
num_cond shape (79 const plus 19 var-var emit; straight-line bodies only,
verified at emission - jump bodies stay raw, and plain pieces keep their future
family). Bodies mix assembly and Pascal sequentially, so nesting needs no
special case; pairs remaining mixed-kind after Integer propagation stay bytes,
as do headers reaching past their outer. The join rides the `if` line as a ref
so the splitter never cuts its block, and body splits charge each break line its
`asm` block boundary (`_BLOCK_EXTRA`, previously ignored there): converted `if`
structure fragments open blocks without adding bytes, and cap-riding parts then
fail TPC's close-time check. Runtime proof: CONDRUN checks every relation plus a
far then.

Body string compares convert as `if S = 'lit' then` (158 sites, all G0564
against code-segment records): the setup and jump carry no fixups, so each moves
exactly one (the equality call, System to System). Literals stay as db records
while TPC hoists its own copies; je-over-jmp far lowers test equality into the
body (probe COND3), as do or-chain disjuncts and relational exits. Runtime
proof: STRIF checks equality, inequality, nesting, and a far then.

Body goto dispatch converts as `if S = 'lit' then goto LF5C2;` (the
`WYJSCIE`-to-F5C2 jne-over-jmp sites; probe GOTOP): the jne jumps exactly over a
3-byte non-relocated E9 jmp to the body end. The body-end tail carries both
labels - asm-local `@LF5C2` for the main loop's short `je`, Pascal `LF5C2:` for
the gotos - so every goto edge stays inside the last statement part. Only an
Error-124-fitting suffix converts (the boundary simulates the splitter's
range-chain pullback); pre-boundary sites revert to instructions with
db-fallbacked jmps. Runtime proof: GOTOP checks the statement plus the
dual-label tail.

The single body string assignment converts as `G0564 := 'ZDOLNOSCI';` (0xECA7,
probe WLBODY): the 19-byte bounded-copy shape with the same commitment rules and
the same single-fixup ledger treatment as the pre-entry assign. Body
WriteLn/Write shapes convert through the body write path (see Body Write/WriteLn
statements below). The two body `or` chains convert (F57F x2 single-line, F11A
x8 folded): plain `or` of `=` disjuncts lowers to `je`-to-body per disjunct plus
a `jne`-to-join terminal with fallthrough (probe ORCHAIN); each disjunct moves
one str_eq fixup.

Far boolean repeat-until converts in units (`repeat tune until KeyPressed` in
1BC4, probe REPEATFAR): a body past the short-jump range closes with `jne`-over
plus near `jmp`-back, which the short repeat, while-break, and bare-goto
lowerings all miss. The unit emitter gains `repeats` shapes with the main-block
loop body rules; the whole-segment gate verifies byte-exact. Numeric
repeat-until converts in units the same way (14 in 0F5D plus 4 in 129D: `repeat
body until G01D6 <>/= N` plus the three single-test signed far exits `until
G01F0/G020A > 32` and `until G0244 < 84`, probes REP1 and RPFARSI6): same exit
shape, taken-meaning over every common idiom, and signedness as the main block
via the shared repeat_exit_text helper (repeat_cond_text keeps the mem-imm
spelling), with unit-side top/body rules in a shared `loop_ok` closure, which
admits procedure-exit jumps. ReadKey is unobserved in every segment: nothing to
convert.

Repeat loops convert in the main block (29 numeric exits plus the KeyPressed
boolean): `repeat body until cond` with the exit test past the back-jump (probes
REP1/GOUT2). Near bodies test inline with a backward jump; far bodies skip
forward past the back-jump, which stays short. Exit relations keep the jump's
taken-meaning over every common idiom (`jne` exits on not-equal; relational,
reg-mem and byte far exits convert through the same taken table with no
main-block game sites, probes RPFAR6/RPFARSI6/RPFARRM/RPFARBYT/RPFARNOT); loops
reaching past their outer stay BASM. Program-exit gotos stay legal inside per
GOUT2. Runtime proof: REPRUN checks every numeric exit shape (the KeyPressed
exit has no headless proof: stdin cannot signal the BIOS keyboard).

File statements naming 06A2h/07A2h (the standard Input/Output pair, opened by
Crt init at startup) emit without a file argument, so TPC binds its own
always-open files; disk file 007Eh stays explicit. The substitution is one word
per site, discovered per link, and the rebuilt title renders at runtime instead
of aborting with 105.

General `Write`/`WriteLn` statements parse compositionally (file setup, any
number of string/long/char groups, closer or terminator plus check), covering
arities from one bare long to twelve mixed arguments; the old per-arity shapes
are exact subsets. Unit literal runs are proven first-used in order with no
cross-span sharing.

Calls match by shape, never by name: a bare far call takes no arguments,
otherwise one word (`mov ax, N` / direct `push [w]`) or one byte (`mov al, c` /
`mov al, [b]`) is pushed immediately before - the bytes are the arity, so stock
and custom entries (Crt or any unit) convert through one path (`Delay(5000);`,
`TextBackground(G019E);`, `ClrScr;`, twenty-one bare inter-unit `PXXXX;` calls
in 0F5D). The name resolves from the call address; extracted library signatures
(`tpdecomp/extract_signatures_from_tpus.py`, deterministic records from the
supplied TPU/TPL units) corroborate declaration counts and callee cleanup, with
no routine catalogue anywhere. The main block renders unit-entry far calls as
Pascal statements too; boolean-valued calls resolve by signature
(`boolean_call`) for loop exits and conditions. The callee segment is preserved
whole so no substitution applies. Stub interfaces spell extracted signatures
with positional names, since libraries never store parameter names and bare
entries make TPC reject arguments. Extracted records persist to
build/signatures-rust.json (`build/signatures.json` in Python) with a
provider-hash manifest and reuse while every hash matches (`--force-extract-signatures` re-extracts). A renamed patched unit
(Crt1) keeps its stock interface: signatures resolve under the TPU-declared base
name, so its stock-named entries declare parameters (`TextColor(A: Byte)`) and
their call sites convert; pre-entry pieces convert the same shapes through the
shared span/jump qualifier wherever statements are allowed (OTCHLAN pre-entry
holds 44 `TextColor(c);` sites, 12 `Delay(n);`, bare
`ClrScr;`/`KeyPressed;`/`ReadKey;` - emission follows the plain-span rule like
all families, so spans convert as their blockers clear; frameless leaves like
TextColor read `ss:[bx + 4]` and pop `retf 2`, so frame recovery never sees them
and only this path names them).

Jumps out of a BASM run onto native statement lines assemble against declared
Pascal labels (`jmp L03C8`); shortenable jumps stay data and mid-run targets
keep the old form.

Every successful run reports per emitted PAS unit how many lines are decompiled
Pascal versus raw asm (`code_ratio`); the goal is zero asm lines with
byte-accuracy held.

The 0F5Dh game unit source-emits all 12 spans as far procedures in segment
order, each hoisting its literal run through native statements (141 general
writes, 93 string-ifs, 15 ReadLns, 4 Randoms, 21 bare inter-unit calls, word
stores/copies); it names the title unit's plain vars qualified and passes the
whole-segment byte gate with only file/helper substitutions, reaching zero asm
lines: the last two gaps are an explicit source goto over a labeled single
statement (probe IE3 in probes/py/ifelse_probe.py - a bare transfer with no
pairing conditional jump renders as a goto, while paired transfers stay
assembler) and a far-body `and` chain (probes AFAR/AFAR125 in
probes/py/andfar_probe.py - taken-to-NEXT rungs with E9 transfers fold the quest
guard-goto triples into one header). Guard-gotos with E9 transfers and
straight-line fall-through blocks past short range reread as far-then blocks
(probes TF15/STRFAR/INTFAR in probes/py/thenfar_probe.py); room-guard flips
unblock their repeat loops, so all fifteen 0F5D room loops emit `repeat...until`
with no labels or gotos. The loop_ok epilogue-jump exemption takes loops whose
bodies exit via `then Exit`: their transfers regenerate identically, so the veto
was pure conservatism. The flip validator additionally voids on or-chains
crossing the join (an or body headed at the join strands the emitter - observed
in 129D) and admits forward escapes to real instructions. A flip body ending in
a tail jump over a straight-line single commits if/else instead (the `elses`
shape, probes NEST1-NEST4 in probes/py/nestfar_probe.py): 0F5D's loot guard
absorbs its tail and single as the else, freeing the room loop into a repeat, so
0F5D carries zero gotos and zero labels. The same shape covers skip-direct near
elses (game site 1399). Numeric `or` takes distance-driven far forms (probes
OR24/ORMIX2: far rungs thread skip plus transfer, far joins thread the terminal
taken-to-body plus transfer - game chains 1750/1938), and repeat exits take
transfer terminals the same way (probes RAND/RANDFAR: until-and appends a
taken-to-exit terminal, until-or is bare taken exits plus the same terminal).

Jumps crossing `asm...end` boundaries render against procedure-scoped Pascal
labels (`jne L6AE6`) instead of db data, wherever a label can be placed (same
procedure, non-call, not shortened by TPC); calls, cross-procedure targets, and
mid-run targets stay db.

Stock Crt links as the real thing: decoded and main code say `uses Crt`, and Crt
calls resolve to per-link discovered offsets pinned by stock name in the gate.
The extracted pair survives underscore-renamed (`_TPD1C0F`) as documentation
only, marked stdlib-equivalent in headers and logs, never linked. The Randomize
core is fingerprinted (`randomize`, probe RANDRKEY) and its bare entry call
converts to `Randomize;`, while bare Crt calls convert by address-recovered name
(`ReadKey;` at main start). Pre-frame startup calls are unit inits (see EXE
startup glue); calls after the frame, this trio included, are body statements
for the converters.

The 129Dh game unit source-emits all 33 spans as far procedures in segment order
(30 observed entries public, 3 private spans keep `far` on their implementation
definition), each hoisting its literal run: near calls rebuild as manual far
calls, string dispatch chains as `or` conditions, and six filler gaps refine to
word/integer fields. Far-body `and` chains fold same-join guard-goto pairs (5
sites; taken-to-NEXT rungs render taken-meaning like `or` rungs). It passes the
whole-segment byte gate with only file/helper substitutions.

Converted call sites bind TPC's linked helpers; once converted demand reproduces
the original System subset, those offsets equal the original's and the gate
verifies byte-exact (BOMBKI links with zero substitutions). Other pieces remain
assembler procedures unless their whole literal run can be regenerated under the
same evidence rules.

## Multi-file project bundle (TP 7.0)

`tpdecomp --project-dir DIR` writes a compilable multi-file TP 7.0 project: the
main program as the single-file Pascal reconstruction, plus one unit per
relocation-delimited segment beyond the main code segment. Opaque units store
their raw segment bytes in BINOBJ-compatible OMF objects (tpdecomp/omf.py),
linked through `{$L}` and external procedure declarations; cross-references use
OMF FIXUPP records naming the other units' symbols. Game units with fully
converted spans source-emit instead (BOMBKI 0F5D/129D/1BC4 link with zero diffs;
OTCHLAN units match after reloc masking). Each unit's `uses` clause lists the
units it references, and files are emitted in dependency order. In the main
program, a far call to a discovered source entry uses its Pascal unit procedure
name (for example, `P022B;`); other calls to observed far-call offsets use an
OMF entry public, and unobserved offsets retain the segment base form (`call
TPDRxxxx + XXh`). TPC's linker emits the original relocation instead of the call
becoming db data. The segment layout itself comes from the MZ relocation table:
the relocated segment values delimit the load-image ranges
(mz.relocation_segment_ranges), and a segment is bundled when a relocation
targets it, either from a far call (opcode 9Ah three bytes before the site) or
from any relocated word beyond the main segment. Verified for BOMBKI: the whole
project compiles under TPC 7.0 in DOSBox-X; all six segment ranges across five
unit modules (57120 image bytes) keep link order as the main segment grows with
its statement parts. Opaque unit bytes reproduce exactly, while the
source-emitted 1BC4h segment differs only by the verified WriteLn helper/
System-target substitutions. The rebuilt main segment carries one relocation per
resolved far call (3275 = 3275). Padding tails merge into the preceding object
(their TPDR name kept as an extra OMF public, so existing fixups link unchanged)
and no unit is emitted for them; standard-library segments are annotated as
never decoded. TPC links units in reverse uses order, so the main uses clause
lists units in descending paragraph order and the linked units land at the
original paragraphs. `--only-main` emits the bundle's main file, so it names the
same far calls. The System unit (the system kind's only member observed;
pristine stock Crt provably stays unit) demotes to underscore doc-only once no
other emitted source references its public names (`_demote_unreferenced_system`:
PAS+OBJ bytes kept for debugging reference but never linked, uses entries
stripped) since the linker provides the standard library implicitly; any nonzero
demand keeps it byte-identical. Demand counts linked-OBJ OMF externals: a
demoted OBJ never links, a source-emitted unit's original relocation words are
documentation (its converted statements resolve against the implicit unit), and
the system segment's own relocations are internal far calls, so none of them pin
the stub.

## System build detection (EXE)

`tpdecomp.detect.detect_build` names the TP build that linked an input's System
unit, or None when unknown. Version strings cannot separate builds (7.0 and 7.01
embed identical RTL text). Helper offsets cannot either: the linker lays out
only the referenced System blocks, so the same routine sits at different offsets
in different links - BOMBKI calls StackCheck at System+02CD, OTCHLAN at
System+0530, byte-identical routine at the stock in-TPL position in both cases,
and our own 7.01 links land at 02CD for small programs and 0530 once the heap
manager is referenced (see analysis-log 2026-10-11). `stackcheck_offset`
(prologue shape) still locates the helper, but the KNOWN_SYSTEM_BUILDS offset
table cannot name a build this way: BOMBKI reads "7.0/7.01" only because its
reduced link happens to put StackCheck at 02CD, and OTCHLAN's None is that
table's artifact, not evidence of a foreign toolchain - the table needs a
byte-compare redesign. BPL70N16 (03C0) was read with the same offset method, so
the same caveat applies. No StackCheck evidence ($S- programs) still reads
unknown. What does separate the builds is shift-helper form, verified against
the TPL bytes: 16-bit SHRD/SHLD bodies exist only in tp70's TPL, 66-prefixed
only in tp701's, and BOMBKI links the 66 form. Pinned helper offsets per
toolchain (tests/probes.py) are same-source recordings (7.0 shl-value 07C1 /
shr-value 07A8, shl-assign 0595 / shr-assign 057C; 7.01 shl-value 07CB /
shr-value 07A8, shl-assign 059F / shr-assign 057C; range 029F (di: 0 Byte, 7
Word, 8 ShortInt), overflow 02C7 on jno fallthrough, StackCheck 02CD in those
links) - differential fingerprints for one fixed source, never canonical System
positions. `Word(Hi())` reads neighbour-inclusive on 7.0, zero-extended on 7.01;
BASM decimal `DD` keeps the full dword on 7.01, low word only on 7.0. The
sibling PascalTools checkout carries an 18-test DOSBox execution suite over the
same bug lists (5 discriminating tests); both suites rerun byte-identically here
against the same toolchain bits. Strict-diffed SHLMAT images show zero user-code
differences between the toolchains - every delta sits in helper bodies/sizes and
RTL data. Patch level within the stock layout comes from the shift-helper form
(SHLD/SHRD is 7.0, 66 C1 without is 7.01), also automatic via shift_helper_form.

## RET-aligned pre-entry chunk procedures (TP 7.0)

When the code does not fit one statement part - or the pre-entry holds located
procedure spans at all, whose bytes only piece procedures place at their
original offsets - the pre-entry is partitioned at RET bytes into `assembler;`
procedures (tpdecomp/reconstruct.py: _chunk_bounds, _split_chunks,
_convert_cross_chunk). TPC appends a RET byte to every `assembler;` procedure,
so a range ending on an original RET byte costs nothing; ranges aim at 12000
bytes under 16000, cuts never straddle an instruction, and each piece is
metric-checked with recursive RET-aligned subdivision. Lines carry their
pre-entry byte span so notes and labels flush with their content, and label
references crossing pieces become db data (a TPC asm statement cannot reference
another's labels). A single `end;` completes each procedure. Near jumps TPC
would shorten stay exact bytes as db data.

## Procedure frame recovery (TP 7.0)

`frame_of(insns)` (tpdecomp/reconstruct.py) recovers one procedure's frame from
its prologue, epilogue and bp-relative operands: parameters and locals as (bp
offset, access width) pairs in declaration order, the compiler's own frame size
from the StackCheck immediate after `mov bp, sp` (`mov ax, N`, or `xor ax, ax`
for an empty frame; an `enter N,0` head - the {$G+} {$S-} sized frame - carries
the size as its own immediate instead), and the callee-popped total from `ret
N`. The caller pushes parameters in declaration order, so the last declared one
sits closest to bp at +4; locals run downward from bp, word slots at even
offsets, and the frame rounds up to even. Value parameters occupy 2-byte slots
(a Byte reads as access width 1); string and `var` parameters are far pointers
(4 bytes, loaded with lds/les). An operand reached only through `lea` reports
its address width, so the StackCheck immediate stays authoritative for the frame
size. BOMBKI's 19 spans all recover empty frames (0 params, 0 locals, `xor ax,
ax`); OTCHLAN recovers 36 of 39. Verified against TPC 7.0 on a twelve-procedure
matrix of declared signatures (FRAME_SRC in tests/probes.py) and anchored on
both sample EXEs.

Caller evidence includes verified pre-entry streams, not only the main block.
Their far calls contribute push totals and, for shape-only parsing, scaled
record/table element pushes (`base + stride*index` word and far-pointer forms).
An unaccessed 4-byte hole that every agreeing call site covers with one far push
becomes `Pointer`; a hole covered by two word pushes would become two `Word`
slots instead. Probe R4 in `probes/py/recordfold_probe.py` compiles the two
shape-only caller arms (scaled record Word and far record). A span whose
parameter list only becomes exact this way can then decode its body; the host
uses cycle may still keep the unit OBJ-backed (see the parked-full banner
below).

## Compiler intrinsics

Statements the reconverter special-cases as compiler intrinsics - the one
exception to shape-only call matching (every other call matches by shape, never
by name) - include:

- `Write`/`WriteLn` (`writeln_call`, `write_mixed_call`)
- `Read`/`ReadLn` (`readln_call`, `read_int_call`)
- string operations: constant assignment and comparison (`str_const_assign`,
  `str_eq_cmp`)
- `Random` (`random_call`)
- file procedures: `Assign`, `Reset`, `Rewrite`, `Close` (`assign_call`,
  `reset_rewrite_call`, `close_call`)

TPC compiles each inline as argument setup plus System helper calls, so the
shape itself identifies the statement; the `helpers.py` fingerprints name the
internal cores (System publishes no signature records). The recognizers live in
`tpdecomp/disasm.py` (module docstring holds the current list), and each carries
a "Compiler intrinsic" marker in its docstring. The LongInt multiply/divide
cores are operator support, not intrinsic statements.

## System routine names (TP 7.0, opt-in)

`reconstruct(..., far_names=...)` (config `[output] system_names`) names System
segment offsets in comments from the bundled TP 7.0 symbols
(`tpu.SystemSymbols`, loaded by `load_system_symbols()` with source file and
SHA-256 provenance). Only interface intrinsics have symbol entries (83 names,
e.g. ParamCount, SSeg); internal runtime helpers stay numeric. Names are
comments only: a named project rebuilds the byte-identical EXE. Applied to TP
7.0 inputs only; the default output never depends on the installed toolchain.

## Span procedure blocks with real calls (TP 7.0)

When the code does not fit one statement part (or the pre-entry holds located
spans, see the chunk-procedures section), the pre-entry becomes one `assembler;`
procedure per located span (tpdecomp/reconstruct.py: _span_pieces), in byte
order, with the const run that precedes the span attached as `db` data at the
block head (a Pascal `const` would need a string-value use to be emitted at all,
which costs code bytes; probes, docs/analysis-log.md 2026-10-04). A piece runs
to the span's own final plain RET: TPC appends a plain RET to every `assembler;`
procedure, and _trim_piece drops the original byte so the appended one replaces
it instead of shifting the code that follows. A span ending in `ret N` is a
parameterized procedure (TPC's convention is callee-cleaned - declared
parameters make TPC regenerate the epilogue itself); until the decoder recovers
parameters it joins the next cuttable span's piece; the trailing const run joins
the last piece; a pre-entry with no cuttable span falls back to the RET-aligned
chunker. Blocks take no frame and no StackCheck under both {$S+} and {$S-}.

Every block must be referenced: TPC drops an unreferenced `assembler;` procedure
(probe, keep_probe), and each extra `begin` call costs 3 bytes of main block,
which matters because the linker starts the next segment at align16(main_end) -
too many calls move every bundled segment and change its relocated paragraph
words. So a main-block call to a block's entry is emitted as a real Pascal call
(byte-neutral against the `db` form it replaces, and TPC recomputes the rel16
for the rebuilt layout, see _piece_entries), and `begin` only calls the blocks
nothing else reaches. A label edge crossing a converted call is re-emitted as
data first, exactly as for a metric cut (Error 82: labels are local to one
statement part). Verified for BOMBKI: the rebuilt bundle reproduces the
pre-entry up to the known P1 re-encodings, converted body statements regenerate
their exact bytes (string literals pool per-procedure copies), and both relists
compile under TPC 7.0.

## Per-unit entry handling (TP 7.0)

`tpdecomp/segments.py` qualifies every relocation-delimited segment of a TP 7.0
EXE as main, unit, system, or filler (`qualify_segments`: entry segment is main;
no relocation sites plus majority-zero bytes is filler; the segment holding the
main program's System far-call target, or a reloc-masked code window verified
against the bundled TURBO.TPLs, is the System unit; the rest are user units) and
traces each unit's init offset from the startup prologue's pre-frame far calls
(`unit_init_entries`, first call per segment at whatever offset
- an init routine is its unit's last routine; init-less units stay absent).
  `analyse_unit` ties the entry spec together: traced init, framed procedures
  from the main-segment span locator, and RET-aligned `_chunk_bounds` ranges
  over every non-span gap, so spans plus chunks tile the whole segment. Verified
  for BOMBKI: main, four user units, System unit, filler; unit inits System:0
  and 1C0Fh:0Dh; unit tiles 12+13, 33+31, 1+2, 2+1 spans+chunks.

Unit analysis entries use bundle unit names (TPD{para}) and P{offset} names;
direct far-call targets can also receive a P{offset} name. Offsets keep these
names unique per unit; init bodies need no name, as they become the unit init
section. Observed far-call entry offsets receive P{offset} external declarations
and OMF publics, and BASM calls those publics directly; unobserved offsets
retain the linkable TPDR form. This names the frameless far-call entries in
1C0Fh without claiming their frames are decoded. The first source-emitted unit
pilot is BOMBKI 1BC4h: P022B regenerates all 15 prefixed title strings and its
frame, epilogue, word store, and remaining BASM bytes. Its 1200-byte code
segment matches the input except for the probe-confirmed native WriteStr target
(0701h, matching the original's in this link) and relocation to TPC's System
segment. The bundle gate checks the full unit bytes and relocation positions.
0F5Dh and 129Dh source-emit the same way now (per-span literal runs with the
full statement families); only frameless 1C0Fh stays documentation-only (stock
Crt links as the real thing) with standard-library segments never decoded.

`unit_reachability` traces direct control flow in a linked unit from located
procedure starts, the unit initializer, and offsets named by relocated far
calls. It follows near calls and conditional branches, stops paths at returns
and indirect jumps, and records indirect calls without losing their fallthrough.
It exposes uniquely decoded, overlapping, and unknown byte sets separately. For
BOMBKI 1C0Fh, ten roots reach 326 instructions and 774 uniquely owned bytes; 16
of 28 catalogued short-string candidates overlap reachable code. The other 12
candidates remain unknown, not assumed to be data. This evidence does not yet
identify every frameless routine boundary. OTCHLAN 1B4Ch similarly reaches 698
bytes from seven roots; 14 of its 27 candidates overlap code, while the
remaining 13 stay unknown. `unit_routines` groups code from each observed or
near-call entry and records returns, calls, tail transfers, and shared bytes.
Both residuals share 89 bytes between candidate entries 0482h and 0489h; their
0503h and 050Ah entries tail-jump to 0614h. These are layout constraints, not
proof of distinct Pascal procedures. `unit_layout` tiles each unit segment into
ordered code/unknown regions carrying owning entries, shared flags, relocation
sites, and intersecting candidates; BOMBKI 1C0Fh has 14 regions (seven code,
seven unknown), with four candidates straddling a boundary and one relocation
site in unknown bytes. BOMBKI 0F5Dh/129Dh repeat the pilot (literal run, framed
far procedure) per span with fully covered gaps, with the full converted
statement families (writes, string conditions, ReadLns, Randoms, calls,
repeats). A TPC 7.0/7.01 probe also confirms a far `assembler;` procedure always
gets an appended `RETF` byte, even after an explicit `RETF N`; separate
procedure emission must account for that extra byte before it can replace an
OMF-backed segment.

## Stock unit init matching

`tpdecomp/stockunits.py` keeps literal init bodies for every bundled stock TPU
that has one (Crt/Printer across 7.0, 7.01, 5.5, and BPL; WinCrt/WinPrn; System,
Overlay, Dos and the rest have none) and matches a linked unit's init bytes with
loader-relocated words wildcarded on both sides. Unit inits always link whole,
so a match names what the EXE uses: BOMBKI 1C0Fh and OTCHLAN 1B4C run stock Crt
init code (1130/1130 non-relocated bytes identical; only AssignCrt's installed
driver word differs), while game units match nothing. OMF-backed unit stubs
carry the match as a comment. Observed far-call entries take real Crt procedure
names from per-procedure window matches (see below).

Stock code blocks (`StockCode`/`match_stock_code`) cover every code block of all
stock TPUs with the same literal discipline, so init-less units are still found:
OTCHLAN 1B44h is stock Dos block 1 (GetDate/SetDate/GetTime/SetTime) placed
whole at offset zero. Fully renamed matches demote to the real unit (`Dos` vs
`DOS` 5.5 spelling is one unit - Pascal identifiers are case-insensitive): uses
clauses name Dos through the demoted mapping, linked-OBJ calls repoint at the
stock entry public (GetTime stays at +0x36, MAP-pinned), and System units
referenced only from linked OBJs survive demand via OMF pins. A patched body
matches stock nowhere whole-block (OTCHLAN 1B4Ch stays init-identified as Crt
while its video-detect region carries the game patch); per-procedure windows
name its intact bodies anyway (all 20 Crt names), and recorded patches demote to
renamed units (Crt1): verbatim OBJ links under the new unit name while uses name
it, with `{ patch Crt.1 }` and `{ original paragraph 1B4Ch }` notes pairing the
ledger. Observed entries inside matched blocks promote to real TPU procedure
names where 7.0/7.01 agree (BOMBKI 1C0Fh: ClrScr, Delay, KeyPressed, NoSound,
ReadKey, Sound, TextBackground, TextColor; Dos GetTime).

## Emitted source reindentation

`tpdecomp/reindent.py` reindents under-indented lines of every emitted PAS unit
at the two emission points (`reconstruct` for the main program,
`reconstruct_linked_unit` for guest units). Whitespace only and never dedenting:
a line's correct indent is two spaces per enclosing block
(`begin`/`asm`/`repeat`, closed by `end`/`until`), closers align with their
opener, an unbraced `then` body gains a level, already-deeper lines (hand-placed
`WriteLn` continuations, wrapped `label` declarations) stay, and lines that
would exceed the 127-column Error 11 limit are skipped. Only blocks the emitter
produces are tracked, and `{...}`/`(*...*)` comments (including multi-line ones)
plus string literals are blanked before the nesting scan, so prose like the
`var`-section layout note (which contains `with`) never shifts depth. TPC
ignores leading whitespace, so compiled bytes are untouched (the bundle gate
rebuilds byte-identical); the metric is indent-insensitive and all count pins
match with `^\s+`.

## Unused label dropping

No Pascal label is declared unless an emitted jump references it. Converted
shapes consume their referencing jumps (condition skips, repeat exits: the 1BC4
tune loop's top and exit labels vanished with its `until`), and chunking turns
cross-procedure jumpers into db data - either orphans the placed label. Guest
spans track labels an emitted BASM jump references and undeclare the rest
(`used` in `_emit_span`); the main program prunes `plabel` lines with no textual
reference per procedure group (`_drop_dead_plabels`), where comments and
asm-local `@L` uses never count. Asm-local `@L` definitions drop at render
instead: `_asm_block` keeps a pure `@L` definition only when a jump in the same
`asm...end` block references its address (every live reference was verified to
resolve in-block first), and a run left with no code, data, or label lines emits
no wrapper. Labels emit no code, so the bundle gate rebuilds byte-identical.

## Unit StackCheck via ambient {$S+}

Checked guest procedures carry no hand-emitted prologue pair and no directives:
a span opening with the framed StackCheck pair (`xor ax, ax` plus the far call
every checked span of the unit agrees on) drops it and compiles under the
ambient `{$S+}` (probe STACKCHECK in probes/py/stackcheck_probe.py proves TPC
generates the identical `55 89 E5 31 C0 9A` prologue for a far procedure; a
12-byte frame-check-epilogue span stands empty). Directives are transitions only -
`{$S+}` is the default, so a fully checked unit has none and no dead restore
precedes `end.` TPC's check sits at its own 02CDh (same System layout), so only
the segment word moves, blob to stock System, with a real reloc the gate pins.

## Pre-entry file statements

`Assign`/`Reset`/`Rewrite`/`Close` convert in ordinary pre-entry chunks (the
pieces holding them emit as mixed `begin...end` procedures; `_asm_groups`
promotes any piece with statements, not just plain ones). Qualification is
shared by emitter and gate (`_qualify_file_sites`): the file names a Text
variable, an Assign name a known record, no jump lands inside the shape, and the
whole shape sits in one procedure span. TPC hoists the Assign name like any
literal, so the db copy drops. Mixed pieces insert TPC frames, shifting
downstream pre-entry offsets: the gate pairs original and rebuilt reloc sites
into exact per-site deltas (counts equal, insertions only) and anchors every
positioned read at a site's own segment-word reloc, never interpolating across a
run boundary. Hoisted-pool pointers move with the pool - position discovered
from the rebuilt image, content pinned (length byte plus text).

## Pre-entry reads and LongInt division

Seventy `Read(F, G)` statements convert through the mixed-piece path (probe
RDPLAIN in probes/py/readplain_probe.py pins the template: file setup, the
integer arm, the destination store, the Write closer, IOResult), qualified
exactly like the file family (Text file, modeled Word/Integer destination - Byte
and LongInt destinations stay, outside the word arm's contract). The one LongInt
`L := L div M` converts as an operator statement (`long_div_assign`: the Integer
source sign-extends into the divisor, the destination loads as the dividend and
stores the quotient). The converted statement set changes which System blocks
TPC links, so per-link helper offsets drift: every helper offset in the gate's
positioned asserts is discovered by fingerprint from the linked System, never a
measured constant.

## Shared vars without the record

Each source unit declares its own contiguous interface `var` block (the
per-owner carve); a reference is a plain name when its owner is the unit itself
or one of its uses. Interface plain vars are visible cross-unit, so sharing
never needed the `TGlobalData` wrapper, and `packed` never mattered (no
odd-start multi-byte item exists). Per-file layouts are refused - identical
models land 10 bytes apart in link order, so every module's offsets are
link-positional, and the measured ref spreads interleave fully - but the tiled
per-owner blocks keep the concatenated layout exact, and the bundle gate
rebuilds byte-identical.

## Pre-entry plain checks via ambient {$S+}

Checked pre-entry plain procedures drop their opening pair and compile under the
ambient `{$S+}` (probe NEARCHECK in probes/py/nearcheck_probe.py proves the near
form emits the same far-call prologue as units). Frame placement is S-invariant,
so the pair drops wherever it leads the code; directives transition across chunk
and plain procedures with the main block restoring at the end. Assembler-chunk
checks stay explicit. TPC's check sits at its own 02CDh, so only the segment
word moves with a real reloc.

## Body Write/WriteLn statements (TP 7.0)

The main block's 277 Write/WriteLn statements lower to native Pascal through
`_body_write_sites` (230 writeln_call, 29 write_mixed_call, 18 write_stmt), and
96 more convert in pre-entry chunks through the same grammar (_write_stmt_sites,
multi-group only so the maps stay disjoint from the 81 1-arg chunk sites).
Sub/mul/shl values and explicit `:N` widths render from the WWIDE-probed shapes
(unprobed spellings keep long*). Same shape machinery as the pre-entry pieces,
drop+hoist: the write-owned literal records drop from the pre-entry db listing
while TPC's pool regenerates them at the part head, so every body code offset
holds (chunk drops hoist only fully-owned literals - 0397h stays listed). A
converted statement meters B + 1.5 + extra with extra = 0.54 + 7.51*n_str +
9.0*n_long + 5.0*n_char (Error-124 probes WLCOST..WLCOST4 in build/tmp/, ten
shapes, residuals within +/-0.19); without the per-argument extra the part
crosses 32759 and TPC rejects it. Each helper call moves its fixup from the
original System segment to TPC's (+1362 sites), dropping phantom TPDR1C71 demand
1618 -> 256; the bundle gate stays byte-exact.

## Unified statement engine

One scan/commit/emit core serves main-block, unit, and pre-entry statements (11
stages, each gate-verified; pure-refactor stages output-identical). Shared: the
disasm.py shape catalog, commit_cond, consider-style validators, the then-goto
peephole, the write_stmt grammar (main body and units commit through it; the
pre-entry narrow shapes match a strict subset of it), trivial_call,
goto/or/repeat recognizers, _label_decl, and the position-major `_drive_scan`
loop (units drive 26 shape rows through it, main 9 scan rows). Main far-calls to
unit entries spell Pascal (92 sites). Ten retired pre-entry chunk qualifier rows
(or, repeat, arith, longarith, byte-const, word-zero, word-copy, readln,
unitcall, or_ands: zeroing any of them leaves both artifacts' bundles
byte-identical, since the unit-renderer splice covers every converted site) keep
no code behind; the remaining main-only rows serve the still-unspliced spans
(OTCHLAN 013A; BOMBKI 36F4) and literal-run ownership in the default route
(chunk cond/write/ writeln/lsubrand qualifiers decide the dead-statement pooling
there). Permanently backend-specific: Error-124 splitter plus far-goto feedback
(main), span/procedure layout plus literal runs (units), chunk pinning with
gaps, records, and hoisting (pre-entry); the analysis phase (located
spans/pieces/entries) feeds all three. Pre-entry keeps its own scan/commit core
for the same reason: its domain is gaps plus literal records, not a flat body.
The per-stage record lives in docs/analysis-log.md.

## Main procedures through the unit renderer (TP 7.0)

The unit statement backend renders main-segment procedure bodies through the
same per-span conversion physical units use (convert_span: frame books,
soft-abort retry, literal-run pooling through dead statements). On by default
since 2026-10-25; TPDECOMP_MAIN_PROCS_AS_UNITS=0 keeps the main-only rows alone
for comparison. A replacement applies only where it leaves no more raw System
calls and no more BASM instructions than the main-only rows (_splice_cost), and
ret-N spans the main route cuts and declares itself stay there.
scan_pre_entry_spans builds a near-procedure view of the pre-entry region -
framed spans from _procedure_spans, entry hints from direct near calls, per-span
literal runs, a pseudo paragraph - and runs the unmodified unit scanner/renderer
over it (no duplicated recognizers). _splice_pre_entry_ unit_spans replaces an
eligible piece's body with the rendered statements inside its main-side wrapper:
the near frame and final pop bp stay BASM, the fully-tiled literal run drops
(TPC re-pools it from the statements), and span-less label definitions survive
the splice so _convert_cross_chunk keeps folding cross-piece near calls to `call
TPD_CODE_PREFIX_NN + offh`. The boundary check rejects a piece that starts
before its literal run but tolerates one whose leading run records the main path
already folded into its own statements (the renderer re-pools the whole run).
Far calls into bundled units inside converted spans lower to `Pxxxx;` statements
(valid through the uses clause, same far-call bytes). Pins: BOMBKI 19 hinted /
19 converted / 0 rejected, OTCHLAN 39 / 39 / 0 (test_pre_entry_unit_scan_pins);
the splice applies 18 BOMBKI spans (36F4 parked on cost) and 38 OTCHLAN
procedures (013A keeps the default route). The OTCHLAN ret-N spans are
parameterized procedures (`ret N` pops the parameters - TPC's Pascal convention
is callee-cleaned, so declared parameters regenerate it; see the 2026-10-13
retraction in docs/analysis-log.md), and locals through [bp-N] convert through
the shared frame model, bp-relative rows, spliced headers and the multi-argument
near-call row.

## Cyclic unit references (TP 7.0)

Mutually calling segments emit as separate units instead of one merged
pseudo-unit. A bare circular interface-uses is uncompilable, but one direction
in the implementation section is legal Pascal; the lower-para member takes
implementation-uses because probes show the impl-user links first independent of
main uses order (probes ORD/ ORDEXT/UA/UB in build/tmp/), reproducing image
order. The trial-link gate validates the layout. Larger SCCs take minimal
feedback-arc sets, lexicographic tie-break. References touching a true cycle
stay honest uses edges. OMF publics share one link namespace, so colliding
P-numbered entries rename link-unique (lowest para keeps the base, e.g. P0000 vs
P0000_U0004). System units referenced only from linked OBJs survive demand via
OMF pins (a uses-only edge with no converted reference still needs the link).
Cyclic bundles build with `tpc /M` (`compile_make`), since single-pass
compilation cannot order the cycle; the link ledger uses the same flow.

## Patch-tolerant stock matching (TP 7.0)

Whole-block matching goes blind on a single patched span, losing every entry
name in the block. Entry-bounded windows (`match_stock_windows`: placement given
by init/block anchors, masks and relocated words wildcarded as in whole-block
matching) name each passing procedure through the same builds-agreement rule,
while failing windows record minimal diff runs as patch spans (masked bytes
start nothing). OTCHLAN 1B4C names all 20 Crt bodies this way with 6 spans (35
bytes); main's calls spell real names with zero P-numbers left. Recorded patches
demote to renamed units: a whole-block patched hit proves the bytes, entries
apply where live windows agree or are silent, and the verbatim OBJ links under
the new unit name (Crt1) while uses name it - no TPU surgery (reparse fails on
shifted offsets), no precedence gamble (TPL wins over project-local TPUs,
file/unit mismatch is Error 69, all probed). No doc-only stub (nothing leaves),
no OMF repointing (symbols and offsets stay), no decode (would recompile the
patch away). Ledger rows grade `[PAS+OBJ == Crt.1 patch]` via a `{ patch Crt.1
}` tag. Detections surface patch records on demand (`de.py -p ... -y`):
tools/tpXYZ.patches/<unit>.tpu.patch.N (minimal INI: unit, builds, source TPL +
sha, TPU/block offsets, per-span offset/original/patched hex) plus <unit>.tpu.N
(stock TPU slice with spans substituted, re-parse-validated;
`recreate_patched_tpu` roundtrips exactly). `-n`/non-TTY refuses with a note;
the default asks interactively, and prompt waiting stays out of elapsed time.
The ledger link harvests the TPC-minted patched-unit TPU into the project dir:
Crt1.TPU links while the wrapper drops to underscore side artifacts (_Crt1.PAS /
_Crt1.OBJ, retargeted at their own filenames so they stay compilable, audit
only), and the ledger row moves to the TPU (`[TPU == Crt.1 patch]`, dashed
Pascal shares). A recorded identical patch is never asked for twice (silent skip
in every mode). A project-dir rebuild links the identical EXE). Minted TPUs
carry one build-stamped byte while the EXE stays deterministic. Provenance stays
unknown (recorded in the file header).

## The provided unit is the unit that links

TPC resolves a standard unit from the library it was given, not from a
project-local TPU of the same name. Measured on the 7.01 toolchain: the stock
library links the stock Crt; the stock library plus a workdir `CRT.TPU` still
links the stock Crt; the library carrying the patched image links the patched
Crt. The library is therefore the carrier: `workdir_files` replaces the unit's
image inside the toolchain's `TURBO.TPL` copy with the bundle's provided TPU,
byte for byte, and leaves every other unit of the library untouched. The image
must have the stock length (the replacement goes in place) and must parse;
otherwise no splice happens and the bundle's TPU is placed in the workdir as
before.

The patched unit keeps its own name (`Crt`, the name the TPU declares), so the
link resolves the unit the TPU describes. With the splice, the linked Crt
carries the game's patched code: the linked code block equals the baked TPU's
block at every byte but the unit's own relocation words (the linker rebases
those), and every recorded patch span reads the patched bytes the original
holds. The linked segment is the original's size (1568 bytes); its masked diff
count drops from 183 to 148 with the splice and to zero once the data tail lands
(the record ends at the linked Crt block) and the patch record's [relocs]
section follows the moved code.

For an independent PAS+OBJ build, the standalone Rust bundle supplies the
patched wrapper with a zero-length System alias when the extracted System is
documentary. The object can reserve the unit's own DATA when the matched
relocations account for every variable block at one consistent base. The
native linker recognizes a checked initialization wrapper with a single
external call and redirects the newly compiled TPU's init entry to that
procedure. `tests/native_dosbox_otchlan.rs` verifies this with Crt removed
from the private library and the supplied Crt TPU absent from the build.

## The alternate replacement runtime

`tools/bpo701.all/Addons/BPL70N16` holds a third-party replacement runtime for
Turbo Pascal 7.0, published by Norbert Juffa on 29-AUG-1994 (its own README.DOC
names the project `BPL70N16`, and the folder carries the author's name). It is
not a toolchain and no corpus game used it. Its units are candidates when
matching a game's unit - they grow the catalogue, nothing more. A patch record
that names such a library is not a game's patch, so it stays out of the registry
that drives demotion and entry naming.

## Exact data tables (TP 7.0)

Loop bounds count 0-based table elements (scope-tagged counters, equality
compares only - relational jumps stay out; 1-based arrays fold the base instead,
probe B1 in probes/py/arraybase_probe.py), scaled-index uses (`mov al ; xor ;
mov dx,K ; mul ; mov di,ax`, the immediate-first product `mov ax,K ; mul word
[I]`, or the shl/word-counter forms `mov di,MEM ; shl di,1` and `mov si,di ; shl
di,1 ; add di,si`, plus an optional explicit base and an optional pre-add
adjust; probes W3/W4/W5 in probes/py/tableidx_probe.py, I1/I2 in
probes/py/immfirst_probe.py and A1 in probes/py/addadj_probe.py) carry element
evidence from their consumers (Insert maxlen names string capacity, `[di+d]` its
width, `les` a pointer), and exact tiling declares `array[0..N] of ...`
(read-only string elements size at stride minus one by packed density). A `les
di, [di+BASE]` consumer carries its base in the displacement instead of an
`add`; that is a pointer table at stride 4 (game 0D57's 101-pointer array at
0x3048h, probe PT1 in probes/py/ptrfield_probe.py). The carve supersedes the
individual pointer cells and filler it tiles, and the element type reuses the
first pointee layout (`^T304C`), whose type line stays emitted even though the
superseded cell no longer declares it. Same-base factor conflicts, overlapping
extents, and sizes disagreeing with the stride decline; rows decline without a
layout. `T[I] := 'lit'` renders through the layout and the counter (game
17C6:0320, probe W1). The immediate-first Word product `mov ax,K ; mul word
[bp-N]` is the same stride multiply and feeds the same rows (game 13ED:328E). An
empty literal renders as `''`, never as an empty argument.

## Record-table sweep (TP 7.0)

Same scopes, counters, and uses clustered by stride: explicit bases and folded
`[di+D]` consumers anchor displacements, and anchors inside one stride window
form a record at the lowest anchor on unanimous per-field evidence with exact
[0, stride) tiling from offset zero. Single anchors stay with the unanimous
path; a record extent overlapping a proven table declines, while a folded
cluster that tiles only at the code address tries the actual base before
yielding. The shl/word-counter chains identify 0x58CA as a two-Word record table
with nine elements: its count comes from the bound of the loop enclosing each
use (the unrelated global counter maximum would over-count it). Records declare
packed `T.... = record` types with `F....` fields; scalar and field rows land
when a non-overlapping instance appears.

A 1-based record array folds one whole stride out of the code address. The sweep
shifts the layout to the actual base when direct field accesses and bounded
copies confirm the next stride's base, uses each use's enclosing loop bound as
the count, and drops the folded string table it supersedes (game 13ED: `0x31EA`,
40 records, `A,B: Byte; S: string[30]; F: Byte`; probe `recordfold_probe.py`,
R1/R2). The shift also applies when the folded cluster tiles on its own but
overlaps the table it contains: 17C6's 210-element stride-15 table moves to
`0x46D0` (Words at +0/+2/+4, string[8] at +6), abutting the 0x457B string table.
Direct word/string constants, scaled record-string assignments, and folded field
reads render `G46D0[I].F....`; the carved record supersedes the evidenced
word/string cells that tile its extent, because those cells are the field
evidence itself (probe R3). Main statements that touched those cells name the
record fields too (`G4966` becomes `G46D0[44].F0002`), so the host declaration
and every consumer agree. Direct writes keep `G31EA[I].F....`; Write rows name
string and byte fields inside composed argument lists
(13ED:004A/0468/328E/3466/3767, 17C6:0721).

## Pointer-table fields and far var parameters (TP 7.0)

A pointer table's indexed field spells `G3048[I]^.F0000` (or `^` for a sole
pointee string), and an empty short string tests/clears through the length byte
(`cmp byte ptr es:[di],0` / `mov byte ptr es:[di],0`). The same rows name direct
pointer cells that survive outside a carved table and table elements that
replaced them. The scaled index chain is part of the byte-store row: `mov
di,[I]` plus the shift chain, `les di,[di+base]`, and `mov byte es:[di+d], imm8`
render the element and field, including the no-displacement `26 C6 05` spelling
(`probes/py/ idxptr_probe.py`, global and frame counters at disp 0/1). The
counter load reads both `mov di, word ptr [bp - N]` encodings: the disp8 form
and, for frames deeper than 7Fh, `8Bh 0BEh disp16`. The table sweep keeps the
disp8 form, so a wide chain cannot widen a table's bound evidence by
coincidence.

A far procedure passes every `var` parameter as a four-byte far pointer (probe
PT2 in probes/py/ptrfield_probe.py). `A1 := 0`, `A2 := 0`, and constants lower
through `les di, [bp+D] ; mov byte/word ptr es:[di], ...`; a user function
result stored through the slot renders `A1 := P66A7(30) + 50`. Byte-width stores
and reads decide a `var` parameter's `Byte` versus `Word` type by looking only
at stores before the next `les` (back-to-back pointers no longer share one
window; game 0D57:55CA).

## String-expression call arguments (TP 7.0)

An expression chain that ends in a call instead of an insert supplies the
callee's first string slot through the accumulator pointer already on the stack.
The row parses the chain definer/appends or a string-function result, then the
remaining arguments with a four-byte pushed bias: `P1A17('wstep' + L)`, and
`P1F34(P6912(G31DC), 1, 1, L)` (game 0D57:55CA, probes PT1/PT2). The scratch
temp obeys the same dead-slot rule as assigned chains.

## Caller frame locals as call arguments (TP 7.0)

`lea` destinations through `push ss` name partitioned frame strings as far call
arguments (game 0D57:08E7 P1F34 sites); capacities never matter for an address,
only the kind. Multi-setup word arguments advance two positions, bare pushes one
(a latent cursor bug this found: only single-word-arg calls ever rendered).

## Cross-unit calls in main procedures (TP 7.0)

A main pre-entry span resolves a far call into a decoded unit through the same
cross maps a linked unit uses: `ifaces` supplies the callee slots, result type,
clean-up words and qualified name, and the shared param-call, Boolean-call,
call-result and far-result rows render `TPD0D57.P66A7(2) + 16` and
`TPD0D57.P2C8E(G0142, G01B0, @G0142, L2906)`. A value `Pointer` slot takes the
address of a data or frame actual (`@X`; probe ptrarg_probe.py: `@G1` is the
`mov di, off ; push ds ; push di` arm, while `G1` is a string and does not type
against Pointer). A `var string` slot keeps exact type identity under strict
checking (probe varstr_probe.py VS1); where the program carries `{$V-}`, sized
globals and frame locals convert (probe varstrrelax_probe.py). A row that notes
literal uses and then declines rolls them back; a stale note suppressed the
span's dead pool and dropped records from the linked data segment.

## Frame string-array elements as call arguments (TP 7.0)

`call_with_args` claims the whole `frame_array_arm` address including its
trailing `push ss ; push di`, so a scaled element becomes a far argument and
`_param_arg_text` names it through the carved array. OTCHLAN renders
`TPD_CODE_PREFIX_03(L65E[L2])`, `TPD_CODE_PREFIX_02(L65E[L2])` and
`TPD0D57.TPDR0D57(L65E[L2])`; a `var string` slot declines a sized element under
strict checking (probe varstr_probe.py), while `{$V-}` programs accept it.

## Frame string-array elements as bounded-copy sources (TP 7.0)

`lea_str_assign` takes the same `frame_array_arm` plus its `push ss ; push di`
as a far source arm (`farray`, probe farraydst_probe.py), and the row names it
through the carved array via `_frame_array_element`. OTCHLAN renders `L332 :=
L65E[L2]` (a plain pair whose `str_insert` core carries the element source).

## Frame-string evidence (TP 7.0)

Open-string candidacy takes an FF-maxlen bounded copy like a length-byte store
(FF is the open maxlen, never a capacity), string-operand depths from str_eq
sides and Write groups, while exact sized evidence wins over the open form;
capacities stay unanimous per depth. pad_to stays silent over empty ranges even
when the end is odd (phantom bytes over placed addresses unbalanced whole
partitions - 1ADF never partitioned at all).

## LongInt-to-string core and row (TP 7.0)

`str_of_long` takes a dx:ax value, a width word (0 default) and a dest pointer
plus maxlen (probes S1/S2 in probes/py/str124e_probe.py: probe head bytes
identical to game OTCHLAN 0x124E; BOMBKI links no Str); framed, `retf 0xc`.
`Str(v, s)` rows render LongInt global pairs plus zero/sign-extended words and
cbw bytes (game 15D4/2F8B) through globals, frame locals and value parameters
(the positive `[bp+N]` load names the slot, and the slot type must agree with
the unsigned reading: `Str(A0, L1838)`, `Str(A1, L256)`) with assign-style
capacity checks.

## Unit-side file variables (TP 7.0)

File setups of text-only helpers (readln, read-int, write shapes, plus a
lea-dest ReadLn recognizer falsified by probes RL1/RL2 in
probes/py/readlocal_probe.py) sweep data offsets globally; 256-byte Text cells
carve from covering filler or bytes runs. Assign/Reset/Rewrite/Close arms stay
out (any file kind takes them). Existing Text declarations and file rows name
the cells unchanged.

## Partial reconstructions as wrapper audit comments (TP 7.0)

Parked units with 0<N<M census progress embed their reconstruction (converted
spans as Pascal, the rest as BASM through aligned fallback lists) as a sanitized
`{...}` audit comment: banner carries N/M plus the first gate, content braces
substitute counted. Fully decoded and zero-progress units, verbatim/recorded
units, and doc-only demotions keep today's output exactly; without census there
is no comment. Unit-level gates (var block, layouts, tail) stay strict.

## Span census in the CLI ledger (TP 7.0)

reconstruct_bundle fills converted/total spans plus the first gate per unit
(read-only drives; emissions discarded), and the ledger table carries the spans
column: 100% covered spans read green, blocked ones red, like the
size/diffs/relocs link columns (green on 100%, red below; size merges
orig/linked space-padded with ` / ` separators; `pas` header reads `pas`). An
OBJ-backed wrapper's filename paints yellow: its PAS is a thin OMF wrapper, so
the zero-diffs green/white rule would overstate source coverage.

## Ledger shim grading and the byte-perfect report (TP 7.0)

Standard-library equivalence stubs grade by demotion, not by byte content: the
filename paints red while the bundle still links the stub. A demoted stdlib stub
(any unit) and the implicit System row paint entirely white (cells and marker):
neither carries a grading claim. The System shim's reloc cell inverts the usual
rule - green at x/0 (the stub stays out of the link), red at x/non-zero (the
link still pulls the shim in) - and the implicit System's link-only row carries
no reloc tally at all (`-`), since it has no original side to compare against.
Each row is one bundle file (or link-only segment); demoted shims report their
original segment without a linked side, and the doc-only header names the stock
unit they stand for.

When the linked image equals the input byte for byte the CLI prints `Decompiled
byte-perfect.` after the ledger in the regular clean green (no rainbow), and
writes both digests to `byte-perfect.txt` under the project directory, one per
line, with no ANSI codes (`SHA256 EXE source: ...` then `SHA256 EXE decomp:
...`). No digest text goes to the screen; a run that is not byte-perfect removes
the stale file. TPU input earns the same verdict by recompiling the emitted
source against its stock TPL plus the input directory's sibling TPUs (shipped
precompiled, so only the target's own text is judged) with the source mtime
pinned to the input's recorded build stamp; the digest file lands beside the
PAS output (`SHA256 TPU ...`), stdout runs keep the screen line only, and a
missing toolchain notes `verify skipped` instead of failing the decompile.

## ReadLn rows and capacities for local dests (TP 7.0)

`ReadLn(F, local)` renders through frame locals (a `lea` dest arm plus the read
triple, probes RL1/RL2 in probes/py/readlocal_probe.py): global dests carry
maxlens into string caps, frame dests into frame caps, like bounded copies. Game
0x2E3A opens at FF through the read evidence, unblocking its str_eq site.

## Shared Text file arm and word/byte long writes (TP 7.0)

`text_file_arm` parses the file operand every text helper shares: `mov di, F ;
push ds ; push di` names a data-segment Text, and `lea di, [bp-N] ; push ss ;
push di` names a frame-local one (negative depth). `readln_call`,
`read_str_call`, `read_bare_call`, `read_int_call` and `readln_local_call`
return that offset and the rows resolve it through `_text_file_name`;
`read_str_local_call` adds the closer-form twin of the local-dest ReadLn row.
Sized string destinations convert when the call's maxlen equals the measured
capacity, so `ReadLn(F, S)` with `S: string[100]` names the declaration instead
of declining on the open-string 0xFF test.

`write_stmt` accepts a zero-group tail: `WriteLn(T)` and the implicit `WriteLn;`
compile to the same file setup plus terminator (probe WB in
probes/py/writebare_probe.py). Unsigned values widen through `xor dx, dx` rather
than the signed `cdq`: `wordlong` for `mov ax, [w]`, `wordlocal` for `mov ax,
[bp-N]`, and `bytelong` for `mov al, [b] ; xor ah, ah` (probe W9 in the same
file). The unit renderer and the main chunk qualifier share these arms.

## Folded string tables (TP 7.0)

The unanimous data-table sweep sizes each table from the loop bound of the use
itself (`_loop_bound_after`), not the counter's global maximum. A string table
whose code base is one stride below its declared base (`add di, BASE` with a
1-based source array) is confirmed by a direct string access at that next stride
and shifts there: `sweep_record_tables` declares it as a one-field record array
with lower bound 1, so every folded scaled access reads `G....[I].F....`
index-for-index. `_record_name` recovers the array name when the main's name map
spells the first element's field at the array base.

## Frame string arrays (TP 7.0)

A local `array[lo..hi] of string[C]` is addressed element-wise as a byte or word
index load, the stride constant `C+1`, `mul`, `mov di, ax` and the folded `lea
di, [bp+di-D]`, where `D` is the element-1 base plus `lo * (C+1)` (probe
probes/py/framearray_probe.py). `frame_array_arm` parses the arm,
`sweep_frame_arrays` sizes the array from the index counter's equality bound and
`_carve_frame_arrays` splits the pad cell at the array's far end; `ReadLn(f,
A[i])` and `Read(f, A[i])` render through the read rows.

## Frame-local Text calls (TP 7.0)

`Assign(F, S)`, `Reset(F)`, `Rewrite(F)` and `Close(F)` take the same skeleton
for data-segment and frame-local Texts: a file arm (`mov di, off ; push ds` or
`lea di, [bp-N] ; push ss`), a string pointer arm for the Assign name (code
literal, data-segment string or frame string), the far core, and the I/O check
for the opens and Close (probe probes/py/filelocal_probe.py). `string_ptr_arm`,
`assign_variable_call` and the shared `text_file_arm` feed the rows; frame files
and names resolve through the declared locals.

## Real write groups (TP 7.0)

A written `Trunc(<integer> / <real literal>)` lowers to an int_to_real
promotion, the six-byte Real constant in cx:si:di, a real_div or real_mul call,
real_trunc, and the dx:ax pair into text_write_long (probe
probes/py/realwrite_probe.py: identical in both TPL builds and the game link).
`real_trunc_group` parses the group with data-segment, frame and value-parameter
sources and any width; `write_stmt` carries it as a `realtrunc` group, and both
the unit renderer and the main chunk qualifier spell the argument `Trunc(Source
/ Literal)`.

## Val rows and Val-addressed cells (TP 7.0)

`Val(S, V, Code)` lowers to a source-string arm, a code-variable arm, a far call
to the Val core, and a compiler store of the returned dx:ax into the value
(probe probes/py/val_probe.py: the core's first 16 bytes are identical in both
TPL builds and the game link). `val_call` parses that whole skeleton: literal,
data-segment or frame sources (`str_chain_arm`), data-segment or frame code
words (`text_file_arm`), and word, byte, LongInt, frame and far-var-parameter
value stores. The unit renderer emits `Val(S, V, Code);`; naming failures pool
the shape as BASM so the rest of a span still converts.

The code pointer and the compiler's value store are the only accesses a word
cell may ever have, so the var model would leave it a filler gap.
`code_val_evidence` feeds both the units' (`unit_var_evidence`) and the main
program's evidence into `refine_global_items`, carving the cells out of filler
without moving a byte; `sweep_val_word_depths` does the same for frame locals in
`_partition_frame_locals`.

## Assign rows for file vars (TP 7.0)

`Assign(F, name)` renders through Text variables plus hoisted literals (game
0D57:1A42 'tn.dat').

## String-compare repeat rows for frame locals (TP 7.0)

A frame-local `str_eq` closed by a backward jump renders `until L = 'lit';`
(probes R1/R2 in probes/py/repeatstr_probe.py: TPC lowers `until =` to
helper-call plus backward `jne`, `until <>` to `je`; polarity per EQB). The
then-if row yields backward targets to it, mirroring the numeric if/repeat
split.

## Frame Text variables for Assign file arms (TP 7.0)

Assign file arms evidence Text locals (sweep_frame_files over assign_local_call
sites); the partition places 256-byte Text regions with open-string rules,
overlaps degrading to pad. `Assign(L258, 'book.dat')` renders through the
declaration (game 13ED:3905, 3A2D).

## New/Dispose and Eof rows (TP 7.0)

`New(T[I])` and `Dispose(T[I])` render through pointer-table elements (probes in
probes/py/alloc_probe.py): the size word must equal the pointee field extent,
the index scales by the table's word factor, and the far call names the getmem
or freemem core. The source already declares the table over its typed pointee,
so a different record layout declines instead of changing the allocator
argument.

`if Eof(F) then goto L;` renders through a frame Text local
(probes/py/eof_probe.py): the lea/push file arm, Eof, IOResult check, `or al,
al`, and the `je`-over-near-goto pair commit the goto; other control-flow
spellings decline. Eof's fingerprint masks the block-relative callback word and
call displacement, so the arm is found in any linked System subset. The row
pulls System block 19; New/Dispose pull block 1. Assign file arms with a dynamic
name now evidence their Text depth too, so the local is declared without a
literal-name requirement.

## Real arithmetic rows and slot typing (TP 7.0)

Real operations render through the unit renderer's shared rows
(probes/py/realarith_probe.py): System block 34's wrappers are add, sub, mul,
div and compare, plus int-to-real and trunc, with the accumulator in dx:bx:ax
and the second operand in cx:si:di. `+`, `-`, `*` and `/` parse in TPC's three
evaluation shapes (simple second operand, pushed complex right, commutative
simple left); Real literals come back as the shortest decimal inside their
six-byte encoding (a zero exponent byte is `0.0`). `if A op B then`, `D :=
Trunc(expr)` and `D := D +/- Trunc(expr) +/- C` commit over byte, Word/Integer,
LongInt and far `var` destinations; `Integer(W)` and `Word(I)` spell the
widening the bytes carry. The older far-var trunc row remains where the newer
shapes do not match. The row pulls System blocks 33/34, so later block-36+
helper offsets match the full link. The block-34 wrapper fingerprints mask the
near-call displacement; only a helper that moves a Real slot
(`real_load`/`real_store`) may type a six-byte stack triple, because register
operators such as `real_div` say nothing about the slot they sit near.

## Global string-compare repeat rows (TP 7.0)

A variable-side `str_eq` closed by a backward jump renders `until S = 'lit';`
(probe R3 in probes/py/repeatstr_probe.py: the global arm lowers the same way).
The global then-if row yields backward targets to it. In-loop forward-exit jumps
landing on the until address balance with a trailing label (game 149A).

## Chain temps in dead named slots (TP 7.0)

A chain accumulator may reuse a slot with no reads outside the chain: earlier
reads belong to a previous incarnation the definer honestly destroys, later
reads would consume garbage; redefinitions via another definer or assignback
dest stay honest, param temps and named string/Text extents still veto (game
17C6:2F05 shares its slot across definers). A Copy result arm also counts as a
redefinition when its source is a computed pointer field the source row cannot
spell, and a string-call result arm counts as a write; sibling chains sharing
the slot therefore convert while the computed Copy stays BASM. Game 0D57:22FD
uses this on slot 0xA5A.

## Unaligned param-copy temp depths (TP 7.0)

Temp slots pack in parameter order with true sizes (W9: an array value temp
shifts later string temps; sized params take unaligned even tops with a length
clamp), so the recognizer drops its 256-alignment demand while the row's
quotient numbering stands. Game 13ED:365B copies to 0x102/0x202 with no clamp -
no stock program reproduces the +2 (eleven probes:
open/word/sized/OpenString/array params, both toolchains, param orders, locals
packing); shipped on the quotient-plus-offset-exact-slots premise with the
functioning-game constraint recorded.

## Forward exits tolerated in repeat loops (TP 7.0)

A forward jump out of a repeat body past the until no longer vetoes the loop
(probe G1 in probes/py/gotoexit_probe.py: TPC keeps the `cmp/jne/jmp`-out
nesting with a backward `jne` until). The goto rows own the transfer; gates
arbitrate the join (game 1B92's exit pools as labeled BASM).

## Chains opening at conditional entries (TP 7.0)

A branch from outside may open a chain (then-block bodies, game 0D57:4FD0) but
never its middle (probe H1 in probes/py/condchain_probe.py: TPC keeps the jump
into the chain start). The emitter labels the BASM entry jump to the converted
start.

## Unit-wide callee interfaces for caller rows (TP 7.0)

Every body's recovered slots feed _SpanCtx.params, so the caller-arg row
activates for units (const-string and caller-frame-string arguments were already
spelled; only the interface table was empty). Game 0D57:345B renders
`P1B83('pomoc');` against the converted callee's forward. Unknown targets fall
through instead of aborting.

## Call-argument evidence for frame strings (TP 7.0)

`lea` far arms of parsed calls evidence string locals (probe F1 in
probes/py/callarg_probe.py banks the Boolean, const-string, and frame-local arm
order with the manual-far `push cs`). Game 0D57:5C66 renders `P47F5(True,
'rozkazy:', L516)`.

## Frame-Integer Write values (TP 7.0)

`mov ax, [bp-N]` feeding `cdq` upgrades the slot to Integer (probe W9 in
probes/py/writelong_probe.py, like W5 globally); the Write grammar parses the
frame-long group and the unit renderer spells the local.

## Frame-word call arguments (TP 7.0)

Self-contained `push word [bp+-N]` counts as a word argument (probe A1 in
probes/py/wordarg_probe.py banks the exact bytes); `[bp+N]` names caller
parameters through their slots, `[bp-N]` word/integer/byte locals. Bare register
pushes still decline.

## LongInt call arguments (TP 7.0)

A LongInt parameter's call setup is `mov ax, [w] ; cwd ; push dx ; push ax`. The
shared call row spells one argument; the parameter type supplies the sign
extension on recompile. A callee comparing the low and high halves as `cmp ax,
[bp+off]` plus `cmp dx, [bp+off+2]` recovers as a single `LongInt` slot rather
than two Word parameters. 13ED:P35DC is `(A0: LongInt)`, so both OTCHLAN main
sites render `P35DC(G58AC);`; the body and pre-entry paths use the same row.

## String-function calls open chains (TP 7.0)

A string-function call defines a chain accumulator (probe R1 in
probes/py/funcresult_probe.py banks the result-pointer threading: the call
leaves its result arm on the stack like copy/append cores). The definer renders
the call through the callee interface; string-result callees declare as
functions. Game 0D57:3E3E renders `L14 := P6912(A0) + ';'`.

## Evidence scrubbing unblocks refinement (TP 7.0)

The shared word/integer refinement failed closed on ~70 over-evidenced offsets
(odd stores are element accesses, in-string stores are string surgery), vetoing
every honest cell. Scrubbing to even offsets in filler/word/integer coverings
lets it succeed: the host declares G31E4/G586A/G586C once, guests qualify. No
census change (their spans wait on chains and tables); attribution advances past
the word_const vetoes.

## LongInt-pair Write values (TP 7.0)

A carved LongInt pushed high word first then low word (`push [hi] ; push [lo]`,
no `cdq`) parses as a long group (probe W1 in probes/py/writelongint_probe.py
banks `Write(F, L)` byte-for-byte); both the chunk and body qualifiers spell
LongInt variables alongside Integer. Game BOMBKI converts 2 chunk statements
(`MASZ ... G021A ...`, `PRZEPUSTKA ... G021E`); demand 252 to 241.

## Signed-byte Write values (TP 7.0)

`mov al, [mem8] ; cbw ; cwd` widens a signed array byte to long (probe CBWCAST
in probes/py/cbwcast_probe.py banks `Write(F, ShortInt(BA[i]))` byte-for-byte
under both toolchains, default and explicit widths); chunk and body qualifiers
render scalar byte cells cast-free for ShortInt cells. Game BOMBKI converts 14
chunk statements; demand 241 to 186 (WriteChar arm included).

## Goto index re-resolution by site (TP 7.0)

Emission-time line indexes go stale across _elide_braces (deletes) and the
num-goto dissolve (inserts); the suffix rule re-resolves dispatch goto positions
by site address before metering. Stale indexes had left converted goto lines
inside the splitter's cut chain, inflating every F5C2 tail past the Error-124
cap and reverting wrong lines. Game BOMBKI converts 27 `if G0564='WYJSCIE' then
goto LF5C2` dispatch gotos; demand 186 to 159.

## Not-equal dispatch goto (TP 7.0)

`je MID ; jmp FAR` after str_eq is `if S <> 'lit' then goto FAR` (probe GOTOP2
in probes/py/gotop2_probe.py banks near and far lowerings); the target needs a
live label for its stacked Pascal definition. The `<>` path yields to COND3's
if-fold when it takes the site and commits goto only on its decline. Game BOMBKI
converts one site; demand 159 to 158.

## Chunk and plain Read/ReadLn (TP 7.0)

`ReadLn(Text, s)` sites convert when the file names a Text variable and the
string names a string variable at maxlen 0xFF, closer-form `Read(Text, s)`
parses through a dedicated recognizer, and bare `ReadLn(file)` renders
paren-less in its plain span (probes RD/RD1/RDBARE). Game BOMBKI converts seven
statements; demand 158 to 141 (read helpers all zero). The old pre-entry chunk
qualifier for the `ReadLn(Text, s)` arm is retired: the unit renderer's rows
cover every converted site, so zeroing it changes neither artifact's output.

## Integer-divide Write values (TP 7.0)

`mov ax, [M] ; cwd ; mov cx, I ; idiv cx ; cwd` widens, divides, and re-widens
(probe DIVW in probes/py/divw_probe.py banks `M div I` byte-for-byte); the
shared grammar gains a `div` group with renderer and both qualifiers. Game
BOMBKI converts one chunk statement; demand 141 to 137.

## Long-mul Write values (TP 7.0)

`mov ax, [I] ; cwd ; mov cx, [L] ; mov bx, [L+2] ; call long_mul` multiplies
Integer by LongInt (probe LONGMUL in probes/py/longmul_probe.py banks `I * L`
byte-for-byte in both orders); the shared grammar gains an `lmul` group with
renderer and both qualifiers. Game BOMBKI converts one chunk statement; demand
137 to 133.

## Chunk string assignment (TP 7.0)

`S := 'lit'` converts in chunks through the shared str_const_assign shape
(probes ASGSTR/MIXU; the same bytes the plain path reads - one shared reading
everywhere, so a same-shaped Insert source does not get its own family).
Span/jump qualification plus ownership hoisting mirror chunk writes. Game BOMBKI
converts one chunk site, OTCHLAN main twelve; no demand change (helper already
zero).

## Code-referenced string runs win ties (TP 7.0)

`mov di` plus push arms loading an address prove game code treats it as data, so
runs containing such starts outrank accidental longer chains in table selection
(the previously accepted preferred_starts channel, fed from a preliminary
disassembly). Nothing new is admitted and unreferenced runs keep their order.
Game BOMBKI demand 132 to 87.

## Small-add imm16 always (TP 7.0)

Ax-register adds/subs take the imm16 form on both toolchains for every
non-negative value (probes ADDENC and the WWIDE2 rerun refute the imm8-only
reading). Game BOMBKI converts three more chunk statements; demand 87 to 78.

## Signed-byte arithmetic Write values (TP 7.0)

`mov al, [B] ; cbw` followed by add/sub immediates widens like the cbw group,
then computes (probe BYTEAR in probes/py/bytear_probe.py banks the forms
byte-for-byte); memorands render through ShortInt. Game BOMBKI converts one
chunk statement; demand 78 to 75.

## Direction-bit dx Write values (TP 7.0)

`mov al, [B] ; cbw ; [shl ax, 1] ; mov dx, ax` plus `mov ax, imm ; sub ax, [M] ;
add ax, dx` stashes the widened byte in dx first (probes DXDIR/DXSHL in
build/tmp/ bank the `(imm - mem) + ShortInt(B)` lowerings byte-for-byte, set-bit
forms included); the shared grammar gains `dxsub`/`dxshl` groups with renderer
and both qualifiers. Game BOMBKI converts all eleven sites; demand 75 to 20.

## Random-minus Write values (TP 7.0)

`N * G - Random(G * 2)` evaluates the call first and threads set-bit sub/sbb
forms with xor-zero extension (probe MONSTR in probes/py/monstr_probe.py banks
it byte-for-byte); a dedicated `randsub` group spans the interior call, and the
body path folds over-long statements through _fold_call like chunks. Game BOMBKI
converts one giant Write; demand 20 to 12, WriteLong residues zero.

## String-variable Write values (TP 7.0)

`mov di, var ; push ds ; push di` string arms spell string variables with no
literal and no drop (probe W678 covered the grammar; only qualifiers lagged);
the narrow 1-arg path stays cs-only. Game BOMBKI converts three WriteLns; demand
12 to 5, Write helpers zero.

## Long-plus-Random assignment (TP 7.0)

`I := I + Random(G * 2)` evaluates the call first, sign-extends the Integer
addend via cwd while the Word Random result zero-extends via xor, threads
set-bit stash forms, and stores low-only (probe MONFREE in
probes/py/monfree_probe.py banks it byte-for-byte cast-free; TPC widens the
mixed Integer/Word pair, probe ARTOP3). Game BOMBKI converts one body site;
demand 5 to 4.

## Long-sub-Random stores in plain pieces (TP 7.0)

`I := I - C + Random(L) - F * ShortInt(B)` evaluates right-first: the byte
product (factor 2-5 from the shift/add pattern) pushes across the call, the Word
Random result stash-combines with the widened Integer side, pop-subtract,
low-only store (probe MONFREE in probes/py/monfree_probe.py banks it
byte-for-byte, cast-free via mixed Word/Integer widening, probe ARTOP3). Shared
part decoders (`_widened_minteger`, `_widened_byteprod`, `_stashed_random`)
compose once in `long_sub_random_assign`; the plain-piece qualifier is the first
plain numeric family. Game BOMBKI converts its monster; demand 4 to 3, Random
helpers zero.

## Piece-wise LongInt chains (TP 7.0)

LongInt `+`/`-` chains fold piece-wise over dx:ax/bx:cx
plus a spill stack (probe LONGEXPR in
probes/py/longexpr_probe.py banks L01-L29): solo-widened
leaves (Integer side with optional const, Word side,
constant, shift product, Random with at most one
decoration, value call, param side), 16-bit fold sides
after Integer calls (same-unit callees and the IOResult
helper fold `call ; add/sub ax, [mem]` before the late
cwd, rendering call-first), stash/spill moves, 32-bit
combines, const tails, and low-only stores to globals or
far var params. Computed `Random(V + C)` limits spell
inside the call; 16-bit `(Random(N) + C)` groups keep
their parens (they force 16-bit eval) while redundant
`(M - C)` parens drop under left-assoc `-`. Full-long
stores stay out (another family owns them).

## Word-result functions (TP 7.0)

Spans ending with a computed local stored and reloaded to AX (`mov [bp-N],ax ;
mov ax,[bp-N]`, probe FUNCRES in probes/py/funcres_probe.py) declare
scalar-result functions; procedures never show the reload. The reload may be
separated from the store by a loop or branch (game 0D57:6779 stores at 6838,
runs its loop, and reloads at 686E). Word and Integer lower identically, so the
rule spells Word (all observed callers zero-extend; the gate guards every
converted caller). Game OTCHLAN declares `function P66A7(A0: Word): Word` and
`function P6779(A0: Word; A1: Byte): Word`. The main chunk path already renders
its call sites; the unit backend now reads the same result map and renders `W :=
P(N) + C` over the shared random_call grammar (probe SIGCALL in
probes/py/sigcall_probe.py), so the parked 0D57 audit source contains
`TPD0CFB.G31DC := P66A7(7) + 80;`.

## Boolean-result functions (TP 7.0)

A body ending with `mov al,[bp-N]` whose same local receives both 0 and 1
immediate byte stores declares `function ...: Boolean` (probe FB in
probes/py/funcres_probe.py; the Word rule is unchanged and procedures never show
the reload). A computed byte kept through AL (`mov [bp-N],al` before the
reload, e.g. a callee's AL result) names the same Boolean result. Game OTCHLAN
declares `function P3645(A0: string; A1: string):
Boolean`; 13ED:3767 and 17C6:0386 match the same idiom. The result is recovered
in the unit callee map. A Boolean call condition (`if F(args) then`, probe
FUNCRES and unit probe BCT in probes/py/boolcall_probe.py) renders through the
call's argument rows followed by `or al, al ; je/jne`; same- and cross-unit
callees share the call map. Scaled string-table elements are valid far arguments
(the shared `str_table_arm`), so 17C6:273F renders both `if TPD13ED.P3645('a',
L1290) then` and `if TPD13ED.P3645('a', G457B[L514 - 200]) then`. Bodies that
pass the shared linear then-block validator convert. A short `or` chain renders
as `if F(a) or F(b) then`: the first call tests `or al, al ; jne body`, the last
`or al, al ; je join` (probe BCT2 in probes/py/boolcall_probe.py; 17C6:1AD0).
Bodies with transfers past the join still stay BASM.

## String-function results as chain operands (TP 7.0)

A string call can be one `+` operand inside a chain (probe R2 in
probes/py/funcresult_probe.py compiles `D := S + F(X) + ';'` to the same copy
definer, call result, append, literal, append, and insert shape; unit probe UC1
in probes/py/uncchain_probe.py reproduces the `push cs` plus near-call form;
game 0D57:5A1A). The call's hidden result pointer stays on the stack after its
user args pop, so the append core consumes that pointer as the source while the
chain's earlier destination survives: `G15DA := G15DA + P6912(L1026) + ';';`.
The chain recognizer now accepts the call-result arm between ordinary arms
(`str_expr_append_calldef`), renders `Pxxxx(args)` through the callee slots, and
claims the trailing literal. OTCHLAN 0D57 rises from 41/49 to 42/49 converted
spans; the unit stays parked, so linked bytes are unchanged.

## Scaled string-table sources in chains (TP 7.0)

A scaled table element can be one `+` operand in a string chain (probe W6 in
probes/py/tableidx_probe.py; game 0D57:1F43). The source arm loads a Word or
byte counter, optionally subtracts a lower bound, multiplies by the table
stride, adds the base, and pushes the DS far pointer. The chain row resolves the
counter name, base table, stride, and element kind through the table layout,
then renders `T[I - lower]` as an ordinary operand. Probe W6 compiles `S := '*'
+ T[I - 200]` to the copy-definer, table-source, append, and insert sequence.
OTCHLAN 1F43 renders `A0 := '*' + TPD0CFB.G457B[L1038 - 200];`; 0D57 rises from
42/49 to 43/49; the unit stays parked, so linked bytes are unchanged.

## Pointer-table Copy sources (TP 7.0)

A pointer-table field can open a `Copy` chain, not only append to one: `L832 :=
Copy(G3048[L782]^.F0009, L774, 1)` (probe ptrfield_probe.py PT1/PT2). The
definer's source part is a full pointer-table field tuple, so the chain row now
resolves it through the pointer-table model instead of the `(kind, value)`
string arms; the destination then checks its declared capacity as usual. The
converted tail drops the last copy core from the 0D57 census.

## Multi-arm table string chains (TP 7.0)

A chain can open with a scaled table element and continue with more table,
variable, and literal arms (probe EXPR9 in probes/py/strexpr_probe.py;
17C6:1AD0). The first arm still lowers through the copy definer; every later arm
appends. The recognizer now accepts a table arm at both the definer and the
tail, and the scaled-table grammar adds Word counters loaded into DI with `shl
di, 1` (factor 2) or `mov si, di ; shl di, 1 ; add di, si` (factor 3). The 1AD0
chain renders as `G46D0[L1281].F0006 := K0000[G586A] + K002E[G586C] + L1024 +
K005B[W5870] + ';'`.

## Folded record-string equality (TP 7.0)

`if T[I].S = 'literal' then` on a 1-based record array lowers to the scaled arm,
a code-literal pointer, the equality helper, and an inverted `jne`/`je` (probe
EQB in probes/py/tableidx_probe.py; 17C6:1AD0). The condition row resolves the
folded field through the record layout and checks the string capacity, so it can
also write the field after the test. `TPD0CFB.G46D0[L1281].F0006 = 'le345;'` and
the `ld345;` rewrite convert through this row.

## Absolute data views park complete units

Low DS tables and counters below the modeled host block can be named as
unit-local absolute aliases (`K0000`, `K002E`, `K005B`, `W5870`) so the audit
source reads naturally without allocating bytes. Turbo Pascal only accepts those
views as `segment:offset`, which compiles to ES-relative accesses, not the
artifact's direct DS form. A complete conversion that needs such a view
therefore keeps its original OBJ and the full source rides the wrapper's audit
comment (`Full reconstruction parked: N/N spans convert; absolute data view`). A
uses cycle between the host and a guest no longer parks: the guest's edge to the
host rides the implementation section (the host calls the guest, so an interface
edge both ways is a circular unit reference, Error 68), and the compiler
resolves that pair (probe `probes/py/hostcycle_probe.py`). 13ED (15/15)
therefore compiles in the default bundle. A parked unit also has to keep the
unit-base public that linked OMF objects reference (`TPDRxxxx`); a source TPU
does not export the wrapper's `procedure TPDRxxxx; external;` name. A
source-emitted unit can supply the same segment base by renaming an unobserved
public entry (`13ED:P3A1E` becomes `TPDR13ED`), which moves no code. The opt-in
per-owner path (`TPDECOMP_PER_OWNER_LINK=1`) uses that alias plus a data-only
wrapper for a parked block owner; it links 13ED under TPC 7.01. Per-owner
sources declare the foreign filler bytes inside their own carved block, with
G5A02 linking at ds:5A02h. Source emission waits on byte-equal links: 17C6
(11/11) and 0D57 (49/49) link their verbatim OBJs (zero diffs) with the full
source in the wrapper's audit comment; 13ED (15/15) compiles and links at its
original paragraph with zero masked diffs and keeps the unit-base external
through the alias.

A DS-relative prototype for those low tables now exists: `low_data_unit_source`
builds one data-only unit whose packed variant record overlays a `Bytes` image
and one-based string views. TPC places the typed constant at ds:0002h, and the
lower-bound fold makes the linked code address the original base
(0000h/002Eh/005Bh) with direct DS operands; the probe
`probes/py/lowunit_probe.py` checks the data and all three folds. It is wired
into the bundle as TPDLOW (see Main string evidence above). Source-emitting 0D57
with it exposed two source gates: var-string empty clears now render `''`
instead of an Integer assignment, and the main's `call P6877` still needs the
unit's extra near public exported.

## Cross-unit function calls in expressions (TP 7.0)

A far call to a recovered Word-function entry with one pushed word renders as
`F(N)` inside assignments: `W := F(N) + C` (any addend incl. bare) and `L := L -
F(N)` (LongInt pair). Probes SIGCALL and SIGCALL2 bank all members byte-exact
with user callees; recovered interfaces flow from unit builds into interface
synthesis (stock first) and the unit renderer's call-result rows. Game OTCHLAN
converts nine P66A7 sites; the rest wait on frame/index models. The old
pre-entry chunk qualifier for the `W := F(N) + C` arm is retired: zeroing it
changes neither artifact's output.

## Byte cells in the shared record (TP 7.0)

A byte-width data reference names a one-byte cell: the carve splits the host's
filler gap at the offset and the guest spells `TPD0CFB.B1749 := 3;` instead of
leaving the access numeric. A byte cell has no alignment rule (a word cell
does), so a byte store at an odd offset still names a cell; a byte note inside a
cell the string, table, record or pointer model already owns drops instead of
splitting it, and a wider kind wins over a byte note on the same offset. Game
OTCHLAN: 0D57's twenty-two byte references and 17C6's eighteen now name cells,
and with the low string tables coming from the shared low unit no guest spells
an absolute data view any more.

## Value-string parameter prologues (TP 7.0)

TPC's own copy of an open-string value parameter into its frame temp (probes
V1/V2 in probes/py/valstr_probe.py: the DS/ES setup, one `lds`/`rep movsb` copy
per parameter, and the DS restore) drops from the source, so the recompiled unit
carries one copy where the original bytes used to sit beside a second generated
one. The prologue must open the body and name every open-string value parameter
(TPC copies even an unused one), and its temp depth still records the parameter
for the temp references below. A lone capped copy drops the same way at its
bare temp depth, one word deeper under a Word function result. A copy outside
the body - a pre-entry span - keeps its bytes.

## Parked callee interfaces and scalar var arguments (TP 7.0)

A partial unit publishes the recovered interfaces of its failed spans as well as
its converted ones, so a cross-unit call can render against a callee whose body
still pools to BASM. A 4-byte far slot is classified `var Byte` when every
store-through accesses a byte (probes V3/V4 in probes/py/valstr_probe.py: the
callee uses `mov byte ptr es:[di]` and `retf 0xc`; the caller passes frame-local
flags with `lea` plus `push ss`). Such scalar `var` pointers name frame locals
or globals of the matching Byte/Boolean/Word/Integer/Text kind; a literal never
stands for a `var` slot. Game 13ED:3466 publishes `(A0: string; var A1: Byte;
var A2: Byte)`, so 0D57:0FC7/3F97 call it as `P3466('targowanie', L1572,
L1573);`. OTCHLAN 0D57 rises from 44/49 to 46/49; the unit stays parked, so
linked bytes are unchanged.

## Word function results in Write (TP 7.0)

A Word-valued function call can be one Write/WriteLn argument. TPC pushes the
call arguments, synthesizes the return segment with `push cs`, calls the
function, then zero-extends AX (`xor dx, dx ; push dx ; push ax`) into the long
Write core (probe WCall in probes/py/writewordcall_probe.py). The Write grammar
now accepts that word-call group when the callee has a recovered Word result and
named slots, renders `Pxxx(args)` through the same argument rows as ordinary
calls, and claims any literals in those arguments. Game 0D57:0C13 renders
`WriteLn(G5A02, '[', P6779(L260, 1), ' ', P6779(L260, 2), '] ', ...)`; 0D57
rises from 46/49 to 47/49 and linked bytes stay unchanged.

## LongInt constant assignment (TP 7.0)

Two adjacent `mov word ptr` stores to a joined pair's halves spell `L := N` with
the signed 32-bit value (probe LCONST). Reads in plain pieces, chunks, and the
body; the carver owns the join (only load-backed pairs join - consecutive pushes
also spell adjacent word arguments, so push-only proves nothing). Game OTCHLAN
fuses six inits, converts the 30E2 long-sub call on the joined pair, and unlocks
four Write conversions on it.

## Chunk-cond literals hoist on ownership (TP 7.0)

A converted chunk string-compare site names its literal in the Pascal statement,
so TPC pools the record; a `db` copy would double it in place (BOMBKI's `03
'SYF'` and `08 'GARNITUR'` landed right after the `TPD_CODE_PREFIX_00` prologue,
shifting every later main byte). `_owned_cond_literals` shares the `mov di` +
`push cs` namer scan with the chunk-write helper: a literal drops only with
every namer inside a converted chunk-cond range, so records shared with raw
sites stay listed. BOMBKI drops 37 record copies (SYF/GARNITUR plus the
CZLOWIEK..CZAROMIL, ZABIJ, PATRZ and LISTA runs); TPC regenerates each at its
original offset.

## Label-sharing goto pairs fuse back to and chains (TP 7.0)

The original compiler threads every false branch of `if (A) and (B) then S`
directly to the common end, while the render's goto form costs an inverted skip
plus `jmp L` per rung (the GOTOP lowering). Adjacent `if C then goto L;` lines
before a structured header whose label follows its body fuse back into one
parenthesized chain (`_goto_pair_fusion_at`, `_negated_condition`): each
condition flips operators outside quoted literals and or-chains decline. Probe
ANDPAIR (probes/py/andpair_probe.py) banks the direct lowering for numeric
`<`/`<=` ladders, equality pairs, string-compare pairs, and triple chains - all
branch straight to the common end, never skip-plus-jump. BOMBKI fuses 27 rungs;
the label definition line stays for other jumpers and `_drop_dead_plabels`
removes true orphans. Three sibling shapes ride the same machinery: a head
wrapper keeps its braces and only the inner run drops (`if H then begin <run>
<region> end;`
- the head line carries the conjuncts); `if C then goto A; <asm jmp B>; A:`
  folds to `if <neg C> then goto B;` (the split lowering's short jump past the
  kept near jump); and `if X then goto L1; if Y then goto L2; L1:` folds to the
  and-goto `if (<neg X>) and (Y) then goto L2;` (probe ANDGOTO banks the direct
  false branch plus the last conjunct's jump). A head-less run followed by a
  region before its label inserts one `begin`/`end;` pair (`_elide_braces` never
  leaves needless braces there). Every candidate first passes the direct-branch
  guard: the converted row's original bytes must end in a jcc, so a genuine goto
  source (its own `jcc skip; jmp` bytes inside the row) never fuses.

## Regenerated epilogues drop from checked pieces (TP 7.0)

A `{$S+}` statement piece regenerates `pop bp; ret` after its body (the span's
own RET was trimmed at the piece end), so a kept original `pop bp` line doubles
it. The checked-piece pass drops that line when it is the group's last spanned
line and the data byte right after its span is the trimmed RET (`C3`); plain
pieces already lost their epilogue to _mark_plain, and any other `pop bp` is
body code the appended epilogue does not cover. BOMBKI drops nine doubled sites,
the first clean one at main:1404h.

## Empty-literal length tests (TP 7.0)

Zero tests on a string's length byte render as the empty literal instead of
`Length()`: `Length(S) = 0` becomes `S = ''` (skips with jne) and `Length(S) <>
0` becomes `S <> ''` (skips with je), exactly the `Length()` rows (probe LEN2 in
probes/py/condidiom_probe.py rounds; `Length(S) > 0`/`<= 0` skip with jbe/ja and
keep the Length() spelling). BOMBKI and TPD129D convert three sites
byte-neutrally.

## LongInt compares in the main pre-entry (TP 7.0)

The hi:lo LongInt if recognizer (disasm.long_cond) took priority over the short
mem form in the main's pre-entry site scan (the units' scan already used it):
the shape's leading `cmp hi ; jcc` pair also matched a plain bodyless compare,
which stranded the idiom as assembler bytes. Long rows get no goto twin (they
carry relation names, not mnemonics; the shape is consumed whole), and the
internal rung target sits at the shape's end so the label veto never fires.
BOMBKI converts one site (`if G021E <= -10 then`, the `cmp -1 ; jl ; jg ; cmp
-0Ah ; ja` shape) byte-neutrally; 18 further long sites qualify but keep their
bytes where the emitter declines.

## Comment controls (TP 7.0)

`[output] comments = no` suppresses every explanatory `{ ... }` note (headers,
region notes, instruction notes, var comments) without touching bytes,
declarations or the `{ patch ... }` audit markers. The module-level
`reconstruct.set_comments` toggle gates the same paths for library users;
`comments_enabled()` reads it. Unit reconstructions carry the same notes: the
file header (source basename + version from `reconstruct.set_source_context`,
set by `reconstruct_bundle`), the `{ ds:XXXXh }` / `{ unreferenced gap ... }`
var comments, and the `{ <insn> -- reason }` notes wherever `db_note` keeps an
instruction as data. Parked units wrap their text in an audit comment, so
`_audit_comment` substitutes both brace kinds (`{`->`[`, `}`->`]`, counted in
its banner) and the wrapper stays one balanced Pascal comment.

## ShortInt byte-run reading (TP 7.0)

A dense byte run is read as independent scalar cells by default
(`scalar_bytes`): runs up to 32 bytes declare per-cell names, and unreferenced
holes inside the run stay fillers. The compiled bytes are identical under either
cell kind because every use has a kind-neutral spelling (probe
cellkind_probe.py: `Byte(cell)` equals a Byte cell's unsigned compare; bare
ShortInt equals the casted forms for Random arguments, byte-vs-Integer compares,
RMW stores and equality). Each referenced cell is therefore ShortInt unless
airtight unsigned compares plus cbw uses strictly outnumber the signed evidence,
in which case it is Byte; no signedness evidence keeps ShortInt. `[output]
scalar_bytes = no` keeps small runs as arrays: a run with any short cell becomes
`array[..] of ShortInt`, otherwise `array[..] of Byte`. `[output]
conservative_bytes = yes` restores the all-Byte reading with its casts. All
three spellings compile byte-identically; SCAST and BYTECMP pin the signed-jump
and cast equivalences.

## Pre-entry word arithmetic (TP 7.0)

`G := G +/- N;` and `G := A +/- B;` over the `word_arith_assign` shapes (`mov
ax, [src]` plus add/sub immediate, inc/dec pair, or same-shape variable addend,
then `mov [dst], ax`): the unit renderer's `word_arith` row renders one
statement per site, both ends modeled word/Integer variables, constants signed
by the destination kind (probe ARTOP), variable addends same-kind (mixed pairs
widen, probe ARTOP3). BOMBKI has 110 raw pre-entry shapes and 69 convert - the
byte-cell body's counter included; statements recompile to the same bytes, so
the diff ledger is unchanged (23411) while the render loses 269 asm lines (2080
-> 1811) as converted pieces also qualify as plain. The old pre-entry chunk
qualifier for this family is retired: zeroing it changes neither artifact's
output, since the unit-renderer splice covers every converted site.

## Trivial pre-entry shapes (TP 7.0)

The remaining trivial spellings convert in the main's procedures through the
unit renderer, every arm probe-backed: `G := N` over word_const_assign (probe
wordasg; the value signs by the destination kind like the body arm, joined
LongInt cells decline), `Bxxxx := N` over byte_const_assign (probe BYTEMATRIX;
modeled scalar byte cells only - `_byte_cell_names` supplies the names), `G :=
0` over word_zero_assign (probe ARTOP), `A := B` over word_copy (probe WC), and
`L := 0` / `L +/- C` / `L + V` over long_arith_assign (probes ARTOP/ARTOP2, a
variable addend sharing the shape's extension kind). The multi-op expression arm
stays a pre-entry chunk row. BOMBKI converts its startup constant run (the byte
cell included), coin-counter bumps, copies and monster-death zero stores with
the diff ledger unchanged. The old merged chunk family for these arms is
retired: zeroing it changes neither artifact's output, since the unit-renderer
splice covers every converted site.

One structural guard rides along: a statement makes its piece a `begin...end`
procedure, and an `assembler;` piece must not gain its first statement from
these families - the mode flip re-encodes its asm-local labels as Pascal ones,
turning short jumps near (OTCHLAN's head piece held one byte-store site and grew
16 bytes, moving its Crt1 link paragraph up one). `_unshape_asm_only_span_stmts`
dissolves shape statements (see `_Line.shape_insns`) back to their instructions
inside spans that hold no other statement and lie outside the plain set, so the
flip never happens; OTCHLAN's layout pins hold and its small remaining delta
over the baseline is the known unit-data placement divergence, shared with every
other converted family there.

## Trivial jumps and re-run fusions (TP 7.0)

A jump whose target carries a Pascal label in its statement part converts to a
`goto Lxxxx;` statement: BASM jumps and gotos re-encode identically (probes
V1/V2/V3 and LP2: short stays short, near stays near with the exact
displacement) and the original bytes came from a TPC-compiled goto in the same
layout, so the ledger holds while the asm block disappears. The asm form stays
for labels that also carry calls, jumps TPC would shorten (`shortenable_jump`),
jumps inside `assembler;` pieces (the mode flip would re-encode their asm-local
labels) and pairs a new statement cut would sever (Error 82). The conversion
unlocks the label-sharing pair machinery on the promoted jumps: re-running
`_fuse_and_ifs`/`_fuse_then_begin` on the final parts rewrites the goto ladders
into the original's nested shape (BOMBKI's 873Eh ladders), and the main diff
ledger drops from 23411 to 22315 in one step (OTCHLAN 40632 -> 40573, its layout
pins untouched). BOMBKI converts 14 lone jumps, OTCHLAN 149.

## Multi-op word expressions (TP 7.0)

The chunk families take whole arithmetic chains: `G := 10 * A + B`
(constant-first mul), `G := G + A + B - 5` (multi-term chains), `G := A * 2 + G -
3` (doubled term), and the one-op forms the shorter arms do not take (`A * B`,
`A * 2`). Probes EXPR/EXPR2 in probes/py/expr_probe.py and expr2_probe.py bank
every spelling: TPC reorders a leading `+` constant onto the variable (`10 + A`
compiles variable-first), so the recognizer admits an imm first term only onto
`mul`. Same-kind operands only: a mixed word/integer chain widens to 32 bits
(probes ARTOP3/EXPR2), constant addends sign by the destination kind, and a
variable term must share the destination's kind. BOMBKI converts the four pasted
bodies (the counter bump, the training chains, the doubled-term stores) with the
diff ledger unchanged at 22315.

## Long-cond guard twins and the long residue (TP 7.0)

The long rows' goto twin landed: a long row whose body opens with a transfer
(the guard-chain idiom `if L rel C then goto J;`) now carries the taken-meaning
twin naming that transfer's target (`_cond_jump_targets` supplies the body
jump), so bodies with transfers convert where only the structured path used to
decline. Probe LONGTWIN in probes/py/longtwin_probe.py banks every relation's
cascade plus the transfer; rows without a body transfer keep the structured
header alone. The residue the TODO tracked is gone in practice: all 18 BOMBKI
long rows (the 873Eh ladder among them) convert structurally after the
trivial-jump conversions let the re-run fusions restructure them; the far LN10
forms ride the same structured path.

## Trivial far calls in the main (TP 7.0)

The main's chunks now convert trivial far calls to Pascal statements (`P022B;`,
`P0046;`, `P00FA;`, `ClrScr;`), not just the body: BOMBKI renders 168 call
statements where 76 asm `call` lines stood, with the diff ledger unchanged
(22315). Signature-backed entries keep the extracted-signature checks;
signature-less game-unit entries convert on shape alone the way the units do
(`custom=True`), but the bridge confirms the arity against the callee's active
interface: OMF-backed units declare their externals bare, so
`project.reconstruct_bundle` routes a mostly-zeroed copy (`bridge_ifaces`) at
the main's check; hot and unanimously-evidenced entries keep their sharpened
arities (see `hot_cross`), so argued calls land there too (the units' own rule:
a caller may push a word at a routine that takes none). A preceding `push`
declines the shape (adjacent setup belongs to the call). The conversions carry
`shape_insns`, so `assembler;` pieces dissolve them back to `call Pxxxx` exactly
as the fallback arm would (note-bearing far relocs dissolve to their db bytes),
keeping OTCHLAN's byte diff at its 40573 baseline.

## Single-file output

`--only-main` is not a separate mode: the CLI builds the whole bundle and writes
only its main program file (cli._main_program_text). Inputs the bundle does not
take (TPUs, TP 5.5) reconstruct on their own through reconstruct().

## Library data ownership in the shared record (TP 7.0)

The shared host record must tile the original data-segment layout. Two ownership
rules drop bytes from it (`_undeclared_data`): standard files (Text offsets
pushed as file operands but never Assigned or opened - the runtime pre-opens
Input/Output) and foreign-unit data (offsets a library segment references when
no application unit does). The second rule applies only where the library
actually carries data. The System unit's stock code embeds its message strings,
and a linear decode of the bytes `00 2e 0d 0a` inside one of them reads as `add
byte ptr [0xa0d], ch`; that single hit used to withdraw the whole 8EAh gap at
ds:031Ch..0C06h, moving every cell behind it 8E6h low. `_undeclared_data` now
takes the System paragraph and the block `_system_data_range` measures and keeps
only references inside it, so out-of-block decodes never withdraw a filler; a
library without a measured block (a demoted Crt) keeps the plain rule. OTCHLAN's
default link declares `F031C` (2282 bytes), the data segment reaches the
per-owner size, and every ledger row improves; BOMBKI's byte-exact link is
unchanged because its 068Eh gap drops on the demoted Crt's own references.
test_otchlan_host_declares_the_unowned_gap pins the gap.

The default link treats the System's data block the same way as the per-owner
link: `_trim_system_items` removes its cells from the synthetic record,
`_system_aliases` turns referenced RandSeed cells into `array[0..1] of Integer
absolute System.RandSeed` (zero storage, original ds operands), and
`_clip_var_carve` opens the carve at the System boundary. The clip is
best-effort in the default model - an unclean clip leaves the unclipped carve in
place - while the per-owner link still drops to a single host. The trim's
boundary filler is only emitted at or above the record's base (its first
declared item, where TPC places it): a filler below it would shift every cell
up, which is measurable on BOMBKI (System span 0002h..0050h, base 0052h).

The runtime's standard Input/Output pair is measured per run rather than
hardcoded. `_standard_pair` takes the pair shape: two Text-kind model items
exactly one Text stride (256 bytes) apart that application code only ever pushes
as file operands, never Assigns directly and never addresses as data - the stock
System declares Input at var-block offset 0000h and Output at 0100h, so such a
pair is its own. `_undeclared_data` adds it to the skipped text entries even
when a library segment opens it (OTCHLAN's Crt init does), and the measured
offsets land in `STANDARD_FILES`, which the statement converters consult to
render the files implicitly (`WriteLn('x')`, `ReadLn(s)`); every top-level run
sets it, so no render inherits another program's offsets.

## Byte cells as scalar variables (TP 7.0)

Byte runs no longer masquerade as arrays. The synthetic `B024C[i]` arrays were a
modelling artifact: constant-index accesses are indistinguishable from adjacent
scalars, so the cells read and render as independent scalar variables (the
B024C[9] and B024C[17] sites render as plain scalars). Runs up to 32 bytes now
declare per-cell scalars with their own names (`B0255`, `B025D`, ...) and their
layout is unchanged (consecutive one-byte globals need no alignment, so the
odd-start rebase applies only to the array buffers). Larger runs stay arrays -
they are layout buffers. Cell kinds come from the evidence and minimize casts:
the compiled bytes are identical under either declaration because every use has
a kind-neutral spelling (probe cellkind_probe.py: `Byte(cell)` equals a Byte
cell's unsigned compare; bare ShortInt equals the casted forms for Random
arguments, byte-vs-Integer compares, RMW stores and equality), so each cell is
ShortInt unless unsigned compares strictly outnumber signed plus cbw-widened
evidence, in which case it is Byte; ties and cells with no signedness evidence
keep the ShortInt default. Kind evidence spans the whole project: the bundle
hands the unit spans' instruction streams to the model (`kind_code` in
`_var_items`; the layout still comes from the main model, since widening that
re-carves the bundle and drops source units), so a compare inside a unit counts
toward its host cell's kind, and a unit-only byte reference keeps that cell
named instead of letting it fall into a hole. Unreferenced holes inside a scalar
run stay fillers (`F025A` in BOMBKI, not a `B` cell). With the unit-side
byte-add-word render also made kind-aware, the render carries zero
`ShortInt(...)` casts across BOMBKI's main and units and across OTCHLAN's files.
BOMBKI's cells settle at 21 ShortInt / 3 Byte (test_byte_cell_inventory).
`[output] conservative_bytes = yes` restores the all-Byte reading, and `[output]
scalar_bytes = no` keeps small runs as arrays - both spellings compile
byte-identically. The byte-fed register rows, the byte-fed Random-add row and
the byte-cell self-arith rows accept both kinds, the redundant `ShortInt(...)`
casts drop for shortint cells, and unit goto targets that no shape starts now
render their label definition in place (the definition existed only at statement
starts before, so a committed goto could dangle - Error 82). Measurements:
BOMBKI 22315 (unchanged), TPD129D 0 diffs at 0 asm lines, OTCHLAN 40568 (was
40573, -5), Crt1 pin 0x1B57; the flip itself is byte-neutral now (it regressed
25491 bytes while the cells were array elements).

Near `and`-chain heads render naturally. A string compare condition whose direct
inverted jcc misses rel8 compiles as the pair `je +3; jmp JOIN`; the render used
to keep that transfer as `db` data (BOMBKI's first asm block, `db 0E9h, 7Dh,
00h`). The pair is TPC's own compact chain lowering and appears exactly when the
inverted jcc misses rel8 (probes V15/V16 in probes/py/vn_chain_probe.py sweep
the boundary at 124/125 and prove the fused and nested spellings byte-identical
at every size), so the chunk string path now emits the natural statement whose
block runs to the transfer's target: the compiler regenerates the whole head.
Nine BOMBKI pre-entry db-note sites drop to six this way (the three
string-family chains plus the PATRZ PLAKAT/UCIEKAC/LISTA/WYJSCIE heads); OTCHLAN
keeps compiling with its ledger untouched (the head's skip-target labels stay
emitted: suppressing them disturbed the LAFEA-class label machinery, so the
text-level fusions simply veto in the seams there).

The plain pieces carry the same heads and now convert the same way: the plain
string path gained the je-over branch, so the 3E8Eh/4F53h/548Ah/68BCh heads
(BOMBKI's `jmp 0x3f2a`, `0x501a`, `0x5650`, `0x745c` db transfers) render as
natural chains too. The pre-entry db-note sites drop 9 -> 3 (only the numeric
je-over rungs remain: 2A4Ah, 2AE7h, 745Ch), while every ledger holds (22315
diffs, OTCHLAN 40568).

Widened byte expressions render natively. `B := B + W op C` and `B := B + W * 3
op C` (ShortInt destination, Integer addend) compile to a
load/cwde/add/tail/store run whose reverse-ModRM forms (`8B F0` mov si,ax, `8B
D0` mov dx,ax, `03 C2` add ax,dx) were once read as a foreign compiler's
fingerprints. Probes AR1/AR6/AR7 (probes/py/vn_modrm_probe.py) falsified that:
the natural Pascal expression emits exactly those bytes, while a Word addend
compiles a different chain (AR6) and an asm spelling gets the canonical `89
C6`/`89 C2`/`01 D0` (AR5). The `byte_expr_word` family now converts the two
assignment sites (BOMBKI 2A76h `B025D := B025D + G018C * 3 - 9`, 2B0Dh `B0258 :=
B0258 + G018C + 1`) inside the chunk path, byte-neutral in the ledger (22315).
Five reverse-ModRM uses remain inside compare/other expression contexts (their
own families).

Two fusion fixes ride along. The head-less arm of the goto-pair fusion tolerates
trailing closers between its region and the label (a near-chain wrapper closes
after its tail: the braces the fusion inserts nest inside them), and a
db-fallback transfer now carries its target on the line (`_Line.jump_target`)
instead of only in the note comment, so comment-free renders stay code-identical
(the goto/jmp merge no longer reads note text).


A real array hidden here with no byte cost: a run is only the set of ADJACENT
cells referenced by constant ds offsets, so a genuine byte/ShortInt array whose
accesses all use constant indices is indistinguishable from independent scalars -
the layout is identical (one-byte globals never align) and every access
compiles the same, so it would be spelled as scalars. A real array accessed
through a variable index has an indexed addressing mode the model never collects
as a byte ref; such a use is not convertible through the scalar model (it
renders as asm/data, bytes exact), and an array-based native conversion would
decline for runs <= 32 bytes. No such instance is modelled: all collected byte
accesses are constant offsets, and the large runs (OTCHLAN's 208-5464-byte
buffers) stay arrays.

Word-destination subtractions render natively. The level-up body's two remaining
asm blocks were natural assignments whose codegen keeps the dx-saved shortint
term - `mov dx, ax` before the word load and `sub ax, dx` in the accumulator
tail, reads once mistaken for a foreign compiler's fingerprints. Probes
SB1/SB2/SB5/SB8 (probes/py/vn_subprobe.py, 7.0 and 7.01 identical) bank the
spellings against the artifact's blocks byte-for-byte: `G := G - 735 - B` (the
constant first) and `G := G - 2 * B - 735`, while `G := G - (735 + B)` adds the
constant before the save (SB3/SB4) and `G := G - B - B - 735` loads the cell
twice (SB7). The `word_sub_byte_assign` detector plus a chunk qualifier render
the four tail orders, so BOMBKI's level-up body now spells `G01D4 := G01D4 - 735 -
B025C;` and `G01D4 := G01D4 - 2 * B025C - 735;`, byte-neutral (diff tool
21299, ledger 22307). The scaled-difference shape rides the same wiring plus a
body-path branch: `G019C := G019C - (G0182 - G0062) * 10` (probes WT1-WT3 in
probes/py/vn_wordmul_probe.py: the difference-first and scaled-first spellings
compile identically, and a kept-low-word variant stores instead of subtracting).
BOMBKI's reverse-ModRM db notes now stand at zero (OTCHLAN's asm-form pieces
keep their own, unrelated to these families).

Or-of-ands compound ifs render natively. BOMBKI's 872Eh pre-entry piece is one
compound if - an `or` of `and` disjuncts feeding a shared body (the level-up
block) - not a goto ladder: probes OR1-OR4 (probes/py/vn_orofands_probe.py, 7.0
and 7.01 identical) compile each disjunct as a direct false exit to the next
disjunct plus a direct `je` into the body, exactly the artifact's two-byte
pairs. disasm gained `byte_arith_test` (the computed guards `B + N` and `B + N +
B`) and `or_ands_chain` (linear guard walk of `num_cond`/`byte_arith_test`
tests, per-guard true/false classification, disjunct segmentation,
body/end/length); the unit renderer's `or_ands` row renders the multi-line
header plus body through `or_ands_text` (newlines inside the statement are
irrelevant to the compiler, so each line stays within the listing width). The
old pre-entry chunk qualifier for this shape is retired: zeroing it changes
neither artifact's output. The same walk covers the mixed far/near `and` head -
a join past short range from the first guard only (`cmp ; jcc +3 ; jmp JOIN`
followed by direct rungs) - when a guard's false edge moved through a transfer,
which is the one shape the plain if machinery cannot spell (probes MX1/MX2 in
probes/py/vn_mxchain_probe.py, 7.0 and 7.01 identical: the first rung keeps the
two-jump form, the later rungs stay direct). That converts BOMBKI 29C1h, 2A5Eh
and 7826h and thirteen OTCHLAN sites byte-neutrally; the `je-over` single heads
(BOMBKI 73CAh-class) are NOT covered - their tried extension nested against the
string-cond family's body spans and moved diff bytes (see analysis-log), so they
keep their db note. The doubled threshold must be spelled `B + 735 + B` (OR8/OR9
compile the artifact's dx-save double-load; `2 * B + 735` compiles a
six-byte-shorter `shl ax, 1` run, OR5, and `B + B + 735` accumulates in the
other order, OR6). The artifact's far last-disjunct false exit produces TPC's
jump-on-true plus jmp-false forms; the natural source regenerates them. BOMBKI
873Fh..8BA3h now links byte-identically (the diff tool's first run moves 0873Fh
-> 08BA4h; ledger 22315 -> 22307, diff tool 21307 -> 21299), bare gotos drop 9
-> 7 and two const conditions leave the non-or `if` tally. The piece's level-up
body keeps two asm blocks for its subtraction expressions (4 reverse-ModRM db
notes) and the OBLADOWANY tail keeps 2 more: a separate family. A scan of
BOMBKI's and OTCHLAN's pre-entry code finds exactly one site (BOMBKI 8738h);
OTCHLAN has none.

Output decisions moved into the configuration file. The CLI's per-rendering
flags (`--no-comments`, `--conservative-bytes`, `--byte-arrays`,
`-s/--system-names`) are gone: their decisions, plus the ledger's toolchain
preference, live in `tpdecomp.ini` beside the package, and `--config PATH`
replaces that file for one run (unset keys keep the built-in defaults, so an
absent file behaves exactly as before). `tpdecomp/config.py` parses and
validates the INI - `configparser`, since the package supports Python 3.9 and
has no TOML reader - and reports unknown sections or keys, non-boolean flags,
and unknown or empty toolchain lists as errors naming the file. Loaded values go
through the existing process-wide setters (`set_comments`,
`set_conservative_bytes`, `set_scalar_bytes`, plus the new
`set_unused_byte_type`, `set_drop_padding` and `ledger.set_toolchains`), so
library callers keep controlling the same state directly. `unused_byte_type`
chooses the one-byte filler spelling (`shortint` selects ShortInt, the default;
`byte` selects Byte); `drop_padding` (default yes) removes only exact alignment
fillers and only from asm-free output, leaving the byte-perfect link gate in
charge. Default renders are byte-for-byte unchanged, and a test pins that the
shipped file spells out exactly the built-in defaults (drift would silently
change every run).

Jumps to a procedure's exit render as `Exit`. TPC lowers `if cond then Exit;`
and `if cond then goto L;` (L the procedure's own end) to the same
jcc-over-transfer pair into the epilogue - probes YG1/XP1 and ZA/ZB in
probes/py/exit2_probe.py and probes/py/exit3_probe.py, on both recorded
toolchains: `je +3 ; jmp EXIT` with the transfer's size following the distance,
and a far-join nested if lowers identically. Three surfaces convert:
`_rewrite_exits` spells every emitted `goto`/`if ... then goto` whose target is
a regenerated epilogue (the main block's peeled glue, any span's `pop bp; ret`)
as `Exit;` with `_drop_dead_plabels` removing the orphaned label;
`_qualify_chunk_exit_pairs` renders the free-standing `cmp ; je +3 ; jmp EXIT`
guards (num_cond's fused je-over tuple) as `if <inverse> then Exit;`; and the
string heads' je-over branches fold their far-join bodies the same way (`if S =
'x' then Exit;` with the body unindented). The near-join guarded blocks keep the
nested spelling: TPC emits a bare two-byte jcc there, so an Exit rewrite would
add the transfer (probe XP2 vs XP3X). BOMBKI's main `WYJSCIE` family (27 rows),
the four numeric pairs (5494h/5728h/5C40h/7C2Ah) and 13 string heads now read as
early exits, byte-neutral (diff tool 21299, ledger 22307); the unwrapped bodies
drop the BOMBKI ratio pin to 2621/1318.

Single-statement bodies drop their begin-end block. `_elide_begin_end` existed
for the main body (probe COSTBEGIN: `if c then S;` and `if c then begin S; end;`
compile byte-identically, the bare form meters one statement instead of three);
it now also runs on the pre-entry pieces, where the emitted headers are already
fused (`then begin`), so the pass learned that form: the header keeps the line
with the block keyword stripped and the closer drops. Applies to `then`, `do`,
`else` and case-arm headers alike, only for a lone leaf statement (never an `if`
with a dangling-else risk or an asm run); `goto` and `repeat`/`until` leaves
qualify, the bare goto row being the shape the pair fusions read, and the pass
runs after the asm-to-goto conversion so a lone `goto` body elides too. The
`[output] elide_begin_end` key picks the layout: `none` keeps the block,
`same-line` (the default) joins the statement onto its header while the line
stays under 127 columns, `next-line` drops it and keeps the statement on its own
line (the join carries the dropped line's metric facts, so the statement split
sees the same code). All three are byte-neutral (diff tool 21299, ledger 22307);
BOMBKI's `then begin` headers drop 404 -> 262 at the default and the ratio pin
is 2180/1318 (CLI 62.3).

## Word and Integer defaults (TP 7.0)

A word reference declares Integer by default; Word is emitted only when airtight
unsigned evidence forces it: a direct `cmp word ptr [X], imm` feeding
ja/jae/jb/jbe, a load feeding `xor dx, dx`, or an unsigned `mul`/`div`
word-memory operand. Signed evidence (jl/jle/jg/jge, `cwd`, `imul`/`idiv`)
outranks the unsigned note when both appear, so a cell used both ways stays
Integer and the unsigned row declines or casts. The evidence spans the main
stream plus the decoded unit spans (`_var_items`'s `kind_code`), so a unit-only
signed or unsigned use classifies the shared cell. Unit-evidenced filler cells
with only the generic 2-byte shape (stores, copies, Random limits) carve Integer
too; `refine_global_items` receives the airtight unsigned set and keeps Word
only there. Equality and store-only cells therefore read Integer.

ShortInt equality literals past 0x7F are spelled as their signed value instead
of casting the variable: `if B0262 = -125 then` rather than `if Byte(B0262) =
131 then` (both compile to the same cmp imm8 plus je). Unsigned ordering on a
ShortInt cell still takes `Byte(cell)`, or the cell is Byte when the unsigned
evidence dominates. Probes SCAST/cellkind_probe cover the kind-neutral forms;
the BOMBKI byte-perfect rebuild covers the signed equality literal. BOMBKI's
bundle now carries zero Word declarations (was 13) and zero `Byte(...)` casts,
and stays byte-identical (0 of 141264 bytes differ).

## Unit frame sizing (TP 7.0)

A source-emitted unit procedure declares only the locals its code evidences: the
trailing pad stops at the deepest placed item instead of running to `sub sp`
minus the value-string temps, because TPC allocates two frame areas of its own
below the declared locals that `frame_temp_bytes` does not count.

A string expression gets 0x100 bytes per live temporary (probes CHAIN/COPY in
`probes/py/frm_probe.py`): every string-function result owns a buffer, and the
accumulator needs one more unless the chain begins with a function result, whose
buffer is reused. `_string_chain_levels` reads the committed rows' parts (a
`call`/ `callsrc`/`copyfn` part is a result buffer, a following append needs the
accumulator) and the span's highest level shrinks the declared area by whole
0x100 blocks. When the trimmed books drop a local no emitted statement names,
the declaration goes with it: BASM operands keep the original literal depth,
which the workspace covers.

A function's result slot sits closest to bp, above the value-string temps: one
word for a `Word` result, one byte for a `Boolean` result with no string temps
(probe RES in probes/py/frm_probe.py; probes R1..R5 in
probes/py/restemp_probe.py), four bytes for LongInt/Pointer results. TPC rounds
an odd frame up with a tail pad byte. `frame_temp_bytes` leaves the slot out,
so the procedure loop adds the result bytes before sizing the declared area;
hidden string results already decline.

The 0D57, 13ED, 17C6 and 0CFB procedures now declare exactly the originating
frame sizes, asserted by `test_otchlan_bundle_links_split_units`.

## Symbolic near calls in BASM (TP 7.0)

A near call inside a BASM run to a located span start of the same unit renders
as `call near ptr Pxxxx`, the procedure's Pascal name, instead of `db $E8, lo,
hi`. `near ptr` is required: the unit procedures are far-declared, so an
unqualified BASM `call Pxxxx` assembles as a 5-byte `9A` far transfer, while the
qualified form emits a 3-byte `E8 rel16` whose displacement targets the callee
entry (probe CALSP in `probes/py/farcall_probe.py`). Both spellings reference
the callee and keep it through the link; TPC's linker drops a unit procedure
that no code references (probe DROP). The rule leaves a call to a local label
inside the run rendering as the label, and a call to any other target as data.

The manual-far idiom's `call` half is the main user: when its argument pushes
cross a nested call, no Pascal-call row matches the site, so it stays BASM, and
naming the callee is what keeps it linked. The OTCHLAN bundle's linked 0D57 unit
carries all 49 original procedure spans this way, its segment sizes to the
original 26976 bytes, and the reloc-masked content differences drop from 16270
to 16144 (asserted by `test_otchlan_bundle_links_split_units`).

## The data-segment head is not a code unit (TP 7.0)

The data segment base is the highest relocation target. A relocation-delimited
range starting there is the data head, not a code segment: data pointers into it
make it look referenced. The bundle skips such a range when segment
qualification calls it a unit; a zero filler there keeps its existing merge into
the preceding host. The head bytes reach the link through TPDLOW's typed
constants in the real data segment, so dropping the range does not lose data -
the linked data segment stays byte-identical to the original. The OTCHLAN bundle
previously carried the head as a phantom TPD1CDD code segment; the link test
pins its absence and the data equality.

## Main string evidence and linked low tables (TP 7.0)

The capacity sweep behind sized strings reads the main program's pre-entry
procedure spans as well as its body and the unit spans, each span disassembled
with only its own relocations. Statement copies there evidence global capacities
like any unit site: the six `G00DC := '...'` copies inside 0x4CBD size G00DC to
string[100]. A byte reference strictly inside a string's characters (`mov al,
[0xdd]` is `G00DC[1]`) is an element read and does not veto the capacity; word
and dword static references still do. An evidenced capacity also shaves an open
256-byte string cell: `_carve_string_cells` declares `string[capacity]` at the
cell base and fills the tail, so every offset after it stays put.

The absolute-table sweep (`sweep_absolute_tables`) reaches the main renderer
through `scan_pre_entry_spans`: linked typed constants below the variable block
are named through the shared TPDLOW unit (`TPDLOW.Low.K0002[...]`, `K0030`,
`K005E`), and the main program's uses clause lists TPDLOW when it names one. The
main's pre-entry procedures resolve the same string, data-table, record and
pointer layouts as physical units, so a chain like 17C6's direction expression
renders with the same table views.

The standalone Rust decompiler then places those constants
(`low_constants.rs`). It splits the prefix into separate typed constants
(`K0002: array[1..23] of string[1]`), declares them in the interface of the unit
that most plausibly held them and drops TPDLOW. A unit qualifies when every
reader already uses it and no unit before it in code-segment order can hold
typed constants, because TPC links them in that order. Among those, the unit
that owns the variables used beside the constants wins, then a unit that reads
them, then the one with more users. Constants that only the main program reads
go to its own `const` section. Without such an owner TPDLOW stays. Every valid
owner links to the same EXE, so the link cannot confirm the choice.

String-expression rows accept a scaled table or pointer-table source inside
`Copy` (`Copy(G1229[I], 1, 4)`), and a pushed copy index/count may come from a
frame or global cell with an adjustment (`mov al, [bp-N]; xor ah, ah [; inc/dec
ax | add/sub ax, C]; push ax`), which is how TPC lowers `Copy(S, 1, Length(S) -
1)`. `str_far_assign` renders `A := 'literal'` into a far string `var` parameter
(`les di, [bp+N]; push es; push di; mov ax, 0FFh; push ax; call` the
bounded-copy core).

A physical-unit span whose committed string chains do not land where TPC
allocates their workspace (`_chain_temps_land`) is re-rendered once with the
chain rows pooled as asm. Raw asm that keeps a higher frame level then retains
the full pad, so the compiler's workspace and the original frame agree
byte-for-byte; without the retry a tail `Copy` rebuilt its result at bp-318h
where the source had bp-218h.

A Char operand materialized through str_of_char opens a chain head the rows
spell from the operand alone (probe CS1..CS7 in probes/py/charassign_probe.py):
a frame byte reads as its string's 1-based element (`L266 := A0[1]`), an indexed
byte as `S[I]`, any other named byte as `Chr(B)`. Held back: the temp-carried
call-argument expression (game shape B, probe Q2 in probes/py/tempexpr_probe.py)
has no landing placement rule yet (see docs/analysis-log.md 2026-10-28), so the
row stays out and the site keeps its raw bytes.

Dropping an unnamed local is only safe while no later converted `for` needs the
compiler's 2-byte loop-limit slot above the string workspace. In 0D57:P5A97 the
original reserves that slot before the 0x100-byte `Copy` temp (limit 773..774,
temp 775..1030). The render leaves the enclosing byte-limit `for` as raw asm, so
TPC sees only a later `for`, allocates the string temp first (773..1028) and
reuses its top for the limit; the copy `lea` and the `sub sp` immediate lose two
bytes. The `Length(A0)` copy count converts, but its site keeps the raw row
until the enclosing loop converts and reserves the slot first.

## Standalone Delete statements (TP 7.0)

Probe insertdelete_probe.py pins `Delete(Dest, Index, Count)` as one far
destination arm plus two pushed words and the delete core (game 0C12h, TP 7.01
0641h). `Insert(Source, Dest, Index)` uses a separate core (game 0BB3h, TP 7.01
05E2h) whose first far arm is the source, so the helper table names both
(`str_insert_stmt`, `str_delete`) and the bounded copy core `str_insert` (0A84h)
no longer claims Insert sites. The unit renderer's `delete` row resolves frame,
global and far `var string` destinations with immediate or cell-backed index and
count words, and spells a byte loaded at the destination string's base as its
own `Length` (`Delete(L770, Length(L770), 1)`, the last-character idiom); 16
game sites render (`Delete(L332, 1, 1)`, `Delete(A0, 1, L262)`, `Delete(L514, 1,
L541)`). The `Length` spelling stays scoped to Delete: a chain row that used it
could move the string workspace (see the P5A97 note under frame sizing). A
`Copy` chain whose source is a scaled string-table element resolves in the
copyfn part too: `L514 := Copy(G1270[L257].F0000, 1, 4)` folds the 1-based
record base through `_table_source_text`.

## Two-variable string compares (TP 7.0)

`if A = B` and `until A = B` compile to two string address arms, the equality
helper and a bare `je`/`jne` (probe strpair_probe.py SP1). `jne` spells `=` and
`je` spells `<>`, the same reading as the literal compares. The pair row unions
the existing address arms - near variable, frame address, far `var string`
parameter, scaled table/record element and pointer table field - and leaves
every literal compare to the literal rows. Equality is symmetric, so the arm
order needs no source distinction. Resolved sides use the same models as the
string statement rows, which brings folded tables (`G1270[L1].F0000`), carved
record fields and pointer fields into conditions. A converted pair can unlock
the rest of its span's literal compares (the game's four source units drop 41
raw equality calls); the main renderer's `and`-chain fusion can then merge a
pair rung with a numeric neighbour. A pair whose body jumps back before its
header is a rung of an enclosing loop, not an `if`, and stays asm so the span
keeps its real structure and its temps land. A far body threads taken-to-body
(`je` to the body plus a near transfer to the join, probe strpairfar_probe.py
SF2/SF4), which inverts the jump reading: the row flips to a then-block with the
taken polarity (like the literal rows' far-then flip), so `if T[I].F = D then`
keeps `=` over the far body instead of misreading the `je` as `<>`. The same
inversion closes repeat loops with far bodies: `repeat B until A = B` exits
taken-to-exit (`je` to the exit plus a near `jmp` back to the top, probe
strpairrep_probe.py U2/U4), so the repeat row renders `until` with the taken
polarity there too (the 0D57:P148B/P180C read loops and one main pre-entry loop
convert through the shared row).

## Frame-local Random stores (TP 7.0)

`L := Random(N)` with a frame-local destination compiles to the global form's
call head, the Random core and a direct `mov [bp-N], ax` store (probe
randframe_probe.py RF1); a Byte destination stores `al` for the same source, and
`+ C` folds into the `inc`/`add` addend chain. The limit may be an immediate
(`Random(100)`), a value parameter (`push [bp+N]`) or a global word. Only the
fingerprinted Random core names here; a user function returning Word keeps its
signature rows. Nine game sites convert in TPD13ED, whose frame Random calls
previously stayed asm because the shared matcher only accepted a global
destination.

## Random arithmetic chains (TP 7.0)

A `Random(N)` result still in ax feeds word arithmetic, `div`/`mod`, a second
Random call, a reversed subtract, a stashed 32-bit combine, a call argument, a
table index, a condition, or a trunc numerator (probes randar_probe.py
R/A/M/B/C/T/S/G, randfeed_probe.py F1..F3, rndlim_probe.py L1..L4,
rndreal_probe.py Q01..Q04, rndw_probe.py W1..W6, rndseed_probe.py D1/D2).
`_random_head` factors the shared call prefix
(imm/mem/varpush/byte/cbwbyte/frame/local/regax limits, one `shl` doubling or
`add`-computed limit, signature-wide transfer, `inc`/`add` addend); only the
fingerprinted Random core names. `random_arith_tail` reads the word ops TPC
applies to the result (`inc`/`dec`, `add`/`sub` immediate or `[V]`, `shl` for `*
2`, `shr` for `div 2`, `mul [V]`), and the rows spell `G := Random(N)[ tail]`
through a global/frame/far store. A rev-sub (`C - Random(N)`, stashed through
dx) folds into the arith row; a two-call combine keeps right-first order (the
bytes-first head is the right operand). A long combine stashes the result 32-bit
beside a widened side and spells the widening through `Integer()` (`A18 :=
Integer(A6) - (Random(20) + 20)`); a pushed `push ax` head feeds a call argument
(`Delay(Random(9));`); a fed head feeds a trunc numerator (`Trunc(X / (Random(9)
+ 1))`); a pushed-limit combine spells the whole trunc as the limit
(`Random(Trunc(...))`); a stored result names the RandSeed halves
(`LongInt(G00C4) := Random(5235);`) or the Word function-result slot (`P66A7 :=
Random(A0);`, probe RNDRES in probes/py/randres_probe.py). Nop-padded combines
are post-compile patches, not TPC output (probe rndnop_probe.py N1..N4): they
keep raw BASM and no row matches across the holes.

## Halt statements (TP 7.0)

`Halt` and `Halt(0)` both zero ax and make one far call to the finalization core
(probe halt_probe.py H1..H4; `Halt(N)` loads N into ax first). The core's entry
window embeds a link-dependent segment word, so its fingerprint masks that word;
the unit `halt` row matches the setup and call and renders `Halt;` for zero,
`Halt(N);` otherwise. OTCHLAN error paths convert through the unit row.

## Lone Inc/Dec statements (TP 7.0)

A lone `inc`/`dec` on a directly addressed byte or word cell (`FE/FF /0`
and `/1`, `[bp-N]` frame local or `[disp16]` global) spells `Inc(V)` /
`Dec(V)` when V names a var of the operand width (`W := W +/- 1`
instead takes the 3-insn load/op/store, probes ARTOP/ARTOPB). The unit
`incdec` row sits last in the chain, so specific multi-insn shapes
(for-rows included) win first; indexed forms, params above bp,
unnamed scratch, relocated operands, and width-mismatched names
stay BASM. The main block has no twin yet (its only candidates
are for-fuse steps).

## Randomize statements (TP 7.0)

`Randomize;` is one bare far call to the DOS-clock seed core (probe
randrkey_probe.py). The body moves the clock into RandSeed with two `mov
[imm16], reg` stores, so the two data words move with the link (OTCHLAN seeds
ds:00C4h, a stock 7.01 link ds:003Eh); the fingerprint masks exactly those four
bytes and keeps the opcodes and the `retf`. The unit renderer's `randomize` row
renders the bare call as the statement, 18 game sites across four units. A
converted call can split a large asm block at its label, letting the surrounding
jump render as a `goto`/`jmp` to that Pascal label (the ledger holds).

## Frame UpCase stores (TP 7.0)

`X := UpCase(X)` compiles to the same four-instruction shape for a global byte,
a frame byte, a string character and a cast byte (probe upcase_probe.py
UC1..UC5). The unit `upcase` row already resolved named global bytes; it now
also resolves a frame depth through the frame books: a direct Byte/ShortInt cell
uses the shared cast spelling, and a byte inside a named frame string or a
value-string parameter temp renders as that string's element (`L264[1] :=
UpCase(L264[1]);`, `A0[1] := UpCase(A0[1]);`). Eleven game sites convert in the
source units. An indexed global element whose store is a non-canonical `mov dl,
al` remains raw.

## Far string parameter arms (TP 7.0)

`les di, [bp+N] ; push es ; push di` is a string address arm for a far parameter
slot (probe strstmt_probe.py T2). A value string is read through its caller
pointer; a `var string` slot is a write destination and needs `is_var` identity
(probe varstr_probe.py). `str_chain_arm` and `lea_str_assign` return the arm as
kind `ptr`, `_far_string_param` resolves the name from the span's recovered
slots, and the chain/assignment rows use it for sources and destinations: `A2 :=
A1`, `A0 := A1`, `A1 := A0`. A `var string` destination requires the open-string
maxlen 0xFF; a sized slot would need a named type alias. The span's own
string-function result assigns the same way through its hidden result pointer:
`P6912 := L256` names the procedure through its enclosing span start, gated on
the string-result slot. A scaled table element also opens an assignment source
(`L1280 := G457B[...]` through the carved layouts) or closes one (`L := Tab[I]`
with the table arm first, probe tablesrc_probe.py S1: TPC evaluates `Copy`
arguments first and puts the dest arm first, so `lea_str_assign` takes the table
arm on either side). A 1-based record array whose element is named through a
folded field access declares at its actual base (the 0D57 stride-104
`array[1..30] of T16E2`, probe tablesrc).

## String expressions as call arguments (TP 7.0)

A call argument can be a string expression, not just a variable or literal:
TPD_CODE_PREFIX_02 passes `Copy(L282, 1, 4)` and `Copy(L282, 5, 9)` to a unit
procedure. Probe strarg_probe.py (SA1) pins the lowering: each expression is
evaluated into its own 0x100-byte frame temp, its far pointer is left on the
stack, and TPC pushes the arguments in declaration order, so the first definer
builds the first parameter and sits at the shallowest temp level.
`str_chain_arg_call` parses a run of `str_expr_def` chain openers plus
`str_expr_append` parts, then the near or far call, and requires the pushed
total to equal the callee's ret bytes (four per expression). The
`chain_arg_call` row resolves the callee's slots through the same near/cross
maps as the plain push rows, rejects `var` and non-string slots, renders each
expression from its parts, banks one workspace level per expression and commits
the whole run as one statement. Converting the site lets TPD_CODE_PREFIX_02's
shell splice: the piece keeps its recovered value parameter, `L282: string[24]`,
its `Val`, `Delete`, `TPD0D57.P4E87(...)` and `TPD_CODE_PREFIX_00/01` calls, and
the main's `const A0` shim and dead-statement note go.

## Mixed chain/plain call arguments (TP 7.0)

Chain expressions can sit beside plain arguments of one call: PREFIX_22 passes
`'zarcie:' + G01B0` and `'zarcie::' + G01B0` plus three plain pushes to
`TPD0D57.P5EBF`, and `True`, `G01B0 + 'zarcie'` plus a var local to
`TPD0D57.P47F5`. Probes M1-M8 in probes/py/chainargmixed_probe.py pin the
lowering in 7.0 and 7.01: each chain evaluates into its own temp whose pointer
stays on the stack, plain arguments push inline in declaration order, and ret N
covers every argument (an expression into a `var` parameter is Error 20).
`str_mixed_arg_call` parses the interleave (at least one of each kind; all-chain
runs stay with `str_chain_arg_call`) and the row renders chains from their parts
and plains through `_param_arg_text`, banking one workspace level per chain.

## Var-string relaxation `{$V-}` (TP 7.0)

A sized actual for an open `var string` slot compiles only under `{$V-}` (probes
V1-V4 in probes/py/varstrrelax_probe.py accept it with byte-identical calls;
varstr_probe.py VS1 rejects it under V+ on both toolchains). `_param_arg_text`
names such actuals and records the relaxation per span; the span flag folds
through the worker outcomes into the splice, and the main program carries
`{$V-}` when any spliced span needed it. The directive changes no bytes.
PREFIX_22's P5EBF call passes the string[100] G0142 to an open var slot, which
is what lets the call - and with ws=2 the E row - convert.

## Threaded char-append chains (TP 7.0)

A chain can thread a char operand through its own scratch temp: the char definer
plus a bare `str_append` with no source arm of its own (probe C1 in
probes/py/concatchain_probe.py). The operator spelling selects the temp order:
`D := D + S[K]` places the definer DEEPER than the operand (V1 0x30A over
0x20A), while `D := Concat(D, S[K])` places it SHALLOWER (C1 0x20A under 0x30A).
The row matches the threaded shape and renders `Concat` when the operand temp
sits deeper than the chain temp (the 0D57:P63F9 order), gated on the exact level
depth against the frame size; the `+` order stays raw. The operand temp banks
one workspace level below the accumulator.

## Probe archive

- The compiler probes formerly under `probes/py/` passed a full sweep before
  the script archive was retired. The programs worth keeping are in
  `corpus/synthetic/probes/`.

## TPU checksum solver and visibility rules

- The universal interface-checksum length solver
  (`tpdecomp/tpu_solver.py`; CLI TPU input solves by default
  with `--no-solve` opting out, library via config `[output]
  solve_checksums` or `reconstruct_solved(...)`) finds
  placeholder parameter-name lengths that rebuild a unit
  byte-identically: one baseline rebuild fixes the
  length-free interface bytes, then the closed form
  (`tpu.predict_interface_ck`: rol16 stream over the
  interface range, follower words rebuilt from length sums)
  scores candidates with zero compiles (numpy-batched when
  present), exhaustive for n<=4 tunables and box-random
  sampling beyond, every hit Oracle-verified and unhandled
  shapes falling back to batched Oracle sampling. Proven
  byte-perfect on CRT, DOS and OVERLAY (OVERLAY recovered
  TRUE lengths).
- Measured black-box rules (probes `ck_trivial`, `ck_visibility`,
  `ck_stale_n`, `ck_stale_laws`; pins in
  `tests/test_cksum_rules.py`): single-proc param names are
  invisible; with 2+ procs every proc but the last hashes its
  params into the NEXT header (stale scope, exact shift
  equalities); stale names hash by length only; singles move
  in 0x400 units, pairs are flat +-0x4000 indicators;
  follower param-count scales weight by alternating x4/x8;
  const values are linear (+2/+512 by name-length parity).

## Bundle bodies relay onto TPU line tables (TP 7.0)

- When the input directory holds TPUs matching linked units,
  bundle unit emission relays each body onto its $D+ line
  table exactly like standalone TPU emission does
  (`tpdecomp/tpulines.py`, layout fixed by probes
  LINEINFO/LINEINFO2): statements keep their bytes on the
  table's nonzero lines (packing and folding only where
  entries demand it), structural lines take zeros, and every
  leftover zero goes blank. Each TPU entry maps through its
  matched-block offset to the name unit emission uses for
  that span (entries map, else PXXXX); undecodable tables,
  unmapped entries, and ambiguous mappings decline silently,
  and any declined body keeps its emitted lines, so relay
  never regresses a procedure it cannot place. Pins in
  `tests/test_common.py`
  (`test_tpu_line_tables_relay_bundle_bodies`).
- Gotos with a structured spelling of the same bytes become `for`, `while`,
  `repeat`, `if`/`else`, `Break` or `Continue` (`tpdecomp/src/s1b_structure.rs`,
  probe `probes/py/structured_jump_probe.py`). Loops convert before guards and
  inner constructs before outer ones, until nothing changes. A block must nest
  with every other recovered shape, and no goto may enter it. Pins in
  `tests/native_structured_jumps.rs`; per-source ratchets in
  `tests/native_otchlan.rs` and `tests/native_digiwarr.rs`.
- Finished sources of one program are refined together
  (`tpdecomp/src/source_layout.rs`, `tpdecomp/src/source_types.rs`): overlays
  on gaps become arrays with their own low bound, arrays take a following gap
  of whole elements, and a declaration takes the type that all its uses cast
  to. Bytes used as flags become Boolean,
  connected ones together, and unread ones beside a flag or in a run that
  stores both 0 and 1; signed and unsigned types follow the evidence; unread pointers become typed `var`
  parameters, and bytes from `Ord` become Char. Fillers that TPC's alignment
  recreates and unit qualifiers of unique names are dropped. `System.RandSeed`
  is used directly, and blocks around one statement lose `begin` and `end`.
  Pins in `tests/native_source_types.rs`.
  A byte local that is only set to 0 behind enough unused bytes is a string
  that the program clears, and a local array of strings takes a filler of
  whole elements. TPC 5.0, 5.5, 7.0 and 7.01 compile both spellings alike.
- The finished sources get their last names and line breaks
  (`tpdecomp/src/source_names.rs`, `tpdecomp/src/source_wrap.rs`). Routines of
  the main program are named `Pxxxx` by code offset, with the suffix `_Main`
  beside an equal unit name, and labels are named `Lblxxxx`. Lines wrap at
  `line_width` columns, except assembly, comments, table rows and units that
  follow the line table of a TPU.
