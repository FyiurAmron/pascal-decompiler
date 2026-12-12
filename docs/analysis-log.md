# 2026-10-02

- TP executables store Pascal short strings as a one-byte length followed by
  the string bytes. BOMBKI's pre-entry area begins with a contiguous table in
  this format; OTCHLAN also contains string tables mixed with code and other
  data. The pre-entry listing renders strong chains (and long/leading
  standalone candidates) as compiled `db length, 'text'` directives for TP 7.0
  and equivalent `inline` byte lists for TP 5.5; a complete two-byte `Hi` short
  string is also recognized. Apostrophes are doubled; printable ASCII
  (0x20-0x7E) goes inside quoted literals, while controls (1-31) and high bytes
  (>=0x80) are emitted as separate numeric `XXh` items in the same `db` line.
  NUL is rejected inside a candidate string; other byte values are allowed by
  Pascal short-string boundaries. Candidates overlapping relocation fixups are
  discarded. Lines are wrapped at 100 characters. The current heuristic finds
  736 records in BOMBKI and 847 in OTCHLAN after relocation filtering. Other
  bytes remain hexadecimal unless they form a plausible length-prefixed
  sequence. Tests cover both executables, controls, high bytes, escaped
  literals, and compiler acceptance of long DB strings.

- Each recognized string record also carries a confidence kind in its comment.
  A record is code-referenced when an instruction in the main block or a
  pre-entry code gap names its address directly: Capstone renders an immediate
  operand and a register-free (direct) memory operand as `0xHEX`, while a
  displacement always follows a register inside brackets (`[bx + 0x30]`) and
  names no absolute address, so only bare `0xHEX` operands count. Measured on
  the sample EXEs this is the expected reference set: BOMBKI 592 of 736 records
  and OTCHLAN 567 of 847, every one carrying at least one `mov di,
  <addr>`-style address load or a direct memory access (arithmetic constants
  alone mark no record on either executable). Unreferenced records classify by
  content: a one-byte payload, a control (1-31) or 127 byte, or under 80%
  printable ASCII marks only a possible string (BOMBKI 107, OTCHLAN 221); the
  rest keep the plain Pascal short string name (BOMBKI 37, OTCHLAN 59).

- Pre-entry regions are classified into four kinds: likely strings (emitted
  individually by the record detector), relocation fixups, code, and
  unclassified. Gap regions that the record detector rejected are never
  re-labeled as string tables; they are annotated only as relocation fixups,
  code, or unclassified (the fallback makes no type claim). The top header
  already says the emitted bytes are pre-entry data, so region comments carry
  only the kind - repeating the prefix on every comment was noise. The code
  kind locates procedure spans over the whole pre-entry area first: a span runs
  from a prologue (`push bp; mov bp,sp`) to its matching epilogue (`[mov sp,bp]
  pop bp; ret*`), with the linear sweep in between required to decode without a
  single undecodable byte. A gap is code when a majority of its bytes lie
  inside a located span - so fragments split off by an interrupting string
  record need no prologue of their own; the span covers them. Every prologue
  occurrence traces successfully (BOMBKI 19/19, OTCHLAN 39/39 procedures),
  covering 74/75 and 225/225 gaps respectively; an earlier control-flow-ratio
  proxy was dropped because it classified no gap the spans did not already
  cover. The one uncovered BOMBKI fragment (43 bytes at 870Ch) has no prologue
  overhead and stays unclassified.

- Code-classified gaps are now disassembled and emitted as BASM instruction
  lines instead of `db` hex dumps. Branch targets that land on a decoded
  instruction start inside any code gap become shared `@Lxxxx:` labels (one
  label table for the whole pre-entry block, so a jump in one gap can name a
  label in another). Bytes that cannot be assembled as written keep their exact
  representation as `db` data with a comment stating why: undecodable bytes,
  instructions carrying a segment relocation, and far transfers. 7063
  instruction lines are emitted for BOMBKI and 12976 for OTCHLAN.

- TPC 7.0 assembler acceptance was probed form by form
  (probes/py/probe_forms.py and probe2-probe8.py, run as DOSBox-X sessions
  through tests/dosbox.py compile_all). Verified accepted: `lds si, [bp + 4]`
  and the `dword ptr` form, bare string mnemonics (`stosb`, `rep movsb`,
  `lodsb`, `scasb`, `cmpsb`, `cmpsw`, `movsw`), `hlt`, `iret`, `aas`, `retf`,
  `aam 1`, `int 3` (assembles to CC), `int 21h`, `in`/`out` with an immediate
  port, `xchg cx, ax`, `mov ax, 302h`, `cwd`, `cbw`, raw `db 0EBh, 0FEh`,
  same-block label references (`je @L`, `jmp @L`, `call @L`, `loop @L`, `jmp
  near ptr @L`, forward and backward), and a label placed immediately before
  `db` items (byte-identical output). Verified rejected: bare unqualified `ptr`
  (`lds si, ptr [bp + 4]` gives Error 5; drop the qualifier or write `dword
  ptr`), verbose string operands (`stosb byte ptr es:[di], al` gives Error 155
  while the bare mnemonic assembles to the same bytes), `fs:`/`gs:` overrides
  (Error 3: TP 7.0 has no FS/GS identifiers - they are 386-only), the
  `cdq`/`cwde`/`salc`/`int3` mnemonics (Error 5 even with {$G+}; `int3` must be
  written `int 3`), and `org`/`equ` inside an `asm` statement (Error 5).

- Numeric branch and call targets never assemble. `je 0B189h`, `jmp 0AACCh`,
  `call 1234h`, `jz/js/ja`, `loopne`, the `near ptr` and `offset` spellings, a
  Pascal `const` used as the operand, and `equ` in the declaration part all
  fail (Error 155 or an earlier parse error); `$` and `$+n` are rejected as
  well (Error 155). `jmp word ptr [addr]` / `call word ptr [addr]` do assemble
  but are memory-indirect - a different instruction - so they are no
  substitute. The only accepted target form is a label defined in the same
  `asm` statement: cross-references between two `asm` blocks fail with Error 82
  "Undefined label in preceding statement part" in both directions, so the
  pre-entry block and the body block cannot share labels as emitted today. `jmp
  short <label>` is rejected (Error 3) even backward, while a plain `jmp
  <label>` works.

- Inventory of the numeric-target blocker (targets masked to 16 bits first -
  Capstone does not mask them). BOMBKI's pre-entry has 36 numeric branch/call
  lines: 34 land in the middle of an emitted string record (all 34 inside a
  located procedure span, i.e. the record detector split bytes that the span
  tracer treats as code and the branch enters there), 1 is mid-instruction in a
  code gap, and 1 (from the sign-extended `jmp 0FFFFEEB0h`) lands at 0EEB0h,
  mid-instruction in the body. OTCHLAN's pre-entry has 110: 6 land exactly on
  decoded instruction starts (labelable once masked), 70 inside string records
  (again all within procedure spans), 34 mid-instruction in code gaps. On the
  body side BOMBKI has 51 unlabeled branches - 19 into pre-entry instruction
  starts, 2 into pre-entry data, and 30 into the dropped Halt epilogue at
  0F5C2h - while OTCHLAN has 7 (6 into pre-entry, 1 into its dropped epilogue).
  Splitting a record or gap at the target offset to place a label is available
  because a label before `db` items compiles byte-identically; the cross-block
  and dropped-epilogue jumps need a separate device (one merged `asm` block, or
  equivalent).

- Capstone 5.0.7 quirks found while probing: in 16-bit mode it names the bare
  single-byte opcodes 99/98 as `cdq`/`cwde` (the 32-bit names); every
  occurrence in both EXEs is the bare byte with no 66h prefix, i.e. really
  `cwd`/`cbw`, which TPC 7.0 accepts (BOMBKI 187+48 lines, OTCHLAN 196+6). It
  emits `int3` although TPC only accepts `int 3` (same byte CC). It keeps
  32-bit jump targets: `jmp 0FFFFEEB0h` is a negative displacement
  sign-extended, whose real 16-bit target is 0EEB0h, so branch targets must be
  masked to 16 bits. It writes `lds`/`les` operands as bare `ptr [..]` and
  string instructions with full `byte ptr es:[di]` operands. One probe
  byte-check expected `c5 75 04` for `lds si, [bp + 4]`; the correct encoding
  is `c5 76 04` (ModRM 76h = [bp]+disp8, reg=SI) and TPC produced exactly that
  - the needle, not the compiler, was wrong.

- {$G+} and {$N+}: 186/286 forms (`push 0FFFFh`, `bound`, `lldt`, bare `outsw`)
  give Error 159 without {$G+} and compile with it (bytes verified); `outsw`
  still fails with explicit operands even under {$G+}. x87 (`fadd qword ptr`,
  `ficom dword ptr`, `fsub dword ptr`) gives Error 116 without {$N+} and
  compiles with it. OTCHLAN's pre-entry needs {$G+} on 6 lines and {$N+} on 3;
  whether adding those directives perturbs the compiler-generated glue is
  untested, so keeping those few lines as `db` data is the safer default.

- Probe harness caveats: tests/dosbox.py compile_all keys its outputs by the
  requested source name, but TPC writes uppercase 8.3 names, so lowercase or
  longer-than-8-character probe names silently yield empty logs - probe names
  must be at most 8 chars and looked up upper-cased. TPC stops at the first
  error, so compiling the full reconstructed listing is an iterative
  fix-and-retry loop (first failures seen: BOMBKI line 277 `cdq`, OTCHLAN line
  18 `lds si, ptr [bp + 4]`).

- Error 124 ("Statement part too large") was calibrated with synthetic probes
  (probes/py/probe10.py .. probes/py/probe19.py). The metric a statement part
  accumulates is: generated code bytes + 1.5 per non-comment source line + 1.5
  per label definition + 2 per forward label reference + 2 per short backward
  jump (a backward label reference on a jump opcode 0x70-0x7F, 0xE0-0xE3 or
  0xEB), checked against a limit of 32760 after every line. Exact fits: P30K
  (packed db lines) crosses at its 1986th db line, N20K (one nop per line) at
  the 13104th, W11K (dw items) at the 9360th - each the first line where the
  metric reaches the limit. Comment lines and comment characters are free (KC77
  blanked comment contents, KD77 removed the lines entirely, both still
  compiled at the same content size); string-literal characters only count
  through the bytes they occupy (S350). The budget is per compound statement,
  not per asm statement: separate asm statements in one begin..end share it
  (probe13: two/three statements fail at the same cumulative size as one), but
  it resets for every procedure (probe14: several full-size procedures compile
  together). Procedure code that is never referenced is not emitted at all
  (probe14/15: unreferenced procedures compile but the EXE stays tiny), so any
  split wrapper procedures must be called from the main block.

- The backward-jump charge was pinned by self-jump probes (probe18 JNB/JNC,
  probe19 PJP/PJL/PJE): a label immediately followed by a backward jump to it
  costs 2 units per pair beyond the line/label/byte terms - jmp and jne fail at
  identical lines, and jp/jle/je do too (PJP200, PJL200, PJE200 all fail at
  line 2235 = the 166th pair). Near backward jumps (E9) and backward calls (E8)
  are not charged: OTCHLAN's first statement part (D100 in probe17, the real
  8513-line part) fails only at its closing `end;` even though charging all 31
  of its short backward jumps would cross the limit mid-part; TPC's own charge
  for that part is between 10 and 29 of those 31 jumps (the exact subset rule
  is unidentified - possibly a displacement bound - but charging all of them is
  the safe upper bound for splitting).

- There is also a close-time check at the routine `end;`: the part's final
  metric plus an overhead of 24..40 units (probes C1976..C1985 in probe19:
  C1983 with metric 32719.5 compiles, C1984 with 32736.0 fails at `end;`). For
  composed parts the only upper bound is BOMBKI's passing first part (metric
  32703, 301 forward refs, 7550 lines), which bounds the overhead below 57. The
  splitter therefore caps every part's metric at 32700 and cuts before the line
  that would cross the cap (not after it), so no part exceeds the cap even by a
  large wrapped `db` line's overshoot (up to ~80 units) or in the final part.

- The statement split: `reconstruct.py` cuts the instruction stream into
  statement parts at that cap and emits each part as a `procedure _C<i>` called
  from the main block, preserving declaration order = byte order. A cut may not
  separate a label definition from one of its references (TPC rejects
  cross-statement label references with Error 82 in both directions), so where
  a cut would, the crossing instruction lines are re-emitted as `db` data with
  their exact bytes and a comment saying why. With the calibrated model both
  full listings compile under TPC 7.0: BOMBKI (64560 bytes, 3 parts) and
  OTCHLAN (54784 bytes, 3 parts).

- Round-trip accuracy, measured end to end (probes/py/roundtrip.py,
  fidelity.py, bytecmp.py): the byte stream the listing intends to emit is
  byte-identical to the original's pre-entry area plus main-block body (BOMBKI
  62881 bytes, OTCHLAN 53125 bytes - exact). TPC re-assembles that stream with
  only benign re-encodings: near jumps (E9) shortened to short jumps (EB) when
  the target is in range, mov/add/sub opcode direction swapped (8B/89, 03/01,
  2B/29), and imm16 forms shortened to sign-extended imm8 (81 -> 83); relative
  displacements adjust to the shifted layout so every branch and call still
  reaches its label. Net content change: BOMBKI -4 bytes, OTCHLAN -24 bytes.

[Superseded 2026-10-09: single-file-era findings. The bundle pipeline links
segments at the original paragraphs (data ownership and ledger entries apply)
with TPL-linked System/Crt inits; see the LINKORDER, data-ownership, and
entry-stub entries.]
- The recompiled EXE is compile-clean and instruction-equivalent but not
  byte-identical and not runtime-correct. Measured causes: (1) each of the
  three wrapper procedures adds 12 bytes of TPC-generated glue (push bp; mov
  bp,sp; xor ax,ax; call far StackCheck ... pop bp; ret), so the pre-entry
  content lands shifted - the net displacement between an original offset and
  its rebuilt position is about +10 to +31 bytes in BOMBKI and -2 to +12 in
  OTCHLAN (glue minus re-encoding savings), and the entry point moves (BOMBKI
  B0CF -> F5C1). Every absolute data reference in the body and pre-entry code
  (mov di, 7A2h-style immediates and direct memory operands like mov ax,
  [182h]) still names the original offset, so the rebuilt EXE reads data from
  the wrong address: a reference to offset X reads the bytes that were at X
  minus the local shift. (2) The original's extended unit-startup is dropped: a
  second far call before the frame (BOMBKI call far 1C0F:000D, OTCHLAN call far
  1B4C:000D) and, for BOMBKI only, a three-instruction sequence after the stack
  check (call far 1C71:0C79; call near 116EF; call far 1C0F:031A). split_main
  recognizes the unit-init call but Split does not carry it, so those unit
  initializers never run in the rebuilt EXE. (3) The image beyond the main code
  segment is not reconstructed at all: BOMBKI 57120 of 120048 image bytes and
  OTCHLAN 65280 of 118448 - the program's data segments and the System unit
  code segment (BOMBKI's far relocations resolve to segments at image offsets
  62928, 76240, 114928 and 116496; the last 3552 bytes are the System unit's
  own code). The rebuilt image is 64480 (BOMBKI) and 54704 (OTCHLAN) bytes.

- Compiler-build fingerprint: OTCHLAN's original was compiled with a different
  TPC 7.0 build than the one used for recompilation - its StackCheck routine
  sits at offset 0530 while the recompiling TPC generates the stack-check call
  to 02CD. BOMBKI matches the recompiling build exactly (StackCheck at 02CD in
  both), so its startup glue is reproduced one-for-one apart from the dropped
  unit-init calls above.

- TPC 7.0 code-segment layout, measured with probe programs compiled through
  tests/dosbox.py (probes/py/layout_probe.py, const_probe.py, const_probe2.py,
  interleave_probe.py): (a) string constants land at offset 0 of the code
  segment, in declaration order, contiguous; (b) a string constant is stored as
  a one-byte length prefix followed by the constant's characters, so any byte
  sequence is expressible as a constant using #xx escapes (const a = #2#65#66
  stores 02 41 42); (c) constants combined in one expression are folded into a
  single concatenated record (const a='AAAA'; b='BBBB'; x:=a+b stores one
  record 10 41..42), but separate use (x:=a; x:=b) keeps them distinct and
  contiguous; (d) unused constants are dropped; (e) a procedure carries a frame
  (push bp; mov bp,sp) plus, while $S+ is in effect, a stack probe and a far
  StackCheck call (mov ax,N; call far StackCheck; sub sp,N when it has N bytes
  of locals) and a pop bp; ret epilogue - 12 bytes of glue with $S+, 5 with
  $S-; (f) $S- scoped to the procedures and $S+ restored before the main block
  keeps the main block's own stack check while dropping the wrappers'; (g) TPC
  interleaves each procedure's string constants with the procedure that uses
  them, in the order [main program's constants][P1's constants][P1][P2's
  constants][P2]...[main block] - which is exactly the original BOMBKI/OTCHLAN
  pre-entry layout (string runs immediately before the code gaps).

- Consequence for byte-perfection: the pre-entry area is the original source's
  own constants and procedures in TPC's natural layout, so a source that
  re-declares each string run as a constant and each code gap as a procedure
  (with the frame stripped, letting TPC regenerate it) would reproduce the
  offsets exactly. Blockers: procedure boundaries inside the code gaps are not
  yet resolved (17 of BOMBKI's 74 code gaps are complete procedures with push
  bp; mov bp,sp ... pop bp; ret; the other 57 are fragments - mid-procedure
  code, far calls into the System unit, or data the string detector rejected);
  each procedure's frame must be stripped; each string run must be assigned to
  the procedure that follows it; and each procedure's asm part stays well under
  the Error 124 cap, so no wrapper split is needed for them.

- Structural limit on the whole-image round trip: the original keeps the System
  unit's code in a separate segment (BOMBKI far calls name segment 1C71h, which
  after relocation resolves to image offset 116496, the last 3552 bytes;
  OTCHLAN likewise names 1B4Ch). The recompiling TPC 7.0 instead inlines the
  System unit's code into the main code segment (the wrapper stack-check calls
  name the program's own segment). So even a perfect source reconstruction
  produces a different segment map than the original: the rebuilt main code
  segment carries System unit code the original kept separately. [moved to
  analysis-errors.md]

- Wrapper-glue reduction landed (tpdecomp/reconstruct.py, reconstruct): $S- is
  now emitted around the _C wrapper procedures and $S+ restored before the main
  block, so each wrapper's TPC glue is 5 bytes (push bp; mov bp,sp ... pop bp;
  ret) instead of 12. The first pre-entry byte now lands at offset +3 (was +10)
  and each later part's displacement drops by a further 7 bytes per preceding
  wrapper. Measured per-part displacement (part 0/1/2): BOMBKI +3/+5/+10,
  OTCHLAN +3/-2/-7 (negative where TPC's benign re-encodings save more bytes
  than the remaining glue adds). The entry point moves back by the three
  removed stack checks (BOMBKI F5C1 -> F5AC; OTCHLAN CF9D -> CF7C). Rebuilt
  images: BOMBKI 64528 and OTCHLAN 54752 bytes. Both listings still compile
  under TPC 7.0 and all 114 tests pass.

- The pre-entry string detector has false positives in code regions. Example
  (BOMBKI): the first code gap was taken as 073Ch..076Bh (47 bytes), but the
  bytes at 076Bh are not a string record - they are the tail of the code. The
  detector read the cmp immediate 0C at 076Bh as a length prefix and the next
  12 code bytes as a "string". Disassembling the raw bytes straight through
  shows the code runs on: 83 3E 90 01 0C (cmp word ptr [0x190],0x0C), 7E 0D
  (jle), 83 3E 90 01 10 (cmp ...0x10), 7D 06 (jge), C7 06 62 00 0C 00 (mov word
  ptr [0x62],0x0C), and so on. So the real boundary between the leading string
  table and the first procedure is later than 073Ch, and the "alternating
  string-run / code-gap" map overstates the amount of string data: much of it
  is code the detector misread as records.

- Procedure boundaries are not recoverable by linear disassembly alone: the
  procedure at 073Ch has no pop bp; ret within the first 159 disassembled
  instructions (the walk reaches 08FFh and stalls on a db B8h), because the
  procedure body embeds data (jump tables or inline literals) that a linear
  sweep decodes as garbage. Recovering the real layout needs recursive descent
  from the entry point and the call targets, not a linear sweep.

- The pre-entry code is 18 procedures, not 74 fragments. Every near-call target
  that points into the pre-entry area (18 of them, from the body and from the
  pre-entry code itself) starts with the standard prologue (push bp; mov bp,sp;
  xor ax,ax; call far StackCheck), and all 18 lie inside the detector's code
  gaps. The "gaps" are regions within these 18 large procedures, and the
  detector's false-positive string records are scattered inside them. The 18
  entries (BOMBKI): 073C, 1C2A, 2396, 2BA1, 36F4, 39BE, 3E8E, 43A5, 4ADD, 4F53,
  51C3, 548A, 571E, 5923, 5C36, 68BC, 7D80, 872E.

- Each procedure's string constants sit immediately before it (verified: the
  two records before the procedure at 1C2Ah are "Z GRUBEGO PORTFELA ZEBRAKA
  WYCIAGASZ BONUS !!!" and " MONET!", found by matching length-prefixed strings
  that end exactly at the procedure's start). This is TPC's interleaving of a
  procedure's literals with its code.

- The interleaved layout is not reproducible with asm-block procedures. Probe
  N1 shows a Pascal string literal ('LIT') is placed before the procedure (at
  offset 0), but db data inside an asm block is placed inside the procedure,
  after the frame. So a procedure's constants can only be interleaved by
  emitting them as string literals in the procedure's Pascal statements - and
  those statements generate assignment code (lea/mov) that would have to match
  the original's byte-for-byte. The reconstruction's procedure bodies are
  assembly, so recovering that requires decompiling the literal-assignment
  patterns out of the code. The wrapper glue shift (+3/+5/+10 bytes for parts
  0/1/2) therefore remains the practical limit of the round trip: the intended
  byte stream is exact, but TPC re-assembly lands each part a few bytes past
  its original offset.

- Probes N2-N4 (probes/py/const_scope.py) pin down the const mechanism. A
  procedure-level `const` declaration is placed before its procedure
  (interleaved) when it is used, but an unused procedure-level const is dropped
  entirely (N2 and N4 keep only the frame: push bp; mov bp,sp; nop; pop bp;
  ret). A used one (N3) lands at offset 0 ahead of the procedure, and the
  referencing assignment (x := s) compiles to a string-move sequence (mov di,0;
  push cs; push di; lea di,[bp-N]; push ss; push di; mov ax,0ffh; push ax;
  lcall MoveLeft) inside the procedure. So the interleaved constants are
  reachable in principle via used procedure-level consts, but each used const
  drags in its referencing assignment, and that generated move code must
  byte-match the original's - which means decompiling the assignment patterns
  out of the assembly. The wrapper glue shift (+3/+5/+10 bytes for parts 0/1/2)
  therefore remains the practical limit of the round trip.

- Probes N6-N8 (probes/py/const_chain.py) close the remaining avenue. A
  const-to-const reference (const t = s) does NOT keep the constant (N6 drops
  both), but a dead assignment (x := s with x never read, N7) does keep it
  interleaved at offset 0 - and still compiles to the full string-move sequence
  (mov di,0; push cs; push di; lea di,[bp-N]; push ss; push di; mov ax,0ffh;
  push ax; lcall MoveLeft). So every route that keeps a procedure-level
  constant interleaved also emits its referencing assignment's move code, which
  must byte-match the original's. The interleaved layout therefore requires
  decompiling the assignment patterns (to recover the variable layout and strip
  the move code from the asm block), and the wrapper glue shift (+3/+5/+10)
  remains the practical limit.


- Procedure-span map (epilogue scan + forward string-run verification, this
  session). Scanning each of the 18 near-call entry targets backward for the
  final pop bp; ret / ret imm16 whose end begins a clean length-prefixed string
  run to the entry splits the 45263- byte pre-entry EXACTLY: 18/19 sentinels
  resolve (the first sentinel 073Ch has no preceding procedure - it is the
  1852-byte program string table at offset 0), and code+const sums to 45263
  with no residue. The interleaved layout is therefore real and fully mapped:
  [string table 1852B][P1 code 4994B][P2 const 364B][P2 code 622B][P3 const
  1278B]...
- P2 disassembly (1C2Ah). The 10 string moves in P2 reference exactly the 10
  constants in its own constant run (offsets 0x1ABEh, 0x1ACDh, 0x1ADAh,
  0x1AE7h, 0x1B74h, 0x1B80h, 0x1B91h, 0x1BA2h, 0x1BD9h, 0x1BE5h - all inside
  [1ABEh,1C2Ah)). Each move is: mov di,<const>; push cs; push di (source)
  preceded by mov di,0x564; push ds; push di (destination), then lcall
  1C71:09D7 (MoveLeft). So the assignment destination is a GLOBAL variable at
  fixed data-segment address ds:0x564, identical for all 10 moves. The
  interleaved layout therefore needs x := s with x a global at a data-segment
  address TPC derives from the variable declarations - the same beyond-segment
  blocker: without the declaration layout TPC cannot place x at 0x564, so the
  generated move code cannot byte-match. The procedure spans are recovered, but
  the assignment code remains the blocker for in-segment byte perfection.

# 2026-10-03

- Synthetic global var section (TP 7.0 `asm` dialect only), emitted by
  tpdecomp/reconstruct.py between the wrapper procedures and {$S+}. TP 7.0
  starts the program's own data at ds:0052h once the program performs file I/O
  and at ds:0050h otherwise, so a listing that reconstructs procedure-level
  constants needs the globals in declaration order for TPC to reproduce the
  original offsets. The declarations are derived from the image alone:

  - The verified code stream - pre-entry procedure spans plus the main block -
    holds the real data references. Bare ds-relative memory operands are the
    referenced offsets; ss-relative operands are frame or spill slots and do
    not count. Wide registers, "word ptr" and pushes of bare operands mark word
    references; narrow registers and "byte ptr" mark byte references; the
    triple mov di,<imm> / push ds / push di marks a far pointer push.
  - The data segment is the last segment in the image, immediately before the
    stack segment, so its size is (SS - largest relocated segment value) * 16:
    BOMBKI 2288 bytes (ds:0000h.. ds:08EFh), OTCHLAN 23376 bytes. References
    beyond that bound are misdecoded body bytes and are dropped.
  - Pointer-pushed addresses are the 256-byte variables (String and Text share
    the layout). The statement shape tells them apart: a jump right after the
    consuming call (a compare) or a second pointer pushed inside the same
    statement means a string; a lone first pointer of a file operation means a
    Text file. One string-shaped site makes the variable a string.
  - Word references that move together in adjacent pairs - consecutive pair
    pushes, or paired loads into two different registers, always two bytes
    apart - are the halves of 32-bit longints. BOMBKI: exactly ds:021A/021C and
    ds:021E/0220.
  - Remaining word references are Word variables (2 bytes, word-aligned). Dense
    byte references form byte arrays; a run bridges a single unreferenced byte.
    Gaps between variables are unreferenced bytes and become byte-array
    fillers. Record sizes: Word 2, LongInt 4, String/Text 256, byte arrays as
    referenced. Word, LongInt, String and Text are word-aligned; byte arrays
    and fillers are byte-aligned.
  - The base is ds:0052h when the program performs native file I/O (a
    write/read triad leaves three consecutive far calls, or a far call whose
    result is stored straight into a variable), else ds:0050h. BOMBKI performs
    file I/O (base 0052h); the detection is a heuristic with a known
    false-positive risk from unit-function result stores.

  The derivation bails out without a section whenever the image does not fit
  the model: a reference outside the data segment, a reference strictly inside
  a 256-byte variable or a longint (other than its high half), an odd word
  reference, or overlapping variables. OTCHLAN is rejected: its far-pointer
  pushes are var parameters naming small records and arrays (30 pushed-pointer
  pairs closer together than 256 bytes), which the 256-byte model would place
  on top of each other, so its listing is unchanged.

  Verified for BOMBKI: the emitted section matches the hand-derived reference
  exactly (95 Word, 2 LongInt, 2 string, 3 Text, one 23-byte array at ds:024Ch,
  11 fillers, contiguous ds:0052h.. ds:08A1h, 2128 bytes); a probe program
  declaring exactly these variables and performing native I/O places all 127
  referenced offsets at their original ds addresses under TPC 7.0; and the
  listing with and without the section rebuilds byte-identical 64528-byte
  executables (zero-initialized data is omitted from the MZ image). Both sample
  listings still compile under TPC 7.0 (BOMBKI 64528 bytes, OTCHLAN 54752
  bytes) and all 114 tests pass.

  This resolves the declaration-layout blocker of TODO item 2: the interleaved
  constants can now sit beside the globals at their original offsets. The
  remaining in-segment work is converting the P2 statements (the ten x := s
  moves into the global at ds:0564h and the constant-carrying writeln calls) to
  native Pascal with procedure-level constants, then re-measuring the base and
  the fillers.

  Line-length probe: TPC 7.0 accepts source lines of up to 127 chars (comment
  lines and db lines alike) and fails with Error 11 "Line too long" at 128. The
  listing formatting width therefore moves from 100 to 120, a single uniform
  width replacing the two-tier 100/119 policy; 120 sits safely below the hard
  limit. Emitted comments and notes also drop double spacing: one space after a
  period, one space before the "--" separator and the "{ ds:... }" notes.

  Gotchas: DOS-era tools uppercase output filenames, so probe programs must be
  named in uppercase; and the CLI and the audit harness regenerate
  build/tmp/*.EXE.pas from the executables, so manual edits to those listings
  are silently lost.

  Multi-file project bundle (the union of the two code lineages): `tpdecomp
  --project-dir` emits the main program as the single-file Pascal
  reconstruction plus one OMF-backed unit per relocation-delimited segment
  beyond the main one (TPD0F5D, TPD129D, TPD1BC4, TPD1C0F, TPD1C71, TPD1D49 for
  BOMBKI). Each unit is `unit TPDxxxx; interface procedure TPDRxxxx; {$L
  TPDxxxx.OBJ} implementation uses ...; procedure TPDRxxxx; external; end.` -
  the raw segment bytes live in a BINOBJ-compatible OMF object whose FIXUPP
  records carry the segment's internal cross-references, so the compiler cannot
  add procedure returns or reinterpret embedded strings. The main program lists
  the units in its uses clause, and every relocated far call the linear
  disassembly resolves is emitted as a real inter-segment call (`call TPDRxxxx
  + XXh`) instead of db data, so TPC's linker emits the relocation the original
  image carries.

  Findings that shape the design:
  - Every one of the 3282 relocated words in BOMBKI's main segment is a
    far-call segment operand (the byte three before each relocation site is
    opcode 9Ah): 1897 in the pre-entry, 1385 in the body. There are no
    relocated non-call instructions, so far-call conversion covers the whole
    relocation table.
  - The linear disassembly resolves 3222 of the 3282 far calls (1843 pre-entry,
    1379 body). The 60 misses sit in misaligned code gaps (36: the gap start
    falls inside an instruction, so the decode drifts onto the call opcode),
    inside string records the classifier misread as data (17), and one
    unclassified gap. They stay as db data and keep no relocation.
  - TPC links the used units in reverse-dependency order (a reverse-DFS
    post-order of the uses graph), so the rebuilt segments land at
    0F5D/0FA8/12E8/1C0F/1C71/ 1D49 while the original's order is
    0F5D/129D/1BC4/ 1C0F/1C71/1D49. The original's order follows its lost uses
    clause; the startup's unit-init call sequence would recover it.
  - TPC appends a RET to every assembler procedure (probe: `asm nop nop end;`
    compiles to 90 90 C3), and places the generated startup (System init call,
    unit-init calls, stack check) at the entry point, after the program's
    procedures. The ref/pre-entry-chunking branch aligns chunk boundaries on
    original RET bytes so the appended RET replaces the original's byte.
  - The original image ends at paragraph 1D4F: it holds only the main segment
    and the six unit segments; the System unit's code is the 1C71h segment
    itself (ParamCount at 1C71:059D, SSeg at 1C71:072D, StackCheck at
    1C71:0291). The rebuilt image carries the compiler's own System/DATA/STACK
    segments past 1D4F, so it is 1312 bytes larger overall.
  - The rebuilt main segment is 62924 bytes, 4 short of the original's 62928:
    the dropped 33-byte compiler startup glue versus the 15-byte
    wrapper-procedure glue (three 3-byte frames and three 2-byte epilogues)
    plus TPC's 32-byte generated startup.

  Verification (tests/test_dosbox.py,
  test_bombki_bundle_reproduces_all_relocated_code_segment_bytes): the whole
  project compiles under TPC 7.0 in DOSBox-X; each of the six unit segments
  matches the original's bytes exactly at the paragraph the linker chose (after
  rewriting relocated segment words to the linked paragraphs, and each
  rewritten site is a relocation in the rebuilt EXE); and the rebuilt main
  segment carries exactly 3222 relocations ahead of the TPC startup - one per
  resolved far call. The relocation sites are not yet at the original offsets:
  pre-entry sites sit 0..+13 bytes later (the wrapper frames) and body sites 18
  bytes earlier (the dropped 33-byte startup glue versus the 15-byte wrapper
  glue). Assembler-procedure chunks with RET-aligned boundaries remove both
  shifts.

  Branch housekeeping (2026-10-03): the parallel fix/bombki-glue branch is
  renamed to ref/pre-entry-chunking on the remote. The union above absorbs its
  OMF-bundle work; the branch is kept as the reference implementation for the
  RET-aligned pre-entry chunking that removes the site shifts.

  TP build detection (this session): OTCHLAN's "different TPC build" is now
  verified. [moved to analysis-errors.md] The bundled BPL 1.6 TURBO.TPL is a
  third variant (51536 bytes, partly overlapping units, same interface
  offsets): a probe program linked against it via a TP70_DIR override puts
  StackCheck at 03C0. Fingerprint method: the StackCheck helper is identified
  by shape (push bp; mov bp,sp; xor ax,ax calling the System segment from a
  framed prologue - large-frame alloc sites reuse the same helper), and its
  offset is layout-fixed per library build (shared routines keep canonical
  offsets: BOMBKI's ParamCount 059D equals the TPL dictionary). Measured:
  BOMBKI 02CD (17 prologues, matches ours), BPL 03C0, OTCHLAN 0530 (4 prologues
  + 33 alloc sites). OTCHLAN's bulk helper profile shares zero of 34 offsets
  with either dictionary and its System range runs 4848 bytes against BOMBKI's
  3456, so no toolchain in this repo matches it - unknown build. Caveats:
  version strings cannot separate builds (both EXEs embed identical 1983,92
  text); segment sizes come from the relocation-delimited heuristic (a lower
  bound, and tiny programs show subset-sized ranges), so only offsets
  fingerprint; $S- programs carry no StackCheck evidence and read unknown.
  Matching OTCHLAN needs a TURBO.TPL whose System puts StackCheck at 0530.
  `tpdecomp.detect.detect_build` implements the table lookup (BOMBKI "7.0",
  OTCHLAN None).

  7.0 vs 7.01, settled behaviorally (this session) [moved to
  analysis-errors.md]: the floppy docs/IDE all say 7.0 with no 7.01 marker
  anywhere, but the "7.0" label is provenance (upstream path) plus family
  version (banner/TPUQ, shared with 7.01), not a verified release identity. A
  probe program run under DOSBox-X (probes/py/shiftprobe.py) prints the exact
  32-bit wraparound values (shl 17 of $12345678 = -1393557504), and the called
  helper (System+07CBh) is correct by inspection too: it dispatches on CPU
  type, and both paths are sound arithmetic (the 16-bit fallback masks the
  count with 1Fh and loops double-precision, right on any 8086+ without quirk
  dependence) - so the fix is present in our bits (bp70.all now provides 7.0
  for comparison). detect_build therefore reports "7.0/7.01" (layout match,
  patch indeterminate in-image). Oddity on file: a five-writeln shift probe
  runs silent deterministically while a marker-spiked subset prints fine -
  unexplained, orthogonal, left for later.

  Behavioral fingerprint probes (this session, committed as tests/probes.py
  with test_bundled_toolchain_helper_ fingerprint): LongInt shifts always call
  helpers, never inline - `x shl N` uses 07CB and `x shr N` uses 07A8 for every
  N in 0, 1, 7, 8, 15, 16, 17, 23, 24, 31 plus variable counts (11 calls each).
  {$R+}{$Q+} narrowing stores call the range helper 029F with the target type
  in di (0 = Byte x5, 8 = ShortInt x5, 7 = Word x1 - the two extra
  Byte/ShortInt checks are the $R+ stores in `B := B + 1` and `S := S - 1`),
  and overflowing arithmetic calls 02C7 when jno falls through (x2). One test
  compiles both probes in a single DOSBox session and pins all of the above; a
  toolchain swap or a different TP 7 build shows up here first.

  Shift-helper discriminator, both sides verified (this session): 7.0
  (tools/bp70) builds SHL/SHR helpers on SHLD/SHRD (`shld dx,ax,cl` at its
  07C1, `shrd ax,dx,cl` at its 07A8 - BVSH.EXE, System seg 8); our toolchain
  builds them on 66 C1 sequences with no SHLD/SHRD (value pair 07CB/07A8 and
  assignment pair 059F/057C, ASNSHF.EXE). The CPU dispatcher shape (`cmp byte
  ptr [4C],2; jb`) is identical in both; only the 386 path differs. Both
  toolchains also split value-context shifts (writeln args) from assignment
  shifts (`R := L shl 17`): ours 07CB/07A8 vs 059F/057C, bp70 07C1/07A8 vs
  0595/057C (shr-assignment coincides at 057C). The fingerprint test now pins
  our value and assignment pairs (tests/probes.py ASNSHF_SRC). Assembler note:
  TPC shortens near label-jumps and re-encodes some reg-reg moves (89C2 for
  `mov dx,ax` text), while BOMBKI user code carries 8BD0/03C2 at 27 verified
  sites no probed construct reproduces (types, orders, nesting, calls,
  $G/$R/$Q/$S/$I, main/procedure contexts - all yield cx/bx or xor forms).
  [moved to analysis-errors.md] Falsifier is any construct emitting dx-shapes
  from our toolchain, or a second TPC specimen. Those sites await a Pascal
  lowering design - mechanize as a db_note rule meanwhile.

  Toolchain swap (this session): tools/tp70 now holds genuine 7.0 from
  bpo70.all (TPC 75400 bytes, TPL 48432, Oct-1992 stamps), and tools/tp701
  holds the 7.01-grade bits from bpo701.all (TPC 75432, TPL 48464). Both
  extraction scripts verify SHA pins (tools/*.sha256), and the decompiler
  re-checks recorded files on use (tpdecomp/toolchain.py; unrecorded custom
  setups skip). The dosbox harness addresses "7.01" explicitly (TP701_DIR or
  tools/tp701); BOMBKI builds against it, everything else against the 7.0
  default. Residual uncertainty, stated plainly: tp701's TPL is verified
  7.01-grade (shift fix, BOMBKI-matching offsets) but its TPC never emitted
  BOMBKI's dx-shapes in 40+ probes - same as bp70's TPC - so neither in-repo
  compiler is proven to be 7.01's; "7.01" names the RTL grade plus end-to-end
  BOMBKI rebuild capability, both verified, not the compiler binary itself.
  (The dx-shape absence is established for the 7.01-grade TPC over 40+ probed
  shapes; bp70's TPC saw only a handful, so its evaluator is thinly covered.)

  Patch-level detection, automatic (this session):
  `tpdecomp.detect.shift_helper_form` scans the System code range for CPU
  dispatchers (`cmp byte ptr [imm16],2` + `jb`) and classifies each body by
  disassembly: bodies with imul/idiv are arithmetic helpers (shared idiom,
  never vote); bodies that shift without multiplying vote 7.0 on SHLD/SHRD,
  7.01 on 66-prefixed shifts without. Unanimous votes decide, else the layout
  table stands; a non-stock layout wins outright, and layout absence still
  allows unanimous shift votes. BOMBKI self-identifies as 7.01 from its own
  bytes (2x66C1 shift votes); OTCHLAN has no dispatchers and stays unknown; a
  fresh genuine-7.0 build reads 7.0 by test. stackcheck_offset also scans the
  leading glue, which holds the main frame and its check (tiny programs keep no
  other prologue). Negative result, recorded: both toolchains emit
  byte-identical code for identical sources probed so far - an earlier
  framing-difference suspicion was an analyse-classification artifact
  (glue-held prologue), not a compiler delta.

  Strict 7.0-vs-7.01 user-code diff (this session): SHLMAT compiled under both
  toolchains, far calls fully masked, images resynced - zero differing bytes
  outside the System-helper region (22 events, all helper bodies and their size
  skew, plus RTL data). Main-segment user code, startup glue included, is
  byte-identical: the two TPCs are indistinguishable on all probed constructs,
  and every measured delta lives in the RTL (shift helper bodies/sizes,
  initialized data). The 32-byte TPC.EXE size difference stays unattributed but
  behaviorally silent.

  PascalTools BP7BUGS2 suite (sibling checkout, this session): an 18-test
  DOSBox suite over BP7BUGS2.LST + 700.LST, runnable with minimal
  TPC+TURBO.TPL, voting LIKELY 7.0 / 7.01 / UNKNOWN. Both suites rerun here
  byte-identically (7.0: 18xFAIL; 7.01: #29,#33,#37, #38,#46 PASS), and its
  build/tp70+tp701 SHAs match ours file-for-file, so it tests the same bits.
  700.LST grounds the version story (Oct-1992 7.00 bugs fixed in the March-1993
  7.01 release, matching our floppy stamps). For tpdecomp it is a complement,
  not a replacement: our detect_build stays static (no execution), while the
  suite pins behavior requiring a runtime (missed $Q+ overflow, Hi() misread,
  decimal DD truncation, float Str/FPU cases). Our emitter sidesteps its
  assembler-acceptance class by construction (hex-only numerics, no
  INT/FADD/SEG/ WITH/x87 forms emitted - see the db notes), so no new tests are
  ported; INTRFC70 layouts were already the basis of tpu.py, and TP6BUGS7 is
  out of scope.

  Two more static fingerprints, committed as HIBYTE and DECDD probes
  (tests/probes.py): `R := Word(Hi(W))` word-reads the high byte plus neighbour
  on 7.0 (`mov ax,[Hi]`) but byte-reads zero-extended on 7.01 (`mov al,[Hi];
  xor ah,ah`, anchored on the `W := $1234` store); BASM `DD 666777` keeps `99
  2C 0A 00` on 7.01 but `99 2C 00 00` on 7.0 (low word identical - the bug
  zeroes only the high word - anchored on JMP-over-data into `mov ax,cs:`). B33
  ($Q+ overflow) stays execution-only: both builds emit identical bytes, the
  helper differs at runtime. Trap recorded for byte-pattern work: Python `.`
  never matches 0x0A, which sits inside real data (it hid 7.01's dword) -
  always re.DOTALL binary patterns.

  Fingerprints applied to both EXEs (this session). BOMBKI reads 7.01 on every
  applicable axis: layout 02CD plus two 66C1 shift votes (detect_build,
  tested); helper profile matching our 7.01 toolchain wherever comparable
  (StackCheck, SSeg/ParamCount, epilogues, write drivers per construct); shift
  helpers subset-absent, consistent. Its 27 dx-sites stay open: locals-context
  reproduces dx-allocation on our toolchain (framed-procedure probe L1), but
  BOMBKI's exact triple (cbw extend, dx scratch, late cwd, global operands)
  matches no probed combination on either in-repo TPC (both extend Byte with
  xor, both spill ShortInt expressions to cx/bx early-long) - third evaluator
  variant or exotic construct; db-exact only until a db_note rule lands.
  OTCHLAN reads unknown (0530, zero dictionary overlap, no dispatchers), yet
  its lone 8BD0 sits in ordinary nested-call-arg code with frame-relative bytes
  and xor extension - fully mainstream shapes, reproducible in principle. So
  its foreignness is RTL-only (offsets), not codegen; only the System segment
  blocks its reconstruction, and a future StackCheck-0530 TPL replays the whole
  battery mechanically.

  RET-aligned chunk procedures (this session, ported from
  ref/pre-entry-chunking, which is dropped afterwards): the pre-entry is
  partitioned at RET bytes into `assembler;` procedures with no frame glue, so
  every resolved pre-entry relocation site lands at its original offset. Two
  TPC behaviors shape the port, both pinned by probes. First, one `end;` closes
  the asm block and completes an `assembler;` procedure; a second `end;` is
  Error 36 (this single variable explains all contradictory micro-probe results
  around labels, db lines, comments, and names - content was never the issue).
  Second, TPC shortens a near jump whose label fits in a byte (E9 becomes EB);
  there is no `near`/`short` override syntax (both are rejected), so near jumps
  within 127+16 of their target stay exact bytes as db data (the margin covers
  local non-uniformity; uniform shifts preserve distances). CORRECTION
  2026-10-18: the override claim is wrong - bare `near`/`short` are rejected,
  but `jmp near ptr L` compiles and keeps E9 at both short and backward ranges
  (probes/py/nearjmp5_probe.py, nearjmp6_probe.py). A plain written-near `jmp
  L` does shorten, so `shortenable_jump`'s refusals stay right for plain
  spellings; jccs have no such form (nearjmp7, Error 155). Conversion of the
  db-note class is parked in TODO (label interplay: shared targets and asm-only
  pieces). Same-length re-encodings need nothing (mov dx,ax as 89C2 for 8BD0,
  add ax,dx as 01D0 for 03C2). The port differs from the branch: chunks are
  called from the main block, so no per-chunk call-target roots are needed;
  cuts must also avoid straddling instructions (the branch emits raw db and
  never cares). Lines carry their pre-entry byte span; notes and labels flush
  with the next spanned line; cross-chunk label references become db data by
  one global pass; each piece is metric-checked with recursive RET-aligned
  subdivision. _asm_groups now returns (pre-entry chunk groups, body groups);
  the single-group fast path keeps the old inline behavior exactly. Measured
  for BOMBKI: 4 chunks (metrics 15.8K/17.8K/13.1K/15.3K), 3 trimmed RET bytes
  the only missing bytes of 45263, 1843/1843 pre-entry sites exact, body a
  uniform -5, entry 0xB0D0 versus 0xB0CF, TPD1BC4 kept (its lone far call now
  links), and the fresh System segment carries exactly its own three calls
  (init, StackCheck, Halt). Listings still rebuild byte-identical EXEs
  (64528/54752). Deliberately not ported (documented for later): chunk-symbol
  routine binding, System routine naming [moved to analysis-errors.md] (zero
  byte value), TPU cross-unit resolution, single-far-call bodies; the branch's
  cli encoding and mz bound match or trail main's and were skipped.

  System routine naming (this session): the earlier deferral note was wrong -
  naming is P2-pattern infrastructure, not polish. Moving any span to native
  Pascal means recognizing statement shapes by their System helper (compare,
  Write variants, Random), and hand-mapping offsets per span does not scale
  past P2. `tpu.SystemSymbols` plus `load_system_symbols()` port the branch's
  offset dictionary (interface intrinsics only: 83 names from the bundled
  TURBO.TPL, e.g. 059Dh ParamCount, 072Dh SSeg). The internal runtime helpers
  have no symbol entries at all (09D7, 0701, 0789, 0BE4, 02CD, 0116, 05DD, 0291
  resolve to nothing), so they stay numeric pending entry-shape identification.
  Measured hit rate on BOMBKI: 137 of 3059 System calls named. Determinism
  holds two ways: names are comments only (a named bundle rebuilds the
  byte-identical EXE, asserted by test), and loading is explicit
  (`reconstruct(..., far_names=...)`, CLI `--system-names`) - the default
  output never depends on the installed toolchain. Provenance travels with the
  names (`{ System routine names from TURBO.TPL sha256:... }`) because the TP 7
  builds form a small closed set and another build may reuse an offset for
  another routine. Applied to TP 7.0 inputs only.

  Integer word variables (this session): the P2 statement patterns need signed
  codegen, so the var model gains an Integer kind. P2 (span [1C2Ah,1E98h), 239
  insns) is 10 compare blocks (mov di,ds:0564 / mov di,const / lcall 1C71:09D7
  / jne, then mov ax,[Gw] / cmp ax,[G01D6] / jne, an inter-segment call, Gw :=
  0) plus 6 writeln triads (mov di,ds:07A2 / mov di,const / xor ax,ax / push ax
  / lcall 701 / lcall 5DD / lcall 291, one with an int and a trailing const),
  Random calls (mov ax,imm / push / lcall BE4), a longint add (mov ax,[19E] /
  cwd / add / adc), and word arithmetic. Its const run [1ABEh,1C2Ah) holds 16
  clean records, all referenced from the span. TPC 7.0 codegen probes
  (probes/py/p2_probes.py, p2_dump2.py, p2_int.py) show every P2 statement
  shape matches: the compare, the triad (5DD and 291 land on the original
  offsets; only the subset-chosen helpers differ - 58A/670/6F8/813 vs
  9D7/701/789/BE4), Random, sub-assign, and the multi-arg writeln. StackCheck
  matches at 02CD. Two shapes mismatch under Word typing and match under
  Integer: `cmp [19E],0x23` takes jae for Word but the original has jge, and
  the longint add takes `xor dx,dx` for Word but the original has single-byte
  cwd (0x99 - Capstone prints cdq for both 0x99 and 0x66 0x99; the original is
  0x99). An Integer-typed probe emits both original shapes exactly. No
  conflict: `mul [70]` is TPC's unsigned 16-bit product inside a signed
  expression (cwd follows), and no variable is both cwd-marked and xor-marked.
  The inference marks two airtight shapes only: `cmp word ptr [X], imm` feeding
  jl/jle/jg/jge (a Word operand takes ja/jae/jb/jbe), and `mov r16, word ptr
  [X]` feeding cwd (a Word operand takes `xor dx,dx`). Register-fed compares
  are skipped (the register may hold a converted value). Longint halves are
  excluded by the covered-set subtraction (the frequent `cmp [21C],0 / jg` is a
  LongInt sign test). Result for BOMBKI: 72 of 95 words become Integer (G019E
  among them; G01D6 and the Gw family stay Word - equality compares are
  neutral); 0x21C is the only marked half and is correctly excluded. Integer is
  2 bytes and word-aligned exactly like Word, so S, the fillers, and all
  offsets are unchanged: varlist.pas stays 118 lines over ds:0052h..ds:08A1h
  (2128 bytes), VARPROBE re-verifies 127/127 offsets, both listings rebuild
  byte-identical EXEs (64528/54752), and all 115 tests pass. Deferred:
  propagating through register-fed compares, and ShortInt for signed byte
  compares (`cmp byte ptr [X]` with jg/jge - same layout-neutral shape, one
  byte).

# 2026-10-04

- Relist round trip compiles (both sample EXEs). The listing of a rebuilt EXE
  failed with TPC Error 5 on Capstone-only spellings: `xlatb` (opcode D7, 3
  sites in the BOMBKI relist) and `int1` (opcode F1, 1 site in the OTCHLAN
  relist); the original listings never hit either path, which is why the suite
  stayed green. Probed against TPC 7.0: `xlat` assembles to D7 with an image
  byte-identical to `db 0D7h`; `xlatb` and `int1` are both Error 5; `int 1`
  compiles but adds no F1 byte, so its image differs from `db 0F1h` and the raw
  db form is the only exact spelling. tpdecomp/disasm.py therefore renders
  `xlatb` as `xlat` in _pas_text and fences `int1` in _form_db_reason with the
  existing mnemonic-rejection note. Both relists then compile under TPC 7.0
  through the dosbox harness: BOMBKI (11361 lines) to a 64544-byte EXE, OTCHLAN
  (14884 lines) to 54768 bytes.

- The Error 5 fix uncovered the next spelling gap at the former stopping point:
  `aam 0FEh` in the BOMBKI relist is Error 155 (invalid combination of opcode
  and operands). Measured operand boundary: aam/aad accept 0..7Fh, since 0Ah,
  12h and 7Fh all assemble byte-identically to `db 0D4h, imm` / `db 0D5h, imm`,
  while 80h, decimal 128 and decimal 254 are Error 155. Decimal 127 matches hex
  7Fh byte for byte, so this is a signed-byte limit rather than a hex-literal
  quirk. _form_db_reason now emits aam/aad operands over 7Fh as data (`aam/aad
  operand over 7Fh, emitted as data`); the original listings are unaffected,
  since their `aam 12h` stays an instruction.

- Stored OTCHLAN rebuild drift: build/tmp/OTCHLAN.rebuilt.EXE does not match a
  fresh rebuild - 29 bytes at file offset 20983 differ as a statement-boundary
  order (5d c3 55 89 e5 against 8a 86 e2 f9 30 e4) - while two fresh rebuilds
  are byte-identical to each other, so the build itself is deterministic. The
  stored file predates the last tpdecomp/reconstruct.py change (mtime Oct 3
  01:58 against the 06:18 commit), so it is stale relative to the current tree;
  the specific commit attribution was not verified against the old code.
  Rebuild before comparing to it.

- Branch housekeeping (2026-10-04): the local feat/chunked-pre-entry and
  feat/integer-var-inference branches are merged into feat/system-build-detect
  (merge commits 10b1489 and b141537) and then fast-forwarded into main; both
  branches are deleted locally and on the remote. This supersedes the
  2026-10-03 note that ref/pre-entry-chunking is kept as the reference
  implementation: its RET-aligned chunking is now the code path in
  tpdecomp/reconstruct.py (the TPD_CODE_PREFIX chunks), and the suite runs at
  137 passed, 1 skipped.

- Frame recovery implemented and probe-verified: frame_of() in
  tpdecomp/reconstruct.py returns a Frame per procedure span - the params and
  locals as (bp offset, access width) pairs in declaration order, the
  compiler's own frame size from the StackCheck immediate, and the
  callee-popped byte count from `ret N`. Verified against TPC 7.0 with a
  twelve-procedure matrix of declared signatures (FRAME_SRC in tests/probes.py,
  asserted in tests/test_dosbox.py) plus two static anchors on the sample EXEs;
  the suite runs at 140 passed, 1 skipped.

- Frame ABI, measured on that matrix: parameters are pushed in declaration
  order, so the last declared sits closest to bp at +4 and the first one
  highest. Value parameters occupy 2-byte slots (a Byte reads as access width 1
  but is pushed as a word); string and `var` parameters are far pointers - 4
  bytes, loaded with lds/les at the callee, with `push seg` then `push off` at
  the call site. Locals are allocated downward from bp in declaration order,
  word slots at even offsets, and the frame rounds up to even (three byte
  locals give a 4-byte frame). The StackCheck immediate after `mov bp, sp`
  (`mov ax, N`, or `xor ax, ax` for N = 0) is that local frame size, and every
  size measured came out even.

- BOMBKI's 19 procedure spans are all empty-framed: no bp slot operands (the
  `[bp + di]` listing hits are indexed table addressing or data decoded as
  code), no `ret imm16`, no argument pushes at the 21 near calls, and `xor ax,
  ax` in every prologue - four signals agreeing on 0 params and 0 locals. All
  of its state lives in globals instead, which is why the synthetic var section
  mattered. OTCHLAN recovers frames anyway: 36 of 39 spans carry slots, and the
  first reads a far string parameter at bp+4 over a 770-byte frame down to
  bp-770. Where a buffer is reachable only through indexed forms the frame size
  exceeds the slot inventory, so `size` is authoritative and the operands are
  the inventory.

- Span procedure blocks with real calls implemented: one `assembler;` procedure
  per located span (_span_pieces), the const run that precedes the span
  attached as db data at the block head. Findings behind that shape:
  - Const placement/keep-alive probes: TPC emits an untyped string const
    immediately before its scope's code (SA->ALPHA, SB->BETA, the program const
    before the main block) but strips every unreferenced string const, and a
    const only materializes on a string-value use - which costs code bytes.
    `offset` works only on typed consts, which land in a far const pool. So
    const runs stay exact `db` lines inside the block, not Pascal `const`s.
  - Emission glue probe: an `assembler;` procedure with no params and no locals
    emits exactly its asm bytes plus one appended RET, with no frame and no
    StackCheck, under both {$S+} and {$S-}. The span's own final plain RET is
    dropped so the appended byte replaces it; a span ending in `ret N` cannot
    be cut (TPC's RET carries no parameter count) and joins the next cuttable
    span's piece; the trailing const run joins the last piece. Data lines
    straddling a cut split, instructions never.
  - keep_probe (build/tmp): TPC drops an unreferenced `assembler;` procedure
    entirely (procedure A kept at image offset 0, B's `mov ax, 5678h` absent),
    so every block needs a real reference.
  - The main-block paragraph window: the linker starts the next segment at
    align16(main_end), and the bundled units only keep their original
    paragraphs while main_end stays <= 0F5D0h - a main block of 17649..17664
    bytes. Twenty unconditional `begin` calls make it 17700, which shifts every
    unit +3 and changes each pre-entry relocated word (System 1C71->1C74). Fix:
    a main-block call to a block's entry is emitted as a real Pascal call -
    byte-neutral against the `db` form it replaces, and the target rel16 is
    recomputed by TPC for the rebuilt layout - so `begin` only calls the blocks
    nothing else reaches: 19 converted calls and 6 `begin` calls for BOMBKI
    (main block 17659, align 0F5D0 restored), 3 and 16 for OTCHLAN. A label
    edge crossing a converted call is re-emitted as data first, exactly as for
    a metric cut (Error 82). Mid-piece span starts stay `db`: their target is
    not a block entry, so the exact bytes are the correct form.
  - _item_size escaped-quote fix: counting `''` over the outer pair made a
    quotes-only literal report 0 bytes and punched pre-existing holes in
    OTCHLAN's items (2545, 2558). Measured after the change: rebuilt ip 0B0D0h,
    first main-segment diff at 3751 (the first known P1 re-encoding), 124 diff
    runs = 32 P1-family re-encodings + 67 relocated segment words of the three
    permuted units (the test rewrites those to the linked paragraphs) + 25 body
    runs (the body sits +1 past the original because of the dropped 33-byte
    startup glue; only far-call counts travel there, by test design). The
    rebuilt asm body is 17618 bytes, exactly the original's, so the conversion
    costs no bytes. Both relists compile under TPC 7.0: BOMBKI with 20
    procedure blocks (64528-byte EXE), OTCHLAN with 19 (54784). Suite: 142
    passed, 1 skipped.

- TODO queue cleanup (2026-10-04): the four completed items - far relocs,
  procedure boundaries, frame recovery, span procedure blocks - are removed
  from TODO.md and the rest renumbered 1-5, per this file's header (only
  remaining work) and the 7bc85c2 precedent. Their records stay in
  docs/implemented-features.md (far-reloc binding, span location, frame
  recovery, procedure blocks) and in this log. The two deferred notes from
  those items folded into item 4 (statements): re-measure the data base and the
  fillers after each conversion, and byte-compare a converted signature's
  frame/StackCheck bytes against the original. Stale item-number references
  fixed: this log's item 4 -> 2 and the two "(TODO item 6/7)" tags dropped,
  plus the same tag in tests/probes.py. Remaining queue: 1 string detector, 2
  BOMBKI, 3 OTCHLAN, 4 statements, 5 calls.

- Statement probes for item 4 (2026-10-04): frame shape, literal placement and
  helper identity. probes/py/stmt_probe1.py, asg_probe.py and eq_probe*.py
  compiled the candidate shapes under the bundled TPC 7.0 and measured:
  - Frame: a plain Pascal procedure always gets `push bp; mov bp,sp`, even
    under {$S-}, and gets `xor ax,ax; lcall System.StackCheck` unless {$S-};
    only an `assembler;` procedure comes out frameless. A converted block
    therefore needs stack checking ON to reproduce BOMBKI's span heads (all 19
    are frame + StackCheck + empty body).
  - Literals: TPC puts a procedure's string literals immediately before that
    procedure's code (ASG1: `HELLO` at 0000h with its span at 0006h, `WORLD!!`
    at 0025h with its span at 002Dh), the same [literal pool][frame + body]
    block layout BOMBKI has.
  - Helper identity: System+09D7 in BOMBKI is a string equality helper - `cld;
    mov bx,sp; lds si,[ss:bx+8]; les di, [ss:bx+4]; lodsb; mov ah,es:[di] ...
    repe cmpsb` ending in `retf 8`, so it takes its two far-pointer parameters
    off the stack itself and leaves the result in the flags, which is why its
    call sites are followed by a bare `jne`.
  - Offsets are program-dependent, not build-dependent: the same `if G1 =
    'HELLO' then GW := 1;` calls System+058A in a minimal program, System+083E
    once Writeln/Val/Str/Copy/ Concat/Pos/Length/ParamCount are linked too, and
    System+09D7 in BOMBKI. The helper body is byte-identical in all three EXEs
    and StackCheck sits at System+02CD in all three. Block arithmetic explains
    it: in TURBO.TPL StackCheck sits in System block 2 at block offset 0043h
    and block 0 is 028Ah long, so with block 1 (0263h) left out the EXE offset
    is 028Ah + 0043h = 02CDh - TPC links only the blocks a program references,
    and every offset past the last common block moves. A byte diff of the
    System regions (0800h minimal against DE0h for BOMBKI) gives 1101, 389 and
    16 inserted bytes plus one 2-byte delete, otherwise identical content; the
    remaining 2-byte differences are System's own segment word (0005h against
    1C71h) and the near-call displacements that follow the moved targets.
    Consequence for items 4 and 5: read helper offsets from the target EXE's
    own System segment and reproduce them by compiling the whole rebuilt
    program; a small probe program cannot calibrate them, so tools/tp701 is not
    needed for this.

- Word-constant-assignment family, item 4 first shape (2026-10-05): probe
  probes/py/wordasg_probe.py compiled three programs under TPC 7.0. Plain
  Pascal `GW := 10` emits frame `55 89 e5 31 c0 9a ..` plus statement `c7 06
  5000 0a00` plus `5d c3`; the assembler spelling `mov word ptr [GW], 10` emits
  the identical statement bytes `c7 06 5000 0a00` (frameless, so no span is
  located for it); `GW := 1; GW := 500;` emits two C7 06 in a row. The frame
  matches BOMBKI's span heads, so the shape catalogues as `Gxxxx := N;`.
  Catalog lives in `word_const_assign` (tpdecomp/disasm.py): raw C7 06 bytes
  decide, relocated words never qualify, value stays unsigned with signedness
  left to the var model. BOMBKI holds 98 pre-entry sites over 24 targets
  (values 1..500, all positive) and 89 body sites over 13 targets, 6 of them
  high-bit (negative under Integer typing); anchored in tests/test_static.py.
  Emission stays deferred: a converted piece would need mixed Pascal/asm in one
  plain procedure (pieces also carry db far-calls no Pascal form can express),
  plus Pascal statement costs for the Error124 metric. Negative-value codegen
  (`GI := -10`) is unprobed.

- Unit-segment inventory, TODO item 1 (2026-10-05): BOMBKI's six bundled
  segments beyond the main code segment, by paragraph: 0F5Dh (13312 B, 55%
  ASCII, ~644 far calls), 129Dh (37488 B, 50% ASCII, ~1287 far calls), 1BC4h
  (1200 B, 58% ASCII), 1C0Fh (1568 B, 25% ASCII), 1C71h (3456 B, System: +09D7
  is the fc8bdc equality-helper body and code windows verify against TURBO.TPL
  with reloc words masked), 1D49h (96 B of zeros: tail filler, not a unit).
  Method: per-128B low-ASCII windows matched against tools/tp70 and tp701
  TURBO.TPL with loader-relocated words wildcarded (verbatim match fails
  because segment paragraphs differ after linking). Only the System segment
  verifies against either TPL; the other four code segments match neither, so
  they decode as user units (caveat: a foreign-patch standard unit would read
  the same; BOMBKI detects as 7.0/7.01 so both bundled TPLs apply). Script:
  probes/py/seg_inventory.py (paragraph ranges, head bytes, sweep stats; the
  linear-sweep code/frame fractions do not discriminate on dense x86 and were
  replaced by ASCII share plus far-call counts).

- Segment qualification, general tool (2026-10-05): `tpdecomp/segments.py:
  qualify_segments` classifies every relocation-delimited segment of any TP 7.0
  EXE as main, unit, stdlib, or filler: entry segment is main; no relocation
  sites plus majority-zero bytes is filler; the segment holding the main
  program's System far-call target is system; a segment with a reloc-masked
  code window verified against the bundled TURBO.TPLs is system too; the rest
  are user units. Unknown-build library code reads as unit (decodes rather than
  skips: the safe direction). BOMBKI qualifies as main, four units, stdlib
  (tpl_hit 7.0), filler - the same verdict as the manual inventory. Anchored in
  tests/test_static.py (segment kinds, sizes, tpl_hit, plus the non-7.0
  ValueError path). This is the matcher TODO item 3 needs; wiring it into the
  decode pipeline (skipping library segments, decoding user units) is pending.

- Unit span/frame recovery, TODO item 1 slice (2026-10-05): read-only run of
  the main-segment machinery over BOMBKI's four user units (script
  probes/py/unit_spans.py): 0F5Dh 12 spans at 60% cover, 129Dh 33 spans at 66%,
  1BC4h 1 span at 53%, 1C0Fh 2 spans at 3%; all 48 recovered frames are empty
  (0 params, 0 locals), matching the main segment's 19/19. All ~2000 far calls
  in unit segments target other segments (unit-internal calls are near). Two
  consequences for entry handling: units do not open with a frame prologue
  (except 1C0Fh), so init-section identification stays open; and 1C0Fh's tail
  (~1400 bytes from 3Bh) is dense near-call code with no prologues at all
  (frameless routines: 2 prologue patterns in the whole segment, both located),
  which the prologue-to-epilogue locator misses by design - per-unit entry
  needs the RET-aligned chunk fallback beside span location.

- Unit init tracing (2026-10-05): the startup prologue names each unit's init
  entry by far call, in dependency order: System:0, then 1C0Fh:0Dh
  (StackCheck:2CDh and System:0C79h in between are runtime startup, not inits).
  A whole-image scan finds no other far call under offset 40h into any user
  unit, so the 0F5Dh, 129Dh, and 1BC4h units are init-less (no init section, no
  call - normal for procedure-only units). 1C0Fh:0Dh is the second located span
  of that segment, so an init body decodes with the existing span machinery
  once traced; init-less units need none.

- Automatic unit init tracing (2026-10-05): `unit_init_entries`
  (tpdecomp/segments.py) reads the startup prologue's far calls and maps unit
  paragraph to init offset for entries under 40h (first call wins per segment);
  BOMBKI traces System:0 then 1C0Fh:0Dh with the other units absent as
  init-less. Anchored in tests/test_static.py including the traced span
  identity (1C0Fh:0Dh opens that segment's second span) and the non-7.0
  ValueError path. The entry-tracing half of the per-unit entry work; the chunk
  fallback lands with analyse_unit below.

- Per-unit entry handling closed (2026-10-05): `analyse_unit`
  (tpdecomp/segments.py) is the entry spec: init offset from
  `unit_init_entries` (none for init-less units), framed procedures from the
  main-segment span locator, and every non-span gap covered by RET-aligned
  `_chunk_bounds` ranges, so frameless code gets entry ranges too. BOMBKI's
  four user units tile exactly (12+13, 33+31, 1+2, 2+1 spans+chunks); 1C0Fh's
  frameless tail is the single chunk (3Bh, 620h). Anchored in
  tests/test_static.py (span/chunk identities, exact tiling per unit,
  unknown-paragraph and non-7.0 ValueError paths). Decoding units into Pascal
  stays with the naming and library-skipping TODO items.

- Filler merge in the bundle, Plan C (2026-10-05): `reconstruct_bundle`
  qualifies segments and merges padding tails into the preceding object:
  BOMBKI's 1D49h filler joins the System object (3552 B) with TPDR1D49 kept as
  an extra PUBDEF at 0D80h (`extra_publics` in tpdecomp/omf.py: one PUBDEF
  record holds all names, so existing fixups link unchanged and no FIXUPP
  displacement encoding was needed). The host stub declares the extra publics
  (interface plus external: TPC resolves OBJ externals only through visible
  interface declarations - first gate run failed Error 46 without them), the
  main uses clause drops the filler unit, and stdlib stubs carry the
  never-decoded note. The byte gate passes unchanged: BOMBKI bundle rebuilds
  with all unit bytes identical. OTCHLAN's bundle still fails on cyclic
  references, verified identical on unmodified HEAD (pre-existing, blocked
  toolchain). Test side: the MAP gate skips filler ranges via
  `qualify_segments` (host-mapped counts), plus an emulator-free bundle-shape
  test.

- Anonymous unit-procedure naming, Plan A (2026-10-05): units keep bundle names
  (TPD{para}), procedures are P{offset} (entries tile, so unique per unit;
  inits need no name - they become the unit init section). Far references
  resolve to TPD{para}.P{off} only at known entries; stdlib helpers (1949
  BOMBKI calls) and mid-range code (33) keep the linkable TPDR form. BOMBKI: 95
  named entries, 21 entry calls resolve (all 0F5D into 129D). Pure functions
  plus anchored tests in tpdecomp/segments.py; no emitter changes.

- Naming queue item closed (2026-10-05): the anonymous-procedure scheme
  (`unit_name`, `proc_name`, `proc_map`, `far_proc_ref`) defined, implemented,
  and anchored, so TODO item 1 drops and the queue renumbers to six items.
  End-to-end validation waits on the pilot unit decode.

- Unit link order from the uses clause, Plan C (2026-10-05): TPC links units in
  reverse uses order. Status-quo ascending uses linked TPD1BC4 first (MAP
  f5d,fa8,12e8,1c0f,1c71); the single-variable probe V1 (main uses reversed,
  everything else identical) links 0F5D,129D,1BC4,1C0F,1C71 at the original
  paragraphs exactly. `reconstruct` therefore emits the main uses clause in
  descending paragraph order; the MAP gate now asserts linked paragraphs equal
  original paragraphs. Union_diff falls from 124 to 57 runs (32 P1-family
  re-encodings + 25 body runs; the 67 permuted-unit segment words are gone).

- Span-owned bytes listing fix, Plan A (2026-10-05): `_pre_entry_segments`
  unions located-span bytes into the string detector's exclusion set
  (prologue-anchored spans are strong evidence, length prefixes weak), dropping
  the cmp-immediate false positives read as records inside code (59 of 76
  BOMBKI runs overlapped spans, including the 076Bh case from 2026-10-02).
  Recovered as real code: three word constant assignments (one the 076Bh
  cmp-tail itself), the piece-11 span-start call (now converted, dropping its
  begin call), and fully-code span interiors. Suite anchors updated with
  reasons (span-suppression test rewritten to the new contract, markers 19 to
  20, pre-entry sites 98 to 101). Union_diff moves 57 to 127 runs: +4 pre-entry
  P1-family re-encodings in the newly decoded region (same 8BD0/2BC2 family
  item 2 already lists) and +66 body fragments from a -3 body shift (the
  dropped piece-11 begin call shrinks the begin block; preserved-byte islands
  re-fragment). Pre-entry relocation exactness and the bundle gate still hold.

- Data-base pad for named references, Plan A (2026-10-05): the first Pascal
  name-reference exposed that TPC lays program data at ds:0050h when file I/O
  hides in asm/db but at ds:0052h with visible file statements (the original
  has them, the rebuild hides them all). Numeric addresses are absolute so the
  all-asm output never noticed; every converted `Gxxxx := N` resolved 2 low
  (raw census: 57 numeric 0x1D6 plus 1 name-resolved 0x1D4 in an N=1 build).
  Bisection trail: minimal probes identical in both spellings; exactly one
  converted statement flips the base; splits and db-jumps alone innocent
  (n1_nomov correct); a linear-sweep FBASE reading was phantom decodes,
  discarded. Fix: `reconstruct` prepends a 2-byte pad variable whenever the
  model base is 0x52 with no visible file I/O (`_visible_file_io` scans emitted
  statements; the pad goes away with the writeln family). Probe-verified: 58 of
  58 G01D6 stores hit 0x1D6, zero 0x1D4. Union_diff stays 127 runs
  byte-identical to the pre-statement layout; only the informational MAP
  DATA/STACK echo moves.

- Runtime-helper shape catalog (2026-10-05): tpdecomp/helpers.py identifies 7
  System routines by 16 body bytes (offsets move per program, bodies do not):
  str_eq/09D7 (pops 8, flags), str_insert/0900 (pops 10, bounded copy fitting
  Insert), file_assign/02E6 (pops 8, file-record setup), file_open/0369 (pops
  4, framed, mode-selected Reset/Rewrite entries), text_write_str/0701 (pops 6,
  framed), text_writeln/05DD (pops 4, framed), io_check/0291 (pops 0,
  InOutRes). BOMBKI resolves all 7 at the known offsets with no accidental
  matches; 5 verify byte-identically in tp70 fixtures (the string pair has no
  fixture coverage). Names are working labels; probes promote each to its
  Pascal construct.

- Construct promotions by probe (2026-10-05): build/tmp/ construct_probe.py
  compiles Insert/Assign/Reset/Rewrite/ Append/Writeln/if-= against TPC 7.01
  and all shapes match BOMBKI's sites, with the catalog cross-verifying at
  moved offsets (str_insert CC1+04B3, str_eq CC4+058A, file_assign +02E6, Reset
  entry +0364, Rewrite +0369, Append +036E, text_write_str CC3+0670,
  text_writeln +05DD, io_check everywhere). Complete file entry table:
  Reset/Rewrite/ Append share one body via dx=0xD7B1/B2/B3. Catalog records the
  Reset entry fingerprint too; behavior notes upgraded from shape-fit to
  probe-proven.

- Decompilation performance, profile and proposals (2026-10-05): smoke
  baselines `time de.py tests/BOMBKI.EXE` 13.0s, OTCHLAN 5.1s. cProfile (21.4s
  under profiler) attributes: `_convert_crossed` 10.7s over 8564 calls (the
  per-mark full rescans in `_split_statements`: ~110 stmt/call marks times
  thousands of lines times refs, with 5.3M dict.get and 8M min/max calls);
  Capstone one-insn-at-a-time `disasm` 2.4s over 272K calls;
  `_pascal_string_runs` range checks 2.3s (per-start genexpr over code offsets,
  6.9M iterations); `disassemble` wrapper overhead 2.8s; `sweep_until` 1.7s.
  Live `-v` output confirms it: analyse 0.2s, groups 12.6s. Proposals, biggest
  first: P1 index label edges once per split instead of rescanning per mark
  (about 10s); P2 prefix-sum blocked array for the string range checks (about
  2s); P3 batch Capstone calls per buffer; P4 reuse the analyse pass and
  probe-split item lists inside `_asm_groups` instead of rebuilding both; P5
  fold `sweep_until` into the batched sweep. None implemented yet.

- Sub-phase progress (2026-10-05): the 12.7s silence sat in the probe
  `_split_statements` retry loop (one pass holds all 8564 mark rescans), so
  progress threads into `_asm_groups` stages and splitter passes/marks,
  throttled to one line per second (fast calls stay silent). Live `-v` now
  narrates the long pole: passes 27 to 77 with mark positions, pieces cut, body
  split, groups, var, emit. Deterministic unit test fakes the clock; the
  phase-order test ignores indented sub-lines.

- Splitter index (TODO item 6 P1, 2026-10-05): `_first_crossed` replaces the
  per-mark full rescans with one indexed pass over label edges (each edge
  contributes to its earliest crossed mark via bisection; the smallest marked
  set wins, converted in reverse index order exactly as before). BOMBKI smoke
  15s to 5s with byte-identical PAS output; differential test pins
  `_first_crossed` against per-mark `_convert_crossed` (kept for the single-cut
  path).

- Perf thread closed (2026-10-05): memoization (77 hits, 3.8s), P2 prefix sums
  (3.3s), capstone batching via SKIPDATA (2.9s, byte-identical) land BOMBKI at
  15s to 2.9s. Floor audit of the remaining ~2.9s: unique capstone decodes
  ~0.7s (irreducible - every byte decodes once), sweep_until ~0.9s (152
  prologue-candidate sweeps incl. data false positives; only shared-Cs
  micro-gains available without heuristic changes, declined),
  splits/strings/labels ~0.9s of small O(N) walks, defensive copies 0.1s (kept:
  poisoning safety). P4 probe-rebuild reuse declined (saves under 0.5s for real
  restructuring risk). Floor stands near 2.5s; thread closed.

- String recognition beyond the pre-entry tables (TODO item 1, 2026-10-05).
  Measurements first, before any code:
  - The main segment is complete already. Every located span's linear sweep
    consumes the span whole (instruction bytes == span bytes, measured equal),
    so no record can hide inside one; all 1897 pre-entry relocations and 1384
    body ones fall outside every candidate record; and re-running the detector
    with span blocking replaced by body-instruction blocking yields the same
    record set. Nothing is missed, and the current union blocking (spans +
    relocs + body starts) is the strongest of the three.
  - Unit segments were unread: the four BOMBKI user units hold 691 records and
    the seven OTCHLAN ones 624 (15+172+163+198+1+27+48; the earlier 599 total
    was an arithmetic error). `unit_strings` applies the pre-entry detector
    there with the same evidence rules (spans own their bytes, in-segment
    relocations own theirs) and the same three-kind confidence split, with
    code-reference evidence taken from the located spans' direct operands.
  - Relocation evidence is safe for unit data: filtering on the segment that
    *holds* the word (not on its value, which is the segment it points at)
    blocks nothing extra - all in-segment relocation sites already sit inside
    located spans. Filtering by word value instead destroys 40 real records,
    since a string pool can hold bytes that spell a paragraph number.
  - Residual, by design: BOMBKI unit 1C0Fh (OTCHLAN's 1B4Ch, the same unit) is
    one frameless routine, so the prologue locator claims 59 of 1568 bytes and
    27 records read as `possible` where the bytes are code. Blocking with
    chunk-region disassembly was measured and rejected: unit pools live in the
    chunk regions, so it removes all 741 real records. Reachability from
    entries needs full entry discovery, which is the unit decoder (TODO item
    5), so the residual waits for it and is recorded there.
  - Tallies now pinned by tests: BOMBKI 12/30/1/19 runs and 214/432/15/28
    records (213, 431, 14 code-referenced), OTCHLAN 15/172/163/198/1/27/48 -
    including 1CDDh's `a`..`z` one-byte keyboard table, which single-byte
    records classify as `possible` exactly as in the main segment.
  - Far-call resolution re-measured while checking that claim: 1896 of 1897
    pre-entry and 1379 of 1384 body relocation sites decode as lcall (3275
    lcall lines in the listing), so 6 sites stay as db data, not the 60 the
    older entry counted. All six sit inside located spans where the linear
    sweep drifts.

- Error 124 metric for converted Pascal (TODO item 4, 2026-10-05). The metric
  model was calibrated on asm and `db` lines only, and item 4 required the
  Pascal-statement terms before any pre-entry piece could host a statement.
  Measured with TPC 7.0 probes (probes/py/asmstmt_probe.py,
  stmtmetric*_probe.py, dataonly_probe.py, literal_probe.py):

  - An `assembler;` procedure rejects a Pascal statement (Error 36, `BEGIN
    expected`), and a plain procedure's body must open with `begin`. Mixing
    works inside `begin`: `{$S-}` then regenerates exactly `55 89 E5` and `5D
    C3` at the procedure's ends (probe PFRAME: `push bp ; mov bp, sp ; nop ;
    mov word ptr [50h], 0xa ; nop ; pop bp ; ret`), so an original procedure's
    own frame and epilogue can be stripped and TPC's take their place
    byte-exactly. That is the pre-entry "kind switch" mechanism, confirmed.
  - Per-statement charges, from the statement index where a probe program stops
    compiling: `Gxxxx := N` (6 bytes) 12.05 units, `Gxxxx := Gyyyy` (6 bytes)
    14.55, a LongInt constant store (12 bytes, emitted as two word stores)
    18.53 - so 4.6 to 7.1 above `bytes + 1.5`. `_STMT_EXTRA = 8.0` charges an
    upper bound.
  - Per-block charge: a one-`nop` `asm nop end;` block meters at 8.557 and a
    two-`nop` block at 11.046, so 6.06 on top of the block's lines (the second
    `nop` adds exactly 2.5). `_BLOCK_EXTRA = 6.5` charges that per block,
    counted as one plus every statement or piece call that closes and reopens a
    block. A piece split into many blocks now pays for each, which the previous
    model ignored.
  - BOMBKI is unaffected in practice: identical output, still 20 pieces, bundle
    gate green (2 passed, 1 skipped).

- Why the pre-entry kind switch cannot land before the writeln family (same
  probes). The pieces are `[string records][procedure]`, and a plain
  procedure's frame comes first, so the record run would have to move into the
  previous piece - which cannot work: an `assembler;` procedure gets a RET
  appended at its very end (probe DATAONLY: `db 41h, 42h, 43h` emits `41 42 43
  C3`), so the appended byte would land after the record run and shift every
  later relocation site by one. The only glue-free way to put data in front of
  a plain procedure is TPC's own literal hoisting, and probe TWO/ONE/LITONLY
  confirms the exact layout: `[P1's literals][P1][P2's literals][P2]`, one
  record per literal in order of first use, no padding, and the reference is
  the `mov di, off ; push cs ; push di` triple BOMBKI's code already carries.
  So the pre-entry conversion needs the constant-carrying writeln statements to
  regenerate the records; the kind switch is the host, not a separate step. (A
  procedure-level *typed* constant is not that mechanism: `const s: string[12]
  = ...` lands in the DATA segment, and an `assembler;` procedure cannot
  declare a constant at all - Error 90.)

# 2026-10-06

- Native pre-entry WriteLn slice, TODO item 4: BOMBKI piece 0Bh ([51C3h,
  534Bh)) is the first whole run that satisfies the plain- procedure rules. Its
  single record at 5186h is named by six recognized `WriteLn(Text, literal)`
  calls, in matching first-use order; all six pass the known-Text check. The
  emitted Pascal procedure drops its original 55 89 E5 frame and 5D C3
  epilogue, which TPC regenerates under {$S-}; the record is omitted from the
  db listing and reappears as TPC's hoisted literal. Its declaration section
  now precedes procedures so G07A2 is in scope. Visible file I/O removes the
  former 2-byte data-base pad while retaining the original ds:0052h layout.

- Of 230 recognized BOMBKI WriteLn(Text, literal) sites, only these six
  currently convert. Other recognized sites remain assembly/data unless their
  whole record run is backed in first-use order and the frame/file operands
  meet the same constraints; TPC would drop any unreferenced record or hoist a
  different record order, shifting later relocation sites. The mixed P2 run
  also contains records used by string comparisons, so its WriteLn sites stay
  in assembler/data until those literals can be regenerated too. Long statement
  lines over 120 columns are likewise not converted.

- The TPC 7.0 listing compiles and the BOMBKI bundle gate passes. At each
  converted 28-byte call site, the original argument setup and call locations
  are unchanged; the runtime calls are at 0670h, 05DDh, and 0291h, where the
  original uses 0701h, 05DDh, and 0291h. The six call-site segment words
  relocate to TPC's System segment instead of the bundled 1C71h segment. The
  bundle gate checks the entire 28-byte sites with those substitutions, exact
  pre-entry relocation positions, exact linked user-unit bytes, and the
  adjusted target counts. A TPC 7.0 probe also compiles mixed
  printable/control/high-byte source (`'A'#1'B'#128#255`) and verifies the
  hoisted record `05 41 01 42 80 FF`; apostrophe escaping is pinned by a static
  test.

- Codegen smoke after the conversion: `time python3 de.py -v tests/BOMBKI.EXE
  -o build/tmp/BOMBKI.newsmoke.pas` completed in 3.0s (the prior byte-identical
  baseline was 2.9s). The verbose phases report 20 pre-entry pieces, 95 Pascal
  statements, and 114 variable entries; the data-base pad is no longer among
  them. The same verbose OTCHLAN smoke completed in 3.2s with 19 pieces and no
  converted statements.

- End-of-task verification: `PYTHONPATH=. pytest -v` passes with 167 passed and
  2 skipped; the skips are TP 5.5-only exclusions (native WriteLn conversion is
  TP 7.0-specific, and the BOMBKI system-name round trip targets TP 7.0). The
  BOMBKI bundle byte gate and named-vs-plain bundle check both pass.

## 2026-10-06 - BOMBKI linked-unit source pilot

- Added a conservative source emitter for BOMBKI's 1BC4h unit. It accepts the
  segment only when its sole framed far procedure is preceded by a contiguous,
  fully recognized string-record prefix, all records are consumed in order by
  known `WriteLn(Text, literal)` calls, and the trailing bytes are zero. The 15
  string records occupy offsets 0000h..022Ah and precede P022B at 022Bh.

- P022B's original frame/epilogue are regenerated by a TP `far` procedure
  declaration. The data store at ds:0664h becomes `Globals.G0664 := 50;`, the
  15 calls become native Pascal `WriteLn` statements, and all remaining bytes
  are BASM or raw `db`. A packed `Globals` record spans ds:0052h..08A1h (2128
  bytes); the main program refers to it through `TPD1BC4.Globals`, avoiding
  duplicate globals. Other unit shapes remain on the OMF path.

- Verified compilation under the vendored TP 7.01 compiler preserves the
  1200-byte 1BC4h segment at paragraph 1BC4h. The only code-byte differences
  are at the 15 WriteLn helper calls: TPC's WriteStr entry is 0670h instead of
  0701h, and the helper segment words target TPC's System segment instead of
  the original 1C71h segment. The two other helper offsets remain 05DDh and
  0291h. Tests also pin the P022B public, direct main-program call, and
  relocation sites. Opaque unit bytes continue to match exactly.

- End-of-task verification: `PYTHONPATH=. pytest -v` passes with 167 passed and
  2 skipped. Verbose CLI smokes completed in 3.0s for BOMBKI and 3.7s for
  OTCHLAN; `git diff --check` and LF/trailing-space checks pass.

## 2026-10-06 - names for observed frameless unit entries

- BOMBKI's 1C0Fh segment has nine unique incoming far-call offsets across 39
  sites. P000D is the only target at a located framed-span start; eight more
  targets (01CCh, 0263h, 027Dh, 02A8h, 02D4h, 0301h, 0308h, 031Ah) lie in its
  frameless 003Bh..061Fh chunk. Direct opcode-9Ah call references prove these
  offsets are executed entry targets even though no frame is identified.

- Exported these observed offsets as P{offset} OMF publics and far
  declarations, and use their names at BASM call sites. This changes no code
  bytes and does not claim the frameless routines have been source-decoded.
  Static coverage checks all eight declarations and direct main calls; the
  BOMBKI bundle gate checks their MAP offsets and all segment bytes/relocations
  after link.

- Follow-up verification: `PYTHONPATH=. pytest -v` passes with 167 passed and 2
  skipped; the BOMBKI bundle gate passes. Final verbose CLI smokes took 3.0s
  for BOMBKI and 3.7s for OTCHLAN.

## 2026-10-06 - plan for remaining OMF-backed unit bodies

- OMF backing is an intentional byte-preserving fallback, not a claim that the
  other unit code is undecodable. The BOMBKI bundle gate requires the linker to
  keep each complete segment at its original paragraph and preserve all code
  and relocation bytes. The 1BC4h pilot qualified because its one framed
  procedure, contiguous 15- record literal prefix, and zero tail could all be
  regenerated and compared. The other units interleave multiple code spans,
  chunks, and string candidates; emitting only selected procedures would not
  establish the segment-wide layout required to remove the OMF object.

- Remaining BOMBKI source-emission inventory: 1C0Fh is 1568 bytes with two
  located spans, a 1509-byte frameless chunk, and 28 catalogued string records;
  0F5Dh is 13312 bytes with 12 spans and 214 records; 129Dh is 37488 bytes with
  33 spans and 432 records. In 1C0Fh, eight observed far-call offsets in the
  frameless chunk are now named, but those public aliases do not distinguish
  its near-call routines from the string candidates. Prior analysis found 27
  possible records in that region whose bytes are code.

- Plan: first analyze 1C0Fh by tracing near-call and branch reachability from
  its init and observed far-call entries; use RET/RETF and control- flow
  evidence to separate routines from literal pools, leaving any unresolved
  bytes numeric. Then generalize source emission for multiple spans/chunks and
  interleaved literal data. Test 0F5Dh next and 129Dh after it. An OMF object
  is replaced only after TPC compilation proves the complete unit bytes, public
  offsets, relocations, and paragraph; otherwise the OMF representation remains
  authoritative.

## 2026-10-06 - unit reachability and size-based gap types

- Added `unit_reachability` for a linked unit. It starts at located procedure
  spans, a traced unit initializer, and offsets proven by relocated far calls
  into that unit. Direct near calls enqueue their targets and preserve the
  caller continuation; conditional branches enqueue both paths; direct jumps
  follow their target. Returns stop a path. Indirect transfers and undecodable
  bytes are recorded rather than guessed. Every segment byte is exposed as
  uniquely reached code, conflicting decode, or unknown; unknown is not treated
  as data.

- BOMBKI 1C0Fh has ten roots (0000h, 000Dh, 01CCh, 0263h, 027Dh, 02A8h, 02D4h,
  0301h, 0308h, 031Ah). They reach 326 instructions and 774 uniquely owned
  bytes in seven disjoint runs; the final run ends with RET at 061Eh. No
  overlapping decodes or unresolved paths were observed. Sixteen of its 28
  catalogued possible short-string records overlap reached code and are marked
  as code candidates, not string data. The other 12 candidates are in unknown
  intervals, as are all other unvisited bytes. This pass narrows code/data
  candidates but does not establish all frameless routine boundaries.

- Added `unit_routines` to trace each known root and reachable near-call target
  as a candidate routine region, stopping calls at their return continuation
  and returns at their exit. It covers all uniquely reached code in both
  residuals, but records 89 shared bytes at 0489h..04E1h between the 0482h and
  0489h entries. The 0503h and 050Ah entry bodies also tail-jump to 0614h.
  These are shared/tail-transfer facts the source layout must preserve, not
  evidence that the regions are independent Pascal procedures.

- A TPC 7.0/7.01 unit probe confirms that a far `assembler;` procedure always
  receives a compiler-appended `RETF` byte. The body `AA BB` becomes `AA BB
  CB`; an explicit `CC CA 02 00` (`RETF 2`) becomes `CC CA 02 00 CB`. Separate
  source procedures therefore add a byte after callee-popped exits unless the
  emitter accounts for it. This measured layout cost, plus the 89-byte shared
  entry region, is why OMF remains authoritative until a whole-segment source
  layout passes.

- Running the same pass across BOMBKI's other user units found no candidate
  record overlapping reached code: 0F5Dh has 12 roots, 3203 instructions, 8073
  code bytes, and 214 candidates; 129Dh has 33 roots, 9073 instructions, 24967
  code bytes, and 432 candidates; 1BC4h has one root, 238 instructions, 640
  code bytes, and 15 candidates. Unvisited bytes in these segments are still
  unknown, not automatically promoted to data. OTCHLAN 1B4Ch has seven roots,
  296 instructions, and 698 code bytes; 14 of its 27 candidates overlap code,
  leaving 13 unvisited candidates unknown. This improves its boundary evidence
  but does not remove the separate toolchain and variable-model blockers for a
  byte-exact bundle.

- Per-entry grouping covers every uniquely reached byte in all measured BOMBKI
  and OTCHLAN user units. The only shared regions are the same 89 bytes in
  BOMBKI 1C0Fh and OTCHLAN 1B4Ch; the other unit maps have no shared or unowned
  reachable bytes. This gives a stable candidate entry/code map for 0F5Dh and
  129Dh, but unvisited bytes remain unknown and entry maps alone do not prove
  which runs are literal data.

- Added an explicit storage heuristic for unreferenced global gaps in the main
  var section and the shared unit `TGlobalData` record. It chooses the most
  common already-inferred scalar type of the same size; ties use a conventional
  TP 7.0 type (2 bytes prefer Integer), and unmatched sizes remain byte arrays.
  Ordinary global variables are word-aligned by TPC, so odd-start multi-byte
  gaps also remain byte arrays; packed unit-record fields have no such
  alignment. BOMBKI has 72 inferred Integer and 23 Word globals, so its 2-byte
  gaps use Integer. These fields remain unreferenced and preserve the original
  storage size; the type is not claimed to be the original declaration. TP 7.0
  and 7.01 compile probes accept the 1/2/4/6/8/10-byte scalar spellings. A
  31-byte packed-record probe reports a 32-byte TPU variable block, with one
  final word-alignment byte; BOMBKI's 2128-byte shared record is already even,
  so that unit-layout padding does not change its size.

- Unit string chains now prefer code-referenced starts when overlapping
  candidates compete: BOMBKI 0F5Dh recovers its 27CFh/2814h/2855h WriteLn
  literals and 129Dh its 2E50h literal, replacing spurious inner-payload chains
  (0F5Dh 215->214 records, 210->213 code-referenced; 129Dh 433->432, 430->431).
  Far-call instructions are excluded from the unit reference set: their
  System-helper offsets can numerically coincide with a unit offset (1C0Fh
  0369h is both System file_open and a unit offset) and must not mark a
  candidate as code-referenced. 1C0Fh keeps 19 runs, 28 records, and zero
  code-referenced candidates.

- Ordered-layout check for BOMBKI 1C0Fh: 774 reached code bytes against 794
  unknown bytes; 16 of 28 candidates overlap reached code and none of the other
  12 is named by reached-code operands (far-call operands excluded), so no
  unknown candidate has literal-data evidence yet. With the 89 shared bytes,
  the 0503h/050Ah tail jumps to 0614h, and TPC's appended far-RET byte per
  procedure, no whole-segment source layout passes yet and the unit stays
  OMF-backed.

- `unit_layout` tiles every BOMBKI/OTCHLAN user unit with no gaps: 1C0Fh yields
  14 regions (seven code runs holding all 22 routine entries, seven unknown
  runs holding no entries). Code region 0000h carries relocations
  0009h/0024h/0037h; unknown region 0138h carries 013Bh (`mov ax, 1D49h`, a
  filler-segment reference needing its fixup). Candidates
  0132h/016Fh/0250h/029Ch each straddle a code/unknown boundary and can never
  emit as string data. All other units tile the same way with zero entries in
  unknown runs; 1CDDh (no roots) stays a single unknown region.

- 0F5Dh/129Dh repeat the 1BC4h pilot shape per procedure: all 12 plus 33 spans
  are framed far with empty frames, and every inter-span gap is byte-covered by
  records (129Dh has three zero-length gaps of back to back procedures). But
  per-procedure literal uses mostly fall outside WriteLn plus word stores
  (0F5Dh proc00: 25 gap references, 7 WriteLn covered; 129Dh proc31: 16
  references, none WriteLn), so unit emission beyond the pilot waits on the
  item-4 statement families. 1C0Fh stays hardest (frameless near/far mix,
  shared tail, unreferenced unknowns).

- Item-4 survey of all 19 pre-entry spans (643 records, 230 WriteLn sites):
  every non-plain span's run exceeds its WriteLn first-use set (span05 36F4h
  nearest at 7 of 8, span16/P2 at 51 of 64, span17 has no sites), and no site
  names a literal outside its own run. Span05's missing 36EBh record is last in
  run order and last in use order (string-op call at 381Fh via System 0900h),
  so that one family converts the span with order already matching. Span16's
  thirteen otherwise-uncovered records split into two families: twelve go
  through string-equality compares against G0564 (setup plus str_eq 09D7h plus
  je/jne, 68 sites in span16, 160 pre-entry-wide, all against 0564h), and 5FBDh
  `%.' goes through a Write-arity shape carrying width words via helper 0789h.
  The `str_eq_cmp` recognizer is landed with pinned tests; polarity probes and
  if-structuring are the next step after it.

- If-structuring for span16: conditions become `if` lines with uniform
  begin/end (probe-proven transparent for empty, pure-asm, and mixed bodies),
  bodies emitting through the same per-instruction path with recursion for
  nesting; spans with empty/backward/crossing compare bodies stay assembler.
  Fix found by bisection: `_piece_entries` must map before `_mark_plain` drops
  plain frames, and statement lines count for first-instruction mapping -
  otherwise body calls miss their pieces, gain `begin` calls, and shift every
  later segment. Ten spans go plain (144 WriteLn, one assign, 15 mixed Writes,
  112 ifs at 106 `=` to 6 `<>`); the bundle gate pins every converted site
  byte-exact with this link's helper offsets.

- String-assignment probes (ASGSTR/MIXU, probes/py/strassign_probe.py): `S :=
  'literal'` is a 19-byte (literal, variable, maxlen) setup plus the
  bounded-copy far call, byte-identical in skeleton to BOMBKI 381Fh (the 0xFF
  word is the destination maxlen, not the index). The MIXU TPU block proves
  literals hoist in first-use order across WriteLn and assignment kinds, with
  the assign literal last - matching span05's run ending in 36EBh. The
  `str_const_assign` recognizer is landed with pinned tests (2 BOMBKI sites,
  both into the G0564 string variable); span05 integration and its bundle gate
  have since landed (see below).

- Write-arity integration: `_writemix_sites` plus Integer variable names feed
  the unified order and a five-argument `Write(...);` emission branch (67
  bytes, 30 instructions consumed). All 16 sites share file 07A2h, Integer
  longs 019Ch/01D4h, and `'>'`; nothing newly converts yet (span16 waits on its
  comparisons), so output is byte-identical and the boundary is pinned by test.

- Equality polarity probes (EQB, probes/py/eqpolar_probe.py): TPU blocks prove
  `if S = 'lit'` compiles to compare plus JNE over the body and `if S <> 'lit'`
  to JE over the body. BOMBKI is 139 jne (=) to 21 je (<>), and all 68 span16
  compare sites jump inside span16, so the future if-structuring never leaves
  the piece. Unified first-use order across WriteLn, compare, and (once
  recognized) width-arity sites reproduces span16's run order exactly, so order
  already matches there too.

- Write-arity discovery: span16's 5FBDh belongs to one uniform 67-byte
  `Write(Text, Long, String, Long, Char)` statement (12 identical sites: file
  07A2h, Integer longs 019Ch/01D4h promoted with `cdq`, literal, `'>'`, arms
  0789h/0701h/0789h/067Bh plus closer 05FEh and io_check). Probes W0-W3 prove
  omitted widths emit the same default zero word and length-1 literals are
  Chars; probe W5 is the byte proof, and its program links the three new arm
  bodies byte-identically in stock 7.01 output. The `write_mixed_call`
  recognizer is landed with pinned tests (16 sites, three more helpers
  catalogued). IFM proves `if` conditions compose with BASM bodies
  byte-transparently, so structuring can keep unconverted body bytes numeric.

- If-body codegen probes (IFB/IFG, probes/py/ifbody_probe.py): TPU blocks prove
  bodies concatenate transparently after the compare jump (WriteLn alone JNE
  +1Ch, store alone JNE +06, both JNE +22h; goto is JNE over a short JMP;
  if-else is JNE over then-body plus over-else JMP). Span16 body census: 27
  store-only, 14 WriteLn, 14 goto-only, 12 far-call, 1 complex body with a word
  compare; the dispatch is flat with no nesting. Open: structuring (bodies with
  branch targets as Pascal if/goto), then the Write-arity recognizer for 5FBDh.

- Span05 36F4h converts: `_plain_spans` now unifies WriteLn and
  string-assignment sites in address order with unified first-use order (string
  variables thread through the widened `_var_name_map`, which is safe because
  every other consumer checks the kind), and `_pre_entry_items` emits `G0564 :=
  'PAMIETAJ';` covering 19 bytes. The rebuilt bundle is byte-exact at all eight
  span05 sites with the 0670h and 06B6h helper substitutions pinned, and the
  relocation counter balances (one old-System fixup moves to the new System).
  Static pins: one assign statement, thirteen WriteLn, span04's 2B75h record
  still data.

- Pre-entry word stores convert in plain pieces (43 sites): the same `G := N;`
  treatment the body uses, with Integer sign rendering, needing no order or
  hoisting interaction. The bundle gate passes unchanged.

- File identification for BOMBKI's Text variables: the 1C0Fh unit initializer
  (000Dh) opens both console files [moved to analysis-errors.md] -
  `Reset(G06A2)` at 0021h (input) and `Rewrite(G07A2)` at 0034h (output), after
  033Ch pre-fills the file records (fmClosed D7B0h, 128-byte records) with
  driver entry 0367h. [moved to analysis-errors.md] Keyboard input and screen
  output use Polish glyphs, which is why all 230 WriteLn shapes target 07A2h
  while 49 ReadLn shapes read 06A2h into the 0564h command buffer. Separately,
  G007Eh is assigned `'pliki.tpu'` twice (02E6h) with Rewrite/Reset - the
  save/data file.

- Init-block identification (probes INTA/INTS/INTB/INTS2,
  probes/py/initfile_probe.py): stock TPC emits unit-init file setup as
  `Assign(F, name)` plus Reset/Rewrite far calls with a filename pointer and 9A
  calls, with StackCheck unless `{$S-}`. BOMBKI 1C0Fh's init (000Dh) matches
  only that skeleton - so far, so custom. But the stock TPLs settle it: 1C0Fh
  is stock Crt code, 1130/1130 non-reloc bytes identical in both 7.0 and 7.01
  (the earlier hand-rolled claim was wrong - stock Crt's own init uses the same
  `push cs` plus near-call convention twice, and its 033Ch is AssignCrt
  itself). The sole code difference is AssignCrt's installed driver word (0367h
  vs stock 032Ch). A future 1C0Fh emitter therefore regenerates the skeleton
  plus the Reset/Rewrite calls as Pascal and keeps the prefill/driver bodies
  numeric; linkage stays correct through the fingerprinted helpers, which is
  what makes the rebuilt EXE open the right files.

- Stock init matchers (`tpdecomp/stockunits.py`): literal init bodies for every
  stock TPU that has one (Crt/Printer 7.0/7.01/5.5/BPL, WinCrt/WinPrn;
  System/Overlay/Dos and the rest have none), matched with loader-relocated
  words wildcarded on both sides. Inits always link whole, so they identify
  what an EXE uses: BOMBKI 1C0Fh and OTCHLAN 1B4C both match Crt (7.0, 7.01,
  BPL 1.6); game units and init-less segments match nothing. OMF-backed unit
  stubs carry the match as a comment. Open next: naming observed far-call
  entries with real Crt procedure names from the TPU entry table.

- The other well-known unit is Dos: OTCHLAN 1B44h is stock Dos block 1
  (GetDate/SetDate/GetTime/SetTime) linked whole at offset zero with zero
  padding to 128 bytes - per-block (not per-procedure) linking, byte-identical
  in 7.0/7.01/5.5 but not BPL. OTCHLAN calls GetTime (0036h) twice from main
  and once from 0D57h. Dos has no init section, so only code matching (not init
  matching) can find it; the matcher covers every stock code block with the
  same literal discipline. OTCHLAN 1B4Ch stays init-identified as Crt while its
  video-detect region carries a 35-byte game patch - the two levels disagree
  correctly (identity vs pristine body).
- Entry promotion (`stock_entry_names`): each code hit rebases its block's TPU
  entries to linked offsets, and an observed entry takes the real name only
  when 7.0 and 7.01 agree on it (their Crt tables are identical) and no second
  unit claims it. BOMBKI 1C0Fh promotes 8 entries; the rebuilt map carries
  ClrScr etc. at the original offsets and the byte/relocation gate still
  passes. A promotion loop variable shadowing the bundle `name` parameter
  briefly renamed main outputs (BOMBKI's Crt `Window` proc sorted last and
  masked it as WINDOW.PAS); loop variables now avoid the parameter name.

- Random(limit) is the next item-4 family (20 BOMBKI body sites): the helper at
  1C71h:0BE4h is a 29-byte seed-multiply body (`call; mul/mul/add/adc; mov ax,
  dx; retf 2`), byte-identical in stock 7.01 output outside the seed-fetch
  displacement, so the catalog fingerprints the stable 16-byte core past the
  entry call (entry must be a near call, guarding mid-body matches). Probes
  RND1/RNDF prove `mov ax, N; push ax` (const), `push [V]` (variable), an
  optional single `inc ax` for `+ 1`, and `mov [W], ax`; `+ 2` compiles to two
  incs (probe R4, repudiated) and long-scaled results (`xor dx, dx`, 2 sites)
  belong to the future longint-expression family. The 20 sites emit as `G :=
  Random(N)[ + 1];` in body and bundle (qualified names); the gate counts the
  20 moved fixups and still passes. OTCHLAN's helper sits at 10C9h with
  byte-identical bodies, so the fingerprint ports cross-toolchain. BOMBKI
  pre-entry holds 9 more sites outside plain pieces (not wired); its 170 129Dh
  unit sites wait on the broader unit emitter.
- Decompilation metric (`code_ratio`, emitted per PAS on every successful run):
  each line is stripped of `{ }`/`(* *)` comments string-aware first, so
  comments never count anywhere; asm spans run `asm`..`end;` inclusive, inline
  forms count once, every other remaining line counts as Pascal. `db` needs no
  rule: it only occurs inside `asm` blocks. BOMBKI bundle pins: main 760/14709,
  title unit 167/10, stubs asm-free. Building it caught two real counting bugs:
  the close pattern lacked its `^\s*` anchor, so `.match()` never matched
  indented `end;` and nearly the whole file counted as asm; and comment lines
  inside `asm` blocks counted as asm until the strip-first rewrite (867 such
  lines in the main program). The counting example in tests is a complete unit
  TPC accepts - no freestanding `db`, which is not valid Pascal outside `asm`.
- Cross-run jumps in source-emitted units: the pilot's TICK-loop tail (`call
  KeyPressed; or al,al; jne exit; jmp back`) kept its backward E9 as `db` for
  want of a label - the target sits on a converted statement in another run.
  BASM now accepts `jmp Lxxxx` to a declared Pascal label with exact bytes
  (probe probes/py/label_probe.py), so targets on native statement starts get
  `label` declarations plus prefixed lines, while shortenable jumps stay data
  (TPC would re-encode them) and mid-run targets keep the old db form. The
  shared margin rule lives in `disasm.shortenable_jump`. The 1BC4h loop shape
  is a `repeat..until KeyPressed` awaiting the loops family; only its jump
  mechanics changed.
- Crt routine calls (`crt_call`): argument setup plus a named far entry
  resolves to native Pascal, since signatures are stock-known (TPU arities,
  callee pops retf 2 / bare retf) and the Crt segment is preserved whole
  (converted calls rebuild byte-exactly, no gate substitution, reloc counts
  unchanged). Probes CRT/CRTU prove bare calls, `mov ax,imm`/`push [w]` word
  args, and `mov al,imm`/`mov al,[b]` byte args (low byte, even of a word
  variable; Integer vars accepted like Word). Game sites: ClrScr/NoSound bare,
  Delay/Sound/TextColor consts, 2 in the body and 22 in source-emitted 1BC4h;
  the four single-word signatures are spelled in the stub interface (bare
  entries make TPC reject arguments with Error 85). KeyPressed/ReadKey return
  values and never match.
- General Write recognizer (`write_stmt`, compositional over argument lists of
  any length): file setup, value groups (string literal/variable, long
  variable/computed, char immediate), closer-or-terminator tail. Game-wide
  arities run from 844 bare `(S,)` and 66 bare `(L,)` through `(S,L)`, `(L,S)`,
  `(S,S)`, `(S,L,C)`, `(L,S,L,C)` to a 12-argument monster; every width is
  default-zero and every char value is an immediate (`>`, `%`, `/`). Probes
  W678 prove bare-long, true string pair, and string-variable forms. The old
  per-arity recognizers are exact subsets (same addresses and lengths); matches
  never overlap. `unit_run_coverage` proves the emitter's literal premise for
  all three emittable units: 0F5D 12/12 spans, 129D 33/33, 1BC4 1/1 order-exact
  with zero uncovered and zero cross-span records (span 1233h's 0x1186h
  included via `(S,L)`). No unit span contains a computed-long group (those
  live only in body/pre-entry code), so unit emission needs no expression
  rendering.
- Unit-emitter aiming survey (BOMBKI 0F5Dh/129Dh reached code): shape-start
  counts are dominated by already-landed families (0F5D: 124 WriteLn, 93 eq, 48
  word, 15 mixed, 15 ReadLn, 4 Random; 129D: 245 WriteLn, 214 word, 163 eq, 77
  Random, 10 str-assign, 1 mixed, 2 ReadLn). Counts overlap (one instruction
  can start several shapes), so per-procedure all-shapes-covered analysis is
  still needed, plus the machinery itself: multi-procedure emission with
  per-procedure literal runs, near-call signatures, and the whole-segment byte
  gate. The families are no longer the gap.
- ReadLn(Text, s) converts (30 body + 15 pre-entry plain sites): the string arm
  (06C6h) carries a per-link conversion pointer and the terminator (059Dh)
  per-link call displacements, so the catalog gains masked fingerprints (mask
  bytes never compared; entry frame opcode stays compared). Probes RD/RD1 prove
  file + string + 0FFh maxlen + arm + terminator + IOResult; `ReadLn(s)`
  without a file compiles identically (TPC passes Input explicitly), so
  emission always names the file. Every game site reads Input (06A2h) into
  G0564h. The gate asserts each pre-entry site byte-exact with TPC's discovered
  (not pinned) helper targets and counts 3 moved fixups per site, body and
  pre-entry. Open: the 1 pre-entry plain `Read` (closer tail), 5 non-plain
  pre-entry sites, 17 unit sites, short-string maxlens, the char arm.

- Verification: `PYTHONPATH=.:tests pytest -v` passes with 188 passed and 2
  skipped, including the BOMBKI bundle byte/relocation gate and both 7.0/7.01
  scalar compile probes. Verbose CLI smokes: BOMBKI 3.0s and OTCHLAN 3.9s
  (`de.py -v`). `git diff --check` and file newline/whitespace checks pass.

## 2026-10-06 - implicit standard files: WriteLn works at runtime

- Converted file statements now omit the file argument when it is 06A2h (Input)
  or 07A2h (Output); anything else stays explicit. Evidence chain: only disk
  file 007Eh is ever opened in code (Assign+Reset+Rewrite run, so it works
  either way); the pair is opened solely by the dead Crt init, exactly as stock
  opens the standard pair; all 45 game reads use 06A2h, all 159 game writes use
  07A2h, zero crossing. A probe (RD4) proves `ReadLn(s)` compiles
  byte-identically to the explicit form apart from the file word, so the change
  is one substitution per site - same class as the helper-offset moves - with
  zero new bytes and no paragraph drift. The uses closure already covers both
  startup-called inits in startup order (pinned by test). [moved to
  analysis-errors.md] The rebuilt entry calls Crt init (1C0F:0x0D), so the
  driver installs; Crt routines fall back to BIOS behavior and the heap is
  untouched by game code (no heap helpers anywhere in it).
- TPC's Input/Output offsets move per link (they follow unit and program data:
  0152h/0252h in a minimal link, 08A2h/09A2h in the bundle link), so the gate
  discovers them from the rebuilt System init's Assign+Reset/Rewrite immediates
  (`_tpc_standard_files`, Reset-first order) instead of pinning them. Per-site
  byte asserts substitute the file word alongside the helper words.
- Runtime proof, replacing the 105 abort below: a minimal program through the
  same toolchain prints, reads piped stdin, and exits cleanly (`hello-title`,
  `num=42`, `got:abc` - pinned by `test_implicit_file_io_runs_clean`). The
  rebuilt BOMBKI prints its full title screen to stdout and enters its input
  loop (original: same title to video RAM, then keyboard wait; unobservable
  headless either way). Harness lesson: DOSBox-X `< nul` swallows the rest of
  the shell line, so game runs must redirect stdout only; host stdin stays
  detached.

## 2026-10-06 - rebuilt EXE never runs unit inits: files stay closed
[moved to analysis-errors.md]

- The original BOMBKI startup (cs:B0CFh) makes two unit-init far calls before
  the main frame: `lcall 1C71h:0000h` (System init) then `lcall 1C0Fh:000Dh`
  (Crt init). The Crt init installs the custom console driver and opens the
  file pair: Reset(G06A2h) for input, Rewrite(G07A2h) for output.
  Reconstruction drops both calls as startup glue, and no emitted unit PAS
  carries an `initialization` section, so TPC's startup has nothing to call:
  the rebuilt startup is TPC's own System init (`lcall 1D4Fh:0000h`), frame,
  StackCheck, body, Crt init and the wrapper/body calls; the dropped game-unit
  init calls are the open M1 item. [moved to analysis-errors.md] The game init
  bodies survive as dead bytes inside the OMF blobs.
- This is the ignored implication of the `uses` directive: `uses X` means X's
  initialization runs before use. Our bundles link the code but never run it.
- Runtime proof (harness: probes/py/run_probe.py, DOSBox-X, `< nul > out.txt`,
  25 s timeout): the original runs past all file I/O and waits at ReadKey
  (timeout, empty stdout - Crt writes go to video RAM, not stdout); the rebuild
  aborts immediately with `Runtime error 105 at 1BC4:025C.` - file not open for
  output, on a source-emitted title WriteLn through never-opened G07A2h. The
  Pascal path itself works (it got there); only the unopened file kills it.
- MAP check of a red herring: TPD1BC4.Globals lands at 1E15h:0052h, so
  Pascal-side fields coincide with the absolute ds offsets OMF code uses (field
  G07A2h at ds:07A2h both ways). No split-brain; the single defect is the
  missing inits. OTCHLAN has the same shape (1BAEh + 1B4Ch inits dropped).
- Fix tension: restoring the calls is required work (M1), not optional [moved
  to analysis-errors.md]. Restoring them (stub `initialization` sections or
  explicit main-start calls) adds bytes that move every later paragraph -
  incompatible with the current exact-paragraph gate. Also the game System init
  writes heap/stack state at game ds offsets that TPC's own System manages
  differently in the rebuild, so even the minimal fix (Crt init only) needs
  behavior verification, not just bytes. Options: (a) gate-allowlisted init
  deltas, (b) a separate runnable variant beside the byte-exact bundle, (c)
  document the gap. No product code changed for this entry.
- 0F5Dh multi-procedure unit emitter landed 2026-10-07 (whole-segment gate
  green: 13kB unit byte-exact under file/helper substitutions). Every
  inter-span run tiles byte-for-byte with string records and every span is
  far-framed with no params, so the pilot generalizes to (run, proc) repetition
  with per-procedure first-use-order statements. New conversions: compositional
  write_stmt (bare Write included), string-if with recursive bodies, Random,
  ReadLn, word-copy `W := W` (probe WC). Integer if/else chains and loops stay
  BASM - only literal-naming shapes must convert. The 8 `je`-over-`jmp` sites
  are `if S <> 'lit' then goto` shapes that a pure-then reading reproduces
  byte-exactly (no goto support needed). Two emitter bugs caught by the gate: a
  condition body never flushed its trailing asm run (the db jump leaked past
  `end;`, diverging both bytes and control flow), and `label` declarations past
  127 chars need wrapping (Error 11). Guests reference the host record
  qualified (TPD1BC4.Globals); 1BC4h keeps hosting so main is unchanged. 0F5D
  metric: 675 pascal / 539 asm.
- Cross-block jumps via Pascal labels landed 2026-10-07 (main fallback count
  359 to 63 with the byte gate green). An asm-local `@L` reference cannot cross
  an `asm...end` boundary (Error 82), so the splitter db'd every crosser; a
  procedure-scoped Pascal label carries jumps across freely. Probes: short/near
  jumps across blocks are byte-exact (V1/V2/V3/LP2 in
  probes/py/label_*_probe.py), labels may prefix `asm` blocks, declaration-part
  labels cost nothing against statement limits (DEC), and unused labels are
  legal (DANGL). Two probe traps: `Far` is a BASM keyword (use L-prefixed
  names), and label declaration lines need wrapping (Error 11, shared
  `_label_decl` now in disasm.py). Two implementation traps, both caught by the
  gate: the condition-body run must flush inside its own begin/end (0F5D work),
  and converted edges must skip the marks phase or they shadow later marks
  forever (an unconverted, unsplit edge is an Error 82). Survivors stay db
  where labels cannot go: calls (8), jumps TPC would shorten, cross-procedure
  targets, and mid-run targets. `assembler;` procedures never gain labels (no
  marks there by construction). Metric: main at 1002 pascal / 14604 asm.
- 129Dh multi-procedure unit emitter landed 2026-10-07 (33 spans, whole-segment
  gate green with only file/helper substitutions). New machinery, each
  probe-backed: same-unit far calls rebuild as `push cs` plus near call (probe
  FC; all 68 intra-unit calls pair up, so the 3 far-unobserved spans stay
  referenced with no special retention); string `or` chains thread je-to-then
  per disjunct with the last jumping to the join (probe ORN; sequential
  empty-thens would keep `74 00` per probe EMT, so the game shape is
  definitively OR); statement folding past the line cap (probe FLD); TPC's own
  127-column limit replaces the conservative 120 for unit statements (probe LL:
  127 compiles, 128 is Error 11). Unit-evidenced word/integer kinds refine
  filler gaps layout-exactly (01B4/0214 retype, 01BA-01C0 carve; conflicting
  inferred kinds fail the span); the host record carries the refinement so main
  is untouched. Private spans keep `far` on their implementation definition
  (probe PV). A shared db_note rule keeps reg-reg moves TPC would re-encode as
  data (probes DU/DU8: TPC always takes the direction-clear form) - this also
  covers the known P1 `8BD0/03C2` sites. Project changes: foreign callers no
  longer veto candidates (0F5D calls 129D), the host edge lands only on
  success, and host-callers stay OMF (uses cycle). 129D metric: 1414 pascal /
  4664 asm.
- Real stdlib uses for Crt landed 2026-10-07: decoded and main code name `Crt`
  directly instead of the extracted `TPD1C0F` stub, whose OBJ+PAS pair survives
  underscore-renamed (`_TPD1C0F`) as documentation only (header-marked
  stdlib-equivalent, never linked). A spike proved the decisive property first:
  real Crt links at its original paragraph (0x1C0F), so the exact-paragraph
  scheme survives intact. Game code never touches Crt-owned data (zero absolute
  references from game segments into Crt-owned offsets), and the custom console
  driver was already dead, so the only behavior delta is real Crt init running
  again (as in the original). The gate pins Crt calls by stock name with
  per-link discovered offsets, plus one extra startup fixup for the init call.
  System internals stay blob-backed: helpers are not interface routines, so the
  blob goes only with the full helper conversion endgame (StackCheck, ~600
  IOResult sites, arms).
- Unknown-helper step 1 landed 2026-10-07: 072D/03BE/07BD/07FA all
  fingerprinted (exact 16B windows, byte-identical game link vs stock 7.01
  maximal link in probes/py/maxref_probe.py) plus `read_int_call` (85 sites: 78
  plain Read, 6 ReadLn, 1 LongInt; word/byte/LongInt stores) and `close_call`
  (2 sites) recognizers. Findings: 03BE is Close (probe RD701: file, call,
  IOResult, no store; Eof/Eoln/SeekEof are their own arms, unused by the game);
  07BD/07FA are LongMul/LongDiv cores (dx:ax protocol, probe RD701: `l := i *
  l` and `l := l div i` shapes); 059D/0900 stragglers belong to integer-ReadLn
  terminators and long-scaled Random (longint-expression family). The 072D
  selection mystery stays open: identical file-plus-store skeletons compile
  through 06C6 under our 7.01 but 072D in the game link (same build string,
  twin present but uncalled in fresh links). Conversion proceeds by
  substitution (072D-game to 06C6-ours, file/helper words remapped, stores
  identical) - the same standard as the WriteStr helper move. Byte-store reads
  (9 sites, all in assembler-only pre-entry) stay BASM: no byte kind is
  modeled, and units/body only ever store words.
- Unknown-helper step 2 landed 2026-10-07: numeric Read/ReadLn converts in body
  (3 sites) and 129D (2 sites), all terminator-form word reads from implicit
  Input. TPC 7.01 lowers `ReadLn(Input, i)` through its own per-link integer
  arm in the same 23-byte shape (probe RDINT in probes/py/rdint_probe.py: file
  setup, arm, store, terminator, IOResult), so the gate substitutes the arm by
  fingerprint name exactly like every other helper move. The arm's `mov ax,
  imm` System-data pointer moves per link (game 0764h, minimal link 066Ch,
  maximal link 0764h), so text_read_int moved from exact to masked fingerprints
  (bytes 10-11 masked, opcode kept); the mask also fires in OTCHLAN's System,
  whose body has zero matching sites. Close converts nowhere yet (both game
  sites sit in assembler-only pre-entry), but its recognizer is wired in body
  and units symmetrically. Pre-entry reads (80) stay BASM: span 7D80 needs
  Assign conversion plus plain-span extension, and its LongInt/byte dests are
  unmodeled. Runtime proof: INTTEST reads 41 as Integer and prints 42. Metric:
  BOMBKI (1007, 14588), 129D (1416, 4646).
- Expression step 1 landed 2026-10-07: word/LongInt assignment operators (`W :=
  0`, `W := A +/- C/B` incl. inc/dec +/-1/+/-2 spellings, `L := 0`, `L := L +/-
  C`, `L := L + V`; probes ARTOP in probes/py/artop_probe.py, ARTOP2, ARTOP3,
  ARTOP4, ARUNIT). Emitted: 67 body + 27 0F5D + 216 129D statements, all inline
  (zero helper fixups, so the gate needs no relocation change). Unit codegen
  matches program codegen per ARUNIT (the xor/call after each frame is the
  shared StackCheck prologue). Two soundness scares, both resolved: (1) a 129D
  span failed strict emission on two dozen unnameable zero-stores to an
  unmodeled word array (01E2-0210) - unnameable arith operands now stay BASM
  instead of failing the span; (2) a mixed-kind `G01B2 := G018E - G01B6`
  (integer minus word) rebuilt 40 bytes long - probes ARTOP3/4 prove TPC widens
  mixed word/integer pairs to 32-bit while same-kind pairs and all const forms
  stay pure 16-bit, so var-var pairs convert only same-kind (the 44A6 mixed
  shapes stay bytes; the word-default model cannot tell an unmarked integer
  from a word, and bytes decide). Metric: BOMBKI (1086, 14415), 0F5D (704,
  433), 129D (1676, 3966). Still BASM: call-involved Random residues,
  shift/mul/div and min/max-clamp expressions, pre-entry arith (span unlocks),
  Assign/Reset/Rewrite/Close, boolean contexts, loops, case.
- Expression step 2 landed 2026-10-08: then-only numeric `if` conditions in the
  body (90 const-operand + 9 var-var sites; probes COND1 in
  probes/py/cond1_probe.py, COND2, IF124, IF124B, IF124J). Headers: mem-imm
  (`83/81 3e`), reg-mem (`mov ax` + `3b 06`), and je-over-jmp far equality;
  polarity table has equality kind-free with relationals unsigned for Word and
  signed for Integer; var-var relationals need same-kind pairs (ARTOP3 widening
  rule); high-bit imm8 only spells negative Integer (COND2: 226 takes `81`, -30
  `83`). Bodies emit sequentially (statements, nested ifs, assembly mixed under
  one begin/end); jumps never leave, inside labels join only from within,
  crossing outers stay BASM. Two splitter fixes came free with the family: body
  splits now charge each break line `_BLOCK_EXTRA` (converted `if` structure
  fragments open `asm` blocks without adding bytes, and cap-riding parts failed
  TPC's close-time check), and cuts back up past `if` bodies instead of
  unbalancing them (the join rides the `if` line as a ref). The body _C splits
  grow the main segment, so the 0x16F9 spot pin and the paragraph identity pin
  went layout-relative (order + remapped word). Metric: BOMBKI (1368, 14389), 2
  _C procedures. Still BASM: byte compares, computed-operand compares,
  call-involved and shift/mul/div expressions, pre-entry control flow (span
  unlocks), Assign/Reset/Rewrite/Close, loops, case.

## 2026-11-02 - DIGIWARR 0BB0 byte-perfect; Assign fingerprint stock check

Prior-session salvage, committed as found (its probes and visions listed below;
this session re-verified the tree: static suite green, DIGIWARR ledger
re-measured): TPD174C decodes fully (35/35) through interrupt-frame shells
(probes/py/interruptframe_probe.py, docs/visions/vision_exoticshell.md),
assembler auto-RET shells (assemblerret_probe.py), seg/offset link constants
(segload_probe.py, offsetref_probe.py, vision_segload.md, vision_offsetref.md),
and capped string[N] value params (strcapframe_probe.py,
vision_capstringframe.md) with TSTR<N> aliases and the (cap+2)//2*2 temp rule.

Two regressions from that stack are fixed here. First, `param_copy_sequence`
widened its window to 10 instructions for the clamped form but kept the reloc
veto over the whole window, so the last copy of TPD0BB0 P0771's 3-copy prologue
declined (a relocated far call sits 3 instructions past it), the prologue row
broke, and TPC regenerated all three copies next to the kept BASM (+48 bytes,
836 diffs). The veto now covers only the matched variant's own instructions
(open 7, clamped 10): P0771's copies drop again, and P05B9 keeps its 4th Word
param - the original ends `leave; ret 8`, which needs 8 param bytes. Second,
P0A7C's `Assign(L1664, 'digiwarr.dat')` lifted a call to 1A34:09DA because the
16-byte file_assign prefix matches that worker; its body diverges at byte 22
(zero-fill, no buffer-size or open-function setup), so the fingerprint is now a
37-byte long shape (`_SHAPES_LONG`, matched first) whose stock bytes agree in
BOMBKI 1C71:02E6 and OTCHLAN 1BAE:0549 and stay clear of the relocated
open-function words. The site now emits the BASM arms plus `call TPDR1A34 +
09DAh`.

Ledger (TPC 7.01): TPD0BB0 2992->2992 0 diffs 101/101 relocs; main 7->5 diffs
(all five are `lcall 0x174c` targets shifted +5 by TPD174C's P23CB double-emit
at 0x23EB); TPD174C still 689 diffs with one extra reloc. The helper-divergence
interpretation moved to `analysis-errors.md`. BOMBKI/OTCHLAN
  `--only-main` are byte-identical before/after (cmp), static suite 486 passed,
  BOMBKI bundle reproduction green (it pins the file_assign fixture set). Smoke
  (this machine, JOBS=1): BOMBKI 4.6s, OTCHLAN 9.7s.

## 2026-11-02 - DIGIWARR main and 174C byte-perfect via interrupt DS reload

TPD174C's 689 diffs plus its extra reloc, and all 5 main diffs, were one
duplicated 5-byte pair: P27F9's `interrupt` prologue. TPC regenerates `mov ax,
seg ; mov ds, ax` right after `mov bp, sp` for every interrupt procedure - the
extended interruptframe probe pins it on both toolchains with (HANDLER) and
without (HANDLER2, no global references) data access - while the splitter kept
the original's pair as BASM (`mov ax, seg G03B8`), so the linked handler
carried it twice and everything after shifted +5. `_split_interrupt_span_shell`
now drops a relocated data-paragraph `mov ax` plus `mov ds, ax` right after the
frame setup (an unrelocated, foreign-segment, or non-DS pair stays; static test
pins all four). Ledger (TPC 7.01): main 5984->5984 0 diffs 233/233, TPD174C
11056->11056 0 diffs 111/111; P23CB's clamped copy is consumed once and
regenerates once (the 0x23EB region is clean). BOMBKI/OTCHLAN `--only-main`
byte-identical before/after, static suite 487 passed, both bundle reproduction
tests green.

## 2026-11-02 - DIGIWARR 1A11 byte-perfect via demoted-write ownership

_TPD1A11's 2 diffs were a data-layout double allocation: stock Dos clears
DosError at ds:0C828h, but 0BB0's 258-byte filler FC828 covered
ds:0C828h..0C929h, so linked DosError packed at ds:0C92Ah and the stock fixup
missed by 0x102. The filler survived because parked 0C6B reads DosError twice
(`cmp word [0xc828], 0`) and any app reference blocks the foreign filler drop -
while the carve never sees parked-unit refs, so nothing declared the word.
Worse than the 2 bytes, ds:0C92Ah names a live string (V, length-prefixed,
passed to 1A34:08D3) in the original but DosError+Input-head bytes in the link.
New rule: a demoted library owns the bytes it writes (`_collect_ds_writes`
destination operands; 1A11 writes only 0C828h), so those offsets never block a
foreign drop and the unblocked spans stay skipped in per-owner mode. 0BB0's
block ends at 0C827h, Dos packs at 0C828h, V's absolute cites land in dead
Input-buffer bytes. Ledger (TPC 7.01): _TPD1A11 400->400 0 diffs; every other
linked unit still 0. No-op on BOMBKI/OTCHLAN (OTCHLAN's demoted Dos is the
128-byte date/time subset with no data writes): both mains byte-identical
before/after, both bundle links green, static suite 488 passed.

## 2026-11-02 - DIGIWARR fully byte-perfect via Input-carried ds fixups

TPD1A34's 2-reloc shortfall (7/5, content already exact) was its two `mov dx,
<ds> ; mov ds, dx` loads linking bare: the data-segment OBJ fixup needs an
EXTDEF carrier, and the leaf owner is the low typed-constant unit, which
DIGIWARR has none of, so the whole path skipped. Without the fixup the linked
code also loaded DS with the original paragraph (the link's System segment -
live corruption, byte-silent). Fallback: System's Input carries the fixup
(always linked, always data-resident, implicitly used so the wrapper needs no
new edge; the dsfixup probe's new INPUT case pins word==data-seg plus
reloc-site on 7.01, while NOUSES re-confirms unit globals need the uses edge).
Ledger (TPC 7.01): TPD1A34 7392->7392 0 diffs 7/7; every linked row is now
exact. BOMBKI/OTCHLAN unaffected: BOMBKI's fallback fires only in the unlinked
_TPD1C71.OBJ side artifact (its System demotes to stock), OTCHLAN has TPDLOW so
it keeps the Low branch (its ledger is all-exact: 1BAE 7/7, Crt 4/4). Both
mains byte-identical before/after, both bundle links green, static suite 488
passed.

## 2026-11-02 - Ledger filename grades its row, not zero diffs

The file column now reports row state: red while the size, diffs, or relocs
cell itself is red; green only at a 100.0 Pascal share without a PAS+OBJ
wrapper; yellow otherwise. Demoted stubs and the implicit System row keep the
white path (checked first, overriding everything). The old rule painted any
kept stdlib shim red and any zero-diff file green, so a 4.6%-Pascal main with
exact bytes read done; now BOMBKI's main reads yellow while its three fully
converted units (0F5D, 129D, 1BC4) read green, and a thin PAS+OBJ wrapper at
100.0 stays yellow - it converted nothing. One shared
`_size_is_red`/`_diffs_is_red`/ `_relocs_is_red` predicate set drives both the
filename and its cells (System shim inversion included), so the two cannot
drift; the red cell branches were switched to the same predicates case-by-case
with no behavior change. Pty-eyeballed on all three corpora: DIGIWARR's kept
System shim (1A34) reads red-on-red at 7/7 relocs, its demoted Dos stub and
System read white, minted TPU rows read yellow; OTCHLAN's row-less native
TPDLOW reads green at 100.0. `--only-main` is untouched by construction
(`_bundle_table` runs only on the bundle path) and BOMBKI still links
byte-perfect; static suite 489 passed.

## 2026-11-02 - 0176 recon: link call sites park 2 spans; offset bug fixed

TPD0176's 94/96 census is two G+ (`enter 2,0`) procs, 357A and 6EF7 (near, ret
12), declining in recover_params with 'unaccessed slot at +8': a 4-byte
dead-param hole [+8,+12) with no caller cover. Each has exactly two
same-segment call sites pushing 12 bytes in one shape - far, far, `push imm8`
(6A), bare `push bp` - and the callee reads +4 (caller bp, Word), +6 (flag
byte), +12/+14 (`les`-loaded, written through: `var` Byte) while +8/+10 stays
dead, so the map is exact. The `push bp` is a static link (nested-proc
convention); `call_with_args` parses neither it (bare push reg never matches -
"a renderer cannot name it") nor `push imm` (286-only, unhandled), so both
sites stay shapeless and the hole stays uncovered. Policy note: `is_link` is
retired by design ("a link-shaped slot declares as Word"), so the callee side
needs nothing - only the caller KIND claim is missing, and `shapes_only`
already relaxes rules on exactly that ground ("only push shapes matter, never
renderable names": relocated setups count). Experiment (driver-synthesized
unanimous far,far,word,word shapes through the real path): recovery OK with
sensible slots, both bodies convert, census 96/96 - G+ conversion is not the
blocker here. Linking the experiment bundle peeled two further latent bugs the
TPU parking had masked (both reproduce in the baseline wrapper, so neither is
experiment fallout). Layer 1, fixed: `_offset_const_symbol` rewrote a byte
store whose imm8 merely equals a span start (0176:6C0C `mov byte [...],0x1E` vs
span 0x001E) into `offset P001E` - Error 155; byte forms (B0-B7/C6 past segment
prefixes) now stay numeric, pinned by
test_offset_spelling_skips_byte_immediates. Layer 2, parked: `attempt_trivial`
renders custom cross-unit argless far calls unqualified (`lcall 0xbb0,0`
becomes bare `P0000;`, colliding with 0176's own 3-param P0000
- Error 88; 0BB0's P0000 truly takes no args, so only the `Unit.` prefix plus
  uses/interface publication is missing). Fair compares hold: BOMBKI/OTCHLAN
  `--only-main` byte-identical before/after (cmp), BOMBKI bundle still
  byte-perfect, static suite 490 passed.

## 2026-11-03 - Kept-System misbind: Randomize row is right, demand is short

0176 P0CB7's `lcall 0x1a34, 0x1a88` converts to `Randomize;` and links against
the implicit stock System at 05BA instead of 1A88 (one of the 5 residual 0176
diffs). The row is not misfiring: the fingerprint correctly names the
clock-seed core, and the sibling BASM `call TPDR1A34 + ...` lines keep the
segment linked. The fault is partial demand. The kept verbatim System holds its
own helper offsets, and the implicit stock System links only what converted
Pascal references; with most RTL refs still BASM the rebuilt layout is a
shifted subset, so every converted call misbinds. Recorded dead ends: (1) a
segment-level `rtl_safe` switch (helpers off unless the own System demotes) is
backwards - the other stock bundle keeps its System linked, converts all its
helper calls, and stays byte-perfect, so the switch broke 67 tests; fully
reverted. (2) A probe-pinned stock-offset table cannot work either: stock
helper offsets move per link (probe links, minimal links, and full layouts
disagree), so the table has no fixed values to pin. The fix is the BOMBKI
ratchet precedent: convert every raw site until converted demand reproduces the
original block set, at which point converted calls bind the right offsets.
`test_kept_system_refs_ratchet` pins the never-grow baseline, 430 sites (main
157, 0176 116, 0BB0 57, 174C 93, 1A2A 7). First census by helper: fingerprinted
226 (str_insert 67, str_append 46, str_copy 25, int_to_real 12, real_mul 12,
getmem 10, real_div 8, freemem 6, str_of_long 6, random_limit 6, real_sub 6,
real_add 6, text_write_str 5, text_writeln 4, val_core 4, text_write_long 3);
unfingerprinted 204 over 26 offsets, headed by ?04ED with 56, ?0B00 18,
?09DA/?0A96/?0B68 17 each, ?0A15 16. Static suite 493 passed, 22 deselected.
Open: the retf-quirk epilogues and the far-call offset binding layer from the
earlier recon.

## 2026-11-03 - Unanimous parked params unblock 29 IOResult conversions

The 04ED tail (`call <iores>; or ax, ax; je; push N; call <err>`) is
source-level `if IOResult <> 0 then P(N);`, not compiler glue: the branch lands
in user code, never the runtime-error vector. Its IOResult core (`xor ax, ax;
xchg [InOutRes], ax; retf`) was missing from the helper catalog in all three
System segs, so a masked fingerprint names it (probe
probes/py/ioresult_probe.py pins the skeleton plus the full G+/G- statement
shape on both toolchains, including the cross-unit far error call). The row
stalled on the error callee: the parked 0C6B unit declares every entry bare, so
`P0214(1)` fails with Error 85. Fix: a unanimous-arity census over the linked
image sharpens parked singletons whose every call site pushes exactly one word
(0C6B's P0214/P0313/P0000_U0C6B here; bare and multi-push entries keep the bare
spelling), the trivial row learns push-imm arguments, and the main arity gate
reads the published words. Landing split for bisect: publication plus trivial
push-imm links neutrally (0176 5 diffs, 0BB0/main 0), then the IOResult row
converts 29 tails (0176 11, 0BB0 18) and each contributes exactly its 2 offset
bytes (0176 27 = 5 + 22, 0BB0 36 = 18 x 2)
- the predicted partial-demand misbind, converging as the ratchet drains.
  Ratchet 430 -> 401. Main pre-entry matches render as split assembler
  statements (valid but ugly; cosmetic follow-up). Suite 496 passed, 22
  deselected; BOMBKI/OTCHLAN `--only-main` byte-identical, BOMBKI byte-perfect
  holds, no publication fires outside this bundle. Leftovers: 174C's same-unit
  near error calls, 0176's 2 db-wrapped jumps, the file-op cores.

## 2026-11-03 - Untyped Close fingerprinted; row waits on file vars

The 17 kept-System 0xA96 calls are `Close(f)` on untyped files (`Reset(f, 1)`
below them; DOS 3Eh plus open-magic clear plus `retf 4`, no flush): probe
CLS1/CLS2 in probes/py/close_probe.py stock-confirms the entry skeleton on both
toolchains and pins the `{$I-}` armless-check shape, so a masked fingerprint
names it `file_close` next to the stock dispatcher and `close_call_unchecked`
plus the `attempt_close` fallback match the shape. The row stays dormant: the
file variable sits in pad (untyped `file` cells are not modeled -
`_text_file_name` only knows kind "text"), so naming aborts and the sites pool
as BASM exactly as before. Landing it dormant is deliberate and verified
neutral (same 27/36/0 ledger, all `--only-main` identical, suite 497): the next
unit is untyped file-var modeling (evidence from untyped arms, 128-byte
frame/global carve, `file` decl, naming), which fires Close plus the
Assign/Reset/Rewrite/Seek/BlockRead arms behind it.

## 2026-11-03 - Untyped file family fingerprinted; Close renamed

The kept System carries a second file-core family beside the stock text one
(assign/open/close/blockrw/seek/ truncate entries): TPC statically dispatches
file cores by declared type, so observing the core observes the kind - text
cores never touch these variables and the family cores never touch a text
variable (scope-tagged operand sweep over unit spans plus main: zero overlap
either way; the one text global is the pre-opened `Output`, never assigned).
Probe U1-U4/T1 in probes/py/ufio_probe.py stock-confirms all seven skeletons on
both toolchains, pins Reset-before-Rewrite entry order and the `retf` counts
(assign 8, open 6, close/truncate 4, blockrw 14, seek 8), and proves typed
files lower through the same assign/reset/close cores as untyped ones (plus TPC
rejecting BlockRead on typed files with Error 63 on both versions, so blockrw
cores are untyped-only by language design). The seven fingerprints land with
`file_close` renamed to `file_close_untyped` (the name collided with the stock
text dispatcher in the shared namespace) and the far-slot param classifier
declining the family (a `Text` guess would mistype a `var f: file` signature
and break the re-link). A catalog self-check test now pins window lengths and
name coverage (it caught two miscounted windows during this landing). Verified
dormant: helper-map diff adds exactly the seven names where the bytes are and
changes nothing elsewhere, all three `--only-main` renders are byte-identical
before/after (fair HEAD worktree, shared toolchain), suite 498. The
BOMBKI/OTCHLAN Systems genuinely lack the family (their links predate the split
or use an older TPL build), so the rows will fire on the kept System only.
Next: the 128-byte untyped var model.

## 2026-11-03 - Untyped file variables modeled; text carve overlap fixed

Global and frame sweeps keyed on the untyped family cores evidence 128-byte
`file` cells (3 globals, 10 frame locals across the kept units; zero text
clashes either way), carved with text-carve discipline and declared as `Gxxxx:
file` / `Lnnn: file` through the shared record and frame partition. Two global
evidences decline correctly at the carve: one names a global string feeding
Assign's name slot (the buried file arm sits 11 back, outside the window; the
string carve wins by order), the other a name arm shadowing across a statement
boundary (an 18-byte gap cannot hold a record). Mirroring the text carve
exposed its overlap check as inverted (`b < a2` for `a2 < b`): gapped multi-cut
runs declined while true overlaps double-carved; the table carve carries the
correct form, both file carves now match it, and a carve test pins gap/overlap
behavior for both. Verified: suite 503, all `--only-main` identical plus all
BOMBKI / OTCHLAN unit files identical (fair HEAD worktree), the kept bundle
re-links at the same ledger (main 0, 0176 27, 0BB0 36, 174C 0) with 11 `: file`
decls landed. Next: the rows that resolve them.

## 2026-11-03 - Untyped assign/open/close rows convert 30 sites

Shared assign/open/close matchers accept the untyped-family names, rows resolve
`file` locals and globals, and a new sized-open shape covers `Reset(f, N)` /
`Rewrite(f, N)` (probe U5/U6 in probes/py/ufio_probe.py pins the size push:
`mov ax, N ; push ax` under G-, bare push-immediate under G+). Converted units
emit `{$I-}` (rows record through a `vrelax`-style ctx flag; checked shapes and
text assigns record nothing): without it TPC picks the checked entries and
auto-checks, growing the link. Ratchet 401 -> 371 (0176 10, 0BB0 15, 174C 5);
each converted call contributes its 2 core-offset bytes like the IOResult row
(0176 47, 0BB0 66, 174C 10 at exact sizes, main 0). Computed-name assigns
(concat chains), the ds-name assign over an uncarved gap, and main-proc frame
sites (no frame model on the main path) stay BASM. Verified: suite 508, all
`--only-main` plus all BOMBKI/OTCHLAN unit files identical (fair HEAD
worktree). Next: BlockRead / BlockWrite / Seek / Truncate rows.

## 2026-11-03 - Fusion veto: phantom @L breaks adjacency

The LD6C0 `if G01AA < -30` / `if G021A > 199` nesting never fuses: a `@LD5D7:`
label-only line sits in the seam (inner header carries defs=(0xD5D7)), so
_and_fusion_at declines on exact adjacency. The label never reaches output (no
`@L` in the bundle), so the veto is purely mechanical - but dropping it
pre-fusion moves the part metric, and stepping over it would emit an invalid
`@L` Pascal line. Same parked sprint as the tail labels. STREQIF also confirmed
as the cross-part claimant: it registers the `<>`+E9 shape before GOTOP2 runs
(its comment records the Error 124 part-merge mechanics - head+target must
share one part).

## 2026-11-03 - Tail survey: the 16 E9s split 9/7

All remaining db-E9 tails share one shape: `if S <> 'LIT' then begin E9 end` (a
then-goto whose transfer crosses the statement cut). Nine are shortenable
(near: a Pascal goto would emit EB, so the fold needs a far-context header in
the AFAR E9-125 style); seven are cross-part (far, but the target names no live
Pascal label - e.g. ZABIJ POTWOR targets the converted room-14 head at 0xB517,
so the fold needs label minting, which is split-coupled). The KOP fold is the
template: per-site transfer regeneration stays cascade-free once a row covers
the leg. LD6C0 is a str+num+long-far 3-leg and whose transfers already
regenerate (fold saves ~5 Pascal lines, needs or_ands long-leg support plus a
probe - poor value/risk now); POL-ELF is a stranded 6th and-leg into a
then-goto (same parked fusion).

## 2026-11-04 - Far repeat-or closes race loop; no labels left

The last goto was a stranded 6th leg, not a guard: six `je EXIT` rungs plus a
trailing E9 back to TOP past short range (vision vision_polelf.md; probe SRPFAR
in probes/py/strrepeat_probe.py pins the threading on both toolchains). The
repeat-or row only knew the near close (`jne TOP` last rung); it now takes the
far close too, and piece 01 reads as the validation loop it is - prompt,
ReadLn, stat blocks, 6-way `until` or. L16FE dissolves with the goto: BOMBKI
keeps no label and no goto anywhere. Measured: (2277, 0) -> (2274, 0); suite
534 green.

## 2026-11-04 - Far string guards invert; BOMBKI 100%

The 16 db transfers were one shape: `je +3 ; jmp` taken-first threading into a
then-body (vision vision_strfar.md; probe FARSTR in probes/py/strfar_probe.py
pins it on both toolchains). The main-body cross-unit row read the transfer as
opaque body bytes; it now inverts to the affirmative `if S = 'lit'` with the
transfer's target as the join (the 122 floor mirrors the unit flip, gap probes
G117/G122). All 14 main transfers fold with no split movement, including the 6
cross-part ones. The two piece sites needed the unit flip first: the goto disp
rule (`E9 requires disp > 127`) blocked it, but the main +126 site proves TPC
regenerates the transfer for the structured form, so the flip now evaluates
ahead of the disp rule. The STARUCH guard goto fuses into an affirmative
wrapper once the db-note phantoms dissolve, taking LD6C0 with it; the 0263h gap
models as implicit alignment padding (layout comments hold, link 0 diffs).
OTCHLAN gains one spillover fold (`G01B0 = 'le322;'`); DIGIWARR byte-identical.
Measured: (2280, 48) -> (2277, 0); suite 533 green. [moved to
analysis-errors.md] Smoke 5.2s (baseline 13.0s).

## 2026-11-03 - Mixed or-of-ands lands; BOMBKI 97.4%

The main or-of-ands row admits numeric legs (vision vision_mixedor.md; probe
SOA3 in probes/py/strorand_probe.py pins the mixed threading, down to the `7F
1E` jg bytes): each disjunct's false edge reaches the next disjunct (last: the
join through a transfer) and each terminal true edge jumps taken into the
shared body. The 0xF1BE run reads as one header, the jg tail, the UZYJ guard
goto, and the `if G007A < 0` wrapper dissolve, and the KOP single-disjunct and
folds the same way (its false edge moved through a transfer, the MX1/MX2 rule).
LF2D9 loses its last Pascal user, so the computed jge keeps it as db data (net
db-notes level at 7). Measured: (2285, 67) -> (2279, 60); ledgers hold 0 diffs
on all three EXEs, OTCHLAN and DIGIWARR sources byte-identical, suite 525
green. Smoke `--only-main` 4.9s (no slowdown).

Arith legs join the main or-of-ands row beside str/num (probe OR10 in
probes/py/vn_orofands_probe.py).

## 2026-11-03 - And-else legs fuse; BOMBKI 97.2%

Near if/else heads absorb leading then-insns that skip to the same else start
as `and` legs (vision vision_andelse.md; probe AE1 in probes/py/ifelse_probe.py
pins both legs sharing the target on 7.01 and 7.0): the condition extends, the
then-body starts after the legs, and the trailing skip stays the distinguisher.
The 0x2886 head reads `if (G0194 > 0) and (G01CE < 85)`, L2900 dissolves with
its last user, and the single-line else elides its begin-end. A first cut in
the main-body consider_else fired nowhere (all current and-else sites are
unit-rendered) and was reverted; the fold lives in attempt_if_else_near, whose
take() guard refuses consumed legs and whose jumpers guard refuses jumped-to
ones. Measured: (2289, 71) -> (2285, 67); ledgers hold 0 diffs on all three
EXEs, OTCHLAN and DIGIWARR sources byte-identical (the DIGIWARR TPU pair
differs in its 2 timestamp bytes on repeat builds from the same tree), suite
524 green. Smoke `--only-main` 5.1s (no slowdown).

The portal computed sites land last (vision vision_addchain.md; probes
ADDAND/ADDSKIP in probes/py/arith_probe.py pin the concatenated skips to one
join): the nested leg converts as an inner if and _fuse_and_ifs merges it with
the outer head, carrying the metric so the split never moves. Measured: (2279,
60) -> (2280, 48); ledgers hold 0 diffs on all three EXEs, OTCHLAN and DIGIWARR
sources byte-identical, suite 532 green.

## 2026-11-03 - Cbw-else lands; BOMBKI 97.0%

The far if/else trigger generalizes from je-over to any jcc-over (vision
vision_cbwelse.md; probes IE6/IE7 in probes/py/ifelse_probe.py pin the
short-head template and the cbw instance): the transfer names the else start,
the trailing skip over the else is the distinguisher, and both arms validate
like then-only bodies. The 0xF0B6 cbw compare folds (`if B025D > G019E`, two
Pascal arms), dissolving its header jle and trailing jmp db notes; the
empty-then guard tightens so empty thens only pair with computed elses.
OTCHLAN's LCB57 LongInt head folds the same way, dissolving `goto LCBA6` and
its label. Whole-range ifs carry their head as a split-retry dissolve site like
far gotos and repeats. Measured: (2286, 80) -> (2289, 71); ledgers hold 0 diffs
on all three EXEs, suite 523 green. Smoke `--only-main` 4.9s (no slowdown).

`xor ah, ah` feeds parse as zero-extended Byte (form bregz; probes BFZ* in
probes/py/bytematrix_probe.py).

## 2026-11-03 - Plain numeric family lands; BOMBKI 96.6%

Plain pieces share the chunk numeric emission (visions
vision_plainnum.md/vision_plaincopy.md; probes COND1/COND2/WC pin the shapes,
no new cases - same shapes, new caller): numeric conditions own no string
records, so the hoisting rules that keep the other families apart do not apply,
and the plain-exclusion filter drops. The 36F4 pair folds single-line with both
labels dissolved. A plain word-copy arm beside the const arm takes the 37DC
copy. The 296 jge is a unit and-else nesting gap (inner join at the outer else
start), parked with the pre-entry leftovers; the 511/681 db E9 pair is the
string-inversion class, parked with the main db transfers. Measured: (2288, 92)
-> (2286, 80); ledger holds 0 diffs, OTCHLAN byte-identical, DIGIWARR
identical, suite 522 green. Smoke `--only-main` 4.7s (no slowdown).

## 2026-11-03 - Main loop closes; BOMBKI 96.1%

The body-end loop-back is the main loop's far repeat exit (vision
docs/visions/vision_repeatfar.md; probes RPFAR6/RPFARSI6 in
probes/py/repfar_probe.py pin the `cmp ; jcc exit ; jmp top` shape): `until
G01D6 = 193` with the top at LB0F0. Only the quarter-span cap declined it, so
body-end exits are exempt (a repeat ending at the body end IS the main loop;
the no-leaving/labels/clash sanity still guards). The whole-body range would
pin forced splits, so the repeat line carries its end as the site and the
acceptance honors the split-retry skip set: the range dissolves back to bytes
exactly like a far goto (the elide-none and relaxed-span configs cover the
retry). LB0F0 leaves the label list; the exemption also closes an OTCHLAN
body-end loop (`until G02FA = 5`). A cross-unit tail tightening tried for the
db-E9 inversion class cascaded the part split instead (PREFIX_13 re-homing,
System demotion flip, 21512 diffs) and was reverted: those folds wait on
split-stable and-fusion. Measured: (2287, 98) -> (2288, 92); ledgers hold 0
diffs, DIGIWARR byte-identical, suite 521 green. Smoke `--only-main` 4.8s (no
slowdown).

Repeats close on negated boolean exits too (probes REP2/RPTFARNE in
probes/py/rep1_probe.py and probes/py/repeatfar_probe.py).

## 2026-11-03 - Far if/else triplets fold; BOMBKI 95.9%

The three "nested small heads" are far if/else over the loot flag (vision
docs/visions/vision_ifelse.md; probes IE4/IE5 in probes/py/ifelse_probe.py pin
the threading on both toolchains: je-over header with the transfer naming the
ELSE start, body, trailing skip over the else, join). New check_then_else_body
validates both blocks like then-only bodies while the trailing skip and the
else start take no outside edge (they fold away; the join keeps its label).
consider_else records into the shared candidates with the join as target, so
arbitration and consumption stay unified; only the `end else begin` mid-block
line is new, metering the trailing skip exactly like the unit renderer's else.
The elider skips the single-statement elses (labeled singles never elide - same
as then-only MID blocks). Measured: (2278, 125) -> (2287, 98); ledger holds 0
diffs, OTCHLAN/DIGIWARR byte-identical, suite 521 green. Smoke `--only-main`
4.8s (no slowdown).

## 2026-11-03 - LongInt ifs, inc tails, str clear; BOMBKI 94.8%

The main head scan gains the proven hi:lo LongInt shape (visions
docs/visions/vision_longcmp.md and vision_incchain.md; probes
LT0/LT200/GT199F/GT40000F in probes/py/longcmp_probe.py pin all three BOMBKI
threadings on both toolchains). Two long_cond arms are new: lt past imm 0
(unsigned low half, LT40000 pins the high-bit range) and the far-gt
twin-transfer join (jge MID plus two near transfers, near joins keep the short
gt threading per GT199N). The mid-header MID edge is internal to the folded
header, so check_then_body now allows header-middle labels fed only from the
header itself (externally fed ones still decline). The three money-cell sites
fold: the lt-0 clamp, the lt-imm absorbed into its and-chain, and the far-gt
over the inner end. The lt-imm row spreads to OTCHLAN: eight hunger/thirst
range checks render clean 3-term and-chains, all ledgers 0 diffs. The shared
expr shape folds one/two trailing inc/dec into the constant (probes
AI2/AI1/AI3/AID1/AID2 pin the range; a third still declines), taking the
add-inc-inc site, and the main byte scan takes the unit row's empty-string
clear (probe SC1 in probes/py/emptystr_probe.py). Measured: (2272, 162) ->
(2278, 125); OTCHLAN main (2908, 4285) -> (2875, 4226); ledgers hold 0 diffs,
DIGIWARR identical, suite 519 green. Smoke `--only-main` 4.8s (no slowdown).

Far long heads mirror lt/ge/eq/ne beside gt (probes LT199F/GE199F/EQ199F/NE199F
in probes/py/longcmp_probe.py).

## 2026-11-03 - Dispatch rooms fold; BOMBKI 93.3%

Fused je-over numeric heads convert in the main body (vision
docs/visions/vision_fusedhead.md; probe COND1 in probes/py/cond1_probe.py
proves the far lowering, and the unit renderer already converts the class): the
consider path takes the three-instruction header, and check_then_body tolerates
early exits (jumps to the body end render as nested exit statements; any other
leaving jump still declines, as does any entering one). Thirty-two heads fold
with zero arbitration casualties; three nested small heads (inner jumps past
their own ends) and the backward loop-back transfer stay BASM, pinned as open
work. The folds metered +705 while true headroom grew 54 to 87 nop-statements
(structured ifs cost TPC less than the asm lines and forward refs they
replace), so the body envelope carries +200 (a 4x margin against the measured
true room; only BOMBKI-scale bodies approach it). Measured: (2231, 354) ->
(2272, 162), labels 13 -> 4; ledger holds 0 diffs, other corpora identical,
suite 516 green. Smoke `--only-main` 5.4s (no slowdown).

## 2026-11-03 - Leftover arithmetic converts; BOMBKI 86.3%

Three small arithmetic shapes convert (visions vision_arithchain.md,
vision_shladd.md, vision_worddiv.md; probe arithchain_probe.py pins all five
cases on both toolchains). The main arith scan gains the shared multi-op
expression shape (the unit and pre-entry paths already convert it; the main
caller was missing): single-op forms stay out (word_arith owns the spellable
ones) [moved to analysis-errors.md]; the row takes the sub-then-add chain and -
via the existing shl2 op - the multiply-add. Probe SH1b corrects the vision:
TPC evaluates the multiply term first either way, so `G + H * 2` lowers
identically and the row renders the threading order. New word_div_assign plus a
unit row take the two Integer `div 4` sites (cwd/idiv reads Integer only per
probe DV0; only divisor 4 and self destinations match). Measured: 4 sites
(2227, 380) -> (2231, 354); body metric unchanged; ledger holds 0 diffs, other
corpora identical, suite 515 green. Smoke `--only-main` 5.0s (no slowdown).

Word expressions take shl counts plus div/mod/shr arms (probes SH*/DV*/MOD4 in
probes/py/arithchain_probe.py).

## 2026-11-03 - Main body converts word copies; BOMBKI 85.4%

The main arith scan gains the proven accumulator-copy shape as its last arm
(vision docs/visions/vision_mainwordcopy.md; probe WC in
probes/py/wordcopy_goto_probe.py and the unit row carry the evidence, the main
caller was the only missing half): `mov ax, [A]` plus `mov [B], ax` over
word/integer pairs renders `B := A`. Longest shapes first, so the
two-instruction pair runs after every longer mov-ax opener. Measured: 12
main-body sites (2219, 428) -> (2227, 380), four fusing into single-line ifs;
body metric 35868 -> 35853 (the copies meter about neutral); ledger holds 0
diffs, OTCHLAN and DIGIWARR renders identical, suite 513 green. Smoke
`--only-main` 4.9s (no slowdown).

Byte and LongInt copies read as assignments beside word pairs (probe WC2 in
probes/py/wordcopy_goto_probe.py).

## 2026-11-03 - Body-end string gotos spell Exit; BOMBKI 83.8%

Body-end `jcc`-over-`jmp` string sites bypass the cross-unit tail claim into
the dispatch-goto form (vision docs/visions/vision_exitgoto.md; probes XG1/XG2
in probes/py/exitgoto_probe.py pin string-cond `Exit` lowering to
jcc-over-E9-to-epilogue on both toolchains): the tail declares the body-end
label and the exit rewrite spells `Exit`, dropping it again. Two harness fixes
carry the 29 sites. The goto-suffix boundary meters against the body envelope
(a single-part body carries every edge inside one part; a body that still
splits dissolves pinning gotos through the designed goto_skip loop). And the
throwaway combined probe split no longer dissolves gotos on span-bearing
inputs: its verdict is foregone there (the piece path rebuilds everything
fresh), so pinned cuts raised poison _BlockedByFarGoto that rebuilt the body
raw - found as 29 `call TPDR` regressions plus a 266-line pool injection from
the extra trailing piece the kept records cut. Measured: (2248, 515) -> (2219,
428), 29 sites; body metric 36286 -> 35868, true headroom 21 -> 54 nop-lines;
both ledgers hold 0 diffs, DIGIWARR identical, suite 512 green. Smoke
`--only-main` 5.3s (no slowdown).

## 2026-11-03 - Bare piece calls render as Pascal; BOMBKI 81.4%

A bare near call to a spliced piece's span start renders as a Pascal call
(vision docs/visions/vision_piececall.md; probe PC1 in
probes/py/piececall_probe.py pins the 3-byte E8 form on both toolchains): the
spliced procedure enters on the span itself, so `NAME;` compiles to the same
rel16 the assembler form spells. `_piece_call_span` in tpdecomp/reconstruct.py
takes the renderer's whole asm triple when the call stands alone in it, and
swaps bare on the plain path; offset calls, later pieces, push-argued calls,
and jump-targeted calls keep the assembler form. A mid-run renderer-owned call
must also decline: the bare swap strands Pascal inside the run's farther-out
delimiters (OTCHLAN Error 5, caught by its ledger before landing). Measured:
BOMBKI (2236, 551) -> (2248, 515), 12 sites; OTCHLAN 15 conversions (triples
plus then-fused singles); DIGIWARR identical; both ledgers hold 0 diffs; suite
511 green. Smoke `--only-main` 5.5s (no slowdown).

## 2026-11-03 - Const-seek row converts 11 sites; blockrw needs bufs

A new `Seek(f, N)` shape (file arm, long high word first, far core, no check)
converts constant seeks through `file` vars, cross-unit globals included (probe
U7 in probes/py/ufio_probe.py pins the G- dx:ax staging beside the G+ push
pairs; immediates spell decimal). Ratchet 371 -> 360 (0176 3, 0BB0 7, 174C 1)
at 2 offset bytes per call (0176 53, 0BB0 80, 174C 12, exact sizes, main 0).
Variable/computed positions stay BASM (expression integration), and so does all
of BlockRead/BlockWrite: every observed buf is undeclared (gap globals, frame
arrays without extent evidence, les-deref words, one absolute video pointer,
indexed forms), so the rows want buf modeling first (declared-var resolution,
count x recsize extents, deref rendering). Truncate has no unit sites (only the
pre-entry pair, off the row path), so its row stays unbuilt and unverifiable.
Verified: suite 510, all `--only-main` plus all BOMBKI/OTCHLAN unit files
identical (fair HEAD worktree).

## 2026-11-03 - Block rows convert 11 sites; ratchet 349

A new `BlockRead(f, buf, count[, got])` / `BlockWrite` shape (file arm, buffer
far pointer, one constant count, nil or far result, far core, no check)
converts through modeled buffers. Probes B1..B10 in probes/py/blockbuf_probe.py
pin the six buffer spellings on 7.01 and 7.0: global, frame, les-global,
les-frame, `Ptr(seg, off)^`, and the distinct `Mem[seg:off]` es-scratch dance
(which rules Mem out for the observed video shape). Extents come from count
times the file's paired record size (unanimous sized opens per scope; conflicts
and unpaired files decline); frame bufs carve byte arrays and Pointer locals
(word traffic evicts - pointer traffic is word-shaped: dx:ax stores and seg:off
push pairs - while byte traffic vetoes), global bufs carve `bytes` arrays and
layout-less Pointers, and a bare call-argument address yields to the parsed
block shape. Ratchet 360 -> 349 (0176 3, 0BB0 7, 174C 1, 2 offset bytes per
call; exact sizes and relocs, main 0). Computed buffers/counts stay BASM, as do
odd extents and unsized-128 pairing (unobserved); Truncate still has no unit
sites. Verified: fast suite 518, full suite 627 passed plus 1 pre-existing
param-recovery failure identical at HEAD, all `--only-main` plus all
BOMBKI/OTCHLAN unit files identical (fair HEAD worktree).

## 2026-11-03 - Move/FillChar fingerprinted; 3 rows convert

Probes M1..M4/F1..F5 in probes/py/movefill_probe.py pin the memory-intrinsic
setups on 7.01 and 7.0 (source/destination far pointers plus one count;
destination plus count plus one value byte, which rides push-immediate-byte
under G+ and `mov al, imm ; push ax` under G- - decimal 128 regenerates the
observed `6A 80`). Both cores link byte-identically, but Move's 16-byte prefix
also opens two other workers, so its window runs long through the retf while
FillChar stays exact-16. The rows reuse the block buffer channels (extents are
bare counts) and record no `{$I-}`. Ratchet 349 -> 346 (0BB0's 3: one Move, two
FillChars; computed 174C Move buffers stay BASM, as do odd extents). Verified:
fast suite 522, all `--only-main` plus all BOMBKI/OTCHLAN unit files identical
(fair HEAD worktree); neither game links these cores, so their bundles cannot
move.

## 2026-11-03 - IOResult near/if-zero rows convert 7 sites

Probes IOR3..IOR5 extend probes/py/ioresult_probe.py: same-unit near error
calls (Boolean slots take True/False) and the inverted `if IOResult = 0 then
begin ... end` (an `if <> 0 then goto` instead lowers to je-over-jmp, so the
direct short `jne` only ever skips the zero block). The near row hand-parses
the far row's canonical push plus a one-word own call (call_with_args stays
shape-only on push-imm, and _param_arg_text cannot spell it); the zero row
opens a normal condition join. Ratchet 346 -> 339 (174C's 6 near calls, 0176's
if-zero; the nested static-link error call declines - the callee dereferences
its parent frame, unspellable flat). Verified: fast suite 525, all
`--only-main` plus all BOMBKI/OTCHLAN unit files identical (fair HEAD
worktree).

## 2026-11-04 - Ledger diffs to zero: forward fix plus verify loop

The 472a4ea..e205c82 chain introduced 187 DIGIWARR ledger diffs (0BB0 100, 174C
26, 0176 61; f688785 baseline all zero). Reloc-masked offset clusters show two
classes: 184 far-call helper-offset rebinds (kept 1A34 cores
09DA/0A15/0A96/0B00/0B68/04ED/1A88/1C80/1CA4 recompiled against stock System at
049A/04D5/0556/05C0/0628/028A/07D4/07E1/0805) and three `retn 4` to `retf 4`
epilogues (0176 at 533B/59CF/601B). Emitted-call counts match diff pairs
exactly (50/13/29): every converted helper call misbinds, none is safe. 04ED is
the IOResult read-and-clear core, 1A88 Randomize (DOS 2C clock seed, data words
masked).

The epilogues are near forward-called privates (spans 47CB/568C/5CFA, zero far
callers) hoisted into the interface, which forces TPC far.
probes/py/forward_probe.py pins full-forward plus short-body for procedures and
functions on both toolchains (near `retn 4`; short-forward plus full-body is
Error 85) with the interface-far control; near forward privates now
forward-declare in the implementation (0176 61 -> 58).

Stock helper offsets move with the retained System block set. The older
interpretation of the moved offsets is recorded in `analysis-errors.md`.
build_verified_bundle (project.py) loops reconstruct plus link and re-renders
diffing same-size units with rtl_safe=False (the pre-existing gate, previously
never driven); _plan_demotion escalates main, TPU, size delta, and
still-diffing rows instead of looping. DIGIWARR verifies in 2 rounds
(0176/0BB0/174C demoted, no escalations); BOMBKI/OTCHLAN verify in 1 with
byte-identical bundles. _LINK_RATCHET covers all nine DIGIWARR rows at (0,0)
and asserts report verified. The kept-System ratchet still counts the unlooped
reconstruct path (339 unchanged): it measures row coverage, the ledger measures
verified exactness.

Verified: fast suite 527, slow dosbox suite 87 passed plus the pre-existing
param-recovery failure, ratchet green in 115s, all three --only-main plus
BOMBKI/OTCHLAN unit files plus DIGIWARR main identical (fair HEAD worktree),
smoke 5.8s against the 13.0s baseline.

## 2026-11-07 - Line-break recovery closes the direct-TPU round trip

The $D+ line tables decoded earlier now drive break recovery on the direct-TPU
path (tpulines.reflow_body, hooked into the row engine): each lifted body
relays its statements onto the recorded per-line code sizes, so the emitted
break layout equals the original and a fresh 7.01 compile regenerates every
line-table record field-exact. MONSTRA matches its 53-line total with 1 record,
PRZEDM its 1575 with 34, SWIAT its 445 with 12; all three rebuilt TPUs equal
the corpus bytes modulo the 4-byte DOS file-record stamp TPC takes from the
source mtime (test_direct_tpu_rebuild_matches_modulo_build_stamp). The
interface follows the same source-fidelity rule: the provenance banner is gone,
uses spellings come from the stored 0x53 refs (which match the _ref `uses crt;`
/ `uses crt, monstra, dos;` lines), tight single-declaration var blocks fold
onto their `var`, and implementation-only routines no earlier body calls lose
their forward (PRZEDM renders 67 `procedure ` lines with no forward, as its
_ref). Single-line bodies store a bare 13-byte record with no entries and no 02
terminator (UNIT4's three records; two-line bodies keep an empty terminated
record), which the decoder now parses: reconstructing UNIT4 is a fixed point
again on both toolchains. `plik: Text` renders as its own `var plik: Text;`
line in the solo PRZEDM reconstruction.

Verified: fast suite 558, all 114 slow tests (dosbox_common 80, otchlan link
batch 14, bombki/common 16, printer roundtrip, direct-TPU rebuild, units
roundtrip both toolchains), smoke 6.0s against the 13.0s baseline. One
transient test_linked_crt_carries_the_patched_code failure under batch load
passed in isolation and on batch rerun. No verdict beyond the rebuilt units
(MONSTRA/PRZEDM/SWIAT 7.01, PRINTER, UNIT1-UNIT4 7.0/5.5).

## 2026-11-07 - CLI reports TPU byte-perfection like the EXE

TPU input now rebuilds its emitted source and claims `Decompiled byte-perfect.`
only on a byte-equal TPU (tpu.verify_unit_rebuild, reported through the same
green line and `byte-perfect.txt` digests as the ledger path). The rebuild
compiles the declared unit against its stock TPL plus the input directory's
sibling TPUs, shipped precompiled so only the target's own text is judged, with
the source mtime pinned to the input's recorded build stamp; the unit's own
detected build verifies first and 5.5 never falls back across the format break.
Both 7.0 and 7.01 toolchains reproduce all three BOMBKI TPUs byte-exact from
the decompiled sources (build/tmp/tpuverify_probe.py); the tp70 UNIT4 fixture
honestly stays silent (its expanded layout shifts the regenerated line tables)
and a missing toolchain notes `verify skipped`. Covered by one fast skip test
plus two slow CLI tests (MONSTRA claims, UNIT4 silent). No verdict beyond the
rebuilt units.

## 2026-11-07 - Random long monoliths retire into the chain

The long_expr_chain leaves extend past the v1 boundary (probe LONGEXPR grows
L25-L29): computed `Random(V + C)` limits, parenthesized 16-bit `(Random(N) +
C)` groups, and 16-bit fold sides after Integer calls (`call ; add/sub ax,
[mem] ; cwd`) for same-unit callees (L21/L27) and the fingerprinted IOResult
helper (L19). Folds render call-first; L28/L29 prove TPC emits identical bytes
in either source order, so the render rebuilds byte-exact. Retiring
random_long_rsub/random_long_combine further required what the TODO's
parenthetical did not name: param sides (`mov ax, [bp+N]`, optional const, cwd)
and far low-only sinks (`les ; mov es:[di], ax`), which all four game 13ED
combine sites use. The chain renders three of them character-identical; `.902`
drops its redundant `(M - C)` parens (left-assoc regroups them; the
addend-group parens stay, they force 16-bit eval).

Verified: fast suite 565, all 116 slow tests (otchlan link batch 14,
bombki/common/monstram/engine/tpulines 22, dosbox_common 80), smoke 5.6s
against the 13.0s baseline. No verdict beyond the rebuilt units.

## Metrics history (`code_ratio` per PAS unit: pascal lines, asm lines)

Each conversion landing extends this table; the test suite pins the current row
in `test_bundle_code_ratio_pins`, so history here never needs re-measuring.
Blanks predate that unit's emitter or pin. Stubs (`TPD1C71`, `_TPD1C0F`) hold
at (8, 0) and (25, 0) throughout and are omitted.

| date | landing | BOMBKI | 0F5D | 129D | 1BC4 | _C |
|------|---------|--------|------|------|------|----|
| 2026-10-06 | 0F5D multi-span units | (1002, 14604) | (675, 539) | - | - | 0 |
| 2026-10-07 | 129D multi-span units | (1002, 14604) | (675, 539) | (1414, 4664) | (170, 10) | 0 |
| 2026-10-07 | numeric Read/ReadLn | (1007, 14588) | (675, 539) | (1416, 4646) | (170, 10) | 0 |
| 2026-10-07 | word/LongInt operators | (1086, 14415) | (704, 433) | (1676, 3966) | (170, 10) | 0 |
| 2026-10-08 | numeric then-only ifs | (1368, 14389) | (704, 433) | (1676, 3966) | (170, 10) | 2 |
| 2026-10-08 | repeat loops | (1376, 14347) | (704, 433) | (1676, 3966) | (170, 10) | 2 |
| 2026-10-08 | body string compares | (1777, 13405) | (704, 433) | (1676, 3966) | (170, 10) | 2 |
| 2026-10-08 | goto dispatch | (1801, 13242) | (704, 433) | (1676, 3966) | (170, 10) | 2 |
| 2026-10-08 | body string assignment | (1802, 13231) | (704, 433) | (1676, 3966) | (170, 10) | 2 |
| 2026-10-08 | unit far repeat-until | (1802, 13231) | (704, 433) | (1676, 3966) | (172, 4) | 2 |
| 2026-10-08 | shape-first calls | (1802, 13231) | (725, 376) | (1676, 3966) | (172, 4) | 2 |
| 2026-10-08 | signature extractor | (1802, 13231) | (725, 376) | (1676, 3966) | (172, 4) | 2 |
| 2026-10-08 | signature disk cache | (1802, 13231) | (725, 376) | (1676, 3966) | (172, 4) | 2 |
| 2026-10-08 | unit numeric repeats | (1802, 13231) | (832, 218) | (3207, 2476) | (172, 4) | 2 |
| 2026-10-08 | emitted PAS reindent | (1802, 13231) | (832, 218) | (3207, 2476) | (172, 4) | 2 |
| 2026-10-08 | unused label drop | (1800, 13231) | (723, 218) | (2922, 2476) | (169, 4) | 2 |
| 2026-10-08 | unit StackCheck via S+ | (1800, 13231) | (723, 172) | (2922, 2374) | (169, 0) | 2 |
| 2026-10-08 | interface far drop | (1800, 13231) | (723, 172) | (2922, 2374) | (169, 0) | 2 |
| 2026-10-08 | host record to plain vars | (1800, 13231) | (723, 172) | (2917, 2374) | (167, 0) | 2 |
| 2026-10-08 | pre-entry plain checks via S+ | (1800, 13211) | (723, 172) | (2917, 2374) | (167, 0) | 2 |
| 2026-10-09 | pre-entry file statements | (1808, 13183) | (723, 172) | (2917, 2374) | (167, 0) | 2 |
| 2026-10-09 | pre-entry reads + div | (1879, 12704) | (723, 172) | (2917, 2374) | (167, 0) | 2 |
| 2026-10-09 | Random +C, pre-entry Randoms | (1901, 12695) | (723, 172) | (3242, 1416) | (203, 0) | 2 |
| 2026-10-09 | array-element byte dests | (1910, 12624) | (723, 172) | (3255, 1363) | (203, 0) | 2 |
| 2026-10-09 | LongInt Read dest | (1911, 12614) | (723, 172) | (3255, 1363) | (203, 0) | 2 |
| 2026-10-09 | data ownership (std files) | (1911, 12614) | (723, 172) | (3255, 1363) | (200, 0) | 2 |
| 2026-10-10 | chunk 1-arg WriteLn + checks | (1906, 11789) | (723, 172) | (3351, 1075) | (200, 0) | 2 |
| 2026-10-10 | then-begin fusion | (1604, 11789) | (605, 172) | (2651, 1075) | (200, 0) | 2 |
| 2026-10-10 | and-if fusion | (1559, 11789) | (599, 172) | (2231, 1075) | (200, 0) | 2 |
| 2026-10-10 | byte compares | (1559, 11789) | (599, 172) | (2245, 1013) | (200, 0) | 2 |
| 2026-10-10 | unit goto-ifs | (1559, 11789) | (602, 159) | (2274, 890) | (200, 0) | 2 |
| 2026-10-10 | forward goto-ifs | (1575, 11766) | (600, 127) | (2311, 534) | (200, 0) | 2 |
| 2026-10-10 | signed evidence | (1575, 11766) | (600, 127) | (2406, 257) | (200, 0) | 2 |
- Expression step 3 landed 2026-10-08: repeat loops in the body (29 numeric
  exits plus the KeyPressed boolean; probes REP1 in probes/py/rep1_probe.py and
  GOUT2 in probes/py/gout_probe.py). Near bodies test the exit inline with a
  backward jump; far bodies skip forward past the back-jump (always short - it
  only clears the transfer), so the shape is uniform with size. Exit relations
  keep the jump's taken-meaning with no inversion (`jne` exits on not-equal);
  mem-imm equality exits occur in the game (29 `jne`, one `je`), while
  relational, reg-mem and byte far exits take the same skeleton over every
  taken jump (probes RPFAR6/RPFARSI6/RPFARRM/RPFARBYT/RPFARNOT in
  probes/py/repfar_probe.py, landed 2026-10-14). Computed operands stay bytes.
  Program-exit gotos to the body's own end stay legal loop content (GOUT2
  compiles an inline `asm` jump out of a repeat block; the `if` rules stay
  strict there, unprobed at if-level). Bodies obey the if rules with consumed
  origins ignored as invisible (dispatch chains and sequential loops join at
  loop tops); strictly interleaved blocks keep the later starter; a loop
  covering over a quarter of the body stays BASM (the whole-body loop would pin
  the split - same Error 124 as the if turn). KeyPressed resolves through unit
  entries (bundle-only, like Crt calls) with no headless runtime proof (stdin
  cannot signal BIOS keyboard). Metric: BOMBKI (1376, 14347). Still BASM: the
  main loop, loops escaping their outers, call/shift/mul/div expressions,
  pre-entry control flow (span unlocks via Assign), Assign/Reset/Rewrite/Close,
  while/for (none in game), case.
- Expression step 4 landed 2026-10-08: body string compares as `if S = 'lit'
  then` (158 sites; probe COND3 in probes/py/cond3_probe.py). All 199 body
  str_eq sites hit G0564 against 60 code-segment record literals (none hoisted,
  none empty, all printable); the setup and jump carry no fixups, so each
  conversion moves exactly one relocation (the equality call, System to
  System), counted in the gate by emitted text minus pre-entry cond_sites.
  je-over-jmp far lowers test equality into the body; the uniform
  `WYJSCIE`-to-F5C2 `jne`-over sites are `if = then goto End` dispatch needing
  goto support (left as instructions, already readable), and or-chain disjuncts
  provably never convert alone (their terminal jump always escapes a
  single-statement body). Literals stay as db records while TPC hoists
  per-procedure copies - sound and gate-verified, at the cost of duplication.
  Metric: BOMBKI (1777, 13405). Still BASM: goto dispatch, or-chains, body
  writes/mixed/string-assigns, pre-entry span unlocks via Assign,
  Assign/Reset/Rewrite/Close, loops escaping outers, case.
- Expression step 5 landed 2026-10-08: the `WYJSCIE`-to-F5C2 goto dispatch as
  `if S = 'lit' then goto LF5C2;` (23 of 29 sites; probe GOTOP in
  probes/py/goto_probe.py). Detection extends the string-compare scan:
  `jne`-over-`jmp` where the jne jumps exactly over a 3-byte non-relocated E9
  jmp whose target is the body end. The body-end tail carries both labels:
  asm-local `@LF5C2` for the main loop's short `je`, Pascal `LF5C2:` (in _C1's
  label declaration) for the gotos, so every goto edge stays inside the last
  statement part. Only an Error-124-fitting suffix converts: the boundary is
  the earliest dispatch line whose splitter range-chain pullback still meters
  at or under _STMT_TARGET (the first sites sit in repeat/if nests whose chain
  result overflows, so the 6 pre-boundary sites revert to their nine original
  instructions and their jmps db-fallback exactly as before). Each converted
  site moves the same single equality-call fixup as a then-block compare,
  counted in the gate by emitted text (287 `=` / 6 `<>` body+pre-entry ifs, 181
  converted body compares). Metric: BOMBKI (1801, 13242). Still BASM:
  or-chains, body writes/mixed/string-assigns, pre-entry span unlocks via
  Assign, Assign/Reset/Rewrite/ Close, loops escaping outers, case.
- Expression step 6 landed 2026-10-08: the single body string assignment as
  `G0564 := 'ZDOLNOSCI';` (0xECA7, probe WLBODY in probes/py/wlbody_probe.py).
  Same 19-byte bounded-copy shape, commitment rules, and single-fixup ledger
  treatment as the pre-entry assign; no label references, so the splitter only
  re-cuts (the goto suffix refits at 23). Metric: BOMBKI (1802, 13231).
- Body WriteLn/Write STAY BYTES: the 64KB code segment is full (Error 48). The
  body holds 230 `WriteLn` + 29 mixed `Write` sites (all file 07A2h, all
  literals known records; probe WLBODY proves the skeletons), but TPC hoists a
  pool copy of every converted literal per using procedure (probe POOL in
  probes/py/pool_probe.py), and the rebuilt main segment sits at 63504/65536
  bytes. The writes demand ~8.3KB of new pools (marginal over the compares,
  which share one literal: _C0 ~1612, _C1 ~6731) against 2032 bytes of
  headroom, and TPC rejects the bundle. Partial families are no landing: subset
  states break the goto suffix selection (a 20-site trial fails the split with
  an irreducible edge). [moved to analysis-errors.md]
- Body `or` chains [moved to analysis-errors.md]. The two G0564 chains (8
  disjuncts at F11A, 2 at F57F) end in short `jne` to the join, but TPC lowers
  `or` with a `je`-to-join terminal for a `<>` disjunct on both 7.0 and 7.01,
  with and without `not` (probe ORCHAIN in probes/py/orchain_probe.py). `case`
  cannot byte-match the numeric cmp-chains by construction, and the lone body
  KeyPressed site needs Crt entry names on the body path (item 5). Still BASM:
  or-chains, body writes/mixed, pre-entry span unlocks via Assign,
  Assign/Reset/Rewrite/ Close, loops escaping outers, case.
- Expression step 7 landed 2026-10-08: far-form boolean repeat-until in 1BC4
  (`repeat tune until KeyPressed`, probe REPEATFAR in
  probes/py/repeatfar_probe.py). A body past the short-jump range cannot close
  with short `je`-back, so TPC exits forward over a near back-jump (`jne`-over
  plus `jmp`-back, the latter always short to clear); the short repeat,
  while-break (trampoline), and bare-goto (`je`-over) lowerings match nothing
  in the game. The unit emitter gains repeat support (new `repeats` shapes with
  top/test guards and a `repeat` marker, same body rules as the main-block
  loops); the 1BC4 whole-segment gate verifies it byte-exact with no gate
  change. Metric: BOMBKI unchanged (1802, 13231), 1BC4 (172, 4). Still BASM:
  or-chains, body writes/mixed, pre-entry span unlocks via Assign,
  Assign/Reset/Rewrite/Close, loops escaping outers, case. ReadKey stays
  unobserved everywhere: nothing to convert.
- Shape-first call matching landed 2026-10-08 (the rule: never match
  non-exceptional library functions explicitly). `crt_call` now selects
  armless/word/byte from the setup bytes with the name resolving second from
  the call address; stock-known names corroborate their family, custom entries
  convert with `custom=True` (the unit path - 21 bare inter-unit calls in 0F5D,
  gate-verified with no gate change). The main block keeps stock-only (its link
  machinery renders unit calls address-first; ~90 new statement marks would
  destabilize the Error-124 split - proven by the irreducible edge a trial
  hit). Boolean loops resolve through `boolean_call` (signature table,
  currently KeyPressed) in both the body R1 and the unit repeat paths. Compiler
  intrinsics (Write/Read, string ops) stay fingerprint-matched: their lowering
  is genuinely special. Metric: 0F5D (725, 376); all other units unchanged.
- Signature extractor landed 2026-10-08 (the rule, completed: no routine
  catalogue remains). New `tpdecomp/extract_signatures_from_tpus.py` parses
  every supplied 7.x library unit for procedure declarations (names, entries,
  parameter tags, result tags, callee cleanup) and emits deterministic sorted
  records with provenance. Type tags proved to be compiler-assigned IDs stable
  across all bundled builds (Byte/Word/Integer/Boolean/ Char anchors, pinned by
  test_anchor_type_ids_stable); only scalar anchors resolve to names, the rest
  stay opaque. Consumers: `boolean_call` resolves Boolean-ness from result tags
  (the `_CRT_BOOLEAN_RESULTS` set is gone), `crt_call` corroborates declaration
  count and cleanup (the `_CRT_*` family sets are gone), stubs spell signatures
  from extracted types with positional names (`Delay(A: Word)`; the
  `STOCK_SIGNATURES` catalogue is gone). Custom-unit calls need nothing: shapes
  match, names come from addresses, arities from bytes. Metric: unchanged
  everywhere (1802, 13231) / (725, 376) / (1676, 3966) / (172, 4).
- Signature disk cache landed 2026-10-08: extraction persists to
  build/signatures.json with a provider-hash manifest and reuses it while every
  hash matches (atomic saves, silent fallback to live extraction); de.py
  --force-extract-signatures re-extracts unconditionally. Metric: unchanged
  everywhere.
- Numeric repeat-until landed in units 2026-10-08 (12 in 0F5D plus 1 in 129D as
  `repeat body until G01D6 <> N` / `= 1000`). Same exit shape the main block
  converts (R2 taken-meaning and signedness via the shared `repeat_cond_text`
  helper), with unit-side top/body rules in a shared `loop_ok` closure plus
  strict range-crossing rejection (the main block drops the outer instead -
  units stay bytes). A span-fail lesson: loop bodies legitimately contain inner
  jumps, so repeat ranges stay out of the no-branch-inside check `loop_ok`
  already governs. A widening fix: mixed word/integer var-var `=`/`<>` widens
  to 32-bit under TPC (the 129D P44A6 `G01D6 <> G01DA` site emitted a 15-byte
  long compare for 5 bytes of word compare, shifting the whole segment tail -
  ARTOP3 for comparisons), so only same-kind pairs convert, in the shared
  helper (the main block had the same hole with no sites hitting it). A
  disambiguation fix: numeric `if` headers must take no jumps out of their
  bodies (main-block `consider` rule), else they eat repeat tests and unravel
  loops into if-plus-stranded-jmp (byte-exact but unfaithful - the 12th 0F5D
  loop came back this way). Four exits stay bytes (the trio jumping to the
  shared epilogue, one outside-joined top). The whole-segment gates verify
  byte-exact with no gate change. Metric: 0F5D (832, 218), 129D (3207, 2476).

- Emitted PAS reindentation landed 2026-10-08 (`tpdecomp/reindent.py`, wired at
  both emission points). Whitespace-only, never dedents; closers align with
  their opener and unbraced `then` bodies gain a level. Two fixes before
  landing: the opener set narrowed to what the emitter produces
  (`begin`/`asm`/`repeat`) - a broader set read the `var`-section layout note's
  `with` as a block and shifted every later line by +2 - and the nesting scan
  blanks multi-line `{...}` plus `(*...*)` with cross-line state, so comment
  prose never shifts depth. TPU outputs are a fixed point (0 lines move);
  BOMBKI ratios identical (1802, 13231), (832, 218), (3207, 2476), (172, 4);
  the whole-segment bundle gate rebuilds byte-identical. Count pins now match
  with `^\s+`; the pilot `repeat` body pins its new 4-space indent.

- Unused Pascal labels dropped 2026-10-08 (365 lines: 2 main, 102 in 0F5D, 261
  in 129D, 2 in 1BC4 - whose tune-loop unit is label-free now). Two origins:
  converted shapes consume their referencing jumps (condition skips, repeat
  exits), and chunking turns cross-procedure jumpers into db data - either
  orphans the placed label. Units track labels an emitted BASM jump references
  (`used` in `_emit_span` flush) and undeclare the rest; the main block prunes
  `plabel` lines with no textual reference per procedure group
  (`_drop_dead_plabels` after `_asm_groups` - comments and asm-local `@L` uses
  never count, cross-group would be Error 82). An early count masked dead
  labels sharing hex with `@L` locals (129D read 57, true 261). Labels emit no
  code, so the bundle gate rebuilds byte-identical with no gate change. Metric:
  (1800, 13231), (723, 218), (2922, 2476), (169, 4).

- Unit StackCheck prologues regenerate via ambient {$S+} 2026-10-08 (46 sites:
  12 in 0F5D, 33 in 129D, 1 in 1BC4 - 1BC4 carries no asm at all now). Probe
  STACKCHECK in probes/py/stackcheck_probe.py proves TPC generates the
  identical `55 89 E5 31 C0 9A` prologue for a far procedure mixing asm and
  Pascal (S- control skips the pair); the emitter drops the hand-emitted pair
  per span (unanimous helper per unit, else the old shape stays) and emits
  directive transitions only - S+ is the default, so a fully checked unit
  carries no directives at all, and no dead restore precedes `end.` A span that
  was exactly frame-check-epilogue (129D 9263, 12 bytes) stands empty. The gate
  pins TPC's own 02CDh (same System layout in this link, so only the segment
  word moves blob-to-stock with a real reloc). Metric: (723, 172), (2922,
  2374), (169, 0). Remainder of the TPDR1C71 ditch: Write/Read helper arms
  (blocked on the segment-budget decision), the SSeg-x80 and one-off stragglers
  (survey first), and main's 18 checks.

- Remaining System-blob reference survey 2026-10-08 (C in the TPDR ditch
  sequence; 2215 refs: units nearly clean, main holds 2122). Units: 0F5D and
  1BC4 reference the blob zero times; 129D keeps 93 `random_limit` (0BE4h)
  sites with unmodeled destinations (77 Random convert; residue needs dest-kind
  modeling, same class as TODO's Read-dest item). Unit `str_eq` (257 sites)
  converts wholesale - no residue. Main 02CDh x18 sits in `assembler;` chunks
  (explicit bytes, TPC builds no frame there): KEEP. Convertible, scoped: file
  Assign (02E6h x2), Reset/Rewrite as distinct entries (0364h/0369h), Close
  (03BEh x2) plus 80 pre-entry reads (072Dh x80 and kin, all pre-entry; body
  holds only the 3 converted int-reads) - exactly TODO item 4's file family
  (needs Assign conversion with plain-span extension); and long_mul/long_div x1
  each (full LongInt expression shapes with word stores - needs a lowering).
  Public-name renames stay off (17 of 19 called offsets have no public entry;
  059Dh fingerprints as `text_readln` while another build's table calls it
  ParamCount - fingerprints rule). Everything else (Write bulk x1926, Read
  residue, or-chain `str_eq` x66) is the blocked B endgame.

- Interface `far` directives dropped 2026-10-08 (probe FAR in
  probes/py/far_probe.py: an interface-declared procedure compiles far
  implicitly, `5D CB` with no directive, exactly like the originals that lack
  it; a private procedure without one goes near, `5D C3`). Only the three
  implementation-only spans keep `far`; externals and callers are untouched.
  The gate rebuilds byte-identical with no gate change. No metric effect
  (declaration lines still count).

- Host record rewritten to plain vars 2026-10-08 (shared single-holder tiling,
  not shared record: one unit declares the model as ordinary interface `var`s,
  guests and main name them qualified one level up - `TPD1BC4.G0052`).
  Interface plain vars are visible cross-unit, so sharing never needed the
  wrapper; `packed` never mattered either (no odd-start multi-byte item exists
  - the single size-1 filler sits odd with even after it - and probe VARLAYOUT
  in probes/py/varlayout_probe.py pins record-vs-plain relative layout).
  Per-file layouts were refused first (probe concatenation: identical 10-byte
  models land 10 apart in link order, so each module's offsets are
  link-positional), then allowed in the single-holder form actually landed -
  which the measured ref spreads also force (main spans 0x54..0x68C, units
  interleave fully; no disjoint tiling covers every module's refs). Shorter
  names unwrap 5 previously-folded continuation lines. Metric: (2917, 2374),
  (167, 0); gate green with no gate change.

- Pre-entry plain-span StackCheck prologues regenerate via ambient {$S+}
  2026-10-08 (10 sites; probe NEARCHECK in probes/py/nearcheck_probe.py proves
  the near form emits the same far-call `55 89 E5 31 C0 9A` prologue). Frame
  placement is S-invariant (S only appends the check), so dropping the opening
  pair wherever it leads the code is safe; directives are transitions across
  chunk and plain procedures with the main block restoring at the end. The 8
  assembler-chunk checks stay explicit (no TPC frame there). TPC's check sits
  at its own 02CDh, so only the segment word moves with a real reloc, pinned
  per span like units. Metric: BOMBKI.PAS (1800, 13211).

- File-statement shapes landed as recognizers 2026-10-08 (output-neutral
  foundation for the pre-entry backend). Probe FILEIO in
  probes/py/fileio_probe.py drives Assign, Rewrite, Reset and Close on Text
  files and pins the templates: Assign aims a `push cs` name pointer at the
  Assign core with no trailing check; Reset and Rewrite share the open body
  through entries five apart (0364h and 0369h in BOMBKI - Rewrite is the upper
  one), each with the I/O check after like Close. The `file_open` catalog name
  split into `file_open_reset`/`file_open_rewrite` (entry-specific
  fingerprints); `assign_call` and `reset_rewrite_call` in disasm.py mirror
  `close_call`'s contract (structural match, semantic checks left to the
  emitter). BOMBKI anchors: 2 Assigns, Reset+Rewrite on the disk file. Emission
  waits on the pre-entry statement backend (assembler chunks hold every site
  today).

- Pre-entry file statements landed 2026-10-09 (6 sites: two
  Assign('pliki.tpu'), Rewrite+Reset opening the disk file, two Closes -
  offsets 02E6h/0364h/0369h/03BEh hold zero blob refs now). The chunks holding
  them emit as mixed begin/end procedures (`_asm_groups` converts any piece
  with statements, not just plain ones); each converted piece inserts a TPC
  frame, shifting downstream pre-entry offsets. Gate consequence: the
  exact-equality pre-entry reloc set became a paired-delta map (counts equal,
  insertions only, order preserved; runs 0/+3/+4/+7/+8 here), and every
  positioned gate read anchors at a site's own segment-word reloc - never
  interpolating across a run boundary, whose exact position between relocs is
  unknowable. Hoisted-pool literal pointers (WriteLn/mixed/cond/assign/site
  names) move with the pool: position discovered from the rebuilt image,
  content pinned (length byte plus text). Metric: BOMBKI.PAS (1808, 13183).

- Pre-entry numeric Reads and the LongInt div-assign landed 2026-10-09 (70
  `Read(TPD1BC4.G007E, G)` statements plus `G021A := G021A div G018C;` - blob
  offsets 072Dh and 07FAh drop to 10 and 0 refs; the 10 left are unmodeled
  destinations: 9 byte reads and one LongInt double-store, both outside the
  word-arm contract). Probe RDPLAIN in probes/py/readplain_probe.py pins both
  TPC templates byte-against the game shapes (the plain `Read` ends with the
  Write closer plus IOResult, never probe-verified before; the div template
  sign-extends the Integer source into the cx:bx divisor). Gate hardening: the
  converted statement set changes which System blocks TPC links, so per-link
  helper offsets drift (str_insert moved off 07D7h, str_eq off 08AEh) - every
  helper pin in the positioned asserts is now discovered by fingerprint from
  the linked System instead of a measured constant. Metric: BOMBKI.PAS (1879,
  12704).

- Random `+ C` and pre-entry Randoms landed 2026-10-09 (probe RNDADD in
  probes/py/rndadd_probe.py: `add ax, imm16` after the helper call, `+ 2` stays
  the double `inc`; the recognizer now returns the addend, both emitters render
  `+ C`). Conversions cascade: 78 newly-named stores in 129D unlock 94
  door-chain ifs plus zero-stores and label decls (129D (3242, 1416)), 9
  pre-entry sites convert through the mixed-piece path, and the refined model
  names G01E2..G0210 in 1BC4. 129D keeps 15 unmodeled Randoms (long-scaled
  results) and main 3 (2 long-scaled, 1 outside-joined top). Metric: BOMBKI.PAS
  (1901, 12695).

- Perf run 2026-10-09: smoke 4.4s to 2.2s, byte-identical PAS (single-file
  diffed; bundle units diffed; both suites green). Two changes: (1) memoize the
  pre-entry pipeline - `_pre_entry_segments` recomputed 16x per run (once per
  site finder; each new conversion family had added another full segmentation
  pass), now `lru_cache` hit 15/16, plus direct caches on `_procedure_spans`
  and `_pascal_string_runs` (pure functions; callers only read - the
  disassemble memoize test already pins the no-mutation contract for Insn, and
  container audits show reads only); (2) `_try_pascal_label` three full scans
  collapsed into one collection pass (validate plus locate together, re-render
  over collected indexes - exact precedence preserved). Declined, measured:
  recognizer dispatch tables (all 16 shapes flat at ~1.3us, no dominant
  candidate), loop-to-single-pass splitter rewrite (real restructuring risk for
  ~0.1s), sweep Cs sharing (19 inits left, negligible), string-run bisect (runs
  once now). New floor near 2.0s: unique Capstone decodes plus
  splits/recognition/var-model, all single-pass.

- CLI liveness 2026-10-09: a compact `tpdecomp: <input>` banner line leads on
  stderr (stdout stays PAS), and `analyse()` takes an opt-in progress callback
  announcing the main-segment disassembly - the long silent stretch - as a
  sub-phase (never a major: the phase-list pin is untouched). Both proposals,
  no behavior change by default (library stays silent without the callback;
  --detect keeps its own line).

- Terse dots hue-cycle 2026-10-09: `_hue_dot(n)` paints each dot truecolor at
  30 degrees per call mod 360 (twelve hues, reset after every dot), gated on a
  live stderr without NO_COLOR or dumb TERM so pipes stay plain. Pinned by unit
  (exact red/green/blue/yellow escapes plus the 13th-equals- first wrap) and by
  TTY-stub integration (codes present, absent under NO_COLOR and dumb).
- Full CLI color 2026-10-09: the banner runs the brand across the full hue
  wheel (45 degrees per character) with a white filename; verbose lines paint
  gray `[time]`, cyan step (hue 180) and yellow numbers (hue 60, standalone
  decimals only so hex never fragments); summaries and the per-unit report
  whiten filenames with yellow numbers. One hue converter serves all
  (`_hue_esc`); `_color_verbose` is pure and pinned, `_color_enabled` replaced
  the dots-only gate.

- Array-element byte destinations landed 2026-10-09 (probe ARRSTORE in
  probes/py/arrstore_probe.py: `B[i] := Random(N) + C` and `Read(T, B[i])`
  compile to plain absolute byte stores, the constant index folded into the
  address, so the bytes match a scalar store and only the rendering changes).
  `random_call` now accepts the `a2` store with the width riding along
  untouched (callers tell word from byte by the offset);
  `_byte_arrays`/`_array_element` map `bytes`-kind items to indexed names,
  qualified with the unit prefix like scalars. Two widening traps fixed
  together: unit evidence notes only `a3` stores as words (a byte store is not
  word evidence), and `refine_global_items` skips `bytes` items instead of
  failing the whole refinement (either alone lost every unit-evidenced word and
  collapsed 129D to OMF). Conversions: 11 `Random` stores in 129D, 9 pre-entry
  reads (8 `Read` plus the terminator-form `ReadLn` at 853Ah, whose gate row
  patches the `text_readln` closer); 4 expression- inline 0BE4h sites stay
  bytes. Metric: BOMBKI.PAS (1910, 12624), TPD129D.PAS (3255, 1363) (70.5%
  pas).

- LongInt `Read` destination landed 2026-10-09 (probe RDLONG in
  probes/py/rdlong_probe.py: stock TPC lowers `Read(T, L)` to the same skeleton
  as word reads - file setup, the `text_read_int` arm, then the `mov [L], ax` +
  `mov [L+2], dx` store pair, Write closer, IOResult; 27 bytes vs 23). One site
  (@0x7f89 into G021A, feeding the div-assign). Qualifier takes modeled
  `long_names` dests, the pre-entry emitter renders them, units needed nothing
  (their branch already accepted `long`). Gate hardening: the trailing-pair
  patch went length-relative (calls start at length-10/length-5 in both
  templates). The 072Dh blob ref drops to zero. Metric: BOMBKI.PAS (1911,
  12614).

- Correction 2026-10-09: the "structural limit" entry above claiming
  whole-image byte-perfection is not reachable with stock TPC 7.0 is wrong. The
  maintainer has done a byte-perfect reconstruction of BOMBKI, so the segment
  map (System in its own segment), linked unit inits, and exact relocations are
  all reproducible through the stock toolchain - the pipeline just does not
  know the recipe yet. That entry's conclusion is refuted; its raw observation
  (the current bundle link inlines System code into the main segment) stands
  only as a description of what the present pipeline produces. Working target
  is full whole-image identity; open question is the exact build recipe (units,
  link order, TPC flags, TURBO.TPL), not possibility.

- TPC 7.01 link order owned 2026-10-09 (probe LINKORDER in
  probes/py/linkorder_probe.py, MAP-verified): the program links first, then
  units in REVERSE uses order, implicit System always last. `uses UA, UB` ->
  UB, UA, System; swapped uses swap the segments; a transitive dep changes
  nothing observable; a unit nothing references STILL links (uses means link,
  unconditionally). Consequences. (1) The BOMBKI bundle order is already
  correct - today's MAP reads Bombki, TPD0F5D, TPD129D, TPD1BC4, Crt, TPD1C71,
  System, matching the original minus one segment - so no link-order change is
  needed and probe V1 stands; stub units' ascending uses clauses do not disturb
  global placement (MAP proof). (2) System gets its own segment automatically:
  the old "inlined into main" reading was wrong. The real extra is the phantom
  TPD1C71 segment (3552 bytes, our OMF object of the original System bytes)
  sitting between Crt and System and pushing System 1C71h -> 1D74h. It dies
  only when dropped from every uses clause, and uses-means-link makes that
  exactly the conversion endgame (last TPDR1C71 asm ref converts -> stub drops
  -> map is original).
- Whole-image gap decomposed 2026-10-09 (same survey,
  probes/py/segmap_survey.py): System 28/3456 bytes differ (0.8%, subset/init
  drift, converges with conversions); Crt 154/1568 (9.8%: phantom-shifted
  segment words plus data pointers - original opens game Text vars 0x6a2/0x7a2
  where rebuilt opens Output 0x9b6); rebuilt DGROUP matches the model exactly
  (0 mismatches on all 103 named vars; System data 0..0x50, ours, then Crt data
  with Input@0x8b6 Output@0x9b6); main +592 with relocs -5 (the separate
  wrapper story). New load-bearing fact: code-embedded DS offsets couple data
  layout to code bytes, so re-measuring the data base and fillers (TODO item 2)
  is on the critical path, not cleanup. Neither 7.0 nor 7.01 reproduces
  Crt/System today - consistent with subset plus data drift, no toolchain
  change indicated. Open: the Crt+0x0D routine identity (game-Text vs Output);
  decisive experiment is a routine-aligned diff against the TPL Crt symbol map,
  not more byte staring.

- Data ownership landed 2026-10-09 (`_undeclared_data` in
  tpdecomp/reconstruct.py, applied to the host record in project.py): standard
  files (Text offsets pushed as file operands but never Assigned - pre-entry
  and every game span scanned, only kind `text` drops) and foreign-unit filler
  (offsets foreign segments reference with no game reference anywhere) emit no
  declaration. Names stay intact, so every statement keeps resolving; only DS
  bytes drop. BOMBKI drops 532 bytes (Input/Output texts plus the 20-byte
  Crt-data filler at 0x68e). Ledger proof (probes/py/imagediff_ledger.py, RELOC
  vs CONTENT split): units and stdlib go to CONTENT 0
  (0F5D/129D/1BC4/Crt/System diffs are now relocation-site words only - the
  phantom and data shifts, both structural); main keeps CONTENT 16792 plus 592
  size and is now the entire remaining gap. The gate's file_map ({0x6A2: input,
  0x07A2: output}) already knew the pair; the model just refused to learn it.
  Single-file reconstruct() is untouched (its var section still declares the
  pair) - follow-up when that path targets linking.

- Main attribution 2026-10-09 (probes/py/maincontent_classify.py): the 16792
  CONTENT bytes are dominated by misalignment cascade (data-soup regions never
  realign after insertions - only 16 context-anchored tiny runs in the whole
  segment). Insertions found: +6 wrapper frames (~20B), one extra Error124
  piece split, entry-stub delta (orig IP b0cf, rebuilt f7e9). Converted regions
  contribute zero (gate-exact), unconverted asm is verbatim. Anchored classes:
  literal-pool offsets (`mov di` code-pointer words shifting with pool
  placement - converge with sizes) and pool-length bytes in PREFIX_13's string
  pool (record set/order/boundaries still open). Retrospective: the Crt+0x0D
  routine is Crt's INIT - the entry stub calls 1C0F:0x0D right after System
  init, and init does Reset/Rewrite on Input/Output. That single fact explains
  the Crt file refs, the Crt data-then-files layout, and why Crt's diffs were
  data pointers: linked Crt init references the pair wherever TPC puts it.

- M1 entry anatomy closed 2026-10-09 (probes/py/entry_piece_survey.py): inits,
  frame and check match modulo the phantom segment; the original then calls
  System:0xC79, span1, Crt:0x31a, span11, span18 and falls through into 16KB of
  inline body, while ours calls
  PREFIX_01+2E9/PREFIX_03+4FE/PREFIX_0A/PREFIX_12+186h, PREFIX_13, _C0, _C1
  into a 55-byte main. System:0xC79 seeds RandSeed from the DOS clock (sole
  caller is the entry) - the source is missing `Randomize;`. Crt:0x31a is the
  ReadKey routine (BIOS int 16h plus the 0x69f flag, sole call site is main
  start) - the source is missing a bare `ReadKey;`. Both are single-far-call
  shapes: probe, then recognizer plus gate. Topology: TPC lays
  entry-first-fallthrough whenever the main block is inline (minimal-program
  probe) - our entry-last follows from the _C0/_C1 split, and the begin-call
  mechanism itself is necessary (unreferenced procedures vanish from the link,
  probe DEAD in this session plus recorded probe KEEP). Frames align 19/19 on
  spans; only _C0/_C1/entry are extra.
- M6 split cause found 2026-10-09: forcing one body group gets a genuine Error
  124 (line 14235), so the metric stands. In bundle configuration the merged
  body meters 43558 against 32700 (without unit matching it is one group at
  30334): the unit-call marks plus the db-fallback cascade they force are the
  excess. Lesson recorded: `import tpdecomp.reconstruct as R` binds the
  reconstruct FUNCTION (package attribute shadowing), not the module - patching
  `_STMT_TARGET` on it silently does nothing; use importlib for module
  patching. Next: calibrate TPC's true db-line cost (the model charges 80+ per
  wrapped line and admits the distortion); if cheaper, the split may be
  artifactual and the body inlines.

- M1 entry statements landed 2026-10-09 (probes RANDRKEY in
  probes/py/randrkey_probe.py plus the recorded CRT probe: `Randomize;` is one
  bare far call to the C79-shape core, bare `ReadKey;` one far call to
  Crt:0x31a). `split_main` eats the extended startup triplet only for
  init-shaped far calls (same low-offset rule as unit_init_entries);
  game-shaped calls fall into the body, where the Randomize core is
  fingerprinted (`randomize`, masked past its retf) and converts alongside the
  existing Crt path. The span1 near-call converts through the piece-call
  machinery, so its keep-alive begin-call drops out with zero net bytes. Gate:
  the moved fixup is tallied (`converted += 1`); Crt and repeat/Delay/ClrScr
  cascades balance by construction (original-mapped targets already match). Two
  traps met on the way: the emitter's consumed-whitelist needed the new site
  dict (recognizer fired, nothing emitted), and `import tpdecomp.reconstruct as
  R` binds the function, not the module (see the M6 entry) - a forced-merge
  trial on the wrong object "proved" nothing.

- `crt_call` generalized to `trivial_call` 2026-10-09 (pure rename,
  byte-identical bundle hash before and after): the 0/1-argument far-call
  recognizer never was Crt-specific - shape is arity, names come from
  addresses, signatures corroborate, and the custom path already served game
  units. The main/units asymmetry stays, stated as splitter mechanics (marks
  destabilize Error-124) rather than library privilege.

- Library handling de-specialized 2026-10-09: `crt_call` is now `trivial_call`
  (pure rename, byte-identical bundle hash) and `crt_sites` is `trivial_sites`
  - the 0/1-argument shape catalog never was Crt-specific. Demotion no longer
  lists libraries: a stock-matched unit links as the real thing exactly when
  every observed entry resolves to a stock name (the traced init needs none);
  P-numbered entries keep the segment OMF-backed. The old list would have
  demoted a patched-but-init-matched unit; the new rule keeps it. BOMBKI 1C0Fh
  demotes identically under both rules (all non-init entries named).

- Correction 2026-10-09: the code-segment "budget decision" (drop dead db
  records vs capacity-bounded subsets) was a false choice - there are no dead
  db records. Every db byte is live original content, proven by the hand
  reconstruction accounting for all of it, so dropping was never an option. The
  ~8.3KB pool pressure is a partition artifact: the original is 19 framed
  pre-entry procedures plus one inline body (frame census: zero body frames),
  so TPC hoists body literals once, while our _C0/_C1/PREFIX_13 split hoists
  them three times over plus wrapper overhead. The work item is matching the
  original partition (inline the body per M6), after which pools land once each
  and the segment converges to 62928. Progress measures as main size trending
  down to it, not as budget remaining.

- Body `or` chains landed 2026-10-09 (probe ORCHAIN in
  probes/py/orchain_probe.py, rewritten when the old negative proved
  artifactual): plain `or` of `=` disjuncts lowers to `je`-to-body per disjunct
  plus a `jne`-to-join terminal with fallthrough into the single body - the
  game shape at both counts (F57F x2 single-line, F11A x8 folded past the
  127-column cap via `_fold_call`). The old probe tested a `<>`-terminal chain,
  whose equal-outcome is the join, so its `je`-terminal was the same rule, not
  a mismatch. Main-block emission reuses `consider` plus an or_folds map
  (folded headers stay atomic on the first line's forward ref; only the head
  carries the statement); a new `_Line.cont` flag keeps continuations as Pascal
  text through `_asm_block`. Gate: each disjunct moves one str_eq fixup (10
  total, tallied).

- Error-124 recalibration landed 2026-10-09 (probes COSTASM, COSTDB, COSTSTMT,
  COSTBEGIN, COSTLIT, COSTLABEL, COSTIF, COSTSTRIF, COSTDISTSTR, COSTIDENT in
  build/tmp/): per-kind line bases (insn 2.0 + 0.5/byte, data bytes + 1.5, bare
  begin/end 3.5), _STMT_EXTRA 8.0 to 5.0, _BLOCK_EXTRA per asm run 6.06 (runs
  mirror _asm_block), label definitions 1.9 (labeled nop pairs meter 5.92 vs
  2.50 plain), numeric if headers 13.0 (empty-numeric meters 21.55 vs a 21.7
  base), string if headers 18.3 (shared- and distinct-literal variants both
  threshold at 858, so pools are free and each meters 38.18 vs the 31.9 base),
  identifier characters free (short/long names both threshold at 2712).
  `_elide_braces` drops begin/end around single leaf statements. A single
  merged body part cannot link however the model counts (its true cost exceeds
  the cap - forced merges genuinely Error124), so the merge goal is dropped in
  favor of the fewest trial-linked parts.
- Far-goto feedback landed 2026-10-09: the dispatch thicket (23 `if G0564 =
  '...' then goto EXIT` over 5600 lines, all reaching the body end) pins every
  cut up to the overflow frontier - a Pascal goto cannot cross a statement part
  - so the splitter names the pinning heads (`_BlockedByFarGoto`) and the body
  rebuilds with those heads as assembler bytes until it splits (bounded by the
  head count; bytes never change). The cut scan takes the nearest valid cut
  (nearest range head, per-landing span checks over prefix sums). Body lands as
  two trial-linked parts (28066 + 5683); eq-if count 287 to 264, all 23 far
  exits dissolved.
- Unit numeric `or` chains landed 2026-10-09 (probes JEOR/JEOR3 in
  probes/py/jeorfull_probe.py): the 129D dispatch ladders (49E1 region and
  twins) test one variable against successive constants with a shared body per
  group - exactly TPC's `or`-of-equalities lowering (`je` to body per disjunct,
  a final skip to the join, no trailing jump), so the je-rungs are disjuncts,
  not lone ifs. New `num_or_chain` recognizer (2-4 disjuncts, same-body runs;
  je-rungs render through the `jne` equality row, the terminal through its own
  jump) plus a unit consumer with single-if-style guards and span fallthrough
  (never a whole-span failure). All 32 runs land (28 pairs, 3 triples, 1 quad)
  on already-converted arith bodies; the 3 string chains ride the same emission
  untouched. 129D ratio (3255, 1363) to (3312, 1167). Gate: numeric disjuncts
  move no fixups. [moved to analysis-errors.md]
- Unit near-form numeric repeat exits landed 2026-10-09 (probes
  REPCOND/REPROWS/MIXEQ in probes/py/repcond_probe.py,
  probes/py/reprows_probe.py, probes/py/mixeq_probe.py fix all 10 continue
  rows): bottom-tested `cmp` plus backward-jump chains are `repeat body until`
  with `and`-chained exits, rendered directly through JCC_SKIP (taken skips the
  exit). Signed jumps evidence Integer (same airtight standard as
  _integer_refs); refine upgrades under-evidenced word fields instead of
  failing. Two five-test chains land (03A8/0416) plus one single (G01D2, newly
  carved); MIXEQ then reunites the whole ~200-strong G01D6 dispatch: mixed
  equality always widens, so plain triples prove same-kindness and a
  project-level propagation fixpoint carries Integer across units (guests see
  the host interface types). Nothing lost vs HEAD (strictly +10 ifs, +4 var-var
  arith, one reg single, one carved single-test loop). Conditionally entered
  loops (01FE/0366, need labeled entry - probe REPLAB accepts `L: repeat` with
  a gotoif entry, queued behind unit-gotoif machinery), byte chains (0484/04F2,
  no byte kind), computed compares (5369) and the EF02 boolean exit (helper
  without bool sig) stay bytes. The EF02 exit calls KeyPressed's body at an
  internal alias (no interface entry), so no address resolves a name - doctrine
  keeps it asm. 129D ratio (3312, 1167) to (3351, 1075). Gate: tests move no
  fixups.
- TPD1C71 endgame corrected 2026-10-09: the phantom is not starved out by
  conversions (they feed stock System, not remove the need for its bytes) - it
  is provider duplication to be unified. A rebuild links System twice: the
  phantom at 1C71 plus stock at 1D4F/1DA9 carrying identical startup modulo
  segment constants. The original links it once (1C71). Crt already proved the
  pattern (_TPD1C0F.OBJ excluded from the link; stock Crt at CONTENT 0). The
  path is: finish all conversions (every hand-written helper ref becomes a
  compiler-generated one), drop the phantom unit/OBJ with uses matching the
  original, link under TP 7.0 (the artifact's version - 7.01 helper bytes may
  differ), and verify the stock segment lands at 1C71 with the original subset
  (linker determinism + LINKORDER). The 1865 main near-calls are load-bearing
  for this, not just %pas - main-side call conversion stays on the critical
  path behind splitter pressure. Ledger goes to zero when providers unify, not
  before.
- TPD1C71 endgame corrected again 2026-10-09: the prior "provider unification"
  note had the mechanism muddled. TRIV (empty program) links 3 segments, so
  System is implicit in every build - nobody includes it by hand. The phantom
  was never needed as a LINKED unit; the endgame is demotion to doc-only
  `_TPD1C71` (Crt precedent: underscore OBJ excluded from the link), with the
  1865 call sites converting to Pascal/named form so TPC emits those calls
  against implicit System itself. No repointing shortcut exists (probes SYSSYM:
  no BASM spelling names System+offset), and no TPL surgery is needed. VERIFY
  is done: match_stock_code places only System blocks over 1C71h (99.3%; the
  gap is link-parameterized heap-init), pinned by
  test_bombki_system_segment_is_stock, and the ref count by
  test_phantom_system_refs_ratchet (1869, never grows). Placement of the
  implicit segment falls out of the ledger at the end.
- System segment identified in the pipeline 2026-10-09: stock matching now
  covers stdlib-kind segments (consumers stay unit-gated: entry renaming and
  demotion never touch them, since their entries name segment bases, not
  routines). TPD1C71.PAS carries `{ stock code match: System (7.0, 7.01, BPL
  1.6) }`; the demotion comment states the exclusion plainly. No BASM spelling
  names System+offset (probes SYSSYM fail), so raw refs convert or stay - there
  is no repointing shortcut. Pinned by the annotate test.
- Phantom drop probed 2026-10-09 (probes/py/dropphantom_probe.py): excluding
  TPD1C71.OBJ from the link with all refs intact fails at `Error 46: Undefined
  external (TPDR1C71)` - TPC does not resolve externals against implicit
  System. No repointing exists either (probes SYSSYM fail), so refs convert or
  stay; demotion stays end-state-only.
- System identification integrated 2026-10-09: stock matching covers
  stdlib-kind segments (entry renaming and demotion stay unit-gated -
  segment-base entries can never resolve to routine names), so TPD1C71.PAS
  carries `{ stock code match: System (...) }`, and decode candidacy is
  explicitly unit-only (stdlib never decodes - it failed verification
  emergently before). No BASM spelling names System+offset and dropping the OBJ
  fails the link (Error 46), so raw refs convert or stay; the ratchet governs
  the count.
- TPD1C71 drop mechanics settled 2026-10-09 (bundle.MAP): the link lays
  segments [.., Crt, TPD1C71, System, DATA..] against the original [.., Crt,
  System, tail] - System is last among code in both, so deleting the phantom
  unit (at zero refs) lets stock System take its natural slot with no placement
  work. No TPL surgery, no repointing, no renaming: drop PAS+OBJ+uses entry,
  the link does the rest, the ledger confirms subset equality. The only work is
  conversions (refs must go first - dropping the OBJ alone fails Error 46,
  probed; no BASM spelling names System+offset, probed).
- TPD1C71 steady state 2026-10-09 (probe SYSNAME): `unit System` needs
  SYSTEM.TPS (nonexistent) and explicit `uses System` is Duplicate identifier
  (already implicit), so the prefixed arrangement is REQUIRED, not provisional.
  [moved to analysis-errors.md] The unit stops being emitted once nothing
  references it.

# 2026-10-10 - System-blob endgame restored to demand zero

- Diagnosis: the 2026-10-09 steady-state run cemented the TPD1C71 blob as
  REQUIRED and retired the drop language, which blocks the engineering effort
  rather than advancing it. The blob exists only for raw references; the linker
  provides System implicitly in every build (every probe program links it with
  no System unit in the project), so the endgame is demand zero plus a
  mechanical drop - the state the bundle already reaches for Crt. All prior
  System-segment claims were re-derived below, not trusted.
- SYSDROP probes, fresh (probes/py/sysdrop_probe.py, one DOSBox session under
  TPC 7.0): `uses System` is Error 4 Duplicate identifier; `unit System` is
  Error 15 File not found (SYSTEM.TPS); a bare `external` with no OBJ is Error
  46 Undefined external; the positive control (word store plus WriteLn, no
  System unit anywhere) links clean. Verdict, on our evidence: no BASM/Pascal
  spelling calls implicit System internals, so raw sites convert or stay - no
  repointing, no TPL surgery. This supersedes the SYSSYM/dropphantom/SYSNAME
  notes with identical verdicts.
- Demand ledger, measured from the emitted bundle (not the image): 1869 `call
  TPDR1C71` lines over BOMBKI.PAS (1865) and TPD129D.PAS (4), pinned per helper
  in test_phantom_system_demand_ledger. Write family dominates (0291 x508, 0701
  x479, 05DD x471, 0789 x230, 067B x43, 05FE x32 - the body _C0/_C1 plus
  pre-entry-chunk bulk), then str_eq x79, StackCheck x8 in assembler chunks,
  and single-digit Read/Random/Insert/divide residue. The 5059 original image
  sites minus converted statements is the cross-check, not the driver:
  converted sites already call implicit System, only raw sites demand the blob.
- Drop mechanism landed (tpdecomp/project.py: `_drop_unreferenced_stdlib`,
  wired at the end of `reconstruct_bundle`): a stdlib unit whose public names
  (base symbol plus merged filler publics) occur in no other PAS file loses its
  PAS+OBJ pair and its uses entries (emptied clauses removed). Game units never
  drop; any nonzero demand keeps the unit byte-identical. No-op on today's
  bundle (1869), pinned by the ledger test plus pure zero/nonzero/filler/game
  cases. The "unit stops being emitted once nothing references it" line is now
  machinery, not aspiration.
- Conversion order (TODO item 2): pre-entry-chunk Writes first (each chunk is
  its own procedure, so TPC hoists per chunk the way the original interleaves
  runs - no 64KB pressure by construction), then body Writes against a fresh
  budget trial (the 8.3KB-vs-2KB figure is prior data and stays quoted, not
  trusted, until a trial link re-measures it), then equality/Random/Read
  residue. Pre-entry StackChecks (x8) fall out with chunk promotion; body
  checks stay explicit while their chunks stay assembler.

- Correction 2026-10-10: the drop above deletes too much. The intended end
  state keeps the pair emitted under an underscore prefix as debugging
  reference (the Crt precedent: `_TPD1C0F.PAS`/`_TPD1C0F.OBJ` ship in the
  bundle, never linked), so `_drop_unreferenced_stdlib` is amended to
  `_demote_unreferenced_stdlib`: at zero demand the stub becomes `unit
  _TPD1C71` with the doc-only header and `{$L _TPD1C71.OBJ}`, the OBJ bytes
  stay in the bundle (excluded from the link by the underscore rule), and the
  unit name leaves every uses clause. Demand also counts qualified `UNIT.`
  references now. Still a no-op on today's bundle (1869).

- `stdlib` defined 2026-10-10: not System-only. The kind covers the segment
  holding the main program's System far-call target plus any TPL-verified code
  window (`qualify_segments`); both real inputs land exactly their System
  segment there (BOMBKI 1C71h stock, OTCHLAN 1BAEh foreign-build yet
  TPL-window-matching), while Crt/Dos travel the unit path. The demote header
  therefore names the actual stock match (init, then code, then System by
  holder role, else a library fallback) instead of a fixed System - pinned by
  Dos-named and fallback cases.

- Link ledger in terminal output 2026-10-10 (`tpdecomp/ledger.py`, `de.py
  --project-dir`): after the per-unit report the bundle is linked under the
  best installed toolchain (7.01 first) and every file gets one row - original
  segment size, linked size and paragraph, reloc-masked differing bytes,
  relocation counts either side - with link-only CODE segments (today the
  implicit System) as bare rows. Skipped gracefully with no toolchain/DOSBox or
  a failed link (`--no-ledger` forces the skip); the DOSBox harness moved to
  `tpdecomp/dosbox.py` with a re-export shim under `tests/`. First BOMBKI
  table: main 62928 to 63600 with 43627 content diffs, all three game units and
  real Crt at zero, phantom TPD1C71 3456 to 3552 (+96 filler), implicit System
  link-only at 1D79.

- `stdlib` is System-only, proven 2026-10-10 (probes/py/crtscope_probe.py): a
  pristine stock Crt fresh from TPC 7.01 links 48 + 1568 + 1440 bytes with Crt
  qualifying as unit and System as stdlib (holder route, no TPL hit) - so the
  TPL-window route has only ever fired for System code, and no other stock unit
  can land in the kind. The derived-name plumbing is therefore removed: the
  doc-only header names System outright again. This supersedes the `not
  System-only` definition above (the kind definition stands; only the header
  derivation goes).

- Kind renamed stdlib to system 2026-10-10: the crtscope probe proved no other
  stock unit can land in the kind (pristine Crt stays unit), so the euphemism
  goes. The segment kind is now `system`; System notes and markers say "System
  unit". Untouched and still correct: the `stdlib X equivalent` note for
  demoted Crt, TPL/TPU library names, and the whole log history above.

- Chunk 1-arg WriteLn converts with drop+hoist 2026-10-10 (demand 1869 to
  1618): 81 of the 230 pre-entry WriteLn sites sit outside plain spans; each
  now emits natively in its mixed chunk while its literal drops from db (83
  records, zero overlap with plain-hoisted or any other family's literals -
  measured, pinned, plus a no-raw- namers invariant test). Eight chunk
  StackCheck prologues drop with their TPC-regenerated frames the same way
  (PREFIX_11 rode along via its Reads). Each site moves 3 fixups; the bundle
  gate pairs with TPC-check filtering on both sides, signed deltas, and a
  body-anchored boundary.
- Budget verdict, measured twice: body Writes need 8.8KB of pools (202 distinct
  literals, zero text sharing) against 1.9KB headroom, and pre-entry needed
  9.9KB - hoist-only was never an option for either, confirming the old
  analysis. Drop+hoist is net-zero on record bytes (identical bytes relocated);
  paragraphs already shift under remapping, so no net-zero main constraint
  exists - only TPC's own limits. No regressed conversion was found (demand
  fell monotonically 2215 to 1869; body Writes were never converted): the
  remaining work is new families, not repairs. Next: body Writes (same pattern
  plus splitter statement costs and far-goto interplay), then str_eq and
  multi-arg residues.

- Combined CLI table 2026-10-10: `--project-dir` holds all output until the
  link finishes, then prints one table with pascal/asm/%pas plus the ledger
  columns (dynamic widths, same white/yellow coding as the ratio lines).
  `link_ledger` returns rows instead of rendered lines; `--no-ledger` and skip
  paths render the same table with dashed link cells.

- `then begin` fusion 2026-10-10: `begin` emits on the `if` header line
  wherever it fits 127 columns (body, pre-entry and units; top-level
  procedure/main blocks excluded). Whitespace-only by construction; the Error
  124 model keeps metering the dropped line (+3.5 on fused headers) so splits
  are unchanged. A post-elision fuse pass (elided singles never fuse); index
  maps stay valid (goto bookkeeping is local and runs first). Verified by the
  bundle gate (byte- identical EXE) plus relist stability.

- `and`-if fusion 2026-10-10: a braced `if` whose body is exactly one braced
  `if` fuses to `if (A) and (B) then` over the inner body (body, pre-entry and
  units; chains flatten over fixpoint passes). Probes ANDMATRIX prove the
  parenthesized lowering byte-identical to nesting for every polarity,
  relation, string compare and depth (bare `and` is a TPC syntax error, so
  parens are mandatory); or-chain headers stay nested (unprobed combinations,
  exact-match exclusion). The Error 124 model carries the removed lines'
  charges on the fused header (`extra_cost`) so splits never move; fused
  headers veto past 127 columns. Tallies count conditions in non-or `if` lines,
  not header lines. Verified by the bundle gate (byte-identical EXE).

- Unit shortenable jumps 2026-10-10: a shortenable E9 to an already-labeled
  target renders as plain `jmp` instead of `db` - but only past the byte range
  (|disp| > 127). Trial link proved TPC 7.01 emits EB where the input has E9 at
  |disp| <= 127 (129D @573D disp +126, 0F5D @3296 disp +125), shifting every
  later byte; those stay data. Six 129D plus one 0F5D dispatch jumps converted
  (BOA class); epilogue targets still lack labels and stay data.

- Byte compares 2026-10-10: `cmp byte` (`80 3E`) rungs join the statement
  catalog with width 0 (num_cond, repeat_cond_near_end); byte cells render
  equality plain and signed relationals through ShortInt (if_cond_text, unit
  variables gain per-element "byte" entries the main model declines). Probes
  BYTECMP (7.01 emits unsigned jumps for Byte), BYTECAST/RPT (ShortInt
  reproduces signed jumps), NEG10 (raw past 0x7F spells a negative ShortInt:
  `<= -10` lowers direct, `<= 246` widens through cbw). The two five-rung
  0484/04F2 chains convert to repeat-until-AND, clean singles to then-block ifs
  (one and-fuses across kinds); goto-trampoline and length-byte sites stay
  bytes. Verified by the bundle gate (byte-identical EXE).

- Unit goto-ifs 2026-10-10: backward `if C then goto L` (`cmp; skip past
  transfer; jmp L`, probe WG) convert to goto statements on the target's Pascal
  label (new shapes.gotos; repeat exits claim their identical far form first).
  28 convert in 129D plus 3 loop-entries in 0F5D; forward targets have no
  definition point yet and stay bytes. Verified by the bundle gate
  (byte-identical EXE).

- Forward goto-ifs 2026-10-10: the skip+jmp shape with a forward transfer
  converts in both backends through the same goto_cond (direction flag): units
  resolve labels in a post-scan fixup pass (drops targets that never became
  statement starts), main reuses its forward ranges plus the dissolve loop with
  zero splitter changes. The consumed transfer must not fit a short jump in
  either backend (129D @573D disp +126 and 0F5D @3296 disp +125 emit EB where
  the input has E9 - same trap as the shortenable bypass). 21 more in 129D, 8
  in 0F5D, 3 in main. Verified by the bundle gate (byte-identical EXE).

- Direction-free signed evidence 2026-10-10: unit evidence marks Integer for
  signed jumps either way (like the main map), carving F01BE to G01BE Integer
  and unlocking its 88 compare sites plus same-kind arithmetics. Evidence on
  longint halves is dropped (layout wins - word compares of long halves are
  normal); strings/texts still fail loud. Verified by the bundle gate
  (byte-identical EXE).

- 129D asm survey 2026-10-10: 145 asm blocks (600 lines) block-by-block census
  toward 100% Pascal. Converted since: byte stores (17), byte-fed headers
  (22+), then-goto peephole (27+); 88 blocks (460 lines) left, by family:
  range-ladder or-pairs (`cmp W,lo;jle;cmp W,hi;jge`, both jumps short-direct
  to one forward label, ~40 in P44A6) stay bytes - probe ORG70 proves 7.0 and
  7.01 trampoline or-goto [moved to analysis-errors.md]; long-division residue
  (cwd/sbb + helper calls, 2) and mul/div (2) stay (no coherent family);
  length-byte sites at [264h] (4, string length cell) need a Length() probe;
  forward goto-trampolines (3) need forward-label machinery. Convertible next:
  if/else skeletons (`jcc L1;jmp L2`, both labeled, ~10) and lone transfers
  (~5) via general goto statements; `W := ShortInt(B)+W` variant (1);
  then-blocks with db-jump bodies (~10, shortenable check per site);
  P00FA/7160/8BE7/P64C5 chains and neg-imm rows triage per site.

- Skeleton verdict 2026-10-10: if/else skeletons (`cmp;jcc L1;jmp L2`, both
  labeled) stay bytes - every goto reading trampolines under 7.x (probes
  WG/BGOTO/ SGOTO/ORG70), and loop/while readings mismatch (probe WHL uses skip
  form). Lone transfers stay too (unlabeled or epilogue targets). Length-byte
  and forward-label machinery remain open.

- Remainder verdicts 2026-10-10: P00FA 5+1 funnel and 7160 je-chains are
  ladder-class (direct rungs match no 7.x template - or-goto always trampolines
  per ORGB, all directions and widths); mixed signed/unsigned dispatch nests
  (P64C5/P8BE7 `jl/jg/ja` mixes) need else support [moved to
  analysis-errors.md]; lone-reg then-blocks veto on escaping EB transfers
  (coupled pair with the unlabeled-target stay); div/long residue stays (no
  family). Length tests/clears and the byte-add variant converted (probes
  LENNE/LENEQ/SEMP/ADDV); the three unit cond branches now share one
  commit_cond.

- Engine unification 2026-10-10: one byte-cell rule (`_byte_cell_names`) feeds
  both the unit models and the main var_names, so the main block handles the
  shared catalog's byte shapes through the same code paths - byte then-block
  ifs, byte-fed headers, byte stores and self-arithmetic. First flow-through
  converts main's byte ifs and 5 byte stores with zero unit fallout; all main
  consumers were already kind-gated. Goto-if and repeat shapes stay
  backend-specific for now (splitter and label machinery differ).

- Main goto-if negative result 2026-10-10: all 29 main backward skip+jmp shapes
  are claimed far-repeat dice exits (`G01D6 <> N`, verified operand by operand)
  - the repeat scan consumes every one, so main needs no numeric-goto support:
  a full collect/commit/emission path (shared goto_cond, mid-body plabels,
  splitter pins) was built and measured zero sites, then removed rather than
  kept dead. Forward goto-ifs (both backends) still need speculative-label
  machinery.

- Test suite speedup 2026-10-10: `tests/test_static.py` ran 186 tests in ~310s,
  nearly all of it repeated full BOMBKI reconstructions (~30 default-arg
  bundle/text builds across tests, zero cross-test sharing). Session fixtures
  (`bombki_data/bundle/text` in conftest.py, same read-only dict shared - no
  test mutates it; the determinism test keeps local builds by design) cut it to
  ~114s with identical results. Next options if needed: the same treatment for
  OTCHLAN builds and the DOSBox suite's repeated links, or xdist (new dep,
  emulator contention) - neither justified yet.

- 30s test budget 2026-10-10: `tests/test_static.py` took ~114s even after
  session fixtures (CLI end-to-end rebuilds, variant builds and corpus loops
  dominate). `slow`-marked tests now stay out of the default run (select with
  `-m slow`, everything with `-m ""`); plain `pytest` is the fast subset at
  ~27s. Full static plus emulator coverage still runs on demand and in CI.

- Body Write conversion 2026-10-11: the main block's 273 Write/WriteLn
  statements (230 writeln_call, 29 write_mixed_call, 14 write_stmt; 5
  computed-long* sites stay as bytes) lower to native Pascal through
  `_body_write_sites`, the same shape machinery the pre-entry pieces use. A
  converted statement meters B + 1.5 + extra with extra = 0.54 + 7.51*n_str +
  9.0*n_long + 5.0*n_char (Error-124 probes WLCOST..WLCOST4, ten shapes,
  residuals within +/-0.19); the drop+hoist pool records regenerate at the part
  head, so the rebuilt main segment holds at 63600 bytes and every code offset
  holds. Each helper call moves its fixup from the original System segment to
  TPC's (+931 sites; phantom TPDR1C71 demand 1618 -> 687). The single-file path
  (asm chains, no shim) meters one WYJSCIE eqcmp site differently than the
  shim-based bundle (265 vs 264 `G0564 = '` conditions); both compile and the
  bundle gate stays byte-exact.

- Dead asm labels 2026-10-11: conversion work strands `@L` definitions (their
  jump dissolved into data at a part cut, or every user converted away) - 384
  of 607 in BOMBKI.PAS, including two the Write conversion added and whole
  `asm` blocks holding nothing but an orphaned label. `_asm_block` now drops a
  pure `@L` definition no jump in the same block references (every live
  reference was verified to resolve in-block first) and emits no wrapper for
  runs left empty or holding notes only. BOMBKI.PAS 9906 -> 8940 lines at zero
  byte cost (labels are zero-width; the gate stays byte-exact).

- OTCHLAN StackCheck correction 2026-10-11: RETRACTS the "unknown build /
  foreign TPL" verdict. 0530 is the correct stock TP 7.0/7.01 StackCheck
  offset, so there is no discrepancy in the binary. Reproduced from the bytes
  (bases stated; TPL file offsets are from the System code start at file
  0x1770, found by masked init-sequence search in both TPLs; EXE linear
  addresses are load-image based via parse_mz): OTCHLAN is MZ with the 1983,92
  Borland string, entry 0000:C92E runs call 1BAE:0000, one unit init call
  1B4C:000D, then push bp / mov bp,sp / xor ax,ax / call 1BAE:0530. System+0530
  is StackCheck (add ax,200h; jc; sub ax,sp; jnc; neg ax; cmp ax,[00C0]; jc;
  retf; mov ax,202); 04F4 is IOCheck ([00C2]); 052A is the 215 entry. Both TPLs
  hold the identical routine at System+0530, their first 0x1300 System bytes
  are byte-identical, and OTCHLAN System[0000:0547] matches the TPL mod linker
  fixups only (113 diff bytes: DS/data placeholder words 0000/0002 to linked
  values, zeroed e8/e9 displacements, segment words, mov-immediate data
  addresses incl. 02E8/0304). tp55's StackCheck is a different shape (si-based,
  TPL file 0x1334), so the EXE is not 5.5. BOMBKI calls the byte-identical
  routine at System+02CD (only the StackLimit word differs, [003A] vs [00C0]) -
  same library, different linked subset. Root cause of the original error: 02CD
  was measured from smart-linked reduced output (BOMBKI plus minimal probes -
  every TPC-7.01-built EXE in build/tmp reads 02CD, including our own OTCHLAN
  rebuilds) and canonized as the stock offset in detect.py KNOWN_SYSTEM_BUILDS
  without ever consulting the TPL; the old block arithmetic was circular (0263h
  came from 0530h - 02CDh, then "explained" it). Proof it is linkage, not
  build: our stock 7.01 links a heap-using program with StackCheck at 0530
  (probe SCMEM, probes/py/sc_offset_probe*.py) while five small programs stay
  at 02CD. Consequences marked for re-verification: TODO's "TURBO.TPL whose
  System puts StackCheck at 0530" is moot (in-repo TPLs already do);
  detect_build's offset table cannot fingerprint builds and needs a
  byte-compare redesign (OTCHLAN's None/unknown is that table's artifact);
  recorded probe offsets (tests/probes.py 029F/02C7/07C1/07CB) are same-source
  differential fingerprints only, never canonical positions. Unaffected: the
  gate's "TPC's own 02CDh" (our rebuilt link genuinely links it there) and the
  02CD-absence pins (about our output). Separately verified while here: the
  7.0-vs-7.01 shift distinction is real library content (16-bit SHRD/SHLD
  bodies only in tp70's TPL, 66-prefixed only in tp701's; BOMBKI links the 66
  form, matching tp701 mod fixups) - but it lives outside the
  verified-identical prefix, so System bytes shared by both game links cannot
  separate 7.0 from 7.01; BOMBKI's 7.01 stands as single-family evidence. Two
  slips in the request itself, measured not trusted: the 201 entry sits at
  System+0524 (0x502 opens a LongInt compare helper), and the MZ header field
  reads 0x49F0, not 0x4A00. Addendum (TODO audit): two more invalid items in
  the same family - the "TPC.EXE and TURBO.TPL bit-identical (same SHA-256)"
  notes are false as measured (TPC.EXE md5 f85b.. vs dc68.., TPL 48432 vs 48464
  bytes, md5 50a2.. vs eec2..); only the first 0x1300 System bytes are
  identical. TODO and docs/implemented-features.md cleaned accordingly: the
  moot StackCheck-0530 TPL item is dropped, 02CD-canonical language is removed,
  the completed Write family is retired to docs/implemented-features.md, and
  the demand ledger now reads 687 post-landing.

- Cyclic unit merge 2026-10-11: OTCHLAN's project-dir rebuild died in the
  bundle uses sort (0xD57 and 0x13ED call each other directly - 6 sites one
  way, 18 the other) [moved to analysis-errors.md]. Such a strongly connected
  group is one unit the relocation heuristic over-split, so reconstruct_bundle
  collapses each group: one PAS linking every member OBJ (union of external
  uses and publics), cross-member fixups staying ordinary OMF externals.
  Members stay OMF-backed (half Pascal would orphan the other half's bytes);
  groups with a demoted/non-unit member, non-adjacent members, or a shared
  public name keep the old ValueError. DAG inputs collapse to singletons:
  BOMBKI's bundle is byte-identical before/after. The OTCHLAN bundle now emits
  16 files and links under stock TPC 7.01
  (test_otchlan_bundle_links_merged_units); layout drift and the dropped 1B4C
  init call stay item-3 work.

- Unification stage 2 2026-10-11: the unit span scanner (`_span_shapes`) is
  table-driven. Its 26 shape branches are now nested attempt closures under a
  verdict protocol (commit/next/skip/abort) run by a generic loop over an
  explicit ordered table; recognizer exception policies, weak/soft/hard
  fallthrough, the goto forward retry, and the post-scan fixups are transcribed
  verbatim. Pure refactor: BOMBKI's 8-file bundle is byte-identical
  before/after (including the decoded 0F5D/129D units), and the full suite
  passes unchanged.

- Unification stage 4 verdict 2026-10-11: unconditional gotos and lone
  transfers stay bytes in both backends - there is nothing to unify. No emitted
  source holds a bare `goto L` (pinned by
  test_no_bare_gotos_in_reconstruction): BOMBKI main keeps 69 asm jumps to
  Pascal labels (all sharing blocks, plus 4 @L and 89 dissolved) and zero solo
  ones, units keep 7 mixed and zero solo; the only 5 solo-jump blocks sit in
  pre-entry chunks (stage 11). A lone jump converts only inside a converted
  shape (the goto-if/goto-dispatch families, stages 1/3) - no single-transfer
  converter exists in either backend, and Pascal gotos risk the EB shortening
  the mirror rule guards, so even the shared-block jumps stay asm.

- Unification stage 5 2026-10-11: the shared then-goto peephole now runs on
  main output too, with a fused five-line shape (`if C then begin` single-line
  head) alongside the six-line one, both guarded by a uniform `") or ("`
  or-header exclusion. Four `<>` guards in pre-entry chunks collapse to `goto`
  (byte-exact per the bundle gate); units are unchanged (the peephole runs
  pre-fusion there, so no fused heads exist) and no uncollapsed shape of either
  form remains anywhere. Stage 5 done.

- Unification stage 6 verdict 2026-10-11: multi-test repeats have no main-level
  sites - there is nothing to converge. BOMBKI main holds zero near-form repeat
  exits (its 30 backward jumps all target converted far/bool tops, plus one
  while-test); OTCHLAN main holds 9 single-test near-form exits, all testing an
  unnamed byte with no var model, so they stay bytes (byte-kind naming is a
  separate track). Pinned by test_no_multi_test_until_in_main (no `until (A)
  and` in main outputs, no `until` at all in OTCHLAN main); units keep their
  multi-test machinery. Stage 6 done.

- Unification stage 7 verdict 2026-10-11: triage is complete - every remaining
  family has a stay-verdict or an owner. Length landed (d1421cd); the verdict
  docs plus stages 2/4/6 cover the rest, except one bucket: dispatch chains
  (str_eq `<>` tails, numeric and case dispatch nests - 54 tails in main, zero
  `else`/`case` anywhere in output). That bucket needs else-capable lowering
  proven by probe first, so it is scoped as an item-5 pattern family, not
  verdict'd. Stage 7 done; stages 8-11 (family convergence, single driver,
  pre-entry) remain.

- Unification stage 8 2026-10-11: Write recognition converged - the main-body
  narrow-first cascade (writeln_call, write_mixed_call) is redundant with the
  shared compositional write_stmt both units commit through (every narrow hit
  on the corpus is a write_stmt hit with identical length and groups: 230 + 29
  in BOMBKI, none elsewhere), so _body_write_sites runs one shared scan.
  Read/call recognizers were already shared; guards, rendering, and metric stay
  backend-specific by design (splitter labels/taken-ranges vs run pools).
  Pinned by test_narrow_write_shapes_are_write_stmt_subset; BOMBKI bundle
  byte-identical, gate passes.

- Unification stage 9 2026-10-11: main far-calls to unit entries spell Pascal
  (`call Pxxxx` to `Pxxxx;`, 92 sites). Probe FARCALL shows both spellings emit
  the identical far transfer; the generic statement model holds the parts (no
  custom calibration, no Error 124), so the gate passes first try. Guards
  mirror trivial_call (consumed, repeat-bool exits); System, demoted, and
  undeclared targets keep their forms (the 1 remaining asm Crt call stays), and
  single-file/OTCHLAN outputs are untouched (no units / no var model). One
  far-goto crosser dissolves from the moved boundaries (89 -> 90 db-notes,
  nothing un-dissolved). Pinned by
  test_body_unit_calls_become_pascal_statements (92 statements, each
  interface-declared). Stage 9 done; stages 10-11 remain.

- Unification stage 10 2026-10-11: one shared position-major scan driver
  (`_drive_scan`, verdict protocol commit/next/skip/abort) called by both
  backends - units route their 26-row table through it, and main's 9 simple
  scans (random through byte chains, in current scan order) are rows through it
  too. If/goto/or arbitration, repeat spans, writes, emission, and the splitter
  stay explicit passes: they need the global candidate picture no row can see.
  Pure refactor, identical on the corpus (no cross-family byte competition;
  BOMBKI and OTCHLAN bundles byte-identical, full suite green).

- Unification stage 11 verdict 2026-10-11: the pre-entry scan/commit core stays
  backend-specific - the program is complete. Its domain (gap groups with
  literal records and hoisting, no consumed set) shares no executable scan
  structure with the flat-body drivers, and its layout (chunks, pools, db
  listings, RET trimming) was already permanently backend- specific; porting
  its scans to rows would buy nominal uniformity at real hoisting risk with no
  gain measured at that point (only the Write recognizer was shared then; the
  pre-entry narrow-write subset was pinned, not a behavioral change). What does
  converge is already shared (recognizers, peephole, write_stmt subset proven
  on pre-entry gaps: 230 + 16 narrow hits, 0 missed - pinned by
  test_pre_entry_narrow_writes_are_write_stmt_subset). The 2026-10-12
  pseudo-unit experiment later measured what the unit backend's richer scanner
  buys the pre-entry region: a real but marginal increment (2 of 19 BOMBKI
  spans splice byte-safe - see that entry), not the zero this verdict assumed,
  but not enough to revisit it. All 11 stages resolved: capabilities in
  1/3/5/9, refactors in 2/8/10, verdicts in 4/6/7/11.

- OTCHLAN var model 2026-10-11: the main-block converters starved on OTCHLAN
  because _var_layout returned None on the first conflicting reference - and
  OTCHLAN pushes 62 distinct pointer addresses, many one byte apart (short
  strings and byte variables, not isolated 256-byte blocks), while BOMBKI
  pushes 5 isolated ones. The shape recognizers were never the problem (31
  str_eq, 21 numeric-cond, 28 byte-const raw hits in 600 body instructions).
  The layout now withdraws conflicting 256-byte and chained-longint claims
  instead of failing (packed addresses stay modeled through their word/byte
  refs; chained pair-pushes sharing bytes stay words, adjacent pairs stand),
  yielding a 131-item model where none existed. Main output rises 46 -> 322
  Pascal lines with the bundle still linking under stock 7.01. Two latent label
  defects surfaced with the first real promotions and are fixed
  program-agnostically: a plabel inserted strictly between an asm-local use/def
  pair severs it (re-promoted transitively via _severed_asm_pairs; severed near
  calls dissolve to byte-exact db), and _try_pascal_label no longer
  double-defines targets the goto machinery labeled ahead of the split. Side
  effect on BOMBKI: four jumps previously dissolved to db now ride their Pascal
  labels (90 -> 86 db-notes, gate byte-exact). Pinned by
  test_packed_pushes_withdraw_instead_of_failing_model and the 86-count plus
  `jmp LD6C0` / `jmp LF2D9` asserts. OTCHLAN's remaining bulk is genuinely
  uncovered families (dispatch chains, multi-arg/Crt calls, indexed stores -
  items 4/5), not overtuning.

- Cyclic units as separate units 2026-10-12: the bundle collapsed every
  strongly connected group into one OBJ-backed pseudo-unit (with comments
  claiming no pair of units can spell a cycle), which is wrong - Turbo Pascal
  spells mutual references with one direction in an implementation uses clause.
  Six probes in build/tmp/ordprobe + build/tmp/cycprobe (7.0 and 7.01 agree)
  establish the rules: init runs in uses order deps-first and link runs in
  reverse init order (user links before its deps, main uses order irrelevant);
  the 2-cycle links impl-user first either way round (UA/UB and UC/UD pairs);
  an OBJ external never resolves without a uses edge (Error 46), even with a
  visible `external` declaration and even from the implementation section's own
  OBJs - while OBJ externals DO resolve through implementation-uses.
  Consequences: 17C6's 39 direct far calls into D57/13ED force honest uses
  edges, so 17C6 links before D57 under any stock-TPC spelling; "17C6
  undisplaced at 0x17C6" is unattainable (original was not stock-TPC-linkable
  as honest sources) and the bundle documents this instead of faking it (a
  fabricated unused uses edge would order it right but lie about structure).
  Implementation (tpdecomp/project.py): true cycles split into separate units
  with deterministic orientation (lower-para member takes implementation-uses;
  larger SCCs take minimal feedback-arc sets, lexicographic; pure functions
  `_cycle_impl_edges`, `_entry_renames`, fast-tested); backward absorption
  survives only between non-cycle members; colliding P-names rename link-unique
  (P0000 vs P0000_U0004 - OMF publics share one link namespace); System units
  referenced only from linked OBJs survive demand via OMF pins (bare uses
  mentions still do not count, preserving the 687-to-zero ratchet); cyclic
  bundles build with new `tpc /M` `compile_make` (single-pass cannot order a
  cycle), also used by the link ledger. Members stay OBJ-backed where decode
  candidacy does not complete (their spans call signature-less OBJ entries;
  non-span chunks outside the span emitter). Numbers: minimal pair (UA
  impl-uses UB, UB interface-uses UA) builds via /M, bundles, relinks with both
  unit segments byte-identical; test_cyclic_pair_roundtrip pins it. OTCHLAN
  links 9 separate units plus System with the pair in original relative order
  ([CFB, 17C6, D57, 13ED, ...] per MAP); every unit row is byte-exact (merged
  row's 30064 diffs gone; main/1B4C residues pre-existing); image 120672 ->
  120704 (zero-sum split; growth is implicit System duplication plus main
  scaffolding, separate items); files 15 -> 17. BOMBKI bundle byte-identical
  (gate). Full suite 277 passed, 2 skipped (pre-existing); bundles
  deterministic across runs; smoke `de.py --only-main` BOMBKI 3.1s (baseline
  ~3.0s). Pinned by test_cyclic_pair_roundtrip, the split/link-test rewrites
  (MAP order, startup calls), _cycle_impl_edges/_entry_renames/demote-pin unit
  tests. Supersedes the 2026-10-12 merge entry above (absorption was the honest
  maximum before the interface/implementation spelling was probed).

- OTCHLAN unit order + init call 2026-10-12: the bundle linked units as CFB,
  17C6, D57 against the original CFB, D57, 13ED, 17C6, and dropped the `lcall
  1B4C:000D` startup init with no regeneration. Two probe-backed findings drove
  the fix (probes ORD/ORDEXT in build/tmp/ordprobe, 7.0 and 7.01 agree): TPC
  inits in uses order deps-first and links in reverse init order, so a unit
  links strictly before the units it uses; and an OBJ external never resolves
  without a uses edge (Error 46). 17C6's 39 direct far calls into D57/13ED
  [moved to analysis-errors.md]
  - keeping the edge misorders them, dropping it breaks the compile - so
    backward references join the merge criterion alongside cycles (union-find
    over backward edges after SCC; forward edges stay uses edges; OMF externals
    stay raw). The merged TPD0D57 now links three OBJs in original paragraph
    order, the MAP reads Otchlan, CFB, D57, 1B44, 1B4C, 1BAE, 1CDD, System, and
    BOMBKI is byte-identical (no backward edges there). The startup init
    regenerates from a new `begin P000D; end.` section on TPD1B4C (traced via
    unit_init_entries; system-kind and demoted units stay init-less - TPC's own
    System, the linked stock unit); the rebuilt head reads `lcall System:0;
    lcall unit-init:0` like the original. Pinned by the extended merge test,
    the init-section test, and MAP-order plus startup-call asserts in the link
    test. Exact paragraphs still await entry rebasing (item 3).

- OTCHLAN stock units demote 2026-10-12: every OTCHLAN unit emitted [PAS+OBJ]
  although 1B44 is stock Dos and 1B4C runs a Crt init. Per-segment evidence:
  match_stock_code over all segments finds only 1B44 (Dos block 1, 3 hits: 7.0,
  7.01 `Dos` + 5.5 `DOS`, GetDate/GetTime/SetDate/SetTime at block offsets
  0/54/34/91, placed whole at segment offset zero) and System 1BAE (35 hits);
  everything else is custom game code. Two distinct causes, two verdicts: (1)
  1B44 failed demotion only on the single-unit gate - `Dos` vs `DOS` is one
  unit (Pascal is case-insensitive), so the gate folds case and picks the
  newest spelling deterministically (`_stock_unit_name`). Demoting then needed
  three companion fixes, each gate-verified: wrapper uses clauses map demoted
  names (previously only decoded units and main did - latent, BOMBKI never hit
  it), linked-OBJ calls into the demoted segment repoint at the stock entry
  public (D57's GetTime call keeps offset 0x36 - the stock blocks place whole;
  data words and anonymous entries still block demotion via `_demotable_refs`
  fixpoint), and System units referenced only from linked OBJs survive demand
  via OMF pins (bare uses mentions still do not count, preserving the
  687-to-zero ratchet). Dos lands at 0x1B46 with GetTime at +0x36 (MAP
  resolve-pinned), segment size identical (128B). (2) 1B4C stays OBJ-backed,
  correctly: its init matches Crt but its body is a different source
  - 193 non-link bytes differ including word stores plus a div-probe
    video-detect loop where stock stores bytes (no linker produces different
    opcodes), and no 5.5/7.x registry block matches. Demoting it would silently
    change hardware behavior; a future toolchain holding the exact Crt demotes
    automatically. Pinned by the Dos demotion bundle test, `_stock_unit_name`
    and demote-pin unit tests, the rewritten Dos roundtrip test, and MAP
    GetTime-offset asserts. BOMBKI byte-identical (gate).
- Patch-tolerant stock matching 2026-10-12: per-procedure windows
  (`match_stock_windows`: entry-bounded, placement given, masks/relocs
  wildcarded as in whole-block matching) name all 20 Crt bodies in patched 1B4C
  (agreed 7.0/7.01 via `window_entry_names`) while the 6 failing runs become
  the patch spans. Anchored placements only (after matched inits/blocks;
  evidence-restricted units; >=24 passing bytes) - BOMBKI scans empty, behavior
  unchanged there. Reproduction of the task spec: 0 diffs BOMBKI, 35 OTCHLAN in
  runs at block 0x29/0x2C/0x2F/0x32/0x36/0x3A+28 (probe
  probes/py/crt_block_repro.py). Units with spans never demote (no link effect
  yet - demoting would revert the patch silently); main's 70 calls into 1B4C
  spell real names (69 references, zero P-numbers left). Detection surfaces
  patch records on demand: tools/tp701.patches/crt.tpu.patch.1 (minimal INI)
  plus crt.tpu.1 (stock TPU slice with spans substituted, re-parse-validated;
  `recreate_patched_tpu` roundtrips exactly). CLI: -y/--yes accept, -n/--no
  refuse, default asks on a TTY and refuses with a note otherwise (tests/pipes
  never hang). Demotion needs no changes beyond the spans block (1B44 Dos path
  untouched). KNOWN LIMITS: patch provenance unknown (TPL/TPU edit versus
  post-link EXE patch); the calibration rewrite is only partly decoded; BPL 1.6
  Crt was not compared (not in the minimal repo). Pinned by window/patch/ CLI
  tests; slow OTCHLAN link green with renamed calls; full suite 282 passed, 2
  skipped.

- Demote to patched TPUs via renamed wrappers 2026-10-12: recorded patches
  demote to Crt1 (not stock Crt): the whole-matched patched block proves the
  bytes, entries apply where live windows agree or are silent, and the verbatim
  OBJ links under the new unit name while uses name it. Two negative probes
  shaped this (both retained as evidence): project-local CRT.TPU does NOT
  shadow the TPL (TPL wins - a same-named patched TPU would link stock
  silently), and TPC rejects file/unit name mismatch (Error 69), so the
  artifact must declare Crt1 - but binary TPU rename shifts absolute offsets
  (reparse fails: code block sizes disagree with header), ruling out TPU
  surgery without a full rewriter. Hence text rename only (Crt1.PAS/OBJ,
  verbatim bytes, real entry names, init section kept so startup still calls
  P000D); no doc-only stub (nothing leaves), no OMF repointing (symbols and
  offsets stay - TPDR1B4C resolves, entry offsets are layout-identical), no
  decode (would recompile the patch away). Ledger rows grade `[PAS+OBJ == Crt.1
  patch]` via a `{ patch Crt.1 }` tag; program detection is content-based now
  (`program X;`, so Crt1.PAS never poses as main) with `{ original paragraph
  XXXXh }` pairing. Prompt waiting is excluded from elapsed time (start +=
  waited). MAP: Crt1 at 0x1B4E with init working (stub calls relocated P000D);
  literal far-call offsets into init-section units stay entry-rebasing work
  (item 3, pre-existing - the old wrapper shifted identically). Pinned by
  bundle-shape, marker, MAP-order/startup, stems and timing tests; BOMBKI
  byte-identical (gate); full suite 283 passed, 2 skipped.

- Provide Crt1.TPU to the project 2026-10-12: the ledger link harvests
  TPC-minted patched-unit TPUs into the project dir (18 files now, Crt1.TPU
  alongside the PAS+OBJ wrapper, TPU mtime forced newer so later TPC runs
  consume it). Probed: standalone unit compile fails on wrapper dependencies
  (uses TPD1BAE, TPD1CDD - Error 15), so the TPU comes from the full /M build,
  not a separate step; the mint parses as unit Crt1 and links without any Crt1
  source (byte-identical EXE, 139664). Minted TPUs carry one build-stamped byte
  (src-name area +0x325, varies per build) while the linked EXE stays
  deterministic - so TPU bytes are not pinned, EXE bytes are. A project-dir
  rebuild (TPC timestamp choice) links the identical EXE. Ledger unchanged (PAS
  row carries marker and pairing; TPUs get no row; TPU-backed PAS never reaches
  TPC - wins by exclusion, no timestamp race in the workdir). Pinned by
  mint-standalone, rebuild-equivalence and exclusion unit tests; full suite 285
  passed, 2 skipped.

- Underscore side artifacts, TPU-led ledger, silent patch skip 2026-10-12: as
  soon as the minted TPU enters, the wrapper drops to _Crt1.PAS/_Crt1.OBJ
  (retargeted `unit _Crt1;` + `{$L _Crt1.OBJ}`, tags intact) and the ledger row
  moves to Crt1.TPU (`[TPU == Crt.1 patch]`, dashed shares); shadowed wrappers
  are skipped like OBJs. link_ledger now returns the applied files (rows built
  from them), so the ledger uses the TPU by construction; _link_sources drops
  shadowed stems (no timestamp race anywhere - no same-stem PAS competes,
  project dir needs no mtime hack). Standalone wrapper compile fails (uses
  deps, Error 15) which is why the side PAS must never reach TPC. Patch offer
  pre-checks build_patch_record/find_matching_record before prompting:
  identical records skip silently in all modes. Pinned by apply/ledger-TPU unit
  tests, restructured refusal test, and a link_ledger end-to-end (rename, TPU
  row at 1B4E, EXE equals direct build); project-dir rebuild identical
  (139664). Full suite 287 passed, 2 skipped.

- Write widths + computed longs convert 2026-10-12 (TODO 1): demand 687 -> 667
  (-20), BOMBKI.PAS (1871, 6388). Classified every body write_stmt hit by gate:
  273 convertible, 5 computed-long, zero misses elsewhere. One WWIDE probe
  build (probes/py/wwide_probe.py) answered all six codegen questions: `25 - I`
  -> mov/sub/cdq, `I * 2` -> shl/cdq, `I - J` -> mov/sub/cdq, `(I - J) * 10` ->
  mov/sub/mov-dx/mul/cdq (quirk included: TPC keeps cdq after mul), `I:10` ->
  mov-ax-width, ShortInt -> cwde/cdq and Byte -> xor-dx (both differ from
  BOMBKI F4B8's cbw - superseded 2026-10-16: probe CBWCAST shows `Write(F,
  ShortInt(BA[i]))` regenerates it on both toolchains, converted). Grammar
  carries widths on long groups and structured sub/mul/shl subgroups (unprobed
  spellings fall back to long*); rendering gates memorands on Integer kind and
  meters computed as plain longs, bundle gate trial-links. The 7 explicit-width
  sites live in pre-entry chunks (dispatch cascade, not body) - separate
  commit. B180's `sub ax,[62]` is a standalone `I := I - (X-Y)*10` assignment,
  a future family, not a Write arg. Pinned by width/computed grammar tests, 4
  rendered-statement asserts, and updated pins (ratio, WriteLn 468 -> 472
  single-file and dosbox, demand dict); full suite 289 passed, 2 skipped;
  BOMBKI links; smoke 3.1s.

- Chunk multi-group writes convert 2026-10-12 (TODO 1): demand 667 -> 326
  (-341), BOMBKI.PAS (1989, 4907). The 7 explicit-width sites live in pre-entry
  chunks (dispatch cascade), so the body grammar alone could never reach them;
  the fix is chunk commit machinery for the shared write_stmt grammar
  (_write_stmt_sites scanner, 148 multi-only sites with 1-arg shapes excluded
  so the maps stay disjoint, _qualify_chunk_write_stmts with the body gates,
  emitter block ahead of the 1-arg chunk path). 94 chunk statements convert (6
  widths, 3 subs, 85 plain multi incl. eleven identical 5-arg mixed twins of
  0x5CAC); hoisting drops only fully-owned literals via the shared
  _owned_chunk_literals helper (0397h names eleven raw long* sites and stays
  listed; 0x5B34 `%.` co-converts through the chunk map). 129D shifts 12C7 ->
  12CC (+80B pooled literals in main, row byte-identical). The gap long* zoo
  catalogued for next probes: add-mem/imm, sub-imm, shl x2, imul-cx, inc-pair,
  3-operand combos, cbw bytes. Pinned by scanner/qualify/ownership tests,
  extended disjointness + no-raw-namers, demand dict, and the fixup tally (94
  stmts move groups+2 = 341 fixups); full suite 290 passed, 2 skipped; BOMBKI
  links; smoke 3.1s.

- Additive Integer Write args 2026-10-12 (TODO 1): demand 318 (-8), two
  statements. One WWIDE2 probe build (probes/py/wwide2_probe.py) proved `I +
  J`, `I + 12` (imm8), `I - 150` (imm16), `I - 24` (imm8), `I * 4` (shl pair),
  `I + 2` (inc pair), `(I + J) * 4` and plain `I * 10` (mov-ax/mul-mem).
  Per-site encoding validation [moved to analysis-errors.md]: BOMBKI's `add ax,
  000Ch`, `add ax, 0028h` and `sub ax, 0018h` imm16 forms decline, as does the
  `imul cx` site (7.01 gives mov-ax/mul-mem for `I * 10`), all open pending
  lowering designs. New kinds add/add4/shl4/inc2 render with precedence parens
  and meter as plain longs. Pinned by template tests incl. wrong-encoding
  declines, live `G024A - 150` and `G01AC * 4` asserts, and the fixup tally
  (+8); full suite 290 passed, 2 skipped; BOMBKI links; smoke 3.2s.

- Chunk string-compare goto-ifs convert 2026-10-12 (TODO 1): demand 318 -> 270
  (-48), BOMBKI.PAS (2065, 4504). All 79 raw str_eq sites are jcc shapes (272
  already convert via body goto-if/structured machinery); the slice renders `if
  S <>/= 'lit' then goto L` in chunks (no else/body analysis, no literal
  hoisting - body conds double freely): 48 convert (44 G0564 + 4 G0264), 31
  plain-declined stay raw. Two load-bearing findings: chunk procedures are
  regular procedures with `label` sections (not assembler-directive), so bare-L
  gotos match; and every converted target needs its own Pascal label definition
  (mirroring body num_goto_targets, stacked over the @L def which surviving
  jumps still need) plus a same-span gate - without both, OTCHLAN links fail
  Error 3 (its 3 sites now link) and BOMBKI fails at the first goto. Polarity
  from str_eq_cmp inverted (jne skips on mismatch); no new probe (GOTOP + two
  linked instances cover the lowering, gate trial-links). Pinned by family,
  fixup-tally (+48 incl. 4 non-G0564), and updated pins (129D 12C9 -> 12ED as
  chunk groups flip to regular procedures); full suite 291 passed, 2 skipped;
  BOMBKI and OTCHLAN link; smoke 3.2s.

- Structured chunk conds 2026-10-12 (TODO 1): straight-line bodies render `if
  nat then begin ... end;` (non-inverted) instead of goto-form; bodies carrying
  jumps keep gotos (10 structured, 38 goto of 48 chunk conds; demand unchanged
  at 270, fixups unchanged). Quietly load-bearing detail: the emitter recurses
  into emit_one for the body, so nested converts compose; the header carries no
  refs (like plain csite) and dead Pascal defs self-drop. Pinned by rewritten
  family asserts (exact GARNITUR block, 38 cond gotos) and updated occurrence
  pins (polarity flips conserve totals); full suite green; both EXEs link.

- Chunk numeric-compare ifs convert 2026-10-12 (TODO 1): BOMBKI.PAS (2285,
  4241); demand unchanged (cmp/jcc carry no helper calls). The user's
  `cmp/jne/block/:after` rule: 310 num_cond hits (284 mem + 26 reg, no far
  lowerings), 274 qualify (byte cells enable ~35), 191 chunk, ~98 emit (79
  const + 19 var-var; the rest have jump bodies and stay raw - no numeric
  goto-form exists). Straight-line bodies verified at emission
  (jump/reachability walk, else fall through); same-span gate; no literal
  hoisting; header carries no refs (plain-csite parity). OTCHLAN Crt1 moves
  1B4E -> 1B50 (+32B its own new ifs). Pinned by scanner (310/forms), qualify
  (274), family test with the exact user-case block, and occurrence pins; full
  suite green; both EXEs link; smoke 2.7s.

- Structured chunk conds + numeric ifs + listing-width fixes 2026-10-12 (TODO
  1): demand 270 -> 256, BOMBKI.PAS (2269, 4140). Per review, straight-line
  chunk conds render structured non-inverted (`if = then begin ... end;`, 39 of
  48; jump bodies keep gotos) and numeric compares convert the same way (191
  chunk sites, ~98 emit; straight verified at emission, same-gap + same-span
  gates, no hoisting, header carries no refs like plain csite). Two
  listing-conformance fixes (test enforces 120, TPC 127): chunk writes fold via
  _fold_call with single_cap=116 (reindent only ever adds indentation) and
  _and_fusion_at vets at 120; one previously-too-long site newly qualifies
  through folding. Pinned by family tests (exact GARNITUR block, folded
  CWICZYSZ pair, 9 remaining gotos), occurrence tallies (polarity flips
  conserve totals: 288/27 single-file, 295/19 bundle) and the fixup tally
  (chunk-write count 96 -> 97 as one overlong site newly qualifies through
  folding); full suite green; both EXEs link; smoke 2.7s.

- Pseudo-unit pre-entry bridge, verdict PARTIAL 2026-10-12 (experiment): can
  the unit backend decode the main segment's pre-entry region as a pseudo-unit
  instead of the main path's pre-entry scan/commit core? Protocol: fresh
  baselines re-measured (single-file BOMBKI 7542 lines, 2321 pascal / 4457 asm,
  34.2%; OTCHLAN 23305, 469 / 19199, 2.4%; bundle BOMBKI.PAS 2269/4140, 49880
  diffs, shift-tolerant match 0.7297; OTCHLAN.PAS 520/19170, 38249 diffs,
  0.9912); a bridge reusing the unit scanner/renderer as-is
  (scan_pre_entry_spans adapts only the physical layout: near frames, a pseudo
  paragraph, per-span literal runs; no duplicated recognizers), gated behind
  TPDECOMP_PREENTRY_UNIT; trial-link gate via the bundle ledger plus the
  shift-tolerant relocation- masked match. Entry discovery is not the obstacle:
  direct near calls (from pre-entry code and the main body) hit every recovered
  span start in both programs (BOMBKI 19/19 spans, 34 calls, 22 from the body;
  OTCHLAN 39/39, 85 calls, 6 from the body). The mismatch is the domain: linked
  units are far procedures (55 89 E5 ... 5D CB, zero parameters and locals),
  while pre-entry procedures are near (55 89 E5 ... 5D C3, many with `ret N`
  argument pops, frame parameters, or static-link [bp+...] accesses). Scan
  results (pinned by test_pre_entry_unit_scan_pins): BOMBKI 19 hinted, 14
  convert (16EF 1C2A 36F4 39BE 3E8E 43A5 4ADD 4F53 51C3 548A 571E 5923 5C36
  68BC), 5 rejected (3 unit-scan-declined, 1 literal-run-owned-elsewhere, 1
  literal-run-not-tiled); OTCHLAN 39 hinted, 1 converts (3EED), 38 rejected (21
  not-plain-near-frame - the ret-N/param/static-link spans, 13
  unit-scan-declined, 2 literal-run-not-tiled, 2 no-native-shape). Of BOMBKI's
  14, ten are already plain-converted by the main path through the same shared
  recognizers, so the incremental set is four: 1C2A and 43A5 splice (the splice
  keeps the near frame and final pop bp as BASM in a main-side wrapper and
  drops the fully-tiled literal run, which TPC re-pools from the statements);
  16EF declines (the scan attributes records 1406-144E to the span,
  _span_pieces assigns them to the previous piece) and 5C36 declines (a
  detected span 5A1C-66E6 overlaps it) - both by the conservative
  all-or-nothing boundary check. Gate: the bundle links clean. The first splice
  attempt failed Error 82 - the splice dropped the span-start Pascal-label
  definition that _convert_cross_chunk maps cross-piece near calls by,
  regressing `call TPD_CODE_PREFIX_02 + 16Ch` to an undefined `call @L1C2A`;
  keeping span-less label lines in the spliced head fixes it. BOMBKI.PAS
  2269/4140 -> 2323/3907 (35.4% -> 37.3% pascal), diffs 49880 -> 49497,
  shift-tolerant match 0.7297 -> 0.7295 (held), per-span byte coverage 92%
  (1C2A) and 96% (43A5) against a 73% plain-span reference. Far calls into
  bundled units inside converted spans lower to `Pxxxx;` statements (valid
  through the uses clause, the same far-call bytes); near calls between spans
  stay BASM `call TPD_CODE_PREFIX_NN + offh` through the main path's own
  cross-chunk machinery (a bare `call imm16` is TPC Error 155, probed -
  CALLABS). OTCHLAN's single converter is a plain span, so nothing splices
  there (ledger byte-identical to baseline). Verdict PARTIAL: the unit
  backend's richer shape catalog (word/byte/long arithmetic, repeats,
  goto-form) does decode pre-entry bodies the main path leaves as BASM, and the
  splice links byte-safe - but the increment is marginal (2 of 19 spans on one
  program, zero on the other, ten of fourteen redundant with the plain
  machinery), and OTCHLAN's domain is structurally out of the zero-parameter
  unit decoder's reach. Follow-ups with demand evidence: unit-decoder support
  for near parameters (`ret N` pops), frame parameters and static links (21 +
  22 of 39 OTCHLAN spans), run ownership aligned with _span_pieces (BOMBKI
  16EF), overlapping-span tolerance in the boundary check (BOMBKI 5C36), and
  _Line-level emission from the unit renderer (the text-level splice needs the
  label-line fix to preserve the main path's identity passes). The bridge stays
  behind the flag, off by default; the pre-entry core stays main-path-owned.

- Pseudo-unit pre-entry bridge, TODO 6 follow-up 2026-10-13: the splice
  boundary check, not the domain, was what kept 16EF and 5C36 out. The check
  demanded the piece's first spanned line sit exactly at the span's literal-run
  start, but the main path may already have folded leading run records into its
  own statements (BOMBKI 16EF's WriteLn consumes records 1406-144F; 5C36's
  piece starts at 5B37 against run start 5A8D). Relaxing the check to reject
  only a piece that starts before its run (the unit renderer re-pools the whole
  run either way, and a converted span owns no body-referenced record, so the
  leading records are the main path's own statements, which the splice
  replaces) lets both spans through. The "5A1C-66E6 overlap" reported for 5C36
  was a debug-script artifact: the experiment's probe built its span list from
  _procedure_spans(data) (file offsets) while the shipped splice receives
  split.pre_entry (pre-entry offsets) as its data argument, so it never had the
  coordinate mismatch
  - 5C36 was always declined by the boundary check, same as 16EF. Result:
    BOMBKI splices 4 of 19 spans (16EF 1C2A 43A5 5C36); the trial-link gate
    links clean, diffs 34342 -> 34066, shift-tolerant match 0.7297 -> 0.7311,
    matching blocks 493 -> 494, matching bytes 45683 -> 45760. The committed
    2-span splice (1C2A 43A5) was itself slightly net-negative on the match
    ratio (0.7295 < 0.7297); adding 16EF and 5C36 flips the flag-on path to a
    strict win on every measure. OTCHLAN is unchanged (its sole converted span
    3EED is plain, so the wrapper's tail check still declines it: 0 splices,
    ledger byte-identical). Default output is byte- identical (the flag stays
    off). Two findings bound the remaining demand. First, the 21 OTCHLAN
    not-plain-near-frame spans are callee-cleaned procedures: `ret N` pops the
    parameters, verified 54 calls to ret-N spans with zero caller `add sp`
    cleanup. [moved to analysis-errors.md] Those spans convert through
    parameterized procedures (verdict withdrawn below), so the earlier "21 + 22
    of 39" demand evidence overcounted. Second, the 13 OTCHLAN unit-scan-
    declined spans have standard frames (plain ret, caller-cleaned, convertible
    in principle) but their bodies read and write locals through [bp-N] (lea
    di, [bp-0x224] for local string buffers, mov word ptr [bp-0x5a], ax for
    scalars). Converting them needs a frame-relative variable model with type
    inference (Word/Integer/Byte/string buffer), bp-relative shape patterns
    (the shared shapes match only the ds-relative [imm16] encodings), a
    param/local declaration in the spliced procedure header (the splice
    replaces only the body today), and a caller-side multi-argument near-call
    row (push args; call; add sp, N -> proc(args);) that neither backend has.
    That is a major cross-backend feature - extending the decoder to
    parameterized procedures with locals - whose payoff is OTCHLAN 1 -> ~14
    spans while BOMBKI (all zero-parameter spans) gains nothing from it.
    _Line-level emission from the unit renderer stays the prerequisite that
    would let the splice preserve the main path's identity passes without the
    span-less label-line workaround, and is cleaner to build together with the
    frame-relative extension it enables. The bridge stays behind the flag, off
    by default.

- _Line-level emission for the pre-entry splice, 2026-10-13 (TODO 6): the unit
  renderer now emits identity-bearing _Line objects (Approach A: every line
  rides stmt so the renderer's own asm/end delimiters emit verbatim;
  statement/instruction lines carry nbytes/span/insn/refs so _line_cost meters
  them at the real instruction/db rates instead of the bare-statement floor).
  The splice appends the lines directly, dropping the text-match label
  workaround. First gate run failed with BOMBKI.PAS Error 5 (nested asm): the
  newly visible insn refs let _first_crossed flag span-internal jump-to-plabel
  edges across the stmt marks, and _try_pascal_label dissolved them to db data
  (no @L token - the renderer spells the Pascal name directly); the non-stmt db
  lines then wrapped in fresh asm/end blocks. Fix: _try_pascal_label resolves a
  jump already spelled against its Pascal label when the items hold its plabel
  definition (marks it converted, no rewrite). Side effect, by design: the
  exposed StackCheck pair now trips the mixed-piece check/frame drop (TPC
  regenerates both under {$S+}, probes PFRAME/STACKCHECK) where the old bare
  wrapping hid it. Gate links clean and wins on every measure (diffs 34066 ->
  33980, match 0.7311 -> 0.7317, matching bytes 45760 -> 45818). Full suite 295
  passed, 2 skipped. Smoke de.py --only-main 2.6s.

- Explicit-frame [bp-N] splice and 095B conversion, 2026-10-13 (TODO 6): all 13
  OTCHLAN declined spans are zero-parameter (params=[], retN=0), so only locals
  - never a call row - block them. 095B (2-byte frame, one byte local, bp
  touches all BASM-poolable) converts with NO local declarations: an
  explicit-frame splice keeps the prologue middle (mov ax, check, sub) and
  epilogue (mov sp, bp) explicit under $S-, dropping only the raw frame and
  final pop (TPC regenerates exactly `55 89 E5` and `5D C3`, probes P1/P2/P3 in
  probes/py/epilogue_probe.py) - so no check-offset agreement is needed and the
  0530 check stays byte-exact. Three var-model gaps closed it: StrEqual-compare
  shortstrings (0x216/0x1B0, bounded by the next reference), Write-arm file
  evidence (0x5A02 Text), and the layout going exact - TPC's ds base follows
  Read/Write statements only (probes base{,2,3}: Assign/Reset/Rewrite/
  Close/Append/Erase/Rename stay at 0x50), so the pad regex narrowed to
  transfers and OTCHLAN's pad stands; TPC packs 1-byte decls, takes multi-byte
  arrays exact, and aligns words/strings/arrays to even (probes
  mapalloc/oddarray/ triple/chain/bytepack/...), so byte runs merge
  unreferenced-adjacent filler and odd multi-arrays rebase. 095B verifies
  byte-exact except its 5 StrEqual calls (0B5B vs stock 058A - OTCHLAN's System
  build matches neither bundled TPC, pending the game's toolchain build; the
  baseline already carries 90 of). OTCHLAN gate links clean: diffs 2374 ->
  1900, match 0.9778 -> 0.9822. BOMBKI gate unchanged (33980/0.7317). Full
  suite 295 passed, 2 skipped. Smoke de.py --only-main 3.2s. Open: 6B23/9029
  (StrEqual targets overlapped by live byte vars - needs an overlap design).

- Retraction: the ret-N "dead end" verdict of 2026-10-13 was false, and it is
  withdrawn in full. The claim said the 21 OTCHLAN not-plain-near-frame spans
  are unconvertible because TPC's Pascal convention is caller-cleaned (push
  args; call; add sp, N) while the spans are callee-cleaned (ret N). The first
  half was correct observation - 54 calls to ret-N spans with zero caller
  cleanup - and the conclusion contradicted it: callee cleanup IS the Turbo
  Pascal convention. The falsification that should have preceded the verdict
  took one small program (probes/py/retconv_probe.py): TPC 7.01 compiles
  `procedure P(a, b: integer; var c: longint; s: string)` to a body ending `mov
  sp,bp / pop bp / ret 0Ch`, call sites push the four arguments and carry
  nothing after the call, and `function F(x: longint)` ends `ret 4` with the
  result in DX:AX. No cdecl-style `add sp, N` exists in TPC output; frame_of()
  already knew the real ABI (params pushed in declaration order, last closest
  to bp at +4, value slots 2 bytes, far pointers 4, locals downward, N from
  `ret N`) - the verdict was reached by reasoning about the convention from
  memory instead of compiling the test, and it contradicted evidence already in
  the repo. The 21 spans are parameterized procedures: a decoder gap (no
  parameter recovery, no call-with-arguments recognizer, no param/local header
  in the splice), tracked in TODO item 6. The old "caller-cleaned" wording is
  corrected wherever it stood (TODO, implemented-features); the 54 calls remain
  valid entry evidence.

- Parameter recovery lands: recover_params() in tpdecomp/reconstruct.py
  recovers every corpus shape and all 21 OTCHLAN ret-N spans (driver
  probes/py/recover_run.py). Corpus PARAM_SRC (28 TPC 7.01 prologues) pins
  prologue/epilogue/call bytes plus the recovery itself
  (test_param_recovery_matches_declared_ signatures): value Byte/Word, LongInt
  via paired-half consecutive stores, Real via half-triple stores, Boolean via
  cmp-0/test plus jump, Char via printable-ASCII cmp plus jump, var
  Word/LongInt via les plus es: stores (dword pair for LongInt), var string via
  pushed-helper fingerprint (store-throughs excluded), string capacity via
  length clamp, nested static link via ss: dereference, hidden string result
  via copy-out past the popped range (rep or str helper). Conservative renames
  stay byte-identical (Integer-without-signed-context as Word, untyped var as
  var Word, const as value). Static declines pinned in test_static (gap, opaque
  far slot, push mismatch). Per-span 21 results (all pushes agree with ret N):
  0005/00B1/013A/0399/3255/4919/8BBA/8DE0/ 9B08/A803 single string; 13E0/1AD5
  string plus var Word; 899E string plus var string; 2440 Integer; 30E2
  Boolean; 35D2/486F var Word; 4CBD Byte; 130D 6-param (3 strings plus 3 var
  Words); 40B0 Integer/Integer/var-string (Insert destination); 9537
  string/Boolean/Boolean. Next: the call-with-arguments recognizer family (push
  sequences then call) shared via disasm.py, then wiring through both decoders
  - no converted lines yet, so the OTCHLAN gate stands at 1900/0.9822.

- Call-with-arguments recognizer lands (WORK 3): call_with_args() in
  tpdecomp/disasm.py matches simple push sequences then a bare near call (word:
  mov setup plus push or self-contained push mem; far: mov/lea setup plus push
  seg plus push off), with the pushed total checked against the target's `ret
  N`. Bare computed pushes decline. Against OTCHLAN's 54 calls to the 21 ret-N
  spans it hits 48; the 6 misses are 130D's leading bare push (4 sites) and
  40B0's mul-chain-computed ints (2 sites). Static tests pin match plus the
  three decline modes. Still unwired: no decoder emits P(args) yet, so
  converted lines stand at zero and the gate at 1900/0.9822.

- Param wiring, scan half: the 21 ret-N spans now admit through
  scan_pre_entry_spans via the shared recover_pre_entry_params (reconstruct.py:
  span start -> slots plus ret bytes, pushes collected from the main body and
  every sibling span body with the shared _call_push_total counter). Buckets
  move 21/12/2/2 to 27/7/3 (unit-scan-declined/literal-run-not-tiled/
  no-native-shape; converted stands [095B, 3EED]): 15 of the 21 reach shapes
  and decline there, 5 fail run tiling (00B1 013A 0399 13E0 899E), 130D shapes
  empty. Per-span recovery stands as reported (12 single-string; 13E0/1AD5
  string plus var Word; 899E string plus var string; 2440 Integer; 30E2
  Boolean; 35D2/486F var Word; 4CBD Byte; 130D 6-param; 40B0
  int/int/var-string; 9537 string/bool/bool). Shared spellings
  param_slot_name/param_decl_text (A0-first, links and hidden results never
  declare) plus the counter are pinned in test_static; the splice still
  declines has_params, so both trial-link gates stand unchanged. Remaining
  wiring: param-aware shape rows, per-span variable triage for the aborting
  bodies, splice headers with ret-N piece cuts (C2 trim), and main-decoder call
  sites - then the converted-lines report.

- Param shape rows land in the unit decoder (wiring half): attempt_param_cond
  commits `cmp [bp+OFF], IMM ; je/jne` on a recovered slot (Boolean cmp-0
  renders `if A0`/`if not`, Char renders quoted, Byte/Word/ Integer render
  `=`/`<>`; only equality jumps; the shared weak-condition path owns
  join/body/label rules and the cap), and attempt_param_call renders
  `Pxxxx(args)` through the shared call_with_args family (word immediates,
  named globals, pushed memory words, global string/text pointers, owned string
  literals; caller locals, computed values and reals fall through to BASM; the
  undefined-target guard aborts like near_call). Both rows stay dormant without
  slots, and production pins do not move (the 21 still decline on their bodies'
  own aborts: unmodeled variables in the helper/write shapes, the per-span
  triage that comes next). Proven at the shape layer by
  test_param_cond_spells_boolean_param and
  test_param_call_renders_pushed_literal; fast suite 209 green with both
  trial-link gates standing by construction (no emission change).

- Param body triage (temporary env-gated abort/decline tracer, reverted after
  use): of the 15 unit-scan- declined param spans, 11 commit zero shapes -
  their helper-call sequences match no existing row (the write/file/str shapes
  want modeled Text/string/long variables and exact helper spellings; e.g.
  2440/30E2/ 40B0/4919 name nothing at all) - while 30E2 aborts in word_const
  on `mov word ptr [0x5884], 1` (0x5884 is a recorded longint with 0x5886,
  whose covered-but-unnamed half no word shape honors), 4CBD aborts in
  str_assign, and A803 aborts in str_eq on 0xDC (the known live-byte-var
  overlap [moved to analysis-errors.md], with 6B23/9029). Absolute-reference
  coverage is otherwise complete (only the covered half 0x5886 lacks a name).
  So the remaining body work is row coverage for the spans' helper-call idioms
  (Crt/file/str-insert spellings around Text 0x5A02 and friends) plus long-half
  stores (0x5884-style halves no word shape honors) - per-span shape work, not
  parameter work. Splice headers, ret-N piece cuts, and main-decoder call sites
  follow once bodies convert.

- Definition-half plumbing lands (no conversion yet): _span_pieces cuts
  recovered `ret N` ends behind the flag (OTCHLAN 19 to 40 pieces, unreferenced
  epilogues only; flag-off identical), _trim_piece drops the three `ret N`
  bytes like a plain RET, _splice_pre_entry_unit_ spans allows parameterized
  candidates with declarable slots (check-pair or sized-frame guard so the raw
  frame never doubles; whole-or-nothing metric like explicit frames) and
  returns `(applied, headers)` keyed by span start, and the TPD wrappers carry
  the `(params)` text (single-span lookup, so merged pieces never claim a
  header). Threaded through _asm_groups (3-tuple; three early returns fixed
  after the fast suite caught them) to reconstruct(). Proven at each layer by
  test_span_pieces_cut_recovered_ret_n, test_trim_piece_drops_ret_n, and
  test_splice_records_param_headers; fast suite 212 green, gates unchanged
  (applied still empty, headers empty, flag-off bytes untouched).

- Flag-on gate with cuts: links clean, 2228/0.9792 (was 1900/0.9822). The delta
  is the 21 extra TPD wrappers themselves (19 to 40 procedures in OTCHLAN.PAS,
  +692 PAS bytes): each cut piece needs its `call` plus the appended-RET
  bookkeeping while its span still emits BASM. Trimmed `ret N` ends (-2 bytes
  each) partly offset it. Conversions pay this back as they land (native
  frames/checks/epilogues replace raw bytes): this is infrastructure cost, not
  converted lines - applied still stands at [095B, 3EED].

- First parameterized conversion lands end to end (2440, Integer): OTCHLAN-RTL
  WriteLn/io_check masked fingerprints convert its Write triples (plus 150 main
  Writes and scan span 396E); it splices with `procedure TPD_CODE_PREFIX_0B(A0:
  Integer);`, its 8 callers fold to `call TPD_0B + 89h` from the original run
  base, and the trial gate links it byte-exact mod accepted helper rel-diffs
  (no region ops across its run, frame, or body). Found and fixed along the
  way, each gate-caught: bridge trivial calls convert on shape alone against
  declarations that disagree (13ED's P3CFB takes none - bridge now requires
  signature backing like the main block, the rest stays BASM); P-names aimed at
  located pre-entry spans dangle (bridge never declares them) while unit-aimed
  ones resolve, so the splice declines only the former (396E correctly declines
  on P30E2); parameterized begin-calls cannot compile (Error 88), so emission
  skips them (BASM cross-piece refs keep the procedure); cross-chunk Kh must
  measure from the original run base, not surviving line spans. Boolean call
  arguments spell True/False. Gates after: flag-off 12806/0.8803, flag-on
  8862/0.9172 - newly converted statements' literals repool at our part heads
  instead of the original runs (verbatim program-order moves, net +32B; the
  per-part pooling converges as bridge pieces become procedures). The newly
  visible transfers also drop OTCHLAN's P0050 pad, natively per the base
  probes.

- Next-family survey: 10A3/108F/109F are tiny wrapper entries (`call; retf`
  over shared cores, x84/x36/x35) and 0AE9 a frameless stack-arg string worker
  (x26) - murkier than the framed WriteLn/io_check pair, each needing its own
  homology, probe, and gate before rows can use it. Untouched this round by
  design.

- str_copy_fn fingerprinted: 0AA8 reads dest/src/index/ count with index-count
  clamps matching Copy semantics, writes the result through a hidden pointer
  pushed first (stock SYSS2 probe: `S := Copy(T, 2, 3)` pushes result, src,
  index, count), byte-identical stock 7.01 (0x4D7) vs OTCHLAN (0xAA8) over the
  full body, BOMBKI carries it at 0x924. `retf 8` pops the user args; the frame
  teardown reclaims the result, extending the FS2 rule to frameless cores.
  Recovery byte-identical everywhere, fast suite 216 green, flag-off gate
  unchanged. Process note: the first cut fingerprinted 17 bytes against the
  16-byte window and silently never matched - recognition tests are
  load-bearing for every catalog entry, no exceptions.

- Unit-side recovery surveyed and shared-pathed: 0D57 has 43/49 parameterized
  spans, 13ED 11/15, 17C6 10/11 (plus 0CFB's 1) - nearly every unit procedure
  takes parameters, dominantly single far pointers at +6. frame_of now reads
  `retf N` (near behavior unchanged by construction), and recover_params
  recovers far frames through the same tiling/classifier/push-validation path
  (corpus FFar/FFarF already pinned it; static pins added for 0D57:1B83
  single-string and 13ED:3CFB byte, the exact callees 30E2 and 2440 need).
  Remaining declines are explicit: (1) chain-leftover argument halves, where a
  `push cs` or a bare call completes a str_copy/append dest remnant beneath -
  invisible to push counting, needs chain-depth dataflow (1A17, 47F5's lone
  site, 0573, and friends); (2) 4-byte unaccessed holes (unused far pointers
  stay declined); (3) a few genuine push disagreements. Single unaccessed
  2-byte holes default to Word. No emission changes: units still decline params
  at the frame check, so gates and pins hold while headers plus far-call
  rendering come next.

- FARFR probes close far-epilogue mechanics: TPC 7.01 regenerates the bare
  frame, the check (default $S+), and callee-cleaned `retf N` from declared
  params for interface (implicit-far) procedures with 0/1/2 params and locals
  (`5D CB`, `5D CA 02 00`, `mov sp,bp / pop bp / CA 06 00` for
  word+string+local), and explicit-`far` private procedures with params
  identically (`5D CA 02 00`, probe FARFR2). No new probe gaps: unit emission
  can reuse the near-side model (drop frame/check/epilogue, TPC appends)
  unchanged. Unit demand stands surveyed (0D57 43/49 parameterized spans and
  friends, dominantly single far pointers at +6). Staged next: gradual units
  (per-span assembler fallback instead of whole-unit OMF, so 0D57:1B83 can
  declare its string param without converting all 49 spans), then headers,
  far-call rows, and 30E2's literal via the reconstructed interface.
- Side-quest shape 1 (0D57:1F34 far/word-imm/byte-imm/far sites):
  call_with_args now ends on manual-far (`push cs` plus near call, the
  intra-unit form e.g. 083E:08EE) and same-paragraph `lcall` (the main-code
  form e.g. 5B3E) through the unchanged argument rows - a byte immediate (`mov
  al, 2 ; push ax`) parses as a word arg, matching its 2-byte stack slot, and a
  `push cs` immediately before the call is return-address synthesis (the shared
  rule with _call_push_total: a far-arg segment push is always followed by its
  offset push, never by the call). 1F34 recovers as value string, Word, Byte,
  `var` string under unanimous 12-byte pushes; the +10 slot's case chain
  (compares against 1, 2, 3, 4) forced the Boolean gate strict (every compared
  immediate must be 0/1 - one `cmp ..., 1` among wider values no longer claims
  Boolean). The lone 8-byte site (55CA:57D8, chain residue after a 6912
  string-function call) declines the span by push validation, as designed. Both
  far args are caller `[bp-]` locals, so emission stays BASM pending the
  caller-locals model; gates unchanged on all flags.
- Side-quest shape 2 (`mov al, 6 ; push ax ; lcall Crt:TextColor`): a frameless
  RTL leaf (1B4C:0263 reads its byte at `ss:[bx + 4]`, pops `retf 2` - no BP
  frame, so recovery never sees it; its code lives in stock-matched blocks, not
  unit spans). Three gaps stacked: (1) the trivial-call shape already existed
  (probe crtcall) but OTCHLAN's Crt is patched (Crt1), and seg_sigs plus unit
  headers resolved signatures under the bundle name (no library record) - now
  under the TPU-declared base name, so Crt1 declares `TextColor(A: Byte)` /
  `Delay(A: Word)` and the main block converts signature-backed sites
  (`TextColor(15);`, `Delay(40);`); (2) the pre-entry piece path had no trivial
  row at all - new `_trivial_pre_sites` plus an emit_one branch through the
  shared qualifier (64 sites: 44 TextColor, 12 Delay, 4/2/2 bare
  ClrScr/KeyPressed/ReadKey; zero mid-shape targets; shared `trivial_arg_text`
  with the main renderer); (3) the 44 TextColor sites live in 4CBD, a `ret 32`
  span with a 0x930-byte sized frame - not plain, so no statement row runs
  there; they convert as 4CBD's own blockers (params, sized frame, locals
  model) clear. Gates identical on all flags (OTCHLAN off 12080, on 8702;
  BOMBKI on 33984, off 34342).

- Gradual units (trunk resumed): per-span Pascal-or-BASM fallback instead of
  whole-unit OMF is implemented (shell splitter, caller-shape scan, hole
  sizing, headers, soft-abort pooling) with zero output change - no unit
  decodes yet, and the pilot search bottomed out honestly. Findings, all probe-
  or reference-backed: (1) TPC encodes same-segment calls near by site, never
  by callee: 129D's manual-far sites render `push cs` plus Pascal `P44A6;`
  byte-exact today, so no `db` workaround exists nor is needed (`_asm_block`
  already DBs outside-span targets; same-segment `lcall` stays fatal,
  unprobed). The side-quest-1 far-encode fear was wrong; its recognition (push
  counting, hole shapes) stands. (2) ASMFB negative: `assembler` wraps
  frame+check+ epilogue around manual code (never verbatim), so the fallback is
  plain Pascal procedures with asm bodies - no `assembler` directive anywhere.
  (3) FRM frame formula: open-string value temp 256, `string[20]` temp 22
  (maxlen+1, even-aligned), var/word 0, value arrays exact, odd rounds up,
  additive; headers declare a byte-array of `sub sp` minus temps. Inline
  `string[N]`/`array` params are illegal Pascal (Error 89/54) - capped headers
  need named types (follow-up; capped temps decline today). (4) Holes size from
  caller push shapes (unanimous far triple over the hole = Pointer, never
  string): 17C6:2C8E recovers as string/string/Pointer/var-Word (temps 512,
  array 516). Chain-residue sites abstain; totals still guard. (5) No pilot
  decodes: 0CFB is chain-entered (01FC pops `retf 0x40` from one 8-byte caller
  - nested/static-link plus chain dataflow); 0D57 fails run tiling (undetected
  `05 'pomoc'`-class gaps) with 11 chain declines; 13ED fails tiling (667B gap)
  with 16CF chain-blocked; 17C6 fails tiling on two 4B gaps that ARE string
  records by reference proof (`01 '+' 01 '-'` @0000 via str_eq sites in 0004,
  `03 'tst'` @02C2 used by 02C6) - reference-backed short detection is TODO
  item 2 work. 17C6's runs otherwise need literal rows per span (02C6's `tst`
  use is computed table indexing through helper 0xa84 - a new row family, not a
  small shape). Next: reference-backed short records, literal rows per run,
  chain dataflow - then the loop rework decodes. Gates identical on all flags;
  BOMBKI ratios pinned.

- Reference-backed short records (units): `_code_string_uses` plus anchored
  phase-two admission in `_pascal_string_runs`. Table rules miss sub-threshold
  literals (`01 '+' 01 '-'`, `03 'tst'`); a `push cs` far-pointer triple proves
  a code address holds a literal, so chains/singles starting there join when
  printable - decimal immediates included (`mov di, 0` addresses record zero;
  bare `referenced` never sees them). `push ds/ss/es` (data variables) and
  bracketed `lea` (caller locals) never anchor; anchored candidates lose
  overlaps to phase-one chains; downstream tiling and hoisting gates keep the
  final word. Blast radius measured, not argued: BOMBKI record sets identical
  (12/214, 30/432, 1/15, 19/28), OTCHLAN gains only anchored shorts (0D57 +20
  menu/config fragments incl. `;`-separated letters, 13ED +7, 17C6 +3
  `+`/`-`/`tst` - every short in all three units triple-verified). 17C6's two
  4B gaps tile exactly now; pre-entry passes nothing (2-arg call unchanged) so
  its ratios cannot move - all four gates identical. Pre-entry gaps (TODO item
  2's 00B1 class) keep their own turn: same mechanism, needs its own reference
  proof.

- Chain dataflow (backward exact-peel with skip-known-pops):
  `_chain_push_total` counts a call's own `ret` bytes backward, skipping each
  known call's consumed args (nested calls recursively) instead of stopping at
  the flow break - split chains (`push A1`, balanced call, `push A2`) and
  persisting residue (str_append dest, hidden string results,
  manual-far-adjacent leftovers) resolve exactly where push-counting
  undercounts. Unknown calls, jumps, returns, and loops still stop it; short
  returns short; only exact totals validate. Pops come from unit tails,
  pre-entry tails, and fingerprinted System cores; chained-position variants
  only ever decline here, never corrupt (shells derive from tails). Pre-entry
  and main paths keep the frozen heuristic. Result: all 142 artifact sites
  count exactly (was 11 push-declines), and 0D57 recovers 43/43 parameterized
  spans (0573/1A17/1F34/47F5 unanimous, incl. 47F5's Boolean and 55CA riding
  the char core's dest). `str_of_char` fingerprinted for it (S := c core, probe
  CHSTR stock-identical, OTCHLAN 0xB86 / BOMBKI 0xA02, zero-spurious both
  binaries, pops 2 with dest persisting like str_copy). Remaining declines are
  honest: 55CA needed the fingerprint (done); 16CF has exact counts (102) but
  two holes without parseable shapes; 01FC counts exact (64) but reads outer
  frames (nested, plus holes). Gates identical on all flags.

- Unit decode blockers, precisely (live-fire spy on the bundle build): 17C6
  tiles and runs the new loop, dying at its first span. 0004's `+`/`-` compares
  read its OWN local (`lea di, [bp-0x502]`), so no row can name them without
  the variable model; 02C6's `tst` feeds computed table indexing (`base +
  idx*31`) into the Insert core (needs the array model plus an Insert row);
  16CF keeps two holes without parseable shapes; 01FC reads outer frames
  (nested procedures). Also seen: 0004 calls 0D57:1F34 across units - a future
  unit-call renderer will need 1F34's recovered header plus named args. Staged
  next, in dependency order: (1) variable model (named locals/caller values
  with type inference - also unblocks 1B83-class bodies and pre-entry
  file-helper spans), (2) array-indexing rows plus Insert, (3) nested
  procedures, (4) main-decoder call rendering, (5) the converted-lines report.
  16CF's holes stay honestly declined (residue-inseparable, no shapes); 01FC
  likewise (nesting, not chains - exact counts already prove it).

- Variable model v1 (strings + pads): `_partition_frame_locals` names exact
  open-string buffers (`L<depth>`) and pads the rest, driven entirely by
  evidence (length store plus far `lea` at one depth, clean 256B region, even
  hi, inside declared area past the temps). Layout probes pin the packing:
  declaration order is depth-ascending, multi-byte items end even, totals even,
  string temps sit closest to bp undeclared (LOC/FRM/TMP/ALN/ALN2 - the last
  two kill byte-array-start and string-after-odd theories; ALN2's `var B: Byte;
  S: string` pads before S, proving hi-even). `str_eq_cmp` gains a lea-form
  (`local=True`, depth returned, params decline) with a unit-only row through
  the locals map (dormant without it). 0004 converts in memory (two `if L1282
  <>` conds, run hoisted in order); 17C6 still OMFs on 02C6 (array model next).
  Scalars stay pad (packing probed but unrequested); capped strings stay pad
  (named-type spelling gap). Gates identical.
- TODO item 2 analyzed, deferred with cause: the five pre-entry gaps ARE
  anchored shorts (`05 'zrob.'`+`;`, `04 'sprz.'`, the `;`/`u;`/`uu;` family at
  13E0, `01 ' '` at 899E - triple uses confirmed for 0132/0138/ 0394). Wiring
  anchored admission into pre-entry would REGRESS its plain spans:
  `_plain_spans` hoists only the writeln/assign/mixed/cond families, and a
  newly-detected compare-literal no row there names flips its span to
  assembler. Pre-entry needs str_eq-family hoisting first (same stage as unit
  literal rows, bigger); units already have it, so no asymmetry remains
  unexplained.

- Per-span blocker table for the 21 (scan stage; applied stands [095B, 2440,
  3EED], 396E declines on dangling P30E2): converts 2440 (Integer, byte-exact
  mod helper rel-diffs). Guard-declines for missing rows: 0005, 1AD5, 3255,
  35D2, 40B0, 486F, 4919, 8BBA, 8DE0, 9537, 9B08 commit zero shapes (Crt/file
  helper idioms - the entries program, since far calls already pool to BASM
  harmlessly). 4CBD aborts in a write row. 30E2 needs an Insert row plus
  0D57:1B83 unit-side params (its far-ptr arg has no row, and the unit declares
  zero params). 130D shapes empty (6-param string/var mix, no rows).
  00B1/013A/0399/13E0/899E fail run tiling on missed short-string gaps (item
  2). A803 stays declined on the 0xDC overlap with 6B23/9029 [moved to
  analysis-errors.md].

- P-call resolution lands at the splice: `_resolve_p_line` re-decodes a
  P-line's span into pushes plus a bare near call, re-emits the pushes as BASM
  and the call as `call TPD_MM + Kh` (shared `_tpd_piece_call` formatter with
  cross-chunk) with Kh measured from the original run base - spliced pieces
  drop their const run, so surviving line spans no longer start there. Guards:
  contiguous decode, setup-only mnemonics, no branches or far transfers, paired
  far-pointer construction only (bare word immediates coinciding with run
  offsets pass), mapped callee piece, non-negative Kh, whole callee piece.
  Unit-aimed P-lines pass through untouched (zero collisions between unit
  P-declarations and pre-entry span starts, verified). 396E applies with both
  P30E2 sites resolved (`mov al,1; push ax` + `call TPD_0D + 31h`);
  unresolvable candidates restore byte-identically. Fast suite 218, flag-on
  gate holds 8702/0.9186 with no dangling P30E2 anywhere.
- 10A3-group identified as float wrappers (LongInt to Real normalize core at
  0x100F with bias/sign handling, Real operator cores, error 205/207 raiser at
  0x10F; call sites pass dx:ax with no pushes) and deliberately NOT
  fingerprinted: no Real statement row exists in either decoder, so names alone
  would change nothing observable. They wait until a converting span needs
  float rendering.

- text_write_close OTCHLAN variant fingerprinted (masked InOutRes word at
  0x861; framed, pops 4, stock-class tail): 29 Write() prompt statements
  convert with clean hoisting (no db twins - literals drop and repool), fast
  suite 216 green, both gates improve slightly (flag-off 12122/0.8867, flag-on
  8738/0.9183) as moved pools realign. 124E examined and declined for now: a
  16-byte formatting core (framed, 0x20 locals, min/max clamping) whose call
  sites push value+width+far+8 does not fit the WriteLong grammar - needs
  deeper analysis before naming.

- Stock str_copy/str_append fingerprinted: the assign worker (dest := src full
  copy) and the append worker (dest += src, 255-capped) are byte-identical
  between stock 7.01 (0x499/0x518, probes SASTR/SYSS) and OTCHLAN (0xA6A/0xAE9)
  - never catalogued because no prior program needed them. Chain accounting
  settled by counting one full chain: intermediate cores pop 4 and leave dest
  riding beneath, the final core (or frame teardown) balances exactly, so
  mid-body sp drift is harmless and the catalog records the nominal retf 4.
  Recovery is byte-identical with them named (corpus + 21 re-verified), both
  EXEs hit with zero spurious offsets, fast suite 215 green, flag-off gate
  unchanged (12806/0.8803). No chain rows follow by design: stock Pascal only
  spells maxlen-bearing lowering (SASTR proves the FF push), so OTCHLAN's
  maxlen-less chains await a lowering design - already byte-exact - with
  fingerprints serving classification meanwhile.

- The 5 run-not-tiled param spans (00B1 013A 0399 13E0 899E) sit behind empty
  runs whose gaps read as missed short-string records (`04 '****'`, `05
  'zrob.'`, `04 'spr.'`, `03 'dd;'...` chains, `01 ' '`) the detector leaves
  hexadecimal. That is TODO item 2 demand, not parameter work: strengthening
  short-string recognition (overlapping regions, weak chains) is its own
  program with its own false-positive risk, and it gates these 5 spans' tiling.

- MAXLEN probe fixes a live miscompilation: `S := 'lit'` pushes maxlen FF,
  `string[N] := 'lit'` pushes N, and `Insert` uses a different core with more
  pushes - so a bounded-copy site with non-FF maxlen is never a plain assign.
  Main's C9BA (`G1270 := '0001;1'` over maxlen 70) misrendered an Insert; all
  three assign paths (main strassign, pre-entry plain, unit attempt_str_assign)
  now decline non-FF sites to BASM, and str_const_assign returns maxlen for
  them. G0216's [101]-vs-100 stays open: maxlen pushes are exact capacity
  witnesses, which the var model should consume when it learns capacities.
  Gates improve slightly on correctness (flag-off 12080/0.8871, flag-on
  8702/0.9186); fast suite 217.

- HALFSTORE probe: `Word(L) := 1` (and the absolute-var form) both compile to
  `mov word ptr [L], 1`, so the unit word_const row names longint pair bases
  instead of aborting (high halves still abort - nothing spells them). 30E2
  moves past its abort onto guard declines; its run needs an Insert row plus
  game-unit entries.

- RTE200 patch-definition library 2026-10-14: 9 records under
  tools/tp701.patches (crt.tpu.patch.2-8) and tools/tp16.patches
  (crt.tpu.patch.1-2), all span-validated (recreate plus re-parse) with pinned
  tests. TPPATCH guard plus compaction (ENG shape-verified, EXE byte-identical
  across Garbo/Giobe/ TP7CRTPT/Harald dists); c't SAR divisor byte; CTBPPAT
  divisors 65535/255; RDELAY init NOP-fill; TP7P5FIX/200FIX saturate (same
  bytes decoded from both COMs); R200FIX TPU/TPP on BPL 1.6 (per .FC, whole
  unit otherwise identical); CRT300 divisor 55 to 551 (CRT.NEW verified
  byte-identical to stock except slice 0x82F-0x830). BP7PAT 1.2 proven
  identical to the SAR byte (DOSBox-X run on a TPC-built EXE). Hand-written
  records carry only their own comment header (no stock boilerplate). Not
  encodable in the span format: 32-bit DelayCnt rewrites (T7TplFix, c't source,
  Henningsgard, VonBerg - all length-changing), whole-unit replacements (Pedt,
  rpcrt100, JK, NewDelay, RDELAY units, CRT300 wrappers), TSR residency and
  loaders (TFix), diagnostics (Peelo). Blocked: CTBPPAT routine-insert mode
  (interactive keyboard input; stdin redirect ineffective under headless
  DOSBox-X), BP7PATC1/2 sandbox uploads, and the no-download index items.

- BOMBKI 0F5D jumps to Pascal 2026-10-14: TPD0F5D.PAS goes (600, 127) to (588,
  8) with the bundle link gate green throughout. Unit rows added: jcc-past
  over-forms read as `if C then goto` (any short skip, E9/EB transfers, unit
  spans opt in; main keeps its historical decline), procedure-exit gotos with
  trailing labels, string sole-jump bodies as gotos, LongInt ifs (`> imm`, `<
  0`, `<= -k`, `= 0` over hi:lo pairs, jump_probe P1-P4 plus game-observed
  `<=`), and goto-loop form for test-skipped repeats. Two fragments render BASM
  today: the E9-at-+125 transfer (TPC shortens it; pins already document this)
  and the lone EB05 skip (no bare-goto spelling yet). Full suite 345 green
  after re-pinning ratios and tallies.

- Conditional-jump idiom generalization 2026-10-14: every if-related handler
  covers all six relations (`= <> > < <= >=`) through the shared skip/taken
  tables - no handler pins a jump subset anymore. Taken-meaning shapes (far
  repeat exits, numeric `or` rungs) render through if_cond_text via the
  taken-to-skip complement, so kind rules stay in one place. New probes:
  probes/py/repfar_probe.py (RPFAR6 and RPFARSI6 map all six far relations over
  Word and Integer, RPFARRM reg-mem far, RPFARBYT byte far, RPFARNOT proves
  `until not (W = 10)` normalizes to the `<>` exit; RPFARBYT keeps the DOS 8.3
  stem limit after RPFARBYTE drew an empty compile),
  probes/py/condidiom_probe.py (ORREL relational or-chain threads `ja BODY`
  rungs with a `jbe JOIN` terminal, LENREL/BYTEREL pin unsigned Length/Byte
  rows), probes/py/parrel_probe.py (PARREL/PARREL2 param idioms, PARREL3
  negative immediates: imm8 spells `-2` text, imm16 `0xff38` raw). Caught en
  route: attempt_param_cond spelled Char/Word/Integer equality inverted (`je`
  rendered `=`); now skip-polarity like every other row. Deliberately out of
  scope (construct, not idiom): je-over far-then stays je-only, `je`
  or-terminals stay declined, bytefed/Length signed rows stay bytes. Game
  effect with both trial-link gates green (BOMBKI and OTCHLAN units all 0
  diffs): 129D gains three far `until`s (G01F0/G020A > 32, G0244 < 84 - retry
  loops fold their last goto into the exit), 0F5D/129D shed dissolved labels
  under the pre-existing epilogue-Exit work (attribution verified against a
  clean HEAD worktree). Pins: 129D (2408, 168) to (2394, 168) with single-line
  `until`s 3 to 6 and `if`s 618 to 615, 0F5D (588, 8) to (571, 8). Static suite
  252 green; DOSBox suite 80 passed, 2 skipped.

- TPD0F5D to zero asm 2026-10-14: the unit's last 8 asm lines are two
  unencountered shapes, both probe-proven before any code changed. Gap 1 (`cmp;
  jne +35h` onto a tail `eb 05` over a labeled 5-byte single) is a then-only if
  plus an explicit source goto, not an else: probes IE1/IE2 (true else skips
  `75 37` straight to the else body) versus IE3 (then-only plus goto reproduces
  the skip displacement and the EB tail exactly) in probes/py/ifelse_probe.py.
  New `bare_goto` unit row: a jmp with no pairing conditional jump directly
  above it renders as a source goto (EB always; E9 only past short range,
  mirroring the goto row), through the shared found.gotos machinery. Gap 2
  (four `cmp; taken-short to NEXT/BODY; jmp JOIN(E9)` rungs over `= 3`, `< 1`,
  `<= -10`, `> 0`) is TPC's far-body `and` threading: probes AFAR/AFAR125 in
  probes/py/andfar_probe.py show taken-to-NEXT per rung with the join past
  short range from every test (skip-displacement 121 stays skip-form, 128
  switches to transfer-form; nested then-only ifs lower identically), and every
  compiler-generated transfer observed anywhere is E9 (EB transfers are source
  gotos) - so the row requires E9, shortenable included (game rung 4 is E9 at
  displacement 125). New `far_and` unit row folds the chain into one `and`
  header in the shared ors bucket (emitter reuses the or body machinery); 129D
  folds 5 more guard-goto pairs the same way. Folding is always byte-stable (De
  Morgan: the body runs exactly when every taken-meaning holds, i.e. when no
  skip fires), and the row is purely additive - it only fires where lone-goto
  rows left BASM or where the full chain validates. Caught en route: the
  post-scan no-branch-inside-converted gate tripped on the chain's own
  rung-to-NEXT edges and killed whole units; the gate now exempts edges inside
  one converted range (no behavior change elsewhere - verified by construction:
  no other row jumps inside its own range). Effect with both trial-link gates
  green (BOMBKI and OTCHLAN units all 0 diffs): 0F5D (571, 8) to (570, 0), 129D
  holds (2394, 168) with 5 more `and` headers (243 to 248) and 5 fewer `if`s
  (615 to 610). Static suite 254 green; DOSBox suite 80 passed, 2 skipped.

- Guard-to-then flips unblock room loops 2026-10-14: the two optimized idioms
  are a guard clause (`if <> then goto SKIP` over a block reread as `if = then
  begin...end`) and the repeat-until loop it unblocks (`L: ... if = 1 then goto
  L` reread as `repeat...until <> 1`). Raw-byte checks first: the L0C89 test is
  `jne`-skip (not `je`), so both readings stay byte-consistent candidates.
  Probes TF8-TF15 in probes/py/thenfar_probe.py pin the near/far then-block
  boundary (near `jne` through disp 117, far `je + E9` from disp 129 - flip
  requires near-displacement past 127, where near form is physically
  unencodable), STRFAR pins string far-then (`je`/`jne` taken-to-BODY plus E9
  transfer), and INTFAR pins signed far-then (`jg`/`jle` plus E9). New
  `far_then_body_ok` validator (straight-line body, forward join, no outside
  referrers, no crossing ranges) plus flip branches in the numeric and string
  goto rows; failures keep today's goto. The L0989 loop needs no loop change at
  all: the repeat row already claims it during the scan, and only the post-scan
  goto-loop fixup rewrote it because the L115 guard-goto targeted its test -
  flipping the guard removes the only referrer, so the repeat stands
  label-free. Two narrow follow-up exemptions finish the convertible set: flip
  bodies and repeat bodies both admit procedure-exit jumps (their epilogue
  transfers regenerate identically wherever they sit), which converts the three
  mid-procedure loops (`<> 6` `<> 8` `<> 7`, each with a single `then Exit`
  out-jump) to repeats nested inside their flipped guards, plus three more 129D
  flips the same way. Residue, each proven stuck: the L14E3 guard (its join
  carries the else-single, so only else machinery takes it), the L12A9 loop
  (two converted gotos still target its test, so the fixup legitimately fires),
  and the bare L14E8 tail (a source goto under both toolchains - probes IE1/IE2
  versus IE3). Caught en route: none this time - the byte checks (raw `jne`,
  E9-always transfers) preceded every claim. Effect with both trial-link gates
  green (BOMBKI and OTCHLAN units all 0 diffs): 0F5D (568, 0) to (567, 0) with
  fourteen repeats (eleven room loops plus three nested), 129D (2399, 163) to
  (2411, 163); OTCHLAN main holds (950, 16492). Static suite 255 green; DOSBox
  suite 80 passed, 2 skipped.

- Residue verdicts: two 0F5D gotos open 2026-10-15. Retried from scratch
  against a 0-goto reference claim, with two closing probes in
  probes/py/orgoto_probe.py. ORFAR (`if (A = 1) or (B = 2) then goto LJ`, far
  join) threads or-of-gotos as rungs taken-meaning into ONE shared transfer
  (`cmpA; je->XFER; cmpB; jne-past; XFER: jmp LJ`): the game guards pair each
  rung with its own E9 transfer, so they are independent guard-gotos, not an
  or-chain - folding them would change bytes (two transfers into one), and no
  game site shows the shared-transfer threading, so no or-of-goto row follows.
  CASE1 (`case W of 0: <big> else <single> end`) lowers exactly like if/else
  (skip straight to the else body, `74 03`; tail `eb 05` over the 5-byte else):
  case adds no new threading, and the skip displacement still discriminates
  (game gap-1 has `75 35` onto the tail jmp under both 7.0 and 7.01 -
  re-verified this turn). The L14E3 guard additionally flipped after all: its
  tail escapes past the join, but the tail is a converting bare goto whose
  target stays labeled, so the flip validator admits forward escapes to real
  instructions (any breakage fails loudly at link, never silently). Residue
  proofs, each load-bearing: (1) the L12A9 loop keeps a converted bare-goto
  referrer on its test, so the goto-loop fixup legitimately fires (a repeat
  `until` takes no label - exempting bare targets was tried and returns asm,
  strictly worse); (2) the bare L14E8 tail is a source goto - TPC emits no
  other unpaired bare forward jmp (verified gap: `while` back-edges are
  backward and unobserved in-game; they would render as gotos, byte-stable but
  style-reducing, if one ever appears). Note on scope: byte-identical
  decompilation keeps these two; a semantic-only pretty mode could spell the
  loop as repeat, but that breaks the link gate by construction.
- Why the nine were missed (post-mortem for the entry task): the six that
  converted had three independent causes. (a) No far-then-single construct
  existed: over-forms were declined in commit_cond and the goto row rendered
  skip-meaning only, so the taken/skip ambiguity of identical bytes (De
  Morgan-dual readings) was never resolved - the flip additionally needed the
  near_disp > 127 proof, without which short bodies miscompile to transferless
  form. (b) Loops had two independent blockers: the post-scan fixup fired on
  any goto targeting the test (L0989's case - fixed by removing the referrer,
  not by loop surgery), and loop_ok vetoed all jumps out of the body
  (mid-procedure loops always exit via `then Exit`, whose epilogue transfers
  regenerate identically - pure conservatism, now exempted). (c) The or-ladder
  nesting fell out of the flips with no extra work.
- Zero gotos in 0F5D via then-tail else 2026-10-15: the reference hypothesis
  (docs/visions/P1233.Pas.vision - monster region as if/else, room loop as
  repeat) fuzzed into four NEST probes in probes/py/nestfar_probe.py, all
  showing a nested then-only at the end of a far then-block lowers its skip
  onto the then-tail (`jne -> eb 05`), exactly the game threading - the feared
  `75 37`-onto-else was never measured, only assumed. New `else_tail_ok`
  validator plus `elses` shape: a flip body ending in a tail jump over a
  straight-line single commits if/else (tail bytes metered on the `end else
  begin` line), freeing the L12A9 loop into the fifteenth repeat. The plain
  flip and the goto-loop fixup are untouched - anything failing keeps them.
  Effect with both trial-link gates green: 0F5D (567, 0) to (565, 0) with zero
  gotos, zero labels, 15 repeats; 129D holds (2411, 163). The earlier "two
  gotos irreducible" verdict above is superseded: the induction from
  IE1/IE2/CASE1 (skip always lands on the else body) overgeneralized top-level
  lowering to the nested case.
- Repeat exits go multi-test, near else lands 2026-10-15: probes ORGOTO/ORINEQ
  first killed an induction (even near or-goto threads rungs through a shared
  transfer, so bare taken-chains are never gave-gotos), then OR24 proved the
  true rule (each rung threads by its own distance: near rungs bare taken, far
  rungs skip plus transfer; far joins thread the terminal taken-to-body plus
  transfer - probes ORMIX2/BFLIP, game sites 1750/1938). num_or_chain takes far
  rungs and far terminals (fused or plain), and the taken-jumpers check exempts
  chain-internal edges like the far-`and` row already did: the 25-disjunct
  33..57 chain and the 9-disjunct 34..49 chain convert whole (the seven "nested
  ifs" were far or-rungs all along). Repeat exits take transfer terminals the
  same way (probes RAND/RANDFAR in probes/py/repand_probe.py):
  repeat_cond_near_end appends a taken-to-exit plus E9-back-to-top terminal
  (game site 84 becomes a six-way until-and), and new repeat_cond_or_end plus
  attempt_repeat_or take bare taken-to-exit rungs plus the same terminal (sites
  1413 and 85xx become until-ors). attempt_if_else_near covers
  skip-direct-to-else plus then-tail over a straight single (game site 1399,
  `G019E <= G01CE` - the IE3 discriminant holds: an else never starts with a
  jump). Effect with both trial-link gates green: 129D (2411, 163) to (2404,
  79).
- Computed compares go native 2026-10-15: probes MULIF/MULREP (mul-compare
  if/repeat threadings) and SUBFAR (sub-compare taken-first far) in
  probes/py/arith_probe.py plus the gap probes G117/G122/G126/G131 (join
  transfers persist from past 122, skip-only at or below - game E9s at 129D
  disp +126/129 and 0F5D disp +125): new arith_test (`mov ax, N; mul [V]; cmp
  ax, [W]` and `mov ax, [A]; sub ax, N; cmp ax, [B]`) with arith_cond_text
  (shared word/integer kind rules), plus attempt_arith_if, attempt_arith_far
  (flip plus then-tail else), and attempt_repeat_arith. The numeric flip no
  longer hides behind the goto mirror verdict (a shortenable E9 still fails the
  goto but takes the flip - game site 1453, `ShortInt(B024C[12]) > 0`). Effect
  with both trial-link gates green: 129D (2404, 79) to (2408, 53).
- Random sums reverted on linkage 2026-10-15: new random_add_call (`W :=
  Random(N) + Random(ShortInt(B))`, right-to-left eval - probe RNDFULL in
  probes/py/min1610_probe.py) took the 1325-main site with both trial-link
  gates green, but the full-EXE DOSBox gate fails it: the game calls
  TPD1C71:0x0BE4 (a unit-local callee sharing Random's fingerprint) while
  System-`Random` text links System:0x0BE4 - right code bytes, wrong segment.
  Trial-link stays green because it masks reloc-target segments; only the full
  link arbitrates linkage. Row reverted. Parked with falsification records: (a)
  the 1610 mixed or(and) - its Y-test is mem-direct 83-form `cmp word [21E],F6`
  plus jbe, but `Y <= -10` (Y Word) widens through long compares under both 7.0
  and 7.01 (probes YPLAIN/YAND/ORMIX70), while `Y <= 246` takes 81-form (probe
  Y246) - no probed source reproduces the game bytes; (b) the 1347/1367 long
  subtracts (`G := G - Random - const` with an extra cwd) - the closest texts
  (`LongInt` casts, probes LW2/LW3 under both versions) reproduce every byte
  but the cwd. All three stay byte-exact asm.
- String or-chains go distance-driven 2026-10-15: the SLON nest (seven `<>`
  thens plus and-triples plus reporter goto) reads taken-to-one-body throughout
  - six far rungs (`jne`-past plus E9-to-body), seven bare `je`-to-body, and a
  taken-to-body plus E9-to-join terminal. Probe STROR in
  probes/py/stror_probe.py reproduces the threading exactly (far rungs skip
  plus transfer, near rungs bare taken, far terminal taken plus transfer), so
  or_chain takes far rungs and far terminals like the numeric one (a far
  terminal needs a prior rung - lone far-then shapes stay with the flip row).
  The 14-name and 6-name chains fold whole, plus two more chains the old
  matcher split (10- and 13-disjunct, the latter subsuming a previous head).
  Effect with both trial-link gates green: 129D (2409, 40) to (2381, 40) with
  seven string chains.
- Retry gotos fold into until-and 2026-10-15: the three backward retry chains
  (L0104/L0285/L05CC, `if X <= 32 then goto TOP` over-forms) are multi-test
  repeat-until-AND exits per the reference hypothesis, with AFAR threading and
  a backward join (taken-to-NEXT plus E9-to-top per rung). repeat_cond_near_end
  takes far retry rungs (skip-complement rendering through if_cond_text, so no
  row change), with lookahead keeping chain-final taken-plus-transfer for the
  far terminal. All three fold whole (10, 9, and 8 disjuncts); 129D carries
  zero gotos with one label left (the parked 1610 site). Effect with both
  trial-link gates green: 129D (2380, 53) to (2358, 53).
- Random sums restored via test-side recognition 2026-10-15: the reverted row
  was correct all along (byte-exact code, canonical System linkage) - the
  full-EXE gate simply did not know the sum shape, so its generic reloc path
  mapped the two calls at their original TPD1C71 paragraph instead of rebuilt
  System. test_dosbox now recognizes random_add_call in its patching loop (both
  calls via unit_helpers plus system_para, like every other family) with a
  "random_add": 1 count. Lesson refined: trial-link masks reloc-target
  segments, so only the full link arbitrates linkage - and every new call shape
  needs its test-side recognizer entry alongside the row.
- Random drains convert, filter bug found 2026-10-15: the long-sub cwd was
  never missing - every probe had it, but the probe scripts filtered mnemonic
  `cwd` while the disassembler prints `cdq`, hiding the byte in plain sight
  across ~15 probe rounds. Plain `G := G - Random(N) - M` with Integer G lowers
  long (probe PI); new random_sub_call plus attempt_random_sub render it
  verbatim, with test-side recognition like the sum shape. Effect with all
  gates green: 129D (2359, 40) to (2361, 10) - only the 1610 mixed site
  remains.
- Long far-`le` plus dead-label fusion 2026-10-15: the 1610 mixed site was one
  check split in two - `LongVar <= -10` lowers hi-half (`cmp hi,-1; jl BODY;
  jle NEXT; jmp JOIN`) plus lo-half (`cmp lo,-10; jbe BODY; jmp JOIN`), probe
  LN10 in probes/py/longle10_probe.py reproduces the threading exactly under
  both toolchains, and [21E]/[220] already load/store as one Longint pair
  elsewhere. New long_cond far branch plus attempt_long_far row render the
  terminal natively (near forms still belong to long_if; every transfer must
  clear short range like all far forms). The nested pair then fuses to the
  source's plain two-disjunct `and` - user-confirmed byte-perfect idiom - once
  dead label definitions drop before (not after) and-fusion: chain-internal
  dead labels (inner test and body open on branch targets) vetoed the text
  fusion while filtering after anyway; live labels still veto, preserving
  external gotos. Same fix fuses 4 siblings in 129D and 2 in 0F5D. Effect: 129D
  (2361, 10) to (2348, 0), 0F5D (565, 0) to (561, 0), zero asm/gotos in both
  units.
- Anchored empty-string records 2026-10-15: OTCHLAN 0D57 and 13ED each missed
  run tiling by one `00` byte ahead of the final literal run (both `mov di`
  loaded through a `push cs` Write arm). Probe battery E1-E5 in
  probes/py/emptystr_probe.py: a `''` literal operand (`WriteLn('')`, `= ''`,
  `'' + s`) pools `db 0` referenced exactly like any literal, while `S := ''`
  zeroes the length byte (`mov byte [S], 0`) with no literal at all.
  `_pascal_string_runs` admits length-0 only at a `push cs` anchored start into
  leftover space, its byte clearing the code-offset gate (unanchored inputs
  byte-identical). Effect: 0D57/13ED tiling True (+1 record each, BOMBKI sets
  identical); both segments still external (framed spans - step 2 census: 0D57
  shapes-fail at first span 015F (`les`/shl index families), 13ED at second
  span, 17C6 at 02C6 (inline string-copy prologue plus mul-indexed `[di+disp]`
  stores), 0CFB at an unhooked gate past recover). Static 258, DOSBox 80 green.
- Through-pointer rows, family 1, plus capacity carve 2026-10-15: OTCHLAN
  0D57's `les`-loaded pointer globals (0x304C/50/54 - 12 pointers, unanimous
  {string[8] at 0, string[28] at 9}) blocked its first span. Probe rounds M/N/Q
  in probes/py/les_probe.py, probes/py/les2_probe.py, probes/py/les3_probe.py,
  probes/py/nfull_dump.py and probes/py/q1_dump.py pin every shape (`les di,
  [P]` / `les di, [di+D]` plus optional `add di, F`; Insert-assign with far
  destination; `S := P^`; `P^[9] := 0`; `S := ''` zeroes the length byte with
  no literal). New les_ptr_load/ptr_str_assign/ptr_str_source/ptr_byte_store
  recognizers, pointer evidence plus record synthesis with unanimous capacities
  (`T304C = record F0000: string[8]; F0009: string[28]; end;`), rlu-local
  deterministic carves (shared refine stays wholesale-blocked by pre-existing
  odd-offset word killers - untouched), and a string-capacity sweep
  (bounded-copy maxlen is declared capacity, interior static refs decline) that
  also fixed the sized-destination `skip`-into-stray-gate death and a `size`
  shadowing bug in _global_record. Audit finding: the 5KB B16DA "array" is 2
  real refs plus merged filler, so helper-typed lvalues outrank it. Effect:
  0D57:015F converts (sized assigns render); remaining demand is
  indexed/computed rows (row 2), `lea`-fed compare sides (row 3), and 1B4C
  rebasing. Static 264, DOSBox 80 green, zero output change (no segment
  completes yet).
- Row family 2a plus temp maps and lea assigns 2026-10-15: scalar frame locals
  name from access widths (Word default, Integer on signed jumps, probe F1 in
  probes/py/framelocal_probe.py; strings win overlaps), with local
  compare/repeat rows rendering through if_cond_text against depth-keyed
  locals. Value-string param copies (`lea` plus `lds` plus length-first `rep
  movsb`, probes V1/V2 in probes/py/valstr_probe.py) drop as
  compiler-regenerated, recording temp depths for a param map. Lea-arm assigns
  (literal/near/frame sides, probe T2 plus game 0D57:14C6/1840) resolve through
  temps and named locals with capacity checks; sized frame strings declare from
  lea-destination maxlens. Probes T1-T5 in probes/py/strstmt_probe.py resolve
  the Insert ambiguity (own helper plus index push) and bank var-to-var,
  result-assign, Copy/Append/Delete/ReadLn shapes for later rows. Effect: 6
  spans convert (0D57 015F + 3 stubs, 13ED first, 17C6 0004-body); 0D57 still
  blocks at 0573 (Copy-fn/Append accumulator threading, Copy/ReadLn call rows)
  and 015F-class spans await indexed rows. Static 268, DOSBox 80 green, zero
  output change.
- First decoded OTCHLAN segment (0CFB) 2026-10-15: caller-sized unused-param
  holes tile by unanimous args (generalized _hole_covering_args: far args spell
  Pointers, word args Words, identical sequences across sites), recovered slots
  flow into linked-unit rows (attempt_param_copy and the param-aware rows wake
  there), and trivial/bare far calls decline on consecutive unclaimed pushes
  behind them (the 0/1-argument shapes misread 0D57:3E2F's two pushes -
  converting stranded one and broke TPC Error 85). Crt-opened app Texts declare
  via unchecked {$I-} opens (probe J1 in probes/py/iominus_probe.py), and long
  procedure headers fold whitespace-only past Error 11. 0CFB emits 650 lines
  (pointer records, sized strings, temp params, folded 21-param header); Crt1
  ledger pairing 0x1B73 to 0x1B76 with its own size. Static 273, DOSBox 80
  green.
- String-call demand census plus 0CFB decode state 2026-10-15:
  Copy/Append/Copy-fn sites censused by preceding arms (str_copy 2-arm full
  copies, str_append 2-arm and 1-arm accumulator forms, str_copy_fn result-temp
  forms; probes Q2/Q3 bank expression chains, W1/W2 bank the table idiom with
  exact mul factors). 0D57/13ED park behind the host-cycle rule (decoded 0CFB
  calls them; guests naming host vars would close a uses cycle) pending a
  split-uses decode design; 1B4C stays verbatim OBJ by design. Static 273,
  DOSBox 80 green.
- String-expression chains, atomic 2026-10-15: concat/copy defs (explicit temp)
  plus accumulator appends plus the assignback match as one statement (probes
  Q2/Q3 in probes/py/strexpr_probe.py; Insert ambiguity resolved by
  own-helper-plus-index-push in probes/py/strstmt_probe.py). Scratch temps
  (unnamed, never read back), no branches inside, destination capacity checks;
  unclosed chains stay bytes. 0573 converts with `A0 := A0 + ';'` and `L524 :=
  L524 + L518`. Static 274 green.
- Span census in the CLI ledger 2026-10-15: rlu records (span, gate) hits and
  keeps converting the rest when asked, reconstruct_bundle summarizes
  converted/total plus the first gate per unit (skipped guests drive read-only
  with emissions discarded), and the ledger table carries the spans column.
  0D57 reads 23/49 shapes, 13ED 5/15, 17C6 5/11, 0CFB 1/1. Zero behavior change
  without the flag (fast-fail preserved).
- Exact data tables from loop bounds plus indexed Insert-assign 2026-10-15:
  equality compares against a counter observe the bound (0-based tables hold
  bound plus one; probe B1 in probes/py/arraybase_probe.py proves 1-based
  arrays fold the base instead, so an unadjusted base reads 0-based), counters
  scope-tagged per frame (frameless main contributes no locals), relational
  jumps declined; scaled-index uses sweep (`mov al ; xor ; mov dx,K ; mul ; mov
  di,ax` plus optional explicit base; word-counter and shl forms stay future)
  with element evidence from consumers (Insert maxlen names string capacity,
  `[di+d]` its width, `les` a pointer); unanimous evidence plus exact tiling
  declares (read-only string elements size at stride minus one by packed
  density), and `T[I] := 'lit'` renders through the layout and the counter.
  Effect: 02C6/0386 convert (17C6 5/11 to 6/11; 0x457B declares array[0..10] of
  string[30]); game 0x1229/0x31CA tables decline their overlaps conservatively.
  Static 280 green.
- 17C6 wall survey 2026-10-15 (temporary span-debug instrumentation, fully
  reverted): 072F aborts in word_const (record idiom: stride-15 table at 0x46C1
  with word fields at +0/+2/+4 and string[8] at +6, folded-base stores, indexed
  reads in expressions); 157F misses one run literal (const-plus-lea args to
  cross-unit 13ED:3645, needs the caller-locals model); 1ADF aborts in
  str_eq_local (converts almost nothing); 274E aborts in the write row
  (file-target WriteLn with local values plus tail); 2F05 aborts in the write
  row (Copy/Append accumulator threading with implicit dest persistence per
  helpers.py, unknown 124E core, 1F34 far calls). T1-T5 fingerprints in
  build/tmp/strstmt_out.txt plus probes/py/strfp_probe.py: Copy-fn core takes
  an explicit result temp first, plain Copy/Append leave the dest on the stack
  for chains (nominal retf pops), the assign core is the 3-arg str_insert form.
- Caller frame locals as call arguments plus frame-string evidence 2026-10-16:
  far string args name partitioned frame locals through `lea` plus `push ss`
  (capacities never matter for an address, only the kind; game 0D57:08E7 P1F34
  sites); a latent cursor bug fell out (word args with mov setups advanced one
  instead of two, so only single-word-arg calls ever rendered). An FF-maxlen
  bounded copy evidences the length byte exactly like a C6 store, so lea-used
  FF destinations join the open-string candidacy (game 17C6:1F45 targets depth
  0x300); exact sized evidence wins over the open form (0x918 declares
  string[9]). En route, a pre-existing pad_to phantom byte (empty range with
  odd end emitted a byte over placed addresses) unbalances any partition with
  adjacent odd-ending entries - 1ADF never partitioned at all; fixed with a
  regression test. Effect: 0D57 23/49 to 24/49 (4477), 13ED 5/15 to 7/15 (2BA5,
  3091). Static 285 green.
- Record-table sweep with overlap arbitration 2026-10-16: stride clustering of
  explicit and folded index anchors, unanimous per-field evidence, exact [0,
  stride) tiling, max-bound counts; the 0x46C1 stride-15 record (words at
  +0/+2/+4, string[8] at +6) declines on two-sided overlap against the
  gate-proven 0x457B string table (first element inside it) - unanimous layouts
  win ties, rows decline without a layout. Two self-inflicted wounds en route,
  both the same lesson (never reuse a live local name): a `fields` shadow broke
  the record var branch, and a `records` local in reconstruct_linked_unit
  rebound the run-records list, emptying every span's literals - 17 static
  failures plus a host/guest cascade that looked structural until the ctx dumps
  showed empty runs. Fixed with distinct names (rec_fields, record_tables) with
  regression tests.
- PAS+OBJ wrappers carry partial reconstructions 2026-10-16:
  reconstruct_linked_unit gains a partial mode (failed spans render BASM
  through the same aligned lists; unit-level gates stay strict) and parked
  units with 0<N<M census progress embed the text as a sanitized `{...}` audit
  comment (braces substitute, counted; banner carries N/M plus the first gate).
  0D57/13ED/17C6 wrappers show their converted procedures; fully decoded and
  zero-progress units, verbatim/recorded units, and doc-only demotions keep
  today's output exactly (no census implies no comment). Gated on the census
  the CLI always collects.
- Str core fingerprinted plus conversion row 2026-10-16: 124E is the bounded
  LongInt-to-string core (probe S1/S2 in probes/py/str124e_probe.py: probe
  0x663 head bytes identical to game 0x124E; takes dx:ax value, width word (0
  default), dest pointer, maxlen; `retf 0xc`). Cataloged as str_of_long
  (framed, pops 12; zero-spurious in both System segments, BOMBKI links no Str)
  with the mandatory recognition test. `Str(v, s)` rows render LongInt global
  pairs plus zero/sign-extended word and cbw-byte sources (game 15D4/2F8B
  shapes) through globals and frame locals with assign-style capacity checks.
  No census move yet (1570 also needs caller-locals plus indexed str_eq; 2F05
  needs chains plus far calls). Static 294 green.
- String-operand depths evidence frame strings 2026-10-16: `lea` depths
  compared through str_eq or written through Write string groups hold strings
  (sweep_string_op_depths; game 13ED:39E0 writes depth 0x202), so the partition
  declares them open on clean regions with balanced books. Capacities still
  come only from maxlen sites. Effect: 0D57 24/49 to 29/49; 1F43 advances past
  str_eq to the Close row. Str destination/sources through the same mechanism
  unblocked the 0FD6/3905 Str sites first.
- Unit-side file vars declare as Text 2026-10-16: file setups of text-only
  helpers (readln/read-int/write shapes, plus a new lea-dest ReadLn recognizer
  falsified by probes RL1/RL2 in probes/py/readlocal_probe.py) sweep data
  offsets globally; 256-byte Text cells carve from covering filler or bytes
  runs (game 0x2B32 unblocked its Close site). Assign/Reset/Rewrite/Close arms
  stay out (any file kind takes them). Static 297 green.
- Read destinations evidence capacities 2026-10-16: ReadLn shapes join the
  capacity sweeps (global dests into string_caps, lea dests into frame_caps;
  game 0x2E3A opens at FF, unblocking its str_eq site), plus a lea-dest ReadLn
  recognizer falsified by probes RL1/RL2 and a `ReadLn(F, local)` row through
  frame locals. Static 298 green.
- Assign rows for file vars 2026-10-16: `Assign(F, name)` renders through Text
  variables plus hoisted literals (game 0D57:1A42 'tn.dat');
  single-missing-literal spans flip on it (0D57 31/49 to 33/49, incl. a
  'book.dat' site). Skipped bytes pool to BASM, so Reset sites need no row to
  flip. Also removed env-gated gate-debug prints that had slipped into an
  earlier commit. Static 300 green.
- String-compare repeat rows 2026-10-16: a frame-local `str_eq` closed by a
  backward jump renders `until L = 'lit';` (probes R1/R2 in
  probes/py/repeatstr_probe.py: TPC lowers `until =` to helper-call plus
  backward `jne`, `until <>` to `je`; polarity per EQB). The then-if row yields
  backward targets to it, mirroring the numeric if/repeat split. 0D57 33/49 to
  35/49 (1A26 nested read-compare loops plus 52B3's clean loop; 1B92's loop
  carries a forward-exit jump, item-4 territory). Static 301 green, DOSBox 80/2
  green.
- Frame Text variables 2026-10-16: Assign file arms evidence Text locals
  (sweep_frame_files over assign_local_call sites; the partition places
  256-byte Text regions with open-string rules, overlaps degrading to pad).
  `Assign(L258, 'book.dat')` renders through the declaration. 13ED 7/15 to 9/15
  (3905, 3A2D); 17C6:2F05 stays parked (its 0x2DB1 site is a str_copy to a
  string local plus Append/Insert chain leftovers - the queued chain-dataflow
  track). Static 304 green, DOSBox 80/2 green.
- Global string-compare repeat rows 2026-10-16: a variable-side `str_eq` closed
  by a backward jump renders `until S = 'lit';` (probe R3 in
  probes/py/repeatstr_probe.py: TPC lowers the global arm the same way, `jne`
  back for `=`). The global then-if row yields backward targets to it. 0D57
  35/49 to 36/49 (149A's read-compare loop; its in-loop forward-exit jump
  targets the until address, so the emitter balances it with a trailing label).
  Static 305 green, DOSBox 80/2 green.
- Chain temps in dead slots 2026-10-16: a chain accumulator may reuse a slot
  with no reads outside the chain (earlier reads belong to a previous
  incarnation, later reads would consume garbage; redefinitions via another
  definer or assignback dest stay honest; param temps and named string/Text
  extents still veto). 17C6 6/11 to 7/11 (2F05 `L2318 := '*' + L2318`, whose
  slot serves a second definer later). 0D57:1F43's first chain commits the same
  way but waits on its second chain's computed table-append; 13ED:3654 waits on
  the lodsb/stosb param-copy variant. Static 307 green, DOSBox 80/2 green.
- Unaligned param-copy temps 2026-10-16: temp slots pack in parameter order
  with true sizes (W9: an array value temp shifts later string temps; V6: sized
  params take unaligned even tops with a length clamp), so the recognizer drops
  its 256-alignment demand while the row's quotient numbering stands. Game
  13ED:365B copies two open params to 0x102/0x202 with no clamp - no stock
  program reproduces the +2 (V3/V4/V5/V6/V8 falsify open, word-interleaved,
  local-packed, sized, and OpenString variants); the shipped game forces
  256-byte open regions there, recorded as the standing premise. 13ED 9/15 to
  10/15 (3654 `A1 := '*' + A1` via the dead-slot chain temp). Static 307 green,
  DOSBox 80/2 green.
- Loop-exit tolerance in loop_ok 2026-10-16: a forward jump out of a repeat
  body past the until no longer vetoes the loop (probe G1 in
  probes/py/gotoexit_probe.py: TPC keeps the `cmp/jne/jmp`-out nesting with a
  backward `jne` until). The goto rows own the transfer; gates arbitrate the
  join. 0D57 36/49 to 37/49 (1B92's read-compare loop; the exit pools as
  labeled BASM). Static 308 green, DOSBox 80/2 green.
- Conditional chain entries 2026-10-16: a branch from outside may open a chain
  (then-block bodies, game 0D57:4FD0) but never its middle (probe H1 in
  probes/py/condchain_probe.py: TPC keeps the jump into the chain start). 0D57
  37/49 to 38/49 (4FB0's first chain). Static 309 green, DOSBox 80/2 green.
- Unit-wide callee interfaces 2026-10-16: every body's recovered slots feed
  _SpanCtx.params, activating the caller-arg row for units (const-string and
  caller-frame-string arguments were already spelled; only the interface table
  was empty). 0D57 38/49 to 39/49 (345B `P1B83('pomoc')` against the converted
  callee's forward). Static 310 green, DOSBox 80/2 green.
- Call-argument string evidence 2026-10-16: `lea` far arms of parsed calls
  evidence string locals (probe F1 in probes/py/callarg_probe.py banks the
  Boolean, const-string, and frame-local arm order with the manual-far `push
  cs`). 0D57 39/49 to 40/49 (5C66 `P47F5(True, 'rozkazy:', L516)`). Static 311
  green, DOSBox 80/2 green.
- Frame-Integer Write values 2026-10-16: `mov ax, [bp-N]` feeding `cdq`
  upgrades the slot to Integer (probe W9 in probes/py/writelong_probe.py, like
  W5 globally); the Write grammar parses the frame-long group and the unit
  renderer spells the local. No census change (0FD6/3FA6 wait on their
  3645/3466 calls); partial output gains native WriteLns. Static 314 green,
  DOSBox 80/2 green.
- Frame-word call arguments 2026-10-16: self-contained `push word [bp+-N]`
  counts as a word argument (probe A1 in probes/py/wordarg_probe.py banks the
  exact bytes); `[bp+N]` names caller parameters through their slots, `[bp-N]`
  word/integer/byte locals. No census change (0D57:3E3E's callee takes a hidden
  string result - the call is a function-result chain, like 0D57:596A's 1F34
  call). Static 316 green, DOSBox 80/2 green.
- Call-defined chains 2026-10-16: a string-function call opens a chain
  accumulator (probe R1 in probes/py/funcresult_probe.py banks the
  result-pointer threading: the call leaves its result arm on the stack like
  copy/append cores). The definer renders the call through the callee
  interface; string-result callees declare as functions. 0D57 40/49 to 41/49
  (3E3E `L14 := P6912(A0) + ';'`). Static 319 green, DOSBox 80/2 green.
- Evidence scrubbing unblocks refinement 2026-10-16: the shared word/integer
  refinement failed closed on ~70 over-evidenced offsets (odd stores are
  element accesses, in-string stores are string surgery), vetoing every honest
  cell. Scrubbing to even offsets in filler/word/integer coverings lets it
  succeed: the host declares G31E4/G586A/G586C once, guests qualify. No census
  change (their spans wait on chains and tables); partial output and
  attribution advance past the word_const vetoes. Static 322 green, DOSBox 80/2
  green.
- Computed table-pointer lowerings banked 2026-10-16: probes T1/T2 in
  probes/py/tableref_probe.py (`Write(F, Tbl[B])` byte-index, `Write(F,
  Tbl[W])` word-index over array[0..40] of string[33]) reproduce the game
  shapes byte-for-byte (`mov al,[bp+N]; xor ah,ah; mov dx,0x22; mul dx; ...`
  and `mov ax,0x22; mul mem; ...`). Unusable for 13ED:0x31CA - see next.
- 0x31CA table overlap (DS conflict open) 2026-10-16: 13ED's sweep measures
  (41, 34, string, 33) at 0x31CA, but OTCHLAN main declares `G31DC: Integer`
  with native uses (`mov ax,[31DCh]; cdq` Write value, `mov [31DCh], ax` store)
  in shared DS, and 0x31DC sits inside the table extent. Both readings are
  evidenced; the layout is open, so 329D, 3475, 3776, and 0058 computed
  table-pointers render BASM meanwhile.
- Empty Insert shape banked 2026-10-16: probe J2 in
  probes/py/emptyinsert_probe.py (`Insert('', S, 100)`) reproduces game
  0D57:0179 (`mov di,0; push cs; ...; maxlen 100; str_insert`) byte-for-byte;
  J1 (`S := ''` sized) zeroes the length with no call. 016E still waits on
  destination decls and carving.
- Nested function results need dataflow 2026-10-16: 0D57:596A threads two
  call-result temps (append with no pushed src after `call 6912`), but its 1F34
  call is a balanced procedure (retf 12, no result slot), so no persisting dest
  exists there - residue-chasing through manual-far frames is intractable
  without real stack simulation. Parked under chain-depth dataflow.
- Caller/callee arity anomaly 2026-10-16: 0D57:4477 calls 0x6912 with 10 pushed
  bytes (S,S,W) while 3E3E passes 6 (result+W) and the slots say (result+W);
  both link clean (3E3E converts, 4477 pools its call), so recovery merged
  disagreeing callers imprecisely. Flagged for the entries/interface track, not
  fixed.
- Profile-guided speed pass 2026-10-16: full OTCHLAN reconstruct 16.0s to 7.1s,
  static suite ~95s to ~42s, DOSBox suite ~98s to ~49s (all ~0.45x, past the
  0.5x target), outputs byte-identical (census pins hold, both suites green).
  Shared capstone instance, shared Insn objects (audit: no caller mutates),
  disasm cache 64 to 512, hoisted ret/span maps, branch-opcode prefilter for
  group queries, fused label scans, and memoized
  shape_offsets/analyse_unit/analyse/parse_mz (fresh containers out where
  callers mutate: labels dicts, helper maps). One test updated to the sharing
  contract (memoizes_shared_objects).
- LongInt-pair Write values 2026-10-16: a carved LongInt pushed high word first
  then low word (`push [hi] ; push [lo]`, no `cdq`) parses as a long group
  (probe W1 in probes/py/writelongint_probe.py banks `Write(F, L)`
  byte-for-byte: `ff 36 hi ff 36 lo`). Both the chunk qualifier and the body
  qualifier spell LongInt variables (chunk path declined them before). Game
  BOMBKI converts 2 chunk statements (0xD70 `MASZ ... G021A ... PRAKTYK`, plus
  `PRZEPUSTKA ... G021E`); demand 252 to 241 (0291 53 to 51, 0701 60 to 56,
  05DD 47 to 45, 0789 44 to 41), WriteLn tally 568 to 570, chunk multi stmts 97
  to 99 (static multi 112 to 114, sites 148 to 150). Trial-link gate holds
  byte-exact. Remaining 0789 shapes match TODO item 4's left list (cbw bytes
  x13, non-canonical sub x11, mov-cwd x7, singletons).
- Signed-byte Write values 2026-10-16: game BOMBKI widens B024C array bytes
  signed (`mov al, [mem8] ; cbw ; cwd ; push dx ; push ax`, 15 sites) for
  text_write_long. Probe CBWCAST in probes/py/cbwcast_probe.py refutes the TODO
  item 4 "neither toolchain" verdict: `Write(F, ShortInt(BA[i]))` emits the
  game bytes exactly under both toolchains (default and `:10` widths), so the
  family converts with the cast spelling the chunk compares already use.
  Grammar gains a `cbw` group; chunk and body qualifiers spell byte cells
  ShortInt (byte-cell merge also added to the static family test and the DOSBox
  gate, which built names without it). Demand 241 to 186 (0789 41 to 25; the
  lone 067B char arm rides along in `POROWNYWANIE ... '%'`), WriteLn 570 to
  584, chunk multi 99 to 112 (static multi 114 to 127). Trial-link gate holds
  byte-exact.
- Stale goto indexes dissolved the F5C2 family 2026-10-16: all 29 `if
  G0564='WYJSCIE' then goto F5C2` body sites became goto candidates (F5C2 is
  body_end) yet the suffix rule reverted every one with tails metering 34613.9
  over the 32700 cap. Instrumentation (settrace snapshots, no file edits)
  showed the cut-chain bottoming at items-77 through the goto lines themselves:
  goto_line_idx held emission-time indexes, but _elide_braces deletes lines
  (and the num-goto dissolve inserts them), so the splitter's goto_set missed
  the real goto lines and every tail chained through them. Fix: re-resolve goto
  positions by site address after the mutations. 27 of 29 convert (`goto
  LF5C2`, cross-procedure label accepted by TPC 7.01, link byte-exact); demand
  186 to 159 (09D7 31 to 4). The two remaining F5C2 tails plus two other-target
  sites stay raw.
- Not-equal dispatch goto 2026-10-16: game 0xF1E0 (`je MID ; jmp FAR`) is `if S
  <> 'lit' then goto FAR` (probe GOTOP2 in probes/py/gotop2_probe.py banks both
  near (degenerate same-target) and far lowerings under 7.01). The `<>` path
  yields to COND3's if-fold when it takes the site (shared honesty first) and
  commits goto only on its decline, so neighboring if-headers stand. Mid-body
  targets gain stacked Pascal definitions through the num-goto target block.
  One site converts (`UZYJ SCROLL POWROT ... goto LF2D9`); demand 159 to 158
  (09D7 4 to 3). The two early F5C2 tails and the string-plus-numeric compound
  still wait.
- Compound and-goto open 2026-10-16: game 0xF1BE (`str_eq ; jne JOIN ; cmp
  [78],0 ; jg FAR`, no terminal jmp) reads as `if (S='POWROT') and (G>0) then
  goto FAR`. Three probes rule out the obvious sources on both toolchains
  (probes/py/andgoto_probe.py 7.01+7.0, probes/py/andnest_probe.py): `and`-form
  and nested-if form always terminal-transfer (`jne ; cmp ; jle ; jmp`), near
  and far. The shape needs conditional-taken with no terminal transfer; no
  tried form produces it. Awaits a source form, not a verdict.
- Mul-shape hunt 2026-10-16: five falsifying probes bank the 0789 residue
  (probes/py/mulw_probe.py, probes/py/mulnar_probe.py,
  probes/py/mulmem_probe.py, probes/py/mulkonst_probe.py,
  probes/py/longfirst_probe.py). `(10*G) div 1` matches the game mul+cwd bytes
  exactly (fold leaves vestigial cwd) but its only site shares a statement with
  a Random call inside dx-shape long arithmetic, so the group ships nothing
  alone and stays out. imul-cx (`mov ax,[7C]; cwd; mov cx,000A; imul cx`)
  matches no tried form (const orders, narrowing both sides, typed const,
  LongInt-first which takes helpers). div forms need cwd-carrying lowering (`G
  div 10` emits none). Awaits source forms.
- Chunk and plain Read/ReadLn 2026-10-16: five `ReadLn(Text, s)` sites sat in
  chunks with no rendering arm (the plain path only), plus a closer-form
  `Read(Text, s)` and a bare `ReadLn(file)`. Probes RD/RD1 covered the
  terminator form; RDBARE in probes/py/rdbare_probe.py banks the closer and
  bare lowerings byte-exact. New recognizers (read_str_call, read_bare_call),
  chunk qualifiers merged into one chunk_reads map, plus a plain-path bare arm
  (the site lives in span 36F4h); bare renders paren-less (`ReadLn;` - Error 20
  with parens). Demand 158 to 141 (06C6/059D/05FE all zero).
- Integer-divide Write values 2026-10-16: game `mov ax,[M] ; cwd ; mov cx,I ;
  idiv cx ; cwd` is `M div I` (probe DIVW in probes/py/divw_probe.py banks it
  byte-exact; an earlier grep for `cwd` missed capstone's `cdq` spelling and
  hid the match). New `div` group in the shared grammar with renderer and both
  qualifiers. One chunk statement converts (`OZEWIAJACE ... G007C div 10`);
  demand 141 to 137. imul-cx (`mov ax,[7C]; cwd; mov cx,000A; imul cx`) matches
  nothing on either toolchain (MULW both, MULNAR both, MULMEM, MULKONST,
  LONGFIRST) and waits with the compound for a source form.
- Long-mul Write values 2026-10-16: game `mov ax,[I] ; cwd ; mov cx,[L] ; mov
  bx,[L+2] ; call long_mul` is `I * L` (probe LONGMUL in
  probes/py/longmul_probe.py banks both operand orders canonicalizing to the
  game bytes). New `lmul` group with renderer and both qualifiers (its extra
  helper call rides a dedicated tally line in the bundle gate). One chunk
  statement converts (`G018C * G021A`); demand 137 to 133 (07BD zero).
- Chunk string assignment 2026-10-16: the bounded-copy shape (`mov di,lit ; ...
  ; call str-insert-core`) is shared with Insert source-passing (probe INS-NEXT
  banks `Insert('JA', S, 255)` byte-exact) - one shared reading everywhere per
  the established str_const_assign (probes ASGSTR/MIXU), so chunk sites render
  `S := 'lit'`. A dedicated chunk_assigns map mirrors chunk writes (span/jump
  qualification, ownership hoisting); the plain path keeps its arm (0x381F
  renders `G0564 := 'PAMIETAJ'` there). BOMBKI converts one chunk site (`G0564
  := 'JA'`, span04's 2B75h record hoists); OTCHLAN main converts twelve. Demand
  unchanged (0900 already zero); non-FF maxlen sites (OTCHLAN 46x100) wait on
  sized-dest modeling with the parked unit work.
- Code-referenced string runs win ties 2026-10-16: game 0x85E9's run lost
  selection to a count-14 accidental chain through a length-80 'P' byte, hiding
  a dozen Write literals. The unused preferred_starts channel now carries
  mov-di-loaded addresses (evidence the game treats them as data): referenced
  chains outrank accidental longer ones, nothing new admitted, order otherwise
  unchanged. Demand 132 to 87 (0291 29 to 18, 0701 45 to 28, 05DD 29 to 18,
  0789 23 to 17); OTCHLAN census holds.
- Small-add imm16 always 2026-10-16: game `add ax, 000Ch` and friends looked
  like a 7.0-codegen pocket (the grammar demanded imm8 for sub-byte values),
  but probe ADDENC in probes/py/addenc_probe.py shows both toolchains emitting
  imm16 for `I + 40` / `I - 24`, and a raw WWIDE2 rerun shows `I + 12` as imm16
  too - the imm8-only reading was a misrecording. _arith_operand accepts imm16
  across the non-negative range now (the imm8 arms stay dormant). Three more
  chunk statements convert; demand 87 to 78.
- Signed-byte arithmetic values 2026-10-16: game `mov al,[B] ; cbw ; add
  ax,0017h` is `ShortInt(B) + 23` (probe BYTEAR in probes/py/bytear_probe.py
  banks add/sub imm16 forms byte-exact). The shared grammar accepts cbw-widened
  byte memorands in add/sub, rendered through ShortInt. One chunk statement
  converts; demand 78 to 75.
- Direction-bit dx values 2026-10-16: the eleven `mov dx,ax` / `add ax,dx`
  set-bit sites looked like a foreign codegen pocket, but probes DXDIR/DXSHL in
  build/tmp/ show our own TPC picking the set-bit forms when the evaluation
  order stashes into dx first: `735 - G + ShortInt(B)` (and `* 2`) lower
  byte-exact. The shared grammar gains `dxsub`/`dxshl` groups with renderer and
  both qualifiers. All eleven convert; demand 75 to 20 (0291 14 to 3, 0701 28
  to 6, 05DD 14 to 3, 0789 13 to 2).
- Random-minus Write values 2026-10-16: game `mov ax,[G] ; shl ax,1 ; push ax ;
  call Random ; xor dx,dx ; mov cx,ax ; mov bx,dx ; mov ax,N ; mul [G] ; cwd ;
  sub ax,cx ; sbb dx,bx` is `N * G - Random(G * 2)` (probe MONSTR in
  probes/py/monstr_probe.py banks it byte-exact, call-first evaluation with
  set-bit forms and xor-zero extension). Dedicated `randsub` group spanning the
  interior call, with renderer and both qualifiers, plus the div1 group it
  shares its statement with. Body path folds long statements through _fold_call
  like chunks (single lines byte-stable, only over-long fold). One giant Write
  converts; demand 20 to 12 with WriteLong residues at zero.
- String-variable Write values 2026-10-16: `mov di, var ; push ds ; push di`
  string arms rendered only from literals, leaving three single-value WriteLns
  raw. The grammar covered variables all along (probe W678); both qualifiers
  now spell string variables with no literal and no drop, the narrow path stays
  cs-only, and the Error-124 charge matches literal args. Demand 12 to 5 with
  every Write-family helper at zero.
- Long-plus-Random assignment 2026-10-16: body `mov ax,[G] ; shl ax,1 ; push ax
  ; call Random ; xor dx,dx ; mov cx,ax ; mov bx,dx ; mov ax,[I] ; cwd ; add
  ax,cx ; adc dx,bx ; mov [I],ax` is `I := LongInt(I) + Random(G * 2)` (probe
  LONGASG in probes/py/longasg_probe.py banks it byte-exact with xor-zero
  extension and set-bit stash forms, low-only store; all Word-wrapped twins
  canonicalize to the same bytes). Dedicated `long_random_assign` group plus
  attempt_arith hook gated on integer/integer kinds; the interior call moves
  one fixup in the full-link gate. Demand 5 to 4 (0BE4 down to its last
  pre-entry monster).
- Retraction 2026-10-16: the LongInt cast above is spurious - the game line
  carries no casts. TPC widens the mixed Integer/Word pair itself (probe
  ARTOP3); cast-free `I := I + Random(G * 2)` banks byte-exact (probe MONFREE
  in probes/py/monfree_probe.py) and the renderer now spells it without the
  cast. Same bytes, honest source.
- Nested-if-goto fold 2026-10-16: begin/end nests fold exactly like single-line
  forms (probe NESTGOTO in probes/py/nestgoto_probe.py: `if S = lit then begin
  if G > 0 then goto L; ... end` lowers `jne END ; cmp ; jle JOIN ; jmp TAKEN`
  near and far). The 7.0 rerun (probes/py/nestgoto70_probe.py) folds
  identically - no toolchain split. The game compounds (`jne END ; cmp ; jg
  TAKEN==END`, no terminal jmp) match no tried form on either toolchain
  (ANDGOTO, ANDNEST, NESTGOTO x2 banked falsifying). Awaits a source form, not
  a verdict.
- And-body lowering banked 2026-10-16: `if (S = L) and (G <= C) then begin BODY
  end` compiles `str_eq ; jne END ; cmp ; jg END ; BODY ; END` with no terminal
  transfer (probe ANDBODY in probes/py/andbody_probe.py, identical on 7.01 and
  7.0) - taken falls through, so none is needed. The same battery kills two
  more theories: guard pairs keep fixed templates (`if S <> L then goto` near
  stays `je MID ; jmp`, so no bare-jne two-statement reading), and the game
  0xECE9 site already converts through the nested-if plus and-fusion path (a
  compound seed only duplicates the rung - reverted). The 0xF1BE compound (`jne
  E1 ; cmp ; jg T2`, no body) matches no banked form on either toolchain
  (ANDGOTO x2, ANDNEST, NESTGOTO x2, NESTEX, ELSEGOTO P1/P2); if-else readings
  are excluded by inspection (the required jmp around the else is absent).
  Awaits a source form; queued idea is structured bodies tolerating an accepted
  escaping inner goto, which is new machinery, not a verdict.
- F5C2-tail range cutoff measured 2026-10-16: all 29 `=` jne-over-jmp
  candidates target the body end (0xF5C2); the 27 that convert span at most
  15190 bytes head-to-target while the two that dissolve span 16246 and 16957.
  The heads commit then dissolve through _BlockedByFarGoto - no single
  Error-124 part carries those ranges. Parked by measurement, not by verdict;
  the EQMID `=`-mid-body arm is unneeded (no such sites exist) and stays out.
- Long-sub-Random monster 2026-10-16: pre-entry 0x37E2 (22 raw pushes/calls) is
  cast-free `I := I - 250 + Random(50) - 5 * ShortInt(B)` (probe MONFREE in
  probes/py/monfree_probe.py banks it byte-exact - TPC widens each mixed
  Integer/Word pair, probe ARTOP3, evaluating right-first). Built as shared
  parts, not one fixed window: `_widened_minteger` (load, optional add/sub,
  late cwd), `_widened_byteprod` (cbw, si stash, 1-2 shifts, optional add-back,
  late cwd; factors 2-5), `_stashed_random` (const or doubled variable limit,
  call, xor-zero, cx/bx stash), composed once by `long_sub_random_assign`
  (push, combine, pop, subtract, low store). First plain numeric family (plain
  pieces had none): qualifier filters plain spans, emission rides the pre-entry
  listing, the interior Random call moves one fixup in the full-link gate.
  Demand 4 to 3, 0BE4 zero.
- Signature-wide lowerings 2026-10-17: two batteries prove helper-gated shapes
  are signature shapes. SIGRAND (probes/py/sigrand_probe.py): user `function
  (Word): Word` (far and near) in `I := I + F(G * 2)` lowers the exact long
  shape (limit setup, call, xor-zero, cx/bx stash, cwd, add/adc, low store) -
  only the transfer differs (System lcall vs push-cs-plus-near-call vs bare
  near call). So the random_limit gates in random_call, _stashed_random,
  long_random_assign and the randsub Write group gate a signature slot, not
  helper magic. SIGSTR (probes/py/sigstr_probe.py): user `function (string,
  string): Boolean` (near and far) marshals string args byte-identically (`mov
  di ; push ; push` x2) - only the transfer and the result test differ
  (flags/jcc for str_eq vs `or al,al`/jcc for Boolean). Write/Read arms stay
  exempt (compiler magic, per design).
- Signature-wide call slots 2026-10-17: helper-gated shapes are signature
  shapes, proven by construction. SIGRAND (probes/py/sigrand_probe.py): user
  far and near `function (Word): Word` callees lower the identical long-store
  surroundings (limit setup, call, xor-zero, cx/bx stash, cwd, add/adc, low
  store) and the identical plain `W := F(N)` shape - only the transfer differs
  (System lcall vs push-cs-plus-near vs bare near). SIGSTR
  (probes/py/sigstr_probe.py): user near and far `function (string, string):
  Boolean` callees marshal string args byte-identically - only transfer plus
  result test differ (flags/jcc vs or-al/jcc). SIGMUL
  (probes/py/sigmul_probe.py) proves the other direction: user (LongInt,
  LongInt) functions take stack args while the long_mul core takes registers,
  so lmul stays operator-special (gates stand, reason now in code). Write/Read
  arms stay exempt as compiler magic. Census (probes/py/sigcensus.py): BOMBKI
  slots all call helpers (160 str_eq, 3 random_limit, zero gaps); OTCHLAN adds
  two R-slots calling 0D57:66A7 (queued behind its signature recovery) and 36
  unit-local string setups (param-blocked cross-unit family). Implemented:
  signature-wide transfers with callee-out tuples and qualifier dispatch
  (helper renders, the rest declines with cause) for _stashed_random,
  long_random_assign and random_call; str_eq_cmp documented with the dispatch
  design (arbitration blast radius outweighs zero convertible sites);
  randsub-interior and random add/sub combos queued (unprobed with user
  callees).
- Calls-vs-arithmetic split 2026-10-17: arithmetic shapes stay specific (the
  compiler optimizes expressions directly - folding, strength reduction - so
  each form needs its own probe), but function-call sequences generalize across
  callees (the compiler only marshals arguments per convention and never
  rewrites them). Rule of thumb going forward: a new arithmetic shape gets a
  probe of its own; a new call slot gets a same-signature probe plus callee
  dispatch, with rendering gated on callee signature proof (helper fingerprints
  are that proof for library functions; recovered signatures for the rest).
- 0D57:66A7 Word-result gap 2026-10-17: the R-slot census leads to a unit
  function the entries declare as `procedure P66A7(A0: Word)` while two call
  sites use its AX result (zero-extended into long math) and it loads AX from a
  computed local immediately before `retf 2`. Entries recover string-function
  results only (P6912 is the sole function in all units) - Word results have no
  rule, so this is a systematic gap, not counter-evidence. A procedure reading
  is unspellable (no Pascal names AX after a procedure call), leaving
  function-hood the only consistent story. Unblocks: a Word-result entries rule
  plus cross-unit function-in-expression rendering for the two R-slots.
- Word-result functions 2026-10-17: probe FUNCRES in probes/py/funcres_probe.py
  shows TPC materializes scalar function results as `mov [bp-N],ax ; mov
  ax,[bp-N]` at teardown (Word and Integer identically), while procedures end
  bare - so the idiom declares a function and its absence keeps a procedure.
  `_word_result_idiom` plus the extended `_result_decl_text` spell OTCHLAN
  0D57:66A7 as `function P66A7(A0: Word): Word` (structural signature: retf 2,
  AX from a computed local, two Word-using callers; the temp is fed by Random,
  fixing Word - Integer twins would need caller-cwd evidence none shows). Blast
  radius is one flip (the only other idiom site is the string function,
  slot-guarded); the OTCHLAN link gate holds. The two R-slot call sites still
  wait on cross-unit function-in-expression rendering, now fully unblocked on
  names+signature.
- Cross-unit function calls 2026-10-17: OTCHLAN 0D57:66A7 recovered as
  `function (Word): Word` now renders at its call sites. Probes
  SIGCALL/SIGCALL2 bank `W := F(N) + C` (const, pushed-variable and bare forms)
  and the `L := L - F(N)` long-sub combiner with user far callees byte-exact.
  New machinery: UnitSource.signatures flow recovered (params, result) per span
  into project.py, which synthesizes function interface/external declarations
  (stock signatures always win) and threads the map to the main chunk
  qualifiers (`_qualify_chunk_unitcall_sites` over random_call,
  `_qualify_chunk_lsubcall_sites` over the new long_sub_call_assign combiner
  reusing _stashed_random). Eight P66A7 expression sites convert in both modes;
  the link gate holds. Deliberately out: byte and frame destinations (need
  array/frame models), nested-call limits, compare-use of results, the 4CBD big
  expression (frame/index decode first), and the 30E2 long-sub (its pair carves
  word+word - carving theater).
- LongInt const inits + load-required carve 2026-10-17: probe LCONST banks `L
  := N` as one adjacent mov-pair (1000, -1, 100000). Grammar long_const_assign
  (signed 32-bit value) reads in all three emission paths (plain pre-entry arm,
  chunk map, body arith row). The carver now tags pair evidence (push vs load)
  and joins only load-backed pairs: consecutive pushes also spell adjacent word
  arguments, so push-only proves nothing - falsified live by game 5884/5886 (a
  seven-push call-arg chain; the program reads [5884] widened through cwd, an
  Integer use). Single flip (58A8 joins; 5884/5886 stay Integers; BOMBKI
  untouched). OTCHLAN fuses six inits (58A8 x2, 1256 x2, 1262 x2), converts the
  30E2 long-sub (`G58A8 := G58A8 - P66A7(100)`), and unlocks four Write
  conversions on the joined pair (three status Writes plus `exp` WriteLn, all
  with Integer cwd-widened args). P66A7 expression sites 8 -> 9. The trial-link
  gates hold.
- Slow-pin refresh 2026-10-17: three slow static pins had gone stale behind
  conversions. `text_readln` (059Dh) converts everywhere, so the far-names test
  now pins a surviving raw transfer (09D7h StrEqual, matching the 3-site demand
  ledger); the CLI table pins now match the current bundle metrics and token
  layout, including the spans column. No behavior change.
- Cross-unit param-call emission 2026-10-17: `call_with_args` gains a
  cross-paragraph `lcall` arm (caller-supplied `cross_bytes`, key seg<<16|off,
  encoded target returned) and tolerates the call instruction's own segment
  fixup (every real far call carries it; TPC regenerates from the unit
  reference). `attempt_param_call` decodes the key, spells unit-qualified
  callees (`TPD13ED.P3645('w', L768)`), and records the callee in
  `_SpanShapes.crossed`; `reconstruct_linked_unit` builds the cross maps from
  recovered interfaces gated on uses-named units and observed entries,
  aggregates `UnitSource.cross_calls`. project.py pre-harvests every candidate
  through partial drives (census drives return None on any failure, so
  `partial=True` is the only mode whose signatures assemble) so paragraph order
  cannot hide a callee; externals spell recovered params exactly when a
  compiled render exists (`hot_cross` from decoded units), keeping the main's
  pre-existing bare `P0004;` render legal. Tail-aware `_fold_long_headers` fix
  (the 129-char 8-param external, P180C). 17C6 7/11 to 8/11 (span 1570: three
  P3645 sites plus its 1F34 calls through 0D57 recovery), host TPD0CFB three
  P3E2F sites from `asm call` to native calls, byte-verified by the DOSBox link
  gates. Census pins moved to 8/11; TODO caller-locals item updated. Remaining
  on the row: AL-result condition use (P3645 returns Boolean - recovery plus
  `or al, al; je` rows), 1F34 far args, 3466 recovery for 0FC7/3F97 callsites.
  BOMBKI smoke 1.4s (baseline 2026-10-05: BOMBKI 13.0s).
- Chunk-body plain re-arm 2026-10-17: the main decoder's structured `if` rows
  (chunk cond/num plus the plain csite path) committed their header and walked
  the body through `emit_one`, which kept dispatching with the group-level
  `in_plain` flag - so every plain family (word/byte/LongInt constant stores,
  Write/ReadLn, assigns) was dead inside committed bodies and their statements
  stayed BASM while their variables looked unreferenced in the output (BOMBKI:
  `mov word ptr [62h]`, 0Ah/0Bh/... : the ladder's five stores inside
  chunk-`if` bodies, with `G0062: Integer` already declared). `emit_one` now
  takes `nested=True` from the three committed-structure body loops; the
  chunk's straight-line vet covers the whole body (no jump, no return), so the
  plain rows self-select identically to statement level. BOMBKI renders `G0062
  := 10;` family conversions (47 pascal lines move); ratio pins and the
  word-store pin move with them. Full suite 423 passed, 2 skipped. BOMBKI smoke
  1.4s (baseline 2026-10-05: 13.0s).
- Numeric goto-if twin 2026-10-17: the chunk num_cond rows carried only the
  structured `if A rel B then begin...end` form; a body carrying any jump
  declined the row even when its operands all named (BOMBKI's cascade: `cmp
  [190h],0Ah; jle L0767` with the next rung's `jge` inside sat as BASM beside a
  declared G0190). `_qualify_chunk_num_conds` now stores both forms: the
  structured header plus the taken-meaning `if A rel' B then goto L;` twin
  built through the shared if_cond_text with `_TAKEN_TO_SKIP`-swapped jumps
  (the same rules far repeats and or-rungs already use; je-over sites keep the
  structured form, their goto twin needs the label-at-body spelling). The
  emitter renders the structured form for straight bodies, the goto twin
  otherwise; num targets join cond_targets so the shared labels place like the
  string-con goto rows. OTCHLAN: 458 pre-entry statements turned Pascal (935 to
  1098 in the --only-main render), label symbols grow the main OMF (+144 B, TPU
  minted layout moves one step: Crt1.TPU para 0x1B76 to 0x1B7F); BOMBKI:
  cascade ladders from 0x746 render as `if G <= N then goto` chains. All byte
  gates green; ledger pins updated. BOMBKI smoke 1.4s (baseline 2026-10-05:
  13.0s).
- Corrected data-segment order 2026-10-17: the two-unit layout probe
  (build/tmp/q1probe, TPC 7.01 `tpc /M /GD`, proberun2.py) settled the
  user-data order: System blob ds:0000h..004Eh, the program's own globals from
  ds:0050h, then the used units' data in reverse uses order, then System's
  implicit Input/Output (100h each) and interrupt-save words. Evidence: under
  `uses QPROBV, QPROBU` the map listed QPROBU's UA/UB at ds:0052h/0054h and
  QPROBV's VA/VB at 0056h/0058h; swapping the uses clause flipped exactly the
  two unit blocks (VA/VB to 0052h/0054h, UA/UB to 0056h/0058h) while the
  program's M stayed at 0050h and Input stayed at 005Ah, so the order is
  uses-clause-driven, not link order. The earlier session claim of units' data
  preceding the program's globals was never documented in the repo and is
  wrong; docs/implemented-features.md now records the corrected order plus the
  host-lump invariant (byte identity today requires an empty main var block -
  the host unit's lump fills the program-block window at ds:0050h..). Unit
  ordering shown for two sibling units only; deeper uses chains await the carve
  probes.
- Var-carve 2026-10-17: the corrected user-data order is realized.
  `_var_carve_partition` (project.py) decides every cell's home before
  emission: main-only cells own the data prefix (bare names in the main var
  section), cells from the first unit reference on host in one unit - the one
  with unit-only cells - via `fields_range` in reconstruct_linked_unit. Guests
  gain host uses edges (self-edge exclusion fixes Error 4), name maps switch
  prefix per cell, and an undecoded host falls back to `_no_carve=True`.
  BOMBKI: cut ds:017Eh, TPD129D hosts ds:017Eh..08A1h; all five unit rows now
  rebuild 0-diff, TPD1BC4 goes code-only (1200 bytes, para 1303) and links
  ahead of TPD129D (para 134E); the main row keeps its long-standing 62928 vs
  64560 delta (49192 diff bytes, fixup renumbering refreshed; the extra frame
  block at file 0x22748 sits in the main image tail and predates the carve).
  Mapping discipline note: reconstruction PAS renders for the main differ from
  the pre-carve baseline only by the synthetic var section, unit renames, three
  line-length-driven wraps, and one extra `and` fusion (byte-neutral per the
  fusion probes); main TPU row striped 0 still holds. Tests: static and DOSBox
  pins refreshed (ratio 2520/2220/53.2, TPD129D row 2457 at para 134E, TPD1BC4
  row 49, link-order pin becomes the explicit [4035, 4942, 4867, 7383]) as the
  carve is a legitimate link reorder; `pytest -m ""` green (423 passed). Side
  finding: OTCHLAN's var-section flavors diverge - the bundle main stays
  varless (model rejection, cells host in TPD0CFB, G00C4 first) while
  `--only-main` derives a main section from the image alone (F0052 gap filler
  then G00C4); recorded as a TODO alignment item and documented in
  docs/implemented-features.md. OTCHLAN smoke 3.5s; BOMBKI --only-main smoke
  2.0s (baseline 2026-10-05: 13.0s).

- BOMBKI main byte-fight, first insertion classes 2026-10-17: walk the aligned
  main diff in linear order (orig 62928 vs rebuilt, image-base aligned; the
  fixup words differ until the layout converges and are skipped as
  renumbering). First divergence main:0744h, a 13-byte literal run (`03 'SYF'`
  + `08 'GARNITUR'`) right after the TPD_CODE_PREFIX_00 prologue: the
  chunk-cond conversion named the records in Pascal, so TPC pooled them at
  their original 02AFh/02DBh offsets, while the old rule kept a `db` copy too.
  `_owned_cond_literals` extends the chunk-write ownership rule (shared
  `_literal_namers` scan): 37 record copies drop across the SYF/GARNITUR,
  CZLOWIEK, ZABIJ, PATRZ and LISTA runs; every drop verified by the
  no-raw-namers invariant and the shifted-record scan. Second class:
  label-sharing goto pairs. The original threads every false branch of `if (A)
  and (B) then S` straight to the common end; the render's `if C then goto L`
  costs an inverted skip plus `jmp L` (GOTOP lowering) = +2 per rung. 27 rungs
  fuse back to parenthesized `and` chains through `_goto_pair_fusion_at` +
  `_negated_condition`; probe ANDPAIR (probes/py/andpair_probe.py) banks the
  direct lowering for numeric ladders, equality pairs, string pairs and
  triples. Third class: a `{$S+}` statement piece regenerates `pop bp; ret`
  (the span RET was trimmed at the piece end), so the kept original `pop bp`
  line doubled it (first clean site main:1404h, previously hidden under the +13
  shift). The checked-piece pass now drops that line when it is the group's
  last spanned line and the next data byte is the trimmed C3; nine sites. Net:
  main 64550 -> 64000, main diff bytes 49192 -> 42691, ratio 2520/2220/53.2 ->
  2464/2132/53.6; unit rows stay 0-diff; TPD129D para 134E -> 132B, link order
  [4035,4942,4867,7383] -> [4000,4907,4832,7348]; OTCHLAN Crt1.TPU linked para
  pin 1B7Fh -> 1B5Eh (its main shrank). Full suite green (420 passed, 2 skipped
  after pins). Residual branch-shape sites (18): head-wrapped chains (`if H
  then begin goto...`), interleaved-body chains needing nested emission, non-if
  bodies needing begin/end inserts, `goto A` + asm `jmp B` merges (`if <neg C>
  then goto B`), the level-ladder and-goto pairs, plus the later-region
  insertions past 8BA3h whose difflib alignment is masked by repeated WriteLn
  bodies.

- BOMBKI main byte-fight, second round 2026-10-17: the residual branch-shape
  sites after the first round (18) decompose into goto-chain variants, all
  folded back to the original direct forms: head-wrapped chains keep the head's
  braces while the inner run drops its `then goto` (CWICZ KOPAC becomes a
  four-conjunct and-chain); `if C then goto A; <asm jmp B>; A:` collapses to
  `if <neg C> then goto B;` (the CWICZ/POWROT ladders' `jl 0x287C; jmp near`
  form returns, -2 each); `if X then goto L1; if Y then goto L2; L1:` folds to
  the and-goto `if (<neg X>) and (Y) then goto L2;` (the level ladder's `jl
  NEXT; je FAR` pairs); and head-less runs with a region before their label
  insert one begin/end pair (`if G017E = 0 then begin ... end;`, the `if (G0194
  > 0) and (G01CE < 85) then begin ... end;` pair). A hard safety lesson: the
  first F1 attempt straddled a `repeat ... until` boundary (the label sat past
  the loop's `until`) and broke the bundle (Error 113); the region scans now
  track repeat/until like begin/end and decline at loop level. All four
  matchers require the direct-branch guard - the row's original bytes must end
  in a jcc, so a genuine goto source (whose row covers its own `jcc +2; jmp`)
  never fuses. Net: main 64000 -> 63936, diff bytes 42691 -> 23411 (the layout
  shifts collapsed whole regions of pointer noise); unit rows stay 0-diff;
  TPD129D para 132B -> 1327, link order [4000, 4907, 4832, 7348] -> [3996,
  4903, 4828, 7344]; OTCHLAN Crt1.TPU pin 1B5Eh -> 1B57h. Full suite green (423
  passed). Residual: four ladder rungs at 873E/FD/5C,8777 whose original shape
  is the inverted if-else pair (`jcc then-addr; jcc else-addr`, no terminal
  jmp). Probes G2-G6 (probes/py/andpair_probe.py rounds) show TPC never folds a
  goto's last conjunct under any `{$O}`/toolchain (5.5/7.0/7.01 alike) but the
  inverted if-else `if (C) or (D) then <then> else <else>` lowers to exactly
  that pair (probe G6), so the original source used the inverted else; the fix
  needs then/else restructuring, not a peephole. The 0x8C00-0xBD00 block
  reorder is NOT missing content (`mov [6a],32` anchors exist at
  94E1h/97A8h/BD69h in the rebuild): the synthetic split pieces each hoist
  their own literal pool, so the EXIT/MODE/WYJSCIE/POLNOC/POLODNIE runs repeat
  at 8BAC/8F2B/ 9921/9C4A instead of the original's single 8CA0h run plus the
  later per-procedure pools; the parts need fewer/smarter cuts (TODO item 1).
  Left: AEFCh 'POWROT' record, D81Ch immediate, the F5C3h frame tail.

- Emission optimizations 2026-10-17: three byte-neutral renderer changes plus
  one gated model change, probes in probes/py/condidiom_probe.py rounds and
  SCAST: (1) zero length tests render as the empty literal (`S = ''` / `S <>
  ''`, probe LEN2: identical jne/je rows; `> 0`/`<= 0` keep Length() - they
  lower to jbe/ja); three BOMBKI sites. (2) disasm.long_cond takes priority
  over num_cond's short mem form in the main's pre-entry scan (the units always
  used it): BOMBKI's `cmp -1/jl/jg/cmp -0Ah/ja` money compare becomes `if G021E
  <= -10 then begin ... end;`, byte-neutral (ledger diffs unchanged); long rows
  get no goto twin and the rung target sits at the shape end, so the label veto
  stays quiet. (3) `--no-comments` + `reconstruct.set_comments` gate every note
  (headers/regions/instructions/var comments); patch audit markers stay. (4)
  ShortInt byte-run reading: probes SCAST show every casted use (signed
  compare, equality, Write, Read, store) compiles byte-identically with
  ShortInt elements and no cast; BYTECMP already showed signed jumps never
  target Bytes. `_signed_byte_refs` (signed-jump evidence) intersected with
  `_safe_byte_refs` (compare/plain mov uses only) marks runs, which then
  declare `array[..] of ShortInt` with cast-free accesses; any other use shape
  keeps the Byte reading. The machinery ships behind `--conservative-bytes`;
  the conservative reading remains the default because the unit-side renderers
  still reject the shortint kind (TPD129D +16 bytes, 8712 diffs when flipped)
  and the main shows an unexplained +32-byte deviation whose render diff is
  exactly the cast suppressions. Full suite green (423 passed) with the
  default; BOMBKI smoke 1.7s, ledger diffs unchanged at 23411.

- Unit comments 2026-10-17 (TODO emission round): unit reconstructions now
  carry the main's note kinds, all behind `comments_enabled`: the file header
  (source basename + Turbo Pascal version through the new
  `reconstruct.set_source_context`, set by `reconstruct_bundle` with the input
  basename), the `{ ds:XXXXh }` / `{ unreferenced gap at ds:XXXXh }` field
  comments in `_global_record` (filler items take the gap spelling, mirroring
  `_emit_var_section`), the synthetic-globals header block on the hosting unit,
  and the `{ <insn> -- reason }` notes wherever the unit asm emitter's
  `db_note` keeps an instruction as data (the note was computed and discarded
  before). OTCHLAN's parked units now embed 118-136 such notes; BOMBKI's units
  are statement-only, so they carry just the header and var comments. Side
  effect handled: parked units wrap their text in the `_audit_comment` wrapper,
  and the notes' closing braces were being substituted to `]` by the old
  single-kind substitution (banner count jumped to 136); `_audit_comment` now
  substitutes both brace kinds (`{`->`[`, `}`->`]`, count = both) so the
  wrapper stays one balanced comment and the notes read `[ ... ]` inside it.
  Test pins updated: unit field lists now assert the commented spellings
  (G5A02/G5902 Text, G457B table, G0300 record, G0100/G0200 strings, ^T0300
  pointer, the F-filler lists). BOMBKI ledger unchanged (main diffs 23411, all
  units 0-diff); full suite green (423 passed, 2 skipped).

- Pre-entry word arithmetic 2026-10-17 (TODO emission round): the chunk
  families now read `word_arith_assign` sites (`_arith_sites` over the
  pre-entry groups, the units' recognizer) through
  `_qualify_chunk_arith_sites`, rendering `G := G +/- N;` / `G := A +/- B;`
  with the unit emitter's rules (constants signed by the destination kind,
  same-kind variable addends, 120-column cap, shared `_qualify_shape_sites`
  gates). BOMBKI: 110 raw pre-entry shapes, 69 convert (the rest gated on
  unknown/mixed names, plain spans, or line length); the `B024C[9] < 0` body's
  counter is now `G0062 := G0062 + 4;`. Byte-neutral by construction (probe
  ARTOP banks the shape): the de.py project-diff stays 23411 and the DOSBox
  bundle gate is green; the render drops 269 asm lines (2080 -> 1811) as the
  converted pieces also qualify as plain. Test: test_chunk_word_arith_assigns
  (synthetic qualifier cases + BOMBKI anchors); ratio pin moved to (2511,
  1811).

- Trivial shape families 2026-10-17 (TODO emission round, separate commit): the
  five remaining trivial spellings convert in the main's chunks through one
  merged map (the _qualify_chunk_longarith/_word_const/_byte_const/_word_zero/
  _word_copy_sites qualifiers over new scanners, mirroring the body arms): `G
  := N`, `Bxxxx[i] := N`, `G := 0`, `A := B`, `L := 0` / `L +/- C` / `L + V`,
  each probe-backed (wordasg, BYTEMATRIX, ARTOP/ARTOP2, WC, HALFSTORE). BOMBKI
  converts the startup constant run (byte cell included), the coin counter
  bump, a copy and the monster-death zero stores; ledger unchanged (23411
  diffs), ratio pin moves to (2551, 1673). OTCHLAN exposed a structural hazard:
  one byte store inside the asm-only head piece flipped the piece to
  begin-mode, re-encoding its asm-local labels as Pascal ones and turning 16
  short jumps near (+16 bytes, Crt1 to para 0x1B58, +1522 diffs). Fixed
  generally: `_unshape_asm_only_span_stmts` dissolves shape statements
  (`_Line.shape_insns`, carried by the arith and merged families) back to their
  instructions in spans with no other statement and outside the plain set,
  applied to both the probe and fresh emissions. OTCHLAN's pins hold (Crt1 back
  at 0x1B57; diffs 40639 vs the 40632 baseline - the known unit-data placement
  divergence flavor, like every other converted family there); BOMBKI
  untouched. Tests: test_chunk_trivial_shapes (synthetic qualifier cases plus
  BOMBKI anchors); word-store count pin 202 -> 226; both ratio pins moved. Full
  suite green (425 passed, 2 skipped).

- Trivial jumps and re-run fusions 2026-10-17 (byte-fight): lone asm jumps
  whose target carries a Pascal label now render as `goto` statements (per
  part, `_goto_trivial_jumps`; probes V1/V2/V3 and LP2 back the identical
  re-encoding; guards: labels also carrying calls, shortenable near forms,
  asm-only pieces, severed @L pairs). Re-running
  `_fuse_and_ifs`/`_fuse_then_begin` on the final parts then restructures the
  goto ladders into the original's nested shape: BOMBKI's diff drops 23411 ->
  22315 (-1096; the 873Eh ladder rungs resolve), OTCHLAN 40632 -> 40573 with
  its layout pins untouched (Crt1 at 0x1B57). An attempted straddle promotion
  (promoting an @L pair so the new cut is legal) was removed: the splitter's
  own promotion sees only insn-ref users, so a text-only user stayed @L while
  the definition was dropped, breaking OTCHLAN with Error 82 - the pair keeps
  its asm form instead. Counts pinned: 14 bare gotos in BOMBKI's sources, 145
  in OTCHLAN's main-only render; five G0564 cond-goto lines now render braced
  (pair fusion); ratio pins (2576, 1663). Full suite green (426 passed, 2
  skipped).

- Multi-op word expressions 2026-10-17 (emission round): chains convert through
  disasm.expr_store_assign (probes EXPR/EXPR2 in probes/py/expr_probe.py and
  expr2_probe.py): `D := C * V + W`, `D := S + U + V - C`, `D := S * 2 + W -
  C`, `A * B`, `A * 2`. Probe findings: TPC reorders a leading `+` constant
  onto the variable (`10 + A` banks variable-first), so an imm first term is
  admitted only onto `mul`; same-kind Integer chains stay 16-bit while mixed
  word/integer chains widen to 32 bits (ARTOP3/EXPR2); `* 2` is `shl ax, 1`;
  Integer multiplication uses the unsigned `F7 /4` form too. Qualified via the
  same kind rules as the other arithmetic arms (constants signed by the
  destination kind); BOMBKI converts the four pasted bodies (the `G006E := 10 *
  ...` mul, both training chains, the doubled-term store) with the ledger
  unchanged (22315) and asm lines 1663 -> 1636; OTCHLAN untouched (40573).
  Test: test_chunk_expr_stores (recognizer + qualifier cases and the four
  anchors); ratio pins moved to (2580, 1636). Full suite green (427 passed, 2
  skipped).

- Long-cond guard twins 2026-10-17 (emission round close-out): long rows can
  now carry the taken-meaning goto twin. Probe LONGTWIN
  (probes/py/longtwin_probe.py) banks all six relations' cascades plus the
  guard's transfer (`if L >= 480 then goto JOIN` is the ge row plus `jmp
  JOIN`), so the twin names the body's transfer via the new
  `_cond_jump_targets` map; rows without a transfer keep the structured header
  alone. The qualifier now returns a 5-tuple (header, goto line, length, jump
  target, twin target); the emission references the twin target. Empirically
  all 18 BOMBKI long rows convert through the structured path already (the
  residue the TODO named dissolved with the goto-ladder restructuring), so the
  corpus renders unchanged (diff 22315) and the twin is pinned synthetically
  (test_long_cond_goto_twin). `--no-comments` gained
  test_no_comments_render_is_code_identical: comment spans stripped from both
  renders leave identical code, notes absent, `{$S-}` and patch markers intact.
  TODO's long-compare item closed.

- TODO bookkeeping 2026-10-18: the `--no-comments` test-coverage bullet removed
  (the test landed in the long-twin commit); the emission-round list now holds
  only the ShortInt flip sweep.
- Trivial far calls in the main 2026-10-17/18: the bridge's chunks now render
  far calls as Pascal statements. The signature-less path needed three fixes:
  (1) arity: the bridge confirms the callee against the ACTIVE interface -
  OMF-backed units declare their externals bare, and their harvested signatures
  describe the audit copy, so project.reconstruct_ bundle builds a zeroed
  `bridge_ifaces` copy for the main's check only (source-emitted units keep the
  real headers; the expression-funcall families keep reading the unfiltered
  map); (2) a preceding `push` declines the shape (adjacent setup belongs to
  the call - the units' rule, 13ED:3CFB pushed at a 0-param routine); (3) the
  new statements carry `shape_insns`, so asm-only spans dissolve them back to
  `call Pxxxx` (OTCHLAN would otherwise re-lay: +1560 diffs), and the
  dissolution mirrors the fallback arm exactly (note-bearing far relocs to db
  bytes, bundled-segment calls keep the linkable spelling, else plain asm).
  Result: BOMBKI 76 asm call lines -> 168 statements (P022B;, P0046;, P00FA;,
  P12D4;, ClrScr;), ledger unchanged (22315); OTCHLAN compiles at its 40573
  baseline with Crt1 at 0x1B57; the bundle gate's P022B assertion moved to the
  statement spelling. trivial_call's docstring updated (the main no longer
  restricts itself to signature-backed entries). Full suite green (429 passed,
  2 skipped).

- Near-jump override contested 2026-10-18: the analysis-log's "there is no
  near/short override syntax (both are rejected)" claim is wrong. Probes: bare
  `jmp near L` = Error 5, `jmp short L` = Error 3, but `jmp near ptr L`
  compiles and FORCES the near encoding where a plain `jmp L` shortens - 9-byte
  forward and backward ranges both stay E9 (nearjmp5/6_probe.py); `jne near ptr
  L` is Error 155 (nearjmp7). A plain written-near `jmp L` in short range
  becomes EB, which also corrects _try_pascal_label's "near forms stay near"
  phrasing. So `shortenable_jump`'s refusals remain right for plain spellings,
  and the db-note class (9 BOMBKI pre-entry sites, 14+3 OTCHLAN, 10 BOMBKI body
  goto-converted) is convertible with `near ptr`. An implementation attempt
  (register forced targets as plabels, post-process the shared users'
  names/refs, guard asm-only pieces) reached byte-neutral BOMBKI (22315, nine
  sites) but broke OTCHLAN's label machinery (Error 3/82 on the 531F/501Ah
  shared-target classes), so it was reverted; the approach and the blockers are
  recorded in TODO.

- TODO item 4 close-out 2026-10-18: the statement-pattern item's convertible
  work is complete. Resolved/verified: the OTCHLAN var-section flavor
  divergence is intended and documented - the single-file render has no host
  and derives the pre-entry's own section (F0052 filler, G00C4 first), while
  the bundle main is carved against the host's record and stays varless; pinned
  by test_otchlan_var_section_flavors with the comment at the emission site.
  Re-verified before deleting the Write-residue bullet: zero
  Write_*/Random_*/Str_* helper names across all BOMBKI and OTCHLAN renders,
  661 native Write/WriteLn statements in BOMBKI's main. Remaining sub-bullets
  are blocked with reasons, not convertible work: LongInt/shift/mul/div has no
  coherent family (blocked-write argument promotions; unit singletons; queued
  behind demand), and the loops-escaping-their-outers residue needs unit-gotoif
  machinery, a byte kind for byte chains, computed-compare support, or is
  doctrine (the bool-helper alias).

- TODO item 4 residuals, contested and counted 2026-10-18: the earlier "no
  family left to convert" wording was wrong - leftover instances exist. Census
  against the current renders (asm blocks, mnemonics shl/shr/mul/div/adc/sbb):
  BOMBKI's main carries 3 shl, 12 sbb, 5 adc, 2 idiv, 1 mul. CORRECTION:
  OTCHLAN's main counts (175 shl, 144 mul, 8 adc, 4 sbb) are item 3's
  unfinished conversion, not unit asm; the units' figures (D57 81/23, 13ED
  11/44, 17C6 29/78) are the parked/partial spans of items 2/6. Two BOMBKI
  classes dissected: (1) the 25Dh cell block - `B024C[17] := B024C[17] +
  G018C*3 - 9` (the *3 strength-reduced via si/shift), then blocked by the
  missing byte-var kind and the original's reverse-ModRM encodings (8B F0 / 8B
  D0 / 03 C2). CORRECTED 2026-10-18: the encoding half was wrong, not merely
  unproven - probes AR1/AR7 (probes/py/vn_modrm_probe.py) emit exactly these
  bytes from `B := B + W * 3 op C` and `B := B + W op C` (ShortInt destination,
  Integer addend); the different-compiler attribution is falsified and the
  assign sites now convert through byte_expr_word (see the Reverse-ModRM entry
  below). The byte-kind half was resolved earlier by the scalar byte cells; (2)
  plain- piece numeric/LongInt ifs - 109 qualified sites (96 short, 13 long/far
  LN10) that the chunk arm converts but the plain arm never did. A trial
  plain-arm family (same rows, straight-body structured/else twin) converted
  ~357 asm lines but regressed the ledger 22315 -> 26139 even after excluding
  the long rows: statements inside plain pieces re-order the piece's literal
  pool (the 8C00h-0xBD00h layout hazard), so the plain arm needs the
  record/hoist machinery first. Trial reverted; TODO's residual note now
  carries the counts and blockers.

- Byte cells as scalars 2026-10-18: the byte-run arrays were a modelling
  artifact - the original's adjacent byte globals are independent scalars
  (B024C[9], B024C[17]). Runs <= 32 bytes now declare per-cell scalars (own
  names, same layout; no alignment needed since one-byte globals never align),
  larger runs stay buffers. Consumer sweep: _byte_cell_names emits scalar
  names, the var-section emitters (main + _global_record) take byte/ shortint
  branches, the read qualification/render accept scalar cells (byte_names), and
  the unit attempts route through a _byte_target helper (scalar or array). With
  that, the ShortInt flip became byte-neutral (BOMBKI 22315, TPD129D 0 diffs -
  the old 25491-byte regression was the array declaration, not the kind), so
  the per-cell evidence kinds are the default (--conservative-bytes restores
  all-Byte; probe SCAST covers signed compares/equality/Write/Read/stores).
  Flip fallout fixed: byte-fed register compares and the byte-fed Random-add
  row accept shortint cells, self-arith drops the redundant cast, and unit goto
  targets without a statement start render the plabel definition in place (a
  committed goto could dangle across statement parts - OTCHLAN TPD0CFB Error
  82). BOMBKI's cell block converts naturally now (B025D in the compare chains;
  `G019E := Random(10) + Random(ShortInt(B025C))`). Measurements: BOMBKI 22315,
  TPD129D 0 diffs / 0 asm, OTCHLAN 40568 (-5), Crt1 0x1B57. Pins updated
  (scalar names, TPD129D 2480 lines, OTCHLAN 180 var items, 80 cell refs, the
  conservative-cast spellings). Full suite green (430 passed, 2 skipped).

- Cast-minimizing cell kinds 2026-10-18: the declaration kind of a scalar byte
  cell is unobservable in the compiled bytes - every use has a kind-neutral
  spelling. Probe cellkind_probe.py banks them: `Byte(cell) < N` equals a Byte
  cell's unsigned compare, and bare ShortInt cells equal the casted forms for
  Random arguments (cbw/cwde widen), byte-vs-Integer compares, RMW stores
  (`cell := cell + 1`) and equality. So the kind now minimizes casts: per cell,
  signed-compare refs plus cbw-widened refs versus unsigned-compare refs
  (`_byte_kind_weights`), ShortInt when the former wins, Byte otherwise (ties
  keep Byte). Renderers became kind-neutral: unsigned rows and high constants
  on ShortInt cells take `Byte(cell)`; the breg compare, the Random-add
  argument and the self-arith drop the redundant `ShortInt(...)` for ShortInt
  cells; the write/value parts follow the same rule. Result: BOMBKI's 24 cells
  are 21 ShortInt / 3 Byte and the cast count dropped 47 -> 5 (the five where
  the use counts genuinely favor Byte). Ledgers unchanged: BOMBKI 22315,
  TPD129D 0 diffs at 0 asm, OTCHLAN 40568, Crt1 0x1B57. Array question,
  answered and documented: a real <=32-byte array whose accesses all use
  constant indices is indistinguishable from adjacent scalars and now spells as
  scalars (layout and bytes identical); a real array with a variable index is
  invisible to the constant-ref model, so the indexed use stays asm/data and
  would not convert through the scalar model - no such instance is modelled,
  and runs above 32 bytes stay arrays. Pins updated (TPD129D 2478 lines, nine
  `until` lines, bare cell spellings). Full suite green (430 passed, 2
  skipped).

- Every remaining cast analyzed 2026-10-18: casts are unobservable in the
  compiled bytes, so zero casts is the style target [moved to
  analysis-errors.md], and the five left after the minimizer were dissected.
  (1) B025C x1 and the redundant casts in the unit's `byte_add_word` render:
  the row always spelled `ShortInt(...)`, never consulting the cell kind - made
  kind-aware. (2) B025E x2 + B025F x2: the kind chooser's evidence came from
  the main's verified code only, so the unit-side uses (a signed compare and a
  sign-extended RMW in TPD129D's code) never counted and the cells picked Byte.
  The bundle now passes the unit spans' instruction streams as `kind_code` to
  `_var_items`; the layout and run membership stay the main model's (feeding
  the streams into the layout instead re-carves the bundle and demotes source
  units to OMF - measured: TPD129D fell to 67 lines / [PAS+OBJ], BOMBKI 22972
  diffs). With both fixed the render has ZERO `ShortInt(...)` casts in BOMBKI's
  main and units (grep count 0 [moved to analysis-errors.md]) and in OTCHLAN's
  main, TPD0CFB and the other units. Ledgers unchanged: BOMBKI 22315, TPD129D 0
  diffs at 0 asm, OTCHLAN 40568, Crt1 0x1B57. Full suite green (431 passed, 2
  skipped). Note for the record: `--conservative-bytes` still spells casts by
  design (the forced all-Byte reading), and a use the model cannot classify
  renders as asm and carries no cast.

- Near `and`-chain heads 2026-10-18 (BOMBKI's first asm block solved, linear
  pass): BOMBKI 292Dh held `db 0E9h, 7Dh, 00h` because the renderer read the
  head's `je +3; jmp 0x29AD` as a self-contained `if <> there begin <jmp> end;`
  statement. The pair is TPC's own `and`-chain lowering: probes V15/V16
  (probes/py/vn_chain_probe.py) sweep body sizes and pin the rule - the
  two-jump form appears exactly when the direct inverted jcc misses rel8
  (converted at disp <= 119; kept at jmp disp 125/126/127, the 125 case
  matching the game), and fused vs nested spellings are byte-identical at every
  size. So the chunk string path now emits the natural wrapper (block running
  to the transfer's target, `nbytes = length + 3`) and the compiler regenerates
  the transfer. BOMBKI's 9 pre db-note sites drop to 6; the render loses 4 bare
  gotos (27D5/445D/ 5F07 heads plus one UCIEKAC rung merge) and the THIRD asm
  block, and the second and fourth asm blocks (the PAROWANIE and POROWNANIE
  string heads) too. Measured byte-neutral: ledger 22315 diffs (63936 linked),
  OTCHLAN 40568, TPD0CFB 742, Crt1 0x1B57; full suite green after pin updates
  (2651/1471 -> 2645/1462 asm lines, G0564 tallies, bare gotos 10/140). Two
  findings for the record: (1) suppressing the head's skip-target labels (to
  let the fusions fire) BROKE OTCHLAN (Error 3: an `@LAFEA`-class definition
  went dead while a merged row still named the Pascal label), so the labels
  stay and the fusions veto in those seams - the twins and the nested chains
  are byte-neutral either way; (2) the head-less goto-pair fusion had to learn
  trailing closers (the wrapper's `end;` sits between the tail and the join
  label: inserting the brace before it keeps the nesting LIFO), and
  `_goto_jmp_merge_at` read the transfer target from the db note text - with
  `--no-comments` that merge silently vanished, so the target now rides on
  `_Line.jump_target`.

- Numeric je-over rungs trial, reverted 2026-10-18: applying the same
  natural-wrapper treatment to the numeric rungs (`cmp ; jcc +3 ; jmp JOIN`)
  dropped the BOMBKI db-note sites 6 -> 4 but raised the diff count 21307 ->
  22400 (+1093), so it came back out. The wrapper itself is byte-correct where
  tried (the L8780h rung of piece 872Eh compiled to the original `jg +3; E9`
  exactly), but the restructure of the unsolved dispatch piece changed its
  folded and-goto chains: the original threads `if (A) and (B) then goto L`
  with the last conjunct's true jump folded into its own conditional (the
  direct `je L`; probes ANDGOTO/ANDNEST banked TPC's forms there falsifying),
  while the nested spelling costs an inverted skip plus a short jmp per rung
  (`jne +2; eb`), two bytes each. CORRECTED 2026-10-18 by the later VN_ANDGOTO2
  probe: the and-goto fold is NOT the blocker - the folded spelling compiles
  the same `jne +2; eb`, so the rungs await an unprobed source form (see the
  dispatch entry below), not another fusion.

- Plain-piece near chain heads 2026-10-18: the remaining BOMBKI string heads
  sat in PLAIN pieces (3E8Eh, 4F53h, 548Ah, 68BCh), which use the plain string
  path, not the chunk one. Giving that path the same je-over branch (block to
  the transfer's target, `nbytes = length + 3`) converted them: pre-entry
  db-note sites 9 -> 6 -> 3, the four `<>` guards of the peephole test now
  natural wrappers, label-in-another-asm notes 59 -> 50. Byte-neutral measured:
  BOMBKI 22315 ledger / 21307 (diff tool), OTCHLAN 40568, full suite green
  after pin updates (ratio 2646/1418, G0564 tallies 323/19, bare gotos 9/9/140,
  cond-goto family 31 -> 27). The dispatch piece's direct conditional, probed:
  probe VN_ANDGOTO2 (probes/py/vn_andgoto2_probe.py) compiles `if (G >= 700)
  and (H = 1) then goto L` as `jl skip; jne +2; eb L` for the near, far and
  nested spellings all; TPC 7.01 never folds the last conjunct's transfer into
  the direct conditional the original dispatch rows carry (`jl next; je L`), so
  those rungs stay parked with the 0xF1BE compound class (ANDGOTO/ANDNEST
  banked falsifying) - and the same piece (872Eh) also carries the
  reverse-ModRM arith (`8B D0`/`03 C2`), so unprobed source forms, not another
  fusion, are the open question.

- Reverse-ModRM arith explained 2026-10-18: the parked "different compiler"
  theory for BOMBKI's `8B F0`/`8B D0`/ `03 C2` runs is FALSIFIED. Probe battery
  AR1/AR5/AR6/AR7 (probes/py/vn_modrm_probe.py): AR1, the natural Pascal `B :=
  B + G * 3 - 9` (B: ShortInt, G: Integer), compiles to the exact game sequence
  including all three reverse forms; AR7 (`B := B + G + 1`) gives the 2B0Dh
  load/cwde/add/inc/ store exactly; AR6 shows a Word addend compiles a
  different chain (so only Integer kinds qualify); AR5 (explicit asm) produces
  the canonical 89 C6/89 C2/01 D0, which is why the asm spelling was
  misleading. New family byte_expr_word plus a chunk-shapes qualifier: the two
  assignment sites (BOMBKI 2A76h/2B0Dh) convert to `B025D := B025D + G018C * 3
  - 9;` and `B0258 := B0258 + G018C + 1;`, byte- neutral (ledger 22315, diff
  tool 21307; OTCHLAN 40568; full suite green after the ratio pins moved to
  2648/1399). Five reverse-ModRM uses stay in compare/other expression contexts
  (872Eh dispatch arith, L8780h, two more).

- Dispatch twin rows measured, falsified 2026-10-18: the idea that the renderer
  could keep the two raw goto rows and get the original's direct conditionals
  fell too. In the real build `if G01D4 < 700 then goto L8747;` compiles to
  `jge +2; eb 09`, not the original's `jl`; the byte-perfect ladders elsewhere
  owe their direct conditionals to the and-BODY guard (the last test's `jccNot
  END`, probe ANDBODY), not to bare goto rows. Keeping the rows and folding the
  pair both cost the same two bytes per near rung (measured: 21307 -> 22174
  keeping the rows, 21307 -> 22400 folding, and removing the fold alone is
  neutral at 21307), so the dispatch piece (872Eh) stays parked with the 0xF1BE
  compound class: the source form is the open question. Both experiments
  reverted; the and-goto fold keeps its place with the falsified premise noted
  in its docstring. METHOD CORRECTION (same day): the analysis above started
  from the project's prior conclusions and probed only 7.01. Redone as the
  skill requires: a vision file first (docs/visions/vision_872e_dispatch.md:
  the region is a level dispatch, guarded transfers to a shared level-up
  block), the artifact's raw bytes re-read straight from the MZ header (entry
  CS:IP = 0000:B0CF, image at cparhdr 1326; the region's bytes and the 8BA4h
  string data match the tools' output), and a structure battery on BOTH
  recorded toolchains 7.0 and 7.01 (probes/py/vn_fold_probe.py, VN1-VN8;
  identical bytes): bare goto-if `jne +2; eb`; and-goto and nested `jl skip;
  jne +2; eb`; twin rows `jge +2; eb`; negated-or and if-else-goto the same
  two-jump forms; or-goto is the one form that emits DIRECT conditionals (`jl
  body-relay; ...; je join`, VN5/VN6), whose targets are the body relay and the
  join, not the artifact's two distinct code targets. {$G+} is invalid on both
  (Error 17). So the rung's `jl NEXT; ...; je LEVEL` pair is UNREPRODUCED by
  every tried structure on both recorded toolchains - which refutes those
  texts, not the structural claim; the open question is the exact construct or
  a toolchain outside the recorded set. The earlier 7.01-only statements in
  this log hold on 7.0 too (VN1-VN8 identical). CONSTRUCT IDENTIFIED (same day,
  oracle-first after the methodology reset): the region is ONE compound if - an
  or of ands with a body - not a chain of if-gotos: if ((G >= 700) and (B = 1))
  or ((G >= 725) and (B = 2)) or ... then begin <level-up> end; Probes OR1-OR4
  (probes/py/vn_orofands_probe.py; 7.0 and 7.01 identical) compile each
  disjunct as a direct false exit to the next disjunct plus a DIRECT `je BODY`
  for the disjunct's true (the last disjunct's true falls into the body):
  exactly the artifact's `jl NEXT ; cmp byte [B],1 ; je LEVEL` pair with
  two-byte conditionals. No jump fold is involved and nothing is unprobed - the
  structure batteries never tried the or-of-ands form. The artifact's arith
  rungs are computed disjuncts (B + 735 / 2B + 735 with range guards), matching
  OR4's computed-threshold shape. The renderer currently reads these rows as
  goto ladders and cascades - the wrong structure; the fix is the or-of-ands
  rendering family (each disjunct an and-chain, its true threaded directly to
  the body), after which the 872Eh..8BA4h diff run should collapse.

- Or-of-ands family implemented 2026-10-18: the identified construct now
  renders and links byte-identically. disasm gained byte_arith_test (the
  computed disjunct guards `mov al, [B] ; cwde ; add ax, N` and the doubled
  `mov dx, ax` save form) and or_ands_chain (walks a linear guard run of
  num_cond/byte_arith_test tests, classifies each jcc as its guard's true or
  false edge from whether its target is the next guard or the body, segments
  the disjuncts, returns disjuncts/body/end/length). reconstruct's
  _or_ands_sites keeps only the earliest start per body/end pair - every later
  guard re-detects as a shorter valid chain (a sub-run from 8740h finds 5
  disjuncts but has dropped the `G >= 700` conjunct), so only the head may
  render - and _qualify_or_ands_sites requires named cells/words, one span, and
  interior targets coming only from the chain; the chunk emitter writes the
  multi-line header, `begin`, the body statements and `end;`. Spelling probes
  (probes/py/vn_orofands_probe.py, both toolchains): OR8/OR9, `B + 735 + B` and
  `(B + 735) + B`, compile the artifact's double-load form (`mov dx, ax` save,
  `add ax, 0x2df`, `add ax, dx`) byte-for-byte; OR5, `2 * B + 735`, compiles a
  six-byte-shorter `shl ax, 1` run and cannot match; OR6, `B + B + 735`,
  accumulates the other way (`add ax, dx` before `add ax, 0x2df`). The first
  attempt rendered the OR5 spelling: the real build then differed at 8746h with
  the body six bytes early (diff tool 21307 -> 22217); switching to the OR8
  spelling restored it and collapsed the region. The artifact's far
  last-disjunct false exit makes TPC emit jump-on-true plus jmp-false (`jg +3;
  E9` / `jle BODY; E9`), which the natural source regenerates
  - no jump fold is involved. Measured: BOMBKI 873Fh..8BA3h now links
    byte-identically (the diff tool's first run moves 0873Fh -> 08BA4h; total
    21307 -> 21299, runs 2743 -> 2735), ledger 22315 -> 22307, CLI row
    2632/1381/65.6 with diff field 22307, OTCHLAN unchanged at 40568 (its
    pre-entry scan finds no site), bare gotos 9 -> 7, non-or `if` const tally
    226 -> 224; full suite green after the pin updates. The level-up body still
    keeps two asm blocks for its subtraction expressions (4 reverse-ModRM db
    notes) and the OBLADOWANY tail keeps 2 more: a separate family.

- Mixed far/near and-chain heads implemented 2026-10-18: the scan's
  single-disjunct chains are the `and` whose join is past short range from the
  FIRST guard only - `cmp ; jcc +3 ; jmp JOIN` then direct rel8 rungs, BOMBKI
  29C1h/2A5Eh/7826h and 13 OTCHLAN sites - and or_ands_chain now accepts them
  when a guard's false edge moved through a transfer (the one shape the plain
  if machinery cannot spell). Probe MX1/MX2 (probes/py/vn_mxchain_probe.py, 7.0
  and 7.01 identical) banks the split: with the join >127 bytes from guard 1's
  inverted jcc and <=127 from guard 2's, TPC emits exactly the artifact's `jg
  +3 ; E9` head plus direct `jle/jge/jle` rungs, and a short body keeps every
  rung direct. Measured: BOMBKI unchanged at 21299 (diff tool) / 22307 (ledger)
  / first run 08BA4h, ratio pins 2628/1375 (CLI 65.7), the `TPC shortens near
  jumps` notes 3 -> 1 (745Ch stays); OTCHLAN's 13 sites convert byte-neutrally
  with bare gotos 140 -> 131 and its ledger holding. FALSIFIED same day:
  extending the scan to `num_cond`'s fused je-over heads (BOMBKI 73CAh-class
  `cmp ; je +3 ; jmp FAR`, 19 more BOMBKI sites and one OTCHLAN) nests wrongly
  - the enclosing string-con statement's body span runs past those heads, so
  the nested walk swallowed each next site (render indentation grew to depth
  10) and the diff moved 21299 -> 21321; the extension came back out and those
  heads keep their db note.

- Word-subtraction assignments 2026-10-18: the level-up body's two asm blocks
  (the last reverse-ModRM notes in the 872Eh piece) are natural statements.
  Probe battery SB1-SB8 (probes/py/vn_subprobe.py, 7.0/7.01 identical) fixes
  the spellings: `G := G - 735 - B` compiles the artifact's `mov al,[B] ; cbw ;
  mov dx,ax ; mov ax,[G] ; sub ax,735 ; sub ax,dx`, `G := G - 2 * B - 735` the
  shl-doubled save form, `G := G - B - 735` the same two tail ops in the other
  order, while parenthesized `(735 + B)` adds before the save (SB3/SB4) and `B
  - B - 735` loads the cell twice (SB7) - all falsifying. New
  `word_sub_byte_assign` detector plus `_qualify_chunk_wordsub_sites`; BOMBKI's
  two sites convert byte-neutrally: diff tool 21299, ledger 22307,
  reverse-ModRM notes 6 -> 2 (the OBLADOWANY tail's mul-based pair remains),
  ratio pins 2630/1356 (CLI 66.0), full suite green.

- Scaled-difference subtraction 2026-10-18: the OBLADOWANY tail's mul-based
  block finished the family. The block sits in the MAIN BODY (not the
  pre-entry), so the same word_sub_mul_assign detector plus a body-path branch
  in attempt_arith renders `G019C := G019C - (G0182 - G0062) * 10;`. Probes
  WT1-WT3 (probes/py/vn_wordmul_probe.py, 7.0/7.01 identical): `(A - B) * N`
  and `N * (A - B)` compile the same `mul dx` chain with the dx-save
  subtraction, while keeping the product in a named word stores the low word
  instead (WT3). Measured: diff tool 21299 and ledger 22307 unchanged, BOMBKI's
  reverse-ModRM db notes 2 -> 0, ratio pins 2631/1346 (CLI 66.2).

- Configuration file 2026-10-18: the output decisions left the CLI. Format
  check first: `requires-python >= 3.9` rules out `tomllib` (3.11+), and a TOML
  dependency (`tomli`) buys nothing for what is a handful of sections and
  booleans - INI through configparser wins, stdlib at every supported Python.
  `tpdecomp/config.py` loads `tpdecomp.ini` beside the package (absent =
  built-in defaults), `--config PATH` replaces it (missing file = error), and
  validation reports unknown sections/keys, non-boolean flags and unknown or
  empty toolchain lists by file name; `[compiler] toolchains` feeds the ledger
  through a new `set_toolchains` (defaults lifted to `DEFAULT_TOOLCHAINS`),
  `[output]` keys feed the existing construct setters. The removed flags are
  `--no-comments`, `--conservative-bytes`, `--byte-arrays` and
  `-s/--system-names` (`[output] system_names`); mode/target flags stay on the
  CLI. Verified: the default BOMBKI single-file render is byte-identical to the
  pre-change render (cmp), fast suite 339 green, full suite 436 + 2 skipped,
  the ledger picks the configured toolchain end-to-end (`toolchains = 7.0`
  links with 7.0, the default with 7.01), and a test pins the shipped file's
  agreement with the built-in defaults.

- Exit spellings for goto-to-end 2026-10-18: first slice of the Exit work.
  Probe batteries exit_probe/exit2_probe/exit3_probe (probes/py/exit*_probe.py,
  7.01 and 7.0) pin the codegen: `if cond then Exit;` lowers to the
  jcc-over-transfer pair (`jne +2 ; eb` near / `jne +3 ; E9` far - the
  transfer's size follows the distance), byte-identical to `if cond then goto
  L;` with L the procedure's own end (YG1 == XP1); a nested if with a FAR join
  lowers the same pair (`je +3 ; E9`, ZA == ZB), while a near join keeps the
  bare two-byte jcc (XP2 vs XP3X), so only far-join sites may move to the Exit
  spelling at all. The main program's `Exit` jumps to the peeled glue's first
  byte (F5C2h here), and `$S-` no-locals procedures still get frame+epilogue
  regenerated (the plain pieces' raw frames are dropped by _mark_plain; probe
  PFRAME). Implemented: `_rewrite_exits` rewrites emitted `goto`/`if ... then
  goto` rows whose target is an exit (the plain spans' `5D C3` epilogues plus
  `split.epilogue`'s first address) and `_drop_dead_plabels` drops the orphaned
  labels; the pass runs per part after the fusions, in both render modes.
  Measured: the 27-strong main `G0564 = 'WYJSCIE' then goto LF5C2` family now
  reads `then Exit;` (the bare gotos are unchanged - none targeted an exit),
  diff tool 21299 and ledger 22307 hold, fast suite 339, full suite green after
  the cond-goto pin moved to the Exit form. Left (TODO): the free-standing asm
  pairs (`cmp/str_eq ; jcc +3 ; jmp EXIT`: 23 sites in BOMBKI's pre-entry - 16
  string heads currently rendering as far-join nested bodies, 6 numeric pairs,
  1 computed) should render as `if <inverse> then Exit;` with the body
  unindented; the nested far-join bodies need the same rewrite at their
  emission branches.

- Exit spellings second slice 2026-10-18: the asm pairs and the string heads.
  `_qualify_chunk_exit_pairs` renders num_cond's fused je-over tuples (`cmp ;
  je +3 ; jmp EXIT`) whose transfer is a span's regenerated `pop bp; ret` as
  `if <inverse> then Exit;` - the tuple's own text is the body condition, so
  the jcc is transposed to the plain `je` for the exit's inverse; the exits set
  widened from the plain-marked spans to every span with the `5D C3` tail (the
  piece bytes are verified identical, so the epilogue address is the rebuilt
  one; BOMBKI 5C40h's piece is a case in point - not plain-marked but
  byte-equal). The chunk and plain string je-over branches gained the Exit
  variant: when the transfer's target is the piece's own epilogue, they emit
  `if S = 'x' then Exit;` with the body unindented instead of the far-join
  braced body (`cond` already spells the exit condition). Measured: 13 string
  heads and 4 numeric pairs convert (BOMBKI's `if G0564 = 'WYJSCIE' then Exit;`
  rows now precede their former bodies at the outer level), diff tool 21299 and
  ledger 22307 hold, ratio pins 2621/1318 (CLI 66.5), the label-in-another
  notes 47 -> 45, `G0564 = '` tallies 336/6, fast suite 339, full suite green.
  Left: the 872Eh chain's guards (the compound if owns them) and any
  OTCHLAN-side sites the suites find.

- Begin-end elision configured 2026-10-18: the pre-entry pieces now use
  `_elide_begin_end` too (the pass was `_elide_braces`; the brace metaphor is
  gone - in Pascal braces are comment delimiters - now that the option is
  user-facing), and it became the three-state `[output] elide_begin_end` key:
  `none` keeps the block, `next-line` drops it and keeps the statement on its
  own line, `same-line` joins the statement onto its header while the result
  stays under 127 columns. The body path already had the pass (probe
  COSTBEGIN); the pieces' headers arrive already fused (`then begin`), so the
  pass learned the fused form: strip the block keyword from the header line,
  drop the closer, keep the body line - `then`/`do`/`else`/case-arm headers
  alike, and only a lone leaf statement (never an `if` with a dangling-else
  risk or an asm run). The old `goto` and `repeat`/`until` exclusions came out:
  the block is structure, `if A then goto L;` compiles byte-identically to the
  blocked form, and the bare goto row is the shape the pair fusions read; the
  pass also moved after the asm-to-goto conversion so converted goto bodies
  elide (it previously ran on the still-asm jmp lines). The same-line join
  moves the dropped line's metric facts onto the joined line (bytes, statement
  charge, references, the goto site), so the statement split meters the same
  code. Measured: the render is byte-identical (diff tool 21299, ledger 22307;
  `then begin` headers 404 -> 262, BOMBKI ratio pins 2470/1318 and CLI 65.2
  under the then-default `next-line`), the same-line mode's render links
  byte-identically too (diff tool 21299 with the mode forced; its longest line
  125 < 127), the config-default test covers the new key's choice, the switch
  test pins the `none` render (including a goto body) and a synthetic same-line
  test pins the join and its 127-column fallback, fast suite 341 green, full
  suite green.

- Probe archive 2026-10-18: every compiler probe and the analysis scripts they
  grew out of moved from the gitignored build/tmp into the committed probes/
  directory (893 scripts: the probe batteries, the survey/bisect/dump helpers,
  and the carve/, carve2/, q1probe/ and prefix_check/ batteries, which keep
  their subdirectories), so the citations in the code and these logs point at
  tracked, runnable references. Path bootstraps were rebased from parents[2] to
  parents[1] (parents[3] to parents[2] in subdirectories), the absolute
  /home/vaxquis/... prefixes made working-directory relative, the Run: lines
  re-pointed at probes/, and the archive given a final-newline/CRLF pass.
  build/tmp keeps runtime outputs and the head-baseline repository snapshot
  only; CONTRIBUTING.md gained the Probes convention and AGENTS.md points at
  it. Two pre-existing dangling citations are noted as such (LENNE/LENEQ kept
  as an analysis-log reference).

- Probe sweep and old-tree audit 2026-10-18: every sweepable probe ran in
  bounded batches (the new `probes/run_py_probes.py` meta-probe: 150 s budget,
  120 s per-probe cap, process-group kill, append-only results under
  build/tmp/_probe_runs/). 886 sweepable after quarantining the seven in-place
  experiments: 788 pass, 98 fail: 63 stale against internal APIs that moved on
  (Insn attrs, tuple arities), 12 need one-off intermediates (restored from the
  old tree as inputs), 7 need arguments or an external PascalTools bug suite, 4
  stale relative imports, 14 other (one interactive DOS patch experiment times
  out by design). Five in-place experiment scripts that patch tracked files
  (mig2_survey, migrate_fixtures, replace_asm_block, replace_emit_span,
  move_test, rte200_write, rte200_crt300) are quarantined under probes/_wip/
  and skipped by the runner (later renamed probes/py/rte200/, which drops the
  sweep skip; see the entry below); shiftprobe's working dir moved to
  build/tmp. Sweep outputs: only ~94 persistent files regenerate (compiled
  cases live in transient TMPDIRs), so the old build/tmp2 tree's 2902 files
  break down as: 402 head-baseline snapshot, 159 pytest temp, 33 __pycache__,
  ~155 mkdtemp leftovers, ~660 one-off shell captures (.txt/.log/ .out/.diff),
  ~220 old case sources, 32 old binaries, 7 stale WIP patches, 11 pickles -
  plus the two vision docs, now archived under docs/visions/. 363 files exist
  in both trees: 337 byte-identical, 26 rebuilt artifacts differing because
  they were captured before this session's emission work.

- Output defaults 2026-10-18: the shipped `tpdecomp.ini` now spells
  `system_names = yes` and `elide_begin_end = same-line` (the writer's
  settings, adopted as the project defaults), and the `Config` field defaults
  and the reconstruct module default follow, so a checkout without the file
  behaves the same; the README snippet and the implemented-features entry
  agree. System names add comment text and the join is spelling, so the byte
  gates hold (diff tool 21299, ledger 22307; the `then begin` tally stays 404
  -> 262); the layout pins moved instead: BOMBKI ratio 2180/1318 (CLI 62.3),
  the longest line 125 < 127 (the wrap test now allows up to 126), bare-goto
  counts taken anywhere on the line 7 (BOMBKI) and 140 (OTCHLAN; 131 standalone
  under `next-line`, the join adds five more), WriteLn 615, word stores 226
  (G01D6 91), unit calls 168. The CLI bundle-vs-API test builds its expected
  render with `far_names=load_system_symbols()`, the way the CLI calls the API;
  the only mark of the names in the bundle here is the symbol-note header.

- Visions archived 2026-10-18: the construct visions moved from docs/ into
  docs/visions/ (vision_292d_andchain.md, vision_872e_dispatch.md) and the
  three routine visions left build/ for the same directory (P1233.Pas.vision,
  P64C5.Pas.vision, PRNDSUB.Pas.vision - the skill's hypothesis-first files for
  those routines, kept as written). Citations repointed (CONTRIBUTING docs
  list, TODO, the reconstruct/disasm docstrings, vn_chain_probe), and the
  probe-archive bullet's "archived under probes/" corrected to the new home.

- Probes reorganized 2026-10-18: the Python probes moved from probes/*.py into
  probes/py/ (the batteries keep their subdirectories: carve/, carve2/,
  prefix_check/, q1probe/, rte200/); the batch runner stays at
  probes/run_py_probes.py. Every moved probe's bootstrap gained the extra level
  (Path(__file__).resolve().parents[2]), the Run: lines and all citations in
  shipped code, tests and docs were repointed (the stale build/tmp/*_probe.py
  references fixed too), and the sweep record's keys were migrated in place.
  893 probes: the 7 in probes/py/rte200/, the renamed former probes/_wip/
  quarantine, are the only unrecorded ones - without the underscore skip a
  sweep now runs those one-shot patch scripts, which rewrite tests/ and
  tpdecomp/unit_reconstruct.py.

- Pascal corpus rebuilt 2026-10-19: the probes/pas repairs now keep the probes'
  references instead of removing what broke, with the missing fixtures rebuilt
  (probes/pas/README.md records each one). Restored in place: `uses TPD0004;`
  (b1/HELLO.PAS), the recreated test-141 bundle X.PAS, the `{$L ...OBJ}` +
  `external` declarations of tmpyyekx71u A/B, tmp7drzzp28/B, tmptnp71ggr/B
  (interface `far`, implementation `external`) and tmpajra8hwp V/W, plus the
  q1probe AB_nolabel_main externals. Rebuilt: the TPD0004.PAS/OBJ pairs of both
  bundle renders (reconstruct_bundle on tests/fixtures/tp70/ HELLO.EXE and on
  x.exe rebuilt from the corpus x.pas; those fresh renders match the corpus
  files up to the EXE name case, which confirms the provenance); minimal BINOBJ
  objects for the A/B/V/W and q1probe B externals
  (tpdecomp.omf.make_binary_object, `ret`/ `retf` bodies - the original object
  bodies are not preserved); q1probe unit B (Sum data cell + Q2 object public;
  the main's `{$L B.OBJ}` line is restored); a source Crt1 stand-in and the
  FRMU partner of frm_prog.pas (open arrays plus the S20 alias: TPC 7.0 rejects
  `string[20]` parameters with Error 89 and bound array parameters with Error
  54, and the frm probe's draft header spells both). TPC's external rules,
  pinned by a seven-source falsification matrix: `external` in a unit interface
  is Error 73; a program-level `external` resolves only against objects linked
  by the program itself - unit publics fail whether they carry bodies or sit on
  a unit-linked object (Error 46) - and the decompiler's minted units already
  follow the legal shape (build/OTCHLAN.EXE/ _Crt1.PAS: interface `procedure
  ClrScr; far;`, implementation `external`). The corpus harness
  (build/tmp/verify_pas_corpus.py) drives 12 DOSBox sessions over all 69
  sources plus the 9 object fixtures: 0 missing artifacts, ~5 s wall.

- Pascal corpus committed 2026-10-19: probes/pas (69 sources, nine rebuilt OBJ
  fixtures and its README) is tracked, the corpus harness is promoted to
  probes/py/verify_pas_corpus.py (12 DOSBox sessions over the corpus, 0 missing
  artifacts) and recorded by the sweep runner, and the former probes/py/rte200/
  quarantine is dropped - its one-shot patch scripts rewrote tests/ and
  tpdecomp/unit_reconstruct.py when re-run. Corpus sources are stored LF-only
  (the DOSBox compile re-adds CRLF); the two TPD0004 objects keep their binary
  CR bytes.

- Probe-sweep input hygiene (2026-10-19): the one-off-intermediate bucket is
  closed. Fixed green: the three vsec probes and rte200_meta (their restored
  build/tmp inputs are back), carve2/census (it read REBUILT.EXE from the probe
  directory, but its sibling diag.py writes build/tmp/carve2/REBUILT.EXE - the
  path now matches and the producer is named in the docstring), frm_log
  (frm_prog.pas restored under build/tmp from probes/pas/other), relist_compile
  (the "relist" is the `de.py --only-main -o` single-file render:
  OTCHLAN.relist.pas regenerated, the stale BOMBKI one refreshed, recipe in the
  probe), and run_probe (it hardcoded build/tmp/rebuilt-BOMBKI.EXE, a one-off;
  it now picks the newest full-bundle build among
  rebuilt-BOMBKI.EXE/BOMBKI_rebuilt.EXE/rebuilt_bombki.EXE/
  bombki_current_rebuilt.EXE and treats the single-file render as a last
  resort, since that one has no unit init and cannot show the defect). The
  eight stale toolchain paths of bp70battery/ctx/form/shapes/shift and
  bpl_dump/frames/ stackcheck now point at the vendored tools/tp70 exactly like
  bp70range (bp70form also pinned it in an assert); all eight pass. Six applied
  one-shot scripts left the sweep by rename to `_`-prefix, because they rewrite
  tracked files when their condition matches: the source splices
  _stage2_rewrite/ _stage10_rewrite (anchors consumed;
  build/tmp/stageN_newcode.txt stays as the re-application recipe) and the
  analysis-log one-shots _dedup_log/_drop_r200/_fix_conflict/
  _fix_r200_conflict; rte200_write had already gone with the quarantine. The
  runner gained `--only REL...` (rerun exactly the named probes, recorded or
  not).

- System stub status (2026-10-19): the three remaining `call TPDR1C71 + 09D7h`
  sites (str_eq; ledger {"09D7": 3}) now have a proven source form, and the
  measured blocker is not the form. STREQIF (probes/py/streq_if_probe.py) banks
  the lowering on both 7.0 and 7.01: keeping the compare as the if head and
  emitting the flags consumer's whole tail as the then-body is byte-identical
  for both residual shapes - `if S = 'lit' then asm cmp word ptr [W],0; jg L
  end;` emits `str_eq ; jne +7 ; cmp ; jg +1C` (the game's 0xF1BE shape, no
  terminal jmp), and `if S = 'lit' then asm db 0E9h,.. end;` emits `str_eq ;
  jne +3 ; jmp` (the two F5C2 tails). The old "awaiting a source form" reading
  (ANDGOTO/ANDNEST) holds for the `and`-form and nested-if forms only. The
  blocker is the body literal pool: the sites reference the main body's pooled
  copies ('WYJSCIE' at 0x8CD8, 'POWROT' at 0xAEFC), and the existing body split
  makes TPC hoist per-piece pools instead - measured by POOLDRIFT
  (probes/py/pool_drift_probe.py) on a current rebuild: 'POWROT' moves 0xAEFC
  -> 0x8DCA and 'WYJSCIE' 0x8CD8 -> {0x8BAE, 0x994C} (one copy lost, an extra
  gained). That is the 8C00h-0xBD00h layout reorder item (split pieces each
  hoist their own literal pool, so EXIT/MODE/WYJSCIE runs repeat); until the
  cuts land the pool copies where the original has them, converting the three
  sites cannot be byte-exact, so the TPD1C71 PAS+OBJ pair stays linked and
  demand stays 3.

- Probe-sweep recount (2026-10-19): 883 archived probes, 805 pass, 78 need
  attention - 66 target internals that moved on or now take different arguments
  (16 import-level, 29 call/attribute shapes, 17 missing CLI arguments, 4 other
  shape breaks), 3 use relative imports, 6 record a negative result by design
  (rc=1 plus the compiler/scan message: gotounit_probe, nearjmp2/3/ 7_probe,
  region02, whilebrk_probe), 1 scans a source pattern that moved (del_fb), 1
  needs the external PascalTools bug suite (bunits), 1 (rte200_ctbppat_run)
  exceeds the per-probe cap by design. The 16 re-runs are recorded in
  build/tmp/_probe_runs/results.tsv.

- Pool/cut layout landed; BOMBKI main byte-identical (2026-10-19): the main
  block renders as one inline statement part beside the 19 framed pre-entry
  span procedures (`_BODY_TARGET = 36600.0`, from the INLINE124 measurement
  ~31755 against the model 35605 and the old 32759 envelope; the earlier
  two-part shape and the `forced body merges Error 124` verdict are
  superseded). Supporting changes: * body_cond_drops: the body is built before
  the pre-entry lists, and a body literal record drops only when every body
  `mov di` namer lies in converted ranges and no pre-entry namer exists. The
  643-byte duplicated db run and the flipped `{$S-}` transitions resolved (the
  render needs no stack-check toggle now). * STREQIF raw-tail ifs: `str_eq_cmp`
  accepts a cross-unit System call, and a raw call whose tail is the flags
  consumer renders as the `if` head plus the raw tail
  (probes/py/streq_if_probe.py, re-run clean: five forms dumped under 7.01,
  exit 0). The last three `call TPDR1C71 + 09D7h` sites convert, so the phantom
  text demand ledger is `{}` and the ratchet reads 0. * begin-block auto-calls
  also count assembler-text piece names. * `_convert_cross_chunk` takes the
  `_piece_entries` starts captured before `_mark_plain`: a call into a
  frame-dropped piece entry (the 4F53h piece, eight sites in piece 10) no
  longer falls to db data, the piece is named as a declared procedure (`call
  TPD_CODE_PREFIX_0A`), and the begin-block auto-call disappears - the last 3
  bytes (and their 24 displacement knock-ons). Trial-link gate
  (probes/py/gate_bombki.py metric, TPC 7.01 under dosbox-x, relocation words
  zeroed on both sides): BOMBKI main 62928 bytes, ratio 1.000000, 0 diffs, 3282
  masked. This is a reloc-masked comparison, not file identity: a raw compare
  of the rebuilt EXE against the original still differs in 42042 of 141264
  bytes - 36637 in 129Dh..1BC4h and 1181 in 1BC4h..1C0Fh from the
  TPD129D/TPD1BC4 paragraph swap, 4046 in the MZ relocation table, 157 in the
  main and 21 in TPD0F5D (segment words into the swapped blocks); Crt, System
  and the filler match exactly. So the segment contents are exact but the file
  is not byte-perfect yet; the link-order item stays open. pool_drift_probe
  reports no drift: WYJSCIE 0x8CD8 and POWROT 0xAEFC are single copies at the
  original offsets in the rebuilt image. OTCHLAN trial-link gate, scoped: not
  byte-identical before or after (HEAD rebuilt main 53296 against 53168, ratio
  0.8497, 16004 diffs; with the landed layout 53216, ratio 0.8477, 16200 diffs)
  - the rebuilt surplus shrank by 80 bytes, and the remaining OTCHLAN diffs are
  open, not claimed. Pins re-measured for the landed render: BOMBKI.PAS ratio
  (2197, 1354), bare gotos 9, G0564 `=` 322 / `<>` 23, db-transfer notes 69 (55
  jmp, 14 conditional jumps), label declarations 15, phantom system calls 0,
  demand `{}`. The pre-entry high-byte pin moved from `0E0h` to `0FFh` (the
  0E0h run was the converted call's data), and the comment-free render keeps
  the stubs' `{$L ...OBJ}` directives (no `{$S}` toggles are emitted). Source
  hygiene: `tpdecomp/` no longer names a test executable, its unit paragraphs
  or a `game XXXX:YYYY` citation; those spellings live in tests, probes and
  docs only. Smoke: `de.py tests/BOMBKI.EXE --only-main -v` 1.6 s (baseline
  13.0 s; the one-part body removes the per-piece splitter cost), OTCHLAN 4.4 s
  (baseline 5.1 s). Fast suite: 341 passed, 99 deselected (pin updates above).
  `git diff --check` clean. Probes: pool_drift_probe and streq_if_probe re-run,
  inline124_probe updated to the landed cap (no re-measurement claimed).
  Slow-suite realignment: the trial-link bundle test now follows the landed
  link. The System paragraph resolves to the toolchain's own `System` segment
  (nothing names the stub's publics, so its OBJ segment is not pulled in; the
  code is the same stock System, compared over the whole original segment
  window with relocation words masked), the supplied units take their original
  paragraphs again (0F5Dh/129Dh/1BC4h/1C71h), and the string-if tallies move to
  322 `=` / 23 `<>` (233 converted body sites); the CLI high-byte pin moves to
  0FFh like the render test. `test_cli` and the round-trip, stability and
  determinism slow checks pass. Further slow pins realigned: the
  chunk-procedure metric test drops its bare `assembler;` form check (the
  pieces render as framed procedures now), the far-name proof moves to the
  OTCHLAN render (BOMBKI's raw System calls all convert; OTCHLAN still carries
  1546 raw `lcall` notes, named at 0x1BAEh/0x530h in the proof), the P-call
  test drops the archived splice header and pins six `+ 31h` calls, the CLI
  metric row moves to 2197/1354/61.9 with TPD129D at 12E8h, and the OTCHLAN
  Crt1 ledger row pairs at 1B52h (the main segment's 80-byte shrink). Full slow
  selection: 16 static slow tests and 73 DOSBox slow tests pass (one skipped;
  the two signature-extraction CLI tests were not run).

- BOMBKI whole-image identity 2026-10-19: the rebuilt EXE now matches the input
  file byte for byte. Raw compare: 0 of 141264 bytes differ, on both build
  paths - `tpc /M` through the CLI ledger and `compile_all` through the
  trial-link test. The former 42042-byte difference was link order, not code:
  the var carve hosted the shared data block in 129D (the unit with the most
  references), so 1BC4's single cell reference (G0664) added a uses edge from
  the later unit to the earlier host and TPC linked 1BC4 before 129D (the
  129Dh/12E8h swap). Rule, from the archive probes plus today's MAP runs: the
  program links first, units in reverse `uses` order, implicit System last
  (LINKORDER), and a unit naming another compiles after it, so the user links
  before the used unit (the ORD probes' user-first reading). A direct test
  confirmed the coupling: adding the opposite edge (129D implementation-uses
  1BC4) left the MAP unchanged - with both directions present the binding edge
  is the one already there, so the order cannot be flipped by adding uses. Fix:
  `_var_carve_partition` hosts the whole shared range in the last candidate in
  fixed segment order (`max(ordered)`), not in the most-referenced unit. Every
  generated uses edge then points forward, the host declares cells only earlier
  units reference (the original's own irregularity: its last data block belongs
  to a code-only unit), and the empty earlier blocks leave the DGROUP tiling
  exact. Docstrings and the call-site comment now record the slot rule; the
  host-lump fallback paths are unchanged. Evidence: MAP order
  0F5Dh/129Dh/1BC4h/1C0Fh/1C71h; ledger rows all 0 reloc-masked diffs at the
  original paragraphs (BOMBKI 62928 bytes, TPD0F5D 13312 at 0F5D, TPD129D 37488
  at 129D, TPD1BC4 1200 at 1BC4, Crt 1568 at 1C0F, System 3456 at 1C71);
  `build/tmp/rebuild_raw.py` raw cmp 0/141264 in 5.4 s. Pins refreshed:
  TPD129D.PAS ratio (2346, 0), TPD1BC4.PAS (199, 0), shared cells
  `TPD1BC4.`-qualified in guests and the main, single-line until count 9 -> 4
  (prefix-driven wraps), the CLI row's paragraph 129Dh; the trial-link ordered
  pin is [3933, 4765, 7108, 7281] and the test now ends with a whole-file
  equality assertion. OTCHLAN's pins are unchanged (its carve still rejects and
  runs the host-lump shape). Suite: `pytest -m ""` 438 passed, 2 skipped.
  Smoke: BOMBKI `--only-main` 1.4 s (baseline 13.0 s), OTCHLAN 3.8 s (baseline
  5.1 s).
- Probe archive green (2026-10-19): the upkeep bucket is closed. A `--force`
  sweep of the current archive (875 probes) passes; the input-dependent probes
  were also re-run against an empty build/tmp in a fresh copy to prove they
  regenerate or skip. The triage and fixes:
  - API drift (the "target internals moved" majority): probes now follow the
    current shapes - _asm_groups' third return value, _SpanCtx.run_order (not
    .run), UnitString records from unit_strings, _var_items' (kind, offset,
    size) tuples, _splice_pre_entry_unit_spans' (applied, headers, bases),
    recover_params' (slots, reason), _unit_caller_shapes' pops callback,
    TPD_CODE_PREFIX_nn procedure names, and indented `asm`/`end;` listing
    lines. Monkeypatch wrappers forward *args/**kwargs, so the extra split/body
    arguments keep flowing.
  - Missing inputs: hand-saved artifacts are regenerated on demand -
    single-file renders (_render.py), bundle rebuilds (_rebuilt.py), the
    local-layout/short-string/variable-section source batteries
    (_local_layout_src.py, _shortstr_src.py, _vsec_src.py), the
    carve/carve2/prefix_check bundle snapshots, and the
    var_gen/param_compile/reloc-list producers. Probes whose inputs are one-off
    or external print the missing producer and skip (rte200 downloads via
    _rte200.py and its archive extraction; shiftwork/cycprobe sources that were
    never archived).
  - Recorded negatives now assert the expected outcome and exit 0:
    gotounit_probe, nearjmp2/3/7_probe, region02 and whilebrk_probe
    (compiler/shape messages), and ab_vars (the var section is mandatory since
    globals render by name, so stripping it must trip Error 3).
  - Missing CLI arguments got documented defaults, usage exits or producer
    fallbacks. Applied one-shots that rewrite tracked files left the sweep by
    rename (_del_fb, _rewire_emit, _reinsert_entry, _fold_log, _rebase_todo,
    _insert_vars); the three stale reconstruct.py snapshots
    (reconstruct_backup, recon_near_backup, reconstruct_calls_before) were
    deleted - they were byte copies of old modules, not probes.
  - bunits compiles the vendored probes/pas/bunits/70 corpus instead of the
    absent /home/vaxquis/PascalTools suite. rte200_ctbppat_run declares
    `probe-timeout: 300`; the runner honors that docstring line (capped at 600
    s) for batteries that legitimately run several bounded emulator sessions.
    The sweep record is build/tmp/_probe_runs/results.tsv.
- CLI shim grading + byte-perfect report 2026-10-19: the System stub's demotion
  check now follows its stated pin rule. Only linked-OBJ OMF externals pin a
  System-kind unit: source-emitted units' original relocation words are
  documentation (their converted statements resolve against the implicit unit),
  and the system segment's own relocations are internal far calls. BOMBKI's
  zero-demand shim now demotes to the `_TPD1C71` doc-only pair (the main's uses
  edge is stripped), and the rebuilt EXE stays byte-identical: raw compare
  0/141264 on both build paths. Because BOMBKI now links no OBJ at all,
  `compile_all`/`compile_make` key `/GD` on `objects is not None` (an empty
  object dict still wants the linker MAP), which keeps the ledger and the
  trial-link test supplied. Ledger: link-only rows carry no reloc tally (None,
  printed as a wide `-`); the demoted System stub keeps its original segment
  but pairs with nothing (the implicit System keeps its own link-only row); the
  new `stdlib_shim` helper classifies demoted vs linked stubs (patched renamed
  units are real units, not shims). CLI coloring: a still-linked shim filename
  is red, the System shim's reloc cell inverts (x/0 green, x/non-zero red),
  every demoted stdlib row and the implicit System row paint entirely white
  (cells and marker), and every `<100%` `%pas` cell is red (100.0 stays green,
  dashes neutral). A byte-identical link prints `Decompiled byte-perfect.`
  after the ledger in the regular clean green (no rainbow, no digest text on
  screen) and writes two lines to `byte-perfect.txt` (SHA256 EXE source /
  SHA256 EXE decomp, no ANSI codes); a non-perfect or ledger-less run removes
  the stale file. OTCHLAN re-checked: its foreign-build System shim stays
  pinned and linked, so `TPD1BAE.PAS` now paints red with a red 7/7 reloc cell
  while `_TPD1B44.PAS` (demoted Dos) and the implicit `System` row are white;
  no byte-perfect line (the rebuilt main still differs). The two TP-7.0-only
  DOSBox tests (the native WriteLn literal record and the BOMBKI named rebuild)
  now pin their compiler via indirect `tp` parametrization instead of shipping
  5.5 skip variants, so the full suite reports no skips. Pins and tests:
  `_TPD1C0F` ratio 25 -> 24 after the uses strip (the main and both game units
  drop the stub from their uses clauses); `_TPD1C71` bundle names, the
  trial-link System mapping/pin, ledger rows and the CLI ratio test updated;
  new `test_stdlib_shim_classification`,
  `test_bundle_table_grades_stdlib_shims`,
  `test_bundle_table_marks_partial_pas_red` and
  `test_byte_perfect_report_green_message`. Probes `dropfull`/`dropphantom`
  rebuilt from the demoted stub (their 1869-ref premise retired) and pass; a
  targeted sweep of the 49 bundle-compiling probes ran 47 clean, with
  `carve2/diag.py` tripping its now-stale "at least one diff range" premise
  (BOMBKI rebuilds 0 diffs) and `param_roundtrip.py` missing the `PARAM.EXE`
  producer that a full alphabetical sweep runs first. Suite: `pytest -m ""` 442
  passed, no skips; fast 345 passed, 99 deselected. Smoke: BOMBKI `--only-main`
  1.9 s (baseline 13.0 s), OTCHLAN 4.4 s (baseline 5.1 s). `git diff --check`
  clean.
- Probe archive scope 2026-10-19: dropped the 394 probes that strictly depend
  on the two test images (BOMBKI.EXE, OTCHLAN.EXE): every probe that reads
  `tests/<game>.EXE` directly; the `_render`/`_rebuilt` helpers that produce
  full-bundle renders and rebuilds for them; the probes that loop over the two
  images (alignscan, frame_scan, linecosts, otchlan_tax, preentry_frames,
  preentry_nearcheck, report_check, report_check3, shbytes_state, strforms,
  strrefins, strrefs, tiling_cal, corrected) or consume those helpers (align,
  bytecmp, fidelity, dissect, full, roundtrip, branch124, chunkbis2,
  chunkbisect, refs124); and the transitive dependents (`bisect_015f` imports
  `dbg_015f`). The archive keeps the 499 synthetically driven compiler probes
  under `probes/py/`; a docstring mention of a game site is not an input
  dependency and stays. `probes/py/carve2/` was left empty and is gone. This
  entry and earlier ones still name dropped probe files as historical evidence.
  The five `tpdecomp` docstrings that cited dropped probes, `TODO.md` and two
  test docstrings lost the dead paths, and `CONTRIBUTING.md` now states the
  scope rule. All remaining probes byte-compile, a targeted sweep (linkorder,
  param_compile + param_roundtrip, stackcheck, sysdrop, vn_subprobe, vsec) ran
  7 clean, and the fast suite is unaffected: 345 passed, 97 deselected.
- Per-owner var carve 2026-10-19: `_var_carve_partition` now partitions the
  unit-side data items into one contiguous block per candidate unit in
  data-segment order (ascending paragraph, the reverse of the main's uses list;
  the transitive LINKORDER case confirms unit-internal uses do not change that
  order). A dynamic program over (unit, item) boundaries minimizes each
  reference's cost - 0 on the consuming unit, 1 through an existing uses edge,
  2 through a new forward edge - and, on ties, referenced cells declared in a
  unit that does not consume them. New var edges are allowed only from an
  earlier consumer to a later owner and only when they close no cycle; they are
  applied after the var evidence and layout sweeps, so the 1BC4 host-cycle
  filter keeps reading the original code dependencies. `VarCarve` carries the
  segments and edges; the historical single-host carve remains the fallback.
  `reconstruct_linked_unit` now takes a per-offset `name_prefix`: an owner's
  own block and any block it uses render bare, while the full name map still
  covers foreign cells (the legacy path keeps its uniform host prefix). The
  main passes `global_unit=None` for the per-owner carve and declares only its
  below-cut extract. BOMBKI: main 0050h..017Dh, TPD129D 017Eh..0663h, TPD1BC4
  0664h..08A1h, TPD0F5D empty. 1BC4's lowest reference at 0664h forces the
  suffix into its own block because 129D gains the forward edge to 1BC4 and the
  reverse edge would cycle; 0F5D reads both through its uses. Every data
  reference is undecorated (no `TPD1BC4.` qualifier anywhere in the bundle).
  The rebuilt EXE is byte-identical (0 of 141264 bytes differ, 2026-10-19).
  Pins moved: main ratio 2197 -> 2163, TPD129D 2346 -> 2457, TPD1BC4 199 -> 71,
  main percentage 61.9 -> 61.5; text pins for the old prefixes, folded until/or
  headers, and the B024C declaration file updated. Fast suite 345 passed, 97
  deselected (72.13s); full suite 442 passed (183.87s); BOMBKI `--only-main`
  smoke 1.4s (1.61s wall), with the byte-perfect bundle test green in the same
  run.
- Variable typing defaults 2026-10-19: word references now default to Integer;
  Word is emitted only for airtight unsigned use (a direct `cmp word ptr [X],
  imm` feeding ja/jae/jb/jbe, a load feeding `xor dx,dx`, or an unsigned
  mul/div word-memory operand), with signed evidence (jl/jle/jg/jge, cwd,
  imul/idiv) outranking it when both appear. The evidence spans the main stream
  and the decoded unit spans (`kind_code` in `_var_items`), and
  `refine_global_items` now receives the same airtight unsigned set so
  unit-evidenced filler cells with only store/copy/Random shapes carve Integer
  rather than Word; `word_cells=None` keeps the old caller-supplied kind for
  low-level callers. Scalar byte cells now default to ShortInt: ties and cells
  with no signedness evidence no longer fall back to Byte; only strictly
  stronger unsigned evidence does. Unreferenced holes inside a scalar byte run
  stay fillers (main or unit-side byte references keep a cell named), which
  turns BOMBKI's 025Ah from `B025A: Byte` into `F025A`. ShortInt equality
  constants past 0x7F are spelled signed (`B0262 = -125`) instead of casting
  the variable (`Byte(B0262) = 131`); both compile to the same cmp imm8/je.
  BOMBKI bundle: 0 Word declarations (was 13), 0 `Byte(...)` casts, F025A
  filler; rebuilt EXE byte-identical (0 of 141264 bytes differ, 2026-10-19).
  Single-file section: 95 Integer, 22 ShortInt, 2 LongInt, 2 string, 3 Text, 12
  fillers, no Word or Byte. Pins updated (G01BA/G01BC/G0214 Integer, OTCHLAN
  G31E4/G586A/G586C and G00C4 Integer, refinement test now checks the
  word_cells default; new BOMBKI typing pin). Fast suite 346 passed, 97
  deselected (71.17s); full suite 443 passed (202.07s); BOMBKI `--only-main`
  smoke 1.6s (1.76s wall), OTCHLAN 4.1s (4.39s wall); `git diff --check` clean.
- Variable filler config and alignment-padding drop 2026-10-20: `[output]
  unused_byte_type = shortint | byte` (shortint selects ShortInt, the default;
  byte selects Byte) spells one-byte unreferenced fillers; the choice is
  layout-neutral (both kinds occupy one byte, alignment 1). `[output]
  drop_padding = yes` (default) removes only exact TPC alignment fillers, and
  only when every emitted `.PAS` file is asm-free; all other F fields stay. A
  one-byte filler at an odd offset directly before an even-aligned item (Word,
  Integer, LongInt, Pointer, String, Text, or a 2+-byte array) is marked `{
  unreferenced gap at ds:XXXXh; possibly padding }`; when the project gate
  passes, the declaration is dropped and TPC regenerates the same pad. The
  bundle gate builds its blocks from the main's below-cut extract and each
  carved unit range; bundle main renders pass `drop_padding=False` so the
  project-wide gate, not the main alone, decides. Probe probes/py/pad_probe.py
  (7.0 and 7.01): byte scalars and `array[0..0]` pack at odd offsets;
  `array[0..1]` pads to even; Word/Integer/LongInt/String/Word-pad start even
  and LongInt is even, not four-aligned; compiling with and without a one-byte
  filler before a Word, before a string and before a unit string gives
  byte-identical EXEs (unit pair included). TPC 5.5 gives the same
  with/without-filler equality for the program pair. End-to-end PADW1 (7.0 and
  7.01): reconstruct models B0050/F0051/G0052; the default render drops F0051
  and the recompiled EXE matches the original; `drop_padding = no` keeps the
  annotated `F0051: ShortInt; { ...; possibly padding }` and recompiles
  identically. BOMBKI fillers: F0064/F0072 are 2-byte Integers at even offsets
  (no pad), F025A is a 1-byte filler at even 025Ah before a ShortInt (no pad),
  F0263 is the 1-byte pad at odd 0263h before the string at 0264h, and F0364 is
  a 512-byte array before the string at 0564h. Only F0263 exactly matches TPC's
  pad, so F0263 is the sole declaration that would be dropped if BOMBKI were
  asm-free and byte-perfect; the current render keeps it as `F0263: ShortInt; {
  unreferenced gap at ds:0263h; possibly padding }` because BOMBKI still
  contains asm. Rebuilt BOMBKI EXE byte-identical (0 of 141264 bytes differ,
  2026-10-20). Probe archive: the Python probes that read external PAS sources
  (manual_compile, markrun, cyc_make, bunits, frm_log, frm_run, check_frm,
  verify_pas_corpus, rerun, q1probe/proberun{,2}) and the probes/pas README are
  removed; probes/py keeps only self-contained probes. Tests: fast suite 348
  passed, 101 deselected (72.87s); full suite 449 passed (193.55s); BOMBKI
  `--only-main` smoke 1.5s (1.61s wall), OTCHLAN 3.8s (3.98s wall); `git diff
  --check` clean.
- TODO cleanup 2026-10-20: `TODO.md` now lists open actions only. Removed
  completed narration already recorded here and in
  `docs/implemented-features.md`: the Exit conversion families, the 872Eh
  or-of-ands and mixed and-chain renders, near-jump string-head handling,
  `word_sub_byte_assign` and scaled subtraction, byte-variable arithmetic,
  caller-locals and entry-program landings, splice counts/probe results, and
  the global-word evidence scrub. Kept the open blockers (plain-piece LongInt
  ifs, remaining near-ptr sites, OTCHLAN entries/image/System, pseudo-unit
  rows) and condensed the future goals. The multi-pass refinement-loop goal was
  dropped: the implementation already runs its refinement stages internally
  behind a single-pass external API, so a separate scored outer loop is not
  queued.
- Unit table sweeps and callee results 2026-10-20: `sweep_table_uses` now
  recognizes the word-counter shl chains (`mov di,MEM` then repeated `shl
  di,1`) and the factor-three `mov si,di ; shl di,1 ; add di,si` spelling, with
  explicit `add di,BASE` and folded-base uses; probes W3/W4/W5 in
  `probes/py/tableidx_probe.py` pin the shapes on TPC 7.01.
  `sweep_table_bounds` accepts word compares against global counters. Record
  anchoring now takes each use's enclosing loop bound (`_loop_bound_after`)
  instead of the per-counter global maximum: main's 0x58CA becomes a
  nine-element, two-Word record table rather than a 41-element overlay running
  into unrelated variables. The layout is not carved yet (its extent still
  crosses existing integer cells), so bundle bytes do not move. The unit
  backend also reads recovered Word results for same- and cross-unit callees
  with one Word argument, rendering `W := P(N) + C` over the shared
  `random_call` grammar (probe SIGCALL). OTCHLAN 0D57:5513 now renders
  `TPD0CFB.G31DC := P66A7(7) + 80;` in the parked audit source; 55CA still
  fails the run-order gate on its pointer-table/string chain, so the unit
  census stays 41/49, 10/15, 8/11 and the linked bundle remains byte-identical
  (`test_otchlan_bundle_links_split_units`). Gates: fast 348 passed/101
  deselected (71.01s), full 449 passed (195.49s); BOMBKI `--only-main -v` 2.0s,
  OTCHLAN 4.9s; `git diff --check` clean.
- Boolean-result functions 2026-10-20: the exit idiom `mov byte [bp-N],1/0 ;
  ... ; mov al,[bp-N]` now declares `Boolean`, matching probe FB added to
  `probes/py/funcres_probe.py` (both immediate stores and the AL reload; a
  one-sided 0/1 body stays a procedure). OTCHLAN 13ED:3645 (`P3645(A0: string;
  A1: string)`) declares Boolean in the parked audit source; 13ED:3767 and
  17C6:0386 match the same exit structure. A then-if row for `call P; or al,al;
  je/jne` was tried and withdrawn: every observed P3645 site's body contains a
  transfer past the join (0D57:0C13/0FC7/3F97, 17C6:1570/1AD0/273F), so
  `check_then_body` rightly declines and the sites stay BASM. Unit census and
  linked bytes are unchanged (41/49, 10/15, 8/11). Fast suite after the
  withdrawal: 348 passed, 101 deselected; `git diff --check` clean.
- String-call chain operands 2026-10-20: 0D57:5A1A copies G15DA to a temp,
  calls the same-unit string function P6912 at 5A35 on a Word (hidden result
  pointer left on the stack by `retf 2`), appends `;`, and assigns back.
  `str_expr_append_calldef` now parses the hidden-result arm plus user args
  plus the call, then requires the append core; `str_expr_chain` threads the
  part as `("callsrc", target, args)` and the row renders `P6912(L1026)` with
  the callee's declarable slots. The game assignment is `TPD0CFB.G15DA :=
  TPD0CFB.G15DA + P6912(L1026) + ';';` in the parked audit source; 0D57 rises
  41/49 -> 42/49. Linked bytes are unchanged because the unit still has failing
  spans. Probe R2 in `probes/py/funcresult_probe.py` compiles `D := S + F(X) +
  ';'` to the same copy definer, call result, append, literal, append, and
  insert sequence, and unit probe UC1 in `probes/py/uncchain_probe.py`
  reproduces the `push cs` plus near-call form before the same append core;
  synthetic test `test_calldef_append_chain_renders_call_result` plus game
  anchor `test_calldef_append_chain_game_site`. Gates: fast 349 passed/102
  deselected (70.52s), full 451 passed (206.49s), OTCHLAN split-unit link 1
  passed (11.94s); smokes BOMBKI 1.4s, OTCHLAN 3.9s; `git diff --check` clean.
- 5DCF append-first falsification 2026-10-20: 5DCF opens its live accumulator
  chain with `str_append` (no copy definer), so a row for `D := D + ...` was
  tried. Live-accumulator probes do not reproduce it: Q4 (`S := S + 'xy'`,
  local), Q6 (`E := D + 'xy'`, value param), and Q7 (`E := D + S + 'xy'`, two
  params) in `probes/py/strexpr_probe.py`, plus UC2/UC3/UC4 in
  `probes/py/uncchain_probe.py` (unit value/var params and a var-self
  assignment), all emit `str_copy` into a temp first, then append, then insert.
  UC2 and UC4 also do so under TPC 7.0; UC4 does so under 5.5. The trial row
  matched only its synthetic shape, left the census at 42/49, and was
  withdrawn: 5DCF stays BASM until a source form reproduces append-first or the
  bytes prove non-TPC. Gates: fast 349 passed/102 deselected (95.11s), full 451
  passed (218.56s); `git diff --check` clean.
- Scaled table sources 2026-10-20: 0D57:1F43 appends `G457B[L1038 - 200]`
  (stride 31, string[30]) to a literal copy and inserts into A0.
  `str_table_arm` recognizes the Word/byte counter, optional lower-bound `sub`,
  stride multiply, base add, and DS arm; `str_expr_append` returns the
  `("table", space, id, adjust, factor, base)` part and the row resolves it
  through `table_layouts` plus the carved `G457B` variable. Probe W6 in
  `probes/py/tableidx_probe.py` compiles `S := '*' + T[I - 200]` to the same
  copy-definer/table-source/append/insert sequence. The span's stray literal
  disappears; 0D57 rises 42/49 -> 43/49 and linked bytes stay unchanged.
  Synthetic test `test_table_source_chain_renders_element` plus game anchor
  `test_unit_string_chain_game_sites`. Gates: fast 350 passed/102 deselected
  (75.79s), full 452 passed (212.40s); smokes BOMBKI 1.5s, OTCHLAN 4.1s; `git
  diff --check` clean.
- Shared chain scratch 2026-10-20: 0D57:22FD reuses slot 0xA5A for `Copy`
  hidden results and sibling chain accumulators. The liveness guard now counts
  a string-call result arm and a first-pushed `Copy` result as redefinitions;
  the latter is recognized even when its computed pointer-field source keeps
  that Copy statement in BASM. Sibling chains therefore convert while the
  pointer Copy stays ASM, and the span's last stray literal is claimed. 0D57
  rises 43/49 -> 44/49; linked bytes stay unchanged. Gates: fast 350 passed/102
  deselected (68.73s), full 452 passed (212.55s); smokes BOMBKI 1.4s, OTCHLAN
  3.9s; `git diff --check` clean.
- Parked interfaces and scalar var args 2026-10-20: a partial unit now
  publishes the recovered signatures of its failed spans, not only converted
  ones. 13ED:3466 therefore exposes `(A0: string; var A1: Byte; var A2: Byte)`
  while its body stays BASM. Byte store-throughs classify a far slot as `var
  Byte` (probes V3/V4 in `probes/py/valstr_probe.py`: callee `mov byte ptr
  es:[di]` plus `retf 0xc`, caller frame addresses through `push ss`), and
  `_param_arg_text` names scalar var pointers of the matching frame/global kind
  while refusing literals for a var slot. 0D57:0FC7/3F97 now render
  `P3466('targowanie', L1572, L1573);`; 0D57 rises 44/49 -> 46/49 and linked
  bytes stay unchanged. Gates: fast 350 passed/102 deselected (74.63s), full
  452 passed (199.47s); smokes BOMBKI 1.4s, OTCHLAN 3.9s; `git diff --check`
  clean.
- Word function results in Write 2026-10-20: 0D57:0C13 writes `P6779(L260, 1)`
  and `P6779(L260, 2)` inside one WriteLn. The Write grammar now accepts a
  word-call group (argument pushes, `push cs`, near call, `xor dx,dx`, pushed
  dx:ax, default width, long core) when `write_stmt` receives the span's call
  map; `_render_write` names the callee and arguments through
  `_param_arg_text`. Probe WCall in `probes/py/writewordcall_probe.py`
  reproduces the sequence. `_word_result_idiom` now accepts the result store
  anywhere before the final AX reload, so P6779's loop-separated result
  declares `function P6779(A0: Word; A1: Byte): Word`. The span's two Write
  literals are claimed; 0D57 rises 46/49 -> 47/49 and linked bytes stay
  unchanged. Gates: fast 350 passed/102 deselected (73.14s), full 452 passed
  (206.29s); smokes BOMBKI 1.6s, OTCHLAN 3.9s; `git diff --check` clean.
- Boolean call conditions 2026-10-20: `if F(args) then` now converts when F has
  a recovered Boolean result. The row accepts the `call_with_args` argument
  setup (near, manual-far, same-unit, and cross-unit), then `or al, al ;
  je/jne` and the shared linear then-block validator. Scaled table elements
  join the far-argument grammar through the existing `str_table_arm`, and
  `_param_arg_text` resolves them through the table layout and counter names.
  Probe BCT in `probes/py/boolcall_probe.py` reproduces `if F('a', A[I - 200])
  then` with the scaled table setup and the AL result test. 17C6:273F now
  renders `if TPD13ED.P3645('a', G457B[L514 - 200]) then begin` plus the
  literal-only site; 17C6 rises 8/11 -> 9/11 and linked bytes stay unchanged.
  Boolean call or-chains (17C6:1AD0) still need a chain row, and bodies with
  transfers past the join still decline. Gates: fast 350 passed/103 deselected
  (80.90s), full 453 passed (235.52s); smokes BOMBKI 1.6s, OTCHLAN 3.7s; `git
  diff --check` clean.
- Folded record tables 2026-10-20: 13ED:004A/328E/3466/3767 all index the same
  40-element weapon/ability table. The source array starts at ds:31EAh and is
  1-based, so TPC folds one 22h stride into every code address: the string
  field is addressed as `I*22h + 31CAh`, the flag as `+31E9h`, and the two byte
  fields as `+31C8h/+31C9h`. The record sweep now recognizes this folded
  cluster from direct field writes and the bounded copy at +2 with maxlen 1Eh,
  shifts the layout to 31EAh with 40 elements, and supersedes the folded 31CAh
  string table. Carving runs table/record cuts before loose string cells, so
  the host declares `G31EA: array[0..39] of T31EA` with `A,B: Byte; S:
  string[30]; F: Byte`. Direct record byte/string writes and `text_write_str`
  table arms convert P0468 and the table string writes in 004A/328E/3466/3767.
  The Write grammar also accepts a scaled record byte/word numeric group (the
  `004A` byte field) and the immediate-first Word product `mov ax,K ; mul word
  [bp-N]` (328E). Empty literal strings render as `''` instead of an empty
  argument. 13ED rises 10/15 -> 14/15; only 16CF still declines, on parameter
  recovery (`retf 66h`, an unused 4-byte hole at +0Ah with no caller shapes).
  Linked bytes stay unchanged. Probe `recordfold_probe.py` R1/R2 pins the
  folded record field and Write lowering. Gates: fast 350 passed/103 deselected
  (71.97s), full 453 passed (220.62s); smokes BOMBKI 1.6s, OTCHLAN 4.0s; `git
  diff --check` clean.
- Folded 17C6 record table 2026-10-20: 17C6:0721 is a 210-element array of
  stride-15 records (Words at +0/+2/+4, string[8] at +6) whose 1-based source
  folds one stride out of every address. The folded cluster at 0x46C1 tiles on
  its own but overlaps the gate-proven 0x457B string table, so the sweep now
  tries the actual base before yielding: 0x46D0, 210 records, abutting 0x457B.
  Carving the array first required superseding the word/string cells that tile
  its extent; those cells are the field evidence itself, so string-bearing
  records now overlay them, while word-only records keep their scalar names
  (main's 0x58CA still declares G58D0/G58D2). Main statements name the carved
  fields too (`G4966` becomes `G46D0[44].F0002`), so host declarations and
  every consumer agree. New rows convert direct word constants and direct
  string assigns to record fields, plus scaled record-string assignments
  (`G46D0[L1 - 1].F0006`). Vision: `docs/visions/vision_recordfold.md`. Probe
  R3 in `probes/py/recordfold_probe.py` compiles the narrow 1-based source
  hypothesis; its raw output (build/tmp/recordfold_out.txt) matches the game
  lowering: `I*15 + base - 15`, the +6 insert destination, and the
  immediate-first `mov ax,14h ; mul word [di+43h]` read. 17C6 rises 9/11 ->
  10/11; only 1AD0 remains. 0D57 stays 47/49, 13ED 14/15; linked bytes stay
  unchanged through the OTCHLAN compile/link gates. Gates: full 454 passed
  (232.62s); smokes BOMBKI 2.0s, OTCHLAN 5.0s; `git diff --check` clean.
- 17C6:1AD0 conversion 2026-10-20: the last 17C6 span now converts, taking the
  unit's census to 11/11. The dispatch builds a map string from three low
  short-string tables, the two host counters, a local string, the 5870h
  counter, and a trailing ';'. New rows cover a scaled table as the chain
  definer (copy, then appends), Word counters shifted in DI (factor 2 `shl di,
  1`; factor 3 `mov si, di ; shl di, 1 ; add di, si`), folded record-string
  equality through the equality helper and inverted jcc, and a short Boolean
  call or-chain (`or al, al ; jne body` then `or al, al ; je join`). The 1AD0
  source renders `G46D0[L1281 - 1].F0006 := K0000[G586A] + K002E[G586C] + L1024
  + K005B[W5870] + ';'` and the le345/ld345 rewrite. Probes EQB (tableidx) and
  BCT2 (boolcall) reproduce the equality and or-chain lowering; EXPR9 (strexpr)
  reproduces the four-arm chain byte for byte. Vision:
  `docs/visions/vision_1ad0.md`.
- Absolute data views 2026-10-20: the low tables at ds:0000h, 002Eh, 005Bh and
  the host-gap counter at 5870h are named by unit-local aliases so the audit
  source reads naturally and no bytes allocate. TPC rejects `absolute $0000;`
  and only accepts `absolute $0000:$0000;`, which compiles to ES-relative
  accesses instead of the artifact's direct DS form. Emitting 17C6 as source
  would therefore change linked bytes. The bundle now marks such emissions
  `byte_unsafe`, keeps the original TPD17C6.OBJ, and puts the complete source
  in the wrapper's audit comment with a `Full reconstruction parked: 11/11
  spans convert` banner. Census still reports 11/11; linked bytes stay
  original. Full source emission waits on a DS-relative model for the low
  0..51h block. 0D57 remains 47/49 (shapes), 13ED 14/15 (recover).
- Gates for the 1AD0 work: full `PYTHONPATH=. pytest -q -m ""` 455 passed
  (241.83s); smokes BOMBKI 1.62s, OTCHLAN 4.05s; `git diff --check` clean.
  OTCHLAN compile/link gates pass with TPD17C6 still OBJ-backed.
- 0D57:55CA pointer table and call-argument chains 2026-10-20: the last
  converting 0D57 span walks a 101-element array of far pointers at ds:3048h
  (stride 4, entries 1..100) whose pointee is the 38-byte record already named
  T304C. `sweep_data_tables` now takes the base from a `les di, [di+BASE]`
  consumer when no `add` is present; pointer tables skip the folded-record
  overlap veto (13ED's phantom 31CAh string base), and the table carve
  supersedes the individual pointer cells plus filler it tiles. The host
  declares `G3048: array[0..100] of ^T304C`, and the pointee type stays emitted
  although its superseded cell no longer declares it. New rows cover far `var`
  parameter stores (a far procedure passes every var as a four-byte far
  pointer; probe PT2 in probes/py/ptrfield_probe.py), pointer-table
  empty-string tests and clears, and string-expression call arguments: the
  accumulator far pointer on the stack supplies the first string slot, then the
  remaining arguments and the call follow (`P1A17('wstep' + L)`,
  `P1F34(P6912(G31DC), 1, 1, L)`). The far-var classifier now stops its store
  window at the next `les`; 55CA's back-to-back A1 byte and A2 word stores had
  been misread as one Word var, so the header is `var A1: Byte; var A2: Word`.
  Probe PT1 compiles the pointer table, empty compare, insert, and Data chain
  and matches 55CA instruction for instruction up to relocation values. Vision:
  `docs/visions/vision_55ca.md`. 0D57 rises 47/49 -> 49/49 but is byte-unsafe
  on its low absolute data view, so the complete source parks in the OBJ-backed
  audit comment. The no-carve retry carries the parked audit across the
  recursive bundle run; otherwise the first-pass full source was dropped and
  the wrapper lost its comment. The same pointer-table source arm retires the
  old 5DCF append-first reading: 5DCF's chain starts with a `str_copy` definer
  whose source is `G3048[I]^.F0009`, then appends A0 and ';' and inserts back;
  the missing source arm, not a distinct accumulator form, had blocked it.
  Census: 0D57 49/49 parked, 13ED 14/15 (recover), 17C6 11/11 parked. Only
  13ED:16CF remains outside converted spans.
- Gates for the 55CA work: full `PYTHONPATH=. pytest -q -m ""` 456 passed
  (246.24s); smokes BOMBKI 1.74s, OTCHLAN 4.20s; `git diff --check` clean.
  OTCHLAN compile/link gates pass with TPD0D57 and TPD17C6 OBJ-backed.
- 13ED:16CF pre-entry caller evidence 2026-10-20: a verified pre-entry stream
  contains a 51-word `lcall` to the span. `_verified_code` already included it,
  and the caller-push total matched the span's `retf 66h`, but the push-shape
  parser declined at the first scaled record-field argument. Shape-only parsing
  now accepts the `mov al,[bp+4] ; xor ah,ah ; mov dx,STRIDE ; mul dx ; mov
  di,ax ; push word [di+BASE]` word element and the matching `add di,BASE ;
  push ds ; push di` far pointer. All 31 arguments parse, so the two unused
  four-byte holes at +06h/+0Ah are covered by caller far pushes; the +0Ah hole
  becomes Pointer and the +06h slot is read through `les` and passed on to
  P0573 as a var string (its header spelling remains `var Word` because the
  slot is also accessed; type refinement is open and does not affect parked
  bytes). 13ED rises 14/15 -> 15/15. Structure and evidence are recorded in
  `docs/visions/vision_16cf.md`. The unit still cannot link as Pascal: the host
  calls 13ED, and 13ED names host vars, so the uses cycle keeps it OBJ-backed.
  A complete blocked unit now parks its full source with the structural reason
  in the banner (`host uses cycle`) instead of dropping the audit text; a
  partial reconstruction keeps the existing partial banner. The host-cycle
  branch adds the full entry to `parked_full` before `collect_partial`, and the
  reason survives the no-carve retry with the parked source. Generality
  cleanup: shipped comments now name compiler shapes and probes only;
  application/unit/absolute-address references were removed from `tpdecomp/`
  comments. Application evidence remains in tests, TODO, docs, and analysis
  entries.
- Gates for the 16CF work: full `PYTHONPATH=. pytest -v -m ""` 456 passed
  (262.04s); earlier fast subset 350 passed, 106 deselected (78.17s); verbose
  `de.py --only-main` smokes BOMBKI 1.75s, OTCHLAN 4.22s; `git diff --check`
  clean. `recordfold_probe.py` R4 (Byte index, stride 15) emits the exact
  shape-only caller arms: `mov al,[bp-1] ; xor ah,ah ; mov dx,0Fh ; mul dx ;
  mov di,ax ; push word [di+41h]` and `add di,41h ; push ds ; push di`, backing
  the 16CF parameter-hole evidence. OTCHLAN compile/link gates pass with
  TPD0D57, TPD13ED, and TPD17C6 OBJ-backed.
- 13ED split-uses link probe 2026-10-20: the per-owner carve (0D57
  ds:00C4..58B6, 13ED ds:58B6..5B02) reaches 13ED 15/15, and a parked 0D57
  wrapper can declare its audit data block so the emitted 13ED source compiles.
  The link then stops at `TPD0D57.PAS(327): Error 46: Undefined external
  (TPDR13ED)`: 0D57.OBJ calls 13ED's init entry, while a source TPU exports no
  such public and its entry 0 has no init block. [moved to analysis-errors.md]
  The parked audit source ends without a `begin` section. The experimental
  wrapper-data-block and parked-owner retry changes were reverted, leaving the
  audited parked bundle. Next gate: recover app-unit init sections (then the
  init public resolves from source), or prove a byte-neutral alias; do not
  claim the host uses cycle as the only 13ED link blocker.
- Gates after the revert: full `PYTHONPATH=. pytest -v -m ""` 456 passed
  (262.04s) at commit 439e057; no code change in this probe. `git diff --check`
  clean.
- TODO cleanup 2026-10-20 (second): removed re-added completed narration from
  the pseudo-unit section (span counts, 55CA/5DCF/16CF wins, row-family
  conversions, 1AD0) plus the probe/trial history in the chain-depth and
  plain-piece entries. `TODO.md` now states only open blockers and actions; the
  conversion details stay here and in `docs/implemented-features.md`.
- TODO audit 2026-10-21: narrowed #2 to the optional `872Eh` guard-polarity
  remnant and moved the near-jump and fused je-over bullets under #1. Rewrote
  #3 as the named pre-entry short-string gaps, dropping the unsupported
  frameless/overlap note. Corrected #4: removed the completed patched-TPU item,
  replaced the old 65280 metric with the last measured whole-image diff, and
  retargeted the helper offsets to the System link subset (`02CDh` is a
  reduced-link layout, not a different build). Removed the stale BOMBKI
  reverse-ModRM and process bullets from #5, dated the 109-site count, and
  marked LongInt/shift/mul/div and outer-loop work as blocked. Deleted #6; its
  multi-argument row now sits under #1 and its entry-rebasing bullet is owned
  by #4. The `13ED:0015h`/`TPDR13ED` reading is corrected below.
- 13ED 0015h correction 2026-10-21: the 2026-10-20 split-uses entry's "init at
  13ED:0015" reading is wrong. The 13ED segment starts with P0015's 20-byte
  `WriteLn` literal at 0000h..0014h; the P0015 prologue starts at 0015h. The
  TPU entry 0 has no init block, so there is no separate init section to
  recover. `TPDR13ED` is a unit-base external; the open gate is a byte-neutral
  public alias (or equivalent), not init recovery.
- 13ED unit-base alias and per-owner link probe 2026-10-21: 0D57.OBJ defines
  `TPDR13ED` as an external and carries only segment-base fixups to it (six
  sites, target method EXTDEF). A compiled Pascal TPU exports no unit-base
  symbol, but any public in the same code segment supplies the base. 13ED's
  P3A1E entry is referenced by no generated source, so renaming it to
  `TPDR13ED` produces the segment-base public without moving code. The
  per-owner carve (0D57 ds:00C4..58B6, 13ED ds:58B6..5B02) keeps 0D57
  OBJ-backed with a data-only interface block, source-emits 13ED, and links
  under TPC 7.01. 0D57 and 17C6 rows stay byte-identical; 13ED's row does not
  (13456 masked diffs, linked code +272 bytes) because the linked data layout
  places unit blocks before the main block: the 0D57 unit block lands at
  0x52..0x4EFC, the main block at 0x4EFC..0x4F6E, and 13ED at 0x4F6E, so
  `G5A02` compiles at 0x50BA instead of 0x5A02. System helper offsets also
  differ. Whole-image equality therefore stays open on the DS placement model;
  the per-owner path is gated behind `TPDECOMP_PER_OWNER_LINK=1` and the
  default bundle remains parked. LongInt call sites gained a shared shape: `mov
  ax, [w] ; cwd ; push dx ; push ax` is one LongInt argument (13ED:P35DC is
  `(A0: LongInt)`), so both main sites render `P35DC(G58AC);`, including the
  body path that previously emitted a bare call against a parameterized source
  declaration. Gates: fast subset 350 passed, 106 deselected (85.50s); default
  slow OTCHLAN link/minted-TPU/census tests 3 passed (40.38s); the opt-in
  per-owner link test passes (11.11s). Full suite follows.
- 13ED per-owner data alignment 2026-10-21: the per-owner unit source was
  dropping foreign-referenced filler entries, so the 0D57 block compiled to
  4F1Ch instead of the original 57F2h. The skipped 031Ch..0C06h gap alone is
  8EAh bytes; the smaller 00C8h..00D8h gap added another 10h. Per-owner sources
  now keep those filler declarations (standard-file Text entries still drop),
  and the linked 0D57 block ends at ds:58B6h: 13ED starts there, G5A02 links at
  ds:5A02h, and the source's first site compiles to `bf 02 5a` instead of `bf
  ba 50`. 0D57 and 17C6 ledger rows stay content_diffs 0. 13ED still differs
  (13458 masked diffs, 16032 linked bytes vs 15760 original), so code equality
  remains open. Gates: full suite 459 passed (268.08s); the opt-in per-owner
  link test passes (13.09s). Smokes: BOMBKI 1.58s, OTCHLAN 4.02s.
- Low-table DS-relative prototype 2026-10-21: TPC places typed constants at
  ds:0002h. A packed variant record can hold the exact ds:0002h..00C4h image
  while one-based views fold the lower bound back into the displacement, so the
  code keeps the original bases 0000h/002Eh/005Bh with direct DS operands. The
  probe `probes/py/lowunit_probe.py` rebuilds OTCHLAN's low bytes at
  ds:0002h..00C4h and checks all three folds; the helper is
  `low_data_unit_source`. Wiring the low unit into the per-owner emission
  reached 0D57's full source: the first gate was var-string empty clears
  rendered as `A1 := 0` / `A3 := 0`; far-slot byte-zero stores through a var
  string now render `''`, matching the original length-byte clear. The next
  gate is the main's `call P6877`: source-emitted 0D57 no longer carries that
  extra near public (it is not in `unit_entries`), so the main source cannot
  resolve the name. The low unit stays a standalone prototype; default and
  opt-in per-owner linked bytes are unchanged. Gates: full suite 460 passed
  (289.26s); the low-unit probe prints its DS placement and base folds; the
  opt-in per-owner link test passes (12.30s). Smokes: BOMBKI 1.73s, OTCHLAN
  5.25s.
- Demand-unit source emission 2026-10-21: the per-owner carve now source-emits
  0D57, 13ED and 17C6 under TPC 7.01. TPDLOW supplies the shared low typed
  constant; P6877 is exported as an extra near entry; 13ED's P3A1E is renamed
  to TPDR13ED and its qualified 0D57 caller follows the rename; 17C6's
  scaled-table cursor at ds:5870 is a real owner-side Word in 0D57, so the
  ES-relative `absolute $0000:$5870` alias is gone. Odd-start fillers now split
  into one scalar byte plus a byte array, and odd-start real cells overlay
  their exact byte run with an absolute alias; every 0D57 TPU symbol offset
  then matches its `{ ds:... }` comment. The per-owner link gate pins the
  source milestones, not whole-unit equality: 0D57 starts at ds:0052h instead
  of 00C4h because the low constant is linked after it, 13ED's G5A02 compiles
  at ds:5A52h instead of 5A02h, and System helpers still land at 0x2CD instead
  of 0x530. 17C6's first unmasked code difference is only that helper call. The
  default bundle stays parked and byte-identical. Gates: full suite 460 passed
  (297.50s); the opt-in per-owner link test passes (15.33s). Smokes: BOMBKI
  1.69s, OTCHLAN 4.31s.
- Anchored pre-entry records blocked on indexed str_eq 2026-10-21: wiring
  `_code_string_uses` span anchors into `_pascal_string_runs` admits exactly
  the five gap records (`0AC '****'`, `132 'zrob.'`, `138 ';'`, `394 'spr.'`,
  `13D0..13DC`'s `;/u;/d;` family, `899C ' '`), but regresses the experimental
  pre-entry unit scan: six OTCHLAN spans that previously stopped on
  `literal-run-not-tiled` now stop earlier on `unit-scan-declined` (tally 29/1
  vs 23/7). The gap compares are not the direct `str_eq_cmp` shape; they index
  a table (`mov di, index; add di, 1229h` with stride 47h) and read the index
  from a frame local (`[bp-101h]`), so `_cond_sites`/`_plain_spans` cannot
  hoist them yet. The admission change is reverted; implement the indexed/local
  str_eq row before re-enabling anchors. Fast suite after revert: 353 passed
  (75s subset).
- Per-owner System boundary and data equality 2026-10-21: the low typed
  constant was over-capturing 3Ch bytes of System's block because the table
  sweep padded its last view to the first named global. The TP 7.x System data
  fingerprint (SelectorInc..FileMode, here ds:0088h..00D6h) now locates the
  block; TPDLOW ends at ds:0088h and its raw view is clamped there. System
  cells leave the synthetic record before emission, the first unit block opens
  at the measured cell (0D57 ds:00D8h) with TPC's four-byte boundary pad
  supplying ds:00D6h..00D8h, and ds:00C4h/00C6h are System.RandSeed, named
  through an absolute `array[0..1] of Integer` so the existing stores keep
  their operands. The linked data segment now matches the original over its
  5B50h-byte extent (0 diffs); 13ED starts at ds:58B6h and G5A02 at ds:5A02h.
  Code segments still differ on System helper offsets (TODO 3), so whole-unit
  equality stays open. Gates: full suite 461 passed (286.49s); the opt-in
  per-owner link test passes (12.28s). Smokes: BOMBKI 1.7s, OTCHLAN 4.3s.

- New/Dispose, Eof, and dynamic Assign names 2026-10-21: pointer- table
  New/Dispose rows now source-emit their allocator calls (0D57 `New(G3048[L2])`
  and `Dispose(G3048[L2])`), and the Eof goto row converts the frame-Text site
  in P48F0. The Eof fingerprint masks the block-relative callback word and call
  displacement, so it matches every linked System subset; probes
  `probes/py/alloc_probe.py` and `probes/py/eof_probe.py` pin the
  getmem/freemem cores at b1+0/b1+15 and the Eof entries at b19+0/5/A/F in 7.0
  and 7.01. Eof pulls block 19, so the rebuilt System subset is now
  `0,1,2,10,11,12,14,16,19,30,32,36,37,39,46` (0F80h linked); the original
  additionally has 33/34 (Real) and 44 (UpCase), so block 36+ offsets still
  shift by 315h+4Ch until a Real row pulls 33/34. Assign file arms with a
  dynamic name now evidence their Text depth too. Ledger after the rows: 0D57
  22096 diffs, 13ED 13429, 17C6 12315, 0CFB 740, main 40521; the linked data
  prefix still matches with 0 diffs. Gates: fast suite 357 passed (76.56s),
  full suite 464 passed (275.46s); the opt-in per-owner link test passes
  (11.93s). Smokes: BOMBKI 1.62s, OTCHLAN 4.11s.

- Real truncation row and System block 33/34 2026-10-22: 13ED P16CF now
  source-emits `A18 := Trunc(Integer(A6) / 2.0);`. The signed load, int-to-real
  call, 2.0 argument triple, divide, truncate and LES store compile
  byte-identically to the original sequence apart from the segment word (linked
  at 13ED:1D5B). The row pulls System blocks 33/34; the rebuilt System subset
  is now `0,1,2,10,11,12,14,16,19,30,32,33,34,36,37,39,46` at 12E0h, so block
  36+ helper offsets match the original and source-level Str calls in 0D57/13ED
  land at 124Eh instead of EEDh. Block 44 (UpCase) is still absent; unit code
  keeps raw TPDR1BAE calls at 10C9h/12CAh, which stay segment-relocated. Adding
  the Real wrapper fingerprints exposed a slot-typing bug: any helper name
  containing "real" typed a six-byte stack triple, so the register operators
  marked A5/A6 Real and broke the P16CF signature. Only slot-moving helpers
  (real_load/real_store) may type a triple now; the three-word load/store path
  is unchanged. Ledger counts stay at 0D57 22096, 13ED 13429, 17C6 12315, 0CFB
  740 and main 40521 because other aligned-byte mismatches dominate; the manual
  masked counts are 21392 and 13157. Gates: fast suite 360 passed (84.23s),
  full suite 467 passed (339.48s); the opt-in per-owner link test passes
  (12.81s). Smokes: BOMBKI 2.56s, OTCHLAN 9.01s. Probes: alloc_probe,
  eof_probe, real_probe all pass.

- Indexed pointer-table byte stores 2026-10-22: the 0D57 initialization loop
  now source-emits both field clears, `G3048[L2]^.F0009 := '';` and
  `G3048[L2]^.F0000 := '';`, with the scaled index chain consumed by the row
  instead of left as BASM. The row accepts `mov di,[counter]` or `mov di,word
  ptr [bp-depth]`, the shl chain, `les di, [di+base]`, an optional `add
  di,field`, and the byte store in the disp8 (`26 C6 45 dd vv`), no-disp (`26
  C6 05 vv`) and disp16 forms; the element comes from the carved pointer
  layout, so the counter is named rather than collapsing to index zero. This
  fixes the first aligned diff in 0D57 at 0304h (the LES opcode byte), taking
  the ledger row from 22096 to 22095; the remaining aligned mismatches are a
  separate shift/size issue beginning at 0543h. Probe probes/py/idxptr_probe.py
  pins both counter forms and both store widths on 7.0 and 7.01. Static tests
  cover the row. Gates: fast suite 362 passed (183.80s), full suite 469 passed
  (405.20s); the opt-in per-owner link test passes (12.94s). Smokes: BOMBKI
  2.03s, OTCHLAN 5.17s.

- Crt1 offset drift measured 2026-10-22: the first aligned mismatch in the
  linked 0D57 after 0304h is at 0542h, where the original calls the game's Crt
  at 1B4Ch:0263h and the link calls the minted Crt1 at 1BA2h:0273h (TextColor).
  The game's Crt1 segment (1B4Ch, 1568 bytes) is not byte-equal to the linked
  Crt1 (1584 bytes, 1529 masked diffs): the linked unit starts with a different
  procedure and its code is recompiled from the reconstructed source, so every
  Crt entry sits 0x10 later than the original. The recorded patch crt.tpu.1
  (1567 code bytes) differs from the game's segment already at byte 7 (the far
  call offset 0116h), and its own patch record flags the provenance as unknown,
  so the recorded patched TPU cannot reproduce the game's Crt1 verbatim either.
  Closing the unit diffs therefore needs the game's Crt1 code linked verbatim
  (an OBJ-backed unit like TPD1BAE) with the patched TPU's entry names, not a
  recompiled source.

- String parameter copies measured 2026-10-22: the linked 0D57 emits 108
  `lds`-plus-`rep movsb` string copies against the original's 55, while the
  source declares exactly 55 value string parameters and 7 `var` string
  parameters - so the parameter kinds already match the original (the value/var
  split follows the original's own copy evidence). The extra 53 copies are
  therefore copy-in/copy-out sites the call rendering introduces: a value
  string parameter passed to a `var` string parameter forces TPC to copy it.
  Probes with TPC 7.0/7.01 confirm the rule: a value `string` parameter always
  copies in at entry (17 bytes plus a 256-byte frame buffer), a `var string`
  parameter never copies, and a modified value parameter copies back out at
  exit. Frame sizes follow: the original's P0573 reserves 316h bytes, the
  linked one 416h. Call sites that pass a value string parameter into a `var`
  string parameter are the next place to look.

- Value-string copy prologue dropped 2026-10-22: TPC's own prologue for
  open-string value parameters (the DS/ES setup, one `lds`/`rep movsb` copy per
  parameter, the DS restore) used to stay in the source as raw bytes while the
  parameter declaration made TPC generate a second copy on top, so the linked
  units carried twice the original's 55 copies. The prologue now drops from the
  source and TPC regenerates it from the declaration; the prologue must open
  the body and name every open-string value parameter (TPC copies even an
  unused one, probe V2), and a copy outside the body (a pre-entry span) keeps
  its bytes. Per-owner link (TPDECOMP_PER_OWNER_LINK=1), masked diffs and
  linked sizes: 0D57 26608 bytes/16291 diffs (was 27680/22095), 13ED
  15776/13278 (was 16032/13429), 17C6 14336/11223 (was 14608/12315), 0CFB
  1472/8 (was 1520/740, now the original size), main 40516 diffs (was 40521).
  The default link keeps the parked units at their original sizes and 0 diffs;
  its source-emitted 0CFB now links at the original size too (1472 bytes, 102
  diffs, was 1520/742), and its main keeps 40519 diffs (was 40521) - the
  default and per-owner links differ, so the two sets of numbers never mix. The
  default link's Crt1 paragraph moves from 1B52h to 1B4Fh with it. The
  remaining unit mismatches are the frame sizes (the original's P0573 reserves
  316h bytes, the linked one 416h - the `A0 := A0 + ';'` form reserves a
  256-byte concatenation temp the original does not have) and the Crt1 call
  offsets. Gates: fast suite 364 passed (94.91s), full suite 471 passed
  (285.73s); the opt-in per-owner link test passes (13.10s). Smokes: BOMBKI
  1.76s, OTCHLAN 4.49s.

  The frame gap has a cause: the original's P0573 body copies the parameter
  into a local, appends a literal to that local and copies the local back -
  `_StrMove` (System block 30 + 0h) with the local at [bp-0x314h] and the
  parameter temp at [bp-0x100h], then `_StrCat` (block 30 + 7Fh) with the
  literal at 0571h, then `_StrCopy` (block 30 + 1Ah) back into the parameter
  temp with a 0FFh limit. The reconstruction renders the whole region as `A0 :=
  A0 + ';'`, which is a different computation and reserves a 256-byte
  concatenation temp the original does not have. A row for that three-step
  string chain (local copy, literal append, copy back) is the next lead.

- Parked units and the uses cycle 2026-10-22: the demand units convert every
  span (0D57 49/49, 13ED 15/15, 17C6 11/11) yet the default build did not
  compile them - the emitted source needs the shared global record's owner in
  scope, and the guest's edge to that host landed in the *interface* section,
  where the host's own edge back closes a circular unit reference. The units
  therefore stayed OMF-backed: the original code was linked verbatim
  (0D57/13ED/ 17C6 at their original sizes with 0 diffs) and the reconstruction
  survived as an audit copy in a comment.

  Probes pin what the compiler allows: `tpc /M` builds two units whose
  *implementation* sections use each other (both TPUs and the EXE, on 7.0 and
  7.01), while an *interface* cycle fails with "Error 68: Circular unit
  reference" (probes/py/cycle_probe.py). The host/guest shape the game needs -
  the host's edge in its interface, the guest's edge in its implementation -
  builds on both versions (probes/py/hostcycle_probe.py). So the guest's host
  edge now rides the implementation section and the host-cycle park is gone:
  13ED compiles in the default build (linked 15776 bytes, 13292 masked diffs,
  was 0 as a verbatim OMF unit), while 0D57 and 17C6 still park on "absolute
  data view" (their unnamed part of the shared record). The per-owner link is
  unchanged (0D57 16291, 13ED 13278, 17C6 11223, 0CFB 8, main 40516 diffs).

  Two latent bugs surfaced with the host model in play: the host prefix leaked
  onto parameter names (`TPD0CFB.A1` for the unit's own parameter), now fixed
  in the value-parameter and parameter-condition rows - a parameter is local to
  its unit, the host prefix names the shared data only.

  Gates: fast suite 364 passed (86.78s), full suite 471 passed (275.15s); the
  opt-in per-owner link test passes (11.70s). Smokes: BOMBKI 1.61s, OTCHLAN
  4.09s.

  The link order follows the uses graph and moves with it: 13ED's
  implementation-section edge to the host puts 0CFB after 13ED (was Otchlan,
  0CFB, 17C6, 0D57, 13ED; now Otchlan, 17C6, 0D57, 13ED, 0CFB), and 13ED's
  compiled segment is 16 bytes larger than the original, so Crt1 lands at 1B50h
  (was 1B4Fh).

- TPD1CDD is a data-only unit 2026-10-22: its segment (1CDDh, 224 bytes) holds
  no code at all - two identical 24-entry (length, character) tables, a 0..24h
  character-code table, a run of zeros, an FFFFh marker and a short word table
  at the end. The reconstruction emits an empty stub (`procedure TPDR1CDD;
  external;` with no var or const section), so the tables never appear in the
  source and the segment is linked verbatim (224/224 bytes, 0 diffs). The
  data-only unit needs a typed-constant block (TP keeps typed constants in the
  data segment) plus the init stub; the existing `low_data_unit_source`
  prototype for a data-only unit is the natural home, but it is not wired into
  the bundle yet.

- The "absolute data view" park is not a language limit 2026-10-22: the reason
  string is the default argument of `_audit_comment` (project.py), and the park
  condition is `emission.byte_unsafe`, which `reconstruct_linked_unit` sets to
  `bool(absolute_vars or (absolute_tables and low_unit is None))` - "the unit
  spells an absolute data view", with no test of whether the view could link
  byte-identically. The real cause is a missing name, not a missing spelling: a
  guest's access into the host's shared record lands inside a filler gap of the
  host's declaration (0D57 writes ds:1749h, which the host declares as `F1748:
  array[0..1] of Byte`, an unreferenced gap), so the guest cannot spell
  `TPD0CFB.<name>` and falls back to a local absolute alias - which addresses
  the guest's own data segment, not the host's. The fix is to extend the host's
  record with the guests' access evidence: `unit_var_evidence` already collects
  {offset: kind} per unit (word/integer/pointer), but the refinement only fixes
  kinds, it does not split the host's filler gaps into named members, so the
  guests' references stay unnamed. The same "declared, so parked" pattern
  repeats across the project's other park reasons; each one needs the
  underlying evidence checked, not a new reason string.

- Host-record naming, measured 2026-10-22: the guests' data accesses split
  three ways against the host's record. 0D57's 22 byte-width references: three
  land inside a named host string (ds:14DAh, ds:15DAh, ds:2E3Ah - the string's
  length byte), the rest sit inside the host's filler gaps (ds:1749h, ds:17B1h,
  ds:2D32h..ds:2D35h, ds:31E1h, ds:31E8h, ds:31E9h, ...) and 17C6's 18 land in
  filler gaps as well (ds:3B97h.., ds:4591h.., ds:5864h, ds:58BDh). A filler
  gap is carvable: the host already declares a foreign owner's cell that way
  for scaled-table counters (the `absolute_word_cells` block), and the same
  carve names a guest's plain byte access. The other absolute view is the low
  table region (ds:0000h..ds:00C3h, the game's string literals): the host's
  record starts at ds:00C4h, so a guest can only spell that region with a local
  absolute alias, which addresses the guest's own data segment instead of the
  host's. The per-owner path answers it with a separate data-only unit (TPDLOW,
  `low_data_unit_source`); the default host model has no equivalent yet, so the
  guest's absolute table view stays and the park fires.

- The default link's data segment is short 2026-10-22: measured against the
  original, the default bundle's data segment is 53F0h bytes where the original
  has 5B50h - 760h (1888) bytes missing - and the first 94 differing bytes are
  the game's typed constants (the original holds the (length, character)
  records `01 61 01 62 ...` at ds:0002h, the rebuild holds zeros). The host's
  record starts at ds:00C4h, so the literal region below it belongs to no unit
  in the default model: the guests answer it with a local absolute view (their
  own data segment, not the host's) and the host declares nothing. The
  per-owner link has the region right (its data-only unit TPDLOW carries it,
  and its data matches the original over the whole 5B50h extent), which is the
  prototype to reuse: `low_data_unit_source` already packs the overlapping
  string widths into one byte image. The default model needs the same packed
  const block in the *host's* data section (TPC places typed constants at
  ds:0002h, the record then starts at ds:00C4h as the original has it) and the
  guests' table arms resolved to the host's qualified names instead of their
  local absolute views. The ledger never saw this gap: the data segment is not
  a unit row.

- Host const block: the arithmetic that lands it 2026-10-22: the original's
  data segment holds 94 bytes of typed constants at ds:0002h..005Fh, zeros at
  0060h..00C3h, and the record's first variable at 00C4h. TPC lays a unit's
  typed constants from ds:0002h and its variables after them, so the host needs
  exactly two additions to reproduce that: a const block with the 94 literal
  bytes (`low_data_unit_source`'s packed `TLow` variant record, the same
  packing the per-owner path links as TPDLOW) and a 100-byte filler item
  covering 0060h..00C3h between the constants and the record. The record then
  starts at 00C4h as the original has it, and the guests' string-table arms
  must resolve to the host's qualified names (`TPD0CFB.Low.K0000[3]`) instead
  of their local absolute views - that resolution is what clears the park on
  0D57 and 17C6. Touchpoints: the default branch of the low-table block in
  project.py (currently gated on `_PER_OWNER_LINK`), the host's interface/var
  assembly in `reconstruct_linked_unit`, and the table-arm resolution that
  falls back to the K-views.

- Host-record naming lands 2026-10-22: the guests' byte-width data references
  now name one-byte cells in the host's record. `unit_var_evidence` collects
  the byte-width ds references of a unit (the statement walk keeps its
  word/integer notes, the byte notes come last, so a wider kind wins),
  `scrub_var_evidence` keeps a byte note that lands in a filler gap - a byte
  cell has no alignment rule - and drops one inside a cell the string, table,
  record or pointer model already owns, and `refine_global_items` carves the
  one-byte cell (an overlap with an earlier carve drops the note instead of
  failing the whole refinement).

  The effect: 0D57's twenty-two byte references and 17C6's eighteen now name
  cells (ds:1749h, ds:17B1h, ds:2D32h.., ds:31E1h, ds:3B97h.., ds:4591h..,
  ds:5864h, ds:58BDh), the statements convert (`TPD0CFB.B1749 := 3;`), and the
  guests no longer need a local absolute alias for them. With the low tables
  now coming from the shared low unit (TPDLOW, built in the default model too),
  no unit spells an absolute data view any more - and all four game units
  compile: 0CFB 1472 bytes with 38 masked diffs, 0D57 26608/16538, 13ED
  15776/13286, 17C6 14336/11240, main 40539. The default link's data segment
  matches the original byte for byte over its whole 5470h extent (0 differing
  bytes) and is 700h bytes short of the original's 5B50h - the tail the rebuild
  still does not declare. The unit-base public alias now applies in the default
  model too (a compiled unit has to export the segment base an OBJ caller
  names), and the carve's ownership follows the named references: 0D57 hosts
  the shared record, 13ED owns the tail cells, and the main owns the cells only
  it references.

  Gates: fast suite 365 passed, full suite 472 passed (229.11s); smokes BOMBKI
  1.62s, OTCHLAN 4.10s. The per-owner link is unchanged (main 40516, 0CFB 8,
  0D57 16291, 13ED 13278, 17C6 11223 diffs), so the default path now matches it
  closely: main 40539, 0CFB 38, 0D57 16538, 13ED 13286, 17C6 11240.

- Literal references compared 2026-10-22: the rebuilt units reference the same
  string literals in the same order - 13ED (193 references) and 17C6 (234)
  match the original exactly, so their rebuilt code points at the same texts
  and only the record offsets differ. 0D57 has 237 references against the
  original's 239 and diverges at reference 187: the original references a
  one-character record ";" there and the rebuild references ".ob1" instead. The
  original's code there is the three-step string chain - `_StrMove` (block 30 +
  0h) into a local, `_StrCat` (block 30 + 7Fh) with the hoisted ";" record,
  then `_StrCopy` (block 30 + 1Ah) back into the parameter with a 0FFh limit
  [moved to analysis-errors.md]. The reconstruction renders it as the single
  `A0 := A0 + ';';`, so the ";" never becomes a hoisted record, the concat
  takes a 256-byte frame temp the original does not have (the frame reads 416h
  against the original's 316h), and the reference sequence shifts. A row for
  the chain is the next piece.

- Roadmap measurement 2026-10-22: with every demand unit compiling, the
  remaining diffs are dominated by the inline string records and the references
  into them - the main has 40491 diffs, 22540 of them in record data, plus 5351
  pushes and 2187 far calls; 0D57 has 16170, 9590 in record data, 1921 pushes,
  328 far calls; 13ED 13270 (7461/1385/537) and 17C6 11208 (6368/1594/420). The
  rebuilt units reference the same literals in the same order (13ED 193
  references, 17C6 234, both exact), so the record class is a position effect,
  not a content one: TPC hoists a record after the code that uses it, so every
  code-size difference moves the records and their references with them. Three
  causes, in the order the diffs shrink: the Crt1 call offsets (the rebuilt
  Crt1 is 1584 bytes against the game's 1568, so every Crt call is 0x10 off),
  the unit frame sizes (P0573 reserves 416h against the original's 316h), and
  the string-chain lowering (the rebuild's `A0 := A0 + ';'` drops the record
  the original hoists, so 0D57's reference sequence is two short). The main's
  own 40491 diffs are mostly the same classes, with its own unconverted
  statements on top.

- Crt1 options, not yet decided 2026-10-22: the rebuilt Crt1 comes from the
  recorded patched TPU (crt.tpu.1, 1584 bytes) while the game's own Crt1 is the
  1B4Ch segment (1568 bytes), so every Crt call site sits 0x10 off (TextColor
  0263h in the original, 0273h in the rebuild). Two ways out: link the game's
  segment verbatim, the way the game's System (TPD1BAE) and TPD1CDD already
  link, which lands the calls on the original offsets but stops the
  reconstruction from producing that segment; or reconstruct the patched Crt
  unit so it compiles to the game's 1568 bytes, which needs the true patch -
  the recorded one differs from the game's segment at byte 7 and its own record
  calls its provenance unknown. Not decided; the roadmap line is a decision,
  not a task.

- Crt1 links against the provided TPU 2026-10-22: the patched unit keeps its
  own name ("Crt", the name the TPU declares), the bundle carries the patched
  TPU as Crt.TPU, the wrapper and the extracted object drop to the audit side
  (_Crt.PAS/_Crt.OBJ), and the link uses the provided TPU instead of a
  TPC-minted one - the minting was the reason the unit's bytes never matched.
  The linked segment is now the original's size (1568 bytes) with 183 masked
  diffs, down from 1584/1529.

  What the records actually are, measured rather than assumed: the repo's
  tools/tp701.patches/crt.tpu.N files are the *patched* TPUs (each equals its
  patch record applied to the stock Crt TPU from the toolchain's TPL, and the
  records' original columns match that stock), and all six of the game's Crt1
  call targets (0Dh, 1CCh, 263h, 2A8h, 308h, 31Ah) are entries of all eight of
  them - so the layout is the game's. The remaining 183 diffs split into 45
  bytes of the patched region [moved to analysis-errors.md] and the rest the
  Crt unit's data-segment offsets (its Text variables sit at ds:5902h in the
  original and at ds:5230h in the rebuild - the known data-layout gap, not a
  Crt problem).

- The patched unit is the unit that links 2026-10-22: measured on the 7.01
  toolchain, TPC resolves the Crt unit from the library it was given, not from
  a workdir TPU of the same name. Four links, same program (uses Crt), same
  workdir, only the library and the workdir's CRT.TPU differing: stock library
  -> the linked Crt carries the stock code; stock library plus a workdir
  CRT.TPU -> still the stock code; library with the patched image spliced in ->
  the linked Crt carries the patched code. So the library is the only carrier
  the linker reads, and the workdir copy of CRT.TPU never shadows it.

  The pipeline now does that splice: workdir_files replaces the unit's image
  inside the toolchain's TURBO.TPL copy with the bundle's provided TPU, byte
  for byte, leaving the library's other units (System, Overlay, Dos, Printer)
  untouched. The replacement is in place, so the image must have the stock
  length and must parse; otherwise no splice happens.

  Measured effect on the ledger: the linked Crt row's masked diffs drop from
  183 to 148, the segment stays the original's size (1568 bytes), and the
  linked code block now equals the baked TPU's block at every byte but the
  unit's own relocation words (the linker rebases those). The remaining 148 are
  the data-segment offset words (the Crt unit's Text variables sit at ds:5902h
  in the original, ds:5230h in the rebuild) - the known data-layout gap, not a
  Crt problem.

- Correction: the game's Crt patch is the recorded patch 2026-10-22: the
  earlier note in this log ("the game's region is 40 bytes where the recorded
  TPU's is 33, so the game's patch inserts bytes and cannot be expressed as the
  equal-length substitutions the record format allows") is wrong. Measured,
  comparing the game's Crt code block (the 1B4Ch segment, code block at segment
  offset 3Bh, 1508 bytes) with the two images: game vs baked differs in 157
  bytes, all of them the unit's own relocation words (0 bytes outside them);
  game vs stock differs in 192 bytes, of which exactly 35 are not relocation
  words, and those 35 positions are exactly the record's six spans (29h, 2Ch,
  2Fh, 32h-33h, 36h-37h, 3Ah-55h). The game's patch is the recorded patch; the
  earlier count mixed the rebased data references into the patch region.

- The alternate runtime is not a toolchain 2026-10-22: the vendored
  tools/bpo701.all/Addons/BPL70N16 is not in any of the Borland disk ZIPs
  (checked all of them), so the project added it and named the folder - the
  name "BPL 1.6" was the project's invention, and the folder now carries the
  author's name. The library's own README.DOC names the project BPL70N16
  ("Borland-Pascal 7.0 Runtime Libary Update - Release 1.6, 29-AUG-1994",
  "Welcome to BPL70N16.ZIP", author Norbert Juffa), so the build label is now
  the author's name. [moved to analysis-errors.md] Its units stay candidates
  for matching a game's unit. The records the project had written for it
  (tools/tp16.patches, R200FIX replacement CRT images, citing a CRT_TPU.FC that
  is not vendored) are gone: they described a CRT no game used, so they could
  not be a game's patch, and the registry that drives demotion and entry naming
  keeps only records a game can be shown to have used. The game's own Crt keeps
  its recorded patch, and nothing else can claim a game.

- The data-segment gap, measured 2026-10-22: the default link's data segment is
  byte-identical to the original's over its whole extent and 0x6D0 bytes short
  (0x5480h against 0x5B50h). The missing bytes are entirely uninitialized: the
  original's data segment holds 135 non-zero bytes, all inside the first 0D8h.
  Every one of the linked Crt unit's 148 masked diffs is a data-segment offset
  word, and the unit's data sits 0x6D2h below the original's (ds:58F4h against
  ds:5222h).

  The cause sits in the shared host's var section: the record's cells after
  ds:031Ch land 0x8E8 bytes low, so 0D57's G5A02 addresses 50BAh instead of
  5A02h. The region ds:031Ch..0C06h (8EAh bytes) is a gap no unit references
  (measured: the main, 0CFB, 0D57, 13ED and 17C6 together name nothing in it),
  and the host does not declare it - the per-owner carve does (F031C, 2282
  bytes), which is why the per-owner link's cells land right.

  Dropping the foreign-referenced filler bytes from the host's var section
  fixes that hole - measured: the host's cells land at their named offsets and
  every ledger row's diff count drops (0CFB 38 -> 23, 0D57 16527 -> 16404, 13ED
  13287 -> 13284, 17C6 11240 -> 11230, main 40540 -> 40523) - but it
  overshoots: BOMBKI's linked cell bytes shift 0x14h (its byte-exact link test
  fails) and the data segment ends 0x20h (BOMBKI) resp. 0x230h (OTCHLAN) too
  long, because the skipped region's cursor handling differs per case. The
  change is therefore not shipped; the hole is real, the fix is not yet exact.

  What else the gap consists of, measured: the host's record still has 9
  misaligned cells (the string-capacity ones), the guests duplicate cells the
  host's record already covers (13ED declares 0x24Ch bytes inside the host's
  extent), the game's Crt unit's var block is 0x24Eh bytes where the stock 7.01
  Crt's is 0x14h (the game's patched Crt carries 0x23Ah more var data than the
  recorded TPU), and the const region differs by 0x14h (the record's cells land
  0x14h off).

  The hole's mechanism, measured: `_undeclared_data` drops a filler item when a
  *foreign* (library) segment references any offset in it and no *application*
  segment references any offset in it ("the owner provides" it). The filler at
  ds:031Ch..0C06h meets that rule, so the host declares nothing there and every
  cell behind it lands 0x8E6 low (the host's own cells below the hole land
  right - measured: 49 of the host's ds references are identical on both sides,
  the rest shift by exactly the hole's size). No application unit references
  the region (measured: the main, 0CFB, 0D57, 13ED and 17C6 name nothing in
  it), so the region belongs to nobody in the shared-host model.

  The fix therefore has to be ownership-aware, not a blanket subtraction:
  BOMBKI shows why. Its host declares the 20-byte gap at ds:068Eh only when the
  foreign-referenced rule is lifted, and lifting it there grows BOMBKI's data
  segment by 0x14h, moving the System unit's own vars (the System is the last
  block in the data segment) and breaking its byte-exact link. In BOMBKI the
  gap bytes are declared by another unit, so the host must not declare them
  too; in OTCHLAN no unit declares them, so the host must.

  The pieces the data segment is short by, with their sizes: the hole 8EAh
  (nobody declares it), the guests' duplicated cells (13ED declares 24Ch inside
  the host's extent), the game's Crt var block (23Ah more than the stock Crt's
  14h), the record's missing cell at ds:58D4h (2h), the main's ds:0052h filler
  (72h measured against the 3Ch the layout leaves between the constants and the
  record), and the nine string-capacity misalignments (each one shifts every
  cell behind it).

- Data-hole root cause and fix 2026-10-22: the 8EAh hole at ds:031Ch..0C06h was
  one misdecoded byte. `_undeclared_data` collects a library segment's
  references by disassembling the whole segment linearly; the System unit's
  code is the stock image in every program and embeds its message strings, and
  the bytes `00 2e 0d 0a` inside one of them read as `add byte ptr [0xa0d], ch`
  (at 1BAEh+025Fh). 0A0Dh falls in the gap, no application unit names anything
  in it, so the foreign rule withdrew the entire filler and every cell behind
  it landed 8E6h low. BOMBKI was unaffected by that hit: its 20-byte 068Eh gap
  drops on the demoted Crt's own references, which is the rule's intended case
  (a library that links its own var block).

  The fix restricts a measured library's references to its measured data block:
  `_undeclared_data` now takes (system_seg, system_range) and keeps only the
  System segment's references inside the range `_system_data_range` measures
  (088h..0D6h in both the original and the rebuild). References outside a
  measured block cannot be that library's data, so they never withdraw a
  filler; libraries without a measured block (a demoted Crt) keep the plain
  rule. `system_range` is now measured unconditionally; the per-owner trim
  (`_trim_system_items`, `_clip_var_carve`) stays behind
  `TPDECOMP_PER_OWNER_LINK`, because trimming the shared record changes which
  units emit source in the default model (measured: BOMBKI's bundle stops
  compiling in source order).

  Measured effect on the default OTCHLAN link: the host declares `F031C` (2282
  bytes), the data segment grows 5480h -> 5D70h (the per-owner link's size),
  and every ledger row improves - main 40540 -> 40520, 0CFB 38 -> 23, 0D57
  16527 -> 16403, 13ED 13287 -> 13284, 17C6 11240 -> 11230, Crt unchanged at
  148. BOMBKI's byte-exact link still passes. The rebuild is now 220h longer
  than the original (5B50h), the same overshoot the per-owner link carries.

  Where the remaining 220h and the residual code diffs sit, measured on the
  fixed build: the original's host references put G00C4/G00C6 at
  System.RandSeed (0C4h/0C6h) while the shared record declares them as storage
  at its own base (0D8h) - the per-owner model aliases them, the default model
  does not - and 63 of the host's 72 ds references now match exactly, with the
  rest off by the string-capacity misalignments (-4h, -5h, -7h, -3h, -2h
  deltas: each misaligned string shifts every cell behind it).

- Phantom unit TPD1CDD identified 2026-10-22, measured: the bundle's
  TPD1CDD.OBJ carries the original's data-segment head as a CODE segment (the
  224 bytes at ds:0000, found verbatim at OBJ offset 52). The paragraph 1CDDh
  is the data segment's own base (ds_base = 1CDD0h, `_system_data_range` finds
  the System fingerprint at 088h inside it), so there is no unit there; the
  head bytes are TPDLOW's typed constants and the rebuild's data head already
  matches the original byte for byte. The linked "unit" is dead code the ledger
  then pairs with the data head, which is why its row reads 224/224 diffs 0.
  Dropping the phantom would shift the later code paragraphs, so the
  reconstruction keeps it until the paragraph plan is re-based; the TODO item
  asks for a real data-only declaration instead.

- Stock data-block sizes measured 2026-10-22 (the TPL 7.01 units the linker
  resolves): System const 5Ch, var 262h; Crt const 0, var 14h; Dos var 6;
  Printer var 100h. The fixed OTCHLAN build's data segment is 5D70h against the
  original's 5B50h (the per-owner link's size), and `_system_data_range`
  measures the System fingerprint at 088h..0D6h in both the original and the
  rebuild, while the original's last data block (the Texts at 5902h) ends at
  5B50h: 24Eh. The rebuild's System segment keeps 31 ds references on both
  sides (min 010h, max 5B4Eh original / 547Ch rebuild), so its code is the
  stock image and only the block position moves. Which block sizes account for
  the 220h overshoot is not yet separated by measurement; the candidates (the
  System block's stock 262h against the original's 24Eh gap to the Texts, the
  main's 72h filler, 13ED's 24Ch block against the game Crt's 24Eh tail) stay
  listed in TODO.

- Data-block boundaries split 2026-10-22 (TODO item 1): the library's own var
  blocks are now known from the TPL 7.01 images, not guessed. System: interface
  block `SaveInt39` [moved to analysis-errors.md], implementation blocks
  Var1..Var4 (0, 2, 14h, 0), total 262h. Crt: `CheckBreak` 0Ch (interface) + 8h
  (implementation), total 14h. [moved to analysis-errors.md] The rebuild's
  overshoot is also exact: 5D70h - 5B50h = 220h. That identifies 13ED's block
  as a duplicate: its 5902h/5A02h Texts are the System's Input/Output, not
  13ED's own variables.

  Not yet resolved by measurement: where the rebuild places the System's 262h
  block (the host's cells still land at their named offsets, so it cannot
  precede the record), and whether the original's 2Ch gap at 58D6h is a unit
  block or part of the System's block. Decisive next probe: the linked address
  of the main's `Output` operand (a direct data address the source shows)
  compared against the two candidate orders.

- Data-block order resolved 2026-10-22: the main's `mov di, 5902h` (the Input
  operand) sits at the same code offset 079Eh with the same bytes in the
  original and the rebuild, so the layout through the two Texts matches on both
  sides and the whole 220h excess sits after 5B02h. [moved to
  analysis-errors.md] One action follows: drop 13ED's 24Ch block (the linked
  System supplies those cells). Not yet identified: which owner the rebuild's
  last 0Ch block is (the Crt's interface block is also 0Ch). Next probe: the
  Crt's `CheckBreak` operand address in the rebuilt image.

- Crt block located on both sides 2026-10-22 (measured): the Crt's five `cmp
  byte [x], 0` operands (its CheckBreak block, offset 0, plus the 58FFh/5900h
  cells at +11h/+12h) read 58EEh..5900h in the game's segment (1B4Ch) and
  5B06h..5B18h in the rebuild - a uniform +218h shift. The game's Crt block
  therefore occupies 58EEh..5902h (14h, ending exactly where the 5902h block
  starts), and the original's tail decomposes as [58B6h..58EEh: 38h][Crt
  14h][5902h..5B50h: 24Eh = the System's interface block 24Ch + Var2 2h, ending
  exactly at the segment end]. The rebuild's Crt block sits at 5B06h, so the
  excess ahead of it is 218h and only 8h of the 220h total remains behind it.
  The 218h still has to be attributed between the 13ED block (24Ch) and the
  program block (72h declared against 38h measured). [moved to
  analysis-errors.md]

- System cells leave the default record 2026-10-22 (measured). The trim
  (`_trim_system_items`), the RandSeed aliases (`_system_aliases`) and the
  low-prefix clip (`_clip_var_carve`) now run in the default link as well, not
  only under `TPDECOMP_PER_OWNER_LINK`. OTCHLAN's host record (TPD0D57) starts
  at ds:00D8h instead of 00C4h, the two integer cells at 00C4h/00C6h become one
  absolute view (`G00C4: array[0..1] of Integer absolute System.RandSeed;`,
  zero storage), and the ledger improves without moving any file size: main
  40520 -> 40517, 0CFB 23 -> 8, 0D57 16403 -> 16280, 13ED 13284 -> 13279, 17C6
  11230 -> 11223, Crt 148 and the zero rows unchanged, data segment 5D70h on
  both sides of the change. Two guards were needed, both measured:

  - The trim synthesizes a filler tail from the System boundary to the next
    kept cell so per-owner blocks tile. In BOMBKI the System span is
    0002h..0050h while the record's own base (its first declared item, where
    TPC places it) is 0052h, so the 2-byte tail sat *below* the base and pushed
    every cell up: file site 2BEAh read `bf 80` against the original `bf 7e`.
    The tail is now emitted only when it starts at or above the base (`base`
    argument, the pre-trim first item offset).
  - The clip only applies when it succeeds. BOMBKI's carve is a two-block split
    with its cut at 017Eh, far above the System boundary 0050h; clamping would
    leave a gap and the clip returns None. Dropping the carve then moved the
    record to a different host (TPD1BC4, `TPD1BC4.G0564` at every site). In the
    default model the unclipped carve now stays when the clip declines; only
    the per-owner link keeps the historical drop-to-single-host fallback.

  BOMBKI's byte-exact rebuild (141264 bytes, all rows zero, `compile_all` order
  unchanged) and its source-shape pins still pass; no test build mode changed.
  The bundle main's record changes shape (its F0052 filler 0052h..00C4h becomes
  0052h.. 0088h, plus F0088 bridging 0088h..00D8h), and the host record now
  opens at 00D8h; the linked data segment keeps its size and its first 5B50h
  bytes are byte-identical to the original's, so the +220h excess stays
  entirely behind the original's end.
  test_otchlan_host_aliases_the_system_randseed_cells pins the alias and the
  record's 00D8h start; test_bombki_record_keeps_its_base_above_the_system_span
  pins the base rule.

- Tail ownership from the segments' own references 2026-10-22 (measured on the
  original). Disassembling each segment of OTCHLAN.EXE and collecting its ds
  references closes the tail without overlap: the main (paragraph 0) references
  ds:587Ch..58D4h (its own cells, plus 5902h/5A02h/5A08h as file operands and
  one Output field), the game's Crt (paragraph 1B4Ch) references
  ds:58EEh..5900h (its own 14h block, odd offsets included) plus 5902h/5A02h as
  Reset/Rewrite-style opens, and the System (1BAEh) touches only 5B4Eh in the
  tail besides its low cells (0010h/0014h/008Ah..00D6h, the fingerprint block)
  and its embedded strings. The tail therefore decomposes as [main 72h:
  587Ch..58EEh][Crt 14h: 58EEh..5902h][System interface 24Ch: 5902h..5B4Eh,
  Input at +0 and Output at +100h][System Var2 2h: 5B4Eh..5B50h], which reaches
  the measured segment end 5B50h exactly.

  Two earlier readings are refuted by this: the interface cannot start at 58B6h
  (the Crt's own cells sit inside that span), and the program block's measured
  size is 72h (587Ch..58EEh), not 38h. One open question stays: the stock TPL's
  interface symbols put Input at +4Ch/Output at +14Ch of the 24Ch block, which
  the original contradicts (Input lands at the block's +0); the symbol reading
  has to be redone before the standard- file rule moves.

  The rebuild's main record now declares F0052 (0052h..0088h) plus the F0088
  bridge (0088h..00D8h), 86h together, against the measured 72h.

  Consequence for the standard-file pair (0x5902h/0x5A02h): it sits inside the
  System's interface block, so the linked System owns those Texts and the app's
  record must stop declaring them - the pending action of item 1's tail item.
  The rule that keeps them (`reset_rewrite_unchecked`, commit 681dbcc, pinned
  by test_unchecked_opens_unskip_app_texts) counts the Crt init's opens;
  flipping it needs the +4Ch question answered first.

- System interface offsets corrected 2026-10-22 (measured from the TPL's own
  symbols). Parsing TURBO.TPL's System TPU var symbols (type 51 records,
  `tpdecomp.tpu._hash_objects`) puts `Input` at var-block offset 0000h and
  `Output` at 0100h - one Text stride apart - while RandSeed reads 003Ch (the
  offset `_system_aliases` already uses: OTCHLAN's 00C4h = the block base 0088h
  + 3Ch). The log's earlier "Input at +4Ch, Output at +14Ch" reading is
  refuted; the original's tail decomposition [System interface 24Ch at 5902h
  with Input at +0 and Output at +100h][Var2 2h] stands, and the 5902h/5A02h
  pair the app pushes for Read/Write is the linked System's Input/Output. The
  open question of the previous entry is closed.

- Standard-pair drop attempted, reverted 2026-10-22 (measured). Giving
  `_undeclared_data` a pair rule - two Texts one stride apart that application
  code only ever pushes as file operands, never Assigned and never addressed as
  data, drop even when a library segment opens them - removes both the G5902h
  and G5A02h declarations from 13ED's block as intended (13ED's Text
  declarations go empty). But every Write/Read statement still spells `G5A02`:
  the implicit-file conversion keys on hardcoded
  STANDARD_INPUT=06A2h/STANDARD_OUTPUT=07A2h (the BOMBKI pair) in
  reconstruct.py and unit_reconstruct.py, so a dropped pair renders an
  undeclared name. That hardcoding is why the pair had to stay declared before.
  The change was reverted (tree green, tests pass); the rendering must become
  data-driven first - take the measured pair per top-level run - before the
  rule and its pinning test (test_unchecked_opens_unskip_app_texts) flip.

- Standard pair data-driven 2026-10-23 (measured). The implicit- file spellings
  no longer key on hardcoded offsets: each top-level run measures the pair
  (`_standard_pair`: two Text-kind items one stride apart, pushed only as file
  operands, never directly Assigned, never addressed as data), records it in
  `STANDARD_FILES`, and the statement converters read that. `_undeclared_data`
  adds the pair to the skipped text entries even when a library opens it, so
  OTCHLAN's G5902/G5A02 leave 13ED's block and every Read/Write renders
  implicitly (`WriteLn('...')`). Effects: data segment 5D70h -> 5B70h, so the
  excess over the original's 5B50h falls from 220h to 20h; Crt 148 -> 141; main
  40517 -> 40516, 0CFB 8 -> 18, 0D57 16280 -> 16314, 13ED 13279 -> 13281, 17C6
  11223 unchanged; the zero rows stay zero and BOMBKI remains byte-identical
  (141264 bytes, all rows zero, data 8F0h both sides). The fast subset passes
  366 and the full suite 475 (271.87s); the pinning test flips to
  test_standard_pair_drops_even_when_the_crt_opens_it, and
  test_file_argument_implicit_standard_pair now sets its own pair because the
  offsets are per-run state. Three source-shape pins followed the implicit
  spelling (the per-owner 13ED test, the string-chain sites and the
  pointer-table sites); the per-owner link's data-segment byte equality still
  holds after the drop, so the linked System supplies those bytes there too.

- Host reference deltas measured 2026-10-23. Comparing the verified code spans
  of TPD0D57 (original paragraph 0D57h against the ledger row's linked
  paragraph) by the bracketed ds operands in order: 194 original references
  against 195 rebuilt, and every one of the 194 pairs exactly. A first
  extraction that also read `mov di, <offset>` (the file-operand idiom) counted
  string literal code offsets as data and produced spurious -173h shifts; code
  literals move with the code layout and say nothing about the record. The one
  extra rebuilt reference was `les di, ptr [0x3048]` at the 31FFh block: the
  source rendered its store as `G3048[0]^.F0009 := ''` (index zero), leaving
  the loop counter's index prelude in the preceding BASM block while the
  original encodes `les di, [di+3048h]`.

  The suspected filler turned out to be fine: `F531E: array[0..1349] of Byte`
  is 1350 decimal elements, 546h bytes reaching 5864h - exactly the gap to
  `B5864` and inside the data segment. The standard Output references stay +14h
  (5A02h -> 5A16h) because the linked System places its 14h var block before
  the interface while the original's interface starts at 5902h with Output at
  +100h (the tail decomposition of 2026-10-22); that is the System link subset
  item, not a record misalignment.

- Host record references closed 2026-10-23. The single extra rebuilt ds
  reference of TPD0D57 was a disp16 index chain: `mov di, word ptr [bp - 352h]`
  (8Bh 0BEh, the form TPC uses past the disp8 range), two `shl di, 1`, `les di,
  [di + 3048h]`, `mov byte ptr es:[di + 9], 0`. The shared
  `_scaled_index`/`_word_index_load` only read the disp8 form, so the
  indexed-pointer row started at the LES, rendered index zero (`G3048[0]^.F0009
  := ''`) and left the prelude in the preceding BASM block. Widening the shared
  loader is not the fix: that feeds `sweep_table_uses`, and the wide chain
  paired with the table's LES by coincidence, turning the pointer table at
  ds:3048h from 101 into 301 elements; the changed record then failed the
  host's spans and parked TPD0D57, 13ED and 17C6 to OMF. The row reads the wide
  form through `_deep_scaled_index` alone, the sweep stays disp8-only, and the
  new pin asserts both halves
  (`test_indexed_ptr_store_reads_disp16_frame_counter`). The two stores now
  render `G3048[L850]^.F0009 := ''` and `...F0000 := ''`, and the host's 194
  bracketed ds references pair one-to-one with the rebuild (none differ). The
  host record therefore carries no remaining string-capacity misalignment and
  that TODO bullet leaves. Fast subset 367 passed; full suite 476 passed in
  261.27s; BOMBKI smoke 1.68s and OTCHLAN 4.17s (baselines 13.0s / 5.1s);
  BOMBKI stays byte-identical.

- Data tail matches the measured layout 2026-10-23. Two ownership rules closed
  the excess. A renamed unit links from the provided patched TPU, so
  `app_paras` now excludes it and `foreign_paras` takes it in: the game's Crt
  (paragraph 1B4Ch) no longer counts as an application consumer of the shared
  record. And the trailing filler splits at the first library reference instead
  of dropping whole: `_undeclared_data` returns its (possibly split) item list,
  and the foreign-owned suffix keeps the cursor without a declaration. With the
  Crt's 14h block at 58EEh..5902h inside 0D57's trailing 2Ch filler, the record
  now ends at 58EEh, the linked Crt lands on its measured block, the System
  interface starts at 5902h, and Input/Output read 5902h/5A02h - the original's
  addresses. The link MAP's DATA length reads 5B50h, the original's (SS - data
  base) size, where it read 5B64h before (the segment boundary had rounded that
  to 5B70h). Public offsets in the rebuild: CheckBreak 58EEh, Input 5902h,
  Output 5A02h, SaveInt75 5B4Ah, Var2 5B4Eh..5B50h, so the System block
  5902h..5B50h is the interface 24Ch plus Var2 2h that the tail decomposition
  measured. Ledger: main 40516 -> 40517, 0D57 16314 -> 16280, 13ED 13281 ->
  13279, 17C6 11223 unchanged, Crt.TPU 9. BOMBKI stays byte-identical (its
  raw-equality test passes in the full suite). Fast subset 367 passed (75.65s),
  full suite 476 passed (258.89s); BOMBKI smoke 1.96s and OTCHLAN 4.31s
  (baselines 13.0s / 5.1s).

- Unit frames match the original sizes 2026-10-23. The trailing frame pad used
  to run to `sub sp` minus the value-string temps, so every workspace TPC
  allocates below the declared area double-counted. Measured on the previous
  build: 0D57's mismatching spans read 100h or 200h over (0573 316h -> 416h,
  0FC7 82Ch -> A2Ch) and three function spans read 2 over (3645 406h -> 408h,
  3767 106h -> 108h, 0386 104h -> 106h). Probe CHAIN/COPY in
  `probes/py/frm_probe.py` pins TPC's rule on the real compiler: one 100h temp
  per live string temporary, one buffer per string-function result, and the
  accumulator reuses the first buffer when the chain starts with a function
  result - `S + F` 200h, `F + S` 100h, `F + G` 200h, `F` 100h, `S + F + 'x'`
  200h, `F + 'x'` 100h, `Copy` 100h, a plain copy none. Probe RES pins the
  function result slot: it sits closest to bp above the value-string temps, two
  bytes for Word/Boolean and four for LongInt/Pointer (0x104/0x106 against a
  0x102 procedure twin), which `frame_temp_bytes` leaves out.
  `_string_chain_levels` reads the committed rows' parts and the span's highest
  level re-partitions the declarations with those 100h blocks subtracted; a
  local the trimmed books drop is declared again only while some emitted
  statement names it, since BASM operands keep the original literal depth that
  the workspace then covers. The procedure loop adds the two result bytes for
  Word/Boolean results before sizing. All 74 named procedures of 0D57, 13ED,
  17C6 and 0CFB now declare the originating frame, compared by proc name
  against the original spans (assertion in
  `test_otchlan_bundle_links_split_units`). Fast subset 368 passed (70.88s),
  full suite 477 passed (268.42s); BOMBKI smoke 2.43s, OTCHLAN `--only-main`
  smoke 4.98s (baselines 13.0s / 5.1s), and the BOMBKI raw-equality test
  passes.

- TPC's linker drops an unreferenced unit procedure 2026-10-23. The minted 0D57
  TPU carries 49 procedures, but the linked unit holds 48 spans: the prologue
  scan finds two 212h procedures where the original has three, and P4D1E is the
  missing one. The original reaches P4D1E through the manual far-call idiom
  `push cs; call rel16` (0D57:2800 -> 4D1E, 4 bytes, near reloc) [moved to
  analysis-errors.md], rendered as BASM bytes, so no symbolic reference
  survives the link. Nothing else in the reconstructed source names P4D1E.
  Probe SS in `probes/py/farcall_probe.py` shows the compiler itself spells a
  unit-internal call to a far procedure `push arg; push cs; call rel16`, so a
  Pascal call is the byte-exact row and keeps the callee; the TODO carries the
  action.

- The linker keeps a unit procedure only on a code reference 2026-10-23. Probe
  DROP in `probes/py/farcall_probe.py` compiles one unit twice: with the
  program calling only `Called`, the interface procedure `Uncalled` (frame
  10Ah) is absent from the linked EXE while `Called` (frame 102h) is present;
  with both called, both are present. `{$Y-}`, `{$Y+}`, `{$L-}` and the same
  directives in the program change nothing, so the reference has to come from
  code. The OTCHLAN site that should carry P4D1E's reference pushes its
  arguments across a nested call: A0 (`push ds; push di`, 0D57:27DB) lands on
  the stack first, then P6779's own two arguments (0D57:27DD..27E4), which its
  `retf 4` pops back off, then A1..A5 (0D57:27E8..27FE) and the `push cs; call`
  - 20 bytes in all, matching P4D1E's `retf 14h`. A row that walks backwards
  from the call stops at the nested call and parses three arguments against the
  six-parameter callee, which is why the site stays BASM and the callee drops.
  The cause is the unclaimed argument pushes in front of `near_call_pair`'s
  pair, not the same-segment `lcall` rule the earlier entry named:
  `attempt_near_call` matches this idiom and declines only because those pushes
  are still free.

- The string chain's literal cannot be hoisted without a second partition pass
  2026-10-23. The P0573 chain at 0D57:05A7 opens `str_expr_chain` with temp
  depth 0x314 (L788, the accumulator), a `lea [bp-0x100]` source, and the
  literal at record offset 0x571 (the ";" the log entry above names). The row
  would spell the original's three steps - `_StrMove` the accumulator,
  `_StrCat` the hoisted record, `_StrCopy` back - if the accumulator resolves
  to a named string local via `_temp_named_local`, so I added a chain-walk to
  `sweep_string_op_depths` so the partition sees depth 0x100's string use and
  names it. The walk made the partition name depth 0x100 as an open string on
  the *first* pass, which collided with the frame-capacity check in the row and
  dropped 0D57 from 49/49 to 47/49 at the shapes gate (spans 0x0573, 0x0C13,
  0x0FC7, 0x22FD, 0x3F97, 0x1570, 0x1AD0, 0x273F all failed; the census reports
  the first). The partition runs before `_emit_span` populates `ctx.frame_ws`,
  so `temps=512` (two 0x100 workspace levels) excludes depth 0x100 from naming
  on that pass; the trimmed second pass (sub_sp - 256*ws) is the only pass that
  could name it, and by then the span has already failed. The TODO's action
  therefore needs the workspace accounting and the partition to agree in one
  pass, not a sweep change. Reverted; baseline is 368 passed.

- A BASM near call needs `near ptr` to keep the 3-byte form 2026-10-23. Probe
  DROP in `probes/py/farcall_probe.py` first established that the linker drops
  a unit procedure that no code references (frame 10Ah absent) and that
  `{$Y-}`, `{$Y+}` and `{$L-}` do not change it, while a `call` from inline asm
  keeps it. Probe CALSP then measured the spelling: the target procedure is
  declared `far` in the interface, so an unqualified `call Callee` assembles as
  a 5-byte `9A far` transfer, while `call near ptr Callee` assembles as a
  3-byte `E8 rel16` whose displacement targets the callee entry (offset 0 of
  the unit segment in the probe) - the same size and form as the manual-far
  idiom's `push cs; call rel16`. Both spellings keep the callee. The `db $E8,
  lo, hi` form the emitter used for every near call whose target is not a label
  inside the BASM run wrote the right bytes but left the callee unreferenced,
  so the linker dropped it. `_asm_block` now renders a near call to a located
  span start as `call near ptr Pxxxx` and leaves local labels and foreign
  targets as before. Measured on the OTCHLAN bundle: the linked 0D57 unit
  carries 49 procedure spans (the original's 49) and its segment is 26976 bytes
  (the original's 26976), with reloc-masked content diffs 16144 against 16270
  before the change; the manual-far call at 0D57:27F9 emits `E8 19 25` to the
  rebuilt P4D1E entry (the displacement differs from the original's `E8 1B 25`
  because the rebuilt statement run above it is two bytes shorter, not because
  the target is wrong). The plain `call Pxxxx` spelling used first assembled
  far, grew the segment to 27136 and raised the diffs to 20557; the probe
  explains why.

- The string chain is lowered; only the loop temp shifts it 2026-10-23.
  Measured on the linked OTCHLAN bundle: P0573's body (0D57:0573..06C5) matches
  the original instruction for instruction except one unmasked byte, the low
  byte of the chain accumulator's `lea` displacement at 0x5A9 (0xEC to 0xEA,
  depth 0x314 to 0x316). Every helper segment word differs (0x1CF1 stock System
  or 0x1BB4 TPD1BAE against the original's 0x1BAE) but those words are
  relocation sites and the ledger masks them. The ";" record at 0x571 is
  byte-identical (`01 3B`) and the linked code loads it with the same `mov di,
  0571h`. The emitted statement is `A0 := A0 + ';';`; TPC lowers it to exactly
  the original's three steps - `str_copy` the accumulator from A0, `str_append`
  the literal, `str_insert` back into A0 with maxlen 0FFh. The earlier reading
  that the source was `L524 := A0; L524 := L524 + ';'; A0 := L524;` is
  superseded: a named local would make the third step a plain copy, while the
  original's tail is the bounded insert of the chain accumulator. The
  depth-0x100 partition candidacy tried earlier is not needed either: the
  destination resolves through the A0 value-parameter temp (ctx.param_temps),
  not a named local. The two-byte shift is a frame-partition effect: the
  partition declares the BASM loop's bound word at depth 0x216 (L534) as a user
  local, so TPC places the string workspace below it at 0x316. The original
  lets TPC own that word as a loop temp, so its workspace sits at 0x314 and
  overlaps the temp's top byte. Matching it needs the loop lowered to Pascal,
  not another chain rule; the TODO bullet is removed as its action is complete.

- The data-segment head is not linked as a unit 2026-10-23. OTCHLAN's last
  relocation-delimited range (1CDDh, 224 bytes) is the data head, not code: the
  data base is max(reloc_targets)*16 and the range starts exactly there, but
  data pointers into it put it in the referenced set, so reconstruct_bundle
  linked it as a phantom TPD1CDD code segment duplicating the head. The bundle
  now skips a non-filler range at or above the data base; a zero filler there
  keeps its existing merge into the host (BOMBKI's 1D49h tail). Measured on the
  OTCHLAN bundle: TPD1CDD.PAS/OBJ vanish, the wrappers' uses clauses drop it,
  the link succeeds, and the segment order becomes Otchlan, TPD0CFB, TPD17C6,
  TPD0D57, TPD13ED, Dos, Crt, TPD1BAE, System (the stock System moves 1CF1h to
  1CE3h, -14 paragraphs). The linked data segment is 23376 bytes, the
  original's size, and byte-identical to it, so TPDLOW's typed constants supply
  the head. Every other ledger row is unchanged (0CFB 8, 0D57 16144, 13ED
  13278, 17C6 11219, TPD1BAE 0, Crt 9), and BOMBKI stays raw-byte-identical.

- The `near ptr` conversion is blocked by Error 124 headroom, not by label
  interplay 2026-10-24. Prototype: render a shortenable E9 jmp with a known
  label as `jmp near ptr`, let _try_pascal_label take it, and anchor spanless
  `if` heads on their asm-local definition line. BOMBKI then converts all ten
  db-note sites in the pre-entry/body renders, but the bundle fails to link:
  "Error 124: Statement part too large" (BOMBKI.PAS line 3586, the main body).
  Falsification of the earlier "label interplay" premise: the converted body
  meters 36280 against the 36286 of the unconverted one, yet bisecting which
  sites convert gives 3 sites byte-perfect (BOMBKI 62928/62928, 0 diffs) and 4
  or more failing, whichever sites are picked. Padding the linking main with
  `asm nop end;` lines finds 3 spare lines for the baseline render, 2 with one
  site converted, 1 with two and 0 with three, so the real headroom is a few
  lines and each converted site costs about one. Probe
  probes/py/costplabel_probe.py: a defined Pascal label costs ~10.6 per line
  (3098 label+nop lines fit), a label plus a `jmp near ptr` use ~21.2 (1549
  fit), forward or backward alike, so the model's 1.9 _DEF_EXTRA undercharges
  the Pascal-label case; the body-target envelope (36600) has no margin for it.
  Also measured: lowering shortenable_jump's 16-byte margin to 0 (E9 jumps
  measured at |disp| 125..143 in BOMBKI/OTCHLAN mains) keeps BOMBKI
  byte-perfect but changes six pinned renders. Source changes were reverted;
  the next step is either a body target recalibrated from the label probe or
  hoisting enough body bytes elsewhere to free Error 124 room.

- Byte-shift census of the OTCHLAN link 2026-10-24 (byte-perfect campaign, step
  1). Linked the bundle and walked every segment against the original with an
  instruction-level diff (build/tmp scripts, OTCHLAN-specific). The
  40514/16144/13278/11219 masked-diff counts are mostly cascade: one shift
  turns every later byte into a diff. The segments show fewer than 100 shift
  sites in total (main ~70, 0D57 12, 13ED 9, 17C6 7, 0CFB none), in a few
  classes: a `dec ax` the original lacks (13ED x6, 17C6 x34: the host declares
  the 1-based record table `[0..N]` and renders `G[I - 1].F`, while the
  original folds the lower bound into the displacement;
  probes/py/arrlo1_probe.py: `array[0..9]` with `G[I - 1]` emits `dec ax`,
  `array[1..10]` with `G[I]` does not), an extra `pop bp` or `push bp ; mov bp,
  sp` (frame size classes), and `jne N` rendered as `je N ; jmp N` (x8). Fixed
  in this entry: the imm16 ALU form. The original `81 C7 09 00` (`add di, 9`,
  36 sites in the main, 0D57 and 17C6 pre-entry code) was rendered as text,
  which TPC assembles to `83 C7 09`; every spelling (decimal, hex, a `const`)
  shortens, only an offset operand or `db` keeps the word form
  (probes/py/imm16form_probe.py). db_note now emits such values (-128..127) as
  data. Measured: BOMBKI still byte-perfect, 0D57 masked diffs 16144 -> 7239
  and its shift events 12 -> 5, 0CFB 8 -> 5, the main grows by the data bytes
  it no longer shortens (delta +48 -> +80 before the other classes are fixed).

- Folded record tables declare `array[1..N]` 2026-10-24 (byte-perfect campaign,
  step 1). A record table whose code addresses fold one stride out of the
  displacement (sweep_record_tables' shifted path) was declared `[0..N-1]` and
  accessed `G[I - 1].F`, which TPC compiles with an extra `dec ax`
  (probes/py/arrlo1_probe.py: `array[0..9]` with `G[I - 1]` emits `dec ax`,
  `array[1..10]` with `G[I]` does not). The layout now carries its lower bound
  (RecordLayout.lo, 1 for the folded path), the declaration is `array[1..N]`,
  and the access renderers drop the `- 1` for it. Measured on the OTCHLAN link:
  TPD13ED 15776 -> 15760 bytes (original 15760), masked diffs 13278 -> 1250,
  shift events 9 -> 2; TPD17C6 14336 -> 14304 (original 14304), shift events 7
  -> 1; TPD0CFB masked diffs 0. BOMBKI stays byte-perfect. Remaining
  main-segment classes: extra `pop bp` (x11), `jne N` as `je N ; jmp N` (x8),
  and frame head/tail differences (push bp ; mov bp, sp x2, x2 deleted).

- Data-segment words in linked OBJs relocate to the data unit 2026-10-24.
  TPD1BAE showed 7 relocs original against 5 linked since 0c17918. The two
  missing sites are its `mov dx, <ds> ; mov ds, dx` pairs (+1, +11Bh). Before
  0c17918 they were relocated, but to the phantom TPD1CDD code unit (1CE3, data
  segment 1E1F), so the ledger's reloc-site masking showed 7/7 and 0 diffs
  while the word named the wrong segment; after it the fixup symbol no longer
  resolved and the word stayed the literal 1CDD, which falls inside TPD1BAE's
  own range. Probe probes/py/dsfixup_probe.py (TPC 7.01): an OMF segment-base
  fixup framed by an EXTDEF naming a Pascal global resolves to the data segment
  (word = the image's data paragraph, loader reloc present), for a program
  global, an interface global of another unit, and a typed constant of a
  code-less unit alike; the bare literal stays 1CDD with no reloc, and the
  wrapper must `uses` the owner (Error 46 otherwise). Linked OBJ words equal to
  the data paragraph now carry that fixup against `Low` and their wrapper `uses
  TPDLOW` (project.reconstruct_bundle, data_users). Measured: TPD1BAE 7/7
  relocs, all four DS loads (the OBJ copy and the implicit System) point at the
  data segment 1E10, 0 diffs; other rows and BOMBKI unchanged. The reloc-site
  mask still hides the value, so this is checked by the new static test and the
  DS-load scan in build/tmp, not by the ledger.

- The gated pre-entry unit route (`TPDECOMP_PREENTRY_UNIT=1`) now compiles and
  links on OTCHLAN 2026-10-24. It failed with Error 5 at two sites, both lines
  the unit renderer places inside its own `asm` block (`stmt` flag set):
  _goto_trivial_jumps turned a `jmp` there into a `goto` (a statement inside
  `asm`), and _convert_cross_chunk dropped the flag from a `call
  TPD_CODE_PREFIX_NN + Kh` line so _asm_block opened a nested `asm`. Both keep
  the line as asm now. Measured with the route on: 4 of 6 sized-frame spans
  splice (095B, 2440, 3255, 4919); the link succeeds, TPD0CFB/13ED/17C6/1BAE
  unchanged, main 53168 -> 53312 bytes against 53248 with the route off, so the
  route stays gated. The extra bytes come from recovered `ret N` spans the
  splice declines: they are cut as their own piece (param_ends) and trimmed to
  a bare RET, which loses the `ret N` bytes (x5 `ret 4`, x2 `ret 8`, x1 `ret
  0x18` in the diff). Letting the splice decide first needs the cut set to
  follow the applied set; a naive iteration (re-cut with the applied ends)
  applied 1 of 39 spans instead of 4 and was reverted.

- Counted loops render as `for` 2026-10-24 (byte-perfect campaign, main
  segment). The eight `jne N` -> `je N ; jmp N` sites (+16 bytes) were loops of
  the shape `V := A ; jmp T ; L: inc V ; T: body ; cmp V, B ; jne L`, which the
  decompiler spelled as a goto loop. Probes probes/py/forword_probe.py and
  probes/py/forglobal_probe.py (TPC 7.01): `for V := A to B do` over a global
  Word or Byte compiles to exactly that shape (`dec` for `downto`), in the main
  block and in a procedure, while the goto spelling lowers `if V <> B then goto
  L` to `je over ; jmp L` and reloads the counter through ax (two bytes
  longer). The bytes decide the match (a two-byte jump over exactly one inc/dec
  of the counter's own address) and the statement lines supply the bounds;
  _fuse_for_loops fuses only when nothing else references the loop's labels and
  the bound runs in the loop's direction. OTCHLAN renders 7 such loops (G104E
  x6, G01AE); BOMBKI renders none. Measured on the OTCHLAN link: main delta +80
  -> +64 bytes, the 8 `jne` blocks gone from the instruction diff; BOMBKI
  byte-perfect, TPD0CFB/13ED/17C6 unchanged. The bare-goto count in the OTCHLAN
  render drops 140 -> 126.

- Sized `begin` pieces drop their raw frame 2026-10-24 (byte-perfect campaign,
  main segment, extra `pop bp` class). Probe probes/py/beginframe_probe.py (TPC
  7.01, `{$S-}`): a `begin ... end;` procedure always gets its own `55 89 E5`
  head and `5D C3` tail, so a body that also carries the original frame doubles
  both ends, with or without locals (BFRAW, BFSTM, BFLOC, BFNHD all show two
  `push bp ; mov bp, sp` and two `pop bp`). A statement piece with a sized
  frame (`mov ax, N ; call check ; sub sp, N` after the head) kept its raw head
  and tail; the checked-pair drop already removed the `xor ax, ax` pair for the
  bare-frame pieces. The sized form now drops its head and final `pop bp` the
  same way (pieces whose head is not their first spanned line keep both, see
  below). Measured on the OTCHLAN link: main delta +64 -> +48 bytes, extra `pop
  bp` 11 -> 8; BOMBKI byte-perfect. The remaining 8 sites (30B2, 7A23, 7D60,
  7E59, 7F5D, 89B9, 92AA, 94D2) are `begin` pieces that open on a record run
  ahead of their frame: TPC pools only the literals statements name, before the
  procedure, so a raw `db` run inside the body lands behind TPC's frame and the
  piece cannot drop its head. _plain_spans explains why these do not hoist (a
  record no converted statement names, or an order that differs from the
  first-use order). Probe probes/py/deadlit_probe.py: a literal in a branch TPC
  folds away (`if False then WriteLn('dead')`, `if 1 = 2`, `while False`) still
  enters the pool before the procedure and generates no code, which is the
  lever for pooling a record no live statement names.

- Leading record runs pool through dead statements 2026-10-24 (byte-perfect
  campaign, main segment). A `begin` piece that opens on its record run
  (records TPC would pool ahead of its frame) kept them as `db` lines in the
  body, so they landed behind TPC's own frame and the piece could not drop its
  raw head. Probes probes/py/deadlit_probe.py and probes/py/poolorder_probe.py
  (TPC 7.01): a literal in a branch TPC folds away (`if False then ...`, `if 1
  = 2`, `while False`) still enters the pool ahead of the procedure and
  generates no code; the pool keeps source order, a later live use of the same
  literal reuses the pooled copy, the pool is deduped, and a dead `Write`
  leaves the data base unmoved. So a `begin` piece whose records tile the bytes
  up to its frame head gets one `if False then Write('lit');` per record in run
  order (_pool_leading_records), its `db` lines go, and the sized-frame drop
  then applies (the head is now its first spanned line). OTCHLAN: 45 such
  statements across 7 pieces (spans 1AD5, 30E2, 40B0, 7A33, 7D85, 7E85, 92BA);
  main delta +48 -> +32 bytes, masked diffs 37119 -> 33619; BOMBKI untouched
  and byte-perfect. The other 23 spans with a record run stay as they were, for
  these reasons (build/tmp census of the guards): no entry mapped for the span
  (14: 14DE, 2440, 288C, 3255, 35D2, 486F, 4919, 4CBD, 6B23, 8BBA, 8DE0, 9029,
  9B08, A803), a one-character record inside the run that is no pooled string
  (8 spans, several also in the no-entry list: 14DE, 288C, 4CBD, 6B23, 8172,
  9537, 9B08, A803), a piece that starts before or after its run (095B, 3D40,
  76D7, and the two plain pieces 396E and 3EED), and spans with no converted
  statement (0005, 0A41). The three double `pop bp` sites left in the linked
  main (7A1F, 89A9, 929A) are 10, 14 and 18 bytes past the original sites 7A15,
  899B and 9288, which close spans 76D7, 8172 and 9029: the first needs its run
  to meet the head, the second a one-character record handled, the third its
  entry mapped.

- Cause of the 130D/148E block 2026-10-24 (byte-perfect campaign, main segment;
  analysis only, no source change). The +78 at 130D is exactly the four
  'Patrzysz na ...' records (19+19+21+19 bytes) pooled ahead of piece 03, and
  the matching -94 at 148E is where they sat in the original. Piece 03 holds
  three spans (130D `ret 24`, 13E0 `ret 8`, 14DE) because a `ret N` span is not
  cut off unless its parameters are declared, so the whole piece is one
  procedure: TPC pools the literals of its converted WriteLn statements ahead
  of that one procedure, while the original had each span as its own procedure
  with the records in between. Cutting the `ret N` spans needs the
  recovered-parameter header in the ungated path, which today exists only
  behind TPDECOMP_PREENTRY_UNIT. Probes for that route:
  probes/py/asmparam_probe.py (TPC 7.01): a parameterised `assembler;`
  procedure gets `55 89 E5` and `5D C2 N 00` from its header, without a string
  copy for either `const S: string` or value `S: string`; the same header in
  `begin` mode with a value string adds the 256-byte copy prologue, so a begin
  piece would need `const` for value strings. probes/py/onechar_probe.py: a
  one-character record is pooled by `S := ';'`, `if S = ';'`, `Q(';')` and
  `Write(S + ';')`, but not by `Write(';')` (a Char), so the dead statement for
  such a record needs a string variable. Constraints found for the cut: the
  piece's records and the 16 data bytes ahead of 13E0 (five records, `;` among
  them, not detected as records today) must pool ahead of TPC's frame, which an
  `assembler;` procedure with parameters cannot do (its frame comes first), so
  those pieces need `begin` mode with `const` strings and dead pool statements;
  the call offsets into a cut piece then count from the frame, not from the run
  start. Of the 21 `ret N` spans, 130D is the only one with no bytes ahead of
  its head.

- Recovered `ret N` spans cut into headered pieces by default 2026-10-24
  (byte-perfect campaign, main segment; the 130D/148E block). Until now the
  parameter recovery and the per-span cut ran only behind
  TPDECOMP_PREENTRY_UNIT, so a `ret N` span stayed joined to its neighbour and
  TPC pooled the neighbour's converted-WriteLn literals ahead of the one merged
  procedure (+78 at 130D, -94 at 148E in the instruction diff). The default
  route now recovers the parameters, cuts every recovered span it can
  (_param_cut_ends: the span alone in its piece, nothing naming the bytes that
  vanish into TPC's frame, the bytes ahead of its head empty or poolable) and
  declares the header itself: (const A0: string; ...) for value strings,
  because a `begin` procedure with a value string copies it in its own prologue
  (probes/py/asmparam_probe.py: APVLB adds the 256-byte copy, APASM and the
  `const` form do not). Probe results for the other pieces of the design: an
  `assembler;` or `begin` procedure with a header always gets `55 89 E5` and
  `5D C2 N 00` itself, so the raw head and the `pop bp` before the trimmed `ret
  N` drop (_drop_param_frame); bytes ahead of the head can only pool through
  dead statements in `begin` mode, and a one-character or empty record needs a
  string variable for its dead statement (probes/py/onechar_probe.py:
  `Write(';')` is a Char and pools nothing); the gap before a head is read as
  records by tiling it from the previous span's end (the string detector's
  thresholds missed the 1 to 3 character records around 13D0, so the tiled
  starts anchor it now). _UncutParam/_param_cut_ends keep a cut only when it
  lands alone in one piece (size splits and fused tails fall back to the joined
  form, and the caller re-runs with those spans excluded). Calls into a
  headered piece keep their own pushes as `asm call NAME end;`. Measured on the
  OTCHLAN link: 17 of 21 recovered spans cut (the other four: 40B0 and 486F
  with jump targets inside the tail, 4919 and 4CBD behind an uncut span); main
  delta +32 -> +16 bytes, shift events 52 -> 11, masked diffs 33619 -> 34920
  (the diff count rose because the instruction-level classes it hid are now
  exposed as plain byte diffs; the size delta and the shift count are the
  meaningful numbers here), 27 pieces instead of 19; BOMBKI byte-perfect and
  unchanged. Remaining blocks: the uncut 40B0 region (+151, +771 at the span),
  48FF..4CB7 and 6786..693B deletions, and the two `jne`/`je` over-jump flips
  at ADD4 and BA4C.

- The last four recovered `ret N` spans cut 2026-10-24 (OTCHLAN main).
  40B0..485A was rejected because `jle 4856` names its `pop bp`; 486F, 4919 and
  4CBD then failed `joined-before` behind it. A jump to the `pop bp` needs no
  exclusion: the dropped raw `5D` leaves the label line in place, and it lands
  on the `5D` that TPC's own tail starts with. With all 21 spans cut, the
  OTCHLAN link main is 53168 / 53168 bytes (it was +16), shift events 11 -> 4,
  unresolved diff bytes 8517 -> 987; there are 30 pieces. BOMBKI is
  byte-perfect and unchanged. Remaining instruction-diff blocks in the main
  segment: one byte deleted at 2658, a replace at 3977, the `jne`/`je` flips at
  ADD4 and BA4C (+2 each), and the C703..C942 region after the last span (+315
  inserted, then deletions that net it back out).

- Main-block records pool ahead of the entry 2026-10-24 (OTCHLAN main, after
  the ret-N cut). Two causes: 1. Trailing record piece. The 54 records between
  the last procedure (C6DC) and the main entry (C92E) are the main block's own
  pool. Kept as a `db`-only piece, they landed ahead of the literals the main
  block's live statements name (+315 at C703, deletions after it).
  probes/py/mainpool_probe.py: dead `if False then Write(..)` statements at the
  head of the main block pool in source order right before the entry, and a
  later live use reuses the copy (MPDED: aa, bb with the live order bb, aa).
  _pool_trailing_records emits them and drops the piece when the main block
  stays one statement part. The `begin` calls to 396E/3EED then also went (the
  pooled pieces kept their pre-_mark_plain entries; only re-pooled pieces
  re-map). 2. Empty record. probes/py/deadempty_probe.py: `if False then
  Write('')` (and `Q('')`, `S := S + ''`) pools `db 0`; `S := ''` and `S = ''`
  do not. The dead statement for `''` was the string assignment, so 2656 lost a
  byte. Result on the OTCHLAN link: main 53168 / 53168, shift events 2 (the
  `jne`/`je` flips at ADD4 and BA4C), masked diffs 7039; BOMBKI byte-perfect
  and unchanged.

- Unfused numeric goto twins go back to asm 2026-10-24 (OTCHLAN main aligned,
  no shifts left). probes/py/twingoto_probe.py (TGFWD/TGBCK): TPC lowers `if C
  then goto L` to `j<not C> +2 ; jmp L` at any distance. A twin line for a
  header ending in a direct `jcc L` only holds its bytes once a fusion folds
  it; two unfused twins (ADD4, BA4C) gained the jmp. _dissolve_twins puts those
  back as asm `cmp ; jcc L`. Result on the OTCHLAN link: main 53168 / 53168,
  shift events 0, masked diffs 87 (BOMBKI byte-perfect and unchanged). Of the
  87 bytes, 82 are far-call offsets into TPD0D57 that are 2 or 3 lower (the
  known two-byte helper-call offset class, for example 63F9 -> 63F7); the other
  5 are jcc displacements at 099A/09AB/09D7 (the 095B string chain: the rebuild
  jumps to 09F6 instead of 09BE/09EA), 3014 and 83DC.

- The 095B string chain is an `or` 2026-10-24 (open). The chunk renderer nests
  `if S <> 'kopalnia.are' then begin if S <> 'podzamk.are' then begin if S =
  'podzskul.are' then begin` and the blocks close past the body at 09BE, so TPC
  retargets the first two `je` from 09BE to 09F6 (3 of the 5 non-call diff
  bytes; 09D7 is the inner chain of the same shape).
  probes/py/strorchain_probe.py SOC3: `if (S = 'a') or (S = 'b') or (S = 'c')
  then BODY` lowers to exactly `je BODY ; je BODY ; jne END`, so the fix is
  string guards in the or-chain recognizer (or_ands_chain only takes num/arith
  guards today). Not done yet.

- TODO pruned to action items 2026-10-24. Dropped as done: the anchored
  short-string records in the named pre-entry gaps (00B1/013A/0399/13E0/ 899E
  pool through dead statements since the ret-N cut) and the main segment
  shift-class list of the earlier measurement (sized frames, jne/je flips,
  130D/148E/1ABF/23BA blocks; the main now has no shifts). 4CBD sized-frame
  support is in (the span owns its `(A0: Byte)` header); only its TextColor
  conversions remain. The two-byte helper-call offset item is folded into the
  TPD0D57 far-call offset item (same 2-3 byte low call targets), and the
  System-subset and UpCase items are merged.

- String `or` chains render as one `if` in chunks 2026-10-24 (OTCHLAN main, the
  095B entry above). _or_cond_sites finds disasm.or_chain heads (earliest start
  per then-part/join pair) and _qualify_chunk_or_sites renders `if (S = 'a') or
  ... then` when every rung names a string variable and a known record, no
  outside jump lands inside, and the chain and body sit in one span; a chain
  only takes over when all its rungs already qualified as single chunk
  compares, so the literal hoisting stays exact. The arm runs ahead of the
  single-compare arms (a chain nested in a committed body, like 09C8 inside
  098B, would otherwise open as one compare). Four chains convert on OTCHLAN
  (098B, 09C8, 2EA7, 83CD); BOMBKI byte-perfect and unchanged. OTCHLAN main:
  masked diffs 87 -> 83; left are the 82 TPD0D57 far-call offset bytes and one
  jcc at 3014. 3014 is the exit of `repeat ReadLn(S) until (S = 'm') or (S =
  'k')` (2FD7..3016: `je EXIT ; jne TOP`), which the render reads as an empty
  `if (S <> 'm') and (S = 'k') then begin end;` - a string repeat-until `or`
  shape, not handled yet.

- String repeat-until `or` exits in chunks 2026-10-24 (OTCHLAN 2FD7).
  probes/py/strrepeat_probe.py: `repeat BODY until (S = 'm') or (S = 'k')`
  lowers to `je EXIT` for every disjunct but the last and a backward `jne TOP`
  for the last (SRP2/SRP3; a single test is a lone `jne TOP`, SRP1), exactly
  the 2FD7..3016 bytes. _repeat_or_sites finds such chains,
  _qualify_chunk_repeat_sites requires named string rungs, one span, and no
  jump crossing the loop boundary; the pre-entry renderer opens `repeat` at the
  top and closes with the `until` line. OTCHLAN main: masked diffs 83 -> 82,
  all of them the TPD0D57 far-call offset bytes; BOMBKI byte-perfect and
  unchanged.

- Unit functions and RandSeed stores 2026-10-24 (OTCHLAN units). Two causes
  moved every later unit address, and so every main-segment call into the
  units:
  1. Result reload. probes/py/funcreload_probe.py (FRW/FRB/FRWR): TPC appends
    `mov ax, [bp-2]` (Word) / `mov al, [bp-1]` (Boolean) after a scalar
    function's statement part itself, so the exit-idiom instruction that makes
    _result_decl_text declare the function must not be rendered too (+3 per
    function: 0D57 66A7/6779/6877, 13ED 3645/3767, 17C6 0386). The span body
    now ends before it. 2. RandSeed halves. probes/py/randseed_probe.py: `X[1]
    := 0` over the Integer array view lowers to `xor ax, ax ; mov` (one byte
    short of the original `mov word ptr [0C6h], 0`), while `RandSeed := 52539`
    and `LongInt(X) := 52539` store both halves as immediates (RSLNG/RSCST).
    The unit word-store row emits the typecast when both halves of one two-word
    array view are immediate stores (0D57 481B, 4951). Result on the OTCHLAN
    link (reloc-masked): main 87 -> 2 bytes (one far call 66A7 -> A4D6),
    TPD13ED and TPD17C6 0 (were 4 and 4 after cause 1 alone, 1250 and 11289
    before), TPD0D57 7233 -> 14 (13 `lea di, [bp-N]` displacements that swap
    100h-apart frame temps, plus one); BOMBKI byte-perfect and unchanged.

- Unshaped far calls name their unit entry 2026-10-24 (OTCHLAN 48AB).
  _unshape_asm_only_span_stmts re-rendered the instructions of a dissolved
  shape statement without `unit_entries`, so a far call into a source unit came
  out as `call TPDR0D57 + 66A7h`. TPDR0D57 is the segment-base public the unit
  carries on one of its entries (see _alias_unit_base_publics; here P3E2F at
  3E2F), so the offset landed at 3E2F + 66A7 = A4D6. The fallback arm already
  passed the entries; the unshape pass now does too. OTCHLAN main: masked diffs
  2 -> 0 (the main segment matches the original after reloc masking); TPD0D57
  still 14.

- String call operands with a deeper temp spell Concat 2026-10-24 (OTCHLAN
  0D57: 12F0, 2AC9, 5670/568D, 56EB/5708, 5A1A). probes/py/strtemp_probe.py
  (7.0 and 7.01 alike): `G := G + F(1) + ';'` lays the accumulator at [bp-200h]
  and F's result at [bp-100h] (STA), while `G := Concat(G, F(1), ';')` swaps
  them (STF) and is otherwise byte-identical; parenthesizing, other statements
  and local layout keep the `+` order (STB..STI). The original holds the Concat
  order at these sites, so attempt_expr_chain spells a chain as Concat when a
  call operand's result temp sits deeper than the chain temp. TPD0D57 masked
  diffs 14 -> 4 (05A7, 2749, 6726: other temp-depth cases, plus one).

- One-sided Boolean results 2026-10-24 (OTCHLAN 0D57:6710). The exit idiom rule
  wanted both 0 and 1 stores into the reloaded byte, so a `if C then F :=
  True;` body stayed a procedure and its value-string copy landed at [bp-100h]
  instead of [bp-102h]. probes/py/ funcreload_probe.py FRBT: a one-sided
  Boolean function lays the result word above the copy exactly like the
  two-sided one. _bool_result_idiom now accepts any non-empty 0/1 store set.
  TPD0D57 masked diffs 4 -> 2 (05A7, 2749 left); BOMBKI byte-perfect and
  unchanged.

- The last two TPD0D57 diffs are local-counter `for` loops 2026-10-24 (open).
  0D57:0573 and 22FD (26E1) open with `mov al, [S] ; xor ah, ah ; mov [bp-N],
  ax ; mov ax, 1 ; cmp ax, [bp-N] ; jle +3 ; jmp END ; mov [bp-I], ax ; jmp T ;
  L: inc word [bp-I] ; T:` and close with `mov ax, [bp-I] ; cmp ax, [bp-N] ; je
  +3 ; jmp L`. probes/py/forlocal_probe.py: that is `for I := 1 to Length(S)
  do` (FLA/FLI/FLG: the limit word is a compiler temp allocated when the `for`
  compiles, so temps of statements inside the loop sit 2 bytes lower, while
  statements before it keep the higher depth; FLC). The unit renderer keeps the
  loop as asm over a declared local, so the string temps of the statements
  before it (05A7: [bp-314h] vs the rebuild's [bp-316h], 2749) come out 2 bytes
  off. Needs a unit `for` row with the limit as an undeclared temp.

- Unit local-counter `for` loops 2026-10-24 (OTCHLAN 0D57). New
  attempt_for_local row: `for I := A to/downto B do BODY` over a frame counter
  with a non-constant limit. probes/py/forlocal_probe.py: the limit word is an
  undeclared compiler temp at the frame bottom (FLA/FLC), `ja`/`jbe` past-tests
  mean Word and `jg`/`jle` Integer (FLA/FLI), `downto` steps with `dec` and
  tests `jb` (FLD), and a body past short range takes `j<not past> +3 ; jmp
  END` in the head and `je +3 ; jmp L` in the tail (FLF). The declared area is
  re-partitioned to end right above the deepest limit; the row stays off for a
  span whose frame is neither limit+256*ws nor limit-2+256*ws (asm in the body
  can reach temps no converted statement allocates), and for a statement that
  would cross the body end. Three loops convert (0573, 22FD's 26DC, plus one
  more); the span-census gate list is unchanged. Result on the OTCHLAN link
  (reloc-masked): every segment of the original matches - main 0, TPD0CFB 0,
  TPD0D57 0 (was 2), TPD13ED 0, TPD17C6 0, TPD1BAE 0, _TPD1B44 0. BOMBKI
  byte-perfect and unchanged.

- Unit link order matches the original 2026-10-24 (OTCHLAN). The link placed
  TPD17C6 at 0D57h, ahead of TPD0D57 and TPD13ED. TPC compiles a unit's
  interface uses, then its implementation uses, depth-first from the program's
  uses clause, skipping a unit already in progress, and links in reverse
  post-order (LINKORDER plus the ORD/cycprobe battery, logged 2026-10-09/12).
  That model, _predicted_link_order, reproduces all three OTCHLAN link layouts
  measured today (the bundle as emitted; TPD13ED implementation-uses TPD17C6
  alone, no change; that edge plus the main uses listing TPD0D57, TPD13ED,
  TPD17C6, original order; the main reorder alone, no change). _fix_link_order
  applies the smallest such change when the model predicts another order than
  ascending paragraphs: the misplaced window takes its own slots in the main
  uses clause in link order, and each unit gains an implementation-uses edge to
  its successor where needed (first in the clause, and refused if any declared
  name would change owner). OTCHLAN: main uses ... TPD0D57, TPD13ED, TPD17C6
  ...; TPD13ED implementation-uses TPD17C6. Linked paragraphs now equal the
  original's (0CFB, 0D57, 13ED, 17C6, 1B44, 1B4C, 1BAE); every segment matches
  after reloc masking. BOMBKI's order already matched (no change;
  byte-perfect). The whole image still differs: TPC also links its own System
  at 1CDDh (4832 bytes) and the extracted TPD1BAE keeps the original System
  bytes, so 4440 relocated words name 1CDDh instead of 1BAEh, 6 name the data
  segment (1E0Bh vs 1CDDh), and 9 Crt bytes at 1B525h differ (the known Crt
  content diffs). That is the System link subset item.

- System helpers cannot be named from source 2026-10-24 (the TPD1BAE demotion
  blocker). The extracted System stays linked because ~2070 raw `call TPDR1BAE
  + off` asm sites (OTCHLAN main 1545, 0D57 260, 13ED 148, 17C6 119, 0CFB 4; 35
  offsets) and the Crt OBJ's TPDR1BAE external resolve only against its OBJ.
  probes/py/sysname_probe.py (7.0): BASM cannot call a System routine by name
  (`call UpCase`, `call System.UpCase`: Error 160), `@UpCase` is no address
  (Error 88), and helper names do not exist (`StrEqual`: Error 3;
  `System.@StrEqual`: Error 82). The inference that every assembly site
  had to become Pascal moved to `analysis-errors.md`. Census by helper
  (fingerprinted names; `?` is
  not catalogued yet): io_check 292, str_eq 263, str_insert 191, text_write_str
  140, int_to_real 128, text_writeln 119, text_readln 117, text_read_str 82,
  str_append 64, text_write_long 57, str_copy_fn 56, real_trunc 54, real_mul
  52, ?1299 45, str_copy 43, real_div 38, ?0530 (StackCheck) 37, ?109F 35,
  text_read_int 34, str_of_long 29, random_limit 27, file_assign 23, ?0C12 22,
  file_close 22, file_open_reset 21, text_write_char 20, ?115E 18,
  file_open_rewrite 13, upcase 13, str_of_char 7, others 11.
- UpCase (System block 44) 2026-10-24. probes/py/upcase_probe.py (UC1..UC5):
  `S[1] := UpCase(S[1])`, `C := UpCase(C)` and the Byte/ShortInt casts all
  compile to `mov al, X ; push ax ; call UpCase ; mov X, al`, and the 16-byte
  body matches the game's System block at 12CAh exactly. New `upcase` helper
  fingerprint, disasm.upcase_assign, and a chunk row for global byte cells:
  OTCHLAN 3941..3943 now read `B0D39 := ShortInt(UpCase(Char(B0D39)));` (three
  sites; the 13 frame-local ones are still asm). With the block pulled, the
  stock System TPC links is byte-identical to the game's (4848 bytes, the same
  7 relocations, 0 unmasked diffs), so demoting TPD1BAE needs no System subset
  work any more, only the raw call sites above.

- Crt closed 2026-10-24 (OTCHLAN 1B4Ch). The 9 Crt content bytes were the
  linker's: the recorded delay-calibration patch moves code (three data stores
  now sit at block offsets 2Ah/2Eh/32h, where stock holds no relocated word),
  while the patched TPU kept the stock relocation entries, so the linker wrote
  data words into the moved instructions (2Dh/30h/34h/38h).
  probes/py/crtreloc_probe.py: with the stock entries the linked window differs
  from the game's in 7 non-relocated bytes, with entries that follow the moved
  code in 0. Patch records gain an optional [relocs] section (window, entries,
  window code: the span matcher masks relocation slots, so the moved bytes
  there only travel here); build_patch_record derives it (each direct memory
  operand in the window takes the stock entry that resolves to the same game
  value outside it; anything else fails loud), recreate_patched_tpu rewrites
  the block's relocation entries and the relocation area (the image shrinks
  4272 -> 4256), and splice_unit_tpu now accepts a resized image.
  tools/tp701.patches/crt.tpu.patch.1/.1 are re-recorded (same spans). OTCHLAN
  link: Crt masked diffs 9 -> 0, and the Crt init call and every far call into
  Crt sit at the original paragraph/offsets (the only differing words below
  1BAEh are the 4446 relocated System words, 1BAEh -> 1CDDh, and two
  data-segment words, the TPD1BAE demotion item). BOMBKI byte-perfect and
  unchanged.

- TPD1BAE demotion census by context 2026-10-24. The 2073 raw `call TPDR1BAE +
  off` sites split by the operands of the statement around them (build/tmp
  census, OTCHLAN bundle as emitted today): main 1542 (global operands 799,
  frame-local 738, indexed 5), units 531 (frame-local 369, global 162). Two
  structural causes dominate, not missing helper rows: 1. Frame locals in main
  pieces (~740 sites). The pre-entry pieces keep their frames as raw asm and
  declare no Pascal locals, so every statement over a `[bp-N]` string, Text or
  number (local Text files at [bp-100h], `lea di, [bp-N]` string temps,
  `text_read_int` into locals) has nothing to name. The gated
  TPDECOMP_PREENTRY_UNIT route has the unit renderer's frame model but converts
  4 of 39 spans and links a worse main. 2. Strings modeled as bytes (global
  str_eq 113 and most global Write/assign sites). The var model withdraws
  256-byte string claims when byte references fall inside them, so ds:00DCh,
  0142h, 0D38h, 0C38h come out as ShortInt/Byte cells (B00DC ...), and every
  StrEqual/Insert/Write naming them stays asm. probes/py/strelem_probe.py
  (7.0): `S := ''` and `Byte(S[0]) := 0` compile to `mov byte ptr [S], 0`;
  `S[1] = 'k'` and `Byte(S[1]) = 107` to `cmp byte ptr [S+1], 6Bh`; `Length(S)
  > 0` to `cmp byte ptr [S], 0 ; jbe`; `S[1] := UpCase(S[1])` and `B :=
  Byte(S[1])` to the plain byte moves. So declaring those cells as strings and
  spelling the byte accesses as elements is byte-neutral. Helper offsets with
  no fingerprint yet: 1299h (45 sites), 0530h (StackCheck: 37, the sized frames
  of `begin` pieces), 109Fh (35), 0C12h (22), 115Eh (18), 0116h (4), 04EDh,
  10E6h, 0898h.

- Strings modeled as strings despite element accesses 2026-10-24 (fix 2 of the
  TPD1BAE census). _var_layout withdrew a string claim whenever a byte
  reference fell inside it, so OTCHLAN's ds:00DCh, 0142h, 0C38h and 0D38h were
  ShortInt/Byte cells and every StrEqual/Insert/Write on them stayed asm.
  probes/py/strelem_probe.py (7.0, SE1..SE12): `S := ''`, `Byte(S[0]) := 0`,
  `S[1] = 'k'`, `Length(S) > 0`, `Byte(S[0]) = 0`, `ShortInt(S[1]) := 0`,
  `ShortInt(S[1]) > 5`, `S[1] := UpCase(S[1])` and `B := Byte(S[1])` compile to
  the plain byte forms. Now: _element_refs collects offsets every access of
  which is such a form (main and unit streams), and inside a string-evidenced
  claim (StrEqual operand, bounded-copy or ReadLn destination) they neither
  withdraw nor bound it; the unit streams' references bound it instead (main
  code alone does not see every object an extent might swallow). A claim the
  main references already allowed keeps its old extent. _string_caps sizes a
  claim from its bounded copies' maxlen (00DCh string[100], 0142h, the
  0D38h/0C38h ReadLn targets open strings). The characters get names
  (`ShortInt(G0D38[1])`; main renderer only, the unit models keep their
  prefixed names), so the UpCase row spells `G0D38[1] := UpCase(G0D38[1]);`.
  Two follow-ups the new strings exposed, each byte-verified: 1. Structured
  statements nested in a committed body must close inside it (fits()/emit_body
  in _pre_entry_items): a nested `if` whose block ran past the outer body's end
  made TPC retarget the outer jump (B694, +6). Such a site keeps its
  unstructured form. 2. String guards join the or-of-ands catalog. probes/py/
  strorand_probe.py (SOA1/SOA2): `if ((S = 'a') and (T = 'b')) or ((S = 'c')
  and (T = 'd')) then` threads exactly like the numeric or-of-ands (OR1-OR4),
  including the far terminal. or_ands_chain takes str_eq_cmp guards with
  helpers; the chunk row (B694, BA4C) and a main-body arm (CED9, rung labels
  internal to the header) render it. On BOMBKI the mixed far/near `and` heads
  with a string first guard fold into one header the same way (CWICZ POWROT and
  siblings), byte-perfect. Result: OTCHLAN main raw TPDR1BAE sites 1542 ->
  1414, units unchanged (531); every OTCHLAN segment still matches after reloc
  masking, BOMBKI byte-perfect.

- One renderer for main procedures and units: baseline 2026-10-25. The
  experimental flag TPDECOMP_PREENTRY_UNIT is renamed
  TPDECOMP_MAIN_PROCS_AS_UNITS (it renders the main program's procedures
  through the unit renderer: scan_pre_entry_spans presents each framed main
  procedure to _span_shapes/_emit_span, and _splice_pre_entry_unit_spans pastes
  the statements back into the main wrapper). Goal: this becomes the only path
  for main procedures, and the main-only rows (_pre_entry_items' 28 arms over
  24 _qualify_chunk_* qualifiers, 9 _body_items scan rows) go as their unit
  equivalents take over; units have 70 attempt_* rows. Baseline on OTCHLAN with
  the flag (39 entry-hinted procedures): 6 convert; rejected:
  unit-scan-declined 29, no-native-shape 3 (130D, 389D, 7F44),
  literal-run-owned-elsewhere 1 (13E0). The 29 declines split into row aborts
  19 (write 8, str_eq_local 5, readln 3, assign 1, word_const 1, str_num 1) and
  the run-order gate 10 (0005, 00B1, 0A41, 14DE, 30E2, 40B0, 486F, 8BBA, 8DE0,
  9029). Two structural differences from the physical-unit path account for
  most of it: 1. scan_pre_entry_spans never retries with soft_abort; the unit
  path does (a vetoed row falls back to BASM instead of failing the span). All
  19 row aborts are that class. 2. The pre-entry context carries no frame
  model: no frame_locals, frame_caps, op/file/arg depths, no
  _partition_frame_locals, no `for` books, no result-function handling.
  Physical units build all of that per span in reconstruct_linked_unit; the
  bridge builds a bare _SpanCtx. The str_eq_local/readln aborts are frame-local
  operands with no name. The run-order gate fails the same way on six
  physical-unit spans (0D57 0C22/0FD6/3FA6, 17C6 157F/1ADF/274E), so it is a
  shared renderer limit, not a bridge one. Plan: factor the per-span conversion
  of reconstruct_linked_unit (recovery, result kind, frame books, partition,
  shapes with the soft retry, link-safety gates, emission, declarations) into
  one function both callers use, then let the main route take over procedure by
  procedure, gated on the per-segment metrics (masked diffs, shift events, raw
  TPDR1BAE sites) never getting worse.

- Main procedures through the unit renderer, step 1 (2026-10-25,
  TPDECOMP_MAIN_PROCS_AS_UNITS). reconstruct_linked_unit's per-span conversion
  is now convert_span (result reload, frame books, partition, shapes with the
  soft-abort retry, link-safety gates, emission), and scan_pre_entry_spans
  calls it instead of a bare _SpanCtx: default output identical on OTCHLAN and
  BOMBKI. Fixes on the flag route: 1. All 29 OTCHLAN declines were the
  run-order gate. A span whose literal run its live statements do not name in
  order now pools the run through dead statements (`if False then
  Write('...');`, _run_pool_lines over _pool_statement; probes POLIV, DLFLS,
  the same ones _pool_leading_records rests on), and raw references into the
  span's own run are then safe. Converted: OTCHLAN 6 -> 27 of 39, BOMBKI 14 ->
  18 of 19. 2. Data fallbacks inside the unit renderer's asm blocks keep `stmt`
  (a nested `asm` broke the compile); a unit-style `call near ptr Pxxxx` to a
  spliced main span folds to the piece call or keeps its bytes (Error 3
  otherwise). 3. The flag no longer changes ret-N cutting: the default route
  cuts and declares _param_cut_ends spans and the splice leaves them (the flag
  route had cut every recovered span: 40731 masked main diffs with nothing
  spliced). 4. A spliced piece enters on its span (its run pools ahead of the
  code), so bases/starts use the span start: callers' rel16 were off by the run
  length (OTCHLAN 3D4F, CBDF and others). 5. Ratchet: a replacement applies
  only if it leaves no more raw System calls and no more BASM instructions than
  the default lines (_splice_cost). Result with the flag: OTCHLAN 7 spliced
  (04E2 095B 14DE 76D7 7D85 7E85 8172), main 0 masked diffs; BOMBKI 2 spliced
  (43A5 5C36), byte-perfect. Spans the ratchet holds back (unit renderer leaves
  more raw System calls): BOMBKI 2396 (15 vs 1), 2BA1 (46 vs 1), 7D80 (34 vs
  1), 872E (6 vs 1); OTCHLAN 3D40 (18 vs 6), 6B23 (44 vs 34), 7A33 (35 vs 23),
  9029 (27 vs 25), 92BA (22 vs 20). They list the main-only rows still to move
  into the shared renderer. Step 2 (same day): _render_write takes the main
  rows' Write groups, so their duplicates stop being main-only: `long` with
  field width and LongInt (probes WWIDE, W1), `cbw` (CBWCAST), and the computed
  groups through the shared _computed_text. Physical-unit output is unchanged
  on both artifacts. With the flag: OTCHLAN 10 spliced (adds 3D40, 6B23, 7A33),
  0 masked main diffs; BOMBKI 2396 now ties on System calls (1 vs 1) but holds
  back on BASM count (the unit renderer lacks the goto-header `if X <= 10 then
  goto` row). Held back still: BOMBKI 2BA1/7D80 (Rewrite/Reset/Read rows), 872E
  (the multi-line or-of-ands with computed terms), OTCHLAN 9029, 92BA. Step 3
  (same day): the unit renderer gains the main rows' checked Reset/Rewrite
  (reset_rewrite_call, probe FILEIO) and byte Read destinations. TPD0D57
  converts 6 `Reset(G2D3A)` sites (raw TPDR1BAE 260 -> 242), all OTCHLAN
  segments still 0 masked diffs, BOMBKI byte-perfect. With the flag OTCHLAN
  splices 12 (adds 9029, 92BA) with 0 masked main diffs. Remaining held back on
  BOMBKI: 2396 (goto header row), 7D80 (LongInt compare and ReadLn into a
  string), 872E (multi-line or-of-ands with computed terms). Step 4 (same day):
  the main rows' expression-store families (expr_store_assign, byte_expr_word,
  word_sub_mul_assign, word_sub_byte_assign) now render through shared text
  functions (_expr_text, _byteexpr_text, _wordmul_text, _wordsub_text, driven
  by reconstruct.expr_stmt), and the unit renderer commits them as the
  `expr_store` row. Default output unchanged on both artifacts; with the flag
  BOMBKI 2396 now splices (BASM 8 -> 7), byte-perfect. Step 5 (same day): the
  unit renderer gains Read(Text, string) (read_str_call, probe RDBARE), LongInt
  `L := L div M` (long_div_assign, probe RDPLAIN) and the or-of-ands header
  (or_ands_chain with the shared or_ands_text; probes OR1-OR4, MX1/MX2,
  SOA1/SOA2), with the num_or edge rules factored into or_chain_ok. Plain
  one-guard-per-disjunct chains stay on attempt_or/num_or (they would otherwise
  wrap differently in TPD129D). Default output unchanged on both artifacts.
  With the flag BOMBKI splices 5 (2396, 43A5, 5C36, 7D80, 872E), byte-perfect:
  no BOMBKI span is held back by the ratchet any more. OTCHLAN still splices
  12, 0 masked diffs. Step 6 (same day): the splice takes plain pieces (`$S-`
  procedures whose frame and epilogue _mark_plain already dropped): their lines
  end two bytes before the span, the replacement drops the head lines and keeps
  the plain flag. With the flag BOMBKI splices 14 of 19 (adds 39BE, 3E8E, 4ADD,
  4F53, 51C3, 548A, 571E, 5923, 68BC), main 61.4% -> 74.4% Pascal (asm lines
  1354 -> 759), byte-perfect; OTCHLAN 13 (adds 396E), 14.0% -> 14.2%, 0 masked
  diffs. Default output unchanged. Step 7 (same day): the route is the default
  (TPDECOMP_MAIN_PROCS_AS_UNITS=0 opts out). Signature-less far calls in main
  procedures now convert on shape alone like in units (the main rows' rule; the
  push-ownership check guards the arity), which the default route needed to
  keep its 168 `Pxxxx;` statements. Bundle render: BOMBKI main 2157/1354 ->
  2238/585 Pascal/asm lines (61.4% -> 79.3%), byte-perfect; OTCHLAN main
  2169/13301 -> 2200/13168, every segment 0 masked diffs, raw TPDR1BAE
  unchanged (1414). Test pins moved with the render (repeat 30 -> 46, numeric
  conditions 228 -> 303, exits 13 -> 16, bare gotos 9 -> 3, label declarations
  15 -> 4). Slow-suite check after step 7: the route moves two BOMBKI link pins
  (`G0564 = '` 322 -> 320, `<>` 23 -> 25: the 16EF race chain renders as one
  `and` of `<>` guards) and the CLI ratio row (2238/585/79.3).
  test_otchlan_bundle_links_split_units pinned the pre-61aefd8 link order; it
  now pins the original's paragraph order. Seven OTCHLAN slow pins
  (chunk-procedure name, `+ 31h` calls, TPD0D57 P6912 chains, P55CA field
  sites, TPD17C6 record sites, cyclic-unit uses clauses) and the Crt paragraph
  in test_otchlan_link_ledger_applies_tpu_bundle fail identically at 3c5cabb,
  before this work; they are stale, not regressions, and stay listed in TODO.
  Step 8 (same day): whole near shells. probes/py/nearframe_probe.py (7.0,
  NFVAL/NFVAL0/NFLOC/NFINT/NFSOFF) shows TPC builds a main-program procedure's
  shell exactly like a far one: `55 89 E5`, the StackCheck pair under {$S+},
  `sub sp` from the declared locals, the value-string copy from a value
  parameter, `mov sp, bp; pop bp; ret N`. _split_span_shell takes near shells
  (`near=True`), and scan_pre_entry_spans first tries the unit path's whole
  conversion (body only, convert_span with sub_sp, locals and slots); the
  splice emits such a piece with its own header, `var` section and {$S} state.
  Declined: shells that need a string workspace level (TPC's temps land one
  level off where the raw body used a deeper one, OTCHLAN 013A). Also: main far
  calls to signature-less entries check the callee's active arity (far_arity,
  the main rows' rule; a call's pushes need not sit next to it), recovered
  one-word Word functions in other units render (`W := F(N) + C`, `L := L -
  F(N)`), and data fallbacks from the statement splitter keep `stmt`. Result:
  OTCHLAN 30 of 39 main procedures through the unit renderer (13 before), main
  14.2% -> 16.0% Pascal (asm 13168 -> 12359 lines), raw TPDR1BAE 1414 -> 1297,
  0 masked diffs in every segment; BOMBKI 17 of 19, asm 585 -> 551,
  byte-perfect. The slow suite fails only the 9 pins already stale at 3c5cabb.

- `--only-main` is the bundle's main file 2026-10-25. The CLI builds the whole
  bundle and writes only its main program (cli._main_program_text; TPUs and TP
  5.5 inputs, which the bundle does not take, still go through reconstruct()).
  The bombki_text and otchlan_text fixtures are the bundle's main files. The
  single-file render had no unit models, so the unit renderer could not take
  its procedures and the main-only rows carried it alone; it did not compile
  for BOMBKI either (measured 2026-10-25 against `tools/tp70`). What the bundle
  main had lost against it: the 7 OTCHLAN global-counter `for` loops, which
  only the main rows' _fuse_for_loops spelled. The unit renderer gains
  attempt_for_global (probes PGLOB/PGBYT/PGDWN/PGBDY in
  probes/py/forglobal_probe.py, forword_probe.py: `V := A ; jmp T ; L: inc/dec
  V ; T: body ; cmp V, B ; jne L`), kept out of the frame-local `for` books
  (_frame_fors), and `for ... do` headers take `begin` on their line like
  `then` headers. Bundle output: OTCHLAN main asm 12359 -> 12331 lines, 0
  masked diffs in every segment; BOMBKI byte-perfect. Statement lines may use
  TPC's full 127 columns (probe LL), and the test now allows that. Main-only
  rows the bundle path no longer reaches on either artifact (output identical
  with each disabled):
  _qualify_chunk_{bareread,byteexpr,exit_pairs,lsubcall,strread,
  wordmul,wordsub}_sites, _qualify_longdiv_sites, _qualify_read_sites. Smoke
  (full bundle path now): BOMBKI 5.2s, OTCHLAN 11.9s. Deleted the main-only
  rows the bundle path no longer reaches (output identical on both artifacts
  with each disabled): the pre-entry expression families
  byte_expr/word_mul/word_sub, the chunk Read/bare-ReadLn qualifiers, the
  long-sub call qualifier, the numeric Read and LongInt div arms, and the
  exit-pair arm (13 functions, about 470 lines of reconstruct.py). Their
  statements render through the unit renderer's shared rows; the gates in the
  slow BOMBKI link test count the same sites through _qualify_shape_sites.
  Shells with a string workspace (same day). The whole-shell conversion skipped
  every span whose chains needed a frame workspace level (frame_ws), which held
  back OTCHLAN 4CBD, 9537, 9B08, 0A41: the guard was too coarse. What 013A
  showed is narrower: a converted chain whose temp the original body placed
  deeper than TPC will (`G15DA := G15DA + L282` at bp-21Eh rebuilds at bp-31Eh,
  013A has frame 31Eh with ws=1) shifts every access. The rule now is
  _chain_temps_land: each recorded chain temp must sit at or above `sub_sp -
  256 * (ws - 1)` (2-byte slack), measured over the 34 OTCHLAN and BOMBKI
  workspace spans (probes CHAIN/COPY in probes/py/frm_probe.py give the
  256-per-level layout). 013A stays a raw wrapper; 4CBD, 9537, 9B08 and 0A41
  convert. Verified by link: OTCHLAN 34 of 39 main procedures through the unit
  renderer, 0 masked diffs in every segment; raw System calls in the main 1297
  -> 1037, asm lines 12331 -> 11011 (18.8% Pascal); BOMBKI byte-perfect, 17 of
  19. Slow suite unchanged (8, all stale before this work). Smoke: BOMBKI 4.9s,
  OTCHLAN 11.3s. Last two OTCHLAN emit failures (same day): 288C and A803
  declined in _emit_span. Two causes, found by tracing which emitted range
  returned False. (1) The 2FD7h `until (G0C36 = 'm') or (G0C36 = 'k')` exit,
  rendered only by the main rows' _repeat_or_sites: the unit renderer gains
  attempt_str_repeat_or (probes SRP2/SRP3 in probes/py/strrepeat_probe.py: `je
  EXIT` per disjunct but the last, backward `jne TOP` for the last), so the
  loop that straddled the emitted ranges converts whole. (2) The 872E-class
  or-of-ands ending in a body-final `jmp` past the join (B694 in A806/A812):
  the then part's else-skip stays data inside the body, so or_chain_ok no
  longer calls a `jmp` ending exactly at the join a stray edge. Also moved to
  the shared renderer: LongInt constant pairs (the pre-entry long-const arm;
  `G58A8 := 1000;`) and `X := UpCase(X)` over global bytes (upcase_text, shared
  with the remaining main row). Result: OTCHLAN 35 of 39 main procedures
  through the unit renderer (rejected: 0399 no native shape, 13E0 run owned
  elsewhere; 013A and the 4CBD class keep the default route for the shell-ws
  reason above), raw System calls in the main 1037 -> 1024, 0 masked diffs
  everywhere; BOMBKI byte-perfect. Slow suite unchanged. Deleted six more
  main-only rows the bundle path no longer reaches (output identical on both
  artifacts with each disabled): the chunk LongInt constant, Word constant and
  UpCase qualifiers with their site scanners, the pre-entry Random assignment
  qualifier and arm, and the plain-piece Random statement. The three chunk
  families that still change the output (chunk_cond, chunk_or/chunk_repeat,
  readln) are the string-compare rows whose unit equivalents (str_eq*, or,
  repeat) differ in literal-run handling for the 4 procedures still on the
  default route (013A, 4CBD-class shells with a workspace, 0399, 13E0). A803
  and the last splice gaps (same day). OTCHLAN A803 (2054 lines, the biggest
  procedure) converted and fit but never spliced, for two reasons found by
  tracing: (1) its calls to the headered pieces 9537/9B08 (`P9B08('e')`) found
  no piece name - the splice only resolved calls into unheadered spans; a call
  into a declared, headered piece now spells `TPD_CODE_PREFIX_NN(args)`, which
  TPC resolves by name (the header-bearing call into a piece the splice itself
  headered keeps its `asm call` form in the main body); and the folded-offset
  base of a spliced callee is its span start, not its run start. (2) Fusing `if
  A then begin if B then begin X end else Y end` into `if (A) and (B)` hung the
  else on the joint condition (taken when A fails): both fusers
  (_and_fusion_at, _and_string_at) now refuse an inner `if` that owns an else.
  The second one would have been a miscompile, caught by the link (3 bytes
  short at AEFB). OTCHLAN now sends 36 of 39 main procedures through the unit
  renderer (36 of 37 converted; 0399 has no shape, 13E0's run is owned
  elsewhere, 013A keeps the default route), 0 masked diffs in every segment;
  raw System calls in the main 1024 -> 972, asm lines 10963 -> 10284 (20.3%
  Pascal). BOMBKI unchanged (17 of 19, byte-perfect). Slow suite: the same 8
  stale pins.
- Real arithmetic through the unit renderer 2026-10-25
  (probes/py/realarith_probe.py). The probe compiles the same ten shapes under
  7.0 and 7.01 and banks the layout: System block 34 holds add at mul-12h, sub
  at mul-0Ch, mul, div at +6h, compare at +10h, int-to-real at +14h and trunc
  at +18h; the accumulator is dx:bx:ax, the second operand cx:si:di, and every
  operation is a wrapper call. Only mul, div, int-to-real and trunc have a byte
  fingerprint; _real_helper names add/sub/compare by the block-relative offset
  from the fingerprinted real_mul. A Real constant is three register loads (mov
  imm16 or a zeroing xor), six bytes little-endian with the exponent first and
  the sign in the fraction's top bit; TPC spells zero with a zero exponent
  byte. _real_literal emits the shortest decimal inside the encoding's
  half-unit interval, so 0.01 comes back instead of its exact 40-bit expansion,
  and 0.0 for the zero exponent. The probe also round-trips twelve literals
  through the compiled triples and pins the P01 operand order and the
  three-word store. _real_parses mirrors TPC's two-register stack: a leaf (an
  int widened by cwd/xor-long/byte/shortint, a six-byte Real parameter, or a
  constant), a simple second operand in cx:si:di, a complex right evaluated
  first and pushed with push dx/bx/ax + pop cx/si/di, and the commutative
  simple-left form. Rows: attempt_real_if (the jcc skips the then body, so jb
  is >=, jae is <, jbe is >, ja is <=, jne is =, je is <>),
  attempt_real_trunc_store (byte, Word/Integer, LongInt and far var
  destinations, with the LongInt +1/-1 pairs), attempt_real_trunc_arith (`D :=
  D +/- Trunc(expr) +/- C` over 16-bit, LongInt and far var destinations). The
  older attempt_real_trunc row stays for the far-var Word/Integer store;
  _word_signed_text spells Integer(W)/Word(I) casts when the widening disagrees
  with the declared cell (probe RC6). Result: OTCHLAN main 2616/10284 ->
  2671/9386 Pascal/asm (20.3% -> 22.2%), raw System calls in the main 972 ->
  769, 0 masked diffs in every segment; BOMBKI unchanged 2238/551,
  byte-perfect. Two new fast unit tests (literal round-trip, leaf-operand
  parse); fast suite 395 passed. Slow suite: the same 8 stale pins. The
  remaining raw Real calls in the OTCHLAN main (10 int-to-real, 9 trunc, 3 mul,
  7 div) split into two classes: Write arguments whose value is `Trunc(L /
  180.0)` (the pushed LongInt arm) and computed indexed leaves whose address
  chain contains 8B F8 `mov di, ax`. TPC's assembler only emits the
  direction-bit-clear 89 C7 form from text (probes/py/dualmov_probe.py now
  carries the `mov di, ax` pair), so the expression chain cannot be spelled as
  BASM; a Pascal source construct that makes the code generator emit 8B F8
  directly is the open question there.
- Main string evidence and linked low tables 2026-10-25/26. The capacity sweep
  now disassembles the main program's pre-entry procedure spans (relocations
  bounded per span) beside the main body and the unit spans, so the six `G00DC
  := '...'` copies inside 0x4CBD evidence its declared string[100]. The
  capacity veto had treated a byte `mov al, [0xdd]` (a character read,
  `G00DC[1]`) as an overlapping object; only word/dword static references now
  conflict, since a byte access strictly inside a string's characters is an
  element read. Five guarded literal assigns convert on the reconciled
  capacity. G1270's bounded copy proves string[70], and `_carve_string_cells`
  now shaves an open 256-byte cell to capacity+1 with a filler tail, keeping
  every later offset exact. The absolute-table sweep reaches the main's
  pre-entry context too: `scan_pre_entry_spans` names the shared TPDLOW
  `Low.K0000/K002E/K005B` views and the main's uses clause gains TPDLOW, so
  PREFIX_24's direction chain renders `TPDLOW.Low.K0000[L258] +
  TPDLOW.Low.K0000[L260] + L522 + TPDLOW.Low.K005B[L264] + ';'` beside 17C6's
  own chain. `_asm_groups(_once)` and `reconstruct` thread the
  string/table/pointer/record layouts plus the low-table views into the scan.
  String rows grew the copyfn table and pointer-table source arms
  (`G1229[L257]` style), and `word_push_arg` understands an adjusted pushed
  cell (`mov al,[bp-N]; xor ah,ah [; inc/dec ax | add/sub ax,C]; push ax`) for
  `Copy(S, 1, Length(S) - 1)` and its -2 sibling. A new `str_far_assign` row
  renders `A := 'literal'` into a far string var parameter (`les di,[bp+N];
  push es; push di; mov ax,0FFh; push ax; call str_insert`). Frame-exactness
  gate: a physical-unit span whose converted chains leave raw asm reserving a
  higher frame level fails `_chain_temps_land`; it now re-renders once with
  `allow_temps` off, pooling those rows as asm, instead of silently shifting
  the compiler workspace. 0D57:63F9's tail `Copy(A0, L278, 10)` rebuilt its
  temp at bp-318h where the source had bp-218h (one byte off, the only unit
  diff after the chain work); the retry restores the full pad and the byte, and
  also converts spans that had failed outright in the first pass. Result:
  OTCHLAN main 2671/9386 -> 2611/8452 Pascal/asm (22.2% -> 23.6%), raw `call
  TPDR1BAE + off` sites in the main 769 -> 673, main `str_insert` calls 117 ->
  45; every linked segment matches (main 0, 0CFB 0, 0D57 0, 13ED 0, 17C6 0,
  1BAE 0, B44 0 masked diffs), Crt follows the 128-byte Dos stub at its
  original 1B4C paragraph. BOMBKI unchanged 2238/551, byte-perfect. Fast suite
  398 passed; full suite 507 passed after moving eight stale pins: the OTCHLAN
  chunk header keeps `(const A0: string)`; 30E2 is spliced so no `+31h` call
  remains; append chains render as `Concat`; the G31EA and G46D0 tables declare
  naturally 1-based at their bases; 13ED's implementation uses list gained
  TPD17C6. The 45 remaining main `str_insert` sites split into 22 tail copies
  whose `Copy` source indexes the ds:1229 string table laid over G1150's bytes
  (the var model still declares G1150, so the table has no owner name), 3
  near-variable destinations, 2 frame to near, 2 table-index sources into near
  cells, and the remaining branch-guarded shapes.
- Text/file I/O family 2026-10-26. One file arm now serves the whole read/write
  family: `text_file_arm` accepts the data-segment `mov di, F ; push ds ; push
  di` and the frame-local `lea di, [bp-N] ; push ss ; push di`, returning a
  negative depth for the latter. `readln_call`, `read_str_call`,
  `read_bare_call`, `read_int_call` and `readln_local_call` use it; the rows
  resolve the depth through `_text_file_name` against `ctx.frame_locals`. A
  sized string destination now converts when its maxlen equals the measured
  capacity (`ctx.string_caps`), not only for open `string`;
  `read_str_local_call` adds the closer-form twin of the local-dest ReadLn row.
  `write_stmt` accepts a zero-group tail (`WriteLn(T)` and the implicit
  `WriteLn;` compile identically, probe WB in probes/py/writebare_probe.py) and
  reads unsigned Word and Byte values through the long core: `wordlong` (`mov
  ax,[w] ; xor dx, dx`), `wordlocal` (`mov ax,[bp-N] ; xor dx, dx`) and
  `bytelong` (`mov al,[b] ; xor ah, ah ; xor dx, dx`), probe W9 in the same
  file. `_render_write` and the main chunk qualifier grew the matching arms.
  `sweep_file_offsets` keeps only global arms (frame files are declarations,
  not cells). Result: OTCHLAN main 2611/8452 -> 2708/7440 Pascal/asm (23.6% ->
  26.7%), raw `call TPDR1BAE + off` sites in the main 673 -> 381; every linked
  segment matches (main 0, 0CFB 0, 0D57 0, 13ED 0, 17C6 0, 1BAE 0, B44 0 masked
  diffs). 0D57 1885/4138, 13ED 828/1873, 17C6 834/1505, 0CFB 82/164; BOMBKI
  unchanged 2238/551, byte-perfect. Fast suite 399 passed; full suite 508
  passed. Span bisect: OTCHLAN 36 applied / 0 diffs, BOMBKI 17 / 0. Smoke:
  BOMBKI 4.93 s, OTCHLAN 11.58 s. The main's remaining text calls are 13
  `text_readln` (10 are frame string-array destinations `[bp+di-N]`), 14
  `text_writeln` (six computed table strings and eight writes to the global
  Text at ds:5A02, which no owner declares; `_undeclared_data` treats it as a
  standard file because no Assign shape was recovered) and 26 `text_write_str`
  (ten literals to ds:5A02, the rest the computed table strings).
- Val rows and Val-addressed cells 2026-10-26. The unnamed System helper at
  +1299h is TPC's Val core: probe val_probe.py compiles `Val(S, V, Code)` for
  Integer, Word, Byte and LongInt values with local and global Code and finds
  the same 16-byte core in both TPL builds and the game link. The lowering is
  source arm, code arm, call, then a compiler store of the returned dx:ax into
  the value (word/byte, LongInt pair, frame slot or far var parameter).
  `val_call` parses it and the unit renderer emits `Val(S, V, Code);`; naming
  failures pool the shape as BASM. The code variable is only ever addressed
  (push ds/ss), so the var model left it a filler gap. `code_val_evidence`
  notes the word destinations from every unit and from the main's verified
  code, merged into the existing unit-evidence refinement, and
  `refine_global_items` carves the cells out of filler with the layout
  unchanged; `sweep_val_word_depths` feeds the same evidence to
  `_partition_frame_locals` (`word_depths`). Result: 40 of 45 Val sites render
  (0D57 25, 13ED 4, 17C6 3, main 8); the five leftovers have compiler
  query-temp sources (a Copy/Insert chain, the 0C12 insert helper, or a
  str_of_char temp). OTCHLAN main 2708/7440 -> 2717/7381 (26.9%), 0D57
  1886/4102 -> 1933/3896, 13ED 828/1873 -> 835/1838, 17C6 834/1505 -> 838/1482;
  every linked segment matches (0 masked diffs, sizes and relocs exact). BOMBKI
  unchanged 2238/551, byte-perfect. Raw bundle calls 718 -> 678 (main 381 ->
  373). Fast suite 401 passed; span bisect OTCHLAN 36 applied / 0 diffs, BOMBKI
  17 / 0.
- Real write groups and the standard Input/Output pair 2026-10-26. The game's
  remaining Real write sites are `Trunc(<integer> / <real literal>)` groups:
  int_to_real on the source, the six-byte constant in cx:si:di,
  real_div/real_mul, real_trunc, then the dx:ax pair through text_write_long.
  Probe realwrite_probe.py compiles the same lowering for LongInt and Integer
  sources, both operators, local/global sources and explicit widths; the 180.0
  triple is byte-identical to the game's 6E37h/AC84h sites. `real_trunc_group`
  parses the whole group, `write_stmt` accepts it, and both the unit renderer
  and the main chunk qualifier spell it `Trunc(Source / 180.0)`. OTCHLAN main
  2717/7381 -> 2719/7293 (27.2%), 0 diffs / 53168 bytes / 2597 relocs exact;
  raw bundle calls 678 -> 658 (main 373 -> 353). BOMBKI unchanged 2238/551,
  byte-perfect. The pair at ds:5902h/5A02h is the linked System's implicit
  Input/Output, not an application pair: every zero-group WriteLn site is the
  5A02h file setup (12 sites), 5902h is only ever read, neither is
  Assigned/Reset/Rewrite anywhere, and the documented DGROUP order puts
  System's 100h-stride Input/Output after the used units' data.
  `_standard_pair` and `_undeclared_data` are correct to leave both undeclared;
  the remaining asm writes to 5A02h are unconverted statements, not a missing
  Text declaration.
- Frame-local file calls and variable name arms 2026-10-26. Probe
  filelocal_probe.py compiles `Assign(F, S)`, `Reset(F)`, `Rewrite(F)` and
  `Close(F)` with a frame-local Text and with the name as a literal, a
  data-segment string or a frame-local string; both TPL builds use one
  skeleton: global arm `mov di, off ; push ds ; push di`, frame arm `lea di,
  [bp-N] ; push ss ; push di`, the far core, and (for the opens and Close) the
  I/O check. `string_ptr_arm` parses the three name spellings,
  `assign_variable_call` parses every file/name combination,
  `reset_rewrite_call` and `close_call` now start from the shared
  `text_file_arm`, and the unit rows resolve frame files and names through
  `_text_file_name`/`_frame_string`. All linked segments stay exact (0 masked
  diffs, sizes and relocs exact); OTCHLAN main 2719/7293 -> 2757/7081 (28.0%),
  0D57 1933/3896 -> 1958/3751, 13ED 835/1838 -> 842/1795, 17C6 838/1482 ->
  844/1455; BOMBKI unchanged 2238/551, byte-perfect. Raw bundle calls 658 ->
  547 (main 353 -> 296); only three unchecked `{$I-}` opens (one Assign plus
  the IOResult condition around them) stay raw. The ds:1229 displaced base is a
  1-based `array[1..N] of string[70]` whose declared base is 1270h (0x1229 +
  71): the main body's G00DA loop compares 5 there, while the sweep's
  max-over-counter bound of 40 belongs to an unrelated G00DA loop, so the table
  layout over-counts and its extent crosses the single `G1270: string[70]` cell
  plus the filler run - no owner name yet.
- Frame string arrays and their ReadLn rows 2026-10-26. Probe
  framearray_probe.py (`A: array[1..14] of string[80]`) proves the element
  address TPC emits: the index load, a byte's `xor ah, ah` widening, the stride
  constant in dx, `mul dx`, `mov di, ax`, and the folded `lea di, [bp+di-D]`. A
  1-based source array folds one stride into D, so D = element-1 base + stride.
  `frame_array_arm` parses the whole arm, `readln_frame_array_call` /
  `read_frame_array_call` extend the read rows, and `sweep_frame_arrays` sizes
  each candidate from its counter's equality-compare bound.
  `_carve_frame_arrays` splits the pad cell ending at D - lo*stride into a
  0-based prefix pad plus the declared `array[lo..lo+count-1] of
  string[stride-1]`; the total tiling is unchanged and an extent that does not
  tile stays a pad. TPD_CODE_PREFIX_04 declares `L65E: array[1..14] of
  string[80]` and `L692: array[1..4] of string[8]`, and its `ReadLn(L1942,
  L65E[L2])` converts (the loop-entry transfer then reads as one bare goto).
  All linked segments stay exact (0 masked diffs, sizes and relocs exact);
  OTCHLAN main 2757/7081 -> 2762/7064 (28.1%); the three units and BOMBKI are
  unchanged, BOMBKI still byte-perfect. Raw bundle calls 547 -> 544 (main 296
  -> 293).
- Folded string tables and per-use loop bounds 2026-10-26. The unanimous
  data-table sweep took each counter's global maximum, so the main's ds:1229
  table (G00DA, five inserts) inherited an unrelated 40-element loop and its 41
  x 71 extent swallowed the whole 0x1229..0x13D3 region. `sweep_data_tables`
  now prefers `_loop_bound_after` for each use (the record sweep already did),
  yielding the 6-element 0-based reading, and a new folded-string rule in
  `sweep_record_tables` shifts a single-anchor string table to its actual base
  when a direct string access confirms the next stride: 0x1229 + 71 = 0x1270,
  `array[1..5]` of `string[70]`. It declares as a one-field record (`T1270 =
  record F0000: string[70] end`), the shape the record model can name; every
  folded access reads `G1270[I].F0000` with the source index unchanged.
  `_record_name` recovers the array name when the main's name map spells the
  first element's field at the array base. The smaller reserved extent also
  unblocks byte evidence inside TPD0D57 (0x14D5/0x1749/0x17B1...) and TPD0CFB's
  `B14D5` guard. All linked segments stay exact (0 masked diffs, sizes and
  relocs exact); OTCHLAN main 2762/7064 -> 2774/6991 (28.4%), 0D57 1958/3751 ->
  1984/3739, 0CFB 82/164 -> 77/162; 13ED, 17C6 and BOMBKI unchanged, BOMBKI
  still byte-perfect. Raw bundle calls 544 -> 535 (main 293 -> 284).
- Cross-unit calls in main procedures 2026-10-27. Main pre-entry spans now
  resolve far calls into the decoded units the same way a linked unit does:
  `ifaces` feeds `_SpanCtx.cross_slots`, `cross_names`, `cross_results` and
  `crossed_bytes`, and the shared param-call, Boolean-call, call-result and
  far-result rows render `TPD0D57.P66A7(2) + 16`, `TPD0D57.P2C8E(G0142, G01B0,
  @G0142, L2906)` and the rest against the callee's recovered slots. A
  `Pointer` value slot takes the address of a data or frame actual (`@X`, probe
  ptrarg_probe.py: `@G1` is the `mov di, off ; push ds ; push di` arm, a bare
  `G1` is a string and does not type against a Pointer slot). A `var string`
  slot keeps exact type identity: only an open-string actual compiles (probe
  varstr_probe.py VS1), so sized globals and frame locals decline and their
  calls stay BASM. `_rolled_back` drops literal uses noted by a row that then
  declines; without it a failed call attempt suppressed the span's dead pool
  and the two `wsp:` records vanished from the linked image (an 11-byte shift
  at 08B5F). All linked segments are exact again (0 masked diffs, sizes and
  relocs exact); OTCHLAN main 2774/6991 -> 2787/6195 (31.0%), 0D57 1984/3739,
  13ED 842/1795, 17C6 844/1455, 0CFB 77/162 unchanged, BOMBKI unchanged
  2238/551, byte-perfect.
- Frame string-array elements as call arguments 2026-10-27. The
  `call_with_args` frame arm consumed only the `frame_array_arm` through its
  `lea`, leaving the `push ss ; push di` far arm unconsumed, so no frame
  element ever became an argument. The arm now claims the whole element address
  including the far push, and `_param_arg_text` names it through the carved
  array. OTCHLAN main 2787/6195 -> 2791/6168 (31.2%):
  `TPD_CODE_PREFIX_03(L65E[L2])`, `TPD_CODE_PREFIX_02(L65E[L2])` and
  `TPD0D57.TPDR0D57(L65E[L2])` convert. All linked segments stay exact; BOMBKI
  unchanged 2238/551, byte-perfect. Raw System calls stay 535 (main 284, 0D57
  109, 13ED 95, 17C6 47; 0CFB 1), since these rows convert unit calls, not
  System helpers.
- Standalone Delete statements 2026-10-27. Probe insertdelete_probe.py compiles
  Insert and Delete over open and sized strings and pins both helpers:
  `Insert(Source, Dest, Index)` is one far source arm, one far destination arm,
  the destination maxlen and the index (game 0BB3h, TP 7.01 05E2h), while
  `Delete(Dest, Index, Count)` is one far destination arm and the index/count
  words (game 0C12h, TP 7.01 0641h). The old `str_insert` fingerprint claimed
  the Insert core; the bounded copy core now owns that name alone and the
  statement cores are `str_insert_stmt`/`str_delete`. TPD_CODE_PREFIX_04's tail
  (`Insert(L65E[L2], ...)` followed by `Delete(L332, 1, 1)`) shows these
  0A84/0C12 uses are a string assignment and a Delete, not Insert; 13 Delete
  statements convert across the main, 0D57, 13ED and 17C6. A second gap was the
  Copy chain's definer: a scaled table element had no rendering in the `copyfn`
  part, so `L514 := Copy(G1270[L257].F0000, 1, 4)` stayed bytes; the folded
  1-based record base now resolves through `_table_source_text`. OTCHLAN main
  2791/6168 -> 2797/6119 (31.4%), 0D57 1984/3739 -> 2006/3681, 13ED 842/1795 ->
  845/1769, 17C6 844/1455 -> 845/1447; all linked segments exact, BOMBKI
  unchanged 2238/551, byte-perfect. Raw bundle calls 536 -> 521 (main 284 ->
  279: three Deletes and one Copy pair; 0D57 109 -> 103; 13ED 95 -> 92; 17C6 47
  -> 46).
- Far string parameter arms 2026-10-27. A string assignment whose source or
  destination is a `var string` parameter lowers through the same two-arm
  bounded-copy core with a `les di, [bp+N] ; push es ; push di` arm instead of
  a `lea`/`mov` one (probe insertdelete_probe.py's AS1 sibling and the 0D57:573
  body). `str_chain_arm` and `lea_str_assign` now return the arm as kind `ptr`,
  `_far_string_param` resolves the parameter name from the span's recovered
  slots (any string slot as a source - a value string is read through its
  caller pointer - and only `is_var` slots as destinations), and the
  chain/assignment rows render both sides. Nine 0A84 assignments convert (`A2
  := A1` and the two `A0 := A1`/`A1 := A0` pairs in TPD_CODE_PREFIX_1F).
  OTCHLAN main 2797/6119 -> 2801/6091 (31.5%), 0D57 2006/3681 -> 2018/3626;
  13ED 845/1769, 17C6 845/1447 and 0CFB 77/162 unchanged, all linked segments
  exact, BOMBKI unchanged 2238/551, byte-perfect. Raw bundle calls 521 -> 512
  (main 279 -> 276, 0D57 103 -> 97).
- Randomize statements 2026-10-27. The game's 115Eh core is `mov ah, 2Ch ; int
  21h ; mov RandSeed.lo, cx ; mov RandSeed.hi, dx ; retf`, i.e. the DOS-clock
  seed randrkey_probe.py pins for `Randomize;`. The catalogued fingerprint had
  the stock link's data words (ds:003Eh/0040h) hard-coded, so the game's link
  (RandSeed at ds:00C4h/00C6h, see randseed_probe.py) went unnamed and 18 sites
  stayed raw. Masking the two words keeps the opcodes and names the core in
  both links. The unit renderer gains a bare `randomize` row (reconstruct's
  main-body row did the same for the body); 18 sites convert in the four units
  (main 9, 13ED 7, 17C6 1, 0CFB 1). Converting a call inside a large asm block
  can move a label into the statement list, so three jumps read `jmp Lxxxx` and
  one bare `goto` appears (the pinned bare-goto count moves 89 -> 90) while the
  ledger holds. OTCHLAN main 2801/6091 -> 2814/6071 (31.7%), 13ED 845/1769 ->
  852/1764, 17C6 845/1447 -> 847/1447, 0CFB 77/162 -> 78/161; 0D57 unchanged,
  all linked segments exact, BOMBKI unchanged 2238/551, byte-perfect. Raw
  bundle calls 512 -> 494 (main 276 -> 267, 13ED 92 -> 85, 17C6 46 -> 45, 0CFB
  1 -> 0).
- Two-variable string compares 2026-10-27. TPC lowers `if A = B` to two string
  address arms, the equality helper and a bare jcc (probe strpair_probe.py SP1:
  value/value, open/sized, reversed arms and an `until` all share it; `jne`
  spells `=`, `je` spells `<>`). The unit renderer's new `str_pair` /
  `str_pair_repeat` rows resolve each arm through the existing models: near
  cells through the variable table or a carved record field, `lea` tiers
  through temps and named locals, `ptr` through the far-parameter slots, scaled
  tables through `_table_source_text` and pointer fields through
  `_ptr_table_text`. This is the first row to use the table and pointer arms on
  both sides of a compare; the game folds the 0x1270 table element (`until L86
  = G1270[L1].F0000`) and the 0x3048 pointer field (`if G3048[L514]^.F0000 =
  A1`). A pair whose then-body jumps back before the header is a rung of an
  enclosing loop, not an if: converting it produced a structurally wrong span
  (the fail test render grew 6352 asm lines and lost 19 Pascal lines before the
  ledger held). The row declines it, and `_chain_temps_land` keeps the span
  spliced instead of falling back to raw asm. Converting one pair also unlocks
  the span's literal compares and numeric rungs, so the equality census drops
  by 41: main 36 -> 32 text sites, 0D57 28 -> 10, 13ED 5 -> 3, 17C6 24 -> 7.
  OTCHLAN main 2814/6071 -> 2817/6034 (31.8%), 0D57 2018/3626 -> 2054/3457,
  13ED 852/1764 -> 858/1744, 17C6 847/1447 -> 873/1258, 0CFB unchanged; all
  linked segments exact, BOMBKI unchanged 2238/551, byte-perfect. Raw bundle
  calls 494 -> 453 (main 267 -> 263, 0D57 97 -> 79, 13ED 85 -> 83, 17C6 45 ->
  28). One converted pair splits the 0B08 loop's asm block at LBBEB, so the
  pinned bare-goto count moves 90 -> 91.
- Pointer-table Copy sources and frame Random stores 2026-10-27. Two
  independent gaps in the unit renderer. (1) A `Copy` chain whose source is a
  pointer-table field decoded in `str_expr_def` but the chain row handed the
  part tuple's first two elements to the `(kind, value)` source resolver, so
  every such chain declined. The row now resolves the full field tuple through
  `_ptr_table_text` and renders `L832 := Copy(G3048[L782]^.F0009, L774, 1)`
  (0D57:P63F9). (2) The shared random matcher only accepted a global result
  store (`mov [imm16], ax`), so the frame destinations the units use stayed asm
  even though the call head is identical. A separate `random_frame_call`
  matcher accepts the immediate, value-parameter and global-word limits, the
  inc/add addends and word/byte frame stores (probe randframe_probe.py RF1,
  which also pins that `Byte := Word` truncation stores `al` with no extra
  code). The unit row renders `L := Random(N)` for 8 sites in TPD13ED. OTCHLAN
  main 2817/6034 unchanged, 0D57 2054/3457 -> 2057/3437, 13ED 858/1744 ->
  867/1709, 17C6 unchanged, 0CFB unchanged; all linked segments exact, BOMBKI
  unchanged 2238/551, byte-perfect. Raw bundle calls 453 -> 443 (0D57 79 -> 77,
  13ED 83 -> 75; main 263, 17C6 28, 0CFB 0).
- String-expression call arguments 2026-10-27. TPD_CODE_PREFIX_02 passes two
  expression results straight to a unit procedure (`TPD0D57.P4E87(Copy(L282, 1,
  4), Copy(L282, 5, 9))`), but the unit row only took plain pushed arms, so the
  whole shell stayed raw asm. Probe strarg_probe.py (SA1) pins the lowering:
  each argument is evaluated into its own 0x100-byte temp and its far pointer
  stays on the stack; TPC pushes in declaration order, so the first definer is
  the first parameter and rides the shallowest temp. `str_chain_arg_call`
  parses a run of chain definers (`str_expr_def`) plus appends
  (`str_expr_append`) and requires the pushed total to equal the callee's ret
  bytes (4 per expression). The new `chain_arg_call` row resolves the callee's
  slots through the shared near/far maps, renders each expression, banks one
  workspace level per argument, and rejects `var`/non-string slots.
  TPD_CODE_PREFIX_02 now keeps its recovered value parameter, `L282:
  string[24]` and the `Copy`/`Val`/`TPD17C6.P0004` statements; the shell
  splices (no more dead-statement note) and the `const A0` shim goes. OTCHLAN
  main 2817/6034 -> 2848/5904 (32.5%), 0D57 2057/3437, 13ED 867/1709, 17C6
  873/1258, 0CFB 78/161 unchanged; all linked segments exact, BOMBKI unchanged
  2238/551, byte-perfect. Raw bundle calls 443 -> 430 (main 263 -> 250; units
  unchanged).
- `Copy(S, i, Length(S))` is real but its frame is not free 2026-10-27.
  TPD0D57:P5A97 copies with the index from a byte local and the count from the
  source string's length byte (`mov al, byte ptr [bp - 0x100] ; xor ah, ah ;
  push ax`), so the `_index_text` operand resolver could spell `Length(A0)` and
  convert the site. The linked frame then shrinks from 0x406 to 0x404: the
  source has a `for` loop before the Copy whose limit temp is the same 2-byte
  slot at bp-0x306, and TPC reserves that slot before the 0x100-byte Copy temp
  (limit 773..774, string 775..1030). In the render that first loop is still
  raw asm, so TPC sees only the later `for` and allocates the string temp first
  (773..1028), reusing its top for the limit; the Copy `lea` moves from
  bp-0x406 to bp-0x404 and the sub-sp immediate loses 2. The bytes differ only
  in those three places, but the frame is not the original's. The spelling was
  reverted; the site waits on converting the enclosing `for` (counter L516,
  byte limit at 0x305, body containing the Copy and the compare/Exit) so the
  limit slot is reserved first.
- Frame UpCase stores 2026-10-27. Probe upcase_probe.py (UC1..UC5) has pinned
  that a Char, a string index, a global Byte and a frame Byte all lower to the
  same four instructions (`mov al, X ; push ax ; call UpCase ; mov X, al`). The
  unit `upcase` row only accepted the global-byte matcher arm, so the frame-arm
  sites stayed asm. The row now resolves a frame depth through the span's
  books: a direct Byte/ShortInt cell uses the shared cast spelling, while a
  byte inside a named frame string or a value-string parameter temp renders as
  its Char element. Eleven sites convert (main 7, 0D57 1, 17C6 3): `L264[1] :=
  UpCase(L264[1]);`, `A0[1] := UpCase(A0[1]);`, `L804[1] := UpCase(L804[1]);`,
  `L2596[1] := ...`. The two main leftovers are an indexed global element whose
  store is a non-canonical `mov dl, al` and the ds:0C39 char inside the
  unspliced A803 pre-entry span. OTCHLAN main 2848/5904 -> 2855/5868 (32.7%),
  0D57 2057/3437 -> 2058/3431, 17C6 873/1258 -> 878/1239, 13ED and 0CFB
  unchanged; all linked segments exact, BOMBKI unchanged 2238/551,
  byte-perfect. Raw bundle calls 430 -> 419 (main 250 -> 243, 0D57 77 -> 76,
  17C6 28 -> 25).
- Str value parameters 2026-10-27. The `str_of_long` matcher already accepted a
  global or frame-local word/byte value, but not a value parameter: the game's
  `Str(A0, L1838)` (main PREFIX_17, Byte A0) and 0D57:P6846/P6912 (`Str(A0,
  L258)`, `Str(A1, L256)`, Word parameters) load from `[bp+4]`/`[bp+6]`/
  `[bp+8]` with `xor dx, dx`. The matcher now returns a `param` space for a
  positive stack offset; the row resolves it through `_value_param` and
  requires the slot's declared type to agree with the unsigned reading, so a
  Char or signed slot declines. The 0D57 frame partition now also names L256
  (the string at bp-0x100) instead of leaving it pad, because a committed
  statement references it; the frame size and every linked byte stay identical.
  OTCHLAN main 2855/5868 -> 2856/5853 (32.8%), 0D57 2058/3431 -> 2060/3405,
  13ED and 17C6 unchanged, 0CFB unchanged; all linked segments exact, BOMBKI
  unchanged 2238/551, byte-perfect. Raw bundle calls 419 -> 416 (main 243 ->
  242, 0D57 76 -> 74); str_of_long 22 -> 19.
- Length-index Delete statements 2026-10-27. The last-character idiom
  `Delete(S, Length(S), 1)` loads the index byte from the destination string's
  own base (`mov al, [bp-N]; xor ah, ah; push ax`). `_index_text` only named
  byte cells in its `adj` operand, so the three plain frame/global sites stayed
  asm. The resolver takes a `length_ok` flag now (Delete passes it, chain rows
  do not: a chain's `Length` count can move the string workspace, see the P5A97
  note) and spells the byte at a named string's base as `Length(S)`, local or
  global. The sites render `Delete(L770, Length(L770), 1)`, `Delete(L272,
  Length(L272), 1)` and `if L512 = ' ' then Delete(A0, Length(A0), 1);`. The
  0D57 and 17C6 spans also stop splitting their asm at the delete label, so one
  jump each becomes a Pascal label jump. OTCHLAN main 2856/5853 -> 2855/5842
  (32.8%), 0D57 2060/3405 -> 2062/3395, 17C6 878/1239 -> 880/1231, 13ED and
  0CFB unchanged; all linked segments exact, BOMBKI unchanged 2238/551,
  byte-perfect. Raw bundle calls 416 -> 413 (main 242 -> 241, 0D57 74 -> 73,
  17C6 25 -> 24); str_delete 7 -> 4.
- Halt statements 2026-10-27. Probe halt_probe.py (H1..H4) identifies
  System+0116h as the Halt core: `Halt` and `Halt(0)` both zero ax, `Halt(N)`
  loads N, and every form makes one far call. The helper's entry window embeds
  a link-dependent segment word (game 0x1CDD, stock 7.01 0x1E0C); a masked
  fingerprint names it without pinning that word. The unit `halt` row matches
  the zero/imm setup and the call, rendering `Halt;` for zero and `Halt(N);`
  otherwise. Three error paths convert (main 1, 0D57 2); the fourth main site
  sits in the still-unspliced A803 pre-entry span and stays raw. OTCHLAN main
  2855/5842 -> 2856/5838 (32.9%), 0D57 2062/3395 -> 2064/3387, 13ED and 17C6
  unchanged, 0CFB unchanged; all linked segments exact, BOMBKI unchanged
  2238/551, byte-perfect. Raw bundle calls 413 -> 410 (main 241 -> 240, 0D57 73
  -> 71); the uncatalogued `?0116` family is gone, leaving one named `halt`
  call in the A803 span.
- Nop-padded Random combines are post-compile patches 2026-10-27. Probe
  rndnop_probe.py (N1..N4) pins that `B := B +/- Random(15)` lowers to `mov dx,
  ax ; mov al, [B] ; xor ah, ah ; add|sub ax, dx ; mov [B], al` and `X := X +/-
  Random(15)` (X Integer) to the stashed long combine with `add|sub ax, cx ;
  adc|sbb dx, bx`. The game holds `90 90` (0D57:4857, a 2-byte hole) and `90 90
  90 90` (0D57:49EF, a 4-byte hole) exactly where those combines sit, with the
  surrounding bytes otherwise identical to the N1/N3 probes. TPC never emits
  `nop` (no probe in the battery has ever shown one), so these two spans cannot
  be re-emitted from any Pascal source: they keep raw BASM, and no row may
  match across the holes.
- Random arithmetic chains 2026-10-27. Probes randar_probe.py (RNDAR
  R/A/M/B/C/T/S/G, 57 cases), randfeed_probe.py (F1..F3), rndlim_probe.py
  (L1..L4), rndnop_probe.py (N1..N4), rndreal_probe.py (Q01..Q04),
  rndw_probe.py (W1..W6) and rndseed_probe.py (D1/D2) pin every reasonable
  Random position: `_random_head` factors the shared call prefix (imm/mem/
  varpush/byte/cbwbyte/frame/local/regax limits, one shl doubling or
  add-computed limit, signature-wide transfer, inc/add addend); the tails cover
  word arithmetic, div/mod, two-call, reversed-sub, long combines, call pushes,
  indexed uses, conditions and RandSeed stores (see the per-matcher docstrings:
  `random_arith_tail` with its `stop_at`/`no_zero` tail guards,
  `random_rev_sub`, `random_two_call`, `random_long_combine`,
  `random_call_push`, `random_index_use`, `random_cond_cmp`, `random_divmod`,
  `random_seed_store`, `random_feed_trunc`). Rows render them in units and the
  main body (rev-sub folded into the arith row; two-call keeps right-first
  order: the bytes-first head is the right operand). Follow-up work landed
  separately: reversed two-call falsification probes (RNDAR A16/A17), the Q01
  fed-numerator form (`Trunc(X / (Random(9) + 1))`), the pushed-limit long
  combine (`Random(Trunc(...))`, `random_pushed_trunc_long`), and the
  result-slot store (`P66A7 := Random(A0)`, probe RNDRES). Nop-padded combines
  stay raw (post- compile patches). OTCHLAN main 2856/5838, 0D57 +3 (Delay/
  RandSeed x2), 13ED +5 long combines, all segments exact; BOMBKI 5.6s, OTCHLAN
  13.0s smoke; full suite 544 passed.
- Retired dead chunk qualifier rows 2026-10-28. A disable-and-compare sweep
  over the 17 pre-entry qualifier maps (throwaway script, not committed) zeroed
  each map in turn and rebuilt both bundles: 10 leave every emitted file
  byte-identical on both artifacts (`_qualify_chunk_or_sites`,
  `_qualify_chunk_repeat_sites`, `_qualify_chunk_arith_sites`,
  `_qualify_chunk_longarith_sites`, `_qualify_chunk_byte_const_sites`,
  `_qualify_chunk_word_zero_sites`, `_qualify_chunk_word_copy_sites`,
  `_qualify_chunk_readln_sites`, `_qualify_chunk_unitcall_sites`,
  `_qualify_or_ands_sites`). They still convert sites (69+84 arith, 55
  byte-const, 19 BOMBKI readln, 8 OTCHLAN unitcall among them), but every
  converted site sits inside a span the unit-renderer splice takes through
  `_splice_cost`, so the default-route lines they produced never reach the
  output. The 10 qualifier functions, their 8 now-orphaned site producers
  (`_arith_sites`, `_long_arith_sites`, `_byte_const_sites`,
  `_word_zero_sites`, `_word_copy_sites`, `_or_cond_sites`, `_repeat_or_sites`,
  `_or_ands_sites`) plus the dead `_unit_callee_name` helper, their
  qualifier-block code, their `_pre_entry_items` params and emission arms are
  deleted; the shared recognizers (`word_arith_assign`, `long_arith_assign`,
  `byte_const_assign`, `word_zero_assign`, `word_copy`, `or_ands_chain`,
  `or_ands_text`, `readln_call`, `random_call`, `expr_store_assign`) stay - the
  unit renderer and the main body scan still use them. The 7 keeps genuinely
  own output: cond/write/writeln/lsubrand qualifiers own the default-route
  literal-run pooling (zeroing any of them flips BOMBKI's TPD1C71 segment
  stock-vs-source and its main uses-clause through the dead-statement pool),
  and expr/num_conds/assign qualifiers convert sites the splice does not cover.
  Tests: the four qualifier-pinning tests now pin the surviving path (bundle
  anchors unchanged, synthetic qualifier cases dropped; the slow dosbox gate
  counts the same readln rule via `_qualify_shape_sites` plus the naming
  check). Bundle output verified byte-identical on both artifacts against the
  pre-change build (per-file compare); fast suite 436 passed.
- Frame-local Byte-counter `for` loops 2026-10-28. Probe forbyte_probe.py
  (FBB/FBL/FBD/FBC/FBW) banks the byte-wide twin of the word skeleton the unit
  `for_local` row owns: `to` evaluates the limit into a 1-byte compiler temp
  (`mov al, B` with no widening; FBL), then `mov [bp-L], al ; mov al, A ; cmp
  al, [bp-L] ; ja END ; mov [bp-I], al ; jmp T ; L: inc byte [bp-I] ; T: BODY ;
  mov al, [bp-I] ; cmp al, [bp-L] ; jne L`. `downto` compares the limit against
  the start imm with no limit store and counts down (`cmp al, 1 ; jb END`,
  counter := limit, tail `cmp byte [bp-I], A ; jne L`; FBD). A constant limit
  takes a shorter temp-less skeleton (FBC, unhandled). The new `for_byte` row
  records the limit slot end (store disp + 1, 2-aligned like the word row) so
  convert_span's frame books apply unchanged; downto records no limit and stays
  out of the books. The same commit lets chain Copy counts spell a byte at a
  named string's base as its Length (`_index_text` length_ok for counts only;
  the Delete row already had it for both operands): `Copy(A1, L516,
  Length(A0))` in 0D57:P5A97 converts once the enclosing byte-limit `for`
  reserves the limit slot first (the 2026-10-27 P5A97 note), plus `Copy(A0, 8,
  Length(A0))` in the main PREFIX_02 and a second byte-`for` in 0D57:P47F5 and
  one in 17C6:P0004 (`L770 := Copy(A0, 1, L257)` keeps its head). The word-loop
  heads in the same spans commit with their early-exit bodies staying raw asm
  (loop bodies escaping their outers are the parked section-2 item). OTCHLAN
  main 2856/5838 -> 2857/5818, 0D57 2070/3362 -> 2074/3289, 17C6 880/1231 ->
  879/1216, 13ED and 0CFB unchanged; all linked segments 0 masked diffs (main
  0, 0CFB 0, 0D57 0, 13ED 0, 17C6 0, 1BAE 0); BOMBKI unchanged 2238/551,
  byte-perfect. Raw 0A84 bundle calls 41 -> 39. Fast suite 436 passed; slow
  link ledger gate 0 diffs everywhere.
- P47F5 frame-array call, V+ impossibility 2026-10-28 [moved to
  analysis-errors.md]. The two raw main calls pass 81-byte actuals to `var A2:
  string` (PREFIX_04's `L86: string[80]` at [bp-0x56] and the `L65E[L2]`
  elements of `array[1..14] of string[80]`; PREFIX_22's [bp-0x92]/[bp-0x4A]
  temps ride unspliced spans and decline with them). The prescribed fix - a
  named capacity type shared by the element and the parameter (probe
  varstr_probe.py VS5/VS7) - cannot cover the other call sites sharing the
  callee: P5C57 passes its frame local `L516`, P5C57/P5EBF pass the global
  `G2E3A`, the P1A17-area loop passes its frame string `L774`, and 13ED passes
  its frame strings `L1280`/`L1536`, all open 256-byte strings. TPC demands
  exact type identity for `var` string parameters: VS1 (sized actual to open
  var), VS3 (open actual to named var) and VS5 (anonymous sized to named var)
  all mismatch against real TPC 7.01, only VS7 (same named type both sides)
  compiles. And the 256-byte side cannot move: P5C57's frame tiles exactly (sub
  sp 0x206, one value-param temp 0x100, decls L258(2)+Pad1(2)+L516(256)+L518(2)
  = 0x106, zero slack), so retyping `L516` to an 81-byte type changes the frame
  and every access. [moved to analysis-errors.md]
- Splice more whole-shell spans via dropped-frame entries 2026-10-28. The
  splice looked pieces up by exact span start (`entries.get`), but the default
  route drops a span's regenerable head frame (`55 89 E5`), so the piece's
  first spanned line sits up to three bytes past the span start and the lookup
  missed (OTCHLAN 0399 at 039Ch, BOMBKI 36F4 at 36F7 and eight more shells).
  The splice now falls back to the piece starting there and records the entry
  so calls, starts and the P-call resolution see it through the span entry; the
  boundary, overlap, header, cost and metric gates still vet every candidate.
  BOMBKI splices 8 -> 17 of 19 (adds 39BE 3E8E 4ADD 4F53 51C3 548A 571E 5923
  68BC), byte-perfect; OTCHLAN unchanged at 37 applied (0399 stays filtered as
  a cut span without a shell, 13E0/073C stay rejected on run ownership). Link
  ledgers 0 diffs on every segment of both artifacts; fast suite green.
- Adjusted Copy index/count steps 2026-10-28. Probe copyadj_probe.py (AD1..AD6)
  banks TPC's small-constant adjustment lowering on the widened byte path:
  `Length(T) + 2` compiles to `inc ax ; inc ax` (two 1-byte steps, not `add ax,
  imm16`), likewise `dec ax` twice for -2, while +3 and word bases take the imm
  form. The shared `word_push_arg` adjust arm now accumulates repeated inc/dec
  steps (one shape only - an imm form after steps would double-count). Game
  17C6:P0004's `Copy(A0, Length(L770) + 2, Length(A0))` converts (its index arm
  had declined the whole chain); the destination resolves through its named
  string with matching capacity. 17C6 879/1231 -> 880/1193, all linked segments
  0 masked diffs on both artifacts; BOMBKI unchanged 2238/551, byte-perfect.
  Raw bundle 0A84 calls 39 -> 38. Fast suite 437 passed (new pin included);
  slow link ledger gate 0 diffs everywhere.
- Char-materialized string chains 2026-10-28. Probes charassign_probe.py
  (CS1..CS7), chartemp_probe.py, charland_probe.py (D1/D2), chainlevel_probe.py
  (L1/L2), headchain_probe.py (O1/O2), copyindex_probe.py (X1) and
  paramword_probe.py (P1/P2) pin the str_of_char family: `mov al, X ; [xor ah,
  ah ;] push ax` (frame byte, frame string element through an index register,
  or global byte) plus the char core defines a chain head the rows spell as
  `S[k]` or `Chr(B)`; the head call-family operand reuses the accumulator's own
  buffer while `S + c` takes two. OTCHLAN 0D57:P63F9 converts three sites
  (`L266 := A0[1]`, `L276 := A0[2]`, `L276 := Copy(A0, L278, 10)`). Held back
  with probe-backed blockers: the 0D57:63F9 C-chain (`L266 := L266 + A0[L278]`)
  has no TPC-produced source form (see the threaded-append dead end below), and
  the temp-carried call-arg expression (game shape B, probe Q2 in
  probes/py/tempexpr_probe.py) has no placement rule that lands - that row
  stays out until its placement rule lands. (The C-chain's own dead end -
  copy-definer temp order has no TPC source - is recorded below.) The analyzed
  P3F97 site threads named locals through scratch slots (Copy into 0x618,
  assignback from 0x61E), which no caller may name.
- Far-then two-variable string compares 2026-10-28. Probe strpairfar_probe.py
  (SF1..SF6) pins TPC's far lowering for `if A = B then <far body>`:
  taken-to-body (`je` to the body plus a near `jmp` to the join, SF2/SF4),
  which inverts the near reading (`jne` spells `=` only for the skip form,
  SF1). The 17C6:P1570 pairs (`if G46D0[L770].F0006 = A1 then`, scaled mul arm
  plus frame temp) and their 1681/174D siblings went unconverted because the
  pair row read the taken `je` as `<>` and the goto tail stranded the range in
  the forward-goto fixup (the join never becomes a start). The row now flips
  far guards to then-blocks with the taken polarity (same shape, gate and
  threshold as the literal rows' far-then flip). The SF5/SF6 bracket puts the
  near/far switch between ~100 and ~140 body bytes, inside the literal rows'
  122 gate. Converts 12 sites (17C6 7, 13ED 3, 0D57 1 counted, plus 1
  restructuring): str_eq 39 -> 27 census-wide (main 19 -> 18, 0D57 10 -> 9,
  13ED 3 -> 0, 17C6 7 -> 0; raw bundle calls 355 -> 343). One old pin
  restructures: 17C6's `if G46D0[L1281].F0006 = L2328 then goto L21B9` fuses
  into the and-chain `if (G46D0[L1281].F0006 <> L2328) and (G46D0[L1281].F0006
  = A0) then begin`. OTCHLAN main 2857/5818 -> 2864/5802, 0D57 2074/3289 ->
  2080/3256, 13ED 858/1744 -> 889/1419 (3 conds plus the unlocked span), 17C6
  880/1193 -> 890/1097; BOMBKI unchanged 2238/551, byte-perfect. Fast suite 438
  passed; slow link ledgers 0 diffs on every segment of both artifacts
  (split-units, per-owner and ledger gates green). Smoke: OTCHLAN --only-main
  13.4s, BOMBKI 7.1s.
- Far-until two-variable string compares 2026-10-28. Probe strpairrep_probe.py
  (U1..U4) pins TPC's far repeat exit for `repeat B until A = B`: taken-to-exit
  (`je` to the exit plus a near `jmp` back to the loop top, U2/U4), the same
  inversion as the far-then. The pair repeat row only took the backward target,
  so the 0D57:P148B/P180C read loops (`test; je exit-fwd; jmp top-back`) stayed
  asm; the row now flips far exits to `until` with the taken polarity, gated on
  the loop books like the near form. Converts 3 sites (0D57 2, main pre-entry 1
  via the shared row: `until L1290 = L1034`). str_eq 27 -> 24 census-wide (0D57
  9 -> 7, main 18 -> 17). OTCHLAN main 2864/5802 -> 2866/5793, 0D57 2080/3256
  -> 2081/3234; BOMBKI unchanged. Fast suite 438 passed; slow split-units,
  per-owner and ledger gates green.
- Call-result compare operands 2026-10-28 [moved to analysis-errors.md]. The
  two 0D57:P4468 sites compare a frame temp against P6912's result with the
  result pointer left on the stack (`lea; lea; push A0; push cs; call P6912;
  call str_eq`), no temp assignback.
- Threaded char-append chains 2026-10-28 [moved to analysis-errors.md]. The
  0D57:P63F9 C-chain (copy definer into 0x218, char into 0x318, bare append,
  tail) rebuilds with the accumulator temps swapped (game definer 0x218 vs
  rebuilt 0x318; link diffs at 64F3/6504). Falsification battery against real
  TPC 7.0 (7.01 for the base shape): `D := D + S[K]` with a sized dest always
  lowers through the concat definer with the accumulator fresh-below and the
  operand reusing the top dead level (V1, G1, G2, F1, L1, N1, O1, O2, Q1, C1,
  W1, W2, probes accbot_probe.py B1/B2, sizedchain, srctest, ctxflip, opensrc,
  fullctx, emptyassign, localidx, concatchain) - never through the plain-copy
  definer with the game's reused-top placement, regardless of preceding char
  assigns, open-string copies, for-loops, Val calls, `D := ''` clears, local vs
  param indices, open vs sized sources, explicit `Concat`, or full game-prefix
  context. No probed source form reproduces the game's copy-definer temps
  [moved to analysis-errors.md], so the row was withdrawn and the site stays
  raw BASM: 0 diffs on every segment of both artifacts.
- Threaded char-append chains via `Concat` 2026-10-28. Probe
  concatchain_probe.py (V1/C1) separates the operator spelling: `D := D + S[K]`
  places the chain definer DEEPER than the operand (accumulator fresh-below, V1
  0x30A over 0x20A), while `D := Concat(D, S[K])` places it SHALLOWER
  (accumulator reusing the top dead level, C1 0x20A under 0x30A) - the game
  0D57:P63F9 order (definer 0x218, operand 0x318). The row matches the threaded
  shape (char definer plus bare append) and renders `Concat` when the operand
  temp sits deeper than the chain temp, gated on the exact level depth against
  the frame size; the `+` order (operand above) stays raw. Converts the C-chain
  (`L266 := Concat(L266, A0[L278])`). OTCHLAN 0D57 2081/3234 -> 2084/3171;
  str_insert 37 -> 36, raw bundle calls 340 -> 339. Fast suite 438 passed; slow
  link ledgers 0 diffs on every segment of both artifacts (split-units,
  per-owner and ledger gates green). Smoke: OTCHLAN --only-main 15.7s, BOMBKI
  6.5s.
- Pair rung guard exempts calls 2026-10-28. The str_pair loop-rung guard
  (`branch_target <= header`) fired on near CALLS (which carry branch targets
  but return), stranding 0D57:P3234's `if (L272 = ';') and (L282 = L794) then`
  (the P1F34 calls at 0x332A/0x3343 target 0x1F34). Exempting calls - the
  shared `loop_ok` convention - converts it (fused into the enclosing and-chain
  by the post pass). str_eq 24 -> 23 census-wide (0D57 7 -> 6). OTCHLAN 0D57
  metrics improve; all linked segments exact, BOMBKI unchanged, byte-perfect.
  Fast suite green.
- Table-source frame assigns 2026-10-28. `lea_str_assign` takes a scaled table
  arm as the source (`L1280 := G457B[...]`-style sites in 17C6:P1AD0 resolve
  through the carved layouts), and the row renders them via
  `_table_source_text`. Converts 17C6's table-assign sites. The
  0D57:P0C13/P0FC7 sites decline on the missing stride-104 layout (the
  immediate-first-mul sweep blindness) and P6912's var-param dest on the result
  slot (below).
- Own string-function result assigns 2026-10-28. A `lea` source copied into the
  hidden result pointer (`les di, [bp+8]` in 0D57:P6912: `Str(A1, L256)` then
  the assignback) renders as the procedure's own `F := X` (P-name from the
  enclosing span start, gated on the string-result slot and `funct`). Converts
  `P6912 := L256`. All linked segments exact; fast suite green.
- P22FD pair: loop-blocked, not row-blocked 2026-10-28. The 0x236F pair
  (`G3048[L782]^.F0000 = A2`) matches, resolves both sides, and passes every
  row gate, but commits the goto-tail (`if ... then goto L2393`) which the
  forward-goto fixup drops (0x2393 never becomes a start - it opens a numeric
  compare). A fixup fallback to a plain cond was tried and reverted: the
  jne-target body (0x238C) is a loop-back test (`cmp; jne L236B`), so the plain
  rendering inverts the semantics (transfer inside the then-block, loop test
  unconditional). The site waits on loop machinery (section 2: unit-gotoif/loop
  conversion), like the P4468 call-result pair (dead-end verdict since refuted,
  probe callcmp_probe.py; see analysis-errors.md) and the P6877 char-temp pair
  (call-result-operand threading rule).
- Table-source and table-dest assigns 2026-10-28. Probes immfirst_probe.py
  (I1/I2) and addadj_probe.py (A1) pin two missing index spellings: the
  immediate-first word product (`mov ax, K ; mul word [I]`) and the pre-add
  adjust (`add ax, imm16`, large adds; small ones take `inc` steps like
  copyadj). The sweep and `str_table_arm` take both. `lea_str_assign` takes a
  table arm on either side and the row renders both directions: `L := Tab[I]`
  sources resolve through the carved layouts, `Tab[I] := L` dests check the
  maxlen against the element capacity (like indexed-assign). Converts 17C6's
  table-assign sites. The 0D57 0x167A sites decline on the missing stride-104
  layout (record/table inference from the new uses is future work).
- Frame-array bounded-copy source 2026-10-29. Probe farraydst_probe.py (FA1)
  pins `Copy(A[I], S, 8)`: the element arm (`frame_array_arm`: index load,
  widen, stride, mul, `mov di, ax`, folded lea) plus `push ss ; push di` feeds
  the `str_insert` call after the `str_copy_fn` temp takes the Copy arguments.
  `lea_str_assign` takes the element as a far source arm (`farray`, proven by
  the probe) and the row names it through the carved array via
  `_frame_array_element` (like the call-arg row). Converts the game PREFIX_04
  `L332 := L65E[L2]` site (a plain pair whose core carries the element source).
  OTCHLAN main 0A84 26 -> 25; all linked segments exact, fast suite green.
- Stride-104 record at 0x167A 2026-10-29. Probe tablesrc_probe.py S1 pins `D :=
  Tab[I].Name`: the table arm first (game source-first order; TPC 7.01
  evaluates Copy args first and puts the dest arm first, so `lea_str_assign`
  takes the table arm on either side and both gate checks admit it). The
  0D57:P0C13/P0FC7 `83 BE` disp16 small-const bound (`cmp word [bp-N], 0x1E`,
  the 1..30 loop test) was missing from both bound sweeps, starving the anchor
  of its count; the source-first copy tail (`push ds ; push di`, dest arm,
  maxlen, `str_insert` call) was missing from the record anchors, starving the
  string element of capacity. The string sizes 100 by contiguity (the tiling
  already forces back-to-back fields), and the 1-based shifted tile now runs
  before the code-address tile (whose base sits inside the genuine open string
  G15DA and carves nothing). Declares `array[1..30] of T16E2` (string[100],
  word, byte); both sites render `L548/L1042 := G16E2[L262/L1578].F0000`. The
  same reorder plus a same-element capacity merge moves the 0x46C1 record to
  its 1-based base (0x46D0, count 210) and the 0x58CA record to 0x58CE (count
  8); all linked segments exact, fast suite green.
- Codegen emits the dualmov and long-imm forms 2026-10-29. Probe
  codegenidx_probe.py (CI1..CI7, compiled with 7.01 and 7.0) closes the dualmov
  open question on the codegen side: `S := Tab[B]` with a stride-71 table
  compiles to `mov al, [B] ; xor ah, ah ; mov dx, 47h ; mul dx ; 8B F8 mov di,
  ax ; 81 C7 add di, base` (CI1, the exact game 658/716 skeleton), the
  frame-array twin to `lea di, [bp+di-D]` (CI4, the game 575 skeleton), and
  stride-3 indexing to `8B F7 mov si, di ; shl di, 1 ; add di, si` (CI5, the
  game 1270/5848 skeleton). Only the assembler is direction-bit-clean
  (dualmov_probe); codegen uses 8B F8 / 8B F7 and always the long 81 C7 form
  (even CI1's 0x50 base, which fits imm8). The matchers (`str_table_arm`,
  `sweep_table_uses`, `indexed_str_assign`) already accept these forms, so the
  remaining computed-source sites are blocked on table ownership and chain
  rows, not on encodings. The 0x1229 arms resolve through the declared 1-based
  G1270 layout (base == rec_base - stride) wherever a row asks; the indexed row
  fires in 17C6 (`G457B[L257] := 'tst';`).
- Main-block literal pool survey 2026-10-29 (vision vision_mainpool.md). Every
  `mov di, imm ; push cs` arm in the main block names the out-of-line pool: 59
  namers, all pointing at 0xC6DC-0xC925, none at the head table. The records
  sit ahead of the main code ([0xC6DC, 0xC942); the A803 span ends exactly at
  0xC6DC, and a linear sweep there disassembles as data, not code). Probes
  CI1-CI8 pin the tested stock behavior only: all three arm forms pool at the
  head on 7.01 and 7.0, bare and realistic contexts. The three main-body 0A84
  sites (8787, 8812, 8835) stay as emitted, byte-exact. Still open: a
  compilable spelling that emits a pool reference; perturb the
  surrounding-context and declaration-form axes next.
- Bounded-copy maxlens carve destinations 2026-10-29 (vision
  vision_1eareacode.md). The PREFIX_1E area-code lookup's sources already
  resolved (`TPDLOW.Low.K0000[G02FA]` etc. through the merged low tables) while
  its destinations (0x2E2/0x2E6/0x2EA/0x2F2, maxlen 3) and the G01B0/G0142
  tails stayed raw: both capacity sweeps only learned from literal assigns and
  ReadLns, though the maxlen is the declared capacity by construction for every
  bounded copy (the project's own carve principle). Extended
  sweep_string_capacities and _string_caps with lea_str_assign / str_expr_tail
  / str_num_call mov dests (mirroring sweep_frame_caps; lea dests excluded so
  frame depths cannot collide with data offsets). This carves
  G02E2/G02E6/G02EA/G02F2 string[3] and shrinks G0142/G01B0 to string[100],
  converting `G02E2 := ...K0000[G02FA]`, `G02E6 := ...K002E[G02FC]`, `G02F2 :=
  ...K005B[G0300]`, `G02EA := Str(G02F6)`, the `G01B0 := G02E2 + G02E6 + G02EA
  + G02F2 + ';'` mega-chain (plain-copy definer), and `G0142 := Copy(A0, L2844
  + 1, Length(A0))`. Raw bundle 0A84 census 25 -> 20 (17 shell + 3 body). Link
  ledgers 0 diffs on both trees; slow OTCHLAN/BOMBKI link gates green; fast
  suite green (one pin 173 -> 180, all accounted). Smoke: BOMBKI --only-main
  7.5s (was 5.8s; the extra matcher passes cost time).
- String-operand frame temps name sources 2026-10-29 (vision
  vision_srctemps.md). The two plain bounded pairs stayed raw on unnamed
  frame-temp sources: PREFIX_23 6418 ([bp-100h] -> ds:0x496A, maxlen 8) and
  PREFIX_26 7210 ([bp-0B00h] -> ds:0xDC, maxlen 0x64). The chain matcher
  already matched, the dests resolved, but _str_src_text declined the unnamed
  sources. Extended sweep_string_op_depths with the same exact-kind rationale:
  lea depths pushed as bounded-copy sources (lea_str_assign), Delete dests
  (delete_call) and Copy sources (str_expr_def copy/copyfn) hold strings. This
  names L256 (PREFIX_23) and L2816 (PREFIX_26), converting `G46D0[45].F0006 :=
  L256` and `G00DC := L2816`. Raw bundle 0A84 census 20 -> 18 (15 shell + 3
  body); one extra Val site converts in TPD17C6 (Delete+Val pair mirroring the
  pinned one, pin 3 -> 4). Slow OTCHLAN/BOMBKI link gates green; fast suite
  green.
- Loop-top Copy chain 2026-10-29 (vision vision_chainlooptop.md). PREFIX_1F
  repeats `L512 := Copy(A0, Length(A0), 1)` first, so the `until` back edge
  lands on the chain definer; the row declined every edge from at/after the
  chain end. Probes R1/R2 in probes/py/looptop_probe.py show TPC keeps definer
  plus assignback adjacent at loop top with the back edge targeting the definer
  (R3/R4 pin the unaffected geometries). The row now admits an outside edge
  landing on the chain start, like a then-entry; edges into the middle stay
  raw. Raw bundle 0A84 census 18 -> 17; slow OTCHLAN/BOMBKI link gates green;
  fast suite green (new pin test_main_looptop_copy_chain).
- Threaded Copy chain 2026-10-29 (vision vision_chainthreaded.md). PREFIX_04
  659/717 lower `G := G + Copy(FElem, 3, Length(FElem))` as a `str_copy`-
  opened chain with the Copy result threaded through a bare append; probes
  T1-T4 in probes/py/threadcopy_probe.py pin the definer, the copyfn-into-temp,
  the bare append, and the assignback on stock 7.0 and 7.01 (7.0 core epilogues
  match the game: `str_copy` keeps its dest slot with `retf 4`, so the game's
  explicit accumulator temp is the same protocol, not a new core). New
  `_indexed_length_arg` reads the count at the element's own length byte,
  `str_expr_def` takes the scaled frame-array source, and
  `str_expr_threaded_copyfn` plus the `tcopyfn` row part render `Copy(...)`
  with Concat spelling per the threaded temp geometry. Converts both twins (raw
  bundle 0A84 census 17 -> 15); slow OTCHLAN/BOMBKI link gates green; fast
  suite green (new pin test_main_threaded_copy_chain). Smoke: BOMBKI
  --only-main 7.4s.
- Frame-array tail chain 2026-10-29 (vision vision_chainfarraytail.md).
  PREFIX_04 576 lowers `L692[L4] := Copy(L332, 1, L3 - 1)` as a plain copyfn
  chain closing into a scaled frame element; probes F1-F4 in
  probes/py/farraytail_probe.py pin the definer through the assignback on stock
  7.01 (F1 mirrors the 576 shape, F4 the word-counter scaling, F5 the
  no-definer pair boundary). `str_expr_tail` takes the frame-array arm (element
  address plus `push ss ; push di`) and the row names the element through the
  carved array, requiring maxlen == stride - 1 like the frame-array Read rows.
  Raw bundle 0A84 census 15 -> 14; slow OTCHLAN/BOMBKI link gates green; fast
  suite green (new pin test_main_farray_tail_copy_chain). Smoke: BOMBKI
  --only-main 7.4s.
- PREFIX_09 Str-fed append chains 2026-10-29 (vision vision_strtablechain.md
  for the reads, vision vision_strtablefill.md for the fill). Each of the four
  shells converts a runtime-filled word-table element through
  `Str(Integer(W[I]), D)` (probes W1-W5 pin the explicit cast: with a Word decl
  only `Integer()` emits the game `cdq` shape) and appends the temp between
  table elements and a literal. The fill (`for I := 1 to 700 do W[I] := I` at
  pre-entry 0x7f44, probes F1-F6) evidences `G3F82: array[0..700] of Word`:
  pre-entry procedure spans scope the table sweep, new `81 7E`/`83 BE`
  deep-frame bound arms size the fill (700) and the 5-bound string loop, a
  counted self-fill store names a folded base (other stores stay out, keeping
  the G3048 pointer table unanimous), and same-stride anchors inside one stride
  window decline so record fields and junk neither carve as tables nor veto
  honest ones. The pre-entry bridge names declaring bundle tables bare for main
  rows. Converts the four `Str(Integer(G3F82[L80]), L10);` plus the `L60`
  append chains. Raw bundle 0A84 census 14 -> 10; slow OTCHLAN/BOMBKI link
  gates green; fast suite green (no new pin: existing record/pointer/goto pins
  cover the sweep changes). Smoke: BOMBKI --only-main 7.4s, OTCHLAN --only-main
  15.6s (baseline 15.9s, no slowdown).
- PREFIX_09 Str-fed append chains 2026-10-29. The indexed Str row starts its
  match at the index setup (`mov di, [bp-X]; shl di, 1`), which the row
  regenerates: matching at the value load orphans the pair in BASM and the link
  emits it twice (+20 bytes over the four PREFIX_09 sites;
  test_str_num_call_indexed_table_element pins the span). The table sweep is
  tiered: unit/main-body uses carve and veto, pre-entry uses only nominate
  (carve without overlap, never veto). Shell loops fold 1-based record-field
  accesses into phantom anchors (OTCHLAN 0x46C7 names field F0006 of the 0x46D0
  records), and an un-tiered pre-entry scope let that 3KB phantom overlap-veto
  the honest 0x457B string table (11, 31). The restored 0A41 WriteStr loop adds
  `goto L0F69` (gotos 91 -> 92); units at 0; BOMBKI still byte-perfect.
- PREFIX_03 function shell 2026-10-29 (vision vision_funcshell.md, probes F1-F5
  in probes/py/funcshell_probe.py). The 0399 shell converts but reports funct
  Boolean (probed 0/1-store plus `mov al, [bp-1]` teardown idiom), which the
  whole-shell gate declined. The shell partition already named everything
  needed (value-string temp 256 bytes, result word above it, `L280:
  string[20]`, `L282: Word`, hidden Copy level at the frame bottom); only the
  `conv.funct is None` gate and the hardcoded `procedure` header blocked it. F1
  compiles the hypothesized `function F(A0: string): Boolean` with a string[20]
  plus Word local and reproduces the game frame byte for byte (`sub sp, 21Ah`,
  value-temp copy loop to [bp-102h], `mov byte [bp-1], 0/1` stores, `mov al,
  [bp-1]` teardown, `ret 4`); F2-F5 perturb procedure vs function, const vs
  value param, Word result, and no locals (0x218/0x118/0x21A/0x202), pinning
  the frame math. Whole-shell conversion now takes scalar function shells:
  funct rides the shell tuple into a `function ...: Boolean` / `: Word` header,
  TPC regenerates the teardown reload from the header, and result stores pool
  as BASM until a result row names them. Converts both 0399 `L280 := Copy(...)`
  tails (raw 0A84 census 10 -> 8). The converted `TPD0D57.P6710(L280)` call
  moves the segment-base alias from 65FA to 6710 (least-referenced entry wins
  the tie; caller rewrites to the alias), so five pins follow the move: the
  Boolean header now reads `function TPDR0D57(A0: string): Boolean;`, the
  header census counts 20 procedures plus 1 function, the frame array call
  reads `TPD0D57.P65FA(L65E[L2]);`, the splice headers record `(decl, funct)`
  tuples, and the main Val count rises 9 -> 10. Suite 446 passed;
  OTCHLAN/BOMBKI link gates green. Smoke: BOMBKI --only-main 7.3s (baseline
  7.4s), OTCHLAN --only-main 14.4s (baseline 15.9s), no slowdown.
- Shell-wrapped bounded field assign 2026-10-29 (vision vision_shellassign.md,
  probes D8-D13 in probes/py/shellassign_probe.py). The 0x2D6 stride-112 code
  addresses evidence `array[1..20] of T0346` (string[10] at +0, string[100] at
  +11): D8/D9 pin the 0-based direct dest caps, D10-D12 pin the wrapper pushing
  field caps (D11 matches the game `mov ax, 0xa` at 0xC381), D13 pins the
  1-based control. The shell frames recompute base plus index times stride with
  shell-private counters, so the record sweep takes shell anchors only from
  explicit-base call tails, never from scaled reads (a reassigned index stales
  the scale: the 0x46C5 stride-15 read under a stride-4 scale) or absolute
  touches (scalar logic gating the 58CA shift); a use's own loop bound wins for
  its counter (shell 2625 reuses local 292 across 20/210/2000 loops, shell
  43011 reuses 2824 across 20/200 loops); the factor-1 whole-element cap loses
  to a measured field cap in the same cell; and a 0-based carve straddled by an
  evidenced scalar (G027C) refolds to base + stride with lower bound 1
  (fold_straddled_records), declaring `G0346: array[1..20] of T0346` with the
  filler shrunk to `F031C: array[0..41] of Byte`. Converts ten `G0346[...]` D
  rows (raw 0A84 census 8 -> 5); four shell loop headers fuse to `until`,
  exposing four entry gotos (91 -> 95). Suite 446 passed; OTCHLAN/BOMBKI link
  gates green. Smoke: BOMBKI --only-main 7.2s (baseline 7.4s).
- Threaded append with bounded assignback 2026-10-29 (vision
  vision_threadedappend.md, probes E1-E13 in probes/py/threadappend_probe.py).
  E1-E5 pin the concat lowering (copy opens, append threads, insert closes at
  the dest cap: 0x46 for string[70]) in both 7.0 and 7.01; E6-E10 pin
  multi-statement shapes; E11-E12 pin var assigns; E13 falsifies nesting as the
  explicit-temp source. The game 5925 chain (explicit-temp full copy, bare
  append, bounded assignback) matches no stock spelling: single statements open
  scratch implicit, multi statements repeat full setups. The
  elided-accumulator-copy axis stays open (unreproduced, not falsified); the E
  row additionally waits on frame-temp naming ([bp-4Ah] and [bp-192h]
  undeclared in PREFIX_22, though 0x900D pools as 'txkarcz'). The 7728
  Copy-computed site waits on temp naming ([bp-100h]) and computed-operand
  rows; the three const pockets wait on C6xx mid-record pool naming (none of
  0xC6DC/0xC6E1/0xC6E8 in any dead pool).
- PREFIX_09 fix folded 2026-10-30. The Str setup-consume plus tiered-sweep fix
  is amended into the converting commit (5656746 -> 364c425): the folded commit
  links main at 9 diffs with units at 0 (was 37529), fast suite 447 green. The
  three replays verify pristine (5c1eb17, bb51703, b51d647: 447 green each;
  HEAD linkpin holds at 9). Loop-top (R5-R22) and threaded (T5-T13) probe
  batteries stay in the worktree with their temp geometry unreproduced; reverts
  pending.
- Parked loop-top Copy row 2026-10-30. The row takes temp -772 for text whose
  original lowers at -770 (OTCHLAN 0x89da); probes R5-R22 merge on every
  spelling tried, so the chain stays BASM and the test pins the bytes. Main row
  9 -> 8 diffs.
- Parked threaded plus farray-tail Copy rows 2026-10-30. The tcopyfn chain hook
  is off: the game pools threaded operand temps across the chain while every
  probed spelling reopens scratch (probes T5-T13 merge), and the 576
  farray-tail definer slot is unreproduced (the F1-F5 battery pins shape only,
  not the slot). The twins, 576, and the loop-top row account for all 9 main
  diffs; the ledger is back at 0 with units at 0. Collateral: the frame
  partition is conversion-fed, so PREFIX_04 keeps BASM for the whole proc (main
  2868 -> 2800 Pascal lines); the conversions return with the rows. The three
  temp-slot spellings stay open work, not dead ends.
- Per-owner pin fixed 2026-10-30. The stride-104 carve left the per-owner 13ED
  gate red (G16E2 pins the pre-carve `string[100]` shape): the table decl is
  genuine unit-local evidence, so the pin follows it (`array[1..30] of T16E2`,
  with 174Ah pinned absent as element 2) and amends into the carving commit
  (67b0ee4 -> 26f0d87, 10-commit replay conflict-free). Proven red/green across
  the window (fails at 67b0ee4, passes at its parent and with the pin at the
  fold and at HEAD); the suite's last red is green.
- Loop-top slot mechanism found 2026-10-30. The game lowers two chains at
  -0x302 (loop-top) and -0x304 (L8A70 tail) with frame 772, which no
  shared-temp spelling reproduces (25 cases merge: version, directives, decls,
  index, loop kind, body, tail, gotos, lines, inline, asm, names, Delete,
  back-edge, stack check). The L8A70 tail is `for L513 := 1 to Length(A1)`: the
  les/jbe/counter/inc/ end-test bytes match TPC's for-lowering exactly, and the
  2-byte bound temp sits live over the body, shifting the in-for chain down
  while the pre-for chain keeps -0x302. Probes R33 (full tail as for), R34
  (minimal pair) and R35 (in-for control) reproduce 772/-0x302/-0x304 exactly.
  [bp-0x203] is the bound temp, so the partition's L515/ Pad1 go once the
  bound-temp for-row lands; the loop-top row then returns un-parked.
- Loop-top row un-parked 2026-10-30. attempt_for_byte takes the les-bound (`les
  di, [bp+P]; mov al, es:[di]` over a string param), the far `jbe INIT ; jmp
  END` past-test and the far `je END ; jmp L` tail (probes R33-R35): PREFIX_1F
  renders `for L513 := 1 to Length(A1)`, the existing trim drops L515/Pad1
  ([bp-0x203] is the bound temp), and the loop-top chain converts at -0x302.
  Fast suite 448 green (gotos 92 -> 91); OTCHLAN/BOMBKI link gates green at 0
  diffs. BOMBKI --only-main 7.6s, no slowdown.
- Threaded/farray rows un-parked 2026-10-30. The 659/717 twin geometry (operand
  temp deeper than the accumulator) is the Concat lowering (probe T6: acc
  -0x282, operand -0x382); plus mirrors the slots (probe T4: acc -0x382,
  operand -0x282). Twin-sequential record-field probes (T22) reuse both slots
  exactly like the game. Rejected on bytes: one-expression twins (T24/T25
  deepen to frame 1154); for/goto carriers (T14/T15) and ReadLn/repeat
  retention (T16-T19) pool in plus-order, not the game's Concat order;
  named-local threading (N1) pools but evaluates Copy-first while the game
  opens the accumulator first. The tcopyfn hook returns with the T6/T22
  citation; site 576 renders the farray vision's hypothesized source as-written
  with the link gate proving the bytes. PREFIX_04 converts whole (8 tests flip
  from parked BASM pins to converted rows; gotos 91 -> 95 from its entry
  jumps). Fast suite 448 green, 0 link diffs.
- E-site spelling resolved 2026-10-30. E8's full procedure bytes show the
  opener IS explicit (`lea [bp-0x312]` 4-6 insns above the copy): the "implicit
  scratch" verdict was a 3-insn show-window artifact, and E8 (`F70 := 'txkarcz'
  + F70`) matches the game 5925 site exactly (explicit temp, literal source,
  bare append, 0x46-capped insert). The 3-statement vision is replaced by the
  single concat; E14-E17 (neighbors, Copy in the expression, Concat spelling)
  all keep the E8 shape. The E row now waits only on frame-temp naming
  ([bp-4Ah]/ [bp-192h] undeclared in PREFIX_22).
- Pair-compare sweep evidence 2026-10-30. `sweep_string_op_depths` harvests
  `str_pair_cmp` lea sides (game PREFIX_22 0x910b/0x914b compare [bp-4Ah]
  against a local and a global, shapes `str_eq_cmp` declines): the whole-shell
  attempt then declares L74: string[70] and converts the E chain (temp 402).
  Output-latent so far: the splice vetoes on `_chain_temps_land` (402 needs
  ws=2; the bottom level holds the unconverted -0x292 temp feeding the P5EBF
  call at 0x904C). Pinned by direct test
  `test_pair_compare_sides_evidence_frame_strings` (green/red proven across the
  change).
- Decompile perf pass 2026-10-30. Baselines (decompile only): OTCHLAN
  --only-main 14.4s, BOMBKI --only-main 8.4s. After: 11.7s / 5.5s (bundle
  output byte-identical throughout; fast suite itself 135s -> 82s). Wins:
  sweep_until one-pass decode (245k single-insn Capstone calls collapsed),
  detail-off disassembly with raw branch displacements (differentially equal on
  9089 branches, detail fallback kept for exotic lengths), first-byte fast
  rejects in lea_str_assign / str_expr_def / str_operand_arm / str_eq_cmp /
  write_stmt / text_file_arm (the 0xB8 stride-first opener is required; bundle
  identity caught its absence), _bp_operands memo, single-pass word counters in
  the alias pass. Remaining cost is the attempt soup (_drive_scan x ~100 rows
  per position) plus per-span sweeps; the next lever is row-group prefiltering
  or span parallelism.
- Parallel decompile 2026-10-30. Unit harvest, unit decode, and main pre-entry
  span conversions run over a fork worker pool (tpdecomp/parallel.py,
  TPDECOMP_JOBS pins the count, 1 = serial; serial fallback where the
  environment refuses workers). Jobs are pure functions of picklable inputs and
  merge in paragraph/span order, so output is scheduling-independent (bundle
  bytes identical, TPDECOMP_JOBS=1 parity identical). The census drive and the
  legacy host-edge walk stay serial. RecordLayout needed __getnewargs__ to
  cross the process boundary. Wall (decompile only, medians): OTCHLAN
  --only-main 14.4s -> 8.5s, BOMBKI 8.4s -> 4.7s; full suite 481s -> 314s, 558
  green.
- Verbose log regrouped lead-first 2026-10-30. Every subject group opens flush
  (the lead announces the work) and its counts/details follow indented two
  spaces under the same subject; previously groups announced indented and
  summarised flush, `var model` reopened after its summary, reconstruct minors
  (`items`/`split`/ `pre-entry unit`/`pieces`) had no lead, `unit base` details
  sat flush, and `analyse: disassembling main code segment` printed twice
  (reconstruct and _asm_groups_once both passed progress into analyse; the
  retry path now re-analyses silently). Orphans are `groups:` details under a
  bare lead emitted once by reconstruct(); `unit base` aliases are `link order`
  details; stock-patch scanning is a `bundle` detail; the ledger compile line
  leads its group. Output unchanged: OTCHLAN bundle byte-identical across the
  change, ledger 0 diffs, fast suite 450 green. Pinned by the grouping
  invariant in test_reconstruct_progress_lists_phases and
  test_bundle_progress_callback_reports_kinds.
- E row landed via mixed chain-arg call 2026-10-31 (vision
  vision_chainargmixed.md, probes M1-M8 in probes/py/chainargmixed_probe.py).
  The PREFIX_22 P5EBF call takes two concat temps threaded on the stack plus
  three plain pushes (ret 20 covers all five): M1/M2 reproduce both game sites
  as-written in 7.0 and 7.01, M3-M6 keep the shape across interleaves, and an
  expression into a var parameter is Error 20. The new str_mixed_arg_call row
  converts the call and banks ws=2, so the splice takes the shell and `L74 :=
  'txkarcz' + L74` lands. A3 takes the sized G0142 into an open var slot, which
  VS1 forbids under V+ on both toolchains while C1-C4
  (probes/py/copytailmax_probe.py) confirm the Copy-tail maxlen is the dest
  capacity - so the game built with `{$V-}` (probes V1-V4 in
  probes/py/varstrrelax_probe.py accept it with byte-identical calls).
  _param_arg_text records the relaxation per span and the program carries
  `{$V-}` (evidence-driven: BOMBKI carries none). Bonus: five more P5EBF plain
  sites convert and Val grows 10 -> 11; raw main 0A84 census 5 -> 4. Link gates
  hold 0 diffs on OTCHLAN, BOMBKI byte-perfect.
- K site lands via Copy-computed row 2026-10-31 (vision vision_copycomputed.md;
  probes probes/py/copycomputed_probe.py, probes/py/tempslot_probe.py,
  probes/py/tempsplit_probe.py, probes/py/tempsize_probe.py,
  probes/py/forbound_probe.py). The PREFIX_26 7728 Copy takes two computed
  args, and the new row lands `L1024 := Copy(A0, Succ(Succ(Length(L768) + 6)),
  Length(A0) - 6 - Length(L768))`. The bound-temp for-row grows Length(global),
  MUL-form table-field, and exit-at-procedure-end arms (attempt_for_byte),
  fusing the LAA18/LC227/LC32C main loops and all four P4468 loops in TPD0D57.
  Temp model measured on TPC 7.01: the for bound snapshots into a hidden word
  temp that shields body temps first-fit below it, so fusing three of four
  P4468 loops left the manual one's temps 2 bytes shallow (loop 4 exits at the
  procedure end, which the row now accepts). Raw main 0A84 census 4 -> 3 (const
  pockets left); bare gotos 95 -> 93. Link gates hold 0 diffs on OTCHLAN,
  BOMBKI byte-perfect. Methodology note: a TP701_DIR override at a missing path
  silently drops 7.01 from the ledger toolchain walk (compiler_dir needs
  TPC.EXE there), so the link falls back to 7.0, whose temp layout differs;
  gate and probe runs use the vendored tree with no override.
- Const pockets land, str_insert family done 2026-10-31 (vision
  vision_mainpool.md; probes PP1-PP4 in probes/py/poolplace_probe.py). The pool
  sits ahead of the main entry, so its address follows prior code size (pool
  0x1C -> 0x441 as filler grows; game entry 0xC92E, pool 0xC6DC-0xC925) -
  placement was program shape, never a spelling mystery. PP3 pins the three
  dest shapes (global string[100] takes maxlen 0x64, record-field table
  elements 0x46), PP4 the ShortInt-counter Byte() cast. The main-body row now
  accepts maxlen == capacity for direct dests (string_caps, mirroring the unit
  row) plus a scaled table-dest arm against the carved record layout. Converts
  `G1270[Byte(B00DA)].F0000 := '****'`, `G1270[1].F0000 := '0001;1'`, `G0216 :=
  'miasto.are'` (raw main 0A84 census 3 -> 0, bundle-wide 0). Link gates hold 0
  diffs on OTCHLAN, BOMBKI byte-perfect.
- Conjunct-sorting heuristic falsified 2026-10-31 (probes PA-PF in
  probes/py/condorder_probe.py). Sorting same-operand `and`/`or` conjuncts
  (`>`/`>=` first) provably breaks byte-identity: TPC evaluates operands
  strictly in source order (float `and` pair 48 diffs, integer `and`/`or` pairs
  4 each), so the rendered unsorted ladder is the source order and any sorted
  render differs. Item removed from TODO.
- Slow link ratchet lands 2026-10-31 (test_link_ratchet_only_improves in
  tests/test_dosbox.py). Links both game bundles with 7.01 and pins every
  linked row's size delta and masked diffs at current best (all zero); a row
  that stops linking fails too. Doc-only and link-only rows stay out.
  Sensitivity shown by a -1 cap failing on demand.
- str_eq var-var unit lands 2026-10-31 (vision vision_streqvarvar.md;
  _streq_var_operands sweep in tpdecomp/reconstruct.py). P5C57/P5EBF read
  ds:0x2F3A against the known G2E3A; operands of str_eq are strings by helper
  contract (SP1 in probes/py/strpair_probe.py), so the sweep claims G2F3A and
  the owned repeat row fuses both guards (`until G2E3A = G2F3A`, far form
  compiles to `je`-then-`jmp`). Raw 0D57 0B5B census 6 -> 4; the pair row stays
  untouched. Link gates hold 0 diffs on OTCHLAN, BOMBKI byte-perfect.
- str_eq call-result unit lands 2026-10-31 (vision vision_streqcallres.md;
  str_callres_cmp fingerprint plus row in tpdecomp/disasm.py,
  tpdecomp/unit_reconstruct.py). The old callcmp "dead end" was refuted on its
  own axis: program, far F, `if S = F(X)`, 7.0 emits the bare thread (K1 in
  probes/py/callres_probe.py; its detector required an lcall/lcall adjacency
  the shape never has). N1 reproduces the P4468 sites shape-identical (parked
  arm, hidden temp, args, push-cs near call, str_eq, jne); N2 pins far a
  non-axis, N3 splits operands across the call. Both sites fuse into `and`
  guards. Raw 0D57 0B5B census 4 -> 2 (P22FD, P6877). Link gates hold 0 diffs
  on OTCHLAN, BOMBKI byte-perfect.
- str_eq char-element unit lands 2026-10-31 (vision vision_streqcharelem.md;
  str_charelem_cmp fingerprint plus row in tpdecomp/disasm.py,
  tpdecomp/unit_reconstruct.py). C6 pins the full 155-byte P6877 body (indexed
  param second, counter first, `Count := Count + 1`, no N var) with only the
  three linked-call fixups differing; C2 isolates the compare, C3 the
  parked-first helper variant, H1 the linked helpers. The row threads
  str_of_char into str_eq (split order) and reports one workspace level so the
  trailing pad trims; the for loop cascades into conversion. Raw 0D57 0B5B
  census 2 -> 1 (P22FD). The callres row now reports its level too (it
  freeloaded on sibling trims). Link gates hold 0 diffs on OTCHLAN, BOMBKI
  byte-perfect.
- P22FD str_eq mechanism verified 2026-10-31 (no code change; stays behind
  section 2 per TODO). The pair fingerprint matches and both sides resolve
  (`G3048[L782]^.F0000 = A2`), the row commits the goto-tail, and the
  forward-goto fixup deletes it because 0x2393 never converts (a param-cond
  with a FAR else; only near-else exists unit-side). The true shape is a
  while-and search loop (`while (T[K] <> S) and (K <> 100) do Inc(K)`); no
  while rows exist, so the loop machinery owns it. A far-else-plus-goto would
  convert the bytes but strand a bare goto the pin exists to prevent.
- Val char-source unit lands 2026-10-31 (vision vision_valcharelem.md; val_call
  arm plus row in tpdecomp/disasm.py, tpdecomp/unit_reconstruct.py). V1
  reproduces the `Val(A0[I], V, Code)` shape, V2 the local variant, H1 the
  linked helpers (str_of_char, val_core). The row renders `Val(A0[L278], L280,
  G2D38)` and reports one workspace level. Last raw val_core site converts
  (family done). Link gates hold 0 diffs on OTCHLAN, BOMBKI byte-perfect.
- ReadLn far-param unit lands 2026-10-31 (vision vision_readfarparam.md;
  readln_farparam_call plus row in tpdecomp/disasm.py,
  tpdecomp/unit_reconstruct.py). R1 reproduces the `ReadLn(F, A3)` les-arm
  shape, R2 the Read twin, H1 the linked triple. The row renders `ReadLn(G2B32,
  A3)` through a var-only slot check. Two raw text_read_str sites remain
  unit-wide, both db-poisoned (non-canonical index transfer, shortened
  immediate). Link gates hold 0 diffs on OTCHLAN, BOMBKI byte-perfect.
- Read-into-table-cell unit lands 2026-10-31 (vision vision_readtablecell.md;
  read_int_tablecell_call plus row in tpdecomp/disasm.py,
  tpdecomp/unit_reconstruct.py). T1 reproduces the `Read(F, T[I].B)` $8A park
  shape, T3 the Pos twin, H1 the linked triple; T2 pins the word-park twin. The
  row renders `ReadLn(L514, G31EA[L257].F0001)` through the carved record. One
  raw text_read_int remains unit-wide: the word-park store at base 0x3732,
  which overlaps live scalars and has no carved host. Link gates hold 0 diffs
  on OTCHLAN, BOMBKI byte-perfect.
- Helper identifications 2026-10-31 (read-only disassembly, no code change).
  ?04ED is io_result (`xor ax,ax; xchg [InOutRes],ax; retf`, beside io_check at
  04F4); its call plus `or ax,ax` check belongs to the unchecked-`{$I-}` opens.
  ?10E6 is no-arg Random (real [0,1)); its two 13ED sites spell `Trunc(Random *
  K) + N` and need the float chain rows.
- Main str_eq triage 2026-10-31 (no code change). The 808 cluster sits in
  PREFIX_08 (run owned elsewhere, pool scaffolding already landed). 746/765 are
  pair-with-table searches needing main-side pair rows (section 2). 5871 is a
  repeat with a mid-loop escape (section 2). 5644 is the narrow lead: `until
  L74 = <frame>` with a frame-string second operand (depth 146, inside Pad2 -
  unmodeled) whose global twin (`until L74 = G0142`) converts. The main
  str-until path resolves globals but not frame depths.
- Frame-pair str_eq unit lands 2026-10-31 (vision vision_streqframepair.md;
  shallow use-only carve in tpdecomp/unit_reconstruct.py, probes in
  probes/py/strframepair_probe.py). V1 reproduces the 0x9100 bytes exactly (lea
  depths 74/146, jne-back d1) under 7.01 and 7.0; P2 pins TPC's even
  length-byte rule (B[70]+pad and B[71] land identical depths, so the carve
  fills maximal) and falsifies open and swapped layouts; M1-M4 pin the {$V-}
  the game itself carries (sized to open var-string is Error 26 under strict
  checking, and P47F5's A2 is open by its 0xFF maxlen yet takes sized actuals).
  The partition carves L146: string[71] from compare-only evidence (length
  stores and call args stay out - they would carve PREFIX_0A's L2 byte), and
  the pre-existing rows render the P47F5 fill call plus `repeat ReadLn(G2D3A,
  L74) until L74 = L146`. Raw main 0B5B census 11 -> 10 (PREFIX_07 x2,
  PREFIX_08 x5, PREFIX_24/25/26). Link gates hold 0 diffs on OTCHLAN, BOMBKI
  byte-perfect.
- P22FD parked 2026-10-31 (agent found no reproducing source form; vision
  vision_whileand.md; matrix in probes/py/whileand_probe.py, exits 0 with both
  checks holding). V1 as-written (far P, `K := 1; while (T[K]^.F0000 <> A2) and
  (K <> 100) do Inc(K)`) lowers test-first under 7.01 and 7.0; the game shows
  body-first entry-jump with C1 jne-forward plus jmp-exit. 18 further spellings
  covered: W2 polarity, V1B trailing code, S1/S2 single-cond, R1 repeat-or
  (body-first, entryless), G1-G5 goto mixes (entry present, C1 threads je), N1
  sequential, N2 compound body, N5 nested in if, N6 while-or, N7 three rungs,
  N8 nested whiles, BPLUS ($B+ materializes), XORW. Out: none of the 19
  reproduces the game shape, so no row was written and the site stays BASM.
  Reopen when a reproducing spelling is found.
- PREFIX_07 746/765 parked 2026-11-01 (shape proven, placement absent from the
  main layout; vision vision_streqdstable.md; battery in
  probes/py/strdstable_probe.py, exits 0). The proc is a near (s1, s2, s3:
  string; var w1, w2, w3: word) with a byte counter 1..23 over a ds:2 string[1]
  table holding the 23-letter alphabet (a..z minus q/v/x) plus a Val(s3, w3,
  code) tail; the System:0x1299 callee is the known val_core. T1 as-written
  (array[0..23]) reproduces the body except the table addend (`add di, 2`); T2
  (array[1..23] at ds:2) reproduces the site bytes (`8B F8; D1 E7; 81 C7 0000`)
  plus the ds:0..47 image under both 7.01 and 7.0, so the dualmov/imm16form
  findings cover the assembler only. Layout measured: ds:0 word, program
  consts, System data, program vars; System ds refs in T2 start at 0x32 (past
  TABLE), and the game zero-fill bounds the const region at 0xD8. The main
  layout starts user data at ds:0050h, so no declaration places TABLE at ds:2;
  no row was written and the sites stay BASM. Reopen when main-const layout
  lands.
- Pair-or until unit lands 2026-11-01 (vision vision_streqescape.md; row
  attempt_str_pair_repeat_or in tpdecomp/unit_reconstruct.py, probes in
  probes/py/streqescape_probe.py). The PREFIX_24/25 mid-loop `je` escapes are
  first disjuncts of compound untils: E1 (Break) and G1 (goto) both lower to
  skip-over-jump under 7.01 and 7.0, while O1 (`until (A = B) or (A = C)`)
  reproduces `str_eq; je EXIT; str_eq; jne TOP` under both. O3 matches O1 byte
  for byte, so TPC short-circuits by default and the row emits no directive; O2
  pins the $B+ complete-eval form. The row fuses je-rungs with near (jne TOP)
  and far (je EXIT plus jmp TOP) terminals, landing both twins as `until (L1290
  = L778) or (L1290 = L1034)` and dropping L9793/L9D45. Raw main 0B5B census 10
  -> 8. Link gates hold 0 diffs on OTCHLAN, BOMBKI byte-perfect.
- Empty-or unit lands 2026-11-01 (vision vision_streqemptyor.md; row
  attempt_str_empty_or in tpdecomp/unit_reconstruct.py, probes in
  probes/py/streqemptyor_probe.py). The PREFIX_26 alias search is a const-limit
  far-body `for I := 1 to 20` whose body tests `(G0346[I].F0000 = '') or
  (G0346[I].F0000 = L2900)`: S1 as-written reproduces the for skeleton, the
  mul-index addressing with the 8B `mov di, ax`, the empty disjunct as a
  length-byte `cmp` plus `je`, and the far for-tail under both versions; S2
  (then-block past 127 bytes) reproduces the full `cmp; je THEN; str_eq; je
  THEN; E9 PAST` threading under both 7.01 and 7.0. The row fuses the length
  rung with the str_pair rung on the same field over the converted for body,
  landing the site while the for skeleton stays bytes; the `unalias` twin is a
  single-disjunct if and stays untouched. Raw main 0B5B census 8 -> 7, bare
  gotos 93 -> 94 (split LC2E1 head). Link gates hold 0 diffs on OTCHLAN, BOMBKI
  byte-perfect.
- PREFIX_08 808-852 parked 2026-11-01 (shape proven, span run vetoed by pooler
  ownership; vision vision_streqdeclits.md; battery in
  probes/py/streqdeclits_probe.py, exits 0). The proc is (A0: string; var A1:
  Word) with five sequential `if A0 = 'lit' then A1 := N` over cs literals
  'dd;','d;',';','u;','uu;'; D1 as-written reproduces the prologue copy, all
  five sites, the pool offsets, and `ret 8` byte-identically under both 7.01
  and 7.0. The span locates with entries plus recovered slots, but the
  main-side dead poolers protect the 0x13D0 run, so the scan declines it with
  literal-run-owned-elsewhere: the fallback scaffolding locks out the
  conversion that would re-pool the literals natively (PREFIX_07 runs
  param-aware with no cs literals). No row was written and the sites stay BASM.
  Reopen when span/pooler ownership negotiates.
- Owned-run negotiation lands 2026-11-01 (row: post-run cover acceptance in
  scan_pre_entry_spans, tpdecomp/unit_reconstruct.py). Protected spans now run
  despite main-side dead poolers; only whole-shell outcomes whose live
  statements cover the run splice, everything else rejects as before. OTCHLAN
  13E0 splices whole-shell (value header, prologue dropped, five `if A0 = 'lit'
  then A1 := N` convert per D1 in probes/py/streqdeclits_probe.py, poolers and
  $S pair vanish), reopening and landing the parked 08 cluster; BOMBKI 073C
  splices too (one begin/end fold, gate-identical). Both binaries now convert
  every hinted span with zero ownership rejections. Raw main 0B5B census 7 -> 2
  (parked 07 pair only). Link gates hold 0 diffs on OTCHLAN, BOMBKI
  byte-perfect.
- BOMBKI 36F4 parked 2026-11-01 (site lowerings proven, span cost gap lies
  elsewhere; vision vision_numifcopy.md; battery in
  probes/py/numifcopy_probe.py, exits 0). The three sites are `if G0248 = 1
  then G024A := 50`, `if G0248 > 1 then G024A := 200`, and `G019C := G0664`; W1
  as-written reproduces the 83-form cmps, the jne/jle skips, and the A1/A3
  accumulator copy byte-identically under both 7.01 and 7.0. The unit rows
  already convert all three (absent from the span residue); the span declines
  the splice on cost, unit (3, 24) vs default (1, 9), over the Random
  arithmetic, the file ReadLn, and the near P2BA1 call. [moved to
  analysis-errors.md]
- DIGIWARR.EXE decompiles (2026-11-01; battery in
  probes/py/gplusframe_probe.py, exits 0 under 7.01 and 7.0). It is a {$G+}
  {$S-} program, and three G--only assumptions kept it at "compiler glue
  pattern not recognised; whole block kept" with all pre-entry code classified
  as bytes. (1) split_main allowed at most one unit-init call before the frame;
  DIGIWARR has six (all uses-units with init sections; Dos gets none), and its
  epilogue is `leave` where only `[mov sp,bp] pop bp` was accepted. Probe
  GPSM/GPSP/GMSM/GMSP pin TPC's frame matrix: {$G+} tails are always `leave`,
  `enter N,0` heads appear only under {$G+} {$S-} with nonzero locals (level
  byte 0, nested included), {$S+} keeps the push/mov head plus check pair plus
  `sub sp,N`, and the main block head is always push/mov. (2) _procedure_spans
  keyed on the push/pop spellings only, locating 0 of DIGIWARR's main
  pre-entry; with `enter` heads (leave tails only) and `leave` tails it locates
  12 spans over 4722 of 5791 bytes, tiling with the string runs. OTCHLAN's 10
  coincidental enter byte patterns stay rejected (their sweeps end on `pop bp`
  tails). (3) unit_init_entries kept only init offsets below 0x40 ("init sits
  at the head"); probe GUP plus DIGIWARR's own targets show the init routine is
  a unit's last routine at any offset (DIGIWARR: 002Fh..0ADFEh, two of them
  empty `begin end.` sections at segment tails), so tracing is now the
  pre-frame startup calls structurally, System:0 included. The old post-frame
  "extended startup" glue branch was dead on its only sample (its
  `_init_shaped` bound rejects BOMBKI's own 0C79h/031Ah targets; the trio is
  pinned as body statements - Randomize first - by the existing glue test) and
  is removed. Recovered `{$G+}` (leave main tail) and main-block `{$S}` state
  are emitted so TPC regenerates the same glue; frame_of reads enter
  immediates; tpu.strip_frame strips enter/leave frames. A span-bearing
  pre-entry now takes the piece path even when it fits one statement part (a
  main-block blob shifts every pre-entry byte by the regenerated glue):
  DIGIWARR main ledger diffs 4933 -> 134 that way (5984/5952 bytes, relocs
  233/227, all eight units 0 diffs). The residual 134 is the six unregenerated
  startup init calls: _init_tail's `begin <entry>; end.` wrapper section, once
  it actually fired on a verbatim PAS+OBJ app unit, compiled to a hop routine
  ahead of the OBJ bytes (+16 bytes per unit, segment-wide diffs), so it is
  gated to renamed-patch units (whose provided TPU carries the init entry;
  OTCHLAN's Crt case is pinned by test) and TODO section 3 tracks minted-TPU
  init repointing plus G+ conversion gates. BOMBKI.EXE and OTCHLAN.EXE
  `--only-main` outputs are byte-identical before/after (cmp), with smoke times
  unchanged (BOMBKI 4.88s vs 4.91s, OTCHLAN 8.41s vs 8.55s this machine).
  Static tests pin the DIGIWARR glue trace, init set, span list, and piece
  emission (test_static.py test_digiwarr_*).
- Two-tier string admission lands 2026-11-04 (tier-1 printable chains drop the
  size rule, tier-2 NUL-free chains join anchored or tiling-exact; probe PAB in
  probes/py/gpluspush_probe.py pins `push imm` for Byte actuals on both
  toolchains). 0C6B gains 8 records (272 -> 280) and its first emission (census
  0/146 -> 142/146, tiling exact), which exposed a decl/call inconsistency:
  harvested parked entries sharpened (P0214/P0313 Byte, P03A0/P0422/P044B
  multi-slot) while main_ifaces zeroed them, so main rendered bare calls the
  sharpened decls reject (Error 88). Hot cross-unit callees now survive the
  zeroing; the Byte decls regen exactly (PAB) and units fold new typed calls
  (P044B pointer, P03A0 4-word, P0422 Integer). DIGIWARR verifies 0-diff in 2
  rounds (main +24 Pascal lines); BOMBKI/OTCHLAN mains and all unit files
  byte-identical (fair HEAD worktree); fast 530, slow 87 plus the pre-existing
  param-recovery failure (byte-identical at HEAD); smoke 5.2s. Residual: 0C6B
  still TPU (4 spans at emit/shapes gates) and function guesses sharpen without
  call evidence (P9833 7 pointers).
- Test rework lands 2026-11-04: tests split per binary (test_bombki.py is the
  trivial contract - pure Pascal plus zero gotos fast, byte-perfection proof
  slow; test_otchlan.py/test_digiwarr.py keep development pins; engine and
  cross-binary checks live in test_common.py/test_dosbox_common.py, shared
  helpers in tests/helpers.py). 89 BOMBKI case pins deleted (contract
  subsumes), 3 exact-duplicate shadowed tests deduped, 2 stale slow pins
  refreshed (2457->2456, main 2236/551->2274/0; both red at HEAD). Fast 467
  green (was 554, 89s vs 112s baseline; the 30s budget was already busted);
  slow all green except the pre-existing param-recovery is_link failure.
- 0C6B converts fully 2026-11-04: local string-OR rungs (LOR) convert 1C1A past
  the emit gate and `+`-wrapped pool lines (W1) convert 4BA1/7FEB/875C past the
  shapes gate (142/146 -> 146/146, wrapper retired for pure PAS). Stale wrapper
  pins moved to the pure-PAS spellings (far lines plain, marker retired for the
  empty init section).
- Ledger prefers the detected toolchain 2026-11-04: link_ledger_with_image
  tries detect_build first under the default order; mixed-version inputs thus
  verify each unit under its own toolchain, while an explicit order wins
  outright.
- TODO triage 2026-11-04: section 1 drops the frame-partition item (array, buf,
  string-op, file, untyped, callarg, and word sweeps already feed the partition
  call) and the non-actionable long-term line (also duplicated in section 3);
  36F4 moves to Polish with accurate wording (A1/A3 accumulator copy, reopen on
  unit arithmetic/read/call coverage); PREFIX_07 reworded to the placement
  finding (TABLE at ds:2 unplaceable, reopen on main-const layout). Section 2
  verified item by item against fresh renders: TextColor done (45 native
  statements), gotoif/computed-compare stale (computed-compare exists
  unit-side, the residue was BOMBKI's), converted-lines report superseded by
  the ledger pas/asm/spans columns; the survivors (plain-row retirement,
  caller-locals, near-call) all serve OTCHLAN only, so section 2 is
  OTCHLAN-scoped while DIGIWARR keeps its caller coverage in section 3.
- TODO 2026-11-04: the OTCHLAN-only section 2 merges into section 1 (a separate
  OTCHLAN section served nothing); DIGIWARR and Polish renumber to 2 and 3.
- 36F4 correction 2026-11-04: the parking verdict ("sites stay BASM", reopen on
  unit coverage) is superseded - 10dfdbd and 817d259 (2026-11-03) convert the
  numeric ifs and the word copy in the plain piece, and current BOMBKI.PAS
  carries all three natively with zero asm bundle-wide. The verdict moves to
  analysis-errors.md and the Polish TODO item goes away; nothing waits on unit
  arithmetic/read/call rows anymore. Method note: parked mechanisms re-verify
  against fresh output from here on, not the log - P22FD's far-else E9 and
  PREFIX_07's ds:2 table both re-confirmed against current output this session.
- TODO 2026-11-04: the image-map and uses-recovery parked items promote to a
  General section, rewritten to valid scope. Fixed-paragraph linking is
  unproven in stock TPC, so it demotes to a kill-probe pre-step; placement
  follows uses order plus demotion membership, both mechanized already. Order
  (bytes) splits from names (nativeness): dep edges plus init-call sequences
  recover the former, TPU headers plus TPL fingerprints the latter. Section 4
  starts Full TPU unit support from the provided BOMBKI TPUs for symbol names.
- TPC drops unreferenced unit procedures at link 2026-11-05 (probe D1 in
  probes/py/deadstrip_probe.py, exits 0 under 7.01 and 7.0): the called body
  links once, the dead body zero times. PRZEDM's unmatched SMIERC block is
  therefore dead TPU code, not a build skew; TPU-to-segment matching tolerates
  unmatched blocks by design.
- Ledger TPU rows paint whole-row cyan 2026-11-05; units named from a provided
  TPU carry a `{ TPU symbols from X.TPU }` note and mark [symbol names from
  TPU].
- Ledger pairs TPU-renamed units and duplicates their segments 2026-11-05:
  renamed files carry `{ original paragraph XXXXh }`, restoring full rows, and
  each linked TPU-unit segment lists a second TPU-named row with the same
  comparison, cyan.
- TPU variables rename their declarations 1:1 2026-11-05: one var-block record
  holds every variable of one declaration, each symbol carrying its own offset,
  so PRZEDM yields 129 variables and MONSTRA 21 for its 21 emitted
  declarations. Unanimous fixup clusters place blocks (cross-unit imports
  included); the fit gates on multiple agreeing clusters plus a unique base,
  then every cluster places its block, so followers of unreferenced blocks keep
  cluster addresses. Each variable renames the declaration at its own address
  on (address, size) match. PRZEDM renames 125 (DUNQ is a byte/word shape
  artifact, JAKABRON and JAKATAR sit inside the unreferenced filler span, plik
  stays unplaced), MONSTRA 21/21, SWIAT contributes procedures only. The
  renamed bundle links byte-identical.
- The linker keeps unreferenced globals and drops unreferenced procedures
  2026-11-05 (probe D2 in probes/py/deadstrip_probe.py, exits 0 under 7.01 and
  7.0): a unit carrying an unused Integer plus an unused string[255] shifts the
  stack segment by 272 bytes ($A+ and $A-), the unused size rounded to
  paragraphs. NOZYCE (unreferenced, 1 byte) links at 0x25A, confirming kept
  unused data in the image too. D1 still drops dead procedures. Unit data lays
  out in reverse uses order (D2 markers: later-used units sit lower).
- TPU type tags size gap variables 2026-11-05 (probes T1 and U1T, exit 0 under
  7.01 and 7.0): predefined types tag globally (ShortInt 02, Integer 2a,
  LongInt 52, file 8a, Text 96), instantiated types take per-TPU slots, one
  slot per string maximum (U1T: string[255], string[100], string[10], string
  tag 2d, 65, 9c, ba at offsets 0, 256, 358, 370; odd allocations pad under
  $A+). DUNQ renames as ShortInt, JAKIEUB with JAKABRON and JAKATAR emit string
  (TPU block 12 holds three 256-byte slots at offsets 0, 256, 512), the slot
  anchored by JAKIEUB. PRZEDM names 128 of 129 variables; plik (block 13, Text)
  stays unplaced.
- TPUs vs the image 2026-11-05 [postdate verdict moved to analysis-errors.md]:
  PRZEDM.TPU carries 1510 data bytes while the linked run holds 1254, the
  difference exactly plik (block 13, 256 bytes, zero references), and SMIERC
  code stays unmatched too. The full DS map leaves no 256-byte span: System
  const [0x002..0x050), MAIN to 0x17E, PRZEDM to 0x664, MONSTRA to 0x68E,
  System vars [0x68E..0x8F0) (449 refs hit Input/Output member +20 at
  0x6A2/0x7A2, stride 256), stack at 0x8F0. [moved to analysis-errors.md]
  Byte-identity forbids emitting bytes the image lacks, so gap splits place
  fitted variables at TPU sizes only.
- Game TPUs pack data blocks per declaration 2026-11-05: stock 7.0/7.01 probed
  per-section under $A+ and $A- (probe T1), while the game TPUs split 15/3/0;
  tight packing matches $A-. Producer undetermined.
- BOMBKI plik/SMIERC dispute parked 2026-11-05: the postdate reading above
  (PRZEDM.TPU carries plik plus SMIERC the image lacks) is suspect per
  maintainer review [moved to analysis-errors.md]. No verdict here on any
  binary beyond BOMBKI PRZEDM. The TPU recompilation path arbitrates sideways:
  TPU ground truth (exact var sizes, proc extents) decides the DS fit, not
  further gap reasoning.
- TPU var blocks are per `var` section 2026-11-05 (probe VSEC in
  probes/py/varsec_probe.py, exits 0 under 7.01 and 7.0): one section with two
  declarations compiles to one block, two sections to two. PRZEDM's 15 blocks
  are 15 interface `var` sections, MONSTRA's 3 are 3; stock TPC reproduces, no
  alternate producer. Vision in docs/visions/vision_tpu.md.
- BOMBKI TPU code is the EXE code 2026-11-05: bundle units with TPU names
  recompile under 7.01 to TPUs whose code bytes match the provided TPUs exactly
  (MONSTRA 1/1 blocks, SWIAT 12/12, PRZEDM 33/34 matched blocks all 0 diffs;
  relocs match once var grouping aligns). Interface var sections split per TPU
  block, interface procs order (and promote) per TPU entry order, and MONSTRA's
  single uses moves to `interface uses crt;` (tpdecomp/tpunames.py); the EXE
  link stays byte-perfect. MONSTRA matches all _shape fields (7 volatile
  timestamp/line-info bytes differ); SWIAT/PRZEDM await plik (block 13,
  unreferenced Text) and SMIERC (dead near proc) for full shape. No verdict
  beyond BOMBKI.
- Standalone TPU path splits literals 2026-11-05 (tpdecomp/tpu.py): each code
  block's entry offset separates its string-literal prefix from its code, uses
  come from the unit list, and homogeneous var blocks emit true-typed
  comma-separated declarations. Bodies stay asm with far calls as comments;
  Pascal conversion with literal recovery is future work.
- Linker keeps unused Text/file 2026-11-05 (probe D3 in
  probes/py/textdrop_probe.py, exits 0 under 7.01 and 7.0): +256 for Text and
  +128 for file under both $A+ and $A-, like D2's Integer/string. [moved to
  analysis-errors.md], yet the code-pinned PRZEDM range (0x17E..0x664, 1254
  bytes) leaves no 256-byte span; [moved to analysis-errors.md] plik's DS slot
  is the open question (not a postdate verdict). No verdict beyond BOMBKI
  PRZEDM.
- SMIERC shape recovered 2026-11-05 (PRZEDM.TPU block 3, 321 literal + 310 code
  bytes, 50 relocs): six WriteLn death literals, the 36F4 numeric-if pair on
  QUEST/QUESTWYK (50/200), ENERGIA := MAXE, KUNSZT/MIECHO Random arithmetic,
  POTWORY, wpisz := 'PAMIETAJ', save, and a System-var close sequence; near
  ret. Pascal spelling to byte-match the 310 code bytes is future work (TODO
  section 4).
- BOMBKI TPUs close bundle-only 2026-11-05 (build/tmp/PRZEDM_smi1.PAS,
  app-specific variant, not shipped): MONSTRA bundle as-is plus PRZEDM bundle
  with plik Text section and SMIERC v1 (`KUNSZT := KUNSZT - 250 + Random(50) -
  5*POZIOM;` with six WriteLns, QUEST pair, ENERGIA := MAXE, MIECHO := 20,
  POTWORY, wpisz := 'PAMIETAJ', save, ReadLn) plus SWIAT bundle as-is compile
  deps-first under 7.01 to all three _shape identical (MONSTRA, SWIAT, PRZEDM
  all procs/entries/blocks/vars/var_size SAME; SMIERC v1 first-try 0 code
  diffs, 50/50 relocs). SWIAT alone also closes against original PRZEDM+MONSTRA
  TPUs (108 cross-unit wpisz shifts were the missing plik block). Full-file
  sizes: MONSTRA 7 diffs confined to src/line (978..1057, timestamps/line
  info); SWIAT +96 and PRZEDM +784 bytes from uses objects (lowercase plus
  unused dos/crt) and audit-comment line info, unrecoverable formatting.
  Shipped generality (multi-uses order, standalone Pascal bodies, plik DS slot)
  stays in TODO section 4; EXE byte-perfection untouched (variant is TPU-only,
  never linked to EXE).
- Multi-uses ship per TPU symbols 2026-11-05 (tpdecomp/tpunames.py): unit
  objects give case as spelled, placement by interface flag, and order by file
  offset (probe: uses UUB,UUC puts UUB at 261 then UUC at 277; reversed uses
  reverses; unused keep objects in uses order while unit_list omits them).
  PRZEDM lands `uses crt, monstra, dos;` and SWIAT `uses crt, monstra,
  przedm;`, all interface lowercase with unused kept; unit objects match orig
  exactly (offsets, names, flags) for all three BOMBKI TPUs. EXE stays
  byte-perfect (slow BOMBKI 3/3 green); _shape still identical for all three
  with the smi2 variant (PRZEDM plus plik plus SMIERC v1, deps-first, no orig
  oracles).
- MONSTRA full file is mtime-volatile only 2026-11-05 (build/tmp, app-specific
  clean variant, not shipped): comma-separated 3 var lines, no audit comments,
  blank before final `end.` (53 lines, matching orig 0x35) compiles to 4 diffs,
  all src timestamps (0x3D5..0x3D8, DOS datetime of source mtime: orig
  1999-05-27 18:44:54 vs new compile time). Line info (0x3E9 count plus code
  lines 9,10) matches with 0 elsewhere. With the PAS mtime set to the orig DOS
  datetime before TPC runs (build/tmp/mtime_build.py, verification-only), the
  rebuild is 0 diffs: MONSTRA.TPU byte-perfect. SWIAT (561 vs 445 lines, 116
  body breaks) and PRZEDM (~2500 vs 1575, ~785 body breaks plus 113 var lines)
  need orig body breaks from line info to match sizes (+112/+800 from
  formatting); semantic sections (code, relocs, vars, procs, entries, unit
  objects) are identical for all three.
- SWIAT line info carries body breaks 2026-11-05: orig sym_size 1810 vs new
  1927 (+117, file +112 after rounding), line counts 445 (0x01BD) vs 564
  (0x0234), line_lengths 559 vs 676 bytes with per-statement shifts (+3 audit
  plus 116 body splits packed in orig). Joining 116 body lines to orig breaks
  (and PRZEDM ~785) from (code offset, line) mappings is future work (TODO
  section 4); no verdict beyond BOMBKI SWIAT/PRZEDM.
- Plik DS slot audited empty 2026-11-05 (BOMBKI only): plain bundle PRZEDM
  carries 513 filler bytes (512 plus 1, fully explained as unreferenced
  JAKABRON/JAKATAR plus NOZYCE, all named with TPU ground truth leaving 0 F),
  MAIN 4 bytes, others 0; no 256-byte span exists for plik anywhere. System
  code runs valid through image 0x1D390 with data (zeros plus FF FF) at
  0x1D490, fixing data_seg 0x1D49 and DS 2288 (not 2544). D3 keeps Text under
  both alignments and toolchains [moved to analysis-errors.md]; [moved to
  analysis-errors.md] TPU variants (with plik, never linked to EXE) meet the
  TPU bar while the bundle (without plik) meets the EXE bar.
- MONSTRAM control: same MONSTRA bytes stay OBJ-backed 2026-11-05
  (tests/MONSTRAM.PAS plus tests/MONSTRAM.EXE, TPC 7.01 link against orig
  MONSTRA.TPU): main is one `call WSTEP` insn touching no globals, so
  _var_items returns [] and the bundle's `if global_items` skips the decode
  phase entirely - para 3 keeps its OBJ with WSTEP external although its entry
  shape ({0x22B}) equals BOMBKI 1BC4's, and the main call stays asm
  (trivial_call needs signature backing; the stock catalogue has no TPD0003 and
  the harvest never runs). TPU names still wire through (MONSTRA 1 block,
  100%). Round-trip fails: the linked MONSTRA.OBJ pins TPD00B0 (system) while
  TPL System also links (+0x592 CODE), and DS misses the 32 unit-global bytes
  (+1552 file bytes, SS shift). The row engine needs main-anchored context even
  on EXE input; TPU lifting must synthesize it (var model, entries, ifaces)
  from TPU ground truth instead. No verdict beyond MONSTRAM.
- Ambiguous build tag skips byte-perfect check 2026-11-05: the small link
  carries no shift-helper evidence, so detect_build reads 7.0/7.01 and
  tests/helpers.py skipped (no such toolchain). The helper now falls back to
  first-installed, as the link path does.
- Lone block-0 TPU var cluster fits 2026-11-05: MONSTRAM's MONSTRA matched 100%
  yet named 0 vars - WSTEP references only block 0 (MAXE), and _fit_var_base
  demands two agreeing clusters. Block 0 opens the unit's data (cumulative
  offset 0), so under a perfect block match its cluster is the base with no
  contiguity assumption (later blocks may be link-dropped, which also defeats
  the pairs fit). The fallback fits every unanimous cluster then; MONSTRAM
  names all 9 block-0 vars while dropped blocks 1-2 stay absent, and the relink
  stays byte-perfect. No verdict beyond MONSTRAM.
- TPL splits into TPU concatenation 2026-11-06: TURBO.TPL is a back-to-back run
  of unit images; the stock-units scanner already consumed it that way for
  splicing. Promoted to a toolbox verb (--extract-tpl DIR): 5 units verified by
  re-parse-plus-name match (System 0x0, Overlay 0x82E0, Crt 0x9210, Dos 0xA2C0,
  Printer 0xBB70).
- Tests repointed at corpus/ 2026-11-06: real-world binaries moved from tests/
  to corpus/ (BOMBKI dir, flat OTCHLAN/DIGIWARR, split TP70/TP701 TPL units).
  tests/helpers.py now owns access (corpus()/corpus_bytes(), game_data rooted
  at corpus/ with a unique-filename fallback for family-nested MONSTRAM); all
  test modules, conftest fixtures and five probes read through it. The TPL
  split test cross-checks slices against the corpus TP701 units byte for byte.
  Fast suite 497 passed.
- Slow test staleness 2026-11-06: test_cli_project_dir_writes_bundle failed on
  clean HEAD (verified via worktree): the CLI passes tpu_dir=dirname(input)
  since the TPU-names squash, but the test's API call did not, so file sets
  differed (TPU names vs raw). Fixed per the test's own docstring (API called
  the way the CLI calls it). Slow suite evidently not run before that squash;
  process gap noted.
- Slow-gate stale pins from TPU-names discovery 2026-11-06: the CLI passes
  tpu_dir=dirname(input), so BOMBKI CLI tables now show PRZEDM/SWIAT/MONSTRA
  (2473/561/73 lines) instead of raw TPD names (2456/561/71). Three slow tests
  pinned the raw shape; all fail identically on clean HEAD (worktree check), so
  all pre-date this session. Fixed the bundle-equality test (API now takes
  tpu_dir like the CLI) and the two table tests (renamed keys, updated
  counts/markers; counts verified identical on HEAD). Byte-perfect links hold
  throughout.
- Toolchain-less trees silently degrade 2026-11-06: stock signatures generate
  from the locally extracted toolchains (git-ignored tools/tp70+tp701+tp55)
  into build/, so a fresh archive without them reconstructs worse (unidentified
  Crt, asm fallbacks) with no error. Verify isolated trees with TP*_DIR
  exported and build/ wiped.
- PRINTER.TPU round-trips except its build timestamp 2026-11-06: standalone
  decompile now emits Assign(Lst,'LPT1')/Rewrite(Lst) plus an IOCTL asm block
  with [Lst], under {$D-}{$I-}{$S-}, padded so end. lands on the recorded line
  36. Rebuilt TPU: 480 bytes, code/relocs/entries/vars/units identical, 4 diffs
  at 0x14D-0x150. That field is the DOS build timestamp (time,date): ours
  matches wall clock monotonically across runs, Borland's reads 1992-04-08
  16:26:40. Unmatchable without clock control; parked with that proof. Route
  went through lifting (TPC asm cannot call cross-unit: Error 160, all direct
  forms, both toolchains), not asm fallback: engine drives init-only units
  (stub calls init pre-frame), new unchecked-open row with {$I-} evidence,
  symbolic BASM data refs from TPU reloc ground truth, {$D-} from the empty
  line_lengths section. probes/py/printer_probe.py pins the spellings;
  tests/test_tpu_engine.py pins text + round trip.
- Pre-existing param failure 2026-11-06:
  test_param_recovery_matches_declared_signatures fails on clean HEAD too
  (nested Inner param is_link False vs True); recover_params path untouched by
  the TPU work. Parked as out of scope for the PRINTER round trip.
- PRINTER.TPU byte-perfect, clock theory dead 2026-11-06: the 4 stamp bytes are
  the SOURCE mtime, not the build clock: setting the DOS date/time leaves the
  stamp alone, touching PRINTER.PAS moves it, and the earlier log line
  (1992-04-08 16:26:40, "unmatchable without clock control") misread the record
  on both counts. Parsed from the single-file src_name record (3 header bytes,
  DOS time/date, Pascal-string name), TP701 PRINTER.TPU reads 1992-08-08
  16:58:40; touching the source to that moment rebuilds all 480 bytes
  identical. dosbox.compile_all / compile_make take mtimes; the decompiler
  carries the moment in a header comment. Parked clock item removed from
  TODO.md.
- Stamp comment vs stability tests 2026-11-06: the build timestamp header made
  test_reconstruction_is_stable and test_units_round_trip flaky (same source,
  two compiles, different stamps in output text). Fixed on the test side:
  helpers.stable_text masks the volatile line at both comparison sites
  (EXE-only sites unaffected). The comment stays: it documents the rebuild
  moment. Confirmatory full gate: 613 passed, only the parked pre-existing
  param failure red.
- INT verdict comments 2026-11-06: asm-fallback INT lines now carry a trailing
  `{ non-liftable, no pure Pascal spelling }`. Per-instruction, not per-block:
  only the INT itself is structurally unliftable (Intr/MsDos are library calls,
  inline is injected asm, not a lift). Trailing, not separate lines: inserted
  lines would shift the line_count record and $D+ tables. Verdicts past 120
  chars stay silent. PRINTER pins both IOCTL lines; round trip still
  byte-perfect.
- db_note comments trail 2026-11-06: all db_note standalone lines ride their db
  line now (reconstruct body tail, shape fallback, run_db path, _asm_block,
  plus _data_fallback's own label note), via _trailing_note (full echo, then
  bare reason, then silent past 120). Same motive as the INT verdict:
  standalone lines shift line numbering. Focused pins: ladder unit test,
  _asm_block line, two re-scoped cross-chunk pins. Full slow gate re-verifies
  the links.
- Sideways TPU lifts land 2026-11-07: PRZEDM/SWIAT decompile standalone at
  EXE-context quality (PRZEDM 2382 pascal / 37 asm over 34 procs incl. the
  EXE-dropped SMIERC; SWIAT 561 / 0; MONSTRA 55 / 0): per-block fake arena
  sized from sibling ground truth (the fixed stride overflowed 16 bits past 64
  triples), missing siblings decline per row instead of refusing the forge,
  directory siblings gathered by the CLI, sibling vars bare through uses unless
  colliding (G- and B-forms renamed), data-reloc block guard scoped to the
  owning unit (it starved varless SWIAT of every import), interface blocks
  declare uniform runs plus explicit pad (_PAD11). TPC rebuilds SWIAT/MONSTRA
  TPUs from the output and all of PRZEDM's Pascal; SMIERC's two islands keep
  forged-seg calls (accurate, not re-assemblable). probes/py/
  varlessfile_probe.py pins file-push shapes (TPC always relocs the implicit
  file). tests/test_tpu_engine.py pins ratios, bare names, tolerance, and
  gathering. Fast suite green (501); slow gate re-verifies.
- PRZEDM standalone closes 100% 2026-11-07 (2385 pascal / 0 asm): SMIERC's two
  islands convert through three general rows, no SMIERC-specific shapes. (1)
  attempt_long_sub_random reuses the shared long_sub_random_assign matcher
  (probe MONFREE banks `I - 250 + Random(50) - 5 * ShortInt(B)` byte-exact)
  with gates mirroring reconstruct._qualify_plain_lsubrand_sites; POZIOM is
  TPU-grounded shortint, so the line renders vision-exact. (2) attempt_readln
  gains the bare arm over read_bare_call (probe RDBARE), rendering `ReadLn;`
  for standard files. (3) The `push cs; call $+3` prefix is a manual-far call
  to `save` (entry 33) whose reloc target sits 35070 bytes past the site: out
  of int16 range, so the forge declines it and keeps the on-disk zero
  displacement. _patch_fixups now records declined near targets (call addr to
  entry offset), threaded forge to row like data_syms, and near_call_pair
  rescues them under its span-start rule. TPC 7.01 rebuilds the lifted PRZEDM
  to 0 code diffs over all 34 blocks with SMIERC 50/50 relocs (the save
  near-reloc regenerates); file size +816 bytes from line-info formatting (TODO
  4). Measured aside: the TPU's SMIERC (six WriteLns plus save) and the EXE
  main-segment copy (seven WriteLns with P.S.2) are distinct sources; the EXE
  carries a single AJAJAJAJ (the linker dropped the unit copy). Pins 10 green,
  fast suite 506 green, smoke 4.4s against the 13.0s baseline.
- LongInt chains go piece-wise 2026-11-07 (probe LONGEXPR L01-L24): the SMIERC
  whole-statement row is replaced by long_expr_chain, a right-first folder over
  dx:ax/bx:cx plus a spill stack: solo-widened leaves (Integer side, Word side,
  constant, shift product, Random, value call), stash/spill moves, combines,
  32-bit const tails, low-only store; composite operands parenthesize
  minimally. Random is one call instance (rich limits via _random_head);
  same-unit Word/Integer callees compose through call_with_args plus result
  widening (near, manual-far, zero-arg banked L20/L22/L23/L24). Deliberate v1
  boundaries, all probe-observed: full-long stores (L12), 16-bit fold sides
  (L19/L21: Integer calls and IOResult fold before the late cwd), computed
  limits, cross-unit callees. PRZEDM/SWIAT/MONSTRA/BOMBKI-main lifts
  byte-identical to the monolith build; TPC 7.01 rebuild still 0 code diffs,
  SMIERC 50/50 relocs. tests/test_longexpr.py banks 26 vectors.
- Param pin updated to documented behavior 2026-11-07:
  test_param_recovery_matches_declared_signatures pinned is_link=True for
  nested Inner's [bp+4], but link marking was never implemented (no commit ever
  sets is_link) and f74b121 explicitly reversed the design: the slot recovers
  as a plain Word, which keeps pushes and `ret N` byte-exact. Pin now expects
  the Word; focused test green.
- Linker drops unreferenced var sections 2026-11-07 (probe D4 in
  probes/py/linkalloc_probe.py, exits 0 under 7.01 and 7.0): unit data
  allocates in declaration order - main-only blocks sit at cum (Integer and
  256-byte array cases, $A- identical), main's data first - and an
  entirely-unreferenced middle section shifts the stack by 0 bytes: dropped,
  not moved. D2/D3 retention is intra-section only (their unused vars share a
  section with used ones). plik's section (PRZEDM block 13) is referenced by no
  linked code (zero rblock-104 fixups in all 34 TPU blocks; main's ds:007Eh
  touches are main's own Text by D4-elimination, since a main-touched PRZEDM
  section would sit at cum), so it links zero bytes - the dead-data twin of
  dead-proc SMIERC (D1). The bundle emits dropped sections source-only
  (tpunames _plan_dropped_sections: cumulative slot inside a fitted span proves
  the drop; synthetic ds comment; regroup breaks the follower tie by name):
  PRZEDM carries 15 sections with `plik: Text`, the EXE relink stays
  byte-perfect (the rebuild drops it again), and the rebuilt TPU matches
  var_size 1510 with code identical past the SMIERC slot
  (test_link_drops_unreferenced_var_section pins the line; kept-but-clusterless
  sections parked with zero BOMBKI cases). The _ref unit sources reproduce all
  three TPUs shape-identical under both toolchains (build/tmp/ref_compile.py),
  so they are consistent originals and postdate is unnecessary - though image
  bytes alone cannot exclude an older revision either (dropped is identical to
  absent). No verdict beyond BOMBKI.
- TPU line-info table format 2026-11-07 (probes LINEINFO/LINEINFO2 in
  probes/py/lineinfo_probe.py and probes/py/lineinfo2_probe.py, exits 0 under
  7.01; decoded against the _ref originals): the section opens with [00 00 00
  00][total_lines:u16], then one record per procedure in implementation order:
  [A:u16][00 00][C:u16][entry_off:u16][begin:u16]
  [nlines:u16][pro:u8][sizes...][02]. A is the proc's symbol-table entry offset
  (name position minus 3 in all 47 game records), entry_off the block-relative
  code offset, C the implementation procedure line, begin/nlines the body span,
  pro the prologue code size in bytes (10 for every game proc - push bp, mov
  bp,sp, xor ax,ax, stack-check call; 3 under $S-, 14 with a local var). sizes
  holds one varint per line in [begin+1..end;-1] (nlines-2 lines): values below
  128 take one byte, larger ones two (0x80|(v>>8), v&0xFF); each value counts
  the code bytes of statements starting on that line, multiline statements
  attribute their full size to the first line with 00 on continuations,
  codeless lines are 00, and the end; line is uncovered. All 34 PRZEDM, 1
  MONSTRA and 12 SWIAT records parse exactly (the apparent +2/-1 count deltas
  were 2-byte sizes, never span changes), the three totals equal the _ref file
  line counts, and a fresh 7.01 compile of the _ref PRZEDM source reproduces
  the corpus TPU modulo the 4-byte build timestamp (build/tmp/ref_compile.py).
  No game proc in any of the four originals declares locals, so framed records
  (which carry an undecoded locals-debug tail after the sizes) never occur here
  and stay parked; unit-init records (C=1) appear only when the init body has
  code, which no game unit does. Reproduction needs only the same
  statement-start lines, begin/end/total lines and identical code - TPC then
  regenerates A, entry_off, pro and the table by itself; blank-vs- continuation
  zeros, comment placement and the whole interface layout are free because no
  record covers them. One micro-attribution nit stays open (POROWNANIE's
  line-468 WriteLn reads 28 against 24 disassembled bytes); it cannot affect
  regeneration. No verdict beyond the three decoded units.
- DIGIWARR main splices 9/10 2026-11-07 (counts via build/tmp/gap_measure.py;
  ratchet green, 569 fast + 116 slow): the fused enter-head ret-N chain (group
  2: 0x1a9/0x285/0x2f2/0x601/0x8a3) never took a main-layer cut
  (_param_cut_ends rejects enter heads by design: no header alone regenerates
  the fused allocation), so the shell splice cuts them itself (split at the
  candidate end with entries, starts, bases and backup shifted; revert on
  decline; 1:1 pieces never split). Span-behind-run members (0xd/0xf18/0x1128)
  join through a containment fallback while the shell boundary vets run plus
  span, and _run_records_tile requires the claimed run to tile into
  length-prefixed records (all 68 corpus runs tile, so the gate is neutral).
  0x160b stays fused behind the uncandidated 0x128c (scan rejects 0x133 as
  literal-run-owned-elsewhere and 0x128c as not-plain-near-frame).
  File-intrinsic conversions originally targeting 1A34 re-lower against the
  newly linked implicit System
  (Assign/Reset/ Rewrite/Close: 04ED becomes 0291+028A and friends, +96 bytes),
  so the verify loop now demotes the main program under pseudo-para -1 like any
  unit, size deltas included (lowering-driven growth is demotion fixable;
  still-diffing while demoted escalates as before). Demoted file rows render
  BASM while dead pools grow to cover (20 dead Writes); the shells still apply
  9/10 with identical headers. BOMBKI/OTCHLAN verify in round 1 with no
  demotion. Fast pins see the undemoted text, slow the verified bytes (the
  units' established split).
- DIGIWARR main splices 12/12 2026-11-07 (counts via build/tmp/gap_measure.py;
  ratchet green, 571 fast + 116 slow): the last two scan rejects cleared.
  0x128c (not-plain-near-frame) was never param-recovered: 13 caller sites push
  8 bytes for its ret 8, but the first, straight after 0x160b's frame head,
  walked back into the caller's own `push bp` and counted 10, and the unanimous
  caller-push rule vetoed the recovery. _call_push_total now stops at `mov bp,
  sp` (pushes at or below the frame head are frame setup, never arguments);
  0x128c recovers as (A0: Byte; A1: string; A2: Word) - the +6 far slot reads
  through the length-driven string idiom - and splices, freeing 0x160b behind
  it. 0x133 (literal-run-owned-elsewhere) built a shelled body whose two banner
  records pooled only through dead statements; the worker reported live order
  as the owned set, so the run looked uncovered. The dead pool is
  all-or-nothing over the run (see _run_pool_lines), so the worker now credits
  it and 0x133 splices. BOMBKI/OTCHLAN counts and the 0176 census are unchanged
  (unit-side recovery uses call shapes, not the shared counter). One slow run
  flaked the ratchet on a subprocess error under parallel load; the solo rerun
  is green.
- Main-only plain rows retired 2026-11-07 (0 diffs on 26 baseline bundle files,
  571 fast + 116 slow green): `_plain_spans`, `_mark_plain`, the read/lsubrand
  site tables, `_plain_cond_stop` and the eleven `_pre_entry_items` plain arms
  are deleted with the `_Line.plain` flag, the splice's plain-ends branch, and
  the emitter's plain-frame drops; the chunk families and the unit splice cover
  every corpus span, so the deletion is output-neutral. The `whole`/`tail`
  splice guards kept a use of the loop's `plain` variable past the flag's
  deletion and needed their own cut. 2026-11-08
- OTCHLAN float consumers done (raw census 64 -> 38; OTCHLAN
  10A3/10A7/108F/1095 at 0, TPD0D57/TPD13ED float at 0, the TPD17C6 `cmp ax,
  1/2/3` dispatch parked on missing `case` support): the call-fed conversion
  leaf (probe T465), `attempt_real_trunc_pushop` (T1..T8: stack/register stash,
  post-Trunc `+ N`, frame/global/far stores), `attempt_real_trunc_pushleaf`
  (T12..T14: TPC evaluates the right operand first, so the leaf stashes and the
  source reads `Trunc + L`; shares `_trunccall_at` with callarg),
  `attempt_real_trunc_selfop` (T15: indexed `T[i] := T[i] + Trunc` with
  verbatim index recompute), the `realtruncx` write group (probe RW5:
  scan-delimited, `_real_parses` names it), the `real_random` inner shape
  (10E6h core identical in the game, 7.0 and 7.01 links), plus three
  `_real_parses` fixes the complex sites exposed (int-leaf precedence via
  `_leaf_prec`, twins after the true-order fixpoint, `>= prec` right-side
  parens). 572 fast green (P66A7 pins 10 -> 11 in test_otchlan.py and
  test_dosbox_otchlan.py, bare gotos 97 -> 98 via the fused L7884 loop entry),
  5 OTCHLAN link/ledger/ratchet and 4 BOMBKI gates green.
- Nop-site Random calls parked as asm (raw 10C9 x4 stay): TPD0D57 3432/3445
  carry `Random(15)`, a stash, a load, two nops, and a store of the unchanged
  value; 3506/ 3521 the same with four nops and a word store. Each hole fits
  one combine with live operands (`add/sub ax,dx` in 2 bytes, `add/sub ax,cx ;
  adc/sbb dx,bx` in 4), consistent with a patched-out `L := L +/- Random(15)`
  combine (the operator is unknowable from the holes). Nops appear nowhere else
  in the OTCHLAN bundle (12 total, all here) and in no probe's TPC output in
  the corpus, and TPC rejects bare `Random(15);` with Error 122 (probe RNDB in
  probes/py/random_probe.py), so the planned bare-call split is dropped and the
  sites stay byte-perfect BASM.
- Main-body `Halt;` converted (raw 0116 x1 gone): the pre-entry twin already
  spliced, but the main-body chunk path had no halt row; `attempt_halt` in
  reconstruct.py mirrors the unit row (probe H1..H4). The halt pin now expects
  2+2 Pascal halts and zero raw sites.
- Variable-index UpCase converted, 12CA family retired (census 33 -> 31): `S[I]
  := UpCase(S[I])` evaluates the index twice and stashes the call result in dl
  (probes UC6/UC7 in probes/py/upcase_probe.py, global and frame byte index);
  new disasm.upcase_indexed_assign plus a unit-row arm and a main-block row
  (string chars resolve through string_names/string_caps since main var_names
  holds no per-char entries). The race-answer site fuses into `for L3 := 1 to
  Length(G0C2A) do G0C2A[L3] := UpCase(G0C2A[L3]);` only after the convert_span
  frame check accepts sub_sp == deepest - 1: a single-byte limit temp at the
  frame bottom with no pad (game code: sub sp,4 with the limit at [bp-4]; same
  at sub sp,258h). The name-answer site converts through the main row to
  `G0C38[1] := UpCase(G0C38[1]);`. Pins in test_upcase_helper_and_sites; fast
  572 green.
- Read(file, char) fingerprinted, OTCHLAN 0898/0800/04F4 parked on Char kind
  (census 31): probes/py/readchar_probe.py (RC1..RC4) pins `ReadLn(F, C)` as
  push-file + read-char core + store-al + text_readln + io_check, the exact
  game shape at OTCHLAN 1506; the core is now `text_read_char` (masked InOutRes
  word, pops 0, file rides on). The dest [bp-1] is carved Byte but the char
  core proves Char, and no Char frame kind, decl, or char-compare rendering
  exists yet; `until (L1 = 't') or (L1 = 'n')` also wants an or-until fusion.
  Parked as the Char-kind project.
- Unit 04F4 sites parked on their item gaps: TPD13ED 1600 (`WriteLn(L514,
  long:0)`) and 1637 (`ReadLn(L514, int)`) both name the parked 3732 word
  array; TPD17C6 1432 (`WriteLn(F, frame-str:0)`) names the parked [bp-666h]
  frame string (P-headers map mismatch). The io_check tails themselves already
  parse.
- 0B5B x3 confirmed parked: OTCHLAN 704/721 are the PREFIX_07 main-const-layout
  pair from TODO, TPD0D57 1592 sits in the parked G3048 les-read block.
- Signed-byte Str converts (census 31 -> 30): str124e_probe.py S3/S4/S5 pin
  Byte as xor/xor and ShortInt as cbw/cwd, with `Str(ShortInt(B), S)` over a
  Byte cell emitting the game bytes exactly; new ("mem", True, ..., 1) arm
  renders ShortInt() over Byte cells (bare over ShortInt), the
  Integer()-over-Word twin's sibling. OTCHLAN 4026 becomes `Str(ShortInt(L2),
  L22);`. TPD17C6 1116 stays raw: `Str(Word(G586E), ...)` needs a 586E carve
  and the cell has no anchor (RMW + xor-dx + address-taken only); parked.
- Str S3 also pins the global-byte xor/xor value form (`mov al, [imm]`), which
  no arm parses yet; no game site needs it.
- 0C12 family retired (census 30 -> 28): insertdelete_probe.py IN2 pins
  value-param Delete through frame-temp lea (P), the computed index `I -
  Length(T) + 1` as sub-then-inc (Q), and var-param Delete sharing one les with
  a preceding test (R: les/cmp/jne/push/push). New word_push_arg "sub2a" kind
  plus _index_text render, and delete_call far-ptr dest arms (consecutive
  "ptr", split "split" with a row backscan for the feeding les, both resolved
  var-only). TPD0D57 459 becomes `Delete(A1, L532 - Length(L524) + 1,
  Length(L524));` (A1 via param_temps), OTCHLAN 4392 `Delete(A1, 1, 1);`
  ([bp+4] is the second param: TPC pushes left-to-right). Pins in
  test_delete_statement_rows; fast 573 green.
- 0B86 x2 parked on the far-call-args TODO item (census 28): str0b86_probe.py
  (OFC1/OFC2) pins Char-to-string coercion at a value-string parameter as
  lea-temp + char + str_of_char core, the exact game shape feeding `P55CA(temp,
  G0C08, G0C12)`; the core bytes match the game blob. But the far-with-args
  call row does not exist (TODO's 62 bare far main-to-unit calls), so no row
  can own the shape.
- 0549 x1 parked on call-filled-string carve: `Assign(G2D3A, T512)` with a
  frame-name arm (no probe yet) over temp 512, which P52A4(var, var) may fill
  and P1A17(value) reads; the slot sits in Pad1 with no length-store evidence,
  so no carve rule names it.
- 0AA8 x1 parked on function-form Copy: `Copy(A0,1,L257)` through the 0AA8 core
  with on-stack result pointer (pop di/es), feeding `L770[Length(result)] =
  ';'`; no expression-Copy row exists anywhere in the bundle.
- 1095/10A7/10A3 parked as one case-dispatch site (the known TPD17C6
  `Trunc(real_div)` cmp-1/2/3 chain): case support missing.
- Census end state 28, every family parked on a named blocker: 04F4 x4 (Char 1,
  3732 2, frame-str 1), 10C9 x4 (nop asm), 0B5B x3 (PREFIX_07 2, G3048 1), 0800
  x2 (Char 1, 3732 1), 0B86 x2 (far-call-args), 0840 x2 (3732 1, frame-str 1),
  10A3 x2 (case), 0898 (Char), 0549 (call-filled carve), 09EC/0990 (3732), 0AA8
  (function Copy), 124E (586E anchor), 0964 (frame-str), 1095/10A7 (case). The
  nop-asm parks keep text demand nonzero, so _demote_unreferenced_system cannot
  fire as coded.
- 2026-11-08 $I purity scan restores the pure-unit header: a pre-conversion
  scan of each unit's raw instructions for an io_check lcall decides purity
  (TPC emits one after every I/O statement under $I+ and none under $I-), so
  unchecked open/seek/blockrw/close rows render bare under a restored header
  `{$I-}` in pure units and keep their row-level `{$I-}`/`{$I+}` wraps in mixed
  ones (OTCHLAN TPD0D57.P48F0 mixes both mid-procedure). PRINTER goes back to
  `{$D-}` < `{$I-}` < `unit` with 36 padded lines; DIGIWARR TPD0176 flips pure
  (header, bare rows) while TPD0BB0/TPD174C stay mixed (wraps). Fast 574 green,
  OTCHLAN link/ledger/ratchet 5 green, BOMBKI slow 4 green.
- 2026-11-08 computed-store evidence retires 124E (census 27):
  unit_var_evidence now notes dst/src (plus a variable addend) on
  word_arith_assign hits (probe ARTOP/ARTOP2), so OTCHLAN 586Eh - read only
  through `G := G -/+ 1` and a Str zero-extension - carves out of its filler
  gap as `G586E: Word` (the Str site's `xor dx,dx` is the airtight unsigned
  marker). All three sites convert (`G586E := G586E -/+ 1`, `Str(G586E,
  L1024)`). Side effect: 5870h flips Word to Integer (generic shape evidence
  outranks the absolute-counter Word default per the documented precedence; all
  its uses are kind-free, and the per-owner link stays byte-perfect). Fast 574
  green, OTCHLAN link/ledger/ratchet 5 green, BOMBKI slow 4 green. Pins:
  test_word_refinement_declares_index covers the 586E note/scrub/carve; the
  13ED link test pins both declarations.
- 2026-11-08 cross-unit callarg evidence retires 0549 (census 26):
  sweep_callarg_strings now parses cross-paragraph calls through cross_bytes
  (key seg << 16 | off, the row's own cross arm), threaded from
  _scan_span_job's crossed_bytes through a new convert_span parameter, so a
  main proc passing a frame temp to a unit var-string callee evidences it.
  OTCHLAN PREFIX_23's temp 512 (fed to TPD0D57.P52A4(var string; var string),
  read by P1A17, naming an Assign) declares `L512: string` (exactly its Pad1
  bytes) and the site renders `Assign(G2D3A, L512)`. The unit loop's identical
  threading is parked: it renames DIGIWARR TPD0C6B.P044B to the segment symbol
  TPDR0C6B (same span 044B..04CB per @L0464, same (A0: Pointer) signature,
  callers follow through cross_names) via an unmapped entries interaction -
  both cross_names builders read unit_entries (image-fixed P-names), yet the
  emitted name flips, so the rewrite path stays unknown. No census site needs
  the unit side yet. Fast 574 green, OTCHLAN link/ledger/ratchet 5 green,
  BOMBKI slow 4 green. Pin: test_file_call_rows.
- 2026-11-08 di-indexed char-compare row retires 0AA8 (census 25):
  probes/py/copyexpr_probe.py pins C1 (`X := Length(Copy(A, 1, N))`: copyfn
  definer, `pop di ; pop es` retrieving the hidden result pointer the core's
  `retf 8` leaves, length through es:[di]), C2 (`if S[I] = ';' then Break`:
  zero-extended index load, `mov di, ax` 8b f8, `cmp [di+ABS], imm8`, jne/jmp),
  and C3 (the full combo, byte-identical to game TPD17C6.P0004 modulo src arm
  and base). New parser str_idx_char_cmp takes both index producers (byte
  var-load, Copy length) over both bases (frame [bp+di-N], global [di+ABS])
  with jne/je spelling =/<> (the str_pair reading); the row renders `if S[idx]
  = 'c' then goto L` (a Break-out reads as its goto - same bytes), reports one
  chain workspace level for the Copy temp, and requires A at the jmp's
  fallthrough. Game site renders `if L770[Length(Copy(A0, 1, L257))] = ';' then
  goto L00BB;` with the consumed jne's L00B1 label dropped dead. The var-index
  arm fires nowhere yet (corpus twins differ in branch layout); the
  [di+ABS]-vs-0 length checks (e.g. `cmp [di+457Bh], 0`) stay parked
  (non-fallthrough A). Fast 576 green (parser shapes + bundle pins new),
  OTCHLAN link/ledger/ratchet 5 green, BOMBKI slow 4 green.
- 2026-11-08 var/slot kind votes retire 0B86 (census 25 -> 23):
  probes/py/varsign_probe.py (S1..S4) pins TPC exact type identity at `var`
  slots - a ShortInt actual to `var Byte` and an Integer actual to `var Word`
  (and both crossings) fail to compile while matching kinds pass, so a
  direct-call site proves one side's kind. Direct rows (attempt_param_call,
  attempt_char_arg_call) collect votes provisionally and commit only when every
  unrenderable arg voted: `("var", off, kind)` flips a default-only actual,
  `("slot", seg, tgt, slot_off, "Integer", var_off)` flips a default-Word slot
  against a measured-Integer actual. _select_kind_votes keeps the directions
  exclusive through the actual's positive evidence (byte weights, signed /
  unsigned word refs, merged Integer notes); conflicts, width crossings,
  structural cells and main pseudo-paragraph slots stay out. Slot adoption in
  reconstruct_linked_unit is gated by _var_word_slot_unsigned (probe
  slotread_probe.py W1/W2/I1/I2: a Word read is les+mov+xor dx,dx with the les
  adjacent to its access; a xor-fed load taints its nearest same-register les).
  OTCHLAN's two sites render `TPD0D57.P55CA(G00DC[1], B0C08, G0C12);` with
  B0C08 flipped ShortInt->Byte and P55CA's A2 flipped Word->Integer (G0C12
  keeps its two measured cwd hints). The var direction also lands the P3466
  family (030C/030D/ 0C1A/0C1B/14D4 -> Byte). Pins:
  test_char_arg_call_with_kind_votes, test_var_word_slot_unsigned_taint,
  test_select_kind_votes_split_var_and_slot. Fast 579 green, OTCHLAN
  link/ledger/ratchet 5 green, BOMBKI slow 4 green.
- 2026-11-08 Char frame kind retires 0898+0800+04F4 in OTCHLAN (census 23 ->
  20): probes RC5/RC6/RC7 in probes/py/readchar_probe.py pin the local-Char
  shapes (the text_read_char core serves Char destinations only; a Byte
  destination reads a number through the wider 83 EC 20 core, RC3/RC4).
  disasm.read_char_call parses frame/global stores; sweep_frame_chars evidences
  the depth and _partition_frame_locals carves kind "char" (width code 4, a
  width-2 access at the depth keeps the wider cell; string placement vetoes
  overlap it like any non-byte scalar). The row renders `ReadLn(L1);` with `L1:
  Char;` declared, and if_cond_text gains a Char arm (unsigned/equality rows,
  character-literal constants), so the exit spells the or-chain
  (attempt_local_repeat_or, probes L1/L2/L3 in probes/py/localor_probe.py for
  the numeric twins) `until (L1 = 't') or (L1 = 'n')`. RC7 also refutes an
  if-then after the loop: TPC compares memory there, while the game loads al -
  a single-arm case, whose cmp pair stays BASM for now. Pins:
  test_read_char_call_shapes, test_readln_char_local. Fast 581 green, OTCHLAN
  link/ledger/ratchet 5 green, BOMBKI slow 4 green.
- 2026-11-08 case dispatches retire 10A3/1095/10A7 (census 20 -> 16): probes
  C1..C5 in probes/py/case_probe.py pin the TPC case lowering (selector once
  into ax/al, a cmp chain with per-arm exit jmps, no jump table; C5 shows a
  user goto still gets the compiler's own exit jmp behind it, so the shape
  absorbs exits and never re-spells them). disasm.case_chain parses
  arms/else/end; attempt_case spells load selectors (global/frame
  Word/Integer/Char) and `Trunc(...)` evaluations (the blade excludes its trunc
  call, like write_stmt's realtruncx group); arm bodies convert through the
  regular rows and _emit_span renders `case ... of` with the tests as the arm
  labels' byte spans. The brace depth scans in the and-fusions learned case
  openers (_CASE_OPENER) after one ate a case `end;` nested in ifs (link Error
  85), and reindent treats `case` as a block opener. Sites: the 17C6 health
  ladder `case Trunc(10 * G46D0[L513].F0000 / (20 * G46D0[L513].F0002)) of`,
  the G0302 quest dispatch with else, the Char key loop's trailing `'t'` arm,
  and three more dispatches across OTCHLAN/TPD0D57. Pins:
  test_case_chain_shapes, test_case_dispatches_render. Fast 581 green (pre-pin
  tree), OTCHLAN link/ledger/ratchet 5 green, BOMBKI slow 4 green.
- 2026-11-09 OTCHLAN decompile time restored after a case-row quadratic: `de.py
  corpus/OTCHLAN.EXE --only-main` had regressed to 81.8s (the committed tree
  ran one pass in 8.9s). A serial profile (TPDECOMP_JOBS=1, cProfile) put 111s
  of 200s in disasm.case_chain: it built the by-address map over the whole span
  before testing whether the position even opened a rung, and attempt_case
  probed it at up to 64 following positions per scan position (1.83M calls).
  case_chain now gates on _case_test first, and the Trunc-selector probe checks
  the preceding real_trunc call before parsing a chain. The render is
  byte-identical to the pre-fix one (cmp clean); --only-main measures
  18.5-19.5s and the full bundle links with 0 diffs in 26.2s. The remaining
  factor over the committed tree on this binary is the kind-vote re-carve (two
  passes near 9.5s where it ran one) plus diffuse new-row cost; the post-fix
  serial profile shows no dominant hotspot.
  test_no_bare_gotos_in_reconstruction re-pins 98 -> 88: the case row dissolves
  the arm-exit gotos to L5AA6 (x4), L6262 (x4) and LAE37 (x2). Fast 585 green,
  OTCHLAN link/ledger/ratchet 5 green, BOMBKI slow 4 green; BOMBKI --only-main
  smoke 5.2s.
- 2026-11-09 kind-vote retry goes incremental (OTCHLAN --only-main 81.8s ->
  14.4s): the case-gate fix left a 2x from the bundle retry recursing the whole
  front (segments, var-model sweeps, layouts) plus full unit/main re-renders.
  reconstruct_bundle now retries in a loop over the kind-dependent back half
  only: the evidence front runs once, 14 back-mutated front names restore from
  snapshots (AST audit in build/tmp/perf/front_audit.py, every site read by
  hand), and the second attempt re-renders over a warm span cache. convert_span
  results rent across attempts through a fingerprint (bytes/slots/frame) plus a
  snapshot of every ctx entry a conversion can observe (operand-token refs with
  +2 halves, call targets, string entries); the hit check sits above the frame
  sweeps and copies are structural, not deepcopy. Attempt-2 harvest is skipped
  outright: recover_params reads variable kinds only through a =="longint" test
  (see _classify_long_pair; the far and real classifiers ignore the map) while
  flips stay within byte/shortint/word/integer and names are width-based, so
  harvest is retry-invariant. Also: reconstruct() skips its pure _var_items
  derivation when the bundle passes refined items (it was overwritten
  unconditionally), and _span_shapes shares _real_parses results across rows
  per scan (pure, read-only use). A paragraph-wide span bag (harvest/decode
  sharing) was tried and reverted: modes build different namespaces, so nothing
  hit and only pickle overhead remained. Every step verified byte-identical on
  all four corpus mains and bundles (OTCHLAN/BOMBKI/MONSTRAM/DIGIWARR). OTCHLAN
  --only-main 14.4s parallel / 16.3s serial, full bundle links byte-perfect (0
  diffs) in 20.3s; fast suite 585 green in 183s, OTCHLAN slow
  link/ledger/ratchet 5 green, BOMBKI slow 4 green, BOMBKI smoke 4.9s. Side
  finding: _split_statements pass/line counts vary run to run (hash-order
  nondeterminism, pre-existing); final bytes are stable across PYTHONHASHSEED
  0/1/2.
- 2026-11-09 exigent ledger/db fixes. The table lists rows in linked-paragraph
  order (actual layout); unlinked rows trail alphabetically. TPDLOW pairs its
  MAP entry: TPC lists a data-only unit as a zero-length CODE segment at the
  next unit's address (here 1CDD, shared with System), which parse_map kept
  dropping on the paragraph collision; LinkMap.empty records such names apart
  (segments stays one owner per paragraph) and the row reports linked size 0
  with no comparison. The unit renderer's out-of-range branch arm emitted bare
  db before db_note ran; it now trails db_note's reason (undecodable bytes stay
  silent per contract). That arm predates the plain-path retirement - the
  retirement only made it the sole route, surfacing 145 bare db lines in
  OTCHLAN (now 0 of 335). Pins: test_parse_map_keeps_zero_length_code_segments,
  test_ledger_gives_data_only_unit_zero_size_row,
  test_ledger_emits_shared_paragraph_once,
  test_bundle_table_orders_rows_by_linked_paragraph,
  test_asm_block_trails_db_note_on_out_of_range_branch,
  test_asm_block_leaves_undecodable_bytes_silent.
- 2026-11-09 13ED indexed file I/O parks on aliased bytes. The P3082
  WriteLn/ReadLn loops move integers between L514 and [L257*2+3732h]:
  text_write_long/text_writeln and text_read_int/text_readln, io_check-closed
  (helpers fingerprinted). Probe T4 in probes/py/tablewrite_probe.py pins the
  write lowering exactly (Integer array: shl index, folded word load, cwd,
  dx:ax, width 0; T1/T2/T3 pin the Word/width twins), and readcell T2 the
  dx-park shl store twin - but 3732h aliases live scalars (13ED's own code
  moves and compares B373A/B373B/G3740/B3742 directly), so no flat table can
  carve there: a folded-base extension carves it in isolation and the overlap
  veto correctly refuses it against the 34-stride cell. Data addressing is flat
  across units (cross-unit globals link to identical near-access bytes), so the
  overlap is physical, not a modeling artifact: the game overlays bulk text
  save/load on scalar bytes, which needs an absolute/overlay mechanism to
  express. The six calls stay raw, pinned. Pin:
  test_13ed_indexed_file_io_parks_on_aliased_bytes.
- 2026-11-09 demotion remainder re-verified: nothing convertible left. 10C9x4
  re-confirmed as injected asm (mid-statement nop runs plus wrong-direction
  parks; the section goal sanctions the park). P22FD still needs while-and
  machinery (its far-else E9 strands a bare goto without it, against the pin)
  and PREFIX_07 still needs main-const layout (TABLE base computes to ds:2,
  below user data at ds:0050h). With those three features the demotion
  end-state keeps a minimal shim for the four proven-asm Random calls instead
  of the full 4848-byte extraction. The finished plain_spans retirement item
  leaves TODO.
- 2026-11-10 corpus provenance: HEAD's OTCHLAN.EXE was a crack (12 bytes NOPped
  over real opcodes); the original is committed (40b2bba) with the cracked copy
  kept as OTCHLAN.CRACKED.EXE. The crack froze the accumulators of four ACC
  +=/-= Random(15) sites in 0D57:P47F5/P48F0 (add/sub cores NOPped, calls left
  running), layout-identical, so no gate ever noticed: byte-perfection is
  relative to the input, and the ledger proves reconstruction==input only. All
  OTCHLAN pins re-verified against the original; the gift moves no pin outcome
  (main goto count 88/88 on HEAD code either way).
- 2026-11-10 P22FD demoted: the C1 pair is a plain if-goto (probe E5 pins the
  lcall+jne+jmp pair as TPC's default threading; E3 proves while-and lowers
  both tests to single exit jumps, which can never pair), so no while-and
  machinery was needed. The pre-existing str-pair row already committed the `if
  ... then goto L2393`; it died in the forward-goto fixup until the new unit
  param-goto row (probe PARGOTO pins je-over plus EB-near/E9-far) converted the
  A0 dispatch exit (arms 1-4; arm 5's 0x31CE join is a loop head and stays
  asm). The row also fires twice in main PREFIX_24 (Boolean heads), so the bare
  goto count goes 88 to 90; no raw 0B5B remains unit-wide. Pins:
  test_0d57_p22fd_streq_demotes_via_ param_goto,
  test_prefix_24_boolean_param_gotos.
- 2026-11-10 NOPs render with a `no known lifting exists` note: TPC is not
  known to emit NOP (hand patches only), so `basm` comments every `nop` line
  and no row will ever claim one (pin: test_nop_carries_no_known_lifting_note).
  The 2026-11-09 10C9 park cited mid-statement nop runs that were crack
  artifacts; the park's other half (wrong-direction parks) stands unreviewed,
  so the family re-enters TODO for re-examination against the original bytes.
- 2026-11-10 10C9 demoted: P47F5's `L258 := L258 +/- Random(15)` (Byte, dx
  park, truncated store) and P48F0's `L1284 := L1284 +/- Random(15)` (Integer,
  long stash, truncated store) convert through two new rows. Probes N1-N4/F1-F4
  in probes/py/rndnop_probe.py pin both lowerings over globals and frame locals
  under 7.01 and 7.0 (no version skew); F5/F6 pin Word staying word-form, so
  the Integer row declines Word. The parks and combines keep TPC's
  non-canonical direction, which is why the cracked NOP gaps parked them and
  why only Pascal regeneration reproduces them. No raw 10C9 remains unit-wide;
  OTCHLAN keeps 8 raw sites (PREFIX_07 0B5B x2, 13ED file I/O x6). Pins:
  test_random_self_op_shapes, test_0d57_random_self_ops_convert.
- 2026-11-10 PREFIX_07 demoted: the base-0 str_eq TABLE carves through a
  str_eq-consumer element rule (a str_eq call past push ds / push di reads the
  pushed element as a string) and the DI-shift arm shape (`mov al,I ; xor ah,ah
  ; mov di,ax`, shl chain, `81 C7 base`; probe T2 pins `array[1..23]` of string
  over ds:2 under 7.01 and 7.0, T3 pins the const pool ahead of the string
  literals). The carved base keeps TPDLOW's K0000 view everywhere: only layouts
  at or above the var floor suppress a low view (project.py known_low,
  reconstruct_linked_unit's absolute sweep), and the pre-entry bridge plus the
  unit path drop carved entries below the floor so the K name installs instead
  of an undeclared G0000. Both sites read `TPDLOW.Low.K0000[L769]`; no raw 0B5B
  remains anywhere and the str_eq family is finished. The demoted repeat keeps
  its entry jump bare (L135A, goto count 90 to 91). Residual asm in the proc
  (byte inc, two widened les var-param stores) is separate row families, not
  this item. OTCHLAN keeps 6 raw sites (13ED file I/O). Pins:
  test_main_prefix07_streq_demotes_via_kview, strdstable T2/T3.
- 2026-11-10 13ED indexed file I/O demoted: P3082's bulk save/load loops
  convert through a file-IO overlay table. The [L257*2+3732h] span aliases
  G31EA's record tail and live scalars, so no flat table can carve there; the
  overlay pass (sweep_overlay_tables) carves a (31, 2, integer) layout at
  0x3732 from the write-side evidence (shl index, folded load, cwd, dx:ax,
  width 0, text_write_long), truncates the host to [1..39], and splits the tail
  into F3718/F3732 fillers, with `G3732: array[0..30] of Integer absolute
  F3732` declaring over the anchor. Probe R1 pins the dx-park ($8B $D0) read
  twin, A4 the flat sequential-anchor access, A2 the control, H1 the cross-unit
  link; N1/A3 pin the absolute-address forms out (both resolve through ES, so
  only a sequential anchor spells the game's flat bytes), and A1a/A1b pin the
  alias basics (offset-0 alias shares the target, indexed anchors are Error
  85). New standalone rows render both loops (`WriteLn(L514, G3732[L257])`,
  `ReadLn(L514, G3732[L257])`); the G31EA loops resolve unchanged through the
  truncated layout. No raw helper call remains bundle-wide and TPC elides the
  unreferenced TPD1BAE extraction from the link (its stock System takes the
  slot; main and data segments still byte-identical), which verifies the
  demotion end-state: stopping the PAS/OBJ emission itself rides the General
  link-membership item. Residual same-span asm (a 1..30 zero-fill loop, a
  word-indexed store, an arith read-modify-write) needs its own rows, none with
  helper calls. Pins: test_13ed_indexed_file_io_demotes_via_overlay,
  test_plaintable_io_shapes, absoverlay R1/A4/A2/ H1/N1/A3/A1a/A1b.
- 2026-11-10 OTCHLAN System demotes: with no raw call site left, the text
  demand for TPD1BAE is zero but Crt's original OBJ relocs pinned it (three
  TPDR1BAE externals). Crt links from its provided TPU (spliced into the
  library), never its OBJ, so provided units join demoted and decoded ones
  outside the pin scan and the shim drops to the doc-only `_TPD1BAE` stub: its
  name leaves every uses clause, the pair ships for audit but never links, and
  TPC's stock System takes the slot (link order and main/data bytes unchanged
  from the elided shape). Other games keep their shims (raw demand remains);
  their bundle keys are byte-identical to baseline. The ratchet loses the
  TPD1BAE.PAS key (a doc-only stub has no linked segment to ratchet). Pins:
  test_otchlan_system_demotes_without_demand.
- 2026-11-10 0D57 call-conditions break past the join: the 0C13/0FC7
  `TPD13ED.P3645` sites fold through a past_ok arm on check_then_body (an
  unconditional forward jump past the join stays data in the opaque body),
  enabled only in the unit boolcall-if row; conditional jumps past the join and
  backward escapes still decline. Probe BCT3 pins the Break tail (`cmp B, 0 ;
  jbe JOIN ; jmp PAST-JOIN` from `if B > 0 then Break`, 0C13; 0FC7 breaks bare)
  and BCT4 the `<> 0` polarity (`je`, not `jbe`), identical under 7.01 and 7.0.
  Flip census over --no-ledger bundles: exactly the two TPD0D57 sites move;
  BOMBKI, MONSTRAM, and DIGIWARR bundles are byte-identical before/after (a
  clean-worktree census is invalid - ignored tools/build locals carry the stock
  patches, so the census runs in-tree via stash). No `or al, al` remains in
  TPD0D57.PAS; the main-program site stays a separate item. Gates: fast 604
  passed (1141s under parallel contention), slow OTCHLAN link/ledger/ratchet
  plus common 86 passed, de.sh byte-perfect 0 diffs in 45.3s, BOMBKI smoke
  5.1s, `git diff --check` clean, emulator clean. Pins:
  test_then_body_admits_break_past_join, test_0d57_breakout_callconds_convert,
  vision_breakout.md.
- 2026-11-10 Cracked OTCHLAN byte-perfect via a symbol-only System alias: its
  shim keeps four raw `call TPDR1BAE + 10C9h` sites (the crack NOPped their
  Random combine cores, so no row converts them and demand never clears). No
  source spelling repoints such calls: sysname SN7/SN8/SN10 twins fail Error
  160 like the bare forms under both versions (arg setup was not the confound),
  SN11 `far ptr` fails 160, INL1-4 inline-symbolic guesses fail 133 against
  compiling controls, and RNDB's bare `Random(15);` fails 122. Instead the shim
  links WITH its symbol but WITHOUT its code (an OMF object holding just the
  PUBDEF, no LEDATA): TPC places the zero-width CODE segment at the next unit's
  address, which is the implicitly linked stock System sitting exactly where
  the extraction was, so every raw offset reads identical bytes and every
  relocation keeps its value. The attempt is tried, never assumed:
  build_verified_bundle keeps it only when its ledger row stays green with
  matching sizes, else reverts to the full object and re-links (DIGIWARR's
  TPD1A34 reverts after a different stock block selection; BOMBKI/OTCHLAN
  Systems stay demoted). Marker
  `[PAS+OBJ == System alias]`. Gates: de.sh cracked byte-perfect (matching
  SHA256, 24.5s), fast 605 passed, slow cracked proof + BOMBKI contract +
  ratchet 5 passed, BOMBKI smoke 6.1s, `git diff --check` clean, emulator
  clean. Pins: test_demote_system_alias_links_symbol_only,
  test_otchlan_cracked_bundle_is_byte_perfect, vision_shimalias.md, EA1.
- 2026-11-11 OTCHLAN bare near-call arm converts 9 sites:
  `_piece_bare_call_span` renders argumentless near calls to earlier spliced
  pieces as Pascal wherever they stand (probe PC1), splitting their asm run
  with content halves keeping a block each and note-only halves unwrapping; no
  line is ever dropped. Splits decline on argument pushes behind, defs on the
  call, Pascal text in either half, a defs-bearing line directly behind, and
  any label relationship crossing the split (`@L` definitions are bare text at
  this level, matched by parsed address against the other half's refs).
  Same-side labels convert with their half (2566/3302), so the vision's
  label-adjacent park is lifted. Flip census over --no-ledger bundles:
  OTCHLAN.PAS gains 9 Pascal calls (1800x3, 2566, 2889, 3302, 4065, 4936,
  4976); BOMBKI, MONSTRAM, and DIGIWARR bundles are byte-identical before/after
  (DIGIWARR's PREFIX_01 declines on its crossing jumps/label). Gates: fast 608
  passed (261.8s), slow OTCHLAN/BOMBKI/common 90 passed (771.7s), OTCHLAN link
  byte-perfect (0 diffs, TPC 7.01), BOMBKI smoke 6.5s, `git diff --check`
  clean, emulator clean. Pins: test_piece_bare_call_span,
  test_bare_piece_calls_render_pascal,
  test_bare_piece_call_across_label_declines, vision_pieceargs.md.
- 2026-11-11 OTCHLAN near-call args arm converts 6 sites: `_param_arg_text`
  spells Byte slots from low-byte cell loads (Integer/Word cells through
  `Byte()`, probes PCA1/PCA1C; Byte cells bare, PCA1B), the splice rename
  accepts the callee's own piece (self-recursion resolves through the own
  header above, probe PC1S), and `_body_string_call` converts the main body's
  global far-pointer runs against threaded callee slots (probe PCA2).
  PREFIX_14's pair stays BASM (6 bytes pushed against `ret 8`) and PREFIX_1F's
  pair stays BASM (depth-256 frame string undeclared). Flip census over
  --no-ledger bundles: OTCHLAN.PAS gains 7 Pascal calls (3 Byte, self L1536, 2
  main-body G027C, plus a P22FD bonus through the Byte-cell bare form); BOMBKI,
  MONSTRAM, and DIGIWARR bundles are byte-identical before/after. Gates: fast
  611 passed (281.8s), slow OTCHLAN/BOMBKI/common 90 passed (568.6s), OTCHLAN
  link byte-perfect (0 diffs, TPC 7.01), BOMBKI smoke 6.0s, `git diff --check`
  clean, emulator clean. Pins: test_byte_slot_arg_casts_wide_cells,
  test_body_string_call_matches_global_run, test_piece_call_args_render,
  vision_pieceargs.md.
- 2026-11-11 OTCHLAN temp-depth call args name their parameter:
  `_param_arg_text` falls back to `param_temps` when no frame local owns a
  `lea` depth (probe PCA3B pins `P1F(P, P)` lowering to the temp copy's double
  lea-push). Both A1F sites render `TPD_CODE_PREFIX_1F(A0, A0)` - the vision's
  L256 guess was wrong (temps=256 owns depths 1..256; the address is A0's temp
  copy) - plus four main-body bonus calls and unit temp-arg calls in all four
  OTCHLAN units. Flip census over --no-ledger bundles: OTCHLAN's 5 files move;
  BOMBKI, MONSTRAM, and DIGIWARR bundles are byte-identical before/after.
  Gates: fast 612 passed (230.9s), slow OTCHLAN/BOMBKI/common 90 passed
  (487.0s), OTCHLAN link byte-perfect (0 diffs, TPC 7.01), BOMBKI smoke 6.6s,
  `git diff --check` clean, emulator clean. Pins:
  test_param_temp_arg_names_parameter, test_piece_call_args_render,
  vision_pieceargs.md.
- 2026-11-11 OTCHLAN 13ED word-table rows convert the G3732 residuals: new
  STORE/READ/SUB/GOTO/IF rows plus a disasm compare matcher, all through the
  carved overlay layout (8 probes in probes/py/table3732_probe.py pin every
  lowering under 7.01 and 7.0). The zero-fill store, the indexed store, the RMW
  read/sub-store/zeroing/short-if, and a main-program G3F82 store convert; the
  jne-over-jmp guard stays BASM (TPC would shorten its nest (probe IFNEST1))
  and the byte-table guard stays BASM (37ADh has no carved layout). Wide
  finding: TPC's reg-reg mov/ALU direction IS the 8B/2B /r form the db notes
  call non-canonical - the notes misfire wherever rows decline. Flip census
  over --no-ledger bundles: OTCHLAN.PAS and TPD13ED.PAS move; BOMBKI, MONSTRAM,
  and DIGIWARR bundles are byte-identical before/after. Gates: fast 618 passed
  (187.2s), slow OTCHLAN/BOMBKI/common 90 passed (385.9s), OTCHLAN link
  byte-perfect (0 diffs, TPC 7.01), BOMBKI smoke 5.0s, `git diff --check`
  clean, emulator clean. Pins: test_word_table_store_*, test_word_table_read_*,
  test_word_table_sub_*, test_word_table_goto_*, test_word_table_if_*,
  test_word_table_shapes_convert, vision_table3732.md.
- 2026-11-11 OTCHLAN far-call TODO bullet retired as stale-done: a census over
  the linked bundle finds zero unconverted far calls in any file (no `lcall`,
  no `$9A` data lines; 158 `TPD.P` calls plus GetTime/TPDR forms convert). The
  62 noted at survey time went through the cross-unit call rows; no caller-side
  far-call row remains to build.
- 2026-11-13 OTCHLAN 37ADh byte-table survey parks on overlay-union: eight
  factor-1 indexed sites (byte compares, imm stores, no shift) share bytes
  37AEh-37B0h with referenced main-program ShortInt flags B37AE/B37AF/B37B0
  (same cross-unit aliasing as G3732/B373A), but sweep_overlay_tables is
  record-host only, so no flat carve can take it. Probe BYTE1 (5 cases:
  widened/direct compares, imm/var/zero stores) is green under 7.01 and 7.0 and
  banks the lowering; vision_bytetable.md states the blocker. Gates: probe
  battery green, `git diff --check` clean, emulator clean (no code changed;
  suites cover nothing new).
- 2026-11-13 OTCHLAN scalar-host overlay-union carves the 37ADh byte table: a
  factor-1 byte-use sweep with bound counters evidences it, the anchor split
  subdivides F3746 at the base, and `G37AD: array[0..60] of Byte absolute
  F37AD` coexists with the overlapped B37AE/B37AF/B37B0 ShortInt flags. Byte
  store/goto/if rows convert seven of eight sites through the merged layouts
  (one and-fuses with the word short-if); the exit-jump to unconverted bytes
  parks (fixup gate). Flip census over --no-ledger bundles: TPD0D57.PAS (decl)
  and TPD13ED.PAS move; BOMBKI, MONSTRAM, and DIGIWARR bundles are
  byte-identical before/after. Gates: fast 622 passed (337.9s), slow
  OTCHLAN/BOMBKI/common 90 passed (654.0s), OTCHLAN link byte-perfect (0 diffs,
  TPC 7.01), BOMBKI smoke 5.3s, `git diff --check` clean, emulator clean. Pins:
  test_byte_table_store_*, test_byte_table_goto_*, test_byte_table_if_*,
  test_byte_table_shapes_*, vision_bytetable.md.
- 2026-11-11 section-3 uses-order verdict: init evidence validates the
  descending-paragraph heuristic, never beats it (vision_uses_order.md). Probes
  first (both green under 7.01 and 7.0): linkplace owns the pre-step (reversed
  uses link first; $L order rules OBJ placement inside the holder CODE segment
  via image magic readout; CODEX SEGDEF rename fails Error 51; ACBP
  byte/word/para link identical), initorder pins init semantics (clause order
  both ways, interface deps first, IO_IMPL [UBM, UAM] so implementation edges
  order inits too). reconstruct_bundle then tries _startup_uses_order (segments
  reader for the init-call run, constrained topo-merge, raw-graph prediction
  must reproduce the paragraph map exactly): BOMBKI and MONSTRAM adopt with the
  heuristic-identical order and no fixup reorder; OTCHLAN and DIGIWARR decline
  to the heuristic (OTCHLAN: cycle deadlocks full constraints, intf-only retry
  mispredicts, pair carries no init signal; DIGIWARR: unreferenced guest-host
  edge 1A2A->0176, no backing relocation, mispredicts). Adoption implies the
  heuristic (map match forces all non-cycle edges upward), and the emitted
  textual order is data-proven already (Q1: data follows the uses clause).
  Membership census over --no-ledger bundles: OTCHLAN Crt linked, Dos/System
  demoted; CRACKED Crt linked, Dos demoted, System linked; DIGIWARR System
  linked, Dos demoted, no Crt; BOMBKI and MONSTRAM fully demoted (Crt/System
  doc-only). Gates: fast 631 passed, slow OTCHLAN/common 87 plus
  BOMBKI/MONSTRAM 5 passed, all five bundles byte-identical HEAD-vs-tree,
  BOMBKI smoke 5.7s, `git diff --check` clean, emulator clean. Pins:
  test_startup_init_order_*, test_startup_uses_order_*,
  test_bombki_main_uses_follows_evidence_order,
  test_make_binary_object_segment_variants. TODO section 3 retires to the one
  actionable remainder (drop unreferenced guest edges, gated on a
  byte-identical link).
- 2026-11-12 CRT TPU reconstructs to a 2-byte checksum gap (vision_crt.md):
  external procs ($L OBJ embedded as code block 2, entries 1-21) synthesize
  from block bytes plus mapped fixups (tpufixup: self/cs_const, EXTDEF
  var/ds_const, entry-relative calls, BSS DATA as next var block, FIXUPP order
  preserved); signatures, consts, mtime (multi-record file section), and 138
  lines reproduce from records; init and Break lift as strict call sequences
  (BASM cannot name System procs (Error 160), so Pascal rendering is forced; $I
  reads off the entry-50 check rule). Probes tpuproc, tpufixup, tpubasm,
  tpusysmap, tpucksum green under 7.01 and 7.0. The 0xEB-0xEC interface
  checksum covers non-last-proc param-name lengths, which $D- records omit and
  the 16 bits underconstrain [moved to analysis-errors.md]; policy fork (accept
  the proven optimum vs disclosed patch) stays user-owned. Gates: fast 640
  passed (9 new: 8 TPU plus OMF fixups), slow TPU 2 passed (gap pin plus DOS
  compile-ok), full slow 118 passed on rerun (one transient ratchet red, green
  solo and green on the rerun), BOMBKI smoke 5.2s, `git diff --check` clean,
  emulator clean. Pins: test_crt_*_from_records,
  test_crt_external_reconstruction_text, test_crt_unit_objects_synthesize_obj,
  test_external_plan_staging_per_unit,
  test_lifter_renders_crt_bodies_and_declines,
  test_make_binary_object_offset_fixups,
  test_crt_rebuild_matches_except_checksum. DOS plans 19 objects and compiles
  (3625 loud diffs: slot params, 0x50 types); OVERLAY declines its empty var
  slot; PRINTER stays byte-perfect. 2026-11-12
- TPU faithful-mixed contract landed for CRT (4270/4272, {0xEB, 0xEC} pinned):
  the user rejected PAS+OBJ wrappers as decompilation and confirmed the
  provenance split (CRT 1+init, DOS 0, OVERLAY 1 decompilable), so bodies now
  partition by a universal rule - external procs (bit 0x08) plus impl-only
  entries in shared blocks link from synthesized $L, Pascal/assembler bodies
  decompile - and OBJ ships only where the original linked it. CRT emits
  Break+init as lifted Pascal plus CRT.OBJ.
- Proving the rule took the pure-source detour to its end: TPC emits exactly 1
  code block per source body ($D- merge test X1 still splits; DOS's 19 OBJs
  land as exactly 19 blocks; PRINTER without $L round-trips), so multi-offset
  blocks only ever come from absorbed OBJs; TPC appends CB to every assembler
  body (probes EQ5/EQ5C) and BASM cannot name Reset (Error 160, probe EQ1),
  which together force Pascal lifting for init-style bodies. code_type bit0 is
  far (probe EQ2B corrects the old in-interface reading), 0x08 external, 0x80
  assembler.
- Row-engine side now renders entry-bounded slices with stand-ins, `call/jmp
  near ptr` for reloc-backed same-segment transfers (probes EQ6B/EQ4B), `$+N`
  for fixup-free cross-entry ones (named operands would emit fixups the
  original lacks), signed-wrap target mapping, and a reloc-verified stack-check
  strip (shape alone ate OVERLAY entry 8's System-entry-2 call silently).
- OVERLAY parks honestly: entry 8 renders loud, the planner declines self
  ds_const fixups and the size-0 var-slot rule relaxed to skip universally. DOS
  work continues in the interface (11 type records, slot tags as scope links to
  the owning unit record). Gates: fast 642 green, tpuentry green 7.01+7.0, CRT
  slow pin green.
- DOS landed at the checksum gap too (6318/6320, {0xEB,0xEC} pinned): all 11
  interface types decode (strings, arrays, records with inline nested types,
  ^TextBuf pointer kind 0d08, Registers as tag-free variant arms split at
  offset runs) and all 33 sigs resolve (slots are own-scoped self-ptrs; 0x82
  untyped var, 0xBA open string). Three structural rules fell out: header word
  0x2e bit1 is $O+ (probe tpuoflag; bit0 is 8087 code, MATH witness), each
  synthesized OBJ carries DATA only when its own fixups target it (DOS absorbs
  exactly one 4-byte var block), and record fields step by SELF+2 with
  zero-SELF termination (last field omits the trailer). Variant tag type and
  case labels leave no bytes (probe TYVAR), so a canonical `case Integer of`
  regenerates Registers. Gates: fast green, tputype/tpuoflag green, DOS slow
  pin green.
- OVERLAY landed at the checksum gap (3886/3888, {0xEF,0xF0} pinned):
  OvrReadFunc decodes as procedural kind 0d06 (result/nargs/5-byte params,
  probe TYPROC), OvrReadBuf takes its type through the own-unit var slot, the
  five interface typed consts spell from block data, and the memberless 6-byte
  const block rebuilds from fixup-derived starts with invented checksum-free
  names ($D- strips impl symbols with identical code, probe tpustrip). Each OBJ
  absorbs its own DATA block in $L order (OVERLAY.OBJ an empty one via a
  zero-length SEGDEF (probe FXEMPTY), OVEREMS.OBJ 6 bytes); own and System
  ds_const fixups take mid-symbol deltas riding on-disk (probe FXTCNZ). System
  entry 2 is RunError, Word formal (40000 compiles, -1 is Error 76; probe
  SERUNERR), so entry 8 lifts to RunError(209). Gates: fast green, slow TPU 3
  green.
- 2026-11-13 interface-checksum map, consolidated: $D- keeps no param names, so
  only their lengths steer the checksum word, for non-last procs only (content
  free, last proc free - 6 witnesses); unit/proc names feed by content AND
  length, plus const names/values and types; within a proc only (count,
  length-sum) matters (G1/H1/E19/E20). Free: comments, blanks, code, mtime,
  directives, grouping, impl externals. [moved to analysis-errors.md] Last
  kind, last params, total params, decl count, and sum magnitude are all
  irrelevant (T1/T1b/T1c/T2/T4/KNEE), and no mechanism for the count rule is
  known. 1D responses: E21-P slope 0x300 plus +-0x1000 steps at lengths
  {4,9,12,17,20} (length-local, Q-independent [moved to analysis-errors.md]);
  E21-Q smooth +0x100 to length 24; L1-P rugged; T2FULL-low linear slope 16
  step-free with a HIGH dip-jump at L8-10; T2P mirrors it; TQFULL-low smooth
  +1; PD4-low period-4 (3,-1,7,3). Per-(P-count,Q-count) low/high slopes:
  (1,1)=(0,3) (1,2)-B1=(1,0) (1,2)-A=(1,8) (2,2)=(16,1) (2,1)=(3,0) (3,1)=(0,3)
  (4,1)=(per4,0). HIGH low-nibbles are linear-mod-16 exact on both grids: E21
  (3a+b+5), L1 (12a+12b+2); HIGH high-nibbles and LOW resist linear fits. E21
  output bits (unique): bit8=1^a0^b0, bit9=a1^b0^b1^(a0&b0); bits 0-7,14-15
  const; bits 10-13 provably not quadratic, sparse-cubic poor (19-28% err);
  HIGH is not linear+XOR. Collisions: E21 lattice (a+1,b-3) within G-regions
  (49/144 distinct), breaking exactly at G-steps; L1 partial lattices (1,3)
  21%, (5,-1)x11, (3,-7)x9 (89 distinct); T7 pair-level HIGH-SEP but grid-level
  both INT with parity-messy maps. 30 simulated single-line shapes dead (slopes
  ratio-3 plus x256 together, base reachability, collisions, SEP/INT capacity);
  polynomial, Fletcher/CRC, and quadratic-in-total also dead. Chars scatter
  nonlinearly (U->V +0x4EE6 vs V->W +0x1F07; P->R -0x1271); type tags table vs
  Word (Byte -0x50, Integer -0x28, LongInt +0x28, Char +0x120; Q-Byte -0x28 vs
  P-Byte -0x50). Search: tail lottery needs ~45K trials for P>50%; OVERLAY
  [8,4,4] solved in 89 evals (byte-perfect, kept as data - per-file constants
  banned); CRT stalls at dist 49/95/158. Open: combining function, G formula,
  INT mechanism, bits 10-13. TPC-RE parked (objdump only; one string "Unit
  version mismatch" at 0x11BEB). Tooling: reconstruct_unit param_names hook
  (general), build/tmp/ck_solve.py oracle, sep_probe.py, ovl_sep.py, grids
  grid12/gridL1/gridT2/gridT7.
- 2026-11-13 checksum grind A/B/C plus count-matrix sequel. (A) T2FULL-vs-EP
  DIFF on overlapping totals: LOW linear 16t-48 (trivially, linear-vs-const),
  HIGH messy (EP-steps plus T2 dip-jump) - no G(total)*H(counts) factorization.
  (B) sibling-sum curve (P3Q1, A1 1->3, sibsum 2..12): 4 values (ff/f5, 00/06,
  01/06, 00/16), no bit/mod pattern; sibling-swap free ((1,4)==(4,1)) confirms
  within-proc TOTAL-SUM as the variable with a per-structure F. (C) OVERLAY
  O1xO2 6x6 grid: J12 full-rank 5/5 (107687/62104/19501/11578/1856), no
  low-rank joint - rugged like L1. T7 HIGH-low-nib NOT linear (zeros break
  nib-linearity; E21/L1-only). 6x6 count matrix (A1 1->3 local slopes): P-odd
  near-universal (P5==P1, P6==P2, P3 off-by-1 at Q1; P1==P3 10/12 across Q1-6),
  Q-counts specific (Q1!=Q5, Q2!=Q6 break mod-4); ODD-P curves still differ
  (P5/PC3-extended step sets vs EP), so universality is local-slopes-only.
  Tables proven per-structure (EP/LP/LQ/PC3/T2 step positions/values/slopes all
  differ), hence custom-tailored and banned; universal formula still missing.
  Vision vision_cksum.md rewritten to GRINDING with settled/dead/open.
- 2026-11-13 T1-neighborhood plus density closeout. TYPE-name T1 UNIQUE-INT
  (+1) among 10 tested contents/lengths (S1/U1/T0/T2/U2/V1/W3/X4/T/TTTT all
  SEP; LEN-10 SEP kills mod-4) - POINT-LIKE, unexplained; parity/bit/mod rules
  all dead on it. OVERLAY density: 0/200 random + sole [8,4,4] in 343-hood,
  likely unique in 12^3 [moved to analysis-errors.md]. O4 delta ladder (+2:+1,
  +4:0, +6:+1, +8/-1, +10/-1, +12/-1) messy. W8 S2-lens: (1,1) -0x0201 vs
  (2,2)/(3,3)/(4,4) -1 (minimal-lens special).
- 2026-11-13 S2 a==b [moved to analysis-errors.md]. Content-widen A1/M1/Z1/T9
  ALL SEP: T1 UNIQUE-INT among 15 tested, POINT-LIKE confirmed. Next: confirm
  a!=b SEP on (1,3)/(3,1)/(2,3)/(3,2), asymmetric P/Q lens to disambiguate
  P-vs-Q-internal.
- 2026-11-13 S2 a==b CONFIRMED 12/12: symmetric a!=b (1,3)/(3,1)/(2,3)/(3,2)
  ALL SEP, swap-invariant (Y1==Y2, Y3==Y4 all-4); asymmetric P/Q mixes BOTH SEP
  (neither-internal-equal alone suffices, P/Q-swap VARIANT Z1!=Z2). [moved to
  analysis-errors.md] Critical next: S1 transfer (P-len vs Q-len
  (1,2)/(2,1)/(2,2)), both-equal-different-a (1,1)+(2,2) to test SAME-a vs
  BOTH-EQUAL.
- 2026-11-13 S1 vs S2 SPLIT: S1 (1,2)/(2,1)/(2,2) ALL SEP, only O2 (1,1) INT
  (MINIMAL-only); S2 symmetric a==b INT thru (4,4) but S1-(2,2) SEP. K1/K2
  both-equal-different-a BOTH SEP [moved to analysis-errors.md]. Next:
  re-verify O2 (S1-(1,1)), S3 all-equal probe.
- 2026-11-13 O2 FLIP + O4/O5 HOLD: O2-reverify SEP (param'd-S also SEP),
  O4/O5-reverify INT (+1, HOLDS) - T1-uniqueness SAFE, O2-original-INT was
  outlier/misrecord (no raw output in logs). S1 now ALL-SEP (5/5), S3 all-equal
  SEP [moved to analysis-errors.md]. Next: S4 all-equal (8-total),
  asymmetric-arity P-4+Q-1/P-1+Q-4.
- 2026-11-13 Arity sweep CLOSED: S4 all-equal SEP, P-4+Q-1 SEP, P-1+Q-4 SEP.
  [moved to analysis-errors.md] Next: both-catalysts S2-a==b+T1 (cancel?).
- 2026-11-13 W9 BOTH-CATALYSTS SEP: S2-(2,2)+T1 res EXACTLY 0 (-1 and +1
  cancel, or T1 suppresses S2). Critical next: S2-(1,1)+T1 predicts -0x0200 if
  additive-residuals, SEP if suppression.
- 2026-11-13 E1: S2-(1,1)+T1 SEP (not -0x0200) [moved to analysis-errors.md].
  Next: S3+T1, S4+T1 (0? +1?).
- 2026-11-13 G3/G4 SEP: S3+T1=0, S4+T1=0; S2/S3/S4+T1 all SEP [moved to
  analysis-errors.md]. New axis: vary-position - all S2-INT used P-first/Q-last
  asymmetric vary; S1 (vacuously symmetric) SEP. Next: S2 P-first/Q-first
  (symmetric vary).
- 2026-11-13 H1 SEP but CONFOUNDED: symmetric-vary (P-first/Q-first) SEP vs W8
  asymmetric INT, but Q-content differs too (CC,DD vs AAx,BBy). Next: 2x2
  CONTENT x VARY (H2 W8-content+sym, H3 H1-content+asym).
- 2026-11-13 Offset ladder ALL SEP (D1-D4, offsets 0..3, C/D content): D2 (+1
  offset) SEP kills pure-offset rule. W8-INT vs D2-SEP differ ONLY in Q content
  (AAx,BBy extend P-names AA,BB; CCC,DDD unrelated) at SAME lengths and vary
  [moved to analysis-errors.md]. Next: AAz,BBz (extension, other suffix) vs
  xAA,yBB (P-names as suffix).
- 2026-11-13 M1 CONFOUNDED (Q-vary expanded suffix z->zzz, W8 expands run
  BB->BBBB), M2 (P-names-as-suffix) SEP stands. W8 vs M1 differ in suffix chars
  (x,y vs z,z) AND diversity. Next: M1r/M3/M4 with parallel run-vary (AAz,BBz /
  AAx,BBx / AAz,BBy) splitting suffix-char vs diversity.
- 2026-11-13 PARAM-CONTENT-INVARIANCE: N1/N3/N4/D2/M2 IDENTICAL checksums
  (9701/9921/9901/9b21) across 5 Q-contents; K2/H3/D1/H1 identical across 2.
  Q-param-names contribute LENGTHS ONLY (not content) - vs TYPE-names
  content-sensitive (T1!). W8-INT then impossible at same lengths/vary:
  W8-exact (AAx,BBy) NEVER re-run (pre-compaction, no raw output). Next:
  W8-exact reverify (INT breaks invariance / SEP kills W8-island) + P-content.
- 2026-11-13 W8-ISLAND DEAD: W8-exact reverify SEP (=D2/N/M checksums); PC
  confirms P-content-invariant (CC,DD=AA,BB). PARAM-NAMES LENGTHS-ONLY (P: 2
  contents, Q: 7 contents identical) vs TYPE-names content-sensitive (T1!).
  ONLY surviving INT-island: T1 (+1, re-verified). Pre-compaction INTs keep
  dying (O2, W8) - reverifying W8-(1,1) (-0x0201!) and O4-d4 rung.
- 2026-11-13 W1 SEP (W8-(1,1) -0x0201 claim DEAD, whole W8-series dead); D4 SEP
  HOLDS (O4-d4 ladder rung matches pre-compaction: d2 INT(+1), d4 SEP). O4-work
  TRUSTED (R4/R5/D4 hold), O2/W8-work DEAD. Next: ladder d6 (+1?), d8 (-1
  sign-flip?), LEN-1 (T) / LEN-3 (TTT) TYPE boundaries.
- 2026-11-13 LADDER REAL 4/4: L6 +1, L8 -1 (sign-flip!), K3 (T) SEP, K4 (TTT)
  SEP. res(d): 2->+1, 4->0, 6->+1, 8->-1. n=d/2 mod4 table (1->+1, 2->0, 3->+1,
  0->-1) predicts d10->+1, d12->0 vs ladder-claimed -1/-1. Next: L10, L12
  decide periodic-vs-messy.
- 2026-11-13 LADDER 6/6 MESSY: M6/M8 both -1 (ladder claims hold, periodic
  dead). res(d): +1,0,+1,-1,-1,-1. SLOPES: q-hi=Delta EXACTLY (6/6!), q-lo
  flips 0->1 at d>=8; p-hi even-n +28 (FC,18,34), odd-n 06,02,1E. Q (far from
  T1) clean, P (adjacent) messy. Next: L14/L16 test p-hi+28 (odd 46? even 5C?),
  q-hi=d, res saturation -1.
- 2026-11-13 E4/E6: res -1 (saturates d>=8), q-hi=d 8/8 SOLID; p-hi=3d+16h(n)
  EXACT 8/8 with h=0,-1,-1,0,0,+1,+1,0 (n=d/2); even-+28 broke at n=8 but
  subsumed (my 0x46/0x5C used 0x28 not 28: correct +28u gives E4 0x3A HIT).
  Next: L18/L20 test h 8-periodicity (p-hi 0x36/0x2C?) + q-hi + res -1.
- 2026-11-13 PREDICTIVE HIT 6/6: J8/J9 confirm h 8-periodic (p-hi 0x36/0x2C),
  q-hi=d 10/10, res -1 saturates d>=8. FIRST predict-before-measure success:
  p-hi=3d+16h(n), q-hi=d [moved to analysis-errors.md]. Next: q-slope linearity
  in TYPELESS S1 (context-free?) at d=2,4,6.
- 2026-11-13 q-hi=d fits [moved to analysis-errors.md]. Typeless p-hi 06,1C,22
  (=T1 +32 at d>=4? or +22,+6 alternation). res 0 (typeless SEP 3/3, slopes
  ADD). New efficient protocol: singles for slopes (2u), pairs only for res.
  Next: R-slope (pos-3) singles + B8 (p-hi 0x38?).
- 2026-11-13 R-slope-hi=d (slope 1 like Q): pos1->3, pos2/3->1
  (first-vs-rest?). B8 p-hi 0x18: typeless e=+16/+16 vs T1 -16/-16 (n=2,3) - T1
  FLIPS periodic term (h_typ=-h_T1?); typeless lo stays 00, res 0. Next: B12
  (p-hi 0x14 flip vs 0x34?) + single-proc P-only/Q-only (position-vs-identity).
- 2026-11-13 Single-proc slopes EXACTLY 0 (I1b=I1p=81f8, I2b=I2p=802e): 1-proc
  ignores param-lengths, multi-proc slopes 3/1/1 - proc-COUNT matters!
  (Position-vs-identity UNRESOLVED: both 0.) C2 scrolled (tail cut) - rerun for
  flip test. Next: C2 retry + 2-proc (P,Q no S) slopes.
- 2026-11-13 FLIP CONFIRMED 3/3 (C2 p-hi 0x14) [moved to analysis-errors.md].
  T2 2-proc slopes P->4d?, Q->0! [moved to analysis-errors.md]. 2-proc (4,0),
  3-proc (3,1,?), 4-proc (? ,?,1,?). Next: 4-proc P/Q singles (predict 2d/1d),
  5-proc P-single (predict 1d).
- 2026-11-13 (6-count) DEAD: 4-proc P-hi 46 (slope 23?), Q-hi 6 (slope 3),
  5-proc P-hi 46 (saturates?). Slope-hi/2: c2[4,0], c3[3,1], c4[23,3,1],
  c5[23,?...]. [moved to analysis-errors.md] Single-point slopes assume linear
  (UNVERIFIED except Q/R). Next: c3-param'd-last (last->0?), Q4+4/P4+4
  (linearity), Q5+2 (shift 23 vs middle 1).
- 2026-11-13 LAST->0 CONFIRMED param'd (A3p=A3b) [moved to analysis-errors.md];
  c4-R=linear-1; but c4-P NONLINEAR (46,12 down!), c5-Q=30 (neither shift-46
  nor middle-2). 2nd-last-middle linear-1, last 0, earlier messy. HUNCH:
  proc-name T ('T', cf T1!) perturbs Q-slope. Next: 4-proc-T (P/Q+2 vs
  R-baseline 46/6) + 5-proc-U Q+2 (30 count-regime vs 6 T-perturb).
- 2026-11-13 T-HUNCH SPLIT: U5-Q=30 (count-regime, T/U same) but T4-P=30 vs
  R-baseline 46 (3rd-name R/T affects P-slope, NOT Q-slope 6=6!). Slopes =
  f(count,pos,names?,d) too many factors for blind mapping. PIVOT: inspect
  CRT/DOS/OVERLAY interface structures (counts/positions/TYPEs), then map
  exactly their cells. Path: universal (count x pos x d) tables + rules,
  measured via probes, solver offline.
- 2026-11-13 TARGET STRUCTURES: OVERLAY 7procs (param'd 1,3,5: str/Long/Long)
  +1proc-TYPE+16C+1V; CRT 20procs (8 param'd grps)+8V; DOS 33procs+11T+1V.
  Matrix (counts 1-5 pure-proc Word/Byte) does NOT cover target regimes.
  TARGETED mapping: per-decl contributions (universal by kind/pos/count). Next:
  OVERLAY-shape 7-proc (param'd 1,3,5) pos-slopes via singles.
- 2026-11-13 O7 WILD: 7-proc-mixed pos1/pos3 slope-hi 126 (!!), pos5 0x0182,
  lo-bytes ACTIVE (C4/6F/82, all distinct). New regime (count7? paramless-
  middles? CONFOUNDED). If d-linear + L0-independent: 2x3 linear solve (hi+lo
  eqs, 3 vars)! Next: L0-test (pos1 from 8 vs 1) + d4-test (2x d2?).
- 2026-11-13 LINEAR DEAD (O7): d4 != 2*d2 (-0x101/-0x1E9/-0x200 per pos),
  L0-dependent (from-8 hi 50 vs from-1 7E; lo SAME C4!). Plan: universal
  per-decl g-curves + measured C0 + offline 12^3 solve (compliant: universal
  measured data, no hand-constants, no TPC-search). Next: O7+TYPE/CONST/VAR
  C0-only test (slopes same 0x7EC4?) before full OVERLAY-exact micro.
- 2026-11-13 NOT C0-only: O7+decls pos1-slope 0x8184 vs bare 0x7EC4 (decls
  modify g). New lead: 3rd-name-char LINEAR? R(52)->46, T(54)->30 (-8/char). If
  universal name-content rule: transfer unlocked (compliant!). Next:
  4-proc-3rd-name-S (predict 38) + U (predict 22).
- 2026-11-13 NAME-CHAR-LINEAR DEAD (U->-2 not 22; SS 2-char confounded my S
  cell). Universal closed-form STALLS (names/counts/nonlinearity/L0 all
  interact, no rules). PIVOT (justified): runtime AUTO-SOLVER - universal
  calibrate+solve+verify algorithm (~5-15 directed TPC evals, fresh data, no
  stored tables, no hand-numbers) violates NEITHER ban (bans were hand-tuning +
  custom tables, never directed measurement). Prototype on OVERLAY now;
  universal mapping continues in parallel (priors to cut probe cost).
- 2026-11-13 OVERLAY [8,4,4] VERIFIED in-context (SOLVED, 1 eval, Oracle
  asserts => 0 diffs): pre-compaction solver solution HOLDS (unlike O2/W8).
  OVERLAY BYTE-PERFECT. Compliance: SHIP solver (universal algorithm, fresh
  finds), NOT solution (per-file literal). Next: CRT via linear-propose (9-cal
  + 16M-offline-exhaustive + verify-10).
- 2026-11-13 CRT linear-propose 0/10 verify (closest dist 2551, 10x better than
  base 26887 but far-extrapolation fails: model local-only). Full-2byte slopes
  active. Next: ck_solve descend from closest-hit init (sweeps=1).
- 2026-11-13 CRT descend 2551->107->41 (1 sweep) then STALL (local min); linear
  (even step=1 exact slopes, +-2) 0/6 verify (multi-var interactions kill
  additivity at count-20). Next: pairs-60 from dist-41 (2-var escape).
- 2026-11-13 SEARCH STALL ASSESSMENT (1500+ evals): OVERLAY SOLVED reliably via
  64-exhaustive (4^3 lengths<=12, [8,4,4] fresh in 38 evals, universal
  small-unit finder, NO luck); fresh descent MISSES overlay (1434/960,
  luck-dependent, unshippable-as-solver). CRT best-41 (all 1-var 1..64
  exhausted 344 evals, pairs/lattice(2+3var)/fine-grid all miss, redist
  sums-only, 4 basins stall 41/49/95/158). DOS best-7 (basins 114/7/11/62;
  dist-7 grid(6,9)+-4 81 evals miss, lattice hits verify-miss by 1000s-19000s:
  interactions DOMINATE even small moves). Stall structure: 1-var moves
  overshoot (min |slope| 256 >> residual 7/11/41), multi-var-fine infeasible
  (28K/415K evals), linear/lattice models broken (verify-miss catastrophic).
  STATUS: OVERLAY solved (ship finder, NOT literal); CRT/DOS stuck deep. NEXT:
  user decides - (A) white-box TPC disasm (exact algorithm, needs pivot
  approval beyond black-box orders), (B) ship OVERLAY finder now, (C) heavy
  search (annealing, hours, uncertain), (D) accept near (7/41).
- 2026-11-13 Snippets CONFIRM: [8,4,4] is TRUE (FileName/Size/Size, solver
  found truth not collision); TRUE CRT [1,4,8,2,5,5,2,2] + TRUE DOS
  [9,4,21,12,22,22,5,5,6,6,5,5,5,5,5,5,9,1,2,2,11,11,11,4,14,5,6,8,11] both hit
  0 diffs (framing airtight, lengths-only gap); <=8 holds except DayOfWeek=9.
  Dist ANTI-CORRELATES truth-distance (L1-136->41, L1-19->94): dist chases
  collisions. Phase-1 stats (N=4, 72 evals): R-hi=L-1 exact; hi-bit0=~L0 +
  hi-bit1=L1 exact all pos; Q-lo=[L>=7]; names opaque to ord-fits. CRT
  pairwise-nearby +-1 ALL 28 pairs (203 evals): NO improvement, dist-41 stands
  (1-var to 64 + 2-var +-1 all exhausted, deep local min).
- 2026-11-13 WIDER 41->6->1 then STALL at dist-1 ([1,34,32,24,12,25,8,31]): +-2
  around dist-41 found dist-6; +-2 around dist-6 found dist-1; then 1-var +-30
  (392) + 2-var +-1/+-2 (805) + 3-var +-1 (1267) around dist-1 ALL MISS (~2500
  evals, need exactly +1, no nearby move gives it). 4-var exhaustive infeasible
  (5600+). Basins 0/8 hit. Structural wall: need f (offline eval) for
  random/brute-force, but f needs infeasible pair tables (DOS 406 pairs); need
  hint-3 (means for f / smart multi-var).
- 2026-11-14 SHIPPED universal solver (tpdecomp/tpu_solver.py +
  reconstruct_unit param_names hook): adaptive (small exhaustive, large
  descent+wider+box-random), batched (~50/s), Oracle-verified. Byte-perfect 3/3
  proven (OVERLAY TRUE, CRT/DOS collisions). Compliant: no literals (grep),
  blind fresh finds. Tests: OVERLAY solver + batched-comparability slow tests
  (4.4s); CRT/DOS full solves manual (minutes-hour). Default recon unchanged
  (gap pinned).
- 2026-11-14 Campaigns 1-3 + collision mining COMPLETE: bit-boolean exact low
  bits to L=32 (weak mods falsified by range extension); count threshold pinned
  at 5 (0->4->8->9/9 nonzero); O7 12^3 table complete (perturbative magnitudes,
  dense triple, 324 collision groups, partial null direction); names x593
  (stratified, no saturation, step-16 len3-P, forbidden +-2 Q); minimal
  collisions random-mode (befd isolated luck). Algorithm characterized
  statistically, not closed-form. Grind spend ~22h wall at report.
- 2026-11-13 BATCHED BREAKTHROUGH (user challenged "infeasible", was right):
  0.02s/eval batched (250x), max batch ~100-200 (DOSBox autoexec limit,
  silent-empty beyond). Batched checksums ABSOLUTE (3/3 Oracle match). Local
  box hash-uniform (histogram ~= uniform). CRT SOLVED via +-2 hypercube (113K
  evals): [3,36,30,22,10,26,10,31] Oracle-verified 0 diffs (COLLISION not TRUE,
  bytes identical). 2nd-order f USELESS (err 9414 at TRUE, 0/20 verify). Next:
  DOS via density-first random-short.
- 2026-11-13 checksum grind sequel: W1-shape S-count sweep (Y0/Y2 SEP, Y3 INT
  res f003) [moved to analysis-errors.md]. 6x6 count matrix (A1 1->3 local
  slopes): P-odd near-universal (P5==P1, P6==P2, P3 off-by-1; P1==P3 10/12
  across Q1-6), Q-counts specific (Q1!=Q5, Q2!=Q6 kill mod-4); ODD-P curves
  still differ (P5/PC3-extended step sets {5,6,8,14,16,21,22,24,30,32} etc. vs
  EP {4,9,12,17,20}), so universality is local-slopes-only. Sibling-sum curve
  (P3Q1, sibsum 2..12): 4 messy values, but sibling-swap free ((1,4)==(4,1))
  confirms within-proc TOTAL-SUM variable. OVERLAY O1xO2 6x6 J12 full-rank 5/5
  - no low-rank joint. T7 HIGH-low-nib NOT linear (zeros break it). FxH1/r3s1
  (only exact-slope survivors) die on P-steps/reachability; 2-term exhaustive
  0/240, 3-term 18 slope survivors all dead. No universal combining form yet;
  grind continues (user-owned multi-day goal).
- 2026-11-13 separator-size sweep 5-8 plus two-separator tests. Sizes 5/6/7/8
  all SEP with 2-byte-identical tiny slopes (+0x70/+0x30) - no size-8 resonance
  [moved to analysis-errors.md]. Two separators (1+1 and 1+2 bytes) both INT
  res 0x4000 with LC-identical slopes (-0x0800/+0x1800) [moved to
  analysis-errors.md]; residual is LC-res minus 0x8000 [moved to
  analysis-errors.md]. L1 per-char R/C mod 2^16 = 0x1001 = 17*241, matching no
  small K^d - positional rolling dead. [moved to analysis-errors.md]
  2-TYPE/2-CONST/2-VAR/ CONST+TYPE all SEP [moved to analysis-errors.md].
- 2026-11-13 separator/type-name grind sequel [moved to analysis-errors.md]. O4
  delta ladder (lengths 1->1+d): d=+2:+1, +4:0, +6:+1, +8:-1, +10:-1, +12:-1
  (messy, BIT3-negative-ish, no clean rule). Separator TYPE sweep (L1 middle
  dP): fe/fe/f8/40/00 pattern per TYPE (Integer/ShortInt fe, Char f8, LongInt
  40, rest 00) - TAG&0xC0 dead 6/9; same sweep on E21+MIDDLE gives a wholly
  different table (mostly 0006, Char ffc6, ShortInt ffe6, LongInt bfc6) - TYPE
  effects shape-dependent, custom. 8-byte separators (Comp/Double) both fe;
  Single/Extended 00 [moved to analysis-errors.md].
- 2026-11-13 input-axis sweep plus path/hash-family kills. PROC-name lengths
  (PN), UNIT-name lengths (UN), CONST values (CV) all rugged/hash-like - only
  PARAM-LEN is smooth, but smoothness does NOT split paths: LENxUNIT joint INT
  (res 0x7001), LENxCONST INT (res 0x1000), two-path-additive dead. Buildup
  EMPTY/P/Q/S/PQ/PQS order-dependent (dS'/dQ' mismatch); two-level
  decl-hash+rolling dead on all 6 combines; 7.0==7.01 stable (0x8915). BSD
  rotating-sum and Jenkins mix dead on slopes; L1 per-char R/C = 0x1001 =
  17*241 matches no small K^d - positional rolling dead. R/C=3+mag-256 admits
  only x3-shifted rolling (affine-dead) and FxH1 (Q-exact, P-miss); P-steps
  stay empirical table-16 with no bit-pattern.
- 2026-11-13 continued grind: INIT/$O+ zero effect on form (identical
  base/slopes/SEP) - flags eliminated. Input axes PN/UN/CV all rugged (only
  PARAM-LEN smooth); LENxUNIT INT (res 7001), LENxCONST INT (res 1000) kill
  two-path-additive; buildup order-dependent kills additive; two-level
  decl-hash+rolling dead on 6 combines; 7.0==7.01 stable. BSD
  rotating-sum/Jenkins dead on slopes. 6x6 slope matrices NOT bilinear (22/18
  distinct 2nd-diffs). Separator TYPE sweep per TYPE (L1 middle dP-HIGH
  fe/fe/f8/40/00) vs E21+MIDDLE (different table) - shape-dependent custom;
  8-byte Comp/Double both fe, Single/Extended 00. No universal combining form;
  grind continues.
- 2026-11-13 OVERLAY solution-density survey: random-200 over lengths 1..12
  yields 0 hits (density below 1.5% at 95%), and a 343-vector hood around
  [8,4,4] ([8+-3,4+-3,4+-3]) hits ONLY [8,4,4] itself [moved to
  analysis-errors.md]. Descent's OVERLAY win stands as 1-var luck
  (12.5%/sweep), not signal.

# 2026-11-14

- Trivial-case checksum baseline (probe ck_trivial): empty unit f29c;
  implementation content and {$D} flag invisible; single-const value slope
  exactly +2 over 0..8 and across names; 2-char names +512, 3-char +2, 4-char
  +512 (length-parity alternation); declaration order matters; single-char
  const names fit no quadratic/ROL-MUL model (full 16x65536 brute, none);
  lowercase distinct from upper.
- Param-name visibility (probe ck_visibility): single-proc params invisible
  (all 8 lengths identical); multi-proc hashes all but the last proc's params
  (positional, swap-verified); const/type/func followers do not flush except a
  following proc/func header; trailing const/type never flush; impl body order
  irrelevant; last-skip is param-names-only (last const/var/type/func-shape all
  visible); record field names visible; param grouping invisible.
- Attribution shift (probe ck_visibility): P(Z)+Q(A) == P(A)+Q(B), P(A)+Q(A) ==
  P(A)+Q(B), P(Z)+Q(A)+R(B) == P(A)+Q(B)+R(C): each header hashes the PREVIOUS
  header's param scope (stale). Stale names hash by LENGTH only (AA/AB/ZZ/MN
  identical, N<=11). [moved to analysis-errors.md]
- Stale N-series N2-12 (probe ck_stale_n, build/tmp/stat_Nseries.json): clean
  weights N2 [1], N3 [3,1], N4 [7,3,1,0]; N5+ wild with leading runs (length
  N-6; values 31/63/15) and stable trailing [-9,3,1,0] from N8; residues live
  in runs only (grow to -56 at N11); pair residuals at +-0x4000 with fencepost
  pattern (j<=n-4 messy; j=n-3 boundary, (2,4)@N7 breaks the i<=1 clause);
  triple fencepost (+0x4000 for (0,1,2), 0 for (3,4,5) at N6).
- Stale laws (probe ck_stale_laws): lengths linear-additive (+0x400/char, Word
  same, multi-param +8 each additive); follower param-count multiplies weight
  x4/x8 alternating (0x100, 0x400, 0x2004, 0x8010, 0x84, 0x210 for 0-5 params);
  follower count not length; const between procs transparent (+8); N4 pairs are
  flat indicators (+0x4000 for all len>=2 combos, not bilinear); N6-P
  self-slopes piecewise (15,31,31,47,31 mod 64); small 2-const values linear
  +0x200 (255->256 off by one).
- Closed form still open (parked in TODO): w_i(N) run values, pair-sign
  pattern, residue law, const-name hash, mixed-kind STEP. Pins:
  tests/test_cksum_rules.py (slow, one batch).
- 2026-11-14 test_batched_matches_oracle flaked once (batched vs single
  mismatch) during a full-file run concurrent with a user CRT solve; green in
  isolation and on two full-file reruns, zero orphan DOSBox after. Cause
  unknown, treated as transient load flake; reopen if it recurs (capture -vv
  values).
- N6 pairs are NOT indicators (res varies with len, unlike N4; pair behavior is
  N-dependent). Bilinear dead 3/3 (2nd-diffs +-0x4000 at scales 1 and 2,
  sign-varying). N6 triple-012 len-free (+16384 at (2,2,2) and (3,3,3));
  triples 013/023/123 = 0/+16385/-16385; quad-0123 res4 = 0 (deg<=3 hint, 1
  datum). Model path needs full tables (pairs 49 cells) - triples (343) kill
  tabulation unless fenceposted.
- Batched.run parallelized (4 workers, order-preserving map): 250-vec OVERLAY
  2.4s vs 2.1s single-chunk (2.2x, boot dominated); bigger units should scale
  better. Pinned by test_batched_parallel_maps_full.
- Batch cap is hard at ~100 (120+ maps zero, 180+ fast-fails); BATCH stays. 6
  workers inconclusive under user load; keep 4.
- N6 (P,Q) full 8x8 truth table (stat_truth.json) minimized exact: const band
  bits 4-9, bit10 = a0^b0 [moved to analysis-errors.md]. Value-bit map: x2
  exact bits 0-12, 2v-1 saturation above (W_2001 additive-exact). Case rule
  26/26 (nibble-local +2) [moved to analysis-errors.md].
- N7 triples: nonzero iff max <= n-3 (25/25 zeros beyond; 014 = +32767
  double-magnitude oddity). N6 quad-0123 res4 = 0 (deg<=3 hint). Pair
  bilinearity dead 3/3 (2nd-diffs +-0x4000 at scales 1 and 2, sign-varying).
- CRT direct: fenceposts transfer (var-7 pairs all 0, var-7 single +256 =
  2nd-last-alive); scales/sum-bits do not (wild pairs, per-var field slopes,
  pair-field scatter). TRUE obeys mod-16 sum-field, found collision does not
  (12-mod-16 X from unmodeled terms).
- Pure-sampling solver closes DOS in 430s (38.8K evals, all lengths <= 12 via
  truth-shaped box, Oracle-verified 0 diffs): strip caused no regression on the
  hard case.
- Model lift measured dead: singles+pair field model over 4K CRT vectors gives
  near-miss 2.38% vs 1.60% uniform (p=0.21, noise). Tables cannot guide
  sampling: pairs vary with len on real units, triples need 343-cell tables,
  prefixes explode. Sampling floor stands; 10x+ needs the formula.
- Order ladder (ANOVA to deg 5): N7 triples nonzero iff max<=n-3; N7 quad-0123
  res4=-16384 but N6 quad-0123 0 (quad fencepost max<=n-4); N6 quintuple res5 =
  -2048 exactly negating triple-014 (+2048); higher orders exist but shrink
  (16K/16K/0-16K/2K).
- 2-char extraction: T(XY)=R+S+G_X[lo] universal lo-gating (10 X-rows); lo=F
  splits (_ vs letters); Q/q break lo-1 gating (hi-odd + lo-1); X-bit trend
  low-full, bit4 weak, bit5 tiny. G_X not separable (91/91 cross fails). L3
  keeps lo-1 gating, hi-splits +-16.
- Synth deaths: full degree-25 Lagrange, GF2 to quad,
  ROL/MUL/ADD/XOR/nibble/DAA/MULhi/DIV comps, XLAT chains, ADD-permute [moved
  to analysis-errors.md]. B16 zlib = random median [moved to
  analysis-errors.md].
- 64K global distance histogram (CRT, stat_disthist.json): chi2 68.3 on 63df,
  bin-0 at mean - uniform, no basin. Descent/pairs stripped (center useless,
  DOS saves ~20%); solver is pure sampling now. Skip rate 0.24% corrupt under
  load (tolerated). .BAT batches map 500/500 but throughput equals parallel-100
  (TPC-CPU-bound), so the bypass was reverted; sampling floor is ~100-180/s on
  4 workers. 10x needs the formula.
- DOSEMU2 backend for the TPC harness (tpdecomp/emu.py): JIT
  (`$_cpu_vm="jit"`), no KVM needed; self-contained runs (--Flocal_dir + -o
  inside the temp work dir, exitemu exit). Byte-identical to DOSBox-X on
  TPU/EXE/MAP/LOG/mixed-case//M/ mtime-pinned shapes (only delta: unpinned
  run-second stamps). Measured slower though: dosbox 64/s vs dosemu 13/s per
  100-batch, 0.2s vs 1.3s single - so dosbox stays the auto default, dosemu is
  fallback/override (TPDECOMP_EMU). tests/test_dosemu_parity.py pins the parity
  (slow).

# 2026-11-16

- Handover: a new agent session owns the checksum task from this entry on;
  earlier grind history above stays as record. Interface-checksum closed form
  FOUND for stored const-only interface: ck is rol-word-sequential over TPU
  bytes [hashtable..entry_pts) with the own 0x53 checksum word zeroed (h=0; LE
  words from range start; trailing odd byte dropped; h=rol16(h,1)+w mod
  0x10000). Verified 72/72 single-const uppercase fits (36 names, 1/2/3/4-char,
  values 0/1; scratch build/tmp/fit_data.json) and 115/115 saved const-only
  TPUs (adds empty f29c, 2-const order pairs AB/BA, renamed-unit CKV cases; all
  $D-, CKU/CKV, uppercase). Rationale (extended). Clue 1: single-const value
  weights were exactly 2 for the low word and 1 for the high word - the
  signature of a multiply-by-2 sequential walk over LE words, each earlier word
  doubled once more than the one after it. Clue 2: in 3-const units the middle
  value's +512 (bit 9) became +1 (bit 0) once a follower was present, an
  even-to-odd mapping a plain shift-multiply can never produce (even times
  anything stays even mod 2^16); rol16 by 1 can, and bit 9 plus 7 rols lands on
  bit 0 with 7 the exact follower-record word count - so the step had to be rol
  with word adds. Brute force of that step over TPU ranges then hit 56/72 (all
  odd lengths) on [hashtable..entry_pts) LE, and every even-length miss shared
  one trait (range length odd), so dropping the trailing odd byte instead of
  padding closed all 72 (this also explains len2 b3 invisibility: b3 is the
  dropped byte). The maintainer's standing brief (relayed after the find)
  expected a simple bitwise formula for era/application reasons -
  8086-compatible, fast staleness hash against outdated TPUs - which is exactly
  this shape (rol+add loop, no tables, no multiplies); the earlier grind
  ignored that constraint. Consequences: value parity is word alignment;
  filename/mtime/src/header invisible (outside range); order sensitivity and
  unit-name interaction are sequential-prefix effects; hash buckets are
  in-range so they contribute. Still open: lowercase/case term, digits, types,
  vars, procs/params ($D- stripped lengths vs stored bytes), $D+ param storage,
  uses clause, real-unit verification, held-out probes. Method note: prior
  grind fit source text directly (45 families dead); message-first fit over TPU
  bytes closed the stored part in under an hour.
- Stored closure extended (same session; closes the case/digit/type/var items
  left open above): interface range ends at full_hash when $D+ splits tables
  (else entry_pts); per-7.0-proc zero obj_type (info+1) plus debug link
  (info+6,7). Generalization hits: case 11/11 incl lowercase, digits/underscore
  8/8, types 6/6 and vars 5/5 incl $D+ pairs, no-param procs 4/4 incl order
  swap, single-proc params 3/3 incl func, $D+ single 2/2, $F pair same
  (interface far). Param lengths isolated as residual R = actual - H_stored:
  $D- stripped params leave no TPU trace (length-only pairs byte-identical
  outside src filename); $D+ param names live outside the interface range so
  $D+ residuals equal $D-. Clean laws (fixed names): 2-proc +0x400/char to
  len8, last invisible, content-free; N3 [3,1], N4 [7,3,1,0] (x0x400); N4 pair
  +0x4000; count2 +8/char with redistribution identical and swap-free; follower
  slopes k=0..4 reproduce prior values; N3 third-name R/S no effect. Open: N5+
  early singles messy; Q5 slope 0x1D0 here vs 0x210 prior (re-measure pending);
  N4 third-name R/T small effect vs N3 last-name none (controls pending);
  length-entry serialization (plain insertions 63/63 miss, word-addition splits
  slope/base - minimal hint requested); uses clause; real-unit verification;
  held-out probes.
- $D- line-count gap closed in solver (same session): $D- line info stores
  total source lines (6-byte 00 00 00 00 XX 00, outside hashed range; +1 quirk
  observed on single-data-decl minimal units); reconstruct's body comments and
  blanks inflate the total while compact original sections undershoot it, so
  the solver now strips to minimal (keeping directives), condenses section
  headers or pads blanks to the original count, and strict-verifies zero diffs
  ($D+ untouched, absolute tables already match). Held-out proof: 5 fresh
  synthetic units (new names, unseen combos, multi-param, mixed const+proc,
  empty with blank) all byte-perfect incl a length collision (2,8) vs TRUE
  (4,2) with identical bytes; pinned by tests/test_dosbox_heldout.py (2.25s).
- TPL sweep (same session): all five TPL units are $D-; PRINTER newly proven
  via reconstruct_solved (no tunables, $D- pad path, strict 0 diffs, 1.1s);
  SYSTEM bounded attempt blocked at compile (TPC demands SYSTEM.TPS for unit
  System - reconstruct/harness gap, TODO stretch note covers it, solver not
  attempted); CRT re-run green with new code (25s, warm memo); DOS re-run timed
  out at the 600s cap on sampling luck (seed 0 cold, best dist 1; prior 430s
  byte-perfect proof stands); OVERLAY solver and integrated regressions green
  (1.00s/1.21s). Fallback complete: universal $D- fixer verified (synthetic 5/5
  strict plus real PRINTER/OVERLAY/CRT, prior DOS proof). Remaining for the
  full formula: length-entry serialization (R laws plus near-miss evidence
  banked; N=33 needs the exact rule, cell mapping is infeasible), $D+ debug
  reading (TODO parked), uses clause.
- $D+ TRUE names read, not solved (same session): $D+ stores unchained 0x51
  param records in file order past the interface range
  (probes/py/dbgparam_probe.py green: D1/D2 exact, zero false positives); the
  solver now reads them (tpu.read_debug_param_names), skips length search ($D+
  tunables empty), and asserts checksum-correctness (H6 synthetic: ck matches,
  5 absolute-table bytes differ). $D+ table layout stays open (TODO); all real
  TPL units are $D-.
- Checksum CLOSED FORM complete (same session): follower word = run over
  source-preceding decls - each proc param adds (namelen+3), each ^T anon-type
  in types/var sections adds (target-namelen+3); F_0 live (sum of ^Ts before
  first proc, else 0); strips obj/ct-external-bit/ck hold; rol16 stream
  unchanged. External procs (all real-unit bodies, $L linked) hash code_type
  with bit 0x08 cleared (else live); inline asm and assembler bodies need no
  handling. Proof chain: OVERLAY hit via ct-strip (7 procs); CRT hit (20); DOS
  missed until TextRec.BufPtr ^T isolated via DOSCOPY clone bisection (DTR
  miss, FileRec/consts/var live) and C=10 induced in situ (DP2 joint map,
  DOSCOPY + DOS exact). ^T law: targetlen+3 each, additive (V5 19=10+9),
  positional-cumulative (BPTRMID (0,14) hit; types-after-procs F_Q=4); ^T
  params/results and ^anon-target illegal syntax (no rule needed); predefined
  targets count (V10B 7=len(Byte)+3). Method scars: Fp=0 slices are weak-hash
  aliases (slope-(-2) sum lines, +384 echoes); single-search hits need
  joint-map replication; Namer L=3 bug faked a scale breakpoint (L15
  off-by-one). Absolute predictions: DOS e727, CRT d5e2, OVERLAY 553a all
  exact. Open: wire into solver (TODO); $D+ followers are debug offsets (BPTRD
  574/600, separate mode); TP 5.5 untested.
- Closed form wired (same session): tpu.caret_sites enumerates ^T spellings
  (record field, array elem, var, typed const, named P = ^T, file of ^T;
  anon-desc signature scan plus 0x0d08 branch; declines
  unresolvable/out-of-record shapes) and tpu.predict_interface_ck scores any
  length vector with zero compiles; solver tries one baseline build then the
  closed form, falling back to batched Oracle sampling on decline, and still
  Oracle-verifies every hit. Proved: 135/135 saved cells plus DOS/CRT/OVERLAY
  absolute; ^T edges closed (^T in proctype params illegal, anon-record fields
  0, file of ^T aliases pointer kind (FILEOF C=7) while file of named-pointer
  stays file kind (FILEOF3 C=7, use-vs-spelling), forward targets count, impl
  ^T out of range, $D+ live-follower miss keeps $D+ parked). Tests:
  test_cksum_closed (fast pins), K_PTR* absolute batch, heldout H7 (^T e2e,
  0.9s). Scars: selfmap keys are self-ptrs not infos; K_PTRCONST broke DOS 8.3;
  _pad_dminus cannot condense multi-line records (H7X needed pad-friendly
  blanks).
- Solver now batched plus CLI byte-perfect default (same session): tpu.CkScorer
  scores thousands of length vectors per numpy batch (~60us/vec, scalar
  fallback without numpy); solver sampling runs through it (DOS byte-perfect in
  5.5s, was 430s Oracle). CLI TPU input sets the existing solve_checksums flag
  by default (gated to 7.0 with toolchain present, 120s budget threaded through
  reconstruct(); --no-solve forces the plain path); test_cli_tpu pins OVERLAY
  byte-perfect.txt plus the flag. Usage: de.py U.TPU -o U.PAS (byte-perfect) or
  --no-solve for plain; API: reconstruct_solved(data, name) or solve flag plus
  reconstruct().
- Bundle units relay onto TPU line tables (same session, exigent
  TODO done): tpunames.tpu_line_tables matches neighbour TPUs to
  unit paragraphs and keys each decodable $D+ record by the name
  unit emission uses for its span (entries map, else PXXXX, no
  guessing on ambiguity); project.py threads it through all five
  reconstruct_linked_unit emission sites (jobs, serial, merged,
  padded, partial), so bundle bodies reflow exactly like standalone
  TPU emission. BOMBKI: 12+33+1 records map (PRZEDM/SWIAT reflow,
  MONSTRA's single declines), byte-perfection proof still green.
  Scar: relay-packed lines
  plus rename expansion tripped _wrap_long_lines' hardcoded 120
  search cap on a legal 127-col literal line; the window now runs
  to the limit. Pins: test_tpu_line_tables_relay_bundle_bodies.
- OTCHLAN grind: lone mem inc/dec row plus two stale pins retired (same
  session). attempt_incdec (unit engine, last in chain) spells lone
  `FE/FF /0//1` on width-matched named cells as Inc()/Dec() (probe
  ARTOPB green both toolchains, vision_incdec.md); 110 sites convert
  (OTCHLAN 47.8/50.4/45.8/53.2%), for-counts unchanged, link still 0
  diffs. Main-block twin deferred (its only candidates are for-fuse
  steps; guard design kept in the vision Gap). Stale pins: [1..40]
  yields to the probed [1..39]+absolute vision_absoverlay layout,
  and P55CA A2: Word yields to the measured-Integer kind vote (TPC
  identity S3/S4 would reject a Word slot against an Integer
  actual); both contradictions resolved toward the green side with
  byte-perfect links intact. Suite: 790 passed, only pre-existing
  test_dos_unit_bundle_annotates_code_match red (fails on base).
- Suite tiers plus MAP harvest fix (same session): compile_all dropped
  DU.MAP (91d32ed kept a break that now exits the ext loop; TPC emits
  the MAP, the collector never read it) - one-line fix, and it also
  re-enables ledger init-repoint relink (mmap2 was always None).
  Timed full run (792 green, 18:17) showed the cost is bundle rebuilds,
  not emulation: link_ratchet 379 s, digiwarr analyse 160 s, OTCHLAN
  game-site pins about 15 s each. New tiers: default pytest is the core
  gate (731 tests, 2:14, `-m "not extra"`), heavy tests carry `extra`
  (61 tests, `-m extra`), `-m ""` runs everything. Byte-perfect game
  pins stay core; the DIGIWARR file goes extra pending the 160 s
  analyse investigation (TODO).
- Shared bundle fixtures kill the repeated rebuilds (same session):
  22 tests rebuilt identical bundles locally (OTCHLAN plain 7x and
  census-path 9x at 15 s each, BOMBKI tpu_dir 5x at 8-13 s). Two new
  session fixtures (otchlan_census_bundle, bombki_tpu_bundle) plus
  the existing otchlan_bundle cover all 22; census users keep the
  serial census path, plain users the parallel one, pins keep local
  verified builds by design. Converted set: 22 passed in 68 s (was
  about 350 s); core still 731 green in 2:18. Untouched heavies stay
  inherent: ratchet builds three verified bundles, CLI tests run
  distinct flags, DIGIWARR analyse is one 160 s call (TODO).
- Why de.py breaks on System.TPU (same session): reconstruction is
  fine (--no-solve emits 505 sane lines in 0.2 s); the crash is the
  solver path's TPC rebuild. _pad_dminus compiles the emission to
  strict-verify the checksum, but TPC reserves the unit name System:
  a trivial `unit System;` fails Error 15 File not found
  (SYSTEM.TPS) while identical `unit Systex;` compiles, and a
  staged empty SYSTEM.TPS only moves it to Error 72 Unit file
  format error. No genuine .TPS exists in tools/ or corpus/, so the
  rebuild can never succeed and `assert blob is not None`
  (tpu_solver.py build) kills the CLI with exit 1. Blast radius is
  direct System.TPU input with default flags only (EXE path and
  heldout never call the solver with that name); build() also
  hardcodes the 7.0 toolchain. Fix direction, not implemented: skip
  the TPC rebuild for uname System and return plain emission.
- System.TPU decompiles via the Systex alias (same session): the
  solver path verifies compilability on unit Systex (same length,
  line tables unaffected) and skips every compare (measured: the
  name feeds the interface checksum, SYSTEX 0x5c30 vs SYSTEY 0x350,
  so no renamed build can verify); the solver itself is skipped
  for System (target unreachable). Emission keeps `unit System;`
  plus a trailing exceptional-case note (trailing: a leading line
  would shift $D+ numbers); verify reports the alias instead of
  "does not compile". The alias check then caught four genuine
  emission bugs, each fixed where only failing output changes:
  0-byte const blocks (`array[0..-1]`) became floating comments,
  referenced-but-undeclared standins (P164/P165, proc-less block 7)
  get carved db-stub bodies, branch labels now precede call/jmp
  items (tail-shared exits), and unspellable branches (numeric
  targets, prefixed jcc, 286-only encodings in non-$G+ units) fall
  back to db. de.py SYSTEM.TPU exits 0 on TP70 and TP701 with no
  byte claim; pins: test_system_unit_verifies_through_alias,
  test_cli_system_reports_alias_note. Core 733 green in 3:00 under
  load (sibling session's emulator/compiler; gate paths unchanged).
- OTCHLAN grind: frame operand rows. The ARTOPL/ARTOP probe
  matrix banked frame spellings for word cells, and five
  unit-chain rows landed on it: self add/sub (`mov ax, M;
  inc/dec ax; mov M, ax` -> `V := V +/- 1`, 32/32 incl. 2
  value params), word zero (`xor; mov` -> `V := 0`, 25 sites,
  adjacent-slot pairs decline for LongInt halves), word const
  (C7 -> `V := C`, +78 Pascal), byte-to-word widening (xor
  shape -> `W := B`, byte-only after the Length twin broke
  the link on an undeclared dst and was reverted), and word
  copy (`mov ax, S; mov D, ax` with a frame side -> `D := S`,
  19 sites). DIGIWARR follow-up: C7-imm0 word stores are never
  compiler output (new longzero_probe.py battery: single-word
  zeros take `xor; mov` on both toolchains, G+ or not; only
  LongInt-const halves spell C7-imm0), so all const arms
  decline imm0 to BASM (20 ledger diffs -> 0). For-counts
  identical throughout, OTCHLAN link 0 diffs. Pins:
  test_word_self_arith_spells_self_add,
  test_word_zero_local_spells_zero,
  test_word_const_frame_spells_const, test_byte_widen_spells_widen,
  test_word_copy_frame_spells_copy,
  test_c7_zero_word_store_stays_basm. Validation hygiene:
  compare base/new under identical env (missing TP701_DIR flips
  stock demotion). Pre-existing flake (not this work):
  test_direct_tpu_rebuild_matches_modulo_build_stamp fails ~1/30
  runs on a stamp-byte collision; rerun green.
- OTCHLAN grind: ifield record-field rows. Index setup plus
  a scaled-record consumer spells `T[i].F` forms (T581/T582
  pin the word battery, T583/T584 the byte one): zero-store
  (15 sites, stride-4 and stride-15 incl. an adjust
  counter), word if/goto twins (2 ifs convert; the goto
  twin's 11 commits prune on BASM targets until targets
  convert), word read (2 param-counter sites), and byte
  if/goto/const (15 statements on stride-34 G31EA, incl.
  and-chain folds and body cascades). +55 Pascal, -262 asm
  overall. Converted targets let db-jumps resolve to Pascal
  labels and nested ifs fold into and-chains; goto ratchet
  92->98. One transient wart: splitting a run over a
  forward edge strands two `jne @L65AB` to db (bytes
  identical). For-counts identical, ledger all rows 0
  diffs. Pins: test_ifield_zero_store_spells_zero,
  test_ifield_word_if_spells_if,
  test_ifield_word_read_spells_read,
  test_ifield_byte_field_spells_byte. Core 743 green.
- OTCHLAN grind: byte-table adjust arms (same session).
  A single `add ax, K` in the index setup spells
  `T[C + K]` (BTCA battery in bytetable_probe.py, both
  toolchains; +1200 folds to one add, so double-adds
  stay out). Arms on the store/goto/if rows via a new
  shared loader (plain shapes unchanged). 7 sites
  convert (0D57's one fusible cmp, 17C6's two stores
  plus four and-chain folds); +2 Pascal (folds merge
  nested ifs), -47 asm, for-counts identical, goto
  count steady at 98, ledger all rows 0 diffs. Two
  0D57 twins decline in check_then_body (escaping
  loop-entry jump), four goto sites prune (BASM
  targets). Pin: test_byte_table_adjust_spells_adjust.
  Core 742 green, BOMBKI smoke 9.2 s (100.0% pas).
- DIGIWARR perf: reconstruct 5.6x faster. cProfile ranked
  per-call rebuilds first: expr_names rebuilt per span (12.8M
  _var_text) and span_set/ret_of rebuilt per helper call went
  to unit-scope memos (318.7s -> 105.6s); _emit_span's per-flush
  32K-entry names dict got hoisted and the _no_carve retry
  reuses pass 1's harvest (inputs verified carve-independent)
  (-> 76.8s); the pad re-decode rents the main emission's span
  outcomes and the span snapshot sorts strings after filtering
  (-> 56.5s). Bundle bytes identical throughout
  (sha 7c87b814c15d8f69), core 743 green. Sampling (py-spy,
  subprocess-aware) shows a flat top post-opts (nothing above
  6%). Killed in passing: parallel-census restructure (no gain
  - census cost is collect_partial). 1A2A's retry trigger
  root-caused (lone skipped Text cell empties its per-owner
  record block) and parked as grind. Rewrite evaluated: PyPy
  4x slower; full-port ceiling ~4x further; verdict: stay in
  Python (see TODO).
- Rust rewrite approved, M0 landed. Incremental PyO3 port,
  hot-first, oracle-gated per slice (docs/rust-porting-todo.md): PyPy
  rejected (measured 4x slower), C kept for narrow kernels.
  M0 is Cargo/maturin scaffolding, the _accel shim with its
  TPDECOMP_RUST kill switch, differential accel tests,
  bench/ (reconstruct wall + sha, per-call microbench),
  and a CI dual-mode core gate. The first twin
  (word_const) stays unrouted: the microbench proves
  sub-us bodies lose to FFI (~1.5us per Rust call vs
  ~0.23us Python), so it serves as canary/pattern only;
  production routing starts with M1 batched matchers.
  Core 747 green both modes, bundle sha
  7c87b814c15d8f69 both modes, wall unchanged.
- M1 string/arm family: 34 twins ported behind SpanView +
  ProbeCtx with 70+ differential tests (corpus sweeps over
  all three games plus hand hit/miss/edge batteries and
  crash-equivalence pins); audit proved the closure pure
  (no stores/raises/globals, HelperShape.name only, no map
  iteration, integer-only). Per-function microbenches
  routed 5 entries, but the wall measured routing at
  -8..-14% (Rust 33.3-36.6s vs pure 30.7-32.1s medians):
  per-call FFI (~0.9us) plus per-span view build (~1.6us
  per insn) cannot amortize against sub-microsecond
  bodies, so all call sites were reverted to Python and
  the twins stay tested-but-unrouted for batch/vertical
  consumers. The porting read exposed `insns[pos:]`
  slice copies in lea_str_assign plus 3 char-operand
  sites; fixing them in Python gained ~10% wall both
  modes (40.9s to ~36s medians), landed as its own perf
  commit. Stop rule fires on the M1 Rust delta (~0%).
  Core 820 green both modes, sha 7c87b814c15d8f69.

# 2026-11-19

- S1a landed: disasm.py fully ported to Rust (223 nested
  twins in src/s1a.rs, test-only probes, no call-site
  routing). Seventeen batches, each differential-tested
  against the corpus (three-game sweeps plus hand hit/miss
  batteries, crash-equivalence pins, raise-behavior pins);
  full suite 471 green. Landed as one subject commit on
  dev and pushed. Remaining disasm surface is decode
  infrastructure only (_disassemble_cached, sweep_until,
  disassemble), deferred to S1b bridges. Next: S1b (156
  unit span rows in table order + _drive_scan loop +
  subsystem bridges, atomic flip under the ledger/oracle).

- S1b row audit (unit span engine): S1 is unit_reconstruct
  ._span_shapes (lines 3374-15183) driven by _drive_scan
  over a 156-row (name, attempt) table (reconstruct.py
  holds a separate 12-row main loop: later slice). 158
  attempt_ fns (9.6K LOC), 43 nested helpers (1.7K), ~35
  module-level unit helpers plus a reconstruct text
  subset. Bridge is one call per span: read-only
  instructions plus 42-field ctx in; Option[_SpanShapes]
  (13 sink fields) plus 6 ctx write-backs out (frame_ws
  and param_temps subscripts, allow_for flag, and the
  order-sensitive chain_temps/i_minus/vsink appends, so
  spans sharing a ctx stay sequential). Rows read found
  heavily, so row tests use lockstep replay: rebound
  Python row closures versus Rust rows with verdict plus
  found comparison after every commit step, then span and
  bundle-sha gates for the atomic flip.

- S1b-0 landed (span-engine models plus lockstep harness
  plus 3 pilot rows, all green). Corrections to the audit
  note above: _SpanCtx carries 50 fields (not 42), and the
  write-backs are 6 order-sensitive sinks (frame_ws[0] and
  param_temps[k] subscripts plus chain_temps, vrelax,
  vsink, i_minus appends/extends); allow_for is copy-local
  under the rtl-unsafe prologue replace and writes back
  only on the plain path. Row verdicts are next, skip,
  abort, or (commit, stop) (no None/False protocol);
  _soften_abort demotes vetoes inside, _rolled_back
  truncates found.order outside, and the tail can recurse
  the whole scan once (allow_for retry). The harness
  captures 62 live span calls (47 plain plus 15 soft
  retries) from 3 BOMBKI TPUs, replays each through an
  AST-instrumented _span_shapes that returns its live row
  closures, injects the pre-row Python state into the Rust
  LockstepEngine, and compares verdict, full found (values
  plus per-sink key order), consumed, and all 6 sinks
  after every ported row: bytefed_if (2940 steps, 15
  commits), long_if (2924 steps, 4 commits), len_if (2925
  steps, 0 corpus commits, pinned by a hand span instead).
  S1a twins take native types, so rows call them with no
  Val tax; span-fixed maps are prebuilt once per engine.

- S1b-1a landed (16 L0 leaf helper twins plus
  param_slot_name, 23/23 green with the lockstep suite).
  _real_literal runs over exact big rationals (num crate
  f64-exact target, exact decimal parses, exact
  power-of-two unit) with a re-spelled Python .g format;
  20K seeded fuzz plus targeted extremes match, including
  the longest-digit .f winners. Twin bugs the
  differentials caught: a 2**43-for-2**39 divisor typo,
  the abs-only unpack crash scope in _move_buf_text (plus
  its ValueError/TypeError split by segment type and the
  infallible {} offset), and retry-carried entry memos
  (later span calls reuse the earlier call's memos, so
  the memo twins cover preset and fresh paths).

- S1b-1b landed (_param_arg_text plus _pas_string_literal,
  29/29 green with the S1b suites). Arm mining over 203K
  corpus calls showed bytecell/frmart/lea/longint/pushmem/
  wordimm/pushds-value/pushcs live but zero sink appends,
  zero kind votes, and no push-bp/word-mem/str-table
  reaches, so 8 hand fixtures pin those (V- relax both
  arms, the var vote, push-bp, word-mem, LongInt imm,
  Boolean, and a DIGIWARR-mined str-table shape) plus 2
  real-span pins (push-cs order noting with dedup, push-ds
  value). Twin bugs caught: Rust from_str_radix rejects
  the 0x prefix Python int() accepts (all bracket parses),
  and a raw-string line-continuation silently poisoned two
  text patterns.

- S1b-1c landed (14 L1 helpers plus _array_element and
  own_name, 45/45 green with the S1b suites). Corpus
  spans carry no record/table/pointer layouts, arrays,
  slots, or frame locals, so a hand layout battery (lo 0
  and 1 record tables, word/pointer/string table
  layouts, pointer cells, array kinds) pins every twin;
  real_const/real_reg_leaf also sweep the span code.
  Model fix: record_layouts values are RecordLayout
  (tuple plus lo), and the mirror dropped lo - now a
  RecordLayoutMirror converting the tuple plus a
  default-0 lo attribute. Twin notes: str_table parts
  drop their tag (twin takes the five live fields),
  frame_array int() garbage and ptr_table zero strides
  decline instead of raising (both unreachable from the
  carver/arms), and non-string word_ref tags miss both
  branches exactly.

- S1b-1d landed (L2 plus the ifield cycle pair plus the
  int/long/real leaf cluster plus _computed_text and
  _render_write, 62/62 green with the S1b suites; the
  S1b-1 module-helper closure is done). Corpus spans
  carry no Real-helper calls, so hand Real programs pin
  the parse fixpoint (leaf, fed splice, const combos,
  compare, truncx blade) and a 20-kind write-group
  battery pins the renderer; STANDARD_FILES is
  bundle-global mutable (reconstruct_unit rewrites it),
  so the bridge reads it live per span and the test pins
  it. Twin notes: nested ifield parts hardcode width 2,
  malformed array: kinds and zero strides decline
  instead of raising (both unreachable from the
  carver/arms), and panics inside matcher calls map to
  the original's except-None arms.

- S1b-2a landed (17 small nested helpers as engine
  methods with nest lockstep tests, 21/21 green with the
  row suite). The capture now also returns every
  span-level nested closure; row-nested fns (slot_of,
  want_depth) test through their extracted source.
  Prologue hoists (span_set, ret_of, ret_plus,
  helper_names) build eagerly in Engine::new through
  the memo twins, and the Real-parse cache fills lazily.
  FINDING (latent upstream, port preserves it):
  _frame_upcase_text calls a global upcase_text that
  does not exist (only the upcase row imports it
  locally), so its byte-cell path always raises
  NameError; a global-load audit found the same class
  in two row paths (the mark quirk, _random_head).
  Unreached on corpus spans (no frame byte cells), but
  fatal where reached (no guard at the span callers).
  The twin panics with a SpanNameError marker the probe
  and bridge map back to NameError with CPython's
  message. Suggested upstream fix: a module-level
  upcase_text import (behavior-changing: crash becomes
  converted output, so it lands separately, gated).

- S1b-2b landed (8 medium nested helpers: temp slot
  honesty, pointer cells, indexed upcase commit, ifield
  compare heads, random limit/tail/sink texts,
  bool-call resolution; 86/86 S1b green). The engine
  caches one M1 ProbeCtx at build (all inputs
  span-fixed) for the str-expr twins; every pos-taking
  probe now guards its range (IndexError parity, split
  by whether the twin declines or indexes past the
  end). The random tail twin takes the ArithOp enum
  directly (producer shapes are 1-3 tuples, parsed
  leniently in the probe).

- S1b-2c landed (alloc element/shape, loop_ok, param
  cond text, real stores, else tails, or chains; 37/37
  nest+rows green). Twin notes: the new-shape lcall
  precedes its stores (GetMem returns the pointer, then
  the table element stores it); param immediates ride
  BigInt (unbounded like int(), with the negative-Char
  ValueError documented unreachable since Capstone
  renders immediates unsigned); or_chain_ok takes its
  stop unclamped with a probe-side IndexError past the
  end.

- S1b-2d landed (calldef chains, index text over Val
  trees, far-then bodies, longexpr text over native
  LongNode, funccall delegated to the S1a twin over a
  cached FunccallCtx; 495/495 S1b+S1a green, closing
  S1b-2). The S1a twin already covered
  _longexpr_funccall, so the engine reuses it instead
  of duplicating 91 lines; its FuncCall args went from
  &'static to owned Strings for probe construction
  (S1a suite re-greened). Rows port small-to-large
  from here (dispatch keeps table priority); the write
  row will need small From converters between S1a's
  matcher-side WriteGroup/MoveBufTarget enums and the
  render-side ones.

- S1b-3a landed (first 15 rows by size, 18/156 with the
  pilots; 7/7 rows green). Corpus lockstep commits 7 of
  the 15 (num_if, write, word_zero, word_copy,
  byte_self_arith heavy; bytefed/long_if light); 10
  hand commit fixtures pin the rest (alloc shapes,
  matcher-battery copies/div/mod/move/fillchar,
  randomize, a Real compare). Matcher-to-render
  conversion lives in From maps (S1a WriteGroup and
  MoveBufTarget to the render twins).

- S1b-3b landed (next 15 rows, 33/156; 7/7 rows green).
  Corpus commits only repeat_bool_far and random_sub of
  the batch, so 13 hand commit fixtures pin the rest
  (matcher-battery shapes plus a padded long-body
  repeat for the shortenable gate). Fixture lesson:
  hand spans must use contiguous addresses (one
  matcher derives byte length from address spans, so
  gapped test addresses corrupt it); branch raws must
  encode the branch_target the test claims. The
  expr_stmt dispatcher bridges native-to-Val for its
  expr_store text twin only.

- S1b-3c landed (next 15 rows, 48/156; 7/7 rows green).
  Corpus commits long_arith, near_call, and read_int of
  the batch; 12 hand commit fixtures pin the rest
  (alloc/halt shapes, ifield and str-eq compares, read
  arms, pointer assign/source, repeats, frame copies).
  Process note: bulk regex edits must apply in reverse
  offset order (one forward pass spliced lines and cost
  a repair cycle); twin notes: str_eq_cmp passes its
  defaults (local False, no segment) exactly, and the
  str_table_eq_cmp twin reads names only from the
  cached probe context.

- S1b-3d landed (next 15 rows, 63/156; 7/7 rows green).
  Corpus commits word_arith, or_ands, random_add, and
  long_expr of the batch; 10 hand commit fixtures pin
  the rest (ioresult pairs, ifield-word, ptr store,
  random cond, read arms, word arith, assign, long
  sub-call, str repeat). or_ands_text and its guard
  maps are new S1b twins over the native OrGuard site
  (OrGuard grew Clone); str_eq target and ifield
  lengths come from matcher-decoded raws, so fixture
  branch bytes must encode the claimed targets.

- S1b-3e landed (next 15 rows, 78/156; 7/7 rows green).
  Corpus commits repeat_or, random, or, and arith_if;
  11 hand commit fixtures pin the rest (byte widen,
  delete, upcase, long far-then from probe bytes, the
  random pair, read arms, string eq/assign, divmod,
  plaintable write). Row twins reuse the S1a
  _longexpr_funccall twin through a cached FunccallCtx.

- S1b-3f landed (next 15 rows, 93/156; 7/7 rows green).
  Corpus commits num_or and repeat_near only; 13 hand
  commit fixtures pin the rest (param goto, eof goto,
  frame string compare, char-element compare, ifield
  const/zero/goto rows, far string assign, byte/word
  table store and goto, word zero/self). The landed
  repeat_or twin carried an unfaithful failed-flag
  hack in its cond loop (a lone unrenderable test
  committed instead of falling through); fixed to the
  plain break. Table names can differ from attempt
  function names (far_store row), so batch counting
  now keys on the dispatched table names.

- S1b-3g landed (next 15 rows, 108/156; 9/9 rows green).
  Corpus commits repeat_arith, byte_const, and
  arith_far; 11 hand commit fixtures pin the rest
  (byte/word table if and read, open, ifield word
  read, local or-repeat, bool call if, if-delete,
  call result, pushed-trunc long, string or-repeat).
  Two latent upstream defects found and pinned:
  attempt_ptr_empty never commits (the matcher
  reports an instruction count but take walks bytes,
  so stop always lands mid-arm), and
  attempt_bool_call_if raises NameError on a crossing
  span (mark is defined only in sibling helpers); the
  twins preserve both bit-exact, and the lockstep
  step bridge now maps span NameError markers back
  to NameError. Twin convention recorded: parser
  calls wrap in catch_unwind exactly when the
  original wraps in try/except; raw[0] indexing
  stays a direct index (never first()) to preserve
  the empty-raw crash.

- S1b-3h landed (next 15 rows, 123/156; 9/9 rows green).
  Corpus commits bare_goto and if_else_near; 13 hand
  commit fixtures pin the rest (indexed ptr store,
  blockrw, real trunc, indexed assign, ioresult
  check, pair repeat, word table store, byte table
  goto, far call result, empty-or, bool call or,
  trunc store, frame random). StrOperandArm bridging
  factors into an operand_side_text helper shared by
  the pair rows.

- S1b-3i landed (next 15 rows, 138/156; 10/10 rows
  green). Corpus commits trivial, far_and, and
  str_eq; 11 hand commit fixtures pin the rest
  (ioresult near, word table sub, str pair, val,
  for global, random call arg, indexed char
  compare, pair or-repeat, callres, trunc selfop,
  trunc pushleaf). Third latent upstream defect:
  attempt_random_index never commits (it calls the
  never-imported _random_head inside its own
  try/except); the twin returns Next outright, with
  a dead-shape pin. Engine grows prebuilt
  entries_hm/sigs_hm views for trivial_call, and
  the Found.fors mirror takes Option slots so the
  for row's Nones round-trip.

- S1b-3j landed (next 8 rows, 146/156; rows green).
  lea_assign, param_call, real_trunc_arith,
  random_arith, readln, param_copy, chain_arg_call,
  real_trunc_pushop; 7 hand commit fixtures pin the
  corpus-silent ones.

- S1b-3k landed (final 10 rows, 156/156; rows
  green). goto, case, char_arg_call, str_num,
  word_const, for_local, expr_call, incdec,
  expr_chain, for_byte; 8 hand commit fixtures pin
  the corpus-silent ones. The cases converter moves
  to the 5-tuple (chain, end, header, arms tuple,
  else) shape so case arms round-trip as tuples.
  All 156 table rows are dispatched (plus the
  non-table attempt_mixed_chain_call helper).

- S1b-F1 landed (pool_statement_lines plus
  run_pool_lines twins with differential tests).

- S1b-F grind (loop, tail, bridge, atomic flip,
  ledger; drive/tail/bridge written, flip on). The
  scan loop ports as a TABLE-order table scan plus
  the post-scan tail gates in src/s1b_drive.rs; the
  bridge crosses once per span (ctx in, shapes plus
  sink write-backs out) and _span_shapes_fast
  routes the three convert_span call sites through
  _accel.try_span_shapes. The span ledger
  (tests/test_s1b_flip.py) replays the 62 BOMBKI
  spans in both soft modes through the Python
  driver and the Rust bridge and requires
  identical shapes plus ctx sinks. OTCHLAN
  bisection (TPDECOMP_JOBS=1; fork workers
  otherwise swallow hook state) found two twin
  bugs past the ledger: from_str_radix rejects
  the 0x prefix that Python int(x, 16) accepts, so
  a 0x-prefixed frame disp missed where the
  original hits (param_call miss; fixed by
  stripping the prefix, with a regression
  fixture), and chain_src_text had no
  farray arm so a Copy threaded through a bare
  append over a scaled frame-array element stayed
  Next (fixed with an expr_chain hand fixture
  sliced from OTCHLAN span 178). Span 170's repr
  digest wobble is the known benign crossed-set
  order artifact (== passes). BOMBKI and OTCHLAN
  --only-main outputs are byte-identical Rust vs
  pure (TPDECOMP_RUST=0; note a bare TPDECOMP_PURE
  var toggles nothing). Suite cost note: the
  lockstep pilot loop runs ~1ms per row-position
  (~212K iterations over the corpus spans, almost
  all in per-row full-model sync/found
  conversions), so test_s1b_rows.py takes ~219s;
  the bridge itself is fast (the 124-span ledger
  runs in ~7s). Gates: core suite green in both
  modes (Rust 1323 passed in 22:02, pure 1321
  passed plus 2 by-design Rust-required skips in
  19:03; 62 heavy-tier deselected each way).
  Wall (median-of-3 back-to-back --only-main):
  BOMBKI Rust-debug 5.31s vs pure 5.54s, OTCHLAN
  Rust-debug 17.04s vs pure 13.82s; release
  closes it (OTCHLAN 13.29s vs 13.82s, BOMBKI
  4.7s vs 5.54s), outputs byte-identical in all
  profiles. The debug gap is profile overhead,
  not algorithmic: per-span bridge cost is ~ms
  against a seconds-scale decompile.

- S2 audit (2026-11-20): the planned main-body engine
  slice is cold - _body_items measures 0.17s cum over
  4 calls in a 35.8s serial OTCHLAN --only-main profile
  (0.5%), 0.37s on BOMBKI - so S2 redirects to the
  per-span sweep family by the profile-order rule. Heat
  ranking (OTCHLAN cum): span_shapes S1 bridge 10.6s,
  _scan_span_job/convert_span 6.8s (all inside
  convert_span), _split_statements 3.0s,
  _pre_entry_items 2.7s, Capstone disassemble 2.3s,
  _var_items 2.2s, _unit_caller_shapes 1.7s. Inside
  convert_span (15.3s over 306 calls) past the 10.6s
  bridge: sweep_frame_caps 0.95s,
  sweep_string_op_depths 0.96s, sweep_frame_bufs 0.52s,
  sweep_callarg_strings 0.42s, sweep_val_word_depths
  0.16s, sweep_frame_chars/files/untyped/arrays the
  rest (~3.2s total; BOMBKI sweeps total 3.0s vs 0.37s
  body). The 9 instruction sweeps (~430 lines) share
  one call site (the convert_span sweep block), take
  small inputs (insns plus helper/starts/rets/paragraph
  maps), return small maps/sets, and call only S1a/M1
  twins plus _block_file_key/_block_recsize_span/
  nested note closures - so the slice is one bridge
  call per span with heavy twin reuse and no ctx
  behemoth. Per-unit data sweeps (string_capacities,
  record_tables, buf_offsets: 1000s of lines, ~1.5s)
  stay a later slice; _body_items is deferred
  indefinitely as cold.

- S2 landed (2026-11-20): the 9 per-span sweeps plus
  _block_file_key/_block_recsize_span as nested twins
  over S1a/M1 matchers (src/s2.rs), test-only per-sweep
  probes, and the sweep_bundle bridge (one FFI crossing
  per span, SWEEPS-order 9-tuple) flipped into
  convert_span behind _accel.try_sweep_bundle (clash and
  block-result lines stay shared in Python). Epoch
  differentials capture 316 convert_span sweep inputs
  across BOMBKI/OTCHLAN --only-main runs (serial,
  pure-mode capture since the flip starves the oracle
  hooks) and replay all 9 plus the bundle (11/11
  green). Twin notes: str_expr_tail/lea_str_assign
  native enums destructure by Chain/Lea kind for the
  lea-only gates; the string_op assign arm is the
  SOURCE (pair[0]); MoveBufTarget::Addr only (Abs is
  the non-int case); count*size rides checked_mul with
  overflow-is-skip (huge fails the 65520 gate);
  sweep_table_bounds scope threads as a Main/Other tag
  (the tuple tag never equals "main"); the caps
  closing re-pop loop is dead (bad entries pop at
  note time). _partition_frame_locals sorts every
  sweep input, so HashMap/HashSet outputs are safe.
  Identity: BOMBKI/OTCHLAN byte-identical Rust(S1+S2)
  vs pure, pure output stable across the edit. Core
  gate green both modes (Rust 1334 in 24:18, pure
  1332+2skip in 21:54).
  Release wall (loaded host, wide spread): BOMBKI
  4.45 vs 5.54s pure, OTCHLAN ~14.0 vs ~15s pure;
  debug shows the double insns conversion (S1 and S2
  bridges each convert per span) - a shared span
  mirror or a fused sweeps+shapes bridge is the
  known next optimization.

- S3 audit (2026-11-20): per-unit _unit_caller_shapes
  slice. Tail ranking by value ratio: caller_shapes
  (~180-line closure incl. _chain_push_total,
  _skip_pushed_args, _walk_stop for ~0.7s) beats the
  splitter (~675 lines plus in-place _Line mutation
  and a progress callback for ~1.4s), _var_items
  (~1300 lines, single call, ~1s), and _pre_entry_items
  (~1950 lines, ~1.1s - rejected as oversized). The
  slice is one bridge call per unit over bodies plus
  caller streams; the pops closure inlines as maps
  (unit_rets, pre_rets, helper pops, paragraph,
  system_seg), so no callback crosses FFI. Caveat:
  bodies re-convert every span's insns (third
  conversion per span after S1/S2) - the shared span
  mirror keeps growing in value.

- S3 landed (2026-11-20): _unit_caller_shapes plus
  _chain_push_total/_skip_pushed_args/_walk_stop as
  nested twins (src/s3.rs) over the call_with_args
  twin, with the driver's pops closure inlined as
  maps (unit_rets, pre_rets, helper pops, paragraph,
  system_seg) - no callback crosses FFI. One bridge
  call per unit, flipped at the reconstruct driver
  behind _accel.try_unit_caller_shapes. Epoch
  ledger captures per-unit inputs across
  BOMBKI/OTCHLAN runs (serial, pure-mode capture)
  including pops closure cells plus call/lcall
  result pins; the rebuilt closure is pinned to
  the driver's before the bridge differential runs
  (3/3 green). Twin notes: tuple-of-tuples return
  shape (lists would fail ==); direct ret_of index
  (missing key panics like the KeyError - never on
  corpus); budget/need ints mirror exactly.
  Identity: BOMBKI/OTCHLAN byte-identical Rust vs
  pure in debug and release. Core gate green both
  modes (Rust 1337 in 22:41, pure 1335+2skip in
  22:06). Wall unusable for
  slice credit (host load 8+, OTCHLAN spread
  14-34s); release bests pure ~20% in-window.

- S4 audit (2026-11-20): _split_statements slice. The
  15-fn closure (~640 lines: fixpoint, marks/severed
  phases, forbid/pref/ranges, cost accumulation,
  cutpos walk, blocked_at recovery) mutates the
  caller's line list (emit_db splices, plabel text
  edits/inserts/drops, defs appends), returns slices
  of it (identity-preserving), raises
  _BlockedByFarGoto(pins)/RuntimeError, and calls a
  1/sec progress callback. Full _Line conversion is
  rejected (17 fields incl. opaque frame plus Insn
  tuples; identity would break): the bridge takes a
  READ mirror (text, nbytes, is_comment, defs, refs,
  insn, span, call_to, stmt, plabel, site,
  extra_cost - frame/cont/and_parts/shape/twin/
  jump_target unread) plus block_extra, resolved
  cap, metric constants, and _COMMENTS (all inputs,
  monkeypatch-proof); the twin runs the fixpoint
  with float ops in identical order and returns an
  op tape plus cut ranges plus progress notes plus
  an exception marker; Python applies splices with
  the existing constructors (_data_fallback replay,
  1-line plabel build, text replace, defs append),
  slices groups, re-raises, replays notes. shortenable
  twin exists; _trailing_note ports as a nested
  text twin; ledger compares mutated items plus
  groups (notes excluded as timing-driven).

- S4a-leaves landed (2026-11-20): data_byte_text,
  db_nbytes_split (wrap replicated, sizes only),
  cond_extra, pascal_label_name, line_cost (f64 ops
  in identical order, py_space strip) with corpus
  differentials over the 103-epoch splitter capture
  (BOMBKI/OTCHLAN runs; 1 far-raise, 2 progress
  notes pinned; 6/6 green). span.rs py_space goes
  pub(crate) for the shared strip.

- S4b landed (2026-11-20): the splitter fixpoint as
  an op-tape twin (src/s4.rs: first_crossed via
  partition_point, severed_asm_pairs with an
  anchored fullmatch regex, try_pascal_label with
  text edits plus def drops plus plabel inserts,
  convert_crossed, forbid/pref/ranges, cost
  accumulation, cutpos walk, blocked recovery),
  flipped behind _accel.try_split_bundle with the
  _apply_split_tape Python applier (existing
  constructors, identity-preserving slices,
  re-raised markers, replayed notes). Twin notes:
  db mirror lines carry fake "db " text (only the
  prefix is ever observed - proven per predicate),
  plabel lines their exact text; the lookbehind
  regex becomes \b matches filtered on the
  preceding byte; cut is i64 (line-0 overflow
  yields -1, never a usize underflow); write-only
  `pending` skipped; tail-expression Matches needs
  a let binding (drop order); one real bug caught
  by the ledger (unrecorded DropDef drifted all
  later indices). Ledger replays 103 epochs
  (mutated items plus ranges plus markers; notes
  format-checked only). Identity: both games
  byte-identical Rust vs pure in debug and
  release. Core gate green both modes (Rust 1344
  in 34:14, pure 1342+2skip in 32:51).

- S5 audit (2026-11-20): _var_items plus the
  _var_items_unit_anchored twin entry (identical core
  with code/unit_list swapped, no kind_code). Heat
  5.0s single-call (top unported). Closure is pure
  insn scanners (regex/string: native_file_io,
  collect_ds_refs, longint_pairs, integer_refs,
  unsigned_word_refs, site_is_string, classify_256,
  shortstring_cmps, byte_kind_weights, element_refs,
  mem/reg stores) plus the pure deterministic
  _var_layout combiner (int-only; set iteration is
  decision-free, outputs re-sorted) plus two
  matcher sweeps over S1a twins (string_caps,
  streq_var_operands). Hoisted to Python (cached or
  shared): _verified_code (Capstone inside),
  parse_mz/_data_segment_size, the
  analyse/parse/shape helpers preamble (identical in
  both sweeps - one helper), and the three module
  flags. Bridge takes code, kind_code, data_size,
  helper names, flags; returns the item list or
  None. Hex offsets parse i64 after 0x-strip (S1b-F
  lesson); regexes compile per call in Python, so
  OnceLock statics match; Python re.match/fullmatch
  anchor as ^ / ^..\z.

- S5 landed (2026-11-20): the var census as nested
  twins (src/s5.rs: 11 regex/string scanners, the
  string_caps/streq matcher sweeps over S1a twins,
  the _var_layout combiner with bitflag longints,
  the var_core orchestration) plus one bridge per
  entry, flipped in both entries behind
  _accel.try_var_bundle (preamble/early-outs stay
  Python). Differentials: prefix sweeps over three
  game images per scanner, harvested _var_layout
  args replay, seeded 300-case layout fuzz, and the
  per-epoch bundle ledger (16/16 green). Twin
  notes: hex offsets strip 0x (from_str_radix
  rejects); compiled-per-call regexes become
  OnceLock statics; re.match/fullmatch anchor as
  ^ / ^..\z; the ja-branch reloc asymmetry and the
  bare-"jmp" exclusion mirror verbatim; pyo3 Vec
  extraction takes sequences only, so every
  iterable-typed bridge input iterates (this also
  fixed a latent S2 gap - recorded starts were
  tuples/lists, never sets - with a regression
  test). Identity: both games byte-identical Rust
  vs pure in debug and release; pure stable. Core
  gate green both modes (Rust 1360 in 25:30, pure 1358+2skip in 23:32).
  Release wall (quiet host): OTCHLAN 9.14 vs ~14s
  pure, BOMBKI ~4.0 vs 5.54s pure - the 5.0s census
  ported away, best slice yet.

- S6 audit (2026-11-20): tail ranking with S1-S5
  flips on (OTCHLAN serial, 30.6s profiled):
  span_shapes S1 debug 10.5s (34%, profile
  artifact), _pre_entry_items 2.66s over a 32-fn
  ~1950-line closure with ~15 map params and mass
  _Line output, split_bundle S4 2.15s, Capstone
  2.11s, _var_items residual 1.54s (hoisted
  preamble), _verified_code 1.27s (Capstone
  inside - porting without the decoder ports
  plumbing for ~0s), then a flat tail
  (emit_one, label_placeable, fusions, data
  sweeps, all under 1.1s). Nothing left combines
  heat with a sane boundary: _pre_entry_items
  pays ~0.06%/100 lines (10x worse than S5) with
  the worst boundary yet, per-unit data sweeps
  ~1.5s over ~2000 lines, emitters are per-line
  loops needing their drivers. The program stops
  here per the stop rule (~10%/slice bar). Way
  forward is structural, human's pick: release
  profile switch (debug costs ~40% wall;
  one-line CI change with slower builds),
  shared span mirror (one conversion per span
  feeding S1/S2/S3/S5), Capstone replacement
  (planned S7, removes 2.1s plus unlocks
  _verified_code and all re-disassembly), or
  grinding the tail slice by slice.

- Release profile switch (2026-11-20, human
  approved): CI plus local default move from
  `maturin develop` to `maturin develop --release`
  (stock release profile, no [profile] tuning).
  Profile bake-off on OTCHLAN --only-main, quiet
  host: debug ~16.4s, plain release ~9.9s (28s
  full build), thin-LTO plus codegen-units=1
  ~9.0s (71s full, 58s incremental). LTO's +9%
  wall was declined for the iteration tax;
  panic=abort is forbidden (catch_unwind models
  try/except); target-cpu stays generic for
  portable artifacts (RUSTFLAGS locally for
  benches only). FxHashMap/allocator/PGO stay
  queued behind future evidence. Core gate green
  both modes under release (Rust 1053 in 1:44,
  pure 1051+2skip in 1:53); both games
  byte-identical.

- Test-tier speedup (2026-11-20): the port suites
  had pushed plain pytest past 25 min; core is
  back to ~2 min and heavy (`extra and not
  dosbox`, parallel) to 2:52 against the 5 min
  budget. Moves: conftest auto-tiers corpus
  sweeps/lockstep/capture suites to extra (fast
  hand/edge/ledger tests stay in core); one
  shared instrumented run feeds S2-S5 (was four);
  lockstep pilots compare per position and
  bisect on failure (215s to 5s, mutation
  verified); _capture_fn memoizes the 11K-line
  driver parse (nest suite 162s to 4s);
  content-keyed bundle cache cures the 190s
  DIGIWARR fixture (determinism pinned across
  processes first; direct builds bypass it so
  the determinism test stays honest); heavy runs
  `-n 4 --dist loadgroup` with file-group pins
  (emulator tests stay serial). Two extra-tier
  failures reproduce identically at the pre-port
  base - pre-existing grind failures, not port
  regressions.

- Expr-store map clone fix (2026-11-20): full-project
  DIGIWARR ran 690s Rust vs 129s pure with identical
  output; native profiling pinned 91% of samples in
  span_shapes, leafing in allocator churn from
  attempt_expr_store cloning the whole var-names map
  (HashMap of Strings) on every row attempt. The
  original passes the dict by reference; the twin now
  borrows (memo or span-local IndexMap), with the
  expr/byteexpr/wordmul/wordsub text chain switched
  from &HashMap to &IndexMap (lookups-only, so the
  type is behavior-free). Isolated 2616-insn span:
  7.05s to 0.26s (pure 0.85s); full DIGIWARR to
  ~150s. Siblings audited: or_ands/render_write map
  builds are commit-gated (kept); drive loop clean.

- Layout move (2026-11-20, human asked): Rust
  sources, cargo artifacts, and bench scripts live
  under `tpdecomp/` now (`tpdecomp/src/` via
  `[lib] path`, `tpdecomp/target/` via
  `.cargo/config.toml`, `tpdecomp/bench/` plain
  dir), root clean. Packaging excludes bench and
  target; old root `target/` deleted (clean
  release rebuild verified). No code changes:
  OTCHLAN byte-identical, core gate green.

- Killed the _no_carve retry (2026-11-21): two bugs,
  one symptom. 1A2A owns only the skipped standard
  Text at ds:C92Ah, so its carved block rendered zero
  fields and _global_record failed it (missing host
  forces the host-lump re-run). Fix one: blocks owning
  only skipped standard Texts declare nothing (names
  intact); all other empty shapes still fail closed,
  and fieldless units ship no var section. That alone
  linked with 616 diffs: the System clip had orphaned
  the [0052..03B8) app prefix to main, whose
  unreferenced filler vars TPC drops (probed: equal
  minalloc with and without them; OTCHLAN main carries
  the same dead filler while green), leaving DGROUP
  872 short. Fix two: with no low unit to supply the
  prefix, the first block opens at the carve top over
  filler spans only. Ledger 10 files 0 diffs, no
  retry, full project 124s to 87s; BOMBKI/OTCHLAN
  byte-identical, OTCHLAN still byte-perfect.
  Follow-up cost found by the tests: tiled foreign
  names render bare when the owner sits in uses, but
  file, buffer and byte rows need explicit scope, so
  six DIGIWARR conversions declined (ledger stayed
  green throughout - BASM links identically). Those
  operand kinds now always qualify (scalar names keep
  the visible rule, so BOMBKI/OTCHLAN output is
  untouched); a universal flip was tried first and
  reverted after it churned OTCHLAN (renames plus one
  cap-yielded span) with no benefit.

- Fixed the latent missing names (2026-11-21): the
  _random_head import activates two dead Random rows
  (their try/except had swallowed the NameError since
  birth), upcase_text moves to module level, and the
  dead found.order[mark:] rollback goes. OTCHLAN
  arbitrated better: same 19 Random texts, now built
  by the designed rows (no spurious 1BAE cross edge,
  so 1BAE drops from uses and TPD0D57 refs render
  bare); BOMBKI/DIGIWARR byte-identical, all links
  clean. Twins: full index port, arith plain half,
  direct upcase call, mark declines; the
  SpanNameError bridge is gone. Core 1054, extra 360
  plus the 2 known failures, ratchet green, twins
  byte-identical to Python on all three games,
  BOMBKI smoke 4.5s. New finding out of scope:
  tpunames._STRING_DECL is a fourth latent NameError
  (used unguarded at line 742, never defined).

- S6 thin Capstone glue landed (2026-11-21):
  disassembly runs in Rust (capstone-rs iter,
  thread-local x86/16 handles, detail off except
  the rare branch fallback), returning live Insns
  through an _accel slice; handles were already
  reused and detail already off in Python, so the
  win is the ctypes layer going away. Gates:
  synthetic differentials, a comparing
  full-DIGIWARR reconstruct, all three games
  byte-identical, core 1056, extra 361 plus the 2
  known failures, ratchet green. Measured: decode
  body 6.8ms to 1.0ms per ~1k insns, about 1s per
  DIGIWARR reconstruct. The capstone C build needs
  only a plain C toolchain (cc crate, no cmake).
  Numerics through the matchers stay next.

- Aligned EXE/sequential $D+ relay (2026-11-22): the bundle
  now decodes a second time with TPU names known, so relay
  meters final spellings exactly like the sequential TPU
  flow (per-record dumps proved identical bytes, divergent
  widths before). Spans never see the map, hence the span
  cache carries over; the harvest re-runs pure. The rename
  guards replay identically via pre-rename presence
  exemption (a naive port dropped MAXE). The post-rename
  wrap aligns to the 127-column hard limit with reflow and
  reindent. Result: all 46 shared BOMBKI records relay
  byte-identical bodies; SMIERC stays main-attributed in
  the EXE decomposition (its block matches no unit seg),
  with emit_gap padding its C-range by design. BOMBKI
  7.2s to 9.5s wall (siblings-only cost); OTCHLAN/DIGIWARR
  cannot trigger (no matches) and the suites agree. Core
  1056, extra 361 plus the 2 known failures, ratchet
  green; two CLI table pins updated to ledger-verified
  counts (1658/434/2277).

- Bundle second pass reuse (2026-11-22): the TPU-rename
  second decode carries first-pass main source and votes
  (main never relays) and small unit fleets run serially
  (fork tax exceeds 3-unit jobs; keyed merge keeps
  scheduling invisible). BOMBKI no-ledger paired medians
  8.2s to 7.4s (phase-2 marginal 3.3s to 2.5s),
  outputs byte-identical, suites and ratchet green.
  Reverted along the way: swap alternation (mask loop
  dominates, no gain) and a post-apply main carry (it
  poisoned apply guards and dropped a procedure).

- Per-unit TPU byte-perfection probe (2026-11-22): EXE-flow
  unit texts recompile NEARLY byte-perfect (MONSTRA 3
  diffs, SWIAT 25, PRZEDM short 1120 with SMIERC absent)
  while sequential texts verify byte-perfect on all three.
  All shared line records carry identical per-line entries;
  every diff is absolute C/begin/total shifts from longer
  interfaces (3 banner lines everywhere, per-cell var decls
  where the original groups) plus SMIERC's main-attributed
  code. Path to the goal: drop or compensate banners,
  TPU-exact interface var grouping, SMIERC attribution.
  Incidental: tpu_solver oracle builds never stage sibling
  TPUs (no extra_units at the compile_all calls), so CLI
  verify crashes on sibling-dependent units where direct
  verify succeeds.

- Interface line budgets (2026-11-22): sibling-$D+ units now
  relay the interface to recorded lines (banners trail on the
  unit line, synthetic comments drop, var blocks join per TPU
  block, blanks pad exact, file pads to source total), so
  MONSTRA and SWIAT recompile byte-perfect from EXE flow and
  all 33 shared PRZEDM records land C-exact (SMIERC stays
  main-attributed: its block matches no unit seg). Core 1062,
  extra 361 plus the 2 known failures, ratchet green; CLI and
  layout pins updated to the fitted shapes.

- Numeric insn ids plumbed (2026-11-22): Insn/MInsn carry
  the capstone id from Python and Rust decode alike, hand
  fixtures derive it from a 319-entry table observed over
  the corpus (1:1, self-validated against live capstone),
  and the row-tuple bridges grew to 8 fields. Zero behavior
  change (no matcher reads it): core 1066, extra 361 plus
  the 2 known failures, ratchet green. Found along the way:
  cbw/cwd/pusha/rep/repne/retn/lret/iretd are never emitted
  in 16-bit mode (capstone prints cwde/cdq/pushaw/ret/retf/
  iret/`rep movsb`), so matchers pinning those spellings
  test dead paths - the migration fixes them for real.
- 2026-11-22 S6 slice 2: matcher migration from mnemonic
  strings to numeric ids landed (Python plus Rust twins in
  lockstep, one commit). AST rewrite for Python (pure
  ==/!=/in on clean 1:1 literals), regex rewrite for Rust
  (field compares, match arms, call sites), every skip
  audited. Prefix twins (F0 lock, F2/F3 rep/bnd) keep
  exactness via a probed per-id guard table
  (`disasm._has_pfx`, `span::has_pfx`): a prefix walk,
  since F0 bytes inside modrm/imm/disp (ADD AL, F0h)
  defeat membership tests and order-swapped prefixes
  (26 F0) defeat first-byte checks. Probes nailed the
  full semantics: lock group (add/adc/sub/sbb/and/or/xor
  /inc/dec/neg/not/xchg) twins under F0 only; string ops
  twin under F2+F3 both ways (F3 AE renders "repe
  scasb", F2 A4 "repne movsb"); call/jmp/17 jcc twin
  under F2 ("bnd X"); ret twins under F2 ("bnd ret",
  F2 C2 only) and F3 ("repz ret", unobserved in
  corpora); retf under F2 only; lcall/ljmp/loop/iret
  ignore F2; shl/shr/rol never twin (capstone rejects
  LOCK there); nop changes id under F3 (pause, needs no
  guard); F3 alone and bare "rep" never emit. Exact-raw
  and opcode-prefix conjuncts subsume their guards
  (proven per site, no guard call emitted). Row-data
  jcc (taken_to_skip/skip_full/skip_cond/taken_full/
  jcc_rel and the string JCC dicts), printers, and dead
  spellings (cwd/cbw/lret/aliases) stay strings;
  insn-direct dicts gained numeric twins (JCC_SKIP_ID,
  JCC_TAKEN_ID, _TAKEN_TO_SKIP_ID, _REAL_SKIP_JCC_ID);
  "db" checks became id==0 (synthetic skipdata records).
  Gates: core 1068 (2 new has_pfx tests), extra 362
  plus the same 2 pre-existing failures (proven failing
  at HEAD), ratchet green, all three game bundles
  byte-identical HEAD-vs-new, BOMBKI --only-main 4.0s.
  Fixes along the way: maturin is a cargo binary (the
  `python -m maturin` form silently no-ops - builds
  must check .so freshness); sweep_until lambdas see
  detail-less CsInsn (guards take `.bytes` there);
  x86_ids dedupes shared ids (304 consts).
- 2026-11-22 Post-id-migration profile (DIGIWARR, 36.3s
  main-process tottime): `span_shapes` is 12.8s (35%),
  the only slice-sized target left; regex totals 0.7s
  and sweep_until capstone calls 0.9s (both under the
  stop rule). Bridge timing (739 spans, env-gated hack,
  reverted after): ctx conversion 5.8s (7.8ms/span),
  Engine::new 2.1s (2.9ms/span, re-indexes plus
  IndexMap-to-HashMap string clones), shapes compute
  only 2.0s (2.6ms/span); insns/writeback/found and the
  STANDARD_FILES import are noise. The ctx converter
  re-reads the vote sinks write_back appends to, so a
  convert-once cache would break accumulation - the
  clean fix is the S7 rewrite this log's program
  now targets.
- 2026-11-23 S7 cli leaves LANDED (hue escapes,
  verbose paint, ratio line, bundle table twins plus
  bench_cli). Routed 7 (hue_full 0.26, hue_esc 0.25,
  hue_dot 0.36, hue_text 0.37, rainbow 0.16, subject
  0.31, verbose 0.24); equality-gated only: white
  2.15 and dim 2.25 (FFI beats an f-string), ratio
  1.00 (parity), table 0.66 color / 1.08 plain
  (mixed - the plain leg pays mapping-protocol glue;
  reroute once code_ratio goes native and the twin
  can drop its callbacks). Exactness work: colorsys
  hls mirrored op-for-op with sign-branch
  normalization (double-mod round-trips fractions by
  1 ulp); int hues exact at any size (mod-first in
  i128, operator fallback replaying `* 30` / `% 360`,
  exact-type fast path so subclasses keep their
  overrides); word class is L*/N*/_ (59K-point sweep
  proved char::is_alphanumeric takes 1063
  Other_Alphabetic marks Python rejects); per-side
  slash widths pre-passed; lazy row reads in _py
  touch order (pre-pass never sees content_diffs);
  census unpack/subscript errors matched (3.14 "got
  N" form); seams resolve where _py binds them
  (cli.* vs ledger.tpu_shadowed). Gates: core 1068,
  heavy 362 plus the same 2 pre-existing failures
  (re-proven under TPDECOMP_RUST=0), emulator 96
  plus dosbox 8, full twin bench green, all three
  game bundles byte-identical RUST=1 vs RUST=0 with
  byte-identical stderr tables (dir path and elapsed
  only: BOMBKI 6.4s vs 19.2s, DIGIWARR 79.3s vs
  108.5s, OTCHLAN 10.2s vs 26.0s). Note: OTCHLAN
  terse dots are 46 under RUST=1 vs 48 under
  RUST=0, deterministically each way; a RUST=1 run
  with cli paint forced to _py still shows 46, so
  the 2-call drift comes from an earlier twin's
  path, not this commit (bundles identical).
- 2026-11-23 S7 remainder scoped by RUST=1 coverage
  (sys.monitoring first-hit probe over core gate plus
  all three game bundles): 383 prod-live defs, 191
  test-only-live, 34 never-live across disasm /
  reconstruct / unit_reconstruct (608 total). PORT =
  555 live defs; SKIP = 7 bridge drivers (top-down
  later), 13 test-only probed matchers
  (probe-covered), 34 never-live (slice-covered or
  dead). Sets frozen in build/tmp/scope/sets.json.
  Wave 0 = 243 leaves. D1a LANDED (15 smallest
  disasm leaves): 6 router-only reuses of pinned
  probe exports (has_pfx, long_imm, value_operand,
  char_literal, bare_string, strip_bare), 9 fresh
  twins in disasm.rs. Routed 4 stable wins
  (branch 0.29, haspfx 0.43, strip 0.39, label
  0.87-0.95); 11 equality-gated (Insn-attr twins
  lose 1.6-4.5x to the getattr tax, pas_hex 1.2-1.6x
  to callback glue, bare/longimm/valueop/charlit sit
  in noise). Namespace fix: 6 colliding view/typed
  probe exports renamed probe_* (tests plus _accel
  shims updated), label_decl probe replaced by the
  exact twin (no unwrap panics). Domain fix:
  PyO3 &[u8] rejects bytearray, which really flows
  (Capstone CsInsn.bytes) - all bytes params widened
  to Vec<u8>, pinned in bench. Gates: core 1068,
  heavy 362 plus the same 2 pre-existing failures
  (re-proven RUST=0 on this tree - test names touch
  label/boolean_call but pure Python fails alike),
  emulator 96 plus dosbox 8, all three bundles
  byte-identical.
- 2026-11-23 S7 D1b LANDED (next 20 disasm leaves):
  3 router-only reuses (arith_operand, trivial_arg_text,
  disassemble probes), 17 fresh twins. Routed 2
  stable wins (is_286 0.49, arithop 0.55); 18
  equality-gated, including disassemble (routing
  would skip the lru cache: 287x regression proven
  in bench) and the Insn-attr matchers (1.1-4.1x
  getattr tax). Namespace: 15 more view/typed probes
  renamed probe_*. Exactness fixes: arith_operand
  probe now raises KeyError on bad ops (was panic -
  the router broke test_arith_operand_battery
  otherwise); all raw twins take bytes/bytearray
  only and fail loudly otherwise (Vec<u8> silently
  accepts lists, which compare by value where _py
  compares by type); guard arithmetic in i128
  (comparisons exact), endpos/factor narrow loudly;
  unpack_slice helper replicates slice+unpack errors.
  Gates: core 1068, heavy 362 plus the same 2
  pre-existing failures (re-proven RUST=0), emulator
  96 plus dosbox 8, all three bundles byte-identical.
- 2026-11-24 S7 D1d LANDED (15 bigger disasm leaves):
  1 router-only reuse (arith_cond_text probe), 14
  fresh twins. Routed 1 stable win (word_sub_mul
  0.56x4); 14 equality-gated (1.5-3.7x getattr tax).
  Namespace: 14 more view probes renamed probe_*.
  Scope refinements: _disassemble_py moved to SKIP
  (S6 oracle - routing it would vacate its
  differential for zero prod gain); routing vacates
  same-twin differentials, so 10 probe-test call
  sites now target _py (folded into D1a/D1c by
  fixup+autosquash per the amend rule). Correctness:
  sorted() checks a copy (kinds[0] reads op order);
  id checks precede raw extraction; len-only uses
  skip the bytes check; gate flags audited across
  all 70 bench timings (a multiline regex had
  flipped 8 - benign, all ratios passed either
  way). Gates: core 1068, heavy 362 plus the same
  2 pre-existing failures (re-proven RUST=0),
  emulator 96 plus dosbox 8, all three bundles
  byte-identical.
- 2026-11-24 S7 R1b LANDED (next 20 reconstruct
  leaves, all fresh, no probe collisions). Routed 2
  stable wins (render 0.32, thenbegin 0.49-0.94);
  18 equality-gated (1.4-8.2x glue tax). Exactness:
  strip predicate verified point-for-point over
  52K code points (Rust wrongly excludes \x0B);
  setdefault eager-value order; slice clamping
  with negatives; lazy site[-1]; KeyError with
  original object args; big-int-safe i128 guards
  with loud narrowings. Router script double-insert
  bug hit all 20 (bogus shadowed defs, behavior
  intact) - removed, routers verified 1+1. Gates:
  core 1068, heavy 362 plus the same 2 pre-existing
  failures (re-proven RUST=0), emulator 96 plus
  dosbox 8, all three bundles byte-identical.
- 2026-11-24 S7 R1a LANDED (20 smallest reconstruct
  leaves, all fresh in reconstruct.rs, no probe
  collisions). Routed 1 stable win (flowop 0.30);
  19 equality-gated (1.1-8.2x: getattr/protocol
  tax dominates these tiny leaves). Exactness:
  int formatting via __format__ (data_byte,
  pascal_label_name); ValueError-only mapping
  (number); real-dict setdefault (piece_by_insn);
  operator.contains/max/sub/mul for exact `in` and
  big-int arithmetic (splice_cost, data_segment);
  regexes through Python with fresh pattern lookups
  (structure_delta, file_io_stmt, is_db_line);
  module globals resolved per call (STANDARD_FILES
  is monkeypatched in tests; comments_enabled
  passes the raw object through). Flow sets
  hardcoded + fuzzed over the full id domain.
  Gates: core 1068, heavy 362 plus the same 2
  pre-existing failures (re-proven RUST=0),
  emulator 96 plus dosbox 8, all three bundles
  byte-identical.
- 2026-11-24 S7 D1c LANDED (next 22 disasm leaves):
  1 router-only reuse (self_op_cell probe, hardened
  bytes-like), 21 fresh twins. Routed 3 stable wins
  (selfop 0.76, fword 0.81, real-triple 0.69); 19
  equality-gated (Insn-attr matchers lose 1.0-4.7x).
  Namespace: 21 more view probes renamed probe_*.
  Patterns established: SKIP-callee callbacks (the
  threaded-copyfn twin calls back into unported
  str_expr_def/_adv_chain; except-Exception maps to
  an Exception-subclass check so BaseExceptions
  propagate); full-protocol twins for regex twins
  (_data_symbol_text dispatches re/format/lookups
  through Python with slice clamping); shared
  widened-tail helper; word_copy-style direct
  indexing (IndexError) vs slice-unpack (ValueError)
  distinguished. Gates: core 1068, heavy 362 plus
  the same 2 pre-existing failures (re-proven
  RUST=0), emulator 96 plus dosbox 8, all three
  bundles byte-identical.
- 2026-11-24 S7 R1c LANDED (19 reconstruct leaves,
  all fresh in reconstruct.rs). Routed 1 stable win
  (tile 0.46-0.49); 18 equality-gated (dispatch-heavy
  leaves lose 1.1-6.4x to FFI/getattr tax, unrouted
  per precedent). Exactness: five-read touch order
  (render_inline note/reloc/raw/rerender);
  big-int-safe set algebra through operator
  (standard_pair); exact augmented-assign protocol
  (__iadd__-first with add fallback); f-string via
  builtins.format (type-slot lookup); bare assert
  carries no message (comment is not the message);
  chained-compare operand order kept through
  operator.le; module globals resolved per use
  (_bp_operands, re, _HEX, X86 ids, _file_io_stmt,
  _item_size, _STMT_EXTRA hit router seams).
  Mid-batch fiction purge: 8 twins drafted from
  memory without reading sources were wrong on
  arrival (signatures and bodies) - all rewritten
  from the actual defs, differential green. Gates:
  core 1068, heavy 362 plus the same 2 pre-existing
  failures (re-proven RUST=0), dosemu parity plus
  dosbox 8, all three bundles byte-identical.
- 2026-11-24 S7 U1a LANDED (first 20 unit_reconstruct
  leaves, new unit_reconstruct.rs module, no probe
  collisions - s1b_help/s2 same-name fns are
  probe-scoped or internal). Routed 1 stable win
  (rawdb 0.46-0.75); 19 equality-gated (1.1-8.7x
  dispatch tax, unrouted per precedent). Exactness:
  memo identity (ctx twins return the stored
  object); exact `next` short-circuit (real_helper);
  builtins.getattr 3-arg; chained-compare operand
  order (no swaps); callee-before-args resolution
  (unit_span_bodies disassemble, tail_ret
  from_bytes); single-slice `in` chains (tail_ret);
  per-call local imports (param_slot_name,
  dataclasses.replace). _soften_abort SKIPPED
  (closure factory, no exact twin) - scope now
  PORT=553 SKIP=55. Gates: core 1068, heavy 362
  plus the same 2 pre-existing failures (re-proven
  RUST=0), dosbox 8, all three bundles
  byte-identical.
- 2026-11-24 S7 U1b LANDED (next 20 unit leaves in
  unit_reconstruct.rs). Routed 0 (all lose
  1.9-8.5x to dispatch tax: the batch is nothing
  but getattr/format/compare wrappers, so every
  twin stays equality-gated info-only). Exactness:
  BaseException propagation through except-Exception
  (unit_ret_map, block_recsize_span; KeyboardInterrupt
  parity probed); as-is entry passthrough
  (word_ref_entry negative frame path returns the
  stored object, never a rebuilt tuple); re-add
  touch counts (ptr_push_pair pos+/-1, unit_ret_map
  base+end); texts[-0:] clamp fix (saturating_sub
  lies for empty tails); per-check raw[0] re-reads
  (reassigns_index); operator.and_ (not .and).
  Gates: core 1068, heavy 362 plus the same 2
  pre-existing failures (no live change this batch
  - nothing routes - so no re-proof needed),
  dosbox 8, all three bundles byte-identical.
- 2026-11-24 S7 R1d LANDED (next 20 reconstruct
  leaves in reconstruct.rs). Routed 0 (all lose
  1.0-12.4x: regex/set/dict wrappers with zero
  native compute, so every twin stays equality-gated
  info-only). Exactness: re-sliced rebuild heads
  (negated_condition touch count); as-Bound literal
  accumulators (db_string_items exotic replace);
  per-row len() re-reads (code_string_uses); inline
  home() with exact IndexError (split_chunks);
  upfront shape-table resolution (expr_stmt);
  per-`==` id re-reads (element_refs); tuple-literal
  rebuilds (qualify rows). Bench fix: R1c `mk` loop
  var shadowed the Insn factory - renamed. Gates:
  core 1068, heavy 362 plus the same 2
  pre-existing failures (no live change - nothing
  routes), dosbox 8, all three bundles
  byte-identical.
- 2026-11-24 S7 U1c LANDED (next 19 unit leaves in
  unit_reconstruct.rs). Routed 0 (all lose
  1.9-7.1x: getattr/format/compare wrappers again,
  so every twin stays equality-gated info-only).
  Exactness: elif-order isinstance guards
  (move_buf_text); live-iterator failure parity
  (record_cover indexes the original); shared
  carve core with per-shape extents (file/untyped/
  buf-pointer); folded-vs-direct short-circuit
  (record_field_ref); raw re-reads per check
  (sweep_absolute_vars); kwargs through the real
  `replace` (segment_const_symbol). Gates:
  core 1068, heavy 362 plus the same 2
  pre-existing failures (no live change - nothing
  routes), dosbox 8, all three bundles
  byte-identical.
- 2026-11-24 S7 R1e LANDED (next 20 reconstruct
  leaves in reconstruct.rs). Routed 0 (all lose
  1.1-65x: the cached twin loses 65x without its
  lru_cache, the rest 1.1-9.5x to dispatch tax).
  Exactness: lru_cache stays on `_py` (fallback
  keeps original memoization; router never caches
  dispatch); recursion through the router seam
  (skip_pushed_args); for/else via broke flags
  (drive_scan); manual min-with-key (chunk_bounds);
  manual next-with-default (record-adjacent
  first_crossed, frame_of tail); dead-but-evaluated
  `len(code)` kept (unsigned/integer refs).
  Differential fixture bug: a drive_scan commit
  row looped forever (fixed the row, not the
  twins). Gates: core 1068, heavy 362 plus the
  same 2 pre-existing failures (no live change -
  nothing routes), dosbox 8, all three bundles
  byte-identical.
- 2026-11-24 S7 U1d LANDED (next 20 unit leaves in
  unit_reconstruct.rs). Routed 0 (all lose
  1.4-7.2x to dispatch tax, so every twin stays
  equality-gated info-only). Exactness: kwargs
  through hoisted dicts (int.from_bytes signed);
  decorate/undecorate with index tiebreak for
  key-lambda sorts (carve_frame_arrays); PyTuple
  past the 12-tuple IntoPyObject bound
  (span_cache_snapshot); %-format through
  operator.mod (low_data_unit_source); per-`==`
  id re-reads (var_word_slot_unsigned);
  subset via rich `<=` (bool_result_idiom).
  Caught in review: `&&`-vs-`||` precedence in
  the MUL gate, double-wrapped `int()` args.
  Gates: core 1068, heavy 362 plus the same 2
  pre-existing failures (no live change - nothing
  routes), dosbox 8, all three bundles
  byte-identical.
- 2026-11-24 S7 R1f LANDED (next 20 reconstruct
  leaves in reconstruct.rs: pool_statement_lines,
  skip_pushed_args, frame_of, pool_statement,
  data_fallback, insn_lines, line_cost,
  piece_call_span, chain_push_total,
  procedure_spans, and_string_at,
  qualify_chunk_cond_sites, or_ands_text,
  string_copy_at, far_slot_helper,
  classify_real_slot, hole_covering_args,
  body_string_call, code_part, elide_begin_end).
  Routed 0 (all lose 1.2-8.8x to dispatch tax,
  so every twin stays equality-gated
  info-only). Exactness: first PyCFunction
  closure twin (procedure_spans match lambda,
  value-returning and/or, per-head tails
  capture, exact lambda arity message);
  reused the existing unpack_n helper (nested
  site/span/zip unpacks with exact errors);
  :02X through builtins.format
  (piece_call_span); lazy reversed + tail
  truthiness (frame_of); hoist discipline on
  eval order (qualify name-before-cond,
  body_string_call lazy slice). Caught in
  review: two fiction twins deleted
  (code_start_of, measure_back - no such defs),
  stale pre-router bench entries removed
  (vacuous Rust-vs-Rust after routing).
  Gates: core 1068, heavy 362 plus the same 2
  pre-existing failures re-proven with
  TPDECOMP_RUST=0, dosbox 8, all three bundles
  byte-identical, full twin bench green.
- 2026-11-24 S7 U1e LANDED (next 16 unit leaves
  in unit_reconstruct.rs: ptr_table_text,
  pre_entry_ret_map, rewrite_link_consts,
  result_decl_text, scoped_bodies, real_literal,
  char_src_text, loop_bound_after, trunccall_at,
  carve_table_cells, refine_global_items,
  split_span_shell, asm_block, global_record,
  param_arg_text, partition_frame_locals).
  Routed 0 (all lose 1.4-5.8x to dispatch tax,
  so every twin stays equality-gated
  info-only). Exactness: nested defs as helper
  fns with explicit lifetimes (asm_block
  spellers, global_record note); mutable-closure
  state as mut-ref helper (partition pad_to);
  sort-key closures (carve_table_cells);
  full-seam float/Fraction ladder (real_literal);
  jcc lazy ors and per-loop slices (partition
  pair sweeps); set-algebra placement
  (partition kept/shallow/fit); real-dict kind
  tables (global_record, partition emission).
  Caught by differential: Some(None) arm hit
  (frame_array None value wrapped as a hit).
  Gates: core 1068, heavy 362 plus the same 2
  pre-existing failures (no live change -
  nothing routes), dosbox 8, all three bundles
  byte-identical, full twin bench green.
- 2026-11-24 S7 R1g LANDED (next 20 reconstruct
  leaves in reconstruct.rs: record_gap,
  convert_crossed, group_metric, apply_split_tape,
  code_ratio, split_main, fuse_and_strings,
  goto_and_fusion_at, goto_trivial_jumps,
  goto_peephole, goto_head_fusion, emit_var_section,
  classify_scalar_slot, classify_long_pair,
  unshape_asm_only_span_stmts,
  split_fused_shell_piece, goto_jmp_merge_at,
  qualify_chunk_num_conds, classify_far_slot,
  fuse_for_loops). Routed 0 (all lose 1.1-4.1x
  to dispatch tax, so every twin stays
  equality-gated info-only). Exactness: code
  over stale annotations (goto_head_fusion
  returns 9, not the annotated 7); float
  association kept left (fusion base/meter);
  nested-span lookup as helper (unshape);
  per-call _COMMENTS re-reads (emit_var_section
  note); usize/i64 counters with proven
  no-underflow (split_main, goto_peephole);
  %-format AssertionError through operator.mod
  (apply_split_tape); `del` through __delitem__,
  never pop (fuse/peephole drops); lazy label
  spellings (jmp_merge want). Caught in review:
  the goto_head 9-tuple shortfall and a probe
  harness identity artifact (split shell _Cand).
  Gates: core 1068 (after a time-of-day flake in
  test_direct_tpu_rebuild_matches_modulo_build_stamp:
  one DOS stamp byte coincided with mtime=now;
  identical under TPDECOMP_RUST=0, passed on
  both pristine and R1g trees minutes later),
  heavy 362 plus the same 2 pre-existing
  failures (no live change - nothing routes),
  dosbox 8, all three bundles byte-identical,
  full twin bench green.
- 2026-11-24 S7 R1h LANDED (next 19 reconstruct
  leaves in reconstruct.rs, 11 wave plus 8
  refill: analyse_uncached, drop_padding_from_
  sources, param_cut_ends, pool_trailing_records,
  resolve_p_line, pool_leading_records,
  computed_text, piece_bare_call_span,
  pascal_string_runs_cached,
  recover_params, goto_pair_fusion_at, analyse,
  pascal_string_runs, recover_pre_entry_params,
  and_fusion_at, convert_cross_chunk,
  qualify_chunk_write_stmts, body_write_sites,
  splice_pre_entry_unit_spans). Routed 0 (all
  lose 1.1-4.6x to dispatch tax - the native
  string-runs twin loses 4.5x to the lru_cache
  it deliberately skips - so every twin stays
  equality-gated info-only). Exactness: first
  full-native byte twin (string runs: prefix
  sums, chain DP, tiered selection, clamped
  slices); delegate hits pass through verbatim,
  never re-unpacked (and/pair fusion);
  lru_cache decorator moves with _py (string
  runs); sort-key closures (splice order,
  recover_params slots); live-list seam sync
  (recover_params reasons); usize/i64 counters
  with proven bounds. Caught by differential:
  the cache hashability gate (unhashable probe
  inputs rejected by lru_cache, out of the
  documented contract). Gates: core 1068,
  heavy 362 plus the same 2 pre-existing
  failures (no live change - nothing routes),
  dosbox 8, all three bundles byte-identical,
  full twin bench green.
- 2026-11-24 S7 U1f LANDED (next 18 unit leaves
  in unit_reconstruct.rs: real_const,
  table_scopes_counts, special_shell_lines,
  call_args_text, unit_data_refs,
  sweep_untyped_offsets, sweep_file_offsets,
  sweep_buf_offsets, sweep_pointer_fields,
  sweep_string_capacities, unit_var_evidence,
  emit_span, real_second, call_fed_leaf,
  sweep_byte_overlays, sweep_overlay_tables,
  sweep_data_tables, sweep_record_tables).
  Routed 0 (all lose 1.0-3.4x to dispatch tax -
  two apparent wins evaporated on rerun, so
  every twin stays equality-gated info-only).
  Exactness: live-call differential over the
  whole suite (74k+ real calls, zero diffs);
  per-call fresh seam patching (patched
  _real_const/_call_args_text hit both sides);
  table/record/overlay/record sweeps replay
  scaffold/anchor/cluster/selection loops
  through router seams; `del` through
  __delitem__ (record folded-table drops);
  try/except Exception maps to
  Exception-subclass checks (overlay/file
  probes); mutated tables compared post-call
  (record sweep). Caught by differential: the
  emit_span repeat_tops key/value swap (keyed
  by test, not top); the overlay evidence
  loop (a data-tables clone missing the
  plaintable seam, its helpers arg, and the
  pre/main skips); the byte-overlays bounds
  gate (_py has none); the buf recsize key
  (missing _block_file_key). Gates: core
  1068, heavy 362 plus the same 2
  pre-existing failures re-proven on the
  pristine base (no live change - nothing
  routes), dosbox 8, all three bundles
  byte-identical, full twin bench green.
- 2026-11-24 S7 R1i LANDED (next 19 leaves:
  18 in reconstruct.rs - body_bytes,
  normalized_body, var_sweep_helpers,
  writeln_sites, strassign_sites,
  writemix_sites, write_stmt_sites,
  cond_sites, file_sites, expr_sites,
  num_cond_sites, cond_jump_targets,
  verified_code, trivial_pre_sites,
  pre_entry_segments, span_pieces,
  fuse_and_ifs, pre_entry_segments_cached -
  plus repeat_cond_text in disasm.rs).
  Routed 0 (twins lose 1.0x-7.8x to dispatch
  tax; the cached worker compares its uncached
  twin against lru_cache, so every twin stays
  equality-gated info-only). Exactness: shared
  site-sweep helpers (text map, hoist,
  sorted groups); in-place list surgery
  through __delitem__/insert with identity
  scans (fuse_and_ifs); sort-key closures
  (verified_code); Exception-subclass guards
  (preferred scan); local-import fidelity
  (var_sweep_helpers ignores a patched module
  global, like `_py`); required-arg parity
  (the cached worker takes no default).
  Caught by differential: 42 pre-entry
  appearances that were the lru_cache serving
  pre-patch results under a monkeypatched
  _procedure_spans (fresh-cache agreement
  proven both ways: 659/659 stable,
  812/812 patched). Gates: core 1068, heavy
  362 plus the same 2 pre-existing failures
  (no live change - nothing routes), dosbox
  8, all three bundles byte-identical, full
  twin bench green.
- 2026-11-25 S7 R1j LANDED (next 4 leaves:
  undeclared_data, pre_entry_items,
  body_items in reconstruct.rs, plus
  scan_pre_entry_spans in
  unit_reconstruct.rs). Routed 0 (twins
  lose 1.0x-1.8x to dispatch tax, so every
  twin stays equality-gated info-only).
  Exactness: context structs for nested
  closures with mutable state (PreItemsCx,
  BodyCx); inlined scan driver (native rows
  cannot cross back as callables; no test
  patches it); IndexError-exact indexing on
  computed ranges (no clamping, no panics);
  f-string parity through format(); set
  algebra through operator.or_/sub;
  slice-del with clamp semantics; parallel
  jobs through the run_jobs seam with shared
  dicts. Caught by differential: operator.or
  is or_ (set unions raised AttributeError);
  a set.update 2-tuple passed as two args
  (the halt sites consumed an int). Gates:
  core 1068, heavy 362 plus the same 2
  pre-existing failures (no live change -
  nothing routes), dosbox 8, all three
  bundles byte-identical, full twin bench
  green.
- 2026-11-25 S7 R1k LANDED (next 4 drivers
  in reconstruct.rs: pre_entry_listing,
  asm_groups_once, asm_groups,
  reconstruct). Routed 0 (twins lose
  1.0x-2.2x; the drivers are seam-bound so
  every twin stays equality-gated
  info-only). Exactness: exception-class
  dispatch with from-chaining (the retry
  loop); bare-raise replay (probe split);
  live-list aliasing for in-place
  converters (cross-chunk); TimeoutError
  fallback (TPU solver); assert-message
  parity (var carve); env-gated routes
  (unit renderer); set-typed exception
  payloads (uncut spans); min-key closure
  arbitration (headers). Caught by
  differential: a one-shot mock the _py
  call consumed first (the twin raised
  correctly when run first). Gates: core
  1068, heavy 362 plus the same 2
  pre-existing failures (no live change -
  nothing routes), dosbox 8, all three
  bundles byte-identical, full twin bench
  green.
- 2026-11-25 S7 U1g LANDED (last 9 PORT
  leaves, all in unit_reconstruct.rs:
  ifield_counter_text, indexed_field_text,
  real_int_leaf, long_leaf, int_leaf_load,
  real_parses, real_cmp_at,
  realtruncx_text, render_write). Routed 0
  (twins lose 1.7x-7.2x to dispatch tax,
  so every twin stays equality-gated
  info-only). Exactness: mutual recursion
  through router seams (the ifield cycle
  and the parses/int-leaf/long-leaf
  cluster); shared-memo recursion with
  cycle guard and first-prec dedup;
  Exception-subclass guards with
  BaseException propagation; lazy-import
  parity (param slots, computed text);
  Bound-held positions (no extraction);
  pass-through delegate hits. PORT scope
  now complete (553/553 twinned). Gates:
  core 1068, heavy 362 plus the same 2
  pre-existing failures (no live change -
  nothing routes), dosbox 8, all three
  bundles byte-identical, full twin bench
  green.
- 2026-11-27 S7 X15 added 11 Rust counterparts for TPU signature extraction,
  TPL extraction and splicing, TPU declaration and entry analysis, solver
  batching, and dropped-line insertion. All 11 remain unrouted. Differential
  checks covered return values, exception types and messages, and solver cache
  and counter mutations. The five affected benchmark groups passed, as did
  1,068 core and 8 extra DOSBox tests. The BOMBKI `--only-main -v` smoke test
  took 3.87 s wall and produced the same Pascal bytes as the saved baseline.
- 2026-11-27 DIGIWARR System binding: the first full-object TPC 7.0 link
  changed 53 main far-call targets from extracted System to implicit System
  (all 106 unmasked differences in `DIGIWARR.PAS`). The original System code
  tiled with 26 stock blocks, including the short blocks missed by the larger
  stock-window matcher. Coalescing those blocks into System startup pins their
  placement while retaining the entry IDs; CS constant targets follow the
  coalesced blocks. `probes/py/system_keep_probe.py` checks retention on
  TPC 7.0 and 7.01 without adding main code.
  The code fixups exposed an initialized data prefix before System's constants.
  Restoring it as a referenced typed constant replaces the generated filler;
  the original stack size accounts for the final MZ header difference.
  DIGIWARR then links byte-perfect on the first attempt, with the main lifts
  intact, one System segment, and no unsafe unit demotions. A recovered bundle
  is selected only on full EXE equality. Other main mismatches are reported
  without demoting the main. The verified DIGIWARR bundle is identical with
  Rust enabled or disabled. The BOMBKI `--only-main -v` smoke test took
  3.65 s wall and emitted the same Pascal bytes as the previous batch.
- 2026-11-27 Recovered System ledger: the zero-code link unit ships as
  `SYSLINK.PAS`/`SYSLINK.OBJ` and carries the original paragraph for the
  `SYSTEM.TPU` row. Only the TPU claims the System segment, and it follows
  the usual cyan TPU convention. The 0-diff and 7/7 relocation counts
  report the match. The relocation-drop grade still applies to extracted
  System objects.
- 2026-11-27 DIGIWARR System provenance: `1A34h` matches 7,389 code bytes
  from 26 blocks of the recorded Turbo Pascal 7.0 `TURBO.TPL`, plus three
  alignment zeros. That library matches the copy in `RTPL.ZIP` on the
  vendored Borland Pascal with Objects 7.0 disk 12. The 7.01 stock blocks do
  not tile this segment: block 28 is 297 bytes in 7.01 and 277 bytes in 7.0.
  `shift_helper_form` independently identifies 7.0. The full EXE comparison
  of the recovered link covers the fixup words as well. This supersedes
  the earlier custom-System interpretation for this artifact: the bundled
  TPU changes block retention and placement, and does not patch helper code.
- 2026-11-27 Stock-link coverage now appears in the System ledger comment.
  With only `SYSTEM.TPU` omitted from the verified DIGIWARR bundle, stock
  TPC 7.0 retains 11 of the original 26 blocks. Of 1,027 original direct
  far calls into System code from earlier segments, 166 target the 15
  omitted blocks. The call count measures affected sites; it is not a
  minimum number of source conversions, since blocks can retain other
  blocks as dependencies.
- 2026-11-27 S7 System layout: ported and routed stock block placement,
  startup coalescing, data-prefix restoration, bundle recovery, and
  stock-link coverage in `tpdecomp/src/system_layout.rs`. Python remains
  the fallback; the Rust candidate and its coverage still go through the
  existing exact-link gate. The five differential benchmarks passed
  (Rust/Python elapsed ratios 0.02-0.52). Core 1,068 and extra DOSBox 8
  passed. BOMBKI `--only-main -v` took 4.12 s wall and emitted unchanged
  Pascal.
- 2026-11-27 S7 configuration: added Rust drivers for validating parsed INI
  options and loading the selected config file. Both keep the Python
  `configparser` semantics, including inherited keys, validation messages,
  and exception causes. Differential benchmarks passed; the parser and
  loader are still unrouted (Rust/Python ratios 1.33 and 1.08).
- 2026-11-27 S7 segment analysis: routed the cached unit entry analysis,
  reachability trace, and unit string search to Rust; literal-run coverage
  stays equality-gated (Rust/Python 1.48). Bench ratios for the routed
  paths were 0.64, 0.05, and 0.74 respectively. Reachability matched
  Python on the 19 unit segments checked across the BOMBKI, OTCHLAN, and
  DIGIWARR EXEs. The routed strings passed 17 focused OTCHLAN tests.
  Before the string route, 1,068 core and 8 extra DOSBox tests passed;
  BOMBKI `--only-main -v` took 4.80 s wall and emitted unchanged Pascal.
- 2026-11-27 S7 ledger driver: routed the compile-and-compare composer to
  Rust, keeping the existing toolchain and artifact interfaces. The
  differential covers missing EXE/MAP, compiler logs, and both outcomes of
  the init-repointed TPU relink. Core 1,068 and extra DOSBox 8 passed with
  the new route and native segment strings. BOMBKI `--only-main -v` took
  4.28 s wall and emitted unchanged Pascal.
- 2026-11-27 S7 project verification: routed the verification rounds,
  red-alias retries, and recovered System control link to Rust. The unit-job
  scheduler also has a Rust twin; serial, fork, and OSError fallback preserve
  returned span-cache partitions. Scheduling stays unrouted (mocked
  Rust/Python ratio 1.43). Core 1,068 and extra DOSBox 8 passed; DIGIWARR
  verified byte-perfect with 11/26 stock System coverage. BOMBKI
  `--only-main -v` took 4.13 s wall and emitted unchanged Pascal.
- 2026-11-27 S7 reconstruction chunks: added eight Rust counterparts
  for comments, DB emission, memory/store matchers, file-I/O detection,
  bound snapping, recursive range fitting, and chunk grouping. Differential
  cases passed; these entry points remain unrouted. The isolated range-fit
  sample favored Rust (0.73), while bound snapping was slower (1.86).
- 2026-11-27 S7 TPU drivers: routed checksum search, solved reconstruction,
  debug-minus padding, rebuild verification, and object collection to Rust.
  Solver and TPU differential benches passed, as did 10 DOSBox TPU checks.
  BOMBKI `--only-main -v` emitted unchanged Pascal in 3.45 s wall.
- 2026-11-27 S7 standalone input core: added the Python-free `--detect`
  command and moved MZ, MAP, toolchain hash reading, and 16-bit decoding
  into the native library. Tests with the Python feature disabled cover TPU
  detection and the decoded DIGIWARR main range and startup/shutdown split.
  The S1-S6 engines now build with the Python feature disabled; a native
  test decodes an increment and lifts it to a Pascal `Inc` statement.
  Live signature extraction and TPU far-entry modeling passed differential
  checks; each remains unrouted (Rust/Python 1.27 and 1.74).
  Core 1,068 passed on the standalone CLI checkpoint; BOMBKI emitted
  unchanged Pascal in 4.51 s wall.
- 2026-11-27 S7 native input extensions: moved TPU physical records and
  symbol-table traversal into the standalone library, along with EXE
  segment qualification. The latter matched all tested fields for BOMBKI,
  OTCHLAN, and DIGIWARR; it stays unrouted (1.48 Rust/Python in the cached
  OTCHLAN benchmark). TPU and segment differential benches passed.
  BOMBKI `--only-main -v` emitted unchanged Pascal in 3.75 s wall.
  The preceding native matcher checkpoint passed all 8 extra DOSBox checks,
  including the DIGIWARR byte-perfect and cyan System-comment gate.
- 2026-11-27 S7 bundle layout: project reconstruction now selects linked
  ranges, merges fillers, and derives far-call entry names in Rust. The
  differential benchmark matched all returned fields and ordering for
  BOMBKI, DIGIWARR, and OTCHLAN (0.01 Rust/Python for DIGIWARR layout).
  Fresh source bundles for those EXEs matched with Rust enabled and
  disabled. BOMBKI `--only-main -v` took 4.98 s wall with concurrent checks.
  Core 1,068 and all 8 extra DOSBox checks passed with the routed layout,
  including DIGIWARR's byte-perfect link and concise cyan coverage comment.
- 2026-11-27 S7 native TPU source tables: moved debug line-table decoding,
  line reflow, and source-file records with DOS timestamps into the
  Python-free build. The SWIAT fixture pins its 445-line table and
  recorded source date; TPULINES differentials passed.
  BOMBKI `--only-main -v` emitted unchanged Pascal in 3.52 s wall.
- 2026-11-27 S7 stock registries: routed provider lookup, stock TPU image
  selection, and init/code registry generation to Rust; the public caches
  retain their existing lifetime. Stock differentials passed, with
  Rust/Python ratios 0.93 for init registry, 0.15 for code registry, and
  0.58 for image selection. BOMBKI emitted unchanged Pascal in 3.78 s wall.
  Core 1,068 and all 8 extra DOSBox checks passed with the routed registries.
- 2026-11-27 S7 stock scans: routed whole-block hits and anchored window
  scans to Rust. Returned records matched on BOMBKI, OTCHLAN, and DIGIWARR
  for the tested build selections. The OTCHLAN benchmarks measured
  ratios of 0.71 and 0.45; BOMBKI emitted unchanged Pascal in 3.17 s wall.
  Core 1,068 passed with both scan routes active.
- 2026-11-27 S7 System display and TPU fitting: moved the recovered System
  wrapper lookup and coverage comment to Rust. All 8 extra DOSBox checks
  passed with the scan and marker routes, including DIGIWARR's exact link
  and `[TPU req due to 11/26 blocks used]` cyan comment. TPU line lookup,
  interface regrouping, and line-budget fitting gained differential twins.
  The BOMBKI lookup matched 46 procedure records in three tables. Lookup
  and fitting stay unrouted (1.11 and 1.19 Rust/Python on BOMBKI samples).
- 2026-11-27 S7 TPU link drivers: routed in-memory forging and unit engine
  orchestration through Rust. The no-Python core owns code packing,
  imports, fixups, and synthetic MZ emission. Twelve forged-link
  comparisons matched across MONSTRA, PRZEDM, and SWIAT, with and without
  stock units or sibling TPUs. Engine differentials and 21 TPU tests passed;
  BOMBKI emitted unchanged Pascal in 3.75 s wall.
- 2026-11-27 S7 standalone extraction: Rust split the bundled TP 5.5,
  7.0, and 7.01 TURBO.TPL libraries into byte-identical TPU files and
  printed the same verbose listing as the Python CLI.
- 2026-11-27 S7 linked-unit preflight: Rust checks entry boundaries and
  string literal gap coverage. The linked-unit differential suite and 18
  targeted TPU and TPL tests passed. BOMBKI emitted unchanged Pascal in
  3.11 s wall. The preceding TPU driver passed 1,068 core and eight extra
  DOSBox tests, including the DIGIWARR exact-link and System marker gate.
- 2026-11-27 S7 TPU data records: constant and variable block directories,
  owner names, and variable member sizing are available without Python.
  Eleven native tests, 28 targeted TPU/TPL tests, and the TPU and engine
  differential suites passed. BOMBKI emitted unchanged Pascal in 6.64 s wall.
- 2026-11-27 S7 TPU symbol inputs: native classification, scope lookup,
  procedure and variable records, and array descriptors now feed the
  TPU parser. Eleven Python-free tests passed. The classification and
  variable-record release passed 28 targeted checks, both differential
  suites, and all eight extra DOSBox checks, including DIGIWARR's exact
  link and cyan System comment. BOMBKI output matched in 4.44 s wall.
- 2026-11-27 S7 TPU code symbols: shared the native code-unit reader
  between TPU parsing and TPL extraction. Procedure symbols, untyped
  integer constants, and System public offsets now decode without Python.
  Twelve native and 18 targeted tests passed, along with the TPU and engine
  differential suites. BOMBKI output matched in 3.20 s wall.
- 2026-11-27 S7 TPU interface types: interface-type decoding now returns
  native layout errors; the extension converts them at the API boundary.
  The TPU and engine differentials and 18 targeted tests passed. BOMBKI
  emitted unchanged Pascal in 3.24 s wall.
- 2026-11-27 S7 TPU variant records: native layout validation separates
  common fields and variant arms. Thirteen native tests, 18 targeted
  tests, and both differential suites passed. BOMBKI emitted unchanged
  Pascal in 3.03 s wall.
- 2026-11-27 S7 TPU interface type core: the Python-free build now
  decodes record fields, arrays, pointers, strings, and procedural types.
  Fourteen native tests, 18 targeted tests, and both differential suites
  passed. BOMBKI emitted unchanged Pascal in 3.05 s wall.
- 2026-11-27 S7 complete TPU decoding: assembled the native TP 5.5 and
  7.0 models, including variable names, typed constants and source dates.
  Sixteen native tests, 28 targeted tests, both differential suites and
  eight DOSBox checks passed. DIGIWARR retained the exact link and cyan
  System comment. BOMBKI emitted unchanged Pascal in 3.22 s wall.
- 2026-11-27 S7 stock TPU discovery: the forge now loads stock units
  through the native decoder in toolchain order. Engine differentials and
  21 targeted tests passed. BOMBKI emitted unchanged Pascal in 3.17 s wall.
- 2026-11-27 S7 forged variable model: native code builds declarations
  for own variables, imported siblings, and standard files. Seventeen
  native tests, 21 targeted tests, and engine differentials passed.
  BOMBKI emitted unchanged Pascal in 3.16 s wall.
- 2026-11-27 S7 native TPU forge: entry selection, segment patching,
  image construction, and reconstruction metadata now compose in a
  Python-free call. Nineteen native tests, engine parity, 21 targeted
  tests, and eight DOSBox checks passed. DIGIWARR retained the exact
  link and cyan System comment; BOMBKI output matched in 3.34 s wall.
- 2026-11-27 S7 linked-unit code analysis: native frame discovery and
  RET-aligned chunking now drive linked-unit analysis. Twenty native
  tests, 1,068 core tests, both differential suites, and eight DOSBox
  checks passed. DIGIWARR retained the exact link and cyan System comment;
  BOMBKI output matched in 2.97 s wall.
- 2026-11-27 S7 linked-unit string analysis: native code traces startup
  entries and scans linked units for short-string runs and code references.
  Twenty-three native tests, 1,068 core tests, both differential suites,
  and eight DOSBox checks passed. DIGIWARR retained the exact link and cyan
  System comment; BOMBKI output matched in 2.85 s wall.
- 2026-11-28 S7 linked span conversion: Rust collects local evidence,
  retries shape recovery, and renders linked bodies from resolved
  unit symbols. Both differential suites, 1,068 core tests, and all
  eight DOSBox checks passed. DIGIWARR retained the exact link and
  cyan System comment; BOMBKI output matched in 2.95 s wall.
- 2026-11-28 S7 compiler and linker services: the native library runs
  Turbo Pascal, relinks repointed TPU initialization entries, and
  measures byte and MAP differences. Both native compiler probes,
  the ledger differential, 1,068 core tests, and eight DOSBox checks
  passed. DIGIWARR retained the exact link and cyan System comment;
  BOMBKI output matched in 2.86 s wall.
- 2026-11-28 S7 linked-unit text: native code planned and rendered
  the three procedure bodies at DIGIWARR paragraph $19FF, retaining
  source-line byte counts for debug relaying. Forty-three native
  tests, both differential suites, 1,068 core tests, and eight DOSBox
  checks passed. DIGIWARR retained its exact link and cyan System
  comment; BOMBKI output matched in 2.70 s wall.
- 2026-11-28 S7 standalone forged TPU: native declarations, signature
  lookup, debug tables, and forged bodies reproduced MONSTRA.TPU's
  Pascal byte-for-byte. Forty-six native tests, both differential suites,
  1,068 core tests, and eight DOSBox checks passed. DIGIWARR retained
  the exact link and cyan System comment; BOMBKI output matched in
  3.10 s wall.
- 2026-11-28 S7 direct TPU source and objects: standalone output
  matched Python on eighteen TPU inputs and twenty-two OMF sidecars.
  Forty-six native tests, both differential suites, 1,068 core tests,
  and eight DOSBox checks passed. DIGIWARR retained its exact link and
  cyan System comment; BOMBKI output matched in 2.70 s wall.
- 2026-11-28 S7 TPU checksum and verification: the standalone
  compiler path rebuilt CRT, DOS, OVERLAY, MONSTRA, PRZEDM, and SWIAT
  byte-for-byte. Three native compiler probes, both differential
  suites, 1,068 core tests, and eight DOSBox checks passed. DIGIWARR
  retained its exact link and cyan System comment; BOMBKI output
  matched in 2.76 s wall.
- 2026-11-27 S7 linked-unit data carving: native code carves pointer,
  table, record, string, file, and buffer cells. Twenty-four native
  tests, 1,068 core tests, both differential suites, and eight DOSBox
  checks passed. DIGIWARR retained the exact link and cyan System
  comment; BOMBKI output matched in 2.58 s wall.
- 2026-11-27 S7 linked-unit types: native code emits and orders
  pointer and record type declarations. Twenty-five native tests,
  1,068 core tests, both differential suites, and eight DOSBox checks
  passed. DIGIWARR retained the exact link and cyan System comment;
  BOMBKI output matched in 2.56 s wall.
- 2026-11-27 S7 linked-unit variables: native declarations preserve
  odd addresses, record lower bounds, and absolute overlays. Twenty-six
  native tests, 1,068 core tests, both differential suites, and eight DOSBox
  checks passed. DIGIWARR retained the exact link and cyan System comment;
  BOMBKI output matched in 2.58 s wall.
- 2026-11-27 S7 linked-unit procedure frames: native code decodes
  ordinary and special shells, trims the middle, and identifies
  spans needing parameter recovery. Twenty-seven native tests,
  1,068 core tests, both differential suites, and eight DOSBox checks
  passed. DIGIWARR retained the exact link and cyan System comment;
  BOMBKI output matched in 2.62 s wall.
- 2026-11-27 S7 linked-unit headers: native source assembly emits the
  interface, implementation declarations, absolutes, and forwards.
  Twenty-nine native tests, 1,068 core tests, both differential suites,
  and eight DOSBox checks passed. DIGIWARR retained the exact link and
  cyan System comment; BOMBKI output matched in 2.60 s wall.
- 2026-11-27 S7 linked-unit call evidence: native code reads callee
  cleanup sizes and selects forward declarations. The cleanup path
  passed 1,068 core tests and eight DOSBox checks, including the exact
  DIGIWARR link and cyan System comment. With native forward selection,
  31 native tests, 424 targeted tests and both differentials passed.
  BOMBKI emitted unchanged Pascal in 2.67 s wall.
- 2026-11-27 S7 parameter evidence: native code inventories BP accesses,
  classifies scalar slots, and checks caller coverage for unused slots.
  Thirty-two native tests, 1,068 core tests, three differential suites,
  and eight DOSBox checks passed. DIGIWARR retained the exact link and
  cyan System comment; BOMBKI output matched in 2.63 s wall.
- 2026-11-27 S7 wide parameter evidence: native code recognizes LongInt
  pairs and Real triples. Thirty-two native tests, 1,068 core tests,
  three differential suites, and eight DOSBox checks passed. DIGIWARR
  retained the exact link and cyan System comment; BOMBKI output
  matched in 2.62 s wall.
- 2026-11-27 S7 complete parameter recovery: native code resolves far
  pointers, sized strings, and hidden results, then checks the slot
  layout against caller cleanup evidence. Thirty-three native tests,
  1,068 core tests, three differential suites and eight DOSBox checks
  passed. DIGIWARR retained the exact link and cyan System comment;
  BOMBKI output matched in 2.69 s wall.
- 2026-11-27 S7 span frame planning: native code identifies scalar
  result reloads, accounts for frame temporaries, and checks relocations.
  Thirty-four native tests, 1,068 core tests, both differential suites,
  and eight DOSBox checks passed. DIGIWARR retained the exact link and
  cyan System comment; BOMBKI output matched in 2.62 s wall.
- 2026-11-27 S7 local frame layout: native code places scalars,
  strings, files, pointers, buffers, arrays, and padding. Thirty-five
  native tests, 1,068 core tests, both differentials and eight DOSBox
  checks passed. DIGIWARR retained the exact link and cyan System
  comment; BOMBKI output matched in 2.91 s wall.
- 2026-11-28 S7 span text structure: native code orders recovered
  statements, control-flow blocks, labels, and fallback assembler runs.
  Thirty-six native tests, 1,068 core tests, both differential suites,
  and eight DOSBox checks passed. DIGIWARR retained the exact link and
  cyan System comment; BOMBKI output matched in 2.85 s wall.
- 2026-11-28 S7 linked statement rewrites: Rust computes conditional
  goto, nested conjunction, and header folding edits. Thirty-seven
  native tests, 1,068 core tests, both differential suites, and eight
  DOSBox checks passed. DIGIWARR retained the exact link and cyan
  System comment; BOMBKI output matched in 2.85 s wall.
- 2026-11-28 S7 span assembler text: native BASM emission preserves
  labels, fixes relocation references, and retains line identities.
  Thirty-seven native tests, 1,068 core tests, both differential suites,
  and eight DOSBox checks passed. DIGIWARR retained the exact link and
  cyan System comment; BOMBKI output matched in 2.85 s wall.
- 2026-11-28 S7 standalone EXE fixtures: `--only-main` matched the
  Python output for the ten TP 5.5 and TP 7.0 EXE fixtures. The native
  input suite, reconstruction and unit differentials, 1,068 core tests,
  and eight DOSBox checks passed. DIGIWARR retained its exact link and
  cyan System comment; BOMBKI output matched in 3.39 s wall.
- 2026-11-28 S7 EXE pre-entry and bundle planning: Rust classifies the
  pre-entry regions and plans bundle relocation dependencies and unit
  groups. Pre-entry output matched Python for ten fixtures and five
  corpus EXEs. All 1,068 core tests and eight DOSBox checks passed,
  including DIGIWARR's exact link and cyan System comment. BOMBKI
  output matched in 2.99 s wall.
- 2026-11-28 S7 native EXE statement groups and pre-entry wrappers:
  body items retain instruction spans and label ownership through the
  statement splitter. The ten EXE fixtures still matched Python.
  TPC 7.0 recompiled a standalone pre-entry wrapper probe to the same
  image, entry point, and relocation table. Fifty-two native tests,
  four native compiler probes, both differentials, 1,068 core tests,
  and eight DOSBox checks passed. DIGIWARR retained the exact link and
  cyan System comment; BOMBKI output matched in 2.85 s wall.
- 2026-11-28 S7 native uses order and OMF fallback: native bundle
  planning matches startup calls to link order and renders PAS+OBJ
  unit wrappers. A Python-free TPC 7.0 probe preserved the OBJ code
  and initialized it at offset zero. The project differential, 1,068
  core tests, and eight DOSBox checks passed. DIGIWARR retained its
  exact link and cyan System comment; BOMBKI output matched in 2.84 s
  wall.
- 2026-11-28 S7 native data ownership and unit fallback: Rust gathers
  DS references, partitions shared globals, and qualifies their names.
  A prepared source candidate that declined conversion linked as
  PAS+OBJ at the original init offset. Fifty-four native tests, five
  compiler probes, the project differential, 1,068 core tests, and
  eight DOSBox checks passed. DIGIWARR retained its exact link and
  cyan System comment; BOMBKI output matched in 2.96 s wall.
- 2026-11-28 S7 native verification and System recovery: the native
  retry driver recovered and linked a prepared DIGIWARR bundle
  byte-for-byte, including the exact `[TPU req due to 11/26 blocks used]`
  marker. The starting source bundle came from the Python reference.
  Fifty-four native tests, six opt-in probes, the project differential,
  1,068 core tests, and eight DOSBox checks passed. BOMBKI output
  matched in 2.67 s wall.
- 2026-11-28 S7 standalone EXE project CLI: the default CLI now emits
  System symbol provenance and matches the ten EXE main-source
  fixtures. All five TP 7.0 fixture bundles matched Python, including
  their ledgers' byte-perfect records where present. TPC 7.01
  reproduced ASM1, ASM2, EMPTY, and NOSC exactly; HELLO matched the
  reference's zero-diff ledger without byte equality. A native
  compiler probe rebuilt a linked OBJ unit from its EXE byte-for-byte.
  Fifty-four native tests, seven opt-in probes, the differentials,
  1,068 core tests, and eight DOSBox checks passed. DIGIWARR retained
  its exact link and cyan comment; BOMBKI output matched in 3.85 s wall.
- 2026-11-28 S7 shared declarations and native CLI retries: the native
  variable plan matched the checked BOMBKI DS model and ownership
  ranges, and HELLO's prepared globals emitted the same main source.
  A TPC probe preserved the symbolic stack-check call in a relocated
  pre-entry wrapper. Fixture project directories still matched Python
  after switching the CLI to native retries. The prepared DIGIWARR
  bundle linked byte-for-byte with the exact 11/26 marker; 54 native
  tests, seven opt-in probes, 1,068 core tests, and eight DOSBox checks
  passed. BOMBKI output matched in 2.73 s wall.
- 2026-11-28 S7 counted-loop workspace: the same OTCHLAN pre-entry
  instructions declined the Rust Byte `for` row without record evidence
  and accepted it with Python's `G0346` layout. The native pre-entry
  sweep found the two string fields and the enclosing bound 20, ahead of
  the reused counter's fallback 200. Folding the straddled layout from
  `02D6h` to `0346h` yielded the same `array[1..20]`, record fields, and
  `TPD_CODE_PREFIX_26` locals as Python. The loop now bounds `L2843` by
  `Length(G0346[L2824].F000B)` and TPC 7.01 puts the concatenation
  temporary back at `[bp-0C5Ch]`. The standalone whole-shell route linked
  with recovered System: 10 ledger files, zero differences, and equal
  SHA-256 digests for the complete OTCHLAN EXEs. The BOMBKI Python
  main smoke matched its saved output in 3.112 s wall.
- 2026-11-28 S7 System recovery: OTCHLAN's generated `TPDLOW` constant
  already owns the 134 initialized bytes before System's constants.
  Reusing that exact carrier in the recovery candidate let TPC 7.01
  reproduce the raw-route executable byte-for-byte. The standalone CLI
  reported 10 ledger files and zero differences, and the compiler test
  compared the entire EXE to the original.
  With the splice enabled, the recovery probe matched the EXE length,
  header layout, and relocations; its sole differing byte was `AA69h`,
  the displacement of a string-concatenation temporary (`[bp-0C5Ah]`
  rebuilt instead of `[bp-0C5Ch]`). The Python reference recovered the
  enclosing counted loop over `G0346`; the Rust splice left it in BASM.
  The BOMBKI Python main smoke matched its baseline in 3.001 s wall.
- 2026-11-28 S7 whole-shell splice: the Rust and Python probes agreed on
  46,171 trace lines across OTCHLAN, DIGIWARR, and BOMBKI. The comparison
  used the same helper and synthetic unit-name maps, no variable map, and
  identical raw span groups. It covered rejection reasons, candidate and
  replacement text, line spans, instruction sites, and group boundaries.
  Accepted counts were 28, 10, and 19 respectively. The
  standalone route is opt-in (`TPDECOMP_MAIN_PROCS_AS_UNITS=1`). TPC 7.0
  linked that DIGIWARR route byte-for-byte after restoring symbolic BASM
  global references, with a `7/26` stock-System control. Compared with
  the `11/26` Python bundle control, the Rust control omits blocks 30
  (short strings), 36 (random numbers), 37, and 39 (Str/Val). The
  OTCHLAN TPC 7.01 trial had 4,003 masked main differences; its first
  System stack-check operand was `02CDh` in place of `0530h`. The
  default route retained its 84-difference ledger. The BOMBKI standalone
  splice trial still hit TPC error 124. The BOMBKI Python main smoke
  matched its baseline in 2.717 s wall.
- 2026-12-12 Standalone pre-entry and call recovery:
  - `probes/py/mixedg_probe.py` tried switching `$G` after a parameterized
    assembler procedure. TPC 7.0 and 7.01 rejected PM and MP with Error 17
    (invalid compiler directive). The PP and MM controls emitted LEAVE and
    POP BP respectively in the procedure and main. Keep a mismatched raw
    teardown until a compilation test supports a different wrapper.
  - A `JE` to the last C3 in a 13-byte prefix used to charge 14 bytes.
    Count only trimmed returns and check the branch position against the
    regenerated teardown. A data-only suffix contributes no implicit RET.
    The unclaimed `abc`, `def` suffix now emits two dead writes in main;
    a split main cannot take that pool. A branch to a removed instruction
    keeps its bytes instead of a dangling label.
  - A mixed leaf can retain numeric guards even with no caller hint. In
    `probes/py/twingoto_probe.py` and `probes/py/longtwin_probe.py`, the
    TPC 7.01 conditional goto consumed the inverted skip and a transfer.
    The typed LongInt test keeps `if G0052 = 0 then goto L0019;` for the
    `75 02 EB 04` tail. A second edge into the transfer vetoes the lift.
  - Raw parameters keep the caller's hidden result outside `ret N`. A
    bounded string input uses a named type and `const` so TPC does not
    duplicate the copy in the body. With `TPDECOMP_MAIN_PROCS_AS_UNITS=0`,
    OTCHLAN main now passes G027C to prefix 26 at CC52h and CF8Ch.
- 2026-12-12 Standalone main grouping test parity:
  - The Python metric test checks the header from `reconstruct(data, name)`
    and the costs from `_asm_groups(data)` without variable names. Measuring
    the inferred BOMBKI source instead gave 33622.21 for the body. The Rust
    `asm_group_metrics` entry now groups without a variable model and counts
    only trimmed returns. A trailing data group contributes no implicit RET.
    Main-only targets retain their entry labels. Dead writes pay for the
    pooled records, and program listings keep the short-jump margin. When
    a trial pool splits the body, the retry retains in-place label edits
    but discards the trial's line insertions and replacements.
  - All 52 unbound group costs matched Python to two decimal places. BOMBKI
    measured 20 pre-entry groups (maximum 10961.26) and one body (27746.70).
    OTCHLAN measured 30 pre-entry groups (maximum 19709.86) and one body
    (2525.06). The original assertion is `< 32700` for each group. A separate
    BOMBKI test retains the bundle's single inline body (33214.09) and its
    36800 cap.
  - A pinned goto costing more than the combined statement budget but less
    than the body budget previously passed the first unspanned attempt.
    The same tape now reports the B385h pin on that attempt, succeeds on
    retry and retains the goto with located procedures. An unpinned split
    can still regroup the fresh body under the larger cap.
  - The CLI signature test runs an isolated installation, so extraction
    must create its private cache. The checked wrapper test recompiles the
    whole procedure and checks the symbolic System call on the raw route.
- 2026-12-12 Independent OTCHLAN Crt compiler checks:
  - With stock Crt removed from the private TPL and no supplied Crt TPU,
    the extracted OBJ hit TPC Error 46 on `TPDR1BAE`. The bundle now emits
    `TPD1BAES` for the patched wrapper. Its zero-length code segment supplies
    the public while stock System supplies the bytes. The OBJ also needs the
    matched unit's 20 bytes of DATA. The object writer recovers the offset
    fixups only if the linked words agree on one base and account for every
    variable block. All 67 DATA fixups in `Crt.OBJ` gave base 58EEh when
    compared with the original EXE.
  - TPC 7.01 emitted a 16-byte checked wrapper around the original init.
    The native linker derives the target from the call relocation after
    checking the instructions, stack check and external procedure signature.
    With the init at 000Dh the independent PAS+OBJ link matched all 137376
    bytes of `corpus/OTCHLAN.EXE` and the provided-Crt ledger relink. The
    supplied TPU provides relocation metadata for object generation; it is
    excluded from the independent compiler inputs.
  - None of those 67 words straddled a record boundary. A separate 1030-byte
    OMF sample with a DATA offset or segment word at 03FFh produced identical
    Python and Rust objects, each missing FIXUPP. Moving that word to 03FEh
    or 0400h retained one FIXUPP record.
- 2026-12-12 Standalone Rust verification:
  - Live collection matched the updated test census: 1441 Python and 1550
    standalone Rust IDs. The Python mappings are 1428 full, nine partial
    and four incompatible. The remaining differences concern accelerator
    dispatch, binding conversions and the external alignment driver.
  - Release Cargo with `--no-default-features` passed 1393 default tests
    and reported 157 opt-in passes across 44 targets. Three opt-ins are
    explicit standalone no-ops. The live nested and row replay checked
    8663 calls from 44 freshly captured cases. All 1428 fully mapped Rust
    cases and all nine partial cases passed. The compiler tests ran serially
    and all tracked emulator processes exited.
    `cargo check --offline --all-targets` passed.
  - The BOMBKI main-only sources matched across 84300 bytes. Wall times were
    6.265 s for `de.py` and 1.589 s for the standalone release executable.
- 2026-12-02 Oversized main prefixes and legacy shared data: pack
  relocation-free assembler runs before cutting. For prefixes beyond the
  statement-part limit, the native project linker moves the appended
  `TPDPFX.OBJ` bytes before entry, restores the temporary offset word, and
  adjusts the MZ relocations and MAP. `probes/py/large_prefix_probe.py`
  rebuilt the packed part, large prefix with a near caller, empty main,
  and prefix with a loader relocation byte-for-byte under TPC 7.0 and
  7.01. The legacy data planner can try removing filler covered by
  `TPDLOW` and System. It keeps the original plan unless the alternative
  rebuilds the executable byte-for-byte; the compiler test covers both
  acceptance and rejection.
- 2026-12-02 Standalone fixes from the harmful conformance rows: the
  CLI loads configuration before dispatch, selects the toolchain before
  checking its recorded hash, publishes Latin-1 PAS files, and invalidates
  the old byte-perfect record before publishing new files. TPU
  verification runs before publication. Link markers survive comment
  suppression. The main renderer keeps unmatched streams and untyped
  prefixes, retries pinned statements and parameter cuts, and restores
  the piece and ownership maps after failed splices. Conditional ranges
  and grouped file writes now contribute their split constraints and
  costs. Bundle planning orders interface dependencies, can retain a
  shared-data host and its declarations in an OBJ wrapper, and falls
  back to a main listing when the bundle fails. Linked source candidates
  with ineligible initialization or nonzero tails keep their OBJ route.
  The direct TPU renderer uses the same $G+ decision for the directive and
  instruction admission. TPC rebuilt BOMBKI (including with comments
  disabled), DIGIWARR, and OTCHLAN byte-for-byte; the OTCHLAN check passed
  with pre-entry splicing enabled and disabled. The TPU CLI checks rebuilt
  OVERLAY and MONSTRA byte-for-byte. The Python BOMBKI main smoke took
  4.875 s wall. Oversized pre-entry pieces without a safe RET cut and
  shared-prefix clipping that needs TPDLOW link evidence remain open.
- 2026-12-02 Standalone probe-first batch 2, ten census rows:
  - `06-ds-text-string-jump-gates`, `08-s5-string-site-classification`,
    and `08-s5-compare-string-site`: decoded `67 E3` (JECXZ) now
    counts as a branch in the DS string classifiers. The regression
    test checks both classifiers and keeps the existing F2 guard.
  - `08-frame-array-carve` and `08-sweep-local-string-arrays`:
    the frame pipeline now carries array candidates in discovery
    order. Two strides sharing BP-0040h changed order in the old
    hash map. Reversing the decoded uses now reverses the selected
    declaration, as it does in the Python sweep.
  - `08-record-sweep-placement`: string singleton folds now check
    the original table extents. In the regression, folding the
    table at 0064h no longer lets a second fold claim part
    of its original prefix. The later cluster pass still uses the
    updated extents.
  - `07-project-file-overlay`: a first candidate whose tail crosses a
    scalar leaves the record intact; a second candidate can commit
    both its cuts. The native transaction is pinned by a synthetic
    layout fixture. No change was needed.
  - `08-library-standard-file-ownership`: the checked-open fixture
    keeps the file application-owned when an earlier procedure
    is rejected on skipdata. A located span with an incomplete
    decoded body is still untested.
  - `07-project-shared-data-declarations`: a demoted library write
    unblocks filler containing an application read; the matched
    non-demoted control keeps it. The differing per-owner policy
    for foreign-only filler still needs a linked fixture.
  - `08-owner-declarations`: an indivisible LongInt crossing an
    owner boundary correctly declines the declaration; the aligned
    control renders both exact extents. The production legacy
    retry remains available when the per-owner plan declines.
- 2026-12-02 Standalone probe-first batch 1, ten census rows:
  - `06-ds-foreign-ownership`: the production caller supplies a measured
    range only for System. The foreign-unit range API does not change
    classification at that caller.
  - `07-project-data-carrier`: the LOW-INPUT case in
    `probes/py/dsfixup_probe.py` checked the OBJ loader relocation and
    got identical EXEs with `Input` or `Low` and TPDLOW linked under
    TPC 7.0 and 7.01. No carrier switch is needed for this fixture.
  - `07-project-data-pad`: the bundle scanner now ignores literals and
    comments when checking for visible I/O. `Assign(F, 'WriteLn(')`
    previously suppressed the pad. Both compilers placed the DBQ
    first cell at 0050h in `probes/py/database_probe.py`.
  - `08-library-standard-file-ownership`: both pre-entry scans use
    Assign and checked Reset/Rewrite evidence; the OTCHLAN ownership
    test pins standard Texts at 5902h and 5A02h. Evidence lost on a
    partial unit decode remains a separate probe.
  - `05.scaled-data-tables` and `08-table-layout-selection`: the
    table sweep now sorts by base without changing the order of
    same-base stride evidence. For the decoded DS:0100h word/pointer
    fixture, swapping the uses swaps the winner as in the Python
    sweep. An unrepresentable extent declines. Both sweeps scope
    bounds and clusters to individual procedure bodies.
  - `07-project-scalar-overlay`: the reference generates one
    one-byte split per distinct, sorted anchor, so its replay does
    not change this native split sequence. The OTCHLAN byte-table
    source checks pin the existing absolute view and its consumers.
  - `07-project-file-overlay`: the OTCHLAN source checks pin the
    shortened 31EAh record and the absolute 3732h I/O view. The
    native path stages both filler cuts before shortening the record.
    A second candidate after a refused first split still needs a probe.
  - `07-project-shared-data-declarations` and `08-owner-declarations`:
    the BOMBKI declarations test pins the main and two owner extents.
    Foreign filler unblocked by a demoted write and fitted cells
    that cross a new owner boundary remain open.
- 2026-12-02 Standalone main-only DS padding now counts emitted pre-entry
  Pascal file transfers. In the TPC 7.01 reproduction, only the pre-entry
  procedure called `WriteLn`. The reconstructed program inserted `P0050`
  and its main store moved from DS:0052h to DS:0054h on recompilation.
  The compiler regression test checks that the reconstructed main store
  stays at DS:0052h, with the `WriteLn` still in the pre-entry procedure.
- 2026-12-02 Standalone OBJ-to-source far entries: a framed OBJ caller
  no longer forces an otherwise recoverable callee back to OBJ when every
  reference to it is a decoded far transfer to an exported entry. The OBJ
  names that entry in both fixups, clearing the original offset addend.
  Sibling TPU naming keeps the entry symbol that the OBJ already uses.
  Segment-base references retain the original OBJ fallback. The
  `probes/py/obj_source_entry_probe.py` CALL/JMP control left offset 0000h
  after TPC 7.0 and 7.01 moved the target to 000Ch; paired fixups followed
  the moved entry. The native forced-OBJ caller probe rebuilt byte-for-byte
  with each compiler while keeping the callee in Pascal.
- 2026-12-02 Standalone decoded scale matchers now decline a shift run
  when its factor no longer fits `i64`. The regression test keeps the
  62-shift result and checks that 63 shifts decline in the field,
  pointer-table, string-table, scaled-index and mixed-call paths.
  CLI reachability of the original panic was not established.
- 2026-12-02 Standalone INI options now collect more-indented continuation
  lines before validating values. The native CLI test covers a multiline
  compiler list across a blank line and comment, a multiline output
  choice, and a following option at the original indentation. A missing
  list separator and an invalid multiline boolean remain errors. This
  closes the reproduced continuation rejection in `01-config-ini-syntax`.
- 2026-12-02 Standalone category-2 follow-up at 776c058: 912 rows retain
  their original grades and evidence. Priorities are 3 fix first, 62
  probe first, 323 conditional, 187 edge cases, 69 contract gaps, 23
  source-recovery gaps, 222 benign, 6 changed since the audit, and 17
  unresolved. Counts are rows, not independent defects. Explicit decisions
  and evidence-based family assignments are distinguished in the local
  `build/tmp/independent-code-census/triage-standalone-watch.tsv`.
  The three fix-first rows cover two issues. Python detection accepts
  an indented continuation in `[compiler] toolchains`; current Rust
  detection exits 2 on that input. The audit's decoded 63-SHL chain
  panics in standalone matching; current M1 still has the checked
  multiplication followed by `expect`. CLI reachability of that panic
  remains unverified. First compiler probes should cover OBJ-to-source far
  entry repointing and DS carrier/padding, followed by competing layouts,
  nested branch ownership, linked call typing, and sibling TPU placement.
  Keep missing progress, census and checksum accounting distinct from
  artifact failures; native checksum batching is already parallel.
- 2026-12-02 Production census impact triage: of 985 standalone rows
  with a conformance difference, 25 were marked harmful, 912 conditional
  or uncertain, and 48 neutral or beneficial. Related rows can describe
  the same defect. Priorities include stale byte-perfect records,
  compiler-facing source encoding, dependency order, and reconstruction
  fallback and rollback. UTF-8 stdout is accepted for terminal output;
  that assessment does not change the Latin-1 compiler artifact contract.
  The triage retains both original compliance grades.
- 2026-12-02 Independent production code census at c8d2fda: ten source
  reviews graded 1,467 standalone contract rows independently for behavior
  (774 full, 662 partial, 31 noncompliant) and interface (708 full, 703
  partial, 56 noncompliant). Both grades were full on 482 rows. The
  census also accounts for 687 optional binding rows and 37 native-only
  rows. CLI findings use the working `main.rs` snapshot, with uncommitted
  parser changes distinguished from HEAD. Confirmed standalone gaps
  include Latin-1 stdout, OBJ-to-source relocation repointing, and
  compiler-batch progress/accounting access. The main reconstruction
  worksheets identify unverified branches separately from observed gaps.
- 2026-12-02 Fresh-extension helper checks: the enabled TPU path can
  bypass the Python span hook used to collect the reference contexts.
  Capture now disables acceleration only while collecting those contexts.
  With the freshly built extension, the 62-span count and both
  Move-buffer helper checks pass with their original assertions.
- 2026-12-02 Independent census ports: native numeric guards now expose
  the optional body-jump map, unit-string records carry overlap flags, and
  splitter writeback preserves shape instructions, twin instructions, and
  jump targets from the input. The TPU checksum evaluator follows Python's
  ordered 100-candidate batches, four workers, and source-keyed memo.
  The compiler test covered overlapping batches and the 350-request memo
  replay. The bare-write, alias, compiler verification, backend selection,
  live captures, signature provider, and sibling tests use the applicable
  native paths. The BOMBKI pure Python main smoke took 10.58 s and matched
  all 84,300 bytes of the native main output.
- 2026-12-02 Standalone contract gaps: Rust's serial compiler batching
  covers the checksum values but misses Python's parallel scheduler and
  memo accounting. The unit-string test recomputes overlap flags that the
  native API needs to return. The splitter replay projects out three
  line fields included in Python equality. All three are partial and
  need production ports with matching assertions.
- 2026-12-02 Long-condition census correction: the Rust renderer's goto
  and fallback checks pass, as does the Python qualifier test. The tests
  remain only partially compatible: the Rust path does not offer the
  qualifier's populated, empty, and absent body-jump map inputs.
- 2026-12-02 Independent standalone test census at e06355a: ten source
  reviews covered every case from live collection, including opt-in
  tests. Of 1,441 Python cases, 1,393 are fully covered by standalone
  Rust tests, 45 partially covered, and three have no counterpart.
  The three are default acceleration routing, foreign context
  conversion, and the Python binding's Found round trip. In reverse,
  1,210 of 1,528 Rust cases have full Python counterparts, 309 partial,
  and nine none. These grades are directional and concern assertions,
  fixtures, and execution paths; they do not report runtime results.
  The completed audit is separate from the existing mapped census.
- 2026-12-02 Physical unit frames: native rendering now follows Python's
  separate call evidence paths. Cross-unit interfaces remain available to
  render calls, but only same-paragraph calls feed local-frame inference.
  At DIGIWARR TPD0BB0:04BDh, the reference leaves the frame buffer and
  the call in BASM. Inferring a string for that buffer converted the call
  to qualified Pascal and made P044B eligible for a segment-base rename.
  The DIGIWARR declaration test passes with P044B restored. The pure
  Python BOMBKI main smoke took 14.02 s wall and matches all 84,300
  bytes of the native main output.
- 2026-12-02 Main procedure calls: native body grouping now emits Python's
  Pascal and inline BASM call markers for exact near calls to declared
  pieces, with the original instruction spans. The OTCHLAN legacy group
  reports four 3-byte markers and the reference 26-piece complement.
  TPC 7.01 rebuilt raw OTCHLAN.EXE byte-for-byte with splicing enabled
  and disabled. All four formerly marked OTCHLAN reference checks pass.
  The BOMBKI Python main smoke took 5.609 s; the default native output
  still matches all 84,300 source bytes.
- 2026-12-02 OTCHLAN bundle public aliases: ordinary native bundles now
  run the same segment-base public rewrite as the Python bundle. The
  two procedure-name differences were P6710 and P3A1E; the declarations
  and their qualified callers now use TPDR0D57 and TPDR13ED. The linked
  frame check matches 74 named frames, and the per-owner link retains
  the original data prefix. BOMBKI's Python main smoke took 3.580 s;
  its default native main matched all 84,300 source bytes.
- 2026-12-02 Remaining standalone test contracts: aligned 14 more pairs.
  Compatibility describes the assertion even when native output fails.
  Four OTCHLAN reference assertions still fail: named-frame count, 13ED
  declaration, legacy body markers, and the default Boolean public alias.
  The two Crt relink tests pass with the reference's provided TPU staged
  in TURBO.TPL. An independent native PAS+OBJ build still hits TPC Error
  46 on `TPDR1BAE`; it is covered separately from the mapped tests.
- 2026-12-02 Standalone test alignment: closed 773 of 796 partial
  pairs. Test-only live drivers feed fresh Python cases and results to
  standalone Rust for matchers, nested and rendering helpers, and S2-S6.
  The census retains 17 partial pairs and marks six exact OTCHLAN
  failures. The 13ED alias and Crt PAS+OBJ checks keep the original
  requirements; the latter hits TPC Error 46 on `TPDR1BAE`. The
  provided-Crt link and its ledger relink pass independently.
- 2026-12-02 Standalone test alignment: reviewed the source and fixtures
  for all 796 reciprocal partial pairs in the census. The
  [alignment proposal](rust-test-alignment-proposal.md) lists the test
  changes per pair, including which checks need the ordinary source route
  and which need a fresh reference comparison. Collection confirmed all
  mapped case IDs and tiers; this review leaves the tests and grades open.
- 2026-11-30 BOMBKI main source parity: a committed whole-shell splice
  now drops the raw short-string notes for the records it replaces.
  The splice regression keeps the procedure note and restores the
  literal note and bytes on call-resolution failure. The default Rust
  and Python `--only-main` files match all 84,300 bytes; Rust previously
  emitted 375 additional comments. The Rust opt-out output matches its
  baseline, and the raw BOMBKI compiler test still reproduces the EXE
  byte-for-byte. The Python main smoke took 12.676 s wall.
- 2026-11-30 Rust CLI parity: TP 7.0 `--only-main` builds the whole bundle
  without sibling TPU lookup, then selects the main file. The pre-entry
  splice is on unless `TPDECOMP_MAIN_PROCS_AS_UNITS=0`; the live BOMBKI
  and OTCHLAN main-only builds passed the frame-sweep threshold. The
  standalone CLI prints the Systex verdict without `-v` and writes no
  byte-perfect record. The BOMBKI main matched Python after removing
  standalone comment lines. The raw BOMBKI, OTCHLAN, and DIGIWARR
  compiler checks reproduced their input EXEs byte-for-byte with the
  splice enabled by default. Source comparisons still differ: the
  OTCHLAN main calls `TPD0D57.P6710` where Python calls `TPD0D57.TPDR0D57`,
  and the DIGIWARR main omits Python's `F0050` declaration. The Python
  BOMBKI main smoke took 6.127 s wall.
- 2026-11-30 Incompatible test repair: the config test now selects 7.01
  before applying the 7.0 preference, with both tools present. Four
  corpus capture tests pass through live standalone reconstruction.
  The S2 test still requires more than 100 frame-sweep epochs: the
  default BOMBKI and OTCHLAN plans reach 37; the whole-shell route
  passes. The Systex verification note appears with `-v` and is absent
  without it. Both assertions remain, with known-failure markers.
  The three standalone no-ops keep their names and explain why the
  extension boundary is absent. The census now has 639 full, 796
  partial, and five incompatible Python mappings.
- 2026-11-30 Rust test port audit: 634 of 1,440 Python cases have fully
  compatible standalone tests, 796 overlap partially, and 10 are
  incompatible. Cargo also lists 70 Rust-only tests. The audit separates
  frozen replay from live differential coverage and flags tests that
  force a non-default reconstruction route. All Python and Rust core
  cases passed. Of 147 Rust opt-ins, only the System CLI check failed:
  the required Systex diagnostic was absent from stderr.
- 2026-11-30 Rust test inventory mapped all 1,440 Python cases to
  standalone Rust tests. The final 16 cover Rust-side routing
  decisions, buffer and field arguments, and nested helpers. Malformed
  inputs check the native error or miss corresponding to the Python
  exception or miss. All 16 Python references and all 1,363 standalone
  Rust core tests passed. Python source and reference tests were unchanged.
- 2026-11-30 Word-reference helper parity: the standalone test uses the
  reference layout and all 50 tag/offset combinations, including the
  integer tag and the exact global, local, and value-parameter hits.
  The Python probe and standalone Rust share tag validation; native
  callers with string tags still use the same resolver. Both tests
  passed, bringing the census to 1,424 of 1,440.
- 2026-11-30 DIGIWARR piece-call test parity: the call at 0F03h enters
  1Ch bytes into the unspliced piece, so both listings keep its BASM
  call. With splicing, Python's call trace shows that the callee is
  the piece entry and L0F06 is already a Pascal label outside the
  assembler block. Both tests now pin the offset call and the Pascal
  call with its surrounding branch and label. The synthetic crossing
  ASM-label rejection still passes. The census reached 1,423 of 1,440,
  all 1,346 Rust core tests passed, and the spliced DIGIWARR rebuild
  kept its exact EXE and cyan 11/26 marker. Production rendering
  was unchanged.
- 2026-11-30 OTCHLAN Boolean-call test parity: the P273F scaled-string
  call still renders as expected. At the three P1570 negated-call sites,
  the adjusted byte-table JE and the Boolean-result JNE skip to the
  same join. The Python trace shows the two nested conditions before
  the existing AND fold and the compound guard afterward, matching
  the Rust listing and the byte-table test. The stale separate-header
  assertion now pins that compound guard in both tests. The census
  reached 1,422 of 1,440; all 1,345 Rust core tests and the spliced raw
  and cracked OTCHLAN rebuilds passed. Production rendering was unchanged.
- 2026-11-30 Standalone System names parity: the OTCHLAN library listing
  keeps unresolved far transfers as assembler data and can annotate
  them with System symbols. The provenance header needs both a source
  filename and a digest. Python and standalone Rust passed all five
  assertions, including equality after stripping brace comments. The
  census reached 1,421 of 1,440, and all 1,344 Rust core tests passed.
  BOMBKI, OTCHLAN, and DIGIWARR pre-link files and decisions matched in
  both splice modes. Six live compiler checks passed, including the
  exact DIGIWARR EXE and cyan 11/26 marker. BOMBKI main-only output
  matched in 3.128 s wall.
- 2026-11-30 BOMBKI linked CLI parity: the native main renderer retains
  original branch-target boundaries through block elision and condition
  folding, matching the Python pass order. The BOMBKI main count rose
  from 2,262 to 2,277 Pascal lines across six sites. Both report tests
  passed the exact unit and System rows, column alignment, and SHA-256
  receipt assertions. Only BOMBKI.PAS changed in the pre-link source
  captures; the OTCHLAN and DIGIWARR sources and decisions matched
  in both splice modes. The census reached 1,420 of 1,440, all 1,343
  Rust core tests passed, and the compiler checks retained the exact
  BOMBKI, raw and cracked OTCHLAN, and DIGIWARR rebuilds. DIGIWARR
  retained the cyan 11/26 marker. BOMBKI main-only output matched in
  11.442 s wall.
- 2026-11-30 BOMBKI no-ledger CLI parity: the native planner lets the
  source candidates converge before applying object relocation constraints.
  Relaying and indenting with restored TPU symbols eliminated the six
  extra PRZEDM lines. Python and standalone Rust passed the exact
  no-ledger report contract, bringing the census to 1,419 of 1,440.
  In the pre-link plans, only PRZEDM and SWIAT changed, both in
  whitespace. OTCHLAN and DIGIWARR source and decisions matched the
  previous captures with splicing enabled and disabled. Three BOMBKI
  compiler checks passed, including the named byte-exact rebuild.
  The spliced raw and cracked OTCHLAN compiler checks also passed.
  DIGIWARR retained its exact EXE and cyan 11/26 marker. BOMBKI
  main-only output matched in 3.048 s wall.
- 2026-11-30 BOMBKI no-ledger CLI parity trace: the Python reference passed
  with 1,529 Pascal lines, zero ASM lines and 33/33 spans for PRZEDM.PAS.
  Both CLIs removed the stale verdict, skipped linking, and printed the
  Crt object marker. The native no-ledger path kept TPD129D.PAS as
  PAS+OBJ because the unverified plan excludes inbound relocation
  targets before source-candidate convergence. The verifier's pre-link
  plan admitted all 33 PRZEDM spans, but counted 1,535 Pascal lines.
  On that plan, TPU renaming left the count unchanged and made six
  condition lines exceed 127 columns. The post-rename fold added one
  counted line at each site: two in POTWORY and four in MINIARENA.
  Interface fitting and blank padding left both sources at 1,575 physical
  lines. The native metric reproduced both counts from the saved sources.
  The no-ledger test remains unmapped at 1,418 of 1,440 verified.
- 2026-11-30 Far-goto split test parity: standalone BOMBKI reconstruction
  produced nonempty pre-entry groups and one main-body group. The native
  renderer splits those groups independently, so the test uses an unspanned
  synthetic tape to exercise the actual splitter: it retains the goto
  within budget and reports the B385h pin when a cut is required. The
  Python reference and Rust counterpart passed, bringing the census to
  1,418 of 1,440. Production rendering was unchanged.
- 2026-11-30 LongInt guard goto test parity: the standalone synthetic
  case checks the native formatted header, the 16-byte guard span
  and its structured join at 0200h, and the fused jump to L0300.
  A body without a transfer and a jump without a bound label both
  retain the structured guard. Python and Rust passed, bringing
  the census to 1,417 of 1,440. All 1,341 Rust core tests and the
  Python-feature build passed. Production rendering was unchanged.
- 2026-11-30 OTCHLAN counted-loop parity: the raw global-counter
  matcher stays available to units and pre-entry procedures.
  Two main-body loops with short backward branches now keep their
  assembler tails, matching the Python loop census. Both tests
  passed all four ReadLn assertions and counted exactly two
  multi-statement global for loops. The census reached 1,416 of
  1,440. The pre-link changes in the OTCHLAN capture were confined
  to the two loops and their labels; BOMBKI and DIGIWARR captures
  matched in both modes. All 1,340 Rust core and ten live compiler
  checks passed. Raw and cracked OTCHLAN rebuilt byte-for-byte in
  both modes; spliced DIGIWARR retained its exact EXE and cyan
  11/26 marker. BOMBKI main-only output matched in 11.774 s wall.
- 2026-11-30 OTCHLAN loop-exit parity: keep the short backward
  Boolean exit matcher in the main body and use the far-branch
  matcher in units and pre-entry procedures, as in Python. The
  spliced capture now renders the short KeyPressed exit as a
  call and a raw back branch. Python and Rust agree on the six
  ordered non-local until lines, with no AND-chain untils.
  The census reached 1,415 of 1,440. Default OTCHLAN and both
  BOMBKI and DIGIWARR captures matched before linking. All 1,339
  Rust core tests and eight live checks passed. Raw and cracked
  spliced OTCHLAN rebuilt byte-for-byte, and DIGIWARR kept the
  exact EXE and cyan 11/26 marker. BOMBKI main-only output matched
  in 7.123 s wall.
- 2026-11-30 OTCHLAN bare-goto parity: the main variable map omits
  byte-table aliases over scalar storage, and the main renderer
  leaves near numeric loop tails in BASM. The short jump over a
  direct byte increment at loop entry keeps its encoded bytes.
  The spliced OTCHLAN capture dropped exactly L10B6 and LC972,
  from 100 gotos to the Python reference's 98. Both tests passed,
  bringing the census to 1,414 of 1,440. BOMBKI and DIGIWARR
  pre-link captures matched in both modes. All 1,338 Rust core
  tests and ten live compiler checks passed. Raw and cracked
  OTCHLAN rebuilt byte-for-byte in both modes; spliced DIGIWARR
  retained its exact EXE and cyan 11/26 marker. BOMBKI main-only
  output matched in 5.896 s wall.
- 2026-11-30 OTCHLAN procedure-piece call parity: the standalone
  corpus test checks the native bound and split line records. All
  four direct body entry calls retain their three-byte widths,
  the pre-entry groups carry no Pascal call markers, and the
  reference's 26 remaining indices complete the set of 30 pieces.
  Native cross-piece references keep every piece live. The Python
  and Rust tests passed, bringing the census to 1,413 of 1,440.
- 2026-11-30 OTCHLAN main variable section parity: render unused
  declarations for the low-data gap and the aligned System footprint
  when the linked units supply those bytes. `F0052` and `F0088` now
  precede the procedures; the qualified `P66A7` assignment still
  renders. The Python reference and standalone Rust test passed,
  bringing the census to 1,412 of 1,440. Pre-link decisions matched
  in both modes; the only file difference in the OTCHLAN, BOMBKI,
  and DIGIWARR captures was the added OTCHLAN variable section.
  All 1,336 Rust core tests and ten live compiler checks passed.
  Raw and cracked OTCHLAN rebuilt byte-for-byte with splicing off
  and on. Spliced DIGIWARR retained its exact EXE and cyan 11/26
  marker. BOMBKI main-only output matched in 4.339 s wall.
- 2026-11-30 Main-body OR-of-ANDs source parity: group each AND leg and
  fold the header to one line when it fits. The OTCHLAN pre-entry
  header kept its unit-renderer layout. The native captures, with
  splicing off and on, changed only the affected main headers in
  OTCHLAN and BOMBKI and reduced each main-body group cost by 7.56.
  The DIGIWARR captures matched. The string OR-of-ANDs test passed
  in Python and standalone Rust, bringing the census to 1,411 of
  1,440. All 1,335 Rust core tests, 968 non-emulator Python core
  tests, and 15 live compiler checks passed. Raw and cracked
  OTCHLAN and raw BOMBKI rebuilt byte-for-byte in both modes;
  spliced DIGIWARR retained its exact EXE and cyan 11/26 marker.
  BOMBKI main-only smoke output matched in 3.549 s wall.
- 2026-11-30 OTCHLAN cyclic-unit linker parity: the unit-base alias pass
  now considers unit relocation targets. The spliced source renames
  P6710 and P3A1E and updates their qualified callers. The split-unit
  TPC 7.01 test checks 74 compiled frames, original unit order and
  startup calls, and the original data bytes. The per-owner test
  verifies the data layout through the prepared bundle link. Those
  two opt-in mappings and the Boolean header mapping bring the census
  to 1,410 of 1,440. Native pre-link decisions matched the prior
  BOMBKI, OTCHLAN, and DIGIWARR captures in both modes; only identifier
  renames changed the OTCHLAN and DIGIWARR source files. All 1,334
  Rust core and 968 non-emulator Python core tests passed. The live
  compiler gates passed 12 spliced and eight default-mode tests.
  Raw and cracked OTCHLAN and raw DIGIWARR rebuilt exactly in both
  modes; the spliced DIGIWARR gate also checked the cyan 11/26 marker.
  BOMBKI main-only output matched in 4.937 s wall.
- 2026-11-30 OTCHLAN cyclic-unit source parity: source units with a
  designated implementation partner retain the cycle split;
  TPD13ED's imports now appear under implementation. The native
  captures changed only the two uses clauses in TPD13ED.PAS, with
  main-procedure splicing both off and on. All 91 native OTCHLAN
  source checks, 1,333 Rust core tests, and 15 live compiler tests
  passed. Raw and cracked OTCHLAN rebuilt exactly in both modes;
  DIGIWARR retained its exact EXE and cyan 11/26 marker. Two
  reciprocal mappings bring the census to 1,407 of 1,440.
  BOMBKI main-only output matched in 4.906 s wall.
- 2026-11-30 OTCHLAN documentary System: the main-body renderer uses
  declared string capacities and the byte cast required by a
  zero-extended ShortInt index. A framed string assignment can name
  a fixed-capacity record field. With main-procedure splicing active,
  these three stores remove the last rendered calls to the extracted
  System in OTCHLAN.PAS. The documentary OBJ's DS fixup now names
  `Low` from TPDLOW. Three reciprocal mappings bring the census to
  1,405 of 1,440. Pre-link decisions and files matched for the
  BOMBKI and DIGIWARR captures. The Rust core passed 1,331 tests
  and the non-emulator Python core passed 968. All ten spliced live
  compiler tests and five default-mode OTCHLAN tests passed. DIGIWARR
  kept its byte-identical EXE and cyan 11/26 marker. BOMBKI main-only
  output matched in 3.350 s wall.
- 2026-11-30 Standalone unit-base aliases and System placement:
  the native planner keeps object-named publics and renames a free
  entry or, when allowed, one with only qualified source callers.
  System demand includes linked OMF externals; unused extractions
  keep their documentary bytes, while a verified stock candidate
  may use a zero-width alias. Four reciprocal mappings passed,
  bringing the census to 1,402 of 1,440. Planning decisions and
  emitted files matched the BOMBKI, OTCHLAN, and DIGIWARR baselines
  with main-procedure splicing both off and on. The native core
  passed 1,328 tests, all ten live compiler cases passed, and
  the BOMBKI main-only smoke matched in 3.409 s wall.
- 2026-11-30 Standalone record-field stores: direct record fields
  accept word arithmetic and byte-to-word widening. The OTCHLAN
  pre-link comparison changed three stores in OTCHLAN.PAS and kept
  the same 39 pre-entry candidates and unit span counts. The
  BOMBKI and DIGIWARR source and planning captures matched.
  Two reciprocal test mappings brought the census to 1,398 of
  1,440. The native core passed 1,324 tests across 43 suites;
  all ten live tests passed, including the raw and cracked OTCHLAN
  rebuilds and the byte-exact DIGIWARR rebuild with the cyan 11/26
  marker. BOMBKI main-only output matched in 3.231 s wall.
- 2026-11-30 Standalone signature cache: the native CLI can force
  extraction, and stock lookups reuse a disk cache while all provider
  SHA-256 digests match. The tests verified disk reuse, a forced
  extraction, a stale digest, invalid JSON, and BOMBKI project
  output after a forced refresh. Both Python references passed,
  bringing verified coverage to 1,396 of 1,440.
- 2026-11-30 Standalone linked Text recovery: Text-only I/O helpers
  recover the record at OTCHLAN ds:2B32h and convert its Assign,
  Reset, ReadLn and Close calls in TPD0D57. The pre-link comparison
  changed only TPD0D57.PAS. Raw and cracked OTCHLAN still rebuilt
  byte-for-byte, and DIGIWARR preserved its exact EXE and cyan 11/26
  marker. The native core passed 1,322 cases across 43 suites; the
  census reached 1,394 of 1,440. BOMBKI main-only output matched
  in 3.155 s wall.
- 2026-11-30 Standalone stock-patch contracts: the native CLI scans
  anchored stock windows and offers to record patches for project
  bundles. The writer restores moved TPU relocations and reuses an
  identical record and TPU. The OTCHLAN Crt test found one changed
  window with six spans; the offer test checked terminal and
  nonterminal responses, elapsed prompt time, repeated offers, and
  conflicting flags. The census verified 1,393 of 1,440 Python cases.
- 2026-11-30 Standalone decode, loop, and reachability contracts:
  text-built instructions derive IDs from the observed mnemonic
  table and shared decodes preserve instruction identity across
  independent lists. The native OVERLAY compiler batch evaluated
  all 350 vectors. The counted-loop test checks byte ownership
  and leaves equal bounds and externally targeted increments
  unfused. Native Crt reachability and routine ownership use the
  same traversal as the extension; the OTCHLAN fixture pinned
  296 instructions and 19 routines. The Python core passed all
  1,068 cases, and the preceding native core passed 1,316 cases
  across 43 suites. The census reached 1,391 of 1,440; the
  BOMBKI main-only smoke matched in 3.031 s wall.
- 2026-11-30 Standalone pre-entry listing and branch contracts:
  main-program BASM data uses `h` bytes and describes the dead
  statements that pool trailing records. Same-part jumps convert
  when they leave ASM-local pairs intact. The LongInt header at
  OTCHLAN CB46h owns its if/else join and renders without the
  LCBA6 goto. The compared DIGIWARR source changes only DB spelling;
  the exact EXE and cyan 11/26-block marker passed the compiler gate.
  Raw and cracked OTCHLAN rebuilt exactly after the control-flow
  change. The frame-string, packed-push, Crt-call, and bare WriteLn
  ports brought the census to 1,385 of 1,440. The BOMBKI main-only
  smoke matched in 2.683 s wall.
- 2026-11-30 Standalone statement budgets, TPU exclusion, and span
  replay: every main and pre-entry group in the checked BOMBKI and
  OTCHLAN plans meters below 32,700. A supplied TPU excludes its PAS
  and OBJ from compilation, leaving an idempotent audit wrapper.
  Six CRT vectors scored equally in batched and individual compiler
  runs. The corpus matcher slice check and ordered TPU span result
  round trips also passed. Live BOMBKI and OTCHLAN suites passed
  all eight cases, and the BOMBKI main-only smoke matched in 2.665 s
  wall. The census reached 1,377 of 1,440 Python cases.
- 2026-11-30 Standalone progress and patched Crt contracts: main analysis
  announces once, the CLI keeps progress on stderr, and a bundle callback
  reports unit kinds without changing the files. Segment qualification
  rejects the TP 5.5 fixture. The three OTCHLAN Crt tests share a TP 7.01
  build: patch bytes match outside relocation words, the loose TPU
  relinks with the patched library, and the applied ledger records Crt
  once at 1B4Ch with both sizes at 1568 bytes. The census reached 1,370
  of 1,440 Python cases. BOMBKI's main-only smoke matched in 4.182 s
  wall. The opt-in DIGIWARR gate passed with its exact EXE and cyan
  11/26-block marker.
- 2026-11-30 Standalone frame sweeps and compiler contracts: the native
  frame planner and extension share the ordered nine-sweep operation.
  The checked frame, caller, and layout captures passed along with the
  62 captured TPU spans and the soft-abort verdict test. The standalone
  library honors the TPU checksum setting: OVERLAY rebuilt exactly
  with solving enabled and differed with the default setting. The
  TP 7.01 Dos and cyclic-unit round trips passed. The BOMBKI, OTCHLAN,
  and DIGIWARR source captures were unchanged, and the BOMBKI main-only
  smoke matched in 3.692 s wall. The census reached 1,362 of 1,440
  Python cases.
- 2026-11-30 Standalone project output and pre-entry census: BOMBKI's
  native CLI writes the same filenames and contents as its bundle plan.
  OTCHLAN's plan exposes the ordered list of 39 converted pre-entry
  candidates and reports zero rejections. Both reciprocal cases passed,
  bringing the census to 1,353 of 1,440 Python cases. The three opt-in
  BOMBKI compiler tests passed, and the main-only smoke matched in
  3.898 s wall.
- 2026-11-30 Standalone pre-entry call arguments: the main renderer
  consumes the contiguous global-string push run only for a bound
  single string slot at a spliced entry. OTCHLAN now emits the two
  `TPD_CODE_PREFIX_26(G027C)` calls; the raw and cracked EXEs still
  rebuild exactly. The BOMBKI and DIGIWARR captures are unchanged.
  Both reciprocal cases passed, bringing the census to 1,351 of
  1,440 Python cases. The BOMBKI main-only smoke matched in 3.671 s
  wall.
- 2026-11-30 Standalone comment-free bundles: strip notes after source
  planning, preserving compiler directives, linker metadata, string
  literals and TPU line positions. Checked BOMBKI and OTCHLAN pre-entry
  sources lose an adjacent stack-check toggle pair; the DIGIWARR
  capture is unchanged. Native BOMBKI with `comments = no` linked
  byte-perfectly and retained `{$L _TPD1C71.OBJ}`. The raw and cracked
  OTCHLAN compiler gates passed. The matching Python and standalone
  assertions bring the census to 1,349 of 1,440. The BOMBKI main-only
  smoke matched in 4.839 s wall.
- 2026-11-30 Standalone audit and checksum contracts: audit comments
  keep their Pascal delimiters balanced and report substituted braces.
  The checksum solver's synthetic checks pin the last-interface
  procedure rule and the fallback from 64 lucky candidates to the
  full small domain. The opt-in OVERLAY CLI test creates the exact
  record with the default solver and leaves it absent with `--no-solve`.
  All four Python and standalone Rust cases passed, bringing the census
  to 1,348 of 1,440 Python cases.
- 2026-11-30 Standalone EXE span counts: emitted source units report
  converted/total spans through the CLI ledger. Sibling naming carries
  the counts to the final filenames. A linked BOMBKI CLI run with TPC
  7.01 verified 0 differences and showed SWIAT `12 / 12`, PRZEDM
  `33 / 33` and MONSTRA `1 / 1`. The OTCHLAN reference and native
  plan agree on `1 / 1`, `49 / 49`, `15 / 15` and `11 / 11`.
  The 17C6 pre-link check also pins the typed low-table expression.
  Two reciprocal Python/Rust cases bring the census to 1,344 of
  1,440 Python cases. The BOMBKI main-only smoke matched in 3.103 s
  wall.
- 2026-11-30 Standalone BOMBKI sibling TPU layout: recover the original
  interface procedure order and uses clauses, reinsert the link-dropped
  PRZEDM `plik: Text` block, and relay body lines using matched TPU
  debug records. PRZEDM now emits the pinned single-line SERCE assignment
  and WriteLn. Lines that lengthen after naming wrap at Pascal token
  boundaries within the 127-column limit. The named bundle still compiles
  directly to the original EXE and the named TPU ledger rows match.
  Three reciprocal Python/Rust cases bring the census to 1,342 of
  1,440 Python cases. The BOMBKI main-only smoke matched in 3.125 s
  wall.
- 2026-11-30 Standalone BOMBKI pure Pascal: lift argumentless calls to
  earlier spliced entries, retaining assembler labels across any proposed
  split, and lift short Boolean repeat backedges. The BOMBKI main has
  zero assembly lines and zero Pascal gotos. The named and unnamed
  spliced rebuilds are byte-identical. The named plan compiles directly
  with TPC 7.01, and the MONSTRA, PRZEDM and SWIAT TPU ledger rows
  match their source rows on all six fields. The raw and cracked
  OTCHLAN compiler checks and the DIGIWARR byte-exact and cyan-marker
  gate passed. The BOMBKI Python main-only smoke matched in 2.713 s
  wall. Four synthetic or pre-link source cases and one live compiler
  case now have verified standalone counterparts, bringing the census
  to 1,339 of 1,440 Python cases.
- 2026-11-30 Standalone BOMBKI near conditional: the numeric if/else
  row now also recognizes a byte-fed word compare. The BOMBKI pre-link
  plan emits `if POR > FUKS` and drops its last Pascal goto. Named and
  unnamed BOMBKI rebuilds on the default route matched the original EXE.
  The spliced pre-link artifacts for OTCHLAN and DIGIWARR were unchanged.
  The BOMBKI main-only smoke matched in 3.074 s wall. This case and two
  OTCHLAN source cases passed in Python and standalone Rust, bringing
  the census to 1,334 of 1,440 Python cases. The Python core gate passed
  1,068 tests.
- 2026-11-30 Standalone `var` vote adoption: collect votes from emitted
  unit and main spans, select width-preserving changes from the shared
  data layout, and rerender once. The taint scan vetoes an Integer
  slot if an unsigned ES read links back to its `les`. OTCHLAN's
  pre-link plan agrees with the Python vote decisions for the six
  Byte cells and the three Integer slots; both P55CA calls now render
  in Pascal. Pre-entry singleton blocks honor the configured elision
  policy. BOMBKI's sibling names lengthened three elided lines to
  128 characters, so the renderer splits each at `then`; the named
  unit files match the preceding capture.
  The live raw and cracked OTCHLAN and raw DIGIWARR rebuilds match
  the original EXEs. DIGIWARR retains the exact cyan
  `[TPU req due to 11/26 blocks used]` marker in one round.
  Twelve Python cases passed against standalone Rust (one synthetic
  and eleven corpus cases), bringing the census to 1,331 of 1,440
  Python cases and 58 of the current 100-case EXE group. The standalone
  core gate passed 1,271 tests. The BOMBKI main-only smoke matched in
  4.928 s wall.
- 2026-11-29 Standalone data and matcher assertions: System cell
  trimming, RandSeed alias selection, and the `var` vote selector
  share typed Rust helpers with the Python extension. The vote
  battery pins a default byte cell, a measured Integer actual, and
  rejection when signedness evidence changes. The Random battery
  checks its typed heads, arithmetic tails, destinations, and long
  expression trees. The Real-slot battery rejects register-only
  operator helpers. The OTCHLAN source case pins the emitted `Inc`
  of the table-fill counter and the global cell. A freshly built
  Python extension matched the Python System trim, alias, and vote
  outputs across 200 seeded input sets. The OTCHLAN, DIGIWARR, and
  BOMBKI pre-link captures each matched their baseline. The BOMBKI
  main-only smoke matched in 2.864 s wall. Five assertion-equivalent
  cases passed, bringing the census to 1,319 of 1,440 Python cases
  and 47 of the current 100-case EXE group. The core gates passed
  1,068 Python and 1,259 standalone Rust tests.
- 2026-11-29 Standalone cross-unit signatures: the unit renderer now
  binds the recovered signature for a visible far entry, including
  its parameter slots, argument byte count, and result type. In the
  OTCHLAN capture, TPD0D57.PAS converted both breakout conditions
  and had no `or al, al` left. TPD17C6.PAS emitted the scaled-table
  actual to P3645 and all three adjusted-index guards fused with the
  negated call. The extra-tier Boolean-call reference still expects
  the negated call as a separate condition; it failed at that
  assertion with acceleration disabled, so its census row stays
  unmapped. The DIGIWARR changes in TPD0176.PAS and TPD0BB0.PAS
  include the Boolean call to P03A0 and ordinary calls with
  recovered scalar or pointer actuals. The live splice rebuild
  matched the original EXE in one round and retained the exact cyan
  `[TPU req due to 11/26 blocks used]` marker. The raw and cracked
  OTCHLAN rebuilds matched their EXEs, including the separate raw
  splice run. The BOMBKI pre-link files matched their baseline and
  its main-only smoke took 3.647 s wall. Four OTCHLAN source cases
  passed in both backends, bringing the census to 1,314 of 1,440
  Python cases and 44 of the current 100-case EXE group. The core
  gates passed 1,068 Python and 1,254 Rust tests.
- 2026-11-29 Standalone low-data table views: unit spans nominate the
  shared table layouts and the System data boundary caps their extent.
  The native OTCHLAN `TPDLOW.PAS` matches the Python pre-link source
  byte for byte, with one 134-byte initializer and the 0000h, 002Eh,
  and 005Bh one-based views. The `PREFIX_07` comparisons and the
  `Str`-fed append chain name the typed constant directly. TPC 7.01
  rejected the unqualified and qualified BASM offset operands for
  `Low` with error 5. The emitted Pascal table references retain the
  prefix without changing the original numeric operand; the raw
  and cracked OTCHLAN rebuilds matched their original EXEs, including
  the separate raw run with whole-shell splicing. The DIGIWARR and
  BOMBKI pre-link bundles matched their preceding captures. The
  DIGIWARR rebuild matched the EXE and kept the exact cyan
  `[TPU req due to 11/26 blocks used]` marker. BOMBKI's main-only
  smoke matched in 3.604 s wall. One synthetic emitter
  case and eight OTCHLAN source cases passed in both Python with
  acceleration disabled and standalone Rust. The census reached
  1,310 of 1,440 Python cases, including 40 of the current 100-case
  EXE group. The core gates passed 1,068 Python and 1,250 Rust tests.
- 2026-11-29 Standalone table overlays: the OTCHLAN unit-body sweep
  found the word table at 3732h and the byte table at 37ADh. The
  word overlay shortens G31EA to 39 elements and uses an absolute
  Integer array; the byte overlay keeps B37AE as ShortInt and uses
  an absolute Byte array. The matching file reads and writes render
  through G3732. The native TPD17C6.PAS capture renders the adjusted
  index but still emits the P3645 branch in assembly, leaving the
  fused adjusted-index case unmapped. The DIGIWARR pre-link files
  matched the earlier capture; the live rebuild matched the EXE and
  retained its exact cyan marker. The raw OTCHLAN splice rebuild
  matched the EXE under Turbo Pascal 7.01. The BOMBKI main-only
  smoke matched its baseline in 3.380 s wall. Four assertion-equivalent
  ports brought the census to 1,301 of 1,440 Python cases, including
  32 of the current 100-case EXE group. The standalone core gate
  passed 1,241 tests.
- 2026-11-29 Standalone shared layout sweeps: the bundle planner now
  collects pointer fields, string capacities, scaled array uses and
  record clusters from separately scoped bodies. It keeps initialized
  prefix bytes and ownership cuts outside the carve ranges. OTCHLAN's
  457Bh string array still uses its odd-address alias. TPD0D57.PAS
  declares the folded 1270h, 16E2h and 31EAh records with lower bound
  one, and the pointer-table field at 3048h renders as a Copy source.
  TPD13ED.PAS declares the nine-element 58CAh record from its local
  loop bound. The DIGIWARR pre-link files matched the preceding
  capture, and the live rebuild retained the exact cyan
  `[TPU req due to 11/26 blocks used]` marker and original EXE bytes.
  Turbo Pascal 7.01 rebuilt raw and cracked OTCHLAN byte for byte;
  the raw case passed separately with whole-shell splicing enabled.
  BOMBKI's pre-link files and main-only smoke matched their preceding
  captures. Its unnamed and sibling-named live rebuilds passed; the
  main-only smoke took 9.031 s wall with other checks running.
  Seventeen cases passed in Python with acceleration disabled and in
  standalone Rust. The census reached 1,297 of 1,440 Python cases,
  including 28 of the current 100-case EXE group. The core gates
  passed 1,068 Python and 1,237 standalone Rust tests.
- 2026-11-29 Standalone shared data refinement: unit statement evidence
  and main `Val` operands now refine owned filler cells after record and
  file layouts have claimed their storage. OTCHLAN kept the word evidence
  at 31E4h and 586Eh, rejected the unaligned 1747h word, and emitted
  Integer declarations at 31E4h, 586Ah, and 586Ch in TPD0D57.PAS.
  The new source emitted 45 `Val` statements across the four checked
  files. The initial DIGIWARR capture had split the initialized prefix's
  filler, preventing System recovery from restoring the original data.
  Reserving the prefix kept F0052 intact. A direct recovered-System
  rebuild then matched the EXE exactly and had zero masked differences
  in every ledger segment. The full DIGIWARR verifier retained the
  exact cyan `[TPU req due to 11/26 blocks used]` marker. The unnamed
  and sibling-named BOMBKI verifier cases both rebuilt byte for byte;
  its main-only smoke matched the baseline in 3.303 s wall.
  Eleven cases in the 100-case EXE group passed in standalone Rust
  and with `TPDECOMP_RUST=0`. The census reached 1,280 of 1,440 Python
  cases. The core gates passed 1,068 Python and 1,220 standalone Rust
  tests.
- 2026-11-29 Standalone parameter corpus tests: Python and Rust consumed the
  same byte-unchanged `tests/fixtures/PARAM.PAS`. The Turbo Pascal 7.01
  compile exposed 28 frames. The Rust tests matched the return and frame
  allocation expectations for 27 routines, the pinned string and nested
  call bytes, and all seven fields of each recovered parameter slot.
  Both Python references passed with `TPDECOMP_RUST=0`, and both
  standalone Rust counterparts passed in the serial compiler run. The
  census reached 1,269 of 1,440 Python cases. The core gates passed
  1,068 Python and 1,209 standalone Rust tests.
- 2026-11-29 Standalone configuration tests: the Rust CLI loads the shipped
  INI or an explicit replacement, validates options and compiler versions,
  and passes the configured compiler order to the ledger. HELLO's main
  source kept its provenance header by default and started at `program`
  with `comments = no`. The native alignment pass removed the exact
  F0051 pad in PADW1 only when enabled and the source was pure Pascal.
  Turbo Pascal 7.0 and 7.01 each rebuilt the kept and dropped forms to their
  original EXE bytes.
  The census gained 10 reciprocal mappings, including two live compiler
  cases, for 1,267 of 1,440 Python cases. All new reference cases passed
  with `TPDECOMP_RUST=0`. The core gates passed 1,068 Python and 1,209
  standalone Rust tests. The BOMBKI main-only smoke matched its baseline
  in 12.763 s wall while the core gates ran. DIGIWARR's opt-in pre-link
  files also matched their baseline; the live rebuild passed byte equality
  and the exact cyan `[TPU req due to 11/26 blocks used]` marker assertion.
- 2026-11-29 Standalone EXE test ports: the DS model now uses linked unit
  bodies when the main has no DS references. MONSTRAM emits WSTEP as
  Pascal, with the nine linked MONSTRA block-zero variables and no
  names from its other blocks. The WSTEP body matches the standalone
  TPU lift. Both MONSTRAM source projects rebuilt byte for byte with
  Turbo Pascal 7.01.
  BOMBKI's pre-link plan now names SWIAT, PRZEDM, and MONSTRA and follows
  their procedure entries and linked DS fixups through to the callers.
  The first named link differed; routing verifier retries by original
  paragraph lets it fall back to objects and rebuild the exact EXE.
  Full named declaration and body layout parity remains open.
  OTCHLAN preserved its Input/Output pair at 5902h and 5A02h and cut
  40 pre-entry pieces with the 21 recovered RET N ends, versus 19
  without those ends.
  DIGIWARR's opt-in pre-link files matched the baseline, and the live
  rebuild retained byte equality and the cyan
  `[TPU req due to 11/26 blocks used]` marker. The BOMBKI main-only
  smoke matched its baseline in 3.320 s wall.
  The census gained 11 reciprocal mappings (eight core and three
  opt-in in Rust), reaching 1,257 of 1,440 Python cases. All 11
  references passed with `TPDECOMP_RUST=0`; the core gates passed
  1,068 Python and 1,201 standalone Rust tests.
- 2026-11-29 Rust test ports: sibling TPU matching recovered SWIAT,
  PRZEDM, and MONSTRA for BOMBKI and matched MONSTRAM paragraph 0003h
  to the complete MONSTRA code. PRZEDM matched 33 blocks with block 3
  absent. Applying those matches to emitted unit names and declarations
  remains open. The native MONSTRAM pre-link plan currently declines
  shared-data ownership before emission.
  OTCHLAN caller recovery matched the pinned push totals and parameter
  types at 0D57:0573/1A17/1F34/47F5/55CA and the unused pointer at
  17C6:2C8E. The stock Crt library staging check compared every unit
  image against the 7.01 library and the provided patch.
  The Turbo Pascal 7.0 emulator check matched the EXE, TPU, and error
  log between DOSEMU2 and DOSBox-X. The DIGIWARR pre-link files matched
  the baseline; the opt-in rebuild matched the original EXE and kept
  the cyan `[TPU req due to 11/26 blocks used]` marker.
  The BOMBKI main-only smoke took 2.834 s wall and matched its baseline.
  The census gained 33 reciprocal mappings (28 core, five opt-in),
  for 1,246 verified of 1,440 Python cases. The core gates passed
  1,068 Python and 1,193 standalone Rust tests. All five new opt-in
  counterparts passed separately.
- 2026-11-29 Rust test port batch: 50 cases covering operand and frame
  evidence, pre-entry splice and jump decisions, sibling-TPU line budgets,
  stock patch records, and live checksum rules. Seven RTE200 patch
  definitions rebuilt their exact stored TPUs. The OTCHLAN Crt patch also
  rebuilt exactly with its three moved relocations, and its linked block
  matched outside those words.
  Standalone var-string argument rendering now requires capacity evidence.
  Passing the model's declared capacities to the pre-entry renderer
  restored OTCHLAN's `{$V-}` call rendering. DIGIWARR's pre-link diff
  lifted six string assignments; the live EXE rebuild still matched byte
  for byte and kept the cyan `[TPU req due to 11/26 blocks used]` marker.
  The BOMBKI main-only smoke took 4.147 s wall and matched its baseline.
  The core gates passed 1,068 Python and 1,165 standalone Rust tests.
  All 13 opt-in counterparts passed separately. The census has 1,213
  verified Python mappings.
- 2026-11-29 Rust test port batch: six runtime cases passed with
  Turbo Pascal 7.01 and DOSBox-X. Standalone Rust compiles the original
  Pascal inputs in one batch, then checks exact DOS stdout, including
  CRLF and scripted string and integer input. The cases cover file I/O,
  arithmetic, numeric and string conditions, and repeat loops.
  The census has 1,163 verified Python mappings.
- 2026-11-29 Rust test port batch: 50 additional cases passed in Python
  and standalone Rust. Reporting replays 12 byte-for-byte Python table
  outputs, including ANSI colors, row order, and alignment. Native CLI
  tests exercise a live PTY and two live TPU rebuild verdicts. The
  corpus checks use explicit whole-shell source plans for 21 OTCHLAN
  cases and DIGIWARR's twelve recovered procedure headers. The opt-in
  DIGIWARR rebuild matched the original EXE and rendered the cyan
  `[TPU req due to 11/26 blocks used]` cell in the native ledger.
  BOMBKI's ledger-pairing case remains unmapped: the native source
  plan retained `TPD1C71.PAS`, so the expected `_TPD1C71.PAS` row
  was absent. The BOMBKI Python main-only smoke took 4.950 s wall.
  The Python core gate passed 1,068 tests; the standalone gate
  passed 1,128 tests with 99 opt-in cases excluded.
  The census has 1,157 verified Python mappings.
- 2026-11-29 Rust test port batch: all six typed S1b row cases passed
  in standalone Rust. The replay checks 4,121 scan positions across
  156 dispatched rows, and 128 hand-built commit or decline inputs.
  It compares each verdict, then ordered found state, consumed
  positions and context sinks. The Python reference passed in 9.01 s;
  Rust passed in 5.89 s. The census has 1,107 verified Python mappings.
- 2026-11-29 Rust test port batches: 10 more CLI, solver, ledger and
  Capstone cases passed in both backends. The live checks include the
  BOMBKI byte-identical link, seven fresh solver units, OVERLAY's
  checksum repair and the System compile alias. The disassembly replay
  covers 621 distinct DIGIWARR buffers with all instruction fields
  pinned. The census has 1,101 verified Python mappings.
- 2026-11-29 Rust test port batch: 15 argument, frame, and repeat-row
  cases now run in standalone Rust. The argument fixture replays 3,730
  calls across 68 contexts, preserving literal order, relaxation and
  kind votes, negative positions and both bounds failures. All 15
  Python and Rust counterparts passed. The full standalone gate
  passed 1,070 tests with 92 opt-in cases ignored. The census has
  1,091 verified Python mappings.
- 2026-11-29 Rust test port batches: 39 more Python cases have verified
  standalone counterparts. Two operand batteries replay every 97th
  decoded instruction with the original raw bytes, and the caller edge
  pins negative positions and the end-of-stream panic. The corpus cases
  check stock System fingerprints and OTCHLAN and DIGIWARR pre-link
  source plans. Nine opt-in cases compile short strings, alignment and
  filler declarations, and TP 7.0/7.01 helper and frame probes. The full
  standalone gate passed 1,055 tests before adding those nine opt-in
  cases, which passed separately. The census has 1,076 verified Python
  mappings.
- 2026-11-29 Rust test port batch: 11 caller-shape, data-layout and
  literal cases now run in standalone Rust. The replay preserves 12
  caller epochs, 77 instruction streams, two harvested layouts and all
  300 seeded layout trials. Each counterpart passed. The census has
  1,037 verified Python mappings.
- 2026-11-29 Rust test port batch: 33 TPU, startup, Capstone and CLI
  cases now run in standalone Rust. The TPU cases cover symbol records,
  relocation-aware bodies, OMF DATA sizes and fixups, sibling source
  rendering, and an exact PRINTER.TPU rebuild using TP 7.01 and the
  recorded timestamp. The Pascal/ASM line counter now also serves the
  Python extension. All 33 Python and standalone counterparts passed.
  The full Rust gate passed 1,014 tests with 83 opt-in cases ignored;
  DIGIWARR's opt-in spliced rebuild matched the EXE byte for byte and
  retained the `11/26` marker text. The BOMBKI main-only Python smoke
  took 2.89 s wall. The census has 1,026 verified Python mappings.
- 2026-11-29 Rust test port batch: 63 live Turbo Pascal cases now run
  in standalone Rust. TP 5.5 and 7.0 cover separate detection, glue,
  source-body, stability and round-trip cases over shared compiler
  outputs. The added rebuild checks compare TPU line tables, timestamps
  and interface checksums. Python passed all 63 in 8.85 s; standalone
  Rust passed all 63 in 8.21 s. The DOSBox-X process list was unchanged
  after each run. The census has 993 verified Python mappings.
- 2026-11-29 Rust test port batch: 15 artifact and compiler-fixture
  cases now run in standalone Rust. They cover TPL extraction through
  the CLI, sibling discovery, PRINTER.TPU source and line placement,
  installed toolchain hashes and exact checksum vectors. Python passed
  in 1.79 s. All 15 Rust cases passed, including the opt-in toolchain
  hash test. The census has 930 verified Python mappings.
- 2026-11-29 Rust test port batch: 33 nested span and ledger cases now
  run in standalone Rust. The fixture checks 4,215 calls, including
  ordered shapes, consumed positions and context sinks. Real parsing
  reuses the same engine for the original cache-hit calls. Python passed
  in 10.00 s; the targeted Rust tests passed in 2.16 s. The full
  standalone gate passed 971 tests with 15 opt-in tests ignored. The
  census has 915 verified Python mappings.
- 2026-11-29 Rust test port batch: 22 helper tests over captured TPU spans
  and their hand cases now run in standalone Rust. The fixture records
  95,261 calls, including ordered memo maps, Real expression candidates
  and var-parameter relaxation sinks. Python passed in 45.58 s; the
  targeted Rust tests passed in 0.92 s. The census has 882 verified
  Python mappings.
- 2026-11-29 Rust test port batch: 111 synthetic matcher and span cases
  now run in standalone Rust. The fixtures replay 464 distinct matcher
  inputs plus 94 span and table-check inputs. The span tests check rendered
  shapes, ordering and context mutations. The Random frame matcher now
  returns the Python `var` tag for a pushed global Word; its renderer
  already handled that tag through the common global branch. The previously
  deferred call-argument case also checks the unknown-target miss.
  Python passed all 111 in 0.47 s. The full standalone gate passed 916
  tests with 15 opt-in tests ignored. BOMBKI.EXE, OTCHLAN.EXE and
  DIGIWARR.EXE had identical native main-only source before and after the
  matcher change. The Python BOMBKI.EXE smoke took 8.15 s wall.
  The census has 860 verified Python mappings.
- 2026-11-29 Rust test port batch: 38 corpus sweeps now run in standalone
  Rust (25 S1a, one M1, and 12 S5). The fixture pins the decoded streams,
  sampled calls, and exact typed results, including prefix scanner maps,
  store instruction addresses and bytes, and the sparse Write call path.
  Python passed in 85.13 s; the new Rust target passed in 15.37 s.
  The full standalone gate passed 805 tests with 15 opt-in tests ignored.
  The census has 749 verified Python mappings.
- 2026-11-29 Rust test port batch: 15 OTCHLAN.EXE and DIGIWARR.EXE corpus
  cases now run in standalone Rust. They pin frames, shell boundaries,
  string pools, System fingerprints, capacity evidence and block buffers.
  Python passed all 15 in 2.63 s; the Rust target passed 18 tests in
  1.37 s with one opt-in test ignored. The census has 711 verified Python
  mappings.
- 2026-11-29 Rust test port batch: all nine individual S2 sweeps now run
  in standalone Rust over the 316 BOMBKI.EXE and OTCHLAN.EXE span epochs
  captured by the Python tests. The cases check the sets, maps and buffer
  results for every epoch. Python passed in 39.84 s; Rust passed in 0.49 s.
  The census has 696 verified Python mappings.
- 2026-11-29 Rust test port batch: 39 synthetic reconstruction cases
  now run in standalone Rust. They pin pre-entry strings and references,
  frame declarations, instruction forms, OMF fixups, and source metadata.
  Python passed all 39 in 0.14 s, and the affected Rust targets passed.
  The census has 687 verified Python mappings.
- 2026-11-29 Rust test port batch: 34 checked-in compiler fixture cases
  now run in standalone Rust, with separate names for each TP 5.5 and
  TP 7.0 parameter case. The Rust tests compare visible EXE and TPU
  bodies as well as detection, glue, symbol and reconstruction checks.
  Python passed in 0.25 s, and both standalone Rust targets passed.
  The census has 648 verified Python mappings.
- 2026-11-29 Rust test port batch: 53 standalone text and span helper
  cases passed, including 20,000 exact Turbo Real literal spellings.
  Python passed the reference batch in 7.97 s. The first Rust comparison
  exposed an incorrect port of the two adjacent immediate operands
  FF80h and FF7Fh; the fixture now preserves the Python miss and unsigned
  value, respectively. The full standalone Rust gate passed 670 tests
  with 15 opt-in tests ignored. The census has 614 verified Python mappings.
- 2026-11-29 Rust test port batch: 100 more synthetic matcher cases (84
  S1a and 16 M1) now run in standalone Rust. They replay 2,088 distinct
  inputs, including 20 expected panics. The threaded string append case
  required the probe's `char` tuple tag in the standalone comparison.
  Python passed all 100 in 0.22 s; Rust passed all 100 in 0.02 s. The
  census has 561 verified Python mappings.
- 2026-11-29 Rust test port batch: 100 synthetic matcher edge cases now
  run in standalone Rust (19 M1 and 81 S1a). They check the same explicit
  instruction metadata and 1,134 distinct input combinations, including 39
  expected panics. The selected Python tests passed in 0.18 s and the Rust
  edges passed in 0.01 s. The census has 461 verified Python mappings.
- 2026-11-29 Rust test port batch: 91 additional corpus sweeps (58 S1a,
  33 M1) now run in standalone Rust. The fixtures pin 1,805,625 sampled
  matcher calls across the corpus EXEs. The first Rust run found that the
  Delete probe checks a flattened kind and value for each argument. The
  standalone test now checks those same fields and the total byte length.
  Python passed all 91 in 27.70 s. The census has 361 verified Python mappings.
- 2026-11-29 Rust test port batch: 100 S1a corpus sweeps now run
  independently in standalone Rust. The input digests cover the eight
  instruction fields passed to the Python probes for BOMBKI.EXE, OTCHLAN.EXE,
  and DIGIWARR.EXE. Each case compares every sampled hit and miss against
  Python results, including tuple shape and scalar types. Python passed all
  100 in 16.76 s; Rust passed the 100 sweeps in 0.77 s, covering 1,588,950
  matcher calls. The census has 270 verified Python mappings.
- 2026-11-29 Rust test port batch: 92 Python cases now have independent
  standalone counterparts: 32 LongInt expression cases, 25 TPU line-table
  and reflow cases, 33 common cases, and two disassembly cases. The first
  Rust run found a fixture mismatch: the near-jump test needed the explicit
  branch targets supplied by Python. The seven affected targets passed
  together after the correction (191 tests), and the Python reference
  batch passed all 92. The census has 170 verified mappings.
- 2026-11-29 DIGIWARR frame buffer partition: all eleven Python
  assertions pass in standalone Rust. TPD0BB0's spans at 0346h and
  0771h declare 768-byte buffers and account for the full 1666- and
  2438-byte frames. At 0771h the pointer evidence replaces the word
  pair at depths 898 and 900 with `L900: Pointer;`. With only the
  file and argument evidence, `L1668` is a string and `L900` a word.
  The census has 78 verified mappings.
- 2026-11-29 DIGIWARR global buffer sweep: the standalone test matches
  both Python assertions. The main body and the TPD0176, TPD0BB0, and
  TPD174C spans yield exactly one buffer, 25600 bytes at DS:04DAh, and
  pointers at DS:03BCh and DS:C60Ah. Including TPD0C6B in the Python
  sweep raises the extent to 32768 bytes, as seen in the bundle. The
  census has 77 verified mappings.
- 2026-11-29 DIGIWARR frame file evidence: Python and standalone Rust
  produced identical span bounds and depth sets for the 96 TPD0176,
  11 TPD0BB0, and 35 TPD174C spans in the disjointness test. Eight
  spans have untyped-file evidence, none have Text evidence, and all
  142 disjointness checks pass. The census has 76 verified mappings.
- 2026-11-29 DIGIWARR tiled data layout: the Rust pre-link plan initially
  passed three of four Python assertions. The leading filler crossed the
  measured System boundary at DS:0368h. Splitting it at that boundary
  preserves its size and owner. TPD0C6B.PAS now matches the Python
  `P0050`, `F0052` (790 bytes), and `F0368` (80 bytes) declarations.
  TPD1A2A.PAS retains the pre-opened Text reference without a `var`
  section. All four assertions pass with the whole-shell splice enabled
  or disabled. The compiler ratchet passed: DIGIWARR rebuilt byte-for-byte
  in one verification round and kept the exact cyan `11/26` marker.
  The census has 75 verified mappings. The BOMBKI `--only-main` smoke
  matched in 3.952 s wall.
- 2026-11-29 DIGIWARR global file sweeps: Rust and Python find the same
  raw untyped offsets (DS:04C4h, DS:8600h, DS:C612h) and no Text
  offsets in the main body and the three tested units. All three
  reference assertions pass in standalone Rust. The bundle still
  checks for interior references and conflicting Text evidence before
  carving a declaration. The no-ledger DIGIWARR bundle matches its
  previous standalone output, and the compiler ratchet passed with the
  exact cyan `11/26` marker. The census has 74 verified mappings.
  The BOMBKI `--only-main` smoke matched in 3.333 s wall.
- 2026-11-29 DIGIWARR untyped-file frame partition: the Rust test passes
  all seven Python assertions using the standalone span locator, file
  sweep, and frame partitioner. In TPD0BB0 the span covering 0389h
  starts at 0346h. The sweep finds exactly depths 1536 and 1666;
  both map to named 128-byte `file` declarations, and the declaration
  sizes sum to 0682h. The census has 73 verified mappings.
- 2026-11-29 DIGIWARR IOResult rows: the standalone pre-link bundle
  passes all four Python assertions. TPD174C.PAS emits three
  `P064B(True)` and three `P064B(False)` calls guarded by
  `IOResult <> 0`. TPD0176.PAS emits the `IOResult = 0` block and
  keeps the nested static-link call to `P08B4` in BASM. TPC 7.0
  rebuilt DIGIWARR byte-for-byte with the whole-shell splice enabled
  and preserved the `11/26` System marker. The census has 72 verified
  mappings.
- 2026-11-29 DIGIWARR Move and FillChar rows: the pre-link Rust source
  plan passes all three Python assertions for TPD0BB0.PAS, including
  the qualified pointer in `FillChar(TPD0C6B.G03BC^, 4092, 128);`.
  The source tests share one read-only pre-link bundle per test run.
  TPC 7.0 rebuilt DIGIWARR byte-for-byte with the whole-shell splice
  enabled and preserved the `11/26` System marker. The census has
  71 verified mappings.
- 2026-11-29 DIGIWARR block-file rows: the standalone port initially
  passed eight of eleven source assertions. The three missing calls
  use a shared byte array or an untyped far pointer. Python and Rust
  recovered the same transfer evidence: a 32768-byte buffer at DS:04DAh
  and pointers at DS:03BCh and DS:C60Ah. The standalone bundle carves
  those declarations within the existing data ranges; block transfers
  still pair counts with record sizes in the same procedure. The
  pre-link source plan now passes all eleven assertions, including
  `BlockRead(L140, TPD19FF.GC60A^, 40000, L2);`. The verified CLI
  output passes the same assertions. The compiler ratchet passed,
  and TPC 7.0 rebuilt DIGIWARR byte-for-byte with the exact cyan
  `11/26` System marker. The census has 70 verified mappings.
  The BOMBKI `--only-main` smoke matched in 3.003 s wall.
- 2026-11-28 DIGIWARR untyped file rows: the standalone port initially
  passed ten assertions and left `TPD174C`'s global `Seek` in BASM.
  The Python sweep identified untyped arms at DS:04C4h, DS:8600h,
  and DS:C612h, and no Text offsets. Rust now scans the main body and
  linked unit spans for the untyped helper family and carves 128-byte
  file cells from the existing data layout when the evidence permits.
  The DS:8600h candidate overlaps other referenced cells and stays
  uncarved, as it does in the Python bundle.
  `TPD174C.PAS` emits `Seek(TPD19FF.GC612, 1165824);`, and all eleven
  assertions pass with the whole-shell splice enabled or disabled.
  TPC 7.0 rebuilt the EXE byte-for-byte with the splice enabled.
  The census now has 69 verified mappings. The BOMBKI Python
  `--only-main` smoke matched in 4.517 s wall.
- 2026-11-28 DIGIWARR odd-offset word field: the standalone test feeds
  the verified pre-entry instructions and main body, with no unit-side
  evidence, into the variable model. The model succeeds, places no Word
  or Integer cell at DS:04A7h, and covers DS:04A6h through DS:04A8h,
  matching all three Python assertions. TPC 7.0 rebuilt the EXE
  byte-for-byte with the whole-shell splice enabled. The census now
  has 68 verified mappings.
- 2026-11-28 DIGIWARR link order: the standalone no-ledger bundle
  matches the Python main `uses` line exactly, including `Dos` between
  `TPD1A2A` and `TPD19FF`, and `TPD19FF.PAS` has no `uses` clause.
  Both assertions pass with the whole-shell splice enabled and disabled.
  TPC 7.0 rebuilt the EXE byte-for-byte on the splice-enabled verification
  path. The census now has 67 verified mappings.
- 2026-11-28 Verbatim wrapper initialization: the standalone synthetic
  test uses the Python fixture's paragraph, startup entry, and declared
  public. The Rust object wrapper ends with exactly the `PADFE`
  init-entry marker and `end.` on consecutive lines. The TPC 7.0
  object-unit test also passes its startup-entry and code-byte checks.
  The census now has 66 verified mappings.
- 2026-11-28 DIGIWARR decoded unit initialization: the standalone
  pre-link verification plan emits `TPD0C6B.PAS`, `TPD174C.PAS`, and
  `TPD0176.PAS` with `begin` and a final `end.`, and without an
  init-entry marker. All Python assertions pass with the whole-shell
  splice enabled or disabled. The native no-ledger plan still emits
  wrappers for `TPD0C6B` and `TPD174C`. TPC 7.0 rebuilt the EXE
  byte-for-byte with the splice enabled. The census now has 65
  verified mappings.
- 2026-11-28 DIGIWARR data-base padding: the standalone no-ledger
  `TPD0C6B.PAS` declares `P0050: Word;` before `F0052:`, matching both
  Python reference assertions with the whole-shell splice enabled or
  disabled. The CLI renders still differ in the length of `F0052`
  (`array[0..789]` in Python, `array[0..869]` in Rust). TPC 7.0 rebuilt
  the EXE byte-for-byte on the splice-enabled verification path.
  The census now has 64 verified mappings.
- 2026-11-28 DIGIWARR initialization sections: the standalone pre-link
  verification plan satisfies all seven reference assertions for
  `TPD1A2A.PAS`, `TPD19FF.PAS`, and `TPD0BB0.PAS` with the whole-shell
  splice enabled or disabled. `TPD19FF` has an empty `begin`/`end.`
  section, and `TPD0BB0` retains `call near ptr P00DB`. TPC 7.0
  rebuilt the EXE byte-for-byte with the splice enabled. The census
  now has 63 verified mappings.
- 2026-11-28 DIGIWARR OBJ data-segment carrier: the standalone no-ledger
  `TPD1A34.OBJ` contains the length-prefixed `INPUT` symbol and the
  bundle contains no `TPDLOW.PAS`. Both reference assertions pass,
  and the Python and Rust CLI outputs for `TPD1A34.OBJ` are
  byte-identical. The census now has 62 verified mappings.
- 2026-11-28 DIGIWARR pre-entry pieces: the standalone no-ledger
  `DIGIWARR.PAS` passes the five Python source assertions with the
  whole-shell splice enabled and disabled. It contains `{$G+}`, `{$S-}`,
  and `procedure TPD_CODE_PREFIX_00;`, with no compiler-glue warning
  or unclassified or possible-short-string marker. The Rust compiler
  check with the splice enabled still rebuilds the EXE byte-for-byte.
  The census now has 61 verified mappings.
- 2026-11-28 DIGIWARR push-immediate calls: the standalone source plan
  submitted for verification emits `P0214(3)`, has no bare `P0214;` or
  `P0313;` in the main file, and emits five `P0313(` sites in
  `TPD0BB0.PAS`. All four Python assertions pass with and without Rust's
  whole-shell splice. The no-ledger plan keeps `TPD0BB0` as an OBJ
  wrapper, so the source test uses the pre-link verification plan.
  The census now has 60 verified mappings.
- 2026-11-28 S1a trivial-call edges: the standalone synthetic fixture
  matches the Python positions from -1 through one past the last
  instruction. A bare signature-less call resolves only in custom mode;
  a one-word immediate call resolves only with the matching signature.
  The census now has 59 verified mappings.
- 2026-11-28 S7 standalone compiler ratchet: the 7 OTCHLAN, 5 BOMBKI,
  and 9 DIGIWARR ratchet rows match Python on artifact name, size,
  linked paragraph, relocation counts, and masked differences, and all
  three reconstructed EXEs match their originals byte-for-byte. OTCHLAN
  uses the same provided `Crt.TPU` as Python. The first recovered-System
  trial with that TPU put its globals 20 bytes too late; treating the
  provided unit as a library for data ownership removes the duplicated
  allocation. The compiler rejects a native TPD0D57 source candidate
  with Error 88; the verifier retries it as an object and links on the
  second round. The OTCHLAN and BOMBKI System rows outside the ratchet
  differ because the native link uses recovered System. DIGIWARR's
  candidate set now considers only linked OBJ callers when eliminating
  source candidates. TPC 7.0 links all four formerly repointed units
  directly from Pascal and keeps the exact cyan `11/26` marker. The
  single cross-program Rust test and the DIGIWARR empty-init data-reference
  test bring the census to 58 verified mappings with no reviewed partials.
  The BOMBKI Python `--only-main` smoke matched in 3.902 s wall.
- 2026-11-28 S7 DIGIWARR System coverage: the {$G+} string probes accept
  TPC's canonical immediate pushes for Str width and string capacities
  (`probes/py/strval_gplus_probe.py`). The standalone linked-unit context
  supplies qualified names from visible cross-unit interfaces. DIGIWARR
  0176:8E8Ah now emits `TPD0BB0.P0000;`, as Python does, and TPC preserves
  the far call. The unit remains Pascal source, so its `Randomize` keeps
  the missing stock block. With the whole-shell route enabled, TPC 7.0
  rebuilt the full EXE byte-for-byte in one round and the PTY printed the
  cyan `[TPU req due to 11/26 blocks used]`. The compiler test verifies
  the same 166 of 1,027 calls into missing stock blocks and no forced
  unit demotions. The qualified-call and two trivial-argument tests
  bring the census to 56 verified mappings. The BOMBKI Python
  `--only-main` smoke matched in 3.758 s wall.
- 2026-11-28 S7 BOMBKI System recovery: TPC 7.01's stock TPU matches
  all 13 retained blocks, and its linked constant base is DS:0002h.
  The recovery now accepts TPC's ordinary two-byte prefix. A merged
  data head can be dropped from the symbol-only System alias when
  only System and relinked stock units reference it. The standalone
  compiler test and PTY trial both rebuilt BOMBKI byte-for-byte with
  zero differences across six ledger files. The test pins all five
  BOMBKI rows from the Python link ratchet. Stock System retained 12
  of the 13 required blocks. The BOMBKI Python `--only-main` smoke
  matched in 3.499 s wall.
- 2026-11-28 S7 startup-order coverage: four standalone cases match the
  Python verdict on independent units, a spurious placed edge, an
  implementation cycle, and an unmapped initializer. The separate S4
  capture-size check also has a counterpart. The census has 53 verified
  mappings. The subsequent TPC 7.01 BOMBKI comparison places both entry
  points at B0CFh. The pre-entry has zero masked differences, and all
  446 masked main differences are far-call offset words re-bound to
  the compiler's stock System at 1D4Fh. The first is Randomize at
  B0E3h, `0C79h` to `0B50h`. The TPC 7.0 DIGIWARR PTY run reported
  14 ledger files, zero differences, and the cyan `10/26` marker.
- 2026-11-28 S7 BOMBKI statement elision: the Python reference pass
  reduced the standalone main's 1,322 body lines to 1,036 without
  changing the other generated files. That bundle passed TPC 7.01's
  statement limit. The native port also linked under TPC 7.01, with
  446 masked main differences and 96 System differences after retries.
  The compiler test pins successful compilation and the main segment
  size and relocation count. The same-line elision and S4 per-line
  metric tests bring the census to 48 verified mappings; the latter
  compares 50,351 line costs. The BOMBKI Python `--only-main` smoke
  matched in 3.203 s wall.
- 2026-11-28 S7 standalone matcher coverage: the word-constant tests
  reproduce the 12 synthetic cases and all 846 hits across 151,769
  instructions, with the three decoded input streams checked first.
  Four S4 tests replay the data-byte, DB chunk, condition metric, and
  label-name assertions on the original capture inputs. All six Python
  reference tests and their standalone counterparts passed. The census
  now records 46 verified mappings.
- 2026-11-28 S7 standalone replays: the S4 test runs all 103 captured
  splitter tapes and compares each replayed line and split outcome with
  Python. The S5 test verifies the full instruction streams and helper
  maps before comparing all 136 BOMBKI and 201 OTCHLAN layout cells.
  Five formerly unmapped tests now cover global padding, computed Boolean
  results, DOS signatures, and zero-length ledger rows. Collection
  accounts for 40 verified Python cases and 110 standalone Rust tests.
  The remaining reviewed partial is the compiler link ratchet. In the
  unledgered BOMBKI bundles, the main statement part contains 1,003
  Pascal lines in Python and 1,254 Pascal plus 70 assembly lines in
  Rust. TPC 7.01 rejected the standalone main's final `until` with
  Error 124. TPC 7.0 rebuilt DIGIWARR byte-for-byte and matched all
  nine ratchet segments after pairing the units that Rust emits as
  TPUs. The standalone verifier's stock marker remains below `11/26`.
  The Rust core passed 97 tests and both Python ledger tests passed.
- 2026-11-28 S7 standalone test parity: verified 33 Python cases against
  standalone Rust counterparts, resolving the conflicting skipped-Text
  assertion and 31 partial mappings. The declaration renderer rejects
  wholly skipped filler and mixed blocks like Python. The standalone
  bundle planner still accounts for their footprint, which the OTCHLAN
  TPC 7.01 link needs. The raw return decoder accepts near and far
  `RET imm16` with an epilogue prefix. The S6 fixture pins every
  instruction field across 18 Python-reference buffers. TPC 7.01 rebuilt
  `OTCHLAN.CRACKED.EXE` byte-for-byte in the new standalone test.
  The batch passed 90 regular Rust tests, 13 opt-in tests, three
  splice-enabled compiler tests, and 1,066 pure-Python core tests (two
  skipped). The BOMBKI Python `--only-main` smoke matched in 3.330 s wall.
- 2026-11-28 S7 test census: collected 1,440 pytest cases across both
  tiers and 72 standalone Cargo tests including opt-ins. The census
  records 34 reviewed partial overlaps and one conflicting skipped-filler
  assertion. The other Python rows have no confirmed Rust counterpart.
- 2026-11-28 S7 pre-entry scan inputs: the native parameter recovery pass
  now runs before piece-cut eligibility, as in `recover_pre_entry_params`.
  The OTCHLAN, DIGIWARR, and BOMBKI input traces agree on located spans,
  literal runs, and near call entry hints. With the System helper maps
  and an empty variable map, the recovered slots and return widths also
  agree: 21 OTCHLAN frames, five DIGIWARR frames, and none for BOMBKI.
  A synthetic `enter` / `leave` case recovers the expected Word slot.
  The 61 native and eleven opt-in checks passed, including the OTCHLAN
  TPC 7.01 link and DIGIWARR byte equality. The BOMBKI Python main smoke
  matched its baseline in 2.93 s wall.
- 2026-11-28 S7 Rust test scope: BOMBKI, DIGIWARR, and OTCHLAN assertions
  now live in per-program suites, including separate opt-in compiler suites
  for the raw DIGIWARR and OTCHLAN builds. The shared suite uses synthetic
  inputs and compiler fixtures, with behavior checks in place of source
  hashes. Sixty native checks and eleven serial opt-in checks passed,
  including the DIGIWARR EXE byte comparison and OTCHLAN's TPC 7.01 link.
- 2026-11-28 S7 final link ordering: the standalone bundle applies the
  complete `_fix_link_order_py` operation through the same Rust core as
  the Python extension. The functions agreed on 2,500 generated uses
  graphs (681 changed). Python's reference applied to the former native
  OTCHLAN bundle produced the same nine Pascal files as the new native
  bundle. TPC 7.01 restored the original starts of TPD0D57, TPD13ED, and
  TPD17C6. The main ledger remains at 84 masked differences. The 55 native
  tests and nine compiler probes passed; BOMBKI's Python main smoke
  matched its baseline in 2.85 s wall.
- 2026-11-28 S7 OTCHLAN startup: the mismatch at C93Eh is the implicit
  System stack-check call's offset (0530h original, 02CDh rebuilt).
  The reference provides the recorded Crt TPU. Native ownership now
  requires a match to a recorded changed block before excluding that
  stock unit from the carve. A trial linking the provided TPU had
  226 masked differences; the production link retains the current OBJ
  route and measures 84. The native gate passed 55 tests and the
  OTCHLAN compiler probe; BOMBKI smoke matched in 2.70 s wall.
- 2026-11-28 S7 parameter cut boundaries: the reference permits a
  branch to the final POP BP while rejecting references into RET N or
  the middle of the prologue. The native cut now follows that rule.
  OTCHLAN's 3F96h..7638h range cuts at 485Ah, 48E4h, 49BAh, and
  676Ch, matching the reference. TPC 7.01 reports zero masked
  differences in that range and 84 for the main, starting at C93Eh.
- 2026-11-28 S7 whole-shell literal ownership: native pre-entry emission
  checks a wrapper's claimed pool against the reference `_run_records_tile`
  before dropping its raw bytes. The OTCHLAN trace shows a native piece
  spanning 3F96h..7638h. The Python pre-splice groups already split that
  range into five pieces, then splice their bodies. Rust and Python each
  produce one main statement group; Rust has 436 input lines in that
  group and Python reports 351 body lines. TPC 7.01 still reports 84
  masked main differences.
- 2026-11-28 S7 pre-entry scan inputs: the native parameter planner
  visits non-overlapping located spans and collects unrelocated near
  callers in main-then-span order, matching the reference scanner's
  inputs. OTCHLAN still emits 35 native wrappers versus 38 in the
  reference; the TPC 7.01 link has 84 masked main differences. The
  native gate passed 55 tests and the wrapper compiler probe. BOMBKI
  smoke matched in 2.90 s wall.
- 2026-11-28 S7 pre-entry record gaps: native wrapper cuts accept empty
  records and require a single statement per record like `_record_gap`.
  TPC rebuilt the empty-record wrapper byte-for-byte. The fresh OTCHLAN
  reference trace converted 39 pre-entry spans and reported 40 intermediate
  pieces, then 39 pre-entry groups and one body group. Its final source has
  38 wrapper declarations. The native project emits 35 declarations
  and still links with 84 masked main differences. The native test gate
  passed 55 tests; the BOMBKI smoke matched in 2.89 s wall.
- 2026-11-28 S7 native piece entries: the port of `_piece_entries` maps
  the piece start and first emitted instruction or statement. The
  cross-chunk pass still tracks all surviving line starts, as the reference
  does. Python and Rust agree on the checked piece with a leading data run.
  The TPC 7.01 OTCHLAN ledger is unchanged at 84 masked main differences;
  the native suite and OTCHLAN compiler probe passed. The BOMBKI smoke
  matched in 2.79 s wall.
- 2026-11-28 S7 OTCHLAN recursive wrapper: the call at AA64h now targets
  the Pascal declaration, as the reference does, rather than a BASM label
  after the regenerated frame. TPC 7.01 reports 84 masked main differences.
- 2026-11-28 S7 OTCHLAN ownership inputs: the reference excludes renamed
  patched units from the shared-data carve. The native plan now excludes
  patched Crt from ownership while retaining its inference stream. It
  preserves the leading filler at 58B6h, restoring the original 58CEh
  store at 4CD5h and the earlier 58ACh load. TPC 7.01 reports 85 masked
  main differences, starting at AA65h; all 224 initialized bytes match.
- 2026-11-28 S7 OTCHLAN System data alias: the first masked main mismatch
  at 04BFh is the address operand of `mov ax, word ptr [G58AC]`.
  Declaring the two System-owned RandSeed words as an absolute array
  moves the linked operand from 58B2h to 58AEh; the original is 58ACh.
  The fresh TPC 7.01 link has 941 masked differences, with initialized
  data still byte-for-byte equal. The native gate passed 55 tests and
  nine compiler probes. BOMBKI smoke matched in 2.69 s wall.
- 2026-11-28 S7 OTCHLAN initialized data: the native link retains the
  134-byte typed-constant prefix when it detects low-table access. The
  original and rebuilt initialized data segments are both 224 bytes and
  match byte-for-byte. TPC 7.01 reports 943 masked main differences.
- 2026-11-28 S7 raw OTCHLAN compilation: native parameter wrappers can now
  regenerate preceding literal pools. Linked stock providers retain their
  signatures even when their code stays in an OBJ, and long declarations
  wrap before the TPC column limit. The raw OTCHLAN bundle linked with
  TPC 7.01 through the native retries, with 946 masked main differences
  remaining. Fifty-five native tests and nine compiler probes passed.
  The BOMBKI Python smoke matched in 2.67 s wall.
- 2026-11-28 S7 native parameter wrappers: framed near procedures that
  begin at a pre-entry piece boundary recover their parameters from caller
  pushes and frame accesses. TPC regenerated their frames and `ret N` tails
  byte-for-byte in $G- and $G+ probes. The native gate passed 55 tests and
  eight opt-in probes; the BOMBKI Python smoke matched in 3.07 s wall.
- 2026-11-28 S7 raw DIGIWARR recovery: the verifier retries recovered System
  after source demotions. A live BASM immediate keeps the initialized DS
  prefix in the compiler output when the declaration owner is an OBJ stub.
  The native CLI rebuilt raw DIGIWARR byte-for-byte. Its stock-System
  control retains 4/26 blocks, so the 11/26 marker remains open for raw
  reconstruction. The native gate passed 55 tests and eight compiler
  probes; the Python CLI BOMBKI smoke matched in 2.83 s wall.
- 2026-11-28 S7 native bundle data placement: the program-wide 0050h/0052h
  check adds the pad to the sole declaration block that needs it. Symbolic
  BASM operands keep named scalar data live without changing instruction
  widths. The raw DIGIWARR native compiler ledger now reports zero masked
  content differences. Whole-EXE equality and the cyan marker remain open:
  the measured link still uses the System OBJ, and the initialized DS prefix
  lacks a source reference in the native candidate that would keep it live
  as a typed constant. Fifty-five native tests and eight opt-in probes passed;
  the Python CLI BOMBKI smoke matched in 2.87 s wall.
- 2026-11-28 S7 native main literal pools: main emission now accepts the
  recovered statements that regenerate literal pools in original order.
  Raw OTCHLAN reaches the next check: its pre-entry wrappers project one
  extra byte because the last span ends in `ret 4` and has no recovered
  parameterized wrapper. The native gate passed 55 tests and eight opt-in
  probes; the Python CLI BOMBKI smoke matched in 2.67 s wall.
- 2026-11-28 S7 raw EXE parity: DIGIWARR's low numeric DS operands no longer
  require application declarations. Native OBJ fallback preserves recovered
  procedure signatures, including aliases for bounded string parameters.
  TPC 7.0 compiled the raw DIGIWARR bundle through the native retry driver;
  the measured ledger has four main differences and two in the demoted
  stock unit. The raw workflow has not reproduced the cyan marker.
  OTCHLAN's empty main data slice is valid because its filler belongs to
  the library. Using the reference's descending-paragraph fallback when
  startup ordering declines reaches the pre-entry data renderer gate.
  The Python CLI BOMBKI `--only-main` smoke output matched in 2.85 s wall.
- 2026-11-28 S7 shared data and System bindings: native bundles now exclude
  recognized library-owned data from declarations and carry unit-owned fields
  through OBJ fallback. TPC rebuilt the checked source unit and forced-OBJ
  shared-scalar probes byte-for-byte. The raw BOMBKI project emits, but TPC
  reports error 124 in its generated main. Raw DIGIWARR stops at DS offset
  001Ch, outside the inferred data items; OTCHLAN stops at shared declarations.
  The Python CLI BOMBKI `--only-main` smoke output matched its baseline
  in 2.86 s wall.
- 2026-11-28 S7 native source units and stock bindings: TPC probes
  rebuilt programs with a linked source unit, stock Crt, and a unit-
  owned shared scalar. When one generated unit instruction differed,
  the native verifier retried with an OBJ and reached byte equality.
  Native stock windows matched the checked OTCHLAN Crt difference
  ranges; the BOMBKI data-skip set matched the Python reference.
  Fifty-four native tests, seven opt-in probes, 1,068 core tests, and
  eight DOSBox checks passed. DIGIWARR retained the exact link and
  cyan comment; BOMBKI output matched in 2.66 s wall.
- 2026-11-27 S7 linked-unit text: native source assembly emits final
  procedures, assembly and interrupt wrappers, stack-check transitions,
  debug line gaps, and the init tail. Twenty-eight native tests,
  1,068 core tests, both differential suites, and eight DOSBox checks
  passed. DIGIWARR retained the exact link and cyan System comment;
  BOMBKI output matched in 2.62 s wall.
