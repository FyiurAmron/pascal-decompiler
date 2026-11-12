# Vision: Crt TPU faithful-mixed rebuild

Status: LANDED with a 2-byte checksum gap (2026-11-12).
CRT.TPU mixes genuine Pascal (Break, init section) with
ASM-originated bodies absorbed from CRT.OBJ. The tool
partitions by provenance (universal rule, no unit names)
and emits decompiled Pascal for the Pascal parts plus a
synthesized OBJ for the rest; the rebuild matches
4270/4272 bytes, differing only in the interface-checksum
bytes (0xEB-0xEC), which cover param-name lengths that
$D- records omit.

## The claim (structure, not text)

- Interface decls reproduce the symbol table: 25 consts
  (BW40 to Blink, values pre-folded), 8 vars (CheckBreak
  to WindMax with Boolean/Word/Byte tags), 20 signatures
  (AssignCrt(var F: Text), KeyPressed: Boolean, ReadKey,
  TextMode, Window, GotoXY, WhereX/WhereY,
  TextColor/TextBackground, Delay, Sound, rest bare).
  Param names are conventional (P1..Pn); only lengths
  steer the checksum.
- Provenance is structural: proc-record bit 0x08
  (external) means the body links from $L; bit 0x80
  means assembler-in-source; bit0 means far (probe
  EQ2B: interface procs default far, `far` restating is
  Error 36). All 20 CRT procs are 0x09 (far+external).
  Impl-only entries partition by block sharing: entry 21
  sits in the shared OBJ block (impl-only external),
  entry 22 (Break) stands alone (Pascal).
- The $L OBJ embeds as one code block (block 2, 1508
  bytes, 84 relocs); entries 1-20 point at proc offsets,
  entry 21 at offset 0. Source bodies always take exactly
  one block each (probes EQ2B/X1), so multi-offset blocks
  only ever come from absorbed OBJs.
- Block 1 (46 bytes) is the init section ($I-,S- Pascal:
  P21, AssignCrt/Reset/Rewrite on Input/Output); block 0
  (13 bytes) is Break (Halt(255), near ret, impl-only).
  Both lift from disassembly as strict single-arg call
  sequences; anything else declines to BASM rows.
- BASM rows name reloc-backed transfers (`call near ptr`
  keeps E8 against far callees (probe EQ6B), `jmp near
  ptr` keeps E9 (probe EQ4B)) and spell fixup-free
  cross-entry transfers `$+N` (a named operand would emit
  a fixup the original lacks). TPC appends CB to every
  assembler body (probes EQ5/EQ5C), so entry-shape tails
  are reproduced by popping the original return.
- full_hash == hashtable: one interface table only ($D-);
  decl order follows record file order.
- The src_name section carries two file records (PAS with
  DOS mtime 1992-08-08 17:00:26, OBJ without); the rebuild
  pins the mtime and pads to 138 source lines.

## Probe evidence

- `probes/py/tpuproc_probe.py` (green 7.01 and 7.0):
  spelling matrix (plain 0x1, assembler 0x81, inline 0x2
  without entry or code, external 0x9 with OBJ block
  embedded, impl-only plain 0x0, leaked public 0x8), Error
  36 on repeated far, SARGS signature record bytes.
- `probes/py/tpufixup_probe.py` (green 7.01 and 7.0): self
  fixups become cs_const (roffset = on-disk); EXTDEF var
  fixups become var (roffset = on-disk + symbol offset);
  EXTDEF System-var/typed-const fixups become ds_const;
  near calls to Pascal procs become entry-relative; the
  BSS DATA SEGDEF imports as the next var block. TPC
  preserves FIXUPP order into the reloc section.
- `probes/py/tpubasm_probe.py` (green 7.01 and 7.0): BASM
  named refs produce TPU relocs (`mov`/`offset`/`SEG`,
  `call` far by default, `call NEAR PTR` relative).
- `probes/py/tpusysmap_probe.py` (green 7.01 and 7.0):
  System entries Halt/Reset/Rewrite = 3/70/71, check
  helpers 50/52, identical builds; $I+ is default.
- `probes/py/tpucksum_probe.py` (green 7.01 and 7.0): the
  $D- checksum covers decls plus non-last-proc param
  lengths; content, last-proc params, comments, blanks,
  code, mtime, directives, grouping, impl names, and
  filenames are free.
- `probes/py/tpuentry_probe.py` (green 7.01 and 7.0):
  BASM cannot name Reset (Error 160); plain `call`/`jmp`
  to far routines go far-direct; `near ptr` overrides
  keep E8/E9 with relative relocs; impl-only far
  assembler is legal; TPC appends CB after mov/ret/jmp
  tails alike; code_type bits far/external/assembler.

## The checksum gap (proven, not parked)

- Param names are absent from $D- records (only
  0x4F/0x51/0x52/0x53 records exist; raw search finds
  no param strings) and the 16-bit checksum under-
  constrains their lengths, so original lengths are
  unrecoverable. Length contributions are contextual
  (pairwise additivity breaks in combination), so no
  offline solver follows; a black-box oracle search
  needs ~2^15 rebuilds.
- Policy fork (user-owned): accept 4270/4272 as the
  proven optimum, or add a disclosed post-build patch
  stamping the 2 recorded bytes. The slow test pins
  diffs within {0xEB, 0xEC} until then.

## Deliberate boundaries

- OBJ only where the original linked OBJ (partition
  above); Pascal-originated bodies always decompile,
  never ride the OBJ.
- No Pascal lifting beyond strict call sequences: asm
  rows stay where bytes match.
- No $D+ records: CRT ships $D-; $D+ checksums cover
  comments and code, which need line-faithful emission
  (unprobed, out of scope).
- DOS follows (0 Pascal bodies, 33 OBJ; interface needs
  the 11 type records plus slot resolution), then
  OVERLAY (entry 8 decompiles; planner gaps: self
  ds_const fixups, System entry 2), then SYSTEM.
