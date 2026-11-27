# Vision: System shim as a symbol-only alias

Status: CONFIRMED (2026-11-10). The cracked OTCHLAN
bundle keeps four raw `call TPDR1BAE + 10C9h` sites
(the crack NOPped their Random combine cores), so
the System shim cannot demote and the link carries
both the extracted System and TPC's own. No source
spelling repoints those calls (sysname SN/INL
probes: BASM `call` is Error 160, inline symbolic
elements are Error 133, a bare `Random(15);` is
Error 122 per RNDB).

## The claim (structure, not text)

- The shim links WITH its symbol but WITHOUT its
  code: an OMF object holding just the PUBDEF and
  no LEDATA records. TPC places the zero-width
  CODE segment at the next unit's address, which
  is the implicitly linked stock System.
- Stock System lands exactly where the extracted
  one was (1BAE for OTCHLAN), so every raw offset
  reads identical bytes and every relocation keeps
  its value. The 4 calls assemble and relocate
  unchanged.
- The end-state is tried, not assumed: the link
  keeps the alias only when its ledger row stays
  green with matching sizes, else the build
  reverts to the full extracted object and
  re-links (an unmodified stock link of DIGIWARR retains a different System
  block set; see `vision_system_layout.md` for the recovered layout).

## The source, in plain terms (shapes only)

    unit TPD1BAE;
    { System unit segment: symbol-only alias, stock
      System provides the bytes }
    interface
    procedure TPDR1BAE;
    {$L TPD1BAE.OBJ}   { empty: PUBDEF only }
    implementation
    procedure TPDR1BAE; external;
    end.

## Probe evidence

- EA1 in `probes/py/emptyalias_probe.py` links a
  SHIM unit ($L empty OBJ, one external) with a
  caller under 7.01 and 7.0. Its raw output
  (`build/tmp/probe_emptyalias.txt`) shows the
  zero-length SHIM CODE segment starting where
  System starts, and PSHIM resolved at System's
  base.

## Allowed deviations

- The alias applies only to system-kind units with
  stock evidence naming System alone, no OBJ pin,
  no Pascal `UNIT.` reference, and no extra
  publics (nonzero-offset alias publics unprobed).
- Which stock build provides the bytes is the
  link's choice; the ledger row arbitrates.

## Ledger: likely source vs emittable

- Source-likely: the crack NOPped the original's
  `B := B +/- Random(15)` combines in place.
- Emittable: the NOP tails stay asm (no known
  lifting exists); only the shim's bytes move.
- Gap: none for the cracked image (byte-perfect).
- Not claimed: aliasing non-System units, or
  Systems whose bytes diverge from stock.
