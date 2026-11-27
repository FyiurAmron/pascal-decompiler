"""Universal interface-checksum length solver.

Finds placeholder parameter-name lengths that make a reconstructed unit
byte-identical to its original TPU. Generic over all TPUs: same code,
no per-unit data, finds fresh every run (never ships solutions).

Method (closed-form fast path, Oracle-verified):
- one baseline rebuild fixes the interface bytes (length-free
  under $D-); candidates then score through predict_interface_ck
  with no further compiles (follower = preceding param
  (namelen+3) plus preceding ^T (targetlen+3), F_0 live).
- n <= 4: lucky short domain first, then full 1..8 exhaustive
  (guaranteed when truth is short).
- n >= 5: uniform random sampling in a sane-length box until a
  checksum hit or budget exhaustion (global distance histogram
  is uniform: no basin, center is useless, so no descent).
- shapes the closed form declines ($D+, 5.5, unhandled) fall
  back to batched Oracle sampling.

Every candidate is verified by an Oracle-style single rebuild: the
rebuilt TPU must differ from the original only in the checksum word,
and the checksum must match, which implies zero diffs overall.

Raises TimeoutError when the budget expires without an exact hit.
Runtime is heuristic: seconds for small units through the closed
form; the legacy Oracle path takes minutes to an hour for large
ones (e.g. 29 tunables, batched TPC at ~50/s).
"""

from __future__ import annotations

import datetime
import random
from typing import Dict, List, Optional, Tuple

from tpdecomp import emu as _emu
from tpdecomp._accel import _enabled, _rust
from tpdecomp.tpu import (_hash_objects, ChecksumDeclined, CkScorer,
                          SYSTEM_UNIT_ALIAS, alias_system_header,
                          is_system_unit, parse_tpu, read_debug_param_names,
                          reconstruct_unit, unit_objects)

BATCH = 100  # proven-safe DOSBox autoexec batch size


def read_checksum(blob: bytes, uname: str) -> int:
    """Read the $D interface-checksum word for unit uname from a TPU."""
    t = parse_tpu(blob)
    for _, typ, nm, info in _hash_objects(
            blob, t.hdr["full_hash"] or t.hdr["hashtable"]):
        if typ == 0x53 and nm.lower() == uname.lower():
            return blob[info + 2] | (blob[info + 3] << 8)
    raise AssertionError("no unit record for %s" % uname)


def try_read_checksum(blob: bytes, uname: str) -> Optional[int]:
    """read_checksum, None on truncated/unparseable compiler output.

    Batched sampling must skip corrupt products, never die on
    them; the Oracle path stays strict (its asserts are the
    bug signal).
    """
    try:
        return read_checksum(blob, uname)
    except Exception:
        return None


def checksum_offsets(data: bytes, uname: str) -> List[int]:
    """File offsets of the $D checksum word (generic ck_offs)."""
    t = parse_tpu(data)
    for _, typ, nm, info in _hash_objects(
            data, t.hdr["full_hash"] or t.hdr["hashtable"]):
        if typ == 0x53 and nm.lower() == uname.lower():
            return [info + 2, info + 3]
    raise AssertionError("no unit record for %s" % uname)


def tunable_vars(data: bytes) -> List[Tuple[str, int]]:
    """(proc name, param count) for every param'd interface proc."""
    if read_debug_param_names(data):
        return []  # $D+: TRUE names known, nothing to search
    t = parse_tpu(data)
    return [(p.name, len(p.sig.params)) for p in t.procs
            if p.sig is not None and p.sig.params]


def spellings(variables: List[Tuple[str, int]],
              lengths: List[int]) -> Dict[str, List[str]]:
    """Distribute per-proc length sums over universal A-run/B/C/D names.

    Only sums matter (proven: redistribution at equal sums is checksum
    identical), so the first param takes the remainder and the rest take
    single letters. Contents are fixed universal placeholders; the
    checksum provably depends on param-name lengths only.
    """
    out: Dict[str, List[str]] = {}
    for (pname, nparams), total in zip(variables, lengths):
        first = total - (nparams - 1)
        assert first >= 1, (pname, total, nparams)
        out[pname] = ["A" * first] + [
            chr(ord("B") + i) for i in range(nparams - 1)]
    return out


class Oracle:
    """Single-rebuild verifier with correct (unit-keyed) output bytes."""

    def __init__(self, data: bytes, tpl_name: str, uname: str,
                 ck_offs: List[int], siblings=None):
        self.data = data
        self.tpl_name = tpl_name
        self.uname = uname
        self.ck_offs = ck_offs
        self.siblings = siblings
        self.t = parse_tpu(data)
        self.objs = unit_objects(data)
        self.mtime: Optional[datetime.datetime] = self.t.build_time
        self.target = read_checksum(data, uname)
        self.vars = tunable_vars(data)
        self.evals = 0
        # $D- line info (total source lines, outside the hashed range) is
        # matched by blank padding after lengths solve, so search tolerates
        # it here; $D+ tables stay strict (matched by exact layout).
        h = self.t.hdr
        self.dminus = h["line_lengths"] == h["sym_size"]
        self.line_offs = set(range(h["line_count"], h["line_lengths"])) \
            if self.dminus else set()

    def build(self, lengths: List[int]) -> bytes:
        text = reconstruct_unit(self.data, self.tpl_name, self.siblings,
                                param_names=spellings(self.vars, lengths))
        out = _emu.compile_all(
            "7.0", {self.uname: text}, objects=self.objs or None,
            mtimes={self.uname: self.mtime}
            if self.mtime is not None else None, timeout=600)
        blob = out.get(self.uname + ".TPU")
        assert blob is not None, out.get(self.uname + ".LOG", b"")[-400:]
        assert len(blob) == len(self.data), (len(blob), len(self.data))
        diffs = [i for i, (x, y) in enumerate(zip(self.data, blob))
                 if x != y]
        assert set(diffs) <= set(self.ck_offs) | self.line_offs, diffs[:8]
        self.evals += 1
        return blob

    def ask(self, lengths: List[int]) -> int:
        return read_checksum(self.build(lengths), self.uname)


WORKERS = 4  # parallel DOSBox chunks (each self-contained)


def _memo_path():
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent
    (root / "build").mkdir(exist_ok=True)
    return root / "build" / "ck_memo.json"


def _memo_load() -> dict:
    try:
        import json
        return json.load(open(_memo_path()))
    except (OSError, ValueError):
        return {}


_MEMO_CAP = 200000


def _memo_save(memo: dict) -> None:
    import json
    import os
    try:
        path = _memo_path()
        trimmed = memo if len(memo) <= _MEMO_CAP else dict(
            list(memo.items())[-_MEMO_CAP:])
        tmp = path.with_suffix(".tmp")
        json.dump(trimmed, open(tmp, "w"))
        os.replace(tmp, path)
    except OSError:
        pass


class Batched:
    """Fast batched evaluator (checksums only; header bytes carry a
    filename artifact, so candidates must be Oracle-verified)."""

    def __init__(self, oracle: Oracle):
        self.o = oracle
        self.evals = 0
        import threading
        self._lock = threading.Lock()
        self._memo = _memo_load()
        self.hits = 0

    def _key(self, text: str) -> str:
        import hashlib
        return hashlib.sha256(
            (self.o.uname + "\0" + text).encode("latin1")).hexdigest()

    def _chunk(self, chunk: List[List[int]]) -> List[Optional[int]]:
        texts = [reconstruct_unit(
            self.o.data, self.o.tpl_name, self.o.siblings,
            param_names=spellings(self.o.vars, v)) for v in chunk]
        keys = [self._key(t) for t in texts]
        got: List[Optional[int]] = [None] * len(chunk)
        missing = [k for k, key in enumerate(keys)
                   if key not in self._memo]
        with self._lock:
            self.hits += len(chunk) - len(missing)
            for k in range(len(chunk)):
                if k not in missing:
                    got[k] = self._memo[keys[k]]
        if missing:
            CASES = {"V%03d" % k: texts[k] for k in missing}
            res = _emu.compile_all(
                "7.0", CASES, objects=self.o.objs or None,
                mtimes={self.o.uname: self.o.mtime}
                if self.o.mtime is not None else None, timeout=600)
            fresh = {}
            for k in missing:
                blob = res.get("V%03d.TPU" % k)
                ck = (try_read_checksum(blob, self.o.uname)
                      if blob is not None else None)
                got[k] = ck
                if ck is not None:
                    fresh[keys[k]] = ck
            with self._lock:
                self._memo.update(fresh)
                self.evals += len(fresh)
        return got

    def run(self, vectors: List[List[int]]) -> List[Optional[int]]:
        from concurrent.futures import ThreadPoolExecutor
        chunks = [vectors[bi:bi + BATCH]
                  for bi in range(0, len(vectors), BATCH)]
        try:
            if len(chunks) <= 1:
                return self._chunk(chunks[0]) if chunks else []
            with ThreadPoolExecutor(max_workers=WORKERS) as ex:
                parts = list(ex.map(self._chunk, chunks))
            return [c for part in parts for c in part]
        finally:
            with self._lock:
                _memo_save(self._memo)


def _circ(a: int, b: int) -> int:
    d = abs(a - b) & 0xFFFF
    return min(d, 0x10000 - d)


def kept_vars(o: Oracle) -> List[int]:
    """Tunable indices to search (last interface proc is inert).

    Its params never reach the checksum (visibility rule), so it
    stays fixed at minimum and out of the search entirely.
    """
    n = len(o.vars)
    if n < 2:
        return list(range(n))
    iface = [p for p in o.t.procs if p.in_interface]
    if not iface:
        return list(range(n))
    last = max(iface, key=lambda p: p.rec_off).name.lower()
    if o.vars[-1][0].lower() == last:
        return list(range(n - 1))
    return list(range(n))


def solve_unit_lengths(data: bytes, tpl_name: str, uname: str,
                       ck_offs: List[int], budget_s: float = 3600.0,
                       seed: int = 0, siblings=None,
                       progress=None) -> List[int]:
    """Find parameter lengths that reproduce the unit's checksum."""
    if _enabled() and type(seed) is int and -(1 << 63) <= seed < (1 << 63) \
            and type(budget_s) in (int, float):
        return _rust.solve_unit_lengths(
            data, tpl_name, uname, ck_offs, budget_s, seed, siblings, progress)
    return _solve_unit_lengths_py(
        data, tpl_name, uname, ck_offs, budget_s, seed, siblings, progress)


def _solve_unit_lengths_py(data, tpl_name, uname, ck_offs, budget_s=3600.0,
                           seed=0, siblings=None, progress=None):
    """Find length sums making the rebuilt unit byte-identical.

    Returns the found vector (Oracle-verified 0 diffs). Raises
    TimeoutError when budget_s expires first. `progress`, when
    given, receives one short line per phase plus a heartbeat
    during sampling (silent without it).
    """
    import time
    t0 = time.time()

    def expired() -> bool:
        return (time.time() - t0) > budget_s

    o = Oracle(data, tpl_name, uname, ck_offs, siblings)
    bat = Batched(o)
    n = len(o.vars)
    mins = [nparams for _, nparams in o.vars]
    target = o.target

    def emit(phase: str, best_ck: int) -> None:
        if progress is not None:
            n = bat.evals + o.evals + (scorer.evals if fast else 0)
            progress("  cksolve %s: best dist %d (%d evals, %.0fs)"
                     % (phase, _circ(best_ck, target), n,
                        time.time() - t0))

    def verify(vec: List[int]) -> bool:
        return o.ask(list(vec)) == target

    kept = kept_vars(o)
    if len(kept) < n and progress is not None:
        progress("  cksolve last var inert: dropped")
    names = [nm.lower() for nm, _ in o.vars]

    def expand(sub):
        full = list(mins)
        for i, val in zip(kept, sub):
            full[i] = val
        return full

    try:
        base = o.build(list(mins))
        scorer = CkScorer(base, names)
        scorer.score([list(mins)])
        fast = True
        if progress is not None:
            progress("  cksolve closed-form fast path")
    except ChecksumDeclined:
        fast = False

    def score(subs, fulls):
        if fast:
            return scorer.score(fulls)
        return bat.run(subs)

    if n <= 4:
        import itertools

        def scan(domain):
            per_var = [[d for d in domain if d >= mins[i]]
                       for i in kept]
            subs = [list(c) for c in itertools.product(*per_var)]
            fulls = [expand(v) for v in subs]
            for ck, full in zip(score(subs, fulls), fulls):
                if expired():
                    raise TimeoutError("exhaustive found nothing in %ds"
                                       % budget_s)
                if ck == target and verify(full):
                    return full
            return None

        hit = scan([1, 4, 8, 12])
        if hit is not None:
            return hit
        if progress is not None:
            progress("  cksolve lucky-miss: falling back to full 1..8")
        hit = scan(range(1, 9))
        if hit is not None:
            return hit
        raise TimeoutError("exhaustive found nothing in %ds" % budget_s)

    rng = random.Random(seed)

    # Sums run to 8 per param (stdlib truth-shaped); needles
    # are uniform anywhere, so keep hits human-plausible.
    def fresh():
        v = list(mins)
        for i in kept:
            v[i] = rng.randint(mins[i], 8 * mins[i])
        return v

    def near(center):
        v = list(mins)
        for i in kept:
            v[i] = rng.randint(max(mins[i], center[i] - 10),
                               min(8 * mins[i], center[i] + 10))
        return v

    best = fresh()
    best_ck = o.ask(best)
    if best_ck == target:
        return best
    emit("seed", best_ck)
    while not expired():
        vecs = [near(best) for _ in range(2000)]
        subs = [[v[i] for i in kept] for v in vecs]
        for ck, v in zip(score(subs, vecs), vecs):
            if ck is None:
                continue
            if expired():
                break
            if ck == target and verify(v):
                return v
            if _circ(ck, target) < _circ(best_ck, target):
                best, best_ck = v, ck
        emit("sample", best_ck)
    raise TimeoutError("no exact hit within %ds (best dist %d)"
                       % (budget_s, _circ(best_ck, target)))


def reconstruct_solved(data: bytes, tpl_name: str, siblings=None,
                       budget_s: float = 3600.0, progress=None) -> str:
    """Reconstruct a unit with its checksum gap closed."""
    if _enabled() and type(budget_s) in (int, float):
        return _rust.reconstruct_solved(data, tpl_name, siblings, budget_s, progress)
    return _reconstruct_solved_py(data, tpl_name, siblings, budget_s, progress)


def _reconstruct_solved_py(data, tpl_name, siblings=None, budget_s=3600.0,
                           progress=None):
    """Reconstruct a unit with solver-closed checksum gap.

    Finds fresh placeholder lengths (same universal method for
    every TPU) and returns the byte-identical source. Raises
    TimeoutError when the budget expires; units without tunables
    skip the solver outright.
    """
    uname = parse_tpu(data).name
    # System skips the solver: the name feeds the interface
    # checksum, so no alias build can hit the recorded target and
    # any lengths found would be unverifiable (this also keeps the
    # trailing System note out of oracle builds).
    variables = [] if is_system_unit(uname) else tunable_vars(data)
    if not variables:
        return _pad_dminus(data, tpl_name, siblings,
                           reconstruct_unit(
                               data, tpl_name, siblings,
                               param_names=read_debug_param_names(data)))
    found = solve_unit_lengths(data, tpl_name, uname,
                               checksum_offsets(data, uname),
                               budget_s, siblings=siblings,
                               progress=progress)
    return _pad_dminus(
        data, tpl_name, siblings,
        reconstruct_unit(data, tpl_name, siblings,
                         param_names=spellings(variables, found)))


def _pad_dminus(data: bytes, tpl_name: str, siblings, text: str) -> str:
    if _enabled() and type(data) is bytes and type(text) is str:
        return _rust.pad_dminus(data, tpl_name, siblings, text)
    return _pad_dminus_py(data, tpl_name, siblings, text)


def _pad_dminus_py(data, tpl_name, siblings, text):
    """Match $D- total line count with blanks; strict-verify zero diffs.

    $D+ carries TRUE debug names already (ck-correct); absolute line
    tables stay open (TODO), so verify checksum only there.
    """
    t = parse_tpu(data)
    h = t.hdr
    uname = t.name
    objs = unit_objects(data)
    mtime = t.build_time
    kw = dict(objects=objs or None,
              mtimes={uname: mtime} if mtime is not None else None,
              timeout=600)

    def build(src: str, name: str = uname) -> bytes:
        stunt_kw = dict(kw, mtimes={name: mtime}
                        if mtime is not None else None)
        out = _emu.compile_all("7.0", {name: src}, **stunt_kw)
        blob = out.get(name + ".TPU")
        assert blob is not None, out.get(name + ".LOG", b"")[-400:]
        return blob

    if is_system_unit(uname):
        # Reserved name with no genuine SYSTEM.TPS anywhere: verify
        # compilability on the alias and skip every compare (neither
        # checksum nor byte equality is reachable renamed).
        build(alias_system_header(text), SYSTEM_UNIT_ALIAS)
        return text

    if h["line_lengths"] != h["sym_size"]:
        blob = build(text)
        assert read_checksum(blob, uname) == read_checksum(data, uname)
        return text
    lc, ll = h["line_count"], h["line_lengths"]
    if ll - lc != 6:
        return text

    # Reconstruct pads bodies with comments/blanks that inflate the $D-
    # total; strip to minimal (keeping compiler directives), then pad the
    # original count back with blanks (invisible to code and checksum).
    kept = [ln for ln in text.split("\n")
            if ln.strip() not in ("",)
            and not (ln.strip().startswith("{")
                     and not ln.strip().startswith("{$"))
            and not (ln.strip().startswith("(*")
                     and not ln.strip().startswith("(*$"))]
    text = "\n".join(kept)
    if not text.endswith("\n"):
        text += "\n"
    blob = build(text)
    t2 = parse_tpu(blob)
    h2 = t2.hdr
    if h2["line_lengths"] - h2["line_count"] != 6:
        return text
    c0 = t.source_lines if t.source_lines is not None else data[lc + 4]
    c1 = t2.source_lines \
        if t2.source_lines is not None else blob[h2["line_count"] + 4]
    d = c0 - c1
    while d < 0:
        # Overshoot (compact original sections): join one section header
        # with its first decl, saving a line.
        lines = text.split("\n")
        cand = [i for i, ln in enumerate(lines[:-1])
                if ln.strip() in ("const", "type", "var")
                and lines[i + 1][:1] in (" ", "\t")]
        assert cand, ("no condensable section", d)
        i = cand[0]
        lines[i] = lines[i].rstrip() + " " + lines[i + 1].lstrip()
        del lines[i + 1]
        text = "\n".join(lines)
        blob = build(text)
        t2 = parse_tpu(blob)
        h2 = t2.hdr
        c1 = t2.source_lines \
            if t2.source_lines is not None else blob[h2["line_count"] + 4]
        d = c0 - c1
    if d:
        assert text.endswith("end.\n")
        text = text[:-len("end.\n")] + "\n" * d + "end.\n"
        blob = build(text)
    assert len(blob) == len(data), (len(blob), len(data))
    diffs = [i for i, (x, y) in enumerate(zip(data, blob)) if x != y]
    assert not diffs, diffs[:8]
    return text
