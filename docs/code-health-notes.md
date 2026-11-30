# Code health notes

Twelve passes have been made over this repository looking for dead, unused,
duplicated or redundant code. This file exists so the thirteenth does not
start from nothing.

Most of its value is in the **second table**: the checks that found nothing.
Re-deriving "there is no commented-out code here" costs an afternoon and
teaches you what you already knew. If a category is listed as empty, it was
empty when it was last run, and the date says when.

Nothing here is a rule about how to write code. It is a record of what was
looked for, what turned up, and which detectors lied.

---

## 1. Checks that now run automatically

These used to be done by hand. They are in `pyproject.toml` under
`[tool.ruff.lint] select` and run on every commit, so they cannot silently
come back:

| Rule | Catches |
| --- | --- |
| `ERA` | commented-out code left behind |
| `ARG` | parameters and lambda arguments nothing reads |
| `PERF` | loops that rebuild what one call already does |
| `FURB` | two spellings of one thing (`re.M` beside `re.MULTILINE`) |
| `PLC0415` | imports buried inside a function |

Plus the project's older selection (`E F W I UP B C4 SIM RET PIE RUF`) and,
outside ruff: `mypy --strict`, `bandit`, `vulture`, 100% statement and branch
coverage with `fail_under` enforced.

Three guards in the test suite do what no linter can:

- `test_a_shared_literal_is_written_down_only_once` — a string that two
  modules both need must be defined once and imported.
- `test_a_read_or_write_failure_is_phrased_in_exactly_one_place` — the
  `cannot read X: Y` / `cannot write X: Y` sentences have one builder each.
- `test_no_except_clause_names_an_exception_twice` — no `except` clause may
  list an exception a sibling already covers. Every name is resolved to a
  real class, so the guard cannot pass by failing to look one up.

---

## 2. Categories checked and found EMPTY

Last run: 2026-11-14, against 2,286 statements of production code and 12,825
lines of tests.

| Category | Result |
| --- | --- |
| Commented-out code | 0 |
| Functions with identical bodies | 0 |
| Functions with identical bodies *after renaming variables* | 0 |
| Repeated statement sequences, 6+ long, normalised | 0 |
| Repeated 3-statement sequences | 2, both acted on |
| `if`/`elif` chains with an unreachable later test | 0 |
| `if`/`else` running the same code down both paths | 0 |
| Doubled conversions (`list(list(x))`, `.strip().strip()`) | 0 |
| The same condition tested twice in one boolean expression | 0 |
| Handlers that catch and immediately re-raise unchanged | 0 |
| Exception classes defined but never raised | 0 |
| Duplicate members inside a literal set/list/tuple | 0 |
| Duplicate method names in one class | 0 |
| Dataclass fields written and never read | 0 |
| Module-level names defined and never referenced | 0 |
| Dead `__all__` re-exports | 0 |
| Tautological assertions | 0 |
| Test methods containing no assertion | 0 |
| Test methods that can never run (not a `TestCase`, misspelled `setUp`) | 0 |
| `assertTrue(a == b)` instead of `assertEqual` | 0 |
| Duplicated multi-line fixtures in tests | 0 |
| Identical `setUp` bodies across classes | 0 |
| Unused helpers in `tests/_support.py` | 0 |
| Stale `# pragma: no cover` | 0 (there are none at all) |
| Unused `# noqa` / `# type: ignore` | 0 |
| CI tool pins not invoked by any workflow | 0 |
| Dead `.gitignore` rules | 0 — the non-matching ones are prospective |

---

## 3. Detectors that produce noise — do not re-run as written

**"This parameter is always passed the same argument."** 47 hits, all 47
false. The detector compared variable *names*, not values: a parameter called
`exc` fed by a local called `exc` at fifteen sites looks constant and is not.
Comparing literal *values* instead gives 0 hits and is worth keeping.

**"This function is unreachable from any entry point."** 22 hits, all 22
false. The crawler keyed functions by bare name, and two modules each define
`run()` and `main()`, so whole subgraphs looked orphaned. Resolve per module.

**`mypy --warn-unreachable`.** 5 hits, all 5 false, and they will come back
every time. `playerlist.load()` ends in `cast("PlayerList", database)` — an
unchecked promise about a file any human can edit — so mypy believes a shape
the data never has to have and calls the `isinstance` guards dead. Feeding the
CLI `{"players": [1, 2, 3]}` reaches every one of them. Making the annotation
honest trades five false alarms for three real type errors and a widening
cascade through three modules. The flag stays off.

**"Redundant repeated call."** ~255 hits, effectively all noise: mutually
exclusive branches. The one plausible case measured 38 microseconds.

**Behavioural equivalence over a corpus.** 126 "identical" regex pairs were
all-`False` signatures — neither side matched anything. Require a positive
match on both sides before believing an equivalence.

---

## 4. Where the real findings came from

Ranked by how often they turned up something:

1. **The same sentence written out in several places.** Error messages,
   redaction markers, table headers. Fix: one builder or one constant, plus a
   single test pinning the exact text.
2. **A value computed twice.** `write_database` and `write_snapshot` each
   recomputed a comparison the caller had already made and returned it to
   nobody. Fix: pass the caller's answer in.
3. **A default value no caller uses.** Three of them, two being second copies
   of a default defined elsewhere, one a trap: `gather(fetch=_default_fetch)`
   could only ever catch a test that forgot its stub and send it to the live
   network.
4. **A justification that is no longer true.** A test docstring claiming a
   return value "becomes the workflow's step output" when the workflow
   computes it independently; a `RUF001` comment describing the wrong
   character; a comment arguing "it is not a ValueError, so it needs naming"
   directly under a clause naming a ValueError.
5. **A count written in prose.** Self-referential numbers rot. Three were
   found stale; a fourth was caught in review before it shipped (a detector
   had counted a test helper's callers as the function's own: eight, not
   twenty).
6. **An untested boundary.** A probe over 63 comparisons found 10 real gaps,
   one of them a credential leak.

---

## 5. Things deliberately left alone

Re-raising these wastes a round. Each was investigated and kept on purpose.

- **The 27 one-sided defensive guards.** They fire only on malformed input.
  That is what they are for.
- **`cast("PlayerList", database)` in `load()`.** See the
  `--warn-unreachable` note above.
- **Full expected sentences spelled out in tests.** A test that pins
  `"Attribute is changed for this SteamID: [U:1:400]; nothing else is
  modified."` is a specification, not duplication. Only the *repeated
  invariant* was extracted, never the pin.
- **Four upstream entries with duplicate proof lines** in the snapshot. The
  snapshot is a byte-for-byte copy of upstream; "fixing" it would make it a
  different file.
- **`report.DEFAULT_SNAPSHOT_LABEL` and `sync.DEFAULT_SNAPSHOT`** holding the
  same path. One is a display label, one is a default argument.
- **Numeric constants that happen to be equal** (`MAX_ACCOUNT_ID_DIGITS` and
  `MAX_EVIDENCE_LINKS` are both 10). Coincidence, not duplication.
- **`python_version_check._default_fetch`** and `run()`'s default. One place
  decides the default fetcher, and that is the right number.

---

## 6. How to re-run any of this

Everything above was produced with short `ast`-walking scripts over
`scripts/*.py` and `tests/*.py`. Two practical notes:

- `scripts/sync_vorobey_hackerpolice.py` uses PEP 758 syntax
  (`except A, B:` without parentheses). On an interpreter older than 3.14,
  `ast.parse` refuses it — rewrite that one clause in a scratch copy first.
- Run `ruff format --check` against the real tree, never a modified copy.

A behavioural check before and after any change:

    git archive <sha> scripts | tar -x -C before/

then run both copies against the same inputs **in the same output directory**
and compare database, snapshot, report, stdout, log and exit code. Using two
different directories makes the paths differ inside the messages and reports a
false alarm — this has happened twice.
