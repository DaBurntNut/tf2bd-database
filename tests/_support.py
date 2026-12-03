"""Shared fixtures for the sync-bot tests.

Importing this module isolates tests from the runner's GITHUB_OUTPUT file and
its job summary (GITHUB_STEP_SUMMARY) and puts the production scripts on
sys.path. Test discovery imports this module from each focused test module.
"""

from __future__ import annotations

import contextlib
import io
import itertools
import os
import sys
import tempfile
import time as _time
import unittest
from pathlib import Path
from unittest import mock

# Isolate tests from Actions output and the job summary; tests that exercise
# those paths supply a temporary file of their own. Without the second pop,
# every refusal-path test appends its CAUTION box to the real job summary on
# CI, and the checks page fills up with warnings for runs that never happened.
os.environ.pop("GITHUB_OUTPUT", None)
os.environ.pop("GITHUB_STEP_SUMMARY", None)
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from sources import HackerpoliceIndex
from sync_vorobey_hackerpolice import main


class TempDirTestCase(unittest.TestCase):
    """A TestCase with ``self.root``: an empty directory, removed afterward.

    Every test class that opened setUp the same way shares this one. The
    cleanup is registered with addCleanup rather than tearDown so that a
    subclass cannot lose it by forgetting to call super().
    """

    def setUp(self):
        super().setUp()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)


HACKERPOLICE_PROOF = "https://discord.com/channels/1/2"
SOURCE_URL = "https://example.invalid/list.json"
SOURCE_API_URL = "https://api.github.com/repos/Nocrex/Tom/contents/playerlist.vorobey-hackerpolice.json"
SOURCE_BODY = b'\xef\xbb\xbf{"players": [{"steamid": "[U:1:100]", "attributes": ["cheater"]}]}'


@contextlib.contextmanager
def frozen_clock():
    """Hold the report's ``Run at:`` line still for the duration of a test.

    The header carries the wall-clock minute, so any test that renders the
    same run twice and compares the two is a coin flip: it passes unless the
    minute happens to tick between the renders. That failed once in CI here,
    and a test that fails once every few thousand runs is worse than one that
    fails every time, because it trains everyone to re-run instead of look.

    Tests about size, shrinking or stability should freeze the clock; tests
    about the timestamp itself should not.
    """
    fixed = _time.gmtime(1_700_000_000)
    with mock.patch.object(_time, "gmtime", return_value=fixed):
        yield


def _tick_the_clock_on_every_read() -> None:
    """Make the displayed clock read later on every call, process-wide.

    The inverse of ``frozen_clock`` and the guard behind it: freezing the
    clock fixes the two tests that compared two renders of one run, but
    nothing stops a third being written the same way. Under this mode such a
    test cannot pass, so the flake becomes a build failure the first time
    anybody writes one rather than a red run once in a few thousand that
    reproduces for nobody.

    Enabled only by TF2BD_TICKING_CLOCK=1, which CI sets for a second pass
    over the suite. Only ``gmtime`` moves, and only when called with no
    argument: that is the single clock the published report reads, so
    timeouts, retries and logging keep their real time and a failure here
    means a genuine dependency on the displayed minute. A call that passes an
    explicit timestamp is converting a known moment, not reading the clock,
    and is answered truthfully.
    """
    real_gmtime = _time.gmtime
    elapsed = itertools.count(60, 60)

    def ticking_gmtime(seconds: float | None = None) -> _time.struct_time:
        if seconds is not None:
            return real_gmtime(seconds)
        return real_gmtime(_time.time() + next(elapsed))

    _time.gmtime = ticking_gmtime  # type: ignore[assignment]


if os.environ.get("TF2BD_TICKING_CLOCK") == "1":
    _tick_the_clock_on_every_read()


def player(steamid, attributes, **extra):
    entry = {"attributes": list(attributes), "steamid": steamid}
    entry.update(extra)
    return entry


def hackerpolice_entry(steamid, proof=None):
    entry = {"attributes": ["cheater"], "steamid": steamid, "last_seen": {"time": 1}}
    if proof is not None:
        entry["proof"] = proof
    return entry


def index_of(*entries):
    return HackerpoliceIndex.build({"players": list(entries)})


def operator_error_text(exc):
    """Everything one failure shows a maintainer: the message plus its details.

    A SyncError summarizes in the message and carries the specifics in
    ``details``; both reach stderr and the run's summary page. A test that
    reads only str(exc) pins half the output, and would pass just as happily
    on the day the other half stopped being printed at all.
    """
    return "\n".join([str(exc), *getattr(exc, "details", ())])


class _FakeResponse:
    def __init__(self, body: bytes, headers: dict[str, str] | None = None):
        self._body = body
        self.headers = headers or {}
        self.read_count = 0

    def __enter__(self):
        return self

    def __exit__(self, *_exc: object) -> bool:
        return False

    def read(self, size=-1):
        self.read_count += 1
        return self._body if size is None or size < 0 else self._body[:size]


def run_sync_and_read_outputs(*, database, snapshot, source, dry_run=False, demote=False) -> dict[str, str]:
    """Run the real CLI over temporary files and return its step outputs."""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "db.json").write_text(database, encoding="utf-8")
        (root / "snap.json").write_text(snapshot, encoding="utf-8")
        (root / "up.json").write_text(source, encoding="utf-8")
        output = root / "github-output"
        argv = [
            "--database",
            str(root / "db.json"),
            "--snapshot",
            str(root / "snap.json"),
            "--source",
            str(root / "up.json"),
            "--report",
            str(root / "r.md"),
            "-q",
        ]
        if dry_run:
            argv.append("--dry-run")
        if demote:
            argv.append("--demote")
        with mock.patch.dict(os.environ, {"GITHUB_OUTPUT": str(output)}), contextlib.redirect_stdout(io.StringIO()):
            code = main(argv)
        if code != 0:
            raise AssertionError(f"the sync refused: exit {code}")
        return dict(line.split("=", 1) for line in output.read_text(encoding="utf-8").splitlines())
