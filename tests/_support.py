"""Shared fixtures for the sync-bot tests.

Importing this module isolates tests from the runner's GITHUB_OUTPUT file and
its job summary (GITHUB_STEP_SUMMARY) and puts the production scripts on
sys.path. Each discovered ``test_*.py`` module imports this helper.
"""

from __future__ import annotations

import contextlib
import io
import itertools
import os
import runpy
import sys
import tempfile
import time as _time
import unittest
from collections.abc import Callable
from pathlib import Path
from unittest import mock

# Isolate tests from Actions output and the job summary; tests that exercise
# those paths supply a temporary file of their own. Without the second pop,
# refusal-path tests append CAUTION boxes to the real job summary on CI,
# adding warnings for runs that did not occur.
os.environ.pop("GITHUB_OUTPUT", None)
os.environ.pop("GITHUB_STEP_SUMMARY", None)
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from sources import HackerpoliceIndex
from sync_vorobey_hackerpolice import main


class TempDirTestCase(unittest.TestCase):
    """A TestCase with ``self.root``: an empty directory, removed afterward.

    Test classes that need a temporary root share this ``setUp`` implementation.
    Cleanup uses ``addCleanup`` rather than ``tearDown``, so an overriding
    ``tearDown`` need not call ``super()`` to remove the directory. An overriding
    ``setUp`` must still call ``super().setUp()`` to register the cleanup.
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

    The header carries the wall-clock minute. If a minute boundary falls
    between two renders of the same run, otherwise identical reports differ.
    The patch makes every ``time.gmtime`` call return the same fixed value,
    including calls with an explicit timestamp. Tests that need actual time
    conversion should not use this helper.
    """
    fixed = _time.gmtime(1_700_000_000)
    with mock.patch.object(_time, "gmtime", return_value=fixed):
        yield


def _tick_the_clock_on_every_read() -> None:
    """Add a growing offset to no-argument ``gmtime`` calls, process-wide.

    The inverse of ``frozen_clock`` and the guard behind it: freezing the
    clock fixes tests that compare two renders of one run, but it does not
    prevent another test from making the same assumption. Each no-argument
    ``gmtime`` read adds a growing one-minute offset to the current system
    time. This exposes timestamp-dependent comparisons without waiting for a
    real minute boundary; a system-clock adjustment can still affect the result.

    Enabled only by TF2BD_TICKING_CLOCK=1, which CI sets for a second pass
    over the suite. Only ``gmtime`` moves, and only when called without a
    timestamp (including an explicit ``None``): those reads generate the sync
    and version-check report timestamps, while timeouts, retries, and logging
    keep their real time. A call that passes a numeric timestamp is converting
    a known moment, not reading the clock, and is answered truthfully.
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
    """Combine a ``SyncError`` message and its detail lines for assertions.

    The exception stores a summary in ``str(exc)`` and additional context in
    ``details``. Including both ensures tests cover each part of the failure.
    """
    return "\n".join([str(exc), *getattr(exc, "details", ())])


def assert_fdopen_failure_closes_descriptor(
    testcase: unittest.TestCase,
    operation: Callable[[], object],
    expected_exception: type[Exception],
) -> None:
    """Assert a failed ``fdopen`` is reported and its caller closes the descriptor."""
    real_close = os.close
    with (
        mock.patch.object(os, "fdopen", side_effect=OSError("fdopen failed")),
        mock.patch.object(os, "close", wraps=real_close) as close,
        testcase.assertRaisesRegex(expected_exception, "fdopen failed"),
    ):
        operation()
    close.assert_called_once()


def assert_script_help_uses_main(
    testcase: unittest.TestCase,
    module_name: str,
    script_name: str,
    expected_option: str,
    forbidden_option: str | None = None,
) -> None:
    """Assert a workflow script reaches its CLI parser when run with ``--help``."""
    output = io.StringIO()
    with (
        mock.patch.object(sys, "argv", [script_name, "--help"]),
        contextlib.redirect_stdout(output),
        testcase.assertRaises(SystemExit) as caught,
    ):
        runpy.run_module(module_name, run_name="__main__")
    testcase.assertEqual(caught.exception.code, 0)
    help_text = output.getvalue()
    testcase.assertIn(expected_option, help_text)
    if forbidden_option is not None:
        testcase.assertNotIn(forbidden_option, help_text)


def observe_name_check_lengths(checker: Callable[[str], bool]) -> tuple[list[int], Callable[[str], bool]]:
    """Wrap a field-name checker and record the length of every candidate."""
    lengths: list[int] = []

    def record_length(name: str) -> bool:
        lengths.append(len(name))
        return checker(name)

    return lengths, record_length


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
