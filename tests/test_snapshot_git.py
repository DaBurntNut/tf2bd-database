"""Regression tests for bounded, regular-file Git snapshot reads."""

from __future__ import annotations

import contextlib
import io
import subprocess
import unittest
from pathlib import Path
from unittest import mock

from _support import TempDirTestCase

import snapshot_git
from sources import SyncError

SNAPSHOT = "snapshot/playerlist.vorobey-hackerpolice.json"


class FakeProcess:
    """A single-response git cat-file process with controllable protocol bytes."""

    def __init__(self, payload: bytes, returncode: int = 0, wait_error: Exception | None = None):
        self.stdin = io.BytesIO()
        self.stdout = io.BytesIO(payload)
        self.stderr = io.BytesIO()
        self.returncode = returncode
        self.wait_error = wait_error
        self.wait_calls = 0

    def wait(self, timeout: float | None = None) -> int:
        del timeout
        self.wait_calls += 1
        if self.wait_calls == 1 and self.wait_error is not None:
            raise self.wait_error
        return self.returncode

    def poll(self) -> int | None:
        return self.returncode if self.wait_calls else None

    def kill(self) -> None:
        self.returncode = -9


class SnapshotGitTests(TempDirTestCase):
    """Exercise the helper against real Git objects in an isolated repository."""

    def setUp(self):
        super().setUp()
        self.repo = self.root / "repo"
        self.repo.mkdir()
        self.git("init", "-q")
        self.git("config", "user.name", "test")
        self.git("config", "user.email", "test@example.invalid")

    def git(self, *args: str) -> subprocess.CompletedProcess[str]:
        result = subprocess.run(
            ["git", "-C", str(self.repo), *args],
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return result

    def commit_snapshot(self, data: bytes, *, executable: bool = False) -> str:
        path = self.repo / SNAPSHOT
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        if executable:
            path.chmod(0o755)
        self.git("add", "--", SNAPSHOT)
        self.git("commit", "-m", "snapshot")
        return self.git("rev-parse", "HEAD").stdout.strip()

    def read(self, revision: str, output: Path, snapshot: str = SNAPSHOT) -> None:
        with contextlib.chdir(self.repo):
            snapshot_git.write_git_blob(revision, snapshot, output)

    def test_exact_binary_bytes_are_read_from_a_regular_git_file(self):
        data = b"\xff\x00binary snapshot\n"
        revision = self.commit_snapshot(data, executable=True)
        output = self.root / "out.json"

        self.read(revision, output)

        self.assertEqual(output.read_bytes(), data)

    def test_oversized_blob_is_rejected_without_replacing_the_destination(self):
        revision = self.commit_snapshot(b"12345")
        output = self.root / "out.json"
        output.write_bytes(b"original")

        with (
            mock.patch.object(snapshot_git, "MAX_SNAPSHOT_BYTES", 4),
            self.assertRaisesRegex(SyncError, "larger"),
        ):
            self.read(revision, output)

        self.assertEqual(output.read_bytes(), b"original")
        self.assertEqual(list(self.root.glob(".snapshot-git-*.tmp")), [])

    def test_git_symlink_is_not_accepted_as_a_snapshot(self):
        outside = self.root / "outside"
        outside.write_bytes(b"outside must not be read")
        path = self.repo / SNAPSHOT
        path.parent.mkdir(parents=True)
        path.symlink_to(outside)
        self.git("add", "--", SNAPSHOT)
        self.git("commit", "-m", "symlink snapshot")
        revision = self.git("rev-parse", "HEAD").stdout.strip()
        output = self.root / "out.json"

        with self.assertRaisesRegex(SyncError, "regular file"):
            self.read(revision, output)

        self.assertFalse(output.exists())
        self.assertEqual(outside.read_bytes(), b"outside must not be read")

    def test_destination_symlink_is_rejected_without_touching_its_target(self):
        revision = self.commit_snapshot(b"new snapshot")
        target = self.root / "target"
        target.write_bytes(b"original target")
        output = self.root / "out.json"
        output.symlink_to(target)

        with self.assertRaises(SyncError):
            self.read(revision, output)

        self.assertTrue(output.is_symlink())
        self.assertEqual(target.read_bytes(), b"original target")
        self.assertEqual(list(self.root.glob(".snapshot-git-*.tmp")), [])

    def test_a_tree_entry_is_not_a_regular_snapshot(self):
        revision = self.commit_snapshot(b"snapshot")
        output = self.root / "out.json"

        with self.assertRaisesRegex(SyncError, "regular file"):
            self.read(revision, output, snapshot="snapshot")

        self.assertFalse(output.exists())

    def test_invalid_revisions_and_paths_fail_closed(self):
        revision = self.commit_snapshot(b"snapshot")
        output = self.root / "out.json"
        output.write_bytes(b"original")

        for bad_revision in ("abc", "0" * 40, "A" * 40, "a" * 40, "a" * 40 + "\n"):
            with self.subTest(revision=bad_revision), self.assertRaises(SyncError):
                self.read(bad_revision, output)
            self.assertEqual(output.read_bytes(), b"original")

        for bad_path in ("/absolute", "../outside", "snapshot//file", "snapshot/../file", "snapshot/\nfile"):
            with self.subTest(path=bad_path), self.assertRaises(SyncError):
                self.read(revision, output, snapshot=bad_path)
            self.assertEqual(output.read_bytes(), b"original")

    def test_malformed_batch_responses_never_publish_partial_content(self):
        object_id = "a" * 40
        header = object_id.encode("ascii") + b" blob "
        cases = (
            ("bad header", b"not a header\n", "invalid snapshot blob header", 0, None),
            ("wrong object", b"b" * 40 + b" blob 3\nabc\n", "invalid snapshot blob header", 0, None),
            ("short content", header + b"5\nabc", "truncated snapshot blob", 0, None),
            ("bad trailer", header + b"3\nabcX", "invalid snapshot blob trailer", 0, None),
            ("extra output", header + b"3\nabc\nX", "unexpected data after", 0, None),
            ("git failure", header + b"3\nabc\n", "could not read the snapshot blob", 1, None),
        )
        for label, payload, message, returncode, wait_error in cases:
            with self.subTest(case=label):
                output = self.root / "out.json"
                output.write_bytes(b"original")
                process = FakeProcess(payload, returncode=returncode, wait_error=wait_error)
                with (
                    mock.patch.object(snapshot_git.subprocess, "Popen", return_value=process),
                    self.assertRaisesRegex(SyncError, message),
                ):
                    snapshot_git._stream_blob(object_id, output, None)
                self.assertEqual(output.read_bytes(), b"original")
                self.assertEqual(list(self.root.glob(".snapshot-git-*.tmp")), [])

    def test_batch_timeout_and_process_start_failure_are_handled(self):
        output = self.root / "out.json"
        output.write_bytes(b"original")
        object_id = "a" * 40
        process = FakeProcess(
            object_id.encode("ascii") + b" blob 3\nabc\n",
            wait_error=subprocess.TimeoutExpired("git", 30),
        )
        with (
            mock.patch.object(snapshot_git.subprocess, "Popen", return_value=process),
            self.assertRaisesRegex(SyncError, "timed out"),
        ):
            snapshot_git._stream_blob(object_id, output, None)
        self.assertEqual(output.read_bytes(), b"original")

        with (
            mock.patch.object(snapshot_git.subprocess, "Popen", side_effect=OSError("no git")),
            self.assertRaisesRegex(SyncError, "could not start"),
        ):
            snapshot_git._stream_blob(object_id, output, None)
        self.assertEqual(output.read_bytes(), b"original")

    def test_symlinked_output_parent_is_rejected(self):
        actual = self.root / "actual"
        actual.mkdir()
        link = self.root / "linked"
        link.symlink_to(actual, target_is_directory=True)
        output = link / "out.json"

        with self.assertRaises(SyncError):
            self.read("not-a-sha", output)

        self.assertFalse((actual / "out.json").exists())

    def test_cli_reports_a_handled_read_failure(self):
        revision = self.commit_snapshot(b"12345")
        output = self.root / "out.json"
        output.write_bytes(b"original")
        argv = ["--revision", revision, "--snapshot", SNAPSHOT, "--output", str(output)]

        with contextlib.chdir(self.repo), mock.patch.object(snapshot_git, "MAX_SNAPSHOT_BYTES", 4):
            code = snapshot_git.main(argv)

        self.assertEqual(code, 2)
        self.assertEqual(output.read_bytes(), b"original")


class WorkflowSnapshotReadTests(unittest.TestCase):
    def test_every_snapshot_blob_read_uses_the_bounded_helper(self):
        workflow = (Path(__file__).resolve().parents[1] / ".github/workflows/sync-vorobey-hackerpolice.yml").read_text(
            encoding="utf-8"
        )
        self.assertEqual(workflow.count("python3 scripts/snapshot_git.py"), 3)
        self.assertNotIn('git show "$', workflow)
        self.assertNotIn('cp -- "$RUNNER_TEMP/restore-snapshot.json" "$SNAPSHOT"', workflow)


if __name__ == "__main__":
    unittest.main()
