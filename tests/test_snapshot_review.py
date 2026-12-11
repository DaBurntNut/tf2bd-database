"""Tests for the snapshot review decision model, independent of GitHub I/O."""

from __future__ import annotations

import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import _support  # noqa: F401  # Isolate the test environment and add scripts to sys.path.
import snapshot_review
from snapshot_review import ReviewState, approve, inspect_snapshot, mark_shown, observe, parse_command, restore_target


class SnapshotInspectionTests(unittest.TestCase):
    def test_exact_bytes_are_hashed_and_unusable_upstream_ids_are_allowed(self):
        raw = b'{"players":[{"steamid":"[U:1:-1146198766]"},{"steamid":"[U:1:1]"}]}\n'
        digest, readable = inspect_snapshot(raw)
        self.assertTrue(readable)
        self.assertEqual(digest, hashlib.sha256(raw).hexdigest())
        self.assertNotEqual(digest, inspect_snapshot(raw.rstrip(b"\n"))[0])

    def test_unreadable_or_wrong_shape_cannot_be_approved_as_a_snapshot(self):
        for raw in (b"junk", b"\xff", b"[]", b"{}", b'{"players":{}}'):
            with self.subTest(raw=raw):
                digest, readable = inspect_snapshot(raw)
                self.assertEqual(digest, hashlib.sha256(raw).hexdigest())
                self.assertFalse(readable)

    def test_oversized_snapshot_is_not_parsed(self):
        with mock.patch.object(snapshot_review, "MAX_FILE_BYTES", 3):
            self.assertFalse(inspect_snapshot(b"1234")[1])


class SnapshotDiagnosticTests(unittest.TestCase):
    def test_readable_snapshot_reports_skipped_rows(self):
        result = snapshot_review.snapshot_diagnostic(b'{"players":[{"steamid":"[U:1:1]"},{}]}')
        self.assertIn("2 player rows", result)
        self.assertIn("Rows with unusable SteamIDs that will be skipped: 1", result)

    def test_syntax_error_reports_position_and_warns_of_more_errors(self):
        result = snapshot_review.snapshot_diagnostic(b'{"players": [}')
        self.assertIn("line 1, column", result)
        self.assertIn("additional errors", result)

    def test_invalid_encoding_shape_and_duplicate_keys_do_not_expose_contents(self):
        for data in (b"\xff", b"[]", b'{"players":{}}', b'{"secret":1,"secret":2}'):
            with self.subTest(data=data):
                result = snapshot_review.snapshot_diagnostic(data)
                self.assertIn("cannot be approved", result)
                self.assertNotIn("secret", result)

    def test_oversized_snapshot(self):
        with mock.patch.object(snapshot_review, "MAX_FILE_BYTES", 3):
            self.assertIn("size limit", snapshot_review.snapshot_diagnostic(b"1234"))


class StoredReviewTests(unittest.TestCase):
    def test_preserves_exact_accepted_bytes_and_checks_the_digest(self):
        baseline = b'{"players":[]}\n'
        digest = hashlib.sha256(baseline).hexdigest()
        saved = snapshot_review.StoredReview(ReviewState(digest), baseline)
        self.assertEqual(saved.baseline, baseline)
        with self.assertRaisesRegex(ValueError, "do not match"):
            snapshot_review.StoredReview(ReviewState(digest), baseline.rstrip())

    def test_rejects_an_oversized_baseline(self):
        baseline = b"1234"
        with (
            mock.patch.object(snapshot_review, "MAX_FILE_BYTES", 3),
            self.assertRaisesRegex(ValueError, "size limit"),
        ):
            snapshot_review.StoredReview(ReviewState(hashlib.sha256(baseline).hexdigest()), baseline)


class GitReviewStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.remote = root / "remote.git"
        self.repo = root / "repo"
        subprocess.run(["git", "init", "--bare", "-q", str(self.remote)], check=True)
        subprocess.run(["git", "init", "-q", str(self.repo)], check=True)
        subprocess.run(["git", "-C", str(self.repo), "remote", "add", "origin", str(self.remote)], check=True)
        self.store = snapshot_review.GitReviewStore(self.repo)
        self.baseline = b'{"players":[]}\n'
        self.saved = snapshot_review.StoredReview(ReviewState(hashlib.sha256(self.baseline).hexdigest()), self.baseline)

    def test_state_survives_a_new_reader_and_stale_writers_cannot_overwrite_it(self):
        self.assertIsNone(self.store.load())
        first = self.store.save(self.saved, None)
        self.assertEqual(self.store.load(), (first, self.saved))
        newer = snapshot_review.StoredReview(observe(self.saved.state, "b" * 64), self.baseline)
        second = self.store.save(newer, first)
        self.assertNotEqual(first, second)
        with self.assertRaises(snapshot_review.ReviewStorageError):
            self.store.save(self.saved, first)
        with self.assertRaises(snapshot_review.ReviewStorageError):
            self.store.save(self.saved, None)
        self.assertEqual(snapshot_review.GitReviewStore(self.repo).load(), (second, newer))

    def test_invalid_revision_and_unavailable_remote_fail_closed(self):
        with self.assertRaises(ValueError):
            self.store.save(self.saved, "not-a-revision")
        subprocess.run(["git", "-C", str(self.repo), "remote", "remove", "origin"], check=True)
        with self.assertRaises(snapshot_review.ReviewStorageError):
            self.store.load()

    def test_corrupt_state_fails_closed(self):
        self.store.save(self.saved, None)
        with (
            mock.patch.object(self.store, "_git", side_effect=[b"bad\twrong-ref\n"]),
            self.assertRaisesRegex(snapshot_review.ReviewStorageError, "invalid"),
        ):
            self.store.load()

    def test_bad_state_documents_fail_closed(self):
        valid = {
            "version": 1,
            "accepted": self.saved.state.accepted,
            "pending": None,
            "shown": None,
            "baseline": "eyJwbGF5ZXJzIjpbXX1c\bi",
        }
        bad_documents = [
            [],
            {},
            {**valid, "version": True},
            {**valid, "accepted": 1},
            {**valid, "baseline": 1},
            {**valid, "pending": 7},
            {**valid, "shown": []},
            {**valid, "baseline": "!"},
            {**valid, "baseline": "MQ=="},
        ]
        ref = ("a" * 40 + "\t" + self.store.REF + "\n").encode("ascii")
        for document in bad_documents:
            with self.subTest(document=document):
                body = json.dumps(document).encode("utf-8")
                with (
                    mock.patch.object(self.store, "_git", side_effect=[ref, b"", str(len(body)).encode(), body]),
                    self.assertRaises(snapshot_review.ReviewStorageError),
                ):
                    self.store.load()

    def test_oversized_state_and_git_start_failures_are_reported(self):
        ref = ("a" * 40 + "\t" + self.store.REF + "\n").encode("ascii")
        with (
            mock.patch.object(self.store, "_git", side_effect=[ref, b"", b"999999999999"]),
            self.assertRaises(snapshot_review.ReviewStorageError),
        ):
            self.store.load()
        with (
            mock.patch.object(snapshot_review.subprocess, "run", side_effect=OSError("missing git")),
            self.assertRaises(snapshot_review.ReviewStorageError),
        ):
            self.store.load()


class SnapshotReviewCommandTests(unittest.TestCase):
    def test_commands_are_case_insensitive_and_allow_surrounding_whitespace(self):
        for text, expected in (("/Restore", "restore"), ("  /aPProve\n", "approve")):
            with self.subTest(text=text):
                self.assertEqual(parse_command(text), expected)

    def test_multiple_commands_and_other_text_are_not_executed(self):
        for text in ("", "/restore /approve", "/restore\n/approve", "please /approve", "/approve now", "/apprоve"):
            with self.subTest(text=text):
                self.assertIsNone(parse_command(text))


class SnapshotReviewStateTests(unittest.TestCase):
    accepted = "a" * 64
    first = "b" * 64
    second = "c" * 64

    def test_state_requires_full_canonical_hashes_and_consistent_pending_fields(self):
        for value in ("", "a" * 63, "A" * 64, "z" * 64, "a" * 65):
            with self.subTest(value=value), self.assertRaises(ValueError):
                ReviewState(value)
        with self.assertRaises(ValueError):
            ReviewState(self.accepted, self.accepted)
        with self.assertRaises(ValueError):
            ReviewState(self.accepted, shown=self.first)
        with self.assertRaises(ValueError):
            ReviewState(self.accepted, self.first, self.second)
        with self.assertRaises(ValueError):
            ReviewState(self.accepted, "invalid")
        with self.assertRaises(ValueError):
            ReviewState(self.accepted, self.first, "invalid")

    def test_unchanged_snapshot_stays_accepted(self):
        state = ReviewState(self.accepted)
        self.assertEqual(observe(state, self.accepted), state)

    def test_changed_snapshot_stays_pending_until_published_and_approved(self):
        pending = observe(ReviewState(self.accepted), self.first)
        self.assertEqual(pending, ReviewState(self.accepted, self.first))
        with self.assertRaises(ValueError):
            approve(pending, self.first, readable=True)
        shown = mark_shown(pending, self.first)
        self.assertEqual(observe(shown, self.first), shown)
        self.assertEqual(approve(shown, self.first, readable=True), ReviewState(self.first))

    def test_verified_bot_proposal_is_accepted_only_when_no_review_is_pending(self):
        state = ReviewState(self.accepted)
        self.assertEqual(observe(state, self.first, verified_bot_proposal=self.first), ReviewState(self.first))
        pending = observe(state, self.first, verified_bot_proposal=self.second)
        self.assertEqual(pending, ReviewState(self.accepted, self.first))
        self.assertEqual(
            observe(pending, self.second, verified_bot_proposal=self.second), ReviewState(self.accepted, self.second)
        )
        self.assertEqual(observe(pending, self.first, verified_bot_proposal=self.first), pending)

    def test_another_edit_invalidates_the_published_version(self):
        shown = mark_shown(observe(ReviewState(self.accepted), self.first), self.first)
        changed = observe(shown, self.second)
        self.assertEqual(changed, ReviewState(self.accepted, self.second))
        for digest in (self.first, self.second):
            with self.subTest(digest=digest), self.assertRaises(ValueError):
                approve(changed, digest, readable=True)
            with self.subTest(digest=digest), self.assertRaises(ValueError):
                restore_target(changed, digest)
        with self.assertRaises(ValueError):
            mark_shown(changed, self.first)

    def test_exact_manual_restoration_clears_pending_review(self):
        shown = mark_shown(observe(ReviewState(self.accepted), self.first), self.first)
        self.assertEqual(restore_target(shown, self.first), self.accepted)
        self.assertEqual(observe(shown, self.accepted), ReviewState(self.accepted))

    def test_unreadable_snapshot_cannot_be_approved(self):
        shown = mark_shown(observe(ReviewState(self.accepted), self.first), self.first)
        with self.assertRaisesRegex(ValueError, "unreadable"):
            approve(shown, self.first, readable=False)

    def test_commands_require_a_pending_review(self):
        state = ReviewState(self.accepted)
        with self.assertRaises(ValueError):
            approve(state, self.accepted, readable=True)
        with self.assertRaises(ValueError):
            restore_target(state, self.accepted)
        with self.assertRaises(ValueError):
            mark_shown(state, self.accepted)

    def test_each_operation_rejects_bad_digest_inputs(self):
        state = ReviewState(self.accepted)
        for operation in (
            lambda: observe(state, "bad"),
            lambda: observe(state, self.accepted, verified_bot_proposal="bad"),
            lambda: mark_shown(state, "bad"),
            lambda: approve(state, "bad", readable=True),
            lambda: restore_target(state, "bad"),
        ):
            with self.subTest(operation=operation), self.assertRaises(ValueError):
                operation()
