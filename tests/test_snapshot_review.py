"""Tests for the snapshot review decision model, independent of GitHub I/O."""

from __future__ import annotations

import hashlib
import unittest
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
