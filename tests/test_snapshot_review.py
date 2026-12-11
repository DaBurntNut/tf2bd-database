"""Tests for the snapshot review decision model, independent of GitHub I/O."""

from __future__ import annotations

import unittest

import _support  # noqa: F401  # Isolate the test environment and add scripts to sys.path.
from snapshot_review import ReviewState, approve, mark_shown, observe, parse_command, restore_target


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
