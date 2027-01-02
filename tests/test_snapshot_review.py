"""Tests for the snapshot-review helper."""

from __future__ import annotations

import ast
import contextlib
import inspect
import io
import json
import os
import re
import unittest
from pathlib import Path
from unittest import mock

from _support import TempDirTestCase

import snapshot_review
from snapshot_review import (
    BOT_AUTHOR_EMAIL,
    BOT_AUTHOR_NAME,
    ISSUE_TITLE,
    bytes_equal,
    classify_command,
    classify_push,
    compare_snapshots,
    is_authorized,
    is_null_sha,
    is_readable,
    main,
    mark_resolved,
    parse_commands,
    parse_instructions,
    parse_marker,
    parse_resolved,
    parse_snapshot_bytes,
    render_comment,
    render_issue_body,
    render_marker,
    select_issue,
    validate_sha,
)
from sources import SyncError

SHA_A = "a" * 40
SHA_B = "b" * 40
SHA_C = "c" * 64
NULL_SHA = "0" * 40


def snapshot_bytes(*steamids: str) -> bytes:
    players = ",".join(f'{{"steamid": "{steamid}"}}' for steamid in steamids)
    return f'{{"players": [{players}]}}'.encode()


class ValidateShaTests(unittest.TestCase):
    def test_accepts_full_lowercase_hex(self):
        self.assertTrue(validate_sha(SHA_A))
        self.assertTrue(validate_sha(SHA_C))

    def test_rejects_short_uppercase_and_non_hex(self):
        self.assertFalse(validate_sha("abc"))
        self.assertFalse(validate_sha("A" * 40))
        self.assertFalse(validate_sha("g" * 40))
        self.assertFalse(validate_sha(""))
        self.assertFalse(validate_sha(SHA_A + " "))

    def test_rejects_a_trailing_line_feed(self):
        for value in (SHA_A + "\n", SHA_C + "\n", "0" * 40 + "\n"):
            with self.subTest(value=repr(value)):
                self.assertFalse(validate_sha(value))

    def test_rejects_null_commit_ids(self):
        for value in (NULL_SHA, "0" * 64):
            with self.subTest(value=value):
                self.assertFalse(validate_sha(value))

    def test_null_id_recognition_requires_a_commit_length(self):
        for value in ("0", "0" * 39, "0" * 41, "0" * 63, "0" * 65):
            with self.subTest(value=repr(value)):
                self.assertFalse(is_null_sha(value))


class ParseSnapshotBytesTests(unittest.TestCase):
    def test_missing_file_is_an_error(self):
        parsed = parse_snapshot_bytes(None, "the previous snapshot")
        self.assertIsNone(parsed.index)
        self.assertEqual(parsed.error, "the previous snapshot is missing")

    def test_invalid_utf8_is_an_error(self):
        parsed = parse_snapshot_bytes(b"\xff\xfe", "the latest snapshot")
        self.assertIsNone(parsed.index)
        self.assertIn("not valid UTF-8", parsed.error or "")

    def test_invalid_json_is_an_error(self):
        parsed = parse_snapshot_bytes(b"{not json", "the latest snapshot")
        self.assertIsNone(parsed.index)
        self.assertIn("not valid JSON", parsed.error or "")

    def test_non_object_json_is_an_error(self):
        parsed = parse_snapshot_bytes(b"[1, 2]", "the latest snapshot")
        self.assertIsNone(parsed.index)
        self.assertIn("does not contain a JSON object", parsed.error or "")

    def test_missing_players_array_is_an_error(self):
        parsed = parse_snapshot_bytes(b'{"file_info": {}}', "the latest snapshot")
        self.assertIsNone(parsed.index)
        self.assertIn("players", parsed.error or "")

    def test_valid_snapshot_parses(self):
        parsed = parse_snapshot_bytes(snapshot_bytes("[U:1:1]", "[U:1:2]"), "the latest snapshot")
        self.assertIsNone(parsed.error)
        self.assertIsNotNone(parsed.index)
        assert parsed.index is not None
        self.assertEqual(set(parsed.index.by_steamid), {"[U:1:1]", "[U:1:2]"})

    def test_unusable_rows_are_counted_not_fatal(self):
        parsed = parse_snapshot_bytes(
            b'{"players": [{"steamid": "bogus"}, {"steamid": "[U:1:1]"}]}', "the latest snapshot"
        )
        self.assertIsNone(parsed.error)
        assert parsed.index is not None
        self.assertEqual(parsed.index.skipped, 1)
        self.assertEqual(len(parsed.index.skipped_examples), 1)


class CompareSnapshotsTests(unittest.TestCase):
    def test_added_and_removed_by_steamid(self):
        diff = compare_snapshots(snapshot_bytes("[U:1:1]", "[U:1:2]"), snapshot_bytes("[U:1:2]", "[U:1:3]"))
        self.assertEqual(diff.added, ("[U:1:3]",))
        self.assertEqual(diff.removed, ("[U:1:1]",))

    def test_no_diff_when_identical(self):
        data = snapshot_bytes("[U:1:1]")
        diff = compare_snapshots(data, data)
        self.assertEqual(diff.added, ())
        self.assertEqual(diff.removed, ())

    def test_diff_is_empty_when_either_side_is_unreadable(self):
        diff = compare_snapshots(b"broken", snapshot_bytes("[U:1:1]"))
        self.assertEqual(diff.added, ())
        self.assertEqual(diff.removed, ())
        self.assertIsNotNone(diff.previous.error)
        self.assertIsNone(diff.current.error)

    def test_both_unreadable(self):
        diff = compare_snapshots(None, b"broken")
        self.assertIsNotNone(diff.previous.error)
        self.assertIsNotNone(diff.current.error)


class BytesEqualTests(unittest.TestCase):
    def test_equal_bytes_match(self):
        self.assertTrue(bytes_equal(b"a", b"a"))

    def test_different_bytes_do_not_match(self):
        self.assertFalse(bytes_equal(b"a", b"b"))

    def test_missing_never_matches(self):
        self.assertFalse(bytes_equal(None, b"a"))
        self.assertFalse(bytes_equal(b"a", None))
        self.assertFalse(bytes_equal(None, None))


class SnapshotSizeAndPrivacyTests(unittest.TestCase):
    def test_oversized_snapshot_is_unreadable_rather_than_fatal(self):
        # The review must still be filed when the file is huge, so the maintainer
        # gets an issue with /restore instead of a failed workflow step.
        with mock.patch.object(snapshot_review, "MAX_SNAPSHOT_BYTES", 3):
            parsed = parse_snapshot_bytes(b'{"players": [{"steamid": "[U:1:1]"}]}', "the latest snapshot")
        self.assertIsNone(parsed.index)
        self.assertIn("safety limit", parsed.error or "")
        readable, error = snapshot_review.is_readable(b"x" * 4096)
        with mock.patch.object(snapshot_review, "MAX_SNAPSHOT_BYTES", 4095):
            readable, error = snapshot_review.is_readable(b"x" * 4096)
        self.assertFalse(readable)
        self.assertIn("safety limit", error or "")

    def test_duplicate_key_error_does_not_echo_the_key(self):
        parsed = parse_snapshot_bytes(b'{"secret": 1, "secret": 2}', "the latest snapshot")
        self.assertIsNone(parsed.index)
        self.assertIn("is not valid JSON", parsed.error or "")
        self.assertNotIn("secret", parsed.error or "")

    def test_json_error_warns_that_parsing_stops_at_the_first_problem(self):
        parsed = parse_snapshot_bytes(b'{"players": [', "the latest snapshot")
        self.assertIn("there may be others", parsed.error or "")
        self.assertIn("line 1", parsed.error or "")

    def test_issue_body_reports_an_oversized_snapshot_as_unreadable(self):
        # Only the edited file is over the limit here, so the issue must still
        # offer the restore path rather than reporting a broken run.
        with mock.patch.object(snapshot_review, "MAX_SNAPSHOT_BYTES", 40):
            body = render_issue_body(
                previous_bytes=snapshot_bytes("[U:1:1]"),
                current_bytes=b'{"players": [' + b'{"steamid": "[U:1:2]",' * 4 + b"]}",
                restore_sha=SHA_A,
                latest_sha=SHA_B,
                repository="owner/repo",
                origin="human",
            )
        self.assertIn("the latest snapshot is larger than the", body)
        self.assertIn("- Reply `/restore` to restore the previous snapshot", body)
        self.assertNotIn("- Reply `/approve` to accept", body)


class IsReadableTests(unittest.TestCase):
    def test_readable_snapshot(self):
        readable, error = is_readable(snapshot_bytes("[U:1:1]"))
        self.assertTrue(readable)
        self.assertIsNone(error)

    def test_unreadable_snapshot(self):
        readable, error = is_readable(b"broken")
        self.assertFalse(readable)
        self.assertIn("not valid JSON", error or "")

    def test_missing_snapshot(self):
        readable, error = is_readable(None)
        self.assertFalse(readable)
        self.assertIn("missing", error or "")


class ParseCommandsTests(unittest.TestCase):
    def test_restore_and_approve_are_case_insensitive(self):
        self.assertEqual(parse_commands("/Restore"), (True, False))
        self.assertEqual(parse_commands("/aPProve"), (False, True))
        self.assertEqual(parse_instructions("/Restore"), (True, False))
        self.assertEqual(parse_instructions("/aPProve"), (False, True))

    def test_both_in_one_comment(self):
        self.assertEqual(parse_commands("/restore and /approve"), (True, True))

    def test_neither_command(self):
        self.assertEqual(parse_commands("hello"), (False, False))

    def test_longer_words_do_not_count(self):
        self.assertEqual(parse_commands("/restores /approved"), (False, False))
        self.assertEqual(parse_instructions("/restores /approved"), (False, False))

    def test_prose_mention_is_not_an_instruction(self):
        # A maintainer talking about the choice must not move the snapshot.
        self.assertEqual(parse_commands("let's not /restore yet"), (True, False))
        self.assertEqual(parse_instructions("let's not /restore yet"), (False, False))
        self.assertEqual(parse_instructions("I think we should /approve this"), (False, False))

    def test_command_after_prose_on_its_own_line_is_an_instruction(self):
        self.assertEqual(parse_instructions("Checked the diff with the uploader.\n/restore"), (True, False))
        self.assertEqual(parse_instructions("ok\n/approve"), (False, True))

    def test_a_command_must_be_the_only_text_on_its_line(self):
        self.assertEqual(parse_instructions("/approve, run it"), (False, False))
        self.assertEqual(parse_instructions("/restore please"), (False, False))
        self.assertEqual(parse_commands("/restore please"), (True, False))

    def test_surrounding_whitespace_is_allowed(self):
        self.assertEqual(parse_instructions("  /restore  "), (True, False))
        self.assertEqual(parse_instructions("\t/approve\r\n"), (False, True))

    def test_emphasis_list_markers_and_quotes_do_not_make_an_instruction(self):
        self.assertEqual(parse_instructions("**/restore**"), (False, False))
        self.assertEqual(parse_instructions("- /approve"), (False, False))
        self.assertEqual(parse_instructions("- > /restore"), (False, False))
        self.assertEqual(parse_instructions("> /restore"), (False, False))

    def test_quoted_lines_are_never_instructions_or_mentions(self):
        # GitHub's "quote reply" inserts the bot's own text; answering below it
        # must work, and the quote itself must not decide anything.
        self.assertEqual(parse_instructions("> Reply `/restore` to restore the previous snapshot."), (False, False))
        self.assertEqual(parse_commands("> reply `/restore` or `/approve`, not both"), (False, False))
        quoted = "> Please choose one: reply `/restore` or `/approve`, not both.\n\n/approve"
        self.assertEqual(parse_instructions(quoted), (False, True))
        self.assertEqual(parse_commands(quoted), (False, True))

    def test_fenced_code_commands_are_not_commands(self):
        for body in (
            "```text\n/restore\n```",
            "~~~text\n/approve\n~~~",
            "Example:\n```text\n/restore\n```\nThanks",
            "```text\n/restore",
        ):
            with self.subTest(body=body):
                self.assertEqual(parse_commands(body), (False, False))
                self.assertEqual(parse_instructions(body), (False, False))

    def test_real_command_after_a_closed_fence_still_works(self):
        body = "```text\nexample\n```\n/restore"
        self.assertEqual(parse_commands(body), (True, False))
        self.assertEqual(parse_instructions(body), (True, False))

    def test_list_prefixed_fenced_code_commands_are_not_commands(self):
        for body in (
            "- ```text\n  /restore\n  ```",
            "1. ```text\n   /approve\n   ```",
            "- ~~~text\n  /restore\n  ~~~",
        ):
            with self.subTest(body=body):
                self.assertEqual(parse_commands(body), (False, False))
                self.assertEqual(parse_instructions(body), (False, False))

    def test_list_fence_preserves_commands_outside_the_container(self):
        closed = "- ```text\n  /restore\n  ```\n/approve"
        self.assertEqual(parse_commands(closed), (False, True))
        self.assertEqual(parse_instructions(closed), (False, True))

        # An unindented line ends the list fence; a later indented fence is a
        # new code block rather than a command instruction.
        unindented = "- ```text\n/restore\n  ```\n/approve"
        self.assertEqual(parse_commands(unindented), (True, False))
        self.assertEqual(parse_instructions(unindented), (True, False))

    def test_markdown_code_and_container_contexts_are_not_commands(self):
        for body in (
            "`example\n/restore\n`",
            "> quoted paragraph\n/restore",
            "- quoted item\n/restore",
            "<pre>\n/restore\n</pre>",
            "<code>\n/approve\n</code>",
            "<code>example\n/restore\n</code>",
            "<code class=\"example\">example\n/approve\n</code>",
            "<!--\n/restore\n-->",
            "` /restore and /approve `",
        ):
            with self.subTest(body=body):
                self.assertEqual(parse_commands(body), (False, False))
                self.assertEqual(parse_instructions(body), (False, False))

    def test_real_commands_after_markdown_contexts_still_work(self):
        cases = (
            ("`example\n/restore\n`\n/approve", (False, True), (False, True)),
            ("> quoted paragraph\n\n/restore", (True, False), (True, False)),
            ("- quoted item\n\n/restore", (True, False), (True, False)),
            ("<pre>\n/restore\n</pre>\n/approve", (False, True), (False, True)),
            ("<code>\n/approve\n</code>\n\n/restore", (True, False), (True, False)),
            ("<code>example\n/restore\n</code>\n/approve", (False, True), (False, True)),
            ("Use `example\n/restore", (True, False), (True, False)),
            ("`example` /restore and /approve", (True, True), (False, False)),
        )
        for body, expected_mentions, expected_instructions in cases:
            with self.subTest(body=body):
                self.assertEqual(parse_commands(body), expected_mentions)
                self.assertEqual(parse_instructions(body), expected_instructions)

    def test_homoglyph_command_matches_nothing(self):
        self.assertEqual(parse_commands("/appr\u043eve"), (False, False))
        self.assertEqual(parse_instructions("/app\u043fr\u0435st\u043ere"), (False, False))

    def test_embedded_path_like_text_is_not_a_command(self):
        self.assertEqual(parse_commands("see docs/restore.md"), (False, False))


class IsAuthorizedTests(unittest.TestCase):
    def test_only_the_owner_counts(self):
        self.assertTrue(is_authorized("OWNER"))
        self.assertTrue(is_authorized("owner"))
        self.assertTrue(is_authorized("  OWNER  "))

    def test_members_and_collaborators_do_not_count(self):
        self.assertFalse(is_authorized("MEMBER"))
        self.assertFalse(is_authorized("COLLABORATOR"))
        self.assertFalse(is_authorized("  MEMBER  "))

    def test_other_associations_do_not_count(self):
        self.assertFalse(is_authorized("CONTRIBUTOR"))
        self.assertFalse(is_authorized("NONE"))
        self.assertFalse(is_authorized(""))
        self.assertFalse(is_authorized(None))

    def test_bot_author_never_counts(self):
        self.assertFalse(is_authorized("OWNER", "github-actions[bot]"))
        self.assertFalse(is_authorized("OWNER", "dependabot[bot]"))
        self.assertTrue(is_authorized("OWNER", "maintainer"))


def bot_commit(**kwargs: object) -> dict[str, object]:
    commit: dict[str, object] = {
        "id": SHA_B,
        "author": {"name": BOT_AUTHOR_NAME, "email": BOT_AUTHOR_EMAIL},
        "added": [],
        "modified": ["snapshot/playerlist.vorobey-hackerpolice.json"],
        "removed": [],
    }
    commit.update(kwargs)
    return commit


def human_commit(**kwargs: object) -> dict[str, object]:
    commit = bot_commit()
    commit["author"] = {"name": "Maintainer", "email": "maintainer@example.invalid"}
    commit.update(kwargs)
    return commit


def push_payload(**kwargs: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "before": SHA_A,
        "after": SHA_B,
        "head_commit": {"id": SHA_B},
        "commits": [bot_commit()],
    }
    payload.update(kwargs)
    return payload


SNAPSHOT_PATH = "snapshot/playerlist.vorobey-hackerpolice.json"


class ClassifyPushTests(unittest.TestCase):
    def classify(self, payload: object, **kwargs: object) -> str:
        options: dict[str, object] = {"snapshot_path": SNAPSHOT_PATH, "before": SHA_A, "after": SHA_B}
        options.update(kwargs)
        return classify_push(payload, **options)  # type: ignore[arg-type]

    def test_a_commit_record_that_names_no_author_is_unverifiable(self):
        """An incomplete commit record proves nothing about who wrote it.

        The push payload is the only evidence the bot has that a snapshot commit
        was its own. A record that is not an object, or carries no author, cannot
        carry that claim, and it must not be read as a human edit either: the run
        says it cannot verify the change, which pauses the sync without blaming
        anyone and without a restore point that may be wrong.
        """
        for broken in (
            "not-a-mapping",
            {},
            {"modified": [SNAPSHOT_PATH], "author": None},
            {"modified": [SNAPSHOT_PATH], "author": "not-a-mapping"},
            {"modified": [SNAPSHOT_PATH], "author": {"name": BOT_AUTHOR_NAME}},
            {"modified": [SNAPSHOT_PATH], "author": {"email": BOT_AUTHOR_EMAIL}},
        ):
            with self.subTest(commit=broken):
                self.assertEqual(self.classify(push_payload(commits=[bot_commit(), broken])), "unverifiable")

    def test_merge_parent_metadata_is_unverifiable(self):
        """A history record with two parents cannot be attributed to one author."""
        merge = bot_commit(parents=[SHA_A, "c" * 40])
        origin, reason = snapshot_review.classify_push_detail(
            push_payload(commits=[merge]), snapshot_path=SNAPSHOT_PATH, before=SHA_A, after=SHA_B
        )
        self.assertEqual(origin, "unverifiable")
        self.assertIn("merge", reason)

        one_parent = bot_commit(parents=[SHA_A])
        self.assertEqual(
            self.classify(push_payload(commits=[one_parent])),
            "bot",
            "ordinary one-parent history records must retain their existing behavior",
        )

    def test_a_complete_record_that_is_not_the_bot_is_a_human_edit(self):
        """A named human author is the case the review issue exists for."""
        named = human_commit(modified=[SNAPSHOT_PATH])
        self.assertEqual(self.classify(push_payload(commits=[named])), "human")

    def test_a_commit_list_at_github_maximum_is_unverifiable(self):
        """A full commit array may hide a human commit, so it cannot prove a bot update.

        GitHub's push webhook holds at most 2048 commits and carries no total count.
        At that length the list may have been cut short, so visible bot commits
        say nothing about commits that were left out. Below the maximum, the same
        list is judged on its own commits.
        """
        cap = snapshot_review.MAX_PUSH_COMMITS
        full_of_bot_commits = push_payload(commits=[bot_commit()] * cap)
        origin, reason = snapshot_review.classify_push_detail(
            full_of_bot_commits, snapshot_path=SNAPSHOT_PATH, before=SHA_A, after=SHA_B
        )
        self.assertEqual(origin, "unverifiable")
        self.assertIn(f"{cap:,}", reason)
        below_maximum = push_payload(commits=[bot_commit()] * (cap - 2) + [human_commit()])
        self.assertEqual(self.classify(below_maximum), "human")

    def test_payload_that_disagrees_with_the_step_inputs_is_unverifiable(self):
        """The event file and the step inputs must describe the same push.

        The workflow reads the pushed SHAs from its own context and hands them to
        the helper separately from the event payload. If the two disagree, or a
        side of the comparison is missing, the commit list cannot be trusted to
        describe this run, so the origin is unverifiable rather than assumed.
        """
        for before, after in ((SHA_C, SHA_B), (SHA_A, SHA_C), ("", SHA_B), (SHA_A, "xyz")):
            with self.subTest(before=before, after=after):
                self.assertEqual(
                    self.classify(push_payload(), before=before, after=after),
                    "unverifiable",
                )
        for payload in (None, "", [], 7):
            with self.subTest(payload=payload):
                self.assertEqual(self.classify(payload), "unverifiable")

    def test_bot_commits_are_verified(self):
        self.assertEqual(self.classify(push_payload()), "bot")

    def test_mixed_authors_are_human(self):
        payload = push_payload(commits=[bot_commit(), human_commit()])
        self.assertEqual(self.classify(payload), "human")

    def test_human_only_is_human(self):
        self.assertEqual(self.classify(push_payload(commits=[human_commit()])), "human")

    def test_commits_that_miss_the_snapshot_are_ignored(self):
        payload = push_payload(commits=[human_commit(modified=["playerlist.garou3299.json"]), bot_commit()])
        self.assertEqual(self.classify(payload), "bot")

    def test_no_commit_claims_the_snapshot_is_unverifiable(self):
        payload = push_payload(commits=[human_commit(modified=["playerlist.garou3299.json"])])
        self.assertEqual(self.classify(payload), "unverifiable")

    def test_added_or_removed_paths_count(self):
        payload = push_payload(commits=[human_commit(modified=[], added=[SNAPSHOT_PATH])])
        self.assertEqual(self.classify(payload), "human")
        payload = push_payload(commits=[human_commit(modified=[], removed=[SNAPSHOT_PATH])])
        self.assertEqual(self.classify(payload), "human")

    def test_branch_creation_sha_is_unverifiable(self):
        """A creation has no previous commit, so nothing can be attributed to it.

        The zeros must arrive in the payload *and* in the step inputs: a payload
        that merely disagrees with the step inputs is the mismatch case, tested
        separately. The default commit list here is a bot snapshot commit, so this
        also proves the missing bound outranks a list that looks like a bot update.
        """
        self.assertEqual(self.classify(push_payload(before="0" * 40), before="0" * 40), "unverifiable")
        self.assertEqual(
            self.classify(push_payload(before="0" * 40, commits=[human_commit()]), before="0" * 40), "unverifiable"
        )

    def test_branch_deletion_sha_is_unverifiable(self):
        """A deletion removes the snapshot instead of changing it, so it proves nothing."""
        self.assertEqual(self.classify(push_payload(after="0" * 40), after="0" * 40), "unverifiable")

    def test_trailing_line_feed_in_push_bounds_is_unverifiable(self):
        for before, after in (
            (SHA_A + "\n", SHA_B),
            (SHA_A, SHA_B + "\n"),
            ("0" * 40 + "\n", SHA_B),
            (SHA_A, "0" * 40 + "\n"),
        ):
            with self.subTest(before=repr(before), after=repr(after)):
                payload = push_payload(before=before, after=after, head_commit={"id": after})
                self.assertEqual(self.classify(payload, before=before, after=after), "unverifiable")

    def test_mismatched_payload_bounds_are_unverifiable(self):
        self.assertEqual(self.classify(push_payload(before=SHA_C)), "unverifiable")
        self.assertEqual(self.classify(push_payload(after=SHA_C), after=SHA_C), "unverifiable")

    def test_missing_or_empty_commit_list_is_unverifiable(self):
        payload = push_payload()
        del payload["commits"]
        self.assertEqual(self.classify(payload), "unverifiable")
        self.assertEqual(self.classify(push_payload(commits=[])), "unverifiable")

    def test_head_commit_mismatch_is_unverifiable(self):
        self.assertEqual(self.classify(push_payload(head_commit={"id": SHA_C})), "unverifiable")
        payload = push_payload()
        del payload["head_commit"]
        self.assertEqual(self.classify(payload), "unverifiable")

    def test_missing_file_lists_are_unverifiable(self):
        commit = bot_commit()
        del commit["modified"]
        self.assertEqual(self.classify(push_payload(commits=[commit])), "unverifiable")

    def test_non_list_file_entries_are_unverifiable(self):
        self.assertEqual(self.classify(push_payload(commits=[bot_commit(modified="oops")])), "unverifiable")

    def test_missing_author_block_is_unverifiable(self):
        commit = bot_commit()
        del commit["author"]
        self.assertEqual(self.classify(push_payload(commits=[commit])), "unverifiable")

    def test_non_string_author_fields_are_unverifiable(self):
        """An author block whose fields are not strings proves nothing about who wrote it.

        A number, a null, or a missing key all stand in place of the identity the
        bot would have to match, so the run cannot claim a bot update and must not
        claim a human edit either.
        """
        for author in (
            {"name": None, "email": BOT_AUTHOR_EMAIL},
            {"name": 7, "email": "maintainer@example.invalid"},
            {"name": "Maintainer", "email": None},
            {},
        ):
            for build in (bot_commit, human_commit):
                with self.subTest(author=author, commit=build.__name__):
                    payload = push_payload(commits=[build(author=author)])
                    self.assertEqual(self.classify(payload), "unverifiable")

    def test_non_string_paths_do_not_count(self):
        payload = push_payload(commits=[bot_commit(modified=[None, 5]), bot_commit()])
        self.assertEqual(self.classify(payload), "bot")

    def test_non_mapping_commit_is_unverifiable(self):
        self.assertEqual(self.classify(push_payload(commits=["nope"])), "unverifiable")

    def test_non_mapping_payload_is_unverifiable(self):
        for payload in (None, [], "text", 5):
            with self.subTest(payload=payload):
                self.assertEqual(self.classify(payload), "unverifiable")

    def test_invalid_shapes_are_unverifiable(self):
        self.assertEqual(self.classify(push_payload(commits=[bot_commit(author="nope")])), "unverifiable")

    def test_matching_bot_identity_only(self):
        commit = bot_commit(author={"name": BOT_AUTHOR_NAME, "email": "other@example.invalid"})
        self.assertEqual(self.classify(push_payload(commits=[commit])), "human")

    def git_evidence_cases(self) -> tuple[str, str, dict[str, object]]:
        """Return the snapshot path and a commit record with no file lists.

        The live runner produced exactly this shape on 2026-12-13: the push payload
        named its commits and their authors but carried no added, modified, or
        removed arrays, so no per-commit proof of the snapshot change existed.
        """
        snapshot_path = "snapshot/playerlist.vorobey-hackerpolice.json"
        bare_commit = {"id": SHA_B, "author": {"name": "Someone", "email": "someone@example.com"}}
        return snapshot_path, SHA_B, bare_commit

    def test_git_answers_for_a_single_commit_push_that_has_no_file_lists(self):
        snapshot_path, head_sha, bare_commit = self.git_evidence_cases()
        payload = {"before": SHA_A, "after": head_sha, "commits": [bare_commit], "head_commit": bare_commit}
        for label, author, expected in (
            ("person", {"name": "Someone", "email": "someone@example.com"}, "human"),
            (
                "bot",
                {"name": snapshot_review.BOT_AUTHOR_NAME, "email": snapshot_review.BOT_AUTHOR_EMAIL},
                "bot",
            ),
        ):
            with self.subTest(author=label):
                origin, reason = snapshot_review.classify_push_detail(
                    {**payload, "commits": [{**bare_commit, "author": author}]},
                    snapshot_path=snapshot_path,
                    before=SHA_A,
                    after=head_sha,
                    snapshot_in_push=True,
                )
                self.assertEqual(origin, expected)
                self.assertEqual(reason, "")

    def test_git_saying_no_change_leaves_the_push_unattributed(self):
        snapshot_path, head_sha, bare_commit = self.git_evidence_cases()
        origin, reason = snapshot_review.classify_push_detail(
            {"before": SHA_A, "after": head_sha, "commits": [bare_commit], "head_commit": bare_commit},
            snapshot_path=snapshot_path,
            before=SHA_A,
            after=head_sha,
            snapshot_in_push=False,
        )
        self.assertEqual(origin, "unverifiable")
        self.assertIn("git reports that this push did not change the snapshot file", reason)

    def test_several_commits_still_need_the_per_commit_file_lists(self):
        """Only the payload can show which commit of a multi-commit push made the change."""
        snapshot_path, head_sha, bare_commit = self.git_evidence_cases()
        first = {**bare_commit, "id": SHA_A}
        origin, reason = snapshot_review.classify_push_detail(
            {"before": SHA_A, "after": head_sha, "commits": [first, bare_commit], "head_commit": bare_commit},
            snapshot_path=snapshot_path,
            before=SHA_A,
            after=head_sha,
            snapshot_in_push=True,
        )
        self.assertEqual(origin, "unverifiable")
        self.assertIn("does not list its added, modified, and removed files", reason)

    def test_single_commit_without_an_author_stays_unattributed(self):
        snapshot_path, head_sha, bare_commit = self.git_evidence_cases()
        origin, reason = snapshot_review.classify_push_detail(
            {
                "before": SHA_A,
                "after": head_sha,
                "commits": [{"id": bare_commit["id"]}],
                "head_commit": {"id": bare_commit["id"]},
            },
            snapshot_path=snapshot_path,
            before=SHA_A,
            after=head_sha,
            snapshot_in_push=True,
        )
        self.assertEqual(origin, "unverifiable")
        self.assertIn("has no author identity in the payload", reason)

    def test_every_unverifiable_push_names_the_proof_that_was_missing(self):
        snapshot_path = "snapshot/playerlist.vorobey-hackerpolice.json"
        commit = {
            "id": SHA_B,
            "author": {"name": "Someone", "email": "someone@example.com"},
            "added": [],
            "modified": [snapshot_path],
            "removed": [],
        }
        bot_commit = {
            **commit,
            "author": {"name": snapshot_review.BOT_AUTHOR_NAME, "email": snapshot_review.BOT_AUTHOR_EMAIL},
        }

        def payload(**overrides: object) -> dict[str, object]:
            base: dict[str, object] = {
                "before": SHA_A,
                "after": SHA_B,
                "commits": [commit],
                "head_commit": commit,
            }
            base.update(overrides)
            return base

        cases: list[tuple[str, object, str, str]] = [
            ("not a mapping", None, SHA_A, SHA_B),
            ("bounds are not SHAs", payload(), "abc", SHA_B),
            ("branch creation", payload(before="0" * 40), "0" * 40, SHA_B),
            ("bounds disagree", payload(before=SHA_B), SHA_A, SHA_B),
            ("no commit list", payload(commits=[]), SHA_A, SHA_B),
            ("head commit differs", payload(head_commit={**commit, "id": SHA_A}), SHA_A, SHA_B),
            ("no file lists", payload(commits=[{"id": SHA_B, "author": commit["author"]}]), SHA_A, SHA_B),
            (
                "commit without an author",
                payload(commits=[{"id": SHA_B, "added": [], "modified": [snapshot_path], "removed": []}]),
                SHA_A,
                SHA_B,
            ),
            (
                "snapshot not claimed",
                payload(
                    commits=[{"id": SHA_B, "author": commit["author"], "added": [], "modified": [], "removed": []}]
                ),
                SHA_A,
                SHA_B,
            ),
        ]
        reasons: list[str] = []
        for label, value, bound_before, bound_after in cases:
            with self.subTest(case=label):
                origin, reason = snapshot_review.classify_push_detail(
                    value, snapshot_path=snapshot_path, before=bound_before, after=bound_after
                )
                self.assertEqual(origin, "unverifiable")
                self.assertTrue(reason, "an unverifiable answer must explain itself")
                reasons.append(reason)
        self.assertEqual(len(set(reasons)), len(reasons), "each guard should say something different")

        for label, commits, expected in (("bot", [bot_commit], "bot"), ("human", [commit], "human")):
            with self.subTest(attributed=label):
                origin, reason = snapshot_review.classify_push_detail(
                    payload(commits=commits), snapshot_path=snapshot_path, before=SHA_A, after=SHA_B
                )
                self.assertEqual(origin, expected)
                self.assertEqual(reason, "")


class SelectIssueTests(unittest.TestCase):
    def test_finds_the_review_issue(self):
        payload = [{"number": 12, "title": ISSUE_TITLE, "body": "body text"}]
        self.assertEqual(select_issue(payload), (12, "body text"))

    def test_an_explicit_non_bot_creator_is_not_a_review(self):
        """A public same-title issue cannot supply review state."""
        for field in ("author", "user"):
            item = {"number": 999, "title": ISSUE_TITLE, "body": "forged"}
            item[field] = "attacker" if field == "author" else {"login": "attacker"}
            with self.subTest(field=field):
                self.assertIsNone(select_issue([item]))
        wrong_type = {
            "number": 13,
            "title": ISSUE_TITLE,
            "body": "forged",
            "author": BOT_AUTHOR_NAME,
            "author_type": "User",
        }
        self.assertIsNone(select_issue([wrong_type]))
        bot_item = {"number": 12, "title": ISSUE_TITLE, "body": "genuine", "author": BOT_AUTHOR_NAME}
        self.assertEqual(select_issue([bot_item]), (12, "genuine"))

    def test_other_titles_are_skipped(self):
        payload = [{"number": 12, "title": "Something else", "body": "x"}]
        self.assertIsNone(select_issue(payload))

    def test_duplicate_default_selection_fails_closed(self):
        """An arbitrary open review must never decide which other review is ignored.

        Normal selection is fail-closed when two or more reviews match. Callers
        recovering closed history can explicitly request the newest match.
        """
        payload = [
            {"number": 30, "title": ISSUE_TITLE, "body": "newest"},
            {"number": 7, "title": ISSUE_TITLE, "body": "oldest"},
        ]
        with self.assertRaises(SyncError):
            select_issue(payload)
        self.assertEqual(select_issue(payload, newest=True), (30, "newest"))

    def test_missing_body_becomes_empty(self):
        self.assertEqual(select_issue([{"number": 3, "title": ISSUE_TITLE}]), (3, ""))
        self.assertEqual(select_issue([{"number": 3, "title": ISSUE_TITLE, "body": None}]), (3, ""))

    def test_non_list_raises(self):
        with self.assertRaises(SyncError):
            select_issue({"number": 1})

    def test_non_mapping_entry_raises(self):
        with self.assertRaises(SyncError):
            select_issue(["nope"])

    def test_missing_number_raises(self):
        with self.assertRaises(SyncError):
            select_issue([{"title": ISSUE_TITLE}])

    def test_boolean_number_raises(self):
        with self.assertRaises(SyncError):
            select_issue([{"number": True, "title": ISSUE_TITLE}])

    def test_missing_title_raises(self):
        with self.assertRaises(SyncError):
            select_issue([{"number": 1}])


class MarkerTests(unittest.TestCase):
    def test_render_and_parse_round_trip(self):
        marker = render_marker(SHA_A, SHA_B)
        self.assertEqual(parse_marker(f"body\n{marker}\n"), (SHA_A, SHA_B))

    def test_missing_marker_fails_closed(self):
        self.assertEqual(parse_marker("no marker here"), (None, None))

    def test_invalid_restore_sha_fails_closed(self):
        body = "<!-- snapshot-review: restore-sha=xyz latest-sha=" + SHA_B + " -->"
        self.assertEqual(parse_marker(body), (None, None))

    def test_invalid_latest_sha_fails_closed(self):
        body = "<!-- snapshot-review: restore-sha=" + SHA_A + " latest-sha=xyz -->"
        self.assertEqual(parse_marker(body), (None, None))

    def test_null_shas_fail_closed(self):
        for restore, latest in ((NULL_SHA, SHA_B), (SHA_A, NULL_SHA), (NULL_SHA, NULL_SHA)):
            with self.subTest(restore=restore, latest=latest):
                body = f"<!-- snapshot-review: restore-sha={restore} latest-sha={latest} resolved=approved -->"
                self.assertEqual(parse_marker(body), (None, None))
                self.assertEqual(parse_resolved(body), "")

    def test_hex_shas_too_short_to_use_fail_closed(self):
        # The marker pattern accepts any run of hex digits, so a truncated SHA
        # still parses; it cannot be used to read a state, so both ends of it
        # are dropped rather than handed to git.
        self.assertEqual(parse_marker(f"<!-- snapshot-review: restore-sha=abc latest-sha={SHA_B} -->"), (None, None))
        self.assertEqual(parse_marker(f"<!-- snapshot-review: restore-sha={SHA_A} latest-sha=abc -->"), (None, None))
        invalid = f"<!-- snapshot-review: restore-sha={SHA_A} latest-sha=abc resolved=approved -->"
        self.assertEqual(parse_resolved(invalid), "")
        # A malformed resolution must not hide the review from the closed-issue
        # recovery path. It remains unresolved until a valid marker is recorded.
        payload = [{"number": 42, "title": ISSUE_TITLE, "body": invalid}]
        self.assertEqual(select_issue(payload, unresolved_only=True, timelines={42: []}), (42, invalid))

    def test_empty_latest_fails_closed(self):
        body = "<!-- snapshot-review: restore-sha=" + SHA_A + " latest-sha= -->"
        self.assertEqual(parse_marker(body), (None, None))

    def test_resolution_requires_a_valid_state_marker(self):
        invalid_bodies = (
            f"<!-- snapshot-review: restore-sha=abc latest-sha={SHA_B} resolved=approved -->",
            f"<!-- snapshot-review: restore-sha={SHA_A} latest-sha= resolved=approved -->",
            f"<!-- snapshot-review: restore-sha={SHA_A} latest-sha=abc resolved=approved -->",
        )
        for body in invalid_bodies:
            with self.subTest(body=body):
                self.assertEqual(parse_resolved(body), "")
                payload = [{"number": 42, "title": ISSUE_TITLE, "body": body}]
                self.assertEqual(select_issue(payload, unresolved_only=True, timelines={42: []}), (42, body))

        # An empty restore point is valid when the latest snapshot is valid.
        valid = render_marker("", SHA_B, resolved="approved")
        self.assertEqual(parse_marker(valid), (None, SHA_B))
        self.assertEqual(parse_resolved(valid), "approved")
        self.assertIsNone(
            select_issue(
                [{"number": 42, "title": ISSUE_TITLE, "body": valid}],
                unresolved_only=True,
                timelines={42: ResolutionProvenanceTests._events(valid)},
            )
        )

    def test_empty_restore_is_allowed_for_unverifiable(self):
        body = "<!-- snapshot-review: restore-sha= latest-sha=" + SHA_B + " -->"
        self.assertEqual(parse_marker(body), (None, SHA_B))

    def test_render_marker_with_invalid_shas_renders_empty(self):
        self.assertEqual(render_marker("bad", SHA_B), f"<!-- snapshot-review: restore-sha= latest-sha={SHA_B} -->")
        self.assertEqual(render_marker(NULL_SHA, NULL_SHA), "<!-- snapshot-review: restore-sha= latest-sha= -->")
        self.assertEqual(render_marker(None, None), "<!-- snapshot-review: restore-sha= latest-sha= -->")


class ResolutionProvenanceTests(unittest.TestCase):
    @staticmethod
    def _events(
        body: str, decision: str = "approved", *, close_actor: str = BOT_AUTHOR_NAME
    ) -> list[dict[str, object]]:
        kind = {"approved": "approved", "restored": "restored", "undone": "manual_restore"}[decision]
        restore, latest = parse_marker(body)
        marker = render_marker(restore, latest, resolved=decision)
        reply_marker = "<!-- snapshot-review-bot-reply -->"
        comment = render_comment(kind).replace(reply_marker, marker + "\n" + reply_marker)
        bot = {"login": BOT_AUTHOR_NAME, "type": "Bot"}
        close_user = {"login": close_actor, "type": "Bot" if close_actor == BOT_AUTHOR_NAME else "User"}
        return [
            {"event": "commented", "actor": bot, "body": comment},
            {"event": "closed", "actor": close_user},
        ]

    def _verified(self, body: str, events: object) -> str:
        function = getattr(snapshot_review, "verified_resolution", None)
        self.assertIsNotNone(function, "resolution provenance verifier is missing")
        return function(body, events)

    def test_a_bot_comment_and_close_verify_the_exact_resolution(self):
        body = render_marker(SHA_A, SHA_B, resolved="approved")
        self.assertEqual(self._verified(body, self._events(body)), "approved")

    def test_an_edited_body_marker_does_not_reuse_an_old_approval(self):
        original = render_marker(SHA_A, SHA_B, resolved="approved")
        edited = render_marker(SHA_C, SHA_B, resolved="approved")
        self.assertEqual(self._verified(edited, self._events(original)), "")

    def test_a_human_close_or_comment_is_not_resolution_provenance(self):
        body = render_marker(SHA_A, SHA_B, resolved="approved")
        self.assertEqual(self._verified(body, self._events(body, close_actor="owner")), "")
        events = self._events(body)
        events[0]["actor"] = {"login": "owner", "type": "User"}
        self.assertEqual(self._verified(body, events), "")

    def test_a_missing_comment_or_an_old_approval_after_reopen_fails_closed(self):
        body = render_marker(SHA_A, SHA_B, resolved="approved")
        self.assertEqual(self._verified(body, [self._events(body)[1]]), "")
        events = self._events(body)
        events.insert(1, {"event": "reopened", "actor": {"login": "owner", "type": "User"}})
        self.assertEqual(self._verified(body, events), "")

    def test_a_reopen_after_the_close_invalidates_the_resolution(self):
        body = render_marker(SHA_A, SHA_B, resolved="approved")
        events = self._events(body)
        events.append({"event": "reopened", "actor": {"login": "owner", "type": "User"}})

        self.assertEqual(self._verified(body, events), "")
        self.assertIsNone(
            select_issue(
                [
                    {
                        "number": 90,
                        "title": ISSUE_TITLE,
                        "body": body,
                        "author": BOT_AUTHOR_NAME,
                        "author_type": "Bot",
                    }
                ],
                resolved_only=True,
                timelines={90: events},
            )
        )

    def test_a_later_outcome_replaces_an_older_resolution(self):
        approved = render_marker(SHA_A, SHA_B, resolved="approved")
        restored = render_marker(SHA_A, SHA_B, resolved="restored")
        bot = {"login": BOT_AUTHOR_NAME, "type": "Bot"}
        events = [
            {
                "event": "commented",
                "actor": bot,
                "body": snapshot_review.render_resolution_comment(approved, "approved"),
            },
            {
                "event": "commented",
                "actor": bot,
                "body": snapshot_review.render_resolution_comment(restored, "restored"),
            },
            {"event": "closed", "actor": bot},
        ]

        # A failed close can leave a retryable open issue with more than one
        # outcome comment and no reopen between them. An older approval must
        # not authorize a body rewritten after the later restore outcome.
        self.assertEqual(self._verified(approved, events), "")
        self.assertEqual(self._verified(restored, events), "restored")


class ReviewListProvenanceTests(unittest.TestCase):
    @staticmethod
    def _item(title: str = ISSUE_TITLE) -> dict[str, object]:
        return {
            "number": 42,
            "title": title,
            "body": "review body",
            "author": BOT_AUTHOR_NAME,
            "author_type": "Bot",
        }

    @staticmethod
    def _rename(source: str, destination: str) -> dict[str, object]:
        return {
            "event": "renamed",
            "actor": {"login": "owner", "type": "User"},
            "rename": {"from": source, "to": destination},
        }

    def _validate(self, payload: object, timelines: object) -> None:
        function = getattr(snapshot_review, "validate_review_list", None)
        self.assertIsNotNone(function, "review-list rename validation is missing")
        function(payload, timelines=timelines)

    def test_a_renamed_review_is_rejected_even_when_its_title_no_longer_matches(self):
        renamed = "maintainer renamed this issue"
        with self.assertRaises(SyncError):
            self._validate([self._item(renamed)], {42: [self._rename(ISSUE_TITLE, renamed)]})

    def test_a_review_title_renamed_away_and_back_is_rejected(self):
        events = [self._rename(ISSUE_TITLE, "temporary"), self._rename("temporary", ISSUE_TITLE)]
        with self.assertRaises(SyncError):
            self._validate([self._item()], {42: events})

    def test_an_unrelated_bot_rename_does_not_pause_the_review_guard(self):
        item = self._item("Release notes")
        self._validate([item], {42: [self._rename("Old release notes", "Release notes")]})

    def test_a_missing_bot_timeline_fails_closed(self):
        with self.assertRaises(SyncError):
            self._validate([self._item()], {})

    def test_an_exact_title_without_rename_events_remains_valid(self):
        self._validate([self._item()], {42: []})


class BodyProvenanceTests(unittest.TestCase):
    """An editable issue body needs server-verified edit provenance."""

    @staticmethod
    def _payload(
        body: str,
        *,
        edits: list[dict[str, object]] | None = None,
        has_next_page: bool = False,
        end_cursor: str | None = None,
        author: dict[str, object] | None = None,
    ) -> dict[str, object]:
        if edits is None:
            edits = [
                {
                    "editedAt": "2026-01-01T00:00:00Z",
                    "editor": {"login": "github-actions", "__typename": "Bot"},
                }
            ]
        if author is None:
            author = {"login": "github-actions", "__typename": "Bot"}
        return {
            "data": {
                "repository": {
                    "issue": {
                        "number": 42,
                        "title": ISSUE_TITLE,
                        "state": "OPEN",
                        "body": body,
                        "author": author,
                        "userContentEdits": {
                            "nodes": edits,
                            "pageInfo": {"hasNextPage": has_next_page, "endCursor": end_cursor},
                        },
                    }
                }
            }
        }

    def _verify(self, payload: object, *, expected_body: str | None = None) -> str:
        return snapshot_review.verify_issue_body(
            payload,
            number=42,
            title=ISSUE_TITLE,
            state="OPEN",
            expected_body=expected_body,
        )

    def test_bot_creator_and_bot_only_edit_history_verify_the_body(self):
        body = "Review\n" + render_marker(SHA_A, SHA_B)
        self.assertEqual(self._verify(self._payload(body)), body)
        self.assertEqual(self._verify(self._payload(body, edits=[])), body)

    def _verify_pages(self, payloads: list[object]) -> str:
        return snapshot_review.verify_issue_body_pages(
            payloads,
            number=42,
            title=ISSUE_TITLE,
            state="OPEN",
        )

    def test_complete_edit_history_pages_verify_the_same_body(self):
        body = "Review\n" + render_marker(SHA_A, SHA_B)
        bot = {"login": "github-actions", "__typename": "Bot"}
        first = self._payload(
            body,
            edits=[{"editedAt": "2026-01-01T00:00:00Z", "editor": bot}],
            has_next_page=True,
            end_cursor="cursor-1",
        )
        second = self._payload(
            body,
            edits=[{"editedAt": "2026-01-02T00:00:00Z", "editor": bot}],
        )
        self.assertEqual(self._verify_pages([first, second]), body)

    def test_a_body_change_or_broken_page_chain_fails_closed(self):
        body = "Review\n" + render_marker(SHA_A, SHA_B)
        edited = "Edited\n" + render_marker(SHA_C, SHA_B)
        first = self._payload(body, has_next_page=True, end_cursor="cursor-1")
        with self.subTest(body_changed=True), self.assertRaises(SyncError):
            self._verify_pages([first, self._payload(edited)])
        with self.subTest(missing_next_page=True), self.assertRaises(SyncError):
            self._verify_pages([self._payload(body), self._payload(body)])

    def test_graphql_errors_fail_closed(self):
        body = "Review\n" + render_marker(SHA_A, SHA_B)
        payload = self._payload(body)
        payload["errors"] = [{"message": "partial response"}]
        with self.assertRaises(SyncError):
            self._verify(payload)

    def test_a_non_bot_body_edit_is_rejected(self):
        body = "Review\n" + render_marker(SHA_A, SHA_B)
        edits = [
            {
                "editedAt": "2026-01-01T00:00:00Z",
                "editor": {"login": "github-actions", "__typename": "Bot"},
            },
            {
                "editedAt": "2026-01-02T00:00:00Z",
                "editor": {"login": "owner", "__typename": "User"},
            },
        ]
        with self.assertRaises(SyncError):
            self._verify(self._payload(body, edits=edits))

    def test_truncated_or_malformed_edit_history_fails_closed(self):
        body = "Review\n" + render_marker(SHA_A, SHA_B)
        with self.subTest(truncated=True), self.assertRaises(SyncError):
            self._verify(self._payload(body, has_next_page=True))
        edits = [{"editedAt": "2026-01-01T00:00:00Z", "editor": None}]
        with self.subTest(malformed_editor=True), self.assertRaises(SyncError):
            self._verify(self._payload(body, edits=edits))
        payload = self._payload(body)
        del payload["data"]["repository"]["issue"]["userContentEdits"]
        with self.subTest(missing_history=True), self.assertRaises(SyncError):
            self._verify(payload)

    def test_the_rest_body_must_match_the_graphql_body(self):
        body = "Review\n" + render_marker(SHA_A, SHA_B)
        edited = "Review edited\n" + render_marker(SHA_C, SHA_B)
        with self.assertRaises(SyncError):
            self._verify(self._payload(body), expected_body=edited)

    def test_a_non_bot_creator_is_rejected(self):
        body = "Review\n" + render_marker(SHA_A, SHA_B)
        author = {"login": "owner", "__typename": "User"}
        with self.assertRaises(SyncError):
            self._verify(self._payload(body, author=author))


class ResolutionTests(unittest.TestCase):
    def test_marker_round_trips_without_a_resolution(self):
        body = render_marker(SHA_A, SHA_B)
        self.assertEqual(parse_resolved(body), "")
        self.assertEqual(parse_marker(body), (SHA_A, SHA_B))

    def test_marker_round_trips_with_a_resolution(self):
        body = render_marker(SHA_A, SHA_B, resolved="approved")
        self.assertEqual(parse_resolved(body), "approved")
        self.assertEqual(parse_marker(body), (SHA_A, SHA_B))

    def test_unknown_resolution_is_not_a_resolution(self):
        body = "<!-- snapshot-review: restore-sha=" + SHA_A + " latest-sha=" + SHA_B + " resolved=frobnicate -->"
        self.assertEqual(parse_resolved(body), "")

    def test_mark_resolved_replaces_the_existing_marker(self):
        body = "## Snapshot changed\n\nSome text.\n\n" + render_marker(SHA_A, SHA_B) + "\n"
        updated = mark_resolved(body, "restored")
        self.assertEqual(updated.count("snapshot-review:"), 1, "a second marker would describe two states")
        self.assertEqual(parse_marker(updated), (SHA_A, SHA_B))
        self.assertEqual(parse_resolved(updated), "restored")
        self.assertIn("Some text.", updated)

    def test_mark_resolved_can_bind_restore_to_the_actual_commit(self):
        body = render_marker(SHA_A, SHA_B)
        updated = mark_resolved(body, "restored", latest_sha=SHA_C)
        self.assertEqual(parse_marker(updated), (SHA_A, SHA_C))
        self.assertEqual(parse_resolved(updated), "restored")
        self.assertEqual(parse_marker(body), (SHA_A, SHA_B))
        with self.assertRaises(SyncError):
            mark_resolved(body, "restored", latest_sha="not-a-sha")

    def test_mark_resolved_rejects_unknown_decisions_and_bad_markers(self):
        with self.assertRaises(SyncError):
            mark_resolved(render_marker(SHA_A, SHA_B), "whatever")
        with self.assertRaises(SyncError):
            mark_resolved("no marker here", "approved")
        # An unverifiable review has no restore point but is still a real review,
        # so it can be resolved; a marker with no latest version cannot be.
        self.assertEqual(parse_resolved(mark_resolved(render_marker("", SHA_B), "approved")), "approved")
        with self.assertRaises(SyncError):
            mark_resolved(render_marker(SHA_A, None), "approved")

    def test_newer_decided_review_cannot_hide_an_older_undecided_one(self):
        decided = "<!-- snapshot-review: restore-sha=" + SHA_A + " latest-sha=" + SHA_B + " resolved=approved -->"
        pending = "<!-- snapshot-review: restore-sha=" + SHA_C + " latest-sha=" + SHA_B + " -->"
        payload = [
            {"number": 12, "title": ISSUE_TITLE, "body": pending},
            {"number": 90, "title": ISSUE_TITLE, "body": decided},
        ]
        self.assertEqual(select_issue(payload, newest=True), (90, decided))
        self.assertEqual(
            select_issue(
                payload,
                newest=True,
                unresolved_only=True,
                timelines={12: [], 90: ResolutionProvenanceTests._events(decided)},
            ),
            (12, pending),
        )
        self.assertIsNone(
            select_issue(
                [{"number": 90, "title": ISSUE_TITLE, "body": decided}],
                unresolved_only=True,
                timelines={90: ResolutionProvenanceTests._events(decided)},
            )
        )

    def test_only_the_trailing_marker_decides_the_state(self):
        stale = "<!-- snapshot-review: restore-sha=" + SHA_A + " latest-sha=" + SHA_A + " resolved=approved -->"
        live = render_marker(SHA_A, SHA_B)
        body = "Quoted history.\n\n" + stale + "\n\nMore text.\n\n" + live + "\n"
        self.assertEqual(parse_marker(body), (SHA_A, SHA_B))
        self.assertEqual(parse_resolved(body), "")

    def test_select_issue_can_take_the_newest_match(self):
        payload = [
            {"number": 5, "title": ISSUE_TITLE, "body": "old"},
            {"number": 90, "title": ISSUE_TITLE, "body": "new"},
        ]
        with self.assertRaises(SyncError):
            select_issue(payload)
        self.assertEqual(select_issue(payload, newest=True), (90, "new"))


class RenderIssueBodyTests(unittest.TestCase):
    def test_issue_body_says_a_command_must_stand_alone_when_one_is_offered(self):
        body = render_issue_body(
            previous_bytes=snapshot_bytes("[U:1:1]", "[U:1:2]"),
            current_bytes=snapshot_bytes("[U:1:2]", "[U:1:3]"),
            restore_sha=SHA_A,
            latest_sha=SHA_B,
            repository="owner/repo",
            origin="human",
        )
        self.assertIn(
            "Put one command on a line of its own; a comment that only mentions a command does nothing.",
            body,
        )
        self.assertLess(
            body.index("- Reply `/approve`"),
            body.index("Put one command on a line of its own"),
        )

    def test_human_readable_change_offers_both_commands(self):
        body = render_issue_body(
            previous_bytes=snapshot_bytes("[U:1:1]", "[U:1:2]"),
            current_bytes=snapshot_bytes("[U:1:2]", "[U:1:3]"),
            restore_sha=SHA_A,
            latest_sha=SHA_B,
            repository="owner/repo",
            origin="human",
        )
        self.assertIn("## Snapshot changed — review required", body)
        self.assertIn("The snapshot changed outside a verified bot update. The bot is paused.", body)
        self.assertIn("https://github.com/owner/repo/compare/" + SHA_A + "..." + SHA_B, body)
        self.assertIn("Reply `/restore` to restore the previous snapshot", body)
        self.assertIn("Reply `/approve` to accept this snapshot", body)
        self.assertIn("Before approving: If players were removed", body)
        self.assertIn("If the snapshot changes again, this issue will be updated", body)
        self.assertIn("If you manually restore the exact previous snapshot", body)
        self.assertIn("- Reply `/restore`", body)
        self.assertIn("- Reply `/approve`", body)
        self.assertNotIn("Added since the previous snapshot", body)
        self.assertNotIn("`[U:1:3]`", body)
        self.assertNotIn("`[U:1:1]`", body)
        self.assertIn(render_marker(SHA_A, SHA_B), body)
        self.assertIn("tries to close every open bot pull request and delete its branch", body)
        self.assertIn(
            "The bot closes those pull requests in the same run that pauses the sync. "
            "A merge clicked before that close finishes still succeeds, so wait for the close before merging.",
            body,
        )
        self.assertNotIn("was closed", body)

    def test_issue_offers_each_command_as_its_own_bullet(self):
        human = render_issue_body(
            previous_bytes=snapshot_bytes("[U:1:1]"),
            current_bytes=snapshot_bytes("[U:1:2]"),
            restore_sha=SHA_A,
            latest_sha=SHA_B,
            repository="owner/repo",
            origin="human",
        )
        self.assertIn("- Reply `/approve`", human)
        unverifiable = render_issue_body(
            previous_bytes=None,
            current_bytes=snapshot_bytes("[U:1:2]"),
            restore_sha=None,
            latest_sha=SHA_B,
            repository="owner/repo",
            origin="unverifiable",
        )
        self.assertIn("- Reply `/approve`", unverifiable)
        self.assertIn("Please choose one", render_comment("both"))
        self.assertIn("line of its own", render_comment("both"))

    def test_snapshot_path_names_the_file_and_the_pause(self):
        body = render_issue_body(
            previous_bytes=snapshot_bytes("[U:1:1]"),
            current_bytes=snapshot_bytes("[U:1:2]"),
            restore_sha=SHA_A,
            latest_sha=SHA_B,
            repository="owner/repo",
            origin="human",
            snapshot_path="snapshot/players.json",
        )
        self.assertIn("**Syncing is paused while this issue is open.**", body)
        self.assertIn("File that changed: `snapshot/players.json`", body)
        # A maintainer reading only the notification sees the state first.
        self.assertLess(
            body.index("**Syncing is paused"),
            body.index("The snapshot changed outside a verified bot update."),
        )

    def test_pause_notice_is_skipped_without_a_usable_path(self):
        def notice(path: str) -> str:
            return render_issue_body(
                previous_bytes=snapshot_bytes("[U:1:1]"),
                current_bytes=snapshot_bytes("[U:1:2]"),
                restore_sha=SHA_A,
                latest_sha=SHA_B,
                repository="owner/repo",
                origin="human",
                snapshot_path=path,
            )

        for unusable in ("", "   ", "/etc/passwd", "~/x", "a" * 201, "bad`tick", "two\nlines"):
            with self.subTest(path=unusable):
                self.assertNotIn("**Syncing is paused", notice(unusable))
        self.assertIn("## Snapshot changed", notice("snapshot/players.json"))

    def test_human_broken_current_offers_restore_only(self):
        body = render_issue_body(
            previous_bytes=snapshot_bytes("[U:1:1]"),
            current_bytes=b"{broken",
            restore_sha=SHA_A,
            latest_sha=SHA_B,
            repository="owner/repo",
            origin="human",
        )
        self.assertIn("Reply `/restore`", body)
        self.assertNotIn("Reply `/approve` to accept", body)
        self.assertIn("`/approve` is not offered because the latest snapshot is not valid JSON (line 1, column", body)
        self.assertIn("not valid JSON", body)
        # One offer per command: an unreadable snapshot must not repeat the restore line.
        self.assertEqual(body.count("- Reply `/restore` to restore the previous snapshot"), 1)
        self.assertNotIn("usable SteamID", body)
        self.assertNotIn("1 usable SteamIDs", body)

    def test_empty_latest_withholds_approve_but_keeps_restore(self):
        for current in (b'{"players": []}', b'{"players": [{"steamid": "not-a-steamid"}]}'):
            with self.subTest(current=current):
                body = render_issue_body(
                    previous_bytes=snapshot_bytes("[U:1:1]"),
                    current_bytes=current,
                    restore_sha=SHA_A,
                    latest_sha=SHA_B,
                    repository="owner/repo",
                    origin="human",
                )
                self.assertIn("- Reply `/restore`", body)
                self.assertNotIn("- Reply `/approve`", body)
                self.assertIn("no usable SteamIDs", body)

    def test_unverifiable_never_claims_human_and_never_offers_restore(self):
        body = render_issue_body(
            previous_bytes=None,
            current_bytes=snapshot_bytes("[U:1:1]"),
            restore_sha=None,
            latest_sha=SHA_B,
            repository="owner/repo",
            origin="unverifiable",
        )
        self.assertIn("I can't verify this change. The bot is paused.", body)
        self.assertNotIn("changed outside a verified bot update", body)
        self.assertIn("cannot be identified. Please investigate rather than guessing.", body)
        self.assertNotIn("Reply `/restore`", body)
        self.assertIn("Reply `/approve`", body)
        self.assertNotIn("If you manually restore the exact previous snapshot", body)

    def test_next_step_is_shown_only_when_neither_command_is_offered(self):
        edit = "Next step: Edit the latest snapshot file so it can be read. Each change to the file updates this issue."
        add_back = (
            "Next step: Add the latest snapshot file back so it can be read. "
            "Each change to the file updates this issue."
        )
        cases = {
            "both readable": (snapshot_bytes("[U:1:1]"), snapshot_bytes("[U:1:2]"), None),
            "latest unreadable": (snapshot_bytes("[U:1:1]"), b"not json", None),
            "previous unreadable": (None, snapshot_bytes("[U:1:2]"), None),
            "previous missing, latest unreadable": (None, b"not json", edit),
            "previous missing, latest missing": (None, None, add_back),
        }
        for origin in ("human", "unverifiable"):
            for name, (previous, current, expected) in cases.items():
                with self.subTest(origin=origin, case=name):
                    body = render_issue_body(
                        previous_bytes=previous,
                        current_bytes=current,
                        restore_sha=SHA_A,
                        latest_sha=SHA_B,
                        repository="owner/repo",
                        origin=origin,
                    )
                    if expected is None:
                        self.assertNotIn("Next step:", body)
                    else:
                        self.assertIn("Neither command is offered:", body)
                        self.assertIn(expected + "\n\n", body)
                        other = add_back if expected == edit else edit
                        self.assertNotIn(other, body)

    def test_before_approving_needs_an_approvable_latest_snapshot(self):
        # /approve is offered only when the latest snapshot can be read.
        cases = {
            "latest unreadable": (snapshot_bytes("[U:1:1]"), b"not json", False),
            "both unreadable": (None, b"not json", False),
            "previous unreadable": (None, snapshot_bytes("[U:1:2]"), True),
        }
        for name, (previous, current, approvable) in cases.items():
            with self.subTest(case=name):
                body = render_issue_body(
                    previous_bytes=previous,
                    current_bytes=current,
                    restore_sha=SHA_A,
                    latest_sha=SHA_B,
                    repository="owner/repo",
                    origin="human",
                )
                self.assertEqual("Before approving:" in body, approvable)
                self.assertEqual(
                    "If the snapshot changes again, this issue will be updated" in body,
                    approvable or previous is not None,
                )
                self.assertEqual("manually restore the exact previous snapshot" in body, previous is not None)

    def test_unverifiable_with_a_readable_previous_still_offers_restore(self):
        # Live defect (master, 2026-12-13): issues #28 and #30 both said the
        # previous snapshot could not be identified while the body listed a
        # restore point whose snapshot had been read, and /restore then worked.
        body = render_issue_body(
            previous_bytes=snapshot_bytes("[U:1:1]"),
            current_bytes=snapshot_bytes("[U:1:2]"),
            restore_sha=SHA_A,
            latest_sha=SHA_B,
            repository="owner/repo",
            origin="unverifiable",
        )
        self.assertIn("- Reply `/restore` to restore the previous snapshot and run a fresh sync.", body)
        self.assertIn("Reply `/approve`", body)
        self.assertIn("What is unknown is who made the change", body)
        self.assertNotIn("cannot be identified. Please investigate", body)
        self.assertNotIn("changed outside a verified bot update", body)
        self.assertNotIn("If you manually restore the exact previous snapshot", body)

    def test_origin_reason_appears_only_for_an_unattributed_change(self):
        for origin in ("unverifiable", "human"):
            with self.subTest(origin=origin):
                body = render_issue_body(
                    previous_bytes=snapshot_bytes("[U:1:1]"),
                    current_bytes=snapshot_bytes("[U:1:2]"),
                    restore_sha=SHA_A,
                    latest_sha=SHA_B,
                    repository="owner/repo",
                    origin=origin,
                    origin_reason="the push event payload file was not readable",
                )
                if origin == "unverifiable":
                    self.assertIn(
                        "Why this is unverifiable: the push event payload file was not readable",
                        body,
                    )
                else:
                    self.assertNotIn("Why this is unverifiable", body)

    def test_origin_reason_is_one_bounded_line_without_markup(self):
        body = render_issue_body(
            previous_bytes=snapshot_bytes("[U:1:1]"),
            current_bytes=snapshot_bytes("[U:1:2]"),
            restore_sha=SHA_A,
            latest_sha=SHA_B,
            repository="owner/repo",
            origin="unverifiable",
            origin_reason="line one\nline `two` " + "x" * 400,
        )
        reasons = [line for line in body.splitlines() if line.startswith("Why this is unverifiable:")]
        self.assertEqual(len(reasons), 1)
        self.assertLessEqual(
            len(reasons[0]), len("Why this is unverifiable: ") + snapshot_review._MAX_ORIGIN_REASON_CHARS
        )
        self.assertNotIn("`", reasons[0])
        self.assertIn("line one line 'two'", reasons[0])

    def test_origin_reason_ends_with_exactly_one_period(self):
        for reason, expected in (
            ("the push payload was not readable", "Why this is unverifiable: the push payload was not readable.\n"),
            ("the push payload was not readable.", "Why this is unverifiable: the push payload was not readable.\n"),
        ):
            with self.subTest(reason=reason):
                body = render_issue_body(
                    previous_bytes=snapshot_bytes("[U:1:1]"),
                    current_bytes=snapshot_bytes("[U:1:2]"),
                    restore_sha=SHA_A,
                    latest_sha=SHA_B,
                    repository="owner/repo",
                    origin="unverifiable",
                    origin_reason=reason,
                )
                self.assertIn(expected, body)
                self.assertNotIn("..\n", body)

    def test_blank_origin_reason_adds_no_line(self):
        for reason in ("", "   ", "\n\t"):
            with self.subTest(reason=reason):
                body = render_issue_body(
                    previous_bytes=snapshot_bytes("[U:1:1]"),
                    current_bytes=snapshot_bytes("[U:1:2]"),
                    restore_sha=SHA_A,
                    latest_sha=SHA_B,
                    repository="owner/repo",
                    origin="unverifiable",
                    origin_reason=reason,
                )
                self.assertNotIn("Why this is unverifiable", body)

    def test_unverifiable_unreadable_current_offers_neither(self):
        body = render_issue_body(
            previous_bytes=None,
            current_bytes=b"broken",
            restore_sha=None,
            latest_sha=SHA_B,
            repository="owner/repo",
            origin="unverifiable",
        )
        self.assertNotIn("Reply `/restore`", body)
        self.assertNotIn("Reply `/approve`", body)
        self.assertIn("Neither command is offered:", body)
        self.assertIn("the latest snapshot is not valid JSON", body)

    def test_previous_unreadable_human_shows_previous_error(self):
        body = render_issue_body(
            previous_bytes=b"broken",
            current_bytes=snapshot_bytes("[U:1:1]"),
            restore_sha=SHA_A,
            latest_sha=SHA_B,
            repository="owner/repo",
            origin="human",
        )
        self.assertIn("`/restore` is not offered because the previous snapshot ", body)
        self.assertNotIn("Reply `/restore`", body)

    def test_both_unreadable_shows_both_errors(self):
        body = render_issue_body(
            previous_bytes=b"broken",
            current_bytes=b"also broken",
            restore_sha=SHA_A,
            latest_sha=SHA_B,
            repository="owner/repo",
            origin="human",
        )
        self.assertIn("Neither command is offered: the previous snapshot ", body)
        self.assertIn("and the latest snapshot ", body)

    def test_unusable_rows_are_not_listed_in_the_issue_body(self):
        body = render_issue_body(
            previous_bytes=b'{"players": [{"steamid": "bogus"}, {"steamid": "[U:1:1]"}]}',
            current_bytes=snapshot_bytes("[U:1:1]"),
            restore_sha=SHA_A,
            latest_sha=SHA_B,
            repository="owner/repo",
            origin="human",
        )
        self.assertNotIn("Unusable", body)
        self.assertNotIn("bogus", body)
        self.assertNotIn("upstream itself may have supplied it", body)

    def test_long_id_lists_are_not_copied_into_the_body(self):
        previous = snapshot_bytes(*[f"[U:1:{number}]" for number in range(1, 30)])
        current = snapshot_bytes("[U:1:1]")
        body = render_issue_body(
            previous_bytes=previous,
            current_bytes=current,
            restore_sha=SHA_A,
            latest_sha=SHA_B,
            repository="owner/repo",
            origin="human",
        )
        self.assertNotIn("`[U:1:", body)
        self.assertIn("comparison link", body)

    def test_invalid_repository_omits_comparison_link(self):
        body = render_issue_body(
            previous_bytes=snapshot_bytes("[U:1:1]"),
            current_bytes=snapshot_bytes("[U:1:2]"),
            restore_sha=SHA_A,
            latest_sha=SHA_B,
            repository="not a repo",
            origin="human",
        )
        self.assertNotIn("comparison link", body)

    def test_invalid_shas_omit_comparison_link(self):
        body = render_issue_body(
            previous_bytes=snapshot_bytes("[U:1:1]"),
            current_bytes=snapshot_bytes("[U:1:2]"),
            restore_sha="bad",
            latest_sha=SHA_B,
            repository="owner/repo",
            origin="human",
        )
        self.assertNotIn("comparison link", body)
        self.assertNotIn("`bad`", body)

    def test_repository_with_trailing_line_feed_omits_comparison_link(self):
        body = render_issue_body(
            previous_bytes=snapshot_bytes("[U:1:1]"),
            current_bytes=snapshot_bytes("[U:1:2]"),
            restore_sha=SHA_A,
            latest_sha=SHA_B,
            repository="owner/repo\n",
            origin="human",
        )
        self.assertNotIn("comparison link", body)
        self.assertNotIn("https://github.com/owner/repo\n", body)

    def test_invalid_shas_withhold_commands_for_that_snapshot(self):
        invalid_restore = render_issue_body(
            previous_bytes=snapshot_bytes("[U:1:1]"),
            current_bytes=snapshot_bytes("[U:1:2]"),
            restore_sha="bad",
            latest_sha=SHA_B,
            repository="owner/repo",
            origin="human",
        )
        self.assertNotIn("Reply `/restore`", invalid_restore)
        self.assertIn("Reply `/approve`", invalid_restore)
        self.assertNotIn("no restore or approval command is offered", invalid_restore)
        self.assertIn("the affected restore or approval command is not offered", invalid_restore)
        invalid_latest = render_issue_body(
            previous_bytes=snapshot_bytes("[U:1:1]"),
            current_bytes=snapshot_bytes("[U:1:2]"),
            restore_sha=SHA_A,
            latest_sha="bad",
            repository="owner/repo",
            origin="human",
        )
        self.assertNotIn("Reply `/approve`", invalid_latest)
        self.assertIn("Reply `/restore`", invalid_latest)
        self.assertNotIn("no restore or approval command is offered", invalid_latest)

    def test_null_shas_omit_commands_and_comparison_link(self):
        body = render_issue_body(
            previous_bytes=snapshot_bytes("[U:1:1]"),
            current_bytes=snapshot_bytes("[U:1:2]"),
            restore_sha=NULL_SHA,
            latest_sha=NULL_SHA,
            repository="owner/repo",
            origin="human",
        )
        self.assertNotIn("comparison link", body)
        self.assertNotIn("Reply `/restore`", body)
        self.assertNotIn("Reply `/approve`", body)

    def test_only_the_latest_snapshot_unreadable_blames_the_latest_only(self):
        body = render_issue_body(
            previous_bytes=snapshot_bytes("[U:1:1]"),
            current_bytes=b"{not json",
            restore_sha=SHA_A,
            latest_sha=SHA_B,
            repository="owner/repo",
            origin="human",
        )
        self.assertIn("`/approve` is not offered because the latest snapshot ", body)
        self.assertNotIn("`/restore` is not offered", body)
        self.assertNotIn("Reply `/approve`", body)

    def test_only_the_previous_snapshot_unreadable_blames_the_previous_only(self):
        body = render_issue_body(
            previous_bytes=b"[1,2,3]",
            current_bytes=snapshot_bytes("[U:1:1]"),
            restore_sha=None,
            latest_sha=SHA_B,
            repository="owner/repo",
            origin="unverifiable",
        )
        self.assertIn("`/restore` is not offered because the previous snapshot ", body)
        self.assertNotIn("`/approve` is not offered", body)

    def test_both_snapshots_unreadable_withholds_approve(self):
        body = render_issue_body(
            previous_bytes=b"{not json",
            current_bytes=b"[1,2,3]",
            restore_sha=None,
            latest_sha=SHA_B,
            repository="owner/repo",
            origin="unverifiable",
        )
        self.assertIn("Neither command is offered: the previous snapshot ", body)
        self.assertIn("and the latest snapshot ", body)
        self.assertIn("Please investigate rather than guessing.", body)
        self.assertNotIn("Reply `/approve`", body)
        self.assertNotIn("Reply `/restore`", body)
        self.assertIn(render_marker(None, SHA_B), body)

    def test_missing_previous_snapshot_is_reported_as_missing(self):
        """No previous file is a different reason from a corrupt one, and it is named."""
        body = render_issue_body(
            previous_bytes=None,
            current_bytes=snapshot_bytes("[U:1:1]"),
            restore_sha=SHA_A,
            latest_sha=SHA_B,
            repository="owner/repo",
            origin="human",
        )
        self.assertIn(
            "`/restore` is not offered because the previous snapshot does not exist at the restore point.", body
        )
        self.assertNotIn("could not be found", body)

        neither = render_issue_body(
            previous_bytes=None,
            current_bytes=b"not json",
            restore_sha=SHA_A,
            latest_sha=SHA_B,
            repository="owner/repo",
            origin="human",
        )
        self.assertIn(
            "Neither command is offered: the previous snapshot does not exist at the restore point, and the latest "
            "snapshot is not valid JSON",
            neither,
        )

    def test_unverifiable_names_the_real_state_of_a_known_restore_point(self):
        """With a restore point, the sentence says whether the file is missing or unreadable there."""
        unreadable = render_issue_body(
            previous_bytes=b"not json",
            current_bytes=snapshot_bytes("[U:1:1]"),
            restore_sha=SHA_A,
            latest_sha=SHA_B,
            repository="owner/repo",
            origin="unverifiable",
        )
        self.assertIn("The previous snapshot at the restore point cannot be read.", unreadable)
        self.assertNotIn("cannot be identified", unreadable)

        missing = render_issue_body(
            previous_bytes=None,
            current_bytes=snapshot_bytes("[U:1:1]"),
            restore_sha=SHA_A,
            latest_sha=SHA_B,
            repository="owner/repo",
            origin="unverifiable",
        )
        self.assertIn(
            "`/restore` is not offered because the previous snapshot does not exist at the restore point.", missing
        )
        self.assertEqual(missing.count("does not exist at the restore point"), 1)
        self.assertLess(
            missing.index("`/restore` is not offered"), missing.index("Please investigate rather than guessing.")
        )
        self.assertNotIn("cannot be identified", missing)

    def test_a_failed_restore_read_is_not_reported_as_a_missing_file(self):
        """A failed fetch proves nothing about the file, so the issue must not say it is absent."""
        for origin in ("human", "unverifiable"):
            body = render_issue_body(
                previous_bytes=None,
                current_bytes=snapshot_bytes("[U:1:1]"),
                restore_sha=SHA_A,
                latest_sha=SHA_B,
                repository="owner/repo",
                origin=origin,
                previous_unavailable=True,
            )
            self.assertNotIn("does not exist", body, origin)
            self.assertIn(
                "`/restore` is not offered because the previous snapshot at the restore point cannot be read.",
                body,
                origin,
            )
        unverifiable = render_issue_body(
            previous_bytes=None,
            current_bytes=snapshot_bytes("[U:1:1]"),
            restore_sha=SHA_A,
            latest_sha=SHA_B,
            repository="owner/repo",
            origin="unverifiable",
            previous_unavailable=True,
        )
        self.assertIn("The previous snapshot at the restore point cannot be read. Please investigate", unverifiable)

    def test_unverifiable_body_has_no_double_blank_line(self):
        """Each opening sentence adds its own separator, so no branch leaves two blank lines behind."""
        for kwargs in (
            {"previous_bytes": None},
            {"previous_bytes": None, "origin_reason": "the fetch failed"},
            {"previous_bytes": None, "previous_unavailable": True},
            {"previous_bytes": b"not json"},
        ):
            body = render_issue_body(
                current_bytes=snapshot_bytes("[U:1:1]"),
                restore_sha=SHA_A,
                latest_sha=SHA_B,
                repository="owner/repo",
                origin="unverifiable",
                **kwargs,
            )
            self.assertNotIn("\n\n\n", body, kwargs)

    def test_an_unknown_restore_point_is_not_reported_as_unreadable(self):
        """Without a valid restore SHA nothing was read, so the flag must not say "cannot be read"."""
        for restore_sha in (None, "abc123"):
            body = render_issue_body(
                previous_bytes=None,
                current_bytes=snapshot_bytes("[U:1:1]"),
                restore_sha=restore_sha,
                latest_sha=SHA_B,
                repository="owner/repo",
                origin="unverifiable",
                previous_unavailable=True,
            )
            self.assertIn("because the restore point is unknown.", body, restore_sha)
            self.assertNotIn("cannot be read", body, restore_sha)
            self.assertNotIn("does not exist", body, restore_sha)

    def test_previous_unavailable_flag_reaches_the_parser(self):
        """The workflow passes the flag through an array, so the parser must accept it by name."""
        args = snapshot_review.build_parser().parse_args(
            [
                "compare",
                "--previous",
                "previous.json",
                "--current",
                "current.json",
                "--restore-sha",
                SHA_A,
                "--latest-sha",
                SHA_B,
                "--repo",
                "owner/repo",
                "--origin",
                "human",
                "--output",
                "body.md",
                "--previous-unavailable",
            ]
        )
        self.assertTrue(args.previous_unavailable)

    def test_no_restore_point_is_named_as_unknown_not_as_a_missing_file(self):
        """Without a restore point the previous file was never looked up, so it is not called missing."""
        body = render_issue_body(
            previous_bytes=None,
            current_bytes=snapshot_bytes("[U:1:1]"),
            restore_sha=None,
            latest_sha=SHA_B,
            repository="owner/repo",
            origin="unverifiable",
        )
        self.assertIn("`/restore` is not offered because the restore point is unknown.", body)
        self.assertNotIn("could not be found", body)

        body = render_issue_body(
            previous_bytes=None,
            current_bytes=b"not json",
            restore_sha=None,
            latest_sha=SHA_B,
            repository="owner/repo",
            origin="unverifiable",
        )
        self.assertIn("Neither command is offered: the restore point is unknown, and the latest snapshot ", body)

    def test_large_change_stays_inside_the_github_issue_body_limit(self):
        """The rendered body must stay under 65,536 characters, the bound this test assumes for issue bodies.

        The limit is a conservative assumption, not a value checked against GitHub. An oversized body could be
        refused, which would strand the run.
        """
        previous = snapshot_bytes(*[f"[U:1:{i}]" for i in range(1, 6001)])
        current = snapshot_bytes(*[f"[U:1:{i}]" for i in range(5001, 11001)])
        body = render_issue_body(
            previous_bytes=previous,
            current_bytes=current,
            restore_sha=SHA_A,
            latest_sha=SHA_B,
            repository="owner/repo",
            origin="human",
        )
        self.assertNotIn("usable SteamIDs", body)
        self.assertNotIn("Added since the previous snapshot", body)
        self.assertLess(len(body), 65_536)


class RenderCommentTests(unittest.TestCase):
    def test_all_kinds_render(self):
        for kind in (
            "unauthorized",
            "both",
            "stale",
            "not_alone",
            "unreadable_approve",
            "manual_restore",
            "approved",
            "restored",
            "restore_pr",
            "reopened",
            "stale_pr",
            "restore_body",
            "investigate",
            "investigate_latest",
        ):
            with self.subTest(kind=kind):
                text = render_comment(kind, error="broken", pr_url="https://example.invalid/pr/1")
                self.assertTrue(text.endswith(snapshot_review.BOT_REPLY_MARKER + "\n"))
                self.assertGreater(len(text), 10)

    def test_not_alone_says_nothing_changed_and_why(self):
        text = render_comment("not_alone")
        self.assertIn("Nothing changed.", text)
        self.assertIn(
            "Put one command on a line of its own; a comment that only mentions a command does nothing.",
            text,
        )

    def test_investigate_names_the_snapshot_whose_identifier_is_bad(self):
        previous = render_comment("investigate")
        latest = render_comment("investigate_latest")
        self.assertIn("The previous snapshot cannot be identified.", previous)
        self.assertNotIn("latest", previous)
        self.assertIn("The latest snapshot cannot be identified.", latest)
        self.assertNotIn("previous", latest)
        for text in (previous, latest):
            self.assertIn("Please investigate rather than guessing; the bot stays paused.", text)

    def test_unauthorized_and_both_wording(self):
        self.assertIn("Only an authorized maintainer", render_comment("unauthorized"))
        self.assertIn("Please choose one", render_comment("both"))

    def test_unreadable_approve_includes_error(self):
        text = render_comment("unreadable_approve", error="the latest snapshot is not valid JSON: oops")
        self.assertIn("cannot be approved as-is", text)
        self.assertIn("not valid JSON", text)

    def test_restore_pr_includes_url_when_given(self):
        text = render_comment("restore_pr", pr_url="https://example.invalid/pr/2")
        self.assertIn("https://example.invalid/pr/2", text)
        self.assertIn("stays paused until", text)

    def test_restore_pr_without_url_still_renders(self):
        text = render_comment("restore_pr")
        self.assertIn("stays paused until", text)

    def test_unknown_kind_raises(self):
        with self.assertRaises(SyncError):
            render_comment("nope")


class ClassifyCommandTests(unittest.TestCase):
    def setUp(self):
        self.current = snapshot_bytes("[U:1:1]")
        self.latest = snapshot_bytes("[U:1:1]")

    def test_unauthorized_wins_over_both(self):
        decision = classify_command(
            body="/restore /approve",
            association="NONE",
            author="visitor",
            current_bytes=self.current,
            latest_bytes=self.latest,
        )
        self.assertEqual(decision.decision, "unauthorized")

    def test_bot_author_is_unauthorized(self):
        decision = classify_command(
            body="/restore",
            association="OWNER",
            author="github-actions[bot]",
            current_bytes=self.current,
            latest_bytes=self.latest,
        )
        self.assertEqual(decision.decision, "unauthorized")

    def test_both_commands_do_nothing(self):
        decision = classify_command(
            body="/restore /approve",
            association="OWNER",
            author="maintainer",
            current_bytes=self.current,
            latest_bytes=self.latest,
        )
        self.assertEqual(decision.decision, "both")
        self.assertTrue(decision.has_restore)
        self.assertTrue(decision.has_approve)

    def test_no_command_is_ignored(self):
        decision = classify_command(
            body="thanks",
            association="OWNER",
            author="maintainer",
            current_bytes=self.current,
            latest_bytes=self.latest,
        )
        self.assertEqual(decision.decision, "no_command")

    def test_comment_naming_no_command_gets_no_reply_from_anyone(self):
        for association in ("OWNER", "MEMBER", "COLLABORATOR", "NONE"):
            with self.subTest(association=association):
                decision = classify_command(
                    body="thanks, this looks right",
                    association=association,
                    author="someone",
                    current_bytes=self.current,
                    latest_bytes=self.latest,
                )
                self.assertEqual(decision.decision, "no_command")

    def test_non_owner_naming_a_command_is_refused(self):
        for body in ("/restore", "/approve please", "thanks, /restore"):
            with self.subTest(body=body):
                decision = classify_command(
                    body=body,
                    association="MEMBER",
                    author="someone",
                    current_bytes=self.current,
                    latest_bytes=self.latest,
                )
                self.assertEqual(decision.decision, "unauthorized")

    def test_owner_command_mentioned_inline_is_not_alone(self):
        for body in ("/restore please", "**/restore**", "/restore, thanks", "- /restore", "/approve."):
            with self.subTest(body=body):
                decision = classify_command(
                    body=body,
                    association="OWNER",
                    author="maintainer",
                    current_bytes=self.current,
                    latest_bytes=self.latest,
                )
                self.assertEqual(decision.decision, "not_alone")
                self.assertTrue(decision.has_restore or decision.has_approve)

    def test_quoted_command_is_no_command(self):
        decision = classify_command(
            body="> /restore",
            association="OWNER",
            author="maintainer",
            current_bytes=self.current,
            latest_bytes=self.latest,
        )
        self.assertEqual(decision.decision, "no_command")

    def test_fenced_code_command_is_not_applied(self):
        for body in (
            "```text\n/restore\n```",
            "~~~text\n/approve\n~~~",
            "- ```text\n  /restore\n  ```",
        ):
            with self.subTest(body=body):
                decision = classify_command(
                    body=body,
                    association="OWNER",
                    author="maintainer",
                    current_bytes=self.current,
                    latest_bytes=self.latest,
                )
                self.assertEqual(decision.decision, "no_command")

    def test_markdown_noncommands_are_not_applied(self):
        for body in (
            "`example\n/restore\n`",
            "> quoted paragraph\n/restore",
            "- quoted item\n/restore",
            "<pre>\n/restore\n</pre>",
            "<code>example\n/restore\n</code>",
        ):
            with self.subTest(body=body):
                decision = classify_command(
                    body=body,
                    association="OWNER",
                    author="maintainer",
                    current_bytes=self.current,
                    latest_bytes=self.latest,
                )
                self.assertEqual(decision.decision, "no_command")

    def test_bot_reply_is_never_read_as_a_command(self):
        # The bot's own replies name commands, so they would re-trigger the
        # workflow when BOT_TOKEN makes them visible to it. The marker stops that.
        for kind in ("unauthorized", "both", "not_alone", "stale"):
            for association, author in (("OWNER", "maintainer"), ("NONE", "github-actions[bot]")):
                with self.subTest(kind=kind, association=association):
                    decision = classify_command(
                        body=render_comment(kind),
                        association=association,
                        author=author,
                        current_bytes=self.current,
                        latest_bytes=self.latest,
                    )
                    self.assertEqual(decision.decision, "no_command")

    def test_stale_snapshot_never_acts(self):
        decision = classify_command(
            body="/restore",
            association="OWNER",
            author="maintainer",
            current_bytes=snapshot_bytes("[U:1:9]"),
            latest_bytes=self.latest,
        )
        self.assertEqual(decision.decision, "stale")

    def test_missing_latest_is_stale(self):
        decision = classify_command(
            body="/approve", association="OWNER", author="maintainer", current_bytes=self.current, latest_bytes=None
        )
        self.assertEqual(decision.decision, "stale")

    def test_unreadable_approve_cannot_be_approved(self):
        decision = classify_command(
            body="/approve", association="OWNER", author="maintainer", current_bytes=b"broken", latest_bytes=b"broken"
        )
        self.assertEqual(decision.decision, "unreadable_approve")

    def test_empty_or_all_malformed_snapshots_cannot_be_approved(self):
        for current in (b'{"players": []}', b'{"players": [{"steamid": "not-a-steamid"}]}'):
            with self.subTest(current=current):
                decision = classify_command(
                    body="/approve",
                    association="OWNER",
                    author="maintainer",
                    current_bytes=current,
                    latest_bytes=current,
                )
                self.assertEqual(decision.decision, "unreadable_approve")
                self.assertIn("no usable SteamIDs", decision.error or "")

    def test_restore_is_allowed_when_current_is_unreadable(self):
        decision = classify_command(
            body="/restore", association="OWNER", author="maintainer", current_bytes=b"broken", latest_bytes=b"broken"
        )
        self.assertEqual(decision.decision, "restore")

    def test_approve_when_readable_and_fresh(self):
        decision = classify_command(
            body="/APPROVE",
            association="OWNER",
            author="maintainer",
            current_bytes=self.current,
            latest_bytes=self.latest,
        )
        self.assertEqual(decision.decision, "approve")

    def test_restore_when_fresh(self):
        decision = classify_command(
            body="/restore",
            association="OWNER",
            author="maintainer",
            current_bytes=self.current,
            latest_bytes=self.latest,
        )
        self.assertEqual(decision.decision, "restore")

    def test_members_and_collaborators_are_unauthorized(self):
        for association in ("MEMBER", "COLLABORATOR"):
            for body in ("/restore", "/approve"):
                with self.subTest(association=association, body=body):
                    decision = classify_command(
                        body=body,
                        association=association,
                        author="maintainer",
                        current_bytes=self.current,
                        latest_bytes=self.latest,
                    )
                    self.assertEqual(decision.decision, "unauthorized")


SOURCE = Path(snapshot_review.__file__).read_text(encoding="utf-8")


class DocstringAccuracyTests(unittest.TestCase):
    """Keep the module's descriptions true to its behavior.

    Both checks compare a documented list against the code that implements it. Each once
    held a stale entry: the module docstring listed exit codes 0 and 2 while ``main`` also
    returns 130 on interrupt, and ``render_comment`` documented seven comment kinds while it
    accepts eight. A reader trusting either would have coded against a contract the module
    never had.
    """

    def test_documented_exit_codes_are_the_exit_codes_the_cli_returns(self):
        documented = {int(value) for value in re.findall(r"(\d+) = ", snapshot_review.__doc__)}
        main = next(
            node for node in ast.walk(ast.parse(SOURCE)) if isinstance(node, ast.FunctionDef) and node.name == "main"
        )
        returned = {
            node.value.value
            for node in ast.walk(main)
            if isinstance(node, ast.Return)
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, int)
        }
        self.assertTrue(documented, "the module docstring no longer lists its exit codes")
        self.assertEqual(returned, documented, "the documented exit codes differ from the ones main() returns")

    def test_documented_comment_kinds_are_the_kinds_the_renderer_accepts(self):
        source = inspect.getsource(snapshot_review._comment_text)
        accepted = set(re.findall(r'kind == "([a-z_]+)"', source))
        documented = set(re.findall(r"``([a-z_]+)``", snapshot_review.render_comment.__doc__))
        decisions = {
            value
            for name in dir(snapshot_review)
            if name.startswith("DECISION_")
            for value in (getattr(snapshot_review, name),)
            if isinstance(value, str)
        }
        self.assertTrue(accepted, "_comment_text no longer matches kinds by literal")
        self.assertEqual(
            accepted,
            documented - decisions - {"kind"},
            "the documented comment kinds differ from the ones render_comment accepts",
        )


class CliTests(TempDirTestCase):
    def run_cli(self, argv: list[str], env: dict[str, str] | None = None) -> tuple[int, str, str]:
        stdout = io.StringIO()
        stderr = io.StringIO()
        merged_env = dict(os.environ)
        if env:
            merged_env.update(env)
        with (
            mock.patch.dict(os.environ, merged_env, clear=False),
            contextlib.redirect_stdout(stdout),
            contextlib.redirect_stderr(stderr),
        ):
            code = main(argv)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_classify_push_accepts_the_git_file_list_answer(self):
        event_file = self.root / "push-event.json"
        event_file.write_text(
            json.dumps(
                {
                    "before": SHA_A,
                    "after": SHA_B,
                    "commits": [{"id": SHA_B, "author": {"name": "Someone", "email": "someone@example.com"}}],
                    "head_commit": {"id": SHA_B, "author": {"name": "Someone", "email": "someone@example.com"}},
                }
            ),
            encoding="utf-8",
        )
        code, out, _ = self.run_cli(
            [
                "classify-push",
                "--event-file",
                str(event_file),
                "--snapshot",
                "snapshot/playerlist.vorobey-hackerpolice.json",
                "--before",
                SHA_A,
                "--after",
                SHA_B,
                "--snapshot-in-push",
                "yes",
            ]
        )
        self.assertEqual(code, 0)
        self.assertIn("origin=human", out)
        self.assertNotIn("reason=", out)

    def test_classify_push_prints_the_missing_proof(self):
        event_file = self.root / "push-event.json"
        event_file.write_text(
            json.dumps({"before": SHA_A, "after": SHA_B, "commits": [], "head_commit": {}}),
            encoding="utf-8",
        )
        code, out, _ = self.run_cli(
            [
                "classify-push",
                "--event-file",
                str(event_file),
                "--snapshot",
                "snapshot/playerlist.vorobey-hackerpolice.json",
                "--before",
                SHA_A,
                "--after",
                SHA_B,
            ]
        )
        self.assertEqual(code, 0)
        self.assertIn("origin=unverifiable", out)
        self.assertIn("reason=the payload carries no list of commits", out)

    def test_issue_title(self):
        code, out, _ = self.run_cli(["issue-title"])
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), ISSUE_TITLE)

    def test_compare_writes_issue_body(self):
        previous = self.root / "prev.json"
        current = self.root / "cur.json"
        output = self.root / "body.md"
        previous.write_bytes(snapshot_bytes("[U:1:1]"))
        current.write_bytes(snapshot_bytes("[U:1:2]"))
        code, _, _ = self.run_cli(
            [
                "compare",
                "--previous",
                str(previous),
                "--current",
                str(current),
                "--restore-sha",
                SHA_A,
                "--latest-sha",
                SHA_B,
                "--repo",
                "owner/repo",
                "--origin",
                "human",
                "--output",
                str(output),
            ]
        )
        self.assertEqual(code, 0)
        self.assertIn("Snapshot changed", output.read_text(encoding="utf-8"))

    def test_compare_accepts_the_origin_reason_flag(self):
        previous = self.root / "prev.json"
        current = self.root / "cur.json"
        output = self.root / "body.md"
        previous.write_bytes(snapshot_bytes("[U:1:1]"))
        current.write_bytes(snapshot_bytes("[U:1:2]"))
        code, _, _ = self.run_cli(
            [
                "compare",
                "--previous",
                str(previous),
                "--current",
                str(current),
                "--restore-sha",
                SHA_A,
                "--latest-sha",
                SHA_B,
                "--repo",
                "owner/repo",
                "--origin",
                "unverifiable",
                "--origin-reason",
                "the push event payload file was not readable",
                "--output",
                str(output),
            ]
        )
        self.assertEqual(code, 0)
        self.assertIn(
            "Why this is unverifiable: the push event payload file was not readable", output.read_text("utf-8")
        )

    def test_compare_with_missing_previous_renders_error_not_failure(self):
        current = self.root / "cur.json"
        output = self.root / "body.md"
        current.write_bytes(snapshot_bytes("[U:1:1]"))
        code, _, _ = self.run_cli(
            [
                "compare",
                "--previous",
                str(self.root / "missing.json"),
                "--current",
                str(current),
                "--restore-sha",
                SHA_A,
                "--latest-sha",
                SHA_B,
                "--repo",
                "owner/repo",
                "--origin",
                "unverifiable",
                "--output",
                str(output),
            ]
        )
        self.assertEqual(code, 0)
        self.assertIn("can't verify", output.read_text(encoding="utf-8"))

    def test_parse_marker_writes_outputs(self):
        body_file = self.root / "body.md"
        output_file = self.root / "out.txt"
        body_file.write_text(render_marker(SHA_A, SHA_B), encoding="utf-8")
        code, out, _ = self.run_cli(
            ["parse-marker", "--body-file", str(body_file)], env={"GITHUB_OUTPUT": str(output_file)}
        )
        self.assertEqual(code, 0)
        self.assertIn(f"restore_sha={SHA_A}", out)
        self.assertIn(f"latest_sha={SHA_B}", out)
        self.assertIn(f"restore_sha={SHA_A}", output_file.read_text(encoding="utf-8"))

    def test_parse_marker_without_github_output_still_prints(self):
        body_file = self.root / "body.md"
        body_file.write_text("no marker", encoding="utf-8")
        code, out, _ = self.run_cli(["parse-marker", "--body-file", str(body_file)])
        self.assertEqual(code, 0)
        self.assertIn("restore_sha=", out)

    def test_parse_command_approve(self):
        comment = self.root / "comment.md"
        current = self.root / "cur.json"
        latest = self.root / "latest.json"
        output_file = self.root / "out.txt"
        comment.write_text("/approve", encoding="utf-8")
        current.write_bytes(snapshot_bytes("[U:1:1]"))
        latest.write_bytes(snapshot_bytes("[U:1:1]"))
        code, out, _ = self.run_cli(
            [
                "parse-command",
                "--comment-body-file",
                str(comment),
                "--association",
                "OWNER",
                "--author",
                "maintainer",
                "--current",
                str(current),
                "--latest",
                str(latest),
            ],
            env={"GITHUB_OUTPUT": str(output_file)},
        )
        self.assertEqual(code, 0)
        self.assertIn("decision=approve", out)
        self.assertIn("decision=approve", output_file.read_text(encoding="utf-8"))

    def test_parse_command_rejects_an_empty_snapshot(self):
        comment = self.root / "comment.md"
        current = self.root / "cur.json"
        latest = self.root / "latest.json"
        comment.write_text("/approve", encoding="utf-8")
        current.write_bytes(b'{"players": []}')
        latest.write_bytes(b'{"players": []}')
        code, out, _ = self.run_cli(
            [
                "parse-command",
                "--comment-body-file",
                str(comment),
                "--association",
                "OWNER",
                "--author",
                "maintainer",
                "--current",
                str(current),
                "--latest",
                str(latest),
            ]
        )
        self.assertEqual(code, 0)
        self.assertIn("decision=unreadable_approve", out)
        self.assertIn("no usable SteamIDs", out)

    def test_parse_command_unauthorized(self):
        comment = self.root / "comment.md"
        current = self.root / "cur.json"
        latest = self.root / "latest.json"
        comment.write_text("/restore", encoding="utf-8")
        current.write_bytes(snapshot_bytes("[U:1:1]"))
        latest.write_bytes(snapshot_bytes("[U:1:1]"))
        code, out, _ = self.run_cli(
            [
                "parse-command",
                "--comment-body-file",
                str(comment),
                "--association",
                "NONE",
                "--current",
                str(current),
                "--latest",
                str(latest),
            ]
        )
        self.assertEqual(code, 0)
        self.assertIn("decision=unauthorized", out)

    def test_render_comment_writes_file(self):
        output = self.root / "comment.md"
        code, _, _ = self.run_cli(["render-comment", "--kind", "approved", "--output", str(output)])
        self.assertEqual(code, 0)
        self.assertIn("Approved", output.read_text(encoding="utf-8"))

    def test_render_comment_unknown_kind_fails(self):
        output = self.root / "comment.md"
        code, _, err = self.run_cli(["render-comment", "--kind", "nope", "--output", str(output)])
        self.assertEqual(code, 2)
        self.assertIn("unknown comment kind", err)

    def test_check_manual_restore_true_and_false(self):
        current = self.root / "cur.json"
        restore = self.root / "prev.json"
        output_file = self.root / "out.txt"
        current.write_bytes(snapshot_bytes("[U:1:1]"))
        restore.write_bytes(snapshot_bytes("[U:1:1]"))
        code, out, _ = self.run_cli(
            ["check-manual-restore", "--current", str(current), "--restore", str(restore)],
            env={"GITHUB_OUTPUT": str(output_file)},
        )
        self.assertEqual(code, 0)
        self.assertIn("manual_restore=true", out)
        current.write_bytes(snapshot_bytes("[U:1:2]"))
        code, out, _ = self.run_cli(["check-manual-restore", "--current", str(current), "--restore", str(restore)])
        self.assertEqual(code, 0)
        self.assertIn("manual_restore=false", out)

    def test_check_manual_restore_missing_file_is_false(self):
        restore = self.root / "prev.json"
        restore.write_bytes(snapshot_bytes("[U:1:1]"))
        code, out, _ = self.run_cli(
            ["check-manual-restore", "--current", str(self.root / "missing.json"), "--restore", str(restore)]
        )
        self.assertEqual(code, 0)
        self.assertIn("manual_restore=false", out)

    def test_missing_comment_file_fails(self):
        code, _, err = self.run_cli(
            [
                "parse-command",
                "--comment-body-file",
                str(self.root / "missing.md"),
                "--association",
                "OWNER",
                "--current",
                str(self.root / "a.json"),
                "--latest",
                str(self.root / "b.json"),
            ]
        )
        self.assertEqual(code, 2)
        self.assertIn("cannot read", err)

    def test_github_output_directory_fails(self):
        body_file = self.root / "body.md"
        body_file.write_text(render_marker(SHA_A, SHA_B), encoding="utf-8")
        code, _, err = self.run_cli(
            ["parse-marker", "--body-file", str(body_file)], env={"GITHUB_OUTPUT": str(self.root)}
        )
        self.assertEqual(code, 2)
        self.assertIn("cannot write", err)

    def test_output_to_missing_directory_fails(self):
        output = self.root / "missing" / "body.md"
        code, _, err = self.run_cli(
            [
                "compare",
                "--previous",
                str(self.root / "a.json"),
                "--current",
                str(self.root / "b.json"),
                "--restore-sha",
                SHA_A,
                "--latest-sha",
                SHA_B,
                "--repo",
                "owner/repo",
                "--origin",
                "human",
                "--output",
                str(output),
            ]
        )
        self.assertEqual(code, 2)
        self.assertIn("cannot write", err)

    def test_classify_push_writes_origin(self):
        event_file = self.root / "event.json"
        event_file.write_text(
            json.dumps(
                {
                    "before": SHA_A,
                    "after": SHA_B,
                    "head_commit": {"id": SHA_B},
                    "commits": [
                        {
                            "author": {"name": BOT_AUTHOR_NAME, "email": BOT_AUTHOR_EMAIL},
                            "added": [],
                            "modified": [SNAPSHOT_PATH],
                            "removed": [],
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        code, out, _ = self.run_cli(
            [
                "classify-push",
                "--event-file",
                str(event_file),
                "--snapshot",
                SNAPSHOT_PATH,
                "--before",
                SHA_A,
                "--after",
                SHA_B,
            ],
            env={"GITHUB_OUTPUT": str(self.root / "push-output.txt")},
        )
        self.assertEqual(code, 0)
        self.assertIn("origin=bot", out)
        self.assertIn("origin=bot", (self.root / "push-output.txt").read_text(encoding="utf-8"))

    def test_classify_push_unreadable_payload_fails(self):
        code, _, err = self.run_cli(
            [
                "classify-push",
                "--event-file",
                str(self.root / "missing.json"),
                "--snapshot",
                SNAPSHOT_PATH,
                "--before",
                SHA_A,
                "--after",
                SHA_B,
            ]
        )
        self.assertEqual(code, 2)
        self.assertIn("cannot read", err)

    def test_classify_push_invalid_json_fails(self):
        event_file = self.root / "event.json"
        event_file.write_text("{not json", encoding="utf-8")
        code, _, err = self.run_cli(
            [
                "classify-push",
                "--event-file",
                str(event_file),
                "--snapshot",
                SNAPSHOT_PATH,
                "--before",
                SHA_A,
                "--after",
                SHA_B,
            ]
        )
        self.assertEqual(code, 2)
        self.assertIn("not valid JSON", err)

    def test_select_issue_writes_body_and_outputs(self):
        list_file = self.root / "issues.json"
        list_file.write_text(json.dumps([{"number": 9, "title": ISSUE_TITLE, "body": "the body"}]), encoding="utf-8")
        body_file = self.root / "issue-body.md"
        code, out, _ = self.run_cli(
            ["select-issue", "--list-file", str(list_file), "--output", str(body_file)],
            env={"GITHUB_OUTPUT": str(self.root / "select-output.txt")},
        )
        self.assertEqual(code, 0)
        self.assertIn("found=true", out)
        self.assertIn("issue_number=9", out)
        self.assertEqual(body_file.read_text(encoding="utf-8"), "the body")
        written = (self.root / "select-output.txt").read_text(encoding="utf-8")
        self.assertIn("found=true", written)
        self.assertIn("issue_number=9", written)

    def test_select_issue_rejects_duplicate_default_matches(self):
        list_file = self.root / "issues.json"
        list_file.write_text(
            json.dumps(
                [
                    {"number": 7, "title": ISSUE_TITLE, "body": "old"},
                    {"number": 30, "title": ISSUE_TITLE, "body": "new"},
                ]
            ),
            encoding="utf-8",
        )
        code, _, err = self.run_cli(
            ["select-issue", "--list-file", str(list_file), "--output", str(self.root / "b.md")]
        )
        self.assertEqual(code, 2)
        self.assertIn("multiple snapshot-review issues", err)
        self.assertFalse((self.root / "b.md").exists())

        code, out, _ = self.run_cli(
            [
                "select-issue",
                "--newest",
                "--list-file",
                str(list_file),
                "--output",
                str(self.root / "newest.md"),
            ]
        )
        self.assertEqual(code, 0, err)
        self.assertIn("issue_number=30", out)
        self.assertEqual((self.root / "newest.md").read_text(encoding="utf-8"), "new")

    def test_select_issue_without_a_match(self):
        list_file = self.root / "issues.json"
        list_file.write_text(json.dumps([{"number": 9, "title": "Other", "body": "x"}]), encoding="utf-8")
        code, out, _ = self.run_cli(
            ["select-issue", "--list-file", str(list_file), "--output", str(self.root / "b.md")]
        )
        self.assertEqual(code, 0)
        self.assertIn("found=false", out)
        self.assertFalse((self.root / "b.md").exists())

    def test_verify_body_accepts_repeated_graphql_pages(self):
        body = "Review\n" + render_marker(SHA_A, SHA_B)
        bot = {"login": "github-actions", "__typename": "Bot"}
        first = BodyProvenanceTests._payload(
            body,
            edits=[{"editedAt": "2026-01-01T00:00:00Z", "editor": bot}],
            has_next_page=True,
            end_cursor="cursor-1",
        )
        second = BodyProvenanceTests._payload(
            body,
            edits=[{"editedAt": "2026-01-02T00:00:00Z", "editor": bot}],
        )
        first_file = self.root / "first.json"
        second_file = self.root / "second.json"
        first_file.write_text(json.dumps(first), encoding="utf-8")
        second_file.write_text(json.dumps(second), encoding="utf-8")
        output = self.root / "verified.md"
        code, out, err = self.run_cli(
            [
                "verify-body",
                "--issue-file",
                str(first_file),
                "--issue-file",
                str(second_file),
                "--number",
                "42",
                "--title",
                ISSUE_TITLE,
                "--state",
                "OPEN",
                "--output",
                str(output),
            ]
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(out, "verified=true\n")
        self.assertEqual(output.read_text(encoding="utf-8"), body)

    def test_parse_marker_reports_the_resolution(self):
        body_file = self.root / "body.md"
        body_file.write_text(render_marker(SHA_A, SHA_B, resolved="undone"), encoding="utf-8")
        code, out, _ = self.run_cli(["parse-marker", "--body-file", str(body_file)])
        self.assertEqual(code, 0)
        self.assertIn("resolved=undone", out)

    def test_mark_resolved_writes_a_single_updated_marker(self):
        body_file = self.root / "body.md"
        body_file.write_text("Review body.\n\n" + render_marker(SHA_A, SHA_B) + "\n", encoding="utf-8")
        out_file = self.root / "resolved.md"
        code, _, _ = self.run_cli(
            ["mark-resolved", "--body-file", str(body_file), "--decision", "approved", "--output", str(out_file)]
        )
        self.assertEqual(code, 0)
        written = out_file.read_text(encoding="utf-8")
        self.assertEqual(written.count("snapshot-review:"), 1)
        self.assertEqual(parse_resolved(written), "approved")

    def test_mark_resolved_cli_can_advance_the_latest_sha(self):
        body_file = self.root / "body.md"
        body_file.write_text(render_marker(SHA_A, SHA_B), encoding="utf-8")
        out_file = self.root / "resolved.md"
        code, _, err = self.run_cli(
            [
                "mark-resolved",
                "--body-file",
                str(body_file),
                "--decision",
                "restored",
                "--latest-sha",
                SHA_C,
                "--output",
                str(out_file),
            ]
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(parse_marker(out_file.read_text(encoding="utf-8")), (SHA_A, SHA_C))

    def test_resolution_comment_cli_binds_the_state_marker(self):
        body_file = self.root / "body.md"
        body_file.write_text(render_marker(SHA_A, SHA_B), encoding="utf-8")
        out_file = self.root / "resolution-comment.md"
        code, _, err = self.run_cli(
            [
                "render-resolution-comment",
                "--body-file",
                str(body_file),
                "--decision",
                "approved",
                "--output",
                str(out_file),
            ]
        )
        self.assertEqual(code, 0, err)
        comment = out_file.read_text(encoding="utf-8")
        self.assertEqual(parse_marker(comment), (SHA_A, SHA_B))
        self.assertEqual(parse_resolved(comment), "approved")
        self.assertEqual(
            comment, snapshot_review.render_resolution_comment(body_file.read_text(encoding="utf-8"), "approved")
        )

    def test_parse_marker_verifies_resolution_from_a_timeline(self):
        body = render_marker(SHA_A, SHA_B, resolved="approved")
        body_file = self.root / "body.md"
        body_file.write_text(body, encoding="utf-8")
        timeline_file = self.root / "timeline.json"
        timeline_file.write_text(json.dumps(ResolutionProvenanceTests._events(body)), encoding="utf-8")
        code, out, err = self.run_cli(
            ["parse-marker", "--body-file", str(body_file), "--timeline-file", str(timeline_file)]
        )
        self.assertEqual(code, 0, err)
        self.assertIn("resolved=approved", out)
        edited_file = self.root / "edited.md"
        edited_file.write_text(render_marker(SHA_C, SHA_B, resolved="approved"), encoding="utf-8")
        code, out, err = self.run_cli(
            ["parse-marker", "--body-file", str(edited_file), "--timeline-file", str(timeline_file)]
        )
        self.assertEqual(code, 0, err)
        self.assertIn("resolved=\n", out)

    def test_resolution_filter_requires_timeline_evidence(self):
        list_file = self.root / "issues.json"
        body = render_marker(SHA_A, SHA_B, resolved="approved")
        list_file.write_text(
            json.dumps([{"number": 9, "title": ISSUE_TITLE, "body": body, "author": BOT_AUTHOR_NAME}]),
            encoding="utf-8",
        )
        code, _, err = self.run_cli(
            ["select-issue", "--resolved-only", "--list-file", str(list_file), "--output", str(self.root / "out.md")]
        )
        self.assertEqual(code, 2)
        self.assertIn("timeline", err)
        timeline_dir = self.root / "timelines"
        timeline_dir.mkdir()
        code, out, err = self.run_cli(
            [
                "select-issue",
                "--resolved-only",
                "--timeline-dir",
                str(timeline_dir),
                "--list-file",
                str(list_file),
                "--output",
                str(self.root / "out.md"),
            ]
        )
        self.assertEqual(code, 0, err)
        self.assertIn("found=false", out)

    def test_mark_resolved_rejects_an_unknown_decision(self):
        body_file = self.root / "body.md"
        body_file.write_text(render_marker(SHA_A, SHA_B), encoding="utf-8")
        code, _, err = self.run_cli(
            ["mark-resolved", "--body-file", str(body_file), "--decision", "nope", "--output", str(self.root / "o.md")]
        )
        self.assertEqual(code, 2)
        self.assertIn("unknown review resolution", err)

    def test_select_issue_unresolved_only_flag(self):
        decided = "<!-- snapshot-review: restore-sha=" + SHA_A + " latest-sha=" + SHA_B + " resolved=approved -->"
        pending = "<!-- snapshot-review: restore-sha=" + SHA_C + " latest-sha=" + SHA_B + " -->"
        list_file = self.root / "issues.json"
        list_file.write_text(
            json.dumps(
                [
                    {"number": 3, "title": ISSUE_TITLE, "body": pending},
                    {"number": 77, "title": ISSUE_TITLE, "body": decided},
                ]
            ),
            encoding="utf-8",
        )
        timeline_dir = self.root / "timelines"
        timeline_dir.mkdir()
        (timeline_dir / "3.json").write_text("[]", encoding="utf-8")
        (timeline_dir / "77.json").write_text(json.dumps(ResolutionProvenanceTests._events(decided)), encoding="utf-8")
        out_file = self.root / "picked.md"
        code, out, _ = self.run_cli(
            [
                "select-issue",
                "--newest",
                "--unresolved-only",
                "--timeline-dir",
                str(timeline_dir),
                "--list-file",
                str(list_file),
                "--output",
                str(out_file),
            ]
        )
        self.assertEqual(code, 0)
        self.assertIn("issue_number=3", out)

    def test_select_issue_newest_flag(self):
        list_file = self.root / "issues.json"
        list_file.write_text(
            json.dumps(
                [
                    {"number": 4, "title": ISSUE_TITLE, "body": render_marker(SHA_A, SHA_B)},
                    {"number": 88, "title": ISSUE_TITLE, "body": render_marker(SHA_C, SHA_B)},
                ]
            ),
            encoding="utf-8",
        )
        out_file = self.root / "body.md"
        code, out, _ = self.run_cli(
            ["select-issue", "--newest", "--list-file", str(list_file), "--output", str(out_file)]
        )
        self.assertEqual(code, 0)
        self.assertIn("issue_number=88", out)

    def test_compare_accepts_the_snapshot_path(self):
        prev = self.root / "prev.json"
        cur = self.root / "cur.json"
        prev.write_text('{"players": ["[U:1:1]"]}', encoding="utf-8")
        cur.write_text('{"players": ["[U:1:2]"]}', encoding="utf-8")
        out_file = self.root / "body.md"
        code, _, err = self.run_cli(
            [
                "compare",
                "--previous",
                str(prev),
                "--current",
                str(cur),
                "--restore-sha",
                SHA_A,
                "--latest-sha",
                SHA_B,
                "--repo",
                "owner/repo",
                "--origin",
                "human",
                "--snapshot",
                "snapshot/players.json",
                "--output",
                str(out_file),
            ]
        )
        self.assertEqual(code, 0, err)
        self.assertIn("File that changed: `snapshot/players.json`", out_file.read_text(encoding="utf-8"))

    def test_select_issue_malformed_list_fails(self):
        list_file = self.root / "issues.json"
        list_file.write_text(json.dumps({"number": 9}), encoding="utf-8")
        code, _, err = self.run_cli(
            ["select-issue", "--list-file", str(list_file), "--output", str(self.root / "b.md")]
        )
        self.assertEqual(code, 2)
        self.assertIn("not a JSON array", err)

    def test_parse_marker_rejects_a_non_utf8_body(self):
        body_file = self.root / "body.md"
        body_file.write_bytes(b"\xff\xfe not utf-8")
        code, _, err = self.run_cli(["parse-marker", "--body-file", str(body_file)])
        self.assertEqual(code, 2)
        self.assertIn("cannot read", err)
        self.assertIn("not valid UTF-8", err)

    def test_interrupt_is_reported_not_raised(self):
        body_file = self.root / "body.md"
        body_file.write_text(render_marker(SHA_A, SHA_B), encoding="utf-8")
        argv = ["parse-marker", "--body-file", str(body_file)]
        with mock.patch.object(snapshot_review, "parse_marker", side_effect=KeyboardInterrupt):
            code, _, err = self.run_cli(argv)
        self.assertEqual(code, 130)
        self.assertIn("interrupted", err)

    def test_unexpected_os_error_is_reported(self):
        list_file = self.root / "issues.json"
        list_file.write_text("[]", encoding="utf-8")
        with mock.patch.object(snapshot_review, "select_issue", side_effect=OSError("disk gone")):
            code, _, err = self.run_cli(
                ["select-issue", "--list-file", str(list_file), "--output", str(self.root / "b.md")]
            )
        self.assertEqual(code, 2)
        self.assertIn("disk gone", err)

    def test_unknown_subcommand_exits_with_usage_error(self):
        with self.assertRaises(SystemExit) as caught, contextlib.redirect_stderr(io.StringIO()):
            main(["nope"])
        self.assertEqual(caught.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
