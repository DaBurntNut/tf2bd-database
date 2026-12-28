"""Tests for the push path that asks git, not the event payload, who changed the snapshot.

These build real git repositories in temporary directories, so the history the
helper reads is the history git would report. ``collect_git_evidence`` runs git in
the current directory, as the workflow does, so each repository test runs inside it.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import unittest
from unittest import mock

from _support import TempDirTestCase

import snapshot_review
from snapshot_review import (
    BOT_AUTHOR_EMAIL,
    BOT_AUTHOR_NAME,
    ORIGIN_BOT,
    ORIGIN_HUMAN,
    ORIGIN_UNVERIFIABLE,
    classify_push_from_evidence,
    collect_git_evidence,
    main,
)
from sources import SyncError

SNAPSHOT = "snapshot/playerlist.vorobey-hackerpolice.json"
HUMAN = ("Maintainer", "maintainer@example.com")
BOT = (BOT_AUTHOR_NAME, BOT_AUTHOR_EMAIL)
MISSING_SHA = "d" * 40


def git(*args: str, identity: tuple[str, str] = HUMAN) -> str:
    env = dict(os.environ)
    name, email = identity
    env.update(GIT_AUTHOR_NAME=name, GIT_AUTHOR_EMAIL=email, GIT_COMMITTER_NAME=name, GIT_COMMITTER_EMAIL=email)
    result = subprocess.run(
        ["git", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", *args],
        check=True,
        capture_output=True,
        encoding="utf-8",
        env=env,
    )
    return result.stdout.strip()


class GitRepoTestCase(TempDirTestCase):
    """A fresh repository in ``self.repo``, entered for the duration of the test."""

    def setUp(self):
        super().setUp()
        self.repo = self.root / "repo"
        self.repo.mkdir()
        previous = os.getcwd()
        os.chdir(self.repo)
        # Registered after the temporary directory, so it runs first and the
        # directory can be removed.
        self.addCleanup(os.chdir, previous)
        git("init", "-q")

    def commit(self, path: str, text: str, *, identity: tuple[str, str] = HUMAN) -> str:
        target = self.repo / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
        git("add", path)
        git("commit", "-q", "-m", f"edit {path}", identity=identity)
        return git("rev-parse", "HEAD")

    def bot_commit(self, path: str, text: str) -> str:
        return self.commit(path, text, identity=BOT)


class CollectGitEvidenceTests(GitRepoTestCase):
    def test_a_push_lists_every_commit_and_the_authors_of_the_snapshot_commits(self):
        base = self.commit("notes.txt", "base\n")
        human = self.commit(SNAPSHOT, '{"players": []}\n')
        self.commit("other.txt", "unrelated\n")
        bot = self.bot_commit(SNAPSHOT, '{"players": [{"steamid": "1"}]}\n')

        evidence = collect_git_evidence(before=base, after=bot, snapshot_path=SNAPSHOT)

        self.assertEqual(evidence["commits"], 3)
        self.assertEqual(evidence["merges_touching"], 0)
        # Newest first, as git lists them; each entry names its author.
        self.assertEqual(
            evidence["touching"],
            [
                {"sha": bot, "name": BOT_AUTHOR_NAME, "email": BOT_AUTHOR_EMAIL},
                {"sha": human, "name": HUMAN[0], "email": HUMAN[1]},
            ],
        )

    def test_a_push_that_leaves_the_snapshot_alone_names_no_commit(self):
        base = self.commit(SNAPSHOT, "{}\n")
        after = self.commit("other.txt", "unrelated\n")

        evidence = collect_git_evidence(before=base, after=after, snapshot_path=SNAPSHOT)

        self.assertEqual(evidence, {"commits": 1, "merges_touching": 0, "touching": []})

    def test_a_rewritten_history_is_refused_rather_than_read(self):
        base = self.commit("notes.txt", "base\n")
        old_tip = self.commit(SNAPSHOT, "{}\n")
        git("reset", "-q", "--hard", base)
        new_tip = self.commit(SNAPSHOT, '{"players": []}\n')

        with self.assertRaisesRegex(SyncError, "rewrote history"):
            collect_git_evidence(before=old_tip, after=new_tip, snapshot_path=SNAPSHOT)

    def test_an_end_git_does_not_have_is_refused(self):
        base = self.commit("notes.txt", "base\n")

        with self.assertRaisesRegex(SyncError, "could not compare"):
            collect_git_evidence(before=MISSING_SHA, after=base, snapshot_path=SNAPSHOT)

    def test_a_value_that_is_not_a_full_sha_is_refused_before_git_runs(self):
        with (
            mock.patch.object(snapshot_review.subprocess, "run") as run,
            self.assertRaisesRegex(SyncError, "not full commit SHAs"),
        ):
            collect_git_evidence(before="main", after="a" * 40, snapshot_path=SNAPSHOT)
        run.assert_not_called()

    def test_a_merge_that_changes_the_snapshot_is_reported_as_a_merge(self):
        base = self.commit("notes.txt", "base\n")
        git("checkout", "-q", "-b", "side")
        side_change = self.commit(SNAPSHOT, '{"players": [{"steamid": "2"}]}\n')
        git("checkout", "-q", "-")
        self.commit("other.txt", "main line\n")
        git("merge", "-q", "--no-ff", "-m", "merge side", "side")
        merged = git("rev-parse", "HEAD")

        evidence = collect_git_evidence(before=base, after=merged, snapshot_path=SNAPSHOT)

        self.assertEqual(evidence["merges_touching"], 1)
        self.assertEqual([entry["sha"] for entry in evidence["touching"]], [side_change])
        origin, reason = classify_push_from_evidence(evidence)
        self.assertEqual(origin, ORIGIN_UNVERIFIABLE)
        self.assertIn("merge commit changed the snapshot", reason)

    def test_a_push_longer_than_the_payload_cap_still_names_its_first_commit(self):
        # GitHub's payload lists at most 2048 commits. Here the first commit is a
        # human edit, and the last is a bot commit. A list cut to the newest 2048
        # would show only the bot commit and wrongly read the change as the bot's.
        commits = 2050
        author = {"bot": BOT, "human": HUMAN}
        lines = [
            "commit refs/heads/main\nmark :1\n"
            f"author {HUMAN[0]} <{HUMAN[1]}> 1700000000 +0000\n"
            f"committer {HUMAN[0]} <{HUMAN[1]}> 1700000000 +0000\n"
            "data 5\nbase\n"
            "M 100644 inline notes.txt\ndata 5\nbase\n"
        ]
        for index in range(1, commits + 1):
            who = author["bot" if index == commits else "human"]
            touches_snapshot = index in (1, commits)
            path = SNAPSHOT if touches_snapshot else "other.txt"
            body = f'{{"players": [{index}]}}\n' if touches_snapshot else f"other {index}\n"
            message = f"commit {index}\n"
            lines.append(
                f"commit refs/heads/main\nmark :{index + 1}\n"
                f"author {who[0]} <{who[1]}> 1700000000 +0000\n"
                f"committer {who[0]} <{who[1]}> 1700000000 +0000\n"
                f"data {len(message)}\n{message}"
                f"from :{index}\n"
                f"M 100644 inline {path}\ndata {len(body)}\n{body}"
            )
        subprocess.run(
            ["git", "fast-import", "--quiet"],
            input="".join(lines),
            encoding="utf-8",
            check=True,
            capture_output=True,
        )
        base = git("rev-list", "--max-parents=0", "refs/heads/main")
        tip = git("rev-parse", "refs/heads/main")

        evidence = collect_git_evidence(before=base, after=tip, snapshot_path=SNAPSHOT)

        self.assertEqual(evidence["commits"], commits)
        self.assertEqual([entry["name"] for entry in evidence["touching"]], [BOT_AUTHOR_NAME, HUMAN[0]])
        origin, _ = classify_push_from_evidence(evidence)
        self.assertEqual(origin, ORIGIN_HUMAN)


class ClassifyPushFromEvidenceTests(unittest.TestCase):
    @staticmethod
    def entry(name: str = BOT_AUTHOR_NAME, email: str = BOT_AUTHOR_EMAIL, sha: str = "a" * 40) -> dict[str, str]:
        return {"sha": sha, "name": name, "email": email}

    def test_only_bot_commits_make_the_change_bot(self):
        origin, reason = classify_push_from_evidence(
            {"commits": 2, "merges_touching": 0, "touching": [self.entry(), self.entry(sha="b" * 40)]}
        )
        self.assertEqual((origin, reason), (ORIGIN_BOT, ""))

    def test_one_human_commit_among_bot_commits_makes_the_change_human(self):
        origin, reason = classify_push_from_evidence(
            {
                "commits": 3,
                "merges_touching": 0,
                "touching": [self.entry(), self.entry(name="Maintainer", email="m@example.com")],
            }
        )
        self.assertEqual((origin, reason), (ORIGIN_HUMAN, ""))

    def test_a_bot_name_with_another_email_is_not_the_bot(self):
        origin, _ = classify_push_from_evidence(
            {"commits": 1, "merges_touching": 0, "touching": [self.entry(email="impostor@example.com")]}
        )
        self.assertEqual(origin, ORIGIN_HUMAN)

    def test_a_push_with_no_commits_is_unverifiable(self):
        origin, reason = classify_push_from_evidence({"commits": 0, "merges_touching": 0, "touching": []})
        self.assertEqual(origin, ORIGIN_UNVERIFIABLE)
        self.assertEqual(reason, "the push holds no commits")

    def test_a_merge_that_changed_the_snapshot_is_unverifiable(self):
        origin, reason = classify_push_from_evidence({"commits": 4, "merges_touching": 1, "touching": [self.entry()]})
        self.assertEqual(origin, ORIGIN_UNVERIFIABLE)
        self.assertIn("merge commit changed the snapshot file", reason)

    def test_a_snapshot_change_that_no_commit_made_is_unverifiable(self):
        origin, reason = classify_push_from_evidence({"commits": 2, "merges_touching": 0, "touching": []})
        self.assertEqual(origin, ORIGIN_UNVERIFIABLE)
        self.assertIn("but no commit in it did", reason)

    def test_a_commit_without_an_author_identity_is_unverifiable(self):
        origin, reason = classify_push_from_evidence(
            {"commits": 1, "merges_touching": 0, "touching": [self.entry(name="", sha="c" * 40)]}
        )
        self.assertEqual(origin, ORIGIN_UNVERIFIABLE)
        self.assertEqual(reason, "commit ccccccc changed the snapshot without an author identity")

    def test_a_list_longer_than_the_commit_count_is_refused(self):
        with self.assertRaisesRegex(SyncError, "more touching commits than the push holds"):
            classify_push_from_evidence({"commits": 1, "merges_touching": 0, "touching": [self.entry(), self.entry()]})

    def test_malformed_evidence_is_refused(self):
        cases = [
            ([], "not a JSON object"),
            ({"merges_touching": 0, "touching": []}, "no valid commit count"),
            ({"commits": True, "merges_touching": 0, "touching": []}, "no valid commit count"),
            ({"commits": -1, "merges_touching": 0, "touching": []}, "no valid commit count"),
            ({"commits": 1, "touching": []}, "no valid merge count"),
            ({"commits": 1, "merges_touching": 0, "touching": "x"}, "no list of touching commits"),
            ({"commits": 1, "merges_touching": 0, "touching": ["x"]}, "not an object"),
            (
                {"commits": 1, "merges_touching": 0, "touching": [{"sha": 1, "name": "a", "email": "b"}]},
                "string fields",
            ),
        ]
        for evidence, message in cases:
            with self.subTest(evidence=evidence), self.assertRaisesRegex(SyncError, message):
                classify_push_from_evidence(evidence)


class PushEvidenceCliTests(GitRepoTestCase):
    def run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = main(argv)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_git_evidence_prints_the_json_that_classify_push_reads(self):
        base = self.commit("notes.txt", "base\n")
        human = self.commit(SNAPSHOT, "{}\n")

        code, out, _ = self.run_cli(["git-evidence", "--snapshot", SNAPSHOT, "--before", base, "--after", human])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["commits"], 1)
        evidence_file = self.root / "evidence.json"
        evidence_file.write_text(out, encoding="utf-8")

        code, out, _ = self.run_cli(["classify-push", "--git-evidence", str(evidence_file)])
        self.assertEqual(code, 0)
        self.assertEqual(out.splitlines()[0], "origin=human")

    def test_git_evidence_failure_exits_non_zero_with_the_reason(self):
        code, _, err = self.run_cli(
            ["git-evidence", "--snapshot", SNAPSHOT, "--before", MISSING_SHA, "--after", MISSING_SHA]
        )
        self.assertEqual(code, 2)
        self.assertIn("could not compare", err)

    def test_classify_push_with_neither_source_is_refused(self):
        code, _, err = self.run_cli(["classify-push"])
        self.assertEqual(code, 2)
        self.assertIn("needs --git-evidence or --event-file", err)

    def test_classify_push_event_file_path_still_needs_its_arguments(self):
        event = self.root / "event.json"
        event.write_text("{}", encoding="utf-8")
        code, _, err = self.run_cli(["classify-push", "--event-file", str(event)])
        self.assertEqual(code, 2)
        self.assertIn("needs --snapshot, --before, and --after", err)


if __name__ == "__main__":
    unittest.main()
