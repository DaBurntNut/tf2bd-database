#!/usr/bin/env python3
"""Review a snapshot change that arrived outside a verified bot update.

When the saved snapshot changes on the default branch without a verified
bot update, the workflow pauses the sync, opens (or updates) one review
issue, and closes any open bot sync pull request. The issue compares the
previously accepted snapshot (the restore point, kept from before the first
manual edit) with the latest edited snapshot. A maintainer replies with
``/restore`` to restore the previous snapshot or ``/approve`` to accept the
edited snapshot; both run a fresh sync afterward. If the snapshot changes
again, the same issue is updated and the restore point is kept. If the
snapshot exactly matches the restore point again, the edit was undone and
the bot resumes.

A human edit to the Garou database alone does not open this issue; the bot
uses the edited database on its next proposal. When the origin of a change
cannot be verified, the issue says so instead of claiming a human made it.

Usage:
    python3 scripts/snapshot_review.py compare --previous prev.json --current cur.json \
        --restore-sha <sha> --latest-sha <sha> --repo owner/repo \
        --origin human --output issue-body.md
    python3 scripts/snapshot_review.py parse-marker --body-file issue-body.md
    python3 scripts/snapshot_review.py verify-body --issue-file issue.json --number 42 \
        --title 'Snapshot changed — review required' --state OPEN --output verified-body.md
    python3 scripts/snapshot_review.py parse-command --comment-body-file comment.md \
        --association OWNER --current cur.json --latest latest.json
    python3 scripts/snapshot_review.py render-comment --kind approved --output comment.md
    python3 scripts/snapshot_review.py check-manual-restore --current cur.json --restore prev.json
    python3 scripts/snapshot_review.py issue-title

Exit codes: 0 = success; 2 = handled failure (bad input or I/O error);
   130 = interrupted before the work finished.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import logging
import os
import re
import subprocess  # nosec B404 - git runs with fixed arguments and no shell
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import TextIO

from playerlist import (
    MAX_FILE_BYTES,
    _open_regular_file_descriptor,
    display_path,
    error_reason,
    no_surrogates,
    not_a_json_object_message,
    read_bounded_regular_file,
    read_error_message,
    size_limit_message,
    strict_json_loads,
    write_error_message,
)
from report import diagnostic_code
from sources import (
    HackerpoliceIndex,
    SyncError,
    added_steamids,
    redact_urls_in_text,
    removed_steamids,
)

__all__ = [
    "AUTHORIZED_ASSOCIATIONS",
    "BOT_AUTHOR_EMAIL",
    "BOT_AUTHOR_NAME",
    "ISSUE_TITLE",
    "MAX_SNAPSHOT_BYTES",
    "ORIGIN_BOT",
    "ORIGIN_HUMAN",
    "ORIGIN_UNVERIFIABLE",
    "RESOLUTIONS",
    "SnapshotDiff",
    "SnapshotParse",
    "build_parser",
    "bytes_equal",
    "classify_command",
    "classify_push",
    "classify_push_from_evidence",
    "collect_git_evidence",
    "compare_snapshots",
    "is_approvable",
    "is_authorized",
    "is_readable",
    "main",
    "mark_resolved",
    "parse_commands",
    "parse_instructions",
    "parse_marker",
    "parse_resolved",
    "parse_snapshot_bytes",
    "render_comment",
    "render_issue_body",
    "render_marker",
    "render_resolution_comment",
    "select_issue",
    "validate_review_list",
    "validate_sha",
    "verified_resolution",
    "verify_issue_body",
    "verify_issue_body_pages",
]

LOGGER = logging.getLogger("snapshot_review")

ISSUE_TITLE = "Snapshot changed — review required"

# The identity the workflow's publishing steps configure for bot commits. A push
# whose snapshot-touching commits all carry this identity is a verified bot
# update; anything else needs maintainer review.
BOT_AUTHOR_NAME = "github-actions[bot]"
BOT_AUTHOR_EMAIL = "41898282+github-actions[bot]@users.noreply.github.com"
# GraphQL reports the Actions bot without the REST ``[bot]`` suffix. Both
# spellings are accepted only together with GraphQL's ``Bot`` typename; a
# different bot or a user account is not provenance for an editable body.
BOT_GRAPHQL_AUTHOR_NAME = "github-actions"
BOT_ACTOR_LOGINS = frozenset({BOT_AUTHOR_NAME, BOT_GRAPHQL_AUTHOR_NAME})

# Origins returned by classify_push for one push's snapshot change.
ORIGIN_BOT = "bot"
ORIGIN_HUMAN = "human"
ORIGIN_UNVERIFIABLE = "unverifiable"

# GitHub author associations that may use /restore and /approve: the repository
# owner only. This is a deliberate maintainer decision, recorded in commit 58f5a81
# (committed 2026-12-13).
# Members, collaborators, and bot accounts are refused on purpose, so a review
# stays paused until the owner acts. The accepted cost: if the owner is unavailable,
# nobody else can resolve a review and the pause continues. Do not widen this set
# to restore the earlier OWNER, MEMBER, and COLLABORATOR rule.
AUTHORIZED_ASSOCIATIONS = frozenset({"OWNER"})

# GitHub's push webhook documents its commits array as holding at most 2048
# commits ("The array includes a maximum of 2048 commits"; see
# https://docs.github.com/en/webhooks/webhook-events-and-payloads#push). The
# payload has no total-count field, so a list of that length may be cut short
# and cannot prove who made the commits it leaves out. The payload path
# (classify_push_detail) therefore refuses a list of that length. The workflow's
# push path no longer reads the list: it asks git for every commit in the push
# (collect_git_evidence). The payload path remains only for the snapshot-history
# check, whose payload holds a single commit.
MAX_PUSH_COMMITS = 2048

# Bound the snapshot bytes this helper will parse. Kept as a module alias so a
# test can exercise the oversized path without writing a 64 MiB file.
MAX_SNAPSHOT_BYTES = MAX_FILE_BYTES

_SHA_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$", re.ASCII)
# GitHub sends an all-zero SHA as the missing end of a branch creation or
# deletion. It has commit-shaped hex, but it is not a commit to fetch or compare.
_NULL_SHA_RE = re.compile(r"^(?:0{40}|0{64})$", re.ASCII)
_MARKER_RE = re.compile(
    r"<!--\s*snapshot-review:\s*restore-sha=([0-9a-f]*)\s+latest-sha=([0-9a-f]*)"
    r"(?:\s+resolved=([a-z-]*))?\s*-->",
    re.ASCII,
)
# Decisions that resolve a review. A closed issue whose marker names one of these
# was ended by the bot acting on a decision (a maintainer command, or an exact
# manual restore that the bot recorded as "undone"), so a later run must not
# reopen it. A closed issue without one was ended by hand and does not count.
RESOLUTIONS = frozenset({"approved", "restored", "undone"})
# Commands are read two ways. A *mention* may appear anywhere on an unquoted
# line and is only used to notice ambiguity, so `/restore and /approve` in one
# sentence still asks for a single choice. An *instruction* is a command that is
# the only text on its line, apart from surrounding whitespace, so prose like
# "let's not /restore yet" can never rewrite the default branch. Markdown
# emphasis, list markers, and quote marks are not stripped: "**/restore**",
# "- /restore", and "> /restore" are not instructions. A `>` line is ignored
# entirely for mentions too, since quoting the bot's own "reply /restore" text
# back is not a decision. The patterns also use re.ASCII, so a look-alike command
# that swaps a Latin letter for a Cyrillic one matches neither a mention nor an
# instruction.
_COMMAND_PATTERNS: dict[str, re.Pattern[str]] = {
    # The lookbehind keeps a path or word from naming a command: a comment about
    # "docs/restore.md" must not be read as mentioning `/restore`.
    "restore": re.compile(r"(?<![A-Za-z0-9_./-])/restore\b", re.IGNORECASE | re.ASCII),
    "approve": re.compile(r"(?<![A-Za-z0-9_./-])/approve\b", re.IGNORECASE | re.ASCII),
}
_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", re.ASCII)

# Command decisions written to GITHUB_OUTPUT by the parse-command subcommand.
DECISION_APPROVE = "approve"
DECISION_RESTORE = "restore"
DECISION_NO_COMMAND = "no_command"
DECISION_UNAUTHORIZED = "unauthorized"
DECISION_BOTH = "both"
DECISION_STALE = "stale"
DECISION_UNREADABLE_APPROVE = "unreadable_approve"
# A comment that names a command without issuing it, such as "/restore please".
DECISION_NOT_ALONE = "not_alone"

# Hidden marker appended to every comment the bot renders. A comment carrying it
# is never read as a command, so the bot's own replies cannot trigger another reply.
BOT_REPLY_MARKER = "<!-- snapshot-review-bot-reply -->"

_ONE_COMMAND_SENTENCE = "Put one command on a line of its own; a comment that only mentions a command does nothing."


@dataclass(frozen=True)
class SnapshotParse:
    """Parse result for one snapshot byte string."""

    index: HackerpoliceIndex | None
    error: str | None
    # Short phrase after "the previous snapshot" or "the latest snapshot" that
    # says why the file could not be read, for example "is not valid JSON
    # (line 1, column 1)". ``None`` when the snapshot was read.
    reason: str | None = None


@dataclass(frozen=True)
class SnapshotDiff:
    """Difference between a previous and a current snapshot."""

    previous: SnapshotParse
    current: SnapshotParse
    added: tuple[str, ...]
    removed: tuple[str, ...]


@dataclass(frozen=True)
class CommandDecision:
    """Outcome of classifying one issue comment."""

    decision: str
    has_restore: bool
    has_approve: bool
    error: str | None = None


def _one_line(value: str) -> str:
    """Return a bounded one-line display string for a parse error."""
    return " ".join(no_surrogates(redact_urls_in_text(value)).splitlines())[:500]


def validate_sha(value: str) -> bool:
    """Return whether ``value`` is a full, nonzero lowercase commit SHA."""
    # ``$`` can match before a final newline; fullmatch rejects that malformed input.
    # An all-zero ID is GitHub's missing-commit sentinel, not a commit to read.
    return _SHA_RE.fullmatch(value) is not None and _NULL_SHA_RE.fullmatch(value) is None


def is_null_sha(value: str) -> bool:
    """Return whether ``value`` is the all-zero SHA that stands for a missing commit.

    GitHub reports it as ``before`` when a push creates a branch and as ``after``
    when a push deletes one. Neither event gives a real before and after pair of
    commits to compare, so no origin can be attributed to it.
    """
    return _NULL_SHA_RE.fullmatch(value) is not None


# The reason a snapshot file is absent. The previous snapshot phrases it as "does not
# exist at the restore point"; the latest snapshot keeps the plain reason.
MISSING_SNAPSHOT_REASON = "could not be found"


def parse_snapshot_bytes(data: bytes | None, label: str) -> SnapshotParse:
    """Parse snapshot bytes into an index, or return a readable error.

    ``label`` names the snapshot in error messages (for example, "the
    previous snapshot"). A ``None`` input means the file was missing. The
    returned error is plain text; rendering sanitizes it for Markdown.
    """
    if data is None:
        return SnapshotParse(index=None, error=f"{label} is missing", reason=MISSING_SNAPSHOT_REASON)
    if len(data) > MAX_SNAPSHOT_BYTES:
        # Report it as an unreadable snapshot instead of failing the step that
        # renders the review, so the maintainer still gets a review issue. Which
        # commands that issue offers depends on which side is unreadable: an
        # unreadable latest snapshot withholds `/approve`, and an unreadable
        # previous snapshot withholds `/restore`.
        return SnapshotParse(
            index=None,
            error=size_limit_message(label, MAX_SNAPSHOT_BYTES),
            reason=f"is larger than the {MAX_SNAPSHOT_BYTES:,}-byte size limit",
        )
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        return SnapshotParse(
            index=None,
            error=f"{label} is not valid UTF-8: {exc.reason} at byte {exc.start:,}",
            reason="is not valid UTF-8 text",
        )
    try:
        document = strict_json_loads(text)
    except (RecursionError, ValueError) as exc:
        detail = _one_line(str(exc))
        reason = "is nested too deeply" if isinstance(exc, RecursionError) else "is not valid JSON"
        if isinstance(exc, json.JSONDecodeError):
            reason = f"is not valid JSON (line {exc.lineno}, column {exc.colno})"
        if "duplicate key " in detail:
            # The rejection quotes a key from the file. The name is not needed to
            # review the change, so report the failure without echoing that text.
            detail = "a key repeats in the same JSON object; the key name is not shown"
            reason = "repeats a key in the same object"
        return SnapshotParse(
            index=None,
            error=(f"{label} is not valid JSON: {detail}. Parsing stops at the first problem, so there may be others."),
            reason=reason,
        )
    if not isinstance(document, dict):
        return SnapshotParse(index=None, error=not_a_json_object_message(label), reason="is not a JSON object")
    try:
        index = HackerpoliceIndex.build(document, what=label)
    except SyncError as exc:
        return SnapshotParse(index=None, error=_one_line(str(exc)), reason="has no 'players' array")
    return SnapshotParse(index=index, error=None)


def compare_snapshots(previous_bytes: bytes | None, current_bytes: bytes | None) -> SnapshotDiff:
    """Compare two snapshot byte strings by usable SteamID.

    Added and removed sets are empty unless both snapshots parse. Unusable
    rows are counted inside each index; they do not veto the diff.
    """
    previous = parse_snapshot_bytes(previous_bytes, "the previous snapshot")
    current = parse_snapshot_bytes(current_bytes, "the latest snapshot")
    added: tuple[str, ...] = ()
    removed: tuple[str, ...] = ()
    if previous.index is not None and current.index is not None:
        added = tuple(sorted(added_steamids(previous.index, current.index)))
        removed = tuple(sorted(removed_steamids(previous.index, current.index)))
    return SnapshotDiff(previous=previous, current=current, added=added, removed=removed)


def is_readable(data: bytes | None) -> tuple[bool, str | None]:
    """Return whether snapshot bytes parse, with the error when they do not."""
    parsed = parse_snapshot_bytes(data, "the latest snapshot")
    return (parsed.index is not None, parsed.error)


def _approval_ready(parsed: SnapshotParse) -> bool:
    """Return whether a parsed snapshot has at least one usable player ID."""
    return parsed.index is not None and bool(parsed.index.by_steamid)


def _approval_reason(parsed: SnapshotParse) -> str:
    """Return the reason a snapshot cannot be approved."""
    if parsed.index is not None and not parsed.index.by_steamid:
        return "contains no usable SteamIDs"
    return parsed.reason or "cannot be read"


def is_approvable(data: bytes | None) -> tuple[bool, str | None]:
    """Return whether snapshot bytes are readable and safe to approve.

    Structural readability alone is not enough: an empty array or a document
    whose rows all have unusable IDs has no player baseline to accept.
    """
    parsed = parse_snapshot_bytes(data, "the latest snapshot")
    if _approval_ready(parsed):
        return True, None
    if parsed.index is None:
        return False, parsed.error
    return False, f"the latest snapshot {_approval_reason(parsed)}"


def bytes_equal(first: bytes | None, second: bytes | None) -> bool:
    """Return whether two snapshot byte strings match exactly.

    A missing file never matches, so a deleted snapshot is not mistaken
    for a manual restore.
    """
    return first is not None and second is not None and first == second


def _is_bot_author(commit: object) -> bool | None:
    """Return whether one event commit carries the bot identity.

    ``None`` means the commit record is too incomplete to judge, so the
    caller must treat the push origin as unverifiable instead of guessing.
    """
    if not isinstance(commit, Mapping):
        return None
    author = commit.get("author")
    if not isinstance(author, Mapping):
        return None
    name = author.get("name")
    email = author.get("email")
    if not isinstance(name, str) or not isinstance(email, str):
        return None
    return name == BOT_AUTHOR_NAME and email == BOT_AUTHOR_EMAIL


def _commit_touches(commit: object, snapshot_path: str) -> bool | None:
    """Return whether one event commit lists the snapshot among its files.

    ``None`` means the record lacks the file lists needed to judge.
    """
    if not isinstance(commit, Mapping):
        return None
    touched = False
    for key in ("added", "modified", "removed"):
        files = commit.get(key)
        if files is None:
            return None
        if not isinstance(files, list):
            return None
        if any(isinstance(entry, str) and entry == snapshot_path for entry in files):
            touched = True
    return touched


def classify_push_detail(
    payload: object,
    *,
    snapshot_path: str,
    before: str,
    after: str,
    snapshot_in_push: bool | None = None,
) -> tuple[str, str]:
    """Return one push's snapshot origin and why it could not be attributed.

    The origin follows ``classify_push`` exactly. The reason is a short sentence
    naming the check that stopped attribution, and it is empty whenever the
    origin is not ``unverifiable``. It exists because the workflow has to tell a
    maintainer which proof was missing: the run log that held the details may
    never be opened, and the review issue is the only durable record.

    ``snapshot_in_push`` is an optional git answer to "did this push change the snapshot
    file". The sync workflow passes none (its push path reads git's full history through
    ``classify_push_from_evidence``), and ``None`` means no such answer was supplied. Commit
    records in the event payload can lack file lists, which leaves a push unattributed by
    the payload alone. When git supplies the answer and the push holds exactly one commit,
    that commit's author is the author of the change, so attribution proceeds. With several
    commits it does not: only the payload's own per-commit file lists can show which commit
    made the change, so an unlisted multi-commit push stays unverifiable and says so.
    """
    if not isinstance(payload, Mapping):
        return ORIGIN_UNVERIFIABLE, "the push payload is not a JSON object"
    # A branch creation can carry a commit list that looks exactly like a bot
    # update, and a deletion has no commit on the after side. Neither gives a
    # before and after pair to compare, so the push proves nothing.
    if is_null_sha(before) or is_null_sha(after):
        return ORIGIN_UNVERIFIABLE, "the push created or deleted the branch, so there is no previous commit"
    if not validate_sha(before) or not validate_sha(after):
        return ORIGIN_UNVERIFIABLE, "either end of the push is not a full commit SHA"
    if payload.get("before") != before or payload.get("after") != after:
        return ORIGIN_UNVERIFIABLE, "the payload before and after do not match the push bounds"
    commits = payload.get("commits")
    if not isinstance(commits, list) or not commits:
        return ORIGIN_UNVERIFIABLE, "the payload carries no list of commits"
    if len(commits) >= MAX_PUSH_COMMITS:
        return (
            ORIGIN_UNVERIFIABLE,
            f"the payload holds GitHub's maximum of {MAX_PUSH_COMMITS:,} commits, so the list may be truncated",
        )
    head_commit = payload.get("head_commit")
    if not isinstance(head_commit, Mapping) or head_commit.get("id") != after:
        return ORIGIN_UNVERIFIABLE, "the payload head commit is not the commit at the end of the push"
    # The history caller adds the API commit's parent records to its synthetic
    # payload. A merge has more than one parent, so one author cannot account
    # for the snapshot change even when the merge commit names the bot. Reject
    # that case before the single-commit shortcut below can return ``bot``.
    for commit in commits:
        if not isinstance(commit, Mapping) or "parents" not in commit:
            continue
        parents = commit["parents"]
        if not isinstance(parents, list):
            return ORIGIN_UNVERIFIABLE, "a commit's parent list is not an array"
        if len(parents) > 1:
            return ORIGIN_UNVERIFIABLE, "a merge commit changed the snapshot file, so no single author can be named"
    if snapshot_in_push is not None:
        if not snapshot_in_push:
            return (
                ORIGIN_UNVERIFIABLE,
                "git reports that this push did not change the snapshot file at all",
            )
        if len(commits) == 1:
            author = _is_bot_author(commits[0])
            if author is None:
                return (
                    ORIGIN_UNVERIFIABLE,
                    "the commit that changed the snapshot has no author identity in the payload",
                )
            return (ORIGIN_BOT if author else ORIGIN_HUMAN), ""
    touching: list[bool] = []
    for index, commit in enumerate(commits):
        touched = _commit_touches(commit, snapshot_path)
        if touched is None:
            return (
                ORIGIN_UNVERIFIABLE,
                f"commit {index + 1} of the push does not list its added, modified, and removed files",
            )
        if touched:
            author = _is_bot_author(commit)
            if author is None:
                return ORIGIN_UNVERIFIABLE, f"commit {index + 1} changed the snapshot without an author identity"
            touching.append(author)
    if not touching:
        return ORIGIN_UNVERIFIABLE, "no commit in the payload names the snapshot file"
    return (ORIGIN_BOT if all(touching) else ORIGIN_HUMAN), ""


def classify_push(
    payload: object,
    *,
    snapshot_path: str,
    before: str,
    after: str,
    snapshot_in_push: bool | None = None,
) -> str:
    """Return the origin of one push's snapshot change.

    The result is ``bot`` only when the event payload is complete and every
    commit that names the snapshot carries the bot identity, so a verified bot
    update can continue syncing without review. It is ``human`` when at least
    one snapshot commit carries a different author. Anything the payload
    cannot establish — a branch creation or deletion, a commit list at GitHub's
    2048-commit maximum (which may be truncated), or a snapshot change no commit
    claims — returns ``unverifiable`` so the workflow pauses and says it cannot
    verify the change instead of claiming a human made it.

    ``classify_push_detail`` returns the same value together with the sentence
    naming the check that could not establish it. The workflow does not call this
    for a push that git says changed the snapshot: it uses
    ``classify_push_from_evidence`` on git's own commit list instead.
    """
    origin, _ = classify_push_detail(
        payload,
        snapshot_path=snapshot_path,
        before=before,
        after=after,
        snapshot_in_push=snapshot_in_push,
    )
    return origin


def _git(*args: str) -> subprocess.CompletedProcess[str]:
    """Run one git command in the current directory and capture its output."""
    # Arguments are fixed or validated SHAs and paths; there is no shell. Undecodable
    # bytes in a commit name are replaced, so such a name never equals the bot's.
    return subprocess.run(  # nosec B603 B607 - fixed git arguments, no shell, git from PATH
        ["git", *args], check=False, capture_output=True, encoding="utf-8", errors="replace"
    )


def collect_git_evidence(*, before: str, after: str, snapshot_path: str) -> dict[str, object]:
    """Read one push's commits from git, which a payload can truncate.

    Run in the checkout, which must hold the full history back to ``before``.
    A push that is not a fast-forward rewrote history, so the commits between its
    two ends do not describe its change, and that raises ``SyncError``. So does
    any git failure. The result counts the commits in the push, lists the
    non-merge commits that changed the snapshot with their author identities, and
    counts merge commits that changed it relative to any parent.
    """
    if not validate_sha(before) or not validate_sha(after):
        raise SyncError("the push ends are not full commit SHAs")
    ancestry = _git("merge-base", "--is-ancestor", before, after)
    if ancestry.returncode == 1:
        raise SyncError("the push rewrote history, so its commits do not describe its change")
    if ancestry.returncode != 0:
        raise SyncError("git could not compare the two ends of the push")
    counted = _git("rev-list", "--count", f"{before}..{after}")
    if counted.returncode != 0 or not counted.stdout.strip().isdigit():
        raise SyncError("git could not count the commits in the push")
    merges = _git("rev-list", "--merges", f"{before}..{after}")
    if merges.returncode != 0:
        raise SyncError("git could not list the merge commits in the push")
    merges_touching = 0
    for merge in merges.stdout.split():
        parents = _git("rev-list", "--parents", "-n", "1", merge)
        if parents.returncode != 0:
            raise SyncError("git could not read a merge commit's parents")
        for parent in parents.stdout.split()[1:]:
            diff = _git("diff", "--quiet", parent, merge, "--", snapshot_path)
            if diff.returncode not in (0, 1):
                raise SyncError("git could not compare a merge commit with its parent")
            if diff.returncode == 1:
                merges_touching += 1
                break
    # --full-history keeps git from pruning side-branch commits that changed the file.
    log = _git(
        "log",
        "--no-merges",
        "--full-history",
        "--format=%H%x1f%an%x1f%ae",
        f"{before}..{after}",
        "--",
        snapshot_path,
    )
    if log.returncode != 0:
        raise SyncError("git could not list the commits that changed the snapshot")
    touching: list[dict[str, str]] = []
    for line in log.stdout.splitlines():
        if not line:
            continue
        fields = line.split("\x1f")
        if len(fields) != 3:
            raise SyncError("git printed a commit record in an unexpected form")
        sha, name, email = fields
        touching.append({"sha": sha, "name": name, "email": email})
    return {"commits": int(counted.stdout), "merges_touching": merges_touching, "touching": touching}


def classify_push_from_evidence(evidence: object) -> tuple[str, str]:
    """Return a push's origin and, when unverifiable, the sentence that says why.

    ``evidence`` comes from ``collect_git_evidence``. Git lists every commit in
    the push, so the payload cap does not apply. A merge that changed the snapshot,
    or a push where no commit did, cannot be pinned on one author, so it is
    unverifiable. ``bot`` needs every touching commit to carry the bot identity;
    a touching commit with another name or email makes the change ``human``, and
    a touching commit with an empty name or email makes it unverifiable, because
    no author can be named. Malformed evidence raises
    ``SyncError``; the workflow reports that as ``unverifiable``, so the review
    stays open rather than reading as a bot update.
    """
    if not isinstance(evidence, Mapping):
        raise SyncError("the git evidence is not a JSON object")
    commits = evidence.get("commits")
    merges_touching = evidence.get("merges_touching")
    touching = evidence.get("touching")
    if not isinstance(commits, int) or isinstance(commits, bool) or commits < 0:
        raise SyncError("the git evidence has no valid commit count")
    if not isinstance(merges_touching, int) or isinstance(merges_touching, bool) or merges_touching < 0:
        raise SyncError("the git evidence has no valid merge count")
    if not isinstance(touching, list):
        raise SyncError("the git evidence has no list of touching commits")
    if len(touching) > commits:
        raise SyncError("the git evidence lists more touching commits than the push holds")
    if commits == 0:
        return ORIGIN_UNVERIFIABLE, "the push holds no commits"
    if merges_touching:
        return ORIGIN_UNVERIFIABLE, "a merge commit changed the snapshot file, so no single author can be named"
    if not touching:
        return ORIGIN_UNVERIFIABLE, "git reports that the push changed the snapshot file, but no commit in it did"
    bot_flags: list[bool] = []
    for entry in touching:
        if not isinstance(entry, Mapping):
            raise SyncError("the git evidence has a commit record that is not an object")
        sha, name, email = entry.get("sha"), entry.get("name"), entry.get("email")
        if not isinstance(sha, str) or not isinstance(name, str) or not isinstance(email, str):
            raise SyncError("the git evidence has a commit record without string fields")
        if not name or not email:
            return ORIGIN_UNVERIFIABLE, f"commit {sha[:7]} changed the snapshot without an author identity"
        bot_flags.append(name == BOT_AUTHOR_NAME and email == BOT_AUTHOR_EMAIL)
    return (ORIGIN_BOT if all(bot_flags) else ORIGIN_HUMAN), ""


def select_issue(
    payload: object,
    *,
    newest: bool = False,
    unresolved_only: bool = False,
    resolved_only: bool = False,
    timelines: Mapping[int, object] | None = None,
) -> tuple[int, str] | None:
    """Return the matching review issue and its body.

    ``payload`` is the decoded ``gh issue list --json number,title,body``
    result. A malformed list raises ``SyncError`` so the caller stays paused
    instead of acting on an unreadable state. When no review issue matches,
    this returns ``None``.

    By default, one match selects a review. Multiple matches raise ``SyncError``
    rather than letting an arbitrary open review decide which other review is
    ignored. The workflow passes ``newest=True`` for the closed list, where an
    older closed review belongs to a snapshot that has long since moved on. The
    flag applies to whatever list it is given; the function does not tell open
    from closed reviews.

    ``unresolved_only=True`` skips issues whose marker already records an
    outcome. Without it, one decided review closed after an older hand-closed
    review would hide that older one, and the bot would resume on a snapshot
    nobody approved.

    Resolution filters are provenance checks, not just body-text checks. They
    require ``timelines`` containing each candidate's REST timeline. A missing
    timeline is treated as unresolved; malformed timeline data raises
    ``SyncError``. ``resolved_only=True`` is the counterpart used by the
    history path to find a decision that can account for current content.
    """
    if unresolved_only and resolved_only:
        raise SyncError("an issue cannot be both resolved-only and unresolved-only")
    if (unresolved_only or resolved_only) and timelines is None:
        raise SyncError("resolution filtering requires server-provided issue timelines")
    if not isinstance(payload, list):
        raise SyncError("the open-issue list is not a JSON array")
    timeline_map = timelines if timelines is not None else {}
    matches: list[tuple[int, str]] = []
    for item in payload:
        if not isinstance(item, Mapping):
            raise SyncError("an open-issue entry is not a JSON object")
        number = item.get("number")
        title = item.get("title")
        if not isinstance(number, int) or isinstance(number, bool):
            raise SyncError("an open-issue entry has no issue number")
        if not isinstance(title, str):
            raise SyncError("an open-issue entry has no issue title")
        if title != ISSUE_TITLE:
            continue
        # Workflow listings include the REST creator as ``author``. Also accept
        # the raw REST ``user`` shape for callers that pass an API record
        # directly. If either shape is present, every supplied creator must be
        # the Actions bot; a missing or malformed creator fails closed. The
        # legacy in-memory form without either field remains useful to callers
        # that only have a number, title, and body.
        creators: list[object] = []
        if "author" in item:
            creators.append(item["author"])
        if "author_type" in item and item["author_type"] != "Bot":
            continue
        if "user" in item:
            user = item["user"]
            if not isinstance(user, Mapping) or "login" not in user or "type" not in user:
                continue
            if user["type"] != "Bot":
                continue
            creators.append(user["login"])
        if any(creator != BOT_AUTHOR_NAME for creator in creators):
            continue
        body = item.get("body")
        body = body if isinstance(body, str) else ""
        if unresolved_only or resolved_only:
            # A missing timeline is not proof of a decision. Keeping such an
            # issue in the unresolved set makes the guard reopen and pause it.
            resolution = verified_resolution(body, timeline_map[number]) if number in timeline_map else ""
            if unresolved_only and resolution:
                continue
            if resolved_only and not resolution:
                continue
        matches.append((number, body))
    if not matches:
        return None
    if newest:
        return max(matches, key=lambda entry: entry[0])
    if len(matches) > 1:
        raise SyncError("multiple snapshot-review issues match; investigate before acting")
    return matches[0]


def validate_review_list(payload: object, *, timelines: Mapping[int, object]) -> None:
    """Reject title edits that could hide a bot-created snapshot review.

    Review discovery currently uses the exact title, so a renamed review would
    otherwise disappear from both open and closed selections. The REST timeline
    records title changes as ``renamed`` events with a ``rename.from``/``to``
    object. For every Actions-bot issue, build the graph of those title changes
    and reject it when its current title is connected to ``ISSUE_TITLE``. This
    catches both a renamed review and one renamed away and back, while leaving
    unrelated bot issues and their rename history alone.

    A missing or malformed bot timeline is unknown review state and therefore
    fails closed. Timelines for non-bot issues are not needed or trusted for
    this check. The caller must supply the complete, server-provided timelines
    for every bot-authored entry in ``payload``.
    """
    if not isinstance(payload, list):
        raise SyncError("the review-issue list is not a JSON array")
    if not isinstance(timelines, Mapping):
        raise SyncError("review-list validation requires server-provided timelines")

    for item in payload:
        if not isinstance(item, Mapping):
            raise SyncError("a review-issue entry is not an object")
        number = item.get("number")
        title = item.get("title")
        if not isinstance(number, int) or isinstance(number, bool):
            raise SyncError("a review-issue entry has no issue number")
        if not isinstance(title, str):
            raise SyncError("a review-issue entry has no title")
        if item.get("author") != BOT_AUTHOR_NAME:
            continue
        if "author_type" in item and item["author_type"] != "Bot":
            raise SyncError("a bot review entry has inconsistent creator metadata")

        events = timelines.get(number)
        if not isinstance(events, list):
            raise SyncError("a bot review entry has no complete timeline")
        if any(not isinstance(event, Mapping) for event in events):
            raise SyncError("a bot review timeline entry is not an object")

        # Undirected edges preserve the title history even if the API returns
        # events in an unexpected order. A review renamed through several
        # intermediate titles remains connected to the original title.
        title_graph: dict[str, set[str]] = {}
        for event in events:
            if event.get("event") != "renamed":
                continue
            rename = event.get("rename")
            if not isinstance(rename, Mapping):
                raise SyncError("a renamed review event has no rename object")
            source = rename.get("from")
            destination = rename.get("to")
            if not isinstance(source, str) or not source or not isinstance(destination, str) or not destination:
                raise SyncError("a renamed review event has incomplete title history")
            title_graph.setdefault(source, set()).add(destination)
            title_graph.setdefault(destination, set()).add(source)

        if title == ISSUE_TITLE:
            if ISSUE_TITLE in title_graph:
                raise SyncError("the snapshot review title has been edited; review state is unknown")
            continue

        # An unrelated bot issue can have its own rename history. Only a chain
        # connecting its current title to the review title is suspicious.
        pending = [title]
        seen = {title}
        while pending:
            current = pending.pop()
            for neighbor in title_graph.get(current, ()):
                if neighbor == ISSUE_TITLE:
                    raise SyncError("the snapshot review title has been edited; review state is unknown")
                if neighbor not in seen:
                    seen.add(neighbor)
                    pending.append(neighbor)


_FENCE_OPEN_RE = re.compile(
    r"^(?P<indent> {0,3})(?:(?P<list>[-+*]|\d{1,9}[.)])(?P<padding>[ \t]+))?"
    r"(?P<fence>`{3,}|~{3,})(?P<info>.*)$",
    re.ASCII,
)
_FENCE_CLOSE_RE = re.compile(r"^(?P<fence>`+|~+)[ \t]*$", re.ASCII)


def _indent_columns(line: str) -> int:
    """Return the visual indentation of a line's leading spaces and tabs."""
    columns = 0
    for character in line:
        if character == " ":
            columns += 1
        elif character == "\t":
            columns += 4 - columns % 4
        else:
            break
    return columns


def _opening_fence(line: str) -> tuple[str, int, int] | None:
    """Return ``(character, length, content indent)`` for a code fence.

    A list marker can share the opener's line. Its content column is the
    indentation required for lines to remain in that list item; without a list
    marker, the fence itself is top-level and has no such requirement.
    """
    match = _FENCE_OPEN_RE.fullmatch(line)
    if match is None:
        return None
    fence = match.group("fence")
    # CommonMark does not allow a backtick in a backtick fence's info string.
    if fence[0] == "`" and "`" in match.group("info"):
        return None
    list_marker = match.group("list")
    if list_marker is None:
        content_indent = 0
    else:
        prefix = match.group("indent") + list_marker + (match.group("padding") or "")
        content_indent = len(prefix.expandtabs(4))
    return fence[0], len(fence), content_indent


def _is_fence_close(line: str, character: str, minimum_length: int, content_indent: int) -> bool:
    """Return whether a line closes the active code fence at its container level."""
    indent = _indent_columns(line)
    if indent < content_indent or indent > content_indent + 3:
        return False
    match = _FENCE_CLOSE_RE.fullmatch(line.lstrip(" \t"))
    if match is None:
        return False
    fence = match.group("fence")
    return fence[0] == character and len(fence) >= minimum_length


_QUOTE_RE = re.compile(r"^ {0,3}>")
_LIST_RE = re.compile(r"^ {0,3}(?P<marker>[-+*]|\d{1,9}[.)])(?P<padding>[ \t]?|$)")
_HEADING_RE = re.compile(r"^ {0,3}#{1,6}(?:[ \t]|$)")
_THEMATIC_RE = re.compile(r"^ {0,3}(?:(?:\*[ \t]*){3,}|(?:-[ \t]*){3,}|(?:_[ \t]*){3,})$")
_HTML_OPEN_RE = re.compile(r"^ {0,3}<(?P<tag>[A-Za-z][A-Za-z0-9-]*)(?:[ \t][^>]*)?>")
_HTML_COMMENT_RE = re.compile(r"^ {0,3}<!--")
_INLINE_CODE_TOKEN_RE = re.compile(r"`+|<code\b[^>]*>|</code\s*>", re.IGNORECASE)
_HTML_BLANK_TAGS = frozenset(
    {
        "address",
        "article",
        "aside",
        "base",
        "basefont",
        "blockquote",
        "body",
        "caption",
        "center",
        "col",
        "colgroup",
        "dd",
        "details",
        "dialog",
        "dir",
        "div",
        "dl",
        "dt",
        "fieldset",
        "figcaption",
        "figure",
        "footer",
        "form",
        "frame",
        "frameset",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "head",
        "header",
        "hr",
        "html",
        "iframe",
        "legend",
        "li",
        "link",
        "main",
        "menu",
        "menuitem",
        "nav",
        "noframes",
        "ol",
        "optgroup",
        "option",
        "p",
        "param",
        "search",
        "section",
        "summary",
        "table",
        "tbody",
        "td",
        "tfoot",
        "th",
        "thead",
        "title",
        "tr",
        "track",
        "ul",
    }
)
_HTML_TAG_ENDED = frozenset({"pre", "script", "style", "textarea"})


def _quote_content(line: str) -> str | None:
    match = _QUOTE_RE.match(line)
    if match is None:
        return None
    end = match.end()
    if end < len(line) and line[end] in " \t":
        end += 1
    return line[end:]


def _list_content(line: str) -> str | None:
    match = _LIST_RE.match(line)
    if match is None:
        return None
    return line[match.end() :]


def _html_block_start(line: str) -> tuple[str, str] | None:
    if _HTML_COMMENT_RE.match(line):
        if "-->" in line:
            return "closed", ""
        return "comment", ""
    match = _HTML_OPEN_RE.match(line)
    if match is None:
        return None
    tag = match.group("tag").lower()
    remainder = line[match.end() :]
    if tag in _HTML_TAG_ENDED:
        if re.search(rf"</{re.escape(tag)}\s*>", remainder, re.IGNORECASE):
            return "closed", ""
        return "tag", tag
    if tag in _HTML_BLANK_TAGS or not remainder.strip():
        return "blank", ""
    return None


def _is_block_start(line: str) -> bool:
    return bool(
        _QUOTE_RE.match(line)
        or _LIST_RE.match(line)
        or _HEADING_RE.match(line)
        or _THEMATIC_RE.fullmatch(line)
        or _opening_fence(line) is not None
        or _html_block_start(line) is not None
    )


def _container_paragraph(content: str, previous: bool = False) -> bool:
    """Whether unmarked following lines continue a quoted/list paragraph."""
    if not content.strip():
        return False
    quote = _quote_content(content)
    if quote is not None:
        return _container_paragraph(quote, previous)
    if _opening_fence(content) is not None or _html_block_start(content) is not None:
        return False
    if _HEADING_RE.match(content) or _THEMATIC_RE.fullmatch(content):
        return False
    nested_list = _list_content(content)
    if nested_list is not None:
        return _container_paragraph(nested_list, False)
    # Indented lines can continue an already open paragraph; they cannot start
    # one as indented code.
    return previous or not content.startswith(("    ", "\t"))


def _html_ends(state: tuple[str, str], line: str) -> bool:
    kind, value = state
    if kind == "blank":
        return not line.strip()
    if kind == "comment":
        return "-->" in line
    if kind == "tag":
        return re.search(rf"</{re.escape(value)}\s*>", line, re.IGNORECASE) is not None
    return False


def _markdown_lines(body: str) -> tuple[list[str | None], list[bool]]:
    lines = body.splitlines()
    visible: list[str | None] = [None] * len(lines)
    breaks = [True] * len(lines)
    fence: tuple[str, int, int] | None = None
    html: tuple[str, str] | None = None
    lazy_paragraph = False
    paragraph_open = False
    for index, raw in enumerate(lines):
        if fence is not None:
            character, minimum_length, content_indent = fence
            if not raw.strip():
                paragraph_open = False
                continue
            if _indent_columns(raw) < content_indent:
                fence = None
            else:
                paragraph_open = False
                if _is_fence_close(raw, character, minimum_length, content_indent):
                    fence = None
                continue
        if html is not None:
            paragraph_open = False
            if _html_ends(html, raw):
                html = None
            continue
        if not raw.strip():
            lazy_paragraph = False
            paragraph_open = False
            continue
        quote = _quote_content(raw)
        if quote is not None:
            paragraph_open = False
            lazy_paragraph = _container_paragraph(quote, lazy_paragraph)
            continue
        if lazy_paragraph:
            if not _is_block_start(raw):
                paragraph_open = False
                continue
            lazy_paragraph = False
        opening = _opening_fence(raw)
        if opening is not None:
            fence = opening
            paragraph_open = False
            lazy_paragraph = False
            continue
        html_start = _html_block_start(raw)
        if html_start is not None:
            paragraph_open = False
            lazy_paragraph = False
            if html_start[0] != "closed":
                html = html_start
            continue
        list_content = _list_content(raw)
        if list_content is not None:
            visible[index] = raw
            breaks[index] = True
            paragraph_open = False
            lazy_paragraph = _container_paragraph(list_content, False)
            continue
        if _is_block_start(raw):
            visible[index] = raw
            breaks[index] = True
            paragraph_open = False
            lazy_paragraph = False
            continue
        visible[index] = raw
        breaks[index] = not paragraph_open
        paragraph_open = True
    return visible, breaks


def _escaped(line: str, position: int) -> bool:
    backslashes = 0
    position -= 1
    while position >= 0 and line[position] == "\\":
        backslashes += 1
        position -= 1
    return backslashes % 2 == 1


def _inline_code_token(line_index: int, match: re.Match[str]) -> tuple[int, int, int, str, int]:
    """Describe one backtick run or HTML code-element delimiter."""
    text = match.group(0)
    if text.startswith("`"):
        return line_index, match.start(), match.end(), "tick", len(text)
    if text.startswith("</"):
        return line_index, match.start(), match.end(), "html_close", 0
    return line_index, match.start(), match.end(), "html_open", 0


def _mask_inline_code(lines: list[str]) -> list[str]:
    """Mask backtick and HTML code spans without masking following prose."""
    tokens: list[tuple[int, int, int, str, int]] = [
        _inline_code_token(line_index, match)
        for line_index, line in enumerate(lines)
        for match in _INLINE_CODE_TOKEN_RE.finditer(line)
    ]
    if not tokens:
        return lines.copy()
    next_match: list[int | None] = [None] * len(tokens)
    next_ticks: dict[int, int] = {}
    next_html_close: int | None = None
    for index in range(len(tokens) - 1, -1, -1):
        kind, length = tokens[index][3], tokens[index][4]
        if kind == "tick":
            next_match[index] = next_ticks.get(length)
            next_ticks[length] = index
        elif kind == "html_open":
            next_match[index] = next_html_close
        elif kind == "html_close":
            next_html_close = index
    characters = [list(line) for line in lines]
    index = 0
    while index < len(tokens):
        line_index, start, end, kind, _ = tokens[index]
        if kind == "html_close" or (kind == "tick" and _escaped(lines[line_index], start)):
            index += 1
            continue
        closing = next_match[index]
        if closing is None:
            index += 1
            continue
        close_line, close_start, close_end, _, _ = tokens[closing]
        for current in range(line_index, close_line + 1):
            line_start = start if current == line_index else 0
            line_end = close_end if current == close_line else len(lines[current])
            for position in range(line_start, line_end):
                if current == line_index and start <= position < end:
                    continue
                if current == close_line and close_start <= position < close_end:
                    continue
                characters[current][position] = " "
        index = closing + 1
    return ["".join(line) for line in characters]


def _command_scan(body: str) -> tuple[set[str], set[str]]:
    """Return command mentions and instructions outside Markdown non-command contexts.

    Fenced and HTML code, inline code spans, and quoted or list-item lazy
    continuations are not commands. Ordinary paragraph lines retain the
    existing surrounding-whitespace rule.
    """
    visible, breaks = _markdown_lines(body)
    masked: list[str | None] = visible.copy()
    index = 0
    while index < len(visible):
        if visible[index] is None:
            index += 1
            continue
        end = index + 1
        while end < len(visible) and visible[end] is not None and not breaks[end]:
            end += 1
        group = [line for line in visible[index:end] if line is not None]
        masked[index:end] = _mask_inline_code(group)
        index = end
    mentions: set[str] = set()
    instructions: set[str] = set()
    for raw in masked:
        if raw is None:
            continue
        line = raw.lstrip()
        alone = raw.strip()
        for name, pattern in _COMMAND_PATTERNS.items():
            if pattern.search(line):
                mentions.add(name)
            if pattern.fullmatch(alone):
                instructions.add(name)
    return mentions, instructions


def parse_commands(body: str) -> tuple[bool, bool]:
    """Return ``(mentions_restore, mentions_approve)`` for commands named anywhere on an unquoted line.

    A mention is used only to detect an ambiguous comment. Call
    ``parse_instructions`` to learn which command a maintainer actually issued.
    """
    mentions, _ = _command_scan(body)
    return ("restore" in mentions, "approve" in mentions)


def parse_instructions(body: str) -> tuple[bool, bool]:
    """Return ``(issued_restore, issued_approve)`` for commands alone on a line.

    Prose that mentions a command without issuing it returns ``(False, False)``.
    """
    _, instructions = _command_scan(body)
    return ("restore" in instructions, "approve" in instructions)


def is_authorized(association: str | None, author: str | None = None) -> bool:
    """Return whether a comment author may use ``/restore`` or ``/approve``.

    Bot accounts never count, even when their association would otherwise
    qualify. A missing association never counts.
    """
    if author is not None and author.strip().lower().endswith("[bot]"):
        return False
    if association is None:
        return False
    return association.strip().upper() in AUTHORIZED_ASSOCIATIONS


def _last_marker(body: str) -> re.Match[str] | None:
    """Return the final state marker in an issue body, or ``None``."""
    match: re.Match[str] | None = None
    for candidate in _MARKER_RE.finditer(body):
        match = candidate
    return match


def parse_marker(body: str) -> tuple[str | None, str | None]:
    """Extract ``(restore_sha, latest_sha)`` from an issue body marker.

    Returns ``(None, None)`` when the marker is missing, when its latest SHA is
    missing or invalid, or when a restore SHA is present but invalid, so the
    caller fails closed and asks a maintainer to investigate rather than
    guessing a restore point. An empty restore SHA means no restore point and
    comes back as ``None`` beside a valid latest SHA.

    The **last** marker in the body wins: the bot always appends its live
    marker at the end, so a marker pasted earlier in the text cannot decide
    the state.
    """
    match = _last_marker(body)
    if match is None:
        return (None, None)
    restore_raw, latest_raw = match.group(1), match.group(2)
    restore = restore_raw if validate_sha(restore_raw) else None
    latest = latest_raw if validate_sha(latest_raw) else None
    if restore_raw and restore is None:
        return (None, None)
    if latest_raw and latest is None:
        return (None, None)
    if not latest_raw:
        return (None, None)
    return (restore, latest)


def parse_resolved(body: str) -> str:
    """Return the recorded resolution (``approved``, ``restored``, ``undone``) or ``""``.

    An empty result means the issue was never resolved by a command, including
    when no marker exists, its state is invalid, or it carries an unknown word,
    so a mangled marker can never be mistaken for a decision. Reads the same
    trailing marker as ``parse_marker`` so the two can never disagree about
    which marker counts or whether that marker is usable.
    """
    match = _last_marker(body)
    if match is None or not match.group(3):
        return ""
    # A resolution is meaningful only when the state parser accepts the same
    # trailing marker. In particular, do not let an invalid latest SHA or a
    # malformed nonempty restore SHA hide an unresolved review.
    if parse_marker(body)[1] is None:
        return ""
    resolved = match.group(3)
    return resolved if resolved in RESOLUTIONS else ""


def _graphql_issue(payload: object) -> Mapping[str, object]:
    """Extract one issue from a GraphQL response, rejecting partial errors."""
    if not isinstance(payload, Mapping):
        raise SyncError("the GraphQL issue response is not an object")
    if "errors" in payload and payload["errors"] != []:
        raise SyncError("the GraphQL issue response contains errors")
    data = payload.get("data")
    if not isinstance(data, Mapping):
        raise SyncError("the GraphQL issue response has no data object")
    repository = data.get("repository")
    if not isinstance(repository, Mapping):
        raise SyncError("the GraphQL issue response has no repository object")
    issue = repository.get("issue")
    if not isinstance(issue, Mapping):
        raise SyncError("the GraphQL issue response has no issue object")
    return issue


def _is_actions_bot(actor: object) -> bool:
    if not isinstance(actor, Mapping):
        return False
    login = actor.get("login")
    return isinstance(login, str) and login in BOT_ACTOR_LOGINS and actor.get("__typename") == "Bot"


def verify_issue_body_pages(
    payloads: list[object],
    *,
    number: int,
    title: str,
    state: str,
    expected_body: str | None = None,
) -> str:
    """Return a body verified from a complete sequence of GraphQL pages.

    Every page must describe the same issue body, creator, state, and title.
    The pages must form a complete ``userContentEdits`` history: all but the
    last page have a next page and cursor, and the last page does not. Every
    recorded editor must be the Actions bot. Thus a human edit cannot be hidden
    by paging, and a body changed while pages were being fetched fails closed.
    ``expected_body`` optionally binds the pages to a separate REST body read.
    """
    if not isinstance(payloads, list) or not payloads:
        raise SyncError("the GraphQL issue response page list is empty")
    body: str | None = None
    for index, payload in enumerate(payloads):
        issue = _graphql_issue(payload)
        issue_number = issue.get("number")
        if (
            not isinstance(issue_number, int)
            or isinstance(issue_number, bool)
            or issue_number != number
            or issue.get("title") != title
            or issue.get("state") != state
        ):
            raise SyncError("the GraphQL issue identity does not match the requested review")
        page_body = issue.get("body")
        if not isinstance(page_body, str):
            raise SyncError("the GraphQL issue body is not text")
        if body is None:
            body = page_body
        elif page_body != body:
            raise SyncError("the issue body changed while reading its edit history")
        if expected_body is not None and page_body != expected_body:
            raise SyncError("the issue body changed between the REST and GraphQL reads")
        if not _is_actions_bot(issue.get("author")):
            raise SyncError("the GraphQL issue creator is not the Actions bot")

        edits = issue.get("userContentEdits")
        if not isinstance(edits, Mapping):
            raise SyncError("the GraphQL issue edit history is missing")
        nodes = edits.get("nodes")
        page_info = edits.get("pageInfo")
        if not isinstance(nodes, list) or not isinstance(page_info, Mapping):
            raise SyncError("the GraphQL issue edit history is malformed")
        has_next = page_info.get("hasNextPage")
        if not isinstance(has_next, bool):
            raise SyncError("the GraphQL issue edit history has no valid page state")
        if index + 1 < len(payloads):
            cursor = page_info.get("endCursor")
            if not has_next or not isinstance(cursor, str) or not cursor:
                raise SyncError("the GraphQL issue edit history is truncated or inconsistent")
        elif has_next:
            raise SyncError("the GraphQL issue edit history is truncated")
        for entry in nodes:
            if not isinstance(entry, Mapping):
                raise SyncError("a GraphQL issue edit record is not an object")
            edited_at = entry.get("editedAt")
            editor = entry.get("editor")
            if not isinstance(edited_at, str) or not edited_at or not isinstance(editor, Mapping):
                raise SyncError("a GraphQL issue edit record is incomplete")
            if not _is_actions_bot(editor):
                raise SyncError("the issue body has a non-bot edit; refusing to use its marker")
    if body is None:  # The nonempty page list and text check make this unreachable.
        raise SyncError("the GraphQL issue response has no body")
    return body


def verify_issue_body(
    payload: object,
    *,
    number: int,
    title: str,
    state: str,
    expected_body: str | None = None,
) -> str:
    """Verify one GraphQL issue response, including its complete edit history."""
    return verify_issue_body_pages([payload], number=number, title=title, state=state, expected_body=expected_body)


def mark_resolved(body: str, decision: str, *, latest_sha: str | None = None) -> str:
    """Rewrite the issue body's marker to record how the review was resolved.

    Raises ``SyncError`` for an unknown decision or a body with no valid marker,
    because silently appending a second marker would leave the issue describing
    two different states. ``latest_sha`` optionally binds a restore resolution
    to the actual commit that restored the snapshot; approvals retain the
    reviewed SHA unless a caller explicitly supplies a replacement.
    """
    if decision not in RESOLUTIONS:
        raise SyncError(f"unknown review resolution: {decision}")
    restore, latest = parse_marker(body)
    if latest is None:
        raise SyncError("the review issue has no valid state marker to resolve")
    if latest_sha is not None:
        if not validate_sha(latest_sha):
            raise SyncError("the replacement latest SHA is not a full, nonzero commit SHA")
        latest = latest_sha
    marker = render_marker(restore, latest, resolved=decision)
    stripped = _MARKER_RE.sub("", body).rstrip()
    return f"{stripped}\n{marker}\n"


def render_marker(
    restore_sha: str | None,
    latest_sha: str | None,
    *,
    resolved: str = "",
) -> str:
    """Render the hidden state marker stored at the end of the issue body."""
    restore = restore_sha if restore_sha is not None and validate_sha(restore_sha) else ""
    latest = latest_sha if latest_sha is not None and validate_sha(latest_sha) else ""
    suffix = f" resolved={resolved}" if resolved in RESOLUTIONS else ""
    return f"<!-- snapshot-review: restore-sha={restore} latest-sha={latest}{suffix} -->"


def _compare_url(repository: str, restore_sha: str | None, latest_sha: str | None) -> str | None:
    """Build the GitHub comparison URL, or ``None`` when it cannot be built safely."""
    if _REPO_RE.fullmatch(repository) is None:
        return None
    if restore_sha is None or latest_sha is None:
        return None
    if not validate_sha(restore_sha) or not validate_sha(latest_sha):
        return None
    return f"https://github.com/{repository}/compare/{restore_sha}...{latest_sha}"


_PATH_BREAK_CHARS = ("`", chr(13), chr(10), chr(9), chr(92))
_MAX_SNAPSHOT_PATH_CHARS = 200


def _pause_notice(snapshot_path: str) -> str | None:
    """Return the opening pause sentence, or ``None`` if the path is unusable.

    The path comes from the job's own configuration rather than from anyone's
    comment, but it is still rendered into Markdown. A path that is empty, longer
    than the limit, absolute (starting with ``/`` or ``~``), or containing a
    backtick, carriage return, line feed, tab, or backslash is refused rather
    than rewritten.
    """
    candidate = snapshot_path.strip()
    if not candidate or len(candidate) > _MAX_SNAPSHOT_PATH_CHARS:
        return None
    if any(char in candidate for char in _PATH_BREAK_CHARS):
        return None
    if candidate.startswith(("/", "~")):
        return None
    return (
        f"**Syncing is paused while this issue is open.** No database or snapshot update runs "
        f"until a maintainer resolves this review. File that changed: `{candidate}`."
    )


_MAX_ORIGIN_REASON_CHARS = 240


def _origin_reason_line(reason: str) -> str | None:
    """Render why the origin could not be verified, or ``None`` if unusable.

    The text comes from this workflow's own checks, not from a comment, but it
    can quote a payload error, so it is collapsed to one line, has each
    backtick replaced by an apostrophe, and is bounded before it reaches the
    issue body.
    """
    collapsed = " ".join(reason.split())
    if not collapsed:
        return None
    if collapsed[-1] not in ".!?":
        collapsed += "."
    if len(collapsed) > _MAX_ORIGIN_REASON_CHARS:
        collapsed = collapsed[: _MAX_ORIGIN_REASON_CHARS - 1] + "."
    return f"Why this is unverifiable: {collapsed.replace('`', chr(39))}"


def render_issue_body(
    *,
    previous_bytes: bytes | None,
    current_bytes: bytes | None,
    restore_sha: str | None,
    latest_sha: str | None,
    repository: str,
    origin: str,
    snapshot_path: str = "",
    origin_reason: str = "",
    previous_unavailable: bool = False,
) -> str:
    """Render the snapshot-review issue body for one snapshot change.

    ``origin`` is ``"human"`` when the change is verified as outside a bot
    update, or ``"unverifiable"`` when its origin cannot be verified. The
    unverifiable variant never claims a human made the change. Any value other
    than ``"unverifiable"`` is rendered as the human variant. The third value
    ``classify_push`` can return, ``bot``, must never reach this renderer: the
    workflow maps it to no review, because a verified bot update opens none.

    Both variants offer ``/restore`` only when the previous snapshot was read
    and a valid restore commit was supplied, so a restore is never advertised
    from a guessed previous state. ``/approve`` likewise requires a usable
    latest snapshot and a valid latest commit. When the previous snapshot is
    readable, an unattributed change still says so: the unknown is who edited
    the file, not what the file used to contain.

    The added and removed SteamIDs are deliberately not listed here: the
    comparison link is the only place they appear, so do not re-add the counts
    or the ID blocks. They were left out for the reviewed layout. An unreadable
    previous snapshot removes the ``/restore`` option rather than offering one
    that cannot be checked. A command that is not
    offered gets one sentence after the commands, saying which snapshot could
    not be read and why.

    ``origin_reason`` names the check that could not attribute the change. It
    is shown only for ``"unverifiable"``, and empty or unusable values add
    nothing.

    ``snapshot_path`` is the configured snapshot file. When it is usable it is
    named in the pause notice, so a maintainer reading a notification knows
    which file is waiting without opening the run.

    ``previous_unavailable`` is set when the restore point could not be read
    for a reason other than a verified absence, such as a failed fetch. The
    previous snapshot is then reported as unreadable, never as missing, because
    the bot did not establish that the file is absent.
    """
    diff = compare_snapshots(previous_bytes, current_bytes)
    previous_ok = diff.previous.index is not None
    current_ok = diff.current.index is not None
    unverifiable = origin == "unverifiable"
    restore_known = restore_sha is not None and restore_sha != "" and validate_sha(restore_sha)
    latest_known = latest_sha is not None and validate_sha(latest_sha)
    restore_offer = previous_ok and restore_known
    approve_ok = _approval_ready(diff.current) and latest_known
    identifiers_valid = (restore_sha is None or restore_sha == "" or restore_known) and latest_known
    # Set when the investigate sentence belongs after the command sentence, not in the opening.
    investigate_after_commands = False
    lines: list[str] = ["## Snapshot changed — review required", ""]

    pause_notice = _pause_notice(snapshot_path)
    if pause_notice is not None:
        lines.append(pause_notice)
        lines.append("")

    if unverifiable:
        lines.append("I can't verify this change. The bot is paused.")
        if previous_ok:
            lines.append("")
            lines.append(
                "The snapshot before this change was read, so this edit can be undone. "
                "What is unknown is who made the change, not what it replaced."
            )
        elif not restore_known:
            lines.append("")
            lines.append("The previous snapshot cannot be identified. Please investigate rather than guessing.")
        elif previous_bytes is None and not previous_unavailable:
            # The command sentence below already says the file does not exist at the restore point,
            # so the investigate sentence follows it instead of coming first.
            investigate_after_commands = True
        else:
            lines.append("")
            lines.append(
                "The previous snapshot at the restore point cannot be read. Please investigate rather than guessing."
            )
        reason = _origin_reason_line(origin_reason)
        if reason is not None:
            lines.append("")
            lines.append(reason)
    else:
        lines.append("The snapshot changed outside a verified bot update. The bot is paused.")

    compare_url = _compare_url(repository, restore_sha, latest_sha)
    if compare_url is not None:
        lines.append("")
        lines.append(f"Review what changed: [comparison link]({compare_url})")

    lines.append("")
    if restore_offer:
        lines.append("- Reply `/restore` to restore the previous snapshot and run a fresh sync.")
    if approve_ok:
        lines.append("- Reply `/approve` to accept this snapshot and run a fresh sync.")
    if restore_offer or approve_ok:
        lines.append("")
        lines.append(_ONE_COMMAND_SENTENCE)
    command_reasons = _command_reason_lines(
        diff,
        previous_looked_up=previous_bytes is not None or restore_known,
        # Without a valid restore point nothing was read, so "cannot be read" would be wrong.
        previous_unavailable=previous_unavailable and restore_known,
        restore_known=restore_known,
        restore_supplied=restore_sha is not None and restore_sha != "",
        latest_known=latest_known,
    )
    if command_reasons:
        if restore_offer or approve_ok:
            lines.append("")
        lines.extend(command_reasons)
    paragraphs: list[str] = []
    if investigate_after_commands:
        paragraphs.append("Please investigate rather than guessing.")
    if not identifiers_valid:
        paragraphs.append(
            "The snapshot commit identifiers are missing or invalid. Please investigate rather than guessing; "
            "the affected restore or approval command is not offered."
        )
    elif not restore_offer and not approve_ok:
        # A missing latest file has nothing to edit, so the step is to add it back.
        if current_bytes is None:
            step = "Next step: Add the latest snapshot file back so it can be read."
        elif current_ok:
            step = "Next step: Add at least one usable player to the latest snapshot so it can be approved."
        else:
            step = "Next step: Edit the latest snapshot file so it can be read."
        paragraphs.append(f"{step} Each change to the file updates this issue.")
    if approve_ok:
        paragraphs.append(
            "Before approving: If players were removed from the snapshot, the bot may no longer be able to tell "
            "that they disappeared from the upstream list."
        )
    # With neither snapshot readable, the "Next step" paragraph already says each change updates the issue.
    if not unverifiable and (restore_offer or approve_ok):
        again = "If the snapshot changes again, this issue will be updated and you'll need to review the new version."
        if restore_offer:
            again += " If you manually restore the exact previous snapshot, the bot can resume and close this issue."
        paragraphs.append(again)
    paragraphs.append(
        "The bot tries to close every open bot pull request and delete its branch. If that fails, the workflow "
        "run shows a warning and says not to merge the affected bot pull request. Do not merge an old bot pull "
        "request while this issue is open. The bot closes those pull requests in the same run that pauses the "
        "sync. A merge clicked before that close finishes still succeeds, so wait for the close before merging."
    )
    for paragraph in paragraphs:
        lines.append("")
        lines.append(paragraph)
    lines.append("")
    lines.append(render_marker(restore_sha, latest_sha))
    return "\n".join(lines) + "\n"


def _command_reason_lines(
    diff: SnapshotDiff,
    *,
    previous_looked_up: bool,
    previous_unavailable: bool = False,
    restore_known: bool = True,
    restore_supplied: bool = True,
    latest_known: bool = True,
) -> list[str]:
    """Render why a restore or approval command is not offered.

    Readability and commit identity are checked separately. An empty restore
    SHA means that no restore point was supplied; a malformed or null SHA is
    not a usable restore point. An unreadable snapshot keeps its specific parse
    reason, while a readable snapshot with an invalid commit identifier says
    that the identifier is unknown.
    """
    previous_readable = diff.previous.index is not None
    current_readable = _approval_ready(diff.current)
    previous_ok = previous_readable and restore_known
    current_ok = current_readable and latest_known
    if previous_ok and current_ok:
        return []
    if not restore_known and restore_supplied:
        previous = "the restore point is unknown"
    elif not previous_readable and previous_unavailable:
        previous = "the previous snapshot at the restore point cannot be read"
    elif previous_readable or previous_looked_up:
        if diff.previous.reason == MISSING_SNAPSHOT_REASON:
            previous = "the previous snapshot does not exist at the restore point"
        else:
            previous = f"the previous snapshot {_read_reason(diff.previous)}"
    else:
        previous = "the restore point is unknown"
    if current_readable and not latest_known:
        latest = "the latest snapshot commit is unknown"
    else:
        latest = f"the latest snapshot {_approval_reason(diff.current)}"
    if not previous_ok and not current_ok:
        return [f"Neither command is offered: {previous}, and {latest}."]
    if not previous_ok:
        return [f"`/restore` is not offered because {previous}."]
    return [f"`/approve` is not offered because {latest}."]


def _read_reason(parsed: SnapshotParse) -> str:
    """Return the reason phrase for one unreadable snapshot."""
    return parsed.reason or "cannot be read"


def render_comment(kind: str, *, error: str | None = None, pr_url: str | None = None) -> str:
    """Render a bot comment body for one command outcome.

    ``kind`` is one of the rejected decisions (``unauthorized``, ``both``,
    ``stale``, ``not_alone``, or ``unreadable_approve``) or one of the outcome
    kinds (``manual_restore``, ``approved``, ``restored``, ``restore_pr``,
    ``stale_pr``, ``restore_body``, ``reopened``, ``investigate``,
    ``investigate_latest``). Unknown kinds raise ``SyncError``. So do the
    decision values ``approve``, ``restore``, and ``no_command``, which the
    command classifier returns but which have no comment of their own.

    Every body ends with ``BOT_REPLY_MARKER`` on its own line, so the bot never
    reads its own comment as a command.
    """
    return _comment_text(kind, error=error, pr_url=pr_url) + BOT_REPLY_MARKER + "\n"


_RESOLUTION_COMMENT_KINDS = {
    "approved": "approved",
    "restored": "restored",
    "undone": "manual_restore",
}


def render_resolution_comment(body: str, decision: str) -> str:
    """Render a bot outcome comment containing the exact resolved marker.

    The visible outcome is the same as the ordinary review reply, but the
    hidden state marker is included as well. GitHub's timeline therefore binds
    the decision and both snapshot SHAs to a server-attributed bot comment;
    editing the issue body afterward cannot reuse an older approval.
    """
    if decision not in RESOLUTIONS:
        raise SyncError(f"unknown review resolution: {decision}")
    resolved_body = mark_resolved(body, decision)
    marker = _last_marker(resolved_body)
    if marker is None:  # mark_resolved guarantees this; keep the failure closed.
        raise SyncError("the resolved review has no state marker")
    return _comment_text(_RESOLUTION_COMMENT_KINDS[decision]) + marker.group(0) + "\n" + BOT_REPLY_MARKER + "\n"


def _is_bot_actor(actor: object) -> bool:
    return isinstance(actor, Mapping) and actor.get("login") == BOT_AUTHOR_NAME and actor.get("type") == "Bot"


def verified_resolution(body: str, events: object) -> str:
    """Return a resolution only when a bot comment and bot close prove it.

    ``events`` is the REST issue timeline. The final close must be performed by
    the Actions bot, and a bot-authored outcome comment between the last reopen
    and that close must contain the exact marker in ``body``. This rejects
    hand closes, missing evidence, stale approvals after reopen, and body edits
    that change either SHA or the decision without a corresponding bot comment.
    """
    decision = parse_resolved(body)
    if not decision:
        return ""
    if not isinstance(events, list):
        raise SyncError("the review timeline is not a JSON array")
    for event in events:
        if not isinstance(event, Mapping):
            raise SyncError("a review timeline entry is not an object")
    close_indexes = [index for index, event in enumerate(events) if event.get("event") == "closed"]
    if not close_indexes:
        return ""
    close_index = close_indexes[-1]
    if not _is_bot_actor(events[close_index].get("actor")):
        return ""
    # The issue list and timeline are fetched separately. A reopen after the
    # selected close means the review is no longer closed, even if the earlier
    # list still contains it; an older approval must not authorize that state.
    if any(event.get("event") == "reopened" for event in events[close_index + 1 :]):
        return ""
    expected_comment = render_resolution_comment(body, decision)
    # An old outcome comment cannot authorize a close after a later reopen.
    start = 0
    for index in range(close_index):
        if events[index].get("event") == "reopened":
            start = index + 1
    # A failed close can leave an issue open after its outcome comment. A later
    # command can then add another outcome before the close succeeds, without
    # a reopen. Accept only the latest bot resolution-style reply, not any
    # older comment that happens to match the current body. Other bot replies
    # are irrelevant; a malformed resolution-style reply fails closed too.
    outcome_comment: str | None = None
    for event in reversed(events[start:close_index]):
        if event.get("event") != "commented" or not _is_bot_actor(event.get("actor")):
            continue
        event_body = event.get("body")
        if not isinstance(event_body, str):
            return ""
        if BOT_REPLY_MARKER not in event_body or "snapshot-review:" not in event_body:
            continue
        outcome_comment = event_body
        break
    if outcome_comment != expected_comment:
        return ""
    return decision


def _comment_text(kind: str, *, error: str | None = None, pr_url: str | None = None) -> str:
    """Return the visible text of a bot comment, without the hidden marker."""
    if kind == DECISION_NOT_ALONE:
        return "Nothing changed. " + _ONE_COMMAND_SENTENCE + "\n"
    if kind == DECISION_UNAUTHORIZED:
        return "Only an authorized maintainer can use `/restore` or `/approve`.\n"
    if kind == DECISION_BOTH:
        return "Please choose one: reply `/restore` or `/approve` on a line of its own, not both in one comment.\n"
    if kind == DECISION_STALE:
        return (
            "The snapshot changed since this issue was last updated. "
            "Please review the new version before choosing `/restore` or `/approve`.\n"
        )
    if kind == DECISION_UNREADABLE_APPROVE:
        detail = f" Error: {diagnostic_code(error)}" if error else ""
        return (
            "This snapshot cannot be approved as-is because it cannot be read." + detail + "\n"
            "Reply `/restore` to restore the previous snapshot, or fix the snapshot and review the updated issue.\n"
        )
    if kind == "manual_restore":
        return (
            "The snapshot now exactly matches the previous snapshot, so the edit was undone. "
            "Closing this issue and running a fresh sync.\n"
        )
    if kind == "approved":
        return "Approved. Closing this issue and running a fresh sync.\n"
    if kind == "restored":
        return "Restored the previous snapshot. Closing this issue and running a fresh sync.\n"
    if kind == "restore_pr":
        link = f" {pr_url}" if pr_url else ""
        return (
            "A direct restore was blocked, so the restoration is offered in a pull request:" + link + "\n"
            "The bot stays paused until that restoration is reviewed and merged.\n"
        )
    if kind == "stale_pr":
        return (
            "Closing: a maintainer changed the saved snapshot outside a verified bot update, so this pull request "
            "may be based on a snapshot the bot no longer accepts. Do not merge it. Resolve the snapshot review "
            "issue first; the next sync opens a fresh pull request.\n"
        )
    if kind == "restore_body":
        return (
            "## Restore the previously accepted snapshot\n\n"
            "A maintainer edit to the snapshot is under review and the bot is paused. Branch protection blocked a "
            "direct restore, so this pull request restores only the snapshot file to the version from before the "
            "first manual edit.\n\n"
            "Merge this pull request to resume syncing. The snapshot review issue closes once the restored "
            "snapshot reaches the default branch.\n"
        )
    if kind == "reopened":
        return (
            "Closing this issue is not a decision, and the snapshot still matches the version under review, "
            "so the review is reopened. The bot stays paused. Reply `/restore` or `/approve` to resolve it.\n"
        )
    if kind == "investigate":
        return (
            "The previous snapshot cannot be identified. "
            "Please investigate rather than guessing; the bot stays paused.\n"
        )
    if kind == "investigate_latest":
        return (
            "The latest snapshot cannot be identified. Please investigate rather than guessing; the bot stays paused.\n"
        )
    raise SyncError(f"unknown comment kind: {kind}")


def classify_command(
    *,
    body: str,
    association: str | None,
    author: str | None,
    current_bytes: bytes | None,
    latest_bytes: bytes | None,
) -> CommandDecision:
    """Classify one issue comment without acting on it.

    Checks run in order: the bot's own reply marker, whether the comment names a
    command at all, authorization, ambiguity, a mention without an instruction,
    stale snapshot, then readability for ``/approve``. A comment that names no
    command is ``no_command`` for anyone, so ordinary discussion gets no reply.
    Naming both commands anywhere in an authorized comment is ambiguous and never
    acts, even when only one of them stands alone on a line. A command must be the
    only text on its line to count as an instruction, so prose that mentions
    ``/restore`` does not move the snapshot; an authorized comment that only
    mentions one is ``not_alone`` and gets a reply saying why nothing changed. A
    stale snapshot (current bytes differ from the bytes shown in the issue) never
    yields an action, so an outdated version is not acted on.
    """
    has_restore, has_approve = parse_commands(body)
    issued_restore, issued_approve = parse_instructions(body)
    if BOT_REPLY_MARKER in body or (not has_restore and not has_approve):
        return CommandDecision(decision=DECISION_NO_COMMAND, has_restore=has_restore, has_approve=has_approve)
    if not is_authorized(association, author):
        return CommandDecision(decision=DECISION_UNAUTHORIZED, has_restore=has_restore, has_approve=has_approve)
    if (has_restore and has_approve) or (issued_restore and issued_approve):
        return CommandDecision(decision=DECISION_BOTH, has_restore=has_restore, has_approve=has_approve)
    if not issued_restore and not issued_approve:
        return CommandDecision(decision=DECISION_NOT_ALONE, has_restore=has_restore, has_approve=has_approve)
    if not bytes_equal(current_bytes, latest_bytes):
        return CommandDecision(decision=DECISION_STALE, has_restore=has_restore, has_approve=has_approve)
    if issued_approve:
        readable, error = is_approvable(current_bytes)
        if not readable:
            return CommandDecision(
                decision=DECISION_UNREADABLE_APPROVE,
                has_restore=has_restore,
                has_approve=has_approve,
                error=error,
            )
        return CommandDecision(decision=DECISION_APPROVE, has_restore=has_restore, has_approve=has_approve)
    return CommandDecision(decision=DECISION_RESTORE, has_restore=has_restore, has_approve=has_approve)


def _open_github_output(path: str) -> TextIO:
    """Open a regular GitHub output file for append and reject nonregular files."""
    target = Path(path)
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT
    fd = _open_regular_file_descriptor(target, flags, mode=0o666, follow_symlinks=False)
    try:
        handle = os.fdopen(fd, "a", encoding="utf-8")
        fd = -1
        return handle
    finally:
        if fd >= 0:
            os.close(fd)


def _write_github_outputs(**outputs: str | int | bool) -> None:
    """Expose step outputs when running inside GitHub Actions."""
    path = os.environ.get("GITHUB_OUTPUT")
    if not path:
        return
    lines = []
    for key, value in outputs.items():
        text = str(value).lower() if isinstance(value, bool) else str(value)
        lines.append(f"{key}={' '.join(text.splitlines())}")
    try:
        with _open_github_output(path) as handle:
            handle.write("\n".join(lines) + "\n")
    except (OSError, ValueError) as exc:
        raise SyncError(
            write_error_message(f"the GitHub step outputs at {display_path(path)}", error_reason(exc))
        ) from exc


def _read_bounded_bytes(path: Path) -> bytes | None:
    """Read a bounded regular file, returning ``None`` only when it is missing."""
    try:
        raw = read_bounded_regular_file(path, MAX_FILE_BYTES)
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        raise SyncError(read_error_message(display_path(path), error_reason(exc))) from exc
    if len(raw) > MAX_FILE_BYTES:
        raise SyncError(size_limit_message(display_path(path), MAX_FILE_BYTES))
    return raw


def _read_text_file(path: Path) -> str:
    """Read a text file as UTF-8, raising SyncError with a readable reason."""
    raw = _read_bounded_bytes(path)
    if raw is None:
        raise SyncError(read_error_message(display_path(path), "no such file"))
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SyncError(read_error_message(display_path(path), f"not valid UTF-8: {exc.reason}")) from exc


def _read_snapshot_file(path: Path) -> bytes | None:
    """Read snapshot bytes for comparison, returning ``None`` if the file is missing.

    Unlike the text readers, an oversized file is handed back truncated to one
    byte past the limit rather than raised: ``parse_snapshot_bytes`` then reports
    it as an unreadable snapshot inside the issue, and the maintainer still gets
    the review and its `/restore` offer instead of a failed workflow step.
    """
    try:
        return read_bounded_regular_file(path, MAX_SNAPSHOT_BYTES)
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        raise SyncError(read_error_message(display_path(path), error_reason(exc))) from exc


def _read_json_file(path: Path) -> object:
    """Decode a JSON file written by the ``gh`` CLI."""
    raw = _read_text_file(path)
    try:
        return strict_json_loads(raw)
    except (RecursionError, ValueError) as exc:
        raise SyncError(f"{display_path(path)} is not valid JSON: {_one_line(str(exc))}") from exc


def _write_text_file(path: Path, content: str) -> None:
    """Write a text file as UTF-8, raising SyncError with a readable reason."""
    try:
        path.write_text(content, encoding="utf-8")
    except (OSError, ValueError) as exc:
        raise SyncError(write_error_message(display_path(path), error_reason(exc))) from exc


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line parser (also used by the tests as the CLI contract)."""
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    compare = subparsers.add_parser("compare", help="render the snapshot-review issue body")
    compare.add_argument("--previous", required=True, metavar="PATH", help="previous snapshot file")
    compare.add_argument("--current", required=True, metavar="PATH", help="latest snapshot file")
    compare.add_argument("--restore-sha", required=True, metavar="SHA", help="restore-point commit SHA")
    compare.add_argument("--latest-sha", required=True, metavar="SHA", help="latest snapshot commit SHA")
    compare.add_argument("--repo", required=True, metavar="REPO", help="repository as owner/repo")
    compare.add_argument("--origin", required=True, choices=("human", "unverifiable"), help="change origin")
    compare.add_argument("--snapshot", default="", metavar="PATH", help="snapshot file path to name in the notice")
    compare.add_argument(
        "--origin-reason",
        default="",
        metavar="TEXT",
        help="why the origin could not be verified, shown only for an unattributed change",
    )
    compare.add_argument(
        "--previous-unavailable",
        action="store_true",
        help="the restore point could not be read for a reason other than a verified absence",
    )
    compare.add_argument("--output", required=True, metavar="PATH", help="issue body output file")

    marker = subparsers.add_parser("parse-marker", help="extract restore and latest SHAs from an issue body")
    marker.add_argument("--body-file", required=True, metavar="PATH", help="issue body file")
    marker.add_argument(
        "--timeline-file",
        metavar="PATH",
        help="REST timeline JSON; when supplied, resolved is verified from it",
    )

    resolve = subparsers.add_parser("mark-resolved", help="record how a review was resolved in the issue body")
    resolve.add_argument("--body-file", required=True, metavar="PATH", help="issue body file")
    resolve.add_argument("--decision", required=True, metavar="DECISION", help="approved, restored, or undone")
    resolve.add_argument(
        "--latest-sha",
        metavar="SHA",
        help="bind the resolution to the actual restore commit instead of the reviewed edit",
    )
    resolve.add_argument("--output", required=True, metavar="PATH", help="resolved body output file")

    resolution_comment = subparsers.add_parser(
        "render-resolution-comment", help="render a bot outcome comment with the exact resolution marker"
    )
    resolution_comment.add_argument("--body-file", required=True, metavar="PATH", help="resolved issue body file")
    resolution_comment.add_argument(
        "--decision", required=True, metavar="DECISION", help="approved, restored, or undone"
    )
    resolution_comment.add_argument("--output", required=True, metavar="PATH", help="comment output file")

    command = subparsers.add_parser("parse-command", help="classify one issue comment")
    command.add_argument("--comment-body-file", required=True, metavar="PATH", help="comment body file")
    command.add_argument("--association", required=True, metavar="ASSOCIATION", help="comment author association")
    command.add_argument("--author", default="", metavar="AUTHOR", help="comment author login")
    command.add_argument("--current", required=True, metavar="PATH", help="current snapshot file")
    command.add_argument("--latest", required=True, metavar="PATH", help="snapshot file at the issue version")

    comment = subparsers.add_parser("render-comment", help="render a bot comment body")
    comment.add_argument("--kind", required=True, metavar="KIND", help="comment kind")
    comment.add_argument("--output", required=True, metavar="PATH", help="comment output file")
    comment.add_argument("--error", default=None, metavar="ERROR", help="parse error for unreadable approvals")
    comment.add_argument("--pr-url", default=None, metavar="URL", help="restoration pull request URL")

    manual = subparsers.add_parser("check-manual-restore", help="check for an exact manual restore")
    manual.add_argument("--current", required=True, metavar="PATH", help="current snapshot file")
    manual.add_argument("--restore", required=True, metavar="PATH", help="restore-point snapshot file")

    evidence = subparsers.add_parser(
        "git-evidence",
        help="list the commits of a push from git's full history, run in a checkout that holds it",
    )
    evidence.add_argument("--snapshot", required=True, metavar="PATH", help="snapshot path in the repository")
    evidence.add_argument("--before", required=True, metavar="SHA", help="push before SHA")
    evidence.add_argument("--after", required=True, metavar="SHA", help="push after SHA")

    push = subparsers.add_parser("classify-push", help="classify the origin of a push's snapshot change")
    push.add_argument(
        "--event-file",
        metavar="PATH",
        help="GitHub event payload file; used when no --git-evidence file is given",
    )
    push.add_argument(
        "--git-evidence",
        metavar="PATH",
        help="JSON from git-evidence; when given, git decides and the payload is not read",
    )
    push.add_argument("--snapshot", metavar="PATH", help="snapshot path as the event lists it (event-file path)")
    push.add_argument("--before", metavar="SHA", help="push before SHA (event-file path)")
    push.add_argument("--after", metavar="SHA", help="push after SHA (event-file path)")
    push.add_argument(
        "--snapshot-in-push",
        default="",
        choices=("", "yes", "no"),
        metavar="YES_OR_NO",
        help="git's answer to whether this push changed the snapshot file",
    )

    verify = subparsers.add_parser("verify-body", help="verify an issue body and its complete GraphQL edit provenance")
    verify.add_argument(
        "--issue-file",
        required=True,
        action="append",
        metavar="PATH",
        help="GraphQL issue response JSON file; repeat for each edit-history page",
    )
    verify.add_argument("--number", required=True, type=int, metavar="NUMBER", help="expected issue number")
    verify.add_argument("--title", required=True, metavar="TITLE", help="expected exact issue title")
    verify.add_argument("--state", required=True, choices=("OPEN", "CLOSED"), help="expected issue state")
    verify.add_argument(
        "--body-file",
        metavar="PATH",
        help="optional REST body that must exactly match the GraphQL body",
    )
    verify.add_argument("--output", required=True, metavar="PATH", help="verified issue body output file")

    validate = subparsers.add_parser(
        "validate-review-list", help="reject title edits that could hide a snapshot review"
    )
    validate.add_argument("--list-file", required=True, metavar="PATH", help="gh issue list JSON file")
    validate.add_argument(
        "--timeline-dir",
        required=True,
        metavar="PATH",
        help="directory containing REST timelines named <issue-number>.json",
    )

    issue = subparsers.add_parser("select-issue", help="find the open snapshot-review issue")
    issue.add_argument("--list-file", required=True, metavar="PATH", help="gh issue list JSON file")
    issue.add_argument("--output", required=True, metavar="PATH", help="issue body output file")
    issue.add_argument("--newest", action="store_true", help="pick the highest-numbered match instead of the lowest")
    issue.add_argument(
        "--unresolved-only",
        action="store_true",
        help="ignore issues whose marker has verified resolution provenance",
    )
    issue.add_argument(
        "--resolved-only",
        action="store_true",
        help="keep only issues with verified resolution provenance",
    )
    issue.add_argument(
        "--timeline-dir",
        metavar="PATH",
        help="directory containing REST timeline JSON named <issue-number>.json",
    )

    subparsers.add_parser("issue-title", help="print the review issue title")
    return parser


def _run_compare(args: argparse.Namespace) -> int:
    previous = _read_snapshot_file(Path(args.previous))
    current = _read_snapshot_file(Path(args.current))
    body = render_issue_body(
        previous_bytes=previous,
        current_bytes=current,
        restore_sha=args.restore_sha,
        latest_sha=args.latest_sha,
        repository=args.repo,
        origin=args.origin,
        snapshot_path=args.snapshot,
        origin_reason=args.origin_reason,
        previous_unavailable=args.previous_unavailable,
    )
    _write_text_file(Path(args.output), body)
    return 0


def _run_verify_body(args: argparse.Namespace) -> int:
    payloads = [_read_json_file(Path(path)) for path in args.issue_file]
    expected_body = _read_text_file(Path(args.body_file)) if args.body_file is not None else None
    body = verify_issue_body_pages(
        payloads,
        number=args.number,
        title=args.title,
        state=args.state,
        expected_body=expected_body,
    )
    _write_text_file(Path(args.output), body)
    print("verified=true")
    return 0


def _run_parse_marker(args: argparse.Namespace) -> int:
    body = _read_text_file(Path(args.body_file))
    restore, latest = parse_marker(body)
    if args.timeline_file is None:
        resolved = parse_resolved(body)
    else:
        resolved = verified_resolution(body, _read_json_file(Path(args.timeline_file)))
    _write_github_outputs(restore_sha=restore or "", latest_sha=latest or "", resolved=resolved)
    print(f"restore_sha={restore or ''}")
    print(f"latest_sha={latest or ''}")
    print(f"resolved={resolved}")
    return 0


def _run_mark_resolved(args: argparse.Namespace) -> int:
    body = _read_text_file(Path(args.body_file))
    _write_text_file(Path(args.output), mark_resolved(body, args.decision, latest_sha=args.latest_sha))
    return 0


def _run_render_resolution_comment(args: argparse.Namespace) -> int:
    body = _read_text_file(Path(args.body_file))
    _write_text_file(Path(args.output), render_resolution_comment(body, args.decision))
    return 0


def _run_parse_command(args: argparse.Namespace) -> int:
    comment_body = _read_text_file(Path(args.comment_body_file))
    current = _read_snapshot_file(Path(args.current))
    latest = _read_snapshot_file(Path(args.latest))
    decision = classify_command(
        body=comment_body,
        association=args.association,
        author=args.author or None,
        current_bytes=current,
        latest_bytes=latest,
    )
    _write_github_outputs(decision=decision.decision, error=decision.error or "")
    print(f"decision={decision.decision}")
    print(f"error={decision.error or ''}")
    return 0


def _run_render_comment(args: argparse.Namespace) -> int:
    body = render_comment(args.kind, error=args.error, pr_url=args.pr_url)
    _write_text_file(Path(args.output), body)
    return 0


def _run_check_manual_restore(args: argparse.Namespace) -> int:
    current = _read_snapshot_file(Path(args.current))
    restore = _read_snapshot_file(Path(args.restore))
    manual = bytes_equal(current, restore)
    _write_github_outputs(manual_restore=manual)
    print(f"manual_restore={str(manual).lower()}")
    return 0


def _run_git_evidence(args: argparse.Namespace) -> int:
    evidence = collect_git_evidence(before=args.before, after=args.after, snapshot_path=args.snapshot)
    print(json.dumps(evidence, sort_keys=True))
    return 0


def _run_classify_push(args: argparse.Namespace) -> int:
    if args.git_evidence is not None:
        origin, reason = classify_push_from_evidence(_read_json_file(Path(args.git_evidence)))
    elif args.event_file is not None:
        if args.snapshot is None or args.before is None or args.after is None:
            raise SyncError("classify-push with --event-file needs --snapshot, --before, and --after")
        payload = _read_json_file(Path(args.event_file))
        origin, reason = classify_push_detail(
            payload,
            snapshot_path=args.snapshot,
            before=args.before,
            after=args.after,
            snapshot_in_push={"yes": True, "no": False}.get(args.snapshot_in_push),
        )
    else:
        raise SyncError("classify-push needs --git-evidence or --event-file")
    _write_github_outputs(origin=origin)
    print(f"origin={origin}")
    if reason:
        print(f"reason={reason}")
    return 0


def _load_timelines(payload: object, directory: Path) -> dict[int, object]:
    """Load the available server timelines for numbered issue-list entries."""
    if not isinstance(payload, list):
        raise SyncError("the review-issue list is not a JSON array")
    if not directory.is_dir():
        raise SyncError(read_error_message(display_path(directory), "not a directory"))
    timelines: dict[int, object] = {}
    for item in payload:
        if not isinstance(item, Mapping):
            continue
        number = item.get("number")
        if not isinstance(number, int) or isinstance(number, bool):
            continue
        timeline_file = directory / f"{number}.json"
        if timeline_file.exists():
            timelines[number] = _read_json_file(timeline_file)
    return timelines


def _run_validate_review_list(args: argparse.Namespace) -> int:
    payload = _read_json_file(Path(args.list_file))
    timelines = _load_timelines(payload, Path(args.timeline_dir))
    validate_review_list(payload, timelines=timelines)
    print("validated=true")
    return 0


def _run_select_issue(args: argparse.Namespace) -> int:
    payload = _read_json_file(Path(args.list_file))
    timelines: dict[int, object] | None = None
    if args.unresolved_only or args.resolved_only:
        if args.timeline_dir is None:
            raise SyncError("resolution filtering requires --timeline-dir")
        timelines = _load_timelines(payload, Path(args.timeline_dir))
    found = select_issue(
        payload,
        newest=args.newest,
        unresolved_only=args.unresolved_only,
        resolved_only=args.resolved_only,
        timelines=timelines,
    )
    if found is None:
        _write_github_outputs(found=False, issue_number="")
        print("found=false")
        print("issue_number=")
        return 0
    number, body = found
    _write_text_file(Path(args.output), body)
    _write_github_outputs(found=True, issue_number=number)
    print("found=true")
    print(f"issue_number={number}")
    return 0


def main(argv: list[str] | None = None) -> int:
    """Run the snapshot-review helper and return the process exit status."""
    os.environ.setdefault("PYTHON_COLORS", "0")
    for stream in (sys.stdout, sys.stderr):
        # Test streams may not support reconfiguration; leave them unchanged.
        with contextlib.suppress(AttributeError, OSError, ValueError):
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")  # type: ignore[union-attr]
    args = build_parser().parse_args(argv)
    logging.basicConfig(stream=sys.stderr, level=logging.INFO, format="%(message)s", force=True)
    try:
        if args.command == "compare":
            return _run_compare(args)
        if args.command == "verify-body":
            return _run_verify_body(args)
        if args.command == "parse-marker":
            return _run_parse_marker(args)
        if args.command == "mark-resolved":
            return _run_mark_resolved(args)
        if args.command == "render-resolution-comment":
            return _run_render_resolution_comment(args)
        if args.command == "parse-command":
            return _run_parse_command(args)
        if args.command == "render-comment":
            return _run_render_comment(args)
        if args.command == "check-manual-restore":
            return _run_check_manual_restore(args)
        if args.command == "git-evidence":
            return _run_git_evidence(args)
        if args.command == "classify-push":
            return _run_classify_push(args)
        if args.command == "validate-review-list":
            return _run_validate_review_list(args)
        if args.command == "select-issue":
            return _run_select_issue(args)
        if args.command == "issue-title":
            print(ISSUE_TITLE)
            return 0
        raise SyncError(f"unknown command: {args.command}")
    except SyncError as exc:
        LOGGER.error("error: %s", exc)
        return 2
    except OSError as exc:
        LOGGER.error("error: %s", error_reason(exc))
        return 2
    except KeyboardInterrupt:
        LOGGER.warning("interrupted.")
        return 130


if __name__ == "__main__":
    sys.exit(main())
