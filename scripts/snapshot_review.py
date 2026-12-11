"""Snapshot review decisions and storage; callers must verify and serialize I/O.

This module does not inspect GitHub events, publish issues, or protect the sync. A
caller may mark a bot proposal verified only after checking its provenance and
merged contents, and must serialize state changes with the corresponding I/O.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import subprocess  # nosec B404
from dataclasses import dataclass
from pathlib import Path

from playerlist import MAX_FILE_BYTES, strict_json_loads
from sources import HackerpoliceIndex, SyncError, _parse_document

_HASH = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)
_COMMAND = re.compile(r"/(restore|approve)", re.ASCII | re.IGNORECASE)


def parse_command(comment: str) -> str | None:
    """Accept exactly one command, ignoring surrounding whitespace and ASCII case.

    This only recognizes syntax. The caller must authenticate the commenter,
    verify the issue and review state, and serialize execution before acting.
    """
    match = _COMMAND.fullmatch(comment.strip())
    return match.group(1).lower() if match is not None else None


def inspect_snapshot(raw: bytes) -> tuple[str, bool]:
    """Return a byte-exact digest and whether the snapshot can be read.

    The sync requires a JSON object with a players array, but permits unusable
    upstream rows. Do not reject those rows here: the saved snapshot preserves
    upstream bytes, and the index skips IDs it cannot normalize.
    """
    digest = hashlib.sha256(raw).hexdigest()
    if len(raw) > MAX_FILE_BYTES:
        return digest, False
    try:
        document = _parse_document(raw, "snapshot")
        HackerpoliceIndex.build(document, what="snapshot")
    except SyncError:
        return digest, False
    return digest, True


def snapshot_diagnostic(raw: bytes) -> str:
    """Describe whether a snapshot can be approved without exposing its content.

    JSON syntax diagnostics report only the first error. Other parse failures
    use a generic message because duplicate keys may contain untrusted text.
    """
    if len(raw) > MAX_FILE_BYTES:
        return "The snapshot exceeds the size limit and cannot be approved."
    try:
        document = _parse_document(raw, "snapshot")
        index = HackerpoliceIndex.build(document, what="snapshot")
    except SyncError as exc:
        cause = exc.__cause__
        if isinstance(cause, json.JSONDecodeError):
            return (
                f"The snapshot has a JSON syntax error at line {cause.lineno}, column {cause.colno}: "
                f"{cause.msg}. There may be additional errors."
            )
        return "The snapshot is unreadable or does not have a players array and cannot be approved."
    return (
        f"The snapshot is readable. {index.total} player rows were found; "
        f"Rows with unusable SteamIDs that will be skipped: {index.skipped}."
    )


def _check_hash(value: str) -> None:
    """Require a complete lowercase SHA-256 digest."""
    if _HASH.fullmatch(value) is None:
        raise ValueError("expected a full lowercase SHA-256 snapshot digest")


@dataclass(frozen=True)
class ReviewState:
    """Accepted digest and any changed digest awaiting maintainer review.

    ``shown`` is the pending digest last successfully published to the issue.
    A change must be published before it can be approved. Callers must not
    trust state obtained from an unprotected or unverified source.
    """

    accepted: str
    pending: str | None = None
    shown: str | None = None

    def __post_init__(self) -> None:
        _check_hash(self.accepted)
        if self.pending is not None:
            _check_hash(self.pending)
            if self.pending == self.accepted:
                raise ValueError("pending snapshot must differ from the accepted snapshot")
        if self.shown is not None:
            _check_hash(self.shown)
            if self.pending is None or self.shown != self.pending:
                raise ValueError("shown snapshot must be the pending snapshot")


def observe(state: ReviewState, current: str, *, verified_bot_proposal: str | None = None) -> ReviewState:
    """Compare the current snapshot with accepted state.

    ``verified_bot_proposal`` is trusted evidence supplied by the caller, not
    a claim inferred from a commit author or message. The caller must verify
    that the exact proposal was merged. Pending human review is never bypassed
    by a later bot proposal. Reverting exactly to the accepted bytes clears it.
    """
    _check_hash(current)
    if verified_bot_proposal is not None:
        _check_hash(verified_bot_proposal)
    if current == state.accepted:
        return ReviewState(state.accepted)
    if state.pending is None and verified_bot_proposal == current:
        return ReviewState(current)
    if current == state.pending:
        return state
    return ReviewState(state.accepted, pending=current)


def mark_shown(state: ReviewState, current: str) -> ReviewState:
    """Record the pending version only after it was published to the issue."""
    _check_hash(current)
    if state.pending != current:
        raise ValueError("cannot publish a snapshot that is not pending review")
    return ReviewState(state.accepted, pending=current, shown=current)


def approve(state: ReviewState, current: str, *, readable: bool) -> ReviewState:
    """Accept the displayed current version, if it is still readable.

    The caller must check the snapshot's JSON shape separately and recheck
    the current digest under the same serialization boundary used to persist
    this decision. A readable snapshot can still contain unusable upstream IDs.
    """
    _check_hash(current)
    if state.pending is None or state.pending != current or state.shown != current:
        raise ValueError("the current snapshot has not been shown for review")
    if not readable:
        raise ValueError("an unreadable snapshot cannot be approved")
    return ReviewState(current)


def restore_target(state: ReviewState, current: str) -> str:
    """Return the accepted digest only when the displayed edit is still current.

    This authorizes no write: callers must verify the previous bytes, check
    permissions, and use a conditional update so a racing edit is not lost.
    """
    _check_hash(current)
    if state.pending is None or state.pending != current or state.shown != current:
        raise ValueError("the current snapshot has not been shown for review")
    return state.accepted


@dataclass(frozen=True)
class StoredReview:
    """A review decision and the exact bytes needed to restore its baseline."""

    state: ReviewState
    baseline: bytes

    def __post_init__(self) -> None:
        if len(self.baseline) > MAX_FILE_BYTES:
            raise ValueError("accepted snapshot exceeds the size limit")
        if hashlib.sha256(self.baseline).hexdigest() != self.state.accepted:
            raise ValueError("accepted snapshot bytes do not match the review state")


class ReviewStorageError(Exception):
    """The saved review state could not be read or updated safely."""


class GitReviewStore:
    """Store review state on a dedicated Git ref using an explicit write lease.

    The caller must authenticate the remote and protect the ref from untrusted
    writers. A lease prevents one review writer from silently overwriting another;
    it does not lock the default branch or validate a bot proposal's origin.
    """

    REF = "refs/heads/bot/snapshot-review-state"

    def __init__(self, directory: Path) -> None:
        self.directory = directory

    def _git(self, *args: str, data: bytes | None = None) -> bytes:
        env = os.environ.copy()
        env.update(
            GIT_AUTHOR_NAME="Snapshot review bot",
            GIT_AUTHOR_EMAIL="41898282+github-actions[bot]@users.noreply.github.com",
            GIT_COMMITTER_NAME="Snapshot review bot",
            GIT_COMMITTER_EMAIL="41898282+github-actions[bot]@users.noreply.github.com",
            GIT_TERMINAL_PROMPT="0",
        )
        try:
            # Git and its argument list are selected by this module; no shell is used.
            result = subprocess.run(  # nosec B603 B607
                ["git", *args],
                input=data,
                capture_output=True,
                cwd=self.directory,
                env=env,
                timeout=60,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ReviewStorageError("could not run Git for review state") from exc
        if result.returncode:
            raise ReviewStorageError("Git could not read or update review state; no update was confirmed")
        return result.stdout

    def load(self) -> tuple[str, StoredReview] | None:
        """Fetch and validate the state, or return None only if the ref is absent."""
        listing = self._git("ls-remote", "--refs", "origin", self.REF)
        if not listing:
            return None
        try:
            revision, ref = listing.decode("ascii").strip().split("\t")
            if ref != self.REF or re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", revision) is None:
                raise ValueError("invalid ref")
            self._git("fetch", "--no-tags", "origin", revision)
            size = int(self._git("cat-file", "-s", f"{revision}:state.json"))
            if size > MAX_FILE_BYTES * 2 + 4096:
                raise ValueError("oversized state")
            document = strict_json_loads(self._git("show", f"{revision}:state.json").decode("utf-8"))
            if not isinstance(document, dict) or set(document) != {
                "version",
                "accepted",
                "pending",
                "shown",
                "baseline",
            }:
                raise ValueError("invalid state fields")
            if type(document["version"]) is not int or document["version"] != 1:
                raise ValueError("unsupported state version")
            if not isinstance(document["accepted"], str) or not isinstance(document["baseline"], str):
                raise ValueError("invalid state values")
            if any(
                value is not None and not isinstance(value, str) for value in (document["pending"], document["shown"])
            ):
                raise ValueError("invalid state digests")
            baseline = base64.b64decode(document["baseline"], validate=True)
            state = ReviewState(document["accepted"], document["pending"], document["shown"])
            return revision, StoredReview(state, baseline)
        # Invalid encodings and base64 are ValueError subclasses.
        except (ValueError, TypeError, RecursionError) as exc:
            raise ReviewStorageError("saved review state is invalid") from exc

    def save(self, review: StoredReview, expected_revision: str | None) -> str:
        """Save with a lease; a missing revision requires the ref to be absent."""
        if expected_revision is not None and re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", expected_revision) is None:
            raise ValueError("invalid expected Git revision")
        document = {
            "version": 1,
            "accepted": review.state.accepted,
            "pending": review.state.pending,
            "shown": review.state.shown,
            "baseline": base64.b64encode(review.baseline).decode("ascii"),
        }
        data = json.dumps(document, sort_keys=True, separators=(",", ":")).encode("utf-8")
        blob = self._git("hash-object", "-w", "--stdin", data=data).decode("ascii").strip()
        tree = self._git("mktree", data=f"100644 blob {blob}\tstate.json\n".encode()).decode("ascii").strip()
        args = ["commit-tree", tree]
        if expected_revision is not None:
            args.extend(("-p", expected_revision))
        commit = self._git(*args, data=b"Update snapshot review state\n").decode("ascii").strip()
        expected = expected_revision or ""
        self._git("push", f"--force-with-lease={self.REF}:{expected}", "origin", f"{commit}:{self.REF}")
        return commit
