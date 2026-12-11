"""Pure decisions for a snapshot review; callers must verify and persist state.

This module does not inspect GitHub, publish issues, or protect the sync. A
caller may mark a bot proposal verified only after checking its provenance and
merged contents, and must serialize state changes with the corresponding I/O.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass

from playerlist import MAX_FILE_BYTES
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
