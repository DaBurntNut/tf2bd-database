"""Sync policy: promote and demote entries against the hackerpolice list.

The six behaviors the sync is held to, in plain words:

1. A local entry with ``suspicious`` and/or ``racist`` that matches the list by
   SteamID gains ``cheater``; ``suspicious`` is removed, other attributes stay,
   and no proof is added. An entry already tagged ``cheater`` is not promoted.
2. Membership is the upstream signal: this module does not inspect the source
   entry's ``attributes``. Its ``proof`` values are displayed in promotion rows
   only; they are never copied into the local database.
3. With ``--demote``, only IDs in the previous snapshot and absent from the
   current usable-ID index become candidates. A matching local ``cheater``
   entry without ``racist`` is removed whole, including other attributes and
   proof values.
4. A matching local ``cheater`` + ``racist`` entry loses ``cheater`` and keeps
   its other attributes. Its proof values survive only if they pass the exact,
   single-line prefix rule in :func:`is_racist_proof`; the code does not verify
   authorship or inspect the reason text.
5. ``snapshot/playerlist.vorobey-hackerpolice.json`` stores the raw bytes of the
   last accepted upstream file, never a re-serialized version. When removals
   are present but demotion is disabled or the safety guard vetoes them, it is
   held back so those IDs remain candidates.
6. The report counts every ID in the snapshot/current usable-ID difference and
   lists up to 300 in a table (or fewer when the body budget requires), with an
   overflow note. A final body cut can omit later content and is marked.
   (``render_removed_table`` in ``report.py``.)

All six behaviors are covered by the test suite.

Demotion is opt-in via ``--demote`` and is deliberately limited to IDs passed
as "removed upstream" (present in the previous snapshot, absent from the
current usable-ID index). A local entry whose SteamID is outside the previous
snapshot is not a demotion candidate; this policy does not infer its origin.

This module never authors proof text. Upstream proof display values are
carried in ``Change`` records for review output and are never stored in the
local database. For a demotion candidate retained with ``racist``, proof
values that fail the retention rule are removed; if a present ``proof`` key
has no values left, it is deleted. A candidate tagged ``cheater`` without
``racist`` is removed whole, including its proof.
"""

from __future__ import annotations

import re
from collections.abc import Collection
from dataclasses import dataclass
from typing import Any

from playerlist import (
    Player,
    PlayerList,
    normalize_steamid,
    order_attributes,
    player_name,
    sort_players,
)
from sources import HackerpoliceIndex

PROMOTABLE_ATTRIBUTES = frozenset({"suspicious", "racist"})
DROPPED_ATTRIBUTE = "suspicious"
PROMOTED_TO = "cheater"

__all__ = [
    "MAX_EVIDENCE_LINKS",
    "MAX_EVIDENCE_LINK_CHARS",
    "RACIST_PROOF_PREFIX",
    "Change",
    "demote",
    "is_racist_proof",
    "promote",
    "sync",
]

# The report's display cap for one upstream proof value in the evidence column.
# ``_evidence_links`` clips to one character beyond it, so a value sitting
# exactly at the cap stays distinguishable from one that was cut short.
MAX_EVIDENCE_LINK_CHARS = 500
MAX_EVIDENCE_LINKS = 10

# How much of a long proof value to keep, named once so the cap and the extra
# character cannot drift apart. The slice below is the only thing that bounds
# the text, so a second copy of this width would be a knob that turns nothing.
_EVIDENCE_LINK_KEEP_CHARS = MAX_EVIDENCE_LINK_CHARS + 1


# Exact opening used by the automatic racist-record format. This is a
# string-format test, not proof of who authored a value.
RACIST_PROOF_PREFIX = "[auto] automatically marked: Racist | reason: "
# Proof values must be single-line; reject embedded separators.
_LINE_BREAKS = re.compile(r"[\r\n\v\f\x1c-\x1e\x85\u2028\u2029]")


def is_racist_proof(proof: str) -> bool:
    """Whether a proof value passes the automatic-racist prefix rule.

    The value must contain no recognized line separator and must begin at
    character zero with ``RACIST_PROOF_PREFIX``. Matching is case-sensitive
    and does not strip padding. The text after the prefix is not inspected or
    validated: it may be empty, unquoted or missing a closing quote. The
    prefix by itself qualifies because it includes the required trailing space.

    This is a format check, not an authorship or evidence-quality check. A
    hand-written value with the exact prefix would pass; an actual event
    recorded in a different format would not. The shipped database's values
    with this marker use the exact prefix, including its case and spacing. The
    report lists removed values subject to its row and byte limits, with
    overflow or truncation notes.

    A video URL, a note such as "Racist behavior...", or a record for another
    attribute does not match this retention rule and is removed on demotion.
    The policy does not decide what any such value might prove.
    """
    if _LINE_BREAKS.search(proof):
        return False
    return proof.startswith(RACIST_PROOF_PREFIX)


def _discarded_proofs(before: Any, kept: list[str]) -> tuple[str, ...]:
    """The proof values a demotion removes, in their original order.

    The report includes these values so a reviewer can inspect the removal.
    They may be notes, links, or automatically generated records; this module
    cannot establish who wrote them. A malformed (non-list) proof is reported
    as one rendered value if this helper is called directly. The CLI's normal
    load path validates present proof fields as lists of strings first.
    """
    if not isinstance(before, list):
        return (_shown_proof(before),)
    # Walk both lists with an index instead of popping from the front of the
    # kept list: pop(0) is O(n) per proof value, which made this O(n^2) on an entry
    # carrying thousands of them. Kept lines are consumed in order.
    kept_lines = list(kept)
    kept_at = 0
    discarded: list[str] = []
    for line in before:
        if kept_at < len(kept_lines) and isinstance(line, str) and line == kept_lines[kept_at]:
            kept_at += 1
            continue
        discarded.append(_shown_proof(line))
    return tuple(discarded)


def _shown_proof(value: Any) -> str:
    """A proof value as text, so a non-string entry can still be named."""
    return value if isinstance(value, str) else repr(value)


def _filter_racist_proofs(proofs: Any) -> list[str]:
    """Keep only single-line proof strings accepted by :func:`is_racist_proof`.

    When a snapshot-confirmed ``cheater`` + ``racist`` entry is demoted to
    ``racist``, the policy preserves strings matching the exact prefix rule
    and removes every other proof value. This is a format rule: the filter
    does not determine who wrote a value or what it supports. A malformed
    (non-list) proof yields an empty list because it cannot supply a string
    that passes the retention rule.
    """
    if not isinstance(proofs, list):
        return []
    return [p for p in proofs if isinstance(p, str) and is_racist_proof(p)]


@dataclass(frozen=True)
class Change:
    """One changed player, as reported in the Markdown summary.

    ``kind`` is ``"promote"`` when ``cheater`` was added, ``"demote"`` when
    ``cheater`` was removed (or the whole entry was dropped).
    """

    steamid: str
    name: str
    before: tuple[str, ...]
    after: tuple[str, ...]
    evidence: tuple[str, ...] = ()
    kind: str = "promote"
    evidence_omitted: int = 0
    removed_proofs: tuple[str, ...] = ()


def _evidence_links(entry: dict[str, Any]) -> tuple[tuple[str, ...], int]:
    """Return bounded, de-duplicated proof display values and their omitted count."""
    proofs = entry.get("proof")
    if not isinstance(proofs, list):
        return (), 0

    links: list[str] = []
    shown: set[str] = set()
    omitted = 0
    for item in proofs:
        if not isinstance(item, str):
            continue
        link = item.strip()
        if not link:
            continue
        link = link[:_EVIDENCE_LINK_KEEP_CHARS]
        if link in shown:
            continue
        if len(links) < MAX_EVIDENCE_LINKS:
            shown.add(link)
            links.append(link)
        else:
            # Count omitted proof values without retaining them.
            omitted += 1
    return tuple(links), omitted


def promote(database: PlayerList, index: HackerpoliceIndex) -> list[Change]:
    """Apply the promotion policy in place and return what changed.

    Eligible local entries with ``suspicious`` and/or ``racist`` gain
    ``cheater`` when their canonical SteamID matches; ``suspicious`` is removed,
    while ``racist`` and other attributes are kept. Entries already tagged
    ``cheater`` and entries without either promotion attribute are unchanged.

    Upstream membership by canonical SteamID is the promotion signal. The
    source entry's ``attributes`` are ignored. Its ``proof`` values are read
    separately for display in the change record's evidence column.

    The database is NOT sorted here; call ``sync()`` to sort once after all
    changes are applied.
    """
    changes: list[Change] = []
    players = database.get("players")
    if not isinstance(players, list):
        return changes

    for player in players:
        if not isinstance(player, dict):
            continue

        canonical = normalize_steamid(player.get("steamid"))
        if canonical is None:
            continue

        entry = index.by_steamid.get(canonical)
        if entry is None:
            continue

        attributes = player.get("attributes")
        if not isinstance(attributes, list) or not attributes:
            continue
        if not all(isinstance(attribute, str) for attribute in attributes):
            continue

        before = tuple(attributes)
        if PROMOTED_TO in before:
            continue
        if not PROMOTABLE_ATTRIBUTES.intersection(before):
            continue

        after = tuple(order_attributes({*before, PROMOTED_TO} - {DROPPED_ATTRIBUTE}))
        player["attributes"] = list(after)

        evidence, evidence_omitted = _evidence_links(entry)

        changes.append(
            Change(
                steamid=canonical,
                name=player_name(player),
                before=before,
                after=after,
                evidence=evidence,
                evidence_omitted=evidence_omitted,
            )
        )

    return changes


def _demoted_entry(player: Player, removed: frozenset[str]) -> tuple[bool, Change | None]:
    """Apply the demotion rule to ONE entry, in place.

    Returns ``(keep_entry, change)``: ``change`` is ``None`` when the rule does
    not apply to this entry, and ``keep_entry`` says whether the entry survives
    (a ``cheater``+``racist`` entry keeps ``racist``; a ``cheater`` entry
    without ``racist`` is dropped, even if it has other attributes). Entries
    with an unusable SteamID or malformed attributes are left untouched --
    ``validate()`` reports those before a run ever writes anything. A malformed
    proof on a racist entry is discarded because it cannot pass the retention
    rule; the CLI validator rejects malformed proof shapes before this function.
    """
    if not isinstance(player, dict):
        return True, None

    canonical = normalize_steamid(player.get("steamid"))
    if canonical is None:
        return True, None

    if canonical not in removed:
        return True, None

    attributes = player.get("attributes")
    if not isinstance(attributes, list) or not attributes:
        return True, None
    if not all(isinstance(attribute, str) for attribute in attributes):
        return True, None

    before = tuple(attributes)
    if PROMOTED_TO not in before:
        return True, None

    if "racist" not in before:
        return False, Change(
            steamid=canonical,
            name=player_name(player),
            before=before,
            after=(),
            kind="demote",
        )

    after = tuple(order_attributes({*before} - {PROMOTED_TO}))
    player["attributes"] = list(after)

    # Keep values that pass the prefix rule and omit the key if none remain.
    # This sync does not create proof values, but that does not establish who
    # wrote the ones it removes; the report names the removed values instead
    # of implying that only the attribute changed.
    removed_proofs: tuple[str, ...] = ()
    if "proof" in player:
        before_proofs = player.get("proof")
        kept_proofs = _filter_racist_proofs(before_proofs)
        removed_proofs = _discarded_proofs(before_proofs, kept_proofs)
        if kept_proofs:
            player["proof"] = kept_proofs
        else:
            del player["proof"]

    return True, Change(
        steamid=canonical,
        name=player_name(player),
        before=before,
        after=after,
        kind="demote",
        removed_proofs=removed_proofs,
    )


def demote(database: PlayerList, removed_ids: Collection[str]) -> list[Change]:
    """Remove ``cheater`` (or the whole entry) for IDs removed upstream.

    ``removed_ids`` must be exactly the canonical SteamIDs in the previous
    snapshot but absent from the current usable-ID index, computed by the
    caller -- deliberately not every cheater missing from the current index.
    A local entry whose ID is outside the snapshot baseline is not a candidate,
    regardless of how that entry was created.

    * ``cheater`` + ``racist``       -> only ``cheater`` is removed (``racist`` kept)
    * ``cheater`` alone (or with any other attribute but ``racist``) -> whole entry removed

    Entries whose SteamID is not in ``removed_ids``, or without ``cheater``,
    are untouched.

    The database is NOT sorted here; call ``sync()`` to sort once after all
    changes are applied.
    """
    removed = frozenset(removed_ids)
    changes: list[Change] = []
    players = database.get("players")
    if not isinstance(players, list):
        return changes

    kept: list[Player] = []
    for player in players:
        keep, change = _demoted_entry(player, removed)
        if change is not None:
            changes.append(change)
        if keep:
            kept.append(player)

    database["players"] = kept
    return changes


def sync(
    database: PlayerList,
    index: HackerpoliceIndex,
    *,
    enable_demote: bool = False,
    removed_ids: Collection[str] = (),
) -> list[Change]:
    """Apply promotion and optionally demotion in one pass, sorting once.

    Demotion only runs when ``enable_demote`` is set AND the caller supplies
    ``removed_ids`` (previous snapshot minus current list). With the default
    empty ``removed_ids`` demotion is a safe no-op, so forgetting the
    snapshot can never fall back to deleting every unlisted cheater.

    Both ``promote`` and ``demote`` are applied, then the playerlist is
    sorted once. This avoids redundant sorting when both operations run.

    An ID that is listed in ``index`` (i.e. upstream lists it RIGHT NOW) is
    dropped from ``removed_ids`` before demotion. The caller already derives
    the set as "previous snapshot minus current list", so real runs never
    overlap -- but enforcing it here makes the operation idempotent no matter
    what a future caller passes, instead of promoting and demoting the same
    entry in one run.
    """
    changes: list[Change] = []
    changes.extend(promote(database, index))

    if enable_demote:
        changes.extend(demote(database, [steamid for steamid in removed_ids if steamid not in index.by_steamid]))

    players = database.get("players")
    if isinstance(players, list):
        database["players"] = sort_players(players)
    return changes
