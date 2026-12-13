"""Promotion and demotion policy for the local TF2BD playerlist.

Promotion uses canonical SteamID membership in the upstream index. A matching
local entry not already tagged ``cheater`` gains that tag when it has
``suspicious`` or ``racist``; ``suspicious`` is removed, and no upstream proof
is copied into the database.

Demotion is opt-in and applies only caller-supplied canonical removal IDs.
The sync CLI supplies IDs in the previous snapshot but absent from the
current usable-ID index. A matching ``cheater`` entry without
``racist`` is removed entirely. A ``cheater`` + ``racist`` entry loses
``cheater`` and retains only single-line proof values with the exact prefix
checked by :func:`is_racist_proof`. That check verifies format, not authorship
or evidence quality.

Upstream proof values are carried in ``Change`` records for report display
only. ``sync`` applies promotion and optional demotion, then sorts the
playerlist once.
"""

from __future__ import annotations

import re
from collections.abc import Collection
from dataclasses import dataclass
from typing import Any

from playerlist import (
    _UNSAFE_TRUNCATION_PREVIEW,
    Player,
    PlayerList,
    _can_truncate_without_exposing_credentials,
    _shorten_preview,
    _shown,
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
    "MAX_REMOVED_PROOF_CHARS",
    "MAX_REMOVED_PROOF_EXAMPLES",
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
# The report displays at most 100 removed-proof rows. Keep only that many
# examples in each change record and count every later value without retaining it.
MAX_REMOVED_PROOF_EXAMPLES = 100
# Bound source characters in each removed-proof preview; safe cuts add an ellipsis.
MAX_REMOVED_PROOF_CHARS = 200

# Store one character beyond the display cap to mark clipped values. Derive
# this width from the cap so the two limits stay consistent.
_EVIDENCE_LINK_KEEP_CHARS = MAX_EVIDENCE_LINK_CHARS + 1


# Exact opening used by the automatic racist-record format. This is a
# string-format test, not proof of who authored a value.
RACIST_PROOF_PREFIX = "[auto] automatically marked: Racist | reason: "
# Proof values must be single-line; reject embedded separators.
_LINE_BREAKS = re.compile(r"[\r\n\v\f\x1c-\x1e\x85\u2028\u2029]")


def is_racist_proof(proof: str) -> bool:
    """Return whether ``proof`` matches the automatic-racist prefix rule.

    The value must contain no recognized line separator and must start at
    character zero with the case-sensitive ``RACIST_PROOF_PREFIX``. Padding
    is not stripped, and the text after the prefix is not otherwise validated.
    The prefix alone qualifies because it includes the required trailing space.

    This checks format only. It does not verify authorship, evidence quality,
    or the meaning of the text after the prefix.
    """
    # Check the fixed prefix before scanning a potentially large proof value.
    return proof.startswith(RACIST_PROOF_PREFIX) and _LINE_BREAKS.search(proof) is None


def _discarded_proofs(before: Any, kept: list[str]) -> tuple[tuple[str, ...], int]:
    """Return bounded examples of removed proofs and the count not retained.

    The report displays at most ``MAX_REMOVED_PROOF_EXAMPLES`` rows. Keep
    only that many examples in the change record and count every later value,
    rather than retaining an unbounded tuple that the renderer will never
    display. Removed values may be notes, links, or automatically generated
    records; this module cannot establish who wrote them. A malformed
    (non-list) proof is reported as one rendered value if this helper is
    called directly. The CLI's normal load path validates present proof fields
    as lists of strings first.
    """
    if not isinstance(before, list):
        return (_shown_proof(before),), 0
    # Walk both lists with an index instead of popping from the front of the
    # kept list: pop(0) is O(n) per proof value, which made this O(n^2) on an entry
    # carrying thousands of them. Kept lines are consumed in order.
    kept_at = 0
    discarded: list[str] = []
    omitted = 0
    for line in before:
        if kept_at < len(kept) and isinstance(line, str) and line == kept[kept_at]:
            kept_at += 1
            continue
        if len(discarded) < MAX_REMOVED_PROOF_EXAMPLES:
            discarded.append(_shown_proof(line))
        else:
            omitted += 1
    return tuple(discarded), omitted


def _shown_proof(value: Any) -> str:
    """Bound a proof preview before the report redacts it for display.

    Keep short strings verbatim; summarize non-string values with ``_shown``.
    Long strings go through ``_shorten_preview``, which replaces a cut that could
    expose a credential with an omission marker. The result is at most
    ``MAX_REMOVED_PROOF_CHARS`` characters, plus one for the ellipsis.
    """
    text = value if isinstance(value, str) else _shown(value)
    return _shorten_preview(text, MAX_REMOVED_PROOF_CHARS)


def _filter_racist_proofs(proofs: Any) -> list[str]:
    """Keep only single-line proof strings accepted by :func:`is_racist_proof`.

    When a snapshot-confirmed ``cheater`` + ``racist`` entry loses its
    ``cheater`` tag, the policy preserves strings matching the exact prefix
    rule and removes every other proof value. This is a format rule: the filter
    does not determine who wrote a value or what it supports. A non-list
    proof yields an empty list, even if it is a string with the required prefix;
    this helper accepts proof values only from a list.
    """
    if not isinstance(proofs, list):
        return []
    return [p for p in proofs if isinstance(p, str) and is_racist_proof(p)]


@dataclass(frozen=True)
class Change:
    """One changed player, as reported in the Markdown summary.

    ``kind`` is ``"promote"`` when ``cheater`` was added and ``"demote"`` when
    ``cheater`` was removed or the entire entry was dropped.
    ``removed_proofs`` holds at most ``MAX_REMOVED_PROOF_EXAMPLES`` bounded
    previews, which the report redacts before display. ``removed_proofs_omitted``
    counts the additional removed values.
    """

    steamid: str
    name: str
    before: tuple[str, ...]
    after: tuple[str, ...]
    evidence: tuple[str, ...] = ()
    kind: str = "promote"
    evidence_omitted: int = 0
    removed_proofs: tuple[str, ...] = ()
    removed_proofs_omitted: int = 0


def _evidence_links(entry: dict[str, Any]) -> tuple[tuple[str, ...], int]:
    """Return bounded evidence values and count values omitted by the link cap.

    Non-string and blank items are ignored. Other values are stripped and
    deduplicated by their first ``_EVIDENCE_LINK_KEEP_CHARS`` characters while
    display slots remain. Unsafe-to-truncate long values use a fixed marker.
    After the cap, keys matching a selected display slot are skipped; every
    other eligible item is counted, including repeats of omitted values, and
    is not retained.
    """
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
        key = link[:_EVIDENCE_LINK_KEEP_CHARS]
        if key in shown:
            continue
        if len(links) < MAX_EVIDENCE_LINKS:
            shown.add(key)
            if len(link) > MAX_EVIDENCE_LINK_CHARS and not _can_truncate_without_exposing_credentials(
                link, MAX_EVIDENCE_LINK_CHARS
            ):
                links.append(_UNSAFE_TRUNCATION_PREVIEW)
            else:
                links.append(key)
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

    This function does not sort the database; call ``sync()`` to sort once
    after all changes are applied.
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
    """Apply the demotion rule to one entry in place.

    Returns ``(keep_entry, change)``: ``change`` is ``None`` when the rule does
    not apply to this entry, and ``keep_entry`` says whether the entry survives
    (a ``cheater``+``racist`` entry keeps ``racist``; a ``cheater`` entry
    without ``racist`` is dropped, even if it has other attributes). Entries
    with an unusable SteamID, missing or empty attributes, or attributes that
    are not a list of strings are left untouched. The CLI validator rejects
    these shapes and duplicate attributes before applying policy; unknown
    attribute strings produce warnings. On a surviving
    racist entry, a non-list proof is discarded; a list retains only string
    values that pass the retention rule, even if it also contains non-strings.
    The CLI validator rejects both malformed proof shapes before this function.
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
    removed_proofs_omitted = 0
    if "proof" in player:
        before_proofs = player.get("proof")
        kept_proofs = _filter_racist_proofs(before_proofs)
        removed_proofs, removed_proofs_omitted = _discarded_proofs(before_proofs, kept_proofs)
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
        removed_proofs_omitted=removed_proofs_omitted,
    )


def demote(database: PlayerList, removed_ids: Collection[str]) -> list[Change]:
    """Remove ``cheater`` (or the whole entry) for IDs removed upstream.

        ``removed_ids`` must contain only canonical SteamIDs that are in the previous
        snapshot but absent from the current usable-ID index. The caller computes
        this set; it is deliberately not every cheater missing from the current
        index. The caller may pass a subset or an empty collection when demotions are
        deferred. The function does not check the snapshot: any ID passed here is
        demoted, so callers must not pass an ID outside the snapshot baseline,
        regardless of how its local entry was created.

    * ``cheater`` + ``racist`` -> remove ``cheater``, retain the other
      attributes, and filter proof values using :func:`is_racist_proof`.
    * ``cheater`` without ``racist`` -> remove the whole entry, regardless of
      its other attributes.

    Entries whose SteamID is not in ``removed_ids`` or that lack ``cheater``
    are untouched.

    This function does not sort the database; call ``sync()`` to sort once
    after all changes are applied.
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
    """Apply promotion and optional demotion, then sort once.

    Demotion considers only IDs in ``removed_ids`` when
    ``enable_demote`` is true. The default empty collection produces no
    demotions; promotion and sorting still run. If a caller omits the snapshot
    diff, the policy does not infer removals from cheaters missing from the
    current index.

    Promotion and optional demotion run before the playerlist is sorted once,
    avoiding a second sort when both operations change entries.

    Any ID present in the current ``index`` is removed from ``removed_ids``
    before demotion. Normal callers already pass the difference between the
    previous snapshot and current list; this filter also prevents an
    overlapping ID from being promoted and demoted in the same run.
    """
    changes: list[Change] = []
    changes.extend(promote(database, index))

    if enable_demote:
        changes.extend(demote(database, [steamid for steamid in removed_ids if steamid not in index.by_steamid]))

    players = database.get("players")
    if isinstance(players, list):
        database["players"] = sort_players(players)
    return changes
