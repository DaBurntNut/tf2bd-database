"""Render sync results as Markdown for a pull-request body or job summary.

The renderer escapes untrusted database and upstream values and redacts
recognized credentials. Proof URLs are clickable only when they are within the
display limit, pass the URL checks, and need no redaction. Tables have row
limits, and the report has a UTF-8 byte budget. If reducing row counts is not
enough, the renderer adds a truncation note and may omit later content. A
non-empty database label, when supplied, prefixes the closing sentence once.

When those sections have content, the report orders them as follows: header,
promotions, demotions, removed proof values, upstream removals, closing
sentence, and proof-link attribution. Empty sections are omitted. If there are
no promotion or demotion records, a status line replaces those tables and the
closing sentence; an upstream-removal table may still appear.
"""

from __future__ import annotations

import heapq
import html
import re
import time
import unicodedata
import urllib.parse
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path

from playerlist import (
    DEFAULT_SNAPSHOT_PATH,
    _shorten_preview,
    display_path,
    display_raw,
    join_with_and,
    no_surrogates,
    steam_history_url,
    steam_profile_url,
    steamid_sort_key,
)
from policy import (
    MAX_EVIDENCE_LINK_CHARS,
    MAX_EVIDENCE_LINKS,
    MAX_REMOVED_PROOF_CHARS,
    MAX_REMOVED_PROOF_EXAMPLES,
    Change,
)
from sources import SOURCE_REPO_URL, redact_urls_in_text

__all__ = [
    "MAX_ATTRIBUTE_CELLS",
    "MAX_ATTRIBUTE_CHARS",
    "MAX_CHANGE_TABLE_ROWS",
    "MAX_CLOSING_STEAMIDS",
    "MAX_DATABASE_LABEL_CHARS",
    "MAX_DATABASE_WARNINGS",
    "MAX_EVIDENCE_LINKS",
    "MAX_EVIDENCE_LINK_CHARS",
    "MAX_NAME_CHARS",
    "MAX_REMOVED_TABLE_ROWS",
    "MAX_REPORT_BYTES",
    "RunInfo",
    "diagnostic_code",
    "plural",
    "render_closing",
    "render_report",
]

# Initial row caps; the renderer can shrink tables further to meet the byte budget.
MAX_CHANGE_TABLE_ROWS = 150
MAX_REMOVED_TABLE_ROWS = 300
# Limit the SteamIDs the closing sentence names in each of its clauses.
MAX_CLOSING_STEAMIDS = 150
# Limit validation-warning messages shown in the report; additional messages
# are represented by the overflow count.
MAX_DATABASE_WARNINGS = 20
# Measure the shared report budget in UTF-8 bytes.
MAX_REPORT_BYTES = 60_000
# Appended when the report must be cut to fit the byte budget.
_TRUNCATION_NOTE = "\n\n… report truncated to fit the byte budget."
# Bound player-name previews to reduce their contribution to the report size.
MAX_NAME_CHARS = 80
# Maximum rows in the "proof removed" table; larger lists get an overflow note.
MAX_REMOVED_PROOF_ROWS = MAX_REMOVED_PROOF_EXAMPLES
# Maximum source characters in a removed-proof preview; a safe cut adds an ellipsis.
MAX_PROOF_CHARS = MAX_REMOVED_PROOF_CHARS
MAX_DATABASE_LABEL_CHARS = 80
MAX_ATTRIBUTE_CHARS = 40
MAX_ATTRIBUTE_CELLS = 8

# Percent-encode characters that can break a Markdown link target.
# Pipes are percent-encoded too, because GFM treats a raw pipe as a table separator.
_LINK_ESCAPES = str.maketrans(
    {
        "(": "%28",
        ")": "%29",
        " ": "%20",
        "<": "%3C",
        ">": "%3E",
        "|": "%7C",
        # Percent-encode backticks to prevent code spans in link URLs.
        "`": "%60",
        "\n": "%0A",
        "\r": "%0D",
    }
)

# Running text and table cells share _ESCAPES; cells also escape pipes.
_ESCAPES = {
    # Escape entity introducers so HTML references cannot bypass sanitization.
    "&": "&amp;",
    # Escape backslashes so they cannot suppress Markdown escapes.
    "\\": "\\\\",
    "<": "&lt;",
    ">": "&gt;",
    # Escape brackets to prevent user-supplied links and images.
    "[": "\\[",
    "]": "\\]",
    # Escape backticks to prevent unterminated code spans.
    "`": "\\`",
    # Encode @ to prevent mention notifications.
    "@": "&#64;",
    # Encode # so untrusted text cannot create issue references, closing
    # keywords, or headings in the pull-request body.
    "#": "&#35;",
    # Escape emphasis and strikethrough markers.
    "*": "\\*",
    "_": "\\_",
    "~": "\\~",
    # Replace line breaks to prevent extra Markdown lines or table rows.
    "\n": " ",
    "\r": " ",
}

# Escape pipes because they terminate table cells.
_CELL_ESCAPES = str.maketrans(_ESCAPES | {"|": "\\|"})
_TEXT_ESCAPES = str.maketrans(_ESCAPES)

# Escape backslashes and pipes inside table code spans.
_TABLE_CODE_ESCAPES = str.maketrans({"\\": "\\\\", "|": "\\|"})


PROMOTION_HEADER = ("SteamID", "Last known name", "Before", "After", "Hackerpolice proof", "SteamHistory")
DEMOTION_HEADER = ("SteamID", "Last known name", "Before", "After", "SteamHistory")
REMOVED_HEADER = ("SteamID", "Profile Link", "SteamHistory")
REMOVED_PROOF_HEADER = ("SteamID", "Proof value removed")

# Fallback display label; callers should pass the actual snapshot path.
DEFAULT_SNAPSHOT_LABEL = DEFAULT_SNAPSHOT_PATH


# Neutralize controls and line separators before displaying untrusted text.
_TEXT_CONTROLS = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")

# Replace bidirectional formatting controls to prevent visual reordering.
_BIDI_CONTROLS = re.compile(r"[\u200e\u200f\u202a-\u202e\u2066-\u2069]")

# Invisible format characters (category Cf) become U+FFFD -- except these
# two, which carry real meaning inside emoji and joined scripts.
_MEANINGFUL_JOINERS = frozenset(("\u200c", "\u200d"))


def _neutralize(value: str) -> str:
    """Redact recognized credentials and neutralize unsafe display characters."""
    return _neutralize_characters(redact_urls_in_text(value))


def _neutralize_characters(value: str) -> str:
    """Neutralize controls and invisible formatting after secret redaction."""
    value = _TEXT_CONTROLS.sub(" ", value)
    value = _BIDI_CONTROLS.sub("\ufffd", value)
    return "".join(
        "\ufffd" if unicodedata.category(char) == "Cf" and char not in _MEANINGFUL_JOINERS else char for char in value
    )


def _cell(value: str) -> str:
    """Make a string safe inside a Markdown table cell."""
    return _data_text(value, in_table=True).strip() or "-"


def _text(value: str, *, allow_autolinks: bool = False) -> str:
    """Make a value safe as running text, with autolinks opt-in for the fetch URL.

    ``<``/``>`` become entities, so they render identically but cannot open a
    tag. ASCII and C1 controls and Unicode line separators become spaces;
    bidirectional controls and all other format characters (category Cf) become
    U+FFFD, except U+200C and U+200D, which are kept.
    ``[``/``]`` are escaped as well: this line carries a URL, and a URL holding
    ``[click](https://elsewhere.example)`` would otherwise render as a live
    link inside a bot-authored pull request. ``@`` becomes an entity for the
    same reason it does in a table cell: ``@handle`` can trigger a mention,
    so a source URL supplied by the caller must not be able to ping someone
    from the bot's pull request.
    Running text and table cells share ``_ESCAPES``; table cells additionally
    escape pipes. Autolinks are disabled for data such as database labels and
    demotion notes by default. The caller can opt in for the fetch URL.
    """
    if allow_autolinks:
        return _neutralize(value).translate(_TEXT_ESCAPES)
    return _data_text(value, in_table=False)


def _code(value: str, *, in_table: bool = False) -> str:
    r"""Make a string safe inside an inline code span (``…``).

    The value is redacted and neutralized before the literal code span is
    formed. ``in_table`` additionally escapes the characters GFM's cell
    splitter cares about.
    """
    return _code_span(_neutralize(value), in_table=in_table)


def _code_span(text: str, *, in_table: bool = False) -> str:
    """Wrap display-ready text in a code span. Table mode escapes backslashes and pipes first."""
    if in_table:
        text = text.translate(_TABLE_CODE_ESCAPES)
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    fence = "`" * (longest + 1)
    if text.startswith("`") or text.endswith("`"):
        # Pad boundary backticks so CommonMark does not merge them with the fence.
        text = f" {text} "
    return f"{fence}{text}{fence}"


def diagnostic_code(value: str) -> str:
    """Render a bounded, redacted diagnostic as inert inline Markdown code.

    Failure summaries are Markdown, and exception details can include values
    from an invalid database. Redact before clipping, neutralize display controls
    and invisible formatting, then fence the whole diagnostic so user
    text cannot create links, mentions, HTML, or formatting in the summary.
    """
    text = display_raw(redact_urls_in_text(value))
    return _code_span(_neutralize_characters(text))


def _attributes_cell(attributes: Sequence[str]) -> str:
    """Render an attribute list as code spans: ``cheater``, ``racist``.

    Show at most ``MAX_ATTRIBUTE_CELLS`` values, shortening each to at most
    ``MAX_ATTRIBUTE_CHARS`` source characters and adding an ellipsis when a
    safe preview is clipped. Unsafe cuts use an omission marker. Count any
    remainder. This bounds the text contributed by one unusually large list.
    """
    shown = attributes[:MAX_ATTRIBUTE_CELLS]
    cell = ", ".join(_code(_shorten_preview(attribute, MAX_ATTRIBUTE_CHARS), in_table=True) for attribute in shown)
    hidden = len(attributes) - len(shown)
    if hidden:
        cell += f", and {_count(hidden)} more"
    return cell


def _steamid_cell(steamid: str) -> str:
    """Render a SteamID as a code span (canonical IDs need no escaping)."""
    return _code(steamid, in_table=True)


def _name_cell(change: Change) -> str:
    """Last-known-name cell, linked to the player's Steam profile permalink.

    Clicking the name in the pull request opens the profile directly.
    A player with no nonblank name shows as ``UNKNOWN`` -- still linked,
    since the SteamID (and therefore the profile) is known even when the
    name is not; only an unusable SteamID renders as plain text.
    """
    name = _shorten_preview(change.name, MAX_NAME_CHARS)
    label = "UNKNOWN" if not name.strip() else _cell(name)
    url = steam_profile_url(change.steamid)
    if url is None:
        return label
    return _markdown_link(url, label)


# Fence URI-like text and bare www. values to prevent GitHub auto-linking.
# Require text after ':' so prose such as 'Reason: ' remains plain text.
_AUTOLINK_IN_TEXT = re.compile(r"(?:[a-z][a-z0-9+.-]*:[^\s]+|www\.[^\s]+)", re.IGNORECASE | re.ASCII)
_SECOND_HTTP_URL = re.compile(r"\s+https?://", re.IGNORECASE)
_MALFORMED_PERCENT_ESCAPE = re.compile(r"%(?![0-9a-fA-F]{2})")


def _data_text(value: str, *, in_table: bool) -> str:
    """Escape untrusted Markdown text and fence URI literals against autolinking.

    GitHub auto-links URI schemes and bare ``www.`` text even when ordinary
    Markdown punctuation is escaped. Fence those substrings as code rather than
    weakening the visible text: a database label or player name can contain a
    URL without becoming a link of its own. Only the explicitly selected
    fetch URL is left as raw clickable text through
    ``_text(..., allow_autolinks=True)``; validated proof and profile links are
    constructed separately.
    """
    escaped = _CELL_ESCAPES if in_table else _TEXT_ESCAPES
    value = _neutralize(value)
    parts: list[str] = []
    position = 0
    for match in _AUTOLINK_IN_TEXT.finditer(value):
        parts.append(value[position : match.start()].translate(escaped))
        parts.append(_code(match.group(), in_table=in_table))
        position = match.end()
    parts.append(value[position:].translate(escaped))
    return "".join(parts)


def _is_url(text: str) -> bool:
    """Return whether ``text`` passes the HTTP(S) evidence-link checks.

    ``urlsplit`` is intentionally permissive: it accepts ``https:relative``,
    empty authorities and invalid ports. Reject those forms, backslashes,
    whitespace in authorities, and other ambiguous spellings before making
    untrusted evidence clickable. Spaces in a path remain supported and are
    percent-encoded by ``_markdown_link``. These checks do not verify the
    destination or guarantee that every URL parser interprets it identically.
    """
    if (
        not text
        or text != text.strip()
        or "\\" in text
        or html.unescape(text) != text
        or any(char in text for char in "\r\n\t")
    ):
        return False
    if any(char.isspace() and char != " " for char in text):
        return False
    if _SECOND_HTTP_URL.search(text) or _MALFORMED_PERCENT_ESCAPE.search(text):
        return False
    try:
        parts = urllib.parse.urlsplit(text)
        hostname = parts.hostname
        # Access .port to trigger urlsplit's deferred port validation.
        _ = parts.port
    except ValueError:
        return False
    if parts.scheme.lower() not in {"http", "https"} or not parts.netloc or not hostname:
        return False
    if any(char.isspace() for char in parts.netloc) or "%" in hostname:
        return False
    authority = parts.netloc.rsplit("@", 1)[-1]
    return not authority.endswith(":")


def _markdown_link(url: str, label: str) -> str:
    """Render a link, escaping the characters that would end the target early.

    Control, bidi, and invisible characters can occur in upstream URL text but
    are unsafe as raw link-target characters. Encode them as UTF-8 percent
    escapes rather than dropping them, preserving the supplied characters
    without leaving them raw in the report or terminal (an ESC could repaint a
    terminal, a bidi override could reorder displayed text, and a zero-width
    space could hide a difference between targets).
    """
    encoded = url.translate(_LINK_ESCAPES)
    encoded = "".join(
        "".join(f"%{byte:02X}" for byte in char.encode("utf-8"))
        if unicodedata.category(char) in {"Cc", "Cf", "Zl", "Zp"}
        else char
        for char in encoded
    )
    return f"[{label}]({encoded})"


# YouTube hostnames accepted by the URL normalizer.
_YOUTUBE_HOSTS = frozenset(
    {"youtube.com", "www.youtube.com", "m.youtube.com", "youtube-nocookie.com", "www.youtube-nocookie.com"}
)
# ``/shorts/<id>``, ``/embed/<id>``, ``/live/<id>``, and ``/v/<id>``.
_YOUTUBE_ID_PATH = re.compile(r"^/(?:shorts|embed|live|v)/(?P<id>[A-Za-z0-9_-]+)$", re.ASCII)
# The already-short host. Its query is filtered like any other, so a share tag
# cannot survive just because the proof link happened to use the short spelling.
_YOUTUBE_SHORT = re.compile(r"^https?://youtu\.be/(?P<id>[A-Za-z0-9_-]+)(?:\?(?P<query>[^#]*))?(?:#.*)?$", re.ASCII)
_VIDEO_ID = re.compile(r"^[A-Za-z0-9_-]+$", re.ASCII)
# Match the spelling shape emitted by normalize_steamid for Markdown display.
# This pattern does not validate the account ID's range or reject leading zeros.
_CANONICAL_STEAMID = re.compile(r"^\[U:1:\d+\]$", re.ASCII)
# The renderer treats ``t`` and ``start`` as timestamp keys. This parser accepts
# bare ASCII seconds ("42" or "42s") and ordered hour/minute/second components
# ("2h", "5m", "1h30m", "1m30s", "1h2m3s"); the final seconds count may omit
# its "s" ("1h30"). Empty, unit-only, and colon-form values such as "1:30" are
# rejected. Other values are dropped rather than copied into the short URL.
_YOUTUBE_TIMESTAMP_KEYS = frozenset({"t", "start"})
_YOUTUBE_TIME = re.compile(r"^(?=\d)(?:\d+h)?(?:\d+m)?(?:\d+s?)?$", re.ASCII)


def _youtube_short_url(link: str) -> str | None:
    """Return a canonical ``youtu.be`` URL for a recognized YouTube link.

    Recognizes ``youtu.be`` and the exact hosts in ``_YOUTUBE_HOSTS``. Long
    URLs must use ``/watch?v=...`` or a path in ``_YOUTUBE_ID_PATH``; video IDs
    must contain only ASCII letters, digits, underscores, or hyphens. Watch
    URLs with zero or multiple ``v`` parameters are not rewritten.

    This text rewrite makes no network request. It keeps the first valid
    ``t`` or ``start`` timestamp as ``t`` and drops every other query
    parameter. It returns ``None`` when the host, path, or video ID is not
    accepted.
    """
    pairs: list[tuple[str, str]]
    video_id: str | None = None
    short = _YOUTUBE_SHORT.fullmatch(link)
    if short is not None:
        video_id = short.group("id")
        pairs = urllib.parse.parse_qsl(short.group("query") or "", keep_blank_values=True)
    else:
        if not link.startswith(("https://", "http://")):
            return None
        try:
            parts = urllib.parse.urlsplit(link)
        except ValueError:
            return None
        if parts.netloc.lower() not in _YOUTUBE_HOSTS:
            return None
        pairs = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
        if parts.path == "/watch":
            ids = [value for key, value in pairs if key == "v"]
            if len(ids) == 1:
                video_id = ids[0]
        else:
            by_path = _YOUTUBE_ID_PATH.fullmatch(parts.path)
            if by_path is not None:
                video_id = by_path.group("id")
    if video_id is None or _VIDEO_ID.fullmatch(video_id) is None:
        return None
    # Keep only the first valid timestamp and normalize its key to ``t`` for
    # the resulting youtu.be URL.
    moment = next(
        (value for key, value in pairs if key in _YOUTUBE_TIMESTAMP_KEYS and _YOUTUBE_TIME.fullmatch(value)), None
    )
    timestamp = "?" + urllib.parse.urlencode([("t", moment)]) if moment is not None else ""
    return f"https://youtu.be/{video_id}{timestamp}"


def _evidence_link_status(link: str) -> tuple[str, bool]:
    """Return redacted display text and whether the original URL may be linked.

    Both answers come from the same pass, so a caller never has to re-redact a
    value just to learn whether it may be clicked. The caller renders the link.
    """
    safe_link = redact_urls_in_text(link)
    clickable = len(link) <= MAX_EVIDENCE_LINK_CHARS and safe_link == link and _is_url(link)
    return safe_link, clickable


# Per-report memo for repeated proof-link checks. ``render_report`` clears it.
_EVIDENCE_STATUS_CACHE: dict[str, tuple[str, bool]] = {}
# Bound memory use when a report contains many distinct proof links.
_MAX_EVIDENCE_STATUS_CACHE = 20_000


def _evidence_link_status_cached(link: str) -> tuple[str, bool]:
    """Cache link status in the bounded report-render memo."""
    cached = _EVIDENCE_STATUS_CACHE.get(link)
    if cached is not None:
        return cached
    status = _evidence_link_status(link)
    if len(_EVIDENCE_STATUS_CACHE) < _MAX_EVIDENCE_STATUS_CACHE:
        _EVIDENCE_STATUS_CACHE[link] = status
    return status


def _evidence_cell(links: Sequence[str], omitted: int = 0) -> str:
    """Show proof values as safe links or escaped text in the evidence column.

    Clickable URLs are labeled "proof" for a single shown value or "proof N"
    when several values are shown. Values are comma-separated rather than
    separated by an HTML ``<br>``, avoiding raw HTML in the table. Redacted,
    malformed or URL-like non-clickable values use code spans where needed to
    prevent Markdown auto-linking; other text is escaped as a table cell.
    """
    if not links:
        return "-"
    shown = links[:MAX_EVIDENCE_LINKS]
    single = len(shown) == 1
    rendered: list[str] = []
    for position, link in enumerate(shown, start=1):
        safe_link, clickable = _evidence_link_status_cached(link)
        if clickable:
            # Keep labels independent of the URL host; shorten only YouTube targets.
            label = "proof" if single else f"proof {position}"
            target = _youtube_short_url(link) or link
            rendered.append(_markdown_link(target, label))
        else:
            preview = _shorten_preview(safe_link, MAX_EVIDENCE_LINK_CHARS)
            if safe_link != link or _AUTOLINK_IN_TEXT.search(link):
                rendered.append(_code(preview, in_table=True))
            else:
                rendered.append(_cell(preview))
    cell = ", ".join(rendered)
    hidden = max(0, len(links) - len(shown)) + max(0, omitted)
    if hidden:
        # Keep the overflow note plain; it counts proof values not shown.
        cell += f", and {_count(hidden)} more proof {plural(hidden, 'value', 'values')}"
    return cell


def plural(count: int, singular: str, plural_form: str) -> str:
    """Return ``singular`` when count is 1, otherwise ``plural_form``."""
    return singular if count == 1 else plural_form


def _count(value: int) -> str:
    """Render a count with thousands separators (``123456`` -> ``123,456``).

    Separators make large values easier to scan and reduce the chance of
    misreading a run of digits.
    """
    return f"{value:,}"


def _overflow_note(total: int, limit: int, singular: str, plural_form: str) -> str | None:
    """Return an omission note when a table exceeds ``limit`` rows.

    Table builders render only the requested prefix, then use this helper to
    describe omitted rows. The note is the only text that describes them; no
    table row stands in for an omitted row.
    """
    if total <= limit:
        return None
    hidden = total - limit
    return (
        f"… and {_count(hidden)} more {plural(hidden, singular, plural_form)} not shown here "
        "(the table's row limit was reached)."
    )


def _row(cells: Sequence[str]) -> str:
    """Render one table row from pre-escaped cells, one per column."""
    return "| " + " | ".join(cells) + " |"


def _table(header: Sequence[str], rows: Sequence[str], overflow_note: str | None) -> list[str]:
    """Render a Markdown table and an optional overflow note.

    Callers pass the note from ``_overflow_note``, which is ``None`` when every
    row fits. ``_table`` does not compare row counts with limits.
    """
    lines = [
        "| " + " | ".join(header) + " |",
        "| " + " | ".join("---" for _ in header) + " |",
        *rows,
    ]
    if overflow_note:
        lines += ["", overflow_note]
    return lines


def _first_sorted_steamids(steamids: Iterable[str], limit: int) -> list[str]:
    """Return the first ``limit`` IDs in report order.

    For inputs larger than ``limit``, ``heapq.nsmallest`` retains only that
    prefix instead of materializing and sorting every ID.
    """
    if limit <= 0:
        return []
    return heapq.nsmallest(limit, steamids, key=steamid_sort_key)


def _count_and_first_sorted_steamids(steamids: Iterable[str], limit: int) -> tuple[int, list[str]]:
    """Count all IDs while retaining only the first ``limit`` in report order."""
    if limit <= 0:
        return sum(1 for _ in steamids), []

    total = 0

    def counted_ids() -> Iterable[str]:
        nonlocal total
        for steamid in steamids:
            total += 1
            yield steamid

    first = _first_sorted_steamids(counted_ids(), limit)
    return total, first


def _safe_steamid(steamid: str) -> str:
    """Escape a SteamID used in running text rather than a code span.

    Return text matching ``[U:1:<digits>]`` unchanged; escape other values
    with the standard Markdown text rules.
    """
    return steamid if _CANONICAL_STEAMID.fullmatch(steamid) else _text(steamid)


def _steamid_list(steamids: Sequence[str], total: int) -> str:
    """Render the supplied SteamID prefix, adding an omitted-ID count when needed."""
    shown = ", ".join(_safe_steamid(steamid) for steamid in steamids[:MAX_CLOSING_STEAMIDS])
    if total <= MAX_CLOSING_STEAMIDS:
        return shown
    return shown + f" and {_count(total - len(steamids))} more"


def _change_sort_key(change: Change) -> tuple[bool, int]:
    """Return the key used to order report rows by numeric SteamID."""
    return steamid_sort_key(change.steamid)


def _permalink_cell(url: str | None, label: str) -> str:
    """Render a Markdown link to ``url``, or ``-`` when ``url`` is ``None``."""
    return "-" if url is None else _markdown_link(url, label)


def _profile_cell(steamid: str) -> str:
    """Render a Steam profile link for ``steamid``, or ``-`` if unusable."""
    return _permalink_cell(steam_profile_url(steamid), "Profile")


def _steam_history_cell(steamid: str) -> str:
    """Render the SteamHistory URL for one SteamID, or ``-`` if unusable.

    The link is generated from SteamID64 rather than the player's display
    name, so the target does not change when the name in the database changes.
    """
    return _permalink_cell(steam_history_url(steamid), "SteamHistory")


def _render_removed_table(steamids: Sequence[str], limit: int, sorted_prefix: Sequence[str] | None) -> list[str]:
    """Render the table, reusing the selected prefix when one is supplied.

    ``sorted_prefix`` must be the report-ordered prefix selected from
    ``steamids`` by ``_first_sorted_steamids``. ``render_report`` passes it to
    avoid selecting the same prefix again on each shrink pass.
    """
    count = len(steamids)
    overflow = _overflow_note(count, limit, "SteamID", "SteamIDs")
    if not steamids:
        return []

    ordered = _first_sorted_steamids(steamids, limit) if sorted_prefix is None else sorted_prefix[:limit]
    rows = [_row((_steamid_cell(steamid), _profile_cell(steamid), _steam_history_cell(steamid))) for steamid in ordered]
    headline = (
        f"**{_count(count)} {plural(count, 'SteamID', 'SteamIDs')} removed from the Vorobey hackerpolice list "
        "since the previous snapshot:**"
    )
    return [
        headline,
        "",
        *_table(REMOVED_HEADER, rows, overflow),
        "",
    ]


def _with_removed_table(
    lines: list[str], steamids: Sequence[str], limit: int, sorted_prefix: Sequence[str] | None
) -> list[str]:
    """Append the removed-ID table using the row limit selected by the caller."""
    table = _render_removed_table(steamids, limit, sorted_prefix)
    if not table:
        return lines
    while lines and not lines[-1].strip():
        lines.pop()
    return [*lines, "", *table]


def render_closing(changes: Sequence[Change], database: str | None = None) -> str:
    """Summarize changed attributes, proof values removed from surviving entries, and deleted entries.

    Clauses appear in that order, with SteamIDs sorted numerically. An entry
    carrying both ``cheater`` and ``racist`` may survive demotion and appear in
    both the attribute and proof clauses if the run removes both its tag and
    some proof values. The proof clause takes its verb from the number of proof
    values and its "this SteamID" or "these SteamIDs" wording from the number of
    affected SteamIDs, then lists those SteamIDs. The separate proof table shows
    previews, subject to its row cap and the report byte limit. A non-empty ``database``
    label prefixes the sentence once; otherwise, the clauses stand alone.
    With no changes, it returns ``Nothing has changed.``, or
    ``Nothing has changed in the <label> database.`` for a non-empty label.
    """
    # Keep the clause order consistent with the report tables while retaining
    # only the IDs the closing sentence can display.
    changed_count, changed_steamids = _count_and_first_sorted_steamids(
        (change.steamid for change in changes if (change.kind == "promote") or change.after),
        MAX_CLOSING_STEAMIDS,
    )
    # Report proof removals separately from attribute changes because both
    # may occur during a surviving ``cheater`` + ``racist`` demotion.
    proof_steamids_count, proof_steamids = _count_and_first_sorted_steamids(
        (change.steamid for change in changes if change.removed_proofs or change.removed_proofs_omitted),
        MAX_CLOSING_STEAMIDS,
    )
    proof_count = sum(len(change.removed_proofs) + change.removed_proofs_omitted for change in changes)
    removed_count, removed_steamids = _count_and_first_sorted_steamids(
        (change.steamid for change in changes if (change.kind == "demote") and not change.after),
        MAX_CLOSING_STEAMIDS,
    )

    def clause(head: str, target: str, steamids: list[str], total: int) -> str:
        if not database:
            # Capitalize standalone clauses only.
            head = head[:1].upper() + head[1:]
        return f"{head} for {target}: " + _steamid_list(steamids, total)

    def these(total: int) -> str:
        return plural(total, "this SteamID", "these SteamIDs")

    parts: list[str] = []
    if changed_count:
        head = plural(changed_count, "attribute is changed", "attributes are changed")
        parts.append(clause(head, these(changed_count), changed_steamids, changed_count))
    if proof_steamids_count:
        # The noun agrees with the number of proof values; the label agrees
        # with the number of SteamIDs. Those counts can differ (three values
        # removed from one player still reads "this SteamID"). The table above
        # lists values up to its row cap and reports any overflow.
        head = f"proof {plural(proof_count, 'value is', 'values are')} removed"
        parts.append(clause(head, these(proof_steamids_count), proof_steamids, proof_steamids_count))
    if removed_count:
        head = plural(removed_count, "entry is removed", "entries are removed")
        if database is None:
            head += " from the database"
        parts.append(clause(head, these(removed_count), removed_steamids, removed_count))

    if not parts:
        # Avoid an empty clause when there are no changes.
        return f"Nothing has changed in the {_text(database)} database." if database else "Nothing has changed."
    body = "; ".join(parts)
    if database:
        body = f"In the {_text(database)} database: {body}"
    return body + "; nothing else is modified."


@dataclass(frozen=True)
class RunInfo:
    """Run metadata and change data consumed by the Markdown report renderer."""

    database_path: Path
    source: str
    source_total: int  # Raw entries, including duplicates.
    source_skipped: int  # Rows without usable SteamIDs.
    dry_run: bool
    changes: tuple[Change, ...] = ()
    # Bounded previews of non-object rows or the unusable SteamID values from
    # object rows. They help a reader inspect the input, but cannot identify
    # which prior SteamID a skipped row might have represented.
    source_skipped_examples: tuple[str, ...] = ()
    # Snapshot provenance and reasons a requested demotion was skipped.
    previous_source_total: int | None = None  # Raw entries in the previous snapshot.
    # Distinct usable IDs either side of the diff. The snapshot-diff arrow counts
    # these, not the raw entry totals, so its subtraction always matches the net.
    source_ids: int = 0
    previous_source_ids: int = 0
    added_to_source: int = 0  # Distinct usable IDs added upstream.
    removed_from_source: int = 0  # Distinct usable IDs removed upstream.
    # IDs in the previous snapshot but absent from the current usable-ID index,
    # even when demotion is skipped.
    removed_upstream: tuple[str, ...] = ()
    demotion_note: str | None = None
    # Explain why the snapshot was not refreshed.
    snapshot_note: str | None = None
    # Include snapshot-only changes in the report status.
    snapshot_changed: bool = False
    # Distinguish file-only normalization from no database changes.
    database_changed: bool = False
    # Report the snapshot path actually used.
    snapshot_path: Path | None = None
    # Problems validate() found in the database. Warnings only -- an error
    # aborts the run before a report is rendered. The workflow attempts to
    # append an existing report to the job summary and uses it as a PR body
    # when one is opened; the sync CLI also logs validation warnings.
    database_warnings: tuple[str, ...] = ()
    # Problem count for each retained warning, aligned with database_warnings.
    # A grouped warning may represent several entries in one message.
    database_warning_problem_counts: tuple[int, ...] = ()
    # Warning problems validate() counted but did not retain as messages;
    # grouped warnings can represent several entries at once.
    database_warnings_omitted: int = 0
    # Warning problems represented, including grouped findings that name
    # multiple entries. If None, the renderer sums per-message weights when
    # supplied; otherwise it counts one problem per retained message. It then
    # adds the omitted-problem count.
    database_warning_count: int | None = None

    @property
    def database_label(self) -> str:
        """Friendly name of the database, derived from its file name.

        ``playerlist.garou3299.json`` becomes ``Garou3299``: the owner part of
        the usual ``playerlist.<owner>.json`` shape. Any other filename uses
        its stem (``mylist.json`` becomes ``Mylist``). A safe truncated preview
        includes up to ``MAX_DATABASE_LABEL_CHARS`` source characters plus an
        ellipsis. If a safe truncated preview cannot be shown, it uses an
        omission marker. The first character is then uppercased, which can expand
        it into multiple characters. The label is a display name, not the path.
        """
        stem = self.database_path.stem
        head, _, owner = stem.partition(".")
        name = owner if head == "playerlist" and owner else stem
        name = _shorten_preview(name, MAX_DATABASE_LABEL_CHARS)
        return name[:1].upper() + name[1:]


def _net_change_text(added: int, removed: int) -> str:
    """Describe the net change in distinct SteamIDs.

    The totals printed beside this count distinct usable SteamIDs on both sides,
    so the subtraction a reader performs always matches this net: for sets,
    ``len(current) - len(previous)`` is exactly ``added - removed``.
    """
    delta = added - removed
    if delta == 0:
        return "no net change"
    # Agree with the singular/plural of the counts beside it: "net +1 distinct SteamID".
    return f"net {delta:+,d} distinct {plural(abs(delta), 'SteamID', 'SteamIDs')}"


def _header_lines(info: RunInfo, warning_lines: Sequence[str] | None = None) -> list[str]:
    """Render the report header as ``- Key: value`` bullets."""
    source_note = f"{_count(info.source_total)} {plural(info.source_total, 'entry', 'entries')}"
    if info.source_skipped:
        source_note += f", {_count(info.source_skipped)} unusable"
    skipped_note = ""
    if info.source_skipped_examples:
        # Code spans stop URI-like skipped values from auto-linking; redaction still applies.
        shown = [_code(value) for value in info.source_skipped_examples]
        hidden = info.source_skipped - len(shown)
        label = plural(info.source_skipped, "Unusable ID", "Unusable IDs")
        listed = f"{', '.join(shown)}, ...and {hidden:,} more" if hidden > 0 else join_with_and(shown)
        skipped_note = f"- {label} in Vorobey hackerpolice: {listed}"
    source = redact_urls_in_text(info.source)
    source_display = _text(source, allow_autolinks=True) if _is_url(source) else _code(source)

    lines = [
        "## Vorobey hackerpolice sync",
        "",
        f"- Database: {_code(display_path(info.database_path))}",
        f"- Vorobey hackerpolice list ({source_note}): {SOURCE_REPO_URL}",
        f"- Fetched from: {source_display}",
        f"- Run at: {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())}",
    ]
    if skipped_note:
        lines.append(skipped_note)
    if info.dry_run:
        lines.append("- Mode: **dry run** (no database or snapshot written)")
    if info.previous_source_total is not None:
        # The entry total below is raw rows (duplicates included) and is
        # provenance only: a duplicated upstream row stays visible there.
        # Everything in the diff line after it -- added, removed, BOTH sides
        # of the arrow, and the net -- counts distinct usable SteamIDs, so the
        # subtraction a reader performs on the arrow always matches the net.
        lines.append(
            f"- Previous snapshot: {_count(info.previous_source_total)} "
            f"{plural(info.previous_source_total, 'entry', 'entries')}; "
            f"{_count(info.removed_from_source)} {plural(info.removed_from_source, 'SteamID', 'SteamIDs')} "
            "removed upstream since then (only those are demotion candidates)"
        )
        lines.append(
            f"- Snapshot diff: **{_count(info.added_to_source)} new "
            f"{plural(info.added_to_source, 'SteamID', 'SteamIDs')} added**, "
            f"**{_count(info.removed_from_source)} {plural(info.removed_from_source, 'SteamID', 'SteamIDs')} removed** "
            f"({_count(info.previous_source_ids)} → {_count(info.source_ids)} "
            f"{plural(info.source_ids, 'SteamID', 'SteamIDs')}; "
            f"{_net_change_text(info.added_to_source, info.removed_from_source)})"
        )
    elif info.snapshot_changed:
        # With no baseline, every usable ID is new.
        lines.append(
            f"- Snapshot diff: **{_count(info.added_to_source)} new "
            f"{plural(info.added_to_source, 'SteamID', 'SteamIDs')} added**, "
            "**0 SteamIDs removed** (no previous snapshot; initial snapshot)"
        )
    if info.demotion_note:
        # Escape the demotion note, which can name the snapshot path.
        lines.append(f"- Demotion: **{_text(info.demotion_note)}**")
    if info.snapshot_note:
        # Preserve the Markdown in notes built from fixed wording, counts, and
        # an optional date-shaped snapshot stamp. Escape any other value with
        # _text() or _code() before adding it here.
        lines.append(f"- Snapshot: {info.snapshot_note}")
    elif info.snapshot_changed:
        verb = "would be updated" if info.dry_run else "updated"
        snapshot_label = display_path(info.snapshot_path) if info.snapshot_path is not None else DEFAULT_SNAPSHOT_LABEL
        label = _code(snapshot_label)
        lines.append(f"- Snapshot: {label} {verb} to an exact copy of the current upstream file")
    lines.append("")
    # The shrink loop passes precomputed warning lines so each pass does not re-escape them.
    lines += _database_warning_lines(info) if warning_lines is None else warning_lines
    return lines


def _database_warning_lines(info: RunInfo) -> list[str]:
    """Render database validation warnings in the report.

    These warnings do not block the sync; errors abort before a report is
    generated. The workflow attempts to append an existing report to the job
    summary even when no pull request is opened. The sync CLI also logs
    validation warnings.
    """
    if not info.database_warnings:
        return []

    # Keep this callout limited to validation warnings; run-level decisions
    # such as skipped demotions are reported separately in the header.
    shown = info.database_warnings[:MAX_DATABASE_WARNINGS]
    problem_counts = info.database_warning_problem_counts
    if len(problem_counts) == len(info.database_warnings):
        retained_problems = sum(problem_counts)
        hidden = info.database_warnings_omitted + sum(problem_counts[len(shown) :])
    else:
        # Older/manual RunInfo callers may not provide per-message weights;
        # treat each retained message as one problem in that compatibility path.
        retained_problems = len(info.database_warnings)
        hidden = info.database_warnings_omitted + max(0, len(info.database_warnings) - len(shown))
    total = info.database_warning_count
    if total is None:
        total = retained_problems + info.database_warnings_omitted
    lines = [
        "> [!WARNING]",
        # Escape the filename-derived label before interpolating it into prose.
        (
            f"> **{_count(total)} {plural(total, 'problem', 'problems')} found in "
            f"the {_text(info.database_label)} database.** {plural(total, 'This', 'These')} did not stop the sync. "
            f"Please fix {plural(total, 'it', 'them')} when you can."
        ),
        ">",
    ]
    # Code spans stop URI-like text in warning messages from auto-linking; redaction
    # still applies, and each fence grows past any backticks in the message.
    lines += [f"> - {_code(warning)}" for warning in shown]
    if hidden:
        lines.append(f"> - ...and {_count(hidden)} more")
    lines.append("")
    return lines


def _change_base_cells(change: Change) -> tuple[str, str, str, str]:
    """Render the SteamID, name, and before/after attribute cells shared by both change tables."""
    return (
        _steamid_cell(change.steamid),
        _name_cell(change),
        _attributes_cell(change.before),
        _attributes_cell(change.after),
    )


def _promotion_row(change: Change) -> str:
    """Render one promotion row, escaping every untrusted value it carries."""
    return _row(
        (
            *_change_base_cells(change),
            _evidence_cell(change.evidence, change.evidence_omitted),
            _steam_history_cell(change.steamid),
        )
    )


def _demotion_row(change: Change) -> str:
    """Render one demotion row; ``after`` is empty when the entry is removed."""
    steamid, name, before, after = _change_base_cells(change)
    return _row((steamid, name, before, after or "entry removed", _steam_history_cell(change.steamid)))


def _change_table_lines(
    changes: Sequence[Change],
    limit: int,
    header: Sequence[str],
    render_row: Callable[[Change], str],
    action: str,
    database: str,
) -> list[str]:
    """Render a bounded change table with its count, headline, and overflow note."""
    count = len(changes)
    overflow = _overflow_note(count, limit, "entry", "entries")
    rows = [render_row(change) for change in changes[:limit]]
    headline = f"**{_count(count)} {plural(count, 'entry', 'entries')} {action} in the {_text(database)} database:**"
    return [headline, "", *_table(header, rows, overflow), ""]


def _promotion_lines(promotions: Sequence[Change], limit: int, *, database: str) -> list[str]:
    """Render the "promoted to cheater" table block.

    ``_change_table_lines`` escapes ``database`` with ``_text``: it is derived
    from a file name, which is data like any other -- a database called
    ``<b>x.json`` must not open a tag in the report.
    """
    return _change_table_lines(promotions, limit, PROMOTION_HEADER, _promotion_row, "promoted to `cheater`", database)


def _demotion_lines(demotions: Sequence[Change], limit: int, *, database: str) -> list[str]:
    """Render the "demoted" table block."""
    return _change_table_lines(
        demotions,
        limit,
        DEMOTION_HEADER,
        _demotion_row,
        "demoted (present in the previous snapshot, absent from the current Vorobey hackerpolice list)",
        database,
    )


def _removed_proof_lines(demotions: Sequence[Change], limit: int, *, database: str) -> list[str]:
    """Render one row per shown value in the "proof removed" table.

    The row limit may be lower than the usual cap of 100 when shrinking the body;
    an overflow note counts values omitted by the table cap. Only visible rows
    are rendered; hidden values contribute to counts without a temporary row
    list. Demoting a cheater+racist entry keeps only single-line values that match
    the exact prefix rule. Every other proof value it held is removed. Each change
    record keeps at most ``MAX_REMOVED_PROOF_EXAMPLES`` of the removed values (see
    policy.py). This table shows rows up to its row limit, and the overflow note
    counts the rest.
    Removed values may be links, notes or other records; their authorship and
    meaning are not inferred. Each preview is paired with its SteamID to give
    reviewers context about the data being removed.
    """
    count = sum(len(change.removed_proofs) + change.removed_proofs_omitted for change in demotions)
    overflow = _overflow_note(count, limit, "proof value", "proof values")
    if not count:
        return []
    entries = len({change.steamid for change in demotions if change.removed_proofs or change.removed_proofs_omitted})
    rows: list[str] = []
    for change in demotions:
        for value in change.removed_proofs:
            if len(rows) == limit:
                break
            rows.append(_row((_steamid_cell(change.steamid), _cell(_shorten_preview(value, MAX_PROOF_CHARS)))))
        if len(rows) == limit:
            break
    headline = (
        f"**{_count(count)} proof {plural(count, 'value', 'values')} removed from "
        f"{_count(entries)} demoted {plural(entries, 'entry', 'entries')} in the {_text(database)} database.** "
        "Only single-line values matching the exact racist-prefix rule are kept; "
        "the table below lists the other values removed:"
    )
    return [
        headline,
        "",
        *_table(REMOVED_PROOF_HEADER, rows, overflow),
        "",
    ]


def _utf8_len(text: str) -> int:
    """Return the UTF-8 byte length, counting each surrogate code point as three bytes.

    ``_fit_body`` measures the text before ``no_surrogates`` replaces
    surrogate code points with U+FFFD. ``surrogatepass`` assigns each one the
    same three-byte length as that replacement character.
    """
    return len(text.encode("utf-8", "surrogatepass"))


def _truncate_to_bytes(text: str, limit: int) -> str:
    """Decode the first ``limit`` bytes of the surrogatepass-encoded text.

    UTF-8's ``ignore`` handler drops an incomplete trailing sequence and any
    encoded surrogates in the retained prefix. When no truncation is needed,
    ``render_report`` replaces remaining surrogates before output.
    """
    if limit <= 0:
        return ""
    return text.encode("utf-8", "surrogatepass")[:limit].decode("utf-8", "ignore")


def _fit_body(text: str) -> str:
    """Keep the report body within its configured UTF-8 byte budget.

    The tables are already capped; this is a last-resort guard for any body
    that exceeds the configured byte budget. Measuring bytes prevents
    non-Latin text from being undercounted. The body is cut on a line boundary
    when possible and the truncation note marks that later content may be
    absent.
    """
    if _utf8_len(text) <= MAX_REPORT_BYTES:
        return text
    note = _TRUNCATION_NOTE
    keep = _truncate_to_bytes(text, MAX_REPORT_BYTES - _utf8_len(note))
    cut = keep.rfind("\n")
    return (keep[:cut] if cut > 0 else keep) + note


def _prepare_changes(info: RunInfo) -> tuple[list[Change], list[Change]]:
    """Split the changes into promotions and demotions, in numeric SteamID order.

    Numeric order makes distinct IDs easy to scan; equal sort keys retain
    their input order. The body may be rendered repeatedly with smaller row
    limits while it shrinks to fit, so prepare the ordering once rather than
    sorting the same changes on each pass.
    """
    return (
        sorted((change for change in info.changes if change.kind == "promote"), key=_change_sort_key),
        sorted((change for change in info.changes if change.kind == "demote"), key=_change_sort_key),
    )


def _render_body(
    info: RunInfo,
    change_limit: int,
    removed_limit: int,
    promotions: Sequence[Change] | None = None,
    demotions: Sequence[Change] | None = None,
    closing_sentence: str | None = None,
    removed_prefix: Sequence[str] | None = None,
    warning_lines: Sequence[str] | None = None,
) -> str:
    """Render the body with at most ``change_limit``/``removed_limit`` rows per table.

    ``render_report`` passes prepared change sequences, the closing sentence,
    the sorted removed-ID prefix, and the warning block so repeated shrink
    passes reuse that work. The defaults keep this helper usable on its own.
    """
    lines = _header_lines(info, warning_lines)
    if promotions is None or demotions is None:
        promotions, demotions = _prepare_changes(info)

    if not promotions and not demotions:
        if info.database_changed:
            # State the normalized end state without claiming which part changed.
            verb = "would be normalized" if info.dry_run else "was normalized"
            detail = "player list ordered by SteamID; JSON formatting canonicalized"
            if info.snapshot_changed:
                refreshed = "would be refreshed" if info.dry_run else "was refreshed"
                detail += f"; the snapshot {refreshed} too"
            lines += [f"**No promotions or demotions** (the database file {verb}: {detail}).", ""]
        elif info.snapshot_changed:
            lines += ["**No database changes** (snapshot refresh only).", ""]
        else:
            lines += ["**No changes.**", ""]
        return "\n".join(_with_removed_table(lines, info.removed_upstream, removed_limit, removed_prefix))

    if promotions:
        lines += _promotion_lines(promotions, change_limit, database=info.database_label)
    if demotions:
        lines += _demotion_lines(demotions, change_limit, database=info.database_label)
        # Keep the proof table at its 100-row cap until the change-table limit
        # falls below it; then reduce both limits together to reduce the risk
        # that proof rows force the final byte-budget cut to drop later sections.
        lines += _removed_proof_lines(
            demotions, min(change_limit, MAX_REMOVED_PROOF_ROWS), database=info.database_label
        )

    # Place the removed-ID table before the closing summary and proof note.
    lines = _with_removed_table(lines, info.removed_upstream, removed_limit, removed_prefix)

    if closing_sentence is None:
        closing_sentence = render_closing(info.changes, database=info.database_label)

    while lines and not lines[-1].strip():
        lines.pop()
    lines += ["", closing_sentence]

    # Count visible rows only; do not reference evidence omitted from the table.
    total_links = sum(
        _evidence_link_status_cached(link)[1]
        for change in promotions[:change_limit]
        for link in change.evidence[:MAX_EVIDENCE_LINKS]
    )
    if total_links:
        # Keep attribution as the report's final content line.
        note = (
            "Proof link comes from the Vorobey hackerpolice list and is shown for review only."
            if total_links == 1
            else "Proof links come from the Vorobey hackerpolice list and are shown for review only."
        )
        lines.append(note)
    lines.append("")
    return "\n".join(lines)


# (change-row cap, removed-ID cap) pairs tried in order when the initial render
# exceeds the byte budget. The removed-ID cap first steps down by 50 rows (250,
# 200, 150) and then reaches _REMOVED_TABLE_FLOOR (100), with change rows still at
# their maximum, so the largest removal table that fits is kept. Then change rows
# shrink to 1 at that cap, and finally the removal cap drops below 100 with change
# rows at 1. _REMOVED_TABLE_FLOOR is a step value, not a minimum: later steps go
# below it.
_REMOVED_TABLE_FLOOR = 100
_SHRINK_STEPS: tuple[tuple[int, int], ...] = (
    (MAX_CHANGE_TABLE_ROWS, 250),
    (MAX_CHANGE_TABLE_ROWS, 200),
    (MAX_CHANGE_TABLE_ROWS, 150),
    (MAX_CHANGE_TABLE_ROWS, _REMOVED_TABLE_FLOOR),
    (100, _REMOVED_TABLE_FLOOR),
    (50, _REMOVED_TABLE_FLOOR),
    (25, _REMOVED_TABLE_FLOOR),
    (10, _REMOVED_TABLE_FLOOR),
    (5, _REMOVED_TABLE_FLOOR),
    (1, _REMOVED_TABLE_FLOOR),
    (1, 50),
    (1, 10),
    (1, 1),
)


def render_report(info: RunInfo) -> str:
    """Render the PR body / job summary as Markdown.

    Tables are capped and, if necessary, re-rendered with fewer rows. If the
    smallest row limits still exceed the byte budget, a final cut adds a
    truncation note, preferring the last available line boundary but falling
    back within a line if needed. It can omit later content, including the
    closing sentence or part of the removed-ID table.
    """
    promotions, demotions = _prepare_changes(info)
    closing_sentence = render_closing(info.changes, database=info.database_label)
    warning_lines = _database_warning_lines(info)
    try:
        removed_prefix = _first_sorted_steamids(info.removed_upstream, MAX_REMOVED_TABLE_ROWS)
        text = _render_body(
            info,
            MAX_CHANGE_TABLE_ROWS,
            MAX_REMOVED_TABLE_ROWS,
            promotions=promotions,
            demotions=demotions,
            closing_sentence=closing_sentence,
            removed_prefix=removed_prefix,
            warning_lines=warning_lines,
        )
        for change_limit, removed_limit in _SHRINK_STEPS:
            if _utf8_len(text) <= MAX_REPORT_BYTES:
                break
            text = _render_body(
                info,
                change_limit,
                removed_limit,
                promotions=promotions,
                demotions=demotions,
                closing_sentence=closing_sentence,
                removed_prefix=removed_prefix,
                warning_lines=warning_lines,
            )
    finally:
        # Clear the proof-link status cache whether rendering succeeds or raises.
        _EVIDENCE_STATUS_CACHE.clear()
    return no_surrogates(_fit_body(text))
