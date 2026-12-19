"""Load, fetch, and index the Vorobey hackerpolice list.

The source loader accepts local files and HTTPS sources with fallbacks. The
index builder converts a loaded document into a SteamID index for the sync policy.

Source loading and snapshot handling retain the original **bytes**, so the
snapshot can be an exact replica of the upstream file (including CRLF, escapes,
and a BOM). Parsing decodes a separate UTF-8 view of those bytes; the parsed
structure is never serialized back to create the snapshot.
"""

from __future__ import annotations

import base64
import contextlib
import html
import http.client
import logging
import re
import ssl
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any

from playerlist import (
    ENCODED_HTTP_SCHEME_RE,
    MAX_FILE_BYTES,
    NESTED_URL_TOO_DEEP,
    PERCENT_ESCAPE_RE,
    REDACTED,
    _has_credential_name_marker,
    _shown,
    display_path,
    error_reason,
    fold_name_for_matching,
    no_surrogates,
    normalize_steamid,
    not_a_json_object_message,
    read_bounded_regular_file,
    read_error_message,
    redact_diagnostic_text,
    size_limit_message,
    strict_json_loads,
)

SOURCE_REPO_URL = "https://github.com/Nocrex/Tom/blob/main/playerlist.vorobey-hackerpolice.json"

# Keep a few unusable values as examples; ``skipped`` remains the exact total.
MAX_SKIPPED_EXAMPLES = 5
# Printable values up to this length are kept as written. Longer or non-printable
# values go through ``_shown``, which caps the quoted preview at 120 characters
# and appends "…" when it cuts, so a cut preview is 121 characters long.
MAX_SKIPPED_EXAMPLES_CHARS = 60


# Fallback order: keep the file-content bytes from the first source that
# resolves to a usable list, so the snapshot stays byte-exact.
DEFAULT_SOURCES: tuple[str, ...] = (
    "https://raw.githubusercontent.com/Nocrex/Tom/refs/heads/main/playerlist.vorobey-hackerpolice.json",
    "https://github.com/Nocrex/Tom/raw/main/playerlist.vorobey-hackerpolice.json",
    "https://api.github.com/repos/Nocrex/Tom/contents/playerlist.vorobey-hackerpolice.json",
)

USER_AGENT = "Garou3299-tf2bd-database-vorobey-hackerpolice-sync (+https://github.com/Garou3299/tf2bd-database)"

FETCH_TIMEOUT_SECONDS = 30
FETCH_ATTEMPTS = 3
RETRY_BACKOFF_SECONDS = 2

# Bound URL parsing and request targets; reject oversized URLs before parsing.
_MAX_URL_PARSE_CHARS = 4_096
# Bound nested URL inspection to prevent excessive recursion.
_MAX_NESTED_URL_DEPTH = 8

# Cap fetched files and snapshots to bound memory use.
MAX_SOURCE_BYTES = MAX_FILE_BYTES

__all__ = [
    "DEFAULT_SOURCES",
    "MAX_URL_DISPLAY_CHARS",
    "SOURCE_REPO_URL",
    "HackerpoliceIndex",
    "SyncError",
    "added_steamids",
    "http_scheme",
    "load_first_available_raw",
    "load_snapshot",
    "removed_steamids",
]


class SyncError(Exception):
    """An expected sync failure that can be reported to an operator.

    ``details`` holds itemized context behind a summary such as "the file has
    3 problems." The sync CLI passes these lines to its best-effort failure
    summary. Logging of individual details is handled by the code that detects
    the failure; other callers may report only the summary.
    """

    def __init__(self, *args: object, details: Sequence[str] = ()) -> None:
        super().__init__(*args)
        self.details = tuple(details)


# Debug fetch details only in verbose mode; redact source URLs in every message.
LOGGER = logging.getLogger("vorobey_sources")


class _ShortReadError(OSError):
    """A response body whose length differs from the length the server declared.

    Deliberately an OSError: the retry loop treats OSError as a transient
    network failure. Returning mismatched bytes could produce a misleading
    JSON parse error or, if they happen to form valid JSON, snapshot bytes
    inconsistent with the server's declared response length.
    """


def http_scheme(value: str) -> str:
    """Return lowercase ``"http"``/``"https"``, or ``""`` without an HTTP(S) scheme.

    This classifies schemes; an empty result does not mean the value is not a
    URL (``ftp://`` also returns ``""``). Schemes are case-insensitive (RFC 3986)
    and ``urllib`` lowercases them before fetching, so ``HTTPS://host/x`` is
    classified as HTTP(S). Comparing a lower-cased scheme keeps our own checks
    in step with the library's. A local path is not classified as HTTP(S), so
    it also answers ``""``.

    Values longer than ``_MAX_URL_PARSE_CHARS`` are classified from their ASCII
    ``http://`` or ``https://`` prefix alone. A matching prefix does not validate
    the rest of an oversized value as a URL.
    """
    if len(value) > _MAX_URL_PARSE_CHARS:
        # URI schemes are ASCII; classify oversized inputs from their prefix,
        # without parsing the full value.
        https_prefix = value[:8]
        if https_prefix.isascii() and https_prefix.lower() == "https://":
            return "https"
        http_prefix = value[:7]
        if http_prefix.isascii() and http_prefix.lower() == "http://":
            return "http"
        return ""
    try:
        scheme = urllib.parse.urlsplit(value).scheme
    except ValueError:  # urlsplit rejected this value; it has no usable HTTP scheme.
        return ""
    if not scheme.isascii():
        return ""
    scheme = scheme.lower()
    return scheme if scheme in {"http", "https"} else ""


# Headers that can carry authentication or session secrets. urllib's redirect
# handler copies ordinary request headers (except Content-Length/Content-Type),
# so remove these when a redirect changes the hostname or effective port.
_CREDENTIAL_HEADERS = frozenset({"authorization", "proxy-authorization", "cookie", "cookie2"})


def _same_host(first: str, second: str) -> bool:
    """Return whether two URLs have the same hostname and effective port.

    A missing port counts as 443. A malformed port makes the URLs unequal.
    The redirect handler calls this only for HTTPS URLs: it rejects a non-HTTPS
    redirect target before the call, and ``_fetch_bytes`` rejects a non-HTTPS
    original URL before the handler sees it.
    """
    one, two = urllib.parse.urlparse(first), urllib.parse.urlparse(second)
    try:
        # ``.port`` raises ValueError on a malformed port; the except below
        # treats that as unequal.
        ports = (443 if one.port is None else one.port, 443 if two.port is None else two.port)
    except ValueError:
        return False
    # ``hostname`` is already lower-cased by urlparse (unlike ``netloc``), so
    # the comparison is case-insensitive without folding it again here.
    return (one.hostname or "") == (two.hostname or "") and ports[0] == ports[1]


class _HttpsOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Follow HTTPS redirects and strip credential headers on host/port changes.

    ``urllib`` follows HTTPS-to-HTTP redirects by default. Reject those
    downgrades because the fetched bytes determine promotions and snapshot-based
    demotions.

    Redirects may leave the original host: GitHub blob downloads can resolve
    to ``objects.githubusercontent.com`` or other storage hosts. ``urllib``
    copies ordinary request headers, including ``Authorization``, to the next
    request (except ``Content-Length`` and ``Content-Type``). Strip the listed
    authentication and cookie headers when the target's hostname or effective
    port differs; do not block an otherwise valid HTTPS redirect. The fetcher
    configures no application credentials or cookies today. This guard covers
    only the listed headers; it does not inspect redirect URLs or other headers
    for credentials.
    """

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: http.client.HTTPMessage,
        newurl: str,
    ) -> urllib.request.Request | None:
        if len(newurl) > _MAX_URL_PARSE_CHARS:
            raise SyncError(f"refusing to follow a redirect longer than {_MAX_URL_PARSE_CHARS:,} characters")
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is None:
            return None
        if urllib.parse.urlparse(new.full_url).scheme != "https":
            raise SyncError(f"refusing to follow a non-HTTPS redirect to {redact_url(newurl)}")
        if not _same_host(req.full_url, new.full_url):
            # ``urllib`` capitalizes header names ("Proxy-authorization"), so
            # match case-insensitively rather than by the name as written.
            for name in [*new.headers, *new.unredirected_hdrs]:
                if name.lower() in _CREDENTIAL_HEADERS:
                    new.remove_header(name)
        return new


# Shared opener enforces HTTPS-only redirects.
_OPENER = urllib.request.build_opener(_HttpsOnlyRedirectHandler)


def _declared_length(response: object) -> int | None:
    """Return the parsed length, an over-limit sentinel, or ``None`` if absent/invalid."""
    response_headers = getattr(response, "headers", None)
    declared = response_headers.get("Content-Length") if response_headers is not None else None
    # Accept only ASCII digits in Content-Length.
    if isinstance(declared, str) and declared.isascii() and declared.isdigit():
        # Bound digits after leading zeros before int(): a hostile header with
        # thousands of digits could exceed Python's int-conversion limit. Values
        # with more than ten significant digits are at least 10**10 bytes, far
        # above the 64 MiB cap, so they map to the over-limit sentinel without
        # conversion. Leading zeros do not count toward this bound.
        significant = declared.lstrip("0") or "0"
        return int(significant) if len(significant) <= 10 else MAX_SOURCE_BYTES + 1
    return None


def _unusable_preview(value: Any) -> str:
    """Return a readable preview of an unusable SteamID value.

    Return a printable string of at most ``MAX_SKIPPED_EXAMPLES_CHARS`` characters
    unchanged, so it stays searchable in the source file. Report rendering
    subsequently redacts and sanitizes it.
    Other values go through ``_shown``, which bounds string previews,
    summarizes JSON containers, and makes controls visible in representations.
    """
    if isinstance(value, str) and value.isprintable() and len(value) <= MAX_SKIPPED_EXAMPLES_CHARS:
        return value
    return _shown(value)


_STAMP = re.compile(r"\d{4}-\d{2}-\d{2}", re.ASCII)


def _document_stamp(document: dict[str, Any]) -> str:
    """Return the first date-shaped substring in ``file_info.title``, or "".

    The upstream title usually looks like
    ``vorobey-hackerpolice - 2026-11-22 15:10:00``. This extractor searches
    any string-valued title for the first ASCII ``YYYY-MM-DD`` substring; it
    does not require that title format or validate whether the numbers form a real
    calendar date. Missing/non-string values and titles with no such substring
    yield "". The result is a reported upstream claim, not a verified date.
    """
    file_info = document.get("file_info")
    title = file_info.get("title") if isinstance(file_info, dict) else None
    match = _STAMP.search(title) if isinstance(title, str) else None
    return match.group(0) if match else ""


@dataclass(frozen=True)
class HackerpoliceIndex:
    """Index upstream entries by canonical SteamID.

    The sync treats membership by SteamID as its signal and does not inspect
    upstream ``attributes``. The entry's ``proof`` values are consulted later
    only for display in the promotion rows' evidence column.
    """

    by_steamid: dict[str, dict[str, Any]]
    total: int
    skipped: int
    # Previews of skipped non-object rows or unusable SteamID values. They let
    # a maintainer inspect why a row was skipped; without a usable ID, the sync
    # cannot tell which account the source may have meant to remove.
    skipped_examples: tuple[str, ...] = ()
    # The first YYYY-MM-DD-shaped substring in file_info.title, or "" if
    # there is none. It need not match a fixed title format and is not checked
    # as a calendar date. The report quotes it only as text the snapshot title
    # includes; nothing uses it to decide anything.
    stamp: str = ""

    @classmethod
    def build(cls, document: dict[str, Any], *, what: str = "the Vorobey hackerpolice list") -> HackerpoliceIndex:
        """Index a document's usable player entries by canonical SteamID.

        ``what`` identifies the document in validation errors. The same
        builder handles the live upstream list and the previous snapshot.
        Duplicate usable IDs keep their first entry; only unusable rows count
        as skipped.
        """
        entries = document.get("players")
        if not isinstance(entries, list):
            raise SyncError(f"{what} has no 'players' array")

        index: dict[str, dict[str, Any]] = {}
        skipped = 0
        examples: list[str] = []
        for entry in entries:
            canonical = normalize_steamid(entry.get("steamid")) if isinstance(entry, dict) else None
            if canonical is None:
                skipped += 1
                if len(examples) < MAX_SKIPPED_EXAMPLES:
                    examples.append(_unusable_preview(entry.get("steamid") if isinstance(entry, dict) else entry))
                continue
            index.setdefault(canonical, entry)
        return cls(
            by_steamid=index,
            total=len(entries),
            skipped=skipped,
            skipped_examples=tuple(examples),
            stamp=_document_stamp(document),
        )


def added_steamids(previous: HackerpoliceIndex, current: HackerpoliceIndex) -> set[str]:
    """Usable canonical SteamIDs in the current index but not the previous one."""
    return current.by_steamid.keys() - previous.by_steamid.keys()


def removed_steamids(previous: HackerpoliceIndex, current: HackerpoliceIndex) -> set[str]:
    """IDs in the previous snapshot but absent from the current usable index.

    The sync CLI uses this set as its pool of demotion candidates; eligibility
    and safety checks can further restrict which entries are changed. The result
    holds only snapshot IDs, so a local database entry that was never in the
    snapshot is never a candidate; this function does not read the local database.
    IDs added upstream since the snapshot are not in it either.
    """
    return previous.by_steamid.keys() - current.by_steamid.keys()


def _parse_document(raw: bytes, source: str) -> dict[str, Any]:
    """Parse raw bytes as a JSON object, raising SyncError on invalid input.

    Decode explicitly here to enforce the tool's UTF-8-only input contract and
    report an encoding error before JSON parsing. The caller retains the byte
    buffer separately; GitHub API envelopes are unwrapped to file-content bytes
    before snapshotting. UTF-8 with or without a BOM is accepted, matching
    ``playerlist.load``.
    """
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise SyncError(f"{_redact_source(source)} is not valid UTF-8: {exc.reason} at byte {exc.start:,}") from exc
    try:
        document = strict_json_loads(text)
    except (RecursionError, ValueError) as exc:
        # Syntax, duplicate-key, and strict-number errors are ValueError;
        # excessive nesting can raise RecursionError; JSONDecodeError is
        # already a ValueError.
        # Duplicate-key errors may quote untrusted keys, so redact the detail.
        detail = _one_line(no_surrogates(redact_urls_in_text(str(exc))))
        raise SyncError(f"{_redact_source(source)} is not valid JSON: {detail}") from exc
    if not isinstance(document, dict):
        raise SyncError(not_a_json_object_message(_redact_source(source)))
    return document


def load_snapshot(path: Path) -> tuple[HackerpoliceIndex, bytes] | None:
    """Load the previous hackerpolice snapshot, or ``None`` if there is none.

    Returns the index and the file's raw bytes. A missing snapshot, or a path
    that raises ``UnicodeError`` during resolution or stat, is treated as no
    baseline, so the run cannot prove removals. Other resolution, stat, read,
    and parse failures raise ``SyncError``. The file is read once; the returned
    index is parsed from those same bytes.
    """
    try:
        # Resolve without requiring a target to exist. On Python 3.11, resolve() raises
        # RuntimeError for a symlink loop, which the handler below reports; stat() raises
        # OSError (ELOOP) for the same loop.
        path.resolve(strict=False)
        # A path that cannot be encoded for the OS (UnicodeError) cannot name a snapshot,
        # so it is treated as missing. An embedded NUL raises ValueError instead; the
        # OSError/ValueError handler below reports it as SyncError.
        # Use stat(), not exists(): exists() reports a symlink loop or a non-directory
        # path component as missing and re-raises permission and I/O errors.
        path.stat()
    except FileNotFoundError:
        return None
    except UnicodeError:
        return None
    except RuntimeError as exc:
        raise SyncError(read_error_message(display_path(path), "symbolic link loop")) from exc
    except (OSError, ValueError) as exc:
        raise SyncError(read_error_message(display_path(path), error_reason(exc))) from exc
    try:
        raw = read_bounded_regular_file(path, MAX_FILE_BYTES)
    except (OSError, ValueError) as exc:
        raise SyncError(read_error_message(display_path(path), error_reason(exc))) from exc
    if len(raw) > MAX_FILE_BYTES:
        raise SyncError(size_limit_message(display_path(path), MAX_FILE_BYTES))
    document = _parse_document(raw, str(path))
    return HackerpoliceIndex.build(document, what=f"the previous snapshot {display_path(path)}"), raw


# A sensitive query key is shown only when it is a simple ASCII identifier;
# otherwise it is hidden. Credential marker matching uses the shared vocabulary
# in playerlist.py.
_SAFE_QUERY_NAME = re.compile(r"[A-Za-z0-9_.-]+", re.ASCII)

# Stable omission messages for malformed URLs, excessive encoding, and
# queries with more fields than the parser allows.
_MALFORMED_URL = "[malformed URL omitted]"
_URL_TOO_DEEPLY_ENCODED = "[URL omitted: too deeply encoded to inspect safely]"
# Returned if ``parse_qsl`` exceeds its field limit. The length guard keeps
# that from happening today; see ``_query_pairs``.
_QUERY_TOO_MANY_FIELDS = "[query omitted: too many parameters to inspect safely]"


def _normalized_query_name(name: str) -> str | None:
    """Return a key name folded for marker matching, or ``None`` if it stays encoded.

    URL-decoding can reveal a tab, newline, zero-width character, or other
    Unicode format character inside a sensitive name such as ``to%0Aken``.
    The shared name normalizer removes these characters before marker matching,
    so they cannot split a credential marker and bypass this check. ``None``
    means escapes remain after the bounded decoding; the caller treats the name
    as sensitive.
    """
    decoded = name
    # Inspect bounded additional percent/HTML decoding layers for obfuscated keys and delimiters.
    for _ in range(_MAX_NESTED_URL_DEPTH):
        next_decoded = _html_unescape_bounded(urllib.parse.unquote(decoded))
        if next_decoded is None:
            return None
        if next_decoded == decoded:
            break
        decoded = next_decoded
    if PERCENT_ESCAPE_RE.search(decoded):
        # Fail closed on unresolved escapes; another decoder could expose a credential key.
        return None
    return fold_name_for_matching(decoded)


def _has_sensitive_query_name(name: str) -> bool:
    """Fail closed if a parameter name is secret-looking or too encoded to inspect."""
    normalized = _normalized_query_name(name)
    return normalized is None or _has_credential_name_marker(normalized)


def _html_unescape_bounded(value: str) -> str | None:
    """Decode up to ``_MAX_NESTED_URL_DEPTH`` layers of HTML character references.

    Return ``None`` if references remain after that bound.
    """
    for _ in range(_MAX_NESTED_URL_DEPTH):
        decoded = html.unescape(value)
        if decoded == value:
            return value
        value = decoded
    # Omit values that remain encoded after the inspection limit.
    return None if html.unescape(value) != value else value


# Match one URL-shaped span in prose. Each match is redacted, and its display form
# is encoded by _one_line (through _fit_url_for_display).
_URL_IN_TEXT = re.compile(r"(?:(?:[a-z][a-z0-9+.-]*:)?//)[^\s<>\"'`]+", re.IGNORECASE | re.ASCII)
# A malformed HTTP URL can leave userinfo in its path instead of its authority.
_HTTP_URL_WITH_AT_IN_TEXT = re.compile(r"https?:[^\s<>\"'`]*@[^\s<>\"'`]+", re.IGNORECASE | re.ASCII)
# Match a query or fragment parameter that follows ?, &, #, or ; in prose.
# Scan query parameters separately when malformed URLs split at whitespace or controls.
_QUERY_PARAM_IN_TEXT = re.compile(
    r"(?P<separator>[?&#;])"
    # Names deliberately allow characters the key normalizer strips
    # (blanks, invisible format characters), so an obfuscated name is
    # still isolated.
    r"(?P<name>[^?&#;=]+)="
    # Extend values to the next delimiter so replacement removes the whole
    # secret, not a prefix of it.
    r"(?P<value>[^&;#]*)"
)
# Handle userinfo when whitespace or quoting characters split a URL before
# ``urlsplit`` can parse its authority. Quotes, angle brackets, and backticks
# may delimit URLs in prose but can also appear inside userinfo; the closing
# ``@`` may be percent-encoded. Redact the whole span rather than parsing it.
#
# The no-``//`` form here is restricted to HTTP(S); file-transfer schemes have their own
# rule below. For example, ``https:user
# name:SECRET@host`` has no authority for ``urlsplit`` to inspect. A generic scheme in
# this form would also match ordinary prose such as ``note: jane doe@example.com``.
# The first character class excludes split characters to avoid overlapping
# backtracking on malformed text with no closing ``@``.
_SPLIT_USERINFO_IN_TEXT = re.compile(
    r"(?P<prefix>(?:[a-z][a-z0-9+.-]*:)?//|https?:)[^/@?#<>\"'`\s]*[<>\"'`\s][^/@?#]*(?:@|%(?:25)*40)",
    re.IGNORECASE | re.ASCII,
)
# File-transfer schemes written without ``//`` (``ftp:user:SECRET@host``). Only a
# colon-separated userinfo matches, so ``ftp:host@x`` and ordinary prose stay unchanged.
# The colon (``:`` or ``%3A``) and the closing ``@`` (or ``%40``) may be percent-encoded.
_FILE_TRANSFER_USERINFO_IN_TEXT = re.compile(
    r"(?<![a-z0-9+.-])(?P<prefix>(?:ftps?|sftp|scp):)(?!//)[^\s/?#@<>\"'`]*?"
    r"(?::|%(?:25)*3A)[^\s/?#@<>\"'`]*(?:@|%(?:25)*40)",
    re.IGNORECASE | re.ASCII,
)


def _one_line(value: str) -> str:
    """Percent-encode controls, line/paragraph separators, and format characters.

    Format characters include zero-width joiners/non-joiners. Those joiners are
    encoded here so they stay visible in a URL or path; report.py keeps them in
    other text, where they can carry meaning. ``no_surrogates`` runs before this
    function, so every encoded character has a valid UTF-8 representation.
    """
    pieces: list[str] = []
    for char in value:
        if unicodedata.category(char) in {"Cc", "Cf", "Zl", "Zp"}:
            pieces.extend(f"%{byte:02X}" for byte in char.encode("utf-8"))
        else:
            pieces.append(char)
    return "".join(pieces)


# Maximum characters of a redacted URL that redact_url returns before the "…" cut marker.
MAX_URL_DISPLAY_CHARS = 2048


def _query_pairs(value: str) -> list[tuple[str, str]]:
    """Parse bounded URL parameters, treating legacy semicolons as separators too.

    Some servers still accept ``;`` as a form-query delimiter even though
    ``parse_qsl`` only splits on ``&`` by default. Treating both as separators
    prevents a value such as ``ref=main;access_token=...`` from bypassing the
    credential-name check. The URL-length guard bounds the input.
    ``max_num_fields`` is one more than that bound: a string of L characters
    has at most L + 1 fields, so this limit cannot fire while the guard holds.
    It remains a backstop: past it, ``parse_qsl`` raises ``ValueError`` and
    ``_redacted_query`` omits the query.
    """
    if ";" in value:
        value = value.replace(";", "&")
    return urllib.parse.parse_qsl(value, keep_blank_values=True, max_num_fields=_MAX_URL_PARSE_CHARS + 1)


def _redact_nested_url(value: str, depth: int) -> str:
    """Redact credentials inside a URL nested in a query/fragment value.

    Query parsers decode one percent-encoding layer. Inspect additional
    percent-encoding and HTML-entity layers up to ``_MAX_NESTED_URL_DEPTH``
    to detect nested URL delimiters. If no URL markers emerge and percent
    escapes remain, omit the value. Excessive HTML encoding or recursive URL
    nesting also produces an omission marker.
    """
    candidate = value

    def has_url_markers(text: str) -> bool:
        return any(marker in text for marker in ("://", "//", "?", "#")) or (
            _HTTP_URL_WITH_AT_IN_TEXT.search(text) is not None
        )

    if not has_url_markers(candidate):
        for _ in range(_MAX_NESTED_URL_DEPTH):
            decoded = _html_unescape_bounded(urllib.parse.unquote(candidate))
            if decoded is None:
                return NESTED_URL_TOO_DEEP
            if decoded == candidate:
                break
            candidate = decoded
            if has_url_markers(candidate):
                break

    if not has_url_markers(candidate):
        if PERCENT_ESCAPE_RE.search(candidate):
            # Omit nested values that remain encoded after the bounded inspection.
            return NESTED_URL_TOO_DEEP
        return value
    if depth >= _MAX_NESTED_URL_DEPTH:
        # Fail closed when nested URL depth exceeds the inspection limit.
        return NESTED_URL_TOO_DEEP
    safe = _redact_urls_in_text(candidate, depth + 1)
    # Preserve the caller's encoding unless inspecting the nested URL changed it.
    return value if safe == candidate else safe


def _sanitized_pairs(items: list[tuple[str, str]], depth: int) -> tuple[list[tuple[str, str]], bool]:
    """Replace secret values and redact nested URLs, reporting whether anything changed.

    Query strings and fragments can both contain credential-bearing
    key-value pairs. Sanitize them before ``urlencode``: a lone surrogate in a
    name or value would make encoding fail before the pair could be redacted.
    The change flag lets ordinary URLs keep their original spelling and
    encoding. ``depth`` bounds recursive URL nesting.
    """
    safe_items: list[tuple[str, str]] = []
    changed = False
    for name, value in items:
        sensitive = _has_sensitive_query_name(name)
        # Keep sensitive names readable only in the simple ASCII form; hide variants.
        safe_name = name if not sensitive or _SAFE_QUERY_NAME.fullmatch(name) else REDACTED
        safe_name = no_surrogates(safe_name)
        safe_value = REDACTED if sensitive else redact_diagnostic_text(no_surrogates(_redact_nested_url(value, depth)))
        changed |= safe_name != name or safe_value != value
        safe_items.append((safe_name, safe_value))
    return safe_items, changed


def _path_hides_userinfo(parts: urllib.parse.SplitResult) -> bool:
    """Return whether a malformed HTTP URL may conceal userinfo in its path.

    ``urlsplit`` only fills ``netloc`` when the URL has a ``//``, so
    ``https:user@host`` parses with an empty authority and the userinfo sits
    in ``path`` where the authority rules never see it. Percent-encoding can
    hide the ``@`` as well, so a bounded number of decoding layers is
    inspected -- unless the path is itself an encoded URL, which
    ``_redact_nested_url`` handles later with the depth counter.
    """
    if parts.scheme.lower() not in {"http", "https"} or parts.netloc:
        return False
    if "@" in parts.path:
        return True
    if not PERCENT_ESCAPE_RE.search(parts.path) or ENCODED_HTTP_SCHEME_RE.search(parts.path) is not None:
        return False
    candidate = parts.path
    for _ in range(_MAX_NESTED_URL_DEPTH):
        decoded = urllib.parse.unquote(candidate)
        if decoded == candidate:
            break
        candidate = decoded
        if "@" in candidate:
            return True
    # Still encoded after the inspection limit: it cannot be shown to be safe.
    return PERCENT_ESCAPE_RE.search(candidate) is not None


def _netloc_without_encoded_userinfo(netloc: str) -> str | None:
    """Strip userinfo whose ``@`` is percent-encoded, or ``None`` if unsafe to show.

    When the netloc has no literal ``@``, ``urlsplit`` reports no username,
    because encoded reserved characters are not delimiters to it. A later consumer
    may decode them and find one.
    """
    candidate = netloc
    for _ in range(_MAX_NESTED_URL_DEPTH):
        decoded = urllib.parse.unquote(candidate)
        if decoded == candidate:
            break
        candidate = decoded
        at = candidate.rfind("@")
        if at >= 0:
            # A delimiter before the ``@`` means this is no longer one authority.
            return None if any(char in candidate[:at] for char in "/?#") else candidate[at + 1 :]
    # Omit a netloc that is still encoded after the inspection limit.
    return None if PERCENT_ESCAPE_RE.search(candidate) else netloc


def _authority_without_userinfo(parts: urllib.parse.SplitResult) -> str:
    """Rebuild ``host[:port]`` from a parsed URL, dropping any ``user:password``."""
    host = parts.hostname or ""
    # Restore IPv6 brackets when rebuilding the authority.
    if ":" in host:
        host = f"[{host}]"
    try:
        port = parts.port
    except ValueError:  # Drop a malformed port rather than failing during redaction.
        return host
    return host if port is None else f"{host}:{port}"


def _redacted_path(path: str, depth: int) -> str:
    """Redact a nested URL without letting its query or fragment escape the path."""
    safe_path = _redact_nested_url(path, depth)
    if safe_path == path:
        return path
    # quote() encodes ? and # (and every other unsafe character), so a nested URL's
    # delimiters stay in the outer path; slashes stay as path separators.
    return urllib.parse.quote(no_surrogates(safe_path), safe="/:@!$&'()*+,;=-._~")


def _redacted_query(query: str, depth: int) -> str:
    """Redact secret-looking parameters and nested URLs in a query string."""
    if not query:
        return query
    try:
        safe_items, changed = _sanitized_pairs(_query_pairs(query), depth)
    except ValueError:
        # Too many fields for the parser to inspect: omit the query rather
        # than let a ValueError escape redaction as a traceback.
        return _QUERY_TOO_MANY_FIELDS
    return urllib.parse.urlencode(safe_items) if changed else query


def _redacted_fragment(fragment: str, depth: int) -> str:
    """Redact a fragment, which may be query-shaped (OAuth) or hold a nested URL."""
    if not fragment:
        return fragment
    if "=" in fragment:
        fragment = _redacted_query(fragment, depth)
    return _redact_nested_url(fragment, depth)


def _fit_url_for_display(shown: str) -> str:
    """Make a redacted URL one-line and no longer than the cap plus a cut marker."""
    shown = _one_line(redact_diagnostic_text(no_surrogates(shown)))
    return shown if len(shown) <= MAX_URL_DISPLAY_CHARS else shown[:MAX_URL_DISPLAY_CHARS] + "…"


def _redact_url(url: str, depth: int) -> str:
    """Hide recognized URL credentials before a URL is logged or published.

    A ``--source`` or upstream proof URL may carry a token, either in the
    userinfo (``https://user:token@…``) or in a sensitive-named query/fragment
    parameter (``…?token=…``, ``…?X-Amz-Signature=…``), and this bot's output
    ends up in logs and in a public pull request body. Ordinary URLs that need
    no sanitization and fit the display bound keep their original spelling.
    Otherwise, parsed components may be rebuilt, and unaffected casing,
    escaping or parameter formatting can be normalized. Oversized URLs are
    replaced by a fixed omission marker before parsing, so even a giant path
    need not be scanned and a giant query cannot make ``parse_qsl`` allocate
    millions of pairs.

    URL forms the parser cannot safely inspect, or values beyond the inspection
    bounds, fail closed rather than being guessed at. This is pattern-based
    sanitization; it does not identify arbitrary unlabeled secret values.
    """
    if len(url) > _MAX_URL_PARSE_CHARS:
        return "[URL omitted: too long to inspect safely]"
    original_url = url
    # Inspect a bounded HTML-decoded view, but preserve the original spelling if unchanged.
    decoded_url = _html_unescape_bounded(url)
    if decoded_url is None:
        return _URL_TOO_DEEPLY_ENCODED
    try:
        parts = urllib.parse.urlsplit(decoded_url)
    except ValueError:
        # Omit URLs that cannot be parsed rather than risk echoing credentials.
        return _MALFORMED_URL

    if _path_hides_userinfo(parts):
        return _MALFORMED_URL

    netloc = parts.netloc
    if parts.username is None and PERCENT_ESCAPE_RE.search(netloc):
        resolved = _netloc_without_encoded_userinfo(netloc)
        if resolved is None:
            return _MALFORMED_URL
        netloc = resolved
    elif parts.username is not None:
        netloc = _authority_without_userinfo(parts)

    path = _redacted_path(parts.path, depth)
    query = _redacted_query(parts.query, depth)
    fragment = _redacted_fragment(parts.fragment, depth)

    if netloc == parts.netloc and path == parts.path and query == parts.query and fragment == parts.fragment:
        shown = original_url  # Preserve the caller's original spelling when nothing needs redaction.
    else:
        shown = urllib.parse.urlunsplit((parts.scheme, netloc, path, query, fragment))
    return _fit_url_for_display(shown)


def redact_url(url: str) -> str:
    """Redact recognized credentials in a URL before it is logged or published."""
    return _redact_url(url, 0)


def _prose_tail_start(value: str, punctuation: str) -> int:
    """Return where the trailing prose begins, so a URL is not redacted with it.

    Trailing sentence punctuation, and closing brackets that were never opened
    inside the match, belong to the surrounding sentence rather than the URL.
    ``punctuation`` differs by caller: ``_redact_url_occurrence`` trims a semicolon
    because it can end a sentence, while ``_redact_text_query_parameter`` does not,
    because a semicolon separates parameters there.
    """
    end = len(value)
    while end and value[end - 1] in punctuation:
        end -= 1
    for closer, opener in ((")", "("), ("]", "["), ("}", "{")):
        balance = value[:end].count(closer) - value[:end].count(opener)
        while end and value[end - 1] == closer and balance > 0:
            end -= 1
            balance -= 1
    return end


def _redact_url_occurrence(match: re.Match[str], depth: int) -> str:
    """Redact one URL embedded in prose, preserving sentence punctuation."""
    value = match.group()
    end = _prose_tail_start(value, ".,;:!?")
    return _redact_url(value[:end], depth) + value[end:]


def _redact_userinfo_span(match: re.Match[str]) -> str:
    """Replace a userinfo span the URL patterns cannot match as one token.

    Serves both the line-break and quote/bracket cases. It replaces the text
    after the matched URL prefix, through the first literal ``@``, with
    ``REDACTED@``. If no literal ``@`` comes before a ``/``, ``?``, or ``#``, a
    percent-encoded closer (``%40``, optionally with extra ``%25`` layers) ends
    the span instead, at the last such closer before that character. It does not
    parse malformed userinfo. The span cannot cross a ``/``, ``?``, or ``#``:
    when one of those comes first, this pattern replaces nothing.
    """
    return f"{match.group('prefix')}{REDACTED}@"


def _redact_text_query_parameter(match: re.Match[str], depth: int) -> str:
    """Redact sensitive pairs and inspect nested URLs in malformed prose queries."""
    raw_name = match.group("name")
    name = urllib.parse.unquote_plus(no_surrogates(raw_name))
    value = match.group("value")
    if not _has_sensitive_query_name(name):
        safe_value = _redact_nested_url(value, depth)
        return match.group() if safe_value == value else f"{match.group('separator')}{raw_name}={safe_value}"

    # Keep sensitive names readable only in the simple ASCII form; hide variants.
    safe_name = raw_name if _SAFE_QUERY_NAME.fullmatch(raw_name) else REDACTED
    # A semicolon separates parameters here, so it is not trimmed: the value
    # pattern already stops at ';', so a trailing one never reaches this
    # point. ``_redact_url_occurrence`` trims ';', so the two trim sets differ.
    end = _prose_tail_start(value, ".,:!?")
    return f"{match.group('separator')}{safe_name}={REDACTED}{value[end:]}"


def _redacted_entity_view(text: str, depth: int) -> str | None:
    """Redact an HTML-decoded view of prose.

    Return ``None`` to keep the original. Return the omission marker when the entity
    layers exceed the inspection bound. Otherwise return the redacted decoded view.

    Entities can hide a delimiter (``&#64;`` for ``@``), so the decoded view is
    inspected too -- but prose that decodes to itself, or whose decoded view
    needed no redaction, must keep the spelling the caller wrote.
    """
    decoded = _html_unescape_bounded(text)
    if decoded is None:
        return _URL_TOO_DEEPLY_ENCODED
    if decoded == text:
        return None
    safe_decoded = _redact_urls_in_text(decoded, depth, decode_entities=False)
    return safe_decoded if safe_decoded != decoded else None


def _is_one_bare_url(text: str) -> bool:
    """Return whether unspaced text is one bare URL, so it is not read as prose.

    The text counts when it starts with ``http:`` or ``https:`` (in any case),
    contains ``?``, or contains ``#`` and no HTML character reference. So
    ``x#y&amp;`` is not treated as a bare URL, though ``x#y`` is.
    """
    stripped = text.strip()
    if any(char.isspace() for char in stripped):
        return False
    has_html_reference = html.unescape(stripped) != stripped
    http_prefix = stripped[:5]
    https_prefix = stripped[:6]
    looks_like_http_url = (http_prefix.isascii() and http_prefix.lower() == "http:") or (
        https_prefix.isascii() and https_prefix.lower() == "https:"
    )
    return looks_like_http_url or "?" in stripped or ("#" in stripped and not has_html_reference)


def _redacted_encoded_urls(text: str, depth: int) -> str | None:
    """Redact URLs whose scheme is percent-encoded.

    Return ``None`` if no rewrite is needed. Return the omission marker when the
    encoding or URL nesting exceeds the inspection bounds. Otherwise return the
    decoded text with its URLs redacted, so the percent-encoding is not kept.
    """
    if depth >= _MAX_NESTED_URL_DEPTH:
        return NESTED_URL_TOO_DEEP
    candidate = text
    safe_candidate: str | None = None
    inspected_url = False
    for _ in range(_MAX_NESTED_URL_DEPTH):
        decoded = urllib.parse.unquote(candidate)
        if decoded == candidate:
            break
        candidate = decoded
        if _URL_IN_TEXT.search(candidate) or _HTTP_URL_WITH_AT_IN_TEXT.search(candidate):
            inspected_url = True
            safe = _redact_urls_in_text(candidate, depth + 1, decode_entities=False, inspect_encoded_urls=False)
            if safe != candidate:
                # Keep decoding the original view: another layer may reveal userinfo hidden beside a redacted query.
                safe_candidate = safe
    if ENCODED_HTTP_SCHEME_RE.search(candidate) or (inspected_url and PERCENT_ESCAPE_RE.search(candidate)):
        return NESTED_URL_TOO_DEEP
    return safe_candidate


def _redact_urls_in_text(
    text: str,
    depth: int,
    *,
    decode_entities: bool = True,
    inspect_encoded_urls: bool = True,
) -> str:
    """Redact text while carrying the current nested-URL depth."""
    if len(text) > _MAX_URL_PARSE_CHARS:
        # Prose is bounded for the same reason a URL is, and the message says
        # so: a bare "URL omitted" would send the reader looking for a link
        # that was never there.
        return "[text omitted: too long to inspect safely]"
    if decode_entities:
        from_entities = _redacted_entity_view(text, depth)
        if from_entities is not None:
            return from_entities
    text = _SPLIT_USERINFO_IN_TEXT.sub(_redact_userinfo_span, text)
    text = _FILE_TRANSFER_USERINFO_IN_TEXT.sub(_redact_userinfo_span, text)
    # Inspect HTTP strings containing @ even when malformed syntax left userinfo in the path.
    text = _HTTP_URL_WITH_AT_IN_TEXT.sub(lambda match: _redact_url_occurrence(match, depth), text)
    # Do not parse prose colons as schemes; redact standalone queries and embedded URLs separately.
    if _is_one_bare_url(text):
        text = _redact_url(text, depth)
    text = _URL_IN_TEXT.sub(lambda match: _redact_url_occurrence(match, depth), text)
    text = _QUERY_PARAM_IN_TEXT.sub(lambda match: _redact_text_query_parameter(match, depth), text)

    # Inspect percent-encoded URL schemes anywhere in prose or path text, not only in parsed query values.
    if inspect_encoded_urls and ENCODED_HTTP_SCHEME_RE.search(text):
        from_encoded = _redacted_encoded_urls(text, depth)
        if from_encoded is not None:
            return from_encoded
    return text


def redact_urls_in_text(text: str) -> str:
    """Redact recognized URL credentials and credential-like fields in prose.

    Apply this to the original value and treat the result as display text. It
    rewrites rather than deletes -- a standalone bare query such as ``?token``
    becomes ``?token=REDACTED`` -- so a second pass may parse the changed text
    differently; the result is not necessarily a fixed point. Redaction uses
    recognized patterns and bounded decoding, not a general scan for arbitrary
    unlabeled or deeply encoded secrets.
    """
    return redact_diagnostic_text(_redact_urls_in_text(text, 0))


def _redact_source(value: str) -> str:
    """Redact a standalone source URL, or embedded URLs in a path/message.

    A direct URL can contain tab, carriage-return, or line-feed characters,
    which ``urlsplit`` removes before parsing (a line feed before a secret query
    parameter is one case), so it must go through ``redact_url`` as a whole.
    Local paths and other prose may contain embedded URLs, for which
    ``redact_urls_in_text`` preserves the surrounding text.
    """
    if http_scheme(value):
        # ``http_scheme`` recognizes the http/https prefixes itself, including for a
        # URL too long to parse, so no separate prefix test is needed here.
        return redact_url(value)
    return _one_line(no_surrogates(redact_urls_in_text(value)))


def _too_large(source: str) -> SyncError:
    """Return the standard error for a source that exceeds the download limit."""
    return SyncError(size_limit_message(_redact_source(source), MAX_SOURCE_BYTES))


def _safe_fetch_error(exc: Exception) -> str:
    """Describe fetch failures without echoing server-controlled text.

    HTTP reason phrases, protocol exceptions, and malformed-URL errors can
    contain arbitrary text or a credential-bearing URL. Return only an HTTP
    status, locally generated short-read byte counts, generic categories for
    common failures, or the exception class name; never interpolate exception
    messages into CI logs.
    """
    if isinstance(exc, urllib.error.HTTPError):
        return f"HTTP status {exc.code}"
    if isinstance(exc, _ShortReadError):
        return str(exc)  # Generated locally from byte counts; safe to display.
    if isinstance(exc, http.client.IncompleteRead):
        return "incomplete HTTP response"
    if isinstance(exc, ssl.SSLError):
        # SSLError is an OSError, so classify it before the generic OSError
        # clause below, which would otherwise label a TLS failure as network I/O.
        return "TLS error"
    if isinstance(exc, urllib.error.URLError):
        if isinstance(exc.reason, ssl.SSLError):
            return "TLS error"
        if isinstance(exc.reason, (ValueError, http.client.HTTPException)):
            return "malformed URL or HTTP response"
        return "network error"
    if isinstance(exc, (ValueError, http.client.HTTPException)):
        return "malformed URL or HTTP response"
    if isinstance(exc, OSError):
        return "network I/O error"
    return type(exc).__name__


# This client retries 429 and 5xx responses. Other 4xx statuses are treated
# as non-retryable, so the caller proceeds to its next fallback.
TOO_MANY_REQUESTS = 429
SERVER_ERRORS = range(500, 600)


def _is_retryable_status(code: int) -> bool:
    """Return whether ``code`` is 429 or in the 5xx range."""
    return code == TOO_MANY_REQUESTS or code in SERVER_ERRORS


def _pause_before_retry(attempt: int, exc: Exception) -> None:
    """Back off before the next attempt, or return at once after the last one.

    Centralize the attempt limit, retry log, and delay so each transient-error
    path uses the same behavior. Do not sleep after the final failure; no retry
    will follow, and the fallback would be delayed.
    """
    if attempt >= FETCH_ATTEMPTS:
        return
    wait = RETRY_BACKOFF_SECONDS * attempt
    LOGGER.debug(
        "  attempt %d of %d failed (%s); retrying in %d s.",
        attempt,
        FETCH_ATTEMPTS,
        _safe_fetch_error(exc),
        wait,
    )
    time.sleep(wait)


def _fetch_bytes(url: str) -> bytes:
    """Fetch an HTTPS URL and return its response body unchanged, retrying transient failures.

    Client errors other than 429 are treated as non-retryable, so the caller
    proceeds to its next fallback instead of repeating the request.

    Only HTTPS URLs are fetched because their bytes drive promotions and
    snapshot-based demotions; a local path is the offline option.
    """
    if len(url) > _MAX_URL_PARSE_CHARS:
        raise SyncError(f"refusing to fetch a URL longer than {_MAX_URL_PARSE_CHARS:,} characters")
    if http_scheme(url) != "https":
        # Reject HTTP because upstream bytes drive sync decisions; local paths remain supported.
        raise SyncError(f"refusing to fetch a non-HTTPS URL (use https:// or a local path): {redact_url(url)}")
    last_error: Exception | None = None
    for attempt in range(1, FETCH_ATTEMPTS + 1):
        LOGGER.debug("Fetching %s (attempt %d of %d).", redact_url(url), attempt, FETCH_ATTEMPTS)
        try:
            headers = {"User-Agent": USER_AGENT}
            # Match the hostname exactly: only the real API host gets the GitHub Accept header.
            parsed = urllib.parse.urlparse(url)
            if parsed.hostname == "api.github.com":
                # Request raw Git Blob bytes; keep Contents API JSON for its large-file fallback.
                headers["Accept"] = (
                    "application/vnd.github.raw" if "/git/blobs/" in parsed.path else "application/vnd.github+json"
                )
            request = urllib.request.Request(url, headers=headers)
            # HTTPS is enforced above; this handler prevents redirect downgrades.
            # Bandit B310 is safe here: HTTPS is required and redirects cannot downgrade.
            with _OPENER.open(request, timeout=FETCH_TIMEOUT_SECONDS) as response:  # nosec B310
                # Reject oversized responses before reading when Content-Length is available.
                declared = _declared_length(response)
                if declared is not None and declared > MAX_SOURCE_BYTES:
                    raise _too_large(url)
                body: bytes = response.read(MAX_SOURCE_BYTES + 1)
                # Chunked bodies skip the Content-Length check: a cut-short chunked response
                # raises IncompleteRead while the body is read above, so it is never silently short.
                chunked = bool(getattr(response, "chunked", False))
            if len(body) > MAX_SOURCE_BYTES:
                raise _too_large(url)
            if declared is not None and not chunked and len(body) != declared:
                # Retry when a non-chunked body disagrees with Content-Length.
                raise _ShortReadError(f"received {len(body):,} of {declared:,} bytes")
            return body
        except urllib.error.HTTPError as exc:
            # Close HTTPError bodies before retrying or falling back.
            if exc.fp is not None:
                with contextlib.suppress(OSError, ValueError):
                    exc.close()
            last_error = exc
            if not _is_retryable_status(exc.code):
                break  # Non-retryable: stop; the SyncError below lets the caller try its next source.
            _pause_before_retry(attempt, exc)
        except urllib.error.URLError as exc:
            # URL construction errors wrapped by urllib are not transient; do
            # not retry a request that cannot be sent. SSLError is an OSError,
            # not a ValueError, so the exclusion below is defensive: it keeps a
            # TLS failure on the retry path.
            if isinstance(exc.reason, (ValueError, http.client.HTTPException)) and not isinstance(
                exc.reason, ssl.SSLError
            ):
                raise SyncError(f"could not fetch {redact_url(url)}: {_safe_fetch_error(exc)}") from exc
            last_error = exc
            _pause_before_retry(attempt, exc)
        except (OSError, http.client.IncompleteRead) as exc:
            # Transient: network and socket errors, a cut-short transfer
            # (_ShortReadError is an OSError for this reason), and a response
            # the HTTP decoder found incomplete. IncompleteRead is caught here
            # rather than falling through to the HTTPException clause below.
            last_error = exc
            _pause_before_retry(attempt, exc)
        except (ValueError, http.client.HTTPException) as exc:
            # Report invalid URL or HTTP syntax as a fetch failure so the next source can be tried.
            raise SyncError(f"could not fetch {redact_url(url)}: {_safe_fetch_error(exc)}") from exc
    reason = _safe_fetch_error(last_error) if last_error is not None else "unknown network error"
    raise SyncError(f"could not fetch {redact_url(url)}: {reason}")


# Known URL schemes that should not be mistaken for local paths. HTTP(S) is handled separately.
_RESERVED_URL_SCHEMES = frozenset(
    {"http", "https", "ftp", "ftps", "file", "data", "ssh", "git", "sftp", "gopher", "ws", "wss"}
)


def _looks_like_url(value: str) -> bool:
    """Return whether ``value`` uses a recognized non-HTTP(S) URI scheme.

    Only HTTPS is fetched. Plain HTTP is rejected by ``_fetch_bytes``; the
    recognized non-HTTP(S) schemes such as ``ftp://`` are rejected by
    ``_read_bytes`` instead of being read as local paths. This finite list does not
    catch every possible URI scheme: an unlisted scheme-like prefix follows the
    local-path path. A Windows drive path (``C:\\list.json``) has a single character
    before the colon and is therefore left for the local-file path.
    """
    scheme = value.partition(":")[0]
    if not scheme or len(scheme) == 1 or http_scheme(value):
        return False
    # URI schemes are ASCII; compare only after checking the character set.
    return scheme.isascii() and scheme.lower() in _RESERVED_URL_SCHEMES


def _read_bytes(source: str) -> bytes:
    """Return bytes from an HTTPS URL or local file, raising ``SyncError`` on failure.

    Plain HTTP and recognized non-HTTP(S) URL schemes are rejected. Local files
    are read up to ``MAX_SOURCE_BYTES + 1`` bytes rather than trusting their
    reported size. The path and opened descriptor must be regular files; where
    supported, nonblocking mode also prevents a substituted FIFO from hanging
    the open. The same byte limit applies to downloads.
    """
    if _looks_like_url(source):
        # Name the unsupported scheme instead of reporting a missing local file.
        scheme = source.partition(":")[0].lower()
        raise SyncError(f"unsupported source URL scheme {scheme!r} (use https:// or a local path)")
    if http_scheme(source):
        return _fetch_bytes(source)
    LOGGER.debug("Reading %s from disk.", _redact_source(source))
    try:
        raw = read_bounded_regular_file(Path(source), MAX_SOURCE_BYTES)
    except (OSError, ValueError) as exc:
        # ValueError also covers paths the OS cannot encode (for example, NUL).
        raise SyncError(read_error_message(_redact_source(source), error_reason(exc))) from exc
    if len(raw) > MAX_SOURCE_BYTES:
        raise _too_large(source)
    return raw


def _unwrap_github_contents_envelope(document: dict[str, Any]) -> bytes | None:
    """Decode the base64 file content in a GitHub JSON API envelope.

    Contents and Git Blob API responses can wrap the file in a JSON envelope
    with base64-encoded ``content``. A ``download_url`` may instead return raw
    file bytes. Returning the decoded content keeps the snapshot tied to the
    file itself rather than to an API envelope.
    """
    content = document.get("content")
    if document.get("encoding") != "base64" or not isinstance(content, str):
        return None
    try:
        # Accept GitHub's MIME-style wrapping, but reject every non-Base64 character.
        compact = content.translate(str.maketrans("", "", " \t\r\n"))
        decoded = base64.b64decode(compact, validate=True)
    except ValueError:
        # Malformed Base64 raises ``binascii.Error``, a subclass of
        # ``ValueError``, so this handler covers it.
        return None
    # ``None`` lets the caller try a download URL or Git Blob endpoint when no usable inline bytes exist.
    return decoded or None


def _github_blob_url(source: str, sha: Any) -> str | None:
    """Return the Git Blob API URL for a Contents response, or ``None``.

    ``None`` unless the source is an ``api.github.com`` contents URL and ``sha``
    is a full 40- or 64-character lowercase hex object ID. The source's port is
    ignored: the returned URL always uses the default ``api.github.com`` origin.

    The Contents API may omit inline content for large files. The Git Blob
    endpoint is an API fallback that does not depend on
    ``raw.githubusercontent.com`` being reachable when a ``download_url`` on
    that host cannot be fetched.
    """
    if not isinstance(sha, str) or re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", sha) is None:
        return None
    parsed = urllib.parse.urlparse(source)
    if parsed.hostname != "api.github.com":
        return None
    repository, separator, _ = parsed.path.partition("/contents/")
    if not separator or not repository.startswith("/repos/"):
        return None
    return f"https://api.github.com{repository}/git/blobs/{sha}"


def _allowed_download_url(source: str, candidate: str) -> bool:
    """Validate an HTTPS download URL supplied by an upstream JSON envelope.

    The envelope is untrusted data. HTTPS alone does not constrain the
    destination: an arbitrary ``download_url`` could make a write-capable CI
    job contact an unrelated host. Allow the source's HTTPS origin, plus the
    default HTTPS origin of ``raw.githubusercontent.com`` when the source uses
    the default HTTPS origin of ``api.github.com``. Reject userinfo so the
    response cannot supply Basic credentials. This checks the initial URL
    only; the redirect handler permits redirects to other HTTPS hosts while
    stripping credential headers on an origin change.
    """
    if len(candidate) > _MAX_URL_PARSE_CHARS or http_scheme(candidate) != "https":
        return False
    try:
        source_parts = urllib.parse.urlsplit(source)
        candidate_parts = urllib.parse.urlsplit(candidate)
        source_port = source_parts.port
        candidate_port = candidate_parts.port
    except ValueError:
        return False

    if candidate_parts.username is not None:
        return False

    source_origin = (source_parts.scheme.lower(), source_parts.hostname, 443 if source_port is None else source_port)
    candidate_origin = (
        candidate_parts.scheme.lower(),
        candidate_parts.hostname,
        443 if candidate_port is None else candidate_port,
    )
    if source_origin == candidate_origin:
        return True
    return source_origin == ("https", "api.github.com", 443) and candidate_origin == (
        "https",
        "raw.githubusercontent.com",
        443,
    )


def _document_from(raw: bytes, source: str) -> tuple[dict[str, Any], bytes] | None:
    """Parse ``raw`` and return it only when it has a usable SteamID.

    An empty or all-malformed inline playerlist is not a successful resolution:
    the Contents API envelope may still offer a valid download URL or blob.
    """
    try:
        document = _parse_document(raw, source)
    except SyncError:
        return None
    if not isinstance(document.get("players"), list) or not _has_usable_steamids(document):
        return None
    return document, raw


def _resolve_indirect_document(document: dict[str, Any], source: str) -> tuple[dict[str, Any], bytes] | None:
    """Resolve a response that only points at the playerlist file.

    Try the envelope's inline base64 ``content``, its ``download_url``, and
    the Git Blob API URL built from its ``sha``, in that order. Return the
    resolved file-content bytes rather than reserializing the parsed document;
    the snapshot can preserve those bytes exactly. Resolution does not verify
    that a response matches a separately fetched copy of the upstream file.
    """
    inline = _unwrap_github_contents_envelope(document)
    if inline is not None:
        resolved = _document_from(inline, source)
        if resolved is not None:
            return resolved

    candidates: list[str] = []
    download_url = document.get("download_url")
    if isinstance(download_url, str) and _allowed_download_url(source, download_url):
        candidates.append(download_url)
    blob_url = _github_blob_url(source, document.get("sha"))
    if blob_url is not None:
        candidates.append(blob_url)

    for candidate in candidates:
        try:
            body = _read_bytes(candidate)
            parsed = _parse_document(body, candidate)
        except SyncError:
            continue

        # The candidate may be the file itself; reuse its parsed document rather
        # than decoding the same bytes again through _document_from().
        if isinstance(parsed.get("players"), list) and _has_usable_steamids(parsed):
            return parsed, body

        # A blob response may itself be a base64 envelope.
        payload = _unwrap_github_contents_envelope(parsed)
        if payload is not None:
            resolved = _document_from(payload, source)
            if resolved is not None:
                return resolved
    return None


def _has_usable_steamids(document: dict[str, Any]) -> bool:
    """Return whether at least one entry has a normalizable SteamID."""
    players = document.get("players")
    if not isinstance(players, list):
        return False
    return any(isinstance(entry, dict) and normalize_steamid(entry.get("steamid")) is not None for entry in players)


def load_first_available_raw(sources: Iterable[str]) -> tuple[dict[str, Any], str, bytes]:
    """Return the parsed document, source name, and file-content bytes.

    Parsing decodes a separate UTF-8 view. For a GitHub API envelope, this
    function unwraps the file bytes before returning; it never serializes the
    parsed structure to create the snapshot buffer.
    """
    failures: list[str] = []
    for source in sources:
        LOGGER.debug("Trying source %s.", _redact_source(source))
        try:
            raw = _read_bytes(source)
            document = _parse_document(raw, source)
        except SyncError as exc:
            LOGGER.debug("  unusable: %s", exc)
            failures.append(str(exc))
            continue
        if isinstance(document.get("players"), list):
            if not _has_usable_steamids(document):
                # Treat empty or unusable results as broken mirrors and try the next source.
                failures.append(f"{_redact_source(source)}: no usable SteamIDs in its 'players' array")
                continue
        else:
            resolved = _resolve_indirect_document(document, source)
            if resolved is None:
                failures.append(
                    f"{_redact_source(source)}: no 'players' array, and none of inline content, an allowed HTTPS "
                    "download_url, or a Git blob could be resolved"
                )
                continue
            # The resolver returns only a document with a usable SteamID, so
            # do not walk its player list a second time here.
            document, raw = resolved
        if failures:
            # A fallback can otherwise look like a healthy fetch: the report
            # records only the selected source. Log failed sources and the
            # chosen fallback explicitly.
            for failure in failures:
                LOGGER.warning("Skipped an unusable source: %s", failure)
            LOGGER.warning("Fell back to source %s.", _redact_source(source))
        return document, source, raw

    # Keep one failed-source message per detail instead of joining them into
    # the primary error. The failure-summary writer flattens that error to one
    # line and renders details as separate bullets.
    for failure in failures:
        LOGGER.error("  %s", failure)
    raise SyncError("cannot load the Vorobey hackerpolice list", details=failures)
