"""Helpers for the TF2BD playerlist file format.

This module normalizes SteamIDs, reads and serializes playerlist JSON,
validates entries, sorts players, and orders attributes. It does not load the
Vorobey hackerpolice list.
"""

from __future__ import annotations

import errno
import html
import json
import math
import os
import re
import stat
import unicodedata
import urllib.parse
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, TypedDict, cast

STEAMID64_BASE = 76561197960265728
MAX_ACCOUNT_ID = 2**32
MAX_STEAMID_INSTANCE = 2**20

# Bound local reads; the fetch path uses the same limit.
MAX_FILE_BYTES = 64 * 1024 * 1024

# Where the bot keeps the previous hackerpolice snapshot in this repository. The
# workflow passes the path as an argument, but the report's fallback label and the
# CLI default are the same file, so the value lives once here instead of in two
# modules that can drift apart and describe two different baselines.
DEFAULT_SNAPSHOT_PATH = "snapshot/playerlist.vorobey-hackerpolice.json"
_BYTES_PER_MIB = 1024 * 1024


def size_limit_message(subject: str, limit_bytes: int) -> str:
    """Format the standard size-limit message using whole mebibytes."""
    return f"{subject} is larger than the {limit_bytes // _BYTES_PER_MIB} MiB safety limit"


def read_error_message(subject: str, reason: str) -> str:
    """Return ``cannot read {subject}: {reason}``."""
    return f"cannot read {subject}: {reason}"


def write_error_message(subject: str, reason: str) -> str:
    """Return ``cannot write {subject}: {reason}``."""
    return f"cannot write {subject}: {reason}"


def not_a_json_object_message(subject: str) -> str:
    """Return the standard message for valid JSON that is not an object."""
    return f"{subject} does not contain a JSON object"


CANONICAL_PREFIX = "[U:1:"
CANONICAL_SUFFIX = "]"

# The attribute names this bot recognizes, in the order ``order_attributes`` sorts them
# into. An entry carrying anything else is reported as an unknown attribute.
ATTRIBUTE_ORDER: tuple[str, ...] = ("cheater", "suspicious", "exploiter", "racist")
KNOWN_ATTRIBUTES = frozenset(ATTRIBUTE_ORDER)

# The validator warns when an entry is marked both ``cheater`` and
# ``suspicious``. Either tag may coexist with attributes such as ``racist``.
CONTRADICTORY_ATTRIBUTES = frozenset({"cheater", "suspicious"})

# SteamID digits are ASCII-only; Unicode digit checks accept extra characters.
_ACCOUNT_ID_RE = re.compile(r"[0-9]+")
# Accept case variants and canonicalize them for duplicate detection.
_U_RE = re.compile(rf"^\[U:1:({_ACCOUNT_ID_RE.pattern})\]$", re.IGNORECASE | re.ASCII)
_U_BARE_RE = re.compile(rf"^U:1:({_ACCOUNT_ID_RE.pattern})$", re.IGNORECASE | re.ASCII)
_U_INSTANCE_RE = re.compile(
    rf"^\[U:1:({_ACCOUNT_ID_RE.pattern}):({_ACCOUNT_ID_RE.pattern})\]$", re.IGNORECASE | re.ASCII
)
# Accept only Steam2 universes 0 and 1; dropping another universe could alias a different account.
_STEAM2_RE = re.compile(rf"^STEAM_[01]:([01]):({_ACCOUNT_ID_RE.pattern})$", re.IGNORECASE | re.ASCII)
_STEAMID64_RE = re.compile(r"^[0-9]{17}$")
# Require a complete Steam Community profile URL, not embedded text or a lookalike host.
_PROFILE_URL_RE = re.compile(
    r"(?:https?://)?(?:www\.)?steamcommunity\.com/profiles/([0-9]{17})/?", re.IGNORECASE | re.ASCII
)


# Bound untrusted values included in validation messages.
MAX_SHOWN_VALUE_CHARS = 120
# Bound integer formatting before building diagnostic previews. Four bits per
# decimal digit is a conservative bound (the exact ratio is about 3.322), so
# the cutoff allows every integer whose decimal representation fits the
# preview. Integers above the cutoff use a fixed placeholder instead of being
# formatted by ``repr()``.
_MAX_SHOWN_INT_BITS = MAX_SHOWN_VALUE_CHARS * 4
MAX_VALIDATION_MESSAGES = 100
# Bound how many unexpected key names one warning spells out. Anything past
# this is counted rather than listed -- see _unexpected_keys.
_MAX_SHOWN_KEYS = 3
# Bound the examples in the 'cheater' + 'suspicious' warning. It groups the
# first N identifiers in one sentence and counts remaining offenders instead
# of repeating the explanation or building an unbounded list. An unusable
# SteamID is represented by a bounded preview rather than a canonical ID.
MAX_CONTRADICTION_IDS = 20

# Enforce a project ceiling before ``int()`` even if the interpreter's limit
# is disabled or higher. A lower interpreter limit can still reject shorter
# integers; see sys.set_int_max_str_digits.
MAX_JSON_INT_DIGITS = 4_300
# A Steam account id is a 32-bit value, so it never needs more than 10 digits.
MAX_ACCOUNT_ID_DIGITS = 10
# Require this length before treating a mixed-case, punctuation-free token as a credential.
MIN_OPAQUE_CREDENTIAL_CHARS = 12

# The declared TF2BD v3 schema is stricter about SteamID spelling than this
# runtime parser. It accepts legacy and SteamID64 forms for matching, but a
# legacy STEAM_ string or a SteamID64 string fails the schema's steamid pattern.
# An integer SteamID64 passes, because the schema also accepts integers.
# Report the string mismatch as a warning; the sync can still normalize the ID for matching.
SCHEMA_STEAMID = re.compile(r"\[[A-Za-z]:\d:\d+(?::\d+)?\]", re.ASCII)
SCHEMA_LAST_SEEN_KEYS = frozenset({"player_name", "time"})
SCHEMA_ENTRY_KEYS = frozenset({"attributes", "last_seen", "proof", "steamid"})
# The schema sets additionalProperties:false at every level, not just inside an
# entry. A stray key beside "players" or inside "file_info" makes the entire
# document fail schema validation, not just the entry that contains it.
SCHEMA_TOP_LEVEL_KEYS = frozenset({"$schema", "file_info", "players"})
SCHEMA_FILE_INFO_KEYS = frozenset({"authors", "description", "title", "update_url"})
SCHEMA_FILE_INFO_REQUIRED_KEYS = frozenset({"authors", "title"})
SCHEMA_FILE_INFO_STRING_KEYS = frozenset({"title", "description", "update_url"})

# Shared replacement marker used by the diagnostic and URL redactors.
REDACTED = "REDACTED"

# Substrings used to identify credential-like field and query-parameter names.
# Both redactors use this vocabulary. Substring matching also catches compound
# names such as ``api_key`` and ``passphrase``, and a colon-split view catches
# names such as ``to:ken``; benign names such as ``monkey`` may also match.
CREDENTIAL_NAME_MARKERS = (
    r"token|secret|pass|pwd|auth|credential|session|sid|cookie|csrf|xsrf|code|sig|key|"
    r"jwt|bearer|hmac|nonce|state|ticket|otp|mfa|assertion|saml|x-amz|x-goog"
)
_CREDENTIAL_NAME_MARKER = re.compile(CREDENTIAL_NAME_MARKERS, re.IGNORECASE | re.ASCII)
_MAX_CREDENTIAL_NAME_MARKER_CHARS = max(map(len, CREDENTIAL_NAME_MARKERS.split("|")))

# Shared percent-escape patterns used by both redactors.
PERCENT_ESCAPE_PATTERN = r"%[0-9a-f]{2}"
# Matches HTTP(S) schemes with a percent-encoded colon or following slash.
ENCODED_HTTP_SCHEME_PATTERN = r"https?(?:%(?:25)*3a|:(?:%(?:25)*2f))"

# Shared message used when nested URL decoding exceeds the inspection limit.
NESTED_URL_TOO_DEEP = "[nested URL omitted: too deep to inspect safely]"
_UNSAFE_TRUNCATION_PREVIEW = "[value omitted: unsafe to truncate]"

# Message used when a path fails the regular-file check.
NOT_A_REGULAR_FILE = "not a regular file"

# Diagnostics can contain free-form values, not just URLs. Redact common
# credential fields and authorization headers even when they appear in prose.
_DIAGNOSTIC_VALUE_DELIMITERS = frozenset(",;&\r\n\t ")
# ASCII prose boundaries plus pair separators. Non-ASCII spaces and other control
# characters (for example U+00A0, U+2028, U+001F) stay in field candidates so
# fold_name_for_matching can remove them. A colon may be inside a query key
# when the following pair separator is ``=``.
_DIAGNOSTIC_FIELD_DELIMITERS = frozenset("=?:#&;,\t\n\r\v\f ")
_DIAGNOSTIC_EQUALS_FIELD_DELIMITERS = _DIAGNOSTIC_FIELD_DELIMITERS - {":"}
_AUTHORIZATION_HEADER = re.compile(r"(?i)(?P<header>\b(?:proxy-)?authorization\s*:\s*)[^\r\n]*", re.ASCII)
# ``Bearer <token>``, also written ``Bearer = <token>`` or ``Bearer: <token>``.
# Capture the separator so _looks_like_credential can distinguish explicit
# credential markers (":" or "=") from ordinary prose after a bare space.
_BEARER_CREDENTIAL = re.compile(
    r"(?i)\b(?P<scheme>Bearer|Basic)(?P<separator>\s*[:=]\s*|\s+)(?P<credential>[^\s,;&]+)", re.ASCII
)
# Digits and punctuation used as signals that a bearer/basic value is a token.
_CREDENTIAL_CHARS = re.compile(r"[0-9_\-./+=:~]", re.ASCII)
# Find URL prefixes in a preview so a userinfo span that crosses the display cut is
# omitted rather than shown partially.
_URL_USERINFO_PREFIX = re.compile(r"(?:https?:/{0,4}|//)", re.IGNORECASE | re.ASCII)
# The run may contain ``@``, so the match extends to the last ``@`` before the
# authority ends at ``/``, ``?``, or ``#``, as ``urlsplit`` reads it. Whitespace,
# quotes, and angle brackets also end the run, which keeps it inside prose and quoted text.
_URL_USERINFO_IN_TEXT = re.compile(
    r"(?P<prefix>(?:https?:/{0,4}|//))[^/\s?#<>\"'`]*(?:@|%(?:25)*40)",
    re.IGNORECASE | re.ASCII,
)
# HTML-encoded ampersands can wrap a credential delimiter or percent escape
# in additional layers. Match those chains without decoding a huge value.
_HTML_ENTITY_PREFIX = r"(?:amp;?|#0*38;?|#x0*26;?)*"
_HTML_AT_REFERENCE = re.compile(rf"&{_HTML_ENTITY_PREFIX}(?:commat;?|#0*64;?|#x0*40;?)", re.IGNORECASE | re.ASCII)
_HTML_PERCENT_REFERENCE = re.compile(rf"&{_HTML_ENTITY_PREFIX}(?:percnt;?|#0*37;?|#x0*25;?)", re.IGNORECASE | re.ASCII)
# The pattern above reads a URL as one token, so a blank inside the userinfo
# ends the run before the ``@`` and the credential survives -- the same hole
# ``sources._SPLIT_USERINFO_IN_TEXT`` closes for prose, reached here through
# the diagnostic preview of an unusable database value (which lands in a
# public job log). The leading run must exclude break characters: if it could
# match a blank, the same blank could be consumed by either the leading run or the
# separator class, so a long run of blanks with no closing ``@`` takes quadratic time.
_SPLIT_USERINFO_IN_DIAGNOSTIC = re.compile(
    r"(?P<prefix>(?:https?:/{0,4}|//))[^/@?#<>\"'`\s]*[<>\"'`\s][^/?#]*(?:@|%(?:25)*40)",
    re.IGNORECASE | re.ASCII,
)
# Identify nested percent-encoded URL schemes before they are clipped out of view.
ENCODED_HTTP_SCHEME_RE = re.compile(ENCODED_HTTP_SCHEME_PATTERN, re.IGNORECASE | re.ASCII)
PERCENT_ESCAPE_RE = re.compile(PERCENT_ESCAPE_PATTERN, re.IGNORECASE | re.ASCII)
# A query-style pair anywhere in free text: find the name, then its value.
_QUERY_PAIR_IN_TEXT = re.compile(r"[?&#;](?P<name>[^\s=&?#;]+)=(?P<value>[^\s&;#]*)", re.ASCII)
_MAX_DIAGNOSTIC_DECODE_DEPTH = 8
# Bound repeated decoding of percent-encoded names joined across raw colons.
_MAX_ENCODED_COLON_JOINED_NAME_CHARS = 256
# Lone surrogates: JSON can encode them, UTF-8 cannot. Replace before output.
SURROGATE_RE = re.compile(r"[\ud800-\udfff]")


def no_surrogates(value: str) -> str:
    """Replace surrogate code points with U+FFFD so the value can be encoded as UTF-8."""
    return SURROGATE_RE.sub("\ufffd", value)


def fold_name_for_matching(name: str) -> str:
    """Normalize a field name before matching credential markers.

    Applies Unicode NFKC normalization, removes combining marks (so an accented
    spelling such as ``tökén`` matches ``token``), removes characters in Unicode
    categories C and Z, and case-folds the result. This handles compatibility
    forms such as full-width letters and removes control, format, separator,
    surrogate, private-use, and unassigned characters. This module uses it
    for diagnostic field names, both whole and one character at a time for the
    rolling credential-marker scan. ``sources`` also uses it for URL query names.
    """
    folded = unicodedata.normalize("NFKC", name)
    decomposed = unicodedata.normalize("NFKD", folded)
    without_marks = "".join(char for char in decomposed if unicodedata.category(char) != "Mn")
    return "".join(char for char in without_marks if unicodedata.category(char)[0] not in {"C", "Z"}).casefold()


def _has_credential_name_marker(name: str) -> bool:
    """Match the shared marker vocabulary, including a colon-split spelling."""
    if _CREDENTIAL_NAME_MARKER.search(name) is not None:
        return True
    return ":" in name and _CREDENTIAL_NAME_MARKER.search(name.replace(":", "")) is not None


def _decode_field_name(name: str) -> str | None:
    """Return the folded, bounded-decoding view, or ``None`` if it stays encoded too long."""
    decoded = name
    for _ in range(_MAX_DIAGNOSTIC_DECODE_DEPTH):
        next_decoded = html.unescape(urllib.parse.unquote(decoded))
        if next_decoded == decoded:
            break
        decoded = next_decoded
    else:
        # The eighth pass may have completed decoding. Peek once to distinguish
        # that case from a name that would need a ninth transformation.
        if html.unescape(urllib.parse.unquote(decoded)) != decoded:
            return None
    return fold_name_for_matching(decoded)


def _is_secret_field_name(name: str) -> bool:
    """Match credential markers in a field name, including colon-split forms."""
    if not name:
        return False
    if _has_credential_name_marker(name):
        return True
    decoded = _decode_field_name(name)
    # A name whose marker appears only after bounded percent or HTML decoding
    # (such as ``%70assword``) is still sensitive.
    return decoded is not None and _has_credential_name_marker(decoded)


def _names_a_secret_before_without_colons(value: str, separator: int) -> bool:
    """Check the field name ending at ``separator`` in text with no literal colon.

    Colon-bearing input uses the incremental views below so a malformed chain
    cannot make every separator rescan the whole field-name prefix.
    """
    key_end = separator
    while key_end and value[key_end - 1].isspace():
        key_end -= 1
    if key_end and value[key_end - 1] in "'\"":
        key_end -= 1
    key_start = key_end
    while key_start and value[key_start - 1] not in _DIAGNOSTIC_EQUALS_FIELD_DELIMITERS:
        key_start -= 1
    return _is_secret_field_name(value[key_start:key_end])


_DiagnosticNameState = tuple[int, str, bool, bool]


def _advance_diagnostic_name_state(
    value: str,
    index: int,
    state: _DiagnosticNameState,
    delimiters: frozenset[str],
) -> _DiagnosticNameState:
    """Update a bounded rolling marker scan for one candidate field name."""
    start, marker_tail, matched, encoded = state
    char = value[index]
    if char in delimiters:
        return index + 1, "", False, False
    if char == "%" and PERCENT_ESCAPE_RE.match(value, index) is not None:
        encoded = True
    if not matched:
        for folded in fold_name_for_matching(char):
            if folded == ":":
                continue
            marker_tail = (marker_tail + folded)[-_MAX_CREDENTIAL_NAME_MARKER_CHARS:]
            if _CREDENTIAL_NAME_MARKER.search(marker_tail) is not None:
                matched = True
                break
    return start, marker_tail, matched, encoded


def _name_state_is_secret(
    value: str,
    end: int,
    state: _DiagnosticNameState,
    *,
    bound_encoded_length: bool = False,
) -> bool:
    """Check a scanned candidate, optionally bounding repeated encoded-name checks."""
    start, _marker_tail, matched, encoded = state
    if matched:
        return True
    if not encoded:
        return False
    if bound_encoded_length and end - start > _MAX_ENCODED_COLON_JOINED_NAME_CHARS:
        # The colon-joined view is rechecked at each colon; fail closed instead
        # of repeatedly decoding its growing encoded prefix.
        return True
    return _is_secret_field_name(value[start:end])


def _names_a_secret_in_scanned_states(
    value: str,
    separator: int,
    end: int,
    field_state: _DiagnosticNameState,
    colon_joined_state: _DiagnosticNameState,
) -> bool:
    """Check the incremental name views corresponding to ``separator``."""
    if value[separator] == "=":
        return _name_state_is_secret(value, end, colon_joined_state)
    return _name_state_is_secret(value, end, field_state) or _name_state_is_secret(
        value, end, colon_joined_state, bound_encoded_length=True
    )


def _unquoted_value_end(value: str, start: int) -> int:
    """Index just past a bare value: everything up to the next delimiter."""
    end = start
    while end < len(value) and value[end] not in _DIAGNOSTIC_VALUE_DELIMITERS:
        end += 1
    return end


def _quoted_value_end(value: str, start: int, quote: str) -> int:
    """Index just past a quoted value, honoring backslash escapes."""
    end = start + 1
    escaped = False
    while end < len(value):
        char = value[end]
        end += 1
        if char == quote and not escaped:
            break
        escaped = char == "\\" and not escaped
        if char != "\\":
            escaped = False
    return end


def _secret_value_span(value: str, separator: int) -> tuple[int, int, bool] | None:
    """Locate the value after ``separator`` as ``(start, end, quoted)``.

    ``None`` means there is no value to redact -- the text ended, or the next
    character already delimits the next field.
    """
    start = separator + 1
    while start < len(value) and value[start].isspace():
        start += 1
    if start == len(value) or value[start] in _DIAGNOSTIC_VALUE_DELIMITERS:
        return None
    quote = value[start] if value[start] in "'\"" else ""
    if not quote:
        return start, _unquoted_value_end(value, start), False
    end = _quoted_value_end(value, start, quote)
    if end - start == 2:
        # An empty quoted body, as in ``password=''SECRET``. Redacting the
        # empty body would leave the secret itself in the message, so treat
        # the pair as unquoted and take everything up to the delimiter.
        return start, _unquoted_value_end(value, start), False
    return start, end, True


def _redact_diagnostic_secret_pairs(value: str) -> str:
    """Redact sensitive fields with a linear scan instead of a backtracking regex."""
    parts: list[str] = []
    copied_through = 0
    separator = 0
    has_colon = ":" in value
    state_index = 0
    field_state: _DiagnosticNameState = (0, "", False, False)
    colon_joined_state: _DiagnosticNameState = (0, "", False, False)
    states_before_last_char = (field_state, colon_joined_state)
    last_char: str | None = None
    trailing_trim_states: tuple[_DiagnosticNameState, _DiagnosticNameState] | None = None

    def advance_name_states(stop: int) -> None:
        """Track both field-name views once as the scanner advances."""
        nonlocal state_index, field_state, colon_joined_state, states_before_last_char
        nonlocal last_char, trailing_trim_states
        while state_index < stop:
            char = value[state_index]
            states_before_char = (field_state, colon_joined_state)
            if char.isspace():
                if last_char is None or not last_char.isspace():
                    # The scanner trims trailing whitespace and one quote before
                    # checking a name. Save the state at that exact boundary.
                    trailing_trim_states = states_before_last_char if last_char in {"'", '"'} else states_before_char
            else:
                trailing_trim_states = None
            field_state = _advance_diagnostic_name_state(value, state_index, field_state, _DIAGNOSTIC_FIELD_DELIMITERS)
            colon_joined_state = _advance_diagnostic_name_state(
                value, state_index, colon_joined_state, _DIAGNOSTIC_EQUALS_FIELD_DELIMITERS
            )
            states_before_last_char = states_before_char
            last_char = char
            state_index += 1

    while separator < len(value):
        if has_colon:
            advance_name_states(separator)
        if value[separator] not in "=:":
            separator += 1
            continue

        if not has_colon:
            names_a_secret = _names_a_secret_before_without_colons(value, separator)
        else:
            preceding = value[separator - 1] if separator else ""
            if preceding.isspace():
                # ``advance_name_states`` stores a snapshot when each trailing
                # whitespace run begins.
                name_states = cast(tuple[_DiagnosticNameState, _DiagnosticNameState], trailing_trim_states)
                name_end = separator
                while name_end and value[name_end - 1].isspace():
                    name_end -= 1
                if name_end and value[name_end - 1] in "'\"":
                    name_end -= 1
            elif preceding in {"'", '"'}:
                name_states = states_before_last_char
                name_end = separator - 1
            else:
                name_states = field_state, colon_joined_state
                name_end = separator
            names_a_secret = _names_a_secret_in_scanned_states(value, separator, name_end, *name_states)

        if not names_a_secret:
            separator += 1
            continue
        span = _secret_value_span(value, separator)
        if span is None:
            separator += 1
            continue
        value_start, value_end, quoted = span

        trailing = ""
        if not quoted:
            raw_value = value[value_start:value_end]
            unpunctuated = raw_value.rstrip(".,:!?)]}>")
            if unpunctuated:
                trailing = raw_value[len(unpunctuated) :]

        parts.extend((value[copied_through:value_start], REDACTED, trailing))
        copied_through = value_end
        separator = value_end
        # The consumed value is no longer part of a candidate field name. Reset
        # the incremental state rather than scanning its hidden contents again.
        state_index = value_end
        field_state = (value_end, "", False, False)
        colon_joined_state = (value_end, "", False, False)
        states_before_last_char = field_state, colon_joined_state
        last_char = None
        trailing_trim_states = None

    if not parts:
        return value
    parts.append(value[copied_through:])
    return "".join(parts)


def _redact_encoded_query_pairs(value: str) -> str:
    """Redact query-shaped pairs after bounded decoding of each field name.

    This pass uses ``?``, ``#``, ``&``, and ``;`` as field boundaries rather
    than the incremental field-name scan used for other key-value text.
    """
    parts: list[str] = []
    copied_through = 0
    for match in _QUERY_PAIR_IN_TEXT.finditer(value):
        name = match.group("name")
        if _has_credential_name_marker(name):
            continue  # Plain names were already redacted by the scanner above.
        if not _is_secret_field_name(name):
            continue
        parts.extend((value[copied_through : match.start("value")], REDACTED))
        copied_through = match.end("value")
    if not parts:
        return value
    parts.append(value[copied_through:])
    return "".join(parts)


def _looks_like_credential(token: str, separator: str) -> bool:
    """Return whether the word after ``Bearer`` or ``Basic`` resembles a credential.

    Both words are ordinary English (``Bearer of bad news``, ``Basic
    Instinct``), and this redactor runs over player names on their way into the
    published report, so redacting unconditionally would rename innocent
    players in the output. A credential is recognized by its shape instead:

    - a nonblank explicit ``=`` or ``:`` separator forces redaction, even for
      a word-shaped value; otherwise, the token must contain a digit or
      credential punctuation, or be mixed-case and at least
      ``MIN_OPAQUE_CREDENTIAL_CHARS`` characters long.

    This is a shape-based display heuristic, not proof that a value is a
    credential; explicit separators can also occur in ordinary text.
    """
    if separator.strip():
        return True
    token = token.rstrip(".,;:!?)]}>\"'")
    if _CREDENTIAL_CHARS.search(token):
        return True
    # Without digits or credential punctuation, require a long mixed-case token.
    # Common words such as "of", "Instinct", and "King" do not meet that rule.
    return (
        len(token) >= MIN_OPAQUE_CREDENTIAL_CHARS
        and any(c.isupper() for c in token)
        and any(c.islower() for c in token)
    )


def _redact_bearer_match(match: re.Match[str]) -> str:
    """Redact a bearer/basic match only when its credential looks like one."""
    token = match.group("credential")
    if not _looks_like_credential(token, match.group("separator")):
        return match.group(0)
    return f"{match.group('scheme')} {REDACTED}"


def _redact_literal_diagnostic_text(value: str) -> str:
    """Redact the text as written.

    Field names are checked after bounded decoding, but values and other text
    keep their original spelling.
    """
    value = _AUTHORIZATION_HEADER.sub(rf"\g<header>{REDACTED}", value)
    value = _BEARER_CREDENTIAL.sub(_redact_bearer_match, value)
    # Drop a blank-split userinfo span whole before the single-token pattern runs.
    value = _SPLIT_USERINFO_IN_DIAGNOSTIC.sub(rf"\g<prefix>{REDACTED}@", value)
    value = _URL_USERINFO_IN_TEXT.sub(rf"\g<prefix>{REDACTED}@", value)
    return _redact_encoded_query_pairs(_redact_diagnostic_secret_pairs(value))


def redact_diagnostic_text(value: str) -> str:
    """Redact recognized credentials from free-form diagnostic text.

    Handles authorization headers, bearer/basic credentials, sensitive
    key-value pairs, and URL userinfo. Field names are matched directly and
    after up to ``_MAX_DIAGNOSTIC_DECODE_DEPTH`` rounds of percent-decoding and
    HTML entity decoding. If a decoded view reveals a credential, this
    function returns that view with the credential redacted. Otherwise,
    literal-level redactions preserve the original encoding, and unrecognized
    text is not rewritten.

    Decoding is limited to the configured number of layers. This pattern-based
    redactor does not identify arbitrary unlabeled secrets or values encoded
    beyond that inspection limit.
    """
    shown = _redact_literal_diagnostic_text(value)
    decoded = value
    for _ in range(_MAX_DIAGNOSTIC_DECODE_DEPTH):
        # Percent-decoding first, then character references: each is a layer a
        # downstream consumer applies in turn before looking a credential up.
        # Both decoders only shorten the text, so the loop cannot grow it.
        step = html.unescape(urllib.parse.unquote(decoded))
        if step == decoded:
            break
        decoded = step
        from_decoded = _redact_literal_diagnostic_text(decoded)
        if from_decoded != decoded:
            return from_decoded
    return shown


def _redact_diagnostic_preview(value: str, limit: int) -> str:
    """Sanitize a bounded preview without clipping credentials before inspection."""
    preview = value[: limit + 1]
    encoded_scheme = ENCODED_HTTP_SCHEME_RE.search(preview)
    encoded_component = PERCENT_ESCAPE_RE.search(value)
    url_prefixes = tuple(_URL_USERINFO_PREFIX.finditer(preview))
    has_url_prefix = bool(url_prefixes)
    if len(value) > limit:
        if not url_prefixes:
            # A URL scheme or separator may itself be encoded. If bounded
            # decoding reveals a URL prefix in the visible portion, its
            # original authority cannot be safely mapped to the preview, so
            # omit the value rather than guess where userinfo ends.
            decoded = preview
            for _ in range(_MAX_DIAGNOSTIC_DECODE_DEPTH):
                step = html.unescape(urllib.parse.unquote(decoded))
                if step == decoded:
                    break
                decoded = step
                if _URL_USERINFO_PREFIX.search(decoded) is not None:
                    return "[nested URL omitted: too long to inspect safely]"
        else:
            # Each visible prefix needs the same unbounded suffix checks. Scan
            # that suffix once: repeating ``find`` and regex searches per
            # prefix makes a short crafted preview multiply work over a large
            # untrusted value. Keep the prefix-specific literal-@ check bounded
            # to ``preview`` and share the suffix results across all prefixes.
            first_prefix = url_prefixes[0].start()
            at_after_preview = value.find("@", len(preview))
            html_at_after_prefix = _HTML_AT_REFERENCE.search(value, first_prefix) is not None
            html_percent_after_prefix = _HTML_PERCENT_REFERENCE.search(value, first_prefix) is not None
            for prefix in url_prefixes:
                if preview.find("@", prefix.start()) < 0 and at_after_preview >= 0:
                    return "[credential-bearing URL omitted: too long to inspect safely]"
                if html_at_after_prefix:
                    # An HTML character reference can hide the ``@`` delimiter
                    # in this or a nested URL after the preview boundary.
                    return "[credential-bearing URL omitted: too long to inspect safely]"
                if html_percent_after_prefix:
                    # HTML can create a percent escape that hides another URL
                    # delimiter after the displayed boundary.
                    return "[nested URL omitted: too long to inspect safely]"
            if encoded_component is not None:
                return "[nested URL omitted: too long to inspect safely]"

    inspect_encoded_url = encoded_scheme is not None or (encoded_component is not None and has_url_prefix)
    if inspect_encoded_url:
        if len(value) > limit:
            return "[nested URL omitted: too long to inspect safely]"
        # Redact at every level before decoding the next one. A key can hide its
        # separator behind an escape (``?to%0Aken=SECRET``), and the decoded form
        # of that key is no longer a matchable field name, so a single pass over
        # the deepest level would drop the raw-level redaction.
        candidate = preview
        shown = redact_diagnostic_text(candidate)
        redacted = shown != candidate
        for _ in range(_MAX_DIAGNOSTIC_DECODE_DEPTH):
            if PERCENT_ESCAPE_RE.search(candidate) is None:
                break
            candidate = urllib.parse.unquote(shown)
            shown = redact_diagnostic_text(candidate)
            redacted = redacted or shown != candidate
        if PERCENT_ESCAPE_RE.search(candidate):
            return NESTED_URL_TOO_DEEP
        if redacted:
            # Show the final decoded form of the whole preview, redacted, only when a
            # level of it, raw or decoded, held a credential. Benign parts of that
            # same preview also appear decoded (``x=%20`` becomes ``x= ``). A preview
            # with no credential at any level is shown exactly as the operator wrote it.
            return shown

    return redact_diagnostic_text(preview)


def _can_truncate_without_exposing_credentials(value: str, limit: int) -> bool:
    """Return whether redaction leaves the preview unchanged through the cut boundary.

    The redaction-aware preview must match the original text through one
    character past ``limit``. A mismatch means the redactor changed or omitted
    the preview; its conservative patterns can match benign text, so this does
    not prove that a credential is present. Callers omit the value when the
    boundary or inspection result cannot be shown safely.
    """
    return _redact_diagnostic_preview(value, limit) == value[: limit + 1]


def _shorten_preview(value: str, limit: int) -> str:
    """Return a bounded preview, omitting cuts that may expose credentials.

    Values at or below ``limit`` are kept intact. For longer text, inspect the
    preview and selected patterns beyond its boundary before display escaping;
    return an omission marker if the cut cannot be shown safely. This bounded,
    pattern-based check cannot identify every possible secret. Otherwise, strip
    trailing whitespace and append an ellipsis, which can make the result one
    character longer than the limit.
    """
    if len(value) <= limit:
        return value
    if not _can_truncate_without_exposing_credentials(value, limit):
        return _UNSAFE_TRUNCATION_PREVIEW
    return value[:limit].rstrip() + "…"


def _shown(value: Any) -> str:
    """Return a bounded preview so one malformed entry cannot flood logs or memory.

    Strings are sliced before ``repr``; clipping afterward would still
    allocate an escaped copy of an attacker-supplied 64 MiB value. JSON arrays
    and objects are summarized by shape instead of fully rendered. String
    previews use ``repr`` so newlines cannot create additional log lines and
    ESC characters cannot alter terminal output; other scalar values use their
    bounded representation.
    """
    if isinstance(value, str):
        preview = _redact_diagnostic_preview(value, MAX_SHOWN_VALUE_CHARS - 1)
        text = repr(preview)
    elif isinstance(value, dict):
        count = len(value)
        text = f"<object with {count:,} {'key' if count == 1 else 'keys'}>"
    elif isinstance(value, list):
        count = len(value)
        text = f"<array with {count:,} {'item' if count == 1 else 'items'}>"
    elif isinstance(value, int) and not isinstance(value, bool) and value.bit_length() > _MAX_SHOWN_INT_BITS:
        text = "<integer too large to display>"
    else:
        text = repr(value)
    return text if len(text) <= MAX_SHOWN_VALUE_CHARS else text[:MAX_SHOWN_VALUE_CHARS] + "…"


def _unexpected_keys(keys: Iterable[str]) -> str | None:
    """Name a bounded, sorted sample of unexpected keys and count the rest.

    The input is a dictionary-key iterator, so keys are unique. Keep only the
    lexicographically smallest ``_MAX_SHOWN_KEYS`` while counting the full
    iterator; sorting a potentially huge set of untrusted keys just to display
    three of them needlessly multiplies validation memory. The output reads as
    ``key: 'version'`` or ``keys: 'a', 'b', 'c' (2 more omitted)``. ``None``
    means there were no unexpected keys.
    """
    shown: list[str] = []
    count = 0
    for key in keys:
        count += 1
        if len(shown) < _MAX_SHOWN_KEYS:
            shown.append(key)
            shown.sort()
        elif shown and key < shown[-1]:
            shown[-1] = key
            shown.sort()
    if not count:
        return None
    label = "key" if count == 1 else "keys"
    listed = ", ".join(_shown(key) for key in shown)
    if count > len(shown):
        listed += f" ({count - len(shown)} more omitted)"
    return f"{label}: {listed}"


def join_with_and(parts: Sequence[str]) -> str:
    """Join values with commas and an ampersand before the final item."""
    if len(parts) <= 1:
        return "".join(parts)
    return f"{', '.join(parts[:-1])} & {parts[-1]}"


# Bound the one-line display budget used by path and error previews.
MAX_SHOWN_PATH_CHARS = 200


def display_raw(value: Any) -> str:
    """Return a printable, one-line preview without redacting credentials.

    Every non-printable character is escaped, so none can add a log line or a
    terminal control sequence. The preview is escaped incrementally and bounded to
    ``MAX_SHOWN_PATH_CHARS`` characters plus a clipping ellipsis, avoiding a
    second string proportional to an unbounded input. Use ``display_path`` for
    untrusted paths that may contain credentials.
    """
    raw = str(value)
    preview = raw[: MAX_SHOWN_PATH_CHARS + 1]
    parts: list[str] = []
    length = 0
    for char in preview:
        # ``isprintable()`` is false for every category this needs escaped,
        # including the line and paragraph separators U+2028/U+2029 (Zl/Zp),
        # which a renderer would otherwise break a line on. They do not need
        # naming separately here.
        piece = char if char.isprintable() else char.encode("unicode_escape").decode("ascii")
        if length + len(piece) > MAX_SHOWN_PATH_CHARS:
            return "".join(parts) + "…"
        parts.append(piece)
        length += len(piece)
    # Reaching here means nothing was clipped: ``preview`` holds one character
    # more than the cap, and every character costs at least one, so anything
    # longer than the cap has already returned above with its "…".
    return "".join(parts)


def display_path(path: Any) -> str:
    """Return a bounded, one-line path preview with recognized credentials redacted.

    The bounded input preview is inspected before display escaping. Recognized
    credential-like fields are redacted; a recognized URL-userinfo span or
    percent-encoded URL extending beyond the inspection window is omitted
    rather than shown partially. Use ``display_raw`` for finished messages
    whose untrusted inputs were already redacted, so the redactor runs once.
    """
    return display_raw(_redact_diagnostic_preview(str(path), MAX_SHOWN_PATH_CHARS))


def error_reason(exc: BaseException) -> str:
    """Return an error description, preferring one that omits the path.

    ``str(OSError)`` includes the path, so a 100,000-character path could
    appear twice in a message: clipped once by ``display_path`` and in full
    here. A nonempty ``strerror`` supplies the reason without the path. If an
    ``OSError`` has a filename but no reason, use its errno description (or
    a generic message) rather than falling back to path-bearing ``str``.
    Exceptions without a filename and without a usable ``strerror`` (such as
    ``ValueError`` for an unencodable path) fall back to ``str``.
    """
    if isinstance(exc, OSError):
        if exc.strerror:
            return exc.strerror
        if exc.filename is not None or exc.filename2 is not None:
            if type(exc.errno) is int and exc.errno > 0:
                try:
                    return os.strerror(exc.errno)
                except OverflowError:
                    pass
            return "I/O error"
    return str(exc)


def _open_regular_file_descriptor(path: Path, flags: int, mode: int = 0o666, *, follow_symlinks: bool = True) -> int:
    """Open and verify a regular-file descriptor, adding portable nonblocking flags.

    The path is checked before opening, the descriptor afterward, and the path
    is checked again so a regular file substituted between those operations is
    rejected. With ``follow_symlinks=False``, the final component must not be a
    symlink and ``O_NOFOLLOW`` is required; this is used for Actions-managed
    output files. Ordinary reads retain the operator CLI's symlink support.
    ``mode`` is passed only with ``O_CREAT``; the caller owns and must close the
    descriptor.
    """
    if not follow_symlinks and not hasattr(os, "O_NOFOLLOW"):
        # Failing closed is safer than silently weakening the output boundary
        # on a platform that cannot provide the required atomic check.
        raise OSError(errno.EOPNOTSUPP, "secure regular-file open is unavailable", os.fspath(path))

    path_status = None
    try:
        path_status = path.stat() if follow_symlinks else path.lstat()
    except FileNotFoundError:
        # Let os.open report missing paths consistently, including broken symlinks.
        pass
    else:
        if not stat.S_ISREG(path_status.st_mode):
            raise OSError(errno.EINVAL, NOT_A_REGULAR_FILE, os.fspath(path))

    flags |= getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
    if not follow_symlinks:
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags, mode) if flags & os.O_CREAT else os.open(path, flags)
    try:
        descriptor_status = os.fstat(fd)
        if not stat.S_ISREG(descriptor_status.st_mode):
            raise OSError(errno.EINVAL, NOT_A_REGULAR_FILE, os.fspath(path))
        if path_status is not None and (path_status.st_dev, path_status.st_ino) != (
            descriptor_status.st_dev,
            descriptor_status.st_ino,
        ):
            raise OSError(errno.EINVAL, "file changed while it was being opened", os.fspath(path))
        try:
            current_status = path.stat() if follow_symlinks else path.lstat()
        except FileNotFoundError as exc:
            # Do not let a post-open disappearance look like a verified missing
            # input to callers that handle FileNotFoundError specially.
            raise OSError(errno.ESTALE, "file changed while it was being opened", os.fspath(path)) from exc
        if (current_status.st_dev, current_status.st_ino) != (descriptor_status.st_dev, descriptor_status.st_ino):
            raise OSError(errno.EINVAL, "file changed while it was being opened", os.fspath(path))
    except BaseException:
        os.close(fd)
        raise
    return fd


def read_bounded_regular_file(path: Path, max_bytes: int) -> bytes:
    """Read at most ``max_bytes + 1`` bytes from a verified regular file.

    The path and opened descriptor are both checked because the path could be
    replaced after ``stat()``. Nonblocking mode prevents a substituted FIFO from
    hanging the open where the platform supports it; the descriptor check also
    rejects special files before reading.
    """
    fd = _open_regular_file_descriptor(path, os.O_RDONLY)
    try:
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            return handle.read(max_bytes + 1)
    finally:
        if fd >= 0:
            os.close(fd)


class PlayerListError(Exception):
    """Raised when a playerlist file cannot be read or parsed as a JSON object."""


class Player(TypedDict, total=False):
    """One entry of a TF2BD playerlist."""

    steamid: str | int
    attributes: list[str]
    proof: list[str]
    last_seen: dict[str, Any]


PlayerList = TypedDict(
    "PlayerList",
    {"$schema": str, "file_info": dict[str, Any], "players": list[Player]},
    total=False,
)


def _account_from_steamid64(value: int) -> int | None:
    """Convert a SteamID64 to its 32-bit account id.

    Purely arithmetic (no ``str(value)``), so absurdly large integers --
    e.g. a JSON number with thousands of digits -- are rejected instead of
    tripping Python's int-to-string digit limit.
    """
    account = value - STEAMID64_BASE
    return account if 0 < account < MAX_ACCOUNT_ID else None


def _bounded_int(digits: str) -> int | None:
    """Parse an ASCII decimal string, or return ``None`` if it is unusable.

    Rejects anything that is not plain ASCII digits (``int()`` would raise on
    "²" and would happily accept "١٢٣"), and rejects more than 10 significant
    digits: that also guards Python's int-parsing digit limit, which a SteamID
    of thousands of digits (hostile or corrupted input) would otherwise hit.
    Account ids fit in 10 digits, so anything longer is out of range anyway;
    leading zeros are ignored.
    """
    if not (digits.isascii() and digits.isdigit()):
        return None
    significant = digits.lstrip("0") or "0"
    if len(significant) > MAX_ACCOUNT_ID_DIGITS:
        return None
    return int(significant)


def _canonical_account(account: int | None) -> str | None:
    """Format an account id, rejecting zero and anything outside the 32-bit range."""
    if account is None or not 0 < account < MAX_ACCOUNT_ID:
        return None
    return f"{CANONICAL_PREFIX}{account}{CANONICAL_SUFFIX}"


def _canonical_from_int(value: int) -> str | None:
    """Treat an in-range bare integer as an account id; otherwise try SteamID64 conversion."""
    account = value if 0 < value < MAX_ACCOUNT_ID else _account_from_steamid64(value)
    return _canonical_account(account)


def _canonical_from_instance(match: re.Match[str]) -> str | None:
    """``[U:1:account:instance]`` -- the instance field is 20 bits wide."""
    instance = _bounded_int(match.group(2))
    if instance is None or instance >= MAX_STEAMID_INSTANCE:
        return None
    return _canonical_account(_bounded_int(match.group(1)))


def _canonical_from_steam2(match: re.Match[str]) -> str | None:
    """``STEAM_X:Y:Z`` encodes the account id as ``2 * Z + Y``."""
    auth_server, account_half = match.groups()
    half = _bounded_int(account_half)
    if half is None:
        return None
    return _canonical_account(half * 2 + int(auth_server))


def normalize_steamid(value: Any) -> str | None:
    """Return canonical ``[U:1:<account id>]`` form, or ``None`` if unusable.

    Accepts bare account IDs as integers or decimal strings; canonical
    ``[U:1:x]``, bare ``U:1:x``, and ``[U:1:x:instance]`` forms; public/legacy
    ``STEAM_0:y:z`` or ``STEAM_1:y:z``; SteamID64 integers/strings; and complete
    Steam Community ``/profiles/<SteamID64>`` permalinks (optionally with
    scheme/``www``/slash).
    """
    if isinstance(value, bool):  # bool is an int subclass, but not a SteamID.
        return None
    if isinstance(value, int):
        return _canonical_from_int(value)
    if not isinstance(value, str):
        return None

    text = value.strip()
    for pattern in (_U_RE, _U_BARE_RE):
        match = pattern.match(text)
        if match:
            return _canonical_account(_bounded_int(match.group(1)))

    match = _U_INSTANCE_RE.match(text)
    if match:
        return _canonical_from_instance(match)

    match = _STEAM2_RE.match(text)
    if match:
        return _canonical_from_steam2(match)

    if _STEAMID64_RE.match(text):
        canonical = _canonical_account(_account_from_steamid64(int(text)))
        # Not a return: a 17-digit string below the SteamID64 base is not a
        # SteamID64 at all, and may still be a zero-padded account id below.
        if canonical is not None:
            return canonical

    if text.isascii() and text.isdigit():
        # Accept bare account IDs as strings as well as integers.
        return _canonical_account(_bounded_int(text))

    match = _PROFILE_URL_RE.fullmatch(text)
    if match:
        return _canonical_account(_account_from_steamid64(int(match.group(1))))

    return None


def account_id(steamid: Any) -> int | None:
    """Numeric account id of a SteamID in any accepted notation."""
    canonical = normalize_steamid(steamid)
    if canonical is None:
        return None
    return int(canonical[len(CANONICAL_PREFIX) : -len(CANONICAL_SUFFIX)])


def steamid64(steamid: Any) -> int | None:
    """SteamID64 form of a SteamID, or ``None`` if the SteamID is unusable.

    ``[U:1:269327660]`` -> ``76561198229593388`` (``STEAMID64_BASE`` + account id).
    Shared by every permalink below, so all of them agree on what is usable.
    """
    account = account_id(steamid)
    return None if account is None else STEAMID64_BASE + account


def _steamid_url(steamid: Any, prefix: str) -> str | None:
    """Append a usable SteamID64 to a permalink prefix."""
    id64 = steamid64(steamid)
    return None if id64 is None else f"{prefix}{id64}"


def steam_profile_url(steamid: Any) -> str | None:
    """Steam Community profile permalink for a SteamID, or ``None`` if unusable.

    The permalink is the SteamID64 form, e.g. ``[U:1:269327660]`` ->
    ``https://steamcommunity.com/profiles/76561198229593388``.
    """
    return _steamid_url(steamid, "https://steamcommunity.com/profiles/")


def steam_history_url(steamid: Any) -> str | None:
    """Return the SteamHistory URL for a SteamID, or ``None`` if unusable.

    The URL uses the same SteamID64 as the Steam Community profile link:
    ``[U:1:269327660]`` -> ``https://steamhistory.net/id/76561198229593388``.
    It is derived from the ID rather than the player's current name.
    """
    return _steamid_url(steamid, "https://steamhistory.net/id/")


def player_name(player: Player) -> str:
    """Last known player name, or an empty string when none can be used.

    Strings are returned unchanged; non-boolean integers use a bounded
    diagnostic representation, including a placeholder for very large values.
    TF2BD writes player names as strings, so a JSON object or array in that
    position is malformed. Unsupported values return an empty string rather
    than putting Python container syntax in the review table.
    """
    last_seen = player.get("last_seen")
    if not isinstance(last_seen, dict):
        return ""
    value = last_seen.get("player_name")
    # bool is an int subclass, but not a player name.
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        return ""
    return value if isinstance(value, str) else _shown(value)


def steamid_sort_key(steamid: Any) -> tuple[bool, int]:
    """Sort key ordering by account id, with unusable SteamIDs last (stably).

    Shared with the report, which orders its rows by the same rule.
    """
    account = account_id(steamid)
    return (account is None, account or 0)


def _player_sort_key(player: Player) -> tuple[bool, int]:
    """Order entries by account ID, with entries lacking a usable SteamID last.

    Stable sorting preserves input order among entries with no usable ID.
    """
    return steamid_sort_key(player.get("steamid") if isinstance(player, dict) else None)


def sort_players(players: Iterable[Player]) -> list[Player]:
    """Sort by numeric SteamID; entries with an unusable SteamID go last, stably."""
    return sorted(players, key=_player_sort_key)


_ATTRIBUTE_RANK = {attribute: rank for rank, attribute in enumerate(ATTRIBUTE_ORDER)}


def _attribute_rank(attribute: str) -> tuple[int, str]:
    """Sort known attributes by schema order, unknown ones last and alphabetically."""
    return (_ATTRIBUTE_RANK.get(attribute, len(ATTRIBUTE_ORDER)), attribute)


def order_attributes(attributes: Iterable[str]) -> list[str]:
    """De-duplicate attributes; order known tags by schema rank and others alphabetically."""
    return sorted(dict.fromkeys(attributes), key=_attribute_rank)


def dumps(database: PlayerList) -> str:
    """Serialize a playerlist in the repository's canonical JSON format.

    It uses tab indentation, alphabetically sorted keys, ASCII escapes and a
    trailing newline. The checked-in database, ``playerlist.garou3299.json``,
    already uses this format, so serializing its parsed contents without
    semantic changes reproduces its bytes. Other JSON files may use different
    formatting: the hackerpolice snapshot is indented with spaces and does not
    reproduce its bytes.
    """
    return json.dumps(database, indent="\t", sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n"


class _StrictJSONError(ValueError):
    """Raised when JSON input violates this parser's validation rules."""


def _reject_constant(name: str) -> Any:
    """Refuse the nonstandard JSON constants ``NaN``, ``Infinity``, and ``-Infinity``."""
    raise _StrictJSONError(f"{name} is not valid JSON (only standard JSON numbers are accepted)")


def _reject_out_of_range_float(text: str) -> float:
    """Refuse a number that overflows a double into infinity.

    ``1e999`` is valid JSON *syntax*, but ``json`` converts it to ``inf``
    -- which this tool's ``dumps(..., allow_nan=False)`` refuses to write.
    Reject it during parsing so the input error names the file instead of
    surfacing during serialization. The literal is quoted
    through ``_shown``: it can be as long as the file, and this message goes to
    a terminal.
    """
    value = float(text)
    if not math.isfinite(value):
        raise _StrictJSONError(f"{_shown(text)} is out of range for a JSON number")
    return value


def _reject_lossy_database_float(text: str) -> float:
    """Reject a database number unless its serialized numeric value can be verified."""
    value = _reject_out_of_range_float(text)
    try:
        unchanged = Decimal(text) == Decimal(repr(value))
    except InvalidOperation:
        unchanged = False
    if not unchanged:
        raise _StrictJSONError(f"{_shown(text)} cannot be preserved as a JSON number")
    return value


def _parse_json_int(text: str) -> int:
    """Parse a JSON integer with a project cap and the interpreter's own limit."""
    digits = text.removeprefix("-")
    if len(digits) > MAX_JSON_INT_DIGITS:
        raise _StrictJSONError(f"{_shown(text)} is out of range for a JSON integer")
    return int(text)


def _reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Refuse an object that defines the same key twice.

    ``json`` retains only the last value: duplicate ``attributes`` keys can
    discard earlier tags, while duplicate ``players`` keys can replace the
    full player list with the later array.
    """
    seen: dict[str, Any] = {}
    for key, value in pairs:
        if key in seen:
            raise _StrictJSONError(f"duplicate key {_shown(key)} in the same object")
        seen[key] = value
    return seen


def strict_json_loads(raw: str | bytes, *, preserve_float_values: bool = False) -> Any:
    """Parse JSON, rejecting nonstandard numbers, duplicate keys, and long integers.

    The standard library accepts ``NaN``/``Infinity``, turns overflowing floats
    into infinity, and lets duplicate keys silently discard earlier values.
    This parser rejects those constants, overflowing floats, duplicate keys,
    and integer tokens over the project's fixed digit ceiling. By default,
    finite float tokens use Python's normal conversion, including rounding and
    underflow to zero. With ``preserve_float_values``, reject values that would
    change numerically when serialized as a Python float, or whose value cannot
    be compared because its decimal exponent is too large.

    JSON syntax errors, duplicate-key rejections, and strict-number rejections
    raise ``ValueError`` (including ``JSONDecodeError``, its subclass). Excessive
    nesting can raise ``RecursionError`` instead, so callers translating parse
    errors handle both.
    """
    return json.loads(
        raw,
        parse_constant=_reject_constant,
        parse_float=_reject_lossy_database_float if preserve_float_values else _reject_out_of_range_float,
        parse_int=_parse_json_int,
        object_pairs_hook=_reject_duplicates,
    )


def load(path: Path) -> tuple[PlayerList, str]:
    """Read a playerlist and return it with its decoded source text.

    The on-disk format is UTF-8, matching the sync's output; other encodings
    are rejected rather than guessed. A leading UTF-8 BOM is accepted for
    parsing but retained in the returned source text so callers can detect
    that the original file is not in canonical format. ``dumps()`` emits no BOM.
    Float tokens are rejected if their numeric value would change when
    serialized or cannot be verified.
    """
    try:
        # Bound reads to regular files and enforce the limit on actual bytes read.
        raw = read_bounded_regular_file(path, MAX_FILE_BYTES)
    except (OSError, ValueError) as exc:
        # ValueError also covers paths the OS cannot encode (for example, NUL).
        raise PlayerListError(read_error_message(display_path(path), error_reason(exc))) from exc
    if len(raw) > MAX_FILE_BYTES:
        raise PlayerListError(size_limit_message(display_path(path), MAX_FILE_BYTES))
    try:
        original = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PlayerListError(read_error_message(display_path(path), error_reason(exc))) from exc
    try:
        database = strict_json_loads(original.removeprefix("\ufeff"), preserve_float_values=True)
    except (RecursionError, ValueError) as exc:
        # Syntax, duplicate-key, and strict-number errors are ValueError;
        # excessive nesting can raise RecursionError; JSONDecodeError is
        # already a ValueError.
        raise PlayerListError(f"{display_path(path)} is not valid JSON: {exc}") from exc
    if not isinstance(database, dict):
        raise PlayerListError(not_a_json_object_message(display_path(path)))
    return cast("PlayerList", database), original


@dataclass
class ValidationResult:
    """Problems found in a playerlist: errors block writing, warnings do not.

    Keep only a bounded number of details. A syntactically small file can
    contain hundreds of thousands of malformed entries; retaining and logging
    one message per issue would turn validation into a memory and log flood.
    Counts remain exact even when details are omitted.
    """

    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    errors_omitted: int = 0
    warnings_omitted: int = 0
    # Additional warning problems represented by a grouped message rather than
    # separate details. The combined 'cheater' + 'suspicious' warning names
    # multiple entries in one line; warning_count still includes each one.
    warnings_folded: int = 0
    # Problem count for each retained message, aligned with ``warnings``. The
    # report uses these weights when its smaller display cap hides a grouped
    # warning, so its overflow count remains an exact problem count.
    warning_problem_counts: list[int] = field(default_factory=list)

    def add_error(self, message: str) -> None:
        """Record an error, counting rather than keeping it past the cap."""
        if len(self.errors) < MAX_VALIDATION_MESSAGES:
            self.errors.append(message)
        else:
            self.errors_omitted += 1

    def add_warning(self, message: str, *, problems: int = 1) -> None:
        """Record a warning, counting rather than keeping it past the cap.

        ``problems`` is the number of warning problems represented by this
        message. The combined contradictory-tags warning passes the total
        number of affected entries, including those omitted from its ID list.
        """
        if len(self.warnings) < MAX_VALIDATION_MESSAGES:
            self.warnings.append(message)
            self.warning_problem_counts.append(problems)
            self.warnings_folded += problems - 1
        else:
            self.warnings_omitted += problems

    @property
    def error_count(self) -> int:
        """Every error seen, including those dropped at the cap."""
        return len(self.errors) + self.errors_omitted

    @property
    def warning_count(self) -> int:
        """Every warning problem represented, including folded or omitted details."""
        return len(self.warnings) + self.warnings_folded + self.warnings_omitted


def _check_declared_schema(result: ValidationResult, shown: str, player: Player) -> None:
    """Warn about shapes the declared TF2BD schema rejects but this tool tolerates.

    These schema-mismatch findings are warnings, not errors: runtime code can
    normalize legacy SteamID spellings, and a missing ``last_seen.time`` does
    not prevent ``player_name()`` from reading a string name when one is
    present. Each finding can still make the document fail validation against
    the declared JSON Schema.
    """
    steamid = player.get("steamid")
    canonical = normalize_steamid(steamid)
    # Only a *resolvable* id stored in the wrong spelling is worth reporting.
    # An unusable id already produced an error in validate(); a second schema-
    # spelling warning would repeat the finding for the same field.
    if canonical is not None and isinstance(steamid, str) and not SCHEMA_STEAMID.fullmatch(steamid):
        # Show the stored spelling rather than ``shown``, which is canonical.
        # Repeating the canonical ID would not tell the maintainer what to change.
        result.add_warning(f"{_shown(steamid)} stores a steamid the declared schema rejects, expected {canonical}")

    unexpected_entry = _unexpected_keys(key for key in player if key not in SCHEMA_ENTRY_KEYS)
    if unexpected_entry is not None:
        result.add_warning(f"{shown} has unexpected {unexpected_entry}")

    if "last_seen" not in player:
        return
    last_seen = player.get("last_seen")
    if not isinstance(last_seen, dict):
        result.add_warning(f"{shown} has a 'last_seen' that is not an object")
        return
    moment = last_seen.get("time")
    # bool is an int subclass; "time": true is not a timestamp.
    if isinstance(moment, bool) or not isinstance(moment, int):
        result.add_warning(f"{shown} has a 'last_seen' without an integer 'time', which the schema requires")
    name = last_seen.get("player_name")
    if "player_name" in last_seen and not isinstance(name, str):
        result.add_warning(f"{shown} has a non-string 'last_seen.player_name'")
    unexpected = _unexpected_keys(key for key in last_seen if key not in SCHEMA_LAST_SEEN_KEYS)
    if unexpected is not None:
        result.add_warning(f"{shown} has unexpected 'last_seen' {unexpected}")


def _check_schema_envelope(database: PlayerList, result: ValidationResult) -> None:
    """Warn about the file-level shape the declared schema refuses.

    Per-entry keys are checked beside the entry that owns them. These two
    levels have no entry to hang off: ``additionalProperties: false`` means one
    stray key at the top or inside ``file_info`` makes the entire document fail
    schema validation, not just the entry that contains it.

    Warn rather than fail for these schema-compatibility findings: the runtime
    can read and write the file when it sees an extra envelope key or a
    ``file_info`` value this helper flags. Surface these mismatches without
    blocking a sync over metadata the tool does not rely on.

    This helper reports unexpected keys and the known ``file_info`` field
    requirements, but it is not a full JSON Schema validator. The declared
    schema requires ``$schema`` and ``players`` (with ``players`` enforced
    separately by ``validate()``); ``file_info`` is optional, but requires
    ``authors`` and ``title`` when present. This runtime check intentionally
    tolerates a missing ``$schema`` because it also sees partial in-memory
    databases. The sync-owned file's schema URL is checked separately in the
    test suite. An extra key is reported, not tolerated, because a key added by
    hand is easy to overlook, and it still fails the schema.
    """
    if "$schema" in database and not isinstance(database["$schema"], str):
        result.add_warning("'$schema' must be a string in the declared schema")

    unexpected_top = _unexpected_keys(key for key in database if key not in SCHEMA_TOP_LEVEL_KEYS)
    if unexpected_top is not None:
        result.add_warning(f"the file has unexpected top-level {unexpected_top}")

    if "file_info" not in database:
        return
    file_info = database["file_info"]
    if not isinstance(file_info, dict):
        result.add_warning("'file_info' is not an object")
        return
    unexpected_info = _unexpected_keys(key for key in file_info if key not in SCHEMA_FILE_INFO_KEYS)
    if unexpected_info is not None:
        result.add_warning(f"'file_info' has unexpected {unexpected_info}")

    for key in sorted(SCHEMA_FILE_INFO_REQUIRED_KEYS - file_info.keys()):
        result.add_warning(f"'file_info' is missing required {key!r}")

    authors = file_info.get("authors")
    if "authors" in file_info and (
        not isinstance(authors, list) or not authors or not all(isinstance(author, str) for author in authors)
    ):
        result.add_warning("'file_info.authors' must be a non-empty array of strings, as the declared schema requires")
    for key in sorted(SCHEMA_FILE_INFO_STRING_KEYS):
        if key in file_info and not isinstance(file_info[key], str):
            result.add_warning(f"'file_info.{key}' must be a string in the declared schema")


def _warn_contradictory(result: ValidationResult, examples: list[str], total: int) -> None:
    """Report contradictory entries with a bounded list of identifiers.

    Group the findings into one warning to avoid repeating the explanation for
    each entry. Validation retains at most ``MAX_CONTRADICTION_IDS`` examples,
    using a bounded preview when an ID is unusable; the remainder is counted.
    """
    if not total:
        return
    shown = examples[:MAX_CONTRADICTION_IDS]
    hidden = total - len(shown)
    # Past the cap the list stops reading as a sentence, so it drops the
    # "&" and counts the rest rather than pretending it named them all.
    listed = f"{', '.join(shown)}, ...and {hidden:,} more" if hidden else join_with_and(shown)
    result.add_warning(
        f"{listed} {'is' if total == 1 else 'are'} marked both 'cheater' and 'suspicious'. "
        f"A SteamID can have one or the other, never both. Delete whichever is wrong.",
        problems=total,
    )


def validate(database: PlayerList) -> ValidationResult:
    """Collect blocking playerlist errors and non-blocking policy/schema warnings."""
    result = ValidationResult()
    _check_schema_envelope(database, result)

    players = database.get("players")
    if not isinstance(players, list):
        result.add_error("'players' is not an array")
        return result

    seen: set[str] = set()
    contradictory_examples: list[str] = []
    contradictory_count = 0
    # Prefer canonical SteamIDs to positions: a position identifies an entry
    # only in the current ordering. For malformed entries without a usable ID,
    # include a bounded preview and, when present, the last-known player name;
    # keep the list position as a fallback when there is no name.
    for position, player in enumerate(players):
        if not isinstance(player, dict):
            result.add_error(f"entry {position + 1} is not an object: {_shown(player)}")
            continue

        steamid = player.get("steamid")
        canonical = normalize_steamid(steamid)
        if canonical is None:
            # Build one bounded, sanitized preview before putting this untrusted
            # value in the error; it can be as large as the input file allows.
            shown = _shown(steamid)
            name = player_name(player)
            where = f"the entry named {_shown(name)}" if name else f"entry {position + 1}"
            result.add_error(f"{where} has an unusable steamid: {shown}")
        else:
            shown = canonical
            if canonical in seen:
                result.add_error(f"duplicate steamid {canonical}")
            else:
                seen.add(canonical)

        attributes = player.get("attributes")
        if not isinstance(attributes, list) or not attributes:
            result.add_error(f"{shown} has no attributes")
        elif not all(isinstance(attribute, str) for attribute in attributes):
            # Keep unhashable values out of set().
            result.add_error(f"{shown} has a non-string attribute")
        else:
            unique_attributes = set(attributes)
            if len(unique_attributes) != len(attributes):
                result.add_error(f"{shown} has duplicate attributes")
            for attribute in attributes:
                if attribute not in KNOWN_ATTRIBUTES:
                    result.add_warning(f"{shown} uses unknown attribute {_shown(attribute)}")

            if unique_attributes >= CONTRADICTORY_ATTRIBUTES:
                # The sync's promotion path cannot introduce this pair: it removes
                # 'suspicious' when adding 'cheater' and skips rows already tagged
                # 'cheater'. A warning rather than an error because the row remains
                # readable and this finding alone should not stop the sync; an
                # applicable demotion may still remove 'cheater' or the whole row.
                # Keep only the displayed examples while counting every offender.
                contradictory_count += 1
                if len(contradictory_examples) < MAX_CONTRADICTION_IDS:
                    contradictory_examples.append(shown)

        # Demotion filters proof values, so present entries must be lists of strings.
        proof = player.get("proof")
        if "proof" in player and (not isinstance(proof, list) or not all(isinstance(item, str) for item in proof)):
            result.add_error(f"{shown} has a malformed 'proof' (must be an array of strings)")

        _check_declared_schema(result, shown, player)

    _warn_contradictory(result, contradictory_examples, contradictory_count)
    return result
