#!/usr/bin/env python3
"""Propose a Python-version upgrade when every pinned check tool declares support.

The sync workflow uses one Python minor version for its read-only checks and
write-capable sync job. This checker reads stable releases from the workflow's
Python installer manifest and Python support classifiers for the exact tool
versions pinned in ``pyproject.toml``. It selects the highest stable series
above the current pin that every tool declares support for; missing
classifiers do not count as support. With ``--write``, the checker changes the
major.minor pin when an upgrade is available; it does not select a patch number.
The setup-python action may select newer patches without a pin change, but its
default cache-first behavior does not guarantee the latest available patch.

Usage:
    python3 scripts/python_version_check.py --report out.md
    python3 scripts/python_version_check.py --report out.md --write
    python3 scripts/python_version_check.py --compare old.md new.md

Exit codes: 0 = the check ran, whether or not an upgrade was proposed;
1 = ``--compare`` found different reports; 2 = the check could not run;
130 = interrupted (Ctrl-C). Any other uncaught exception exits with Python's
status 1.
"""

from __future__ import annotations

import argparse
import contextlib
import difflib
import itertools
import logging
import os
import re
import sys
import time
import tomllib
import urllib.parse
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

import sources
import sync_vorobey_hackerpolice as sync
from playerlist import (
    _shown,
    display_path,
    display_raw,
    error_reason,
    no_surrogates,
    read_bounded_regular_file,
    read_error_message,
    size_limit_message,
    strict_json_loads,
)
from report import MAX_REPORT_BYTES
from sources import SyncError

LOGGER = logging.getLogger("python_version_check")

# Read available releases from actions/python-versions instead of hard-coding
# a release calendar that can go stale.
MANIFEST_URL = "https://api.github.com/repos/actions/python-versions/contents/versions-manifest.json"
MANIFEST_RAW_URL = "https://raw.githubusercontent.com/actions/python-versions/main/versions-manifest.json"
PYPI_URL = "https://pypi.org/pypi/{name}/{version}/json"

DEFAULT_WORKFLOW = Path(".github/workflows/sync-vorobey-hackerpolice.yml")
DEFAULT_PYPROJECT = Path("pyproject.toml")

# A classifier names the series a release claims to run on.
_CLASSIFIER_PREFIX = "Programming Language :: Python :: "

# Version components come from remote manifests/classifiers. Keep them short,
# ASCII-only, and canonical before converting them to integers for sorting.
MAX_VERSION_COMPONENT_DIGITS = 9
_VERSION_COMPONENT = re.compile(rf"(?:0|[1-9][0-9]{{0,{MAX_VERSION_COMPONENT_DIGITS - 1}}})", re.ASCII)
_VERSION_COMPONENT_PATTERN = _VERSION_COMPONENT.pattern
_VERSION_SERIES_PATTERN = rf"{_VERSION_COMPONENT_PATTERN}\.{_VERSION_COMPONENT_PATTERN}"
_SERIES = re.compile(_VERSION_SERIES_PATTERN, re.ASCII)
_RELEASE = re.compile(
    rf"{_VERSION_COMPONENT_PATTERN}\.{_VERSION_COMPONENT_PATTERN}\.{_VERSION_COMPONENT_PATTERN}", re.ASCII
)
# The pinned version lives in exactly one line of the workflow. The head and
# tail groups capture the text on either side of the series, so a rewrite
# replaces only the series and leaves the quoting and indentation intact.
_PINNED_VERSION_KEY = re.compile(r"^  PYTHON_VERSION[ \t]*:", re.MULTILINE | re.ASCII)
_PINNED_VERSION_LINE = rf'(?P<head>  PYTHON_VERSION: ")(?P<series>{_VERSION_SERIES_PATTERN})(?P<tail>")'
_PINNED_VERSION = re.compile(rf"^{_PINNED_VERSION_LINE}$", re.MULTILINE)
_RAW_PINNED_VERSION = re.compile(rf"(?<![^\r\n]){_PINNED_VERSION_LINE}(?=[\r\n]|\Z)")
# Anchored with fullmatch, so anything it cannot read is reported, not skipped.
# PEP 508 project names may start with a digit (for example, ``3to2``) and
# allow whitespace around ``==``. PEP 440 exact versions may contain epochs,
# local labels, and hyphenated post releases. Keep the accepted alphabet broad
# enough for those valid pins while rejecting markers, ranges, extras, and
# direct references.
_TOOL_PIN = re.compile(
    r"(?P<name>[A-Za-z0-9][\w.-]*)[ \t]*==[ \t]*(?P<version>[vV]?[0-9][A-Za-z0-9._+!-]*)",
    re.ASCII,
)
_PACKAGE_NAME_SEPARATORS = re.compile(r"[-_.]+")

# Workflow and pins files are small project configuration, not database inputs.
MAX_CONFIG_BYTES = 1024 * 1024
# At the eight-tool limit, eight PyPI URLs plus one manifest URL have a nominal
# 14m24s request-timeout budget: three 30-second attempts per URL, with 2- and
# 4-second backoffs. Manifest retrieval can try up to three fallback URLs,
# raising that nominal total to 19m12s. urllib's timeout applies per blocking
# operation, not per request; the workflow's 30-minute timeout is the hard cap.
MAX_TOOLS = 8
# Keep a malformed or hostile requirement from creating a huge URL or log entry.
MAX_PIN_CHARS = 512
# Bound both the diff algorithm's input and its output. ``difflib`` can take
# quadratic time on adversarial line sequences, so limiting only printed lines
# would not bound comparison work.
MAX_DIFF_INPUT_LINES = 2_000
MAX_DIFF_LINES = 200
# The sync report stamps the minute it ran. Pinned to the exact shape
# report.py writes, so a reformat is caught rather than masked.
_RUN_AT = re.compile(r"^- Run at: \d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC(?=\r?$)", re.MULTILINE | re.ASCII)

Fetch = Callable[[str], bytes]


@dataclass(frozen=True)
class ToolVerdict:
    """Support verdict for one pinned tool and one Python series."""

    name: str
    version: str
    supported: bool


@dataclass(frozen=True)
class Decision:
    """Current Python pin, available releases, tool verdicts, and selected upgrade target."""

    current: str
    newest: str
    candidate: str | None
    target: str | None
    verdicts: tuple[ToolVerdict, ...]
    releases: Mapping[str, str]

    @property
    def upgrade(self) -> bool:
        """Return whether the check selected a target Python series."""
        return self.target is not None


def _series_key(series: str) -> tuple[int, ...]:
    """Return a bounded numeric key for a Python series or release version."""
    parts = series.split(".")
    if len(parts) not in {2, 3} or any(_VERSION_COMPONENT.fullmatch(part) is None for part in parts):
        raise SyncError("cannot compare a malformed or oversized Python version")
    return tuple(int(part) for part in parts)


def newest_releases(manifest: object) -> dict[str, str]:
    """Map each stable series to its newest patch release.

    Only entries with ``stable`` exactly ``True`` and a valid numeric
    major.minor.patch version are accepted. Truthy strings and prerelease
    version spellings are ignored; the checker relies on the manifest's
    stability flag rather than independently verifying each release.
    """
    if not isinstance(manifest, list):
        raise SyncError("the Python version manifest is not a list")
    newest: dict[str, str] = {}
    for entry in manifest:
        if not isinstance(entry, dict) or entry.get("stable") is not True:
            continue
        release = entry.get("version")
        if not isinstance(release, str) or _RELEASE.fullmatch(release) is None:
            continue
        major, minor, _ = release.split(".", 2)
        series = f"{major}.{minor}"
        best = newest.get(series)
        if best is None or _series_key(release) > _series_key(best):
            newest[series] = release
    if not newest:
        raise SyncError("the Python version manifest listed no stable releases")
    return newest


def supported_series(metadata: object, tool: str) -> frozenset[str]:
    """Return the Python series named by a PyPI release's support classifiers.

    A missing or non-list ``classifiers`` field yields an empty set; malformed
    entries are ignored. A non-object response or missing/non-object ``info``
    raises ``SyncError`` instead.
    """
    if not isinstance(metadata, dict):
        raise SyncError(f"PyPI returned no object for {tool}")
    info = metadata.get("info")
    if not isinstance(info, dict):
        raise SyncError(f"PyPI returned no release info for {tool}")
    classifiers = info.get("classifiers")
    if not isinstance(classifiers, list):
        return frozenset()
    found = set()
    for item in classifiers:
        if not isinstance(item, str) or not item.startswith(_CLASSIFIER_PREFIX):
            continue
        tail = item[len(_CLASSIFIER_PREFIX) :].strip()
        if _SERIES.fullmatch(tail):
            found.add(tail)
    return frozenset(found)


def pinned_tools(config_text: str) -> dict[str, str]:
    """Return exact ``name==version`` pins from ``dependency-groups.ci``.

    TOML parsing handles quoted strings and comments. The checker rejects
    non-string entries, names that canonicalize to the same PyPI project, and
    entries that are not simple exact pins rather than silently omitting them.
    """
    try:
        config = tomllib.loads(config_text)
    except (tomllib.TOMLDecodeError, RecursionError) as exc:
        raise SyncError(f"could not parse the pins file as TOML: {_shown(str(exc))}") from exc

    dependency_groups = config.get("dependency-groups")
    if not isinstance(dependency_groups, dict):
        raise SyncError("could not find the dependency-groups table")
    entries = dependency_groups.get("ci")
    if not isinstance(entries, list):
        raise SyncError("could not find the ci dependency group as an array")
    if not entries:
        raise SyncError("the ci dependency group pins no tools")
    if len(entries) > MAX_TOOLS:
        raise SyncError(f"the ci dependency group pins more than {MAX_TOOLS} tools")

    tools: dict[str, str] = {}
    canonical_names: set[str] = set()
    for entry in entries:
        if not isinstance(entry, str):
            raise SyncError(f"the ci dependency group contains a non-string entry: {_shown(entry)}")
        if len(entry) > MAX_PIN_CHARS:
            raise SyncError(f"the ci dependency group contains a pin longer than {MAX_PIN_CHARS} characters")
        pin = _TOOL_PIN.fullmatch(entry.strip())
        if pin is None:
            raise SyncError(f"cannot read {_shown(entry)} as an exact name==version pin; the support check needs one")
        name, version = pin["name"], pin["version"]
        canonical_name = _PACKAGE_NAME_SEPARATORS.sub("-", name).lower()
        if canonical_name in canonical_names:
            raise SyncError(f"{name} duplicates a package name in the ci dependency group")
        canonical_names.add(canonical_name)
        tools[name] = version
    return tools


def current_series(workflow_text: str) -> str:
    """Read the only two-space-indented ``PYTHON_VERSION`` declaration.

    This is a line-format check, not a YAML parser; it does not verify which
    mapping contains the declaration.
    """
    declarations = list(_PINNED_VERSION_KEY.finditer(workflow_text))
    if len(declarations) != 1:
        raise SyncError(f"expected exactly one PYTHON_VERSION line in the workflow, found {len(declarations)}")
    matches = list(_PINNED_VERSION.finditer(workflow_text))
    if len(matches) != 1 or matches[0].start() != declarations[0].start():
        raise SyncError("the workflow PYTHON_VERSION line must be a quoted ASCII major.minor value")
    return matches[0]["series"]


def rewrite_version(workflow_text: str, target: str) -> str:
    """Replace the pinned series without changing the workflow's line endings."""
    current_series(_normalize_newlines(workflow_text))  # Refuse 0 or 2+ pins.
    if _SERIES.fullmatch(target) is None:
        raise SyncError("the target Python version must be an ASCII major.minor series")
    # Match the same line in the original text without consuming its newline.
    return _RAW_PINNED_VERSION.sub(lambda match: f"{match['head']}{target}{match['tail']}", workflow_text, count=1)


def choose_target(current: str, available: Mapping[str, str], support: Mapping[str, frozenset[str]]) -> str | None:
    """Return the newest available series above ``current`` supported by every tool."""
    common = set(available)
    for series in support.values():
        common &= series
    newer = [series for series in common if _series_key(series) > _series_key(current)]
    if not newer:
        return None
    return max(newer, key=_series_key)


def _decode_json(raw: bytes, url: str) -> object:
    """Parse a fetched body as JSON, naming the source when it is not."""
    try:
        # Strict parsing rejects nonstandard constants, duplicate keys, and
        # integers beyond the configured limit in this network-supplied JSON.
        return strict_json_loads(raw.decode("utf-8"))
    except (RecursionError, ValueError) as exc:
        # Treat excessive nesting as invalid remote input, not an uncaught
        # traceback. Redact and flatten the parser detail before logging it.
        detail = sources._one_line(no_surrogates(sources.redact_urls_in_text(str(exc))))
        raise SyncError(f"{sources.redact_url(url)} did not return readable JSON: {detail}") from exc


def _default_fetch(url: str) -> bytes:
    """Fetch bytes with the sources module's shared HTTP client (``sources._fetch_bytes``)."""
    return sources._fetch_bytes(url)


def fetch_manifest(fetch: Fetch) -> object:
    """Read the actions/python-versions manifest, including large-file API responses.

    The Contents API embeds base64 file content only below its size threshold.
    Larger files return an empty/unsupported inline payload and a ``download_url``;
    keep the raw mirror and Git Blob endpoint as bounded fallbacks. Envelope
    candidates must contain at least one usable stable release. An untrusted
    download URL must match the API's HTTPS origin or the allowed GitHub raw
    origin before fetching; subsequent HTTPS redirects may use other hosts.
    If a direct API response is unavailable or unusable, the raw mirror must
    also contain at least one usable stable release before it is accepted.
    """
    try:
        document = _decode_json(fetch(MANIFEST_URL), MANIFEST_URL)
        if not isinstance(document, dict):
            newest_releases(document)
            return document
    except SyncError as api_error:
        # Validate the mirror as well: syntactically valid JSON can still be
        # unusable as a version manifest.
        try:
            mirror = _decode_json(fetch(MANIFEST_RAW_URL), MANIFEST_RAW_URL)
            newest_releases(mirror)
            return mirror
        except SyncError as raw_error:
            raise api_error from raw_error

    # Small Contents API files arrive as a base64 envelope. If its payload is
    # malformed, continue to the URL fallbacks rather than treating the
    # envelope as the manifest or giving up on a recoverable response.
    inline = sources._unwrap_github_contents_envelope(document)
    if inline is not None:
        try:
            candidate = _decode_json(inline, MANIFEST_URL)
            newest_releases(candidate)
        except SyncError:
            pass
        else:
            return candidate

    candidates: list[str] = []
    download_url = document.get("download_url")
    if isinstance(download_url, str) and sources._allowed_download_url(MANIFEST_URL, download_url):
        candidates.append(download_url)
    if sources._allowed_download_url(MANIFEST_URL, MANIFEST_RAW_URL) and MANIFEST_RAW_URL not in candidates:
        candidates.append(MANIFEST_RAW_URL)
    blob_url = sources._github_blob_url(MANIFEST_URL, document.get("sha"))
    if blob_url is not None and blob_url not in candidates:
        candidates.append(blob_url)

    for url in candidates:
        try:
            candidate = _decode_json(fetch(url), url)
        except SyncError:
            continue
        if isinstance(candidate, dict):
            # A blob can itself arrive as a GitHub base64 envelope when the
            # server ignores the raw media-type preference.
            content = sources._unwrap_github_contents_envelope(candidate)
            if content is None:
                continue
            try:
                candidate = _decode_json(content, url)
            except SyncError:
                continue
        try:
            newest_releases(candidate)
        except SyncError:
            continue
        return candidate

    detail = document.get("message") if isinstance(document.get("message"), str) else None
    if detail:
        # API messages are remote input: redact credentials and bound the
        # result to one printable line before including it in the workflow log.
        detail = display_raw(sources.redact_urls_in_text(detail))
        reason = f"the Python version manifest endpoint returned an object, not the manifest: {detail}"
    else:
        reason = "the Python version manifest endpoint returned an object this check cannot read"
    raise SyncError(reason)


def gather(workflow_text: str, config_text: str, fetch: Fetch) -> Decision:
    """Read configured pins, fetch version metadata, and choose an upgrade target.

    Callers must provide ``fetch`` so tests can supply a stub and production
    uses the fetcher selected by ``run``.
    """
    current = current_series(workflow_text)
    tools = pinned_tools(config_text)
    releases = newest_releases(fetch_manifest(fetch))

    support: dict[str, frozenset[str]] = {}
    for name, version in tools.items():
        url = PYPI_URL.format(name=urllib.parse.quote(name, safe=""), version=urllib.parse.quote(version, safe=""))
        support[name] = supported_series(_decode_json(fetch(url), url), name)

    newest = max(releases, key=_series_key)
    above = [series for series in releases if _series_key(series) > _series_key(current)]
    candidate = max(above, key=_series_key) if above else None
    target = choose_target(current, releases, support)
    # Compare support with the target, or the newest candidate if none qualifies.
    measured = target or candidate
    verdicts = tuple(
        ToolVerdict(name, version, measured is not None and measured in support[name])
        for name, version in tools.items()
    )
    return Decision(current, newest, candidate, target, verdicts, releases)


def _series_with_latest_patch(decision: Decision, series: str) -> str:
    """Format a series with its newest stable manifest patch, if available."""
    release = decision.releases.get(series)
    return f"`{series}` (latest available: {release})" if release else f"`{series}`"


def render_report(decision: Decision, checked_at: str) -> str:
    """Render the proposal or hold report, including support verdicts.

    The target is the newest stable series above the current pin that all
    pinned tools declare support for. When no target qualifies but a newer
    series exists, the table shows support for the newest candidate. If no
    newer stable series is available, the report omits the table.
    """
    measured = decision.target or decision.candidate
    lines = [
        "## Python version check",
        "",
        f"- Current version: {_series_with_latest_patch(decision, decision.current)}",
        f"- Newest stable: {_series_with_latest_patch(decision, decision.newest)}",
        f"- Target: {_series_with_latest_patch(decision, decision.target) if decision.target else 'none'}",
        f"- Checked at: {checked_at}",
    ]
    total = len(decision.verdicts)
    if decision.target is not None:
        lines.append(f"- Tool support: **all {total} tools support {decision.target}**")
    elif measured is not None:
        blocked = sum(1 for verdict in decision.verdicts if not verdict.supported)
        verb = "does" if blocked == 1 else "do"
        lines.append(f"- Result: **not yet — {blocked} of {total} tools {verb} not support {measured}**")
    else:
        lines.append("- Result: **no newer stable series is available**")

    if measured is not None:
        lines += [
            "",
            (
                f"**Upgrading `{decision.current}` -> `{decision.target}`:**"
                if decision.target
                else f"**Holding at `{decision.current}`:**"
            ),
            "",
            f"| Tool | Pinned version | Supports {measured} |",
            "| --- | --- | --- |",
        ]
        lines += [
            f"| {verdict.name} | {verdict.version} | {'yes' if verdict.supported else '**no**'} |"
            for verdict in decision.verdicts
        ]

    lines.append("")
    if decision.target is not None:
        lines.append("Only the Python version changes; no script, test or database file is touched.")
        lines.append(
            "Support comes from each tool's PyPI support classifiers; the table above shows the evidence for review."
        )
    else:
        lines.append("No pull request opened. The next check runs next month.")
    return "\n".join(lines) + "\n"


def mask_clock(text: str, label: str) -> str:
    """Replace the single run-time line with a fixed marker.

    Raises ``SyncError`` unless exactly one matching line is present, so a
    changed report format cannot silently broaden the comparison's exclusions.
    """
    masked, count = _RUN_AT.subn("- Run at: <masked for comparison>", text)
    if count != 1:
        raise SyncError(
            f"expected exactly one '- Run at: YYYY-MM-DD HH:MM UTC' line in {label}, found {count}; "
            "the report format changed"
        )
    return masked


def _invisible_difference(old_text: str, new_text: str) -> list[str]:
    """Describe a text difference when ``splitlines`` produces an empty diff.

    Line splitting can discard a differing line separator or trailing newline,
    so the character offset and nearby text are reported as a fallback. The
    caller passes only texts that differ; equal texts would be reported as a
    difference at the end of the shared text.
    """
    pair = (old_text, new_text)
    offset = next((index for index, (a, b) in enumerate(zip(*pair, strict=False)) if a != b), min(map(len, pair)))
    return [
        "The reports differ only in characters a line-by-line diff cannot show",
        "(a line terminator, or a trailing newline).",
        f"  first difference at character {offset}",
        f"  current:  ...{old_text[max(0, offset - 20) : offset + 20]!r}",
        f"  proposed: ...{new_text[max(0, offset - 20) : offset + 20]!r}",
        f"  lengths: current {len(old_text)}, proposed {len(new_text)}",
    ]


def _line_count(text: str) -> int:
    """Count ``str.splitlines()`` lines without allocating a list of them."""
    separators = "\n\r\v\f\x1c\x1d\x1e\x85\u2028\u2029"
    count = sum(text.count(separator) for separator in separators) - text.count("\r\n")
    if text and text[-1] not in separators:
        count += 1
    return count


def compare_reports(old_text: str, new_text: str) -> list[str]:
    """Compare reports while ignoring their run-time lines.

    Returns an empty list only when the masked texts match; otherwise returns
    a bounded line diff, a large-input omission summary, or a character-offset
    description of the difference.
    """
    old_masked = mask_clock(old_text, "the report from the current version")
    new_masked = mask_clock(new_text, "the report from the proposed version")
    if old_masked == new_masked:
        return []

    old_line_count = _line_count(old_masked)
    new_line_count = _line_count(new_masked)
    if max(old_line_count, new_line_count) > MAX_DIFF_INPUT_LINES:
        # ``difflib``'s SequenceMatcher can take quadratic time on large or
        # adversarial line sequences. Count before ``splitlines()`` so an
        # adversarial one-character-per-line report cannot allocate millions
        # of small strings just to learn that detailed diffing should be skipped.
        # Equality and timestamp validation are already exact; omit only the
        # explanatory diff when it is too costly.
        return [
            f"The reports differ; detailed diff omitted above {MAX_DIFF_INPUT_LINES:,} lines.",
            f"  current: {old_line_count:,} lines, {len(old_masked):,} characters",
            f"  proposed: {new_line_count:,} lines, {len(new_masked):,} characters",
        ]

    old_lines = old_masked.splitlines()
    new_lines = new_masked.splitlines()
    diff = list(
        itertools.islice(
            difflib.unified_diff(
                old_lines,
                new_lines,
                fromfile="current",
                tofile="proposed",
                lineterm="",
            ),
            MAX_DIFF_LINES + 1,
        )
    )
    if len(diff) > MAX_DIFF_LINES:
        # Reserve one output line for the omission note so a partial diff is
        # never presented as complete.
        diff = diff[: MAX_DIFF_LINES - 1]
        diff.append(f"… detailed diff truncated to {MAX_DIFF_LINES - 1:,} lines (output limit: {MAX_DIFF_LINES:,}).")
    return diff or _invisible_difference(old_masked, new_masked)


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line parser for version checks and report comparisons."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--workflow", type=Path, default=DEFAULT_WORKFLOW, help="workflow file holding PYTHON_VERSION")
    parser.add_argument("--pins", type=Path, default=DEFAULT_PYPROJECT, help="file holding the ci dependency group")
    parser.add_argument("--report", type=Path, metavar="PATH", help="write the Markdown summary to this file")
    parser.add_argument("--write", action="store_true", help="apply the upgrade to the workflow file")
    parser.add_argument(
        "--compare",
        nargs=2,
        metavar=("CURRENT", "PROPOSED"),
        type=Path,
        help="compare two sync reports instead of checking versions; differences exit 1",
    )
    parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="suppress informational logs and warnings; errors and diffs still print",
    )
    return parser


def _read_bounded_bytes(path: Path, max_bytes: int | None = None, *, reported_limit: int | None = None) -> bytes:
    """Read a bounded regular input file, refusing FIFOs and other special files.

    ``max_bytes`` is the read cap. ``reported_limit`` is the limit named in the
    error message; it defaults to ``max_bytes`` and differs only when a caller
    allows one extra byte for the read itself.
    """
    if max_bytes is None:
        max_bytes = MAX_CONFIG_BYTES
    limit = max_bytes if reported_limit is None else reported_limit
    try:
        raw = read_bounded_regular_file(path, max_bytes)
    except (OSError, ValueError) as exc:
        raise SyncError(read_error_message(display_path(path), error_reason(exc))) from exc
    if len(raw) > max_bytes:
        if limit % (1024 * 1024) == 0:
            message = size_limit_message(display_path(path), limit)
        else:
            message = f"{display_path(path)} is larger than the {limit:,}-byte safety limit"
        raise SyncError(message)
    return raw


def _decode_utf8_input(path: Path, raw: bytes) -> str:
    """Decode UTF-8 input and map decoding failures to a path-safe read error."""
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SyncError(read_error_message(display_path(path), error_reason(exc))) from exc


def _normalize_newlines(text: str) -> str:
    """Normalize CRLF and CR to LF, as a universal-newline text reader does."""
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _read(path: Path) -> str:
    """Read a bounded UTF-8 input with universal-newline normalization."""
    return _normalize_newlines(_decode_utf8_input(path, _read_bounded_bytes(path)))


def _read_report(path: Path) -> str:
    """Read a bounded UTF-8 report without normalizing line endings before comparison.

    ``render_report`` caps the body at ``MAX_REPORT_BYTES``. The sync CLI adds
    a trailing newline when a last-resort truncation omitted it, so accept that
    one framing byte while still rejecting larger comparison inputs.
    """
    raw = _read_bounded_bytes(path, MAX_REPORT_BYTES + 1, reported_limit=MAX_REPORT_BYTES)
    if len(raw) > MAX_REPORT_BYTES and not raw.endswith(b"\n"):
        raise SyncError(f"{display_path(path)} is larger than the {MAX_REPORT_BYTES:,}-byte safety limit")
    return _decode_utf8_input(path, raw)


def run_comparison(args: argparse.Namespace) -> int:
    """Compare sync reports, ignoring only the run timestamp, and report differences."""
    current, proposed = args.compare
    diff = compare_reports(_read_report(current), _read_report(proposed))
    if not diff:
        LOGGER.info("The two reports are identical (ignoring the run timestamp).")
        return 0
    LOGGER.error("The reports differ. The proposed Python version changes the published output:")
    for line in diff:
        # Reports are bounded but can still contain caller-supplied text. Keep
        # terminal controls inert and redact credentials before echoing a diff.
        LOGGER.error("%s", display_path(line))
    return 1


def _reject_path_aliases(args: argparse.Namespace) -> None:
    """Refuse report/output paths that could overwrite checker inputs."""
    workflow = Path(args.workflow)
    pins = Path(args.pins)
    report = Path(args.report) if args.report else None

    if report is not None:
        for flag, protected in (("--workflow", workflow), ("--pins", pins)):
            if sync._same_file(report, protected):
                raise SyncError(f"--report must not be the same file as {flag}")

    if args.write and sync._same_file(workflow, pins):
        raise SyncError("--workflow and --pins must be different files when --write is used")

    protected_files = [("--workflow", workflow), ("--pins", pins)]
    if report is not None:
        protected_files.append(("--report", report))

    github_output = os.environ.get("GITHUB_OUTPUT")
    if github_output:
        for flag, path in protected_files:
            if sync._same_file(Path(github_output), path):
                raise SyncError(f"GITHUB_OUTPUT must not be the same file as {flag}")

    github_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if github_summary:
        for flag, path in protected_files:
            if sync._same_file(Path(github_summary), path):
                raise SyncError(f"GITHUB_STEP_SUMMARY must not be the same file as {flag}")
        if github_output and sync._same_file(Path(github_summary), Path(github_output)):
            raise SyncError("GITHUB_STEP_SUMMARY must not be the same file as GITHUB_OUTPUT")


def run(args: argparse.Namespace, fetch: Fetch = _default_fetch) -> int:
    """Perform the check and report; returns the process exit status."""
    if args.compare:
        return run_comparison(args)
    _reject_path_aliases(args)
    # Fail before fetching metadata or reading input contents if Actions cannot accept the result.
    sync._check_github_output()
    workflow_text = _decode_utf8_input(args.workflow, _read_bounded_bytes(args.workflow))
    decision = gather(_normalize_newlines(workflow_text), _read(args.pins), fetch)
    report = render_report(decision, time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()))

    # Publish the decision to the step-output file before changing repository
    # files; downstream steps are success-gated and cannot publish after an
    # error here.
    _write_outputs(decision)

    if args.report:
        # Atomic, like the sync's report: a half-written summary must not
        # become the body of the pull request this workflow opens.
        sync._write_atomically(args.report, report.encode("utf-8"))

    if args.write and decision.target is not None:
        updated = rewrite_version(workflow_text, decision.target)
        # Atomic rename, the same way the sync writes its database and snapshot:
        # a crash must not leave the workflow file truncated.
        sync._write_atomically(args.workflow, updated.encode("utf-8"))
        LOGGER.info("Pinned %s in %s.", decision.target, display_path(args.workflow))

    # Treat stdout as best-effort; a closed pipe must not replace the check's result.
    # In the workflow, --report separately stores the summary used for publication.
    with contextlib.suppress(OSError, ValueError):
        print(report, end="")
    return 0


def _write_outputs(decision: Decision) -> None:
    """Write the decision to GitHub Actions outputs via the sync helper."""
    sync._write_github_outputs(
        upgrade=decision.upgrade,
        current=decision.current,
        target=decision.target or "",
    )


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point: parse arguments, run the check, map failures to exit codes."""
    # Before the parser is built: see sync._force_plain_output.
    sync._force_plain_output()
    # The report and any diff of two sync reports can carry non-ASCII names.
    sync._force_utf8_streams()
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        stream=sys.stderr, level=logging.ERROR if args.quiet else logging.INFO, format="%(message)s", force=True
    )
    try:
        return run(args)
    except SyncError as exc:
        # Log the failure and return a nonzero status so CI cannot treat it as a successful check.
        LOGGER.error("error: %s", exc)
        return 2
    except OSError as exc:
        # Matches the sync CLI: a failed write is an exit code, not a traceback.
        LOGGER.error("error: %s", error_reason(exc))
        return 2
    except KeyboardInterrupt:
        LOGGER.warning("interrupted.")
        return 130


if __name__ == "__main__":
    sys.exit(main())
