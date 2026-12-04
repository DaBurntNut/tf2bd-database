#!/usr/bin/env python3
"""Propose a Python upgrade once every pinned check tool supports a newer series.

The sync workflow pins ONE Python version (``PYTHON_VERSION``) for both the
checks and the write-capable sync job. This decides when that line may move.

The rule is a measurement, not a calendar: read the stable series available
from the workflow's Python installer and the support classifiers for the exact
tool versions pinned in ``pyproject.toml``. The target is the highest available
series above the current pin that every tool declares support for. If a tool
blocks the newest stable series, an earlier stable series can still qualify
when it is newer than the current pin and all tools support it. There is no
fixed "newest minus one" policy or requirement to step through every series.

Support is read from each tool's own PyPI classifiers, for the EXACT version
pinned today -- the one CI installs, not the newest one. A tool that works on a
new series without declaring it reads as "not yet", which holds back any
series that tool does not claim to support.

Never pin the patch number: the workflow carries two numbers so security
releases arrive without an edit. This script preserves that.

Usage:
    python3 scripts/python_version_check.py --report out.md
    python3 scripts/python_version_check.py --report out.md --write
    python3 scripts/python_version_check.py --compare old.md new.md

Exit codes: 0 = the check ran (whether or not it proposes an upgrade),
1 = ``--compare`` found the two reports differ, 2 = the check could not run,
130 = interrupted (Ctrl-C).
"""

from __future__ import annotations

import argparse
import contextlib
import difflib
import itertools
import logging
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
    display_path,
    error_reason,
    no_surrogates,
    read_error_message,
    strict_json_loads,
    write_error_message,
)
from sources import SyncError

LOGGER = logging.getLogger("python_version_check")

# Which Pythons actions/setup-python can actually install. Asking the runner
# images themselves beats hardcoding a release calendar that goes stale.
MANIFEST_URL = "https://api.github.com/repos/actions/python-versions/contents/versions-manifest.json"
PYPI_URL = "https://pypi.org/pypi/{name}/{version}/json"

DEFAULT_WORKFLOW = Path(".github/workflows/sync-vorobey-hackerpolice.yml")
DEFAULT_PYPROJECT = Path("pyproject.toml")

# A classifier names the series a release claims to run on.
_CLASSIFIER_PREFIX = "Programming Language :: Python :: "

_SERIES = re.compile(r"\d+\.\d+")
_RELEASE = re.compile(r"\d+\.\d+\.\d+")
# The pinned version lives in exactly one line of the workflow; capture its
# halves so a rewrite cannot disturb the quoting or indentation around it.
_PINNED_VERSION = re.compile(r'^(?P<head>  PYTHON_VERSION: ")(?P<series>\d+\.\d+)(?P<tail>")$', re.MULTILINE)
# Anchored with fullmatch, so anything it cannot read is reported, not skipped.
_TOOL_PIN = re.compile(r"(?P<name>[A-Za-z][\w.-]*)==(?P<version>[\w.]+)")

# The ci group is hand-maintained; stop rather than measure a runaway list.
MAX_TOOLS = 50
# A failing comparison prints a diff; cap it so a wholly different report
# cannot bury the rest of the job log.
MAX_DIFF_LINES = 200

# The sync report stamps the minute it ran. Pinned to the exact shape
# report.py writes, so a reformat is caught rather than masked.
_RUN_AT = re.compile(r"^- Run at: \d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC$", re.MULTILINE)

Fetch = Callable[[str], bytes]


@dataclass(frozen=True)
class ToolVerdict:
    """One pinned tool's answer about one Python series."""

    name: str
    version: str
    supported: bool


@dataclass(frozen=True)
class Decision:
    """What the check found, and what (if anything) should change."""

    current: str
    newest: str
    candidate: str | None
    target: str | None
    verdicts: tuple[ToolVerdict, ...]
    releases: Mapping[str, str]

    @property
    def upgrade(self) -> bool:
        """True when a newer series is available and every tool backs it."""
        return self.target is not None


def _series_key(series: str) -> tuple[int, ...]:
    """Sort key for ``3.9`` vs ``3.10`` -- string order gets this wrong."""
    return tuple(int(part) for part in series.split("."))


def newest_releases(manifest: object) -> dict[str, str]:
    """Map each stable series to its newest patch release.

    Prereleases are skipped: ``stable`` must be exactly ``True``, never merely
    truthy, so a manifest that ever starts sending strings cannot promote a
    release candidate into the bot's runtime.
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
    """The series a PyPI release declares support for, from its classifiers.

    No classifiers means no claim, which reads as "supports nothing" and holds
    the upgrade. A tool that stops publishing classifiers would freeze the
    version rather than wave an untested runtime through.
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
    """Read every exact pin in the TOML ``dependency-groups.ci`` array.

    Parse TOML rather than searching quoted text, so literal-quoted entries
    and comments are handled correctly and no valid array item can disappear
    from the check. Every item must be a simple ``name==version`` string; an
    extra, environment marker, range, include-group object or non-string item
    stops the check instead of silently dropping a tool from the verdict.
    """
    try:
        config = tomllib.loads(config_text)
    except (tomllib.TOMLDecodeError, RecursionError) as exc:
        raise SyncError(f"could not parse the pins file as TOML: {exc}") from exc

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
    for entry in entries:
        if not isinstance(entry, str):
            raise SyncError(f"the ci dependency group contains a non-string entry: {entry!r}")
        pin = _TOOL_PIN.fullmatch(entry.strip())
        if pin is None:
            raise SyncError(f"cannot read {entry!r} as an exact name==version pin; the support check needs one")
        name, version = pin["name"], pin["version"]
        if name in tools:
            raise SyncError(f"{name} is pinned twice in the ci dependency group")
        tools[name] = version
    return tools


def current_series(workflow_text: str) -> str:
    """The single series the workflow pins today."""
    matches = list(_PINNED_VERSION.finditer(workflow_text))
    if len(matches) != 1:
        raise SyncError(f"expected exactly one PYTHON_VERSION line in the workflow, found {len(matches)}")
    return matches[0]["series"]


def rewrite_version(workflow_text: str, target: str) -> str:
    """Return the workflow with its pinned series replaced by ``target``."""
    current_series(workflow_text)  # Refuse to edit a file with 0 or 2+ pins.
    return _PINNED_VERSION.sub(lambda match: f"{match['head']}{target}{match['tail']}", workflow_text, count=1)


def choose_target(current: str, available: Mapping[str, str], support: Mapping[str, frozenset[str]]) -> str | None:
    """The newest installable series above ``current`` that every tool backs."""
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
        # strict_json_loads, not json.loads: it rejects NaN/Infinity, duplicate
        # keys and unbounded integers, which are remote inputs here like any other.
        return strict_json_loads(raw.decode("utf-8"))
    except (RecursionError, ValueError) as exc:
        # RecursionError, like the two callers of strict_json_loads in
        # sources.py and playerlist.py: a deeply nested body is bad input from
        # the network, and bad input is an exit code with a message, never a
        # traceback. It is not a ValueError, so it needs naming here.
        # UnicodeDecodeError is one, so it does not: .decode() and every error
        # strict_json_loads raises both land in ValueError.
        # The reason text quotes the remote body, so it goes through the same
        # one-line redaction as sources._parse_document instead of reaching a
        # public log raw.
        detail = sources._one_line(no_surrogates(sources.redact_urls_in_text(str(exc))))
        raise SyncError(f"{sources.redact_url(url)} did not return readable JSON: {detail}") from exc


def _default_fetch(url: str) -> bytes:
    """Fetch over the sync's own hardened HTTPS path.

    Reusing it keeps one place that enforces HTTPS-only, refuses redirect
    downgrades, bounds the response and retries transient failures. A second
    fetcher here would be a second thing to get wrong.
    """
    return sources._fetch_bytes(url)


def fetch_manifest(fetch: Fetch) -> object:
    """Read the runner image manifest, unwrapping GitHub's base64 envelope."""
    document = _decode_json(fetch(MANIFEST_URL), MANIFEST_URL)
    if isinstance(document, dict):
        # The Contents API answers with the file wrapped, not the file itself.
        # Anything else shaped like an object is an API error, not the manifest.
        unwrapped = sources._unwrap_github_contents_envelope(document)
        if unwrapped is None:
            detail = document.get("message") if isinstance(document.get("message"), str) else None
            raise SyncError(
                f"the Python version manifest endpoint returned an object, not the manifest: {detail}"
                if detail
                else "the Python version manifest endpoint returned an object this check cannot read"
            )
        document = _decode_json(unwrapped, MANIFEST_URL)
    return document


def gather(workflow_text: str, config_text: str, fetch: Fetch) -> Decision:
    """Run the whole check: read the pins, ask the network, decide.

    ``fetch`` is required even though ``run()`` defaults it, and for two
    reasons. A default here would be a second copy of run()'s, free to
    drift from it; and because the default would be the real network
    fetcher, a test that forgot to pass a stub would quietly call
    api.github.com instead of failing. Every call site that means to run
    already passes one.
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
    # Report every tool against the series actually under consideration.
    measured = target or candidate
    verdicts = tuple(
        ToolVerdict(name, version, measured is not None and measured in support[name])
        for name, version in tools.items()
    )
    return Decision(current, newest, candidate, target, verdicts, releases)


def _running(decision: Decision, series: str) -> str:
    """``3.14`` -> ``3.14 (running 3.14.10)`` when the patch is known."""
    release = decision.releases.get(series)
    return f"`{series}` (running {release})" if release else f"`{series}`"


def render_report(decision: Decision, checked_at: str) -> str:
    """Render the proposal or hold report from the measured decision.

    "Newest stable" is the highest stable series in the installer manifest;
    "Target" is the highest newer series every pinned tool declares support
    for, so it may be earlier than the newest. The tool table covers that target,
    or the newest newer candidate when no target qualifies. With no newer
    candidate, the report says so and omits the support table.
    """
    measured = decision.target or decision.candidate
    lines = [
        "## Python version check",
        "",
        f"- Current version: {_running(decision, decision.current)}",
        f"- Newest stable: {_running(decision, decision.newest)}",
        f"- Target: {_running(decision, decision.target) if decision.target else 'none'}",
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
        lines.append("Support is read from each tool's own PyPI metadata and is shown for review only.")
    else:
        lines.append("No pull request opened. Will check again next month.")
    return "\n".join(lines) + "\n"


def mask_clock(text: str, label: str) -> str:
    """Blank the one wall-clock line in a sync report so two runs can be compared.

    The report stamps the minute it ran, so a raw ``cmp`` can reject otherwise
    matching output when the runs land in different minutes. Exactly one line
    is masked and the count is checked: if that line ever vanishes, moves, or
    gains a twin, this raises instead of quietly widening what it ignores.
    Masking more than intended is how a comparison starts passing through real
    differences.
    """
    masked, count = _RUN_AT.subn("- Run at: <masked for comparison>", text)
    if count != 1:
        raise SyncError(
            f"expected exactly one '- Run at: YYYY-MM-DD HH:MM UTC' line in {label}, found {count}; "
            "the report format changed, or the file uses CRLF line endings"
        )
    return masked


def _invisible_difference(old_text: str, new_text: str) -> list[str]:
    """Describe a difference that a line-by-line diff cannot show.

    ``str.splitlines()`` drops the terminator it split on and treats U+2028,
    U+000B and U+000C as line breaks, so two texts can differ in bytes and
    still produce identical line lists -- a diff of which is empty. Reporting
    "identical" there would be the one wrong answer this whole check exists to
    avoid, so the mismatch is described by offset instead.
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


def compare_reports(old_text: str, new_text: str) -> list[str]:
    """Diff sync reports after masking only their run-timestamp line.

    An empty result means the masked strings match. The verdict is taken from
    those strings themselves, never from the rendered diff: a readable diff is
    a nicety, and an empty one must never be mistaken for agreement.
    """
    old_masked = mask_clock(old_text, "the report from the current version")
    new_masked = mask_clock(new_text, "the report from the proposed version")
    if old_masked == new_masked:
        return []
    diff = list(
        itertools.islice(
            difflib.unified_diff(
                old_masked.splitlines(),
                new_masked.splitlines(),
                fromfile="current",
                tofile="proposed",
                lineterm="",
            ),
            MAX_DIFF_LINES,
        )
    )
    return diff or _invisible_difference(old_masked, new_masked)


def build_parser() -> argparse.ArgumentParser:
    """Command-line interface for the monthly check."""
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
    parser.add_argument("-q", "--quiet", action="store_true", help="only print the Markdown summary")
    return parser


def _read(path: Path) -> str:
    """Read a UTF-8 input file, reporting the path rather than a traceback."""
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, ValueError) as exc:
        # ValueError as well: an undecodable file is a UnicodeDecodeError, and it
        # is an input failure naming a path, not a bug -- it gets the same
        # one-line message and exit code as any other unreadable input.
        raise SyncError(read_error_message(display_path(path), error_reason(exc))) from exc


def run_comparison(args: argparse.Namespace) -> int:
    """Compare sync reports, ignoring only the run timestamp, and report differences."""
    current, proposed = args.compare
    diff = compare_reports(_read(current), _read(proposed))
    if not diff:
        LOGGER.info("The two reports are identical (ignoring the run timestamp).")
        return 0
    LOGGER.error("The reports differ. The proposed Python version changes the published output:")
    for line in diff:
        LOGGER.error("%s", line)
    return 1


def run(args: argparse.Namespace, fetch: Fetch = _default_fetch) -> int:
    """Perform the check and report; returns the process exit status."""
    if args.compare:
        return run_comparison(args)
    workflow_text = _read(args.workflow)
    decision = gather(workflow_text, _read(args.pins), fetch)
    report = render_report(decision, time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()))

    if args.write and decision.target is not None:
        updated = rewrite_version(workflow_text, decision.target)
        try:
            # Atomic rename, the same way the sync writes the workflow's other
            # files: a crash must not leave the repo's runtime pin truncated.
            sync._atomic_write_bytes(args.workflow, updated.encode("utf-8"))
        except (OSError, ValueError) as exc:
            # ValueError also covers paths the OS cannot encode.
            raise SyncError(write_error_message(display_path(args.workflow), error_reason(exc))) from exc
        LOGGER.info("Pinned %s in %s.", decision.target, display_path(args.workflow))

    if args.report:
        try:
            # Atomic, like the sync's report: a half-written summary must not
            # become the body of the pull request this workflow opens.
            sync._atomic_write_bytes(args.report, report.encode("utf-8"))
        except (OSError, ValueError) as exc:
            raise SyncError(write_error_message(display_path(args.report), error_reason(exc))) from exc
    # The summary has already been written to --report, which is what the
    # workflow publishes; a stdout that cannot take it is not worth the run.
    with contextlib.suppress(OSError, ValueError):
        print(report, end="")
    _write_outputs(decision)
    return 0


def _write_outputs(decision: Decision) -> None:
    """Expose the decision to later workflow steps, when running in Actions.

    The sync's writer does this job already: it refuses a non-regular path (a
    FIFO at $GITHUB_OUTPUT would hang the job until the 10-minute timeout) and
    flattens every value to one line, so a value carrying a newline cannot
    declare a second, unasked-for step output. This file used to repeat that
    code without the flattening, leaning on the version regexes to guarantee
    one line -- true today, and silently untrue the first time an output is
    added that is not a version number.
    """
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
        # A silent failure is worse than no check: make the run red.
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
