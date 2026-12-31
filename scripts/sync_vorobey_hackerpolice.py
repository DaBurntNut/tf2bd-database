#!/usr/bin/env python3
"""Sync a TF2BD playerlist against the Vorobey hackerpolice list.

Promotes eligible local matches by adding ``cheater`` and removing
``suspicious`` when present; ``racist`` and other attributes are retained.
With ``--demote``, eligible ``cheater`` entries whose IDs were removed from
the upstream index lose ``cheater`` if they also have ``racist``; otherwise
the whole entry is dropped. Safety checks can defer these demotions.

Demotion is snapshot-based, never just "absent from the current list": an ID
is a removal candidate only if it is in the previous snapshot (``--snapshot``,
default ``snapshot/playerlist.vorobey-hackerpolice.json``) and absent from the
current usable-ID index. IDs outside the previous snapshot are not candidates,
regardless of how a local entry was created. On a non-dry run, when it is
safe to advance and ``--no-update-snapshot`` is not set, a missing snapshot
is created and an existing one is replaced only when its bytes differ from
the selected source bytes. The loader decodes a separate UTF-8 view for parsing
but passes the resolved file-content bytes through unchanged; it does not
independently verify them against another upstream copy. The workflow can
propose the resulting file changes in a pull request or, when a manual dispatch
selects the ``commit`` mode, commit them directly to the default branch. A held-back snapshot remains
unchanged even if other safe database changes are published.

The snapshot is not advanced when the run cannot apply removals it found:
demotion is disabled (``--demote`` is absent) or the mass-demotion guard
vetoes them. Advancing the snapshot would remove those IDs from the next diff,
so later runs could no longer prove them as removal candidates.
The run report (pull request body or job summary) counts unusable upstream
rows and shows a bounded sample of their values. These previews do not identify
intended removals or add a separate veto to the candidate set; the usual
mass-demotion safeguards still apply.

When a previous snapshot exists, the report (pull request body / job summary)
counts every distinct ID in its difference with the current usable-ID index.
Without a previous snapshot, the report shows all current usable IDs as added
only when an initial snapshot is marked for update. The
``| SteamID | Profile Link | SteamHistory |`` table lists up to 300 removed IDs,
or fewer when the body budget requires; an overflow note counts rows omitted
by the table cap. If the report still exceeds the byte budget, a final cut
adds a truncation note, preferring the last available line boundary but
falling back within a line if needed; it can omit later content. The removed-ID
table lists SteamIDs rather than player names; each row includes a
Steam profile permalink and a SteamHistory page.

Usage:
    python3 scripts/sync_vorobey_hackerpolice.py --dry-run
    python3 scripts/sync_vorobey_hackerpolice.py --report out.md
    python3 scripts/sync_vorobey_hackerpolice.py --demote --report out.md

Exit codes: 0 = success; 2 = command-line usage error or handled sync/I/O
failure; 130 = interrupted (Ctrl-C). Any other uncaught exception exits with
Python's status 1.
"""

from __future__ import annotations

import argparse
import contextlib
import errno
import logging
import os
import stat
import sys
import tempfile
from collections.abc import Collection, Sequence
from pathlib import Path
from typing import TextIO

import playerlist
from playerlist import (
    DEFAULT_SNAPSHOT_PATH,
    NOT_A_REGULAR_FILE,
    PlayerList,
    PlayerListError,
    ValidationResult,
    _open_regular_file_descriptor,
    display_path,
    dumps,
    error_reason,
    load,
    normalize_steamid,
    validate,
    write_error_message,
)
from policy import Change, sync
from report import RunInfo, diagnostic_code, plural, render_report
from sources import (
    DEFAULT_SOURCES,
    HackerpoliceIndex,
    SyncError,
    added_steamids,
    http_scheme,
    load_first_available_raw,
    load_snapshot,
    redact_urls_in_text,
    removed_steamids,
)

__all__ = ["DEFAULT_SNAPSHOT", "build_parser", "load_database", "main", "run", "write_database", "write_snapshot"]

LOGGER = logging.getLogger("sync_vorobey_hackerpolice")

DEFAULT_DATABASE = "playerlist.garou3299.json"
DEFAULT_SNAPSHOT = DEFAULT_SNAPSHOT_PATH

# Limit failure details appended to the job summary. Validation caps retained
# messages separately; this also bounds other detail sequences.
MAX_SUMMARY_DETAILS = 20

# Snapshot-relative safeguard: veto only when removals exceed both the count and the fraction limits.
MASS_DEMOTION_MIN_IDS = 50
MASS_DEMOTION_MAX_FRACTION = 0.2
# Database-relative safeguard: without --allow-mass-demotion, veto demotions when
# the number of local entries to demote reaches its minimum and exceeds its limit
# as a fraction of the at-risk local entries, even if upstream removals are a
# small fraction of the snapshot.
MASS_DEMOTION_MAX_DATABASE_FRACTION = 0.25
MASS_DEMOTION_MIN_DATABASE_IDS = 5


def _one_line_message(value: str) -> str:
    """Redact recognized secrets and return a bounded, one-line display message."""
    return playerlist.display_raw(redact_urls_in_text(value))


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line parser (also used by the tests as the CLI contract)."""
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--database",
        default=DEFAULT_DATABASE,
        metavar="PATH",
        help=f"playerlist to update (default: {DEFAULT_DATABASE})",
    )
    parser.add_argument(
        "--source",
        action="append",
        metavar="URL_OR_PATH",
        help="Vorobey hackerpolice list HTTPS URL or local path; repeat for fallbacks (default: built-in GitHub URLs)",
    )
    parser.add_argument("--report", metavar="PATH", help="also write the Markdown summary to this file")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="report what would change without updating the database or snapshot (a requested report is still written)",
    )
    parser.add_argument(
        "--demote",
        action="store_true",
        help="remove cheater (or the whole entry) ONLY for SteamIDs in the previous snapshot but absent "
        "from the current usable-ID index (off by default); while it is off, a run that "
        "finds removals leaves the snapshot untouched so they stay demotion candidates",
    )
    parser.add_argument(
        "--snapshot",
        dest="snapshot",
        default=DEFAULT_SNAPSHOT,
        metavar="PATH",
        help=f"previous hackerpolice snapshot used as the demotion baseline (default: {DEFAULT_SNAPSHOT}); "
        "refreshed with the exact upstream bytes when safe to advance and they differ",
    )
    parser.add_argument(
        "--no-update-snapshot",
        dest="no_update_snapshot",
        action="store_true",
        help="never refresh the snapshot; pending removal candidates stay tied to the old baseline",
    )
    parser.add_argument(
        "--allow-mass-demotion",
        action="store_true",
        help="override the mass-demotion veto (unusable rows are reported, not a separate demotion veto)",
    )
    verbosity = parser.add_mutually_exclusive_group()
    verbosity.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="suppress informational logs and warnings; the report and errors still print",
    )
    verbosity.add_argument("-v", "--verbose", action="store_true", help="log fetch attempts and index details")
    return parser


def _open_github_output(path: str) -> TextIO:
    """Open a regular GitHub output file for append and reject nonregular files."""
    target = Path(path)
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT
    fd = _open_regular_file_descriptor(target, flags, mode=0o666, follow_symlinks=False)
    try:
        handle = os.fdopen(fd, "a", encoding="utf-8")
        fd = -1  # The text handle now owns the descriptor.
        return handle
    finally:
        if fd >= 0:
            os.close(fd)


def _write_failure_summary(message: str, details: Sequence[str] = (), *, protected_paths: Sequence[Path] = ()) -> None:
    """Attempt to append the failure reason to the job summary.

    The workflow appends the report only if its file exists. When
    ``$GITHUB_STEP_SUMMARY`` is set, this helper attempts to add a diagnostic
    even if the sync failed before creating the report. It skips the append if
    the summary aliases a protected path or alias verification fails. Expected
    output-path and write errors are suppressed so a second I/O failure does not
    replace the original diagnostic.

    A later failure may occur after an earlier output was written, so the note
    says only that some outputs may already have been written.
    """
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not path:
        return
    summary_path = Path(path)
    try:
        if any(_same_file(summary_path, protected) for protected in protected_paths):
            return
    except SyncError:
        # A failure summary must not risk appending to an input when alias
        # verification itself fails.
        return
    # Diagnostics may contain source/database values; render them as bounded,
    # redacted inline code so their content cannot become Markdown syntax.
    lines = [
        "> [!CAUTION]",
        "> **The sync stopped. Some outputs may already have been written.**",
        ">",
        f"> {diagnostic_code(message)}",
    ]
    if details:
        lines.append(">")
        # Slice only the bounded prefix: copying all details here would defeat
        # the output cap for a failure that carries a large sequence.
        shown_details = details[:MAX_SUMMARY_DETAILS]
        lines.extend(f"> - {diagnostic_code(detail)}" for detail in shown_details)
        hidden = len(details) - len(shown_details)
        if hidden > 0:
            lines.append(f"> - ...and {hidden:,} more")
    with contextlib.suppress(OSError, ValueError), _open_github_output(path) as handle:
        handle.write("\n".join(lines) + "\n")


def _write_github_outputs(**outputs: str | int | bool) -> None:
    """Expose step outputs when running inside GitHub Actions."""
    path = os.environ.get("GITHUB_OUTPUT")
    if not path:
        return
    # Flatten values to one line to prevent extra GitHub outputs.
    lines = []
    for key, value in outputs.items():
        text = str(value).lower() if isinstance(value, bool) else str(value)
        lines.append(f"{key}={' '.join(text.splitlines())}")
    try:
        with _open_github_output(path) as handle:
            handle.write("\n".join(lines) + "\n")
    except (OSError, ValueError) as exc:
        # Raise with the path redacted and bounded, not the raw value.
        raise SyncError(
            write_error_message(f"the GitHub step outputs at {display_path(path)}", error_reason(exc))
        ) from exc


def _check_github_output() -> None:
    """Check that ``$GITHUB_OUTPUT`` is appendable before reading inputs.

    Append-open catches a directory, special file, missing parent, and
    permission errors before network or database work begins. It cannot prove
    a later regular-file write will succeed, so the real append also happens
    before the report, database, snapshot, or stdout is written.
    """
    path = os.environ.get("GITHUB_OUTPUT")
    if not path:
        return
    try:
        # Check the output file is appendable before anything writes it.
        with _open_github_output(path):
            pass
    except (OSError, ValueError) as exc:
        raise SyncError(
            write_error_message(f"the GitHub step outputs at {display_path(path)}", error_reason(exc))
        ) from exc


def _log_validation(result: ValidationResult, context: str) -> None:
    r"""Log bounded validation details without escaping any value twice.

    ``playerlist.validate`` already quotes untrusted values through its own
    bounded, redacting preview, so these messages carry newlines as the two
    characters ``\n`` (a backslash followed by ``n``). ``display_path`` would
    redact any credential-like ``key=value`` pair these messages report, hiding
    the value, so they use ``display_raw``, which escapes every non-printable
    character (control and format characters such as bidi overrides) for the
    terminal.
    """
    for warning in result.warnings:
        LOGGER.warning("%s", playerlist.display_raw(warning))
    if result.warnings_omitted:
        LOGGER.warning(
            "%s additional validation %s omitted",
            result.warnings_omitted,
            plural(result.warnings_omitted, "warning", "warnings"),
        )
    safe_context = display_path(context)
    for error in result.errors:
        LOGGER.error("%s: %s", safe_context, playerlist.display_raw(error))
    if result.errors_omitted:
        LOGGER.error(
            "%s: %s additional validation %s omitted",
            safe_context,
            result.errors_omitted,
            plural(result.errors_omitted, "problem", "problems"),
        )


def load_database(path: Path) -> tuple[PlayerList, str]:
    """Read and validate a playerlist, raising SyncError with a readable reason."""
    try:
        database, original = load(path)
    except PlayerListError as exc:
        # load() redacts the path it shows and the parse failure it quotes;
        # this flattens the finished message into one safe line.
        raise SyncError(_one_line_message(str(exc))) from exc

    result = validate(database)
    _log_validation(result, f"{display_path(path)} is not a usable playerlist")
    if result.error_count:
        raise SyncError(
            f"{display_path(path)} has {result.error_count} "
            f"{plural(result.error_count, 'problem', 'problems')}; nothing was written",
            details=result.errors,
        )
    return database, original


def _fsync_directory(directory: Path) -> None:
    """Attempt to flush directory metadata after a rename."""
    # Directory fsync is best-effort; some platforms do not support it.
    with contextlib.suppress(OSError):
        fd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    """Atomically replace ``path`` with ``data`` using a same-directory temporary file.

    The temporary file is flushed and synced before replacement, so a failed
    write does not partially overwrite the destination. The supplied bytes are
    written without encoding or newline conversion. Cleanup attempts to remove
    the temporary file; a crash or cleanup failure may leave it behind.
    """
    # Resolve a symlink so the replacement lands on its target, not on the link itself.
    target = path
    if path.is_symlink():
        try:
            target = path.resolve(strict=False)
        except RuntimeError as exc:
            # pathlib reports loops differently across supported Python versions.
            # Preserve the CLI's path-safe ELOOP error instead of leaking RuntimeError.
            raise OSError(errno.ELOOP, os.strerror(errno.ELOOP), os.fspath(path)) from exc
        # A symlink loop resolves to a link that is still a symlink. Replacing it would
        # overwrite the link, so refuse with the same ELOOP error the caller reports.
        if target.is_symlink():
            raise OSError(errno.ELOOP, os.strerror(errno.ELOOP), os.fspath(path))
    # Use unique, short temp names to avoid collisions and keep long basenames valid.
    fd, tmp_name = tempfile.mkstemp(dir=target.parent, prefix=".tf2bd-sync-", suffix=".tmp")
    tmp = Path(tmp_name)
    try:
        handle = os.fdopen(fd, "wb")
        fd = -1  # The file handle now owns the descriptor.
        with handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())  # Fsync file contents before publishing the rename.
        # Restore the existing mode, or use the process umask for a new file.
        try:
            existing = target.stat()
        except FileNotFoundError:
            existing_mode = None
        else:
            if not stat.S_ISREG(existing.st_mode):
                raise OSError(errno.EINVAL, NOT_A_REGULAR_FILE, os.fspath(path))
            existing_mode = stat.S_IMODE(existing.st_mode)
        if existing_mode is None:
            mask = os.umask(0)
            os.umask(mask)  # Restore immediately; os.umask has no read-only query.
            mode = 0o666 & ~mask
        else:
            mode = existing_mode
        tmp.chmod(mode)
        tmp.replace(target)
        _fsync_directory(target.parent)  # Best-effort flush of the rename metadata.
    finally:
        if fd >= 0:
            # fdopen() can fail before taking ownership; do not leak mkstemp's descriptor.
            with contextlib.suppress(OSError):
                os.close(fd)
        # Cleanup is best-effort so it cannot mask the write error or interruption.
        with contextlib.suppress(OSError):
            tmp.unlink(missing_ok=True)


def _write_atomically(path: Path, content: str | bytes) -> None:
    """Atomically write output and map OS/encoding errors to a path-safe ``SyncError``."""
    try:
        raw = content.encode("utf-8") if isinstance(content, str) else content
        _atomic_write_bytes(path, raw)
    except (OSError, ValueError) as exc:
        # Name the requested output path, not the temp file. ValueError covers an embedded NUL byte in
        # the path and text that cannot be encoded as UTF-8.
        raise SyncError(write_error_message(display_path(path), error_reason(exc))) from exc


def _write_if_changed(path: Path, content: str | bytes, *, changed: bool, dry_run: bool) -> None:
    """Atomically write caller-approved output, if changed and not a dry run."""
    if changed and not dry_run:
        _write_atomically(path, content)


def write_database(path: Path, rendered: str, *, modified: bool, dry_run: bool) -> None:
    """Write the serialized playerlist when changed and not in dry-run mode.

    ``rendered`` is the text the caller already produced to decide what
    changed, so the database is never serialized twice and what was compared
    is exactly what is written. The comparison itself stays with the caller:
    the report, the log line and the workflow's step output all read its
    answer, and a second copy here could disagree with all three.
    """
    _write_if_changed(path, rendered, changed=modified, dry_run=dry_run)


def write_snapshot(path: Path, raw: bytes, *, changed: bool, dry_run: bool) -> None:
    """Write the source-file bytes to the snapshot when changed and not in dry-run mode.

    The loader parses a separate UTF-8 view but passes the retained file bytes
    here. This function writes the supplied buffer verbatim instead of
    serializing the parsed document. As above, whether it changed is the
    caller's answer, not a second opinion formed here.
    """
    _write_if_changed(path, raw, changed=changed, dry_run=dry_run)


def _log_outcome(changes: list[Change], path: Path, *, modified: bool, dry_run: bool) -> None:
    """Log the database outcome: unchanged, formatting-only normalization, or updated tags.

    Dry-run messages describe proposed changes without claiming that files
    were written.
    """
    count = len(changes)
    what = f"{count} {plural(count, 'entry', 'entries')}"
    if not modified:
        # Scope the no-change message to the database; the snapshot may still change.
        LOGGER.info("No database changes: nothing to update.")
    elif not changes:
        # Report file-only normalization separately from tag changes.
        LOGGER.info(
            "%s %s (no tag changes: the file was normalized).",
            "Dry run: would rewrite" if dry_run else "Rewrote",
            display_path(path),
        )
    elif dry_run:
        LOGGER.info("Dry run: would update %s in %s.", what, display_path(path))
    else:
        LOGGER.info("Updated %s in %s.", what, display_path(path))


def _same_file(first: Path, second: Path) -> bool:
    """Return whether two paths name the same file.

    Paths that resolve to the same location are aliases, even when neither
    exists yet. Otherwise, two existing paths are aliases only when they share
    an inode. A missing path is never an alias of a different path. Any other
    lookup error raises ``SyncError``.
    """
    try:
        if first.resolve() == second.resolve():
            return True
        try:
            first_status = first.stat()
        except FileNotFoundError:
            first_status = None
        try:
            second_status = second.stat()
        except FileNotFoundError:
            second_status = None
        return first_status is not None and second_status is not None and os.path.samestat(first_status, second_status)
    except (OSError, RuntimeError, ValueError) as exc:
        # pathlib may raise RuntimeError for a symlink loop rather than OSError.
        raise SyncError("cannot verify whether output and input paths refer to the same file") from exc


def _local_source_paths(args: argparse.Namespace) -> list[Path]:
    """Return ``--source`` values not classified as HTTP(S), for path guards."""
    return [Path(source) for source in args.source or [] if not http_scheme(source)]


def _run_file_alias_targets(
    args: argparse.Namespace,
    database_path: Path,
    snapshot_path: Path,
    *,
    include_report: bool = True,
) -> list[tuple[str, Path]]:
    """Name the run's database, snapshot, local sources, and optional report paths."""
    targets = [("--database", database_path), ("--snapshot", snapshot_path)]
    targets.extend(("--source", path) for path in _local_source_paths(args))
    if include_report and args.report:
        targets.append(("--report", Path(args.report)))
    return targets


def _failure_summary_protected_paths(args: argparse.Namespace) -> tuple[Path, ...]:
    """Paths the failure-summary append must not alias, even when a run stops early."""
    protected = [path for _, path in _run_file_alias_targets(args, Path(args.database), Path(args.snapshot))]
    github_output = os.environ.get("GITHUB_OUTPUT")
    if github_output:
        protected.append(Path(github_output))
    return tuple(protected)


def _reject_empty_paths(args: argparse.Namespace) -> None:
    """Reject empty paths instead of silently meaning the current directory or no report."""
    for flag, value in (("--database", args.database), ("--snapshot", args.snapshot), ("--report", args.report)):
        if value == "":
            raise SyncError(f"{flag} must not be empty")
    if any(source == "" for source in args.source or []):
        raise SyncError("--source must not be empty")


def _reject_report_aliases(args: argparse.Namespace, database_path: Path, snapshot_path: Path) -> None:
    """Reject a report path that aliases an input, because the report is written first."""
    if not args.report:
        return
    report_path = Path(args.report)
    inputs = _run_file_alias_targets(args, database_path, snapshot_path, include_report=False)
    if any(_same_file(report_path, path) for _, path in inputs):
        raise SyncError("--report must not be the same file as --database, --snapshot, or a local --source")


def _reject_source_aliases(args: argparse.Namespace, database_path: Path, snapshot_path: Path) -> None:
    """Reject local sources that alias the database or snapshot paths."""
    protected = (("--database", database_path), ("--snapshot", snapshot_path))
    for source in _local_source_paths(args):
        for flag, other in protected:
            if _same_file(source, other):
                raise SyncError(f"--source must not be the same file as {flag}")


def _reject_path_aliases(path: Path, label: str, protected: Sequence[tuple[str, Path]]) -> None:
    """Reject an environment-managed output path that aliases a run file."""
    for flag, other in protected:
        if _same_file(path, other):
            raise SyncError(f"{label} must not be the same file as {flag}")


def _reject_github_aliases(args: argparse.Namespace, database_path: Path, snapshot_path: Path) -> None:
    """Keep Actions outputs from aliasing run files or one another."""
    protected = _run_file_alias_targets(args, database_path, snapshot_path)
    github_output = os.environ.get("GITHUB_OUTPUT")
    if github_output:
        _reject_path_aliases(Path(github_output), "GITHUB_OUTPUT", protected)

    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        summary_protected = [*protected]
        if github_output:
            summary_protected.append(("GITHUB_OUTPUT", Path(github_output)))
        _reject_path_aliases(Path(summary), "GITHUB_STEP_SUMMARY", summary_protected)


def _require_output_directories(args: argparse.Namespace, snapshot_path: Path) -> None:
    """Require snapshot and report parent directories to exist before work begins."""
    outputs = [("--snapshot", snapshot_path)]
    if args.report:
        outputs.append(("--report", Path(args.report)))
    for flag, path in outputs:
        if not path.parent.is_dir():
            raise SyncError(f"{flag} directory does not exist: {display_path(path.parent)}")


def _guard_paths(args: argparse.Namespace) -> tuple[Path, Path]:
    """Validate input/output paths before the run reads or writes files.

    Rejects report aliases with the database, snapshot, or local sources;
    database/snapshot aliases; local sources that alias either; and GitHub
    output and job-summary aliases with any of them. Snapshot and report
    parent directories must already exist.
    """
    _reject_empty_paths(args)
    database_path = Path(args.database)
    snapshot_path = Path(args.snapshot)
    if _same_file(snapshot_path, database_path):
        raise SyncError("--snapshot and --database must be different files")
    _reject_report_aliases(args, database_path, snapshot_path)
    _reject_source_aliases(args, database_path, snapshot_path)
    _reject_github_aliases(args, database_path, snapshot_path)
    _require_output_directories(args, snapshot_path)
    return database_path, snapshot_path


def _load_index(args: argparse.Namespace) -> tuple[HackerpoliceIndex, str, bytes]:
    """Fetch the upstream list and index it, refusing an empty result."""
    source_document, source, source_bytes = load_first_available_raw(args.source or DEFAULT_SOURCES)
    index = HackerpoliceIndex.build(source_document)
    LOGGER.info(
        "Indexed %d Vorobey hackerpolice %s (%d unusable).",
        len(index.by_steamid),
        plural(len(index.by_steamid), "SteamID", "SteamIDs"),
        index.skipped,
    )
    if not index.by_steamid:
        # Reject empty indexes; an unusable fetch must not drive policy or overwrite the snapshot.
        raise SyncError("the Vorobey hackerpolice list contains no usable SteamIDs; nothing was written")
    return index, source, source_bytes


def _demotion_impact(
    database: PlayerList, removed: Collection[str], previous_index: HackerpoliceIndex
) -> tuple[int, int]:
    """Return ``(to_demote, at_risk)`` for this database, in entries.

    ``at_risk`` counts object entries with a list of attributes containing
    ``cheater`` and a usable ID in the previous snapshot. Entries outside that
    baseline are not candidates, regardless of how they entered the database.
    The CLI validates entries before this count; direct callers can supply a
    mixed-type attribute list. This function counts such an entry in ``at_risk``
    and, when its ID is removed, in ``to_demote``; ``sync()`` skips it, so
    ``to_demote`` can exceed the number of entries that demotion actually removes.

    ``to_demote`` counts those entries whose IDs are also in ``removed``.
    The CLI supplies the previous snapshot's IDs minus the current index's IDs.

    Using the CURRENT index for ``at_risk`` would exclude the removed IDs this
    guard needs to evaluate. The denominator must include the previous-snapshot
    population that could be demoted.
    """
    players = database.get("players")
    if not isinstance(players, list):
        return 0, 0
    to_demote = 0
    at_risk = 0
    for player in players:
        if not isinstance(player, dict):
            continue
        attributes = player.get("attributes")
        if not isinstance(attributes, list) or "cheater" not in attributes:
            continue
        canonical = normalize_steamid(player.get("steamid"))
        if canonical is None or canonical not in previous_index.by_steamid:
            continue
        at_risk += 1
        if canonical in removed:
            to_demote += 1
    return to_demote, at_risk


def _looks_like_mass_removal(removed: int, baseline: int, to_demote: int, at_risk: int) -> bool:
    """Return whether either mass-demotion safety threshold is exceeded.

    The snapshot-relative check requires a nonzero ``baseline`` and
    ``removed`` to exceed both ``MASS_DEMOTION_MIN_IDS`` and
    ``MASS_DEMOTION_MAX_FRACTION * baseline``. The database-relative check
    requires ``at_risk`` to be nonzero, ``to_demote`` to reach
    ``MASS_DEMOTION_MIN_DATABASE_IDS``, and ``to_demote`` to exceed
    ``MASS_DEMOTION_MAX_DATABASE_FRACTION * at_risk``. The first measures all
    upstream removals; the second measures local entries that could be
    demoted. Neither check determines whether the upstream list is incorrect.
    """
    if removed > MASS_DEMOTION_MIN_IDS and baseline and removed > MASS_DEMOTION_MAX_FRACTION * baseline:
        return True
    return (
        to_demote >= MASS_DEMOTION_MIN_DATABASE_IDS
        and at_risk > 0
        and to_demote > MASS_DEMOTION_MAX_DATABASE_FRACTION * at_risk
    )


def _plan_demotion(
    args: argparse.Namespace,
    previous_index: HackerpoliceIndex | None,
    removed_upstream: set[str],
    snapshot_path: Path,
    *,
    demotion_impact: tuple[int, int] = (0, 0),
    current_index: HackerpoliceIndex | None = None,
) -> tuple[set[str], bool, str | None, str | None]:
    """Decide what may be demoted, and whether the baseline may advance.

    Returns ``(removed, update_snapshot, demotion_note, snapshot_note)``.
    The snapshot is held back when pending removals cannot be applied
    because demotion is disabled or a safety threshold vetoes them. The
    ``--no-update-snapshot`` option also prevents a refresh.

    Demotion candidates are determined by SteamID alone: an ID in the previous
    snapshot but absent from the current usable index is a removal candidate.
    The sync does not infer why that ID is absent. A matching local entry is
    demoted only if it is eligible, ``--demote`` is enabled, and the safety
    checks allow it. The run report counts unusable upstream rows and includes
    a bounded sample; those rows do not independently veto candidate removals.

    ``demotion_impact`` is ``(to_demote, at_risk)`` for this database (see
    :func:`_demotion_impact`). The database-relative safeguard uses it to veto
    a sufficiently large count and share of snapshot-backed local entries,
    even when removals are a small share of the upstream snapshot. When
    ``current_index`` has skipped rows and removals are pending, those rows
    make absence ambiguous: demotion and snapshot advancement are held for
    review instead of treating every previous ID as confirmed removed.
    """
    demotion_note: str | None = None
    # Hold the snapshot when demotion is vetoed, or skipped removals would be lost.
    update_snapshot = not args.no_update_snapshot
    snapshot_note: str | None = "**not refreshed** (`--no-update-snapshot`)" if args.no_update_snapshot else None
    removed: set[str] = set()

    if args.demote:
        if previous_index is None:
            demotion_note = f"skipped - no snapshot at {display_path(snapshot_path)} yet, so no removal can be proven"
            LOGGER.warning("Demotion %s.", demotion_note)
        else:
            removed = set(removed_upstream)
            LOGGER.info(
                "%d %s removed upstream since the snapshot (%d %s).",
                len(removed),
                plural(len(removed), "SteamID", "SteamIDs"),
                len(previous_index.by_steamid),
                plural(len(previous_index.by_steamid), "SteamID", "SteamIDs"),
            )
            if current_index is not None and current_index.skipped and removed:
                # A skipped row may still represent a previous account. Absence
                # from the usable index is therefore not proof of removal.
                demotion_note = (
                    f"skipped - the current list has {current_index.skipped} "
                    f"{plural(current_index.skipped, 'unusable row', 'unusable rows')}; "
                    "removal is not confirmed, so demotion is held for review"
                )
                LOGGER.warning("Demotion %s.", demotion_note)
                removed = set()
                update_snapshot = False
                snapshot_note = (
                    "**not refreshed** - unusable rows make removal unconfirmed; "
                    "these removals stay demotion candidates"
                )
            elif (
                removed
                and not args.allow_mass_demotion
                and _looks_like_mass_removal(len(removed), len(previous_index.by_steamid), *demotion_impact)
            ):
                demotion_note = (
                    # Omit a count here because the snapshot stays frozen while
                    # demotion is paused, so the missing-ID total can change with
                    # the upstream list. The report header gives the current diff.
                    "skipped - candidate removals exceed the mass-demotion safety thresholds; "
                    "review the upstream change before applying them "
                    # Name the workflow checkbox and the equivalent CLI flag so
                    # maintainers can use the override from either interface.
                    '(to demote anyway: rerun this workflow and select the "Allow mass demotion" checkbox, '
                    "or pass --allow-mass-demotion at the command line)"
                )
                LOGGER.warning("Demotion %s.", demotion_note)
                removed = set()
                update_snapshot = False
                # Show the date-shaped substring parsed from the previous
                # snapshot's title so readers can identify the baseline. It is
                # not calendar-validated; omit it when no substring is present.
                frozen_at = f" (snapshot title includes `{previous_index.stamp}`)" if previous_index.stamp else ""
                snapshot_note = (
                    f"**not refreshed**{frozen_at} - demotion was skipped, so these removals stay demotion candidates"
                )

    if not args.demote and removed_upstream:
        # Keep the old baseline while removals cannot be applied.
        update_snapshot = False
        snapshot_note = (
            f"**not refreshed** - demotion is disabled (`--demote`) so the "
            f"{len(removed_upstream):,} upstream {plural(len(removed_upstream), 'removal', 'removals')} "
            "could not be applied; the baseline is kept so they stay demotion candidates"
        )
        LOGGER.warning(
            "Snapshot left alone: demotion is disabled and %d upstream removals are pending.", len(removed_upstream)
        )

    return removed, update_snapshot, demotion_note, snapshot_note


def run(args: argparse.Namespace) -> int:
    """Run the synchronization and return its process exit code."""
    database_path, snapshot_path = _guard_paths(args)
    _check_github_output()
    database, original = load_database(database_path)
    # Validate local inputs before contacting the upstream source; a corrupt
    # snapshot cannot provide a trustworthy baseline and needs no network call.
    snapshot = load_snapshot(snapshot_path)
    previous_index, previous_bytes = snapshot if snapshot is not None else (None, None)
    index, source, source_bytes = _load_index(args)
    # Compute the diff even when demotion is disabled. With no baseline, start
    # with all current IDs as added; the report shows that count only if an
    # initial snapshot is marked for update.
    added_count = len(index.by_steamid)
    removed_upstream: set[str] = set()
    removed_count = 0
    if previous_index is not None:
        added_count = len(added_steamids(previous_index, index))
        removed_upstream = removed_steamids(previous_index, index)
        removed_count = len(removed_upstream)
        LOGGER.info(
            "Snapshot diff vs. previous snapshot: %d %s added, %d removed (%d -> %d %s).",
            added_count,
            plural(added_count, "SteamID", "SteamIDs"),
            removed_count,
            len(previous_index.by_steamid),
            len(index.by_steamid),
            plural(len(index.by_steamid), "SteamID", "SteamIDs"),
        )

    demotion_impact = (0, 0) if previous_index is None else _demotion_impact(database, removed_upstream, previous_index)
    removed, update_snapshot, demotion_note, snapshot_note = _plan_demotion(
        args,
        previous_index,
        removed_upstream,
        snapshot_path,
        demotion_impact=demotion_impact,
        current_index=index,
    )
    changes = sync(database, index, enable_demote=args.demote, removed_ids=removed)

    result = validate(database)
    _log_validation(result, "refusing to write an invalid database")
    if result.error_count:
        raise SyncError("the synced playerlist is invalid; nothing was written", details=result.errors)

    # Serialize and render the proposed result before writing any report or data file.
    rendered = dumps(database)
    modified = rendered != original
    snapshot_changed = update_snapshot and source_bytes != previous_bytes

    report = render_report(
        RunInfo(
            database_path=database_path,
            source=source,
            source_total=index.total,
            source_skipped=index.skipped,
            source_skipped_examples=index.skipped_examples,
            dry_run=args.dry_run,
            changes=tuple(changes),
            previous_source_total=previous_index.total if previous_index is not None else None,
            source_ids=len(index.by_steamid),
            previous_source_ids=len(previous_index.by_steamid) if previous_index is not None else 0,
            added_to_source=added_count,
            removed_from_source=removed_count,
            removed_upstream=tuple(removed_upstream),
            demotion_note=demotion_note,
            snapshot_note=snapshot_note,
            snapshot_changed=snapshot_changed,
            database_changed=modified,
            snapshot_path=snapshot_path,
            # Use post-sync warnings so the report describes the proposed
            # database, including on dry runs, rather than the original input.
            database_warnings=tuple(result.warnings),
            database_warning_problem_counts=tuple(result.warning_problem_counts),
            database_warnings_omitted=result.warnings_omitted,
            database_warning_count=result.warning_count,
        )
    )
    # Ensure the report has a trailing newline before writing it to either destination.
    body = report if report.endswith("\n") else report + "\n"

    # Append step outputs before writing any report or data files. If the append
    # fails, the report, database, and snapshot are still untouched.
    changed = (modified or snapshot_changed) and not args.dry_run
    _write_github_outputs(
        changed=changed,
        count=len(changes),
        modified=modified,
        snapshot_changed=snapshot_changed,
        snapshot_added=added_count,
        snapshot_removed=removed_count,
        # Publish only a mass-demotion veto as "blocked": the workflow uses
        # this output to add its warning. Ambiguous rows have a separate hold
        # in the report and do not get mislabeled as a threshold veto.
        # Runs with demotion off and the first-run "no snapshot yet" note (which
        # also begins with "skipped") are excluded, because neither vetoes
        # candidates. This is an expected refusal, not a failure, so the sync
        # exits 0 and promotion processing still runs. If there are no other
        # publishable changes, no PR opens, though the report still records the
        # pause; this output lets the workflow make it conspicuous above the
        # detailed report.
        demotion_blocked=(
            bool(args.demote)
            and previous_index is not None
            and bool(removed_upstream)
            and not removed
            and not (index.skipped and removed_upstream)
        ),
    )

    # Print the report before writing the report file, database, or snapshot.
    # Flush it so piped stdout precedes later stderr outcome logs. Treat stdout
    # failures as best-effort; the workflow also requests a separate report file.
    with contextlib.suppress(OSError, ValueError):
        print(body, end="", flush=True)
    if args.report:
        # Write the report atomically; it is also the pull request body.
        try:
            _atomic_write_bytes(Path(args.report), body.encode("utf-8"))
        except (OSError, ValueError) as exc:
            raise SyncError(write_error_message(f"report {display_path(args.report)}", error_reason(exc))) from exc

    # Write the database before advancing the snapshot; skipped demotions remain candidates.
    # A permitted snapshot-only change refreshes the baseline outside dry runs.
    write_database(database_path, rendered, modified=modified, dry_run=args.dry_run)
    _log_outcome(changes, database_path, modified=modified, dry_run=args.dry_run)
    if update_snapshot:
        write_snapshot(snapshot_path, source_bytes, changed=snapshot_changed, dry_run=args.dry_run)
        if snapshot_changed:
            LOGGER.info("%s snapshot %s.", "Would update" if args.dry_run else "Updated", display_path(snapshot_path))

    return 0


def _force_plain_output() -> None:
    """Set argparse's default color policy before building its parser.

    When ``PYTHON_COLORS`` is unset, Python 3.14 may call
    ``sys.stdout.fileno()`` to detect terminal support. Some redirected and
    test streams do not provide a usable file descriptor. ``setdefault`` sets
    the variable to ``0`` before parser construction while preserving an
    explicit caller setting.
    """
    os.environ.setdefault("PYTHON_COLORS", "0")


def _force_utf8_streams() -> None:
    """Configure stdout and stderr for UTF-8 output when supported.

    ``backslashreplace`` renders unencodable characters as escapes instead of
    raising ``UnicodeEncodeError``. Streams without ``reconfigure`` are left
    unchanged.
    """
    for stream in (sys.stdout, sys.stderr):
        # Test streams may not support reconfiguration; leave them unchanged.
        with contextlib.suppress(AttributeError, OSError, ValueError):
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")  # type: ignore[union-attr]


def main(argv: Sequence[str] | None = None) -> int:
    """Run the sync and return the process exit status."""
    # Set the color policy before argparse's terminal detection, then configure
    # output streams before any command output is written.
    _force_plain_output()
    _force_utf8_streams()
    args = build_parser().parse_args(argv)

    level = logging.INFO
    if args.quiet:
        level = logging.ERROR
    elif args.verbose:
        level = logging.DEBUG
    logging.basicConfig(stream=sys.stderr, level=level, format="%(message)s", force=True)
    summary_protected_paths = _failure_summary_protected_paths(args)
    try:
        return run(args)
    except SyncError as exc:
        LOGGER.error("error: %s", exc)
        _write_failure_summary(str(exc), exc.details, protected_paths=summary_protected_paths)
        return 2
    except OSError as exc:
        # Prefer ``strerror`` to omit the path when available; otherwise ``str`` may include it.
        # The reason is still free-form, so redact and bound it before logging.
        reason = error_reason(exc)
        LOGGER.error("error: %s", _one_line_message(reason))
        # Raw, not the logged form: the summary flattens it itself, and
        # flattening twice would depend on that step being idempotent.
        _write_failure_summary(reason, protected_paths=summary_protected_paths)
        return 2
    except KeyboardInterrupt:
        # Return 128 + SIGINT for Ctrl-C; atomic writes attempt to remove temporary files.
        LOGGER.warning("interrupted.")
        return 130


if __name__ == "__main__":
    sys.exit(main())
