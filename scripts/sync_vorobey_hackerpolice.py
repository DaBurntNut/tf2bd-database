#!/usr/bin/env python3
"""Sync a TF2BD playerlist against the Vorobey hackerpolice list.

Promotes matching entries (suspicious/racist -> cheater) and, with
``--demote``, removes cheater from entries that DISAPPEARED upstream.

Demotion is snapshot-based, never just "absent from the current list": an ID
is a removal candidate only if it is in the previous snapshot (``--snapshot``,
default ``snapshot/playerlist.vorobey-hackerpolice.json``) and absent from the
current usable-ID index. IDs outside the previous snapshot are not candidates,
regardless of how a local entry was created. When it is safe to advance and
``--no-update-snapshot`` is not set, differing upstream file-content bytes
refresh the snapshot. The loader decodes a separate UTF-8 view for parsing but
passes the retained bytes through unchanged, so the snapshot is an exact copy
of the upstream file rather than a re-serialized document. Pull-request mode
proposes the resulting file changes; manual direct-commit mode publishes them
on the default branch. A held-back snapshot remains unchanged even if other
safe database changes are published.

The snapshot is deliberately NOT advanced when the removals it found could
not be applied -- demotion disabled (``--demote`` missing) or vetoed by the
mass-demotion guard -- because advancing it would forget those removals.
Unusable upstream rows appear in the run report (pull request body or job
summary). Their previews do not identify intended removals or add a separate
veto to the candidate set; the usual mass-demotion safeguards still apply.

The report (pull request body / job summary) counts every ID in the difference
between the previous snapshot and the current usable-ID index. Its
``| SteamID | Profile Link | SteamHistory |`` table lists up to 300 IDs, or
fewer when the body budget requires, with an overflow count. A last-resort
line-boundary cut can omit later content and adds a truncation note. The
upstream list stores no player names, so listed IDs have a Steam profile
permalink and a SteamHistory page.

Usage:
    python3 scripts/sync_vorobey_hackerpolice.py --dry-run
    python3 scripts/sync_vorobey_hackerpolice.py --report out.md
    python3 scripts/sync_vorobey_hackerpolice.py --demote --report out.md

Exit codes: 0 = success, 2 = refused or failed (an unusable database or
upstream list, paths that alias each other, or output that cannot be written),
130 = interrupted (Ctrl-C).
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
    NOT_A_REGULAR_FILE,
    PlayerList,
    PlayerListError,
    ValidationResult,
    display_path,
    dumps,
    error_reason,
    load,
    normalize_steamid,
    validate,
    write_error_message,
)
from policy import Change, sync
from report import RunInfo, plural, render_report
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
DEFAULT_SNAPSHOT = "snapshot/playerlist.vorobey-hackerpolice.json"

# Enough detail on a failed run's summary page to act on, without reprinting a
# broken file. validate() caps how many messages it ever keeps; this caps how
# many of those the page prints.
MAX_SUMMARY_DETAILS = 20

# Veto demotion if removals exceed both the minimum count and fraction thresholds.
MASS_DEMOTION_MIN_IDS = 50
MASS_DEMOTION_MAX_FRACTION = 0.2
# Also veto when the removal would demote a large share of THIS database's own
# demotable entries. The snapshot is an order of magnitude larger than the
# database, so a purge of every demotable entry is still a small fraction of
# the snapshot, and the snapshot-relative rule alone would let it pass. No
# figures are quoted here: both files grow every run, so any would go stale.
MASS_DEMOTION_MAX_DATABASE_FRACTION = 0.25
MASS_DEMOTION_MIN_DATABASE_IDS = 5


def _one_line_message(value: str) -> str:
    """Redact and flatten a message that quotes a path, escaping it exactly once."""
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
        help="remove cheater (or the whole entry) ONLY for SteamIDs that were in the previous snapshot "
        "but are gone from the current hackerpolice list (off by default); while it is off, a run that "
        "finds removals leaves the snapshot untouched so they stay demotion candidates",
    )
    parser.add_argument(
        "--snapshot",
        dest="snapshot",
        default=DEFAULT_SNAPSHOT,
        metavar="PATH",
        help=f"previous hackerpolice snapshot used as the demotion baseline (default: {DEFAULT_SNAPSHOT}); "
        "refreshed when the upstream bytes differ, as an exact verbatim copy",
    )
    parser.add_argument(
        "--no-update-snapshot",
        dest="no_update_snapshot",
        action="store_true",
        help="never refresh the snapshot (demotion candidates are then re-reported every run)",
    )
    parser.add_argument(
        "--allow-mass-demotion",
        action="store_true",
        help="override the mass-demotion veto (unusable rows are reported, not a separate demotion veto)",
    )
    verbosity = parser.add_mutually_exclusive_group()
    verbosity.add_argument("-q", "--quiet", action="store_true", help="only print the Markdown summary")
    verbosity.add_argument("-v", "--verbose", action="store_true", help="log fetch attempts and index details")
    return parser


def _open_github_output(path: str) -> TextIO:
    """Open a regular GitHub output file for append without blocking on a special file."""
    target = Path(path)
    try:
        existing = target.stat()
    except FileNotFoundError:
        pass
    else:
        if not stat.S_ISREG(existing.st_mode):
            raise OSError(errno.EINVAL, NOT_A_REGULAR_FILE, os.fspath(target))

    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT
    flags |= getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(target, flags, 0o666)
    try:
        # Recheck after open to avoid races and non-blocking FIFO hangs.
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(errno.EINVAL, NOT_A_REGULAR_FILE, os.fspath(target))
        handle = os.fdopen(fd, "a", encoding="utf-8")
        fd = -1  # The text handle now owns the descriptor.
        return handle
    finally:
        if fd >= 0:
            os.close(fd)


def _write_failure_summary(message: str, details: Sequence[str] = ()) -> None:
    """Put the reason a failed sync stopped on the run's summary page.

    The workflow appends a report to the summary only when that file exists.
    A sync failure can happen before the report is written, so this helper
    publishes the diagnostic instead of leaving it buried in the step log.
    Other failures happen after earlier outputs were written, so the note does
    not claim that nothing was written.

    Never raises. This runs while the process is already failing, and a
    second failure here would replace a precise diagnostic with a worse one.
    """
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not path:
        return
    # The message can quote the database, so bound it and keep it to one line.
    lines = [
        "> [!CAUTION]",
        "> **The sync stopped. Some outputs may already have been written.**",
        ">",
        f"> {_one_line_message(message)}",
    ]
    if details:
        lines.append(">")
        # Bounded: a broken file can produce one of these per entry.
        lines.extend(f"> - {_one_line_message(detail)}" for detail in list(details)[:MAX_SUMMARY_DETAILS])
        hidden = len(details) - MAX_SUMMARY_DETAILS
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
    """Refuse obvious ``$GITHUB_OUTPUT`` path failures before reading inputs.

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
    """Log bounded validation details without escaping any value twice.

    ``playerlist.validate`` already quotes untrusted values through its own
    bounded, redacting preview, so these messages carry newlines as the two
    characters ``\\n``. Running the redacting path formatter over them
    escaped that backslash a second time (``\\\\n``) and re-inspected every
    ``key=value`` the message mentions; ``display_raw`` only makes the text
    safe for a terminal.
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
            f"{plural(result.error_count, 'problem', 'problems')}, nothing was written",
            details=result.errors,
        )
    return database, original


def _fsync_directory(directory: Path) -> None:
    """Best-effort fsync of a directory so a rename survives an OS crash."""
    # Directory fsync is best-effort; some platforms do not support it.
    with contextlib.suppress(OSError):
        fd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    """Write bytes via a temp file in the same directory, then atomically replace.

    A crash mid-write can never leave a half-written file behind, and the
    bytes land on disk exactly as given -- this is what makes the snapshot
    an exact replica of the upstream file (no encoding/newline translation
    ever touches them).
    """
    # Resolve a symlink so the replacement lands on its target, not on the link itself.
    target = path
    if path.is_symlink():
        try:
            target = path.resolve(strict=False)
        except RuntimeError as exc:
            # ``resolve`` reports a symlink LOOP as RuntimeError, which is not an OSError.
            # Convert it so the caller's error handling names the file instead of
            # letting a RuntimeError escape as a traceback mid-write.
            raise OSError(errno.ELOOP, os.strerror(errno.ELOOP), os.fspath(path)) from exc
    # Use unique, short temp names to avoid collisions and keep long basenames valid.
    fd, tmp_name = tempfile.mkstemp(dir=target.parent, prefix=".tf2bd-sync-", suffix=".tmp")
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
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
        _fsync_directory(target.parent)  # Persist the rename.
    finally:
        # Always remove the temp file on exit; after a successful rename this is a no-op.
        tmp.unlink(missing_ok=True)


def write_database(path: Path, rendered: str, *, modified: bool, dry_run: bool) -> None:
    """Write the serialized playerlist, if the caller decided it changed.

    ``rendered`` is the text the caller already produced to decide what
    changed, so the database is never serialized twice and what was compared
    is exactly what is written. The comparison itself stays with the caller:
    the report, the log line and the workflow's step output all read its
    answer, and a second copy here could disagree with all three.
    """
    if modified and not dry_run:
        try:
            _atomic_write_bytes(path, rendered.encode("utf-8"))
        except (OSError, ValueError) as exc:
            # Name the requested output path, not the temp file; ValueError also covers unencodable paths.
            raise SyncError(write_error_message(display_path(path), error_reason(exc))) from exc


def write_snapshot(path: Path, raw: bytes, *, changed: bool, dry_run: bool) -> None:
    """Overwrite the snapshot with the supplied source-file bytes, if changed.

    The loader parses a separate UTF-8 view but passes the retained file bytes
    here. This function writes that buffer verbatim instead of serializing the
    parsed document, preserving the upstream file exactly. As above, whether it
    changed is the caller's answer, not a second opinion formed here.
    """
    if changed and not dry_run:
        try:
            _atomic_write_bytes(path, raw)
        except (OSError, ValueError) as exc:
            raise SyncError(write_error_message(display_path(path), error_reason(exc))) from exc


def _log_outcome(changes: list[Change], path: Path, *, modified: bool, dry_run: bool) -> None:
    """Log what the run did to the database, in the tense the run deserves.

    The three outcomes are kept apart on purpose: nothing to do, a rewrite
    that changed no tags, and a real set of changes. Each reads differently
    under --dry-run, so a log line never claims a write that did not happen.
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
    """True if two paths name the same file (via symlink, hardlink, or ``..``)."""
    try:
        if first.resolve() == second.resolve():
            return True
        return first.exists() and second.exists() and first.samefile(second)
    except OSError, ValueError, RuntimeError:
        # Treat path-resolution failures as non-aliases; later file operations report unusable paths.
        return False


def _local_source_paths(args: argparse.Namespace) -> list[Path]:
    """The ``--source`` values that name a file on disk rather than a URL."""
    return [Path(source) for source in args.source or [] if not http_scheme(source)]


def _reject_empty_paths(args: argparse.Namespace) -> None:
    """Reject empty paths instead of silently meaning the current directory or no report."""
    for flag, value in (("--database", args.database), ("--snapshot", args.snapshot), ("--report", args.report)):
        if value == "":
            raise SyncError(f"{flag} must not be empty")
    if any(source == "" for source in args.source or []):
        raise SyncError("--source must not be empty")


def _reject_report_aliases(args: argparse.Namespace, database_path: Path, snapshot_path: Path) -> None:
    """The report is written first, so an aliased report path would destroy its own input."""
    if not args.report:
        return
    report_path = Path(args.report)
    protected = [database_path, snapshot_path, *_local_source_paths(args)]
    if any(_same_file(report_path, path) for path in protected):
        raise SyncError("--report must not be the same file as --database, --snapshot, or a local --source")


def _reject_source_aliases(args: argparse.Namespace, database_path: Path, snapshot_path: Path) -> None:
    """Keep a local source from aliasing an input or output, especially the snapshot baseline."""
    for source in args.source or []:
        if http_scheme(source):
            continue
        for flag, other in (("--database", database_path), ("--snapshot", snapshot_path)):
            if _same_file(Path(source), other):
                raise SyncError(f"--source must not be the same file as {flag}")


def _reject_github_output_aliases(args: argparse.Namespace, database_path: Path, snapshot_path: Path) -> None:
    """Keep the Actions output file from aliasing any input or output of the run."""
    github_output = os.environ.get("GITHUB_OUTPUT")
    if not github_output:
        return
    protected = [("--database", database_path), ("--snapshot", snapshot_path)]
    if args.report:
        protected.append(("--report", Path(args.report)))
    protected.extend(("--source", path) for path in _local_source_paths(args))
    for flag, path in protected:
        if _same_file(Path(github_output), path):
            raise SyncError(f"GITHUB_OUTPUT must not be the same file as {flag}")


def _require_output_directories(args: argparse.Namespace, snapshot_path: Path) -> None:
    """Require output directories to exist before the run starts doing work."""
    outputs = [("--snapshot", snapshot_path)]
    if args.report:
        outputs.append(("--report", Path(args.report)))
    for flag, path in outputs:
        if not path.parent.is_dir():
            raise SyncError(f"{flag} directory does not exist: {display_path(path.parent)}")


def _guard_paths(args: argparse.Namespace) -> tuple[Path, Path]:
    """Refuse any arrangement where the tool would overwrite its own inputs.

    Every check exists because each one is a real way to lose the database or
    to make a run succeed while doing nothing: the report is written before
    the database, so an aliased report path would destroy it; a --source
    pointing at the database would compare the file with itself and then
    rewrite it; and output paths in missing directories are rejected before
    the run starts writing anything.
    """
    _reject_empty_paths(args)
    database_path = Path(args.database)
    snapshot_path = Path(args.snapshot)
    if _same_file(snapshot_path, database_path):
        raise SyncError("--snapshot and --database must be different files")
    _reject_report_aliases(args, database_path, snapshot_path)
    _reject_source_aliases(args, database_path, snapshot_path)
    _reject_github_output_aliases(args, database_path, snapshot_path)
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
        raise SyncError("the Vorobey hackerpolice list contains no usable SteamIDs, nothing was written")
    return index, source, source_bytes


def _demotion_impact(
    database: PlayerList, removed: Collection[str], previous_index: HackerpoliceIndex
) -> tuple[int, int]:
    """Return ``(to_demote, at_risk)`` for this database, in entries.

    ``at_risk`` is every entry carrying ``cheater`` whose ID appears in the
    PREVIOUS snapshot -- the whole population this policy could demote. Entries
    whose IDs are outside that baseline are not candidates, regardless of how
    they entered the database, so counting them would distort the guard.

    ``to_demote`` is the part of that population this run would really change,
    i.e. the ones among ``removed`` (previous snapshot minus the current list).

    Measuring against the CURRENT index would be useless: demotion targets are
    precisely the entries missing from it, so that denominator collapses to
    zero exactly when a purge is largest and the guard is most needed.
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
    """True when either configured count-based mass-removal threshold is crossed.

    The two checks cover different quantities; neither diagnoses whether the
    source list is incorrect:

    * removals as a share of the SNAPSHOT. This measures all upstream ID
      removals, even if this database tracks few of them.
    * demotions as a share of the local entries whose IDs are in the snapshot.
      The snapshot is much larger than the database, so a drop affecting most
      tracked entries can be a small fraction of the baseline.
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
) -> tuple[set[str], bool, str | None, str | None]:
    """Decide what may be demoted, and whether the baseline may advance.

    Returns ``(removed, update_snapshot, demotion_note, snapshot_note)``.
    The snapshot is held back whenever removals could not be applied, so a
    skipped removal is never silently forgotten.

    Demotion candidates are determined by SteamID alone: an ID in the previous
    snapshot but absent from the current usable index is a removal candidate.
    The sync does not infer why that ID is absent. It is demoted only when
    ``--demote`` is enabled and the safety checks allow it. Unusable upstream
    rows appear in the run report, but do not veto candidate removals.

    ``demotion_impact`` is ``(to_demote, at_risk)`` for this database (see
    :func:`_demotion_impact`). It is a separate guard from the snapshot-relative
    one because the snapshot is an order of magnitude larger than the database:
    a removal that looks like a rounding error of the baseline can still wipe
    out most of the database's tracked cheaters.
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
            if (
                removed
                and not args.allow_mass_demotion
                and _looks_like_mass_removal(len(removed), len(previous_index.by_steamid), *demotion_impact)
            ):
                demotion_note = (
                    # No count or percentage here. The snapshot is deliberately
                    # frozen while demotions are paused, so the total missing
                    # against it can grow or shrink as the upstream list changes;
                    # it is not a daily rate or a diagnosis. The snapshot-diff
                    # lines above already give the current figures and baseline.
                    "skipped - candidate removals exceed the mass-demotion safety thresholds; "
                    "review the upstream change before applying them "
                    # Name the control a maintainer can actually reach. This line
                    # is read on a run page by someone who has never typed a
                    # command, and "--allow-mass-demotion" is a dead end there:
                    # the workflow offers the same thing as a checkbox, so say so
                    # and keep the flag for anyone running it by hand.
                    '(to demote anyway: start this workflow again with "Allow mass demotion" '
                    "ticked, or pass --allow-mass-demotion by hand)"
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
    """Do the work; returns the process exit code."""
    database_path, snapshot_path = _guard_paths(args)
    _check_github_output()
    database, original = load_database(database_path)
    index, source, source_bytes = _load_index(args)

    snapshot = load_snapshot(snapshot_path)
    previous_index, previous_bytes = snapshot if snapshot is not None else (None, None)
    # Compute the snapshot diff even when demotion is disabled; a first snapshot counts all IDs as new.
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
    )
    changes = sync(database, index, enable_demote=args.demote, removed_ids=removed)

    result = validate(database)
    _log_validation(result, "refusing to write an invalid database")
    if result.error_count:
        raise SyncError("the synced playerlist is invalid, nothing was written", details=result.errors)

    # Render first; output or report failures must not advance the database or snapshot.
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
            # Taken from the post-sync check, so the report describes the file
            # as it is being written rather than as it was found.
            database_warnings=tuple(result.warnings),
            database_warnings_omitted=result.warnings_omitted,
            database_warning_count=result.warning_count,
        )
    )
    # Use exactly one trailing newline for both the report file and stdout.
    body = report if report.endswith("\n") else report + "\n"

    # Append required step outputs before file writes so failures cannot leave unpublished data changes.
    changed = (modified or snapshot_changed) and not args.dry_run
    _write_github_outputs(
        changed=changed,
        count=len(changes),
        modified=modified,
        snapshot_changed=snapshot_changed,
        snapshot_added=added_count,
        snapshot_removed=removed_count,
        # Publish only a mass-demotion veto as "blocked": the workflow uses
        # this output to add its warning. The veto is the only branch that
        # clears nonempty removal candidates; the first-run "no snapshot yet"
        # note also begins with "skipped" but has no removals to prove. This is
        # an expected refusal, not a failure, so the sync exits 0 and promotion
        # processing still runs. If there are no other publishable changes,
        # no PR opens, though the report still records the pause; this output
        # lets the workflow make it conspicuous above the detailed report.
        demotion_blocked=(bool(args.demote) and previous_index is not None and bool(removed_upstream) and not removed),
    )

    # Print before writing the report file. Stdout errors are best-effort here, but
    # keeping this order means a future fatal-print change cannot leave a report
    # describing data writes that never ran: the workflow appends --report to the
    # job summary and uses it as the pull-request body on successful PR-mode runs.
    # Flush before the outcome logging: stdout is block-buffered when it is a pipe
    # or a workflow log file, while stderr (where log records go) is not, so without this
    # the summary and the "Updated ..." lines could reach the reader out of order.
    # If stdout is unusable, suppress it; when --report is supplied (as in CI), the
    # file remains available to the workflow summary and pull-request action.
    with contextlib.suppress(OSError, ValueError):
        print(body, end="", flush=True)
    if args.report:
        # Write the report atomically; it is also the pull request body.
        try:
            _atomic_write_bytes(Path(args.report), body.encode("utf-8"))
        except (OSError, ValueError) as exc:
            raise SyncError(write_error_message(f"report {display_path(args.report)}", error_reason(exc))) from exc

    # Write the database before advancing the snapshot; skipped demotions remain candidates.
    # Safe snapshot-only changes still refresh the baseline.
    write_database(database_path, rendered, modified=modified, dry_run=args.dry_run)
    _log_outcome(changes, database_path, modified=modified, dry_run=args.dry_run)
    if update_snapshot:
        write_snapshot(snapshot_path, source_bytes, changed=snapshot_changed, dry_run=args.dry_run)
        if snapshot_changed:
            LOGGER.info("%s snapshot %s.", "Would update" if args.dry_run else "Updated", display_path(snapshot_path))

    return 0


def _force_plain_output() -> None:
    """Keep the interpreter from inspecting stdout to decide about color.

    Python 3.14 colorizes argparse's help and error text, and it works out
    whether to by calling ``os.isatty(sys.stdout.fileno())`` -- from inside
    ``ArgumentParser.__init__``. On a stdout that cannot answer, that raises
    while the first exception is still being handled, and the run dies in
    ``build_parser()``: before the arguments are read, before anything is
    written. The suppressed ``print`` further down exists precisely so a dead
    stdout cannot cost the run its writes, and 3.14 moved the failure to a
    point upstream of it.

    Setting the variable is checked before the stream is, so the question is
    never asked. Plain output is what this bot wants anyway: everything it
    prints is read from a workflow log or pasted into a pull request body, and
    neither is improved by escape codes.
    """
    os.environ.setdefault("PYTHON_COLORS", "0")


def _force_utf8_streams() -> None:
    """Make stdout/stderr UTF-8 so the report can never crash the run.

    The report contains arrows and non-ASCII player names; on an ASCII or
    legacy-codepage stream (e.g. Windows cp1252, PYTHONIOENCODING=ascii)
    printing it would raise UnicodeEncodeError mid-run. Unencodable
    characters fall back to backslash escapes instead of an exception.
    """
    for stream in (sys.stdout, sys.stderr):
        # Test streams may not support reconfiguration; leave them unchanged.
        with contextlib.suppress(AttributeError, OSError, ValueError):
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")  # type: ignore[union-attr]


def main(argv: Sequence[str] | None = None) -> int:
    """Run the sync and return the process exit status."""
    # Both of these run BEFORE the parser is built: 3.14 reads stdout while
    # constructing it, and an unusable stdout must not abort the run.
    _force_plain_output()
    _force_utf8_streams()
    args = build_parser().parse_args(argv)

    level = logging.INFO
    if args.quiet:
        level = logging.ERROR
    elif args.verbose:
        level = logging.DEBUG
    logging.basicConfig(stream=sys.stderr, level=level, format="%(message)s", force=True)
    try:
        return run(args)
    except SyncError as exc:
        LOGGER.error("error: %s", exc)
        _write_failure_summary(str(exc), exc.details)
        return 2
    except OSError as exc:
        # Anything that reaches here escaped a handler that already names its file, so
        # the useful half is ``strerror`` -- ``str(OSError)`` would repeat the path.
        # It is still free-form text: redact it, flatten it, bound it before logging.
        reason = error_reason(exc)
        LOGGER.error("error: %s", _one_line_message(reason))
        # Raw, not the logged form: the summary flattens it itself, and
        # flattening twice would depend on that step being idempotent.
        _write_failure_summary(reason)
        return 2
    except KeyboardInterrupt:
        # Return 128 + SIGINT for Ctrl-C; atomic writes clean up temporary files.
        LOGGER.warning("interrupted.")
        return 130


if __name__ == "__main__":
    sys.exit(main())
