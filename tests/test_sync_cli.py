"""Tests for the sync command-line interface, end to end."""

from __future__ import annotations

import base64
import contextlib
import dataclasses
import io
import json
import os
import random
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from _support import (
    HACKERPOLICE_PROOF,
    SOURCE_API_URL,
    SOURCE_BODY,
    SOURCE_URL,
    TempDirTestCase,
    _FakeResponse,
    assert_fdopen_failure_closes_descriptor,
    assert_script_help_uses_main,
    hackerpolice_entry,
    index_of,
    player,
    run_sync_and_read_outputs,
)

import playerlist as playerlist_module
import policy as policy_module
import report as report_module
import sources
import sync_vorobey_hackerpolice as sync_module
from playerlist import (
    dumps,
)
from policy import demote, promote, sync
from sources import (
    SyncError,
    load_first_available_raw,
)
from sync_vorobey_hackerpolice import DEFAULT_SNAPSHOT, build_parser, main


class WriteSnapshotTests(TempDirTestCase):
    """Test byte-exact writes and no-op behavior of the snapshot writer.

    The caller supplies the ``changed`` decision. ``write_snapshot`` writes
    the provided bytes only when that flag is true and the run is not a dry
    run, so these tests assert the file contents and whether a write occurred.
    """

    def setUp(self):
        super().setUp()
        self.path = self.root / "snapshot.json"

    def test_the_bytes_land_verbatim_when_the_caller_says_they_changed(self):
        sync_module.write_snapshot(self.path, b"new\n", changed=True, dry_run=False)
        self.assertEqual(self.path.read_bytes(), b"new\n")

    def test_no_change_and_dry_run_paths_write_nothing(self):
        """Neither an unchanged snapshot nor a changed dry run writes bytes."""
        cases = (("unchanged", False, False), ("dry run", True, True))
        for name, changed, dry_run in cases:
            with self.subTest(reason=name):
                path = self.root / f"{name.replace(' ', '-')}.json"
                sync_module.write_snapshot(path, b"new\n", changed=changed, dry_run=dry_run)
                self.assertFalse(path.exists())

    def test_an_existing_snapshot_is_replaced_not_appended_to(self):
        self.path.write_bytes(b"old\n")
        sync_module.write_snapshot(self.path, b"first\n", changed=True, dry_run=False)
        self.assertEqual(self.path.read_bytes(), b"first\n")


# A symlink loop makes Path.resolve(strict=False) raise OSError (ELOOP) on Python
# 3.14, the only interpreter this project runs, and the write path refuses it.
# The loop tests assert that contract unconditionally.


class UntouchedPathTests(TempDirTestCase):
    """Test defensive I/O and validation paths that protect existing files."""

    def test_oversize_body_is_rejected_then_the_next_source_is_used(self):
        # Reject the oversized response, then confirm source loading falls back.
        with (
            mock.patch.object(sources, "MAX_SOURCE_BYTES", 100),
            mock.patch(
                "sources._OPENER.open",
                side_effect=[_FakeResponse(b"x" * 101), _FakeResponse(SOURCE_BODY)],
            ),
            mock.patch("sources.time.sleep"),
        ):
            document, source, raw = load_first_available_raw(["https://example.invalid/big.json", SOURCE_URL])
        self.assertEqual(source, SOURCE_URL)
        self.assertEqual(raw, SOURCE_BODY)
        self.assertEqual(document["players"][0]["steamid"], "[U:1:100]")

    def test_non_http_url_is_refused_before_any_request(self):
        with mock.patch("sources._OPENER.open") as urlopen, self.assertRaises(SyncError):
            sources._fetch_bytes("file:///etc/passwd")
        urlopen.assert_not_called()

    def test_database_path_errors_redact_url_like_credentials_before_clipping(self):
        secret = "PATH_SECRET"
        path = Path("https:/user:" + secret + "x" * 180 + "@example.invalid/db.json")
        self.assertNotIn(secret, sync_module.display_path(path))
        with self.assertRaises(SyncError) as caught:
            sync_module.load_database(path)
        self.assertNotIn(secret, str(caught.exception))
        self.assertTrue("omitted" in str(caught.exception))
        self.assertLessEqual(len(str(caught.exception)), 300)

        nested_secret = "NESTED_PATH_SECRET"
        nested_path = Path(
            "https://example.invalid/https%3A%2F%2Fuser%3A" + nested_secret + "%40client.invalid%2Fdb.json"
        )
        self.assertNotIn(nested_secret, sync_module.display_path(nested_path))
        with self.assertRaises(SyncError) as caught:
            sync_module.load_database(nested_path)
        self.assertNotIn(nested_secret, str(caught.exception))

    def test_unreadable_local_source_falls_through_to_the_next_one(self):
        local = self.root / "present.json"
        local.write_text("{}", encoding="utf-8")
        with (
            mock.patch("sources._OPENER.open", side_effect=[_FakeResponse(SOURCE_BODY)]),
            mock.patch("playerlist.os.open", side_effect=OSError("input/output error")) as open_file,
            mock.patch("sources.time.sleep"),
        ):
            _, source, _ = load_first_available_raw([str(local), SOURCE_URL])
        self.assertEqual(source, SOURCE_URL)  # Report the I/O error as a skipped source.
        open_file.assert_called_once()  # The first local-source read failed before fallback.

    def test_running_the_module_as_a_script_uses_main(self):
        # Match the workflow's direct script invocation.
        assert_script_help_uses_main(
            self,
            "sync_vorobey_hackerpolice",
            "sync_vorobey_hackerpolice.py",
            "--database",
            forbidden_option="--include-proof",
        )

    def test_envelope_with_non_string_content_is_not_unwrapped(self):
        # Base64 content must be text; reject other types before decoding so
        # b64decode() cannot turn malformed input into an uncaught exception.
        self.assertIsNone(sources._unwrap_github_contents_envelope({"encoding": "base64", "content": 123}))
        self.assertIsNone(sources._unwrap_github_contents_envelope({"content": "e30="}))
        self.assertIsNone(sources._unwrap_github_contents_envelope({"encoding": "base64"}))
        self.assertIsNone(sources._unwrap_github_contents_envelope({"encoding": "base64", "content": ""}))

    def test_envelope_content_with_line_breaks_still_decodes(self):
        # Accept GitHub's line wrapping while validating the remaining Base64 characters.
        encoded = base64.encodebytes(b'{"players": []}').decode("ascii")
        self.assertIn("\n", encoded)
        self.assertEqual(
            sources._unwrap_github_contents_envelope({"encoding": "base64", "content": encoded}), b'{"players": []}'
        )

    def test_indirect_document_skips_a_candidate_that_is_not_a_playerlist(self):
        # Reject follow-up JSON that is neither a playerlist nor a base64
        # envelope.
        envelope = json.dumps(
            {
                "encoding": "base64",
                "content": base64.b64encode(b"{}").decode("ascii"),
                "sha": "a" * 40,
                "download_url": "https://raw.githubusercontent.com/Nocrex/Tom/main/download.json",
            }
        ).encode("utf-8")

        def read(url):
            if url == SOURCE_API_URL:
                return envelope
            if url == "https://raw.githubusercontent.com/Nocrex/Tom/main/download.json":
                return b'{"$schema": "x"}'  # Valid JSON, but not a playerlist document.
            raise SyncError("blocked")

        with (
            mock.patch("sources._read_bytes", side_effect=read),
            mock.patch("sources.time.sleep"),
            self.assertRaises(SyncError),
        ):
            load_first_available_raw([SOURCE_API_URL])

    def test_a_directory_that_cannot_be_fsynced_does_not_fail_the_write(self):
        # Some platforms cannot fsync directories. The atomic rename is already
        # complete, so unsupported directory durability must not fail the write.
        target = self.root / "list.json"
        real_fsync = os.fsync

        def fsync(fd):
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                raise OSError("cannot fsync a directory on this platform")
            return real_fsync(fd)

        with mock.patch("os.fsync", side_effect=fsync):
            sync_module._atomic_write_bytes(target, b"{}\n")
        self.assertEqual(target.read_bytes(), b"{}\n")

    def test_indirect_document_with_no_usable_candidate_is_a_fetch_error(self):
        # An unusable API envelope with blocked fallback URLs must produce a
        # clear SyncError rather than a traceback or partially parsed document.
        envelope = json.dumps(
            {"encoding": "base64", "content": base64.b64encode(b"{}").decode("ascii"), "sha": "a" * 40}
        ).encode("utf-8")

        def read(url):
            if url == SOURCE_API_URL:
                return envelope
            raise SyncError("blocked")

        with (
            mock.patch("sources._read_bytes", side_effect=read),
            mock.patch("sources.time.sleep"),
            self.assertRaises(SyncError) as caught,
        ):
            load_first_available_raw([SOURCE_API_URL])
        self.assertIn("cannot load the Vorobey hackerpolice list", str(caught.exception))

    def test_failed_write_leaves_no_temp_file_behind(self):
        target = self.root / "list.json"
        with mock.patch.object(Path, "replace", side_effect=OSError("disk full")), self.assertRaises(OSError):
            sync_module._atomic_write_bytes(target, b"{}\n")
        # Cleanup succeeds after this simulated replacement failure.
        self.assertEqual(list(self.root.iterdir()), [])

    def test_a_valid_long_basename_can_still_be_written_atomically(self):
        name_limit = os.pathconf(self.root, "PC_NAME_MAX")
        target = self.root / ("x" * (name_limit - 5))
        sync_module._atomic_write_bytes(target, b"long name\n")
        self.assertEqual(target.read_bytes(), b"long name\n")

    def test_a_zero_file_descriptor_is_still_closed(self):
        """File descriptor 0 is valid and can be allocated when stdin is closed.

        After ``os.fdopen`` takes ownership, the wrapper sets its local
        descriptor variable to ``-1``. Treating descriptor 0 as already
        transferred would skip cleanup if validation fails before ownership
        changes.
        """
        with (
            mock.patch("sync_vorobey_hackerpolice.os.open", return_value=0),
            mock.patch("sync_vorobey_hackerpolice.os.fstat") as fstat,
            mock.patch("sync_vorobey_hackerpolice.os.close") as close,
        ):
            fstat.return_value = os.stat_result((0o040755, 0, 0, 1, 0, 0, 0, 0, 0, 0))
            with self.assertRaises(OSError):
                sync_module._open_github_output(str(self.root / "out.txt"))

        close.assert_called_once_with(0)

    def test_write_through_a_symlink_updates_the_target_and_keeps_the_link(self):
        """A symlinked playerlist must be edited, not replaced by a plain file.

        Replacing the link would leave the real file untouched while the run
        reported success -- the operator's file silently stops being updated.
        """
        real = self.root / "real.json"
        real.write_bytes(b"old\n")
        link = self.root / "link.json"
        link.symlink_to(real)
        sync_module._atomic_write_bytes(link, b"new\n")
        self.assertTrue(link.is_symlink())
        self.assertEqual(real.read_bytes(), b"new\n")
        self.assertEqual(link.read_bytes(), b"new\n")

    def test_write_through_a_symlink_whose_target_does_not_exist_yet(self):
        """A first snapshot or report can be written through a dangling symlink.

        Resolving strictly would raise instead of returning the path to
        create, preventing the first write through a prepared dangling symlink.
        Once the target exists, strict resolution would no longer fail for that reason.
        """
        missing = self.root / "not-yet.json"
        link = self.root / "link.json"
        link.symlink_to(missing)
        self.assertFalse(missing.exists())

        sync_module._atomic_write_bytes(link, b"first\n")

        self.assertTrue(link.is_symlink())
        self.assertEqual(missing.read_bytes(), b"first\n")

    def test_write_through_a_chain_of_symlinks_lands_on_the_final_file(self):
        real = self.root / "real.json"
        real.write_bytes(b"old\n")
        middle = self.root / "middle.json"
        middle.symlink_to(real)
        link = self.root / "link.json"
        link.symlink_to(middle)
        sync_module._atomic_write_bytes(link, b"new\n")
        self.assertEqual(real.read_bytes(), b"new\n")
        self.assertTrue(link.is_symlink() and middle.is_symlink())

    def test_a_self_referential_symlink_is_refused_and_preserved(self):
        """Reject a self-referential symlink with ``SyncError`` and preserve the link."""
        link = self.root / "loop.json"
        link.symlink_to(link)
        with self.assertRaises(SyncError) as caught:
            sync_module.write_snapshot(link, b"new\n", changed=True, dry_run=False)
        self.assertIn("too many levels of symbolic links", str(caught.exception).lower())
        self.assertTrue(link.is_symlink())

    def test_a_two_link_symlink_loop_is_refused_and_both_links_are_preserved(self):
        """A loop through two links is a named write error, and neither link is replaced.

        Resolving the path returns the first link itself, which is still a symlink.
        Replacing it would overwrite the link, so the write must be refused.
        """
        first = self.root / "first.json"
        second = self.root / "second.json"
        first.symlink_to(second)
        second.symlink_to(first)
        with self.assertRaises(SyncError) as caught:
            sync_module.write_snapshot(first, b"new\n", changed=True, dry_run=False)
        self.assertIn("too many levels of symbolic links", str(caught.exception).lower())
        self.assertIn("first.json", str(caught.exception))
        self.assertTrue(first.is_symlink())
        self.assertTrue(second.is_symlink())

    @unittest.skipUnless(hasattr(os, "mkfifo"), "needs named pipes")
    def test_atomic_write_refuses_a_fifo_instead_of_replacing_it(self):
        fifo = self.root / "output.fifo"
        os.mkfifo(fifo)
        with self.assertRaises(OSError) as caught:
            sync_module._atomic_write_bytes(fifo, b"new\n")
        self.assertIn("not a regular file", str(caught.exception))
        self.assertTrue(stat.S_ISFIFO(fifo.stat().st_mode))
        self.assertEqual(list(self.root.iterdir()), [fifo])

    def test_a_failed_fdopen_closes_the_temporary_file_descriptor(self):
        target = self.root / "list.json"
        real_close = os.close
        with (
            mock.patch.object(sync_module.os, "fdopen", side_effect=OSError("fdopen failed")),
            mock.patch.object(sync_module.os, "close", wraps=real_close) as close,
            self.assertRaisesRegex(OSError, "fdopen failed"),
        ):
            sync_module._atomic_write_bytes(target, b"new")
        close.assert_called_once()
        self.assertFalse(target.exists())
        self.assertEqual(list(self.root.iterdir()), [])

    def test_cleanup_failure_does_not_mask_the_original_write_error(self):
        target = self.root / "list.json"
        target.write_bytes(b"original")
        with (
            mock.patch.object(Path, "replace", side_effect=OSError("disk full")),
            mock.patch.object(Path, "unlink", side_effect=OSError("cleanup failed")) as unlink,
            self.assertRaisesRegex(OSError, "disk full"),
        ):
            sync_module._atomic_write_bytes(target, b"new")
        unlink.assert_called_once_with(missing_ok=True)
        self.assertEqual(target.read_bytes(), b"original")
        self.assertEqual(len(list(self.root.glob(".tf2bd-sync-*.tmp"))), 1)

    def test_a_failed_write_names_the_file_the_operator_asked_for(self):
        """Report the requested destination instead of an internal temporary-file path."""
        target = self.root / "list.json"
        target.write_text(dumps({"players": []}), encoding="utf-8")
        with (
            mock.patch.object(Path, "replace", side_effect=OSError("disk full")),
            self.assertRaises(SyncError) as caught,
        ):
            sync_module.write_database(target, dumps({"players": []}), modified=True, dry_run=False)
        message = str(caught.exception)
        self.assertIn(str(target), message)
        self.assertIn("disk full", message)
        self.assertNotIn(".tmp", message)

    def test_a_failed_snapshot_write_names_the_snapshot_file(self):
        target = self.root / "snapshot.json"
        with (
            mock.patch.object(Path, "replace", side_effect=OSError("disk full")),
            self.assertRaises(SyncError) as caught,
        ):
            sync_module.write_snapshot(target, b"new\n", changed=True, dry_run=False)
        message = str(caught.exception)
        self.assertIn(str(target), message)
        self.assertIn("disk full", message)
        self.assertNotIn(".tmp", message)

    def test_write_does_not_invent_a_missing_parent_directory(self):
        """A writer must not *create* state the operator never asked for.

        The writer must not create missing parent directories. A snapshot
        written into a newly created tree would not contain earlier entries,
        so removals that predate it could not be detected. The CLI validates
        the target before writing, and this test also verifies the writer
        preserves that constraint.
        """
        nested = self.root / "a" / "b" / "list.json"
        with self.assertRaises(OSError):
            sync_module._atomic_write_bytes(nested, b"{}\n")
        self.assertFalse((self.root / "a").exists())

    def test_write_into_an_existing_directory_keeps_the_existing_mode(self):
        target = self.root / "list.json"
        target.write_bytes(b"old\n")
        target.chmod(0o640)
        sync_module._atomic_write_bytes(target, b"new\n")
        self.assertEqual(target.read_bytes(), b"new\n")
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o640)  # Preserve the existing file mode.

    def test_a_new_file_respects_the_process_umask(self):
        """Apply the process umask when setting permissions on a new file."""
        for name, mask, expected_mode in (("restrictive", 0o077, 0o600), ("permissive", 0o022, 0o644)):
            with self.subTest(umask=name), tempfile.TemporaryDirectory() as tmp:
                target = Path(tmp) / "new.json"
                previous = os.umask(mask)
                try:
                    sync_module._atomic_write_bytes(target, b"x\n")
                finally:
                    os.umask(previous)
                self.assertEqual(stat.S_IMODE(target.stat().st_mode), expected_mode)
                self.assertEqual(target.read_bytes(), b"x\n")

    def test_same_file_sees_two_hard_links_to_one_file(self):
        first = self.root / "a.json"
        first.write_text("{}", encoding="utf-8")
        second = self.root / "b.json"
        os.link(first, second)
        self.assertTrue(sync_module._same_file(first, second))

    def test_same_file_refuses_a_stat_error_instead_of_assuming_distinct_files(self):
        first, second = self.root / "a.json", self.root / "b.json"
        first.write_text("{}", encoding="utf-8")
        os.link(first, second)
        with (
            mock.patch("os.path.samestat", side_effect=OSError("lookup failed")),
            self.assertRaisesRegex(SyncError, "cannot verify"),
        ):
            sync_module._same_file(first, second)
        self.assertTrue(sync_module._same_file(first, first))

    def test_same_file_checks_missing_paths_and_refuses_failed_stat(self):
        existing = self.root / "a.json"
        existing.write_text("{}", encoding="utf-8")
        missing = self.root / "missing.json"
        self.assertFalse(sync_module._same_file(existing, missing))
        self.assertFalse(sync_module._same_file(missing, existing))
        with (
            mock.patch.object(Path, "stat", side_effect=PermissionError("denied")),
            self.assertRaisesRegex(SyncError, "cannot verify"),
        ):
            sync_module._same_file(existing, missing)

    def test_failed_alias_verification_stops_before_writing_files(self):
        database = self.root / "database.json"
        database.write_text(dumps({"players": []}), encoding="utf-8")
        before = database.read_bytes()
        with (
            mock.patch.object(sync_module, "_same_file", side_effect=SyncError("cannot verify")),
            mock.patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(database)}),
            contextlib.redirect_stderr(io.StringIO()) as stderr,
        ):
            code = main(["--database", str(database), "--snapshot", str(self.root / "snapshot.json")])
        self.assertEqual(code, 2)
        self.assertIn("cannot verify", stderr.getvalue())
        self.assertEqual(database.read_bytes(), before)
        self.assertFalse((self.root / "snapshot.json").exists())

    def test_same_file_refuses_a_symlink_loop(self):
        loop = self.root / "loop.json"
        os.symlink(loop, loop)
        for first, second in ((loop, self.root / "other.json"), (self.root / "other.json", loop)):
            with self.subTest(first=first), self.assertRaisesRegex(SyncError, "cannot verify"):
                sync_module._same_file(first, second)

    def test_a_symlink_loop_on_any_path_is_never_a_traceback(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            loop = root / "loop.json"
            os.symlink(loop, loop)
            (root / "up.json").write_text(dumps({"players": [player("[U:1:1]", ["cheater"])]}), encoding="utf-8")
            (root / "db.json").write_text(dumps({"players": []}), encoding="utf-8")
            for flag in ("--database", "--snapshot", "--report", "--source"):
                with self.subTest(path=flag):
                    argv = {
                        "--database": str(root / "db.json"),
                        "--snapshot": str(root / "s.json"),
                        "--source": str(root / "up.json"),
                        "--report": str(root / "r.md"),
                        "-q": None,
                    }
                    argv[flag] = str(loop)
                    flat = [item for pair in argv.items() for item in pair if item is not None]
                    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                        code = main(flat)  # Return a clean refusal and leave the symlink intact.
                    self.assertEqual(code, 2)
                    self.assertTrue(loop.is_symlink())

    def test_database_that_fails_validation_after_sync_is_not_written(self):
        database = self.root / "list.json"
        database.write_text(dumps({"players": [player("[U:1:100]", ["suspicious"])]}), encoding="utf-8")
        source = self.root / "upstream.json"
        source.write_text(dumps({"players": [hackerpolice_entry("[U:1:100]")]}), encoding="utf-8")
        before = database.read_bytes()
        clean = playerlist_module.ValidationResult()
        broken = playerlist_module.ValidationResult(errors=["simulated problem"])
        # Let load_database() pass, then fail validation after the sync.
        with (
            mock.patch.object(sync_module, "validate", side_effect=[clean, broken]),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            code = main(
                ["--database", str(database), "--source", str(source), "--snapshot", str(self.root / "snapshot.json")]
            )
        self.assertEqual(code, 2)
        self.assertEqual(database.read_bytes(), before)  # A validation failure must leave the database unchanged.

    def test_policy_keeps_an_entry_whose_attributes_are_not_a_list(self):
        # Strings and other iterables must not be mistaken for tag lists.
        for attributes in (
            "cheater",
            "suspicious",
            "",
            None,
            {"cheater": True},
            ("suspicious",),
            ("cheater",),
            frozenset({"racist"}),
        ):
            database = {"players": [{"steamid": "[U:1:100]", "attributes": attributes}]}
            self.assertEqual(demote(database, ["[U:1:100]"]), [])
            self.assertEqual(database["players"][0]["attributes"], attributes)
            changes = promote(database, index_of(hackerpolice_entry("[U:1:100]")))
            self.assertEqual(changes, [])
            self.assertEqual(database["players"][0]["attributes"], attributes)

    def test_demote_leaves_an_entry_with_non_string_attributes_alone(self):
        # validate() rejects this at the CLI boundary. Policy helpers should
        # still leave malformed entries unchanged if called directly.
        database = {"players": [{"steamid": "[U:1:100]", "attributes": [1, "cheater"]}]}
        changes = demote(database, ["[U:1:100]"])  # type: ignore[arg-type]
        self.assertEqual(changes, [])
        self.assertEqual(len(database["players"]), 1)

    def test_sync_without_a_players_array_is_a_no_op(self):
        database = {"players": None}
        self.assertEqual(sync(database, index_of(), enable_demote=True, removed_ids={"[U:1:100]"}), [])  # type: ignore[arg-type]


class ValidationLoggingTests(unittest.TestCase):
    def test_untrusted_validation_values_are_redacted_before_logging(self):
        secret = "VALIDATION_LOG_PASSWORD"
        bearer = "VALIDATION_BEARER_SECRET"
        result = playerlist_module.validate(
            {
                "players": [
                    {
                        "steamid": f"https://user:{secret}@example.invalid/bad-id?access_token={secret}",
                        "attributes": ["cheater"],
                    },
                    {
                        "steamid": "[U:1:1]",
                        "attributes": [
                            f"https://user:{secret}@example.invalid/unknown-attribute?access_token={secret}"
                        ],
                    },
                    {"steamid": f"access_token={secret}", "attributes": ["cheater"]},
                    {"steamid": "[U:1:2]", "attributes": [f"Authorization: Bearer {bearer}"]},
                ]
            }
        )
        with self.assertLogs(sync_module.LOGGER, level="WARNING") as captured:
            sync_module._log_validation(result, "database validation")
        output = "\n".join(captured.output)
        self.assertNotIn(secret, output)
        self.assertNotIn(bearer, output)
        self.assertIn("example.invalid", output)
        self.assertIn("REDACTED", output)

    def test_input_derived_validation_context_is_redacted(self):
        """The context is a file path, and a path can carry a credential.

        The preceding logging test uses a fixed context, so it would not detect
        accidental logging of an input-derived context without redaction.
        """
        secret = "LOG_CONTEXT_SECRET"
        result = playerlist_module.ValidationResult(errors=["entry 1 is unusable"])

        with self.assertLogs(sync_module.LOGGER, level="ERROR") as captured:
            sync_module._log_validation(result, f"lists?access_token={secret}/db.json is not a usable playerlist")

        output = "\n".join(captured.output)
        self.assertNotIn(secret, output)
        self.assertIn("REDACTED", output)

    def test_omitted_validation_messages_use_singular_or_plural_nouns(self):
        """Keep warning and problem grammar aligned for one and multiple omissions."""
        cases = (
            ("singular", 1, 1, "warning", "problem"),
            ("plural", 3, 2, "warnings", "problems"),
        )
        for name, warnings_omitted, errors_omitted, warning_noun, problem_noun in cases:
            with self.subTest(count=name):
                result = playerlist_module.ValidationResult(
                    errors=["invalid entry"],
                    warnings=["unknown attribute"],
                    errors_omitted=errors_omitted,
                    warnings_omitted=warnings_omitted,
                )
                with self.assertLogs(sync_module.LOGGER, level="WARNING") as captured:
                    sync_module._log_validation(result, "database validation")
                output = "\n".join(captured.output)
                self.assertIn(f"{warnings_omitted} additional validation {warning_noun} omitted", output)
                self.assertIn(
                    f"database validation: {errors_omitted} additional validation {problem_noun} omitted", output
                )
                if name == "singular":
                    self.assertNotIn("(s)", output)

    def test_the_summary_is_flushed_before_the_outcome_is_logged(self):
        """Flush the summary before logging the outcome.

        When stdout is buffered, an unflushed summary can reach the reader
        after the outcome on stderr. Record the flush and log calls to verify
        their order without relying on the test runner's stream buffering.
        """
        events = []

        def log_info(message, *_args, **_kwargs):
            if message == "Dry run: would update %s in %s.":
                events.append("outcome")

        with (
            mock.patch.object(sys, "stdout", new_callable=io.StringIO) as fake_out,
            mock.patch.object(sync_module.LOGGER, "info", side_effect=log_info),
            tempfile.TemporaryDirectory() as tmp,
            contextlib.redirect_stderr(io.StringIO()),
        ):
            fake_out.flush = lambda: events.append("flush")
            root = Path(tmp)
            (root / "db.json").write_text(dumps({"players": [player("[U:1:100]", ["suspicious"])]}), encoding="utf-8")
            (root / "up.json").write_text(dumps({"players": [player("[U:1:100]", ["cheater"])]}), encoding="utf-8")
            code = main(
                [
                    "--database",
                    str(root / "db.json"),
                    "--snapshot",
                    str(root / "snap.json"),
                    "--source",
                    str(root / "up.json"),
                    "--dry-run",
                ]
            )
        self.assertEqual(code, 0)
        self.assertIn("## Vorobey hackerpolice sync", fake_out.getvalue())
        self.assertEqual(events, ["flush", "outcome"])

    def test_validation_messages_are_not_escaped_twice(self):
        """An escaped newline must stay a two-character escape, not become ``\\\\n``.

        ``validate()`` already quotes untrusted values through its bounded,
        redacting preview. Re-running the redacting path formatter over the
        finished message escaped the backslash again and re-inspected the text.
        """
        result = playerlist_module.ValidationResult()
        result.add_warning("players[0] uses unknown attribute 'a\\nb'")
        with self.assertLogs(sync_module.LOGGER, level="WARNING") as captured:
            sync_module._log_validation(result, "database validation")
        output = "\n".join(captured.output)
        self.assertIn("'a\\nb'", output)
        self.assertNotIn("a\\\\nb", output)

    def test_a_long_validation_message_is_still_a_message_not_an_omitted_url(self):
        """A long message must not be re-classified as an uninspectable URL."""
        result = playerlist_module.ValidationResult()
        result.add_error("players[0] has a problem: " + "ref=1&" * 1_000)
        with self.assertLogs(sync_module.LOGGER, level="WARNING") as captured:
            sync_module._log_validation(result, "database validation")
        output = "\n".join(captured.output)
        self.assertNotIn("too long to inspect safely", output)
        self.assertIn("players[0] has a problem", output)


class WriteOrderTests(unittest.TestCase):
    """A failing snapshot write can leave earlier report and database writes in place.

    The database is written before the baseline; reversing those two data
    writes could advance the snapshot and lose removals.
    """

    def test_a_failing_snapshot_write_happens_after_the_database_is_written(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "up.json").write_text(dumps({"players": [player("[U:1:1]", ["cheater"])]}), encoding="utf-8")
            # Keep the input non-canonical so a successful write is observable.
            (root / "db.json").write_text(
                '{"players":[{"attributes":["cheater"],"steamid":"[U:1:1]"}]}', encoding="utf-8"
            )
            # A dangling link passes path checks and snapshot loading; writing resolves it
            # and fails at the missing target, even when tests run as root.
            (root / "snap.json.link").symlink_to(root / "nodir" / "snap.json")
            summary = root / "summary.md"
            with (  # The CLI prints the report even with --report set.
                mock.patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary)}),
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                code = main(
                    [
                        "--database",
                        str(root / "db.json"),
                        "--snapshot",
                        str(root / "snap.json.link"),
                        "--source",
                        str(root / "up.json"),
                        "--report",
                        str(root / "r.md"),
                        "--demote",
                        "-q",
                    ]
                )
            self.assertEqual(code, 2)
            self.assertIn("Some outputs may already have been written.", summary.read_text(encoding="utf-8"))
            self.assertTrue((root / "r.md").is_file())  # The report was written before the snapshot failure.
            self.assertEqual(
                (root / "db.json").read_bytes(),
                dumps({"players": [player("[U:1:1]", ["cheater"])]}).encode("utf-8"),
            )
            self.assertTrue((root / "snap.json.link").is_symlink())  # Preserve the failed target symlink.
            self.assertEqual([p.name for p in root.iterdir() if ".tmp" in p.name], [])


class UnusableStdoutTests(TempDirTestCase):
    """A stdout failure must not block the report and database writes tested here.

    The workflow attempts to append an existing report to the job summary and
    uses it as the pull-request body when it opens one. The closed-stream case
    verifies that the report file and database are still written despite a
    failed stdout write.
    """

    def setUp(self):
        super().setUp()
        # One local entry is promotable, so the run genuinely has something to write.
        (self.root / "up.json").write_text(dumps({"players": [player("[U:1:1]", ["cheater"])]}), encoding="utf-8")
        (self.root / "db.json").write_text(dumps({"players": [player("[U:1:1]", ["suspicious"])]}), encoding="utf-8")

    def test_a_closed_stdout_still_lets_the_database_and_report_be_written(self):
        """With ``PYTHON_COLORS`` unset, ``main()`` must handle closed stdout and write both files."""
        stdout = io.StringIO()
        stdout.close()  # Writes to this closed StringIO raise ValueError.
        environment = os.environ.copy()
        environment.pop("PYTHON_COLORS", None)  # Force argparse to need the pre-parser default.
        with (
            mock.patch.dict(os.environ, environment, clear=True),
            contextlib.redirect_stdout(stdout),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            code = main(
                [
                    "--database",
                    str(self.root / "db.json"),
                    "--snapshot",
                    str(self.root / "snap.json"),
                    "--source",
                    str(self.root / "up.json"),
                    "--report",
                    str(self.root / "r.md"),
                    "-q",
                ]
            )
        self.assertEqual(code, 0)
        self.assertEqual(
            (self.root / "db.json").read_text(encoding="utf-8"),
            dumps({"players": [player("[U:1:1]", ["cheater"])]}),
        )
        self.assertIn("[U:1:1]", (self.root / "r.md").read_text(encoding="utf-8"))


class IdempotencyTests(unittest.TestCase):
    """A second run on the same inputs should leave both data files unchanged.

    In production, this matters after a pull request is merged or a manual
    direct commit is made. Workflow tests cover publication; this test reruns
    the CLI on its own database and snapshot output and checks the fixed point.
    """

    def test_a_second_run_leaves_database_and_snapshot_unchanged(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream = dumps(
                {
                    "players": [
                        player("[U:1:1]", ["cheater"]),
                        player("[U:1:2]", ["suspicious"]),
                        player("[U:1:3]", ["cheater", "racist"]),
                    ]
                }
            )
            (root / "up.json").write_text(upstream, encoding="utf-8")
            # Exercise promotion, full-entry demotion, and an unaffected entry in one run.
            (root / "db.json").write_text(
                dumps(
                    {
                        "players": [
                            player("[U:1:1]", ["suspicious"], name="One"),
                            player("[U:1:3]", ["cheater", "racist"], name="Three"),
                            player("[U:1:9]", ["cheater"], name="Nine"),
                        ]
                    }
                ),
                encoding="utf-8",
            )
            (root / "snap.json").write_text(
                dumps({"players": [{"steamid": "[U:1:3]"}, {"steamid": "[U:1:9]"}]}),
                encoding="utf-8",
            )

            def run(output: Path) -> dict[str, str]:
                argv = [
                    "--database",
                    str(root / "db.json"),
                    "--snapshot",
                    str(root / "snap.json"),
                    "--source",
                    str(root / "up.json"),
                    "--report",
                    str(root / "report.md"),
                    "--demote",
                    "-q",
                ]
                with (
                    mock.patch.dict(os.environ, {"GITHUB_OUTPUT": str(output)}),
                    contextlib.redirect_stdout(io.StringIO()),  # The report is printed to stdout.
                    contextlib.redirect_stderr(io.StringIO()),
                ):
                    self.assertEqual(main(argv), 0)
                return dict(line.split("=", 1) for line in output.read_text(encoding="utf-8").splitlines())

            first = run(root / "out1")
            self.assertEqual(first["changed"], "true")
            self.assertEqual(first["count"], "2")  # One promotion and one demotion were applied.
            database_after, snapshot_after = (root / "db.json").read_bytes(), (root / "snap.json").read_bytes()
            self.assertEqual(snapshot_after, upstream.encode("utf-8"))  # Advance the snapshot baseline.

            second = run(root / "out2")
            self.assertEqual(second["changed"], "false")
            self.assertEqual(second["count"], "0")
            self.assertEqual(second["modified"], "false")
            self.assertEqual(second["snapshot_changed"], "false")
            # The second run leaves both files byte-for-byte unchanged.
            self.assertEqual((root / "db.json").read_bytes(), database_after)
            self.assertEqual((root / "snap.json").read_bytes(), snapshot_after)
            self.assertIn("No changes", (root / "report.md").read_text(encoding="utf-8"))


class StepOutputTests(unittest.TestCase):
    """The real CLI must report changes accurately for the workflow to publish.

    These tests run it against temporary files and pin the `changed` output for
    database-only, snapshot-only, no-op, and dry-run cases. Workflow tests then
    check that PR and commit steps honor that output.
    """

    def run_sync(self, *, database, snapshot, source, dry_run=False, demote=False) -> dict[str, str]:
        return run_sync_and_read_outputs(
            database=database, snapshot=snapshot, source=source, dry_run=dry_run, demote=demote
        )

    def test_a_change_to_either_data_file_sets_changed_output(self):
        upstream = dumps({"players": [player("[U:1:1]", ["cheater"])]})
        cases = (
            (
                "database only",
                dumps({"players": [player("[U:1:1]", ["suspicious"])]}),
                upstream,
                "true",
                "false",
            ),
            ("snapshot only", upstream, dumps({"players": []}), "false", "true"),
        )
        for case, database, snapshot, modified, snapshot_changed in cases:
            with self.subTest(case=case):
                values = self.run_sync(database=database, snapshot=snapshot, source=upstream)
                self.assertEqual(values["changed"], "true")
                self.assertEqual(values["modified"], modified)
                self.assertEqual(values["snapshot_changed"], snapshot_changed)

    def test_a_dry_run_keeps_changed_output_false(self):
        database = dumps({"players": [player("[U:1:1]", ["suspicious"])]})
        upstream = dumps({"players": [player("[U:1:1]", ["cheater"])]})
        values = self.run_sync(database=database, snapshot=upstream, source=upstream, dry_run=True)
        self.assertEqual(values["changed"], "false")
        self.assertEqual(values["modified"], "true")

    def test_a_run_with_nothing_to_do_keeps_changed_output_false(self):
        database = dumps({"players": [player("[U:1:1]", ["cheater"])]})
        upstream = dumps({"players": [player("[U:1:1]", ["cheater"])]})
        values = self.run_sync(database=database, snapshot=upstream, source=upstream)
        self.assertEqual(values["changed"], "false")

    def test_a_mass_demotion_veto_is_the_only_state_that_reports_blocked(self):
        """The warning box in the workflow is keyed off this flag.

        The flag used to be computed by sniffing the demotion note's wording
        (``startswith("skipped")``), which also matched a first run with no
        snapshot yet -- a run where nothing was missing in bulk. Only the veto
        clears the removals it refused to apply, so that is the only case the
        flag may report.
        """
        removals = [hackerpolice_entry(f"[U:1:{n}]") for n in range(400, 461)]
        upstream = dumps({"players": [hackerpolice_entry("[U:1:1]")]})
        values = self.run_sync(
            database=dumps({"players": [player("[U:1:400]", ["cheater"])]}),
            snapshot=dumps({"players": removals}),
            source=upstream,
            demote=True,
        )
        self.assertEqual(values["demotion_blocked"], "true")
        self.assertEqual(values["changed"], "false")

    def test_a_first_run_with_no_snapshot_does_not_report_blocked(self):
        """No baseline yet is not a bulk disappearance."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            database = root / "db.json"
            database.write_text(dumps({"players": [player("[U:1:1]", ["cheater"])]}), encoding="utf-8")
            source = root / "up.json"
            source.write_text(dumps({"players": [hackerpolice_entry("[U:1:1]")]}), encoding="utf-8")
            output = root / "github-output"
            argv = [
                "--database",
                str(database),
                "--snapshot",
                str(root / "missing-snapshot.json"),  # never created
                "--source",
                str(source),
                "--report",
                str(root / "r.md"),
                "-q",
                "--demote",
            ]
            with (
                mock.patch.dict(os.environ, {"GITHUB_OUTPUT": str(output)}),
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                self.assertEqual(main(argv), 0)
            values = dict(line.split("=", 1) for line in output.read_text(encoding="utf-8").splitlines())
            self.assertEqual(values["demotion_blocked"], "false")

    def test_an_ordinary_removal_does_not_report_blocked(self):
        """Removals applied under the veto thresholds: the flag stays down."""
        values = self.run_sync(
            database=dumps({"players": [player("[U:1:1]", ["cheater"])]}),
            snapshot=dumps({"players": [hackerpolice_entry("[U:1:1]"), hackerpolice_entry("[U:1:2]")]}),
            source=dumps({"players": [hackerpolice_entry("[U:1:1]")]}),
            demote=True,
        )
        self.assertEqual(values["demotion_blocked"], "false")
        self.assertEqual(values["changed"], "true")


class FailureSummaryTests(unittest.TestCase):
    """Test best-effort failure diagnostics in the job summary.

    A sync can stop before creating its report. The workflow appends that
    report only when it exists, so the failure handler attempts to append the
    reason and details separately. Unsafe or unwritable summary paths may
    prevent that append without replacing the original failure.
    """

    def summary_for(self, *players):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            database = root / "list.json"
            database.write_text(dumps({"$schema": "x", "file_info": {}, "players": list(players)}), encoding="utf-8")
            source = root / "up.json"
            source.write_text(
                dumps({"$schema": "x", "file_info": {}, "players": [hackerpolice_entry("[U:1:1]")]}),
                encoding="utf-8",
            )
            summary = root / "summary.md"
            argv = [
                "--database",
                str(database),
                "--source",
                str(source),
                "--snapshot",
                str(root / "snap.json"),
                "--report",
                str(root / "r.md"),
                "-q",
            ]
            with (
                mock.patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary)}),
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                code = main(argv)
            return code, summary.read_text(encoding="utf-8") if summary.exists() else ""

    def test_a_blocked_run_names_the_entries_that_blocked_it(self):
        code, summary = self.summary_for(
            {"steamid": "[U:1:100]", "attributes": []},
            {"steamid": "[U:1:200]", "attributes": ["cheater", "cheater"]},
        )
        self.assertEqual(code, 2)
        self.assertIn("[!CAUTION]", summary)
        self.assertIn("The sync stopped. Some outputs may already have been written.", summary)
        self.assertIn("has 2 problems; nothing was written", summary)
        self.assertIn(f"- {report_module.diagnostic_code('[U:1:100] has no attributes')}", summary)
        self.assertIn(f"- {report_module.diagnostic_code('[U:1:200] has duplicate attributes')}", summary)

    def test_failure_messages_and_details_are_markdown_inert(self):
        message = "<b> @handle **bold** [spoof](https://example.invalid/?token=summary-secret)"
        detail = "![image](https://example.invalid/pixel.png)"
        with tempfile.TemporaryDirectory() as tmp:
            summary = Path(tmp) / "summary.md"
            with mock.patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary)}):
                sync_module._write_failure_summary(message, (detail,))
            body = summary.read_text(encoding="utf-8")
        lines = body.splitlines()
        self.assertIn(f"> {report_module.diagnostic_code(message)}", lines)
        self.assertIn(f"> - {report_module.diagnostic_code(detail)}", lines)
        self.assertNotIn("summary-secret", body)

    def test_untrusted_validation_text_is_inert_in_the_failure_summary(self):
        """A malformed database entry can carry Markdown into the job summary.

        ``validate()`` includes a bounded repr of a non-object row in its
        errors, and ``main()`` forwards those errors to the failure summary.
        The diagnostic must remain literal rather than opening a link, HTML
        element, mention, or emphasis in GitHub's Markdown renderer.
        """
        value = "<b> @handle **bold** [spoof](https://example.invalid)"
        code, summary = self.summary_for(value)
        self.assertEqual(code, 2)
        error = playerlist_module.validate({"players": [value]}).errors[0]
        detail = next(line for line in summary.splitlines() if line.startswith("> - "))
        self.assertEqual(detail, f"> - {report_module.diagnostic_code(error)}")
        self.assertIn(value, detail)

    def test_untrusted_upstream_json_cannot_inject_summary_markdown(self):
        """Keep duplicate-key details literal in the failure summary."""
        malformed = '{"players": [], "[spoof](https://example.invalid)": 1, "[spoof](https://example.invalid)": 2}'
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            database = root / "list.json"
            database.write_text(
                dumps({"$schema": "x", "file_info": {}, "players": [player("[U:1:1]", ["suspicious"])]}),
                encoding="utf-8",
            )
            source = root / "upstream.json"
            source.write_text(malformed, encoding="utf-8")
            with self.assertRaises(SyncError) as caught:
                sources._parse_document(malformed.encode("utf-8"), str(source))
            expected_error = str(caught.exception)
            summary = root / "summary.md"
            argv = ["--database", str(database), "--source", str(source), "-q"]
            with (
                mock.patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary)}),
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                code = main(argv)
            body = summary.read_text(encoding="utf-8")
        self.assertEqual(code, 2)
        detail = next(line for line in body.splitlines() if line.startswith("> - "))
        self.assertEqual(detail, f"> - {report_module.diagnostic_code(expected_error)}")
        self.assertIn("[spoof](https://example.invalid)", detail)

    def test_the_reason_a_fetch_failed_is_listed_rather_than_flattened(self):
        """Place source failures in summary details, not inside the primary diagnostic.

        The primary diagnostic stays on one line; each fallback reason is
        rendered as an individual detail.
        """
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            database = root / "list.json"
            database.write_text(
                dumps({"$schema": "x", "file_info": {}, "players": [player("[U:1:1]", ["suspicious"])]}),
                encoding="utf-8",
            )
            summary = root / "summary.md"
            argv = ["--database", str(database), "--source", str(root / "absent.json"), "-q"]
            with (
                mock.patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary)}),
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                self.assertEqual(main(argv), 2)
            written = summary.read_text(encoding="utf-8")
        self.assertNotIn("\\n", written)  # Do not double-escape the newline as a literal ``\n`` sequence.
        self.assertIn(f"> {report_module.diagnostic_code('cannot load the Vorobey hackerpolice list')}\n", written)
        detail = f"cannot read {root / 'absent.json'}: No such file or directory"
        self.assertIn(f"> - {report_module.diagnostic_code(detail)}", written)
        self.assertTrue(all(line.startswith(">") for line in written.splitlines() if line))

    def test_a_successful_run_writes_no_failure_summary(self):
        code, summary = self.summary_for({"steamid": "[U:1:1]", "attributes": ["suspicious"]})
        self.assertEqual(code, 0)
        self.assertEqual(summary, "")

    def test_the_detail_list_is_bounded_and_counts_the_rest(self):
        over = sync_module.MAX_SUMMARY_DETAILS + 3
        code, summary = self.summary_for(*({"steamid": f"[U:1:{n + 1}]", "attributes": []} for n in range(over)))
        self.assertEqual(code, 2)
        self.assertEqual(summary.count("\n> - "), sync_module.MAX_SUMMARY_DETAILS + 1)
        self.assertIn("...and 3 more", summary)

    def test_exactly_the_detail_limit_adds_no_count_of_the_rest(self):
        """Every detail shown means there is no remainder to announce.

        The count is a subtraction, so reading the boundary one place out
        prints "...and 0 more" under a list that is already complete.
        """
        exact = sync_module.MAX_SUMMARY_DETAILS
        code, summary = self.summary_for(*({"steamid": f"[U:1:{n + 1}]", "attributes": []} for n in range(exact)))
        self.assertEqual(code, 2)
        self.assertEqual(summary.count("\n> - "), exact)
        self.assertNotIn("...and", summary)

    def test_a_newline_stays_on_one_quoted_summary_line(self):
        """Keep each diagnostic on one explicitly quoted summary line.

        Validation messages quote the database through repr(), which escapes
        a newline today. This defensive case passes a raw newline directly and
        verifies that it stays visible without becoming another physical line.
        """
        with tempfile.TemporaryDirectory() as tmp:
            summary = Path(tmp) / "summary.md"
            with mock.patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary)}):
                sync_module._write_failure_summary(
                    "first line\nsecond line", ("detail one\ndetail two", "plain detail")
                )
            body = [line for line in summary.read_text(encoding="utf-8").splitlines() if line]
        self.assertTrue(all(line.startswith(">") for line in body), body)
        # display_raw escapes the newline into a visible two-character "\\n" rather
        # than dropping it: the break stays legible without becoming a real line.
        carrying = [line for line in body if "first line" in line]
        self.assertEqual(len(carrying), 1, body)
        self.assertIn("second line", carrying[0], "the newline must not start a second line")
        detail = [line for line in body if "detail one" in line]
        self.assertEqual(len(detail), 1, body)
        self.assertIn("detail two", detail[0])

    def test_an_unwritable_summary_never_replaces_the_real_error(self):
        """This runs while the process is already failing; it must not add a
        second failure on top of a precise diagnostic."""
        with tempfile.TemporaryDirectory() as tmp:
            unwritable = Path(tmp) / "a-directory"
            unwritable.mkdir()
            with mock.patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(unwritable)}):
                sync_module._write_failure_summary("the original problem", ("detail",))
            # The failure-summary writer must leave the directory unchanged and
            # must not create a file beside it.
            self.assertTrue(unwritable.is_dir())
            self.assertEqual(list(unwritable.iterdir()), [])
            self.assertEqual(list(Path(tmp).iterdir()), [unwritable])

    def test_failure_summary_is_not_written_when_alias_checks_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            summary = Path(tmp) / "summary.md"
            summary.write_text("original", encoding="utf-8")
            with (
                mock.patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary)}),
                mock.patch.object(sync_module, "_same_file", side_effect=SyncError("cannot verify")),
            ):
                sync_module._write_failure_summary("failed", protected_paths=(Path(tmp) / "input.json",))
            self.assertEqual(summary.read_text(encoding="utf-8"), "original")

    def test_a_failure_with_no_detail_lines_still_says_why(self):
        """Include the primary error when no itemized details are available.

        File-read errors and refused sources can provide a reason without a
        separate detail list. When the summary is writable, include that reason
        without adding an empty detail list.
        """
        with tempfile.TemporaryDirectory() as tmp:
            summary = Path(tmp) / "summary.md"
            with mock.patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary)}):
                sync_module._write_failure_summary("the source could not be read")
            body = summary.read_text(encoding="utf-8")
        self.assertIn(f"> {report_module.diagnostic_code('the source could not be read')}", body)
        self.assertNotIn("> - ", body, "no detail list when there are no details")

    def test_an_unexpected_os_error_also_lands_on_the_summary_page(self):
        """Summarize both expected ``SyncError`` refusals and unexpected ``OSError`` failures.

        If only the ``SyncError`` path is summarized, an ``OSError`` leaves the
        job summary blank even though the run failed.
        """
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            summary = root / "summary.md"
            with (
                mock.patch.object(sync_module, "run", side_effect=OSError(13, "permission denied")),
                mock.patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary)}),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                code = main(["--database", str(root / "db.json"), "--snapshot", str(root / "s.json")])
            body = summary.read_text(encoding="utf-8")
        self.assertEqual(code, 2)
        self.assertIn("The sync stopped. Some outputs may already have been written.", body)
        self.assertIn("permission denied", body)

    def test_no_github_environment_means_no_file(self):
        """Without ``GITHUB_STEP_SUMMARY``, the failure-summary helper must not open a file."""
        with (
            mock.patch.dict(os.environ, {}, clear=True),
            mock.patch.object(sync_module, "_open_github_output") as opener,
        ):
            sync_module._write_failure_summary("nothing should happen here")
        opener.assert_not_called()


class GithubOutputTests(unittest.TestCase):
    """Step outputs stay one line each, so a value can never add an output."""

    def test_step_outputs_are_normalized_and_kept_single_line(self):
        """Preserve boolean/integer formatting and prevent newline injection."""
        cases = (
            (
                "typed values",
                {"changed": True, "count": 3, "modified": False},
                "changed=true\ncount=3\nmodified=false\n",
            ),
            (
                "multiline value",
                {"changed": True, "count": "a\ninjected=true"},
                "changed=true\ncount=a injected=true\n",
            ),
        )
        for name, values, expected in cases:
            with self.subTest(case=name), tempfile.TemporaryDirectory() as tmp:
                target = Path(tmp) / "output"
                with mock.patch.dict(os.environ, {"GITHUB_OUTPUT": str(target)}):
                    sync_module._write_github_outputs(**values)
                self.assertEqual(target.read_text(encoding="utf-8"), expected)

    def test_an_unwritable_output_path_is_a_named_refusal(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "missing-dir" / "output"
            with (
                mock.patch.dict(os.environ, {"GITHUB_OUTPUT": str(target)}),
                self.assertRaises(SyncError) as caught,
            ):
                sync_module._write_github_outputs(changed=True)
            self.assertIn("cannot write the GitHub step outputs", str(caught.exception))

    def test_the_open_output_descriptor_is_rechecked_after_path_stat(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "output"
            target.touch()
            directory_status = root.stat()
            with (
                mock.patch.object(sync_module.os, "fstat", return_value=directory_status),
                self.assertRaises(OSError) as caught,
            ):
                sync_module._open_github_output(str(target))
            self.assertIn("not a regular file", str(caught.exception))
            self.assertEqual(target.read_bytes(), b"")

    def test_a_failed_text_wrapper_closes_the_open_output_descriptor(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "output"
            assert_fdopen_failure_closes_descriptor(self, lambda: sync_module._open_github_output(str(target)), OSError)

    def test_github_output_does_not_follow_a_symlink_to_another_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "output"
            outside = root / "outside"
            outside.write_text("original\n", encoding="utf-8")
            target.symlink_to(outside)
            with (
                mock.patch.dict(os.environ, {"GITHUB_OUTPUT": str(target)}),
                self.assertRaises(SyncError),
            ):
                sync_module._write_github_outputs(changed=True)
            self.assertTrue(target.is_symlink())
            self.assertEqual(outside.read_text(encoding="utf-8"), "original\n")

    def test_open_output_must_be_the_file_that_was_checked(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "output"
            other = root / "other"
            target.write_bytes(b"checked")
            other.write_bytes(b"substituted")
            with (
                mock.patch("playerlist.os.fstat", return_value=other.stat()),
                self.assertRaises(OSError),
            ):
                sync_module._open_github_output(str(target))
            self.assertEqual(target.read_bytes(), b"checked")

    def test_a_regular_file_replaced_before_open_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "source"
            replacement = root / "replacement"
            target.write_bytes(b"checked")
            replacement.write_bytes(b"substituted")
            real_open = os.open

            def replace_before_open(path, flags, mode=0o666):
                if Path(path) == target:
                    target.unlink()
                    replacement.rename(target)
                return real_open(path, flags, mode)

            with (
                mock.patch("playerlist.os.open", side_effect=replace_before_open),
                self.assertRaises(OSError),
            ):
                playerlist_module.read_bounded_regular_file(target, 100)

    def test_a_regular_file_replaced_after_open_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "output"
            replacement = root / "replacement"
            target.write_bytes(b"checked")
            replacement.write_bytes(b"substituted")
            real_fstat = os.fstat

            def replace_after_fstat(fd):
                status = real_fstat(fd)
                target.unlink()
                replacement.rename(target)
                return status

            with (
                mock.patch("playerlist.os.fstat", side_effect=replace_after_fstat),
                self.assertRaises(OSError),
            ):
                sync_module._open_github_output(str(target))
            self.assertEqual(target.read_bytes(), b"substituted")
            self.assertFalse(replacement.exists())

    @unittest.skipUnless(hasattr(os, "mkfifo"), "needs named pipes")
    def test_fifo_output_is_refused_without_waiting_for_a_reader(self):
        with tempfile.TemporaryDirectory() as tmp:
            fifo = Path(tmp) / "output.fifo"
            os.mkfifo(fifo)
            scripts = Path(__file__).resolve().parents[1] / "scripts"
            code = (
                f"import sys; sys.path.insert(0, {str(scripts)!r})\n"
                "import sync_vorobey_hackerpolice as sync\n"
                "try:\n    sync._check_github_output()\n"
                "except sync.SyncError as exc:\n    print(exc)\n"
                "else:\n    raise SystemExit('FIFO unexpectedly accepted')\n"
            )
            result = subprocess.run(
                [sys.executable, "-c", code],
                capture_output=True,
                text=True,
                encoding="utf-8",
                env={**os.environ, "GITHUB_OUTPUT": str(fifo)},
                timeout=5,
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("not a regular file", result.stdout)

    def test_without_the_environment_variable_no_output_file_is_opened(self):
        with (
            mock.patch.dict(os.environ, {}, clear=True),
            mock.patch.object(sync_module, "_open_github_output") as opener,
        ):
            sync_module._write_github_outputs(changed=True)
        opener.assert_not_called()


class CliTests(TempDirTestCase):
    def setUp(self):
        super().setUp()
        self.database = self.root / "list.json"
        self.database.write_text(
            dumps(
                {
                    "$schema": "x",
                    "file_info": {"authors": ["test"], "title": "test"},
                    "players": [
                        player("[U:1:100]", ["suspicious"]),
                        player("[U:1:200]", ["racist"]),
                    ],
                }
            ),
            encoding="utf-8",
        )
        self.source = self.root / "hackerpolice.json"
        self.source.write_text(
            dumps(
                {
                    "$schema": "x",
                    "file_info": {},
                    "players": [
                        hackerpolice_entry("[U:1:100]", [HACKERPOLICE_PROOF]),
                        hackerpolice_entry("[U:1:200]"),
                    ],
                }
            ),
            encoding="utf-8",
        )

    def write_snapshot_fixture(self, *entries):
        snapshot_file = self.root / "snapshot.json"
        snapshot_file.write_text(dumps({"$schema": "x", "file_info": {}, "players": list(entries)}), encoding="utf-8")
        return snapshot_file

    def test_a_database_bom_is_reported_and_normalized_even_without_policy_changes(self):
        canonical = dumps(
            {
                "$schema": "x",
                "file_info": {"authors": ["test"], "title": "test"},
                "players": [player("[U:1:100]", ["cheater"]), player("[U:1:200]", ["cheater"])],
            }
        ).encode("utf-8")
        with_bom = b"\xef\xbb\xbf" + canonical
        self.database.write_bytes(with_bom)
        snapshot = self.root / "snapshot.json"
        snapshot.write_bytes(self.source.read_bytes())

        code, report, _ = self.run_cli("--source", str(self.source), "--snapshot", str(snapshot), "--dry-run")
        self.assertEqual(code, 0)
        self.assertIn("would be normalized", report)
        self.assertEqual(self.database.read_bytes(), with_bom)

        code, report, _ = self.run_cli("--source", str(self.source), "--snapshot", str(snapshot))
        self.assertEqual(code, 0)
        self.assertIn("was normalized", report)
        self.assertEqual(self.database.read_bytes(), canonical)
        self.assertEqual(snapshot.read_bytes(), self.source.read_bytes())

        code, report, _ = self.run_cli("--source", str(self.source), "--snapshot", str(snapshot))
        self.assertEqual(code, 0)
        self.assertIn("No changes", report)

    def test_a_run_with_nothing_to_do_does_not_rewrite_either_file(self):
        """Content equality alone does not prove that a file was left untouched.

        A rewrite could replace each file with identical bytes and pass a
        content-only assertion. Atomic replacement gives the destination a
        different inode, and the fingerprint also records modification time
        and size. A successful no-op run must leave both files unchanged.
        """
        snapshot = self.root / "snapshot.json"
        first, _, _ = self.run_cli("--source", str(self.source), "--snapshot", str(snapshot))
        self.assertEqual(first, 0)
        self.assertTrue(snapshot.exists())

        def fingerprint(path):
            info = path.stat()
            return (info.st_ino, info.st_mtime_ns, info.st_size)

        before = {path: fingerprint(path) for path in (self.database, snapshot)}
        second, stdout, _ = self.run_cli("--source", str(self.source), "--snapshot", str(snapshot))
        self.assertEqual(second, 0)
        self.assertIn("No changes", stdout)
        for path, expected in before.items():
            self.assertEqual(fingerprint(path), expected, f"{path.name} was rewritten with no change to make")

    def test_an_unusable_step_output_file_changes_nothing(self):
        """A directory output path must fail before any report or data write."""
        target = self.root / "outputs"
        target.mkdir()
        before = self.database.read_bytes()
        code, _, stderr = self.run_cli("--source", str(self.source), env={"GITHUB_OUTPUT": str(target)})
        self.assertEqual(code, 2)
        self.assertIn("cannot write the GitHub step outputs", stderr)
        self.assertEqual(self.database.read_bytes(), before, "the database must not be touched")
        self.assertFalse((self.root / "snapshot.json").exists(), "nor the snapshot")

    @unittest.skipUnless(Path("/dev/full").exists(), "requires the Linux full-device test fixture")
    def test_a_special_github_output_is_refused_before_any_file_write(self):
        """A device is not a step-output file, even if it accepts append-open."""
        before = self.database.read_bytes()
        report = self.root / "report.md"
        code, stdout, stderr = self.run_cli(
            "--source", str(self.source), "--report", str(report), env={"GITHUB_OUTPUT": "/dev/full"}
        )
        self.assertEqual(code, 2)
        self.assertIn("cannot write the GitHub step outputs", stderr)
        self.assertIn("not a regular file", stderr)
        self.assertEqual(stdout, "")
        self.assertEqual(self.database.read_bytes(), before)
        self.assertFalse((self.root / "snapshot.json").exists())
        self.assertFalse(report.exists())

    def test_a_regular_output_write_failure_changes_no_files(self):
        """A failure after the preflight append still precedes every data write."""
        output = self.root / "github-output"
        report = self.root / "report.md"
        before = self.database.read_bytes()
        preflight_handle = mock.MagicMock()
        preflight_handle.__enter__.return_value = mock.MagicMock()
        preflight_handle.__exit__.return_value = False
        failing_handle = mock.MagicMock()
        failing_handle.__enter__.return_value.write.side_effect = OSError("disk full")
        failing_handle.__exit__.return_value = False
        with mock.patch.object(
            sync_module,
            "_open_github_output",
            side_effect=[preflight_handle, failing_handle],
        ) as open_output:
            code, stdout, stderr = self.run_cli(
                "--source", str(self.source), "--report", str(report), env={"GITHUB_OUTPUT": str(output)}
            )
        self.assertEqual(open_output.call_count, 2)
        self.assertEqual(code, 2)
        self.assertIn("cannot write the GitHub step outputs", stderr)
        self.assertEqual(stdout, "")
        self.assertEqual(self.database.read_bytes(), before)
        self.assertFalse((self.root / "snapshot.json").exists())
        self.assertFalse(report.exists())

    def test_github_output_cannot_alias_a_run_file(self):
        """Appending step metadata to an input or output silently corrupts it."""
        report = self.root / "report.md"
        cases = (
            ("--database", self.database, ()),
            ("--snapshot", self.root / "snapshot.json", ()),
            ("--report", report, ("--report", str(report))),
            ("--source", self.source, ()),
        )
        for flag, target, extra in cases:
            with self.subTest(alias=flag):
                before_database = self.database.read_bytes()
                before_source = self.source.read_bytes()
                code, _, stderr = self.run_cli("--source", str(self.source), *extra, env={"GITHUB_OUTPUT": str(target)})
                self.assertEqual(code, 2)
                self.assertIn(f"GITHUB_OUTPUT must not be the same file as {flag}", stderr)
                self.assertEqual(self.database.read_bytes(), before_database)
                self.assertEqual(self.source.read_bytes(), before_source)
                self.assertFalse((self.root / "snapshot.json").exists())
                self.assertFalse(report.exists())

    def test_github_step_summary_cannot_alias_a_run_file_or_step_output(self):
        """The failure-summary append must not corrupt data or output metadata."""
        report = self.root / "report.md"
        output = self.root / "github-output"
        cases = (
            ("--database", self.database, (), output),
            ("--snapshot", self.root / "snapshot.json", (), output),
            ("--report", report, ("--report", str(report)), output),
            ("--source", self.source, (), output),
            ("GITHUB_OUTPUT", output, (), output),
        )
        for flag, target, extra, output_path in cases:
            with self.subTest(alias=flag):
                target_before = target.read_bytes() if target.exists() else None
                database_before = self.database.read_bytes()
                source_before = self.source.read_bytes()
                code, _, stderr = self.run_cli(
                    "--source",
                    str(self.source),
                    *extra,
                    env={"GITHUB_STEP_SUMMARY": str(target), "GITHUB_OUTPUT": str(output_path)},
                )
                self.assertEqual(code, 2)
                self.assertIn(f"GITHUB_STEP_SUMMARY must not be the same file as {flag}", stderr)
                self.assertEqual(self.database.read_bytes(), database_before)
                self.assertEqual(self.source.read_bytes(), source_before)
                if target_before is None:
                    self.assertFalse(target.exists())
                else:
                    self.assertEqual(target.read_bytes(), target_before)
                self.assertFalse(report.exists())

    def test_upstream_proof_credentials_are_redacted_end_to_end(self):
        """Credentials on an evidence URL must not reach the public PR body."""
        evidence = (
            "https://user:URL_PASSWORD@example.invalid/watch"
            "?X-Amz-Signature=QUERY_SECRET&ref=main#access_token=FRAGMENT_SECRET"
        )
        embedded_evidence = "Context: https://user:PROSE_PASSWORD@example.invalid/watch?token=PROSE_TOKEN."
        source_document = json.loads(self.source.read_text(encoding="utf-8"))
        source_document["players"][0]["proof"] = [evidence, embedded_evidence]
        self.source.write_text(json.dumps(source_document), encoding="utf-8")

        report = self.root / "report.md"
        code, _, stderr = self.run_cli("--source", str(self.source), "--report", str(report))
        self.assertEqual(code, 0, stderr)
        body = report.read_text(encoding="utf-8")
        for secret in (
            "URL_PASSWORD",
            "QUERY_SECRET",
            "FRAGMENT_SECRET",
            "PROSE_PASSWORD",
            "PROSE_TOKEN",
        ):
            self.assertNotIn(secret, body)
        self.assertIn("Context: https://example.invalid/watch?token=REDACTED.", body)
        self.assertIn("X-Amz-Signature=REDACTED", body)
        self.assertIn("ref=main", body)
        self.assertIn("access_token=REDACTED", body)

    def test_version_flag_is_not_part_of_the_cli(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exit_:
            build_parser().parse_args(["--version"])
        self.assertEqual(exit_.exception.code, 2)

    def test_user_agent_identifies_the_bot_without_a_software_version(self):
        self.assertTrue(sources.USER_AGENT.startswith("Garou3299-tf2bd-database-vorobey-hackerpolice-sync ("))
        self.assertIn("+https://github.com/Garou3299/tf2bd-database", sources.USER_AGENT)
        self.assertNotIn("\n", sources.USER_AGENT)

    def test_snapshot_default_path_and_flags(self):
        self.assertEqual(DEFAULT_SNAPSHOT, "snapshot/playerlist.vorobey-hackerpolice.json")
        self.assertEqual(build_parser().parse_args([]).snapshot, DEFAULT_SNAPSHOT)
        args = build_parser().parse_args(["--snapshot", "some/path.json", "--no-update-snapshot"])
        self.assertEqual(args.snapshot, "some/path.json")
        self.assertTrue(args.no_update_snapshot)
        # The obsolete --backup options must remain rejected.
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            build_parser().parse_args(["--backup", "old/path.json"])

    def run_cli(self, *extra, env=None):
        # Use a temporary snapshot path so tests never touch the repository file.
        argv = ["--database", str(self.database), "--snapshot", str(self.root / "snapshot.json"), *extra]
        stdout, stderr = io.StringIO(), io.StringIO()
        # A runner exports GITHUB_STEP_SUMMARY and GITHUB_OUTPUT to every step.
        # Inheriting them would make these tests take a different path in CI
        # and write to the real job summary. Remove all GITHUB_ variables;
        # tests provide any required values through ``env``.
        environment = {key: value for key, value in os.environ.items() if not key.startswith("GITHUB_")}
        environment.update(env or {})
        with (
            mock.patch.dict(os.environ, environment, clear=True),
            contextlib.redirect_stdout(stdout),
            contextlib.redirect_stderr(stderr),
        ):
            code = main(argv)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_a_runners_github_environment_does_not_leak_into_a_cli_test(self):
        """These tests must not behave differently inside GitHub Actions.

        A runner exports GITHUB_STEP_SUMMARY and GITHUB_OUTPUT to every step.
        Inheriting them made a CLI test take a path on CI that it never took
        locally, and write into the real job summary while doing it.
        """
        leaked = self.root / "ambient-summary.md"
        ambient = {
            "GITHUB_STEP_SUMMARY": str(leaked),
            "GITHUB_OUTPUT": str(self.root / "ambient-output.txt"),
        }
        with mock.patch.dict(os.environ, ambient, clear=False):
            code, _, _ = self.run_cli("--database", str(self.root / "missing.json"))
        self.assertEqual(code, 2)
        self.assertFalse(leaked.exists(), "the ambient step summary was written to")
        self.assertFalse((self.root / "ambient-output.txt").exists())

    def test_importing_the_support_module_drops_the_ambient_step_summary(self):
        """Refusal-path tests call ``main()`` with the process environment.

        Unlike ``run_cli`` above, the tests that mock ``main()``'s failure
        branches never strip the environment; they rely on ``_support``
        removing the runner's GITHUB_STEP_SUMMARY and GITHUB_OUTPUT at import.
        Without that pop, CI -- which sets both on every step -- appends a
        CAUTION box to the real job summary for every failure-path test, including
        tests that do not represent workflow runs.
        """
        self.assertNotIn("GITHUB_STEP_SUMMARY", os.environ)
        self.assertNotIn("GITHUB_OUTPUT", os.environ)

    def test_the_log_says_would_update_on_a_dry_run_and_updated_for_real(self):
        """Distinguish proposed writes from writes completed by the run."""
        code, _, dry = self.run_cli("--source", str(self.source), "--dry-run")
        self.assertEqual(code, 0)
        self.assertIn("Dry run: would update 2 entries in", dry)
        self.assertNotIn("Updated 2 entries in", dry)

        code, _, real = self.run_cli("--source", str(self.source))
        self.assertEqual(code, 0)
        self.assertIn("Updated 2 entries in", real)
        self.assertNotIn("Dry run", real)

    def test_a_normalizing_run_says_rewrote_and_a_dry_one_says_would_rewrite(self):
        """Use distinct wording for proposed and completed normalization."""
        unsorted_database = dumps(
            {
                "$schema": "x",
                "file_info": {},
                "players": [
                    player("[U:1:900]", ["cheater"]),  # Appended manually and out of order.
                    player("[U:1:100]", ["cheater"]),
                ],
            }
        )
        for dry_run, expected, forbidden in (
            (True, "Dry run: would rewrite", "Rewrote"),
            (False, "Rewrote", "Dry run"),
        ):
            with self.subTest(dry_run=dry_run):
                self.database.write_text(unsorted_database, encoding="utf-8")
                extra = ("--dry-run",) if dry_run else ()
                code, _, stderr = self.run_cli("--source", str(self.source), "--demote", *extra)
                self.assertEqual(code, 0)
                self.assertIn("no tag changes: the file was normalized", stderr)
                self.assertIn(expected, stderr)
                self.assertNotIn(forbidden, stderr)

    def test_dry_run_preserves_database_contents_and_still_writes_report(self):
        """The report is allowed; the database contents must remain unchanged."""
        original = self.database.read_text(encoding="utf-8")
        code, stdout, _ = self.run_cli("--source", str(self.source), "--dry-run", "--report", str(self.root / "r.md"))
        self.assertEqual(code, 0)
        self.assertEqual(self.database.read_text(encoding="utf-8"), original)
        self.assertIn("dry run", stdout)
        self.assertIn("dry run", (self.root / "r.md").read_text(encoding="utf-8"))

    def test_empty_paths_are_refused_with_a_clear_message(self):
        """Reject empty database, snapshot, and report arguments with a clear error."""
        for flag in ("--database", "--snapshot", "--report"):
            with self.subTest(flag=flag):
                code, _, stderr = self.run_cli("--source", str(self.source), flag, "")
                self.assertEqual(code, 2)
                self.assertIn(f"{flag} must not be empty", stderr)

    def test_an_empty_source_is_refused(self):
        code, _, stderr = self.run_cli("--source", "")
        self.assertEqual(code, 2)
        self.assertIn("--source must not be empty", stderr)

    def test_a_hostile_path_cannot_inject_a_log_line_or_an_ansi_escape(self):
        code, _, stderr = self.run_cli("--source", str(self.source), "--database", "a\nb\x1b[31m.json")
        self.assertEqual(code, 2)
        self.assertNotIn("\x1b", stderr)  # The log contains no raw ESC character.
        self.assertEqual(stderr.strip().count("\n"), 0)  # The hostile path does not add log lines.
        self.assertIn("a\\nb", stderr)  # Preserve the value in escaped form rather than dropping it.

    def test_a_hostile_snapshot_path_cannot_repaint_the_log(self):
        """The success lines print paths too: escape them like the error lines."""
        snapshot = self.root / "s\x1b[0m.json"
        code, _, stderr = self.run_cli("--source", str(self.source), "--snapshot", str(snapshot))
        self.assertEqual(code, 0)
        self.assertNotIn("\x1b", stderr)
        self.assertIn("\\x1b[0m", stderr)  # Preserve the value in escaped form rather than dropping it.
        self.assertTrue(snapshot.exists())

    def test_suspicious_and_racist_are_written(self):
        code, _, _ = self.run_cli("--source", str(self.source))
        self.assertEqual(code, 0)
        players = {
            p["steamid"]: p["attributes"] for p in json.loads(self.database.read_text(encoding="utf-8"))["players"]
        }
        self.assertEqual(players["[U:1:100]"], ["cheater"])
        self.assertEqual(players["[U:1:200]"], ["cheater", "racist"])

    def test_the_closing_line_names_every_entry_the_run_really_changed(self):
        """Compare the closing claim with the database the CLI actually wrote.

        Report tests build synthetic ``Change`` records and verify the wording
        against those records; they do not compare the sentence with the CLI's
        output file. A change omitted from the report could therefore escape
        those tests. This test compares the changed database entries with the
        SteamIDs named in the closing sentence.
        """
        changing = [player(f"[U:1:{n}]", ["suspicious"]) for n in range(300, 312)]
        settled = [
            player("[U:1:900]", ["cheater"]),  # On the upstream list and already correct.
            player("[U:1:901]", ["suspicious"]),  # Not on the upstream list at all.
        ]
        self.database.write_text(
            dumps({"$schema": "x", "file_info": {}, "players": [*changing, *settled]}), encoding="utf-8"
        )
        self.source.write_text(
            dumps(
                {
                    "$schema": "x",
                    "file_info": {},
                    "players": [hackerpolice_entry(f"[U:1:{n}]") for n in (*range(300, 309), 900)],
                }
            ),
            encoding="utf-8",
        )
        snapshot = {
            p["steamid"]: json.dumps(p, sort_keys=True) for p in json.loads(self.database.read_text("utf-8"))["players"]
        }
        report_file = self.root / "report.md"
        code, _, _ = self.run_cli("--source", str(self.source), "--report", str(report_file))
        self.assertEqual(code, 0)
        written = {
            p["steamid"]: json.dumps(p, sort_keys=True) for p in json.loads(self.database.read_text("utf-8"))["players"]
        }
        really_changed = {key for key, value in snapshot.items() if value != written.get(key)}
        self.assertEqual(len(really_changed), 9)  # Vacuous unless the run actually changed something.
        closing = next(
            line for line in report_file.read_text(encoding="utf-8").splitlines() if "nothing else is modified" in line
        )
        self.assertEqual(set(re.findall(r"\[U:1:\d+\]", closing)), really_changed)

    def test_an_entry_written_as_a_steamid64_is_still_matched(self):
        """Accept SteamID64 values in both string and JSON-integer forms.

        Both values represent account ID 100 and normalize to the same
        canonical SteamID. Matching the supplied text literally would miss
        this local entry when the upstream list contains the short form.
        """
        for written in ("76561197960265828", 76561197960265828):
            with self.subTest(written=written):
                self.database.write_text(
                    dumps({"$schema": "x", "file_info": {}, "players": [player(written, ["suspicious"])]}),
                    encoding="utf-8",
                )
                code, _, _ = self.run_cli("--source", str(self.source))
                self.assertEqual(code, 0)
                players = json.loads(self.database.read_text(encoding="utf-8"))["players"]
                self.assertEqual(len(players), 1)  # Matched in place, not added again alongside the short form.
                self.assertEqual(players[0]["attributes"], ["cheater"])

    def test_demote_only_ids_removed_from_snapshot(self):
        """Only snapshot-confirmed IDs absent from the current index are candidates.

        [U:1:300] and [U:1:400] were in the snapshot but are absent from the
        current usable-ID index. [U:1:500] is outside both sets and stays; the
        test does not infer how that local entry was created.
        """
        self.database.write_text(
            dumps(
                {
                    "$schema": "x",
                    "file_info": {},
                    "players": [
                        player(
                            "[U:1:300]",
                            ["cheater", "racist"],
                            proof=["cheating proof", '[auto] automatically marked: Racist | reason: "slur"'],
                        ),
                        player("[U:1:400]", ["cheater"]),
                        player("[U:1:500]", ["cheater"]),
                    ],
                }
            ),
            encoding="utf-8",
        )
        self.write_snapshot_fixture(hackerpolice_entry("[U:1:300]"), hackerpolice_entry("[U:1:400]"))
        code, stdout, _ = self.run_cli("--source", str(self.source), "--demote")
        self.assertEqual(code, 0)
        players = {p["steamid"]: p for p in json.loads(self.database.read_text(encoding="utf-8"))["players"]}
        self.assertEqual(players["[U:1:300]"]["attributes"], ["racist"])
        self.assertEqual(players["[U:1:300]"]["proof"], ['[auto] automatically marked: Racist | reason: "slur"'])
        self.assertNotIn("[U:1:400]", players)
        self.assertEqual(players["[U:1:500]"]["attributes"], ["cheater"])
        self.assertIn("Previous snapshot: 2 entries; 2 SteamIDs removed upstream", stdout)
        self.assertIn(
            "- Snapshot diff: **2 new SteamIDs added**, **2 SteamIDs removed** (2 → 2 SteamIDs; no net change)",
            stdout,
        )

    def test_raw_rows_stay_in_provenance_and_the_diff_arrow_counts_distinct_ids(self):
        self.write_snapshot_fixture(
            hackerpolice_entry("[U:1:100]"),
            hackerpolice_entry("[U:1:100]"),
            hackerpolice_entry("[U:1:200]"),
        )
        code, stdout, stderr = self.run_cli("--source", str(self.source))
        self.assertEqual(code, 0, stderr)
        self.assertIn("Previous snapshot: 3 entries; 0 SteamIDs removed upstream", stdout)
        # The arrow counts distinct SteamIDs, so it cannot contradict the
        # added/removed counts beside it when a duplicate row exists: the two
        # rows for [U:1:100] are one SteamID, so nothing changed at all.
        self.assertIn("(2 → 2 SteamIDs; no net change)", stdout)

    def test_report_lists_each_removed_id_when_the_set_fits_in_the_table(self):
        """A small removed-ID set is listed, whether or not an ID was local.

        Larger sets are capped with an overflow count; this case stays below
        that cap and includes IDs not demoted and IDs absent from the database.
        """
        self.database.write_text(
            dumps(
                {
                    "$schema": "x",
                    "file_info": {},
                    "players": [
                        player("[U:1:400]", ["cheater"]),  # Removed upstream; demote this local cheater.
                        player("[U:1:300]", ["suspicious"]),  # Removed upstream, but this player is not a cheater.
                    ],
                }
            ),
            encoding="utf-8",
        )
        self.write_snapshot_fixture(
            hackerpolice_entry("[U:1:300]"),
            hackerpolice_entry("[U:1:400]"),
            hackerpolice_entry("[U:1:500]"),  # Removed upstream, but absent from this database.
        )
        report_file = self.root / "report.md"
        code, stdout, _ = self.run_cli("--source", str(self.source), "--demote", "--report", str(report_file))
        self.assertEqual(code, 0)
        report = report_file.read_text(encoding="utf-8")
        self.assertEqual(report, stdout)
        # The report file becomes the PR body: include exactly one trailing newline
        # so the published body does not end with a blank line.
        self.assertTrue(report.endswith("\n"))
        self.assertFalse(report.endswith("\n\n"))
        self.assertEqual(report_file.read_bytes(), report.encode("utf-8"))
        self.assertIn("**3 SteamIDs removed from the Vorobey hackerpolice list since the previous snapshot:**", report)
        self.assertIn("| SteamID | Profile Link | SteamHistory |", report)
        for account in (300, 400, 500):
            steamid64 = 76561197960265728 + account
            self.assertIn(
                f"| `[U:1:{account}]` | [Profile](https://steamcommunity.com/profiles/{steamid64}) |",
                report,
            )
        # IDs still present upstream are not removals.
        for account in (100, 200):
            self.assertNotIn(f"| `[U:1:{account}]` | [Profile]", report)

    def test_removed_table_is_absent_when_nothing_was_removed(self):
        code, stdout, _ = self.run_cli("--source", str(self.source), "--demote")
        self.assertEqual(code, 0)
        self.assertNotIn("Profile Link", stdout)

    def test_mass_disappearance_still_reports_the_removals(self):
        snapshot_fixture = self.write_snapshot_fixture(*[hackerpolice_entry(f"[U:1:{n}]") for n in range(400, 461)])
        code, stdout, _ = self.run_cli("--source", str(self.source), "--demote")
        self.assertEqual(code, 0)
        self.assertIn("candidate removals exceed the mass-demotion safety thresholds", stdout)
        self.assertIn("**61 SteamIDs removed from the Vorobey hackerpolice list", stdout)
        self.assertIn("**not refreshed**", stdout)
        # Demotion was skipped, so the snapshot baseline did not advance.
        self.assertEqual(
            {p["steamid"] for p in json.loads(snapshot_fixture.read_text(encoding="utf-8"))["players"]},
            {f"[U:1:{n}]" for n in range(400, 461)},
        )

    def test_an_ambiguous_upstream_row_holds_candidate_removal(self):
        """An unusable row cannot prove that a previous player disappeared.

        The malformed value may be unrelated or may be an out-of-range spelling
        of the previous account. In either case the usable index has a gap that
        the sync cannot resolve, so neither demotion nor baseline advancement is
        safe. Promotions and other clean-source behavior are covered separately.
        """
        snapshot_fixture = self.root / "snapshot.json"
        for malformed in ("not-a-steamid", "[U:1:400:1048576]"):
            with self.subTest(malformed=malformed):
                self.database.write_text(
                    dumps({"$schema": "x", "file_info": {}, "players": [player("[U:1:400]", ["cheater"])]}),
                    encoding="utf-8",
                )
                snapshot_fixture = self.write_snapshot_fixture(hackerpolice_entry("[U:1:400]"))
                snapshot_before = snapshot_fixture.read_bytes()
                database_before = self.database.read_bytes()
                self.source.write_text(
                    dumps(
                        {
                            "$schema": "x",
                            "file_info": {},
                            "players": [hackerpolice_entry("[U:1:100]"), hackerpolice_entry(malformed)],
                        }
                    ),
                    encoding="utf-8",
                )
                code, stdout, _ = self.run_cli("--source", str(self.source), "--demote")
                self.assertEqual(code, 0)
                self.assertIn("1 unusable", stdout)
                self.assertIn("Demotion: **skipped", stdout)
                self.assertIn("unusable", stdout)
                self.assertEqual(self.database.read_bytes(), database_before)
                self.assertIn("[U:1:400]", self.database.read_text(encoding="utf-8"))
                self.assertEqual(snapshot_fixture.read_bytes(), snapshot_before)

    def test_snapshot_is_frozen_when_demotion_is_disabled(self):
        """Keep the baseline for removals a run without --demote cannot apply.

        Advancing it would remove those IDs from the snapshot difference, so a
        later run could no longer prove them as removal candidates.
        """
        self.database.write_text(
            dumps({"$schema": "x", "file_info": {}, "players": [player("[U:1:400]", ["cheater"])]}),
            encoding="utf-8",
        )
        snapshot_fixture = self.write_snapshot_fixture(hackerpolice_entry("[U:1:300]"), hackerpolice_entry("[U:1:400]"))
        before = snapshot_fixture.read_bytes()

        code, stdout, _ = self.run_cli("--source", str(self.source))  # Demotion is disabled.
        self.assertEqual(code, 0)
        self.assertEqual(snapshot_fixture.read_bytes(), before)  # Keep the pending-removal baseline unchanged.
        self.assertIn("**not refreshed**", stdout)
        self.assertIn("demotion is disabled", stdout)

        # Passing --demote applies those pending removals.
        code, stdout, _ = self.run_cli("--source", str(self.source), "--demote")
        self.assertEqual(code, 0)
        players = json.loads(self.database.read_text(encoding="utf-8"))["players"]
        self.assertEqual(players, [])
        self.assertEqual(snapshot_fixture.read_bytes(), self.source.read_bytes())

    def test_no_update_snapshot_is_reported(self):
        self.write_snapshot_fixture(hackerpolice_entry("[U:1:100]"))
        before = (self.root / "snapshot.json").read_bytes()
        code, stdout, _ = self.run_cli("--source", str(self.source), "--demote", "--no-update-snapshot")
        self.assertEqual(code, 0)
        self.assertIn("`--no-update-snapshot`", stdout)
        self.assertEqual((self.root / "snapshot.json").read_bytes(), before)

    def test_demote_without_snapshot_demotes_nobody_and_creates_baseline(self):
        self.database.write_text(
            dumps({"$schema": "x", "file_info": {}, "players": [player("[U:1:500]", ["cheater"])]}),
            encoding="utf-8",
        )
        code, stdout, _ = self.run_cli("--source", str(self.source), "--demote")
        self.assertEqual(code, 0)
        players = json.loads(self.database.read_text(encoding="utf-8"))["players"]
        self.assertEqual(players[0]["attributes"], ["cheater"])
        self.assertIn("Demotion: **skipped", stdout)
        # This run creates the baseline. The next run can then prove removals
        # against that snapshot.
        snapshot = json.loads((self.root / "snapshot.json").read_text(encoding="utf-8"))
        self.assertEqual(len(snapshot["players"]), 2)

    def test_mass_disappearance_upstream_skips_demotion(self):
        self.database.write_text(
            dumps({"$schema": "x", "file_info": {}, "players": [player("[U:1:400]", ["cheater"])]}),
            encoding="utf-8",
        )
        snapshot_fixture = self.write_snapshot_fixture(*[hackerpolice_entry(f"[U:1:{n}]") for n in range(400, 461)])
        snapshot_before = snapshot_fixture.read_bytes()
        code, stdout, _ = self.run_cli("--source", str(self.source), "--demote")
        self.assertEqual(code, 0)
        players = json.loads(self.database.read_text(encoding="utf-8"))["players"]
        self.assertEqual(players[0]["attributes"], ["cheater"])
        self.assertIn("candidate removals exceed the mass-demotion safety thresholds", stdout)
        # Do not advance the snapshot past unapplied removals; they would no
        # longer be available as demotion candidates.
        self.assertEqual(snapshot_fixture.read_bytes(), snapshot_before)

    def test_allow_mass_demotion_forces_the_demotion(self):
        self.database.write_text(
            dumps({"$schema": "x", "file_info": {}, "players": [player("[U:1:400]", ["cheater"])]}),
            encoding="utf-8",
        )
        self.write_snapshot_fixture(*[hackerpolice_entry(f"[U:1:{n}]") for n in range(400, 461)])
        code, stdout, _ = self.run_cli("--source", str(self.source), "--demote", "--allow-mass-demotion")
        self.assertEqual(code, 0)
        self.assertNotIn("candidate removals exceed the mass-demotion safety thresholds", stdout)
        self.assertEqual(json.loads(self.database.read_text(encoding="utf-8"))["players"], [])

    def test_empty_upstream_list_is_an_error_and_writes_nothing(self):
        empty = self.root / "empty.json"
        empty.write_text(dumps({"$schema": "x", "file_info": {}, "players": []}), encoding="utf-8")
        snapshot_fixture = self.write_snapshot_fixture(hackerpolice_entry("[U:1:100]"))
        snapshot_before, database_before = snapshot_fixture.read_bytes(), self.database.read_bytes()
        code, _, stderr = self.run_cli("--source", str(empty), "--demote")
        self.assertEqual(code, 2)
        self.assertIn("no usable SteamIDs", stderr)
        self.assertEqual(snapshot_fixture.read_bytes(), snapshot_before)
        self.assertEqual(self.database.read_bytes(), database_before)

    def test_snapshot_is_refreshed_in_the_same_run_as_a_demotion(self):
        self.database.write_text(
            dumps({"$schema": "x", "file_info": {}, "players": [player("[U:1:400]", ["cheater"])]}),
            encoding="utf-8",
        )
        self.write_snapshot_fixture(hackerpolice_entry("[U:1:400]"))
        code, _, _ = self.run_cli("--source", str(self.source), "--demote")
        self.assertEqual(code, 0)
        snapshot_ids = {
            p["steamid"] for p in json.loads((self.root / "snapshot.json").read_text(encoding="utf-8"))["players"]
        }
        self.assertEqual(snapshot_ids, {"[U:1:100]", "[U:1:200]"})
        # The next run sees the current list as its baseline and makes no changes.
        code, stdout, _ = self.run_cli("--source", str(self.source), "--demote")
        self.assertEqual(code, 0)
        self.assertIn("No changes", stdout)

    def test_snapshot_is_an_exact_byte_for_byte_copy_of_the_source(self):
        """Preserve both unusual JSON formatting and byte-level markers verbatim."""
        document = {"$schema": "x", "file_info": {}, "players": [hackerpolice_entry("[U:1:100]")]}
        raw_cases = (
            (
                "spacing-and-unicode",
                (
                    '{ "players": [ { "steamid": "[U:1:100]", "attributes": ["cheater"],'
                    ' "last_seen": {"player_name": "німий", "time": 1} } ],'
                    ' "file_info": {"title": "t"}, "$schema": "x" }'
                ).encode(),
            ),
            (
                "bom-crlf-and-unicode",
                b"\xef\xbb\xbf"
                + json.dumps(document, ensure_ascii=False, indent=2).replace("\n", "\r\n").encode("utf-8"),
            ),
        )
        for name, raw in raw_cases:
            with self.subTest(case=name):
                source = self.root / f"{name}.json"
                source.write_bytes(raw)
                code, _, _ = self.run_cli("--source", str(source), "--demote")
                self.assertEqual(code, 0)
                self.assertEqual((self.root / "snapshot.json").read_bytes(), raw)

    def test_the_removed_flag_is_rejected_by_the_parser(self):
        """Keep the unsupported ``--include-proof`` option rejected.

        The sync must not copy upstream proof values into the database.
        Rejecting this flag prevents a workflow from requesting that behavior.
        """
        with (
            contextlib.redirect_stderr(io.StringIO()) as err,
            self.assertRaises(SystemExit) as caught,
        ):
            main(
                [
                    "--database",
                    str(self.database),
                    "--snapshot",
                    str(self.root / "snapshot.json"),
                    "--source",
                    str(self.source),
                    "--include-proof",
                ]
            )
        self.assertEqual(caught.exception.code, 2)
        self.assertIn("unrecognized arguments: --include-proof", err.getvalue())

    def test_github_outputs(self):
        output_file = self.root / "github_output"
        output_file.write_text("", encoding="utf-8")
        code, _, _ = self.run_cli("--source", str(self.source), env={"GITHUB_OUTPUT": str(output_file)})
        self.assertEqual(code, 0)
        lines = output_file.read_text(encoding="utf-8").splitlines()
        self.assertIn("changed=true", lines)
        self.assertIn("count=2", lines)
        self.assertIn("modified=true", lines)
        self.assertIn("snapshot_added=2", lines)
        self.assertIn("snapshot_removed=0", lines)

    def test_concurrent_runs_never_corrupt_the_files(self):
        # Run four processes against the same inputs, then check their exit codes,
        # the final database entry and snapshot bytes, and temporary-file cleanup.
        # This does not observe intermediate states or test concurrent runs with
        # different source data.
        script = Path(__file__).resolve().parents[1] / "scripts" / "sync_vorobey_hackerpolice.py"
        argv = [
            sys.executable,
            str(script),
            "--database",
            str(self.database),
            "--snapshot",
            str(self.root / "snapshot.json"),
            "--source",
            str(self.source),
        ]
        processes = [subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) for _ in range(4)]
        for process in processes:
            self.assertEqual(process.wait(), 0)
        players = {
            p["steamid"]: p["attributes"] for p in json.loads(self.database.read_text(encoding="utf-8"))["players"]
        }
        self.assertEqual(players["[U:1:100]"], ["cheater"])
        # Preserve the byte-for-byte snapshot and leave no temporary files behind.
        self.assertEqual((self.root / "snapshot.json").read_bytes(), self.source.read_bytes())
        self.assertEqual(list(self.root.glob(".*.tmp")), [])

    def test_corrupted_files_never_crash(self):
        # Randomly corrupt the database, source, and snapshot; each run must exit
        # cleanly with status 0 or 2, never with an uncaught exception.
        rng = random.Random(99)
        db_bytes = self.database.read_bytes()
        src_bytes = self.source.read_bytes()

        def mutate(data):
            blob = bytearray(data)
            for _ in range(rng.randint(1, 40)):
                blob[rng.randrange(len(blob))] = rng.randrange(256)
            if rng.random() < 0.5:
                blob = blob[: rng.randrange(len(blob))]
            return bytes(blob)

        for _ in range(60):
            self.database.write_bytes(mutate(db_bytes))
            self.source.write_bytes(mutate(src_bytes))
            (self.root / "snapshot.json").write_bytes(mutate(src_bytes))
            code, _, _ = self.run_cli("--source", str(self.source), "--demote", "--dry-run")
            self.assertIn(code, (0, 2))

    def test_ascii_stdout_cannot_crash_the_report(self):
        # Regression: ASCII or legacy-codepage stdout (for example,
        # PYTHONIOENCODING=ascii) previously raised UnicodeEncodeError when printing
        # arrows and non-ASCII names in the report.
        self.write_snapshot_fixture(hackerpolice_entry("[U:1:100]"))
        raw = io.BytesIO()
        stdout = io.TextIOWrapper(raw, encoding="ascii")
        argv = [
            "--database",
            str(self.database),
            "--snapshot",
            str(self.root / "snapshot.json"),
            "--source",
            str(self.source),
        ]
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(io.StringIO()):
            code = main(argv)
        stdout.flush()
        self.assertEqual(code, 0)
        self.assertIn("→", raw.getvalue().decode("utf-8"))

    def test_undecodable_source_is_refused_without_a_traceback(self):
        """A source with an undecodable byte is a clean refusal, not a crash."""
        code, _, stderr = self.run_cli("--source", "https://host.invalid/?token=\udcff")
        self.assertEqual(code, 2)
        self.assertIn("token=REDACTED", stderr)
        self.assertNotIn("Traceback", stderr)

    def test_hand_appended_entry_is_resorted_and_reported(self):
        """A file out of SteamID order is normalized without any tag changing.

        The old behavior said "No database changes" while rewriting the file,
        so a reviewer saw a diff with a body denying it.
        """
        self.database.write_text(
            dumps(
                {
                    "$schema": "x",
                    "file_info": {},
                    "players": [
                        player("[U:1:900]", ["cheater"]),  # This entry was appended manually and is out of order.
                        player("[U:1:100]", ["cheater"]),
                    ],
                }
            ),
            encoding="utf-8",
        )
        code, stdout, stderr = self.run_cli("--source", str(self.source), "--demote")
        self.assertEqual(code, 0)

        self.assertEqual(
            [entry["steamid"] for entry in json.loads(self.database.read_text(encoding="utf-8"))["players"]],
            ["[U:1:100]", "[U:1:900]"],
        )
        self.assertIn("**No promotions or demotions** (the database file was normalized", stdout)
        self.assertIn("no tag changes: the file was normalized", stderr)
        self.assertNotIn("No changes.", stderr)

    def test_dry_run_preserves_snapshot_contents(self):
        """The earlier dry-run test covers database contents; this covers snapshot."""
        snapshot = self.write_snapshot_fixture(hackerpolice_entry("[U:1:999]"))
        before = snapshot.read_bytes()
        code, _, stderr = self.run_cli(
            "--source", str(self.source), "--snapshot", str(snapshot), "--demote", "--dry-run"
        )
        self.assertEqual(code, 0)
        self.assertEqual(snapshot.read_bytes(), before)
        self.assertIn(f"Would update snapshot {snapshot}", stderr)

    def test_log_reports_no_changes_and_snapshot_updates_exactly_once(self):
        snapshot = self.write_snapshot_fixture(hackerpolice_entry("[U:1:999]"))
        first = self.run_cli("--source", str(self.source), "--snapshot", str(snapshot), "--demote")
        self.assertEqual(first[0], 0)
        self.assertIn(f"Updated snapshot {snapshot}", first[2])
        second = self.run_cli("--source", str(self.source), "--snapshot", str(snapshot), "--demote")
        self.assertEqual(second[0], 0)
        self.assertIn("No database changes: nothing to update.", second[2])
        self.assertNotIn("Updated snapshot", second[2])

    def test_the_no_change_log_line_names_the_database(self):
        """A snapshot-only run writes a file, but makes no player changes.

        A bare "No changes: nothing to update." then contradicts both the
        report ("No database changes (snapshot refresh only)") and the
        ``Updated snapshot …`` line that follows it. The upstream entry here
        is not in the database, so nothing is promoted and only the snapshot
        changes.
        """
        source = self.root / "unrelated-upstream.json"
        source.write_text(dumps({"players": [hackerpolice_entry("[U:1:12345]")]}), encoding="utf-8")
        snapshot = self.write_snapshot_fixture()
        code, stdout, stderr = self.run_cli("--source", str(source), "--snapshot", str(snapshot))
        self.assertEqual(code, 0)
        self.assertIn("**No database changes** (snapshot refresh only).", stdout)
        self.assertIn("No database changes: nothing to update.", stderr)
        self.assertIn(f"Updated snapshot {snapshot}", stderr)
        self.assertNotIn("No changes: nothing to update.", stderr)

    def test_quiet_prints_only_the_report(self):
        code, stdout, stderr = self.run_cli("--source", str(self.source), "--dry-run", "-q")
        self.assertEqual(code, 0)
        self.assertIn("## Vorobey hackerpolice sync", stdout)
        self.assertEqual(stderr.strip(), "")

    def test_verbose_reports_each_source_it_tries(self):
        """Verbose mode logs source attempts; default mode omits those records."""
        code, _, verbose = self.run_cli("--source", str(self.source), "--dry-run", "-v")
        self.assertEqual(code, 0)
        self.assertIn("Trying source", verbose)
        self.assertIn("from disk", verbose)
        code, _, plain = self.run_cli("--source", str(self.source), "--dry-run")
        self.assertEqual(code, 0)
        self.assertNotIn("Trying source", plain)

    def test_verbose_logs_the_index_and_the_diff(self):
        code, _, stderr = self.run_cli("--source", str(self.source), "--dry-run", "-v")
        self.assertEqual(code, 0)
        self.assertIn("Indexed 2 Vorobey hackerpolice SteamIDs", stderr)

    def test_a_database_problem_reaches_the_run_report(self):
        """Pass database validation warnings into the report.

        The workflow attempts to append an existing report to the job summary
        and uses it as a pull-request body when one is opened. Rendering is
        tested separately; this test covers the CLI data flow.
        """
        self.database.write_text(
            dumps(
                {
                    "$schema": "x",
                    "file_info": {"authors": ["test"], "title": "test"},
                    "players": [player("[U:1:100]", ["cheater", "suspicious"])],
                }
            ),
            encoding="utf-8",
        )
        code, report, _ = self.run_cli("--source", str(self.source), "--dry-run")
        self.assertEqual(code, 0)
        self.assertIn("[!WARNING]", report)
        self.assertIn("1 problem found in", report)
        self.assertIn("is marked both 'cheater' and 'suspicious'", report)

    def test_a_clean_database_adds_no_warning_section(self):
        code, report, _ = self.run_cli("--source", str(self.source), "--dry-run")
        self.assertEqual(code, 0)
        self.assertNotIn("[!WARNING]", report)

    def test_the_count_includes_problems_folded_into_one_warning(self):
        """The report counts every entry represented by a grouped warning.

        ``validate()`` groups all ``cheater`` + ``suspicious`` entries into a
        single message and records the additional entries as folded problems,
        even when the warning lists only a capped sample of their IDs.
        The report must use ``warning_count``, not the one-item warning list,
        or it would under-report the total.
        """
        problem_count = playerlist_module.MAX_VALIDATION_MESSAGES + 1
        self.database.write_text(
            dumps(
                {
                    "$schema": "x",
                    "file_info": {"authors": ["test"], "title": "test"},
                    "players": [player(f"[U:1:{n + 1}]", ["cheater", "suspicious"]) for n in range(problem_count)],
                }
            ),
            encoding="utf-8",
        )
        code, report, _ = self.run_cli("--source", str(self.source), "--dry-run")
        self.assertEqual(code, 0)
        self.assertIn(f"{problem_count} problems found in", report)

    def test_report_overflow_counts_hidden_grouped_problems(self):
        """The CLI carries each warning's problem weight through to the report cap."""
        warning_count = report_module.MAX_DATABASE_WARNINGS
        players = [player(f"[U:1:{n + 1}]", [f"unknown-{n}"]) for n in range(warning_count)]
        players.extend(player(f"[U:1:{warning_count + n + 1}]", ["cheater", "suspicious"]) for n in range(3))
        self.database.write_text(
            dumps(
                {
                    "$schema": "x",
                    "file_info": {"authors": ["test"], "title": "test"},
                    "players": players,
                }
            ),
            encoding="utf-8",
        )
        code, report, _ = self.run_cli("--source", str(self.source), "--dry-run")
        self.assertEqual(code, 0)
        self.assertIn(f"{warning_count + 3} problems found in", report)
        self.assertIn("...and 3 more", report)
        self.assertNotIn("...and 1 more", report)
        self.assertNotIn("are marked both 'cheater' and 'suspicious'", report)

    def test_a_count_of_one_reads_as_one(self):
        """Use singular nouns when a log message reports one item.

        These log lines previously embedded plural nouns in their format
        strings, producing messages such as ``1 SteamIDs``. The assertions pin
        the wording maintainers see in the Actions log.
        """
        single = self.root / "one.json"
        single.write_text(
            dumps({"$schema": "x", "file_info": {}, "players": [hackerpolice_entry("[U:1:100]")]}),
            encoding="utf-8",
        )
        snapshot = self.write_snapshot_fixture(
            hackerpolice_entry("[U:1:100]"),
            hackerpolice_entry("[U:1:200]"),
        )
        code, _, stderr = self.run_cli(
            "--source", str(single), "--snapshot", str(snapshot), "--demote", "--dry-run", "-v"
        )
        self.assertEqual(code, 0)
        self.assertIn("Indexed 1 Vorobey hackerpolice SteamID (0 unusable).", stderr)
        self.assertIn("1 SteamID removed upstream since the snapshot (2 SteamIDs).", stderr)
        self.assertIn("0 SteamIDs added, 1 removed (2 -> 1 SteamID).", stderr)
        self.assertNotIn("1 SteamIDs", stderr)

        # The added count needs its own run: it was 0 above, which is plural
        # either way and so cannot tell a fixed noun from a counted one.
        one_behind = self.write_snapshot_fixture(hackerpolice_entry("[U:1:100]"))
        code, _, stderr = self.run_cli("--source", str(self.source), "--snapshot", str(one_behind), "--dry-run", "-v")
        self.assertEqual(code, 0)
        self.assertIn("1 SteamID added, 0 removed (1 -> 2 SteamIDs).", stderr)
        self.assertNotIn("1 SteamIDs", stderr)

    def test_snapshot_must_not_be_the_database(self):
        code, _, stderr = self.run_cli("--snapshot", str(self.database))
        self.assertEqual(code, 2)
        self.assertIn("--snapshot and --database must be different files", stderr)

    def test_load_index_still_refuses_an_empty_index(self):
        """Keep ``_load_index``'s nonempty-index guard as defense in depth.

        The source loader normally selects only documents with usable IDs.
        This test bypasses that filter to verify the CLI rejects an empty index.
        """
        with (
            mock.patch.object(sync_module, "load_first_available_raw", return_value=({"players": []}, "src", b"{}")),
            self.assertRaises(SyncError) as caught,
        ):
            sync_module._load_index(SimpleNamespace(source=["x"]))
        self.assertIn("no usable SteamIDs", str(caught.exception))

    def test_failed_or_interrupted_writes_leave_no_temp_file(self):
        """Both ordinary I/O errors and cancellation preserve the original file."""
        cases = (("interrupted", KeyboardInterrupt()), ("disk error", OSError("disk full")))
        for name, failure in cases:
            with self.subTest(kind=name), tempfile.TemporaryDirectory() as tmp:
                target = Path(tmp) / "playerlist.json"
                target.write_text("original\n", encoding="utf-8")
                with mock.patch("os.fsync", side_effect=failure), self.assertRaises(type(failure)):
                    sync_module._atomic_write_bytes(target, b"new\n")
                self.assertEqual(target.read_text(encoding="utf-8"), "original\n")
                self.assertEqual(os.listdir(tmp), ["playerlist.json"])

    def test_http_source_schemes_are_refused_as_clean_errors(self):
        """Reject HTTP case-insensitively instead of treating uppercase as a path."""
        for source in ("http://example.invalid/list.json", "HTTP://example.invalid/list.json"):
            with self.subTest(source=source):
                code, _, stderr = self.run_cli("--source", source)
                self.assertEqual(code, 2)
                self.assertIn("refusing to fetch a non-HTTPS URL", stderr)
                self.assertNotIn("cannot read", stderr)
                self.assertNotIn("Traceback", stderr)

    def test_unwritable_report_path_is_a_clean_error(self):
        report_dir = self.root / "report-dir"
        report_dir.mkdir()
        code, _, stderr = self.run_cli("--source", str(self.source), "--report", str(report_dir))
        self.assertEqual(code, 2)
        self.assertIn("cannot write report", stderr)
        # A report-write failure must occur before any database update.
        self.assertNotIn("cheater", self.database.read_text(encoding="utf-8"))

    def test_invalid_database_is_refused_before_anything_is_written(self):
        self.database.write_text(
            dumps({"players": [player("[U:1:100]", ["cheater"]), player("[U:1:100]", ["cheater"])]}),
            encoding="utf-8",
        )
        before = self.database.read_text(encoding="utf-8")
        code, _, stderr = self.run_cli("--source", str(self.source))
        self.assertEqual(code, 2)
        self.assertIn("not a usable playerlist", stderr)
        self.assertIn("duplicate steamid", stderr)
        self.assertEqual(self.database.read_text(encoding="utf-8"), before)

    def test_input_error_precedes_post_sync_validation(self):
        """Pin the input-specific error and its singular/plural problem count.

        A separate validation check runs after sync. Removing the input check
        would still stop the run with exit code 2, but the later message would
        say "the synced playerlist is invalid," implying that the bot created
        the problem instead of finding it in the input. Pin the input-specific
        message and its singular/plural count.
        """
        for bad_ids, expected in (
            (["NOT-A-STEAMID"], "has 1 problem; nothing was written"),
            (["NOT-A-STEAMID", "ALSO-BAD"], "has 2 problems; nothing was written"),
        ):
            with self.subTest(problems=len(bad_ids)):
                players = [player(bad, ["cheater"]) for bad in bad_ids]
                players.append(player("[U:1:100]", ["suspicious"]))
                self.database.write_text(dumps({"$schema": "x", "file_info": {}, "players": players}), encoding="utf-8")
                before = self.database.read_text(encoding="utf-8")
                code, _, stderr = self.run_cli("--source", str(self.source))
                self.assertEqual(code, 2)
                self.assertIn(expected, stderr)
                # The outbound check must not be the one that speaks here.
                self.assertNotIn("the synced playerlist is invalid", stderr)
                self.assertEqual(self.database.read_text(encoding="utf-8"), before)

    def test_unknown_attribute_warns_but_does_not_block(self):
        self.database.write_text(
            dumps({"players": [player("[U:1:100]", ["suspicious", "futuretag"])]}), encoding="utf-8"
        )
        code, _, stderr = self.run_cli("--source", str(self.source), "--dry-run")
        self.assertEqual(code, 0)
        self.assertIn("unknown attribute", stderr)

    def test_unexpected_os_error_does_not_echo_a_hostile_filename(self):
        error = OSError(5, "disk full", "bad\n\x1b[31m-secret.txt")
        stderr = io.StringIO()
        with (
            mock.patch("sync_vorobey_hackerpolice.run", side_effect=error),
            contextlib.redirect_stderr(stderr),
        ):
            code = main(["--source", str(self.source)])
        message = stderr.getvalue()
        self.assertEqual(code, 2)
        self.assertIn("error: disk full", message)
        self.assertNotIn("secret.txt", message)
        self.assertNotIn("\x1b", message)
        self.assertEqual(message.strip().count("\n"), 0)

    def test_os_error_without_strerror_does_not_echo_filename(self):
        error = OSError(5, None, "bad\naccess_token=SECRET")
        stderr = io.StringIO()
        with (
            mock.patch("sync_vorobey_hackerpolice.run", side_effect=error),
            contextlib.redirect_stderr(stderr),
        ):
            code = main(["--source", str(self.source)])
        message = stderr.getvalue()
        self.assertEqual(code, 2)
        self.assertIn("error: Input/output error", message)
        self.assertNotIn("SECRET", message)
        self.assertNotIn("access_token", message)
        self.assertNotIn("bad", message)
        self.assertEqual(message.strip().count("\n"), 0)

    def test_source_must_not_be_the_database(self):
        code, _, stderr = self.run_cli("--source", str(self.database))
        self.assertEqual(code, 2)
        self.assertIn("--source must not be the same file as --database", stderr)

    def test_source_must_not_be_the_snapshot(self):
        """Reject snapshot aliases even when a URL precedes the local source.

        Comparing a baseline with itself hides upstream removals. Repeated
        ``--source`` options declare fallbacks, so the guard must inspect local
        paths after a URL as well as the first source.
        """
        snapshot = self.write_snapshot_fixture(hackerpolice_entry("[U:1:300]"))
        before = snapshot.read_bytes()
        for prefix in ((), ("--source", "https://example.invalid/list.json")):
            with self.subTest(preceding_url=bool(prefix)):
                code, _, stderr = self.run_cli(*prefix, "--source", str(snapshot), "--snapshot", str(snapshot))
                self.assertEqual(code, 2)
                self.assertIn("--source must not be the same file as --snapshot", stderr)
                self.assertEqual(snapshot.read_bytes(), before)

    def test_a_broken_snapshot_is_not_reported_as_a_broken_upstream_list(self):
        """Name the snapshot when its JSON has an invalid playerlist shape.

        A snapshot validation error must not be reported as an error in the upstream
        list, which may be valid.
        """
        broken = self.root / "snapshot.json"
        broken.write_text('{"$schema": "x"}', encoding="utf-8")  # Valid JSON with an invalid playerlist shape.
        # Use a local source to avoid a slow live fetch in offline tests. A
        # broken local baseline should fail before even trying that source.
        with mock.patch.object(
            sync_module, "_load_index", side_effect=AssertionError("must not fetch with a corrupt snapshot")
        ) as load_index:
            code, _, stderr = self.run_cli("--source", str(self.source))
        load_index.assert_not_called()
        self.assertEqual(code, 2)
        self.assertIn(f"the previous snapshot {broken}", stderr)
        self.assertNotIn("the Vorobey hackerpolice list has no", stderr)

    def test_a_snapshot_in_a_missing_directory_is_refused_by_name(self):
        """A missing snapshot directory must be reported, not created.

        The writer previously created any missing output directory. A
        misspelled ``--snapshot`` path could therefore produce a new baseline
        that no longer contained IDs pending removal from the old snapshot.
        Those entries would remain locally, although later removals from the
        new baseline could still be detected. The ``--source``/``--snapshot``
        alias check prevents the separate case where comparing a source with
        itself produces no removals.
        """
        missing = self.root / "typo" / "snapshot.json"
        code, _, stderr = self.run_cli("--snapshot", str(missing))
        self.assertEqual(code, 2)
        self.assertIn(f"--snapshot directory does not exist: {missing.parent}", stderr)
        self.assertFalse(missing.parent.exists())  # The missing output directory must not be created.

    def test_a_missing_output_directory_cannot_inject_a_log_line(self):
        hostile = self.root / ("bad\n\x1b[31m" + "x" * 100) / "report.md"
        code, _, stderr = self.run_cli("--report", str(hostile))
        self.assertEqual(code, 2)
        self.assertNotIn("\x1b", stderr)
        self.assertEqual(stderr.strip().count("\n"), 0)
        self.assertIn("bad\\n\\x1b[31m", stderr)
        self.assertLess(len(stderr.strip()), 300)

    def test_a_report_in_a_missing_directory_is_refused_by_name(self):
        missing = self.root / "typo" / "report.md"
        code, _, stderr = self.run_cli("--report", str(missing))
        self.assertEqual(code, 2)
        self.assertIn(f"--report directory does not exist: {missing.parent}", stderr)
        self.assertFalse(missing.parent.exists())
        self.assertEqual(
            [p.name for p in self.root.iterdir() if ".tmp" in p.name], []
        )  # Refuse before creating any output files.

    def test_report_output_has_exactly_one_trailing_newline(self):
        """Pin both outcomes of the CLI's conditional final-newline fallback.

        The renderer normally ends reports with a newline, but its final
        byte-budget truncation can omit it. The CLI adds a newline when absent
        and leaves an existing trailing newline unchanged. Conditional
        expressions do not create coverage branch arcs, so assert both cases
        through the written bytes.
        """
        cases = (
            ("missing", "no newline here", "no newline here\n"),
            ("present", "ends already\n", "ends already\n"),
        )
        for label, rendered, expected in cases:
            with self.subTest(newline=label):
                report_path = self.root / f"report-{label}.md"
                with mock.patch.object(sync_module, "render_report", return_value=rendered):
                    code, _, _ = self.run_cli("--source", str(self.source), "--report", str(report_path))
                self.assertEqual(code, 0)
                self.assertEqual(report_path.read_text(encoding="utf-8"), expected)

    def test_missing_database_is_an_error(self):
        self.database.unlink()
        code, _, stderr = self.run_cli("--source", str(self.source))
        self.assertEqual(code, 2)
        self.assertIn("cannot read", stderr)

    def test_invalid_json_is_an_error(self):
        self.database.write_text("{nope", encoding="utf-8")
        code, _, stderr = self.run_cli("--source", str(self.source))
        self.assertEqual(code, 2)
        self.assertIn("not valid JSON", stderr)

    def test_report_path_must_not_alias_the_database(self):
        # Regression: the report is written before the database; an aliased path
        # could overwrite the database, including during a dry run.
        original = self.database.read_text(encoding="utf-8")
        for extra in (("--report", str(self.database)), ("--report", str(self.database), "--dry-run")):
            code, _, stderr = self.run_cli("--source", str(self.source), *extra)
            self.assertEqual(code, 2)
            self.assertIn("--report must not be the same file", stderr)
            self.assertEqual(self.database.read_text(encoding="utf-8"), original)

    def test_report_path_must_not_alias_the_snapshot_or_a_local_source(self):
        snapshot_fixture = self.write_snapshot_fixture(hackerpolice_entry("[U:1:100]"))
        for target in (snapshot_fixture, self.source):
            code, _, stderr = self.run_cli("--source", str(self.source), "--report", str(target))
            self.assertEqual(code, 2)
            self.assertIn("--report must not be the same file", stderr)

    def test_non_utf8_database_is_a_clean_error_not_a_traceback(self):
        self.database.write_bytes(b"\xff\xfe{")
        code, _, stderr = self.run_cli("--source", str(self.source))
        self.assertEqual(code, 2)
        self.assertIn("cannot read", stderr)
        self.assertNotIn("Traceback", stderr)

    def test_all_sources_failing_is_an_error(self):
        code, _, stderr = self.run_cli("--source", str(self.root / "missing.json"), "--dry-run")
        self.assertEqual(code, 2)
        self.assertIn("cannot load the Vorobey hackerpolice list", stderr)

    def test_source_fallback_uses_the_next_candidate(self):
        code, stdout, _ = self.run_cli(
            "--source", str(self.root / "missing.json"), "--source", str(self.source), "--dry-run"
        )
        self.assertEqual(code, 0)
        self.assertIn("2 entries promoted", stdout)


class UnpublishableJsonTests(TempDirTestCase):
    """Reject JSON that cannot be safely rewritten by the sync tool.

    Python's JSON parser accepts NaN/Infinity, which are not valid JSON, and
    silently retains the last value for a duplicate key. Rewriting such input
    would fail during serialization or discard earlier field values. Refuse it
    before any file is written.
    """

    UPSTREAM = '{"players":[{"steamid":"[U:1:100]","attributes":["cheater"]}]}'

    def setUp(self):
        super().setUp()
        self.database = dumps({"players": [player("[U:1:100]", ["suspicious"])]})

    def write(self, name, body):
        (self.root / name).write_text(body, encoding="utf-8")

    def read(self, name):
        return (self.root / name).read_text(encoding="utf-8")

    def run_cli(self):
        """Run the real entry point with the temporary directory as cwd.

        These cases all end in a refusal, so the CLI writes its diagnostic to
        stderr. Capture it: the assertion is the exit code, and an unread
        message on the runner's console is noise, not evidence.
        """
        previous = os.getcwd()
        os.chdir(self.root)
        try:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                return sync_module.main(
                    ["--database", "db.json", "--source", "up.json", "--snapshot", "snap.json", "-q"]
                )
        finally:
            os.chdir(previous)

    def assert_refused(self, *, database, upstream, snapshot=None):
        self.write("db.json", database)
        self.write("up.json", upstream)
        if snapshot is not None:
            self.write("snap.json", snapshot)
        self.assertEqual(self.run_cli(), 2)
        self.assertEqual(self.read("db.json"), database)  # The rejected database must not be rewritten.
        if snapshot is None:
            self.assertFalse((self.root / "snap.json").exists())
        else:
            self.assertEqual(self.read("snap.json"), snapshot)

    def test_lossy_database_number_does_not_change_an_existing_snapshot(self):
        database = '{"players": [], "extra": 1e-999}'
        self.assert_refused(database=database, upstream=self.UPSTREAM, snapshot=self.UPSTREAM)

    def test_unpublishable_database_json_is_refused_without_writing(self):
        """Reject parser extensions and duplicate keys before touching outputs."""
        cases = (
            (
                "number overflows to infinity",
                '{"players":[{"steamid":"[U:1:100]","attributes":["suspicious"],"last_seen":{"time":1e999}}]}',
            ),
            (
                "number underflows to zero",
                '{"players":[{"steamid":"[U:1:100]","attributes":["suspicious"],"extra":1e-999}]}',
            ),
            (
                "number loses precision",
                '{"players":[{"steamid":"[U:1:100]","attributes":["suspicious"],"extra":1.0000000000000000001}]}',
            ),
            (
                "NaN constant",
                '{"players":[{"steamid":"[U:1:100]","attributes":["suspicious"],"last_seen":{"time":NaN}}]}',
            ),
            (
                "duplicate database players key",
                '{"players":[{"steamid":"[U:1:100]","attributes":["suspicious"]}],"players":[]}',
            ),
        )
        for name, database in cases:
            with self.subTest(case=name):
                self.assert_refused(database=database, upstream=self.UPSTREAM)

    def test_unpublishable_upstream_json_is_refused_without_writing(self):
        cases = (
            (
                "Infinity constant",
                '{"players":[{"steamid":"[U:1:100]","attributes":["cheater"],"x":Infinity}]}',
            ),
            (
                "duplicate upstream players key",
                '{"players":[{"steamid":"[U:1:100]"}],"players":[{"steamid":"[U:1:200]"}]}',
            ),
        )
        for name, upstream in cases:
            with self.subTest(case=name):
                self.assert_refused(database=self.database, upstream=upstream)

    def test_duplicate_key_in_the_snapshot_is_refused(self):
        self.assert_refused(
            database=self.database,
            upstream=self.UPSTREAM,
            snapshot='{"players":[],"players":[]}',
        )

    def test_the_refusal_names_the_problem(self):
        self.write("db.json", '{"players":[],"players":[]}')
        self.write("up.json", self.UPSTREAM)
        with mock.patch.object(sync_module.LOGGER, "error") as logged:
            self.run_cli()
        message = " ".join(str(call.args) for call in logged.call_args_list)
        self.assertIn("duplicate key", message)


class LifecycleTests(TempDirTestCase):
    """Exercise promotion, later demotions, closed-PR re-proposal, and convergence."""

    def setUp(self):
        super().setUp()
        (self.root / "snapshot").mkdir()
        self.db = self.root / "db.json"
        self.bak = self.root / "snapshot" / "snap.json"
        self.up = self.root / "upstream.json"

    def git(self, *args):
        subprocess.run(["git", *args], cwd=self.root, check=True, capture_output=True, text=True, encoding="utf-8")

    def write(self, path, players):
        path.write_text(dumps({"$schema": "x", "file_info": {}, "players": players}), encoding="utf-8")

    def run_bot(self):
        argv = ["--database", str(self.db), "--snapshot", str(self.bak), "--source", str(self.up), "--demote"]
        # Capture both streams: the progress log belongs in the test, not on the runner's console.
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
            code = main(argv)
        self.assertEqual(code, 0)
        return out.getvalue()

    def players(self):
        return {p["steamid"]: p for p in json.loads(self.db.read_text(encoding="utf-8"))["players"]}

    def test_full_lifecycle(self):
        auto = '[auto] automatically marked: Racist | reason: "slur"'
        self.write(
            self.db,
            [
                player("[U:1:100]", ["suspicious"]),
                player("[U:1:200]", ["cheater", "racist"], proof=["Silent Aim & ESP", auto]),
                player("[U:1:300]", ["cheater"]),
                player("[U:1:999]", ["cheater"]),  # This ID is outside the previous snapshot baseline.
            ],
        )
        self.write(
            self.up, [hackerpolice_entry("[U:1:100]"), hackerpolice_entry("[U:1:200]"), hackerpolice_entry("[U:1:300]")]
        )
        self.bak.write_bytes(self.up.read_bytes())
        self.git("init", "-q")
        self.git("config", "user.email", "t@t")
        self.git("config", "user.name", "t")
        self.git("add", "-A")
        self.git("commit", "-qm", "baseline")

        # Run 1 applies the promotion; commit its output to simulate an accepted PR.
        self.run_bot()
        self.assertEqual(self.players()["[U:1:100]"]["attributes"], ["cheater"])
        self.git("add", "-A")
        self.git("commit", "-qm", "sync 1")

        # After upstream removes IDs 200 and 300, discard the proposal as if its PR
        # were closed. The next run must propose the same demotions from the old baseline.
        self.write(self.up, [hackerpolice_entry("[U:1:100]")])
        out1 = self.run_bot()
        self.git("checkout", "--", "db.json", "snapshot/snap.json")
        out2 = self.run_bot()
        self.assertIn("2 entries demoted", out1)
        self.assertIn("2 entries demoted", out2)
        players = self.players()
        self.assertEqual(players["[U:1:200]"]["attributes"], ["racist"])
        self.assertEqual(players["[U:1:200]"]["proof"], [auto])
        self.assertNotIn("[U:1:300]", players)
        self.assertEqual(players["[U:1:999]"]["attributes"], ["cheater"])
        self.assertEqual(self.bak.read_bytes(), self.up.read_bytes())
        self.git("add", "-A")
        self.git("commit", "-qm", "sync 2")

        # After accepting the repeated proposal, the next run is a no-op and
        # the worktree is clean.
        self.assertIn("No changes", self.run_bot())
        status = subprocess.run(
            ["git", "status", "--porcelain"],
            cwd=self.root,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=True,
        ).stdout
        self.assertEqual(status, "")


class DocumentedLimitsTests(unittest.TestCase):
    """Pin the configured safety, display, and policy thresholds.

    Boundary tests exercise these limits, but some derive their fixtures from
    the constants. These assertions make the selected values explicit rather
    than checking only their comparative behavior.
    """

    def test_the_documented_report_limits(self):
        # Initial caps: 150 rows per change table and 300 removed-ID rows.
        # Tables can shrink further to fit the 60,000-byte report budget.
        self.assertEqual(report_module.MAX_CHANGE_TABLE_ROWS, 150)
        self.assertEqual(report_module.MAX_REMOVED_TABLE_ROWS, 300)
        self.assertEqual(report_module.MAX_REPORT_BYTES, 60_000)
        # Render 301 valid 10-digit account IDs through the 300-row cap. That
        # measures the longest canonical SteamID cells, all visible rows, the
        # table headings and its overflow note against the budget. At 300 rows
        # the table stays within 80% of the report cap, leaving room for the
        # rest of the report. A larger cap needs this margin re-measured against
        # the actual rendered output.
        widest_ids = tuple(
            f"[U:1:{1_000_000_000 + number}]" for number in range(report_module.MAX_REMOVED_TABLE_ROWS + 1)
        )
        table_bytes = len(
            "\n".join(
                report_module._render_removed_table(
                    widest_ids, report_module.MAX_REMOVED_TABLE_ROWS, sorted_prefix=None
                )
            ).encode("utf-8")
        )
        self.assertLessEqual(
            table_bytes,
            report_module.MAX_REPORT_BYTES * 4 // 5,
            "the removed-ID table must fit the budget with room for the rest of the report",
        )

    def test_the_display_caps(self):
        self.assertEqual(report_module.MAX_NAME_CHARS, 80)
        self.assertEqual(report_module.MAX_ATTRIBUTE_CHARS, 40)
        self.assertEqual(report_module.MAX_ATTRIBUTE_CELLS, 8)
        self.assertEqual(report_module.MAX_EVIDENCE_LINKS, 10)
        self.assertEqual(report_module.MAX_CLOSING_STEAMIDS, 150)
        self.assertEqual(playerlist_module.MAX_SHOWN_VALUE_CHARS, 120)
        self.assertEqual(playerlist_module.MAX_SHOWN_PATH_CHARS, 200)
        self.assertEqual(sources.MAX_URL_DISPLAY_CHARS, 2048)

    def test_the_read_and_fetch_limits(self):
        # Downloads are capped at 64 MiB, with a 30-second per-operation
        # timeout and up to three attempts. Database and snapshot files share
        # the 64 MiB size limit.
        self.assertEqual(playerlist_module.MAX_FILE_BYTES, 64 * 1024 * 1024)
        self.assertEqual(sources.MAX_SOURCE_BYTES, 64 * 1024 * 1024)
        self.assertEqual(sources._MAX_URL_PARSE_CHARS, 4_096)
        self.assertEqual(sources.FETCH_TIMEOUT_SECONDS, 30)
        self.assertEqual(sources.FETCH_ATTEMPTS, 3)
        self.assertEqual(sources.RETRY_BACKOFF_SECONDS, 2)

    def test_the_documented_guard_and_account_bounds(self):
        # Snapshot-relative threshold: more than 50 removals and more than 20% of the baseline.
        self.assertEqual(sync_module.MASS_DEMOTION_MIN_IDS, 50)
        self.assertEqual(sync_module.MASS_DEMOTION_MAX_FRACTION, 0.2)
        # The second, database-relative guard: when the snapshot is large, purging
        # every tracked cheater can stay under the snapshot-relative rule, so
        # this guard measures the local loss separately.
        self.assertEqual(sync_module.MASS_DEMOTION_MAX_DATABASE_FRACTION, 0.25)
        self.assertEqual(sync_module.MASS_DEMOTION_MIN_DATABASE_IDS, 5)
        # Steam account IDs are 32-bit; instance identifiers use 20 bits.
        self.assertEqual(playerlist_module.MAX_ACCOUNT_ID, 2**32)
        self.assertEqual(playerlist_module.MAX_STEAMID_INSTANCE, 2**20)

    def test_the_remaining_limits_that_no_other_test_pins(self):
        """Pin configured limits that boundary tests derive from constants.

        Related behavior tests may build boundary inputs from the same
        constants, so they do not independently verify each selected value.
        These assertions make the configured limits explicit for review.
        """
        # How much of a malformed file is explained before the list is cut off,
        # and how deep a diagnostic will decode to describe a nested value.
        self.assertEqual(playerlist_module.MAX_VALIDATION_MESSAGES, 100)
        self.assertEqual(playerlist_module._MAX_DIAGNOSTIC_DECODE_DEPTH, 8)
        # A SteamID64 string has 17 digits; account IDs need at most 10.
        # JSON integer tokens have a separate 4,300-digit parser ceiling.
        self.assertEqual(playerlist_module.MAX_ACCOUNT_ID_DIGITS, 10)
        self.assertEqual(playerlist_module.MAX_JSON_INT_DIGITS, 4_300)
        # Evidence shown per change, and the label naming the database.
        self.assertEqual(policy_module.MAX_EVIDENCE_LINK_CHARS, 500)
        self.assertEqual(report_module.MAX_DATABASE_LABEL_CHARS, 80)
        self.assertEqual(report_module._MAX_EVIDENCE_STATUS_CACHE, 20_000)
        # The removed-ID cap the shrink ladder reaches before it shrinks change
        # rows (later steps go lower), and the HTTP status the fetcher treats as
        # "slow down" rather than "give up".
        self.assertEqual(report_module._REMOVED_TABLE_FLOOR, 100)
        self.assertEqual(sources.TOO_MANY_REQUESTS, 429)
        # How many layers of encoding a nested URL is unwrapped through before
        # the redactor fails closed. Raising it costs time on hostile input.
        self.assertEqual(sources._MAX_NESTED_URL_DEPTH, 8)

    def test_the_list_lengths_that_decide_how_much_a_reader_sees(self):
        """Pin the reader-facing list limits reported in logs and summaries.

        The behavioral tests build inputs from these constants, so changing a
        limit can move both the generated output and its assertion together.
        These checks pin the configured values so changes to visible output
        receive review. They set how many details are shown; some also bound
        output work, so changes affect both presentation and resource limits.
        """
        # SteamIDs named in one contradiction warning, and problems listed in
        # the report's warning callout, before the rest become a count.
        self.assertEqual(playerlist_module.MAX_CONTRADICTION_IDS, 20)
        self.assertEqual(report_module.MAX_DATABASE_WARNINGS, 20)
        # Unusable upstream values quoted as examples, and the threshold for
        # showing a printable value verbatim rather than as an escaped preview.
        self.assertEqual(sources.MAX_SKIPPED_EXAMPLES, 5)
        self.assertEqual(sources.MAX_SKIPPED_EXAMPLES_CHARS, 60)
        # Bullet points inside the job-summary callout written when a run
        # stops. Exactly this many add no "...and N more" line.
        self.assertEqual(sync_module.MAX_SUMMARY_DETAILS, 20)

    def test_the_records_passed_between_stages_cannot_be_edited_in_place(self):
        """Prevent reassignment of fields on policy and report records.

        The report consumes ``Change`` records created by the policy and reuses
        ``RunInfo`` across renders. These assertions verify that frozen
        dataclasses reject field reassignment; they do not test deep immutability
        of values supplied by arbitrary callers.
        """
        change = policy_module.Change("[U:1:1]", "n", ("suspicious",), ("cheater",))
        with self.assertRaises(dataclasses.FrozenInstanceError):
            change.steamid = "[U:1:2]"  # type: ignore[misc]
        info = report_module.RunInfo(
            database_path=Path("playerlist.garou3299.json"),
            source="https://example.invalid/list.json",
            source_total=1,
            source_skipped=0,
            dry_run=False,
        )
        with self.assertRaises(dataclasses.FrozenInstanceError):
            info.dry_run = True  # type: ignore[misc]


class InterruptTests(unittest.TestCase):
    """Convert ``KeyboardInterrupt`` to exit status 130 and a one-line diagnostic."""

    def test_an_interrupt_is_reported_in_one_line_with_exit_130(self):
        stderr = io.StringIO()
        with mock.patch.object(sync_module, "run", side_effect=KeyboardInterrupt), contextlib.redirect_stderr(stderr):
            code = sync_module.main(["--database", "unused.json"])
        self.assertEqual(code, 130)
        self.assertEqual(stderr.getvalue().strip(), "interrupted.")
        self.assertNotIn("Traceback", stderr.getvalue())

    def test_the_process_exit_status_preserves_the_sigint_code(self):
        """The Python entry point must preserve the CLI's conventional SIGINT status."""
        root = Path(__file__).resolve().parents[1]
        code = (
            f"import sys; sys.path.insert(0, {str(root / 'scripts')!r})\n"
            "from unittest.mock import patch\n"
            "import sync_vorobey_hackerpolice as sync\n"
            "with patch.object(sync, 'run', side_effect=KeyboardInterrupt):\n"
            "    sys.exit(sync.main(['--database', 'unused.json']))\n"
        )
        result = subprocess.run(
            [sys.executable, "-c", code], cwd=root, capture_output=True, text=True, encoding="utf-8", timeout=30
        )
        self.assertEqual(result.returncode, 130, result.stderr)
        self.assertEqual(result.stderr.strip(), "interrupted.")
        self.assertEqual(result.stdout, "")


if __name__ == "__main__":
    unittest.main(verbosity=2)
