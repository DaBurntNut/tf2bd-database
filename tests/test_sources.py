"""Tests for the Vorobey hackerpolice list loading, fetch fallbacks and redaction."""

from __future__ import annotations

import base64
import dataclasses
import http.client
import io
import itertools
import json
import os
import random
import ssl
import subprocess
import sys
import tempfile
import unittest
import urllib.error
import urllib.parse
import urllib.request
from email.message import Message
from pathlib import Path
from unittest import mock

from _support import (
    SOURCE_API_URL,
    SOURCE_BODY,
    SOURCE_URL,
    _FakeResponse,
    hackerpolice_entry,
    index_of,
    observe_name_check_lengths,
    operator_error_text,
)

import playerlist as playerlist_module
import report as report_module
import sources
import sync_vorobey_hackerpolice as sync_module
from playerlist import (
    PlayerListError,
    dumps,
    load,
)
from policy import Change
from report import (
    RunInfo,
    render_report,
)
from sources import (
    MAX_SKIPPED_EXAMPLES,
    HackerpoliceIndex,
    SyncError,
    load_first_available_raw,
    load_snapshot,
)

# Seeded generator for the second-pass secrecy check. Each input is a recognized
# credential URL -- a scheme, a userinfo separator, a secret, an "@" or "%40"
# before the host, and a sensitive query or fragment -- with prose around it.
# The secret is always planted, so any appearance in the output is a leak.
REDACTION_FUZZ_SECRET = "FZSECRET"
REDACTION_FUZZ_SEED = 7
REDACTION_FUZZ_CASES = 3000


def seeded_credential_url(rng: random.Random) -> str:
    """Return one generated credential-bearing URL with the planted secret."""
    scheme = rng.choice(("https", "http", "ftp", "ftps", "sftp", "scp")) + rng.choice(("://", ":", "://"))
    user = rng.choice(("user", "u", "a.b", "tok%20en", "x")) + rng.choice((":", "%3A", "%3a"))
    user += REDACTION_FUZZ_SECRET + ("" if rng.random() < 0.6 else rng.choice(("1", "%41", "é")))
    host = rng.choice(("h.invalid", "example.invalid:21", "[::1]"))
    tail = rng.choice(
        (
            "/p",
            "/x/y",
            "",
            "/p?token={s}",
            "/p?a=b&token={s}",
            "/p#token={s}",
            "/p?password={s}&z=1",
            "/p?api_key={s}",
        )
    ).format(s=REDACTION_FUZZ_SECRET)
    url = scheme + user + rng.choice(("@", "%40", "%40")) + host + tail
    if rng.random() < 0.2:
        url = url.replace("@", rng.choice(("@@", "%40")), 1)
    prose = rng.choice(("", "see ", "Context: ", "(", '"', "note ", "\n"))
    end = rng.choice(("", ".", ")", " ok", "\n", "é"))
    return prose + url + end


class HackerpoliceIndexTests(unittest.TestCase):
    def test_build_indexes_canonical_steamids(self):
        index = index_of(hackerpolice_entry("[U:1:100]"), hackerpolice_entry("STEAM_0:0:250"))
        self.assertEqual(len(index.by_steamid), 2)
        self.assertEqual(index.total, 2)
        self.assertEqual(index.skipped, 0)
        self.assertIsNotNone(index.by_steamid.get("[U:1:500]"))
        self.assertIsNone(index.by_steamid.get("[U:1:999]"))

    def test_unusable_entries_are_skipped(self):
        index = index_of(hackerpolice_entry("nope"), "not a dict", hackerpolice_entry("[U:1:100]"))
        self.assertEqual(len(index.by_steamid), 1)
        self.assertEqual(index.skipped, 2)

    def test_the_title_date_shaped_substring_is_read_from_the_document(self):
        """The first ASCII YYYY-MM-DD-shaped substring in the title is reported.

        A refreshed snapshot keeps the source bytes verbatim, so the substring
        remains in the saved copy. The extractor does not require a fixed title
        format or verify that the numbers form a calendar date.
        """
        document = {
            "file_info": {"title": "vorobey-hackerpolice - 2026-11-22 15:10:00"},
            "players": [hackerpolice_entry("[U:1:100]")],
        }
        self.assertEqual(sources.HackerpoliceIndex.build(document).stamp, "2026-11-22")

    def test_a_document_without_a_date_shaped_substring_yields_no_stamp(self):
        """Missing fields, non-string titles and titles without YYYY-MM-DD yield "".

        The extractor searches only a string-valued ``file_info.title`` and
        returns an empty stamp when that field has no complete date-shaped
        substring; it does not infer a date from another field.
        """
        players = [hackerpolice_entry("[U:1:100]")]
        for name, file_info in (
            ("no file_info at all", None),
            ("file_info is not a mapping", "vorobey-hackerpolice"),
            ("no title key", {"description": "last updated 2026-11-22 15:10:00"}),
            ("title is not a string", {"title": 20261122}),
            ("title carries no date", {"title": "vorobey-hackerpolice"}),
            ("date is not a full date", {"title": "vorobey-hackerpolice - 2026-11"}),
        ):
            with self.subTest(name):
                document = {"players": players}
                if file_info is not None:
                    document["file_info"] = file_info
                self.assertEqual(sources.HackerpoliceIndex.build(document).stamp, "")

    def test_date_stamp_uses_ascii_shape_not_title_layout_or_calendar_validity(self):
        """Find an ASCII YYYY-MM-DD shape anywhere, without calendar validation."""
        cases = (
            ("reformatted title", "Updated list on 2026-11-22 (version 7)", "2026-11-22"),
            ("non-calendar date", "Last update: 2026-02-31", "2026-02-31"),
            ("non-ASCII digits", "Updated list on \u0662\u0660\u0662\u0666-\u0661\u0661-\u0662\u0662", ""),
        )
        for name, title, expected in cases:
            with self.subTest(name=name):
                document = {"file_info": {"title": title}, "players": []}
                self.assertEqual(sources.HackerpoliceIndex.build(document).stamp, expected)

    def test_what_could_not_be_read_is_kept_for_the_reader(self):
        """Unusable rows upstream are named, not just counted.

        The preview lets a maintainer inspect the value that made a row
        unusable. It does not establish whether the source intended to remove
        a player or merely contains malformed data.
        """
        index = index_of(hackerpolice_entry("[U:1:-836357311]"), "not a dict", hackerpolice_entry("[U:1:100]"))
        self.assertEqual(index.skipped_examples, ("[U:1:-836357311]", "not a dict"))

    def test_a_value_that_is_not_plain_text_keeps_its_escaped_preview(self):
        """Preserve readable previews while escaping controls and bounding long values.

        The fixtures cover an integer, a string containing a bidi control, and
        an overlong string. Keep the integer searchable, escape the control,
        and shorten the long value.
        """
        index = index_of(
            {"steamid": -5, "attributes": ["cheater"]},
            {"steamid": "[U:1:1]\u202e[U:1:2]", "attributes": ["cheater"]},
            {"steamid": "x" * 200, "attributes": ["cheater"]},
        )
        self.assertEqual(index.skipped_examples[0], "-5", "a number is not quoted like a string")
        self.assertIn("\\u202e", index.skipped_examples[1], "a direction override must stay escaped")
        self.assertLess(len(index.skipped_examples[2]), 200, "an over-long value is bounded")

    def test_the_examples_are_capped_but_the_count_is_not(self):
        """Limit skipped-row previews while retaining the exact skipped count."""
        index = index_of(*[hackerpolice_entry(f"bad{n}") for n in range(MAX_SKIPPED_EXAMPLES + 7)])
        self.assertEqual(index.skipped, MAX_SKIPPED_EXAMPLES + 7)
        self.assertEqual(len(index.skipped_examples), MAX_SKIPPED_EXAMPLES)

    def test_a_huge_unreadable_value_is_bounded_before_it_is_kept(self):
        """Bound a preview of an untrusted value before storing it."""
        index = index_of(hackerpolice_entry("x" * 100_000))
        self.assertLess(len(index.skipped_examples[0]), 200)

    def test_a_clean_list_keeps_no_examples(self):
        self.assertEqual(index_of(hackerpolice_entry("[U:1:100]")).skipped_examples, ())

    def test_duplicates_keep_the_first_entry(self):
        index = index_of(hackerpolice_entry("[U:1:100]", ["first"]), hackerpolice_entry("[U:1:100]", ["second"]))
        self.assertEqual(index.by_steamid["[U:1:100]"]["proof"], ["first"])

    def test_index_record_rejects_field_reassignment_after_build(self):
        """A frozen index record rejects field reassignment after construction.

        The policy and snapshot diff read ``by_steamid``; reporting also uses
        the counts, previews and title stamp. Reassigning a field after build
        could make later stages observe inconsistent index state. The frozen
        dataclass prevents reassignment, but does not freeze ``by_steamid`` or its entries.
        """
        index = index_of(hackerpolice_entry("[U:1:100]"))

        with self.assertRaises(dataclasses.FrozenInstanceError):
            index.total = 99

    def test_missing_players_array_is_an_error(self):
        with self.assertRaises(SyncError):
            HackerpoliceIndex.build({})


class SourceFetchTests(unittest.TestCase):
    URL = SOURCE_URL
    API_URL = SOURCE_API_URL
    RAW_URL = "https://raw.githubusercontent.com/Nocrex/Tom/main/playerlist.vorobey-hackerpolice.json"
    BODY = SOURCE_BODY

    def fetch(self, side_effect):
        with (
            mock.patch("sources._OPENER.open", side_effect=side_effect) as urlopen,
            mock.patch("sources.time.sleep"),
        ):
            result = load_first_available_raw([self.URL])
        return result, urlopen.call_count

    def _assert_download_url_not_followed(self, download_url: object) -> None:
        envelope = json.dumps({"encoding": "none", "content": "", "download_url": download_url}).encode("utf-8")
        with (
            mock.patch("sources._OPENER.open", side_effect=[_FakeResponse(envelope)]) as urlopen,
            mock.patch("sources.time.sleep"),
            self.assertRaises(SyncError),
        ):
            load_first_available_raw([self.URL])
        self.assertEqual(urlopen.call_count, 1, "the API envelope was the only request")

    def test_fetch_returns_body_bytes_verbatim(self):
        (document, source, raw), _ = self.fetch([_FakeResponse(self.BODY)])
        self.assertEqual(raw, self.BODY)  # Preserve the fixture's BOM and exact source bytes in the snapshot.
        self.assertEqual(source, self.URL)
        self.assertIn("[U:1:100]", [p["steamid"] for p in document["players"]])

    def test_untrusted_duplicate_json_keys_are_redacted_from_source_errors(self):
        secret = "DUPLICATE_KEY_PASSWORD"
        keys = (
            f"https://user:{secret}@example.invalid/x",
            f"https%3A%2F%2Fuser%3A{secret}%40example.invalid%2Fx",
            f"access_token={secret}",
            f"Authorization: Bearer {secret}",
        )
        for key in keys:
            with self.subTest(key=key):
                body = f'{{"players":[],"{key}":1,"{key}":2}}'.encode()
                with (
                    mock.patch("sources._OPENER.open", return_value=_FakeResponse(body)),
                    mock.patch("sources.time.sleep"),
                    self.assertRaises(SyncError) as caught,
                ):
                    load_first_available_raw([self.URL])
                self.assertNotIn(secret, operator_error_text(caught.exception))
                self.assertIn("not valid JSON", operator_error_text(caught.exception))

    def test_github_contents_envelope_is_unwrapped_to_the_file_bytes(self):
        inner = b'{"players": [{"steamid": "[U:1:100]", "attributes": ["cheater"]}]}'
        envelope = json.dumps({"encoding": "base64", "content": base64.b64encode(inner).decode("ascii")}).encode(
            "utf-8"
        )
        (document, _, raw), _ = self.fetch([_FakeResponse(envelope)])
        self.assertEqual(raw, inner)  # Snapshot the decoded file bytes, not the GitHub API envelope.
        self.assertEqual(len(document["players"]), 1)

    def test_malformed_github_contents_base64_is_rejected_and_uses_fallback(self):
        inner = b'{"players": [{"steamid": "[U:1:200]", "attributes": ["cheater"]}]}'
        encoded = base64.b64encode(inner).decode("ascii")
        for malformed in (f"!{encoded}", f"{encoded}!!!", f"{encoded[:-1]}!"):
            with self.subTest(content=malformed):
                envelope = json.dumps(
                    {
                        "encoding": "base64",
                        "content": malformed,
                        "download_url": "https://example.invalid/raw.json",
                    }
                ).encode("utf-8")
                (document, _, raw), calls = self.fetch([_FakeResponse(envelope), _FakeResponse(self.BODY)])
                self.assertEqual(raw, self.BODY)
                self.assertEqual(document["players"][0]["steamid"], "[U:1:100]")
                self.assertEqual(calls, 2)

    def test_non_https_download_url_is_never_followed(self):
        # Treat download_url as untrusted response data; reject plaintext and local targets.
        for bad_url in ("http://example.invalid/raw.json", "/etc/passwd"):
            with self.subTest(download_url=bad_url):
                self._assert_download_url_not_followed(bad_url)

    def test_cross_origin_https_download_urls_are_never_followed(self):
        """A Contents response cannot choose an unrelated direct download host."""
        for bad_url in (
            "https://attacker.invalid/raw.json",
            "https://user:secret@example.invalid/raw.json",
            "https://example.invalid:8443/raw.json",
            "https://example.invalid:not-a-port/raw.json",
        ):
            with self.subTest(download_url=bad_url):
                self._assert_download_url_not_followed(bad_url)

    def test_the_contents_api_allowlist_accepts_same_origin_and_github_raw(self):
        """The Contents API download allowlist accepts the shipped source.

        Other download-URL cases use ``example.invalid`` and do not exercise
        the ``api.github.com`` exception. This test uses the shipped endpoint
        so broadening the exception to any destination is caught. The source
        is taken from the shipped list rather than retyped, so it cannot
        drift from the configured endpoint.
        """
        api = next(url for url in sources.DEFAULT_SOURCES if urllib.parse.urlsplit(url).hostname == "api.github.com")
        self.assertTrue(sources._allowed_download_url(api, "https://raw.githubusercontent.com/Nocrex/Tom/x.json"))
        self.assertTrue(sources._allowed_download_url(api, "https://api.github.com/other"))  # Same origin.
        for bad in (
            "https://evil.test/steal",
            "https://raw.githubusercontent.com.evil.test/x",  # Lookalike host.
            "http://raw.githubusercontent.com/x",  # Downgraded scheme.
            "https://raw.githubusercontent.com:8443/x",  # Non-default port.
            "https://user:pw@raw.githubusercontent.com/x",  # Credentials attached.
            "https://github.com/Nocrex/Tom/raw/main/x.json",  # Not the raw host.
        ):
            with self.subTest(candidate=bad):
                self.assertFalse(sources._allowed_download_url(api, bad))
        # Permit this exception only from the Contents API to the raw-content host.
        self.assertFalse(sources._allowed_download_url("https://raw.githubusercontent.com/a/b", api))

    def test_an_oversized_download_url_is_rejected_before_url_parsing(self):
        candidate = "https://example.invalid/" + "x" * sources._MAX_URL_PARSE_CHARS
        with mock.patch("sources.urllib.parse.urlsplit", side_effect=AssertionError("must not parse")):
            self.assertFalse(sources._allowed_download_url(self.URL, candidate))

    def test_same_origin_https_download_keeps_its_non_default_port(self):
        source = "https://example.invalid:8443/api"
        download_url = "https://example.invalid:8443/raw.json"
        envelope = json.dumps({"encoding": "none", "content": "", "download_url": download_url}).encode("utf-8")
        with (
            mock.patch("sources._OPENER.open", side_effect=[_FakeResponse(envelope), _FakeResponse(self.BODY)]),
            mock.patch("sources.time.sleep"),
        ):
            _, _, raw = load_first_available_raw([source])
        self.assertEqual(raw, self.BODY)

    def test_a_non_string_download_url_is_not_followed(self):
        """The ``download_url`` field is response data and may be any JSON type, not just text."""
        for value in (42, None, {"url": "https://example.invalid/x"}, ["https://example.invalid/x"], True):
            with self.subTest(value=value):
                self._assert_download_url_not_followed(value)

    def test_large_file_envelope_falls_back_to_download_url(self):
        envelope = json.dumps(
            {"encoding": "none", "content": "", "download_url": "https://example.invalid/raw.json"}
        ).encode("utf-8")
        (document, _, raw), calls = self.fetch([_FakeResponse(envelope), _FakeResponse(self.BODY)])
        self.assertEqual(raw, self.BODY)
        self.assertEqual(len(document["players"]), 1)
        self.assertEqual(calls, 2)

    def test_unusable_inline_playerlist_falls_back_to_download_url(self):
        for inner in (b'{"players": []}', b'{"players": [{"steamid": "not-a-steamid"}]}'):
            with self.subTest(inner=inner):
                envelope = json.dumps(
                    {
                        "encoding": "base64",
                        "content": base64.b64encode(inner).decode("ascii"),
                        "download_url": "https://example.invalid/raw.json",
                    }
                ).encode("utf-8")
                (document, source, raw), calls = self.fetch([_FakeResponse(envelope), _FakeResponse(self.BODY)])
                self.assertEqual(source, self.URL)
                self.assertEqual(raw, self.BODY)
                self.assertEqual(len(document["players"]), 1)
                self.assertEqual(calls, 2)

    def test_redact_url_removes_userinfo_and_preserves_the_authority(self):
        cases = (
            ("https://u:secret@h.example/x?y=1", "https://h.example/x?y=1"),
            ("https://u:secret@[::1]/x", "https://[::1]/x"),
            ("https://u:secret@[::1]:8443/x", "https://[::1]:8443/x"),
            ("https://:ghp_secret@example.invalid/list.json", "https://example.invalid/list.json"),
            ("https://:s3cret@example.invalid:8443/x", "https://example.invalid:8443/x"),
            (
                "https://user:secret@example.invalid:8443/list.json",
                "https://example.invalid:8443/list.json",
            ),
            ("https://h.example:8443/x", "https://h.example:8443/x"),
            ("playerlist.garou3299.json", "playerlist.garou3299.json"),
        )
        for url, expected in cases:
            with self.subTest(url=url):
                self.assertEqual(sources.redact_url(url), expected)

    def test_all_unicode_format_characters_are_visible_in_url_output(self):
        """Future or rarely used format characters must not disguise targets."""
        for character in ("\u200c", "\u200d", "\u206a", "\u070f"):
            with self.subTest(character=f"U+{ord(character):04X}"):
                shown = sources.redact_url(f"https://example.invalid/{character}path")
                encoded = "".join(f"%{byte:02X}" for byte in character.encode("utf-8"))
                self.assertIn(encoded, shown)
                self.assertNotIn(character, shown)

    def test_redact_url_hides_a_token_carried_in_the_query_string(self):
        """Do not expose a source URL token in the pull-request body."""
        redacted = sources.redact_url("https://example.invalid/list.json?token=ghp_SECRET&ref=main")
        self.assertIn("token=REDACTED", redacted)
        self.assertNotIn("ghp_SECRET", redacted)
        # Preserve harmless parameters so the fetch line remains useful for
        # identifying the requested source.
        self.assertIn("ref=main", redacted)

    def test_redact_url_scans_benign_colon_queries_incrementally(self):
        """A long harmless query must not trigger repeated scans of its prefix."""
        checked_lengths, record_length = observe_name_check_lengths(playerlist_module._is_secret_field_name)
        url = "https://example.invalid/?q=" + "a:" * 2_000
        with mock.patch.object(playerlist_module, "_is_secret_field_name", side_effect=record_length):
            shown = sources.redact_url(url)

        expected = url if len(url) <= sources.MAX_URL_DISPLAY_CHARS else url[: sources.MAX_URL_DISPLAY_CHARS] + "…"
        self.assertEqual(shown, expected)
        self.assertLessEqual(max(checked_lengths), 16)

    def test_percent_encoded_userinfo_delimiters_are_redacted(self):
        cases = (
            (
                "https://user%3AENCODED_COLON_PASSWORD%40example.invalid/list.json",
                "ENCODED_COLON_PASSWORD",
            ),
            (
                "https://user:ENCODED_AT_PASSWORD%40example.invalid/list.json",
                "ENCODED_AT_PASSWORD",
            ),
            (
                "https://user%253AENCODED_DOUBLE_PASSWORD%2540example.invalid/list.json",
                "ENCODED_DOUBLE_PASSWORD",
            ),
            (
                "https:user%3AMALFORMED_ENCODED_PASSWORD%40example.invalid/list.json",
                "MALFORMED_ENCODED_PASSWORD",
            ),
            (
                "https://user%2Fsegment%40ENCODED_PATH_AUTHORITY_SECRET.example.invalid/list.json",
                "ENCODED_PATH_AUTHORITY_SECRET",
            ),
        )
        for url, secret in cases:
            with self.subTest(url=url):
                for shown in (sources.redact_url(url), sources.redact_urls_in_text(url)):
                    self.assertNotIn(secret, shown)
                    self.assertTrue("example.invalid" in shown or "omitted" in shown)

        nested = "https://outer.invalid/?next=https://user%3ANESTED_ENCODED_PASSWORD%40client.invalid/path"
        self.assertNotIn("NESTED_ENCODED_PASSWORD", sources.redact_url(nested))

    def test_source_naming_a_url_is_redacted_as_one_url(self):
        """Standalone source URLs and prose containing URLs need different redaction paths.

        ``_redact_source`` sends HTTP(S) inputs to ``redact_url`` so userinfo
        is stripped and overlong URLs receive a URL-specific omission marker.
        Paths and messages use prose redaction, which preserves their
        surrounding text while sanitizing embedded URLs.
        """
        self.assertEqual(sources._redact_source("/tmp/plain.json"), "/tmp/plain.json")
        self.assertEqual(
            sources._redact_source("https://user:SOURCE_USERINFO_SECRET@example.invalid/list.json"),
            "https://example.invalid/list.json",
        )
        self.assertNotIn(
            "SOURCE_QUERY_SECRET", sources._redact_source("https://example.invalid/l.json?token=SOURCE_QUERY_SECRET")
        )
        # Recognize uppercase schemes and oversized HTTP(S) prefixes without parsing them.
        self.assertNotIn("UPPER_SECRET", sources._redact_source("HTTPS://example.invalid/l.json?token=UPPER_SECRET"))
        oversized = "https://example.invalid/" + "a" * (sources._MAX_URL_PARSE_CHARS + 1)
        self.assertEqual(sources._redact_source(oversized), "[URL omitted: too long to inspect safely]")
        # A path that contains a URL keeps its surrounding text.
        self.assertIn("/tmp/", sources._redact_source("/tmp/see https://example.invalid/l.json"))

    def test_a_url_of_exactly_the_parse_limit_is_still_inspected(self):
        """Inspect URLs at the limit and reject them one character beyond it.

        The redactor must process the boundary value, and the download
        allowlist must accept it. Both must fail closed for a longer value.
        """
        head = "https://ok.invalid/p?token=BOUNDARY_SECRET&x="
        at_limit = head + "y" * (sources._MAX_URL_PARSE_CHARS - len(head))
        self.assertEqual(len(at_limit), sources._MAX_URL_PARSE_CHARS)

        shown = sources.redact_url(at_limit)

        self.assertNotIn("BOUNDARY_SECRET", shown)
        self.assertIn("token=REDACTED", shown)
        self.assertTrue(sources._allowed_download_url("https://ok.invalid/list.json", at_limit))

        one_longer = at_limit + "y"
        self.assertEqual(sources.redact_url(one_longer), "[URL omitted: too long to inspect safely]")
        self.assertFalse(sources._allowed_download_url("https://ok.invalid/list.json", one_longer))

    def test_a_query_the_parser_refuses_fails_closed_instead_of_raising(self):
        """``parse_qsl`` past its field limit must omit the query, not raise.

        ``max_num_fields`` bounds this parser's work. The current
        4,096-character URL cap makes the field-count limit unreachable through
        ``redact_url``, so this test mocks ``_query_pairs`` to raise the parser's
        field-limit error. It pins the future-proofing behavior: the query is
        dropped whole rather than letting ``ValueError`` escape as a traceback.
        """
        with mock.patch("sources._query_pairs", side_effect=ValueError("Max number of fields exceeded")):
            shown = sources.redact_url("https://ok.invalid/list?token=BOUNDARY_SECRET&a=1")
        self.assertIn("[query omitted: too many parameters to inspect safely]", shown)
        self.assertNotIn("BOUNDARY_SECRET", shown)

    def test_the_parser_field_limit_is_one_more_than_the_length_guard(self):
        """The real parser admits every input the length guard allows, and rejects one more separator.

        ``parse_qsl`` counts separators, so a string of L characters has at most
        L + 1 fields. ``_query_pairs`` sets its field limit to the length guard
        plus one. The test uses a string of ``&`` separators, which produces the
        most fields, so an input at the guard parses and one character longer
        raises. Unlike the mocked test above, this uses the real parser: if the
        field limit changes so that this boundary moves, the test fails.
        """
        limit = sources._MAX_URL_PARSE_CHARS
        self.assertEqual(sources._query_pairs("&" * limit), [])
        with self.assertRaises(ValueError):
            sources._query_pairs("&" * (limit + 1))

    def test_malformed_http_components_with_ambiguous_encoded_delimiters_fail_closed(self):
        self.assertEqual(sources.redact_url("https:/example.invalid/a%20b"), "https:/example.invalid/a%20b")
        self.assertEqual(sources.redact_url("https://host%20name.invalid/path"), "https://host%20name.invalid/path")

        encoded_space = "%20"
        for _ in range(sources._MAX_NESTED_URL_DEPTH + 2):
            encoded_space = sources.urllib.parse.quote(encoded_space, safe="")
        malformed_path = "https:/example.invalid/" + encoded_space
        self.assertIn("omitted", sources.redact_url(malformed_path))

        encoded_host = "%20"
        for _ in range(sources._MAX_NESTED_URL_DEPTH + 2):
            encoded_host = sources.urllib.parse.quote(encoded_host, safe="")
        malformed_authority = "https://host" + encoded_host + ".invalid/path"
        self.assertIn("omitted", sources.redact_url(malformed_authority))

    def test_a_blank_in_userinfo_cannot_smuggle_a_password_past_the_prose_scan(self):
        """Detect split userinfo even when a blank breaks the URL token.

        The prose scan must handle HTTP(S) forms without ``//`` and userinfo
        whose ``@`` is percent-encoded. Otherwise a blank can keep the
        single-URL parser from recognizing the authority while leaving a
        password in the text to redact.
        """
        secret = "BLANK_SPLIT_USERINFO_SECRET"
        hosts = (
            f"https:user name:{secret}@host.invalid/p",  # no slashes after the scheme
            f"http:user name:{secret}@host.invalid/p",
            f"https://user name%3a{secret}%40host.invalid/p",  # percent-encoded ':' and '@'
            f"https://user name:{secret}%40host.invalid/p",
            f"https://user name%3A{secret}%40host.invalid/p",  # uppercase escapes
            f"https://user name%3a{secret}%2540host.invalid/p",  # doubly encoded '@'
        )
        for blank in (" ", "\t", "\n", "\r"):
            for template in hosts:
                text = template.replace(" ", blank)
                with self.subTest(text=text):
                    shown = sources.redact_urls_in_text(text)
                    self.assertNotIn(secret, shown)
                    # Any of the safe outcomes will do -- the span is replaced, the
                    # authority is rebuilt without userinfo, or the whole URL is
                    # omitted -- but the text must not come back untouched.
                    self.assertNotEqual(shown, text)

    def test_prose_that_merely_looks_like_userinfo_is_left_readable(self):
        """Leave prose addresses readable when they are not HTTP(S) URLs.

        HTTP(S) URLs can omit the slashes after the scheme, but ordinary prose
        such as a colon followed by an address should not be mistaken for
        credentials and redacted.
        """
        for text in (
            "note: jane doe@example.invalid",
            "contact: ops team@example.invalid for access",
            "see RFC 3986: user info@example.invalid",
        ):
            with self.subTest(text=text):
                self.assertEqual(sources.redact_urls_in_text(text), text)

    def test_bare_secret_fields_and_authorization_headers_are_redacted(self):
        cases = (
            ("Diagnostic: access_token=BARE_ACCESS_TOKEN_SECRET", "BARE_ACCESS_TOKEN_SECRET"),
            ("Authorization: Bearer HEADER_BEARER_SECRET", "HEADER_BEARER_SECRET"),
            ("client_secret=BARE_CLIENT_SECRET", "BARE_CLIENT_SECRET"),
            (
                "https://example.invalid/?note=access_token%3DQUERY_BARE_SECRET",
                "QUERY_BARE_SECRET",
            ),
            (
                "https://example.invalid/?note=Authorization%3A%20Bearer%20QUERY_BEARER_SECRET",
                "QUERY_BEARER_SECRET",
            ),
        )
        for text, secret in cases:
            with self.subTest(text=text):
                shown = sources.redact_urls_in_text(text)
                self.assertNotIn(secret, shown)
                self.assertIn("REDACTED", shown)
                if text.startswith("https://"):
                    self.assertNotIn(secret, sources.redact_url(text))

    def test_html_character_references_cannot_hide_url_credentials(self):
        """Markdown's character references can spell URL delimiters."""
        probes = (
            (
                "https://example.invalid/list?token&#x3d;HTML_QUERY_SECRET",
                "HTML_QUERY_SECRET",
                "token=REDACTED",
            ),
            (
                "https://example.invalid/list?ref&#x3d;main&#x26;access_token&#x3d;HTML_TOKEN_SECRET",
                "HTML_TOKEN_SECRET",
                "ref=main",
            ),
            (
                "https://user&#x3a;HTML_USERINFO_PASSWORD&#x40;example.invalid/watch",
                "HTML_USERINFO_PASSWORD",
                "https://example.invalid/watch",
            ),
        )
        for url, secret, safe_text in probes:
            with self.subTest(url=url):
                shown = sources.redact_url(url)
                self.assertNotIn(secret, shown)
                self.assertIn(safe_text, shown)

        harmless = "https://example.invalid/list?ref&#x3d;main"
        self.assertEqual(sources.redact_url(harmless), harmless)

        embedded = sources.redact_urls_in_text(
            "Proof: https&#x3a;//user&#x3a;HTML_TEXT_PASSWORD&#x40;example.invalid/watch"
        )
        self.assertNotIn("HTML_TEXT_PASSWORD", embedded)
        self.assertIn("https://example.invalid/watch", embedded)

    def test_over_encoded_html_delimiters_are_omitted_fail_closed(self):
        def overencode(entity):
            for _ in range(sources._MAX_NESTED_URL_DEPTH + 2):
                entity = entity.replace("&", "&amp;")
            return entity

        delimiter = overencode("&#x3d;")
        shown = sources.redact_url(f"https://example.invalid/x?token{delimiter}OVER_ENCODED_HTML_SECRET")
        self.assertNotIn("OVER_ENCODED_HTML_SECRET", shown)
        self.assertIn("too deeply encoded", shown)

        # parse_qsl decodes percent-encoded keys before the credential-name check;
        # unresolved HTML entities in keys must also fail closed.
        key = urllib.parse.quote(f"token{delimiter}KEY_SECRET", safe="")
        shown = sources.redact_url(f"https://example.invalid/x?{key}=ignored")
        self.assertNotIn("KEY_SECRET", shown)
        self.assertNotIn("ignored", shown)
        self.assertIn("REDACTED=REDACTED", shown)

        # Apply the nested-URL inspection limit to encoded scheme separators too.
        nested = f"https{overencode('&colon;')}{overencode('&sol;&sol;')}user:NESTED_HTML_PASSWORD@client.invalid/path"
        nested_url = "https://example.invalid/?redirect_uri=" + urllib.parse.quote(nested, safe="")
        shown = sources.redact_url(nested_url)
        self.assertNotIn("NESTED_HTML_PASSWORD", shown)
        self.assertIn("nested URL omitted", urllib.parse.unquote_plus(shown))

        text = sources.redact_urls_in_text(f"?token{delimiter}TEXT_HTML_SECRET")
        self.assertNotIn("TEXT_HTML_SECRET", text)
        self.assertIn("too deeply encoded", text)

    def test_redact_url_hides_presigned_s3_credentials(self):
        url = (
            "https://bucket.example/list.json?X-Amz-Credential=AKIAEXAMPLE"
            "&X-Amz-Signature=deadbeef&X-Amz-Security-Token=session"
        )
        redacted = sources.redact_url(url)
        for secret in ("AKIAEXAMPLE", "deadbeef", "session"):
            self.assertNotIn(secret, redacted)
        self.assertIn("X-Amz-Signature=REDACTED", redacted)

    def test_every_credential_named_parameter_is_redacted_not_just_the_common_few(self):
        """Match credential markers in compound names as well as exact keys.

        A source URL can appear in the public pull-request body. The cases below
        cover names such as ``private_token``, ``refresh_token``, ``pass``, and
        ``bearer``.
        """
        for name in (
            "token",
            "private_token",
            "refresh_token",
            "auth_token",
            "access_token",
            "id_token",
            "api_key",
            "apikey",
            "secret",
            "client_secret",
            "secret_key",
            "password",
            "passwd",
            "passphrase",
            "pwd",
            "pass",
            "authorization",
            "bearer",
            "credential",
            "credentials",
            "session",
            "session_id",
            "sig",
            "signature",
            "X-Amz-Signature",
            "X-Goog-Credential",
            "jwt",
            "nonce",
            "state",
            "sessionid",
            "hmac",
            "SAMLResponse",
            "ticket",
            "cookie",
            "csrf",
            "xsrf",
            "X-CSRF-Token",
            "X-XSRF-Token",
            "to:ken",
            "to%3Aken",
            "client_assertion",
            "assertion",
            "otp",
            "mfa",
            "code",
        ):
            with self.subTest(name=name):
                redacted = sources.redact_url(f"https://example.invalid/x?{name}=SECRET")
                self.assertNotIn("SECRET", redacted)
                self.assertIn("REDACTED", redacted)

    def test_percent_encoded_controls_cannot_split_a_sensitive_parameter_name(self):
        """A URL-decoded line break, space, or zero-width character must not hide ``token``."""
        for separator in ("%0A", "%0D", "%09", "%20", "%E2%80%8B", "%E2%80%8D", "%250A"):
            with self.subTest(separator=separator):
                redacted = sources.redact_url(f"https://example.invalid/x?to{separator}ken=ENCODED_NAME_SECRET")
                self.assertNotIn("ENCODED_NAME_SECRET", redacted)
                self.assertIn("REDACTED", redacted)

    def test_an_over_encoded_parameter_name_is_redacted_fail_closed(self):
        name = "to\nken"
        for _ in range(sources._MAX_NESTED_URL_DEPTH + 2):
            name = sources.urllib.parse.quote(name, safe="")
        shown = sources.redact_url(f"https://example.invalid/x?{name}=OVER_ENCODED_SECRET")
        self.assertNotIn("OVER_ENCODED_SECRET", shown)
        self.assertIn("REDACTED", shown)

    def test_an_encoded_equals_cannot_hide_a_secret_inside_a_parameter_name(self):
        shown = sources.redact_url("https://example.invalid/x?token%3DKEY_SECRET=ignored")
        self.assertNotIn("KEY_SECRET", shown)
        self.assertNotIn("ignored", shown)
        self.assertIn("REDACTED=REDACTED", shown)

        # The malformed-text fallback must also redact this obfuscated key.
        shown = sources.redact_urls_in_text("Context: ?token%3DPROSE_KEY_SECRET=VALUE")
        self.assertNotIn("PROSE_KEY_SECRET", shown)
        self.assertNotIn("VALUE", shown)
        self.assertIn("?REDACTED=REDACTED", shown)

    def test_a_harmless_parameter_keeps_its_value(self):
        for name in ("ref", "dl", "y", "client_id", "path", "download", "branch"):
            with self.subTest(name=name):
                url = f"https://example.invalid/x?{name}=visible"
                self.assertIn(f"{name}=visible", sources.redact_url(url))

    def test_the_published_report_carries_no_credential_from_the_source_url(self):
        """The rendered report must not expose credentials from the source URL."""
        info = RunInfo(
            database_path=Path("db.json"),
            source="https://example.invalid/list.json?private_token=SUPERSECRET&ref=main",
            source_total=0,
            source_skipped=0,
            dry_run=True,
        )
        report = render_report(info)
        self.assertNotIn("SUPERSECRET", report)
        self.assertIn("private\\_token=REDACTED", report)  # The report escapes underscores for Markdown.
        self.assertIn("ref=main", report)

    def test_upstream_evidence_urls_never_publish_credentials(self):
        """Evidence links are untrusted URLs and the report is public."""
        evidence = (
            "https://user:URL_PASSWORD@example.invalid/watch"
            "?X-Amz-Signature=QUERY_SECRET&ref=main#access_token=FRAGMENT_SECRET"
        )
        change = Change("[U:1:100]", "name", ("suspicious",), ("cheater",), evidence=(evidence,))
        info = RunInfo(
            database_path=Path("db.json"),
            source="https://example.invalid/list.json",
            source_total=1,
            source_skipped=0,
            dry_run=False,
            changes=(change,),
        )
        report = render_report(info)
        for secret in ("URL_PASSWORD", "QUERY_SECRET", "FRAGMENT_SECRET"):
            self.assertNotIn(secret, report)
        self.assertIn("X-Amz-Signature=REDACTED", report)
        self.assertIn("ref=main", report)
        self.assertIn("access_token=REDACTED", report)
        # Redacted evidence URLs must not link to the altered target.
        cell = report_module._evidence_cell([evidence])
        self.assertNotIn("](", cell)

    def test_a_player_name_cannot_publish_credentials_inside_a_url(self):
        name = "clip https://user:NAME_PASSWORD@example.invalid/watch?token=NAME_TOKEN"
        change = Change("[U:1:100]", name, ("suspicious",), ("cheater",))
        report = render_report(RunInfo(Path("db.json"), "https://example.invalid/list.json", 1, 0, False, (change,)))
        self.assertNotIn("NAME_PASSWORD", report)
        self.assertNotIn("NAME_TOKEN", report)
        self.assertIn("clip `https://example.invalid/watch?token=REDACTED`", report)

    def test_redact_url_matches_a_secret_parameter_name_case_insensitively(self):
        self.assertIn("REDACTED", sources.redact_url("https://example.invalid/x?Token=abc"))
        self.assertIn("REDACTED", sources.redact_url("https://example.invalid/x?API_KEY=abc"))

    def test_redact_url_hides_a_credential_carried_in_the_fragment(self):
        """Redact credential parameters in fragments as well as query strings.

        OAuth responses can place an access token after ``#``; the URL
        redactor must not publish that value in the pull-request body.
        """
        redacted = sources.redact_url("https://h/callback#access_token=s3cret&ref=xyz")
        self.assertNotIn("s3cret", redacted)
        self.assertIn("access_token=REDACTED", redacted)
        self.assertIn("ref=xyz", redacted)

    def test_redact_url_treats_legacy_semicolons_as_parameter_separators(self):
        for url, secret, safe_pair in (
            (
                "https://example.invalid/?ref=main;access_token=QUERY_SECRET",
                "QUERY_SECRET",
                "ref=main",
            ),
            (
                "https://example.invalid/#ref=main;state=FRAGMENT_SECRET",
                "FRAGMENT_SECRET",
                "ref=main",
            ),
        ):
            with self.subTest(url=url):
                redacted = sources.redact_url(url)
                self.assertNotIn(secret, redacted)
                self.assertIn("REDACTED", redacted)
                self.assertIn(safe_pair, redacted)

    def test_redact_url_recurses_into_nested_url_parameters(self):
        urls = (
            (
                "https://example.invalid/?redirect_uri="
                "https%3A%2F%2Fclient.invalid%2Fcallback%3Faccess_token%3DNESTED_QUERY_SECRET",
                "NESTED_QUERY_SECRET",
            ),
            (
                "https://example.invalid/#return_to="
                "https%3A%2F%2Fuser%3ANESTED_USERINFO_SECRET%40client.invalid%2Fcallback",
                "NESTED_USERINFO_SECRET",
            ),
            (
                "https://example.invalid/?redirect_uri="
                "%2F%2Fuser%3ANESTED_PROTOCOL_PASSWORD%40client.invalid%2Fcallback",
                "NESTED_PROTOCOL_PASSWORD",
            ),
            (
                "https://example.invalid/?redirect_uri="
                "https%253A%252F%252Fclient.invalid%252Fcallback%253Ftoken%253DDOUBLE_ENCODED_SECRET",
                "DOUBLE_ENCODED_SECRET",
            ),
        )
        for url, secret in urls:
            with self.subTest(url=url):
                redacted = sources.redact_url(url)
                self.assertNotIn(secret, redacted)
                self.assertIn("client.invalid", redacted)
        self.assertIn("REDACTED", sources.redact_url(urls[0][0]))

    def test_nested_url_credentials_in_path_and_fragment_are_redacted(self):
        urls = (
            (
                "https://example.invalid/redirect/https%3A%2F%2Fuser%3APATH_SECRET%40client.invalid%2Fcallback",
                "PATH_SECRET",
            ),
            (
                "https://example.invalid/redirect/"
                "https%3A%2F%2Fclient.invalid%2Fcallback%3Faccess_token%3DPATH_TOKEN_SECRET",
                "PATH_TOKEN_SECRET",
            ),
            (
                "https://example.invalid/#https%3A%2F%2Fuser%3AFRAGMENT_SECRET%40client.invalid%2Fcallback",
                "FRAGMENT_SECRET",
            ),
            (
                "https://example.invalid/#"
                "https%3A%2F%2Fclient.invalid%2Fcallback%3Faccess_token%3DFRAGMENT_TOKEN_SECRET",
                "FRAGMENT_TOKEN_SECRET",
            ),
            (
                "https://example.invalid/redirect/https://user:RAW_PATH_SECRET@client.invalid/callback",
                "RAW_PATH_SECRET",
            ),
        )
        for url, secret in urls:
            with self.subTest(url=url):
                shown = sources.redact_url(url)
                self.assertNotIn(secret, shown)
                self.assertIn("example.invalid", shown)
                prose = sources.redact_urls_in_text(f"Proof: {url}")
                self.assertNotIn(secret, prose)

        # Pathlib collapses an apparent URL's double slash; inspect encoded schemes in prose and paths too.
        normalized_path = (
            "https:/example.invalid/https%3A%2F%2Fuser%3ANORMALIZED_PATH_SECRET%40client.invalid%2Fcallback"
        )
        self.assertNotIn("NORMALIZED_PATH_SECRET", sources.redact_urls_in_text(normalized_path))
        encoded_prose = "Proof: https%253A%252F%252Fuser%253AENCODED_TEXT_SECRET%2540client.invalid%252Fcallback"
        self.assertNotIn("ENCODED_TEXT_SECRET", sources.redact_urls_in_text(encoded_prose))
        self.assertEqual(
            sources.redact_urls_in_text("See https%3A%2F%2Fclient.invalid%2Fcallback"),
            "See https%3A%2F%2Fclient.invalid%2Fcallback",
        )

        # Inspect encoded components without normalizing a harmless URL's spelling.
        benign = "https://example.invalid/redirect/https%3A%2F%2Fclient.invalid%2Fcallback#section"
        self.assertEqual(sources.redact_url(benign), benign)

    def test_deeply_nested_url_redaction_is_bounded_and_fails_closed(self):
        url = "https://example.invalid/?next=" + "?next=" * 300 + "token=DEEP_SECRET"
        shown = sources.redact_url(url)
        self.assertNotIn("DEEP_SECRET", shown)
        self.assertIn("nested", shown)

        at_limit = "https%3A%2F%2Fuser%3ADEPTH_LIMIT_SECRET%40client.invalid/callback"
        shown = sources._redact_urls_in_text(at_limit, sources._MAX_NESTED_URL_DEPTH)
        self.assertNotIn("DEPTH_LIMIT_SECRET", shown)
        self.assertIn("nested", shown)

    def test_over_encoded_nested_url_fails_closed_when_decode_budget_is_exceeded(self):
        nested = "https://client.invalid/callback?token=OVER_ENCODED_NESTED_SECRET"
        for _ in range(sources._MAX_NESTED_URL_DEPTH + 4):
            nested = sources.urllib.parse.quote(nested, safe="")
        shown = sources.redact_url("https://example.invalid/?redirect_uri=" + nested)
        self.assertNotIn("OVER_ENCODED_NESTED_SECRET", shown)
        self.assertIn("nested", shown.lower())

        encoded_proof = "https://user:OVER_ENCODED_PROSE_SECRET@client.invalid/callback"
        for _ in range(sources._MAX_NESTED_URL_DEPTH + 2):
            encoded_proof = sources.urllib.parse.quote(encoded_proof, safe="?=&")
        shown = sources.redact_urls_in_text("Proof: " + encoded_proof)
        self.assertNotIn("OVER_ENCODED_PROSE_SECRET", shown)
        self.assertIn("nested", shown.lower())

    def test_percent_escaped_prose_without_a_url_is_kept_whole(self):
        """Escapes alone are not a nested URL.

        The omission marker replaces the entire value, so firing it on ordinary
        percent-escaped prose would throw away a readable proof to hide a URL
        that was never there.
        """
        text = "plain words here"
        for _ in range(sources._MAX_NESTED_URL_DEPTH + 2):
            text = sources.urllib.parse.quote(text, safe="")

        self.assertIsNone(sources._redacted_encoded_urls(text, 0))

    def test_nested_inspection_refuses_at_exactly_the_depth_limit(self):
        """Depth ``_MAX_NESTED_URL_DEPTH`` is already too deep, not the last allowed step.

        Checked by equality rather than by the absence of the secret: the marker
        is returned at this depth and at every deeper depth, so only the exact
        marker shows that the depth check, not an incidental strip, produced the
        result.
        """
        nested = "https://user:AT_LIMIT_SECRET@client.invalid/callback"
        for _ in range(6):
            nested = sources.urllib.parse.quote(nested, safe="")

        shown = sources._redacted_encoded_urls(nested, sources._MAX_NESTED_URL_DEPTH)

        self.assertEqual(shown, "[nested URL omitted: too deep to inspect safely]")

    def test_text_still_encoded_after_inspection_is_omitted_whole(self):
        """Fail closed over the whole value, never half-decoded.

        Returning a readable prefix next to the marker would still expose part of
        a value whose remaining text cannot be inspected safely.
        """
        tail = "a b c"
        for _ in range(sources._MAX_NESTED_URL_DEPTH + 2):
            tail = sources.urllib.parse.quote(tail, safe="")

        shown = sources._redacted_encoded_urls("https://ok.invalid/p?x=" + tail, 0)

        self.assertEqual(shown, "[nested URL omitted: too deep to inspect safely]")

    def test_the_no_inspect_pass_does_not_decode_an_encoded_url(self):
        """``inspect_encoded_urls=False`` must skip encoded-URL inspection.

        This is the inner pass the nested walk makes on an already-decoded view;
        decoding again here would re-enter the walk it was told to skip. The
        caller, not this pass, decides whether the value is safe to show.
        """
        text = "see https%3A%2F%2Fuser%3Atok3n%40ok.invalid%2Fp here"

        shown = sources._redact_urls_in_text(text, 0, decode_entities=False, inspect_encoded_urls=False)

        self.assertEqual(shown, text)

    def test_a_semicolon_separated_query_cannot_smuggle_a_credential(self):
        """Some servers split a query on ``;`` even though ``parse_qsl`` does not.

        Left unsplit, ``ref=main;access_token=...`` is one parameter named
        ``ref``, so the credential-name check never sees the token's name.
        """
        shown = sources.redact_url("https://ok.invalid/p?ref=main;access_token=SEMICOLON_SECRET")

        self.assertEqual(shown, "https://ok.invalid/p?ref=main&access_token=REDACTED")

    def test_a_fragment_without_an_equals_sign_is_not_read_as_a_query(self):
        """A bare ``#anchor`` is not an OAuth response; do not invent a parameter.

        The anchors here are deliberately credential-shaped words. Without the
        ``=`` test they are parsed as a query and rewritten to ``token=REDACTED``,
        which corrupts a working link to hide a secret that was never there.
        """
        for fragment in ("token", "Bearer", "SECRETVALUE123"):
            with self.subTest(fragment=fragment):
                url = "https://ok.invalid/p#" + fragment

                shown = sources.redact_url(url)

                self.assertEqual(shown, url)

    def test_a_blank_credential_parameter_is_still_named_and_redacted(self):
        """``access_token=`` carries no secret today, but the name is the signal.

        Dropping blank parameters would also drop the evidence that a
        credential-shaped field was present at all.
        """
        shown = sources.redact_url("https://ok.invalid/p?access_token=&ref=main")

        self.assertEqual(shown, "https://ok.invalid/p?access_token=REDACTED&ref=main")

    def test_userinfo_hidden_in_a_scheme_only_path_is_omitted_whole(self):
        """``https:user%3AP4SSWORD%40host/path`` has no authority, so the encoded ``@`` hides in the path.

        It cannot be shown to be safe, so the whole URL goes rather than a
        tidied-up version that implies it was understood.
        """
        for url in ("https:user%3AP4SSWORD%40host/path", "http:tok3n%40host/p"):
            with self.subTest(url=url):
                shown = sources.redact_url(url)

                self.assertEqual(shown, "[malformed URL omitted]")

    def test_colon_split_credentials_are_redacted_in_prose(self):
        shown = sources.redact_urls_in_text("to:ken:PROSE_COLON_SECRET")
        self.assertNotIn("PROSE_COLON_SECRET", shown)
        self.assertIn("REDACTED", shown)

    def test_accented_credential_names_are_redacted_like_ascii_names(self):
        for text in (
            "tökén=ACCENT_SECRET",
            "to\u006b\u0065\u0301n=ACCENT_SECRET",
            "https://h/x?tökén=ACCENT_SECRET",
        ):
            with self.subTest(text=text):
                shown = sources.redact_urls_in_text(text)
                self.assertNotIn("ACCENT_SECRET", shown)

    def test_accented_non_credential_names_are_not_redacted(self):
        text = "https://h/x?tkén=PLAIN_VALUE"
        self.assertEqual(text, sources.redact_urls_in_text(text))

    def test_file_transfer_userinfo_without_double_slash_is_redacted(self):
        for text in (
            "ftp:user:FTP_SECRET@h",
            "ftps:user:FTP_SECRET@h/x",
            "sftp:user:FTP_SECRET@h",
            "scp:user:FTP_SECRET@h",
            "ftp::FTP_SECRET@h",
            "ftp:%3AFTP_SECRET%40h",
            "ftp:user%3AFTP_SECRET@h",
            "sftp:user:FTP_SECRET%40h",
        ):
            with self.subTest(text=text):
                shown = sources.redact_urls_in_text(text)
                self.assertNotIn("FTP_SECRET", shown)
                self.assertIn("REDACTED@h", shown)

    def test_file_transfer_prose_without_colon_userinfo_is_unchanged(self):
        for text in (
            "ftp:host@x",
            "xftp:a:b@c",
            "note: jane doe@example.com",
            "ftp:host%40x",
            "ftp:host%3A8080",
        ):
            with self.subTest(text=text):
                self.assertEqual(text, sources.redact_urls_in_text(text))

    def test_a_second_redaction_pass_never_reveals_a_secret(self):
        # Redaction is not guaranteed to be a fixed point, so a second pass may
        # rewrite the text. The guarantee is that no pass reveals the secret.
        for text in (
            "scp:https:user:SECRET_A@h",
            "ftp:user:SECRET_A@h",
            "ftps:https:user:SECRET_A@h",
            "https://u:SECRET_A@h/x?token=SECRET_A",
            "to:ken:SECRET_A",
            "tökén=SECRET_A",
            "ftps:user:SECRET_A@h/x?token=SECRET_A",
            "ftp:%3ASECRET_A%40h",
        ):
            with self.subTest(text=text):
                first = sources.redact_urls_in_text(text)
                second = sources.redact_urls_in_text(first)
                self.assertNotIn("SECRET_A", first)
                self.assertNotIn("SECRET_A", second)

    def test_a_second_redaction_pass_never_reveals_a_secret_in_any_recognized_shape(self):
        # The fixed list above is a spot check. This grid crosses the recognized
        # shapes: the scheme, the userinfo separator and its encoding, and the
        # encoding of the "@" that ends the userinfo, with the secret placed in
        # userinfo or in a sensitive query or fragment. Bare text with no scheme
        # is not a recognized credential, so it is outside this guarantee.
        secret = "GRID_SECRET"
        schemes = ("https://", "ftp://", "https:", "ftp:", "sftp:", "scp:", "ftps:", "see https://")
        userinfos = ("user:{s}", "u:{s}", "user%3A{s}", "user:{s}%40x", "user%3A{s}%40x")
        tails = (
            "@h.invalid/p",
            "%40h.invalid/p",
            "@h.invalid/p?token={s}",
            "%40h.invalid/p?a=b&token={s}",
            "@h.invalid/p#token={s}",
        )
        for scheme, userinfo, tail in itertools.product(schemes, userinfos, tails):
            text = scheme + userinfo.format(s=secret) + tail.format(s=secret)
            with self.subTest(text=text):
                first = sources.redact_urls_in_text(text)
                second = sources.redact_urls_in_text(first)
                self.assertNotIn(secret, first)
                self.assertNotIn(secret, second)

    def test_seeded_credential_urls_never_leak_on_either_redaction_pass(self):
        # A fixed seed makes the check repeatable in CI. The generator is shared
        # with the measurement that the PR body reports, so the numbers there can
        # be reproduced from this module.
        rng = random.Random(REDACTION_FUZZ_SEED)
        for _ in range(REDACTION_FUZZ_CASES):
            text = seeded_credential_url(rng)
            first = sources.redact_urls_in_text(text)
            second = sources.redact_urls_in_text(first)
            with self.subTest(text=text):
                self.assertNotIn(REDACTION_FUZZ_SECRET, first)
                self.assertNotIn(REDACTION_FUZZ_SECRET, second)

    def test_a_second_at_sign_in_prose_userinfo_cannot_expose_the_password(self):
        # The final pass lives in playerlist, whose userinfo pattern must read
        # past an extra "@" or "%40" in the authority. Checking the public
        # function here guards the whole prose path, not just the diagnostic one.
        secret = "PROSE_SECOND_AT_SECRET"
        for text in (
            f"see https:user%40{secret}%40host/x now",
            f"https://user@{secret}@host/x",
            f"https://a@b@{secret}@host/x",
        ):
            with self.subTest(text=text):
                first = sources.redact_urls_in_text(text)
                second = sources.redact_urls_in_text(first)
                self.assertNotIn(secret, first)
                self.assertNotIn(secret, second)

    def test_redact_url_credentials_inside_prose_without_rewriting_the_prose(self):
        text = "Context: https://user:PROSE_PASSWORD@example.invalid/watch?token=PROSE_TOKEN."
        shown = sources.redact_urls_in_text(text)
        self.assertEqual(shown, "Context: https://example.invalid/watch?token=REDACTED.")

        parenthesized = "See (https://example.invalid/watch?token=PAREN_SECRET)."
        shown = sources.redact_urls_in_text(parenthesized)
        self.assertEqual(shown, "See (https://example.invalid/watch?token=REDACTED).")

        protocol_relative = "Context: //user:RELATIVE_PASSWORD@example.invalid/watch?token=RELATIVE_TOKEN."
        shown = sources.redact_urls_in_text(protocol_relative)
        self.assertEqual(shown, "Context: //example.invalid/watch?token=REDACTED.")

        encoded_relative = "Context ?redirect_uri=%2F%2Fuser%3AENCODED_RELATIVE_PASSWORD%40client.invalid/watch"
        shown = sources.redact_urls_in_text(encoded_relative)
        self.assertNotIn("ENCODED_RELATIVE_PASSWORD", shown)
        self.assertIn("client.invalid", shown)

        split_query = "Proof: https://example.invalid/watch\nb?token=LINEBREAK_TOKEN."
        shown = sources.redact_urls_in_text(split_query)
        self.assertNotIn("LINEBREAK_TOKEN", shown)
        self.assertIn("?token=REDACTED.", shown)

        # urlsplit() strips CR/LF/TAB; verify redaction when controls split a key, equals sign, or value.
        for split_parameter, secret in (
            ("?to ken=SPLIT_SPACE_NAME_SECRET", "SPLIT_SPACE_NAME_SECRET"),
            ("?to\u2002ken=SPLIT_UNICODE_SPACE_NAME_SECRET", "SPLIT_UNICODE_SPACE_NAME_SECRET"),
            ("?to\nken=SPLIT_NAME_SECRET", "SPLIT_NAME_SECRET"),
            ("?to\tken=SPLIT_TAB_NAME_SECRET", "SPLIT_TAB_NAME_SECRET"),
            ("?to\vken=SPLIT_VERTICAL_TAB_NAME_SECRET", "SPLIT_VERTICAL_TAB_NAME_SECRET"),
            ("?to\fken=SPLIT_FORM_FEED_NAME_SECRET", "SPLIT_FORM_FEED_NAME_SECRET"),
            ("?token\n=SPLIT_EQUALS_SECRET", "SPLIT_EQUALS_SECRET"),
            ("?token=\nSPLIT_VALUE_SECRET", "SPLIT_VALUE_SECRET"),
            ("?token=LEFT\nRIGHT_VALUE_SECRET", "RIGHT_VALUE_SECRET"),
            ("?token=LEFT RIGHT_SPACE_SECRET", "RIGHT_SPACE_SECRET"),
            ("?token=LEFT\tRIGHT_TAB_SECRET", "RIGHT_TAB_SECRET"),
            ("?token=LEFT\vRIGHT_VERTICAL_TAB_SECRET", "RIGHT_VERTICAL_TAB_SECRET"),
            ("?token=LEFT\fRIGHT_FORM_FEED_SECRET", "RIGHT_FORM_FEED_SECRET"),
            ('?token=LEFT"RIGHT_QUOTED_SECRET', "RIGHT_QUOTED_SECRET"),
            ("?token=LEFT<RIGHT_MARKUP_SECRET", "RIGHT_MARKUP_SECRET"),
        ):
            with self.subTest(split_parameter=split_parameter):
                shown = sources.redact_urls_in_text("Proof: https://example.invalid/" + split_parameter)
                self.assertNotIn(secret, shown)

        split_userinfo = "Proof: https://user:\nLINEBREAK_PASSWORD@example.invalid/watch"
        shown = sources.redact_urls_in_text(split_userinfo)
        self.assertNotIn("LINEBREAK_PASSWORD", shown)
        self.assertIn("https://example.invalid/watch", shown)

        split_username = "Proof: https://us\ner:USERNAME_PASSWORD@example.invalid/watch"
        shown = sources.redact_urls_in_text(split_username)
        self.assertNotIn("USERNAME_PASSWORD", shown)
        self.assertIn("https://example.invalid/watch", shown)

    def test_a_semicolon_after_a_link_stays_with_the_sentence(self):
        """Preserve a semicolon after the URL in prose.

        The prose matcher may include trailing punctuation in its URL match.
        This case checks that redaction trims the semicolon before parsing the
        URL and restores it afterward; query handling separately treats
        semicolons as parameter separators.
        """
        shown = sources.redact_urls_in_text("see https://e.invalid/?token=SECRET; next")
        self.assertEqual("see https://e.invalid/?token=REDACTED; next", shown)

    def test_prose_tail_start_separates_a_link_from_the_prose_around_it(self):
        """Pin how the trim helper separates URL text from trailing prose.

        It trims configured punctuation first, then removes unmatched closing
        parentheses, brackets, and braces while keeping balanced pairs. Prose
        and query values use different punctuation sets; empty input remains
        within the valid index range.
        """
        prose, query = ".,;:!?", ".,:!?"
        for value, punctuation, expected in (
            # A bracket the match opened itself belongs to the link.
            ("()", prose, 2),
            ("(a)", prose, 3),
            ("[a]", prose, 3),
            ("{a}", prose, 3),
            # A bracket the match never opened belongs to the sentence.
            ("a)", prose, 1),
            ("a]", prose, 1),
            ("a}", prose, 1),
            ("a))", prose, 1),
            ("(a))", prose, 3),
            # Punctuation goes first, then unmatched brackets behind it.
            ("a).", prose, 1),
            # Nothing but a closer leaves nothing of the link.
            (")", prose, 0),
            ("]", prose, 0),
            ("}", prose, 0),
            # Semicolons end prose URLs but remain query-parameter separators.
            ("a;", prose, 1),
            ("a;", query, 2),
            ("a.", query, 1),
            # Degenerate inputs stay in range.
            ("a", prose, 1),
            ("", prose, 0),
        ):
            with self.subTest(value=value, punctuation=punctuation):
                self.assertEqual(expected, sources._prose_tail_start(value, punctuation))

    def test_redacting_prose_stays_fast_on_blanks_that_never_close(self):
        """A large evidence workload must fit a generous time budget.

        A blank run with no closing ``@`` exercises the pattern's failure
        path. The workload covers the report's full evidence allowance at the
        maximum link length, plus one unclosed input just below the URL limit.
        Run it in a child process so catastrophic backtracking in a future regex
        regression is stopped by the timeout instead of hanging the test runner.
        """
        longest = "http://" + " " * (sources._MAX_URL_PARSE_CHARS - 8)
        self.assertLessEqual(len(longest), sources._MAX_URL_PARSE_CHARS)
        scripts = Path(__file__).resolve().parents[1] / "scripts"
        code = (
            f"import sys; sys.path.insert(0, {str(scripts)!r})\n"
            "import report, sources\n"
            f"longest = {longest!r}\n"
            "for index in range(report.MAX_CHANGE_TABLE_ROWS * report.MAX_EVIDENCE_LINKS):\n"
            "    value = 'http://' + ' ' * (report.MAX_EVIDENCE_LINK_CHARS - 13) + f'{index:06d}'\n"
            "    sources.redact_urls_in_text(value)\n"
            "sources.redact_urls_in_text(longest)\n"
        )
        try:
            result = subprocess.run(
                [sys.executable, "-c", code],
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=30,
            )
        except subprocess.TimeoutExpired:
            self.fail("redaction exceeded the 30-second workload budget")
        self.assertEqual(result.returncode, 0, result.stderr[-1000:])

    def test_blanks_before_userinfo_are_still_redacted(self):
        """Whitespace inside userinfo is redacted like the other break characters."""
        for blanks in (" ", "\n", "\t", "   ", " \n\t "):
            with self.subTest(blanks=blanks):
                shown = sources.redact_urls_in_text(f"Proof: https://user{blanks}name:BLANKS_SECRET@host.invalid/x")
                self.assertEqual("Proof: https://host.invalid/x", shown)

    def test_an_encoded_at_sign_is_stripped_wherever_it_decodes(self):
        """Rebuild the authority after the last decoded ``@``.

        Cover an encoded delimiter at the start of the authority, encoded
        username/password characters before it, and a declared username with
        an invalid port. In each case, redaction must preserve the host and
        path without retaining credentials.
        """
        for url, expected in (
            # The decoded "@" lands at index 0 -- an empty userinfo still delimits.
            ("https://%40host.invalid/x", "https://host.invalid/x"),
            # The host starts after the "@", never at it.
            ("https://%75%3A%53ECRETPW%40h.invalid/x", "https://h.invalid/x"),
            # Declared username plus encoded password: an invalid port is dropped.
            ("https://u:%53ECRETPW@h.invalid:bad/x", "https://h.invalid/x"),
        ):
            with self.subTest(url=url):
                shown = sources.redact_url(url)
                self.assertEqual(expected, shown)

    def test_prose_exactly_at_the_inspection_limit_is_still_inspected(self):
        """Inspect text at the configured maximum; omit only longer text.

        This checks one character below, exactly at, and one character beyond
        the limit, including a credential that must be redacted whenever the
        text is within the inspected range.
        """
        limit = sources._MAX_URL_PARSE_CHARS
        for length, inspected in ((limit - 1, True), (limit, True), (limit + 1, False)):
            with self.subTest(length=length):
                text = "http://u:pw@x.test/?a=1 " + "b" * (length - 24)
                self.assertEqual(len(text), length)
                shown = sources.redact_urls_in_text(text)
                self.assertNotIn("u:pw@", shown)
                if inspected:
                    self.assertTrue(shown.startswith("http://x.test/?a=1 "), shown[:40])
                else:
                    self.assertEqual(shown, "[text omitted: too long to inspect safely]")

    def test_one_bare_url_is_told_apart_from_prose_that_merely_has_punctuation(self):
        """Classify a lone URL without mistaking punctuated prose for one.

        Cover scheme-bearing URLs, bare URL-like values, ordinary colon text,
        and a string in which an HTML character reference follows ``#``.
        """
        for text, expected in (
            ("http://x.test/a", True),
            ("https://x.test/a", True),
            ("HTTP://x.test/a", True),
            ("see http://x.test", False),
            ("a?b", True),
            ("a#b", True),
            ("a#b&#64;c", False),
            ("a:b", False),
            ("x", False),
        ):
            with self.subTest(text=text):
                self.assertIs(sources._is_one_bare_url(text), expected)

    def test_entity_decoding_accepts_the_depth_limit_and_refuses_one_past_it(self):
        """The last layer the inspector can reach still yields a usable value.

        Past the limit the value is reported as uninspectable instead, so the
        two outcomes meet exactly at ``_MAX_NESTED_URL_DEPTH``.
        """
        at_limit = "a&b"
        for _ in range(sources._MAX_NESTED_URL_DEPTH):
            at_limit = at_limit.replace("&", "&amp;")
        self.assertEqual(sources._html_unescape_bounded(at_limit), "a&b")
        self.assertIsNone(sources._html_unescape_bounded(at_limit.replace("&", "&amp;")))

    def test_an_encoded_scheme_inside_entity_brackets_is_not_left_in_prose(self):
        """Decoding reveals a URL that the raw text hides behind ``%3A%2F%2F``
        and HTML brackets. It must be reported as omitted rather than passed
        through with the encoded scheme intact.
        """
        shown = sources.redact_urls_in_text("&lt;http%3A%2F%2F[::1]&gt;")
        self.assertNotIn("%3A%2F%2F", shown)
        self.assertIn("omitted", shown)

    def test_a_quote_inside_userinfo_cannot_smuggle_a_password_through_prose(self):
        """Redact credentials when userinfo contains quote delimiters.

        The free-text URL scanner must handle these forms as ``redact_url``
        does, even when the URL is surrounded by prose.
        """
        for delimiter in ("'", '"', "`", "<", ">"):
            for scheme in ("https://", "http://", "ftp://", "//"):
                with self.subTest(delimiter=delimiter, scheme=scheme):
                    url = f"{scheme}us{delimiter}er:QUOTED_USERINFO_SECRET@host.invalid/x"
                    shown = sources.redact_urls_in_text(f"Proof: {url} end")
                    self.assertNotIn("QUOTED_USERINFO_SECRET", shown)
                    self.assertEqual(f"Proof: {scheme}host.invalid/x end", shown)

    def test_a_quote_cannot_be_used_to_reach_a_line_break(self):
        """Redact credentials when userinfo mixes quotes, whitespace, and line breaks.

        Test inputs place quotes and whitespace before the userinfo delimiter
        to cover boundary combinations in the free-text scanner.
        """
        for userinfo in ("us'er na\nme", "<;a\tb", "x\n'y", "'", " '"):
            with self.subTest(userinfo=userinfo):
                shown = sources.redact_urls_in_text(f"Proof: https://{userinfo}:MIXED_BREAK_SECRET@host.invalid/x")
                self.assertNotIn("MIXED_BREAK_SECRET", shown)

    def test_a_proof_url_beside_an_unrelated_address_is_left_alone(self):
        """Failing closed may not cost the reader a real link.

        Each URL in these examples carries a path, and the scan stops at its
        first ``/``, so the surrounding prose survives even when a later ``@``
        appears on the same line.
        """
        for text in (
            "check 'https://steamcommunity.com/id/foo' and ask bob@corp.invalid",
            "see <https://youtube.invalid/watch?v=abc> or mail me@there.invalid",
            "`https://steamcommunity.com/profiles/765611980` filed by a@b.invalid",
            "[clip](https://medal.invalid/clips/xyz) and contact x@y.invalid",
            '{"url":"https://a.invalid/p","contact":"x@y.invalid"}',
        ):
            with self.subTest(text=text):
                self.assertEqual(text, sources.redact_urls_in_text(text))

    def test_a_bare_host_before_an_address_is_dropped_rather_than_parsed(self):
        """A scheme and bare host with no path cannot be told apart from userinfo.

        ``https://site.invalid' and ask bob@`` has the shape of a credential
        split across prose, so the span goes whole. This is the same trade the
        line-break pattern already made; it is recorded here so a future reader
        sees it is chosen, not accidental.
        """
        shown = sources.redact_urls_in_text("check 'https://site.invalid' and ask bob@corp.invalid")
        self.assertEqual("check 'https://corp.invalid", shown)

    def test_break_characters_before_userinfo_cannot_cause_catastrophic_backtracking(self):
        """The split point is the first whitespace, quote, backtick, or angle bracket.

        Run the adversarial inputs in a child process so a regression is
        stopped by the timeout rather than blocking the rest of the suite.
        """
        payloads = ("'" * 2_000, "'\"<>` \t" * 400, " " * 2_000, "a '" * 1_300 + "@h")
        scripts = Path(__file__).resolve().parents[1] / "scripts"
        code = (
            f"import sys; sys.path.insert(0, {str(scripts)!r})\n"
            "import sources\n"
            f"payloads = {payloads!r}\n"
            "for payload in payloads:\n"
            "    sources.redact_urls_in_text('https://' + payload)\n"
        )
        try:
            result = subprocess.run(
                [sys.executable, "-c", code],
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=30,
            )
        except subprocess.TimeoutExpired:
            self.fail("adversarial redaction exceeded the 30-second budget")
        self.assertEqual(result.returncode, 0, result.stderr[-1000:])

    def test_percent_encoded_controls_cannot_split_a_credential_in_prose(self):
        for separator in ("%0A", "%0D", "%09", "%20", "%E2%80%8B", "%250A"):
            with self.subTest(separator=separator):
                shown = sources.redact_urls_in_text(
                    f"Evidence: https://example.invalid/?to{separator}ken=PROSE_ENCODED_SECRET."
                )
                self.assertNotIn("PROSE_ENCODED_SECRET", shown)
                self.assertIn("REDACTED", shown)

    def test_redact_url_text_omits_overlong_content_before_scanning(self):
        text = "Context: https://user:LONG_SECRET@example.invalid/" + "x" * 5_000
        with mock.patch("sources.redact_url", side_effect=AssertionError("must short-circuit")):
            shown = sources.redact_urls_in_text(text)
        # Prose, not a URL: the note must not send the reader looking for a link.
        self.assertEqual(shown, "[text omitted: too long to inspect safely]")

    def test_redact_url_leaves_an_ordinary_fragment_alone(self):
        # An equals sign in the fragment is not enough to trigger redaction;
        # harmless pairs must retain their values, as in the query string.
        for url in (
            "https://h/x#L10",
            "https://h/x#section-2",
            "https://h/x#",
            "https://h/x",
            "https://h/x#tab=1&line=20",
            "https://h/x#comment=hello",
        ):
            with self.subTest(url=url):
                self.assertEqual(sources.redact_url(url), url)

    def test_redact_url_leaves_a_harmless_query_completely_alone(self):
        url = "https://example.invalid/list.json?ref=main&page=2"
        self.assertEqual(sources.redact_url(url), url)

    def test_redact_url_obeys_its_display_limit(self):
        """Keep a URL exactly at the cap and bound both small and large overflows."""
        prefix = "https://example.invalid/"
        at_limit = prefix + "x" * (sources.MAX_URL_DISPLAY_CHARS - len(prefix))
        self.assertEqual(sources.redact_url(at_limit), at_limit)

        just_over = sources.redact_url(at_limit + "x")
        self.assertEqual(len(just_over), sources.MAX_URL_DISPLAY_CHARS + 1)
        self.assertTrue(just_over.endswith("…"))

        long_url = sources.redact_url(prefix + "a" * 3_000)
        self.assertEqual(len(long_url), sources.MAX_URL_DISPLAY_CHARS + 1)
        self.assertTrue(long_url.endswith("…"))

    def test_redact_url_omits_oversized_queries_and_fragments_before_parsing(self):
        """A tiny display limit must not hide a huge parse_qsl allocation."""
        urls = (
            "https://example.invalid/?token=QUERY_SECRET&" + "ref=1&" * 2_000,
            "https://example.invalid/#access_token=FRAGMENT_SECRET&" + "ref=1&" * 2_000,
            "https://user:PATH_SECRET@example.invalid/" + "x" * 5_000,
        )
        for url in urls:
            with self.subTest(query="?" in url, fragment="#" in url):
                with mock.patch("sources.urllib.parse.urlsplit", side_effect=AssertionError("must short-circuit")):
                    shown = sources.redact_url(url)
                self.assertEqual(shown, "[URL omitted: too long to inspect safely]")

    def test_http_scheme_classifies_overlong_values_without_scanning_them(self):
        values = (
            ("HTTPS://" + "x" * 5_000, "https"),
            ("HTTP://" + "x" * 5_000, "http"),
            ("http\u017f://" + "x" * 5_000, ""),  # Unicode long s is not an ASCII URL-scheme letter.
            ("x" * 5_000, ""),
        )
        with mock.patch("sources.urllib.parse.urlsplit", side_effect=AssertionError("must use the prefix")):
            for value, expected in values:
                self.assertEqual(sources.http_scheme(value), expected)

    def test_fetch_refuses_an_overlong_url_before_opening_a_request(self):
        url = "https://example.invalid/?" + "ref=1&" * 2_000
        with mock.patch("sources._OPENER.open") as opener, self.assertRaises(SyncError) as caught:
            sources._fetch_bytes(url)
        self.assertIn("4,096 characters", str(caught.exception))
        opener.assert_not_called()

    def test_redact_url_survives_a_malformed_port(self):
        """``redact_url()`` runs on error paths and must not raise there."""
        redacted = sources.redact_url("https://user:secret@example.invalid:notaport/list.json")
        self.assertNotIn("secret", redacted)
        self.assertIn("example.invalid", redacted)

    def test_an_unparseable_url_never_echoes_credentials(self):
        url = "https://user:URL_SECRET@[::1/list?token=QUERY_SECRET"
        shown = sources.redact_url(url)
        self.assertEqual(shown, "[malformed URL omitted]")

    def test_redact_url_survives_an_undecodable_url(self):
        """On POSIX, Python decodes invalid command-line bytes with ``surrogateescape``.

        Thus ``--source $'https://h/?token=\\xff'`` reaches this function holding
        a lone surrogate, which ``urlencode`` refuses to encode. Redaction runs
        on every error path, so raising there would replace a clean refusal
        with a traceback.
        """
        for url in (
            "https://example.invalid/x?token=\udcff",
            "https://example.invalid/\ud800/x?api_key=abc",
            "https://\udcff@example.invalid/x",
            "https://example.invalid/\udfff/x?ref=main",
        ):
            redacted = sources.redact_url(url)
            redacted.encode("utf-8")  # Reports are UTF-8 output, so encoding must succeed.
            self.assertNotIn("abc", redacted)
            self.assertIn("example.invalid", redacted)

    def test_an_oversized_database_is_refused_not_read_into_memory(self):
        """Reject a file larger than the configured database limit."""
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "big.json"
            path.write_bytes(b"{}" + b" " * 32)
            with (
                mock.patch.object(playerlist_module, "MAX_FILE_BYTES", 16),
                self.assertRaises(PlayerListError) as raised,
            ):
                load(path)
        self.assertIn("larger than the", str(raised.exception))

    def test_an_oversized_snapshot_is_refused_not_read_into_memory(self):
        """Reject an oversized snapshot without exposing credentials in its path."""
        secret = "OVERSIZE_PATH_SECRET"
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / f"big-snapshot?access_token={secret}.json"
            path.write_bytes(b"{}" + b" " * 32)
            with (
                mock.patch.object(sources, "MAX_FILE_BYTES", 16),
                self.assertRaises(sources.SyncError) as raised,
            ):
                sources.load_snapshot(path)
        self.assertIn("larger than the", str(raised.exception))
        self.assertNotIn(secret, str(raised.exception))
        self.assertIn("REDACTED", str(raised.exception))

    def test_an_unrepresentable_path_is_refused_cleanly(self):
        """Handle paths that cannot be passed to filesystem operations.

        An embedded NUL is reported as a read error by both readers. A snapshot
        path containing an unencodable surrogate is treated as a missing
        baseline. The path-alias check refuses the NUL path rather than
        assuming it is distinct. None of these cases propagates ValueError.
        """
        bad = "a\x00b.json"
        with self.assertRaises(PlayerListError):
            load(Path(bad))
        with self.assertRaises(sources.SyncError):
            sources._read_bytes(bad)
        # Treat an unrepresentable path as a missing snapshot.
        self.assertIsNone(sources.load_snapshot(Path("x\ud800.json")))
        with self.assertRaisesRegex(sources.SyncError, "cannot verify"):
            sync_module._same_file(Path(bad), Path("x"))

    def test_redact_url_keeps_a_url_on_one_line(self):
        """Control characters in a source URL must not create additional report lines.

        A raw newline in a log line forges a second one, and U+2028 splits a
        table row. Both are percent-encoded instead of being printed raw. An
        HTML character reference can decode to a newline during redaction, so
        the final display pass must neutralize decoded controls too.
        """
        for url in (
            "https://example.invalid/x?y=\nforged",
            "https://example.invalid/a&#10;b/token=ENTITY_LINEBREAK_SECRET",
            "https://example.invalid/a\u2028b",
            "https://example.invalid/a\x85b",
            "https://example.invalid/a\u009b31mb",
            "https://example.invalid/a\x00b",
            "https://example.invalid/a\u202eb",
            "https://example.invalid/a\u200bb",
            "https://[::1\nforged",  # Exercise urlsplit()'s malformed-IPv6 exception path.
        ):
            shown = sources.redact_url(url)
            self.assertEqual(len(shown.splitlines()), 1)
            self.assertNotIn("\n", shown)
            self.assertNotIn("\u202e", shown)
            self.assertNotIn("\u200b", shown)
            self.assertNotIn("\u009b", shown)
            self.assertNotIn("ENTITY_LINEBREAK_SECRET", shown)
            if "&#10;" in url:
                self.assertIn("%0A", shown)

    def test_http_scheme_is_case_insensitive_and_blank_for_a_local_path(self):
        """HTTP schemes are case-insensitive; this helper only returns HTTP(S)."""
        self.assertEqual(sources.http_scheme("https://example.invalid/x"), "https")
        self.assertEqual(sources.http_scheme("HTTPS://example.invalid/x"), "https")
        self.assertEqual(sources.http_scheme("HTTP://example.invalid/x"), "http")
        self.assertEqual(sources.http_scheme("ftp://example.invalid/file"), "")
        self.assertEqual(sources.http_scheme("playerlist.garou3299.json"), "")
        self.assertEqual(sources.http_scheme("https://[::1/x"), "")  # Malformed IPv6 returns an empty scheme.

    def test_http_scheme_rejects_non_ascii_schemes_even_if_the_parser_accepts_them(self):
        """Keep the URI grammar ASCII if a future parser becomes more permissive."""
        parsed = urllib.parse.SplitResult("http\u017f", "", "", "", "")
        with mock.patch("sources.urllib.parse.urlsplit", return_value=parsed):
            self.assertEqual(sources.http_scheme("http\u017f://example.invalid/x"), "")

    def test_an_uppercase_https_source_is_fetched_instead_of_treated_as_a_path(self):
        with mock.patch("sources._OPENER.open", return_value=_FakeResponse(b'{"players": []}')):
            self.assertEqual(sources._read_bytes("HTTPS://example.invalid/list.json"), b'{"players": []}')

    def test_a_unicode_scheme_lookalike_is_not_misclassified_as_https(self):
        """Only ASCII URI schemes may select the HTTPS fetch or redaction path."""
        head = "http\u017f://example.invalid/"
        sources_to_check = (
            head + "list.json",
            head + "x" * (sources._MAX_URL_PARSE_CHARS + 1),
        )
        for source in sources_to_check:
            with self.subTest(length=len(source)):
                self.assertEqual(sources.http_scheme(source), "")
                self.assertFalse(sources._looks_like_url(source))
                self.assertFalse(sources._is_one_bare_url(source))
                with mock.patch("sources.read_bounded_regular_file", return_value=b"local bytes") as reader:
                    self.assertEqual(sources._read_bytes(source), b"local bytes")
                reader.assert_called_once_with(Path(source), sources.MAX_SOURCE_BYTES)

    def test_parse_errors_redact_credentials(self):
        """Invalid source content must not expose credentials from its URL."""
        url = "https://bot:ghp_secret@example.invalid/list.json"
        with (
            mock.patch("sources._OPENER.open", return_value=_FakeResponse(b"<html>")),
            self.assertRaises(SyncError) as raised,
        ):
            load_first_available_raw([url])
        self.assertNotIn("ghp_secret", operator_error_text(raised.exception))
        self.assertIn("https://example.invalid/list.json", operator_error_text(raised.exception))

        # Parsed JSON with the wrong top-level type is rejected as well.
        with (
            mock.patch("sources._OPENER.open", return_value=_FakeResponse(b"[]")),
            self.assertRaises(SyncError) as raised,
        ):
            load_first_available_raw([url])
        self.assertNotIn("ghp_secret", operator_error_text(raised.exception))

    def test_fetch_errors_redact_credentials(self):
        """Failures are printed to a public Actions log: no tokens there."""
        url = "https://bot:ghp_secret@example.invalid/list.json"
        with (
            mock.patch("sources._OPENER.open", side_effect=urllib.error.URLError("boom")),
            mock.patch("sources.time.sleep"),
            self.assertRaises(SyncError) as raised,
        ):
            load_first_available_raw([url])
        self.assertNotIn("ghp_secret", operator_error_text(raised.exception))
        self.assertIn("https://example.invalid/list.json", operator_error_text(raised.exception))

    def test_local_path_errors_redact_urls_and_escape_control_characters(self):
        path = "Context:\nhttps://user:PATH_PASSWORD@example.invalid/list\x1b[31m"
        with self.assertRaises(SyncError) as caught:
            sources._read_bytes(path)
        message = str(caught.exception)
        self.assertNotIn("PATH_PASSWORD", message)
        self.assertNotIn("\n", message)
        self.assertNotIn("\x1b", message)
        self.assertIn("Context:%0Ahttps://example.invalid/list%1B[31m", message)

    def test_contents_envelope_without_inline_content_falls_back_to_the_git_blob_api(self):
        """A JSON Contents response without inline bytes can resolve by blob SHA."""
        sha = "a" * 40
        envelope = json.dumps({"encoding": "none", "content": "", "sha": sha}).encode("utf-8")
        with (
            mock.patch(
                "sources._OPENER.open", side_effect=[_FakeResponse(envelope), _FakeResponse(self.BODY)]
            ) as opener,
            mock.patch("sources._parse_document", wraps=sources._parse_document) as parse_document,
            mock.patch("sources.time.sleep"),
        ):
            document, source, raw = load_first_available_raw([self.API_URL])
        self.assertEqual(raw, self.BODY)
        self.assertEqual(source, self.API_URL)
        self.assertEqual(len(document["players"]), 1)
        self.assertEqual(parse_document.call_count, 2, "each response body should be decoded only once")
        urls = [call.args[0].full_url for call in opener.call_args_list]
        self.assertEqual(urls[0], self.API_URL)
        self.assertEqual(urls[1], f"https://api.github.com/repos/Nocrex/Tom/git/blobs/{sha}")

    def test_git_blob_envelope_is_decoded_to_the_file_bytes(self):
        inner = b'{"players": [{"steamid": "[U:1:100]"}]}'
        sha = "b" * 40
        contents = json.dumps({"encoding": "none", "content": "", "sha": sha}).encode("utf-8")
        blob = json.dumps({"encoding": "base64", "content": base64.b64encode(inner).decode("ascii")}).encode("utf-8")
        with (
            mock.patch("sources._OPENER.open", side_effect=[_FakeResponse(contents), _FakeResponse(blob)]),
            mock.patch("sources.time.sleep"),
        ):
            document, _, raw = load_first_available_raw([self.API_URL])
        self.assertEqual(raw, inner)  # The API envelope must never be written as the snapshot.
        self.assertEqual(len(document["players"]), 1)

    def test_git_blob_envelope_without_usable_ids_falls_through_cleanly(self):
        """A valid base64 response can still wrap a non-playerlist payload."""
        sha = "c" * 40
        contents = json.dumps({"encoding": "none", "content": "", "sha": sha}).encode("utf-8")
        blob = json.dumps({"encoding": "base64", "content": base64.b64encode(b"[]").decode("ascii")}).encode("utf-8")
        with (
            mock.patch("sources._OPENER.open", side_effect=[_FakeResponse(contents), _FakeResponse(blob)]),
            mock.patch("sources.time.sleep"),
            self.assertRaisesRegex(SyncError, "cannot load the Vorobey hackerpolice list"),
        ):
            load_first_available_raw([self.API_URL])

    def test_accept_header_matches_the_endpoint(self):
        """Inspect Contents metadata as JSON and request raw bytes from a blob."""
        with (
            mock.patch("sources._OPENER.open", side_effect=[_FakeResponse(self.BODY)]) as opener,
            mock.patch("sources.time.sleep"),
        ):
            load_first_available_raw([self.API_URL])
        self.assertEqual(opener.call_args_list[0].args[0].get_header("Accept"), "application/vnd.github+json")

        blob_url = "https://api.github.com/repos/Nocrex/Tom/git/blobs/" + "a" * 40
        with (
            mock.patch("sources._OPENER.open", side_effect=[_FakeResponse(self.BODY)]) as opener,
            mock.patch("sources.time.sleep"),
        ):
            load_first_available_raw([blob_url])
        self.assertEqual(opener.call_args_list[0].args[0].get_header("Accept"), "application/vnd.github.raw")

    def test_blob_url_requires_the_github_api_and_a_valid_sha(self):
        self.assertIsNone(sources._github_blob_url(self.URL, "a" * 40))  # Reject non-API hosts.
        self.assertIsNone(sources._github_blob_url(self.API_URL, "not-a-sha"))
        self.assertIsNone(sources._github_blob_url(self.API_URL, None))
        # A SHA is lowercase hex of exactly 40 or 64 characters. Other lengths and
        # uppercase are refused rather than pasted into a URL, so a malformed envelope
        # cannot steer a fetch.
        self.assertIsNone(sources._github_blob_url(self.API_URL, "A" * 40))
        self.assertIsNone(sources._github_blob_url(self.API_URL, "a" * 39))
        self.assertIsNone(sources._github_blob_url(self.API_URL, "a" * 41))
        self.assertIsNone(sources._github_blob_url(self.API_URL, "a" * 63))
        self.assertIsNone(sources._github_blob_url(self.API_URL, "a" * 65))
        # The repository part must come from a /contents/ API path, or the built URL
        # would point at an unrelated endpoint on the same trusted host.
        self.assertIsNone(sources._github_blob_url("https://api.github.com/repos/o/r/git/blobs/x", "a" * 40))
        self.assertIsNone(sources._github_blob_url("https://api.github.com/o/r/contents/x.json", "a" * 40))
        self.assertEqual(
            sources._github_blob_url(self.API_URL, "a" * 40),
            "https://api.github.com/repos/Nocrex/Tom/git/blobs/" + "a" * 40,
        )
        self.assertEqual(
            sources._github_blob_url(self.API_URL, "c" * 64),
            "https://api.github.com/repos/Nocrex/Tom/git/blobs/" + "c" * 64,
        )

    def test_unparsable_source_is_a_clean_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            broken = Path(tmp) / "broken.json"
            broken.write_text("{not json", encoding="utf-8")
            array = Path(tmp) / "array.json"
            array.write_text("[]", encoding="utf-8")
            for path in (broken, array):
                with self.assertRaises(SyncError):
                    load_first_available_raw([str(path)])

    def test_non_http_scheme_is_refused(self):
        with self.assertRaises(SyncError):
            load_first_available_raw(["ftp://example.invalid/list.json"])

    def test_plain_http_source_is_refused(self):
        """Refuse plain HTTP even when an operator requests it explicitly.

        The upstream list determines which local players are promoted, so
        its transport is part of the trust boundary: plain HTTP would let an
        on-path attacker inject IDs. Local file sources remain supported.
        """
        with self.assertRaises(SyncError) as caught:
            load_first_available_raw(["http://example.invalid/list.json"])
        self.assertIn("non-HTTPS", operator_error_text(caught.exception))
        self.assertIn("use https:// or a local path", operator_error_text(caught.exception))

    def test_has_usable_steamids(self):
        """Source selection requires one player entry with a normalizable SteamID."""
        self.assertFalse(sources._has_usable_steamids({}))
        self.assertFalse(sources._has_usable_steamids({"players": "nope"}))
        self.assertFalse(sources._has_usable_steamids({"players": []}))
        self.assertFalse(sources._has_usable_steamids({"players": ["junk", 7, None]}))
        self.assertFalse(sources._has_usable_steamids({"players": [{"steamid": "junk"}]}))
        self.assertTrue(sources._has_usable_steamids({"players": [{"steamid": "junk"}, {"steamid": "[U:1:5]"}]}))
        self.assertTrue(sources._has_usable_steamids({"players": [{"steamid": 76561197960265733}]}))

    def test_an_empty_list_falls_back_to_the_next_source(self):
        """A mirror answering 200 with an empty list must not stop the chain.

        The daily run would otherwise die on a stale or broken mirror while a
        healthy source was still available.
        """
        with tempfile.TemporaryDirectory() as tmp:
            empty = Path(tmp) / "empty.json"
            good = Path(tmp) / "good.json"
            empty.write_text(dumps({"players": []}), encoding="utf-8")
            good.write_text(dumps({"players": [{"steamid": "[U:1:7]", "attributes": ["cheater"]}]}), encoding="utf-8")
            document, source, raw = load_first_available_raw([str(empty), str(good)])
            self.assertEqual(source, str(good))
            self.assertEqual(raw, good.read_bytes())
            self.assertEqual(document["players"][0]["steamid"], "[U:1:7]")

    def test_every_empty_source_is_named_in_the_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            first = Path(tmp) / "a.json"
            second = Path(tmp) / "b.json"
            for path in (first, second):
                path.write_text(dumps({"players": [{"steamid": "junk", "attributes": []}]}), encoding="utf-8")
            with self.assertRaises(SyncError) as caught:
                load_first_available_raw([str(first), str(second)])
            message = operator_error_text(caught.exception)
            self.assertIn(str(first), message)
            self.assertIn(str(second), message)
            self.assertIn("no usable SteamIDs", message)

    def test_a_failover_is_announced_instead_of_passing_silently(self):
        """Warn when the loader skips an unusable source and selects a fallback.

        The expected warnings identify the failed source and the fallback that
        supplied the data, even though the overall load succeeds.
        """
        with tempfile.TemporaryDirectory() as tmp:
            broken = Path(tmp) / "broken.json"
            good = Path(tmp) / "good.json"
            good.write_text(dumps({"players": [{"steamid": "[U:1:7]", "attributes": ["cheater"]}]}), encoding="utf-8")
            with self.assertLogs("vorobey_sources", level="WARNING") as captured:
                _, source, _ = load_first_available_raw([str(broken), str(good)])
            self.assertEqual(source, str(good))
            self.assertEqual(
                captured.output,
                [
                    f"WARNING:vorobey_sources:Skipped an unusable source: cannot read {broken}: "
                    "No such file or directory",
                    f"WARNING:vorobey_sources:Fell back to source {good}.",
                ],
            )

    def test_a_healthy_first_source_warns_about_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            good = Path(tmp) / "good.json"
            good.write_text(dumps({"players": [{"steamid": "[U:1:7]", "attributes": ["cheater"]}]}), encoding="utf-8")
            with self.assertNoLogs("vorobey_sources", level="WARNING"):
                load_first_available_raw([str(good)])

    def test_sources_that_all_fail_are_reported_once_not_twice(self):
        """Include each failed source once in both the error details and the log.

        The aggregate error and logger should each report one reason per
        source, without duplicating any reason within that output.
        """
        with tempfile.TemporaryDirectory() as tmp:
            first = Path(tmp) / "a.json"
            second = Path(tmp) / "b.json"
            with (
                self.assertLogs("vorobey_sources", level="ERROR") as captured,
                self.assertRaises(SyncError) as caught,
            ):
                load_first_available_raw([str(first), str(second)])
            self.assertEqual(operator_error_text(caught.exception).count("No such file or directory"), 2)
            logged = "\n".join(captured.output)
            self.assertEqual(logged.count("No such file or directory"), 2)
            self.assertEqual(logged.count(str(first)), 1)
            self.assertEqual(logged.count(str(second)), 1)

    def test_a_refused_http_source_falls_back_to_the_next_one(self):
        with tempfile.TemporaryDirectory() as tmp:
            local = Path(tmp) / "list.json"
            local.write_text(dumps({"players": [{"steamid": "[U:1:7]", "attributes": ["cheater"]}]}), encoding="utf-8")
            document, source, raw = load_first_available_raw(["http://example.invalid/list.json", str(local)])
            self.assertEqual(source, str(local))
            self.assertEqual(raw, local.read_bytes())
            self.assertEqual(document["players"][0]["steamid"], "[U:1:7]")

    def test_unreadable_snapshot_is_an_error_but_missing_one_is_not(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertIsNone(load_snapshot(Path(tmp) / "absent.json"))
            with self.assertRaises(SyncError):
                load_snapshot(Path(tmp))  # A directory is not a source file.

    def test_bad_base64_envelope_falls_through_to_the_next_strategy(self):
        envelope = json.dumps(
            {"encoding": "base64", "content": "!!!not base64!!!", "download_url": self.RAW_URL}
        ).encode("utf-8")
        with (
            mock.patch("sources._OPENER.open", side_effect=[_FakeResponse(envelope), _FakeResponse(self.BODY)]),
            mock.patch("sources.time.sleep"),
        ):
            _, _, raw = load_first_available_raw([self.API_URL])
        self.assertEqual(raw, self.BODY)

    def test_inline_content_that_is_not_a_playerlist_falls_through(self):
        inner = base64.b64encode(b"[]").decode("ascii")
        envelope = json.dumps({"encoding": "base64", "content": inner, "download_url": self.RAW_URL}).encode("utf-8")
        with (
            mock.patch("sources._OPENER.open", side_effect=[_FakeResponse(envelope), _FakeResponse(self.BODY)]),
            mock.patch("sources.time.sleep"),
        ):
            document, _, raw = load_first_available_raw([self.API_URL])
        self.assertEqual(raw, self.BODY)
        self.assertEqual(len(document["players"]), 1)

    def test_a_failing_candidate_is_skipped_for_the_next_one(self):
        sha = "d" * 40
        # Try download_url first, then the Git blob endpoint after three failures.
        envelope = json.dumps({"encoding": "none", "content": "", "sha": sha, "download_url": self.RAW_URL}).encode(
            "utf-8"
        )
        with (
            mock.patch(
                "sources._OPENER.open",
                side_effect=[
                    _FakeResponse(envelope),
                    urllib.error.URLError("raw host down"),
                    urllib.error.URLError("raw host down"),
                    urllib.error.URLError("raw host down"),
                    _FakeResponse(self.BODY),
                ],
            ),
            mock.patch("sources.time.sleep"),
        ):
            _, _, raw = load_first_available_raw([self.API_URL])
        self.assertEqual(raw, self.BODY)

    def test_oversized_local_source_is_rejected(self):
        """Reject an oversized source before parsing or silently using a prefix.

        Invalid JSON would fail even if the size limit were removed, so the
        error alone would not test the limit. The second fixture begins with a
        valid document; without the limit, a bounded read could accept that
        prefix and sync against an incomplete source.
        """
        prefix = b'{"players":[{"steamid":"[U:1:100]","attributes":["cheater"]}]}'
        for label, body in (("junk", b"x" * 4096), ("valid JSON prefix", prefix + b" " * 4096)):
            with self.subTest(body=label), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "big.json"
                path.write_bytes(body)
                with mock.patch("sources.MAX_SOURCE_BYTES", 1024), self.assertRaises(SyncError) as caught:
                    load_first_available_raw([str(path)])
                self.assertIn("safety limit", operator_error_text(caught.exception))

    @unittest.skipUnless(Path("/dev/zero").exists(), "needs a special file")
    def test_special_files_are_refused_before_opening(self):
        """A device is not a source file, even if a byte cap could bound its output."""
        real_open = os.open
        with (
            mock.patch("playerlist.os.open", wraps=real_open) as open_file,
            self.assertRaises(SyncError) as raised,
        ):
            sources._read_bytes("/dev/zero")
        self.assertIn("not a regular file", str(raised.exception))
        open_file.assert_not_called()

    @unittest.skipUnless(Path("/dev/zero").exists(), "needs a special file")
    def test_the_open_descriptor_is_checked_against_a_path_replacement(self):
        """Reject a descriptor reported as nonregular after the path check.

        This guards against a special file substituted before open, but does not
        verify that an opened regular file is the same one checked by stat.
        """
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "source.json"
            path.write_bytes(b'{"players": []}')
            special_status = Path("/dev/zero").stat()
            with (
                mock.patch("playerlist.os.fstat", return_value=special_status),
                self.assertRaises(SyncError) as raised,
            ):
                sources._read_bytes(str(path))
        self.assertIn("not a regular file", str(raised.exception))

    @unittest.skipUnless(hasattr(os, "mkfifo"), "needs named pipes")
    def test_fifo_input_is_refused_without_waiting_for_a_writer(self):
        with tempfile.TemporaryDirectory() as tmp:
            fifo = Path(tmp) / "source.fifo"
            os.mkfifo(fifo)
            scripts = Path(__file__).resolve().parents[1] / "scripts"
            code = (
                f"import sys; sys.path.insert(0, {str(scripts)!r})\n"
                "import sources\n"
                f"try:\n    sources._read_bytes({str(fifo)!r})\n"
                "except sources.SyncError as exc:\n    print(exc)\n"
                "else:\n    raise SystemExit('FIFO unexpectedly accepted')\n"
            )
            result = subprocess.run(
                [sys.executable, "-c", code],
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=5,
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("not a regular file", result.stdout)

    def test_malformed_urls_are_clean_errors_not_crashes(self):
        # Malformed IPv6 literals and control characters can make urllib raise
        # ValueError or InvalidURL. Convert these to SyncError so callers can fall
        # back or exit cleanly; neither case should reach the network.
        for url in ("https://[::1", "https://exa\nmple.invalid/"):
            with mock.patch("sources.time.sleep"), self.assertRaises(SyncError):
                load_first_available_raw([url])

    def test_malformed_url_errors_do_not_echo_raw_credentials(self):
        url = "https://user:URL_PASSWORD@example.invalid/a\nb?token=QUERY_SECRET"
        with mock.patch("sources.time.sleep") as sleep, self.assertRaises(SyncError) as caught:
            sources._fetch_bytes(url)
        sleep.assert_not_called()
        message = str(caught.exception)
        self.assertIn("malformed URL or HTTP response", message)
        self.assertNotIn("URL_PASSWORD", message)
        self.assertNotIn("QUERY_SECRET", message)
        self.assertNotIn("\n", message)

    def test_a_wrapped_malformed_url_error_is_not_retried_or_echoed(self):
        url = "https://example.invalid/list?token=URL_SECRET"
        wrapped = urllib.error.URLError(ValueError("URL_PASSWORD must not be logged"))
        with (
            mock.patch("sources._OPENER.open", side_effect=wrapped),
            mock.patch("sources.time.sleep") as sleep,
            self.assertRaises(SyncError) as caught,
        ):
            sources._fetch_bytes(url)
        sleep.assert_not_called()
        self.assertIn("malformed URL or HTTP response", str(caught.exception))
        self.assertNotIn("URL_PASSWORD", str(caught.exception))
        self.assertNotIn("URL_SECRET", str(caught.exception))

    def test_tls_failures_are_retried_and_not_mislabeled_as_malformed_urls(self):
        """SSLCertVerificationError inherits ValueError, but a TLS failure is a network error.

        urllib wraps certificate-verification failures in URLError. Treating
        every ValueError reason as a malformed URL bypasses the retry path and
        publishes a misleading diagnostic; the certificate detail itself must
        remain hidden from logs.
        """
        certificate_error = ssl.SSLCertVerificationError(1, "CERTIFICATE_SECRET")
        wrapped = urllib.error.URLError(certificate_error)
        response = _FakeResponse(self.BODY)
        with (
            mock.patch("sources.FETCH_ATTEMPTS", 2),
            mock.patch("sources._OPENER.open", side_effect=[wrapped, response]) as opener,
            mock.patch("sources.time.sleep") as sleep,
            self.assertLogs("vorobey_sources", level="DEBUG") as captured,
        ):
            document, origin, raw = load_first_available_raw([self.URL])

        self.assertEqual(document["players"][0]["steamid"], "[U:1:100]")
        self.assertEqual(origin, self.URL)
        self.assertEqual(raw, self.BODY)
        self.assertEqual(opener.call_count, 2)
        sleep.assert_called_once_with(sources.RETRY_BACKOFF_SECONDS)
        log = "\n".join(captured.output)
        self.assertIn("TLS error", log)
        self.assertNotIn("malformed URL", log)
        self.assertNotIn("CERTIFICATE_SECRET", log)
        self.assertEqual(sources._safe_fetch_error(certificate_error), "TLS error")
        self.assertEqual(sources._safe_fetch_error(wrapped), "TLS error")

    def test_malformed_http_userinfo_is_not_echoed_from_path_or_nested_url_text(self):
        """``urlsplit()`` treats a URL with no authority as a path, so userinfo can evade normal stripping."""
        for url in (
            "https:user:PATH_PASSWORD@example.invalid/list.json",
            "https:/user:PATH_PASSWORD@example.invalid/list.json",
            "https:///user:PATH_PASSWORD@example.invalid/list.json",
        ):
            with self.subTest(url=url):
                self.assertEqual(sources.redact_url(url), "[malformed URL omitted]")
                shown = sources.redact_urls_in_text(f"Proof: {url}")
                self.assertNotIn("PATH_PASSWORD", shown)
                self.assertIn("[malformed URL omitted]", shown)

                nested = "https://example.invalid/?redirect_uri=" + urllib.parse.quote(url, safe="")
                self.assertNotIn("PATH_PASSWORD", sources.redact_url(nested))

                with (
                    mock.patch("sources._OPENER.open", side_effect=ValueError("malformed")),
                    self.assertRaises(SyncError) as caught,
                ):
                    sources._fetch_bytes(url)
                self.assertNotIn("PATH_PASSWORD", str(caught.exception))

    def test_server_controlled_http_reason_is_not_logged_or_echoed(self):
        url = "https://example.invalid/list?token=URL_SECRET"
        responses = [
            urllib.error.HTTPError(url, 503, "bad token=HTTP_SECRET\n\x1b[2J", Message(), None)
            for _ in range(sources.FETCH_ATTEMPTS)
        ]
        with (
            mock.patch("sources._OPENER.open", side_effect=responses),
            mock.patch("sources.time.sleep"),
            self.assertLogs("vorobey_sources", level="DEBUG") as captured,
            self.assertRaises(SyncError) as caught,
        ):
            sources._fetch_bytes(url)
        output = str(caught.exception) + "\n".join(captured.output)
        for secret in ("URL_SECRET", "HTTP_SECRET", "\x1b"):
            self.assertNotIn(secret, output)
        self.assertIn("HTTP status 503", output)

    def test_fetch_error_descriptions_discard_untrusted_exception_text(self):
        for exc, expected in ((OSError("SECRET"), "network I/O error"), (RuntimeError("SECRET"), "RuntimeError")):
            with self.subTest(exception=type(exc).__name__):
                shown = sources._safe_fetch_error(exc)
                self.assertEqual(shown, expected)

    def test_the_retry_count_comes_from_the_module_constant(self):
        """Read ``FETCH_ATTEMPTS`` at request time so its configured value controls retries."""
        with (
            mock.patch.object(sources, "FETCH_ATTEMPTS", 1),
            mock.patch("sources._OPENER.open", side_effect=urllib.error.URLError("boom")) as opener,
            mock.patch("sources.time.sleep"),
            self.assertRaises(SyncError),
        ):
            load_first_available_raw([self.URL])
        self.assertEqual(opener.call_count, 1)

    def test_the_timeout_comes_from_the_module_constant(self):
        with (
            mock.patch.object(sources, "FETCH_TIMEOUT_SECONDS", 7),
            mock.patch("sources._OPENER.open", return_value=_FakeResponse(self.BODY)) as opener,
        ):
            load_first_available_raw([self.URL])
        self.assertEqual(opener.call_args.kwargs["timeout"], 7)

    def test_http_error_response_body_is_closed(self):
        body = io.BytesIO(b"server error body")
        error = urllib.error.HTTPError(self.URL, 503, "unavailable", Message(), body)
        with (
            mock.patch("sources._OPENER.open", side_effect=[error]),
            mock.patch("sources.FETCH_ATTEMPTS", 1),
            mock.patch("sources.time.sleep"),
            self.assertRaises(SyncError),
        ):
            load_first_available_raw([self.URL])
        self.assertTrue(body.closed)

    def test_http_error_without_a_response_body_is_still_handled(self):
        error = urllib.error.HTTPError(self.URL, 404, "not found", Message(), None)
        # Python 3.14 substitutes an empty BytesIO when ``fp=None``. Close it
        # to avoid a resource warning, then restore ``None`` to exercise the
        # fetcher's no-response-stream branch.
        error.close()
        error.fp = None
        self.assertIsNone(error.fp)
        with (
            mock.patch("sources._OPENER.open", side_effect=[error]),
            mock.patch("sources.time.sleep"),
            self.assertRaises(SyncError),
        ):
            load_first_available_raw([self.URL])

    def test_https_downgrade_redirect_is_refused(self):
        """A redirect from HTTPS to plain HTTP must never be followed: the
        fetched bytes become the snapshot and drive promotions."""
        handler = sources._HttpsOnlyRedirectHandler()
        request = urllib.request.Request("https://example.invalid/list.json")
        with self.assertRaises(SyncError):
            handler.redirect_request(request, None, 302, "Found", Message(), "http://example.invalid/list.json")
        upgraded = handler.redirect_request(request, None, 302, "Found", Message(), "https://cdn.invalid/list.json")
        self.assertEqual(upgraded.full_url, "https://cdn.invalid/list.json")

    def test_a_redirect_to_another_host_does_not_carry_credentials(self):
        """Strip authentication and cookie headers when a redirect changes host or port.

        ``urllib`` otherwise forwards these headers to the new target. The
        fetcher currently adds no application credentials; keep the redirect
        safe if that changes.
        """
        handler = sources._HttpsOnlyRedirectHandler()
        secrets = {
            "Authorization": "Bearer REDIRECT_TOKEN",
            "Proxy-Authorization": "Basic REDIRECT_TOKEN",
            "Cookie": "session=REDIRECT_TOKEN",
            "User-Agent": "tf2bd",
        }
        request = urllib.request.Request("https://raw.githubusercontent.com/o/r/main/l.json", headers=secrets)
        moved = handler.redirect_request(request, None, 302, "Found", Message(), "https://objects.invalid/signed")
        carried = [*moved.headers.items(), *moved.unredirected_hdrs.items()]
        for name, value in carried:
            with self.subTest(header=name):
                self.assertNotIn("REDIRECT_TOKEN", value, f"{name} followed the redirect off-host")
        self.assertGreaterEqual(len(carried), 1, "the redirected request kept no headers at all")
        # The configured User-Agent is a fixed client label, not an auth header; retain it across redirects.
        self.assertEqual(moved.get_header("User-agent"), "tf2bd")

    def test_a_redirect_within_the_same_host_keeps_its_credentials(self):
        """Stripping on every redirect would break ordinary same-host hops.

        The comparison treats hostnames case-insensitively and an omitted
        HTTPS port as 443, so these Location values retain the same origin.
        """
        handler = sources._HttpsOnlyRedirectHandler()
        request = urllib.request.Request(
            "https://raw.githubusercontent.com/o/r/main/l.json",
            headers={"Authorization": "Bearer REDIRECT_TOKEN"},
        )
        for location in (
            "https://raw.githubusercontent.com/o/r/main/other.json",
            "https://RAW.GITHUBUSERCONTENT.COM/o/r/main/other.json",
            "https://raw.githubusercontent.com:443/o/r/main/other.json",
        ):
            with self.subTest(location=location):
                moved = handler.redirect_request(request, None, 302, "Found", Message(), location)
                self.assertEqual(moved.get_header("Authorization"), "Bearer REDIRECT_TOKEN")
        # A different port is a different endpoint, so the token stays behind.
        other_port = handler.redirect_request(
            request, None, 302, "Found", Message(), "https://raw.githubusercontent.com:8443/o/r/main/x.json"
        )
        self.assertIsNone(other_port.get_header("Authorization"))
        # The same comparison, read the other way round: a request that is
        # already on a non-default port may not hand its token to the default
        # one either. Only checking the Location side would miss this.
        from_other_port = urllib.request.Request(
            "https://raw.githubusercontent.com:8443/o/r/main/l.json",
            headers={"Authorization": "Bearer REDIRECT_TOKEN"},
        )
        for location in (
            "https://raw.githubusercontent.com/o/r/main/x.json",
            "https://raw.githubusercontent.com:443/o/r/main/x.json",
            "https://raw.githubusercontent.com:9443/o/r/main/x.json",
        ):
            with self.subTest(from_port=8443, location=location):
                moved = handler.redirect_request(from_other_port, None, 302, "Found", Message(), location)
                self.assertIsNone(moved.get_header("Authorization"))
        stays = handler.redirect_request(
            from_other_port, None, 302, "Found", Message(), "https://raw.githubusercontent.com:8443/o/r/main/x.json"
        )
        self.assertEqual(stays.get_header("Authorization"), "Bearer REDIRECT_TOKEN")

    def test_an_explicit_zero_port_is_not_treated_as_the_default_port(self):
        handler = sources._HttpsOnlyRedirectHandler()
        request = urllib.request.Request(
            "https://raw.githubusercontent.com:0/o/r/main/l.json",
            headers={"Authorization": "Bearer REDIRECT_TOKEN"},
        )
        moved = handler.redirect_request(
            request, None, 302, "Found", Message(), "https://raw.githubusercontent.com/o/r/main/x.json"
        )
        self.assertIsNone(moved.get_header("Authorization"))

    def test_a_redirect_urllib_declines_to_follow_stays_declined(self):
        """``urllib`` returning no request means "do not redirect".

        The base class raises for the cases it refuses today, so this path is
        defensive -- but it must stay a clean "no" rather than becoming an
        attribute error on None if a future release starts returning it.
        """
        handler = sources._HttpsOnlyRedirectHandler()
        request = urllib.request.Request("https://raw.githubusercontent.com/o/r/main/l.json")
        with mock.patch.object(urllib.request.HTTPRedirectHandler, "redirect_request", return_value=None):
            self.assertIsNone(
                handler.redirect_request(request, None, 302, "Found", Message(), "https://cdn.invalid/x.json")
            )

    def test_a_malformed_port_in_a_redirect_does_not_keep_credentials(self):
        """A Location with an invalid port is not a trusted host/port match."""
        handler = sources._HttpsOnlyRedirectHandler()
        request = urllib.request.Request(
            "https://raw.githubusercontent.com/o/r/main/l.json",
            headers={"Authorization": "Bearer REDIRECT_TOKEN"},
        )
        moved = handler.redirect_request(
            request, None, 302, "Found", Message(), "https://raw.githubusercontent.com:99999/o/r/main/x.json"
        )
        self.assertIsNone(moved.get_header("Authorization"))

    def test_downgrade_redirect_error_redacts_credentials_in_location(self):
        handler = sources._HttpsOnlyRedirectHandler()
        request = urllib.request.Request("https://example.invalid/list.json")
        location = "http://cdn.invalid/list.json?token=REDIRECT_SECRET"
        with self.assertRaises(SyncError) as caught:
            handler.redirect_request(request, None, 302, "Found", Message(), location)
        self.assertNotIn("REDIRECT_SECRET", str(caught.exception))
        self.assertIn("token=REDACTED", str(caught.exception))

    def test_an_overlong_redirect_is_refused_before_url_parsing(self):
        handler = sources._HttpsOnlyRedirectHandler()
        request = urllib.request.Request("https://example.invalid/list.json")
        location = "https://cdn.invalid/list?" + "ref=1&" * 2_000
        with (
            mock.patch("sources.urllib.parse.urlparse", side_effect=AssertionError("must short-circuit")),
            self.assertRaises(SyncError) as caught,
        ):
            handler.redirect_request(request, None, 302, "Found", Message(), location)
        self.assertIn("longer than 4,096 characters", str(caught.exception))

    def test_relative_redirect_cannot_grow_past_the_url_limit(self):
        prefix = "https://example.invalid/"
        base_url = prefix + "a" * (sources._MAX_URL_PARSE_CHARS - len(prefix) - 1) + "/"
        request = urllib.request.Request(base_url)
        # urllib resolves a relative Location before invoking redirect_request;
        # validate the absolute target rather than the short header value.
        location = sources.urllib.parse.urljoin(base_url, "b" * 100)
        self.assertGreater(len(location), sources._MAX_URL_PARSE_CHARS)
        with (
            mock.patch("sources.urllib.parse.urlparse", side_effect=AssertionError("must short-circuit")),
            self.assertRaises(SyncError) as caught,
        ):
            sources._HttpsOnlyRedirectHandler().redirect_request(request, None, 302, "Found", Message(), location)
        self.assertIn("longer than 4,096 characters", str(caught.exception))

    def test_body_exactly_at_the_size_limit_is_accepted(self):
        with (
            mock.patch("sources._OPENER.open", return_value=_FakeResponse(self.BODY)),
            mock.patch("sources.MAX_SOURCE_BYTES", len(self.BODY)),
        ):
            _, _, raw = load_first_available_raw([self.URL])
        self.assertEqual(raw, self.BODY)
        with (
            mock.patch("sources._OPENER.open", return_value=_FakeResponse(self.BODY)),
            mock.patch("sources.MAX_SOURCE_BYTES", len(self.BODY) - 1),
            self.assertRaises(SyncError),
        ):
            load_first_available_raw([self.URL])

    def test_network_errors_are_retried_with_backoff(self):
        with (
            mock.patch("sources._OPENER.open", side_effect=urllib.error.URLError("down")) as opener,
            mock.patch("sources.time.sleep") as sleep,
            self.assertRaises(SyncError),
        ):
            load_first_available_raw([self.URL])
        self.assertEqual(opener.call_count, sources.FETCH_ATTEMPTS)
        self.assertEqual(sleep.call_count, sources.FETCH_ATTEMPTS - 1)
        # Check positive, nondecreasing delays and the final delay in addition
        # to the attempt count; zero-delay retries could hammer the source.
        backoffs = [call.args[0] for call in sleep.call_args_list]
        self.assertTrue(all(delay > 0 for delay in backoffs), backoffs)
        self.assertEqual(backoffs, sorted(backoffs))
        self.assertEqual(backoffs[-1], sources.RETRY_BACKOFF_SECONDS * (sources.FETCH_ATTEMPTS - 1))

    def test_local_source_exactly_at_the_limit_is_accepted(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "exact.json"
            path.write_bytes(self.BODY)
            with mock.patch("sources.MAX_SOURCE_BYTES", len(self.BODY)):
                _, _, raw = load_first_available_raw([str(path)])
        self.assertEqual(raw, self.BODY)

    def test_the_content_length_digit_cap_is_exact(self):
        """The parser accepts ten significant digits and uses a sentinel beyond them.

        The bound prevents an arbitrarily long significant value from reaching ``int()``.
        Values with more than ten significant digits are represented by the
        over-limit sentinel; the test pins the last exact value and the first
        sentinel case. Leading zeros do not increase the significant-digit count.
        """
        for header, expected in (
            ("9" * 10, 9_999_999_999),
            ("9" * 11, sources.MAX_SOURCE_BYTES + 1),
            # Leading zeros are not significant and do not spend the budget.
            ("0" * 50 + "7", 7),
        ):
            with self.subTest(header=f"{len(header)} chars"):
                response = _FakeResponse(b"", {"Content-Length": header})
                self.assertEqual(sources._declared_length(response), expected)

    def test_an_unusable_value_is_quoted_verbatim_up_to_the_example_limit(self):
        """At the limit the reader still gets the exact text to search for."""
        cap = sources.MAX_SKIPPED_EXAMPLES_CHARS
        at_limit = "[U:1:" + "9" * (cap - 6) + "]"
        self.assertEqual(len(at_limit), cap)
        self.assertEqual(sources._unusable_preview(at_limit), at_limit)

        one_longer = at_limit + "9"
        self.assertNotEqual(sources._unusable_preview(one_longer), one_longer)

    def test_classifying_a_scheme_parses_up_to_the_limit_and_guesses_after_it(self):
        """Parse values up to the limit and use the prefix shortcut beyond it.

        The shortcut avoids parsing oversized input, but can classify a
        malformed URL as HTTP(S). This test pins that intentional difference
        at the length boundary.
        """
        head = "https://["  # An unclosed IPv6 bracket: not a parsable URL.
        at_limit = head + "y" * (sources._MAX_URL_PARSE_CHARS - len(head))
        self.assertEqual(len(at_limit), sources._MAX_URL_PARSE_CHARS)

        self.assertEqual(sources.http_scheme(at_limit), "")
        self.assertEqual(sources.http_scheme(at_limit + "y"), "https")

        # A well-formed URL answers the same on either side of the boundary.
        good_head = "https://ok.invalid/"
        good = good_head + "y" * (sources._MAX_URL_PARSE_CHARS - len(good_head))
        self.assertEqual(sources.http_scheme(good), "https")
        self.assertEqual(sources.http_scheme(good + "y"), "https")

        # A non-ASCII scheme lookalike stays invalid both before and after the shortcut.
        unicode_head = "http\u017f://ok.invalid/"
        unicode_at_limit = unicode_head + "y" * (sources._MAX_URL_PARSE_CHARS - len(unicode_head))
        self.assertEqual(sources.http_scheme(unicode_at_limit), "")
        self.assertEqual(sources.http_scheme(unicode_at_limit + "y"), "")

    def test_a_source_url_of_exactly_the_parse_limit_is_still_fetched(self):
        """The redactor and fetch gate must accept the same URL-length boundary.

        ``redact_url`` is already pinned at the boundary, but downloading
        uses a separate check against the same constant. This test accepts
        a URL at the limit and rejects one character beyond it.
        """
        head = "https://ok.invalid/p?x="
        at_limit = head + "y" * (sources._MAX_URL_PARSE_CHARS - len(head))
        self.assertEqual(len(at_limit), sources._MAX_URL_PARSE_CHARS)

        with mock.patch("sources._OPENER.open", return_value=_FakeResponse(self.BODY)):
            _, _, raw = load_first_available_raw([at_limit])
        self.assertEqual(raw, self.BODY)

        with (
            mock.patch("sources._OPENER.open", return_value=_FakeResponse(self.BODY)),
            self.assertRaises(SyncError) as caught,
        ):
            load_first_available_raw([at_limit + "y"])
        self.assertIn("longer than 4,096 characters", operator_error_text(caught.exception))

    def test_a_redirect_of_exactly_the_url_limit_is_followed(self):
        """Same constant, third gate: the redirect handler's own length check."""
        head = "https://raw.githubusercontent.com/o/r/main/"
        at_limit = head + "y" * (sources._MAX_URL_PARSE_CHARS - len(head))
        self.assertEqual(len(at_limit), sources._MAX_URL_PARSE_CHARS)
        handler = sources._HttpsOnlyRedirectHandler()
        request = urllib.request.Request("https://raw.githubusercontent.com/o/r/main/l.json")

        moved = handler.redirect_request(request, None, 302, "Found", Message(), at_limit)

        self.assertEqual(moved.full_url, at_limit)
        with self.assertRaises(SyncError) as caught:
            handler.redirect_request(request, None, 302, "Found", Message(), at_limit + "y")
        self.assertIn("longer than 4,096 characters", str(caught.exception))

    def test_the_in_prose_nested_walk_refuses_at_exactly_the_depth_limit(self):
        """The second place the depth limit is enforced, reached from prose.

        ``_redact_nested_url``, which prose query values reach, enforces the same
        depth limit. One step inside the limit the inspection still runs, so the
        boundary is exact on both sides.
        """
        nested = "https://user:PROSE_AT_LIMIT_SECRET@client.invalid/callback"
        for _ in range(6):
            nested = sources.urllib.parse.quote(nested, safe="")

        self.assertEqual(
            sources._redact_nested_url(nested, sources._MAX_NESTED_URL_DEPTH),
            "[nested URL omitted: too deep to inspect safely]",
        )
        # One step inside the limit it still does the inspection it exists for.
        inspected = sources._redact_nested_url(nested, sources._MAX_NESTED_URL_DEPTH - 1)
        self.assertEqual(inspected, "https://client.invalid/callback")

    def test_declared_length_boundary_is_exact(self):
        for declared, accepted in ((len(self.BODY), True), (len(self.BODY) + 1, False)):
            response = _FakeResponse(self.BODY, {"Content-Length": str(declared)})
            with (
                mock.patch("sources._OPENER.open", return_value=response),
                mock.patch("sources.MAX_SOURCE_BYTES", len(self.BODY)),
                mock.patch("sources.time.sleep"),
            ):
                if accepted:
                    _, _, raw = load_first_available_raw([self.URL])
                    self.assertEqual(raw, self.BODY)
                else:
                    with self.assertRaises(SyncError):
                        load_first_available_raw([self.URL])
                    self.assertEqual(response.read_count, 0)  # Reject the response before reading its body.

    def test_a_body_shorter_than_its_declared_length_is_retried(self):
        """A connection that dies mid-body must not hand back partial bytes."""
        short = _FakeResponse(self.BODY[:10], {"Content-Length": str(len(self.BODY))})
        (document, _, raw), calls = self.fetch([short, _FakeResponse(self.BODY)])
        self.assertEqual(raw, self.BODY)
        self.assertEqual(len(document["players"]), 1)
        self.assertEqual(calls, 2)

    def test_a_permanently_short_body_fails_after_every_attempt(self):
        short = _FakeResponse(self.BODY[:10], {"Content-Length": str(len(self.BODY))})
        with (
            mock.patch("sources._OPENER.open", side_effect=lambda *_, **__: short) as urlopen,
            mock.patch("sources.time.sleep"),
            self.assertRaises(SyncError) as caught,
        ):
            load_first_available_raw([self.URL])
        self.assertEqual(urlopen.call_count, sources.FETCH_ATTEMPTS)
        self.assertIn("received 10 of", operator_error_text(caught.exception))

    def test_a_chunked_body_that_ends_early_is_retried(self):
        broken = http.client.IncompleteRead(partial=self.BODY[:10], expected=len(self.BODY))
        (document, _, raw), calls = self.fetch([broken, _FakeResponse(self.BODY)])
        self.assertEqual(raw, self.BODY)
        self.assertEqual(len(document["players"]), 1)
        self.assertEqual(calls, 2)

    def test_a_permanently_truncated_chunked_body_fails_after_every_attempt(self):
        """The final attempt has no backoff left: it must still raise, not hang."""
        broken = http.client.IncompleteRead(partial=self.BODY[:10], expected=len(self.BODY))
        with (
            mock.patch("sources._OPENER.open", side_effect=broken) as urlopen,
            mock.patch("sources.time.sleep") as sleep,
            self.assertRaises(SyncError),
        ):
            load_first_available_raw([self.URL])
        self.assertEqual(urlopen.call_count, sources.FETCH_ATTEMPTS)
        self.assertEqual(sleep.call_count, sources.FETCH_ATTEMPTS - 1)

    def test_server_errors_are_retried_and_client_errors_are_not(self):
        for code, expected_attempts in (
            (500, sources.FETCH_ATTEMPTS),
            (599, sources.FETCH_ATTEMPTS),
            (600, 1),
            (404, 1),
            # Retry 429 rate-limit responses; a later attempt may succeed.
            (sources.TOO_MANY_REQUESTS, sources.FETCH_ATTEMPTS),
            (428, 1),
        ):
            error = urllib.error.HTTPError(self.URL, code, "boom", Message(), None)
            with (
                mock.patch("sources._OPENER.open", side_effect=error) as opener,
                mock.patch("sources.time.sleep") as sleep,
                self.assertRaises(SyncError),
            ):
                load_first_available_raw([self.URL])
            self.assertEqual(opener.call_count, expected_attempts, f"HTTP {code}")
            # Do not sleep after the final attempt.
            self.assertEqual(sleep.call_count, expected_attempts - 1, f"HTTP {code}")

    def test_backoff_grows_linearly_between_attempts(self):
        error = urllib.error.HTTPError(self.URL, 503, "boom", Message(), None)
        with (
            mock.patch("sources._OPENER.open", side_effect=error),
            mock.patch("sources.time.sleep") as sleep,
            self.assertRaises(SyncError),
        ):
            load_first_available_raw([self.URL])
        self.assertEqual(
            [call.args[0] for call in sleep.call_args_list],
            [sources.RETRY_BACKOFF_SECONDS * attempt for attempt in range(1, sources.FETCH_ATTEMPTS)],
        )

    def test_non_ascii_content_length_is_ignored_instead_of_crashing(self):
        """``str.isdigit()`` accepts ``"²"``, but ``int()`` rejects it.

        Ignore the malformed header and apply the byte cap after downloading,
        rather than raising an exception.
        """
        response = _FakeResponse(self.BODY, {"Content-Length": "²"})
        with mock.patch("sources._OPENER.open", return_value=response), mock.patch("sources.time.sleep"):
            _, _, raw = load_first_available_raw([self.URL])
        self.assertEqual(raw, self.BODY)
        self.assertEqual(response.read_count, 1)

    def test_oversized_content_lengths_are_rejected_before_reading_the_body(self):
        """Reject both valid over-limit lengths and hostile digit strings before download."""
        cases = (
            ("above configured byte limit", str(10 * 1024 * 1024), 1024),
            ("excessive significant digits", "9" * 5_000, sources.MAX_SOURCE_BYTES),
        )
        for name, content_length, max_bytes in cases:
            with self.subTest(header=name):
                response = _FakeResponse(self.BODY, {"Content-Length": content_length})
                with (
                    mock.patch("sources._OPENER.open", return_value=response),
                    mock.patch("sources.MAX_SOURCE_BYTES", max_bytes),
                    mock.patch("sources.time.sleep"),
                    self.assertRaises(SyncError),
                ):
                    load_first_available_raw([self.URL])
                self.assertEqual(response.read_count, 0, "reject the header before downloading its body")

    def test_transient_http_error_is_retried_until_success(self):
        error = urllib.error.HTTPError(self.URL, 503, "unavailable", Message(), None)
        (_, _, raw), calls = self.fetch([error, error, _FakeResponse(self.BODY)])
        self.assertEqual(raw, self.BODY)
        self.assertEqual(calls, 3)

    def test_a_non_utf8_source_is_reported_as_an_encoding_problem(self):
        """'not valid JSON' would send the operator hunting for a syntax error."""
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "latin1.json"
            path.write_bytes(b'{"players": [{"steamid": "[U:1:1]", "last_seen": {"player_name": "\xe9"}}]}')
            with self.assertRaises(SyncError) as caught:
                load_first_available_raw([str(path)])
        self.assertIn("not valid UTF-8", operator_error_text(caught.exception))
        self.assertNotIn("not valid JSON", operator_error_text(caught.exception))

    def test_a_utf8_bom_is_accepted_and_still_snapshotted_verbatim(self):
        body = b'{"players": [{"steamid": "[U:1:100]"}]}'
        payload = b"\xef\xbb\xbf" + body
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bom.json"
            path.write_bytes(payload)
            document, _, raw = load_first_available_raw([str(path)])
        self.assertEqual(document["players"][0]["steamid"], "[U:1:100]")
        self.assertEqual(raw, payload)  # The UTF-8 BOM survives into the snapshot unchanged.

    def test_recognized_non_http_url_schemes_are_not_reported_as_missing_files(self):
        """Known non-HTTP(S) schemes should not masquerade as missing local paths."""
        for source, scheme in (
            ("ftp://example.invalid/list.json", "ftp"),
            ("sftp://example.invalid/list.json", "sftp"),
            ("FILE:///etc/passwd", "file"),
        ):
            with self.subTest(source=source):
                with self.assertRaises(SyncError) as caught:
                    sources._read_bytes(source)
                message = str(caught.exception)
                self.assertIn(f"unsupported source URL scheme {scheme!r}", message)
                self.assertNotIn("No such file", message)

    def test_a_windows_drive_path_is_still_a_local_file(self):
        """Treat this Windows drive path as local, not as an unsupported URL."""
        with self.assertRaises(SyncError) as caught:
            sources._read_bytes("C:\\lists\\playerlist.json")
        self.assertIn("cannot read", str(caught.exception))
        self.assertNotIn("unsupported source URL scheme", str(caught.exception))


class SnapshotReadTests(unittest.TestCase):
    def test_the_snapshot_file_limit_is_exact(self):
        body = b'{"players": [{"steamid": "[U:1:1]"}]}'
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "snap.json"
            path.write_bytes(body + b" " * (200 - len(body)))
            with mock.patch.object(sources, "MAX_FILE_BYTES", 200):
                index, raw = sources.load_snapshot(path)
                self.assertEqual(len(index.by_steamid), 1)
                self.assertEqual(raw, body + b" " * (200 - len(body)))
                path.write_bytes(body + b" " * (201 - len(body)))
                with self.assertRaises(SyncError):
                    sources.load_snapshot(path)

    def test_snapshot_path_errors_redact_url_like_credentials_before_clipping(self):
        secret = "SNAPSHOT_SECRET"
        path = Path("https:/user:" + secret + "x" * 180 + "@example.invalid/snapshot.json")
        with (
            mock.patch.object(Path, "stat", side_effect=OSError(13, "Permission denied", str(path))),
            self.assertRaises(SyncError) as caught,
        ):
            sources.load_snapshot(path)
        # The diagnostic wording may vary; it must omit the credential and stay within the limit.
        self.assertNotIn(secret, str(caught.exception))
        self.assertTrue("omitted" in str(caught.exception))
        self.assertLessEqual(len(str(caught.exception)), 300)

    def test_a_self_referential_symlink_is_a_read_error_not_a_missing_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "loop.json"
            path.symlink_to(path)
            with self.assertRaises(SyncError) as caught:
                sources.load_snapshot(path)
            message = str(caught.exception).lower()
            self.assertTrue("symbolic link loop" in message or "too many levels of symbolic links" in message)
            self.assertTrue(path.is_symlink())

    def test_a_two_link_symlink_loop_is_a_read_error_not_a_missing_snapshot(self):
        """A loop through two links is reported by stat(), never treated as absent."""
        with tempfile.TemporaryDirectory() as tmp:
            first = Path(tmp) / "first.json"
            second = Path(tmp) / "second.json"
            first.symlink_to(second)
            second.symlink_to(first)
            with self.assertRaises(SyncError) as caught:
                sources.load_snapshot(first)
            self.assertIn("cannot read", str(caught.exception))

    def test_a_path_the_os_cannot_stat_is_a_read_error_not_a_crash(self):
        """An overlong path is a read error, never a missing baseline."""
        path = Path("/tmp") / ("d" * 200) / "snap.json"
        with (
            mock.patch.object(Path, "stat", side_effect=OSError(36, "File name too long", str(path))),
            self.assertRaises(SyncError) as caught,
        ):
            sources.load_snapshot(path)
        self.assertIn("cannot read", str(caught.exception))
        self.assertIn("File name too long", str(caught.exception))

    def test_a_snapshot_stat_failure_is_never_mistaken_for_a_missing_file(self):
        """Do not treat a failed ``stat()`` as a missing snapshot because ``Path.exists()`` returned ``False``."""
        path = Path("/tmp/restricted/snapshot.json")
        with (
            mock.patch.object(Path, "stat", side_effect=PermissionError(13, "Permission denied", str(path))),
            mock.patch.object(Path, "exists", return_value=False),
            self.assertRaises(SyncError) as caught,
        ):
            sources.load_snapshot(path)
        self.assertIn("Permission denied", str(caught.exception))


class CredentialVocabularyTests(unittest.TestCase):
    """Keep credential-name matching consistent across both redactors.

    ``sources`` checks URL query names, while ``playerlist`` checks fields in
    free-form diagnostic text. Both use the shared marker list; these tests
    compare their decisions for representative sensitive and harmless names.
    """

    CREDENTIAL_NAMES = (
        "token",
        "access_token",
        "refresh_token",
        "api_key",
        "apikey",
        "api-key",
        "appkey",
        "key",
        "ssh_key",
        "private_key",
        "secret",
        "client_secret",
        "password",
        "passwd",
        "pwd",
        "pass",
        "passphrase",
        "auth",
        "authorization",
        "bearer",
        "session",
        "sessionid",
        "cookie",
        "csrf",
        "xsrf",
        "signature",
        "sig",
        "hmac",
        "nonce",
        "otp",
        "mfa",
        "credential",
        "jwt",
        "oauth",
        "x-api-key",
        "assertion",
        "saml",
        "x-amz-date",
    )
    HARMLESS_NAMES = ("steamid", "attributes", "proof", "players", "v", "si", "list", "page", "foo:bar")

    def test_every_credential_name_is_caught_by_both_modules(self):
        for name in self.CREDENTIAL_NAMES:
            with self.subTest(name=name):
                self.assertTrue(
                    playerlist_module._is_secret_field_name(name),
                    f"{name} would be printed in a diagnostic",
                )
                self.assertTrue(
                    sources._has_sensitive_query_name(name),
                    f"{name} would be published in a URL",
                )

    def test_the_two_modules_never_disagree(self):
        """Keep both redactors' behavior aligned in either direction.

        Overmatching is intentional: both modules must redact a word that
        contains a marker as a substring (for example, ``monkey`` contains
        ``key``).
        """
        for name in self.CREDENTIAL_NAMES + self.HARMLESS_NAMES + ("monkey", "passage", "encode"):
            with self.subTest(name=name):
                self.assertEqual(
                    playerlist_module._is_secret_field_name(name),
                    sources._has_sensitive_query_name(name),
                    f"the redactors disagree about {name!r}",
                )

    def test_ordinary_playerlist_fields_are_still_readable(self):
        """Over-matching must not swallow the words a diagnostic needs."""
        for name in self.HARMLESS_NAMES:
            with self.subTest(name=name):
                self.assertFalse(playerlist_module._is_secret_field_name(name))

    # Credential names hidden by control/format characters, compatibility
    # lookalikes, encoding, or punctuation. Format characters such as the soft
    # hyphen must be stripped before matching, and compatibility forms must fold
    # onto the ASCII letters they imitate.
    DISGUISED_NAMES = (
        ("soft hyphen", "to\u00adken"),
        ("zero-width space", "to\u200bken"),
        ("zero-width joiner", "to\u200dken"),
        ("byte-order mark", "to\ufeffken"),
        ("full-width letters", "\uff54\uff4f\uff4b\uff45\uff4e"),
        ("kelvin sign", "\u212aey"),
        ("long s", "\u017fecret"),
        ("percent-encoded", "to%6Ben"),
        ("html reference", "to&#107;en"),
        ("colon separator", "to:ken"),
        ("percent-encoded colon", "to%3Aken"),
    )

    def test_a_disguised_credential_name_is_still_redacted(self):
        for label, name in self.DISGUISED_NAMES:
            with self.subTest(spelling=label):
                self.assertTrue(
                    playerlist_module._is_secret_field_name(name),
                    f"{label} would be printed in a diagnostic",
                )
                self.assertTrue(
                    sources._has_sensitive_query_name(name),
                    f"{label} would be published in a URL",
                )

    def test_folding_is_by_unicode_category_not_a_fixed_list(self):
        """Remove control, format, and separator characters when folding names.

        The cases include U+00AD, which a fixed per-character list can omit.
        """
        for code in ("\u0000", "\u001f", "\u007f", "\u00ad", "\u061c", "\u2060", "\u206a", "\u3000", "\ufff9"):
            with self.subTest(char=hex(ord(code))):
                self.assertEqual(playerlist_module.fold_name_for_matching(f"to{code}ken"), "token")


if __name__ == "__main__":
    unittest.main(verbosity=2)
