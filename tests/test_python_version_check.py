"""Tests for the monthly Python version check.

The checker proposes a Python series only when every pinned CI tool's PyPI
classifiers declare support for it. Its critical false positive is proposing
an unsupported series. These tests cover missing classifiers, prereleases,
malformed metadata, and other inputs that must not produce a proposal. When
an upgrade is proposed, the workflow also runs the full suite and a real-sync
comparison.
"""

from __future__ import annotations

import argparse
import ast
import base64
import contextlib
import dataclasses
import inspect
import io
import json
import logging
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import _support  # (puts scripts/ on sys.path and isolates GITHUB_OUTPUT and GITHUB_STEP_SUMMARY)

import python_version_check as checker
import report
from sources import SyncError

MANIFEST_URL = checker.MANIFEST_URL

WORKFLOW = 'on:\n  schedule: []\n\nenv:\n  PYTHON_VERSION: "3.12"\n\njobs:\n  checks:\n'
PINS = '[dependency-groups]\nci = [\n    "ruff==0.17.6",\n    "mypy==2.4.1",\n]\n\n[tool.ruff]\n'


@contextlib.contextmanager
def quiet_logger():
    """Keep the check's own logging out of the test runner's output."""
    logging.disable(logging.CRITICAL)
    try:
        yield
    finally:
        logging.disable(logging.NOTSET)


def manifest(*releases: str, stable: bool | str = True) -> bytes:
    """A runner-image manifest listing the given releases."""
    return json.dumps([{"version": release, "stable": stable} for release in releases]).encode()


def pypi(*series: str) -> bytes:
    """A PyPI response whose classifiers claim support for the given series."""
    classifiers = [f"Programming Language :: Python :: {item}" for item in series]
    return json.dumps({"info": {"classifiers": classifiers}}).encode()


def fetcher(manifest_body: bytes, **tools: bytes):
    """A fetch function answering the manifest and each tool URL from memory."""

    def fetch(url: str) -> bytes:
        if url in (MANIFEST_URL, checker.MANIFEST_RAW_URL):
            return manifest_body
        for name, body in tools.items():
            if f"/{name}/" in url:
                return body
        raise AssertionError(f"unexpected fetch: {url}")

    return fetch


class DecisionTests(unittest.TestCase):
    """What the check proposes, given what the tools claim."""

    def gather(self, releases, ruff, mypy, workflow=WORKFLOW):
        return checker.gather(workflow, PINS, fetcher(manifest(*releases), ruff=pypi(*ruff), mypy=pypi(*mypy)))

    def test_it_proposes_the_newest_version_every_tool_supports(self):
        decision = self.gather(["3.12.16", "3.13.9", "3.14.10"], ["3.13", "3.14"], ["3.13", "3.14"])
        self.assertEqual(decision.target, "3.14")
        self.assertTrue(decision.upgrade)

    def test_one_unsupported_tool_blocks_the_upgrade(self):
        decision = self.gather(["3.12.16", "3.14.10"], ["3.12", "3.14"], ["3.12"])
        self.assertIsNone(decision.target)
        self.assertFalse(decision.upgrade)

    def test_target_selection_skips_unsupported_series_and_falls_back_to_common_support(self):
        """Choose the newest common target, whether that means skipping or falling back."""
        releases = ["3.12.16", "3.13.9", "3.14.10"]
        cases = (
            ("skip unsupported intermediate series", ["3.12", "3.14"], ["3.12", "3.14"], "3.14"),
            ("fall back when one tool lacks newest", ["3.13", "3.14"], ["3.13"], "3.13"),
        )
        for name, ruff, mypy, expected in cases:
            with self.subTest(case=name):
                decision = self.gather(releases, ruff, mypy)
                self.assertEqual(decision.target, expected)

    def test_each_verdict_says_what_that_tool_claimed_about_the_measured_series(self):
        """Verify per-tool verdicts separately from the selected target.

        The tests above check ``target``, but do not verify the individual tool
        results used to render the report. The table could show inverted or
        duplicated verdicts while the selected target remained correct.
        """
        decision = self.gather(["3.12.16", "3.14.10"], ["3.12", "3.14"], ["3.12"])
        self.assertIsNone(decision.target)
        self.assertEqual(
            {verdict.name: verdict.supported for verdict in decision.verdicts},
            {"ruff": True, "mypy": False},
            "each tool's row must carry that tool's own answer",
        )

    def test_with_nothing_proposed_the_tools_are_measured_against_the_blocked_series(self):
        """Identify the series whose support is being evaluated when no upgrade qualifies.

        In that case, verdicts are measured against the newest candidate. If
        the fallback were missing, the report could list tools without
        identifying the series.
        """
        decision = self.gather(["3.12.16", "3.14.10"], ["3.12"], ["3.12"])
        self.assertIsNone(decision.target)
        self.assertEqual(decision.candidate, "3.14")
        self.assertEqual([verdict.supported for verdict in decision.verdicts], [False, False])
        body = checker.render_report(decision, "2026-12-01 06:00 UTC")
        self.assertIn("| Tool | Pinned version | Supports 3.14 |", body)

    def test_a_tool_supporting_the_target_is_not_marked_blocked(self):
        """Each tool verdict must reflect its classifier's support for the selected series."""
        decision = self.gather(["3.12.16", "3.14.10"], ["3.12", "3.14"], ["3.12", "3.14"])
        self.assertEqual(decision.target, "3.14")
        self.assertEqual([verdict.supported for verdict in decision.verdicts], [True, True])

    def test_it_proposes_nothing_when_already_current(self):
        decision = self.gather(["3.12.16"], ["3.12"], ["3.12"])
        self.assertIsNone(decision.target)
        self.assertIsNone(decision.candidate)

    def test_it_never_proposes_a_downgrade(self):
        """A manifest with no series newer than the pin must not cause a downgrade."""
        workflow = WORKFLOW.replace("3.12", "3.14")
        decision = self.gather(["3.12.16", "3.13.9"], ["3.12", "3.13"], ["3.12", "3.13"], workflow=workflow)
        self.assertIsNone(decision.target)

    def test_a_tool_that_publishes_no_classifiers_blocks_the_upgrade(self):
        """A missing support classifier does not establish compatibility."""
        fetch = fetcher(manifest("3.12.16", "3.14.10"), ruff=pypi("3.12", "3.14"), mypy=b'{"info": {}}')
        self.assertIsNone(checker.gather(WORKFLOW, PINS, fetch).target)

    def test_prereleases_are_not_offered(self):
        """``stable`` must be exactly True, never merely truthy."""
        fetch = fetcher(
            manifest("3.12.16", "3.15.0", stable="true"), ruff=pypi("3.12", "3.15"), mypy=pypi("3.12", "3.15")
        )
        with self.assertRaises(SyncError):
            checker.gather(WORKFLOW, PINS, fetch)

    def test_a_mixed_manifest_keeps_only_the_stable_entries(self):
        body = json.dumps(
            [
                {"version": "3.12.16", "stable": True},
                {"version": "3.15.0", "stable": False},
                {"version": "3.15.1", "stable": "yes"},
            ]
        ).encode()
        decision = checker.gather(WORKFLOW, PINS, fetcher(body, ruff=pypi("3.12", "3.15"), mypy=pypi("3.12", "3.15")))
        self.assertIsNone(decision.target)
        self.assertEqual(decision.newest, "3.12")

    def test_it_reports_the_newest_patch_of_a_series(self):
        decision = self.gather(["3.14.1", "3.14.10", "3.14.9"], ["3.14"], ["3.14"])
        self.assertEqual(decision.releases["3.14"], "3.14.10")

    def test_series_are_compared_as_numbers_not_strings(self):
        """Compare series numerically so 3.10 ranks above 3.9."""
        decision = self.gather(["3.9.22", "3.10.18"], ["3.9", "3.10"], ["3.9", "3.10"])
        self.assertEqual(decision.newest, "3.10")

    def test_support_is_read_for_the_pinned_version_not_the_newest(self):
        """CI installs the pin, so the pin is what has to support the runtime."""
        seen: list[str] = []

        def fetch(url: str) -> bytes:
            seen.append(url)
            return manifest("3.12.16") if url == MANIFEST_URL else pypi("3.12")

        checker.gather(WORKFLOW, PINS, fetch)
        self.assertIn(checker.PYPI_URL.format(name="ruff", version="0.17.6"), seen)
        self.assertIn(checker.PYPI_URL.format(name="mypy", version="2.4.1"), seen)


class BadInputTests(unittest.TestCase):
    """Reject malformed local pins and remote metadata explicitly."""

    def assert_manifest_download_fallback(self, body: bytes, download_url: str, content: bytes) -> None:
        """Check that a Contents API envelope falls through to its allowed file URL."""
        responses = {checker.MANIFEST_URL: body, download_url: content}
        seen: list[str] = []

        def fetch(url: str) -> bytes:
            seen.append(url)
            if url not in responses:
                raise AssertionError(f"unexpected fetch: {url}")
            return responses[url]

        self.assertEqual(checker.fetch_manifest(fetch), json.loads(content))
        self.assertEqual(seen, [checker.MANIFEST_URL, download_url])

    def test_a_manifest_that_is_not_a_list_is_an_error(self):
        with self.assertRaises(SyncError):
            checker.newest_releases({"versions": []})

    def test_a_manifest_with_no_stable_release_is_an_error(self):
        with self.assertRaises(SyncError):
            checker.newest_releases([{"version": "3.15.0", "stable": False}])

    def test_junk_version_strings_are_ignored(self):
        self.assertEqual(
            checker.newest_releases([{"version": "3.14", "stable": True}, {"version": "3.14.2", "stable": True}]),
            {"3.14": "3.14.2"},
        )

    def test_malformed_remote_version_components_are_ignored_safely(self):
        """Untrusted version strings must not reach int() with arbitrary digit counts."""
        oversized = "9" * 5_000
        manifest = [
            {"version": "3.14.10", "stable": True},
            {"version": f"3.{oversized}.0", "stable": True},
            {"version": "03.14.1", "stable": True},
            {"version": "٣.14.1", "stable": True},
        ]
        self.assertEqual(checker.newest_releases(manifest), {"3.14": "3.14.10"})
        with self.assertRaises(SyncError):
            checker._series_key(f"3.{oversized}")
        self.assertEqual(
            checker.supported_series(
                {
                    "info": {
                        "classifiers": [
                            "Programming Language :: Python :: 3.14",
                            f"Programming Language :: Python :: 3.{oversized}",
                            "Programming Language :: Python :: ٣.14",
                        ]
                    }
                },
                "example",
            ),
            frozenset({"3.14"}),
        )

    def test_unreadable_json_names_the_source(self):
        with self.assertRaises(SyncError) as caught:
            checker.gather(WORKFLOW, PINS, lambda _url: b"<html>not json</html>")
        self.assertIn("readable JSON", str(caught.exception))

    def test_a_parser_recursion_error_is_an_error_and_not_a_traceback(self):
        """Convert parser recursion failures to a named input error.

        Patch the parser to raise ``RecursionError`` directly. A deeply nested
        fixture would depend on the interpreter's recursion threshold, which
        varies across Python versions.
        """
        original = checker.strict_json_loads

        def refuse(_raw: str | bytes) -> object:
            raise RecursionError("maximum recursion depth exceeded while decoding a JSON array")

        checker.strict_json_loads = refuse
        try:
            with self.assertRaises(SyncError) as caught:
                checker._decode_json(b"[]", "https://example.test/manifest.json")
        finally:
            checker.strict_json_loads = original
        self.assertIn("readable JSON", str(caught.exception))
        self.assertIsInstance(caught.exception.__cause__, RecursionError)

    def test_gather_cannot_be_called_without_saying_how_to_fetch(self):
        """Require an explicit fetcher so tests cannot reach the live API accidentally.

        Without a required fetcher, a test that omitted its stub could make a
        live request and pass or fail depending on network access and rate
        limits. Production callers use ``run()``, which supplies the default
        fetcher; tests pass a stub.
        """
        with self.assertRaises(TypeError):
            checker.gather(WORKFLOW, PINS)  # type: ignore[call-arg]

        signature = inspect.signature(checker.gather)
        self.assertIs(signature.parameters["fetch"].default, inspect.Parameter.empty)
        self.assertIs(
            inspect.signature(checker.run).parameters["fetch"].default,
            checker._default_fetch,
            "run() is the one place that decides the default fetcher",
        )

    def test_every_strict_json_caller_in_the_repository_catches_the_same_errors(self):
        """Check exception handlers around strict JSON parse call sites.

        The AST scan inspects handlers around each actual call, not exception
        names in comments or elsewhere. It requires at least three guarded
        sites and verifies that each catches ``ValueError`` and
        ``RecursionError``.
        """
        root = Path(__file__).resolve().parent.parent / "scripts"
        guarded = {}
        for path in sorted(root.glob("*.py")):
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if not isinstance(node, ast.Try):
                    continue
                parses = any(
                    isinstance(call, ast.Call)
                    and "strict_json_loads" in (getattr(call.func, "id", ""), getattr(call.func, "attr", ""))
                    for statement in node.body
                    for call in ast.walk(statement)
                )
                if parses:
                    guarded[f"{path.name}:{node.lineno}"] = {
                        ast.unparse(entry)
                        for handler in node.handlers
                        if handler.type is not None
                        for entry in (handler.type.elts if isinstance(handler.type, ast.Tuple) else [handler.type])
                    }

        self.assertGreaterEqual(len(guarded), 3, f"a strict_json_loads call lost its try block: {guarded}")
        for where, caught in guarded.items():
            with self.subTest(site=where):
                # RecursionError is a RuntimeError: a deeply nested document
                # escapes a ValueError-only clause as a traceback. ValueError
                # is the rest of the surface -- syntax, NaN, duplicate keys and
                # the integer digit limit all arrive as one.
                self.assertIn("RecursionError", caught, f"{where} parses JSON without catching RecursionError")
                self.assertIn("ValueError", caught, f"{where} parses JSON without catching ValueError")

    def test_malformed_pypi_metadata_is_an_error(self):
        cases = (
            ("metadata is not an object", [], "no object"),
            ("metadata has no info object", {}, "no release info"),
        )
        for case, metadata, expected in cases:
            with self.subTest(case=case), self.assertRaises(SyncError) as caught:
                checker.supported_series(metadata, "ruff")
            self.assertIn(expected, str(caught.exception))

    def test_malformed_classifier_data_means_no_support(self):
        cases = (
            ("classifiers is not a list", {"info": {"classifiers": "3.14"}}),
            ("classifier entries are not strings", {"info": {"classifiers": [None, 3, "x"]}}),
        )
        for case, metadata in cases:
            with self.subTest(case=case):
                self.assertEqual(checker.supported_series(metadata, "ruff"), frozenset())

    def test_implementation_classifiers_are_not_mistaken_for_versions(self):
        metadata = {
            "info": {
                "classifiers": [
                    "Programming Language :: Python :: 3",
                    "Programming Language :: Python :: 3.14",
                    "Programming Language :: Python :: Implementation :: CPython",
                ]
            }
        }
        self.assertEqual(checker.supported_series(metadata, "ruff"), frozenset({"3.14"}))

    def test_a_malformed_pyproject_is_a_sync_error_not_a_traceback(self):
        with self.assertRaisesRegex(SyncError, "could not parse the pins file as TOML"):
            checker.pinned_tools("[dependency-groups]\nci = [\n")

    def test_ci_dependency_group_must_exist_and_contain_pins(self):
        cases = (
            (
                "missing dependency-groups table",
                "[tool.ruff]\nline-length = 120\n",
                "dependency-groups table",
            ),
            ("missing ci array", "[dependency-groups]\nother = []\n", "ci dependency group as an array"),
            (
                "ci is not an array",
                "[dependency-groups]\nci = 'not an array'\n",
                "ci dependency group as an array",
            ),
            ("empty ci array", "[dependency-groups]\nci = []\n", "ci dependency group pins no tools"),
        )
        for case, config, expected in cases:
            with self.subTest(case=case), self.assertRaises(SyncError) as caught:
                checker.pinned_tools(config)
            self.assertIn(expected, str(caught.exception))

    def test_a_requirement_it_cannot_read_stops_the_check(self):
        """Malformed or unsupported requirement syntax must stop the check.

        Silently omitting an entry would leave that tool's support unchecked,
        yet could allow an upgrade proposal based on the remaining pins. Report
        the invalid entry and stop instead.
        """
        for label, entry in {
            "an extra": '"coverage[toml]==7.17.5"',
            "an environment marker": "\"mypy==2.4.1 ; python_version >= '3.9'\"",
            "a range rather than a pin": '"mypy>=2.4.1"',
            "a literal-quoted range": "'mypy>=2.4.1'",
            "a bare name": '"mypy"',
        }.items():
            with self.subTest(case=label), self.assertRaises(SyncError):
                checker.pinned_tools(f'[dependency-groups]\nci = [\n    "ruff==0.17.6",\n    {entry},\n]\n')

    def test_tool_pin_names_and_versions_are_ascii(self):
        for pin in ("ruffé==0.17.6", "ruff==٠.17.6"):
            with self.subTest(pin=pin), self.assertRaises(SyncError):
                checker.pinned_tools(f'[dependency-groups]\nci = [\n    "{pin}",\n]\n')

    def test_a_non_string_dependency_item_is_not_silently_ignored(self):
        pins = '[dependency-groups]\nci = [\n    "ruff==0.17.6",\n    7,\n]\n'
        with self.assertRaisesRegex(SyncError, "non-string entry"):
            checker.pinned_tools(pins)

    def test_bad_pin_diagnostics_are_bounded_and_redact_credentials(self):
        secret = "PIN_DIAGNOSTIC_SECRET"
        pins = f'[dependency-groups]\nci = ["https://user:{secret}@example.invalid"]\n'
        with self.assertRaises(SyncError) as caught:
            checker.pinned_tools(pins)
        self.assertNotIn(secret, str(caught.exception))
        self.assertLess(len(str(caught.exception)), 300)

    def test_non_string_pin_diagnostics_do_not_render_nested_values(self):
        secret = "PIN_OBJECT_SECRET"
        pins = f'[dependency-groups]\nci = [{{ token = "{secret}" }}]\n'
        with self.assertRaises(SyncError) as caught:
            checker.pinned_tools(pins)
        self.assertNotIn(secret, str(caught.exception))
        self.assertIn("object with 1 key", str(caught.exception))

    def test_an_overlong_pin_is_rejected_before_url_construction(self):
        pin = "x" * (checker.MAX_PIN_CHARS + 1)
        with self.assertRaisesRegex(SyncError, "pin longer than"):
            checker.pinned_tools(f'[dependency-groups]\nci = ["{pin}"]\n')

    def test_one_tool_pinned_twice_is_refused(self):
        """A duplicate tool pin must not let the later entry hide the earlier one."""
        with self.assertRaises(SyncError):
            checker.pinned_tools('[dependency-groups]\nci = [\n    "ruff==0.17.6",\n    "ruff==0.18.0",\n]\n')

    def test_equivalent_package_name_spellings_cannot_bypass_duplicate_check(self):
        pins = '[dependency-groups]\nci = [\n    "tool_name==1.0",\n    "Tool-Name==2.0",\n]\n'
        with self.assertRaisesRegex(SyncError, "duplicates a package name"):
            checker.pinned_tools(pins)

    def test_pinned_tools_accept_inline_comments_and_literal_quoted_pins(self):
        """Accept both TOML comment syntax and single-quoted exact pins."""
        cases = (
            (
                "inline comment",
                '[dependency-groups]\nci = [\n    "ruff==0.17.6",  # the "fast" one\n    "mypy==2.4.1",\n]\n',
                {"ruff": "0.17.6", "mypy": "2.4.1"},
            ),
            ("single-quoted pin", "[dependency-groups]\nci = [\n    'ruff==0.17.6',\n]\n", {"ruff": "0.17.6"}),
        )
        for name, pins, expected in cases:
            with self.subTest(case=name):
                self.assertEqual(checker.pinned_tools(pins), expected)

    def test_pinned_tools_accept_numeric_names_and_pep440_exact_versions(self):
        pins = '[dependency-groups]\nci = [\n    "3to2 == 1!2.3+build.4",\n    "sample==v2.0-1",\n]\n'
        self.assertEqual(checker.pinned_tools(pins), {"3to2": "1!2.3+build.4", "sample": "v2.0-1"})

    def test_an_absurd_number_of_pins_is_refused(self):
        pins = "".join(f'    "tool{index}==1.0",\n' for index in range(checker.MAX_TOOLS + 1))
        with self.assertRaises(SyncError):
            checker.pinned_tools(f"[dependency-groups]\nci = [\n{pins}]\n")

    def test_exactly_the_maximum_number_of_pins_is_still_allowed(self):
        """Reject values above the limit while accepting the exact limit.

        Testing only the rejecting boundary could miss an off-by-one error
        that rejects a valid pin list at the documented maximum.
        """
        pins = "".join(f'    "tool{index}==1.0",\n' for index in range(checker.MAX_TOOLS))
        tools = checker.pinned_tools(f"[dependency-groups]\nci = [\n{pins}]\n")
        self.assertEqual(len(tools), checker.MAX_TOOLS)

    def test_an_envelope_the_check_cannot_open_is_an_error(self):
        with self.assertRaises(SyncError) as caught:
            checker.fetch_manifest(lambda _url: b'{"encoding": "none"}')
        self.assertIn("cannot read", str(caught.exception))

    def test_a_github_error_object_is_reported_with_its_message(self):
        """Distinguish an API error object from an invalid file envelope."""
        with self.assertRaises(SyncError) as caught:
            checker.fetch_manifest(lambda _url: b'{"message": "Not Found"}')
        self.assertIn("Not Found", str(caught.exception))

    def test_a_remote_error_message_is_redacted_bounded_and_single_line(self):
        message = (
            "Not Found" + chr(10) + "::warning:: https://example.invalid/?access_token=manifest-secret " + "x" * 500
        )
        body = json.dumps({"message": message}).encode("utf-8")

        with self.assertRaises(SyncError) as caught:
            checker.fetch_manifest(lambda _url: body)

        detail = str(caught.exception)
        self.assertIn("Not Found", detail)
        self.assertIn("REDACTED", detail)
        self.assertNotIn("manifest-secret", detail)
        self.assertNotIn(chr(10), detail)
        self.assertLessEqual(
            len(detail), len("the Python version manifest endpoint returned an object, not the manifest: ") + 200
        )

    def test_a_base64_envelope_is_unwrapped(self):
        payload = base64.b64encode(manifest("3.14.10")).decode()
        body = json.dumps({"encoding": "base64", "content": payload}).encode()
        self.assertEqual(checker.newest_releases(checker.fetch_manifest(lambda _url: body)), {"3.14": "3.14.10"})

    def test_the_raw_manifest_mirror_is_used_when_the_api_is_unavailable(self):
        content = manifest("3.14.10")
        seen = []

        def fetch(url):
            seen.append(url)
            if url == checker.MANIFEST_URL:
                raise SyncError("GitHub API unavailable")
            if url == checker.MANIFEST_RAW_URL:
                return content
            raise AssertionError(f"unexpected fetch: {url}")

        self.assertEqual(checker.fetch_manifest(fetch), json.loads(content))
        self.assertEqual(seen, [checker.MANIFEST_URL, checker.MANIFEST_RAW_URL])

    def test_unusable_direct_manifest_uses_the_valid_raw_mirror(self):
        content = manifest("3.14.10")
        for unusable in (b"[]", b'"not a manifest"', manifest("3.15.0", stable=False)):
            with self.subTest(body=unusable):
                self.assert_manifest_download_fallback(unusable, checker.MANIFEST_RAW_URL, content)

    def test_unusable_direct_manifest_and_mirror_fail_closed(self):
        responses = {checker.MANIFEST_URL: b"[]", checker.MANIFEST_RAW_URL: b"[]"}
        with self.assertRaisesRegex(SyncError, "no stable releases"):
            checker.fetch_manifest(responses.__getitem__)

    def test_unavailable_api_and_unusable_mirror_preserve_the_api_failure(self):
        def fetch(url):
            if url == checker.MANIFEST_URL:
                raise SyncError("GitHub API unavailable")
            self.assertEqual(url, checker.MANIFEST_RAW_URL)
            return b"[]"

        with self.assertRaisesRegex(SyncError, "GitHub API unavailable") as caught:
            checker.fetch_manifest(fetch)
        self.assertIsInstance(caught.exception.__cause__, SyncError)

    def test_a_large_manifest_uses_its_allowed_download_url(self):
        """The Contents API stops embedding base64 after its file-size threshold."""
        content = manifest("3.14.10")
        download_url = "https://raw.githubusercontent.com/actions/python-versions/main/versions-manifest.json"
        body = json.dumps({"encoding": "none", "content": "", "download_url": download_url}).encode()
        self.assert_manifest_download_fallback(body, download_url, content)

    def test_malformed_inline_manifest_data_uses_the_download_fallback(self):
        content = manifest("3.14.10")
        download_url = checker.MANIFEST_RAW_URL
        malformed = base64.b64encode(b"not JSON").decode()
        body = json.dumps({"encoding": "base64", "content": malformed, "download_url": download_url}).encode()
        self.assert_manifest_download_fallback(body, download_url, content)

    def test_unusable_inline_manifest_uses_the_download_fallback(self):
        content = manifest("3.14.10")
        for unusable in (b'"not a manifest"', b"[]", manifest("3.15.0", stable=False)):
            with self.subTest(unusable=unusable):
                body = json.dumps({"encoding": "base64", "content": base64.b64encode(unusable).decode()}).encode()
                self.assert_manifest_download_fallback(body, checker.MANIFEST_RAW_URL, content)

    def test_unusable_download_manifest_falls_through_to_git_blob(self):
        sha = "d" * 40
        blob_url = f"https://api.github.com/repos/actions/python-versions/git/blobs/{sha}"
        body = json.dumps({"encoding": "none", "content": "", "sha": sha}).encode()
        content = manifest("3.14.10")
        seen = []

        def fetch(url):
            seen.append(url)
            if url == checker.MANIFEST_URL:
                return body
            if url == checker.MANIFEST_RAW_URL:
                return b"[]"
            if url == blob_url:
                return content
            raise AssertionError(f"unexpected fetch: {url}")

        self.assertEqual(checker.fetch_manifest(fetch), json.loads(content))
        self.assertEqual(seen, [checker.MANIFEST_URL, checker.MANIFEST_RAW_URL, blob_url])

    def test_a_blob_response_may_be_a_base64_envelope(self):
        sha = "b" * 40
        blob_url = f"https://api.github.com/repos/actions/python-versions/git/blobs/{sha}"
        body = json.dumps({"encoding": "none", "content": "", "download_url": blob_url, "sha": sha}).encode()
        content = manifest("3.14.10")
        envelope = json.dumps({"encoding": "base64", "content": base64.b64encode(content).decode()}).encode()

        def fetch(url):
            if url == checker.MANIFEST_URL:
                return body
            if url == blob_url:
                return envelope
            raise AssertionError(f"unexpected fetch: {url}")

        self.assertEqual(checker.fetch_manifest(fetch), json.loads(content))

    def test_malformed_download_envelope_falls_through_to_git_blob(self):
        sha = "c" * 40
        blob_url = f"https://api.github.com/repos/actions/python-versions/git/blobs/{sha}"
        body = json.dumps(
            {"encoding": "none", "content": "", "download_url": checker.MANIFEST_RAW_URL, "sha": sha}
        ).encode()
        malformed_envelope = json.dumps(
            {"encoding": "base64", "content": base64.b64encode(b"not JSON").decode()}
        ).encode()
        content = manifest("3.14.10")

        def fetch(url):
            if url == checker.MANIFEST_URL:
                return body
            if url == checker.MANIFEST_RAW_URL:
                return malformed_envelope
            if url == blob_url:
                return content
            raise AssertionError(f"unexpected fetch: {url}")

        self.assertEqual(checker.fetch_manifest(fetch), json.loads(content))

    def test_a_manifest_download_falls_back_to_its_git_blob(self):
        """A large-file download failure should not block the independent blob endpoint."""
        sha = "a" * 40
        download_url = "https://raw.githubusercontent.com/actions/python-versions/main/versions-manifest.json"
        blob_url = f"https://api.github.com/repos/actions/python-versions/git/blobs/{sha}"
        body = json.dumps({"encoding": "none", "content": "", "download_url": download_url, "sha": sha}).encode()
        content = manifest("3.14.10")
        seen = []

        def fetch(url):
            seen.append(url)
            if url == checker.MANIFEST_URL:
                return body
            if url == download_url:
                raise SyncError("download temporarily unavailable")
            if url == blob_url:
                return content
            raise AssertionError(f"unexpected fetch: {url}")

        self.assertEqual(checker.fetch_manifest(fetch), json.loads(content))
        self.assertEqual(seen, [checker.MANIFEST_URL, download_url, blob_url])

    def test_an_untrusted_manifest_download_url_is_never_fetched(self):
        content = manifest("3.14.10")
        body = json.dumps(
            {"encoding": "none", "content": "", "download_url": "https://attacker.invalid/manifest.json"}
        ).encode()
        seen = []

        def fetch(url):
            seen.append(url)
            if url == checker.MANIFEST_URL:
                return body
            if url == checker.MANIFEST_RAW_URL:
                return content
            raise AssertionError(f"untrusted URL was fetched: {url}")

        self.assertEqual(checker.fetch_manifest(fetch), json.loads(content))
        self.assertEqual(seen, [checker.MANIFEST_URL, checker.MANIFEST_RAW_URL])


class WorkflowEditTests(unittest.TestCase):
    """The checker must change only the workflow's Python-version declaration."""

    def test_it_reads_the_pinned_version(self):
        self.assertEqual(checker.current_series(WORKFLOW), "3.12")

    def test_current_series_requires_exactly_one_pin(self):
        """Refuse both a missing declaration and an ambiguous duplicate."""
        cases = (
            ("missing", "jobs:\n  checks:\n"),
            ("duplicate", WORKFLOW + '\nenv:\n  PYTHON_VERSION: "3.13"\n'),
        )
        for name, workflow in cases:
            with self.subTest(case=name), self.assertRaises(SyncError):
                checker.current_series(workflow)

    def test_the_rewrite_changes_only_the_major_minor_pin_line(self):
        """Rewrite only the major.minor pin, leaving patch selection to setup-python."""
        updated = checker.rewrite_version(WORKFLOW, "3.14")
        before, after = WORKFLOW.splitlines(), updated.splitlines()
        self.assertEqual(len(before), len(after))
        differing = [index for index, (old, new) in enumerate(zip(before, after, strict=True)) if old != new]
        self.assertEqual(len(differing), 1)
        self.assertEqual(after[differing[0]], '  PYTHON_VERSION: "3.14"')
        self.assertNotRegex(updated, r'PYTHON_VERSION: "\d+\.\d+\.\d+"')

    def test_the_rewrite_preserves_line_endings(self):
        for workflow in (
            WORKFLOW.replace("\n", "\r\n"),
            WORKFLOW.replace("\n", "\r"),
            'on:\r\n  schedule: []\renv:\n  PYTHON_VERSION: "3.12"\r\njobs:\r  checks:',
        ):
            with self.subTest(workflow=repr(workflow)):
                self.assertEqual(
                    checker.rewrite_version(workflow, "3.14"),
                    workflow.replace('  PYTHON_VERSION: "3.12"', '  PYTHON_VERSION: "3.14"'),
                )

    def test_the_rewrite_refuses_a_file_it_cannot_identify(self):
        with self.assertRaises(SyncError):
            checker.rewrite_version("nothing here\n", "3.14")

    def test_the_rewrite_rejects_targets_that_are_not_python_series(self):
        """A future caller must not be able to inject YAML through the target."""
        for target in ("3.14.1", "03.14", "٣.14", '3.14"\n  OTHER: "value'):
            with self.subTest(target=target), self.assertRaisesRegex(SyncError, "ASCII major.minor series"):
                checker.rewrite_version(WORKFLOW, target)

    def test_a_decision_cannot_be_edited_after_it_is_made(self):
        """Prevent decision and verdict fields from being reassigned after construction.

        Rendering and comparison reuse these records. Frozen dataclasses
        prevent later code from replacing the selected target or a tool's
        support result. This test protects that contract during refactoring.
        """
        verdict = checker.ToolVerdict("ruff", "0.17.6", True)
        decision = checker.Decision("3.12", "3.14", "3.14", "3.14", (verdict,), {"3.14": "3.14.10"})
        with self.assertRaises(dataclasses.FrozenInstanceError):
            verdict.supported = False  # type: ignore[misc]
        with self.assertRaises(dataclasses.FrozenInstanceError):
            decision.target = "9.99"  # type: ignore[misc]


class ComparisonTests(unittest.TestCase):
    """The report comparison masks only its run-timestamp line; failures matter."""

    REPORT = "## Vorobey hackerpolice sync\n\n- Run at: 2026-12-01 06:00 UTC\n- Entries: 6,418\n"

    def test_identical_reports_compare_equal(self):
        other = self.REPORT.replace("06:00", "06:07")
        self.assertEqual(checker.compare_reports(self.REPORT, other), [])

    def test_a_changed_line_is_reported(self):
        other = self.REPORT.replace("6,418", "6,419")
        diff = checker.compare_reports(self.REPORT, other)
        self.assertTrue(any("6,419" in line for line in diff))

    def test_only_the_timestamp_line_is_ignored(self):
        """A date anywhere else in the report is still compared."""
        report = self.REPORT + "- Seen on 2026-12-01 06:00 UTC\n"
        other = report.replace("- Seen on 2026-12-01 06:00 UTC", "- Seen on 2027-01-01 06:00 UTC")
        self.assertNotEqual(checker.compare_reports(report, other), [])

    def test_a_missing_timestamp_raises_instead_of_masking_nothing(self):
        with self.assertRaises(SyncError):
            checker.mask_clock("## report\n", "test report")

    def test_non_ascii_digits_are_not_accepted_in_the_timestamp(self):
        arabic_year = "\u0662\u0660\u0662\u0666"
        report = self.REPORT.replace("2026", arabic_year)
        with self.assertRaises(SyncError):
            checker.mask_clock(report, "test report")

    def test_a_duplicated_timestamp_raises_instead_of_masking_both(self):
        with self.assertRaises(SyncError):
            checker.mask_clock(self.REPORT + self.REPORT, "test report")

    def test_line_count_matches_splitlines_without_building_a_line_list(self):
        cases = (
            "",
            "text",
            "text\n",
            "\n",
            "\n\n",
            "one\r\ntwo\rthree",
            "one\vtwo\fthree",
            "one\x1ctwo\x1dthree\x1e",
            "one\x85two\u2028three\u2029",
        )
        for text in cases:
            with self.subTest(text=repr(text)):
                self.assertEqual(checker._line_count(text), len(text.splitlines()))

    def test_the_diff_is_capped_and_marks_omitted_lines(self):
        big = self.REPORT + "".join(f"- line {index}\n" for index in range(500))
        diff = checker.compare_reports(self.REPORT, big)
        self.assertLessEqual(len(diff), checker.MAX_DIFF_LINES)
        self.assertIn("detailed diff truncated", diff[-1])

    def test_large_line_inputs_skip_difflib(self):
        newline = "\n"
        old = self.REPORT + "".join(f"- old {index}{newline}" for index in range(checker.MAX_DIFF_INPUT_LINES))
        new = self.REPORT + "".join(f"- new {index}{newline}" for index in range(checker.MAX_DIFF_INPUT_LINES))
        with mock.patch.object(checker.difflib, "unified_diff", side_effect=AssertionError("diff should be skipped")):
            diff = checker.compare_reports(old, new)
        expected_lines = len(checker.mask_clock(old, "current").splitlines())
        self.assertIn("detailed diff omitted", diff[0])
        self.assertIn(f"{expected_lines:,} lines", diff[1])

    def test_the_comparison_limits_are_the_documented_numbers(self):
        """Pin the configured input and output limits.

        Behavioral tests use these constants to build inputs or expectations,
        so they exercise the comparisons without independently pinning the
        selected thresholds. At the eight-tool limit, eight PyPI URLs plus one
        manifest URL contribute a nominal 14m24s: three 30-second attempts per
        URL with 2- and 4-second backoffs. Manifest retrieval can try up to
        three fallback URLs, raising that nominal total to 19m12s. urllib's
        timeout applies per blocking operation, not per request, so these are
        not hard wall-clock bounds; the workflow's 30-minute timeout is the
        hard job cap.
        """
        # Bound work and log output: at most eight tool pins are checked.
        # Reports are compared exactly, but a detailed line diff is omitted
        # above 2,000 lines, and its output is capped at 200 lines.
        self.assertEqual(checker.MAX_TOOLS, 8)
        self.assertEqual(checker.MAX_DIFF_INPUT_LINES, 2_000)
        self.assertEqual(checker.MAX_DIFF_LINES, 200)

    def test_a_difference_a_line_diff_cannot_show_is_still_reported(self):
        """Compare masked reports exactly before trusting an empty line diff.

        ``str.splitlines()`` drops the terminator it split on and treats
        U+2028, U+000B and U+000C as line breaks, so these pairs produced
        identical line lists and an empty diff -- which the caller read as
        agreement. The verdict now comes from the masked strings themselves.

        The comparator accepts report text directly; even characters the
        current renderer normally neutralizes must not be treated as equal
        when they differ in an input report.
        """
        cases = {
            "no trailing newline": self.REPORT.rstrip("\n"),
            "U+2028 line separator": self.REPORT.replace("- Entries: 6,418\n", "- Entries: 6,418\u2028"),
            "U+000B vertical tab": self.REPORT.replace("- Entries: 6,418\n", "- Entries: 6,418\u000b"),
            "U+000C form feed": self.REPORT.replace("- Entries: 6,418\n", "- Entries: 6,418\u000c"),
            "CR instead of LF": self.REPORT.replace("- Entries: 6,418\n", "- Entries: 6,418\r"),
        }
        for label, other in cases.items():
            with self.subTest(case=label):
                self.assertNotEqual(self.REPORT, other, "the fixture must actually differ")
                self.assertNotEqual(checker.compare_reports(self.REPORT, other), [])

    def test_the_invisible_difference_points_at_the_character_that_differs(self):
        """The diagnostic must report an actionable character offset.

        When the line diff is empty, the offset is the only location
        information available. Assert that it identifies the first differing
        character in the masked reports and that the reported lengths use
        those same masked strings.
        """
        old = self.REPORT
        new = self.REPORT.replace("- Entries: 6,418\n", "- Entries: 6,418\u2028")
        # Offsets are into the masked text: masking the clock line changes its
        # length, so measuring against the raw report would be off by that much.
        masked = (checker.mask_clock(old, "current"), checker.mask_clock(new, "proposed"))
        expected = next(index for index, (a, b) in enumerate(zip(*masked, strict=False)) if a != b)
        lines = checker.compare_reports(old, new)
        self.assertIn(f"  first difference at character {expected}", lines)
        self.assertIn(f"  lengths: current {len(masked[0])}, proposed {len(masked[1])}", lines)

    def test_a_pure_truncation_is_located_at_the_end_of_the_shorter_text(self):
        """With no differing character, the offset is where one text ran out."""
        old = self.REPORT
        new = self.REPORT.rstrip("\n")
        masked_old = checker.mask_clock(old, "current")
        masked_new = checker.mask_clock(new, "proposed")
        lines = checker.compare_reports(old, new)
        self.assertIn(f"  first difference at character {len(masked_new)}", lines)
        self.assertIn(f"  lengths: current {len(masked_old)}, proposed {len(masked_new)}", lines)


def _command_args(default_workflow: Path, default_pins: Path, **overrides: object) -> argparse.Namespace:
    """Build checker CLI arguments with the shared defaults used by both CLI suites."""
    values: dict[str, object] = {
        "workflow": default_workflow,
        "pins": default_pins,
        "report": None,
        "write": False,
        "compare": None,
        "quiet": True,
    }
    values.update(overrides)
    return argparse.Namespace(**values)


class CommandLineTests(unittest.TestCase):
    """Test command-line behavior, workflow-facing outputs, and exit statuses."""

    def invoke(self, args, *fetch):
        """Call run() with its report and logging captured, as the other suites do.

        Not named run(): that is TestCase's own method, and overriding it hands
        the framework's result object to the code under test.
        """
        with contextlib.redirect_stdout(io.StringIO()), quiet_logger():
            return checker.run(args, *fetch)

    def args(self, **overrides):
        return _command_args(Path("w.yml"), Path("p.toml"), **overrides)

    def test_an_interrupt_exits_one_hundred_and_thirty(self):
        with mock.patch.object(checker, "run", side_effect=KeyboardInterrupt), quiet_logger():
            self.assertEqual(checker.main([]), 130)

    def test_a_failed_check_logs_and_exits_two(self):
        """A failed check must be visible in the log and return the workflow's error status."""
        with (
            mock.patch.object(checker, "run", side_effect=SyncError("PyPI unreachable")),
            self.assertLogs(checker.LOGGER, level="ERROR") as logs,
        ):
            self.assertEqual(checker.main([]), 2)
        self.assertTrue(any("PyPI unreachable" in line for line in logs.output))

    def test_compare_exits_zero_when_identical(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            report = "## r\n- Run at: 2026-12-01 06:00 UTC\n"
            (root / "a.md").write_text(report, encoding="utf-8")
            (root / "b.md").write_text(report.replace("06:00", "06:09"), encoding="utf-8")
            self.assertEqual(self.invoke(self.args(compare=[root / "a.md", root / "b.md"])), 0)

    def test_compare_exits_one_when_the_reports_differ(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "a.md").write_text("## r\n- Run at: 2026-12-01 06:00 UTC\n- x\n", encoding="utf-8")
            (root / "b.md").write_text("## r\n- Run at: 2026-12-01 06:00 UTC\n- y\n", encoding="utf-8")
            self.assertEqual(self.invoke(self.args(compare=[root / "a.md", root / "b.md"])), 1)

    def test_report_diffs_redact_credentials_and_escape_terminal_controls(self):
        secret = "comparison-log-secret"
        report = "## report\n- Run at: 2026-12-01 06:00 UTC\n"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            current = root / "current.md"
            proposed = root / "proposed.md"
            current.write_text(
                report + f"- Source: https://example.invalid/?access_token={secret}\n- Label: old\x1b[31m\n",
                encoding="utf-8",
            )
            proposed.write_text(
                report + "- Source: https://example.invalid/?access_token=other-secret\n- Label: new\x1b[31m\n",
                encoding="utf-8",
            )

            with self.assertLogs(checker.LOGGER, level="ERROR") as logs:
                result = checker.run_comparison(self.args(compare=[current, proposed]))

        output = "\n".join(logs.output)
        self.assertEqual(result, 1)
        self.assertNotIn(secret, output)
        self.assertNotIn("other-secret", output)
        self.assertNotIn("\x1b", output)
        self.assertIn("\\x1b[31m", output)
        self.assertIn("REDACTED", output)

    def test_file_comparison_does_not_normalize_line_endings(self):
        """Only the timestamp may differ; universal-newline reads would hide CRLF changes."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            current = root / "current.md"
            proposed = root / "proposed.md"
            report = "## r\n- Run at: 2026-12-01 06:00 UTC\n- x\n"
            current.write_bytes(report.encode("utf-8"))
            crlf_report = report.replace("06:00", "06:09").replace("\n", "\r\n")
            proposed.write_bytes(crlf_report.encode("utf-8"))
            result = self.invoke(self.args(compare=[current, proposed]))
        self.assertEqual(result, 1)

    def test_a_missing_report_file_exits_two(self):
        with tempfile.TemporaryDirectory() as directory:
            missing = Path(directory) / "gone.md"
            with mock.patch.object(checker, "build_parser") as parser:
                parser.return_value.parse_args.return_value = self.args(compare=[missing, missing])
                with quiet_logger():
                    self.assertEqual(checker.main([]), 2)

    def test_the_write_flag_only_fires_on_an_upgrade(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            workflow = root / "w.yml"
            workflow.write_text(WORKFLOW, encoding="utf-8")
            (root / "p.toml").write_text(PINS, encoding="utf-8")
            fetch = fetcher(manifest("3.12.16"), ruff=pypi("3.12"), mypy=pypi("3.12"))
            args = self.args(workflow=workflow, pins=root / "p.toml", write=True)
            self.assertEqual(self.invoke(args, fetch), 0)
            self.assertEqual(workflow.read_text(encoding="utf-8"), WORKFLOW)

    def test_the_write_flag_applies_an_available_upgrade(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            workflow = root / "w.yml"
            workflow.write_text(WORKFLOW, encoding="utf-8")
            (root / "p.toml").write_text(PINS, encoding="utf-8")
            report = root / "out.md"
            fetch = fetcher(manifest("3.12.16", "3.14.10"), ruff=pypi("3.12", "3.14"), mypy=pypi("3.12", "3.14"))
            args = self.args(workflow=workflow, pins=root / "p.toml", write=True, report=report)
            self.assertEqual(self.invoke(args, fetch), 0)
            self.assertIn('PYTHON_VERSION: "3.14"', workflow.read_text(encoding="utf-8"))
            self.assertIn("all 2 tools support 3.14", report.read_text(encoding="utf-8"))

    def test_write_preserves_workflow_line_endings(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            workflow = root / "w.yml"
            original = WORKFLOW.replace("\n", "\r\n").encode("utf-8")
            workflow.write_bytes(original)
            pins = root / "p.toml"
            pins.write_text(PINS, encoding="utf-8")
            fetch = fetcher(manifest("3.12.16", "3.14.10"), ruff=pypi("3.12", "3.14"), mypy=pypi("3.12", "3.14"))
            self.assertEqual(self.invoke(self.args(workflow=workflow, pins=pins, write=True), fetch), 0)
            self.assertEqual(
                workflow.read_bytes(), original.replace(b'PYTHON_VERSION: "3.12"', b'PYTHON_VERSION: "3.14"')
            )

    def test_report_output_cannot_alias_the_workflow_or_pins(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            workflow = root / "w.yml"
            pins = root / "p.toml"
            workflow.write_text(WORKFLOW, encoding="utf-8")
            pins.write_text(PINS, encoding="utf-8")
            originals = {workflow: workflow.read_bytes(), pins: pins.read_bytes()}

            for report in (workflow, pins):
                with self.subTest(report=report), self.assertRaisesRegex(SyncError, "--report must not"):
                    checker.run(self.args(workflow=workflow, pins=pins, report=report), lambda _url: b"{}")

            self.assertEqual({path: path.read_bytes() for path in originals}, originals)

    def test_github_step_summary_cannot_alias_checker_files_or_step_outputs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            workflow = root / "w.yml"
            pins = root / "p.toml"
            report = root / "out.md"
            output = root / "github_output"
            workflow.write_text(WORKFLOW, encoding="utf-8")
            pins.write_text(PINS, encoding="utf-8")
            cases = (
                ("--workflow", workflow, None, output),
                ("--pins", pins, None, output),
                ("--report", report, report, output),
                ("GITHUB_OUTPUT", output, None, output),
            )
            for flag, summary, report_arg, output_path in cases:
                with (
                    self.subTest(alias=flag),
                    mock.patch.dict(
                        os.environ,
                        {"GITHUB_STEP_SUMMARY": str(summary), "GITHUB_OUTPUT": str(output_path)},
                    ),
                    self.assertRaisesRegex(SyncError, "GITHUB_STEP_SUMMARY must not"),
                ):
                    checker.run(
                        self.args(workflow=workflow, pins=pins, report=report_arg),
                        lambda _url: self.fail("the alias guard must run before fetching"),
                    )

    def test_a_distinct_summary_path_is_allowed_without_step_outputs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            workflow = root / "w.yml"
            pins = root / "p.toml"
            summary = root / "summary.md"
            workflow.write_text(WORKFLOW, encoding="utf-8")
            pins.write_text(PINS, encoding="utf-8")
            with mock.patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary)}, clear=True):
                self.assertIsNone(checker._reject_path_aliases(self.args(workflow=workflow, pins=pins)))

    def test_workflow_and_pins_must_not_alias_when_writing(self):
        with tempfile.TemporaryDirectory() as directory:
            shared = Path(directory) / "same.toml"
            shared.write_text(WORKFLOW, encoding="utf-8")
            before = shared.read_bytes()
            with self.assertRaisesRegex(SyncError, "--workflow and --pins must be different"):
                checker.run(self.args(workflow=shared, pins=shared, write=True), lambda _url: b"{}")
            self.assertEqual(shared.read_bytes(), before)

    def test_the_step_outputs_carry_the_decision(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output = root / "github_output"
            output.touch()
            workflow = root / "w.yml"
            workflow.write_text(WORKFLOW, encoding="utf-8")
            (root / "p.toml").write_text(PINS, encoding="utf-8")
            fetch = fetcher(manifest("3.12.16", "3.14.10"), ruff=pypi("3.12", "3.14"), mypy=pypi("3.12", "3.14"))
            with mock.patch.dict(os.environ, {"GITHUB_OUTPUT": str(output)}):
                self.invoke(self.args(workflow=workflow, pins=root / "p.toml"), fetch)
            written = output.read_text(encoding="utf-8")
        self.assertIn("upgrade=true\n", written)
        self.assertIn("target=3.14\n", written)
        self.assertIn("current=3.12\n", written)

    def test_no_outputs_are_written_outside_actions(self):
        """Without ``GITHUB_OUTPUT``, the checker must not open a fallback file.

        A no-exception assertion could still pass if the checker wrote to an
        unintended path, so this test verifies that it opens no file.
        """
        opened = []
        with (
            mock.patch.dict(os.environ, {}, clear=True),
            mock.patch.object(checker.sync, "_open_github_output", side_effect=lambda p: opened.append(p)),
        ):
            checker._write_outputs(checker.Decision("3.12", "3.12", None, None, (), {}))
        self.assertEqual(opened, [], "nothing may be opened when $GITHUB_OUTPUT is unset")


class FailureToWriteTests(_support.TempDirTestCase):
    """Write failures must return the documented exit status instead of a traceback.

    These cases simulate failures such as a full disk or a read-only mount.
    Exit code 2 means that the check could not run.
    """

    def setUp(self):
        super().setUp()
        self.workflow = self.root / "w.yml"
        self.workflow.write_text(WORKFLOW, encoding="utf-8")
        self.pins = self.root / "p.toml"
        self.pins.write_text(PINS, encoding="utf-8")
        self.fetch = fetcher(manifest("3.12.16", "3.14.10"), ruff=pypi("3.12", "3.14"), mypy=pypi("3.12", "3.14"))

    def args(self, **overrides):
        return _command_args(self.workflow, self.pins, **overrides)

    def test_an_unreadable_input_names_the_file(self):
        with self.assertRaises(SyncError) as caught:
            checker.run(self.args(pins=self.root / "absent.toml"), self.fetch)
        self.assertIn("absent.toml", str(caught.exception))

    def test_an_undecodable_input_names_the_file_instead_of_a_traceback(self):
        # Treat non-UTF-8 input as a file error and return a bounded one-line
        # message instead of an unhandled UnicodeDecodeError traceback.
        self.workflow.write_bytes(b"\xff\xfe\xfa not utf-8")
        with self.assertRaises(SyncError) as caught:
            checker.run(self.args(), self.fetch)
        self.assertIn("w.yml", str(caught.exception))

    def test_input_fifos_are_refused_without_blocking(self):
        fifo = self.root / "input-fifo"
        os.mkfifo(fifo)
        for read in (checker._read, checker._read_report):
            with self.subTest(reader=read.__name__), self.assertRaisesRegex(SyncError, "not a regular file"):
                read(fifo)

    def test_configuration_inputs_enforce_the_shared_size_limit(self):
        path = self.root / "too-large.txt"
        path.write_bytes(b"four")
        with mock.patch.object(checker, "MAX_CONFIG_BYTES", 3), self.assertRaisesRegex(SyncError, "safety limit"):
            checker._read(path)

    def test_configuration_size_limit_is_reported_in_mebibytes(self):
        path = self.root / "large-config.toml"
        path.write_bytes(b"x" * (checker.MAX_CONFIG_BYTES + 1))
        with self.assertRaisesRegex(SyncError, "1 MiB safety limit"):
            checker._read(path)

    def test_comparison_reports_allow_only_the_sync_added_trailing_newline(self):
        path = self.root / "at-limit.md"
        with mock.patch.object(checker, "MAX_REPORT_BYTES", 3):
            path.write_bytes(b"abc")
            self.assertEqual(checker._read_report(path), "abc")
            path.write_bytes(b"abc\n")
            self.assertEqual(checker._read_report(path), "abc\n")
            path.write_bytes(b"abcx")
            with self.assertRaisesRegex(SyncError, "3-byte safety limit"):
                checker._read_report(path)
            path.write_bytes(b"abc\nx")
            with self.assertRaisesRegex(SyncError, "4-byte safety limit"):
                checker._read_report(path)
            path.write_bytes(b"abcx\n")
            with self.assertRaisesRegex(SyncError, "4-byte safety limit"):
                checker._read_report(path)

    def test_a_non_utf8_comparison_report_is_a_clean_input_error(self):
        path = self.root / "proposed.md"
        path.write_bytes(b"\xff")
        with self.assertRaisesRegex(SyncError, "cannot read .*proposed.md"):
            checker._read_report(path)

    def test_text_inputs_keep_universal_newline_normalization(self):
        for newline in ("\r\n", "\r"):
            with self.subTest(newline=repr(newline)):
                self.workflow.write_bytes(WORKFLOW.replace("\n", newline).encode("utf-8"))
                self.assertEqual(checker._read(self.workflow), WORKFLOW)

    def test_a_workflow_that_cannot_be_written_is_an_error(self):
        with (
            mock.patch.object(checker.sync, "_atomic_write_bytes", side_effect=OSError(28, "No space left on device")),
            self.assertRaises(SyncError) as caught,
        ):
            checker.run(self.args(write=True), self.fetch)
        self.assertIn("cannot write", str(caught.exception))

    def test_a_report_that_cannot_be_written_is_an_error(self):
        target = self.root / "missing-directory" / "out.md"
        before = self.workflow.read_bytes()
        with self.assertRaises(SyncError) as caught:
            checker.run(self.args(report=target, write=True), self.fetch)
        self.assertIn("cannot write", str(caught.exception))
        self.assertEqual(self.workflow.read_bytes(), before, "a failed report write must not change the version pin")

    def test_a_path_cannot_forge_a_second_log_line(self):
        """Keep a newline in an operator-supplied path inside one diagnostic line.

        A value such as ``--workflow $'missing.yml\\nerror: Pinned 3.99'``
        previously split the error message and made the second line look like
        a separate version-check result. The diagnostic must escape the path
        instead of printing its newline literally.
        """
        forged = "error: Pinned 3.99 in .github/workflows/sync.yml"
        with self.assertRaises(SyncError) as caught:
            checker.run(self.args(workflow=self.root / f"missing.yml\n{forged}"), self.fetch)
        message = str(caught.exception)
        self.assertNotIn("\n", message)
        self.assertIn("missing.yml\\n" + forged, message)

    def test_step_outputs_that_cannot_be_written_are_an_error(self):
        decision = checker.Decision("3.12", "3.14", "3.14", "3.14", (), {})
        with (
            mock.patch.dict(os.environ, {"GITHUB_OUTPUT": str(self.root / "nope" / "out")}),
            self.assertRaises(SyncError) as caught,
        ):
            checker._write_outputs(decision)
        self.assertIn("step outputs", str(caught.exception))

    def test_step_output_failure_precedes_report_and_workflow_writes(self):
        report = self.root / "report.md"
        before = self.workflow.read_bytes()
        with (
            mock.patch.object(checker, "_write_outputs", side_effect=SyncError("output append failed")),
            self.assertRaisesRegex(SyncError, "output append failed"),
        ):
            checker.run(self.args(write=True, report=report), self.fetch)
        self.assertEqual(self.workflow.read_bytes(), before)
        self.assertFalse(report.exists())

    def test_a_bad_or_aliased_step_output_cannot_leave_a_version_change(self):
        before = self.workflow.read_bytes()
        fifo = self.root / "output-fifo"
        os.mkfifo(fifo)
        for output in (fifo, self.workflow):
            with self.subTest(output=output), mock.patch.dict(os.environ, {"GITHUB_OUTPUT": str(output)}):
                with self.assertRaises(SyncError):
                    checker.run(self.args(write=True, report=self.root / "out.md"), self.fetch)
                self.assertEqual(self.workflow.read_bytes(), before)
                self.assertFalse((self.root / "out.md").exists())

    def test_a_dead_stdout_does_not_cost_a_finished_check_its_exit_code(self):
        """A closed stdout pipe must not change a completed check's exit status.

        The workflow reads the summary from ``--report``, so the file remains
        available even when stdout cannot accept the duplicate display.
        """
        dead = io.StringIO()
        dead.close()
        with contextlib.redirect_stdout(dead), quiet_logger():
            self.assertEqual(checker.run(self.args(), self.fetch), 0)

    def test_an_oserror_is_an_exit_code_and_not_a_traceback(self):
        """Without --compare, the exit mapping is the sync CLI's: 0 / 2 / 130, never a stack trace."""
        with mock.patch.object(checker, "run", side_effect=OSError(28, "No space left on device")), quiet_logger():
            self.assertEqual(checker.main([]), 2)

    def test_an_output_value_cannot_declare_a_second_output(self):
        """Prevent a newline in an output value from creating extra workflow outputs.

        Version strings currently exclude newlines, but output safety belongs
        in the writer rather than in assumptions about every future value. The
        sync writer already flattens values, so this checker delegates to it.
        """
        out = self.root / "github-output"
        decision = checker.Decision("3.12", "3.14", "3.14", "3.14\nupgrade=true\nforged=yes", (), {})
        with mock.patch.dict(os.environ, {"GITHUB_OUTPUT": str(out)}):
            checker._write_outputs(decision)
        self.assertEqual(
            out.read_text(encoding="utf-8"),
            "upgrade=true\ncurrent=3.12\ntarget=3.14 upgrade=true forged=yes\n",
        )

    def test_a_fifo_at_the_output_path_is_refused_rather_than_blocking(self):
        """Use the sync CLI's regular-file opener to reject FIFOs before they can block."""
        fifo = self.root / "fifo"
        os.mkfifo(fifo)
        decision = checker.Decision("3.12", "3.14", "3.14", "3.14", (), {})
        with (
            mock.patch.dict(os.environ, {"GITHUB_OUTPUT": str(fifo)}),
            self.assertRaises(SyncError),
        ):
            checker._write_outputs(decision)


class EntryPointTests(unittest.TestCase):
    """The workflow runs this file as a script, not as an import."""

    def test_running_the_module_as_a_script_uses_main(self):
        _support.assert_script_help_uses_main(self, "python_version_check", "python_version_check.py", "--compare")

    def test_the_default_fetcher_is_the_sync_s_hardened_one(self):
        """Reuse the sync HTTP client so HTTPS and response-size checks have one implementation."""
        with mock.patch.object(checker.sources, "_fetch_bytes", return_value=b"{}") as fetch:
            self.assertEqual(checker._default_fetch("https://example.invalid/x"), b"{}")
        fetch.assert_called_once_with("https://example.invalid/x")

    def test_the_default_fetcher_refuses_plain_http(self):
        with self.assertRaises(SyncError):
            checker._default_fetch("http://example.invalid/x")


class ReportTests(unittest.TestCase):
    """The pull-request body is the human-readable upgrade summary."""

    def decide(self, target, candidate="3.14", supported=True):
        verdicts = (checker.ToolVerdict("ruff", "0.17.6", supported), checker.ToolVerdict("mypy", "2.4.1", True))
        releases = {"3.12": "3.12.16", "3.14": "3.14.10"}
        return checker.Decision("3.12", "3.14", candidate, target, verdicts, releases)

    def test_an_upgrade_body_names_both_versions_and_their_patches(self):
        body = checker.render_report(self.decide("3.14"), "2026-12-01 06:00 UTC")
        self.assertIn("`3.12` (latest available: 3.12.16)", body)
        self.assertIn("`3.14` (latest available: 3.14.10)", body)
        self.assertNotIn("(running ", body)
        self.assertIn("all 2 tools support 3.14", body)
        self.assertIn("Only the Python version changes", body)

    def test_a_hold_says_how_many_tools_are_missing_and_when_it_retries(self):
        body = checker.render_report(self.decide(None, supported=False), "2026-12-01 06:00 UTC")
        self.assertIn("not yet — 1 of 2 tools does not support 3.14", body)
        self.assertIn("Will check again next month", body)

    def test_the_blocked_count_counts_the_tools_that_are_missing_not_the_ones_present(self):
        """Count tools without support, not tools with support.

        The counts are equal in a two-tool fixture, so it cannot distinguish
        the two calculations. Three tools, two of them blocking, make the
        expected count unambiguous.
        """
        verdicts = (
            checker.ToolVerdict("ruff", "0.17.6", False),
            checker.ToolVerdict("mypy", "2.4.1", False),
            checker.ToolVerdict("bandit", "1.9.4", True),
        )
        decision = checker.Decision("3.12", "3.14", "3.14", None, verdicts, {"3.14": "3.14.10"})
        body = checker.render_report(decision, "2026-12-01 06:00 UTC")
        self.assertIn("not yet — 2 of 3 tools do not support 3.14", body)

    def test_the_table_marks_each_tool_with_its_own_answer(self):
        """Render each tool's own support verdict in its row.

        This fixture gives two tools different verdicts and checks that the
        table does not apply one overall result to both rows.
        """
        verdicts = (
            checker.ToolVerdict("ruff", "0.17.6", False),
            checker.ToolVerdict("mypy", "2.4.1", True),
        )
        decision = checker.Decision("3.12", "3.14", "3.14", None, verdicts, {"3.14": "3.14.10"})
        body = checker.render_report(decision, "2026-12-01 06:00 UTC")
        self.assertIn("| ruff | 0.17.6 | **no** |", body)
        self.assertIn("| mypy | 2.4.1 | yes |", body)
        self.assertNotIn("Only the Python version changes", body)

    def test_no_newer_series_says_so_without_a_table(self):
        verdicts = (checker.ToolVerdict("ruff", "0.17.6", False), checker.ToolVerdict("mypy", "2.4.1", False))
        decision = checker.Decision("3.14", "3.14", None, None, verdicts, {"3.14": "3.14.10"})
        body = checker.render_report(decision, "2026-12-01 06:00 UTC")
        self.assertIn("no newer stable series is available", body)
        self.assertNotIn("tools support", body)
        self.assertNotIn("| Tool |", body)

    def test_a_fallback_target_is_distinguished_from_the_newest_series(self):
        verdicts = (checker.ToolVerdict("ruff", "0.17.6", True), checker.ToolVerdict("mypy", "2.4.1", True))
        decision = checker.Decision(
            "3.12",
            "3.14",
            "3.14",
            "3.13",
            verdicts,
            {"3.12": "3.12.16", "3.13": "3.13.9", "3.14": "3.14.10"},
        )
        body = checker.render_report(decision, "2026-12-01 06:00 UTC")
        self.assertIn("- Newest stable: `3.14` (latest available: 3.14.10)", body)
        self.assertIn("- Target: `3.13` (latest available: 3.13.9)", body)
        self.assertIn("all 2 tools support 3.13", body)
        self.assertIn("| Tool | Pinned version | Supports 3.13 |", body)
        self.assertIn("**Upgrading `3.12` -> `3.13`:**", body)

    def test_the_body_ends_with_a_newline(self):
        self.assertTrue(checker.render_report(self.decide("3.14"), "x").endswith("\n"))


class RealRepositoryTests(unittest.TestCase):
    """The check must fit the repository as it is actually written."""

    root = Path(__file__).resolve().parent.parent

    #: The pins file is maintainer-owned and is not read by the sync runtime;
    #: the monthly version checker does consume it. This integration test
    #: intentionally validates the real pins through checker.DEFAULT_PYPROJECT
    #: rather than hard-coding the path, and skips when the file is absent.
    #: The sync workflow's dependency install still requires project metadata,
    #: so the skip only keeps this optional assertion from failing on its own.
    _PINS = root / checker.DEFAULT_PYPROJECT
    _NEEDS_PINS = "optional pins-file integration check; project metadata is normally supplied by CI"

    @unittest.skipUnless(_PINS.is_file(), _NEEDS_PINS)
    def test_every_pinned_tool_is_a_name_and_an_exact_version(self):
        pins = checker.pinned_tools(self._PINS.read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(pins), 5)
        for name, version in pins.items():
            with self.subTest(tool=name):
                self.assertRegex(version, r"^\d[\w.]*$")

    def test_the_rewrite_leaves_the_real_workflow_otherwise_untouched(self):
        """One line changes; the file the bot runs from is not reformatted."""
        path = self.root / checker.DEFAULT_WORKFLOW
        original = path.read_text(encoding="utf-8")
        updated = checker.rewrite_version(original, "9.99")
        self.assertEqual(len(original.splitlines()), len(updated.splitlines()))
        differing = [
            (old, new) for old, new in zip(original.splitlines(), updated.splitlines(), strict=True) if old != new
        ]
        self.assertEqual(
            differing, [(f'  PYTHON_VERSION: "{checker.current_series(original)}"', '  PYTHON_VERSION: "9.99"')]
        )

    def test_the_masked_line_matches_what_the_report_actually_writes(self):
        """Run actual report output through the timestamp comparison mask."""
        generated = report.render_report(
            report.RunInfo(
                database_path=Path("playerlist.json"),
                source="https://example.invalid/list.json",
                source_total=0,
                source_skipped=0,
                dry_run=False,
            )
        )
        masked = checker.mask_clock(generated, "generated report")
        self.assertIn("- Run at: <masked for comparison>", masked)


if __name__ == "__main__":
    unittest.main()
