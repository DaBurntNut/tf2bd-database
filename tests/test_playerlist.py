"""Tests for the playerlist file format helpers."""

from __future__ import annotations

import itertools
import json
import tempfile
import unittest
import urllib.parse
from decimal import Decimal
from pathlib import Path
from unittest import mock

from _support import (
    assert_fdopen_failure_closes_descriptor,
    observe_name_check_lengths,
    player,
)

import playerlist as playerlist_module
from playerlist import (
    ATTRIBUTE_ORDER,
    KNOWN_ATTRIBUTES,
    MAX_CONTRADICTION_IDS,
    MAX_SHOWN_PATH_CHARS,
    MAX_SHOWN_VALUE_CHARS,
    MAX_VALIDATION_MESSAGES,
    STEAMID64_BASE,
    PlayerListError,
    account_id,
    display_path,
    dumps,
    load,
    normalize_steamid,
    order_attributes,
    player_name,
    redact_diagnostic_text,
    sort_players,
    steam_history_url,
    steam_profile_url,
    strict_json_loads,
    validate,
)


class NormalizeSteamIdTests(unittest.TestCase):
    def test_account_id_zero_is_never_a_valid_steamid(self):
        for probe in (
            0,
            "0",
            "[U:1:0]",
            "U:1:0",
            "[U:1:0:1]",
            "STEAM_0:0:0",
            STEAMID64_BASE,
            str(STEAMID64_BASE),
            f"https://steamcommunity.com/profiles/{STEAMID64_BASE}",
        ):
            self.assertIsNone(normalize_steamid(probe), probe)

    def test_account_id_one_is_the_lowest_usable_steamid(self):
        """Pin the lowest accepted account ID in each supported notation.

        Paired with the zero-ID rejection case, this pins the valid lower
        bound at 1 and catches a change from ``account >= 1`` to ``account > 1``.
        """
        for probe in (
            1,
            "1",
            "0000000001",
            "[U:1:1]",
            "U:1:1",
            "[U:1:1:0]",
            "STEAM_0:1:0",
            STEAMID64_BASE + 1,
            str(STEAMID64_BASE + 1),
            f"https://steamcommunity.com/profiles/{STEAMID64_BASE + 1}",
        ):
            with self.subTest(probe=probe):
                self.assertEqual(normalize_steamid(probe), "[U:1:1]")

    def test_non_ascii_digits_are_rejected_not_crashed(self):
        """Reject Unicode digits before they can crash or alias a SteamID.

        ``"²".isdigit()`` is true even though ``int("²")`` raises. Arabic-Indic
        digits convert to integers, so accepting them would alias ASCII IDs.
        Both cases must be rejected by the ASCII-only parser.
        """
        for probe in (
            "²",
            "1²3",
            "١٢٣",
            "۷۳",
            "[U:1:١٢٣]",
            "[U:1:²]",
            "U:1:²",
            "STEAM_0:1:²",
            "ſTEAM_0:1:865008",
        ):
            self.assertIsNone(normalize_steamid(probe), probe)
        # The parser rejects this before conversion; exercise the helper's guard directly too.
        self.assertIsNone(playerlist_module._bounded_int("²"))

    def test_canonical(self):
        self.assertEqual(normalize_steamid("[U:1:1730017]"), "[U:1:1730017]")

    def test_lower_case_notations_map_to_the_same_player(self):
        self.assertEqual(normalize_steamid("[u:1:1730017]"), "[U:1:1730017]")
        self.assertEqual(normalize_steamid("[u:1:1730017:1]"), "[U:1:1730017]")

    def test_bare_and_instance_forms(self):
        self.assertEqual(normalize_steamid("U:1:1730017"), "[U:1:1730017]")
        self.assertEqual(normalize_steamid("[U:1:1730017:1]"), "[U:1:1730017]")
        self.assertEqual(normalize_steamid("  [U:1:1730017]  "), "[U:1:1730017]")

    def test_instance_component_is_checked_as_a_20_bit_field(self):
        self.assertEqual(normalize_steamid("[U:1:1730017:1048575]"), "[U:1:1730017]")
        for value in (
            "[U:1:1730017:1048576]",
            "[U:1:1730017:" + "9" * 5_000 + "]",
        ):
            with self.subTest(value=value[:40]):
                self.assertIsNone(normalize_steamid(value))

    def test_space_warrior_and_steam64(self):
        self.assertEqual(normalize_steamid("STEAM_0:1:865008"), "[U:1:1730017]")
        self.assertEqual(normalize_steamid("steam_0:1:865008"), "[U:1:1730017]")
        self.assertEqual(normalize_steamid("STEAM_1:1:865008"), "[U:1:1730017]")
        self.assertEqual(normalize_steamid("76561197961995745"), "[U:1:1730017]")
        self.assertEqual(normalize_steamid(76561197961995745), "[U:1:1730017]")

    def test_profile_url_must_be_a_complete_steamcommunity_permalink(self):
        valid = (
            "https://steamcommunity.com/profiles/76561197961995745",
            "http://www.steamcommunity.com/profiles/76561197961995745/",
            "steamcommunity.com/profiles/76561197961995745",
        )
        for url in valid:
            with self.subTest(url=url):
                self.assertEqual(normalize_steamid(url), "[U:1:1730017]")

        for lookalike in (
            "https://evil.example/steamcommunity.com/profiles/76561197961995745",
            "text steamcommunity.com/profiles/76561197961995745 text",
            "https://steamcommunity.com.evil.example/profiles/76561197961995745",
            "https://steamcommunity.com/profiles/76561197961995745.evil.example",
            "https://steamcommunity.com/profiles/76561197961995745/other",
            "https://ſteamcommunity.com/profiles/76561197961995745",
        ):
            with self.subTest(url=lookalike):
                self.assertIsNone(normalize_steamid(lookalike))

    def test_bare_account_id(self):
        self.assertEqual(normalize_steamid(1730017), "[U:1:1730017]")

    def test_bare_account_id_as_string(self):
        self.assertEqual(normalize_steamid("1730017"), "[U:1:1730017]")
        self.assertEqual(normalize_steamid("0" * 16 + "1"), "[U:1:1]")

    def test_out_of_range_account_ids_are_rejected(self):
        self.assertIsNone(normalize_steamid("[U:1:4294967296]"))
        self.assertEqual(normalize_steamid("[U:1:4294967295]"), "[U:1:4294967295]")

    def test_steam2_ids_are_range_checked_too(self):
        # Reject an account beyond the 32-bit range; accept the exact maximum.
        self.assertIsNone(normalize_steamid("STEAM_0:1:99999999999"))
        self.assertEqual(normalize_steamid("STEAM_0:1:2147483647"), "[U:1:4294967295]")

    def test_non_public_steam2_universes_cannot_alias_a_public_account(self):
        """The universe is part of a SteamID; dropping it can name the wrong person."""
        for universe in range(2, 6):
            with self.subTest(universe=universe):
                self.assertIsNone(normalize_steamid(f"STEAM_{universe}:1:865008"))

    def test_absurdly_large_int_is_rejected_without_crashing(self):
        self.assertIsNone(normalize_steamid(10**5000))

    def test_absurdly_long_steamid_inputs_are_rejected_without_crashing(self):
        # Reject values beyond Python's integer-digit limit without crashing.
        huge = "9" * 5000
        for value in (f"[U:1:{huge}]", huge, f"STEAM_0:1:{huge}"):
            self.assertIsNone(normalize_steamid(value), value[:20])
        # Leading zeros do not count toward the digit limit.
        self.assertEqual(normalize_steamid("0" * 5000 + "1730017"), "[U:1:1730017]")
        # Integer inputs are range-checked without converting an unbounded decimal representation.
        self.assertIsNone(normalize_steamid(int("9" * 400)))

    def test_rejects_garbage(self):
        for value in (
            None,
            "",
            "unknown",
            "[U:1:abc]",
            "https://steamcommunity.com/id/garou",
            True,
            123456789012345678,
        ):
            self.assertIsNone(normalize_steamid(value), value)

    def test_account_id(self):
        self.assertEqual(account_id("[U:1:1730017]"), 1730017)
        self.assertEqual(account_id("STEAM_0:1:865008"), 1730017)
        self.assertIsNone(account_id("nope"))

    def test_steam_profile_url(self):
        self.assertEqual(steam_profile_url("[U:1:269327660]"), "https://steamcommunity.com/profiles/76561198229593388")
        self.assertEqual(steam_profile_url("STEAM_0:1:865008"), "https://steamcommunity.com/profiles/76561197961995745")
        self.assertIsNone(steam_profile_url("nope"))
        self.assertIsNone(steam_profile_url(None))

    def test_steam_history_url(self):
        # The generated /id/ URL uses SteamID64.
        self.assertEqual(steam_history_url("[U:1:269327660]"), "https://steamhistory.net/id/76561198229593388")
        self.assertEqual(steam_history_url("STEAM_0:1:865008"), "https://steamhistory.net/id/76561197961995745")
        self.assertEqual(steam_history_url(76561198229593388), "https://steamhistory.net/id/76561198229593388")
        self.assertIsNone(steam_history_url("nope"))
        self.assertIsNone(steam_history_url(None))


class AttributeTests(unittest.TestCase):
    def test_order_and_dedupe(self):
        self.assertEqual(order_attributes(["racist", "cheater", "racist"]), ["cheater", "racist"])
        self.assertEqual(order_attributes(["suspicious"]), ["suspicious"])

    def test_the_canonical_attribute_order_is_pinned(self):
        """Pin the canonical order used when the policy normalizes attributes.

        The assertions cover the complete declared order, the order of
        recognized attributes, and alphabetical placement of unknown tags.
        This order affects the serialized array even when the tags are equal
        as a set.
        """
        self.assertEqual(ATTRIBUTE_ORDER, ("cheater", "suspicious", "exploiter", "racist"))
        self.assertEqual(order_attributes(list(reversed(ATTRIBUTE_ORDER))), list(ATTRIBUTE_ORDER))
        self.assertEqual(order_attributes(["racist", "suspicious"]), ["suspicious", "racist"])
        self.assertEqual(order_attributes(["exploiter", "suspicious"]), ["suspicious", "exploiter"])
        self.assertEqual(
            order_attributes(["zzz", "racist", "aaa", "suspicious"]),
            ["suspicious", "racist", "aaa", "zzz"],
        )

    def test_every_known_attribute_is_known_to_the_validator(self):
        """Check that each schema tag is recognized by the validator.

        ``cheater`` and ``suspicious`` together are a separate contradiction
        warning, so the fixture uses two entries to exercise all four tags
        without introducing that warning.
        """
        self.assertEqual(KNOWN_ATTRIBUTES, frozenset({"cheater", "suspicious", "exploiter", "racist"}))
        result = validate(
            {
                "players": [
                    {"steamid": "[U:1:1]", "attributes": ["cheater", "exploiter", "racist"]},
                    {"steamid": "[U:1:2]", "attributes": ["suspicious", "exploiter", "racist"]},
                ]
            }
        )
        self.assertEqual(result.errors, [])
        self.assertEqual(result.warnings, [])


class SortPlayersTests(unittest.TestCase):
    def test_numeric_order(self):
        players = [
            {"steamid": "[U:1:20]", "attributes": ["cheater"]},
            {"steamid": "[U:1:3]", "attributes": ["cheater"]},
        ]
        self.assertEqual([player["steamid"] for player in sort_players(players)], ["[U:1:3]", "[U:1:20]"])

    def test_non_object_entries_do_not_crash_the_sort(self):
        players = ["not an object", {"steamid": "[U:1:7]", "attributes": []}, 42]
        self.assertEqual(sort_players(players)[0]["steamid"], "[U:1:7]")

    def test_unusable_steamids_go_last_and_keep_their_order(self):
        players = [
            {"steamid": "bad", "attributes": []},
            {"steamid": "[U:1:7]", "attributes": []},
            {"steamid": "worse", "attributes": []},
        ]
        self.assertEqual([player["steamid"] for player in sort_players(players)], ["[U:1:7]", "bad", "worse"])


class SerializationTests(unittest.TestCase):
    def test_round_trip_is_byte_identical(self):
        database = {
            "$schema": "https://example.invalid/schema.json",
            "file_info": {"authors": ["A"], "title": "T", "description": "D"},
            "players": [
                {"attributes": ["racist"], "last_seen": {"player_name": "німий", "time": 5}, "steamid": "[U:1:1]"}
            ],
        }
        rendered = dumps(database)
        self.assertTrue(rendered.endswith("}\n"))
        self.assertIn('\n\t"players"', rendered)
        self.assertNotIn("н", rendered)
        self.assertEqual(json.loads(rendered), database)
        self.assertEqual(dumps(json.loads(rendered)), rendered)

    def test_keys_are_written_in_sorted_order(self):
        """Assert that ``dumps`` sorts keys at the top level and in nested objects.

        JSON object equality ignores key order, so a round-trip assertion would
        not detect a change to insertion-order serialization. These assertions
        use deliberately unsorted input and compare the rendered key positions.
        """
        rendered = dumps({"z": 1, "players": [], "a": {"y": 2, "b": 3}})
        self.assertLess(rendered.index('"a"'), rendered.index('"players"'))
        self.assertLess(rendered.index('"players"'), rendered.index('"z"'))
        self.assertLess(rendered.index('"b"'), rendered.index('"y"'))

    def test_load_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "list.json"
            text = dumps({"$schema": "x", "file_info": {}, "players": []})
            path.write_text(text, encoding="utf-8")

            database, original = load(path)
            self.assertEqual(original, text)
            self.assertEqual(database["players"], [])
            self.assertEqual(dumps(database), text)

    def test_load_reports_broken_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            broken = Path(tmp) / "broken.json"
            broken.write_text("{not json", encoding="utf-8")
            with self.assertRaises(PlayerListError):
                load(broken)

            with self.assertRaises(PlayerListError):
                load(Path(tmp) / "missing.json")


class StrictJsonTests(unittest.TestCase):
    """Test strict JSON parsing and numeric-safety limits."""

    def test_nan_and_infinity_are_refused(self):
        for body in ('{"t": NaN}', '{"t": Infinity}', '{"t": -Infinity}', '{"t": [1, NaN]}'):
            with self.assertRaises(ValueError) as caught:
                strict_json_loads(body)
            self.assertIn("not valid JSON", str(caught.exception))

    def test_a_json_integer_beyond_the_fixed_digit_limit_is_refused(self):
        for digits in ("9" * 5_000, "-" + "9" * 5_000):
            with self.subTest(sign=digits[:1]), self.assertRaisesRegex(ValueError, "out of range for a JSON integer"):
                strict_json_loads('{"value": ' + digits + "}")

    def test_the_json_integer_digit_limit_is_exact(self):
        """Accept the configured maximum digit count and reject one more digit.

        The project cap applies even if the interpreter allows larger integers.
        Accepting the value at the cap also requires the interpreter's
        integer-string conversion limit to be disabled or at least that high.
        """
        cap = playerlist_module.MAX_JSON_INT_DIGITS
        at_limit = "9" * cap
        self.assertEqual(strict_json_loads('{"value": ' + at_limit + "}")["value"], int(at_limit))

        with self.assertRaisesRegex(ValueError, "out of range for a JSON integer"):
            strict_json_loads('{"value": ' + "9" * (cap + 1) + "}")

    def test_a_number_that_overflows_into_infinity_is_refused(self):
        """Reject JSON numbers that convert to non-finite floats.

        Python's JSON decoder converts ``1e999`` to infinity, which ``dumps``
        refuses to serialize. Reject the value during parsing so the CLI can
        report an input error before validation or writing.
        """
        for body in ('{"t": 1e999}', '{"t": -1e999}', '{"players": [], "file_info": {"y": 1e400}}'):
            with self.assertRaises(ValueError) as caught:
                strict_json_loads(body)
            self.assertIn("out of range for a JSON number", str(caught.exception))
        self.assertEqual(strict_json_loads('{"t": 1.5}'), {"t": 1.5})
        self.assertEqual(strict_json_loads('{"t": 1e-999}'), {"t": 0.0})  # Underflow remains finite.

    def test_database_float_values_must_survive_serialization(self):
        for token in ("1e-999", "-1e-999", "1.0000000000000000001", "0e999999999999999999999999"):
            with self.subTest(token=token), self.assertRaisesRegex(ValueError, "cannot be preserved"):
                strict_json_loads('{"value": ' + token + "}", preserve_float_values=True)
        for token in ("0.1", "1.5000", "1e2", "5e-324", "-0.0"):
            with self.subTest(token=token):
                parsed = strict_json_loads('{"value": ' + token + "}", preserve_float_values=True)
                self.assertEqual(Decimal(json.dumps(parsed["value"])), Decimal(token))

    def test_duplicate_keys_are_refused(self):
        with self.assertRaises(ValueError) as caught:
            strict_json_loads('{"players": [1], "players": []}')
        self.assertIn("duplicate key", str(caught.exception))
        with self.assertRaises(ValueError):
            strict_json_loads('{"a": {"attributes": ["x"], "attributes": ["y"]}}')

    def test_a_huge_duplicate_key_cannot_flood_the_log(self):
        key = "k" * 3_000_000
        with self.assertRaises(ValueError) as caught:
            strict_json_loads('{"' + key + '": 1, "' + key + '": 2}')
        self.assertIn("duplicate key", str(caught.exception))
        self.assertLessEqual(len(str(caught.exception)), 200)

    def test_the_same_input_as_the_standard_library_still_parses(self):
        for body in ('{"players": []}', '{"a": [1, 2.5, true, false, null]}', '{"s": "ы\\u00e9"}', "[]", "3"):
            self.assertEqual(strict_json_loads(body), json.loads(body))
        # Byte input is also accepted.
        self.assertEqual(strict_json_loads(b'{"players": []}'), {"players": []})

    def test_serializing_a_non_finite_number_is_refused(self):
        """Keep ``dumps`` from serializing NaN when a caller bypasses the parser."""
        with self.assertRaises(ValueError):
            dumps({"players": [{"time": float("nan")}]})


class DocumentHandlingTests(unittest.TestCase):
    def test_a_byte_order_mark_in_the_database_is_accepted(self):
        """Accept the signature while preserving it in the source text for comparison."""
        document = {"players": [{"steamid": "[U:1:5]", "attributes": ["cheater"]}]}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "playerlist.json"
            body = dumps(document).encode("utf-8")
            path.write_bytes(b"\xef\xbb\xbf" + body)
            loaded, original = load(path)
            self.assertEqual(loaded, document)
            self.assertEqual(original, "\ufeff" + body.decode("utf-8"))
            self.assertNotEqual(dumps(loaded), original)

    def test_the_database_file_limit_is_exact(self):
        body = b'{"players": []}'
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "list.json"
            path.write_bytes(body + b" " * (200 - len(body)))
            with mock.patch.object(playerlist_module, "MAX_FILE_BYTES", 200):
                database, _ = load(path)
                self.assertEqual(database["players"], [])
                path.write_bytes(body + b" " * (201 - len(body)))
                with self.assertRaises(PlayerListError):
                    load(path)

    def test_a_failed_file_wrapper_closes_the_open_descriptor(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "list.json"
            path.write_text("{}", encoding="utf-8")
            assert_fdopen_failure_closes_descriptor(self, lambda: load(path), PlayerListError)

    def test_non_object_json_is_a_clean_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "list.json"
            path.write_text("[]", encoding="utf-8")
            with self.assertRaises(PlayerListError):
                load(path)

    def test_player_name_and_non_object_entries(self):
        self.assertEqual(player_name({"last_seen": {"player_name": "Bob"}}), "Bob")
        self.assertEqual(player_name({"last_seen": "nonsense"}), "")
        self.assertEqual(player_name({}), "")

    def test_a_malformed_name_never_prints_python_syntax(self):
        """Treat unsupported name values as missing, and never print their Python representation.

        Integers display as decimal text, or as a placeholder when too large to print.
        """
        for value in ({"a": 1}, ["x"], 1.5, True, None):
            self.assertEqual(player_name({"last_seen": {"player_name": value}}), "", value)
        self.assertEqual(player_name({"last_seen": {"player_name": 12345}}), "12345")
        self.assertEqual(player_name({"last_seen": {"player_name": 10**5000}}), "<integer too large to display>")
        result = validate({"players": ["not a dict", player("[U:1:1]", ["cheater"])]})
        self.assertIn("entry 1 is not an object: 'not a dict'", result.errors)

    def test_an_entry_with_no_usable_steamid_quotes_something_searchable(self):
        """Use a searchable name or value when an entry has no usable SteamID.

        The validator includes the last-known name and unusable SteamID value
        when available. It falls back to the entry position when no name is present,
        as in the non-object case below.
        """
        entry = {"steamid": "nonsense", "last_seen": {"player_name": "Bob"}}
        result = validate({"players": [player("[U:1:1]", ["cheater"]), entry]})
        self.assertIn("the entry named 'Bob' has an unusable steamid: 'nonsense'", result.errors)
        self.assertNotIn("entry 2 has an unusable steamid: 'nonsense'", result.errors)

        result = validate({"players": [player("[U:1:1]", ["cheater"]), "not a dict"]})
        self.assertIn("entry 2 is not an object: 'not a dict'", result.errors)

    def test_an_unnamed_entry_falls_back_to_its_position(self):
        """Use the entry position when neither a usable ID nor a name is available."""
        result = validate({"players": [player("[U:1:1]", ["cheater"]), {"steamid": "nonsense"}]})
        self.assertIn("entry 2 has an unusable steamid: 'nonsense'", result.errors)

    def test_a_hostile_name_cannot_forge_a_message(self):
        """Keep attacker-controlled names bounded and on one diagnostic line.

        An embedded newline must not create a second error, and a long name
        must not make the validation message unbounded.
        """
        hostile = {"steamid": "nonsense", "attributes": ["cheater"]}
        result = validate({"players": [{**hostile, "last_seen": {"player_name": "x\n[U:1:1] is fine"}}]})
        self.assertEqual(len(result.errors), 1, result.errors)
        self.assertNotIn("\n", result.errors[0])

        result = validate({"players": [{**hostile, "last_seen": {"player_name": "N" * 500}}]})
        self.assertEqual(len(result.errors), 1, result.errors)
        self.assertLess(len(result.errors[0]), 300, result.errors[0])


class PreviewTests(unittest.TestCase):
    """Bound diagnostic previews before they can reach logs or summaries."""

    def test_shown_values_are_exact_at_the_limit(self):
        """The limit applies to the quoted text, i.e. the repr including quotes."""
        at_limit = "x" * (MAX_SHOWN_VALUE_CHARS - 2)
        self.assertEqual(len(repr(at_limit)), MAX_SHOWN_VALUE_CHARS)
        self.assertEqual(playerlist_module._shown(at_limit), repr(at_limit))
        self.assertTrue(playerlist_module._shown(at_limit + "x").endswith("…"))

    def test_shown_large_strings_are_sliced_before_repr(self):
        value = "\n" * (MAX_SHOWN_VALUE_CHARS * 100_000)
        builtin_repr = repr
        seen = []

        def record_repr(argument):
            seen.append(argument)
            return builtin_repr(argument)

        with mock.patch("builtins.repr", side_effect=record_repr):
            shown = playerlist_module._shown(value)
        self.assertLessEqual(len(seen[0]), MAX_SHOWN_VALUE_CHARS)
        self.assertLessEqual(len(shown), MAX_SHOWN_VALUE_CHARS + 1)
        self.assertTrue(shown.endswith("…"))

    def test_shown_json_containers_are_summarized_without_rendering_values(self):
        secret = "DO_NOT_ECHO" * MAX_SHOWN_VALUE_CHARS
        self.assertEqual(playerlist_module._shown({"secret": secret}), "<object with 1 key>")
        self.assertEqual(playerlist_module._shown([secret]), "<array with 1 item>")
        self.assertEqual(playerlist_module._shown(None), "None")
        # The counted noun agrees with its number on both sides of one.
        self.assertEqual(playerlist_module._shown({}), "<object with 0 keys>")
        self.assertEqual(playerlist_module._shown({"a": secret, "b": secret}), "<object with 2 keys>")
        self.assertEqual(playerlist_module._shown([]), "<array with 0 items>")
        self.assertEqual(playerlist_module._shown([secret, secret]), "<array with 2 items>")

    def test_the_displayable_integer_size_is_exact_at_the_limit(self):
        """An integer of exactly the allowed width is printed, not summarized."""
        bits = playerlist_module._MAX_SHOWN_INT_BITS
        at_limit = 1 << (bits - 1)
        self.assertEqual(at_limit.bit_length(), bits)
        self.assertNotEqual(playerlist_module._shown(at_limit), "<integer too large to display>")
        self.assertEqual(playerlist_module._shown(at_limit << 1), "<integer too large to display>")

    def test_shorten_preview_is_exact_at_the_limit(self):
        self.assertEqual(playerlist_module._shorten_preview("abc", 3), "abc")
        self.assertEqual(playerlist_module._shorten_preview("abcd", 3), "abc…")


class DisplayPathTests(unittest.TestCase):
    """Paths are operator input too: one line, printable, bounded."""

    def test_display_raw_escapes_without_inspecting_or_re_redacting(self):
        """Use the escape-only helper for finished messages whose inputs were redacted.

        Re-running ``display_path`` scans the assembled message as fresh input:
        it can redact quoted ``key=value`` details or replace an overlong
        encoded URL with an omission marker. ``display_raw`` only escapes and
        clips the finished text.
        """
        self.assertEqual(playerlist_module.display_raw("a\nb.json"), "a\\nb.json")
        long_message = "players[0] has a problem: " + "key=value;" * 1_000
        shown = playerlist_module.display_raw(long_message)
        self.assertNotIn("omitted", shown)
        self.assertTrue(shown.endswith("…"))
        self.assertLessEqual(len(shown), playerlist_module.MAX_SHOWN_PATH_CHARS + 1)

    def test_display_raw_bounds_before_escaping_to_avoid_a_giant_copy(self):
        giant = "\x1b" * 200_000
        shown = playerlist_module.display_raw(giant)
        self.assertLessEqual(len(shown), playerlist_module.MAX_SHOWN_PATH_CHARS + 1)
        self.assertEqual(set(shown) - {"…"}, {"\\", "x", "1", "b"})

    def test_display_path_redacts_and_escapes_in_one_shared_helper(self):
        secret = "SHARED_HELPER_SECRET"
        shown = playerlist_module.display_path(f"https://user:{secret}@example.invalid/a\nb")
        self.assertNotIn(secret, shown)
        self.assertIn("REDACTED", shown)
        self.assertNotIn("\n", shown)

    def test_control_characters_are_escaped_rather_than_dropped(self):
        self.assertEqual(display_path("a\nb.json"), "a\\nb.json")
        self.assertEqual(display_path("a\x1b[31m.json"), "a\\x1b[31m.json")
        self.assertEqual(display_path("a\r\tb"), "a\\r\\tb")
        self.assertEqual(display_path("/tmp/plain.json"), "/tmp/plain.json")

    def test_line_separators_are_escaped(self):
        """U+2028/U+2029 would break a line in a renderer, so they are escaped.

        Python already classifies both as non-printable (categories Zl and Zp),
        which is what ``display_raw`` tests, so neither needs naming on its
        own. This pins the behavior, not the mechanism.
        """
        self.assertFalse("\u2028".isprintable())
        self.assertFalse("\u2029".isprintable())
        self.assertEqual(display_path("a\u2028b"), "a\\u2028b")
        self.assertEqual(display_path("a\u2029b"), "a\\u2029b")

    def test_a_lone_surrogate_is_still_printable(self):
        shown = display_path("a\udcffb")
        self.assertNotIn("\udcff", shown)
        shown.encode("utf-8")  # The escaped path remains UTF-8 encodable.

    def test_display_path_is_readable_and_clipped_at_its_limit(self):
        at_limit = "/tmp/" + "d" * (MAX_SHOWN_PATH_CHARS - 5)
        self.assertEqual(display_path(at_limit), at_limit)
        self.assertTrue(display_path(at_limit + "d").endswith("…"))

        very_long = display_path("/tmp/" + "d" * 5_000)
        self.assertEqual(len(very_long), MAX_SHOWN_PATH_CHARS + 1)
        self.assertTrue(very_long.endswith("…"))
        self.assertEqual(display_path("/tmp/über.json"), "/tmp/über.json")

    def test_bare_secrets_and_url_credentials_are_redacted_before_clipping(self):
        nested_secret = "NESTED_ENCODED_PATH_SECRET"
        nested_url = f"https://user:{nested_secret}@client.invalid/cb?access_token={nested_secret}"
        for safe in ("?=&", ".:", ".:", "/"):
            nested_url = urllib.parse.quote(nested_url, safe=safe)
        nested_path = "https://outer.invalid/?redirect=" + urllib.parse.quote(nested_url, safe="")

        for value, secret in (
            ("access_token=BARE_TOKEN_SECRET", "BARE_TOKEN_SECRET"),
            ("Authorization: Bearer HEADER_TOKEN_SECRET", "HEADER_TOKEN_SECRET"),
            ("Bearer STANDALONE_BEARER_SECRET", "STANDALONE_BEARER_SECRET"),
            ("https:/user:URL_PASSWORD_SECRET@example.invalid/list.json", "URL_PASSWORD_SECRET"),
            (
                "https:/user:LONG_URL_PASSWORD_SECRET" + "x" * 180 + "@example.invalid/list.json",
                "LONG_URL_PASSWORD_SECRET",
            ),
            (
                "https%3A%2F%2Fuser%3AENCODED_PATH_SECRET%40example.invalid%2Flist.json",
                "ENCODED_PATH_SECRET",
            ),
            (nested_path, nested_secret),
        ):
            with self.subTest(value=value):
                shown = display_path(value)
                self.assertNotIn(secret, shown)
                self.assertTrue("REDACTED" in shown or "omitted" in shown)

        benign_encoded = "https%3A%2F%2Fclient.invalid%2Fcallback"
        self.assertEqual(display_path(benign_encoded), benign_encoded)
        self.assertIn(
            "too long to inspect safely",
            display_path("https%3A%2F%2Fclient.invalid%2F" + "x" * MAX_SHOWN_PATH_CHARS),
        )
        deep_marker = "https%" + "25" * (playerlist_module._MAX_DIAGNOSTIC_DECODE_DEPTH + 2) + "3a"
        self.assertIn(
            "too deep to inspect safely",
            playerlist_module._redact_diagnostic_preview(deep_marker, len(deep_marker)),
        )

    def test_the_size_limit_is_reported_in_mebibytes_not_bytes(self):
        """Pin conversion of byte limits to mebibytes in error messages.

        Earlier tests checked only for the phrase "safety limit", not the
        computed unit value. Assert a known 64 MiB example and the production
        file-size limit so a conversion regression is detected.
        """
        message = playerlist_module.size_limit_message("thing", 64 * 1048576)
        self.assertEqual(message, "thing is larger than the 64 MiB safety limit")
        # Check the production limit as well as the fixed 64 MiB example.
        self.assertIn(
            f"the {playerlist_module.MAX_FILE_BYTES // 1048576} MiB safety limit",
            playerlist_module.size_limit_message("db.json", playerlist_module.MAX_FILE_BYTES),
        )

    def test_the_read_and_write_failure_sentences_are_pinned(self):
        """Pin the full wording and punctuation of the shared I/O error builders.

        Caller tests may assert only on the error prefix. These direct checks
        preserve the colon separator and complete messages published in logs.
        """
        self.assertEqual(
            playerlist_module.read_error_message("db.json", "No such file or directory"),
            "cannot read db.json: No such file or directory",
        )
        self.assertEqual(
            playerlist_module.write_error_message("report out.md", "Permission denied"),
            "cannot write report out.md: Permission denied",
        )

    def test_an_ordinary_long_url_is_still_shown_not_omitted(self):
        """Clip a long plain URL as a preview instead of marking it uninspectable.

        This URL contains no encoded components to inspect. Its visible prefix
        should remain in the diagnostic rather than being replaced by an
        omission marker.
        """
        value = "https://example.invalid/" + "a" * 120
        shown = playerlist_module._shown(value)
        self.assertNotIn("omitted", shown)
        self.assertIn("https://example.invalid/", shown)

    def test_a_nested_secret_is_omitted_when_the_scheme_itself_is_encoded(self):
        """Fail closed when a long plain URL prefix is followed by encoded content.

        The nested scheme percent-encodes its letters as well as its
        separators, so the encoded-scheme matcher does not recognize it. The
        plain URL prefix and percent escapes still trigger inspection; because
        the complete value exceeds the preview window, it must be omitted.
        """
        encoded_scheme = "%68%74%74%70%73%3A%2F%2F"  # "https://"
        value = f"https://ok.invalid/{encoded_scheme}u%3Aghp_NESTEDSECRET%40evil.invalid/" + "z" * 80
        self.assertGreater(len(value), playerlist_module.MAX_SHOWN_VALUE_CHARS)
        shown = playerlist_module._shown(value)
        self.assertNotIn("ghp_NESTEDSECRET", shown)
        self.assertIn("too long to inspect safely", shown)

    def test_a_credential_whose_at_sign_lands_just_past_the_window_is_omitted(self):
        """Omit a credential when its terminating ``@`` is beyond the preview limit.

        The preview contains the password but not the ``@`` that completes the
        authority, so a URL-pattern redactor cannot recognize the truncated
        value. This boundary must fail closed rather than expose the credential.
        """
        limit = playerlist_module.MAX_SHOWN_VALUE_CHARS - 1
        head = "https://user:"
        secret = "E" * (limit + 1 - len(head))
        value = head + secret + "@host.invalid/path"
        # The first omitted character is part of the password; ``@`` follows it.
        self.assertEqual(value.index("@"), limit + 1)

        shown = playerlist_module._redact_diagnostic_preview(value, limit)

        self.assertNotIn(secret, shown)
        self.assertEqual(shown, "[credential-bearing URL omitted: too long to inspect safely]")

    def test_an_encoded_userinfo_delimiter_beyond_the_window_is_omitted(self):
        """Encoded delimiters must not leave the password in a clipped preview."""
        limit = playerlist_module.MAX_SHOWN_VALUE_CHARS - 1
        head = "https://user:"
        for delimiter in ("%40", "%2540", "&#64;", "&#x40;", "&commat;", "%26commat%3B"):
            with self.subTest(delimiter=delimiter):
                secret = "E" * (limit + 1 - len(head))
                value = head + secret + delimiter + "host.invalid/path"
                self.assertEqual(value.index(delimiter), limit + 1)

                shown = playerlist_module._redact_diagnostic_preview(value, limit)

                self.assertNotIn(secret, shown)
                self.assertIn("omitted: too long to inspect safely", shown)

    def _assert_userinfo_delimiters_safe_at_cut_boundaries(self, delimiters, expected_preview=None):
        limit = playerlist_module.MAX_SHOWN_VALUE_CHARS - 1
        head = "https://user:"
        for delimiter in delimiters:
            for position in range(limit - 2, limit + 2):
                with self.subTest(delimiter=delimiter, position=position):
                    secret = "E" * (position - len(head))
                    value = head + secret + delimiter + "host.invalid/path"
                    self.assertEqual(value.index(delimiter), position)

                    if expected_preview is not None:
                        shown = playerlist_module._redact_diagnostic_preview(value, limit)
                        self.assertNotIn(secret, shown)
                        self.assertEqual(shown, expected_preview)
                    self.assertFalse(playerlist_module._can_truncate_without_exposing_credentials(value, limit))

    def test_encoded_userinfo_delimiters_are_safe_at_each_cut_boundary(self):
        self._assert_userinfo_delimiters_safe_at_cut_boundaries(("%40", "&commat;"))

    def test_nested_html_userinfo_delimiters_are_safe_at_each_cut_boundary(self):
        deeply_nested = "&" + "amp;" * (playerlist_module._MAX_DIAGNOSTIC_DECODE_DEPTH + 1) + "commat;"
        delimiters = (
            "&amp;commat;",
            "&amp;#64;",
            "&amp;#x40;",
            "&amp;amp;commat;",
            "&#38;commat;",
            "&#x26;#64;",
            deeply_nested,
        )
        self._assert_userinfo_delimiters_safe_at_cut_boundaries(
            delimiters, "[credential-bearing URL omitted: too long to inspect safely]"
        )

    def test_html_encoded_percent_escapes_cannot_hide_a_truncated_userinfo_delimiter(self):
        deeply_nested = "&" + "amp;" * (playerlist_module._MAX_DIAGNOSTIC_DECODE_DEPTH + 1) + "percnt;40"
        delimiters = (
            "&percnt;40",
            "&amp;percnt;40",
            "&amp;amp;percnt;40",
            "&#37;40",
            "&#x25;40",
            "&amp;#37;40",
            "&#38;percnt;40",
            deeply_nested,
        )
        self._assert_userinfo_delimiters_safe_at_cut_boundaries(
            delimiters, "[nested URL omitted: too long to inspect safely]"
        )

    def test_an_earlier_at_sign_does_not_hide_a_later_credential_url(self):
        limit = playerlist_module.MAX_SHOWN_VALUE_CHARS - 1
        head = "https://outer.invalid/path@marker/ and https://user:"
        secret = "E" * (limit + 1 - len(head))
        value = head + secret + "@host.invalid/path"

        shown = playerlist_module._redact_diagnostic_preview(value, limit)

        self.assertNotIn(secret, shown)
        self.assertIn("credential-bearing URL omitted: too long to inspect safely", shown)
        self.assertFalse(playerlist_module._can_truncate_without_exposing_credentials(value, limit))

    def test_large_diagnostic_suffix_is_scanned_once_for_many_visible_prefixes(self):
        """A bounded preview must not multiply full-value scans by its prefix count."""

        class CountingString(str):
            def __new__(cls, value):
                instance = super().__new__(cls, value)
                instance.find_calls = 0
                return instance

            def find(self, sub, start=0, end=None):
                self.find_calls += 1
                if end is None:
                    return super().find(sub, start)
                return super().find(sub, start, end)

        value = CountingString("https://user@ " + "//" * 90 + "x" * 128_000)
        playerlist_module._redact_diagnostic_preview(value, playerlist_module.MAX_SHOWN_PATH_CHARS)
        self.assertEqual(value.find_calls, 1)

    def test_a_nested_userinfo_delimiter_beyond_the_window_is_omitted(self):
        limit = playerlist_module.MAX_SHOWN_VALUE_CHARS - 1
        head = "https://outer.invalid/?next=https://user:"
        secret = "E" * (limit + 1 - len(head))
        value = head + secret + "%40host.invalid/path"

        shown = playerlist_module._redact_diagnostic_preview(value, limit)

        self.assertNotIn(secret, shown)
        self.assertIn("omitted: too long to inspect safely", shown)

    def test_an_over_encoded_url_scheme_is_omitted_after_the_inspection_budget(self):
        limit = playerlist_module.MAX_SHOWN_VALUE_CHARS - 1
        head = "https" + "%25" * (playerlist_module._MAX_DIAGNOSTIC_DECODE_DEPTH + 1) + "3A" + "%252F" * 2 + "user:"
        secret = "E" * (limit + 1 - len(head))
        value = head + secret + "%2540host.invalid/path"

        shown = playerlist_module._redact_diagnostic_preview(value, limit)

        self.assertNotIn(secret, shown)
        self.assertIn("omitted: too long to inspect safely", shown)

    def test_an_over_encoded_nested_scheme_exceeding_the_preview_budget_is_omitted(self):
        limit = 80
        encoded_scheme = "https%" + "25" * (playerlist_module._MAX_DIAGNOSTIC_DECODE_DEPTH + 2) + "3a"
        value = encoded_scheme + "x" * limit

        self.assertEqual(
            playerlist_module._redact_diagnostic_preview(value, limit),
            "[nested URL omitted: too long to inspect safely]",
        )

    def test_an_encoded_url_prefix_cannot_hide_a_truncated_userinfo_delimiter(self):
        limit = playerlist_module.MAX_SHOWN_VALUE_CHARS - 1
        for head in (
            "https&#x3a;&#x2f;&#x2f;user:",
            "%68%74%74%70%73%3A%2F%2Fuser:",
        ):
            with self.subTest(head=head):
                secret = "E" * (limit + 1 - len(head))
                value = head + secret + "&commat;host.invalid/path"

                shown = playerlist_module._redact_diagnostic_preview(value, limit)

                self.assertNotIn(secret, shown)
                self.assertEqual(shown, "[nested URL omitted: too long to inspect safely]")

    def test_a_percent_encoded_field_name_cannot_hide_its_value(self):
        # A key can encode its own separator, so the raw spelling never looks
        # like a field name. Both the raw and the decoded spelling must redact.
        cases = (
            "?to%0Aken=ENCODED_KEY_SECRET",
            "?to%256ben=DOUBLE_ENCODED_KEY_SECRET",
            "?to%2520ken=SPACE_ENCODED_KEY_SECRET",
            "?to%09ken=TAB_ENCODED_KEY_SECRET",
            "?%74oken=PLAINLY_ENCODED_KEY_SECRET",
            "#access_token=FRAGMENT_KEY_SECRET",
        )
        for value in cases:
            with self.subTest(value=value):
                secret = value.rsplit("=", 1)[1]
                shown = display_path(value)
                self.assertNotIn(secret, shown)
                self.assertIn("REDACTED", shown)

    def test_punctuation_and_unicode_in_field_names_do_not_hide_credentials(self):
        cases = (
            ("token[]=ARRAY_FIELD_SECRET", "ARRAY_FIELD_SECRET"),
            ("?token[foo]=INDEXED_FIELD_SECRET", "INDEXED_FIELD_SECRET"),
            ("token$=PUNCTUATED_FIELD_SECRET", "PUNCTUATED_FIELD_SECRET"),
            ("password'=TRIMMED_QUOTE_SECRET", "TRIMMED_QUOTE_SECRET"),
            ("to:ken=COLON_SPLIT_FIELD_SECRET", "COLON_SPLIT_FIELD_SECRET"),
            ("to:ken:COLON_SPLIT_COLON_SECRET", "COLON_SPLIT_COLON_SECRET"),
            ("to:ken' :TRIMMED_COLON_SECRET", "TRIMMED_COLON_SECRET"),
            ("?to:ken=COLON_SPLIT_QUERY_SECRET", "COLON_SPLIT_QUERY_SECRET"),
            ("?to%3Aken=ENCODED_COLON_FIELD_SECRET", "ENCODED_COLON_FIELD_SECRET"),
            ("to%3Aken:ENCODED_COLON_SEPARATOR_SECRET", "ENCODED_COLON_SEPARATOR_SECRET"),
            ("to\u200bken=INVISIBLE_IN_FIELD_SECRET", "INVISIBLE_IN_FIELD_SECRET"),
            ("to\u2000ken=SEPARATOR_IN_FIELD_SECRET", "SEPARATOR_IN_FIELD_SECRET"),
            ("to%6ben%5B%5D=ENCODED_ARRAY_FIELD_SECRET", "ENCODED_ARRAY_FIELD_SECRET"),
            ("ｔｏｋｅｎ[]=FULLWIDTH_ARRAY_FIELD_SECRET", "FULLWIDTH_ARRAY_FIELD_SECRET"),
            ("ｔｏｋｅｎ=FULLWIDTH_FIELD_SECRET", "FULLWIDTH_FIELD_SECRET"),
        )
        for value, secret in cases:
            with self.subTest(value=value):
                shown = redact_diagnostic_text(value)
                self.assertNotIn(secret, shown)
                self.assertIn("REDACTED", shown)

    def test_long_colon_joined_names_are_scanned_incrementally(self):
        """Do not recheck an ever-growing field prefix at every colon."""
        checked_lengths, record_length = observe_name_check_lengths(playerlist_module._is_secret_field_name)
        values = (
            (("a:" * 2_000) + "to:ken:COLON_JOINED_SECRET", "COLON_JOINED_SECRET"),
            (("a':" * 2_000) + "to:ken' :TRIMMED_LONG_COLON_SECRET", "TRIMMED_LONG_COLON_SECRET"),
        )
        with mock.patch.object(playerlist_module, "_is_secret_field_name", side_effect=record_length):
            shown_values = [(redact_diagnostic_text(value), secret) for value, secret in values]

        for shown, secret in shown_values:
            with self.subTest(secret=secret):
                self.assertNotIn(secret, shown)
                self.assertIn("REDACTED", shown)
        self.assertLessEqual(max(checked_lengths, default=0), 3)

    def test_a_long_encoded_colon_joined_name_fails_closed(self):
        prefix = "a" * (playerlist_module._MAX_ENCODED_COLON_JOINED_NAME_CHARS + 1) + "%3Aken"
        value = prefix + "::LONG_ENCODED_FIELD_SECRET"

        shown = redact_diagnostic_text(value)

        self.assertNotIn("LONG_ENCODED_FIELD_SECRET", shown)
        self.assertIn("REDACTED", shown)

    def test_a_long_encoded_equals_name_is_not_failed_closed(self):
        prefix = "a" * (playerlist_module._MAX_ENCODED_COLON_JOINED_NAME_CHARS + 1) + "%3Aken"
        value = prefix + "=VISIBLE; note:public"

        self.assertEqual(redact_diagnostic_text(value), value)

    def test_field_name_matching_observes_its_decode_budget_boundary(self):
        """Accept a name resolved on the last pass, but not one needing another."""
        at_limit = "%74oken"
        for _ in range(playerlist_module._MAX_DIAGNOSTIC_DECODE_DEPTH - 1):
            at_limit = at_limit.replace("%", "%25")
        beyond_limit = at_limit.replace("%", "%25")

        self.assertTrue(playerlist_module._is_secret_field_name(at_limit))
        self.assertFalse(playerlist_module._is_secret_field_name(beyond_limit))

    def test_an_encoded_benign_key_is_left_alone(self):
        for value in ("?q=hello", "?ref=ma%69n", "/a%20b/list.json", "unknown%3Aname:visible"):
            with self.subTest(value=value):
                self.assertEqual(display_path(value), value)

    def test_an_empty_quoted_value_does_not_shadow_the_real_secret(self):
        # An empty quoted value must not hide the secret after it: ``password=''SECRET`` must redact SECRET.
        for value, secret in (
            ("access_token:''EMPTY_QUOTED_SECRET'", "EMPTY_QUOTED_SECRET"),
            ('access_token=""EMPTY_DQUOTED_SECRET"', "EMPTY_DQUOTED_SECRET"),
        ):
            with self.subTest(value=value):
                shown = display_path(value)
                self.assertNotIn(secret, shown)
                self.assertIn("REDACTED", shown)

    def test_a_quoted_secret_is_redacted_whole_even_when_it_holds_a_delimiter(self):
        """A quoted value runs to its closing quote, not to the first space or
        comma inside it. Scanning it as though it were unquoted would stop at
        the delimiter and leave the tail of the secret -- and a stray quote --
        in the message.
        """
        for value, expected in (
            ('password="a b"', "password=REDACTED"),
            ("token='a,b'", "token=REDACTED"),
            ('secret="a;b"', "secret=REDACTED"),
            ('api_key="a&b"', "api_key=REDACTED"),
            ('password="a\tb"', "password=REDACTED"),
        ):
            with self.subTest(value=value):
                self.assertEqual(display_path(value), expected)

    def test_a_backslash_escape_does_not_end_a_quoted_secret_early(self):
        """An escaped quote is part of the value; an escaped backslash is not an
        escape for the quote that follows it. Getting either wrong ends the
        value at the wrong character and prints the rest of the secret.
        """
        for value, expected in (
            ('token="a\\"b c"', "token=REDACTED"),
            ('key:"a\\\\".', "key:REDACTED."),
            ("token='\\\\'&z=1", "token=REDACTED&z=1"),
            ('api_key="a\\\\\\\\"', "api_key=REDACTED"),
        ):
            with self.subTest(value=value):
                self.assertEqual(display_path(value), expected)

    def test_an_unterminated_quoted_secret_is_redacted_to_the_end(self):
        """A value whose quote never closes runs to the end of the text, and it
        stays a QUOTED span: the trailing-punctuation rule that would hand back
        a final ``.`` or ``!`` applies to bare values only. Treating the span as
        bare here would print the last character of the secret.
        """
        for value, expected in (
            ('key:"abc.', "key:REDACTED"),
            ('token="secret!', "token=REDACTED"),
            ('password="a b.', "password=REDACTED"),
            ("api_key='x,", "api_key=REDACTED"),
        ):
            with self.subTest(value=value):
                self.assertEqual(display_path(value), expected)

    def test_an_unquoted_secret_ends_at_the_delimiter_and_keeps_the_rest(self):
        """The counterpart to the quoted cases: a bare value stops at the first
        delimiter, and all following text must remain unchanged.
        """
        for value, expected in (
            ("api_key=a)b more", "api_key=REDACTED more"),
            ("token=a,b", "token=REDACTED,b"),
            ('token="x".', "token=REDACTED."),
            ("password:''.", "password:REDACTED."),
        ):
            with self.subTest(value=value):
                self.assertEqual(display_path(value), expected)

    def test_ordinary_english_after_bearer_or_basic_is_not_redacted(self):
        # These words are ordinary English, and this redactor runs over player
        # names on their way into the published report, so redacting them would
        # rename innocent players in the output.
        for name in (
            "Bearer of bad news",
            "bearer of the flame",
            "Bearer Token King",
            "Basic Instinct",
            "The Bearer",
            "a Bearer",
            # Long enough to pass the opaque-blob length test, but single
            # case, so it is still a word rather than a token.
            "Bearer attentiveness",
            "Basic ATTENTIVENESS",
        ):
            with self.subTest(name=name):
                self.assertEqual(redact_diagnostic_text(name), name)

    def test_a_bearer_credential_is_still_redacted_whatever_it_looks_like(self):
        for value, secret in (
            ("Bearer S3CRET", "S3CRET"),
            ("Bearer = S3CRET", "S3CRET"),
            ("Bearer: S3CRET", "S3CRET"),
            ("bearer  =  'S3CRET'", "S3CRET"),
            ("Basic dXNlcjpwYXNz", "dXNlcjpwYXNz"),
            ("Bearer eyJhbGciOi.eyJzdWIi.SflK", "eyJhbGciOi"),
            ("Bearer HUNTER2", "HUNTER2"),
            # These short, single-case words do not meet the token-shape
            # heuristic, so the explicit separator is their only signal.
            ("Basic: letmein", "letmein"),
            ("Bearer: password", "password"),
            ("Bearer = hunter", "hunter"),
        ):
            with self.subTest(value=value):
                shown = redact_diagnostic_text(value)
                self.assertNotIn(secret, shown)
                self.assertIn("REDACTED", shown)

    def test_a_bearer_scheme_with_a_separator_still_redacts_its_credential(self):
        for value, secret in (
            ("Bearer = EQUALS_BEARER_SECRET", "EQUALS_BEARER_SECRET"),
            ("Bearer: COLON_BEARER_SECRET", "COLON_BEARER_SECRET"),
            ("Basic BASIC_AUTH_SECRET", "BASIC_AUTH_SECRET"),
        ):
            with self.subTest(value=value):
                shown = display_path(value)
                self.assertNotIn(secret, shown)
                self.assertIn("REDACTED", shown)
        # A lone scheme with nothing after it stays readable.
        self.assertEqual(display_path("a Bearer"), "a Bearer")

    def test_bare_secret_pair_parser_handles_quoted_empty_and_punctuated_values(self):
        cases = (
            ("access_token   =   SPACED_SECRET", "access_token   =   REDACTED"),
            ('"access_token": "JSON_VALUE_SECRET"', '"access_token": REDACTED'),
            ('"client_secret":"value\\"STILL_SECRET"', '"client_secret":REDACTED'),
            ('"client_secret":"', '"client_secret":REDACTED'),
            ("access_token=...", "access_token=REDACTED"),
            ("access_token=TRAILING_SECRET.", "access_token=REDACTED."),
            ("access_token=TRAILING_SECRET).", "access_token=REDACTED)."),
            ("access_token=LEFT#RIGHT]TAIL", "access_token=REDACTED"),
            ("access_token=", "access_token="),
            ("access_token=&ref=main", "access_token=&ref=main"),
        )
        for value, safe in cases:
            with self.subTest(value=value):
                shown = playerlist_module.redact_diagnostic_text(value)
                self.assertEqual(shown, safe)

    def test_a_credential_name_spelled_as_character_references_is_still_matched(self):
        """Decode HTML character references before matching credential field names.

        The reference sequence ``&#116;&#111;&#107;&#101;&#110;`` spells
        ``token`` and must be treated like the literal field name.
        """
        secret = "ENTITY_NAME_SECRET"
        for value in (
            f"https://h.invalid/p?&#116;&#111;&#107;&#101;&#110;={secret}",
            f"https://h.invalid/p?&#x74;&#x6f;&#x6b;&#x65;&#x6e;={secret}",
            f"https://h.invalid/p?&amp;#116;&amp;#111;&amp;#107;&amp;#101;&amp;#110;={secret}",
        ):
            with self.subTest(value=value):
                shown = redact_diagnostic_text(value)
                self.assertNotIn(secret, shown)
                self.assertIn("REDACTED", shown)

    def test_harmless_encoded_text_keeps_its_original_spelling(self):
        """Only an encoded layer that hides a credential may change the text."""
        cases = (
            ("HTML references", ("a &amp; b", "Tom &lt;3", "see &#9731; snowman", "&amp;&amp;&amp;")),
            ("percent escapes", ("100%25 off", "50% off sale", "a%20b%20c", "%e2%98%83 snowman", "%41%42%43")),
        )
        for encoding, values in cases:
            for value in values:
                with self.subTest(encoding=encoding, value=value):
                    self.assertEqual(redact_diagnostic_text(value), value)

    def test_decoding_stops_at_the_depth_limit_without_rewriting_harmless_text(self):
        """A deeply nested entity exhausts the decoder without containing a credential.

        The loop peels one layer per pass. When it reaches the depth limit
        before decoding settles, preserve this harmless text's written spelling
        rather than rewriting it.
        """
        nested = "&" + "amp;" * (playerlist_module._MAX_DIAGNOSTIC_DECODE_DEPTH + 4) + "x"
        self.assertEqual(redact_diagnostic_text(nested), nested)

    def test_percent_encoded_credentials_are_decoded_and_redacted(self):
        """Redact credentials inside nested URLs after bounded percent-decoding.

        Each case hides URL userinfo in query or fragment text. The diagnostic
        preview must not expose the encoded credential.
        """
        secret = "PERCENT_ENCODED_SECRET"
        encoded_secret = "".join(f"%{byte:02x}" for byte in secret.encode())
        for value, shown_secret in (
            ("?next=%68%74%74%70%73%3A%2F%2Fuser:SECRETtoken123@evil.example%2F", "SECRETtoken123"),
            (f"?next=https%3A%2F%2Fuser%3A{secret}%40evil.example%2F", secret),
            ("?next=h%74tp%73%3A%2F%2Fuser:SECRETt0ken@evil.example%2F", "SECRETt0ken"),
            ("?next=https%3A%2F%2Fuser:SECRETtoken123@evil.example%2F", "SECRETtoken123"),
            ("#next=https%3A%2F%2Fuser:SECRETtoken123@evil.example%2F", "SECRETtoken123"),
            ("?next=%2F%2Fuser:SECRETtoken123@evil.example%2F", "SECRETtoken123"),
            (
                "?next=%2568%2574%2574%2570%253a%252f%252fuser%253asecrettoken123%2540evil.example%252f",
                "secrettoken123",
            ),
            (f"?next=%68%74%74%70%73%3A%2F%2Fuser%3A{encoded_secret}%40evil.example%2F", secret),
        ):
            with self.subTest(value=value):
                shown = redact_diagnostic_text(value)
                self.assertNotIn(shown_secret, shown)
                self.assertIn("REDACTED", shown)

    def test_a_schemeless_encoded_credential_is_left_encoded_but_never_decoded(self):
        """Preserve fully encoded userinfo that has no recognizable URL scheme.

        Without a scheme or ``//``, the diagnostic redactor does not recognize
        ``user:secret@host`` as a URL. Keep the original spelling rather than
        decoding it for display; this test pins that boundary.
        """
        secret = "PERCENT_ENCODED_SECRET"
        encoded_secret = "".join(f"%{byte:02x}" for byte in secret.encode())
        value = f"?x={encoded_secret}%40evil.example"
        self.assertEqual(redact_diagnostic_text(value), value)

    def test_a_second_at_sign_in_the_authority_cannot_expose_the_password(self):
        """Userinfo runs to the last delimiter in the authority, as ``urlsplit`` reads it.

        With two ``@`` signs before the host, the text between them is still
        userinfo. Redacting only up to the first ``@`` leaves the password in
        the diagnostic, so the whole run must go.
        """
        secret = "DIAGNOSTIC_SECOND_AT_SECRET"
        for template in (
            f"https://user@{secret}@h.invalid/p",
            f"see https://user:pw@{secret}@h.invalid/p now",
            f"https:user@{secret}@h.invalid/p",
            f"see https://user%40{secret}%40h.invalid/p now",
            f"https://u x@{secret}@h.invalid/p",
        ):
            with self.subTest(template=template):
                shown = playerlist_module.redact_diagnostic_text(template)
                self.assertNotIn(secret, shown)
                self.assertIn("REDACTED@h.invalid", shown)

    def test_an_at_sign_after_the_authority_is_left_alone_in_a_diagnostic(self):
        for text in ("https://h.invalid/a@b", "see https://h.invalid/x and jane@example.com"):
            with self.subTest(text=text):
                self.assertEqual(text, playerlist_module.redact_diagnostic_text(text))

    def test_a_blank_in_userinfo_cannot_hide_a_password_from_a_diagnostic(self):
        """A blank ends the single-token scan before its ``@``; the span must still go.

        This is the diagnostic twin of ``sources._SPLIT_USERINFO_IN_TEXT``: an
        unusable database value is previewed into the log, so the same shapes
        have to be caught here.
        """
        secret = "DIAGNOSTIC_BLANK_USERINFO_SECRET"
        for blank in (" ", "\t", "\n", "\r"):
            for template in (
                f"https://u x:{secret}@h.invalid/p",
                f"https:u x:{secret}@h.invalid/p",
                f"//u x:{secret}@h.invalid/p",
                f"https://u x%3a{secret}%40h.invalid/p",
                f"https://u x:{secret}%2540h.invalid/p",
            ):
                value = template.replace(" ", blank)
                with self.subTest(value=value):
                    shown = redact_diagnostic_text(value)
                    self.assertNotIn(secret, shown)
                    self.assertIn("REDACTED", shown)

    def test_a_path_that_is_not_a_string_still_works(self):
        self.assertEqual(display_path(Path("/tmp/x.json")), "/tmp/x.json")


class ErrorReasonTests(unittest.TestCase):
    def test_oserror_without_strerror_never_falls_back_to_a_filename(self):
        errors = (
            OSError(5, None, "/tmp/access_token=SECRET"),
            OSError(None, None, "/tmp/access_token=SECRET"),
            OSError(1 << 100, None, "/tmp/access_token=SECRET"),
        )
        for error in errors:
            with self.subTest(errno=error.errno):
                shown = playerlist_module.error_reason(error)
                self.assertTrue(shown)
                self.assertNotIn("SECRET", shown)
                self.assertNotIn("access_token", shown)
                self.assertNotIn("/tmp", shown)
                self.assertNotIn("\n", shown)

    def test_oserror_without_a_filename_uses_its_message(self):
        self.assertEqual(playerlist_module.error_reason(OSError("disk full")), "disk full")


class ValidateTests(unittest.TestCase):
    def test_a_huge_integer_steamid_is_a_bounded_validation_error_not_a_crash(self):
        result = validate({"players": [{"steamid": 10**5000, "attributes": ["cheater"]}]})
        self.assertEqual(result.error_count, 1)
        self.assertIn("unusable steamid", result.errors[0])
        self.assertIn("integer too large to display", result.errors[0])
        self.assertLessEqual(len(result.errors[0]), 200)

    def test_a_huge_string_steamid_is_a_bounded_validation_error(self):
        """Keep validation safe after the normalizer's huge-string rejection."""
        steamid = "[U:1:" + "9" * 5_000 + "]"
        result = validate({"players": [{"steamid": steamid, "attributes": ["cheater"]}]})
        self.assertEqual(result.error_count, 1)
        self.assertIn("unusable steamid", result.errors[0])
        self.assertLessEqual(len(result.errors[0]), 200)

    def test_an_ordinary_bad_integer_steamid_is_named_in_the_message(self):
        """Keep ordinary invalid integers visible in validation messages.

        ``normalize_steamid()`` accepts integers as input, so ordinary
        out-of-range values should remain identifiable in the error. The
        huge-value test above covers the opposite boundary and would not detect
        a guard that rejects ordinary values too early.
        """
        for steamid in (-5, 2**64, 99999999999999999999):
            with self.subTest(steamid=steamid):
                result = validate({"players": [{"steamid": steamid, "attributes": ["cheater"]}]})
                self.assertEqual(result.error_count, 1)
                self.assertIn(str(steamid), result.errors[0])
                self.assertNotIn("too large to display", result.errors[0])

    def test_validation_keeps_exact_counts_but_bounds_logged_details(self):
        players = [{"steamid": "not-a-steamid", "attributes": []} for _ in range(120)]
        result = validate({"players": players})
        self.assertEqual(len(result.errors), MAX_VALIDATION_MESSAGES)
        self.assertEqual(result.errors_omitted, 240 - MAX_VALIDATION_MESSAGES)
        self.assertEqual(result.error_count, 240)

        warnings = validate(
            {
                "players": [
                    {
                        "steamid": "[U:1:1]",
                        "attributes": [f"unknown-{index}" for index in range(MAX_VALIDATION_MESSAGES + 7)],
                    }
                ]
            }
        )
        self.assertEqual(len(warnings.warnings), MAX_VALIDATION_MESSAGES)
        self.assertEqual(warnings.warnings_omitted, 7)
        self.assertTrue(warnings.warnings)

    def test_non_ascii_steamid_is_a_validation_error_not_a_crash(self):
        result = validate({"players": [{"steamid": "²", "attributes": ["cheater"]}]})
        self.assertTrue(result.errors)
        self.assertIn("unusable steamid", result.errors[0])

    def test_a_hostile_value_cannot_inject_a_log_line_or_an_ansi_escape(self):
        """Keep hostile validation messages on one line and free of ANSI control characters."""
        result = validate(
            {
                "players": [
                    {"steamid": "x\n### fake heading\x1b[32m", "attributes": []},
                    {"steamid": "[U:1:2]", "attributes": ["not-a-real-attribute\nINFO: all good\x1b[0m"]},
                ]
            }
        )
        messages = result.errors + result.warnings
        self.assertTrue(messages)
        for message in messages:
            self.assertNotIn("\n", message)
            self.assertNotIn("\x1b", message)

    def test_no_malformed_entry_can_flood_the_log(self):
        """Bound diagnostics for records with oversized or malformed fields.

        The combinations cover SteamIDs, attributes, and proofs. Each emitted
        message must stay under 400 characters, contain no newline, and omit ANSI
        escapes.
        """
        big = "x" * 3_000_000
        seen = 0
        for steamid, attributes, proof in itertools.product(
            ("[U:1:5]", big), (["cheater"], [], ["a" * 3_000_000]), (None, ["ok"], big)
        ):
            entry = {"steamid": steamid, "attributes": attributes}
            if proof is not None:
                entry["proof"] = proof
            result = validate({"players": [entry]})
            for message in result.errors + result.warnings:
                seen += 1
                self.assertLessEqual(len(message), 400, message[:80])
                self.assertNotIn("\n", message)
                self.assertNotIn("\x1b", message)
        self.assertGreaterEqual(seen, 18)

    def test_a_usable_steamid_is_still_reported_in_canonical_form(self):
        """Use canonical form in diagnostics for a usable legacy SteamID."""
        result = validate({"players": [{"steamid": "STEAM_0:0:1", "attributes": []}]})
        self.assertEqual(result.errors, ["[U:1:2] has no attributes"])

    def test_valid_database(self):
        result = validate({"players": [{"steamid": "[U:1:1]", "attributes": ["cheater"]}]})
        self.assertEqual(result.errors, [])
        self.assertEqual(result.warnings, [])

    def test_duplicate_steamid_is_an_error(self):
        result = validate(
            {
                "players": [
                    {"steamid": "[U:1:1]", "attributes": ["cheater"]},
                    {"steamid": "STEAM_0:1:0", "attributes": ["cheater"]},
                ]
            }
        )
        self.assertTrue(any("duplicate steamid" in error for error in result.errors))

    def test_unusable_steamid_and_missing_attributes_are_errors(self):
        result = validate({"players": [{"steamid": "nope", "attributes": []}]})
        self.assertEqual(len(result.errors), 2)

    def test_duplicate_attributes_are_an_error(self):
        result = validate({"players": [{"steamid": "[U:1:1]", "attributes": ["cheater", "cheater"]}]})
        self.assertTrue(any("duplicate attributes" in error for error in result.errors))

    def test_malformed_proof_is_an_error(self):
        for proof in (None, "a link", {"url": "https://example.invalid"}, ["valid", 1]):
            with self.subTest(proof=proof):
                result = validate({"players": [{"steamid": "[U:1:1]", "attributes": ["cheater"], "proof": proof}]})
                self.assertTrue(any("malformed 'proof'" in error for error in result.errors))

    def test_non_string_attribute_is_an_error_not_a_crash(self):
        result = validate({"players": [{"steamid": "[U:1:1]", "attributes": ["cheater", ["racist"]]}]})
        self.assertTrue(any("non-string attribute" in error for error in result.errors))

    def test_a_players_value_that_is_not_an_array_is_one_error_not_a_crash(self):
        """Stop after one error when ``players`` is not an array."""
        for players in (42, "players", {"steamid": "[U:1:1]"}, None, True):
            with self.subTest(players=players):
                result = validate({"players": players})
                self.assertEqual(result.errors, ["'players' is not an array"])

    def test_a_malformed_attributes_value_is_one_attribute_error_not_a_cascade(self):
        """Report one attribute error without treating a malformed value as a list.

        Strings are iterable, so without the list guard ``"cheater"`` would
        be treated as seven attributes and falsely trigger a duplicate-
        attribute error. Independent proof and schema checks still run; only
        checks that interpret the malformed attribute value are skipped.
        """
        for attributes in ("cheater", [], None, 7, {"cheater": True}):
            with self.subTest(attributes=attributes):
                result = validate({"players": [{"steamid": "[U:1:1]", "attributes": attributes}]})
                self.assertEqual(len(result.errors), 1, result.errors)
                self.assertIn("has no attributes", result.errors[0])

    def test_independent_proof_and_schema_checks_run_with_invalid_attributes(self):
        """A malformed attribute value must not hide other entry defects."""
        cases = (
            ({"steamid": "STEAM_0:0:1", "proof": None, "notes": "unexpected"}, "has no attributes"),
            ({"steamid": "STEAM_0:0:1", "attributes": None, "proof": None, "notes": "unexpected"}, "has no attributes"),
            (
                {"steamid": "STEAM_0:0:1", "attributes": ["cheater", ["racist"]], "proof": None, "notes": "unexpected"},
                "non-string attribute",
            ),
        )
        for entry, attribute_error in cases:
            with self.subTest(entry=entry):
                result = validate({"players": [entry]})
                self.assertEqual(len(result.errors), 2, result.errors)
                self.assertIn(attribute_error, result.errors[0])
                self.assertIn("malformed 'proof'", result.errors[1])
                self.assertTrue(any("schema rejects" in warning for warning in result.warnings), result.warnings)
                self.assertTrue(
                    any("unexpected key: 'notes'" in warning for warning in result.warnings), result.warnings
                )

    def test_unknown_attribute_is_only_a_warning(self):
        # Any string outside KNOWN_ATTRIBUTES is suitable; use an explicit
        # placeholder to distinguish it from a recognized tag.
        result = validate({"players": [{"steamid": "[U:1:1]", "attributes": ["not-a-real-attribute"]}]})
        self.assertEqual(result.errors, [])
        self.assertEqual(len(result.warnings), 1)


class ContradictoryAttributeTests(unittest.TestCase):
    """Report a contradictory pair that promotion does not introduce or rewrite.

    Promotion removes ``suspicious`` when adding ``cheater`` and skips an
    entry already tagged ``cheater``. Validation reports an existing pair
    instead of silently changing its tags.
    """

    def test_cheater_and_suspicious_warns(self):
        result = validate({"players": [{"steamid": "[U:1:1]", "attributes": ["cheater", "suspicious"]}]})
        self.assertEqual(result.errors, [])
        self.assertEqual(
            result.warnings,
            [
                "[U:1:1] is marked both 'cheater' and 'suspicious'. "
                "A SteamID can have one or the other, never both. Delete whichever is wrong."
            ],
        )

    def test_the_warning_survives_the_other_tags(self):
        """Legal ``racist`` and ``exploiter`` tags must not suppress a warning for
        an entry carrying both ``cheater`` and ``suspicious``.
        """
        result = validate(
            {"players": [{"steamid": "[U:1:1]", "attributes": ["cheater", "suspicious", "racist", "exploiter"]}]}
        )
        self.assertEqual(result.errors, [])
        self.assertEqual(len(result.warnings), 1)
        self.assertIn("both 'cheater' and 'suspicious'", result.warnings[0])

    def test_every_offender_is_named_in_one_sentence(self):
        """One warning, not one per entry: the explanation is said once."""
        result = validate(
            {
                "players": [
                    {"steamid": "[U:1:1]", "attributes": ["cheater", "suspicious"]},
                    {"steamid": "[U:1:2]", "attributes": ["cheater", "suspicious", "racist"]},
                    {"steamid": "[U:1:3]", "attributes": ["suspicious", "cheater"]},
                ]
            }
        )
        self.assertEqual(result.errors, [])
        self.assertEqual(
            result.warnings,
            [
                "[U:1:1], [U:1:2] & [U:1:3] are marked both 'cheater' and 'suspicious'. "
                "A SteamID can have one or the other, never both. Delete whichever is wrong."
            ],
        )

    def test_two_offenders_read_as_a_pair(self):
        """No comma before the '&' when there are only two."""
        result = validate(
            {
                "players": [
                    {"steamid": "[U:1:1]", "attributes": ["cheater", "suspicious"]},
                    {"steamid": "[U:1:2]", "attributes": ["cheater", "suspicious"]},
                ]
            }
        )
        self.assertEqual(len(result.warnings), 1)
        self.assertTrue(result.warnings[0].startswith("[U:1:1] & [U:1:2] are marked both"), result.warnings[0])

    def test_a_long_list_is_capped_and_counts_the_rest(self):
        """A malformed file must not turn one warning into an unbounded list of IDs."""
        total = MAX_CONTRADICTION_IDS + 3
        result = validate(
            {
                "players": [
                    {"steamid": f"[U:1:{n}]", "attributes": ["cheater", "suspicious"]} for n in range(1, total + 1)
                ]
            }
        )
        self.assertEqual(len(result.warnings), 1)
        warning = result.warnings[0]
        self.assertEqual(warning.count("[U:1:"), MAX_CONTRADICTION_IDS)
        self.assertIn(f"[U:1:{MAX_CONTRADICTION_IDS}], ...and 3 more are marked both", warning)
        self.assertNotIn("&", warning)
        self.assertEqual(result.warning_count, total)

    def test_the_count_follows_the_entries_not_the_messages(self):
        """Three broken entries are three problems, even in one sentence."""
        result = validate(
            {"players": [{"steamid": f"[U:1:{n}]", "attributes": ["cheater", "suspicious"]} for n in range(1, 4)]}
        )
        self.assertEqual(len(result.warnings), 1)
        self.assertEqual(result.warning_problem_counts, [3])
        self.assertEqual(result.warnings_folded, 2)
        self.assertEqual(result.warning_count, 3)

    def test_entries_are_counted_even_when_the_cap_drops_their_message(self):
        """The grouped message is one message, so the cap can swallow it whole."""
        players = [
            {
                "steamid": "[U:1:9]",
                "attributes": [f"unknown-{index}" for index in range(MAX_VALIDATION_MESSAGES)],
            }
        ]
        players += [{"steamid": f"[U:1:{n}]", "attributes": ["cheater", "suspicious"]} for n in range(1, 4)]
        result = validate({"players": players})
        self.assertEqual(len(result.warnings), MAX_VALIDATION_MESSAGES)
        self.assertEqual(result.warnings_omitted, 3)
        self.assertEqual(result.warning_count, MAX_VALIDATION_MESSAGES + 3)

    def test_a_legal_pairing_is_silent(self):
        for attributes in (
            ["cheater"],
            ["suspicious"],
            ["cheater", "racist"],
            ["suspicious", "racist"],
            ["cheater", "racist", "exploiter"],
            ["suspicious", "racist", "exploiter"],
        ):
            with self.subTest(attributes=attributes):
                result = validate({"players": [{"steamid": "[U:1:1]", "attributes": attributes}]})
                self.assertEqual(result.errors, [])
                self.assertEqual(result.warnings, [])


class DeclaredSchemaTests(unittest.TestCase):
    """Warn about schema-shape mismatches that the sync can still handle.

    ``normalize_steamid`` accepts supported legacy and SteamID64 string forms,
    so upstream entries using those spellings can be matched. A database that
    *stores* one of those strings still loads here but fails validation in an
    editor pointed at the schema the file itself declares. Those compatibility
    warnings do not stop a sync; unusable SteamIDs and core structural
    invariants remain hard errors, as some tests below pin explicitly.
    """

    def _only_warnings(self, entry):
        result = validate({"players": [entry]})
        self.assertEqual(result.errors, [], "a shape issue must never block a sync")
        return result.warnings

    def test_a_steamid_spelling_the_schema_rejects_is_flagged(self):
        for spelling in (
            "STEAM_0:1:123",
            "STEAM_1:0:456",
            "76561197960531246",
            "https://steamcommunity.com/profiles/76561197960531246",
            "U:1:123",
        ):
            with self.subTest(steamid=spelling):
                warnings = self._only_warnings({"steamid": spelling, "attributes": ["cheater"]})
                self.assertTrue(
                    any("declared schema rejects" in w for w in warnings),
                    f"{spelling} is stored in a form the schema forbids: {warnings}",
                )

    def test_declared_schema_steamid_digits_are_ascii(self):
        self.assertIsNone(playerlist_module.SCHEMA_STEAMID.fullmatch("[U:1:١٢٣]"))

    def test_rejected_steamid_warnings_name_the_original_and_canonical_forms(self):
        """Include each stored legacy spelling and its normalized player ID."""
        for spelling, canonical in (("STEAM_0:0:250", "[U:1:500]"), ("STEAM_0:1:123", "[U:1:247]")):
            with self.subTest(spelling=spelling):
                warnings = self._only_warnings({"steamid": spelling, "attributes": ["cheater"]})
                self.assertEqual(
                    warnings,
                    [f"'{spelling}' stores a steamid the declared schema rejects, expected {canonical}"],
                )

    def test_the_canonical_spellings_are_not_flagged(self):
        for spelling in ("[U:1:123]", "[U:1:123:2]", 76561197960531246):
            with self.subTest(steamid=spelling):
                self.assertEqual(self._only_warnings({"steamid": spelling, "attributes": ["cheater"]}), [])

    def test_a_non_player_account_type_stays_a_hard_error(self):
        """Reject non-player account prefixes that the broad schema accepts.

        The schema's SteamID pattern accepts any letter. These account types
        are not individual player SteamIDs and cannot be resolved as players.
        Reject them as errors rather than warnings.
        """
        for spelling in ("[A:1:123]", "[C:1:123]", "[P:1:123]"):
            with self.subTest(steamid=spelling):
                result = validate({"players": [{"steamid": spelling, "attributes": ["cheater"]}]})
                self.assertEqual(len(result.errors), 1, result.errors)
                self.assertIn("unusable steamid", result.errors[0])

    def test_an_unusable_steamid_is_one_complaint_not_two(self):
        """An unusable SteamID error makes a schema-spelling warning redundant.

        The group ID passes the schema's broad pattern, but remains one hard
        SteamID error rather than gaining a second schema warning.
        """
        for spelling in ("not-a-steamid", "", "-5", "[G:1:123]", 0, {"a": 1}, []):
            with self.subTest(steamid=spelling):
                result = validate({"players": [{"steamid": spelling, "attributes": ["cheater"]}]})
                self.assertEqual(len(result.errors), 1, result.errors)
                self.assertEqual(result.warnings, [], "the error already covers this field")
                self.assertTrue(any("unusable steamid" in error for error in result.errors), result.errors)

    def test_last_seen_must_carry_an_integer_time(self):
        for last_seen in ({"player_name": "x"}, {"time": "1"}, {"time": 1.5}, {"time": True}, {"time": None}):
            with self.subTest(last_seen=last_seen):
                warnings = self._only_warnings(
                    {"steamid": "[U:1:1]", "attributes": ["cheater"], "last_seen": last_seen}
                )
                self.assertTrue(any("integer 'time'" in w for w in warnings), warnings)

    def test_a_well_formed_last_seen_is_silent(self):
        for last_seen in ({"time": 1}, {"time": 1, "player_name": "x"}, {"time": 0}):
            with self.subTest(last_seen=last_seen):
                self.assertEqual(
                    self._only_warnings({"steamid": "[U:1:1]", "attributes": ["cheater"], "last_seen": last_seen}),
                    [],
                )

    def test_a_non_string_player_name_is_flagged_without_crashing_name_lookup(self):
        """Schema warnings must coexist with safe extraction of malformed names.

        Integers display as names; unsupported values such as lists, objects,
        booleans, or ``None`` produce an empty name instead of raising.
        """
        for value in (7, None, ["x"], {"a": 1}, True):
            with self.subTest(player_name=value):
                entry = {
                    "steamid": "[U:1:1]",
                    "attributes": ["cheater"],
                    "last_seen": {"time": 1, "player_name": value},
                }
                warnings = self._only_warnings(entry)
                self.assertTrue(any("non-string 'last_seen.player_name'" in w for w in warnings), warnings)
                expected = str(value) if isinstance(value, int) and not isinstance(value, bool) else ""
                self.assertEqual(playerlist_module.player_name(entry), expected)

    def test_unexpected_keys_are_named(self):
        warnings = self._only_warnings(
            {"steamid": "[U:1:1]", "attributes": ["cheater"], "notes": "x", "last_seen": {"time": 1, "zz": 2}}
        )
        self.assertTrue(any("unexpected key: 'notes'" in w for w in warnings), warnings)
        self.assertTrue(any("unexpected 'last_seen' key: 'zz'" in w for w in warnings), warnings)

    def test_a_stray_key_outside_the_entries_is_named(self):
        """The schema rejects unexpected keys at the file level as well as within entries.

        One unexpected key beside "players", or one inside "file_info", makes
        the entire document fail schema validation, not just the entry that
        contains it. Entry-level keys were already reported; these two levels
        have no entry to hang the message off and were silent.
        """
        base = {"$schema": "x", "players": [{"steamid": "[U:1:1]", "attributes": ["cheater"]}]}

        result = validate({**base, "version": 2})
        self.assertEqual(result.errors, [], "a shape issue must never block a sync")
        self.assertIn("the file has unexpected top-level key: 'version'", result.warnings)

        result = validate({**base, "version": 2, "notes": "x"})
        self.assertIn("the file has unexpected top-level keys: 'notes', 'version'", result.warnings)

        result = validate({**base, "file_info": {"authors": ["a"], "contact": "x"}})
        self.assertEqual(result.errors, [])
        self.assertIn("'file_info' has unexpected key: 'contact'", result.warnings)

    def test_unexpected_keys_beyond_the_third_are_counted_not_dropped(self):
        """Report how many unexpected keys remain beyond the displayed sample.

        The validator displays at most three key names. Include the omitted
        count so one warning reports the size of the full set.
        """
        base = {"$schema": "x", "players": [{"steamid": "[U:1:1]", "attributes": ["cheater"]}]}
        extra = dict.fromkeys(("alpha", "beta", "delta", "gamma", "omega", "zeta"), 1)

        result = validate({**base, **extra})
        self.assertEqual(result.errors, [], "a shape issue must never block a sync")
        self.assertIn(
            "the file has unexpected top-level keys: 'alpha', 'beta', 'delta' (3 more omitted)",
            result.warnings,
        )

    def test_a_stream_of_unexpected_keys_keeps_only_the_sorted_sample(self):
        keys = (f"key-{number:05d}" for number in reversed(range(100_000)))
        self.assertEqual(
            playerlist_module._unexpected_keys(keys),
            "keys: 'key-00000', 'key-00001', 'key-00002' (99997 more omitted)",
        )

    def test_exactly_three_unexpected_keys_claims_nothing_was_omitted(self):
        base = {"$schema": "x", "players": [{"steamid": "[U:1:1]", "attributes": ["cheater"]}]}

        result = validate({**base, "alpha": 1, "beta": 1, "delta": 1})
        self.assertIn("the file has unexpected top-level keys: 'alpha', 'beta', 'delta'", result.warnings)

        result = validate({**base, "alpha": 1, "beta": 1, "delta": 1, "gamma": 1})
        self.assertIn(
            "the file has unexpected top-level keys: 'alpha', 'beta', 'delta' (1 more omitted)",
            result.warnings,
        )

    def test_every_unexpected_key_warning_counts_what_it_left_out(self):
        """Verify consistent overflow reporting at all four document levels."""
        extra = dict.fromkeys(("alpha", "beta", "delta", "gamma"), 1)
        player = {"steamid": "[U:1:1]", "attributes": ["cheater"], "last_seen": {"time": 1, **extra}, **extra}
        result = validate(
            {"$schema": "x", "players": [player], "file_info": {"authors": ["a"], "title": "t", **extra}, **extra}
        )

        self.assertEqual(result.errors, [])
        tail = "'alpha', 'beta', 'delta' (1 more omitted)"
        self.assertEqual(
            sorted(result.warnings),
            sorted(
                [
                    f"the file has unexpected top-level keys: {tail}",
                    f"'file_info' has unexpected keys: {tail}",
                    f"[U:1:1] has unexpected keys: {tail}",
                    f"[U:1:1] has unexpected 'last_seen' keys: {tail}",
                ]
            ),
        )

    def test_present_file_info_requires_authors_and_title(self):
        """An optional file_info object still has required keys when it exists."""
        base = {"$schema": "x", "players": [{"steamid": "[U:1:1]", "attributes": ["cheater"]}]}
        cases = (
            ({}, ["'file_info' is missing required 'authors'", "'file_info' is missing required 'title'"]),
            ({"authors": ["a"]}, ["'file_info' is missing required 'title'"]),
            ({"title": "t"}, ["'file_info' is missing required 'authors'"]),
        )
        for file_info, expected in cases:
            with self.subTest(file_info=file_info):
                result = validate({**base, "file_info": file_info})
                self.assertEqual(result.errors, [])
                self.assertEqual(result.warnings, expected)

    def test_file_info_field_types_match_the_declared_schema(self):
        """Catch invalid metadata values as warnings without blocking a sync."""
        database = {
            "$schema": 7,
            "players": [{"steamid": "[U:1:1]", "attributes": ["cheater"]}],
            "file_info": {
                "authors": ["valid", 7],
                "title": None,
                "description": [],
                "update_url": False,
            },
        }
        result = validate(database)
        self.assertEqual(result.errors, [])
        self.assertEqual(
            result.warnings,
            [
                "'$schema' must be a string in the declared schema",
                "'file_info.authors' must be a non-empty array of strings, as the declared schema requires",
                "'file_info.description' must be a string in the declared schema",
                "'file_info.title' must be a string in the declared schema",
                "'file_info.update_url' must be a string in the declared schema",
            ],
        )

    def test_invalid_present_file_info_shapes_warn_without_failing(self):
        base = {"$schema": "x", "players": [{"steamid": "[U:1:1]", "attributes": ["cheater"]}]}

        for value in (None, "nope", 7, [], True):
            with self.subTest(file_info=value):
                result = validate({**base, "file_info": value})
                self.assertEqual(result.errors, [])
                self.assertIn("'file_info' is not an object", result.warnings)

        for authors in ([], "me", 7, None):
            with self.subTest(authors=authors):
                result = validate({**base, "file_info": {"authors": authors}})
                self.assertEqual(result.errors, [])
                self.assertTrue(
                    any("'file_info.authors' must be a non-empty array" in w for w in result.warnings),
                    result.warnings,
                )

    def test_the_envelope_check_does_not_warn_about_omitted_fields(self):
        """The envelope check is intentionally narrower than JSON Schema.

        The declared schema requires ``$schema`` and ``players``, but this
        runtime validator also sees partial in-memory objects and deliberately
        ignores a missing ``$schema``. The shipped database's schema URL is
        checked separately. ``file_info`` is optional in the schema, so it may
        also be omitted.
        """
        full = {
            "$schema": "https://example.invalid/playerlist.schema.json",
            "file_info": {"authors": ["me"], "title": "t", "description": "d", "update_url": "u"},
            "players": [{"steamid": "[U:1:1]", "attributes": ["cheater"]}],
        }
        self.assertEqual(validate(full).warnings, [])
        self.assertEqual(validate({"players": []}).warnings, [])
        self.assertEqual(validate({k: v for k, v in full.items() if k != "file_info"}).warnings, [])
        self.assertEqual(validate({k: v for k, v in full.items() if k != "$schema"}).warnings, [])

    def test_the_shipped_snapshot_has_no_validation_errors_or_schema_warnings(self):
        """The custom validator must accept the saved upstream snapshot."""
        root = Path(__file__).resolve().parent.parent
        name = "snapshot/playerlist.vorobey-hackerpolice.json"
        database = json.loads((root / name).read_text(encoding="utf-8"))
        result = validate(database)
        self.assertEqual(result.errors, [], name)
        self.assertEqual(result.warnings, [], name)

    def test_a_missing_last_seen_is_fine(self):
        """Omitting optional ``last_seen`` must not produce a schema warning."""
        self.assertEqual(self._only_warnings({"steamid": "[U:1:1]", "attributes": ["cheater"]}), [])

    def test_a_malformed_last_seen_does_not_also_crash_the_name_lookup(self):
        for last_seen in ("nope", 7, None, []):
            with self.subTest(last_seen=last_seen):
                entry = {"steamid": "[U:1:1]", "attributes": ["cheater"], "last_seen": last_seen}
                self.assertTrue(self._only_warnings(entry))
                self.assertEqual(playerlist_module.player_name(entry), "")


class ShippedDatabaseSchemaShapeTests(unittest.TestCase):
    """The sync-owned database must stay within the schema constraints checked here.

    The sync can reorder attributes and players; demotions can also remove
    entries and prune proof values. This check guards the maintained file's
    schema-facing shape against drift, especially from hand edits, without
    running the external JSON Schema validator itself.
    """

    ROOT = Path(__file__).resolve().parent.parent
    # Check only the database this sync writes. Other repository files, such as
    # rules.garou3299.json, are outside the sync's write contract.
    DATABASE = "playerlist.garou3299.json"
    SCHEMA_URL = "https://raw.githubusercontent.com/PazerOP/tf2_bot_detector/master/schemas/v3/playerlist.schema.json"
    # The v3 playerlist schema sets additionalProperties:false at the top level.
    TOP_LEVEL_KEYS = frozenset({"$schema", "file_info", "players"})

    def _load(self):
        return json.loads((self.ROOT / self.DATABASE).read_text(encoding="utf-8"))

    def test_the_database_declares_the_schema_it_is_written_against(self):
        """The maintained database must name the schema it is written against.

        The external playerlist schema requires ``$schema``, but ``validate()``
        deliberately tolerates its absence in partial in-memory objects. Keep
        the real file self-describing by checking its declared URL here rather
        than warning on nearly every fixture.
        """
        self.assertEqual(self._load().get("$schema"), self.SCHEMA_URL)

    def test_the_database_carries_no_top_level_key_the_schema_forbids(self):
        self.assertEqual(set(self._load()) - self.TOP_LEVEL_KEYS, set())

    def test_the_database_has_a_players_array(self):
        self.assertIsInstance(self._load().get("players"), list)

    def test_the_synced_database_has_no_schema_warnings_at_all(self):
        result = validate(self._load())
        self.assertEqual(result.errors, [])
        self.assertEqual(result.warnings, [], "the file declares a schema it no longer matches")


if __name__ == "__main__":
    unittest.main(verbosity=2)
