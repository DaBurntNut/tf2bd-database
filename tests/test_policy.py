"""Tests for the sync policy (promote and demote rules)."""

from __future__ import annotations

import contextlib
import copy
import io
import json
import random
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from _support import (
    HACKERPOLICE_PROOF,
    TempDirTestCase,
    hackerpolice_entry,
    index_of,
    player,
)

import policy
import sync_vorobey_hackerpolice as sync_module
from playerlist import (
    dumps,
    normalize_steamid,
    order_attributes,
    validate,
)
from policy import demote, is_racist_proof, promote, sync
from sources import (
    HackerpoliceIndex,
    added_steamids,
    removed_steamids,
)
from sync_vorobey_hackerpolice import main


class MassDemotionGuardTests(unittest.TestCase):
    """The two count-based safeguards for high-impact candidate sets.

    Each safeguard needs both of its operands. The snapshot-relative check
    trips past 50 IDs and past 20% of the snapshot; the database-relative check
    trips at 5 or more demotable entries and past 25% of them. An inverted
    comparison in either operand could let a large candidate set through or
    block smaller sets.
    """

    @staticmethod
    @contextlib.contextmanager
    def quiet():
        """Silence the policy's logging; these tests assert on what it returns."""
        with mock.patch.object(sync_module.LOGGER, "info"), mock.patch.object(sync_module.LOGGER, "warning"):
            yield

    def plan(self, removed_count, snapshot_entries, *, demote=True, allow=False, no_update=False, impact=(0, 0)):
        args = SimpleNamespace(demote=demote, allow_mass_demotion=allow, no_update_snapshot=no_update)
        previous = index_of(*[hackerpolice_entry(f"[U:1:{1000 + n}]") for n in range(snapshot_entries)])
        removed = {f"[U:1:{1000 + n}]" for n in range(removed_count)}
        with self.quiet():
            return sync_module._plan_demotion(args, previous, removed, Path("snapshot.json"), demotion_impact=impact)

    def test_a_purge_of_the_databases_own_cheaters_is_vetoed(self):
        # 108 removals from a 5,574-entry snapshot are about 1.9%, below the
        # snapshot-relative 20% threshold. The database-relative 100% loss still
        # triggers the guard; these are fixture values, not live-data counts.
        removed, update_snapshot, note, snapshot_note = self.plan(108, 5574, impact=(108, 108))
        self.assertEqual(removed, set())
        self.assertFalse(update_snapshot)
        self.assertIn("candidate removals exceed the mass-demotion safety thresholds", note)
        self.assertIn("not refreshed", snapshot_note)

    def test_the_smallest_purge_that_matters_is_still_caught(self):
        # 25% of 108 tracked cheaters is 27, so the guard trips once past it.
        for removed_count, expected_veto in ((27, False), (28, True)):
            with self.subTest(removed=removed_count):
                removed, _, note, _ = self.plan(removed_count, 5574, impact=(removed_count, 108))
                self.assertEqual(bool(note), expected_veto)
                self.assertEqual(len(removed), 0 if expected_veto else removed_count)

    def test_below_threshold_removals_are_not_vetoed(self):
        """A tiny local impact and a 10% large-snapshot change are both allowed."""
        cases = (
            ("below the local count floor", 4, 5574, (4, 108), 4),
            ("above the count floor but below 20%", 100, 1000, (0, 0), 100),
        )
        for name, count, baseline, impact, expected_kept in cases:
            with self.subTest(case=name):
                removed, update_snapshot, note, _ = self.plan(count, baseline, impact=impact)
                self.assertEqual(len(removed), expected_kept)
                self.assertTrue(update_snapshot)
                self.assertIsNone(note)

    def test_the_database_floor_is_exact_at_five_entries(self):
        """Pin the inclusive five-entry floor of the database-relative threshold.

        The small-purge case uses four of 108 at-risk entries, below 25%, so
        it cannot isolate the count floor. Here the 4/8 and 5/8 local-impact
        ratios both exceed 25%, while the snapshot fraction stays below its
        threshold; only the five-entry floor distinguishes these cases.
        """
        self.assertFalse(sync_module._looks_like_mass_removal(4, 5574, 4, 8))
        self.assertTrue(sync_module._looks_like_mass_removal(5, 5574, 5, 8))

        # The same boundary through the planner the CLI actually calls.
        _, update_snapshot, note, _ = self.plan(4, 5574, impact=(4, 8))
        self.assertTrue(update_snapshot)
        self.assertIsNone(note)

        removed, update_snapshot, note, _ = self.plan(5, 5574, impact=(5, 8))
        self.assertEqual(removed, set())
        self.assertFalse(update_snapshot)
        self.assertIn("candidate removals exceed the mass-demotion safety thresholds", note)

    def test_the_database_guard_needs_something_to_guard(self):
        # With no demotable entries there is nothing to protect, so the
        # database-relative rule does not trigger; only the snapshot rule applies.
        self.assertFalse(sync_module._looks_like_mass_removal(40, 5574, 0, 0))
        self.assertTrue(sync_module._looks_like_mass_removal(2000, 5574, 0, 0))

    def test_removals_beyond_the_demotable_count_are_still_measured(self):
        # Upstream removals can outnumber local entries at risk: most source IDs
        # are not local cheaters. The snapshot share is below 20%, so the local
        # guard must still catch 10 of the 20 snapshot-backed cheaters at risk.
        self.assertFalse(sync_module._looks_like_mass_removal(60, 5574, 0, 20))
        self.assertTrue(sync_module._looks_like_mass_removal(60, 5574, 10, 20))

    def test_the_demotion_impact_counts_only_snapshot_baseline_entries(self):
        """An ID outside the snapshot baseline is not a demotion candidate.

        Counting those entries would overstate the guard's local impact.
        """
        database = {
            "players": [
                player("[U:1:1]", ["cheater"]),  # in previous snapshot -> at risk
                player("[U:1:2]", ["cheater"]),  # absent from the previous snapshot -> not a demotion candidate
                player("[U:1:3]", ["racist"]),  # no cheater tag -> untouched
                player("[U:1:9]", ["racist"]),  # no cheater tag, but IS in the snapshot -> still untouched
                player("[U:1:4]", ["cheater", "racist"]),  # in snapshot -> at risk
                {"attributes": ["cheater"]},  # unusable SteamID -> skipped
                {"steamid": "[U:1:5]", "attributes": "cheater"},  # malformed attributes
                "not an entry",
            ]
        }
        previous = index_of(hackerpolice_entry("[U:1:1]"), hackerpolice_entry("[U:1:4]"), hackerpolice_entry("[U:1:9]"))
        # 1 and 4 are at risk; only 1 is a removal candidate this run.
        self.assertEqual(sync_module._demotion_impact(database, {"[U:1:1]"}, previous), (1, 2))

    def test_the_impact_uses_the_previous_snapshot_not_the_current_list(self):
        """Use the previous-snapshot population for the at-risk denominator.

        Removed IDs are absent from the current list by definition. A current-
        index denominator would therefore exclude the entries this guard must
        evaluate. This fixture verifies that all ten snapshot-backed cheaters
        remain in the denominator when all ten are removed.
        """
        database = {"players": [player(f"[U:1:{n}]", ["cheater"]) for n in range(1, 11)]}
        previous = index_of(*[hackerpolice_entry(f"[U:1:{n}]") for n in range(1, 11)])
        removed = {f"[U:1:{n}]" for n in range(1, 11)}
        to_demote, at_risk = sync_module._demotion_impact(database, removed, previous)
        self.assertEqual((to_demote, at_risk), (10, 10))
        # Every tracked cheater gone at once is still caught.
        self.assertTrue(sync_module._looks_like_mass_removal(to_demote, 5574, to_demote, at_risk))

    def test_the_impact_tolerates_a_malformed_database(self):
        self.assertEqual(sync_module._demotion_impact({"players": "nope"}, {"[U:1:1]"}, index_of()), (0, 0))

    def test_a_malformed_entry_midway_does_not_cut_the_count_short(self):
        """Continue measuring demotion impact after skipped malformed entries.

        The database-relative guard uses this count as its denominator. A
        non-dict row, unusable SteamID, or malformed attribute list must be
        skipped individually; encountering one must not stop the scan before
        later valid entries are counted.
        """
        good = [player(f"[U:1:{n}]", ["cheater"]) for n in range(1, 7)]
        junk = ["not an entry", {"attributes": ["cheater"]}, {"steamid": "[U:1:8]", "attributes": "cheater"}]
        # Malformed entries in the middle must not stop the count.
        database = {"players": [*good[:3], *junk, *good[3:]]}
        previous = index_of(*[hackerpolice_entry(f"[U:1:{n}]") for n in range(1, 7)])
        removed = {f"[U:1:{n}]" for n in range(1, 7)}
        self.assertEqual(sync_module._demotion_impact(database, removed, previous), (6, 6))

    def test_an_id_outside_the_previous_snapshot_does_not_cut_the_count_short(self):
        """An ID absent from the previous snapshot is not at risk of demotion."""
        database = {"players": [player(f"[U:1:{n}]", ["cheater"]) for n in (1, 2, 99, 3, 4)]}
        previous = index_of(*[hackerpolice_entry(f"[U:1:{n}]") for n in (1, 2, 3, 4)])
        self.assertEqual(sync_module._demotion_impact(database, {"[U:1:1]", "[U:1:4]"}, previous), (2, 4))

    def test_the_absolute_snapshot_count_floor_is_exact(self):
        """Fifty candidates pass; the fifty-first trips the absolute floor."""
        cases = (("at the floor", 50, 50, True), ("above the floor", 51, 0, False))
        for name, count, expected_kept, expected_update in cases:
            with self.subTest(boundary=name):
                removed, update_snapshot, note, snapshot_note = self.plan(count, 100)
                self.assertEqual(len(removed), expected_kept)
                self.assertEqual(update_snapshot, expected_update)
                if expected_update:
                    self.assertIsNone(note)
                else:
                    self.assertIn("candidate removals exceed the mass-demotion safety thresholds", note)
                    self.assertIn("not refreshed", snapshot_note)

    def test_the_guard_counts_snapshot_steamids_not_raw_entries(self):
        """Use distinct snapshot SteamIDs, not raw rows, as the denominator.

        The snapshot may contain duplicate entries for one SteamID. This
        fixture has 250 distinct IDs in 300 rows: 51 removals are 20.4% of the
        distinct-ID baseline and exceed the 20% threshold, but only 17.0% of
        the raw rows. The guard must use the distinct-ID count.
        """
        args = SimpleNamespace(demote=True, allow_mass_demotion=False, no_update_snapshot=False)
        distinct = [hackerpolice_entry(f"[U:1:{1000 + n}]") for n in range(250)]
        repeats = [hackerpolice_entry(f"[U:1:{1000 + n}]") for n in range(50)]
        previous = index_of(*distinct, *repeats)
        self.assertEqual(len(previous.by_steamid), 250, "the index folds duplicate rows")
        removed = {f"[U:1:{1000 + n}]" for n in range(51)}
        with self.quiet():
            kept, update_snapshot, note, _ = sync_module._plan_demotion(
                args, previous, removed, Path("snapshot.json"), demotion_impact=(0, 0)
            )
        self.assertEqual(kept, set(), "20.4% of the distinct SteamIDs is a mass removal")
        self.assertFalse(update_snapshot)
        self.assertIsNotNone(note)

    def test_a_held_back_snapshot_notes_the_previous_title_stamp(self):
        """Include the previous snapshot's title stamp when holding the baseline.

        The stamp is the first date-shaped substring in the previous title. It
        identifies the baseline for readers but is not validated as a calendar
        date or verified version; omit it when the title has no such substring.
        """
        args = SimpleNamespace(demote=True, allow_mass_demotion=False, no_update_snapshot=False)
        document = {
            "file_info": {"title": "vorobey-hackerpolice - 2026-11-22 15:10:00"},
            "players": [hackerpolice_entry(f"[U:1:{1000 + n}]") for n in range(100)],
        }
        previous = sync_module.HackerpoliceIndex.build(document)
        removed = {f"[U:1:{1000 + n}]" for n in range(51)}
        with self.quiet():
            _, update_snapshot, _, snapshot_note = sync_module._plan_demotion(
                args, previous, removed, Path("snapshot.json"), demotion_impact=(0, 0)
            )
        self.assertFalse(update_snapshot)
        self.assertEqual(
            snapshot_note,
            "**not refreshed** (snapshot title includes `2026-11-22`) - demotion was skipped, "
            "so these removals stay demotion candidates",
        )

    def test_a_snapshot_without_a_date_shaped_substring_still_reads_as_a_sentence(self):
        """An absent title stamp is omitted rather than guessed."""
        _, _, _, snapshot_note = self.plan(51, 100)
        self.assertEqual(
            snapshot_note,
            "**not refreshed** - demotion was skipped, so these removals stay demotion candidates",
        )
        self.assertNotIn("()", snapshot_note)
        self.assertNotIn("None", snapshot_note)

    def test_the_snapshot_fraction_threshold_is_exact(self):
        """Exactly 20% is allowed; the next removal trips the fraction guard."""
        cases = (("exactly 20%", 200, 200, True), ("just over 20%", 201, 0, False))
        for name, count, expected_kept, expected_update in cases:
            with self.subTest(boundary=name):
                removed, update_snapshot, note, _ = self.plan(count, 1000)
                self.assertEqual(len(removed), expected_kept)
                self.assertEqual(update_snapshot, expected_update)
                if expected_update:
                    self.assertIsNone(note)
                else:
                    self.assertIn("candidate removals exceed the mass-demotion safety thresholds", note)

    def test_the_override_forces_a_mass_removal_through(self):
        removed, update_snapshot, note, _ = self.plan(51, 100, allow=True)
        self.assertEqual(len(removed), 51)
        self.assertTrue(update_snapshot)
        self.assertIsNone(note)

    def test_demotion_without_a_snapshot_cannot_prove_anything(self):
        args = SimpleNamespace(demote=True, allow_mass_demotion=False, no_update_snapshot=False)
        with self.quiet():
            removed, update_snapshot, note, _ = sync_module._plan_demotion(
                args, None, {"[U:1:1]"}, Path("snapshot.json")
            )
        self.assertEqual(removed, set())
        self.assertTrue(update_snapshot)
        self.assertIn("no snapshot at snapshot.json", note)

    def test_a_small_snapshot_difference_is_eligible_below_guard_thresholds(self):
        """The count safeguards do not veto a small candidate set.

        The planner receives the difference between the previous snapshot and
        the current usable-ID index; it has no separate skipped-row veto. The
        CLI test covers a malformed upstream row end to end. This unit fixture
        supplies one candidate below the safeguards and does not diagnose why
        any other source value might be unusable.
        """
        args = SimpleNamespace(demote=True, allow_mass_demotion=False, no_update_snapshot=False)
        previous = index_of(*[hackerpolice_entry(f"[U:1:{1000 + n}]") for n in range(10)])
        with self.quiet():
            removed, update_snapshot, note, snapshot_note = sync_module._plan_demotion(
                args, previous, {"[U:1:1000]"}, Path("snapshot.json")
            )
        self.assertEqual(removed, {"[U:1:1000]"})
        self.assertTrue(update_snapshot, "the below-threshold candidate can be applied, so the baseline may advance")
        self.assertIsNone(note)
        self.assertIsNone(snapshot_note)

    def test_demotion_disabled_keeps_the_baseline(self):
        removed, update_snapshot, note, snapshot_note = self.plan(3, 10, demote=False)
        self.assertEqual(removed, set())
        self.assertFalse(update_snapshot)
        self.assertIsNone(note)
        self.assertIn("demotion is disabled", snapshot_note)

    def test_no_update_snapshot_is_reported(self):
        _, update_snapshot, _, snapshot_note = self.plan(0, 10, demote=False, no_update=True)
        self.assertFalse(update_snapshot)
        self.assertIn("--no-update-snapshot", snapshot_note)

    def test_pending_removals_are_the_more_useful_reason_to_show(self):
        # Prefer reporting pending removals over the no-update flag; reviewers need the reason.
        _, update_snapshot, _, snapshot_note = self.plan(1, 10, demote=False, no_update=True)
        self.assertFalse(update_snapshot)
        self.assertIn("could not be applied", snapshot_note)


class PromoteTests(unittest.TestCase):
    def setUp(self):
        self.index = index_of(
            hackerpolice_entry("[U:1:100]", [HACKERPOLICE_PROOF]),
            hackerpolice_entry("[U:1:200]"),
            hackerpolice_entry("[U:1:300]"),
            hackerpolice_entry("[U:1:400]"),
            hackerpolice_entry("STEAM_0:0:250"),
        )

    def promote(self, players, **kwargs):
        database = {"$schema": "x", "file_info": {"title": "t"}, "players": players}
        return database, promote(database, self.index, **kwargs)

    def test_suspicious_becomes_cheater_without_touching_proof(self):
        database, changes = self.promote([player("[U:1:100]", ["suspicious"])])
        self.assertEqual(database["players"][0]["attributes"], ["cheater"])
        self.assertNotIn("proof", database["players"][0])
        self.assertEqual(len(changes), 1)
        self.assertEqual(changes[0].evidence, (HACKERPOLICE_PROOF,))
        self.assertEqual(changes[0].before, ("suspicious",))
        self.assertEqual(changes[0].after, ("cheater",))

    def test_the_three_rules(self):
        """Map each promotable attribute combination to its expected tags.

        suspicious              -> cheater
        racist                  -> cheater + racist
        suspicious + racist     -> cheater + racist
        """
        cases = [
            (["suspicious"], ["cheater"]),
            (["racist"], ["cheater", "racist"]),
            (["racist", "suspicious"], ["cheater", "racist"]),
        ]
        for before, expected in cases:
            with self.subTest(before=before):
                database, changes = self.promote([player("[U:1:200]", before)])
                self.assertEqual(database["players"][0]["attributes"], expected)
                self.assertEqual(len(changes), 1)
                self.assertNotIn("proof", database["players"][0])

    def test_racist_only_promotion_leaves_the_existing_proof_alone(self):
        """Promote a racist-only entry while leaving its proof values unchanged.

        This covers promotion when ``suspicious`` is absent. Demotion applies a
        separate proof-retention rule and is not part of this operation.
        """
        auto = "[auto] automatically marked: Racist | reason: slur"
        proof = [auto, "https://youtu.be/my-own-clip"]
        database, changes = self.promote([player("[U:1:400]", ["racist"], proof=list(proof))])
        self.assertEqual(database["players"][0]["attributes"], ["cheater", "racist"])
        self.assertEqual(database["players"][0]["proof"], proof)
        self.assertEqual(changes[0].before, ("racist",))
        self.assertEqual(changes[0].after, ("cheater", "racist"))

    def test_promotion_cannot_write_a_proof_at_all(self):
        """Confirm the removed proof-writing option is not part of promotion.

        ``include_proof`` is no longer accepted, and the former helper and
        limit are absent from the policy module.
        """
        with self.assertRaises(TypeError):
            policy.promote({"players": []}, index_of(), include_proof=True)
        self.assertFalse(hasattr(policy, "_write_proof"))
        self.assertFalse(hasattr(policy, "MAX_EMBEDDED_PROOFS"))

    def test_membership_alone_decides_regardless_of_upstream_attributes(self):
        """The sync uses ID membership, not the upstream ``attributes`` field.

        Missing, empty or unexpected upstream attributes do not affect the
        verdict: the matching local ID is promoted either way.
        """
        for attributes in (["cheater"], [], ["cheater", "racist"], None, ["something-unexpected"]):
            entry = {"steamid": "[U:1:100]", "last_seen": {"time": 1}}
            if attributes is not None:
                entry["attributes"] = attributes
            database = {"players": [player("[U:1:100]", ["suspicious"])]}
            promote(database, index_of(entry))
            self.assertEqual(
                database["players"][0]["attributes"],
                ["cheater"],
                f"upstream attributes {attributes!r} changed the verdict",
            )

    def test_already_cheater_is_untouched(self):
        database, changes = self.promote([player("[U:1:400]", ["cheater", "racist"], proof=["keep me"])])
        self.assertEqual(database["players"][0]["attributes"], ["cheater", "racist"])
        self.assertEqual(database["players"][0]["proof"], ["keep me"])
        self.assertEqual(changes, [])

    def test_other_attributes_and_non_matches_are_untouched(self):
        database, changes = self.promote([player("[U:1:100]", ["exploiter"]), player("[U:1:999]", ["suspicious"])])
        self.assertEqual(database["players"][0]["attributes"], ["exploiter"])
        self.assertEqual(database["players"][1]["attributes"], ["suspicious"])
        self.assertEqual(changes, [])

    def test_malformed_entries_are_skipped_not_fatal(self):
        broken_attributes = {"attributes": "suspicious", "steamid": "[U:1:300]"}
        broken_last_seen = {"attributes": ["suspicious"], "last_seen": "never", "steamid": "[U:1:100]"}
        database, changes = self.promote([broken_attributes, broken_last_seen])
        players = {entry["steamid"]: entry for entry in database["players"]}

        self.assertEqual(players["[U:1:300]"]["attributes"], "suspicious")
        self.assertEqual(players["[U:1:100]"]["attributes"], ["cheater"])
        self.assertEqual(changes[0].name, "")

    def test_alternate_steamid_notation_matches(self):
        database, changes = self.promote([player("STEAM_0:0:250", ["suspicious"])])
        self.assertEqual(database["players"][0]["attributes"], ["cheater"])
        self.assertEqual(len(changes), 1)


class RemovedSteamIdsTests(unittest.TestCase):
    def test_removed_is_previous_minus_current(self):
        previous = index_of(hackerpolice_entry("[U:1:100]"), hackerpolice_entry("[U:1:200]"))
        current = index_of(hackerpolice_entry("[U:1:200]"), hackerpolice_entry("[U:1:300]"))
        # Only previous-minus-current IDs qualify; new and never-listed IDs do not.
        self.assertEqual(removed_steamids(previous, current), {"[U:1:100]"})

    def test_added_is_current_minus_previous(self):
        previous = index_of(hackerpolice_entry("[U:1:100]"), hackerpolice_entry("[U:1:200]"))
        current = index_of(hackerpolice_entry("[U:1:200]"), hackerpolice_entry("[U:1:300]"))
        self.assertEqual(added_steamids(previous, current), {"[U:1:300]"})
        self.assertEqual(added_steamids(current, current), set())


class DemoteTests(unittest.TestCase):
    """Demotion applies only to IDs explicitly supplied as removed upstream."""

    # [U:1:200] disappeared upstream; [U:1:100] remains listed.
    REMOVED = frozenset({"[U:1:200]"})

    def setUp(self):
        self.index = index_of(hackerpolice_entry("[U:1:100]", [HACKERPOLICE_PROOF]))

    def demote(self, players):
        database = {"$schema": "x", "file_info": {"title": "t"}, "players": players}
        return database, demote(database, self.REMOVED)

    def test_cheater_and_racist_removes_cheater_keeps_racist(self):
        database, changes = self.demote([player("[U:1:200]", ["cheater", "racist"])])
        self.assertEqual(database["players"][0]["attributes"], ["racist"])
        self.assertEqual(len(changes), 1)
        self.assertEqual(changes[0].kind, "demote")
        self.assertEqual(changes[0].before, ("cheater", "racist"))
        self.assertEqual(changes[0].after, ("racist",))

    def test_cheater_and_racist_drops_nonmatching_proof_values(self):
        database, _ = self.demote(
            [
                player(
                    "[U:1:200]",
                    ["cheater", "racist"],
                    proof=[
                        "Silent Aim & ESP. Cheating proof.",
                        '[auto] automatically marked: Racist | reason: "nigga stop afk"',
                    ],
                )
            ]
        )
        proofs = database["players"][0]["proof"]
        self.assertEqual(len(proofs), 1)
        self.assertIn("Racist", proofs[0])
        self.assertNotIn("Silent Aim", proofs[0])
        self.assertNotIn("ESP", proofs[0])

    def test_cheater_and_racist_drops_all_proofs_when_none_match_prefix(self):
        database, _ = self.demote(
            [
                player(
                    "[U:1:200]",
                    ["cheater", "racist"],
                    proof=["Silent Aim & ESP.", "Some other cheating evidence"],
                )
            ]
        )
        # Omit the key when no proofs survive; absence represents no proof in this database.
        self.assertNotIn("proof", database["players"][0])

    def test_cheater_and_racist_keeps_only_single_line_prefix_matches(self):
        """Only strings passing the exact, single-line prefix rule survive.

        A video, a note or a record for a different attribute does not match
        that rule; the filter does not determine what those values support."""
        kept = [
            '[auto] automatically marked: Racist | reason: "slur one"',
            '[auto] automatically marked: Racist | reason: "slur two"',
        ]
        database, _ = self.demote(
            [
                player(
                    "[U:1:200]",
                    ["cheater", "racist"],
                    proof=[
                        "https://youtu.be/cheating-video",
                        kept[0],
                        "Racist behavior in voice chat",
                        "Silent Aim & ESP",
                        kept[1],
                        '[auto] automatically marked: Cheater | reason: "aimbot"',
                    ],
                )
            ]
        )
        self.assertEqual(database["players"][0]["proof"], kept)

    def test_a_case_changed_or_padded_prefix_does_not_match(self):
        """Only the exact case-sensitive prefix at character zero qualifies.

        This fixture contrasts a padded, differently cased lookalike with a
        value that has the required prefix. Other formats fail the same rule;
        the predicate checks format, not authorship.
        """
        mimic = '  [AUTO] Automatically Marked: RACIST | Reason: "slur"  '
        matching = '[auto] automatically marked: Racist | reason: "slur"'
        database, changes = self.demote(
            [player("[U:1:200]", ["cheater", "racist"], proof=[mimic, matching, "Silent Aim & ESP"])]
        )
        self.assertEqual(database["players"][0]["proof"], [matching])
        self.assertEqual(changes[0].removed_proofs, (mimic, "Silent Aim & ESP"))

    def test_the_change_counts_each_nonmatching_proof_value_it_deleted(self):
        """Removed values can be URLs or notes; their authorship is unknown.

        The report must still identify them instead of implying that only the
        attribute changed."""
        auto = "[auto] automatically marked: Racist | reason: slur"
        database, changes = self.demote(
            [player("[U:1:200]", ["cheater", "racist"], proof=[auto, "https://youtu.be/clip", "Silent Aim & ESP"])]
        )
        self.assertEqual(database["players"][0]["proof"], [auto])
        self.assertEqual(changes[0].removed_proofs, ("https://youtu.be/clip", "Silent Aim & ESP"))
        self.assertEqual(changes[0].removed_proofs_omitted, 0)

    def test_a_change_retains_only_the_proof_examples_the_report_can_show(self):
        """Keep a bounded prefix while still counting every removed value."""
        limit = policy.MAX_REMOVED_PROOF_EXAMPLES
        proofs = [f"note {number}" for number in range(limit + 3)]
        database, changes = self.demote([player("[U:1:200]", ["cheater", "racist"], proof=proofs)])

        self.assertNotIn("proof", database["players"][0])
        self.assertEqual(changes[0].removed_proofs, tuple(proofs[:limit]))
        self.assertEqual(changes[0].removed_proofs_omitted, 3)

    def test_a_long_removed_proof_is_shortened_before_it_is_retained(self):
        limit = policy.MAX_REMOVED_PROOF_CHARS
        long_proof = "x" * (limit + 100_000)
        _, changes = self.demote([player("[U:1:200]", ["cheater", "racist"], proof=[long_proof])])

        self.assertEqual(changes[0].removed_proofs, ("x" * limit + "…",))
        self.assertLessEqual(len(changes[0].removed_proofs[0]), limit + 1)

    def test_a_long_removed_proof_does_not_retain_a_split_credential(self):
        limit = policy.MAX_REMOVED_PROOF_CHARS
        secret = "REMOVED_PROOF_SECRET_" * 20
        value = f"https://user:{secret}@example.invalid/proof"
        self.assertGreater(len(value), limit)

        _, changes = self.demote([player("[U:1:200]", ["cheater", "racist"], proof=[value])])

        self.assertNotIn(secret, changes[0].removed_proofs[0])
        self.assertEqual(changes[0].removed_proofs, ("[value omitted: unsafe to truncate]",))

    def test_nothing_is_counted_when_every_proof_value_survives(self):
        auto = "[auto] automatically marked: Racist | reason: slur"
        _, changes = self.demote([player("[U:1:200]", ["cheater", "racist"], proof=[auto])])
        self.assertEqual(changes[0].removed_proofs, ())

    def test_a_malformed_proof_is_reported_as_one_deleted_value(self):
        """The low-level filter reports a non-list proof as one removed value.

        The CLI's normal load path rejects malformed proof shapes before a real
        sync reaches demotion.
        """
        _, changes = self.demote([player("[U:1:200]", ["cheater", "racist"], proof="Silent Aim & ESP")])
        self.assertEqual(changes[0].removed_proofs, ("Silent Aim & ESP",))

    def test_a_non_string_proof_entry_is_still_named(self):
        _, changes = self.demote([player("[U:1:200]", ["cheater", "racist"], proof=[{"url": "x"}, 7])])
        self.assertEqual(changes[0].removed_proofs, ("<object with 1 key>", "7"))

    def test_a_non_string_proof_preview_does_not_render_an_unbounded_object(self):
        secret = "REMOVED_PROOF_OBJECT_SECRET"
        value = {"nested": [secret] * 10_000}
        _, changes = self.demote([player("[U:1:200]", ["cheater", "racist"], proof=[value])])
        self.assertEqual(changes[0].removed_proofs, ("<object with 1 key>",))
        self.assertNotIn(secret, changes[0].removed_proofs[0])

    def test_duplicate_proof_lines_are_each_accounted_for(self):
        """Two identical kept lines must not make the filter think a third
        copy survived; the count has to match what the file actually loses."""
        auto = "[auto] automatically marked: Racist | reason: slur"
        _, changes = self.demote([player("[U:1:200]", ["cheater", "racist"], proof=[auto, auto, "mine", auto])])
        self.assertEqual(changes[0].removed_proofs, ("mine",))

    def test_dropping_the_whole_entry_reports_no_separate_proof_deletion(self):
        """A deleted entry takes its proof with it; saying the proof was also
        removed would double-count the same loss."""
        _, changes = self.demote([player("[U:1:200]", ["cheater"], proof=["https://youtu.be/clip"])])
        self.assertEqual(changes[0].removed_proofs, ())

    def test_the_reason_itself_is_never_inspected(self):
        """The rule checks the prefix, not the content after it.

        Unquoted, unterminated or empty reason text still passes if the full
        prefix is present and the value contains no line separator.
        """
        prefix = "[auto] automatically marked: Racist | reason: "
        self.assertTrue(is_racist_proof(prefix + '"a closed reason"'))
        self.assertTrue(is_racist_proof(prefix + '"no final delimiter'))
        self.assertTrue(is_racist_proof(prefix + "no quotes at all"))
        # Short of the prefix's trailing space, so this does not match.
        self.assertFalse(is_racist_proof(prefix.rstrip()))
        # The rule is starts-with on the full prefix, space included.
        self.assertTrue(is_racist_proof(prefix))
        self.assertFalse(is_racist_proof("[auto] automatically marked: Racist | reason:"))
        # A second proof must not ride in behind a legitimate first line.
        for separator in ("\n", "\r", "\u2028", "\u0085"):
            with self.subTest(separator=repr(separator)):
                self.assertFalse(is_racist_proof(prefix + 'legitimate reason"' + separator + 'appended proof "'))

    def test_is_racist_proof(self):
        self.assertTrue(is_racist_proof('[auto] automatically marked: Racist | reason: "x"'))
        self.assertTrue(is_racist_proof("[auto] automatically marked: Racist | reason: no quotes here"))
        for value in (
            '[auto] automatically marked: Cheater | reason: "aimbot"',
            # These spellings differ from the required prefix and are rejected.
            '[AUTO] AUTOMATICALLY MARKED: RACIST | reason: "x"',
            '[AUTO] Automatically Marked: Racist | Reason: "x"',
            '[Auto] automatically marked: Racist | reason: "x"',
            # Padding must match exactly too.
            ' [auto] automatically marked: Racist | reason: "x"',
            '\t[auto] automatically marked: Racist | reason: "x"',
            # Unicode lookalikes inside the required prefix.
            '[auto] automatically marked: Raciſt | reason: "spoofed prefix"',
            '[auto] automatically marKed: Racist | reason: "spoofed prefix"',
            '[аuto] automatically marked: Racist | reason: "cyrillic a"',
            "https://youtu.be/x",
            "Racist behavior in voice chat",
            "[auto] automatically marked: Racist",
            "",
            # The prefix ends with a space, so these two stop short of it.
            "[auto] automatically marked: Racist | reason:",
            '[auto] automatically marked: Racist | reason:"x"',
        ):
            self.assertFalse(is_racist_proof(value), value)

    def test_demotion_keeps_only_single_line_proofs_starting_with_the_prefix(self):
        """Only single-line values beginning with the exact prefix survive."""
        kept = [
            '[auto] automatically marked: Racist | reason: "slur in chat"',
            "[auto] automatically marked: Racist | reason: unquoted chat",
        ]
        database, changes = self.demote(
            [
                player(
                    "[U:1:200]",
                    ["cheater", "racist"],
                    proof=[
                        kept[0],
                        "https://youtu.be/cheating-video",
                        "Silent Aim & ESP",
                        "Racist behavior in voice chat",
                        '[auto] automatically marked: Racist | reason: "legitimate chat"\n[manual] cheating proof "',
                        "[auto] automatically marked: Racist | reason:",  # Stops before the prefix ends.
                        kept[1],
                    ],
                )
            ]
        )
        self.assertEqual(database["players"][0]["attributes"], ["racist"])
        self.assertEqual(database["players"][0]["proof"], kept)
        self.assertEqual([change.kind for change in changes], ["demote"])

    def test_cheater_only_removes_whole_entry(self):
        database, changes = self.demote([player("[U:1:200]", ["cheater"])])
        self.assertEqual(database["players"], [])
        self.assertEqual(len(changes), 1)
        self.assertEqual(changes[0].kind, "demote")
        self.assertEqual(changes[0].before, ("cheater",))
        self.assertEqual(changes[0].after, ())

    def test_cheater_and_exploiter_removes_whole_entry(self):
        database, changes = self.demote([player("[U:1:200]", ["cheater", "exploiter"])])
        self.assertEqual(database["players"], [])
        self.assertEqual(len(changes), 1)
        self.assertEqual(changes[0].kind, "demote")

    def test_cheater_outside_the_removed_id_set_is_untouched(self):
        """A cheater whose ID was not supplied as a removal is left alone.

        This policy-level test does not infer why the ID is absent from that
        set; candidate membership is supplied by the caller.
        """
        database, changes = self.demote(
            [
                player("[U:1:100]", ["cheater", "racist"]),  # Still in the current upstream index.
                player("[U:1:999]", ["cheater"]),
                player("[U:1:998]", ["cheater", "racist"]),
            ]
        )
        self.assertEqual(len(database["players"]), 3)
        self.assertEqual(
            [entry["attributes"] for entry in database["players"]],
            [["cheater", "racist"], ["cheater"], ["cheater", "racist"]],
        )
        self.assertEqual(changes, [])

    def test_empty_removed_set_demotes_nobody(self):
        database = {"$schema": "x", "file_info": {"title": "t"}, "players": [player("[U:1:200]", ["cheater"])]}
        self.assertEqual(sync(database, self.index, enable_demote=True), [])
        self.assertEqual(len(database["players"]), 1)

    def test_sync_never_demotes_when_the_caller_forgets_enable_demote(self):
        """Defense in depth: removals without the flag demote nobody.

        The CLI never gets here (it empties the set when --demote is off), but a
        future caller that hands over removed_ids and forgets the flag must not
        be able to delete entries by accident.
        """
        database = {"$schema": "x", "file_info": {"title": "t"}, "players": [player("[U:1:200]", ["cheater"])]}
        self.assertEqual(sync(database, self.index, removed_ids={"[U:1:200]"}), [])
        self.assertEqual(database["players"][0]["attributes"], ["cheater"])

    def test_an_entry_without_cheater_is_untouched(self):
        for attributes in (["suspicious"], ["racist"]):
            with self.subTest(attributes=attributes):
                database, changes = self.demote([player("[U:1:200]", attributes)])
                self.assertEqual(database["players"][0]["attributes"], attributes)
                self.assertEqual(changes, [])


class MalformedProofTests(unittest.TestCase):
    """``_filter_racist_proofs`` promises an empty list for a non-list proof."""

    def test_a_malformed_proof_is_dropped_rather_than_iterated(self):
        """A public entry point keeps its documented contract.

        ``validate()`` refuses such a file before a real run reaches here, but
        ``demote`` is exported and the docstring promises this: without the
        guard an int proof raised TypeError and a dict proof iterated its keys.
        """
        for proof in (5, 5.5, {"a": 1}, "a string", None, True):
            with self.subTest(proof=proof):
                player = {"steamid": "[U:1:1]", "attributes": ["cheater", "racist"], "proof": proof}
                changes = policy.demote({"players": [player]}, ["[U:1:1]"])
                self.assertEqual(player["attributes"], ["racist"])
                self.assertNotIn("proof", player)  # No proofs remain; remove the key.
                self.assertEqual([change.kind for change in changes], ["demote"])


class PolicyPropertyTests(unittest.TestCase):
    """Exercise sync over seeded combinations of database entries and upstream IDs.

    The assertions derive expected promotion, demotion, and proof changes from
    each generated input. A second sync must return no changes and preserve
    the serialized database bytes.
    """

    RACIST_LINE = '[auto] automatically marked: Racist | reason: "whatever"'

    def test_random_databases_satisfy_the_rules(self):
        rng = random.Random(20261114)
        tags = ("cheater", "suspicious", "exploiter", "racist")
        for _ in range(250):
            accounts = rng.sample(range(2, 300), rng.randint(0, 20))
            players: list = []
            listed: set = set()
            removed: set = set()
            for account in accounts:
                steamid = f"[U:1:{account}]"
                entry = player(steamid, rng.sample(tags, rng.randint(0, 3)), last_seen={"time": 1})
                if rng.random() < 0.4:
                    entry["proof"] = rng.choice(
                        [[self.RACIST_LINE], ["https://y"], [self.RACIST_LINE, "https://y"], []]
                    )
                players.append(entry)
                if rng.random() < 0.4:
                    listed.add(steamid)
                if rng.random() < 0.3:
                    removed.add(steamid)

            index = index_of(*[hackerpolice_entry(steamid) for steamid in listed])
            database = {"players": copy.deepcopy(players)}
            sync(database, index, enable_demote=True, removed_ids=removed)

            after = {normalize_steamid(entry["steamid"]): entry for entry in database["players"]}
            self.assertEqual(len(after), len(database["players"]), "duplicated entry after sync")
            for original in players:
                steamid = original["steamid"]
                was, has = set(original["attributes"]), "cheater" in original["attributes"]
                entry = after.get(steamid)
                if not was:
                    # Malformed entries stay unchanged; the CLI rejects them before writing.
                    self.assertEqual(entry, original)
                    continue
                if steamid in listed and has:
                    # Still in the current index: never demote, even if also in removed_ids.
                    self.assertEqual(entry, original)
                elif steamid in listed and was & {"suspicious", "racist"}:
                    # Promotion adds cheater, removes suspicious, and preserves other fields.
                    # Existing proofs are not added or rewritten.
                    self.assertEqual(entry["attributes"], order_attributes((was | {"cheater"}) - {"suspicious"}))
                    self.assertEqual(entry["last_seen"], original["last_seen"])
                    self.assertEqual(entry.get("proof"), original.get("proof"), "promotion changed the proofs")
                elif steamid in removed and has and "racist" not in was:
                    # Removed upstream without racist: remove the full entry.
                    self.assertIsNone(entry)
                elif steamid in removed and has:
                    # Remove cheater, retain other attributes, and keep only prefix-matching values.
                    self.assertEqual(entry["attributes"], order_attributes(was - {"cheater"}))
                    if "proof" in original:
                        kept = [line for line in original["proof"] if isinstance(line, str) and is_racist_proof(line)]
                        if kept:
                            self.assertEqual(entry["proof"], kept)
                        else:
                            self.assertNotIn(
                                "proof", entry, "an empty proof array is not how this file says 'no proof'"
                            )
                else:
                    self.assertEqual(entry, original, "an unrelated entry was modified")

            settled = dumps(database)
            self.assertEqual(sync(database, index, enable_demote=True, removed_ids=removed), [])
            self.assertEqual(dumps(database), settled, "a second run changed the database")


class EvidenceTests(unittest.TestCase):
    def test_evidence_ignores_non_strings_and_blank_entries(self):
        index = index_of(hackerpolice_entry("[U:1:100]", [1, "  ", None, "https://x", "https://x"]))
        database = {"players": [player("[U:1:100]", ["suspicious"])]}
        changes = promote(database, index)
        self.assertEqual(changes[0].evidence, ("https://x",))  # Deduplicate values; skip non-string and blank proofs.
        self.assertEqual(changes[0].evidence_omitted, 0)

    def test_a_change_retains_only_the_evidence_the_report_can_show(self):
        links = [f"https://example.invalid/{number}" for number in range(policy.MAX_EVIDENCE_LINKS + 2)]
        # Ignore duplicates among displayed links; count overflow entries without retaining them.
        proofs = [*links, links[0], links[-1]]
        index = index_of(hackerpolice_entry("[U:1:100]", proofs))
        database = {"players": [player("[U:1:100]", ["suspicious"])]}

        change = promote(database, index)[0]

        self.assertEqual(change.evidence, tuple(links[: policy.MAX_EVIDENCE_LINKS]))
        self.assertEqual(change.evidence_omitted, 3)
        self.assertNotIn(links[-1], change.evidence)

    def test_an_oversized_evidence_value_is_bounded_before_it_is_retained(self):
        link = "https://example.invalid/" + "x" * 100_000
        index = index_of(hackerpolice_entry("[U:1:100]", [link]))
        database = {"players": [player("[U:1:100]", ["suspicious"])]}

        change = promote(database, index)[0]

        self.assertEqual(len(change.evidence[0]), policy.MAX_EVIDENCE_LINK_CHARS + 1)
        self.assertEqual(change.evidence_omitted, 0)

    def test_a_long_userinfo_credential_is_not_clipped_before_its_delimiter(self):
        for delimiter in (
            "@",
            "%40",
            "&#64;",
            "&commat;",
            "&amp;commat;",
            "&amp;#64;",
            "&percnt;40",
            "&amp;percnt;40",
        ):
            with self.subTest(delimiter=delimiter):
                password = "TRUNCATION_SECRET_" * 40
                link = f"https://user:{password}{delimiter}example.invalid/proof"
                self.assertGreater(link.index(delimiter), policy.MAX_EVIDENCE_LINK_CHARS)
                index = index_of(hackerpolice_entry("[U:1:100]", [link]))
                database = {"players": [player("[U:1:100]", ["suspicious"])]}

                change = promote(database, index)[0]

                self.assertEqual(change.evidence, ("[value omitted: unsafe to truncate]",))
                self.assertNotIn("TRUNCATION_SECRET", repr(change.evidence))

    def test_a_link_sitting_exactly_at_the_cap_is_kept_whole(self):
        """A link exactly at the display limit must remain unchanged.

        The report treats values longer than the limit as truncated and refuses
        to make a truncated URL clickable. Shortening a value that exactly fits
        would unnecessarily turn a valid proof URL into plain text.
        """
        link = "https://example.invalid/" + "x" * (policy.MAX_EVIDENCE_LINK_CHARS - 24)
        self.assertEqual(len(link), policy.MAX_EVIDENCE_LINK_CHARS)
        index = index_of(hackerpolice_entry("[U:1:100]", [link]))
        database = {"players": [player("[U:1:100]", ["suspicious"])]}

        change = promote(database, index)[0]

        self.assertEqual(change.evidence, (link,))


class SyncInvariantTests(unittest.TestCase):
    def test_an_id_listed_upstream_is_never_demoted(self):
        """`removed_ids` should never contain a still-listed ID; even if a
        caller passes one, sync must not promote and demote it in one run."""
        index = index_of(hackerpolice_entry("[U:1:100]"))
        database = {"players": [player("[U:1:100]", ["racist"])]}
        changes = sync(database, index, enable_demote=True, removed_ids={"[U:1:100]"})
        self.assertEqual(
            [(c.steamid, c.kind, c.after) for c in changes], [("[U:1:100]", "promote", ("cheater", "racist"))]
        )
        self.assertEqual(database["players"][0]["attributes"], ["cheater", "racist"])
        # A second sync must be a no-op.
        self.assertEqual(sync(database, index, enable_demote=True, removed_ids={"[U:1:100]"}), [])

    def test_sync_sorts_once_after_both_promotion_and_demotion(self):
        index = index_of(hackerpolice_entry("[U:1:3]"), hackerpolice_entry("[U:1:20]"))
        database = {
            "players": [
                player("[U:1:20]", ["cheater"]),
                player("[U:1:10]", ["cheater"]),
                player("[U:1:7]", ["suspicious"]),
                player("[U:1:3]", ["suspicious"]),
                player("[U:1:5]", ["cheater", "racist"]),
            ]
        }
        with mock.patch.object(policy, "sort_players", wraps=policy.sort_players) as sort_players:
            changes = sync(
                database,
                index,
                enable_demote=True,
                removed_ids={"[U:1:5]", "[U:1:10]"},
            )

        sort_players.assert_called_once()
        self.assertEqual(
            [(change.kind, change.steamid) for change in changes],
            [("promote", "[U:1:3]"), ("demote", "[U:1:10]"), ("demote", "[U:1:5]")],
        )
        self.assertEqual(
            [entry["steamid"] for entry in database["players"]],
            ["[U:1:3]", "[U:1:5]", "[U:1:7]", "[U:1:20]"],
        )
        self.assertEqual(
            [entry["attributes"] for entry in database["players"]],
            [["cheater"], ["racist"], ["suspicious"], ["cheater"]],
        )


class MalformedEntryTests(unittest.TestCase):
    """Leave malformed entries unchanged and retain valid entries outside the policy target."""

    def test_demote_keeps_entries_it_cannot_interpret(self):
        players = [
            "not a dict",
            {"attributes": ["cheater"]},  # Missing SteamID.
            player("nope", ["cheater"]),  # Unusable SteamID.
            player("[U:1:400]", []),  # Missing attributes.
            player("[U:1:401]", [1]),  # Non-string attribute.
            player("[U:1:402]", ["suspicious"]),  # Not a cheater.
            player("[U:1:100]", ["cheater"]),  # Only this entry is demoted.
        ]
        database = {"players": list(players)}
        changes = demote(database, {"[U:1:100]", "[U:1:999]"})
        self.assertEqual(len(changes), 1)
        # Removed upstream but absent locally: nothing to remove.
        self.assertEqual(len(database["players"]), 6)  # Only [U:1:100] is removed.
        self.assertEqual(database["players"][0], "not a dict")

    def test_promote_skips_entries_it_cannot_interpret(self):
        index = index_of(*[hackerpolice_entry(f"[U:1:{n}]") for n in (200, 201, 202, 203, 204)])
        mixed = player("[U:1:204]", ["suspicious", 1])
        database = {
            "players": [
                "not a dict",
                {"attributes": ["suspicious"]},
                player("nope", ["suspicious"]),
                player("[U:1:200]", []),
                player("[U:1:201]", [1]),
                player("[U:1:202]", ["cheater"]),  # Already a cheater.
                player("[U:1:203]", ["suspicious"]),
                # A promotable attribute next to a non-string one. Dropping the
                # all-strings check lets this entry through, and the bot writes
                # ["cheater", "suspicious", 1] -- an integer in attributes, which
                # makes TF2BD reject the whole file. A list of only non-string
                # attributes cannot catch that: it is skipped a few lines later
                # anyway, for having nothing promotable in it.
                mixed,
                player("[U:1:999]", ["suspicious"]),  # Not listed upstream.
            ]
        }
        changes = promote(database, index)
        promoted = [change.steamid for change in changes]
        self.assertEqual(promoted, ["[U:1:203]"])
        self.assertEqual(mixed["attributes"], ["suspicious", 1], "a malformed entry must be left exactly as it was")

    def test_sync_tolerates_a_missing_players_array(self):
        self.assertEqual(promote({}, index_of()), [])
        self.assertEqual(demote({}, {"[U:1:1]"}), [])

    def test_promotion_never_touches_an_existing_proof(self):
        index = index_of(hackerpolice_entry("[U:1:100]", [HACKERPOLICE_PROOF, "  "]))
        database = {"players": [player("[U:1:100]", ["suspicious"], proof=["manual note"])]}
        promote(database, index)
        self.assertEqual(database["players"][0]["attributes"], ["cheater"])
        self.assertEqual(database["players"][0]["proof"], ["manual note"])


class PolicyFuzzTests(unittest.TestCase):
    def test_sync_invariants_hold(self):
        rng = random.Random(42)
        attributes_pool = ["cheater", "suspicious", "racist", "exploiter"]
        proof_pool = ["cheat proof", '[auto] automatically marked: Racist | reason: "x"', "notes"]
        for _ in range(2000):
            players = []
            for i in range(rng.randint(0, 12)):
                entry = {
                    "steamid": f"[U:1:{1000 + i}]",
                    "attributes": rng.sample(attributes_pool, rng.randint(1, 3)),
                }
                if rng.random() < 0.5:
                    entry["proof"] = rng.sample(proof_pool, rng.randint(0, 3))
                players.append(entry)
            current_ids = {p["steamid"] for p in players if rng.random() < 0.5}
            index = HackerpoliceIndex.build({"players": [{"steamid": s} for s in current_ids]})
            removed = {f"[U:1:{1000 + i}]" for i in range(len(players)) if rng.random() < 0.3} - current_ids

            database = {"$schema": "x", "file_info": {}, "players": copy.deepcopy(players)}
            original = {p["steamid"]: p for p in players}
            sync(database, index, enable_demote=True, removed_ids=removed)
            after = {p["steamid"]: p for p in database["players"]}

            ids = [int(p["steamid"][5:-1]) for p in database["players"]]
            self.assertEqual(ids, sorted(ids))  # Entries remain sorted, regardless of the changes.
            self.assertFalse(validate(database).errors)
            for steamid, before in original.items():
                demoted = steamid in removed and "cheater" in before["attributes"]
                if demoted and "racist" not in before["attributes"]:
                    self.assertNotIn(steamid, after)  # Remove a cheater-only entry.
                    continue
                self.assertIn(steamid, after)  # Preserve unrelated entries.
                got = after[steamid]
                if demoted:  # Remove cheater; retain racist and only prefix-matching proof values.
                    self.assertNotIn("cheater", got["attributes"])
                    self.assertIn("racist", got["attributes"])
                    for proof in got.get("proof", []):
                        self.assertTrue(is_racist_proof(proof))
                elif (
                    steamid in current_ids
                    and "cheater" not in before["attributes"]
                    and ({"suspicious", "racist"} & set(before["attributes"]))
                ):
                    self.assertIn("cheater", got["attributes"])
                    self.assertNotIn("suspicious", got["attributes"])
                    self.assertEqual("racist" in got["attributes"], "racist" in before["attributes"])
                else:
                    self.assertEqual(got, before)  # Unchanged entries remain identical


class OwnerAcceptanceTests(TempDirTestCase):
    """End-to-end acceptance tests for five sync requirements.

    1. Promote matching suspicious players without copying upstream proof or
       changing existing proof.
    2. Preserve the racist tag and existing proof when promoting a player with
       both suspicious and racist tags.
    3. Delete a snapshot-confirmed cheater-only entry removed upstream.
    4. For a removed cheater+racist entry, remove the cheater tag and retain
       only single-line proof values with the exact automatic-racist prefix.
    5. Preserve upstream snapshot bytes exactly and refresh the snapshot even
       when the database does not change.

    Each test runs the real entry point with temporary files, covering input
    parsing, policy, report generation, and database and snapshot writes.
    """

    RACIST_LINE = '[auto] automatically marked: Racist | reason: "slur"'

    def setUp(self):
        super().setUp()
        self.database = self.root / "playerlist.garou3299.json"
        self.upstream = self.root / "upstream.json"
        self.snapshot = self.root / "snapshot" / "playerlist.vorobey-hackerpolice.json"
        self.snapshot.parent.mkdir(parents=True, exist_ok=True)  # The CLI must not create missing parent directories.

    def write(self, path, players):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(dumps({"$schema": "s", "file_info": {}, "players": players}), encoding="utf-8")

    def run_sync(self, *flags):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = main(
                [
                    "--database",
                    str(self.database),
                    "--snapshot",
                    str(self.snapshot),
                    "--source",
                    str(self.upstream),
                    "--report",
                    str(self.root / "report.md"),
                    "--quiet",
                    *flags,
                ]
            )
        self.assertEqual(code, 0, stderr.getvalue())
        return json.loads(self.database.read_text(encoding="utf-8"))

    def entry(self, database, steamid):
        matches = [player for player in database["players"] if player["steamid"] == steamid]
        self.assertLessEqual(len(matches), 1)
        return matches[0] if matches else None

    def test_rule_1_suspicious_is_promoted_without_adding_any_proof(self):
        """Promotion replaces ``suspicious`` with ``cheater`` without changing proofs."""
        existing = "https://youtu.be/already-there"
        self.write(self.database, [player("[U:1:100]", ["suspicious"], proof=[existing])])
        self.write(self.upstream, [hackerpolice_entry("[U:1:100]", [HACKERPOLICE_PROOF])])

        after = self.run_sync("--demote")

        entry = self.entry(after, "[U:1:100]")
        self.assertEqual(entry["attributes"], ["cheater"])
        self.assertEqual(entry["proof"], [existing])

    def test_rule_1_promotion_adds_no_proof_at_all_when_there_is_none(self):
        self.write(self.database, [player("[U:1:101]", ["suspicious"])])
        self.write(self.upstream, [hackerpolice_entry("[U:1:101]", [HACKERPOLICE_PROOF])])

        after = self.run_sync()

        entry = self.entry(after, "[U:1:101]")
        self.assertEqual(entry["attributes"], ["cheater"])
        self.assertNotIn("proof", entry)  # Promotion must not invent proof.

    def test_rule_2_suspicious_and_racist_becomes_cheater_and_racist_without_new_proofs(self):
        self.write(self.database, [player("[U:1:200]", ["suspicious", "racist"], proof=[self.RACIST_LINE])])
        self.write(self.upstream, [hackerpolice_entry("[U:1:200]", [HACKERPOLICE_PROOF])])

        after = self.run_sync()

        entry = self.entry(after, "[U:1:200]")
        self.assertEqual(entry["attributes"], ["cheater", "racist"])
        self.assertEqual(entry["proof"], [self.RACIST_LINE])

    def test_rule_3_cheater_only_removed_upstream_drops_the_whole_entry(self):
        self.write(self.database, [player("[U:1:300]", ["cheater"], proof=["Silent Aim & ESP"])])
        self.write(self.snapshot, [player("[U:1:300]", ["cheater"])])
        self.write(self.upstream, [hackerpolice_entry("[U:1:399]")])  # [U:1:300] is absent upstream.

        after = self.run_sync("--demote")

        self.assertIsNone(self.entry(after, "[U:1:300]"))
        self.assertEqual(after["players"], [])

    def test_rule_4_cheater_and_racist_removed_upstream_keeps_only_prefix_matches(self):
        """The cheater tag goes, and only single-line values matching the
        exact racist-prefix rule survive. Other values, including gibberish,
        are removed without an assessment of what they might support."""
        self.write(
            self.database,
            [
                player(
                    "[U:1:400]",
                    ["cheater", "racist"],
                    proof=[
                        self.RACIST_LINE,
                        "Silent Aim & ESP",
                        "asdf gibberish n0t a proof",
                        "https://youtu.be/cheat-video",
                    ],
                )
            ],
        )
        self.write(self.snapshot, [player("[U:1:400]", ["cheater", "racist"])])
        self.write(self.upstream, [hackerpolice_entry("[U:1:499]")])  # [U:1:400] is absent upstream.

        after = self.run_sync("--demote")

        entry = self.entry(after, "[U:1:400]")
        self.assertEqual(entry["attributes"], ["racist"])
        self.assertEqual(entry["proof"], [self.RACIST_LINE])

    def test_rule_5_snapshot_is_a_byte_for_byte_copy_of_the_upstream_file(self):
        """CRLF, tabs, unsorted keys and no trailing newline: all preserved."""
        raw = b'{\r\n\t"players": [ {"attributes": ["cheater"], "steamid": "[U:1:500]" } ],\r\n\t"$schema": "s"\r\n}'
        self.write(self.database, [player("[U:1:500]", ["suspicious"])])
        self.upstream.parent.mkdir(parents=True, exist_ok=True)
        self.upstream.write_bytes(raw)

        after = self.run_sync()

        self.assertEqual(self.entry(after, "[U:1:500]")["attributes"], ["cheater"])  # The sync promoted the entry.
        self.assertEqual(self.snapshot.read_bytes(), raw)  # The snapshot remains an exact byte copy.

    def test_rule_5_snapshot_keeps_being_updated_when_the_database_does_not_change(self):
        """A run that changes no entry must still advance the baseline."""
        self.write(self.database, [player("[U:1:600]", ["cheater"])])
        first = json.dumps({"$schema": "s", "file_info": {}, "players": [hackerpolice_entry("[U:1:600]")]}).encode()
        self.upstream.write_bytes(first)
        self.run_sync("--demote")
        self.assertEqual(self.snapshot.read_bytes(), first)

        second = json.dumps(
            {
                "$schema": "s",
                "file_info": {},
                "players": [hackerpolice_entry("[U:1:600]"), hackerpolice_entry("[U:1:601]")],
            }
        ).encode()
        self.upstream.write_bytes(second)
        after = self.run_sync("--demote")

        self.assertEqual(after["players"][0]["attributes"], ["cheater"])  # The database is unchanged.
        self.assertEqual(self.snapshot.read_bytes(), second)  # The snapshot baseline still advances.


if __name__ == "__main__":
    unittest.main(verbosity=2)
