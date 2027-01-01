"""Tests for the workflows, CI configuration and repository invariants."""

from __future__ import annotations

import argparse
import ast
import builtins
import fnmatch
import importlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import tomllib
import unittest
from collections import namedtuple
from pathlib import Path
from types import SimpleNamespace
from typing import ClassVar
from unittest import mock

from _support import (
    player,
    run_sync_and_read_outputs,
)

import playerlist
import policy
import snapshot_review
import sources
import sync_vorobey_hackerpolice as sync_module
from playerlist import (
    dumps,
    load,
)
from policy import is_racist_proof
from sources import (
    load_snapshot,
)

# The monthly Python-version checker is separate from the daily sync runtime
# and is exercised by workflow contract tests here. Keep the import optional
# so unrelated sync workflow checks can still load without the helper.
try:
    import python_version_check as checker
except ImportError:
    checker = None

_HAS_CHECKER = checker is not None
_NEEDS_CHECKER = "needs scripts/python_version_check.py, which the daily sync never imports"

CI_CHECK_COMMANDS = (
    'python3 -m pip install --quiet --disable-pip-version-check --upgrade "pip>=25.1"',
    "python3 -m pip install --quiet --disable-pip-version-check --group ci",
    "python3 -m ruff check scripts tests",
    "python3 -m ruff format --check scripts tests",
    "python3 -m mypy scripts",
    "python3 -m bandit -q -r scripts",
    "python3 -X warn_default_encoding -W error::EncodingWarning -W error::DeprecationWarning -m coverage run -m unittest discover -s tests -v",
    "python3 -m coverage report",
    "python3 -m unittest discover -s tests -q",
    "python3 -m vulture scripts tests --min-confidence 60",
)


class WorkflowContractTests(unittest.TestCase):
    """Verify workflow contracts that affect bot behavior, publishing, and security.

    These checks cover CLI flags, step outputs, report paths, action pins, and
    job dependencies that gate publishing. A mismatch can change runtime
    behavior without a failure in the workflow definition itself.
    """

    root = Path(__file__).resolve().parent.parent
    workflow_path = root / ".github" / "workflows" / "sync-vorobey-hackerpolice.yml"

    @classmethod
    def setUpClass(cls):
        cls.workflow = cls.workflow_path.read_text(encoding="utf-8")

    #: The step that acts on a maintainer's `/restore` or `/approve` reply.
    REVIEW_STEP_NAME = "Apply the snapshot review command"

    #: These two bot-owned workflows use an empty top-level permissions block,
    #: SHA-pin third-party actions, and avoid interpolating untrusted GitHub
    #: expressions into shell scripts.
    OWN_WORKFLOWS: ClassVar[tuple[str, ...]] = (
        "python-version-check.yml",
        "sync-vorobey-hackerpolice.yml",
    )

    #: Text markers for the bot's entry points. The ownership scan looks for
    #: these paths in files matching ``*.y*ml`` in the workflow directory.
    OWN_ENTRY_POINTS: ClassVar[tuple[str, ...]] = (
        "scripts/sync_vorobey_hackerpolice.py",
        "scripts/python_version_check.py",
        "scripts/snapshot_review.py",
        "scripts/snapshot_git.py",
    )

    def workflow_files(self) -> list[Path]:
        """The bot-owned workflows subject to the full contract checks.

        This is an explicit list, not a directory glob. The SHA, permissions,
        and shell-interpolation rules below apply to workflows that run this
        bot, not every workflow a maintainer may add. The separate ownership scan
        examines workflow text for our entry-point paths, and the pull-request
        path filter includes the directory so a new or renamed bot workflow
        gets checked on the change that introduces it.

        A workflow is listed here before the full contract is enforced on it;
        ``test_no_workflow_of_ours_escapes_these_rules`` fails when the scan
        finds an unlisted workflow that mentions one of the bot entry points.
        """
        directory = self.root / ".github" / "workflows"
        paths = [directory / name for name in self.OWN_WORKFLOWS if (directory / name).is_file()]
        self.assertGreaterEqual(len(paths), 2, "expected the sync and the version check")
        return paths

    def test_no_workflow_of_ours_escapes_these_rules(self):
        """A workflow mentioning a bot entry point must be on the list above.

        This ownership check is a text scan, not a YAML or shell parser:
        files matching ``*.y*ml`` are treated as bot-owned if their text
        contains one of the entry-point paths. Unlisted files are checked only
        for those references, not against the full contract rules. Unreadable
        files are skipped; invalid UTF-8 bytes are ignored during decoding while
        the remaining text is still scanned.
        """
        directory = self.root / ".github" / "workflows"
        runs_the_bot = []
        for path in sorted(directory.glob("*.y*ml")):
            try:
                text = path.read_bytes().decode("utf-8", "ignore")
            except OSError:
                continue
            if any(entry in text for entry in self.OWN_ENTRY_POINTS):
                runs_the_bot.append(path.name)
        self.assertEqual(
            runs_the_bot,
            sorted(self.OWN_WORKFLOWS),
            "a workflow runs this bot without being listed in OWN_WORKFLOWS, so the rules above skip it",
        )

    def jobs(self) -> dict[str, str]:
        """Split the jobs: mapping into one string per job."""
        _, _, body = self.workflow.partition("\njobs:\n")
        self.assertTrue(body, "the workflow must declare jobs")
        parts = re.split(r"^  ([a-z][a-z-]*):$", body, flags=re.MULTILINE)
        return {parts[index]: parts[index + 1] for index in range(1, len(parts) - 1, 2)}

    def shared_ci_action(self) -> str:
        """Read the action called by both workflows to run the same CI gate."""
        path = self.root / ".github" / "actions" / "ci-checks" / "action.yml"
        self.assertTrue(path.is_file(), "the shared CI action is missing")
        return path.read_text(encoding="utf-8")

    def python_version(self) -> str:
        """The single Python version the workflow pins, read from its one home."""
        header, _, _ = self.workflow.partition("\njobs:\n")
        match = re.search(r'^  PYTHON_VERSION: "([^"]+)"$', header, flags=re.MULTILINE)
        self.assertIsNotNone(match, "the workflow must declare PYTHON_VERSION above jobs:")
        return match[1]

    def sync_invocation(self) -> str:
        start = self.workflow.index("python3 scripts/sync_vorobey_hackerpolice.py")
        lines = []
        for line in self.workflow[start:].splitlines():
            lines.append(line)
            if not line.rstrip().endswith("\\"):
                break
        return "\n".join(lines)

    def test_every_flag_it_passes_is_a_real_option(self):
        options = {option for action in sync_module.build_parser()._actions for option in action.option_strings}
        invocation = self.sync_invocation()
        passed = set(re.findall(r"--[a-z][a-z-]*", invocation))
        self.assertTrue(passed, "the sync step should pass flags")
        self.assertEqual(passed - options, set(), "the workflow passes a flag the parser dropped")
        # Check option flags embedded in the DRY_RUN and ALLOW_MASS_DEMOTION shell variables too.
        for hidden in re.findall(r"'(--[a-z][a-z-]*)'", self.workflow):
            self.assertIn(hidden, options)

    def test_every_optional_flag_it_declares_is_actually_passed(self):
        """Verify that both optional workflow-controlled sync flags reach the command.

        Each optional flag travels in two parts: an ``env:`` entry that turns
        the input into a flag or an empty string, and a ``$VAR`` on the sync
        command line. Other checks guard the input type, expression, and option
        name, but do not verify that the shell passes the variable.

        Without this check, deleting either ``$VAR`` line could leave the
        other checks passing while the control stopped working. Omitting
        ``allow_mass_demotion`` would remove the override named in the paused-
        demotion message. Omitting ``dry_run`` could allow a run to write data
        files after a maintainer selected the no-write option.
        """
        invocation = self.sync_invocation()
        declared = re.findall(
            r"^\s*([A-Z][A-Z0-9_]*): \$\{\{ inputs\.[a-z_]+ && '(--[a-z][a-z-]*)' \|\| '' \}\}$",
            self.workflow,
            re.MULTILINE,
        )
        self.assertTrue(declared, "the sync step should declare its optional flags through the environment")
        for name, flag in declared:
            self.assertIn(
                f"${name}",
                invocation,
                f"{name} carries {flag} but the sync command never spends it, so the input does nothing",
            )

    def test_sync_invocation_enables_demotion(self):
        """Ensure the workflow opts in to snapshot-confirmed demotion."""
        self.assertIn("--demote", set(re.findall(r"--[a-z][a-z-]*", self.sync_invocation())))

    def test_it_passes_the_files_from_the_environment(self):
        invocation = self.sync_invocation()
        self.assertIn('--database "$DATABASE"', invocation)
        self.assertIn('--snapshot "$SNAPSHOT"', invocation)

    def test_every_step_output_read_by_the_workflow_is_written_by_the_sync_run(self):
        written = run_sync_and_read_outputs(
            database=dumps({"players": [player("[U:1:1]", ["cheater"])]}),
            snapshot=dumps({"players": []}),
            source=dumps({"players": [player("[U:1:1]", ["cheater"])]}),
        )
        read = set(re.findall(r"steps\.sync\.outputs\.([a-z_]+)", self.workflow))
        self.assertTrue(read, "the workflow reads no step output at all")
        self.assertEqual(read - set(written), set(), "the workflow reads an output nothing writes")

    def test_every_downstream_step_requires_a_successful_sync(self):
        """Gate every publisher, no-op report, and stale-PR cleanup on sync success.

        Identify publishers both by configured name and by effect (pull
        request creation or a Git push) so renaming a step cannot remove it
        from the check. The sync writes outputs before its report and data files,
        so a failure can leave a misleading ``changed`` value; require success
        before any downstream action, and a changed result before publishing.
        """
        steps = [step for step in self.workflow.split("\n      - ") if step.startswith("name: ")]

        def step_name(step: str) -> str:
            return step.split("\n", 1)[0].removeprefix("name: ").strip()

        by_name = [
            step
            for step in steps
            if re.match(r"name: (?:Open or update pull request|Push branch|Commit directly|Apply the snapshot)", step)
        ]
        # Any step that opens or updates a pull request or pushes a branch
        # publishes changes. Finding publishers by effect catches renamed
        # steps and new publishing steps that are missing from the name scan.
        publishers = [
            step
            for step in steps
            if "uses: peter-evans/create-pull-request@" in step
            # A push guarded by a shell conditional still publishes, so match
            # `if git push` and `if ! git push` as well as a bare push line.
            or re.search(r"^\s*(?:if\s+)?(?:!\s*)?git push\b", step, re.MULTILINE) is not None
        ]
        publisher_names = {
            "Open or update pull request",
            "Push branch and link a manual pull request",
            "Commit directly to the default branch",
            # Restoring the snapshot writes to the default branch, so it publishes too.
            self.REVIEW_STEP_NAME,
        }
        self.assertEqual(
            {step_name(step) for step in by_name},
            {step_name(step) for step in publishers},
            "a step publishes without being one of the three the gate expects, or a publisher was renamed",
        )
        self.assertEqual(
            {step_name(step) for step in publishers},
            publisher_names,
            "expected the pull request, the fallback push and the direct commit",
        )
        downstream = [(step_name(step), step) for step in publishers]
        for name in ("Nothing to do", "Close a stale bot pull request"):
            block = next((step for step in steps if step.startswith(f"name: {name}")), None)
            self.assertIsNotNone(block, f"workflow step not found: {name}")
            assert block is not None
            downstream.append((name, block))

        for name, block in downstream:
            condition = [line for line in block.splitlines() if line.strip().startswith("if:")]
            self.assertEqual(len(condition), 1, f"{name} must have exactly one condition")
            if name == self.REVIEW_STEP_NAME:
                # The review command is its own gate: a maintainer comment resolves
                # the pause, and the step must never run for pull-request comments.
                self.assertIn("github.event_name == 'issue_comment'", condition[0])
                self.assertIn("github.event.issue.pull_request == null", condition[0])
                # Every other publisher waits for the sync that follows it.
                sync_step = next(step for step in steps if step.startswith("name: Sync database with"))
                sync_condition = next(line for line in sync_step.splitlines() if line.strip().startswith("if:"))
                self.assertIn("steps.review.outputs.proceed == 'true'", sync_condition)
                self.assertIn("github.event_name != 'issue_comment'", sync_condition)
                continue
            self.assertIn("steps.sync.outcome == 'success'", condition[0], f"{name} can run after a failed sync")
            if name in publisher_names:
                self.assertIn("steps.sync.outputs.changed == 'true'", condition[0])

    def test_a_refused_removal_is_announced_above_the_report(self):
        """Make a blocked removal conspicuous without calling it a sync failure.

        The veto holds the snapshot and keeps those removal candidates out of
        demotion; ``sync()`` still processes promotions independently. Any
        other changes remain eligible for normal publishing, but a run with no
        other publishable changes opens no pull request. The report still
        records the pause and the later "Nothing to publish" step still runs,
        so the run is not silent; the annotation and callout make the reason
        more conspicuous than a generic no-change message.

        This is an expected safety refusal, not a sync error. Turning each
        veto into a red run would report correct behavior as failure, so keep
        the run green and put the explanation above the detailed report.
        """
        steps = [step for step in self.workflow.split("\n      - ") if step.startswith("name: ")]
        names = [step.split("\n", 1)[0].removeprefix("name: ").strip() for step in steps]
        flag = next(
            (step for step in steps if step.startswith("name: Warn when mass-demotion safeguards block candidates")),
            None,
        )
        self.assertIsNotNone(flag, "no step announces a refused removal")
        self.assertLess(
            names.index("Warn when mass-demotion safeguards block candidates"),
            names.index("Show report in the job summary"),
            "the warning must be written before the report or it lands below it",
        )
        condition = next(line for line in flag.splitlines() if line.strip().startswith("if:"))
        self.assertIn("steps.sync.outputs.demotion_blocked == 'true'", condition)
        self.assertIn("steps.sync.outcome == 'success'", condition)
        self.assertIn("[!WARNING]", flag, "the box has to read as a warning, not as a detail")
        self.assertIn("::warning::", flag, "a run annotation puts it in the run's own list")
        self.assertNotIn("exit 1", flag, "a correct refusal must not turn the run red")
        quoted = [
            line.split('echo "', 1)[1].rsplit('"', 1)[0]
            for line in flag.splitlines()
            if line.strip().startswith('echo "') and "::warning::" not in line
        ]
        self.assertTrue(
            all(line.startswith(">") for line in quoted if line),
            f"every line must stay inside the callout: {quoted}",
        )
        box = "\n".join(quoted)
        # Name the upstream list used to identify candidates, and the file
        # whose entries were left alone.
        self.assertIn("Vorobey hackerpolice list", box, "name the list used to identify candidates")
        self.assertIn("does not establish why they are absent", box, "do not infer why candidates are missing")
        self.assertIn("$DATABASE", box, "name the file whose entries were left alone")
        # But no count. It is the total missing against a snapshot deliberately
        # frozen while demotions are paused. That figure can grow as more IDs
        # disappear and read like an escalation, without identifying why they
        # are absent. The override decision does not depend on it, and the
        # report below carries the figures.
        self.assertNotIn("snapshot_removed", flag, "keep the snapshot-relative total out of the warning box")
        self.assertNotRegex(box, r"\d", f"no digits in the box; the report below has the figures: {box}")
        # This callout runs before any publishing step. It must report the
        # demotion refusal without claiming that other changes were published;
        # a later write or publishing step can still fail. The final caution
        # step attempts to qualify the report if a later step fails.
        saving = [
            index
            for index, name in enumerate(names)
            if name
            in {
                "Open or update pull request",
                "Push branch and link a manual pull request",
                "Commit directly to the default branch",
            }
        ]
        self.assertLess(
            names.index("Warn when mass-demotion safeguards block candidates"),
            min(saving),
            "the callout runs before publishing, so it must not claim publication",
        )
        self.assertNotRegex(
            box,
            r"\b(applied|saved|committed|published|written)\b",
            f"the callout cannot claim that later workflow steps succeeded: {box}",
        )

    def test_the_blocked_demotion_note_matches_the_manual_input_description(self):
        """Keep generated operator guidance aligned with the workflow input."""
        previous = sources.HackerpoliceIndex.build(
            {"players": [{"steamid": f"[U:1:{number}]"} for number in range(1, 101)]}
        )
        removed = {f"[U:1:{number}]" for number in range(1, 52)}
        args = SimpleNamespace(demote=True, allow_mass_demotion=False, no_update_snapshot=False)
        with mock.patch.object(sync_module.LOGGER, "warning"):
            _, _, note, _ = sync_module._plan_demotion(args, previous, removed, Path("snapshot.json"))

        self.assertIsNotNone(note, "the mass-removal case must generate a blocked-demotion note")
        control_name = "Allow mass demotion"
        self.assertIn(f'select the "{control_name}" checkbox', note)
        self.assertIn("--allow-mass-demotion", note)
        description = re.search(r"allow_mass_demotion:\n(?:\s*#[^\n]*\n)*\s*description: \"([^\"]+)\"", self.workflow)
        self.assertIsNotNone(description, "the workflow must offer the override as an input")
        self.assertTrue(
            description.group(1).lower().startswith(control_name.lower()),
            f"the note names {control_name!r}, but the configured input description is {description.group(1)!r}",
        )

    def test_post_sync_failure_marks_the_report_as_unconfirmed(self):
        """A computed report does not prove that its changes were published.

        The workflow attempts to append an existing report before publishing. A
        later step may fail after an earlier publisher has pushed a branch or
        opened a pull request, so the final step attempts to add a notice that
        qualifies the report and directs the maintainer to inspect the failed
        step and repository state.
        """
        steps = [step for step in self.workflow.split("\n      - ") if step.startswith("name: ")]
        self.assertGreaterEqual(len(steps), 8, "the workflow stopped parsing into steps")
        notice = steps[-1]
        self.assertTrue(
            notice.startswith("name: Qualify the summary after a post-sync failure"),
            f"the notice must be the last step, found: {notice.splitlines()[0]}",
        )
        condition = next(line for line in notice.splitlines() if line.strip().startswith("if:"))
        self.assertIn("failure()", condition)
        self.assertIn("steps.sync.outcome == 'success'", condition, "a failed sync attempts its own caution")
        self.assertIn('>> "$GITHUB_STEP_SUMMARY"', notice, "the notice must reach the summary page")
        quoted = [
            line.split('echo "', 1)[1].rsplit('"', 1)[0]
            for line in notice.splitlines()
            if line.strip().startswith('echo "')
        ]
        self.assertIn("> [!CAUTION]", quoted)
        self.assertTrue(
            all(line.startswith(">") for line in quoted if line),
            f"every line must stay inside the callout: {quoted}",
        )
        message = "\n".join(quoted).lower()
        self.assertIn("does not confirm publication", message)
        self.assertIn("failed step", message)
        self.assertIn("repository state", message)
        self.assertIn("pushed a branch or opened a pull request", message)

    def test_the_pull_request_carries_both_files_and_uses_the_report_as_its_body(self):
        block = self.workflow[self.workflow.index("add-paths:") :]
        block = block[: block.index("branch:")]
        self.assertIn("${{ env.DATABASE }}", block)
        self.assertIn("${{ env.SNAPSHOT }}", block)
        reported = re.search(r'--report "\$RUNNER_TEMP/([^"]+)"', self.workflow)
        self.assertIsNotNone(reported, "the sync step must write a report")
        body = re.search(r"body-path:\s*\$\{\{\s*runner\.temp\s*\}\}/(\S+)", self.workflow)
        self.assertIsNotNone(body, "the pull request must use the report as its body")
        self.assertEqual(body.group(1), reported.group(1))

    def test_every_third_party_action_is_pinned_to_a_commit_and_says_which_release_it_is(self):
        """Scan every bot-owned workflow, not just the sync.

        The sync and monthly version-check workflows both run bot code, so
        third-party actions in either need the same pinning. Maintainer-owned
        workflows remain outside this contract.
        """
        workflows = self.workflow_files()
        total = 0
        for path in workflows:
            uses = re.findall(r"uses:\s*(\S+)\s*(#[^\n]*)?", path.read_text(encoding="utf-8"))
            for reference, comment in uses:
                with self.subTest(workflow=path.name, action=reference):
                    if reference.startswith("./"):
                        local_action = self.root / reference[2:] / "action.yml"
                        self.assertTrue(local_action.is_file(), f"local action {reference} does not exist")
                        continue
                    total += 1
                    repository, _, sha = reference.partition("@")
                    self.assertRegex(repository, r"^[\w.-]+/[\w.-]+$")
                    self.assertRegex(sha, r"^[0-9a-f]{40}$", f"{reference} is not pinned to a commit SHA")
                    self.assertRegex(comment or "", r"#\s*v\d", f"{reference} needs its release tag in a comment")
        self.assertGreaterEqual(total, 3)

    def test_the_same_action_is_pinned_to_the_same_commit_everywhere(self):
        """Keep shared third-party actions pinned to the same commit in both workflows.

        If the pins differ, one workflow may continue running an older revision
        after the other has been updated.
        """
        pins: dict[str, set[str]] = {}
        for path in self.workflow_files():
            for reference, _ in re.findall(r"uses:\s*(\S+)\s*(#[^\n]*)?", path.read_text(encoding="utf-8")):
                if reference.startswith("./"):
                    continue
                repository, _, sha = reference.partition("@")
                pins.setdefault(repository, set()).add(sha)
        for repository, shas in sorted(pins.items()):
            with self.subTest(action=repository):
                self.assertEqual(len(shas), 1, f"{repository} is pinned to {len(shas)} different commits")

    def test_no_workflow_grants_permissions_globally(self):
        """Each bot-owned workflow starts from no permissions, not just the sync."""
        for path in self.workflow_files():
            text = path.read_text(encoding="utf-8")
            with self.subTest(workflow=path.name):
                self.assertIn("\npermissions: {}\n", text, f"{path.name} must start from no permissions")

    def test_no_workflow_interpolates_untrusted_text_into_a_shell(self):
        """Keep GitHub expressions out of bot shell scripts.

        Event fields, manual inputs, and step outputs can contain values the
        shell must treat as data, not source code. Pass them through ``env:``
        and quote the environment variables in the script. Banning direct
        expression interpolation keeps this boundary simple and does not rely
        on guessing which contexts are safe today.
        """
        scanned = 0
        for path in self.workflow_files():
            text = path.read_text(encoding="utf-8")
            blocks = re.findall(r"\n        run: \|?\n?([\s\S]*?)(?=\n      - |\n  [a-z]|\Z)", text)
            # A scanner that silently matches nothing is indistinguishable from
            # a clean repository. Count the run: steps two ways and insist the
            # numbers agree, so a drift in the layout this regex assumes shows
            # up as a failure here rather than as unnoticed coverage loss.
            self.assertEqual(
                len(blocks),
                len(re.findall(r"^\s+run:", text, re.MULTILINE)),
                f"the run: scan missed a step in {path.name}; its injection check is not running",
            )
            scanned += len(blocks)
            for block in blocks:
                expressions = re.findall(r"\$\{\{\s*([^}]+?)\s*\}\}", block)
                with self.subTest(workflow=path.name):
                    self.assertEqual(
                        expressions, [], f"shell expressions must be passed through env:, found {expressions}"
                    )
        self.assertGreaterEqual(scanned, 20, "the workflows run far more shell than this; the scan is not finding it")

    def test_a_step_allowed_to_fail_is_either_handled_or_declared_best_effort(self):
        """Every ``continue-on-error`` step must have an explicit failure policy.

        Evidence steps continue so the workflow can record their outcomes in
        the pull-request body; the final gate must still fail when evidence does
        not pass. Housekeeping steps may be best-effort when their failure is
        nonfatal, but the workflow must handle that policy explicitly.

        This check prevents a new evidence step from being treated like
        best-effort cleanup and omitted from the final gate. It uses the same
        plain-text scan as the other workflow checks, avoiding a PyYAML test
        dependency that the bot does not otherwise need.
        """
        for path in self.workflow_files():
            text = path.read_text(encoding="utf-8")
            lines = text.splitlines()
            for index, line in enumerate(lines):
                if line.strip() != "continue-on-error: true":
                    continue
                name, identifier = self._enclosing_step(lines, index)
                read_back = bool(
                    identifier and re.search(rf"steps\.{re.escape(identifier)}\.(outcome|conclusion)", text)
                )
                above = lines[index - 1].strip()
                declared = above.startswith("#") and "best-effort" in above.casefold()
                with self.subTest(workflow=path.name, step=name):
                    self.assertTrue(
                        read_back or declared,
                        f"{name!r} may fail silently: give it an id and read its outcome, "
                        f"or say in a comment directly above continue-on-error why best-effort is correct",
                    )

    def test_a_fallback_keyed_on_a_failure_needs_that_failure_to_be_survivable(self):
        """Require a failing step to continue when a later step handles its failure.

        A fallback guarded by ``steps.X.outcome == 'failure'`` cannot run if
        the job stops at step X. The pull-request step must therefore use
        ``continue-on-error`` so its failure can reach the branch-push fallback.
        This assertion keeps the documented recovery path reachable.
        """
        for path in self.workflow_files():
            text = path.read_text(encoding="utf-8")
            lines = text.splitlines()
            relied_on = set(re.findall(r"steps\.(\w+)\.outcome == 'failure'", text))
            for identifier in sorted(relied_on):
                declaration = next(
                    (index for index, line in enumerate(lines) if line.strip() == f"id: {identifier}"),
                    None,
                )
                with self.subTest(workflow=path.name, step=identifier):
                    self.assertIsNotNone(declaration, f"no step declares id: {identifier}")
                    assert declaration is not None
                    name, _ = self._enclosing_step(lines, declaration)
                    step = self._step_text(lines, declaration)
                    self.assertIn(
                        "continue-on-error: true",
                        step,
                        f"a later step runs only when {identifier} fails, but {name!r} is fatal, "
                        f"so the job stops there and that step never runs",
                    )

    def test_the_report_is_shown_even_when_the_run_is_already_failing(self):
        """Append an existing report if the sync fails after creating it.

        The sync writes its report before attempting database and snapshot
        writes, so a later write error can leave a useful report file while
        marking the step failed. Without ``always()``, the default success
        condition skips this append. The body checks whether the file exists,
        so it is safe after an earlier failure too; the script's error handler
        also attempts a diagnostic for a pre-report ``SyncError`` or ``OSError``.
        """
        lines = self.workflow.splitlines()
        index = next(
            (i for i, line in enumerate(lines) if line.strip() == "- name: Show report in the job summary"),
            None,
        )
        self.assertIsNotNone(index, "no step shows the report")
        assert index is not None
        step = self._step_text(lines, index)
        self.assertIn("if: always()", step, "the report must be appended even when an earlier step failed")
        self.assertIn(
            'if [ -f "$RUNNER_TEMP/hackerpolice-sync-report.md" ]; then',
            step,
            "a failure before report creation must not make this step fail too",
        )
        self.assertIn(
            'cat "$RUNNER_TEMP/hackerpolice-sync-report.md" >> "$GITHUB_STEP_SUMMARY"',
            step,
            "append an existing report to the job summary",
        )

    @staticmethod
    def _step_text(lines: list[str], index: int) -> str:
        """The whole step containing ``lines[index]``, from its name to the next step."""
        start = index
        while start > 0 and not lines[start].strip().startswith("- name:"):
            start -= 1
        end = start + 1
        while end < len(lines) and not lines[end].strip().startswith("- name:"):
            end += 1
        return "\n".join(lines[start:end])

    @staticmethod
    def _enclosing_step(lines: list[str], index: int) -> tuple[str, str | None]:
        """Name and id of the step containing ``lines[index]``, scanning upward."""
        name, identifier = "(unnamed)", None
        for cursor in range(index, -1, -1):
            stripped = lines[cursor].strip()
            if stripped.startswith("id:") and identifier is None:
                identifier = stripped.removeprefix("id:").strip()
            if stripped.startswith("- name:"):
                name = stripped.removeprefix("- name:").strip()
                break
        return name, identifier

    # Maintainer-owned files that sync-focused tests should not hard-code.
    # Build their names from fragments so the source scan does not flag this allowlist.
    MAINTAINER_OWNED = (
        "READ" + "ME.md",
        "pyproj" + chr(101) + "ct.toml",
        "rules.garou" + "3299.json",
        "depend" + chr(97) + "bot.yml",
    )

    def test_tests_do_not_hardcode_maintainer_owned_file_names(self):
        """Catch literal dependencies on files the sync runtime does not need.

        This is a lexical guard, not a complete filesystem-I/O analyzer: it
        keeps tests from hard-coding selected maintainer-owned paths, so
        deleting an unrelated file does not stop the scheduled sync. The
        monthly version-check has one intentional integration exception: its
        test reads the real pins file through ``checker.DEFAULT_PYPROJECT``
        and skips when that file is absent. The pins file is separately
        included in the pull-request path filter because CI installs its tool
        group and the version check consumes those pins.

        Prose is exempt so the rule can be explained where it is enforced:
        ``ast.unparse()`` drops comments, and the test removes docstrings first.
        The scan includes nested helpers because a file read can occur several
        calls below a test function.
        """
        test_files = sorted((self.root / "tests").glob("*.py"))
        self.assertGreaterEqual(len(test_files), 5, "the test glob matched almost nothing; this scan is not running")
        for path in test_files:
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if not isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef)):
                    continue
                first = node.body[0] if node.body else None
                if isinstance(first, ast.Expr) and isinstance(getattr(first.value, "value", None), str):
                    node.body[0] = ast.Pass()
            lines = ast.unparse(tree).splitlines()
            for name in self.MAINTAINER_OWNED:
                found = [line.strip()[:90] for line in lines if name in line]
                with self.subTest(path=path.name, name=name):
                    self.assertEqual(found, [], f"{path.name} hard-codes maintainer-owned path {name}")

    def test_changes_to_check_inputs_and_contract_files_trigger_the_suite(self):
        """Changes to the inputs and files covered by these checks must trigger them.

        If one of the named paths fell out of the workflow filter, a change to
        it could bypass the assertion that guards it. This includes the sync's
        database/snapshot and code, Git settings used by its commits, and the
        version-check's pins file that the CI install and one optional
        integration test consume. The rules data and Dependabot config are also
        listed as data/tooling changes that should still run checks, although
        no test reads them. README.md is intentionally outside this filter.

        The ownership scan inspects workflow YAML for bot entry-point paths, so
        every workflow file must trigger it; this does not apply the full
        contract rules to maintainer workflows. ``workflow_files()`` keeps that
        stricter contract scope to the two explicitly bot-owned workflows. The
        shared CI action must trigger checks too because both workflows depend
        on its tool installation and gates.
        """
        block = self.workflow.split("  pull_request:\n", 1)[1].split("\npermissions:", 1)[0]
        patterns = re.findall(r'^\s+- "([^"]+)"', block, re.MULTILINE)
        self.assertTrue(patterns, "the pull_request trigger has no paths at all")

        def covered(name: str) -> bool:
            return any(fnmatch.fnmatchcase(name, pattern) for pattern in patterns)

        # The explicit bot workflows and a hypothetical new workflow must all
        # be covered; the latter is how the directory-wide ownership scan runs.
        workflows = [f".github/workflows/{path.name}" for path in self.workflow_files()]
        self.assertGreaterEqual(len(workflows), 2)
        for name in (
            *workflows,
            ".github/workflows/future-bot-workflow.yml",
            ".github/actions/future/action.yml",
            ".github/depend" + chr(97) + "bot.yml",
            "rules.garou" + "3299.json",
            "pyproj" + chr(101) + "ct.toml",
            ".gitattributes",
            ".gitignore",
            "playerlist.garou3299.json",
            "snapshot/playerlist.vorobey-hackerpolice.json",
            "scripts/playerlist.py",
            "tests/test_sources.py",
            "tests/test_policy.py",
            "tests/test_playerlist.py",
            "tests/test_report.py",
            "tests/test_sync_cli.py",
            "tests/test_workflow.py",
            "tests/_support.py",
        ):
            self.assertTrue(covered(name), f"{name} can change without the checks running")

    def test_the_paths_it_names_exist(self):
        for key in ("DATABASE", "SNAPSHOT"):
            match = re.search(rf"^\s*{key}:\s*(\S+)$", self.workflow, re.MULTILINE)
            self.assertIsNotNone(match, f"{key} is not defined")
            self.assertTrue((self.root / match.group(1)).is_file(), match.group(1))

    def test_read_only_checks_gate_the_write_capable_sync_job(self):
        """Gate the sync job on checks that have no write permissions or persisted checkout credentials."""
        jobs = self.jobs()
        self.assertEqual(set(jobs), {"checks", "sync"})
        checks, sync = jobs["checks"], jobs["sync"]
        self.assertIn("Lint and test the proposed change", checks)  # Preserve the existing pull-request check context.
        self.assertIn("Lint and test before publishing", checks)
        action = self.shared_ci_action()
        self.assertIn("uses: ./.github/actions/ci-checks", checks)
        self.assertLess(checks.index("name: Set up Python"), checks.index("uses: ./.github/actions/ci-checks"))
        self.assertIn("using: composite", action)
        action_steps = re.split(r"(?m)^    - name: ", action)[1:]
        self.assertTrue(action_steps, "the shared composite action must run its check steps")
        for step in action_steps:
            self.assertRegex(step, r"(?m)^      shell: bash$")
            self.assertRegex(step, r"(?m)^      run:")
        for command in CI_CHECK_COMMANDS:
            self.assertIn(command, action)
            self.assertNotIn(command, checks)
            self.assertNotIn(command, sync)
        self.assertIn("needs: checks", sync)
        self.assertIn("contents: read", checks)
        self.assertIn("persist-credentials: false", checks)
        self.assertNotIn("pull-requests: write", checks)
        self.assertIn("contents: write", sync)
        self.assertIn("pull-requests: write", sync)
        # The review issue is opened, updated, commented on, and closed by this job.
        self.assertIn("issues: write", sync)
        self.assertNotIn("issues: none", sync)
        self.assertNotIn("pip install", sync)
        for name, block in jobs.items():
            self.assertIn("timeout-minutes:", block, f"the {name} job has no timeout")
            self.assertIn("concurrency:", block, f"the {name} job has no concurrency group")

    def test_sync_git_credentials_are_scoped_to_fetch_and_publish_steps(self):
        """Do not leave a write token in the checkout while parsing upstream data."""
        sync = self.jobs()["sync"]
        job_config, separator, _ = sync.partition("\n    steps:\n")
        self.assertTrue(separator, "the sync job must declare steps")
        self.assertNotIn("GH_TOKEN", job_config)
        self.assertNotIn("secrets.BOT_TOKEN", job_config)
        steps = [step for step in sync.split("\n      - ") if step.startswith("name: ")]

        checkout = next((step for step in steps if step.startswith("name: Check out repository")), None)
        self.assertIsNotNone(checkout)
        assert checkout is not None
        self.assertIn("persist-credentials: false", checkout)

        sync_step = next((step for step in steps if step.startswith("name: Sync database with")), None)
        self.assertIsNotNone(sync_step)
        assert sync_step is not None
        self.assertNotIn("GH_TOKEN", sync_step)
        self.assertNotIn("secrets.BOT_TOKEN", sync_step)

        credential_steps = (
            "name: Stop for review when the snapshot needs a maintainer decision",
            "name: Apply the snapshot review command",
            "name: Open or update pull request",
            "name: Push branch and link a manual pull request",
            "name: Commit directly to the default branch",
            "name: Close a stale bot pull request",
        )
        token_bearing = [step for step in steps if "GH_TOKEN" in step or "secrets.BOT_TOKEN" in step]
        self.assertEqual(
            [step.splitlines()[0] for step in token_bearing],
            list(credential_steps),
            "write credentials must appear only on the trusted fetch and publishing steps",
        )
        pull_request = next(step for step in token_bearing if step.startswith("name: Open or update pull request"))
        self.assertIn("token: ${{ secrets.BOT_TOKEN || github.token }}", pull_request)

        guard = next((step for step in steps if step.startswith("name: Stop for review")), None)
        self.assertIsNotNone(guard)
        assert guard is not None
        self.assertIn("GH_TOKEN: ${{ secrets.BOT_TOKEN || github.token }}", guard)
        # The guard defines a helper that fetches one commit before this point, so
        # compare against the fetch of the push endpoints it authenticates for.
        self.assertLess(guard.index("gh auth setup-git"), guard.index('origin "$PUSH_BEFORE" "$PUSH_AFTER"'))

        for name, push in (
            (self.REVIEW_STEP_NAME, "git push"),
            ("Push branch and link a manual pull request", "git push --force-with-lease"),
            ("Commit directly to the default branch", "git push"),
        ):
            step = next((item for item in steps if item.startswith(f"name: {name}")), None)
            self.assertIsNotNone(step)
            assert step is not None
            self.assertIn("GH_TOKEN: ${{ secrets.BOT_TOKEN || github.token }}", step)
            self.assertLess(step.index("gh auth setup-git"), step.index(push))
            if name == self.REVIEW_STEP_NAME:
                # The command step also needs credentials before it reads the
                # reviewed snapshot out of Git.
                self.assertLess(
                    step.index("gh auth setup-git"),
                    step.index('python3 scripts/snapshot_git.py --revision "$latest_sha"'),
                )

    def test_the_second_test_pass_actually_ticks_the_clock(self):
        """Verify that the second test step enables ticking-clock mode.

        The step repeats the discovery command used by the coverage run.
        ``TF2BD_TICKING_CLOCK`` makes the test helper advance displayed
        timestamps between reads; without it, the second pass would not test
        behavior across a minute boundary. Pin the variable and command together.
        """
        action = self.shared_ci_action()
        step = action.split("name: No test may depend on the clock standing still", 1)[-1]
        self.assertIn('TF2BD_TICKING_CLOCK: "1"', step)
        self.assertIn("python3 -m unittest discover -s tests -q", step)
        self.assertIn(
            "TF2BD_TICKING_CLOCK",
            (Path(__file__).resolve().parent / "_support.py").read_text(encoding="utf-8"),
            "the workflow sets TF2BD_TICKING_CLOCK but nothing reads it",
        )

    def test_the_sync_job_always_acts_on_the_default_branch(self):
        """A non-default workflow ref must never reach the write-capable job.

        Pinning actions/checkout protects the data being updated, but does not
        pin the workflow YAML that GitHub loaded for a manual dispatch. Only a
        run whose workflow ref is the default branch may receive write
        permissions; checkout and PR base are also explicitly pinned there.
        """
        sync = self.jobs()["sync"]
        self.assertIn("github.ref == format('refs/heads/{0}', github.event.repository.default_branch)", sync)
        self.assertIn("ref: ${{ github.event.repository.default_branch }}", sync)
        # Check pull requests on their merge refs; only sync pins the default branch.
        self.assertNotIn("ref: ${{ github.event.repository.default_branch }}", self.jobs()["checks"])

    def test_the_pull_request_targets_the_default_branch_explicitly(self):
        self.assertIn("base: ${{ env.BASE_BRANCH }}", self.workflow)

    def test_the_pull_request_action_pins_both_git_identities_to_the_bot(self):
        block = self.workflow.split("uses: peter-evans/create-pull-request@", 1)[1].split("\n      - ", 1)[0]
        identity = "github-actions[bot] <41898282+github-actions[bot]@users.noreply.github.com>"
        # The action otherwise defaults author to the human workflow actor.
        # Keep both fields explicit so the strict server-identity guard does not
        # reject every normally published bot PR or accept a human commit.
        self.assertIn(f'author: "{identity}"', block)
        self.assertIn(f'committer: "{identity}"', block)

    def test_the_python_version_writer_only_runs_from_the_default_branch(self):
        """A dispatch from a non-default ref must not run branch-controlled writer code.

        The monthly workflow has contents and pull-request write permissions.
        Checking out the default branch does not pin the workflow YAML GitHub
        loaded for a manual dispatch, so the writer job itself must be gated.
        """
        path = self.root / ".github/workflows/python-version-check.yml"
        workflow = path.read_text(encoding="utf-8")
        check_job = workflow.split("\n  check:\n", 1)[1].split("\n    steps:\n", 1)[0]
        self.assertIn(
            "if: github.ref == format('refs/heads/{0}', github.event.repository.default_branch)",
            check_job,
        )
        steps = workflow.split("\n      - ")
        checkout = next((step for step in steps if step.startswith("name: Check out the repository")), None)
        self.assertIsNotNone(checkout)
        self.assertIn("ref: ${{ github.event.repository.default_branch }}", checkout)
        self.assertIn("contents: write", check_job)
        self.assertIn("pull-requests: write", check_job)

    def test_python_version_tools_do_not_inherit_git_write_credentials(self):
        """Keep checkout credentials out of tests and scope Git auth to publishing.

        The monthly writer installs pinned third-party tools before it may push
        a proposal. Persisting checkout's write token in the Git config would
        expose it to those tools, so checkout stays credential-free and the
        fallback configures gh's credential helper after those checks. The
        helper configuration remains in the job after the publishing step.
        """
        workflow = (self.root / ".github/workflows/python-version-check.yml").read_text(encoding="utf-8")
        _, job_separator, job_body = workflow.partition("\n  check:\n")
        self.assertTrue(job_separator, "the workflow must declare its writer job")
        job_config, separator, _ = job_body.partition("\n    steps:\n")
        self.assertTrue(separator, "the writer job must declare steps")
        self.assertNotIn("GH_TOKEN", job_config)
        self.assertNotIn("secrets.BOT_TOKEN", job_config)
        steps = [step for step in workflow.split("\n      - ") if step.startswith("name: ")]

        checkout = next((step for step in steps if step.startswith("name: Check out the repository")), None)
        self.assertIsNotNone(checkout)
        assert checkout is not None
        self.assertIn("persist-credentials: false", checkout)

        token_bearing = [step for step in steps if "GH_TOKEN" in step or "secrets.BOT_TOKEN" in step]
        self.assertEqual(
            [step.splitlines()[0] for step in token_bearing],
            ["name: Open a pull request", "name: Push the branch and link a manual pull request"],
            "write credentials must be limited to the PR action and fallback publisher",
        )

        for marker in (
            "python3 scripts/python_version_check.py",
            "uses: ./.github/actions/ci-checks",
            "name: Run the full CI checks on the proposed version",
            "name: Run the real sync on the CURRENT version",
            "name: Run the real sync on the PROPOSED version",
        ):
            step = next((item for item in steps if marker in item), None)
            self.assertIsNotNone(step, f"expected workflow step containing {marker!r}")
            assert step is not None
            self.assertNotIn("GH_TOKEN", step)
            self.assertNotIn("secrets.BOT_TOKEN", step)

        action = self.shared_ci_action()
        self.assertNotIn("GH_TOKEN", action)
        self.assertNotIn("secrets.", action)
        self.assertNotIn("github.token", action)

        fallback = next(
            (step for step in steps if step.startswith("name: Push the branch and link a manual pull request")), None
        )
        self.assertIsNotNone(fallback)
        assert fallback is not None
        self.assertIn("GH_TOKEN: ${{ secrets.BOT_TOKEN || github.token }}", fallback)
        self.assertIn("gh auth setup-git --hostname github.com", fallback)
        self.assertLess(fallback.index("gh auth setup-git"), fallback.index("git push"))
        for name in (
            "name: Run the full CI checks on the proposed version",
            "name: Run the real sync on the CURRENT version",
            "name: Run the real sync on the PROPOSED version",
        ):
            step_index = next((index for index, step in enumerate(steps) if step.startswith(name)), None)
            self.assertIsNotNone(step_index, f"expected workflow step {name!r}")
            assert step_index is not None
            self.assertLess(step_index, steps.index(fallback), f"{name} must finish before Git auth is configured")

    def test_a_new_job_cannot_inherit_a_write_token(self):
        """Workflow-level permissions default to empty; jobs opt in individually.

        A workflow-level ``contents: read`` would be silently inherited by any
        future job, and calling that "read-only" is misleading: the token still
        exists. ``permissions: {}`` makes every
        job's grants explicit. The checks job requests read access; the sync job
        requests the write permissions needed for publishing.
        """
        self.assertNotIn("permissions: write-all", self.workflow)
        jobs = self.jobs()
        self.assertNotIn("contents: write", jobs["checks"])
        self.assertIn("contents: write", jobs["sync"])
        self.assertIn("pull-requests: write", jobs["sync"])
        # Every job still declares its own permissions block.
        for name, block in jobs.items():
            self.assertIn("permissions:", block, f"the {name} job inherits the default token")

    def test_the_checks_job_fetches_a_one_commit_shallow_checkout(self):
        """Fetch the working tree without the full Git history."""
        checks = self.jobs()["checks"]
        self.assertIn("fetch-depth: 1", checks)
        self.assertNotIn("fetch-depth: 0", checks)  # 0 means the entire history.

    def test_a_noop_or_direct_commit_closes_a_stale_bot_pull_request(self):
        """A no-op or direct commit makes any previously opened bot PR stale.

        Merging it later could undo a manual fix or newer upstream state. The
        cleanup must not fire on a dry run, and must not turn a clean sync red
        if the token cannot manage pull requests. Check both the exact gate and
        the command that finds and closes the stale request.
        """
        steps = self.workflow.split("\n      - ")
        block = next((step for step in steps if step.startswith("name: Close a stale bot pull request")), None)
        self.assertIsNotNone(block, "the workflow must close a stale bot pull request")
        assert block is not None  # Keep the narrowed value explicit for type checkers.
        condition = next(line.strip() for line in block.splitlines() if line.strip().startswith("if:"))
        self.assertIn("steps.sync.outcome == 'success'", condition)
        self.assertIn("env.DRY_RUN_INPUT != 'true'", condition)
        self.assertIn(
            "(steps.sync.outputs.changed != 'true' || "
            "(env.MODE == 'commit' && steps.direct_commit.outcome == 'success'))",
            condition,
        )
        self.assertIn("continue-on-error: true", block)
        self.assertIn('gh pr list --repo "$REPOSITORY" --head "$BOT_BRANCH" --state open', block)

        commit_step = next(step for step in steps if step.startswith("name: Commit directly"))
        self.assertIn("id: direct_commit", commit_step)
        close_command = "\n".join(line for line in block.splitlines() if "gh pr close" in line or "--comment" in line)
        self.assertIn("gh pr close", close_command)
        self.assertIn("--repo", close_command)
        self.assertIn("--comment", close_command)
        self.assertIn("superseded", close_command)

    def test_both_jobs_read_the_same_single_python_version(self):
        """Keep the checks and sync jobs on the same supported Python series.

        The project minimum is Python 3.14. A single workflow-level pin keeps
        the read-only checks and write-capable sync on the same Python series
        while allowing patch releases within that series. Separate runners may
        still select different cached patches.
        """
        version = self.python_version()
        # Pin major.minor only so setup-python can select a later patch without
        # changing this line; its cache-first default may not select the newest.
        self.assertRegex(version, r"^3\.\d+$", "pin the series, never the patch")
        self.assertGreaterEqual(
            tuple(map(int, version.split("."))),
            (3, 14),
            "the bot requires Python 3.14 or newer",
        )

        for name in ("checks", "sync"):
            with self.subTest(job=name):
                job = self.jobs()[name]
                self.assertIn("python-version: ${{ env.PYTHON_VERSION }}", job)
                # A literal version in a job is the drift this test exists to stop.
                self.assertNotRegex(job, r'python-version:\s*"3\.\d', f"{name} pins its own Python version")
                self.assertNotIn("matrix:", job)

        # pyproject.toml is an optional input to the monthly checker; preserve
        # that boundary when running the sync workflow tests in isolation.
        if checker is not None and checker.DEFAULT_PYPROJECT.is_file():
            config = tomllib.loads(checker.DEFAULT_PYPROJECT.read_text(encoding="utf-8"))
            ruff_target = config["tool"]["ruff"]["target-version"]
            self.assertIsInstance(ruff_target, str)
            self.assertRegex(ruff_target, r"^py3\d+$", "Ruff's target must be an explicit Python series")
            ruff_series = f"{ruff_target[2]}.{ruff_target[3:]}"
            self.assertLessEqual(
                tuple(map(int, ruff_series.split("."))),
                tuple(map(int, version.split("."))),
                "Ruff must not emit syntax newer than the bot runtime",
            )

    def test_the_suite_does_not_inherit_the_runners_output_file(self):
        """Verify that importing the test helpers removes ``GITHUB_OUTPUT``.

        The environment guard runs during import. A child process sets the
        variable before importing ``test_sources`` (which imports ``_support``),
        confirming the guard without changing the parent test runner's environment.
        """
        code = (
            "import os, sys;"
            "os.environ['GITHUB_OUTPUT']='must-not-survive-the-import';"
            f"sys.path.insert(0, {str(Path(__file__).resolve().parent)!r});"
            "import test_sources;"  # Import test_sources to load the shared environment guard without running tests.
            "print(os.environ.get('GITHUB_OUTPUT', '<popped>'))"
        )
        result = subprocess.run(
            [sys.executable, "-c", code], capture_output=True, text=True, encoding="utf-8", timeout=180
        )
        self.assertEqual(result.stdout.strip(), "<popped>", result.stderr[-500:])

    def test_the_shared_action_installs_pinned_tools_without_inline_pins(self):
        """Install CI tools from the pyproject.toml group, not inline action pins."""
        action = self.shared_ci_action()
        self.assertIn("--group ci", action)
        for tool in ("ruff", "mypy", "bandit", "coverage", "vulture"):
            self.assertNotRegex(action, rf'"{tool}==[^"]*"', f"{tool} is also pinned inline")

    def test_the_shared_action_raises_pip_before_installing_a_dependency_group(self):
        """``--group`` arrives in pip 25.1; setup-python can ship an older pip.

        Without the upgrade, an older pip fails with "no such option: --group"
        instead of reporting why the required install option is unavailable.
        """
        install = self.shared_ci_action().split("--group ci", 1)[0]
        self.assertIn('--upgrade "pip>=25.1"', install)

    def test_checks_run_for_all_events_and_only_pull_requests_run_no_sync(self):
        jobs = self.jobs()
        self.assertNotIn("if: github.event_name == 'pull_request'", jobs["checks"])
        self.assertIn("if: github.event_name != 'pull_request'", jobs["sync"])
        self.assertIn("needs: checks", jobs["sync"])
        pull_request = self.workflow.split("  pull_request:\n", 1)[1].split("\npermissions:", 1)[0]
        for watched in ("scripts/**", "tests/**", ".github/workflows/**", ".github/actions/**"):
            self.assertIn(f'      - "{watched}"', pull_request)

    def test_default_branch_push_trigger_matches_only_the_two_data_paths(self):
        """One default-branch push event covers both files without watching the rest of the repo."""
        self.assertEqual(self.workflow.count("\n  push:\n"), 1, "there must be one push event, not one per file")
        push = self.workflow.split("\n  push:\n", 1)[1].split("\n  workflow_dispatch:\n", 1)[0]
        branches = push.split("    branches:\n", 1)[1].split("    paths:\n", 1)[0]
        paths = push.split("    paths:\n", 1)[1]
        self.assertEqual(re.findall(r"^      - ([^\s]+)$", branches, flags=re.MULTILINE), ["master"])
        patterns = re.findall(r'^      - "([^"]+)"$', paths, flags=re.MULTILINE)
        self.assertEqual(
            patterns,
            ["playerlist.garou3299.json", "snapshot/playerlist.vorobey-hackerpolice.json"],
        )

    def guard_step(self) -> str:
        """The step that pauses syncing and files the snapshot review."""
        sync = self.jobs()["sync"]
        step = next(
            (part for part in sync.split("\n      - ") if part.startswith("name: Stop for review when the snapshot")),
            None,
        )
        self.assertIsNotNone(step, "pushes need a guard against using an edited snapshot as the demotion baseline")
        assert step is not None
        return step

    def history_helper(self) -> str:
        """The body of the guard's snapshot-history reader."""
        guard = self.guard_step()
        return guard.split("snapshot_history_state() {", 1)[1].split(chr(10) + "          }", 1)[0]

    def review_step(self) -> str:
        """The step that acts on a maintainer's review command."""
        sync = self.jobs()["sync"]
        step = next(
            (part for part in sync.split("\n      - ") if part.startswith(f"name: {self.REVIEW_STEP_NAME}")),
            None,
        )
        self.assertIsNotNone(step, "the review issue needs a step that applies /restore and /approve")
        assert step is not None
        return step

    #: One ``python3 scripts/snapshot_review.py`` call with the flags it passes.
    ReviewCall = namedtuple("ReviewCall", ["line_index", "command", "flags"])

    def snapshot_review_calls(self) -> list[ReviewCall]:
        """Pair each helper call in the workflow with the flags on its own line-run.

        A call continues onto the next line only when the previous line ends with
        a backslash, so flags from a later ``gh`` command cannot be blamed on an
        earlier helper call.
        """
        calls: list[WorkflowContractTests.ReviewCall] = []
        lines = self.workflow.splitlines()
        for index, line in enumerate(lines):
            match = re.search(r"python3 scripts/snapshot_review\.py ([a-z-]+)", line)
            if match is None:
                continue
            chunk = line
            cursor = index
            while chunk.rstrip().endswith("\\") and cursor + 1 < len(lines):
                cursor += 1
                chunk += "\n" + lines[cursor]
            calls.append(self.ReviewCall(index, match.group(1), re.findall(r"--[a-z][a-z-]*", chunk)))
        return calls

    def test_snapshot_review_subcommands_and_flags_are_real(self):
        """The workflow may only call the helper's documented contract.

        A renamed subcommand or a dropped flag would leave the review flow half
        wired: the step would fail at run time, long after these tests passed.
        """
        parser = snapshot_review.build_parser()
        subparsers = next(action for action in parser._actions if isinstance(action, argparse._SubParsersAction))
        commands = set(subparsers.choices)
        invocations = re.findall(r"python3 scripts/snapshot_review\.py ([a-z-]+)", self.workflow)
        self.assertTrue(invocations, "the workflow never calls the snapshot-review helper")
        self.assertEqual(set(invocations) - commands, set(), "the workflow calls a helper command that does not exist")
        for name in sorted(commands):
            self.assertIn(
                f"snapshot_review.py {name}",
                self.workflow,
                f"{name} exists but no workflow step spends it",
            )
        for call in self.snapshot_review_calls():
            declared = {
                option for action in subparsers.choices[call.command]._actions for option in action.option_strings
            }
            self.assertEqual(
                set(call.flags) - declared,
                set(),
                f"line {call.line_index}: {call.command} is called with an option it does not declare: "
                f"{sorted(set(call.flags) - declared)}",
            )

    def test_repository_data_symlinks_are_rejected_before_sync(self):
        """The write-capable job must not follow repository-controlled links."""
        sync = self.jobs()["sync"]
        step = next(
            (
                part
                for part in sync.split("\n      - ")
                if part.startswith("name: Reject symlinked repository data paths")
            ),
            None,
        )
        self.assertIsNotNone(step, "the sync needs a repository-path symlink boundary before it reads data")
        assert step is not None
        self.assertLess(
            sync.index("Reject symlinked repository data paths"), sync.index("Stop for review when the snapshot")
        )
        script = textwrap.dedent(step.split("        run: |\n", 1)[1])

        for kind in ("regular", "database-link", "parent-link", "inside-link"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                workspace = root / "workspace"
                outside = root / "outside"
                (workspace / "snapshot").mkdir(parents=True)
                outside.mkdir()
                database = workspace / "playerlist.garou3299.json"
                snapshot = workspace / "snapshot/playerlist.vorobey-hackerpolice.json"
                database.write_text("database\n", encoding="utf-8")
                snapshot.write_text("snapshot\n", encoding="utf-8")
                if kind == "database-link":
                    target = outside / "database.json"
                    target.write_text("outside\n", encoding="utf-8")
                    database.unlink()
                    database.symlink_to(target)
                elif kind == "inside-link":
                    target = workspace / "actual-database.json"
                    target.write_text("inside\n", encoding="utf-8")
                    database.unlink()
                    database.symlink_to(target)
                elif kind == "parent-link":
                    snapshot.unlink()
                    (workspace / "snapshot").rmdir()
                    (workspace / "snapshot").symlink_to(outside, target_is_directory=True)
                env = {
                    **os.environ,
                    "GITHUB_WORKSPACE": str(workspace),
                    "DATABASE": "playerlist.garou3299.json",
                    "SNAPSHOT": "snapshot/playerlist.vorobey-hackerpolice.json",
                }
                result = subprocess.run(
                    ["bash", "-c", script],
                    cwd=workspace,
                    env=env,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    timeout=30,
                )
                if kind == "regular":
                    self.assertEqual(result.returncode, 0, result.stderr)
                else:
                    self.assertNotEqual(result.returncode, 0, f"{kind} was not rejected")

    def test_a_human_snapshot_edit_pauses_files_a_review_and_closes_the_bot_pull_request(self):
        """A maintainer edit stops the sync before the baseline is used.

        The guard must run ahead of the sync script so the edited snapshot can
        never drive a demotion, and it must fail the run: a silent success would
        read as a completed sync.
        """
        sync = self.jobs()["sync"]
        step = self.guard_step()
        self.assertIn("if: github.event_name != 'issue_comment'", step)
        self.assertIn("PUSH_BEFORE: ${{ github.event.before }}", step)
        self.assertIn("PUSH_AFTER: ${{ github.sha }}", step)
        self.assertIn("gh auth setup-git --hostname github.com", step)
        changed_branch = step.index('elif [[ "$changed" == "true" && "$GITHUB_EVENT_NAME" == "push" ]]; then')
        self.assertLess(
            step.index("gh auth setup-git"),
            step.index("if ! history=$(snapshot_history_state)", changed_branch),
        )
        self.assertIn('git diff --quiet "$PUSH_BEFORE" "$PUSH_AFTER" -- "$SNAPSHOT"', step)
        self.assertIn('git diff --quiet "$PUSH_AFTER" HEAD -- "$SNAPSHOT"', step)
        self.assertIn("Could not verify the checked-out snapshot", step)
        self.assertIn("Could not fetch the history of this push", step)
        # The issue is filed from the helper's single title constant, then kept
        # current instead of stacking duplicates.
        self.assertIn("python3 scripts/snapshot_review.py issue-title", step)
        self.assertIn('gh issue create --repo "$REPOSITORY" --title "$issue_title"', step)
        self.assertIn('gh issue edit "$issue_number" --repo "$REPOSITORY"', step)
        self.assertIn("python3 scripts/snapshot_review.py compare", step)
        self.assertIn('--origin "$origin"', step)
        # The filed issue has to name the file and say syncing stopped, so a
        # notification is actionable on its own.
        self.assertIn('--snapshot "$SNAPSHOT"', step)
        self.assertIn('--restore-sha "$restore_sha"', step)
        self.assertIn('--latest-sha "$latest_sha"', step)
        # A bot pull request built on the replaced baseline may be unsafe to merge.
        self.assertIn('gh pr list --repo "$REPOSITORY" --head "$BOT_BRANCH" --state open', step)
        self.assertIn('gh pr close "$number" --repo "$REPOSITORY"', step)
        self.assertIn("do not merge it", step)
        self.assertIn('>> "$GITHUB_STEP_SUMMARY"', step)
        self.assertIn("exit 1", step, "an unreviewed snapshot must halt this sync")
        self.assertLess(
            sync.index("Stop for review when the snapshot"),
            sync.index("python3 scripts/sync_vorobey_hackerpolice.py"),
            "the guard must fail before the sync can use the changed baseline",
        )
        self.assertLess(
            sync.index("name: Set up Python"),
            sync.index("Stop for review when the snapshot"),
            "the guard calls the helper, so Python must be ready first",
        )

    def test_an_open_review_pauses_every_run_not_only_the_editing_push(self):
        """A scheduled or dispatched run must not use a snapshot under review.

        Pausing only the push that carried the edit would let the next scheduled
        run consume it the following day, so the guard reads the open review
        issue for every event except the command run itself.
        """
        step = self.guard_step()
        self.assertIn('list_review_issues open "$RUNNER_TEMP/review-issues.json"', step)
        self.assertIn("gh api --paginate", step)
        self.assertIn("python3 scripts/snapshot_review.py select-issue", step)
        self.assertIn("python3 scripts/snapshot_review.py parse-marker", step)
        self.assertIn("The snapshot needs no review.", step)

    def test_the_guard_distinguishes_a_bot_update_from_an_unverifiable_change(self):
        """The bot's own snapshot writes are not maintainer edits.

        A commit-mode sync or a merged bot pull request changes the snapshot on
        the default branch; flagging that would stop every publication. When the
        origin cannot be established, the issue must say it cannot verify the
        change rather than claim a human made it.
        """
        step = self.guard_step()
        self.assertIn("python3 scripts/snapshot_review.py classify-push", step)
        self.assertIn("The snapshot changed in a verified bot update; no review needed.", step)
        self.assertIn("merged_bot_pull_matches_head", step)
        self.assertIn("can't verify this change", step)
        self.assertIn("unverifiable", step)

    def test_bot_push_origin_requires_server_side_commit_identity(self):
        """A forged Git author cannot take the verified-bot early exit."""
        guard = self.guard_step()
        function = (
            "push_origin() {" + guard.split("push_origin() {", 1)[1].split("\n          }", 1)[0] + "\n          }"
        )
        evidence = json.dumps(
            {
                "commits": 1,
                "merges_touching": 0,
                "touching": [
                    {
                        "sha": "c" * 40,
                        "name": snapshot_review.BOT_AUTHOR_NAME,
                        "email": snapshot_review.BOT_AUTHOR_EMAIL,
                    }
                ],
            }
        )
        with tempfile.TemporaryDirectory() as temporary:
            for server_status, expected in ((0, "bot"), (1, "unverifiable")):
                with self.subTest(server_status=server_status):
                    runner = Path(temporary) / str(server_status)
                    runner.mkdir()
                    result = runner / "result"
                    script = f"""
{function}
push_reason_file="$RUNNER_TEMP/push-origin-reason"
push_verified=true
PUSH_BEFORE="$BEFORE"
PUSH_AFTER="$AFTER"
merged_bot_pull_matches_head() {{ return 1; }}
github_evidence_is_verified_bot() {{ return "$SERVER_STATUS"; }}
python3() {{
  case " $* " in
    *" git-evidence "*) printf '%s\\n' "$EVIDENCE" ;;
    *" classify-push "*) printf 'origin=bot\\n' ;;
    *) command "$REAL_PYTHON" "$@" ;;
  esac
}}
field() {{ printf '%s\\n' "$1" | sed -n "s/^$2=//p" | head -n 1; }}
origin=$(push_origin)
printf '%s\\n' "$origin" > "$RESULT"
"""
                    env = {
                        **os.environ,
                        "BEFORE": "a" * 40,
                        "AFTER": "b" * 40,
                        "EVIDENCE": evidence,
                        "REAL_PYTHON": sys.executable,
                        "RESULT": str(result),
                        "RUNNER_TEMP": str(runner),
                        "SERVER_STATUS": str(server_status),
                        "REPOSITORY": "example/repo",
                        "SNAPSHOT": "snapshot/playerlist.vorobey-hackerpolice.json",
                    }
                    completed = subprocess.run(
                        ["bash", "-c", script],
                        cwd=self.root,
                        env=env,
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        timeout=30,
                    )
                    self.assertEqual(completed.returncode, 0, completed.stderr)
                    self.assertEqual(result.read_text(encoding="utf-8").strip(), expected)

    def test_changed_push_checks_snapshot_ancestry_before_a_bot_exit(self):
        guard = self.guard_step()
        changed = guard.split('elif [[ "$changed" == "true" && "$GITHUB_EVENT_NAME" == "push" ]]; then', 1)[1]
        changed = changed.split("\n          else\n", 1)[0]
        self.assertIn("snapshot_history_state", changed)
        self.assertIn("snapshot_ancestry_state", guard)
        self.assertIn("accepted_review_sha", guard)
        self.assertNotIn("origin=$(push_origin)", changed)

    def test_ancestry_walk_requires_server_identity_for_every_commit(self):
        guard = self.guard_step()
        self.assertIn("github_commit_identity", guard)
        self.assertIn("github_commit_is_verified_bot", guard)
        self.assertIn("merges_touching", guard)
        self.assertIn("--max-count=101", guard)
        self.assertIn('field "$marked" resolved', guard)

    def test_ancestry_walk_rejects_a_later_bot_commit_after_a_human_edit(self):
        """A later bot push cannot hide an earlier unreviewed snapshot edit."""
        guard = self.guard_step()

        def extract(name: str) -> str:
            start = guard.index(f"          {name}() {{")
            end = guard.index("\n          }", start) + len("\n          }")
            return guard[start:end]

        ancestry = extract("snapshot_ancestry_state")
        absent = extract("restore_snapshot_absent")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            repo = root / "repo"
            repo.mkdir()
            subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.email", "test@example.invalid"], cwd=repo, check=True)
            (repo / "snapshot.json").write_text('{"players": []}\\n', encoding="utf-8")
            subprocess.run(["git", "add", "snapshot.json"], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-qm", "base"], cwd=repo, check=True)
            base = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True, encoding="utf-8").strip()

            def commit(message: str, content: str) -> str:
                (repo / "snapshot.json").write_text(content, encoding="utf-8")
                subprocess.run(["git", "add", "snapshot.json"], cwd=repo, check=True)
                subprocess.run(["git", "commit", "-qm", message], cwd=repo, check=True)
                return subprocess.check_output(
                    ["git", "rev-parse", "HEAD"], cwd=repo, text=True, encoding="utf-8"
                ).strip()

            human = commit("human", '{"players": [{"steamid": "[U:1:1]"}]}\\n')
            bot = commit("bot", '{"players": [{"steamid": "[U:1:2]"}]}\\n')
            script = f"""
set -euo pipefail
sha_pattern='^([0-9a-f]{{40}}|[0-9a-f]{{64}})$'
SNAPSHOT=snapshot.json
RUNNER_TEMP={root / "runner"}
mkdir -p "$RUNNER_TEMP"
git() {{ if [[ "$1" == fetch ]]; then return 0; fi; command git "$@"; }}
github_commit_identity() {{
  if [[ "$1" == "$BOT_SHA" ]]; then printf 'bot\\n';
  elif [[ "$1" == "$HUMAN_SHA" ]]; then printf 'human\\n';
  else printf 'bot\\n'; fi
}}
merged_bot_pull_matches_head() {{ return 1; }}
{absent}
{ancestry}
printf 'later-bot='; snapshot_ancestry_state '' HEAD
printf 'approved-ancestor='; snapshot_ancestry_state "$HUMAN_SHA" HEAD
"""
            result = subprocess.run(
                ["bash", "-c", script],
                cwd=repo,
                env={**os.environ, "BOT_SHA": bot, "HUMAN_SHA": human},
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=30,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            later, approved = result.stdout.splitlines()
            later_fields = later.removeprefix("later-bot=").split("\t")
            approved_fields = approved.removeprefix("approved-ancestor=").split("\t")
            self.assertEqual(later_fields[0], "human")
            self.assertEqual(later_fields[1], bot)
            self.assertEqual(later_fields[2], base, "the review must restore before the human edit")
            self.assertEqual(approved_fields, ["accounted", bot, human])

    def test_ancestry_walk_rejects_unknown_identity_on_a_verified_merge(self):
        """A PR relation does not erase the need to identify a merge commit."""
        guard = self.guard_step()

        def extract(name: str) -> str:
            start = guard.index(f"          {name}() {{")
            end = guard.index("\n          }", start) + len("\n          }")
            return guard[start:end]

        ancestry = extract("snapshot_ancestry_state")
        absent = extract("restore_snapshot_absent")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            repo = root / "repo"
            repo.mkdir()

            def git(*args: str) -> str:
                result = subprocess.run(
                    ["git", *args],
                    cwd=repo,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    timeout=30,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                return result.stdout.strip()

            git("init", "-q")
            git("config", "user.name", "Test")
            git("config", "user.email", "test@example.invalid")
            (repo / "snapshot.json").write_text('{"players": []}\\n', encoding="utf-8")
            git("add", "snapshot.json")
            git("commit", "-qm", "base")
            base = git("rev-parse", "HEAD")
            (repo / "accepted").write_text("accepted\\n", encoding="utf-8")
            git("add", "accepted")
            git("commit", "-qm", "accepted")
            accepted = git("rev-parse", "HEAD")
            git("checkout", "-qb", "side", base)
            (repo / "snapshot.json").write_text('{"players": [{"steamid": "[U:1:2]"}]}\\n', encoding="utf-8")
            git("add", "snapshot.json")
            git("commit", "-qm", "side")
            side = git("rev-parse", "HEAD")
            git("checkout", "-q", "master")
            (repo / "main").write_text("main\\n", encoding="utf-8")
            git("add", "main")
            git("commit", "-qm", "main")
            git("merge", "--no-ff", "side", "-m", "merge")
            merge = git("rev-parse", "HEAD")
            script = f"""
set -euo pipefail
sha_pattern='^([0-9a-f]{{40}}|[0-9a-f]{{64}})$'
SNAPSHOT=snapshot.json
RUNNER_TEMP={root / "runner"}
mkdir -p "$RUNNER_TEMP"
git() {{ if [[ "$1" == fetch ]]; then return 0; fi; command git "$@"; }}
github_commit_identity() {{
  case "$1" in
    "$MERGE_SHA") printf '%s\\n' "$MERGE_IDENTITY" ;;
    "$SIDE_SHA") printf '%s\\n' "$SIDE_IDENTITY" ;;
    *) printf 'bot\\n' ;;
  esac
}}
merged_bot_pull_matches_head() {{ [[ "$VERIFIED_MERGE" == true ]]; }}
{absent}
{ancestry}
snapshot_ancestry_state "$ACCEPTED_SHA" HEAD
"""
            cases = (
                ("human", "human", True, "human"),
                ("bot", "human", True, "accounted"),
                ("bot", "unverifiable", True, "unverifiable"),
                ("bot", "bot", False, "unverifiable"),
            )
            for side_identity, merge_identity, verified, expected in cases:
                with self.subTest(
                    side_identity=side_identity,
                    merge_identity=merge_identity,
                    verified=verified,
                ):
                    result = subprocess.run(
                        ["bash", "-c", script],
                        cwd=repo,
                        env={
                            **os.environ,
                            "ACCEPTED_SHA": accepted,
                            "MERGE_SHA": merge,
                            "SIDE_SHA": side,
                            "MERGE_IDENTITY": merge_identity,
                            "SIDE_IDENTITY": side_identity,
                            "VERIFIED_MERGE": str(verified).lower(),
                        },
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        timeout=30,
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)
                    fields = result.stdout.strip().split("\t")
                    self.assertEqual(fields[0], expected)
                    if expected == "accounted":
                        self.assertEqual(fields[2], accepted)

    def test_server_identity_helper_distinguishes_human_and_unknown(self):
        guard = self.guard_step()
        start = guard.index("          github_commit_identity() {")
        end = guard.index("\n          }", start) + len("\n          }")
        identity = guard[start:end]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            binary = root / "bin"
            binary.mkdir()
            shas = {name: name * 40 for name in "abc"}
            responses = {
                shas["a"]: {
                    "sha": shas["a"],
                    "author_login": "github-actions[bot]",
                    "author_type": "Bot",
                    "committer_login": "github-actions[bot]",
                    "committer_type": "Bot",
                },
                shas["b"]: {
                    "sha": shas["b"],
                    "author_login": "owner",
                    "author_type": "User",
                    "committer_login": "github-actions[bot]",
                    "committer_type": "Bot",
                },
                shas["c"]: {"sha": shas["c"], "author_login": "", "author_type": ""},
            }
            fake_gh = binary / "gh"
            fake_gh.write_text(
                "#!/usr/bin/env python3\n"
                "import json, sys\n"
                "url = next(arg for arg in sys.argv if '/commits/' in arg)\n"
                "sha = url.rsplit('/', 1)[-1]\n"
                f"responses = {responses!r}\n"
                "if sha not in responses:\n"
                "    sys.exit(1)\n"
                "print(json.dumps(responses[sha]))\n",
                encoding="utf-8",
            )
            fake_gh.chmod(0o755)
            script = f"""
set -euo pipefail
sha_pattern='^([0-9a-f]{{40}}|[0-9a-f]{{64}})$'
REPOSITORY=example/repo
RUNNER_TEMP={root}
{identity}
printf 'bot='; github_commit_identity {shas["a"]}
printf 'human='; github_commit_identity {shas["b"]}
printf 'missing='; github_commit_identity {shas["c"]}
printf 'failure='; github_commit_identity {"d" * 40}
"""
            result = subprocess.run(
                ["bash", "-c", script],
                env={**os.environ, "PATH": f"{binary}{os.pathsep}{os.environ['PATH']}"},
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=30,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(
                result.stdout.splitlines(),
                ["bot=bot", "human=human", "missing=unverifiable", "failure=unverifiable"],
            )

    def test_accepted_review_requires_a_verified_resolution(self):
        guard = self.guard_step()
        start = guard.index("          accepted_review_sha() {")
        end = guard.index("\n          }", start) + len("\n          }")
        helper = guard[start:end]
        self.assertIn('fetch_verified_review_body "$number" "$issue_title" CLOSED', helper)
        self.assertIn('--body-file "$RUNNER_TEMP/accepted-issue-body-verified.md"', helper)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "closed-issues.json").write_text("[]", encoding="utf-8")
            (root / "closed-timelines").mkdir()
            script = f"""
set -euo pipefail
sha_pattern='^([0-9a-f]{{40}}|[0-9a-f]{{64}})$'
RUNNER_TEMP={root}
issue_title='Snapshot changed — review required'
fetch_verified_review_body() {{ [[ "${{VERIFY_FAIL:-0}}" != "1" ]]; }}
fetch_review_timelines() {{ return 0; }}
field() {{ printf '%s\\n' "$1" | sed -n "s/^$2=//p" | head -n 1; }}
python3() {{
  case " $* " in
    *" select-issue "*) printf 'found=%s\\nissue_number=42\\n' "$FOUND" ;;
    *" parse-marker "*) printf 'latest_sha=%s\\nresolved=%s\\n' "$LATEST" "$RESOLUTION" ;;
    *) return 2 ;;
  esac
}}
{helper}
accepted_review_sha
"""

            def run(
                found: str, resolution: str, latest: str, verify_fail: str = "0"
            ) -> subprocess.CompletedProcess[str]:
                return subprocess.run(
                    ["bash", "-c", script],
                    env={
                        **os.environ,
                        "FOUND": found,
                        "RESOLUTION": resolution,
                        "LATEST": latest,
                        "VERIFY_FAIL": verify_fail,
                    },
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    timeout=30,
                )

            empty = run("false", "", "")
            self.assertEqual(empty.returncode, 0, empty.stderr)
            self.assertEqual(empty.stdout, "\n")
            valid = run("true", "approved", "b" * 40)
            self.assertEqual(valid.returncode, 0, valid.stderr)
            self.assertEqual(valid.stdout, "b" * 40 + "\n")
            failed_verification = run("true", "approved", "b" * 40, verify_fail="1")
            self.assertNotEqual(failed_verification.returncode, 0)
            for found, resolution, latest in (
                ("garbage", "approved", "b" * 40),
                ("true", "", "b" * 40),
                ("true", "approved", "not-a-sha"),
            ):
                with self.subTest(found=found, resolution=resolution, latest=latest):
                    result = run(found, resolution, latest)
                    self.assertNotEqual(result.returncode, 0)

    def test_history_bot_origin_requires_server_side_commit_identity(self):
        """The scheduled history path must not trust a forged Git author either."""
        helper = self.history_helper()
        self.assertIn('github_commit_is_verified_bot "$history_after"', helper)

    def test_an_exact_manual_restore_resolves_the_review_without_a_command(self):
        """Undoing the edit by hand is a decision, so act on it instead of asking.

        Matching the restore point byte for byte means the baseline the bot
        accepted is back: comment, close the issue, and let this run sync.
        """
        step = self.guard_step()
        self.assertIn("python3 scripts/snapshot_review.py check-manual-restore", step)
        self.assertIn("render-resolution-comment", step)
        self.assertIn("--decision undone", step)
        self.assertIn('gh issue comment "$issue_number" --repo "$REPOSITORY"', step)
        self.assertIn('gh issue close "$issue_number" --repo "$REPOSITORY"', step)
        self.assertIn("This run continues with a fresh sync.", step)

    def test_a_review_command_restores_only_the_snapshot_and_offers_a_pull_request_when_blocked(self):
        """`/restore` rewrites one file and must survive branch protection.

        The database is the maintainer's to edit, so a restore never touches it.
        When a direct write to the default branch is refused, the same commit is
        offered as a pull request and the bot stays paused until it is merged.
        """
        step = self.review_step()
        self.assertIn('python3 scripts/snapshot_git.py --revision "$restore_sha" --snapshot "$SNAPSHOT"', step)
        self.assertIn('--output "$SNAPSHOT"', step)
        self.assertNotIn('cp -- "$RUNNER_TEMP/restore-snapshot.json" "$SNAPSHOT"', step)
        self.assertIn('git add -- "$SNAPSHOT"', step)
        self.assertNotIn('"$DATABASE"', step, "a snapshot restore must not rewrite the database")
        self.assertIn('git push origin "HEAD:$BASE_BRANCH"', step)
        # A stale restore branch may be replaced, but only against a fetched ref:
        # an empty lease requires the branch to be absent.
        self.assertIn("+refs/heads/$RESTORE_BRANCH:refs/remotes/origin/$RESTORE_BRANCH", step)
        self.assertIn('git push --force-with-lease="refs/heads/$RESTORE_BRANCH:$expected"', step)
        self.assertIn('gh pr create --repo "$REPOSITORY" --base "$BASE_BRANCH" --head "$RESTORE_BRANCH"', step)
        self.assertIn('reply restore_pr "" "$pr_url"', step)
        self.assertIn("resolve_and_close restored", step)
        self.assertIn("render-resolution-comment", step)
        self.assertIn("render-comment --kind restore_body", step)
        self.assertIn('gh issue close "$ISSUE_NUMBER" --repo "$REPOSITORY"', step)
        self.assertLess(step.index("gh auth setup-git"), step.index("git push"))

    def test_a_review_command_rechecks_the_snapshot_before_acting(self):
        """/restore and /approve never act on an outdated version.

        The step compares the default branch as it is now with the version the
        issue describes, so an edit that landed after the issue was filed blocks
        the command instead of being silently accepted or reverted.
        """
        step = self.review_step()
        self.assertIn("python3 scripts/snapshot_review.py parse-command", step)
        self.assertIn('--comment-body-file "$RUNNER_TEMP/review-command.md"', step)
        self.assertIn('--association "$COMMENT_ASSOCIATION"', step)
        self.assertIn('--author "$COMMENT_AUTHOR"', step)
        self.assertIn('--current "$SNAPSHOT"', step)
        self.assertIn('--latest "$RUNNER_TEMP/issue-snapshot.json"', step)
        self.assertIn('python3 scripts/snapshot_git.py --revision "$latest_sha" --snapshot "$SNAPSHOT"', step)
        self.assertIn('--output "$RUNNER_TEMP/issue-snapshot.json"', step)
        self.assertNotIn('git show "$latest_sha:$SNAPSHOT"', step)
        for decision in ("unauthorized", "both", "stale", "not_alone", "unreadable_approve", "no_command"):
            self.assertIn(decision, step, f"the workflow ignores the {decision} decision")
        self.assertIn(
            'if [[ "$decision" != "no_command" ]]; then',
            step,
            "only a comment that names no command may stay silent",
        )
        self.assertIn("exit 0", step, "a resolved command must not fall through into another branch")

    def test_closing_the_review_issue_by_hand_does_not_unpause_the_bot(self):
        """An issue can be closed without anyone deciding anything.

        Closing is not a command, so the guard must notice a hand-closed review
        whose snapshot is still the reviewed version, reopen it, and stay paused.
        Without this, simply closing the issue would approve the edit silently and
        retire the original restore point.
        """
        guard = self.guard_step()
        self.assertIn('list_review_issues closed "$RUNNER_TEMP/closed-issues.json"', guard)
        self.assertIn("gh api --paginate", guard)
        self.assertIn("python3 scripts/snapshot_review.py select-issue --newest --unresolved-only", guard)
        self.assertIn('! review_is_moot "$closed_marked" "$RUNNER_TEMP/issue-snapshot.json"', guard)
        self.assertIn("render-comment --kind reopened", guard)
        self.assertIn('gh issue reopen "$closed_number" --repo "$REPOSITORY"', guard)
        # Failing to reopen must not let the run proceed on an unreviewed baseline.
        self.assertIn("this sync is paused", guard.split("if ! gh issue reopen", 1)[1][:400])
        # A reopened review is treated as still open for the rest of the step.
        self.assertIn("issue_found=true", guard.split("gh issue reopen", 1)[1][:600])

    def test_closed_review_lookup_failures_pause_instead_of_taking_bot_exit(self):
        """An unknown closed review is not an empty review list.

        The extracted block is the workflow's real closed-review branch. Each
        failure mode is paired with the later bot-update exit so a skipped
        failure cannot look like a successful sync. The empty-list control must
        still take that normal exit.
        """
        guard = self.guard_step()
        start = guard.index(
            '          if [[ "$issue_found" != "true" ]]; then', guard.index("Closing the review issue by hand")
        )
        end = guard.index("\n          restore_sha=", start)
        closed_block = guard[start:end]
        pagination_helper = (
            "list_review_issues() {"
            + guard.split("list_review_issues() {", 1)[1].split("\n          }", 1)[0]
            + "\n          }"
        )
        timeline_helper = (
            "fetch_review_timelines() {"
            + guard.split("fetch_review_timelines() {", 1)[1].split("\n          }", 1)[0]
            + "\n          }"
        )
        valid_list = json.dumps(
            [
                {
                    "number": 42,
                    "title": snapshot_review.ISSUE_TITLE,
                    "body": snapshot_review.render_marker("a" * 40, "b" * 40),
                    "author": snapshot_review.BOT_AUTHOR_NAME,
                    "user": {"login": snapshot_review.BOT_AUTHOR_NAME, "type": "Bot"},
                }
            ]
        )
        with tempfile.TemporaryDirectory() as temporary:
            for mode in ("list", "select", "parse", "timeline", "empty"):
                with self.subTest(mode=mode):
                    runner = Path(temporary) / mode
                    runner.mkdir()
                    result_file = runner / "result"
                    script = f"""
{pagination_helper}
{timeline_helper}
gh() {{
  if [[ "$*" == *"/timeline"* ]]; then
    if [[ "$MODE" == timeline ]]; then return 1; fi
    printf '%s\\n' "[]"
    return
  fi
  if [[ "$MODE" == list ]]; then return 1; fi
  if [[ "$MODE" == select ]]; then printf '{{}}\\n'; else printf '%s\\n' "$CLOSED_JSON"; fi
}}
python3() {{
  if [[ "$MODE" == parse && "$*" == *parse-marker* ]]; then return 2; fi
  command "$REAL_PYTHON" "$@"
}}
pause_run() {{ printf 'paused:%s\\n' "$1" >> "$RESULT"; exit 1; }}
field() {{ printf '%s\\n' "$1" | sed -n "s/^$2=//p" | head -n 1; }}
push_origin() {{ printf 'bot\\n'; }}
issue_found=false
changed=true
GITHUB_EVENT_NAME=push
{closed_block}
if [[ "$issue_found" != "true" && "$changed" == "true" ]]; then
  origin=$(push_origin)
  if [[ "$origin" == "bot" ]]; then exit 0; fi
fi
printf 'unhandled\\n' >> "$RESULT"
exit 3
"""
                    env = {
                        **os.environ,
                        "MODE": mode,
                        "CLOSED_JSON": valid_list
                        if mode in {"parse", "timeline"}
                        else ("{}" if mode == "select" else "[]"),
                        "REAL_PYTHON": sys.executable,
                        "RESULT": str(result_file),
                        "RUNNER_TEMP": str(runner),
                        "REPOSITORY": "example/repo",
                        "SNAPSHOT": "snapshot/playerlist.vorobey-hackerpolice.json",
                    }
                    result = subprocess.run(
                        ["bash", "-c", script],
                        cwd=self.root,
                        env=env,
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        timeout=30,
                    )
                    if mode == "empty":
                        self.assertEqual(result.returncode, 0, result.stderr)
                    else:
                        self.assertNotEqual(result.returncode, 0, f"{mode} failure took the bot-update exit")
                        self.assertIn("paused:", result_file.read_text(encoding="utf-8"))

    def test_review_lookup_paginates_beyond_the_old_issue_cap(self):
        """A review at position 501 must remain visible to the selector."""
        guard = self.guard_step()
        self.assertIn("list_review_issues() {", guard, "review lookups need complete pagination")
        function = (
            "list_review_issues() {"
            + guard.split("list_review_issues() {", 1)[1].split("\n          }", 1)[0]
            + "\n          }"
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            binary = root / "bin"
            binary.mkdir()
            fake_gh = binary / "gh"
            fake_gh.write_text(
                "#!/usr/bin/env python3\n"
                "import json, sys\n"
                "if '--paginate' not in sys.argv or 'per_page=100' not in ' '.join(sys.argv):\n"
                "    sys.exit(2)\n"
                "ordinary = [{'number': n, 'title': 'ordinary', 'body': ''} for n in range(1, 501)]\n"
                "review = {'number': 501, 'title': 'Snapshot changed — review required', 'body': 'pending', 'user': {'login': 'github-actions[bot]', 'type': 'Bot'}}\n"
                "print(json.dumps(ordinary[:100]))\n"
                "print(json.dumps(ordinary[100:] + [review]))\n",
                encoding="utf-8",
            )
            fake_gh.chmod(0o755)
            destination = root / "issues.json"
            env = {
                **os.environ,
                "PATH": f"{binary}{os.pathsep}{os.environ['PATH']}",
                "REPOSITORY": "example/repo",
            }
            result = subprocess.run(
                ["bash", "-c", function + '\nlist_review_issues open "$1"\n', "bash", str(destination)],
                cwd=self.root,
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=30,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            selected = subprocess.run(
                [
                    sys.executable,
                    "scripts/snapshot_review.py",
                    "select-issue",
                    "--list-file",
                    str(destination),
                    "--output",
                    str(root / "body.md"),
                ],
                cwd=self.root,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=30,
            )
            self.assertEqual(selected.returncode, 0, selected.stderr)
            self.assertIn("found=true", selected.stdout)
            self.assertIn("issue_number=501", selected.stdout)

    def test_review_discovery_rejects_renamed_bot_reviews(self):
        """An editable title cannot make a bot review disappear from discovery."""
        guard = self.guard_step()
        self.assertIn('select(.author == "github-actions[bot]")', guard)
        self.assertIn("rename: .rename", guard)
        self.assertIn("validate-review-list", guard)
        self.assertIn('fetch_review_timelines "$RUNNER_TEMP/review-issues.json"', guard)
        self.assertIn('fetch_review_timelines "$RUNNER_TEMP/closed-issues.json"', guard)

    def test_verify_body_diagnostics_do_not_pollute_captured_results(self):
        """Verifier chatter must not corrupt command-substitution results."""
        self.assertEqual(self.guard_step().count('verify-body "${verify_args[@]}" >&2'), 1)
        self.assertEqual(self.review_step().count('verify-body "${verify_args[@]}" >&2'), 1)

    def test_issue_listings_are_never_left_to_the_tool_default(self):
        """Every review lookup paginates instead of using a bounded list.

        Both review lookups depend on seeing *the* review issue, whatever else the
        repository has open. A default cap or a bounded newest-first list could
        silently read as "no review pending" after the repository grows.
        """
        guard = self.guard_step()
        self.assertEqual(guard.count("list_review_issues open"), 1)
        self.assertEqual(guard.count("list_review_issues closed"), 2)
        self.assertIn("gh api --paginate", guard)
        self.assertIn("per_page=100", guard)
        self.assertIn("author: .user.login", guard, "review listings must retain the server-provided creator")
        self.assertNotIn("gh issue list", guard)
        self.assertNotIn("--limit 500", guard)
        # Searching is deliberately avoided: a freshly filed issue may not yet appear
        # in search results, and a miss would un-pause the bot.
        self.assertNotIn("--search", guard)

    def test_text_subprocesses_use_explicit_utf8(self):
        """Keep text-mode subprocesses deterministic under encoding warnings."""
        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
        missing = []
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "run"):
                continue
            keywords = {keyword.arg: keyword.value for keyword in node.keywords}
            text = keywords.get("text")
            if not (isinstance(text, ast.Constant) and text.value is True):
                continue
            encoding = keywords.get("encoding")
            if not (
                isinstance(encoding, ast.Constant)
                and isinstance(encoding.value, str)
                and encoding.value.lower().replace("_", "-") == "utf-8"
            ):
                missing.append(node.lineno)
        self.assertEqual(missing, [], f"text-mode subprocesses need explicit UTF-8: {missing}")

    def test_an_unreadable_closed_review_reopens_instead_of_resuming(self):
        """Not knowing the state must never read as approval.

        The reopen decision used to require reading the closed issue's snapshot,
        so a hand-edit that broke the hidden marker, or a garbage-collected
        commit, stopped the reopen and the next scheduled run synced happily
        over an unreviewed edit. Skipping the reopen now takes positive proof
        that the review is moot: a recorded outcome, or a readable snapshot
        that differs from the checked-out one.
        """
        guard = self.guard_step()
        helper = guard.split("review_is_moot() {", 1)[1].split("}", 1)[0]
        self.assertIn('if [[ -n "$(field "$marked" resolved)" ]]; then', helper)
        self.assertIn('if [[ -z "$latest" ]]; then', helper)
        self.assertIn('if ! snapshot_at "$latest" "$dest"; then', helper)
        self.assertIn('rm -f "$dest"', helper)
        # cmp exit status 2 must not read as "different", so the comparison is
        # branched on the status instead of negated.
        self.assertIn('cmp -s "$dest" "$SNAPSHOT" || status=$?', helper)
        self.assertIn("1) return 0", helper)
        self.assertIn("*) return 1", helper)
        # Moot has to be a conclusion, never the default of a failed read.
        # Exactly two ways to call a review moot: a recorded outcome, and a
        # snapshot the bot can read and prove is no longer the current one.
        self.assertEqual(helper.count("return 0"), 2, "each moot path must be a positive proof")
        self.assertIn("1) return 0", helper)
        self.assertEqual(helper.count("return 1"), 4, "unreadable states must not be moot")
        # The reopen itself must stay gated on that one proof.
        self.assertIn('! review_is_moot "$closed_marked"', guard)
        self.assertIn("gh issue reopen", guard)

    def test_approval_does_not_need_the_restore_point(self):
        """A review with no restore point must still be resolvable.

        The issue body offers /approve when the earlier snapshot cannot be
        identified. Gating every command on the restore point made such a
        review unresolvable: the bot stayed paused with no way to accept the
        file. Approval needs only the version the issue describes, so the
        restore point is checked where it is used, in the restore branch.
        """
        review = self.review_step()
        gate = review.index("does not record a restore point")
        self.assertLess(review.index("snapshot_review.py parse-command"), gate)
        self.assertLess(review.index('decision=$(field "$classified" decision)'), gate)
        self.assertLess(gate, review.index('git fetch --no-tags --depth=1 origin "$restore_sha"'))

        # The gate sits inside the restore path, which is only entered after
        # the approve branch has already exited the step.
        self.assertLess(review.index("restore) ;;"), gate, "the gate belongs to the restore path")
        self.assertLess(review.index("exit 0"), review.index("restore) ;;"))

        # An unreadable reviewed version still refuses every command, because
        # that is what keeps an outdated decision from being applied.
        latest_gate = review.index("does not record the snapshot version it describes")
        self.assertLess(latest_gate, review.index("snapshot_review.py parse-command"))

    def test_a_failed_restore_read_is_told_apart_from_a_missing_file(self):
        """A restore commit that cannot be fetched is not proof that its snapshot file is absent."""
        step = self.guard_step()
        helper = step.split("restore_snapshot_absent() {", 1)[1].split(chr(10) + "          }", 1)[0]
        self.assertIn('git cat-file -e "$sha^{commit}" 2>/dev/null || return 1', helper)
        self.assertIn('entry=$(git ls-tree "$sha" -- "$SNAPSHOT" 2>/dev/null)', helper)
        self.assertIn('[[ -z "$entry" ]]', helper)
        self.assertNotIn('! git cat-file -e "$sha:$SNAPSHOT"', helper)
        self.assertIn('if [[ "$restore_sha" =~ $sha_pattern ]] && ! restore_snapshot_absent "$restore_sha"; then', step)
        self.assertIn("compare_extra+=(--previous-unavailable)", step)
        self.assertIn('"${compare_extra[@]}"', step)

    def test_a_clean_event_asks_who_last_changed_the_snapshot(self):
        """An empty event diff may not settle whether a review is owed.

        The guard used to trust the diff of the arriving commits alone, so a run
        that died before it could file a review, or one whose read-only checks
        never reached the sync, left the edit unreviewed for good: every later
        diff of that file is clean. The guard now asks which commit last changed
        the file and judges it by the same rules as a push.
        """
        guard = self.guard_step()
        self.assertIn("snapshot_history_state", guard)
        # The checkout is shallow, so the file's history comes from the API.
        self.assertIn('-f path="$SNAPSHOT"', guard)
        self.assertIn('gh api "repos/$REPOSITORY/commits" -X GET', guard)
        # One lookup answers it: the path filter is itself the proof that this
        # commit changed the snapshot, so no second request is needed.
        self.assertEqual(guard.split("snapshot_history_state() {")[1].split("\n          }")[0].count("gh api"), 1)
        self.assertIn("python3 scripts/snapshot_review.py classify-push", guard)
        self.assertIn('merged_bot_pull_matches_head "$history_after"', guard)
        self.assertLess(guard.index("history=$(snapshot_history_state)"), guard.index("The snapshot needs no review."))
        self.assertIn('pause_run "Could not check who last changed the snapshot; the sync stays paused."', guard)
        # The answer decides the review, and an unknown answer never syncs.
        self.assertIn("origin=$history_state", guard)

    def test_the_history_check_proves_the_commit_matches_the_checked_out_file(self):
        """Judging history only helps if it is the history this run can see.

        The default branch can move while a run waits in the queue, so the
        commit that last changed the file must still describe the checked-out
        bytes; and a listing the guard cannot read has to stop the run instead
        of guessing. A record that simply carries no author is different: the
        classifier reports that change unverifiable, which files a review a
        maintainer can settle with /approve rather than failing the run.
        """
        helper = self.history_helper()
        self.assertIn('git fetch --no-tags --depth=1 origin "$history_after"', helper)
        self.assertIn('snapshot_at "$history_after" "$history"', helper)
        self.assertIn("parents: .parents", helper, "merge parents must reach the history classifier")
        self.assertIn('cmp -s "$history" "$SNAPSHOT" || status=$?', helper)
        self.assertIn('if [[ "$status" != 0 ]]; then', helper)
        self.assertIn('if [[ ! "$history_after" =~ $sha_pattern ]]; then', helper)
        self.assertIn('((.[0].commit.author // {}) | type) == "object"', helper)
        self.assertIn('type == "array" and length == 1', helper)
        self.assertIn("history_before=$(jq -r '(.// [])[0] | ((.parents // [])[0].sha // empty)' \"$commits\")", helper)
        self.assertIn("modified: [$snap]", helper)
        self.assertIn("added: [], ", helper)
        # A failed read must return, never fall through to an answer.
        self.assertIn('rm -f "$commits"', helper)
        self.assertGreaterEqual(helper.count("return 1"), 6, "unreadable history must not resume syncing")

    def test_an_approved_snapshot_is_not_reviewed_again(self):
        """A decision already made on this exact content must hold.

        Approving an edit that matches what upstream produces earns no new bot
        commit, so the file keeps naming the maintainer as its last author. Without
        this check the guard would file a fresh review for an already-decided
        snapshot on every later run, which would train maintainers to close them
        unread. Only a closed review that recorded an outcome counts, and only
        while the snapshot still matches what it described.
        """
        helper = self.history_helper()
        # Reuses the closed review listing, and re-lists only when it is missing.
        self.assertIn('--list-file "$RUNNER_TEMP/closed-issues.json"', helper)
        self.assertIn("select-issue --newest", helper)
        self.assertIn('fetch_verified_review_body "$decided_number" "$issue_title" CLOSED', helper)
        self.assertIn('[[ -z "$(field "$marked" resolved)" || -z "$(field "$marked" latest_sha)" ]]', helper)
        self.assertIn('cmp -s "$reviewed" "$SNAPSHOT"', helper)
        self.assertEqual(helper.count('field "$marked" resolved'), 1)

    def test_history_without_a_restore_point_offers_no_restore(self):
        """A human change with no readable parent must not invent one.

        The history path can find a commit whose parent cannot be used, such as
        the commit that first added the file. That review says it cannot verify
        the change instead of pointing at a baseline that may be wrong.
        """
        guard = self.guard_step()
        block = guard.split("history=$(snapshot_history_state)", 1)[1]
        block = block.split("          restored_snapshot=", 1)[0]
        self.assertIn('if [[ "$origin" == "human" ]]; then', block)
        self.assertIn('if [[ ! "$restore_sha" =~ $sha_pattern ]]; then', block)
        self.assertIn('origin="unverifiable"', block)
        self.assertIn('restore_sha=""', block)
        self.assertIn('if [[ "$history_state" == "accounted" ]]; then', block)

    def test_the_bot_stamps_its_own_resolution_before_closing_the_review(self):
        """A bot-resolved review must be distinguishable from a hand-closed one.

        The resolution marker is the only record of how the review ended, so every
        close the bot performs stamps it first; otherwise the next run would reopen
        an issue that was genuinely decided.
        """
        review = self.review_step()
        self.assertIn("resolve_and_close()", review)
        self.assertIn("python3 scripts/snapshot_review.py mark-resolved", review)
        self.assertIn("resolve_and_close approved", review)
        self.assertEqual(review.count("resolve_and_close restored"), 2, "both restore paths must record it")
        self.assertEqual(
            review.count("gh issue close"), 1, "only the helper may close, so no close can skip the marker"
        )
        guard = self.guard_step()
        self.assertIn("--decision undone", guard)

    def test_manual_restore_resolution_advances_the_latest_sha(self):
        guard = self.guard_step()
        start = guard.index("python3 scripts/snapshot_review.py mark-resolved")
        call = guard[start : guard.index(")", start)]
        self.assertIn('--latest-sha "$resolution_latest"', call)
        self.assertIn('resolution_latest=$(git rev-parse --verify HEAD', guard)

    def test_restore_command_resolution_binds_the_actual_commit(self):
        review = self.review_step()
        start = review.index("          resolve_and_close() {")
        end = review.index("\n          }", start) + len("\n          }")
        helper = review[start:end]
        sha_a = "a" * 40
        sha_b = "b" * 40
        sha_c = "c" * 40
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            binary = root / "bin"
            binary.mkdir()
            (root / "review-issue-body.md").write_text(
                snapshot_review.render_marker(sha_a, sha_b), encoding="utf-8"
            )
            fake_gh = binary / "gh"
            fake_gh.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_gh.chmod(0o755)
            script = f"""
set -euo pipefail
sha_pattern='^([0-9a-f]{{40}}|[0-9a-f]{{64}})$'
RUNNER_TEMP={root}
REPOSITORY=example/repo
ISSUE_NUMBER=42
{helper}
resolve_and_close restored {sha_c}
"""
            result = subprocess.run(
                ["bash", "-c", script],
                cwd=self.root,
                env={**os.environ, "PATH": f"{binary}{os.pathsep}{os.environ['PATH']}"},
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=30,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            resolved = (root / "review-issue-resolved.md").read_text(encoding="utf-8")
            comment = (root / "review-resolution-comment.md").read_text(encoding="utf-8")
            self.assertEqual(snapshot_review.parse_marker(resolved), (sha_a, sha_c))
            self.assertEqual(snapshot_review.parse_marker(comment), (sha_a, sha_c))

    def test_restore_command_resolution_defaults_to_head(self):
        review = self.review_step()
        start = review.index("          resolve_and_close() {")
        end = review.index("\n          }", start) + len("\n          }")
        helper = review[start:end]
        sha_a = "a" * 40
        sha_b = "b" * 40
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            repo = root / "repo"
            repo.mkdir()
            subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.email", "test@example.invalid"], cwd=repo, check=True)
            (repo / "snapshot.json").write_text("restored\n", encoding="utf-8")
            subprocess.run(["git", "add", "snapshot.json"], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-qm", "restore"], cwd=repo, check=True)
            head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True, encoding="utf-8").strip()
            binary = root / "bin"
            binary.mkdir()
            (root / "review-issue-body.md").write_text(
                snapshot_review.render_marker(sha_a, sha_b), encoding="utf-8"
            )
            fake_gh = binary / "gh"
            fake_gh.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_gh.chmod(0o755)
            script = f"""
set -euo pipefail
sha_pattern='^([0-9a-f]{{40}}|[0-9a-f]{{64}})$'
RUNNER_TEMP={root}
REPOSITORY=example/repo
ISSUE_NUMBER=42
{helper}
resolve_and_close restored
"""
            result = subprocess.run(
                ["bash", "-c", script],
                cwd=self.root,
                env={
                    **os.environ,
                    "PATH": f"{binary}{os.pathsep}{os.environ['PATH']}",
                    "GIT_DIR": str(repo / ".git"),
                    "GIT_WORK_TREE": str(repo),
                },
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=30,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            resolved = (root / "review-issue-resolved.md").read_text(encoding="utf-8")
            self.assertEqual(snapshot_review.parse_marker(resolved), (sha_a, head))

    def test_accepted_review_refreshes_timeline_before_using_resolution(self):
        guard = self.guard_step()
        start = guard.index("          accepted_review_sha() {")
        end = guard.index("\n          }", start) + len("\n          }")
        helper = guard[start:end]
        sha_a = "a" * 40
        sha_b = "b" * 40
        body = snapshot_review.mark_resolved(
            snapshot_review.render_marker(sha_a, sha_b), "approved"
        )
        bot = {"login": snapshot_review.BOT_AUTHOR_NAME, "type": "Bot"}
        valid_events = [
            {
                "event": "commented",
                "actor": bot,
                "body": snapshot_review.render_resolution_comment(body, "approved"),
            },
            {"event": "closed", "actor": bot},
        ]
        reopened_events = valid_events + [
            {"event": "reopened", "actor": {"login": "owner", "type": "User"}}
        ]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            timelines = root / "closed-timelines"
            timelines.mkdir()
            item = {
                "number": 42,
                "title": snapshot_review.ISSUE_TITLE,
                "body": body,
                "author": snapshot_review.BOT_AUTHOR_NAME,
                "author_type": "Bot",
            }
            (root / "closed-issues.json").write_text(json.dumps([item]), encoding="utf-8")
            valid_file = root / "valid.json"
            reopen_file = root / "reopen.json"
            valid_file.write_text(json.dumps(valid_events), encoding="utf-8")
            reopen_file.write_text(json.dumps(reopened_events), encoding="utf-8")
            (timelines / "42.json").write_text(json.dumps(valid_events), encoding="utf-8")
            script = f"""
set -euo pipefail
sha_pattern='^([0-9a-f]{{40}}|[0-9a-f]{{64}})$'
RUNNER_TEMP={root}
issue_title={json.dumps(snapshot_review.ISSUE_TITLE)}
field() {{ printf '%s\\n' "$1" | sed -n "s/^$2=//p" | head -n 1; }}
fetch_verified_review_body() {{ cp "$4" "$5"; }}
fetch_review_timelines() {{ cp "$REFRESH_TIMELINE" "$2/42.json"; }}
{helper}
accepted_review_sha
"""

            def run(refresh: Path) -> subprocess.CompletedProcess[str]:
                return subprocess.run(
                    ["bash", "-c", script],
                    cwd=self.root,
                    env={**os.environ, "REFRESH_TIMELINE": str(refresh)},
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    timeout=30,
                )

            valid = run(valid_file)
            self.assertEqual(valid.returncode, 0, valid.stderr)
            self.assertEqual(valid.stdout, sha_b + "\n")
            reopened = run(reopen_file)
            self.assertNotEqual(
                reopened.returncode, 0, "a reopen during body verification must invalidate the old resolution"
            )

    def test_history_fallback_rechecks_timeline_before_accounting(self):
        history = self.history_helper()
        self.assertIn('--timeline-file "$RUNNER_TEMP/closed-timelines/$decided_number.json"', history)
        verified = history.index('fetch_verified_review_body "$decided_number"')
        refreshed = history.index("fetch_review_timelines", verified)
        parsed = history.index("parse-marker", refreshed)
        self.assertLess(verified, refreshed)
        self.assertLess(refreshed, parsed)

    def test_closed_review_resolution_requires_server_timeline_evidence(self):
        guard = self.guard_step()
        self.assertIn("fetch_review_timelines", guard)
        self.assertIn("/timeline", guard)
        self.assertIn("--timeline-dir", guard)
        self.assertIn("--resolved-only", guard)
        self.assertIn("actor: {login: .actor.login, type: .actor.type}", guard)

    def test_resolution_comment_binds_the_exact_state_marker(self):
        review = self.review_step()
        self.assertIn("render-resolution-comment", review)
        self.assertIn('--decision "$decision"', review)
        self.assertIn("gh issue comment", review)

    def test_open_review_body_requires_server_verified_edit_history(self):
        """A mutable body cannot authorize a restore or a review command."""
        guard = self.guard_step()
        review = self.review_step()
        for step in (guard, review):
            self.assertIn("verify-body", step)
            self.assertIn("userContentEdits", step)
            self.assertIn("hasNextPage", step)
        self.assertIn("--body-file", guard, "the guard must bind the verified body to the listed body")
        self.assertIn('fetch_verified_review_body "$closed_number" "$issue_title" CLOSED', guard)
        self.assertIn('fetch_verified_review_body "$issue_number" "$issue_title" OPEN', guard)
        self.assertIn('fetch_verified_review_body "$ISSUE_NUMBER" "$ISSUE_TITLE_TEXT" OPEN', review)
        self.assertIn('--body-file "$review_body_file"', guard)
        self.assertIn("Could not verify the snapshot review body", guard)
        self.assertIn("Could not verify the snapshot review body", review)

    def test_review_commands_require_a_bot_created_issue(self):
        """A direct comment must not authorize a human-created look-alike issue."""
        review = self.review_step()
        self.assertIn('gh api "repos/$REPOSITORY/issues/$ISSUE_NUMBER"', review)
        self.assertIn(".user.login", review)
        self.assertIn('[[ "$issue_author" != "github-actions[bot]" ]]', review)

    def test_the_review_commands_arrive_only_through_the_comment_trigger(self):
        """The workflow must listen for the replies it claims to honor."""
        self.assertIn("\n  issue_comment:\n", self.workflow)
        trigger = self.workflow.split("\n  issue_comment:\n", 1)[1].split("\n\n", 1)[0]
        self.assertIn("types:", trigger)
        self.assertIn("- created", trigger)
        step = self.review_step()
        self.assertIn("github.event.action == 'created'", step)
        self.assertIn("ISSUE_NUMBER: ${{ github.event.issue.number }}", step)
        self.assertIn("COMMENT_BODY: ${{ github.event.comment.body }}", step)
        self.assertIn("COMMENT_ASSOCIATION: ${{ github.event.comment.author_association }}", step)


# These tests use Git to verify that temporary files remain unstaged and
# shipped JSON retains its exact bytes. CI always runs in a Git checkout. Without
# a Git executable or checkout metadata, the Git commands would fail with exit
# 128 and hide the real requirement, so these tests skip with a stated reason.
#
# Check for Git and ``.git`` before starting a subprocess. This skip does not
# cover older Python versions; the project targets Python 3.14.
_GIT_CHECKOUT = bool(shutil.which("git")) and (Path(__file__).resolve().parents[1] / ".git").exists()
_NEEDS_GIT = "needs a git checkout: this asks git what it would do with the shipped files"


def iter_tests(suite: unittest.TestSuite):
    """Yield every test case in a possibly nested suite."""
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from iter_tests(item)
        else:
            yield item


class RepositoryDataTests(unittest.TestCase):
    """Check repository data and source-level contracts used by the sync."""

    ROOT = Path(__file__).resolve().parents[1]

    def test_every_test_method_written_is_a_test_method_collected(self):
        """Guard against a test that exists in the file but never runs.

        ``unittest`` only collects ``test_*`` methods on ``TestCase`` subclasses it can
        see. A class that forgets to inherit ``TestCase``, a base class renamed, or a
        method defined twice in one class all leave the suite green while that check
        never executes. Comparing the methods the source declares against the ones the
        loader collects catches all three, in either direction.
        """
        tests_dir = self.ROOT / "tests"
        declared = 0
        for path in sorted(tests_dir.glob("test_*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.ClassDef):
                    declared += sum(
                        1 for item in node.body if isinstance(item, ast.FunctionDef) and item.name.startswith("test_")
                    )
        collected = 0
        sys.path.insert(0, str(tests_dir))
        try:
            for path in sorted(tests_dir.glob("test_*.py")):
                suite = unittest.TestLoader().loadTestsFromModule(importlib.import_module(path.stem))
                collected += sum(1 for _ in iter_tests(suite))
        finally:
            sys.path.remove(str(tests_dir))
        self.assertEqual(
            collected,
            declared,
            "a test method is declared but not collected (or collected twice); check the class "
            "bases and duplicate method names in tests/test_*.py",
        )

    def test_the_actions_output_helpers_are_not_forked(self):
        """Keep the `$GITHUB_OUTPUT` writers in the two CLIs identical as code.

        The comparison uses parsed syntax, so comments and formatting may differ.

        ``snapshot_review.py`` and ``sync_vorobey_hackerpolice.py`` each carry a private
        copy of the same two helpers: the one that opens the output file only if it is a
        real appendable file, and the one that serializes step outputs. Both guard against
        writing through a symlink into another runner file, so a hardening applied to one
        copy and not the other would leave one CLI exposed with nothing failing in CI.

        The copies stay because each CLI is meant to run without importing the other's
        entry points. This test is what makes that choice safe. If they ever need to differ,
        move them into ``playerlist.py`` with the other shared file primitives instead.
        """

        def body(source: str, name: str) -> str:
            for node in ast.walk(ast.parse(source)):
                if isinstance(node, ast.FunctionDef) and node.name == name:
                    return ast.unparse(node)
            raise AssertionError(f"{name} is no longer defined")

        first = (self.ROOT / "scripts" / "snapshot_review.py").read_text(encoding="utf-8")
        second = (self.ROOT / "scripts" / "sync_vorobey_hackerpolice.py").read_text(encoding="utf-8")
        for name in ("_open_github_output", "_write_github_outputs"):
            with self.subTest(helper=name):
                self.assertEqual(
                    body(first, name),
                    body(second, name),
                    f"{name} differs between the two CLIs; fix both or move it to playerlist.py",
                )

    def test_the_identity_the_bot_commits_as_is_the_identity_the_guard_judges(self):
        """Keep the published Git author identical to the author ``classify_push`` trusts.

        The review guard treats a snapshot commit as a bot update only when its
        author name and email equal ``BOT_AUTHOR_NAME`` and ``BOT_AUTHOR_EMAIL``.
        Each publishing step sets that identity with a literal ``git config`` line
        in a workflow, which is a second copy of the same fact. Change one side and
        every future bot sync starts looking like a human edit, so the bot would
        pause on its own commit and file a review issue nobody asked for.
        """
        workflows = [
            self.ROOT / ".github" / "workflows" / name
            for name in ("python-version-check.yml", "sync-vorobey-hackerpolice.yml")
        ]
        for path in workflows:
            text = path.read_text(encoding="utf-8")
            with self.subTest(workflow=path.name):
                names = re.findall(r'git config user\.name "([^"]*)"', text)
                emails = re.findall(r'git config user\.email "([^"]*)"', text)
                self.assertTrue(names, f"{path.name} commits without setting a bot identity")
                self.assertEqual(len(names), len(emails), f"{path.name} sets a name without an email")
                self.assertEqual(set(names), {snapshot_review.BOT_AUTHOR_NAME})
                self.assertEqual(set(emails), {snapshot_review.BOT_AUTHOR_EMAIL})

    def test_shipped_auto_racist_proofs_use_the_exact_retention_prefix(self):
        """Require stored auto-racist proof values to use the sync's exact prefix.

        Select values whose trimmed, case-folded text resembles the configured
        prefix, then require each original value to pass the demotion retention
        predicate. This checks proof formatting only; it does not parse the
        separate chat-matching rules file or establish authorship or evidence
        quality.
        """
        database, _ = load(self.ROOT / "playerlist.garou3299.json")
        marker_values = [
            value
            for entry in database["players"]
            for value in (entry.get("proof") or [])
            if isinstance(value, str) and value.strip().casefold().startswith(policy.RACIST_PROOF_PREFIX.casefold())
        ]
        self.assertGreater(len(marker_values), 100, "the fixture this guards has disappeared")
        self.assertEqual([value for value in marker_values if not is_racist_proof(value)], [])

    #: British spellings mapped to their US English forms.
    #: Checked in every file listed in OWN_SOURCES.
    BRITISH_SPELLINGS: ClassVar[dict[str, str]] = {
        "afterwards": "afterward",
        "backwards": "backward",
        "behaviour": "behavior",
        "cancelling": "canceling",
        "cancelled": "canceled",
        "colour": "color",
        "colourizes": "colorizes",
        "defence": "defense",
        "greyed": "grayed",
        "honouring": "honoring",
        "honours": "honors",
        "initialise": "initialize",
        "labelled": "labeled",
        "labelling": "labeling",
        "licence": "license",
        "normalise": "normalize",
        "organise": "organize",
        "recognisable": "recognizable",
        "recognise": "recognize",
        "recognised": "recognized",
        "recognises": "recognizes",
        "serialised": "serialized",
        "summarise": "summarize",
        "summarises": "summarizes",
        "summarising": "summarizing",
        "tickbox": "checkbox",
        "towards": "toward",
        "upwards": "upward",
        "whilst": "while",
        "analyse": "analyze",
        "analyses": "analyzes",
        "analysed": "analyzed",
        "analysing": "analyzing",
        "emphasise": "emphasize",
        "emphasises": "emphasizes",
        "emphasised": "emphasized",
        "emphasising": "emphasizing",
        "minimise": "minimize",
        "minimises": "minimizes",
        "minimised": "minimized",
        "minimising": "minimizing",
        "maximise": "maximize",
        "maximises": "maximizes",
        "maximised": "maximized",
        "maximising": "maximizing",
        "organises": "organizes",
        "organised": "organized",
        "organising": "organizing",
        "prioritise": "prioritize",
        "prioritises": "prioritizes",
        "prioritised": "prioritized",
        "prioritising": "prioritizing",
        "serialise": "serialize",
        "serialises": "serializes",
        "serialising": "serializing",
        "standardise": "standardize",
        "standardises": "standardizes",
        "standardised": "standardized",
        "standardising": "standardizing",
        "initialises": "initializes",
        "initialised": "initialized",
        "initialising": "initializing",
        "normalises": "normalizes",
        "normalised": "normalized",
        "normalising": "normalizing",
        "utilise": "utilize",
        "utilises": "utilizes",
        "utilised": "utilized",
        "utilising": "utilizing",
        "summarised": "summarized",
        "recognising": "recognizing",
        "honour": "honor",
        "honoured": "honored",
        "colours": "colors",
        "coloured": "colored",
        "colouring": "coloring",
        "authorise": "authorize",
        "authorises": "authorizes",
        "authorised": "authorized",
        "authorising": "authorizing",
        "authorisation": "authorization",
        "categorise": "categorize",
        "categorises": "categorizes",
        "categorised": "categorized",
        "categorising": "categorizing",
        "categorisation": "categorization",
        "customise": "customize",
        "customises": "customizes",
        "customised": "customized",
        "customising": "customizing",
        "customisation": "customization",
        "optimise": "optimize",
        "optimises": "optimizes",
        "optimised": "optimized",
        "optimising": "optimizing",
        "optimisation": "optimization",
        "realise": "realize",
        "realises": "realizes",
        "realised": "realized",
        "realising": "realizing",
        "synchronise": "synchronize",
        "synchronises": "synchronizes",
        "synchronised": "synchronized",
        "synchronising": "synchronizing",
        "synchronisation": "synchronization",
        "sanitise": "sanitize",
        "sanitises": "sanitizes",
        "sanitised": "sanitized",
        "sanitising": "sanitizing",
        "finalise": "finalize",
        "finalises": "finalizes",
        "finalised": "finalized",
        "finalising": "finalizing",
        "localise": "localize",
        "localises": "localizes",
        "localised": "localized",
        "localising": "localizing",
        "localisation": "localization",
        "modularise": "modularize",
        "modularises": "modularizes",
        "modularised": "modularized",
        "modularising": "modularizing",
        "memorise": "memorize",
        "memorises": "memorizes",
        "memorised": "memorized",
        "memorising": "memorizing",
        "criticise": "criticize",
        "criticises": "criticizes",
        "criticised": "criticized",
        "criticising": "criticizing",
        "apologise": "apologize",
        "apologises": "apologizes",
        "apologised": "apologized",
        "apologising": "apologizing",
        "organisation": "organization",
        "organisations": "organizations",
        "initialisation": "initialization",
        "normalisation": "normalization",
        "serialisation": "serialization",
        "summarisation": "summarization",
        "utilisation": "utilization",
        "favour": "favor",
        "favours": "favors",
        "favoured": "favored",
        "favouring": "favoring",
        "favourite": "favorite",
        "favourites": "favorites",
        "neighbour": "neighbor",
        "neighbours": "neighbors",
        "neighbourhood": "neighborhood",
        "labour": "labor",
        "labours": "labors",
        "laboured": "labored",
        "labouring": "laboring",
        "labourer": "laborer",
        "humour": "humor",
        "rumour": "rumor",
        "rumours": "rumors",
        "vapour": "vapor",
        "harbour": "harbor",
        "harbours": "harbors",
        "harboured": "harbored",
        "harbouring": "harboring",
        "armour": "armor",
        "endeavour": "endeavor",
        "endeavours": "endeavors",
        "endeavoured": "endeavored",
        "endeavouring": "endeavoring",
        "fervour": "fervor",
        "clamour": "clamor",
        "clamours": "clamors",
        "clamoured": "clamored",
        "clamouring": "clamoring",
        "splendour": "splendor",
        "rigour": "rigor",
        "vigour": "vigor",
        "candour": "candor",
        "odour": "odor",
        "parlour": "parlor",
        "tumour": "tumor",
        "glamour": "glamor",
        "valour": "valor",
        "saviour": "savior",
        "savour": "savor",
        "savours": "savors",
        "savoured": "savored",
        "savouring": "savoring",
        "flavour": "flavor",
        "flavours": "flavors",
        "flavoured": "flavored",
        "flavouring": "flavoring",
        "colourful": "colorful",
        "colourless": "colorless",
        "centre": "center",
        "centres": "centers",
        "centred": "centered",
        "metre": "meter",
        "metres": "meters",
        "litre": "liter",
        "litres": "liters",
        "theatre": "theater",
        "fibre": "fiber",
        "fibres": "fibers",
        "spectre": "specter",
        "sombre": "somber",
        "calibre": "caliber",
        "lustre": "luster",
        "mitre": "miter",
        "sabre": "saber",
        "sceptre": "scepter",
        "meagre": "meager",
        "ochre": "ocher",
        "kilometre": "kilometer",
        "kilometres": "kilometers",
        "centimetre": "centimeter",
        "millimetre": "millimeter",
        "sceptic": "skeptic",
        "sceptical": "skeptical",
        "catalogue": "catalog",
        "catalogues": "catalogs",
        "programme": "program",
        "programmes": "programs",
        "offence": "offense",
        "offences": "offenses",
        "pretence": "pretense",
        "practise": "practice",
        "practises": "practices",
        "practised": "practiced",
        "practising": "practicing",
        "travelled": "traveled",
        "travelling": "traveling",
        "traveller": "traveler",
        "travellers": "travelers",
        "modelled": "modeled",
        "modelling": "modeling",
        "modeller": "modeler",
        "signalled": "signaled",
        "signalling": "signaling",
        "marvelled": "marveled",
        "marvelling": "marveling",
        "counsellor": "counselor",
        "counsellors": "counselors",
        "fuelled": "fueled",
        "fuelling": "fueling",
        "levelled": "leveled",
        "levelling": "leveling",
        "quarrelled": "quarreled",
        "rivalled": "rivaled",
        "tunnelled": "tunneled",
        "channelled": "channeled",
        "equalled": "equaled",
        "dialled": "dialed",
        "enquire": "inquire",
        "enquiries": "inquiries",
        "focussed": "focused",
        "focussing": "focusing",
        "fulfil": "fulfill",
        "fulfils": "fulfills",
        "fulfilment": "fulfillment",
        "enrol": "enroll",
        "enrols": "enrolls",
        "enrolment": "enrollment",
        "instil": "instill",
        "distil": "distill",
        "skilful": "skillful",
        "wilful": "willful",
        "judgement": "judgment",
        "acknowledgement": "acknowledgment",
        "ageing": "aging",
        "mould": "mold",
        "moulds": "molds",
        "plough": "plow",
        "draught": "draft",
        "cosy": "cozy",
        "pyjamas": "pajamas",
        "tyre": "tire",
        "tyres": "tires",
        "kerb": "curb",
        "storey": "story",
        "aluminium": "aluminum",
        "sulphur": "sulfur",
        "aeroplane": "airplane",
        "learnt": "learned",
        "dreamt": "dreamed",
        "burnt": "burned",
        "spoilt": "spoiled",
        "leapt": "leaped",
        "knelt": "kneeled",
        "amongst": "among",
        "paediatric": "pediatric",
        "anaesthetic": "anesthetic",
        "oesophagus": "esophagus",
        "haemoglobin": "hemoglobin",
        "oedema": "edema",
        "foetus": "fetus",
        "orthopaedic": "orthopedic",
        "encyclopaedia": "encyclopedia",
        "manoeuvre": "maneuver",
        "archaeology": "archeology",
        "diarrhoea": "diarrhea",
        "grey": "gray",
        "greying": "graying",
    }

    #: Text files included in the US-English check: Python sources, the root Markdown
    #: and TOML files, root ``.git*`` dotfiles, the GitHub YAML config directly under
    #: .github (including dependabot.yml), and the bot-owned workflow and action files.
    #: Do not glob the workflow directories: a glob would also match any maintainer-owned
    #: workflow added later, so each bot-owned file is listed by name.
    OWN_SOURCES: ClassVar[tuple[tuple[str, str], ...]] = (
        ("scripts", "*.py"),
        ("tests", "*.py"),
        (".github/workflows", "python-version-check.yml"),
        (".github/workflows", "sync-vorobey-hackerpolice.yml"),
        (".github/actions/ci-checks", "action.yml"),
        (".github", "*.yml"),
        ("", "*.md"),
        ("", "*.toml"),
        ("", ".git*"),
    )

    def test_the_british_spelling_table_covers_every_inflection(self):
        """Keep the US-English guard from matching only one form of a word.

        The scanner compares whole words against ``BRITISH_SPELLINGS``. A table naming one
        inflection of a verb but not the others lets the unnamed forms through unnoticed, and
        that is how a British form once reached this file. Every verb family the table names
        must therefore be complete, so the guard cannot be half-finished.
        """
        keys = set(self.BRITISH_SPELLINGS)
        offenders = []
        for stem in sorted(key for key in keys if key.endswith(("ise", "our"))):
            if stem.endswith("ise"):
                family = [stem, stem + "s", stem + "d", stem[:-1] + "ing"]
            elif any(key.startswith(stem) and key.endswith(("ed", "ing")) for key in keys):
                # Only verb families conjugate; a noun has no past or progressive form to check.
                family = [stem, stem + "s", stem + "ed", stem + "ing"]
            else:
                continue
            missing = [form for form in family if form not in keys]
            if missing:
                offenders.append(f"{stem}: missing " + ", ".join(missing))
        self.assertEqual(offenders, [], "add every inflection to BRITISH_SPELLINGS so no form slips through")

    def test_the_project_is_written_in_us_english(self):
        """Check US English spellings in the text files listed in OWN_SOURCES.

        The scan includes comments and docstrings as well as executable text.
        Its scope is ``OWN_SOURCES``. The JSON data files (the player database,
        the snapshot, and the rules data) and the LICENSE text are intentionally
        excluded: they hold recorded data or legal wording, not project prose.
        Other workflow files are checked only for bot-owned entry-point paths by
        the ownership test.

        Paths are included only when the matching file exists. The scanner reads
        those selected text files as UTF-8; unrelated assets, binaries, and data
        files are outside its scope.
        """
        paths = sorted(
            path
            for directory, pattern in self.OWN_SOURCES
            for path in (self.ROOT / directory).glob(pattern)
            if path.is_file()
        )
        self.assertGreater(len(paths), 10, "the files this guards have disappeared")

        # Each table key is a British spelling, so the table's own lines would
        # match. Skip exactly those lines by their text so the guard cannot flag
        # its own keys.
        own_entries = {f'"{british}": "{american}",' for british, american in self.BRITISH_SPELLINGS.items()}

        offenders = []
        for path in paths:
            text = path.read_text(encoding="utf-8")
            for number, line in enumerate(text.splitlines(), 1):
                if line.strip() in own_entries:
                    continue
                for word in re.findall(r"[A-Za-z]+", line):
                    american = self.BRITISH_SPELLINGS.get(word.casefold())
                    if american is not None:
                        offenders.append(f"{path.relative_to(self.ROOT)}:{number}: {word} -> {american}")
        self.assertEqual(offenders, [], "British spellings found; this project writes US English")

    def test_shipped_database_is_canonically_formatted(self):
        database, original = load(self.ROOT / "playerlist.garou3299.json")
        # The declared schema and shipped database shape are checked in
        # test_playerlist.py; keep this assertion focused on canonical formatting.
        self.assertEqual(dumps(database), original)

    # rules.garou3299.json is deliberately outside these repository-data checks.
    # It belongs to TF2BD's detector, not this sync, so this tool's formatting
    # rules must not make its edits fail. README.md and the Dependabot config
    # are not checked for repository data or formatting; the US-English scan
    # reads their text. pyproject.toml is a separate, optional input
    # to the monthly version-check integration test described above.

    # Redaction patterns and public refusal messages are shared across
    # modules. Define each once in scripts/ and read it through its constant.
    SHARED_SOURCE_LITERALS = (
        (
            "CREDENTIAL_NAME_MARKERS",
            r"token|secret|pass|pwd|auth|credential|session|sid|cookie|csrf|xsrf|code|sig|key|",
        ),
        ("PERCENT_ESCAPE_PATTERN", r"%[0-9a-f]{2}"),
        ("ENCODED_HTTP_SCHEME_PATTERN", r"https?(?:%(?:25)*3a|:(?:%(?:25)*2f))"),
        ("NESTED_URL_TOO_DEEP", "[nested URL omitted: too deep to inspect safely]"),
        ("_MALFORMED_URL", "[malformed URL omitted]"),
        ("_URL_TOO_DEEPLY_ENCODED", "[URL omitted: too deeply encoded to inspect safely]"),
        ("NOT_A_REGULAR_FILE", "not a regular file"),
        ("DEFAULT_SNAPSHOT_PATH", '"snapshot/playerlist.vorobey-hackerpolice.json"'),
        # Count the quoted literal, so the quotation marks keep the count from matching
        # the identifier that names the value at each use site.
        ("REDACTED", '"REDACTED"'),
    )

    def test_a_shared_literal_is_written_down_only_once(self):
        """Verify that shared patterns and published sentences have one source definition.

        ``playerlist`` and ``sources`` redact the same input and must share
        one credential-marker vocabulary. Counting the literal in source keeps
        a second independently maintained copy from drifting between them.

        The refusal messages also appear in public Actions logs and pull-request
        bodies. Keeping one definition prevents the descriptions from drifting
        between modules.
        """
        sources_text = "\n".join(
            path.read_text(encoding="utf-8") for path in sorted((self.ROOT / "scripts").glob("*.py"))
        )
        for name, literal in self.SHARED_SOURCE_LITERALS:
            with self.subTest(constant=name):
                self.assertEqual(
                    sources_text.count(literal),
                    1,
                    f"{literal!r} is written more than once; use {name} instead of re-typing it",
                )

    def test_a_read_or_write_failure_is_phrased_in_exactly_one_place(self):
        """Verify that each error sentence has one builder, not only one shared literal.

        ``cannot read X: Y`` and ``cannot write X: Y`` previously appeared at
        multiple call sites, where their wording could drift. These messages
        appear in public Actions logs and pull-request bodies, so keep one
        builder for each.

        The shared-literal check cannot enforce this rule: ``cannot read`` also
        appears in prose and in a different pin-syntax error. This test walks
        the syntax tree and counts string literals outside docstrings, making
        the number of message builders verifiable.
        """
        builders = {"cannot read ": 0, "cannot write ": 0}
        for path in sorted((self.ROOT / "scripts").glob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            docstrings = {
                node.body[0].value
                for node in ast.walk(tree)
                if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
                and node.body
                and isinstance(node.body[0], ast.Expr)
                and isinstance(node.body[0].value, ast.Constant)
            }
            for node in ast.walk(tree):
                if not isinstance(node, ast.Constant) or not isinstance(node.value, str):
                    continue
                if node in docstrings:
                    continue
                for phrase in builders:
                    if node.value.startswith(phrase):
                        builders[phrase] += 1

        # "cannot read " has a second, legitimate owner: the pin parser refuses
        # an entry that is not ``name==version``, which is a different failure
        # with a different ending and must keep its own words.
        self.assertEqual(
            builders["cannot read "],
            2,
            "a read failure is phrased somewhere new; call read_error_message instead",
        )
        self.assertEqual(
            builders["cannot write "],
            1,
            "a write failure is phrased somewhere new; call write_error_message instead",
        )

    def test_no_except_clause_names_an_exception_twice(self):
        """Detect exception tuples that redundantly list a subclass and its base.

        ``JSONDecodeError`` subclasses ``ValueError``, so listing both in one
        tuple adds no coverage. Keep the base class when it also handles other
        ``ValueError`` cases, such as Python's integer-conversion digit limit.
        Resolve every name to an exception class so an unknown name cannot
        bypass the check.
        """

        def resolve(dotted):
            head, *rest = dotted.split(".")
            found = getattr(builtins, head, None)
            if found is None and not rest:
                found = getattr(playerlist, head, None) or getattr(sources, head, None)
            if found is None:
                found = importlib.import_module(head)
            for part in rest:
                found = getattr(found, part, None)
                if found is None:
                    return None
            return found if isinstance(found, type) and issubclass(found, BaseException) else None

        covered, unresolved = [], []
        for path in sorted((self.ROOT / "scripts").glob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if not isinstance(node, ast.ExceptHandler) or node.type is None:
                    continue
                parts = node.type.elts if isinstance(node.type, ast.Tuple) else [node.type]
                names = [ast.unparse(part) for part in parts]
                classes = [resolve(name) for name in names]
                unresolved += [
                    f"{path.name}:{node.lineno} {name}"
                    for name, found in zip(names, classes, strict=True)
                    if found is None
                ]
                covered += [
                    f"{path.name}:{node.lineno} catches {names[i]}, which is already a {names[j]}"
                    for i, inner in enumerate(classes)
                    for j, outer in enumerate(classes)
                    if i != j and inner and outer and inner is not outer and issubclass(inner, outer)
                ]

        self.assertEqual(unresolved, [], "add the module to resolve() so this guard keeps checking that name")
        self.assertEqual(covered, [], "delete the narrower name, and say in a comment what lands in the wider one")

    @unittest.skipUnless(_GIT_CHECKOUT, _NEEDS_GIT)
    def test_atomic_write_temporaries_are_ignored_by_git(self):
        """A SIGTERM/SIGKILL can leave a temp file that must not be staged."""
        command = ["git", "check-ignore", "-q", "--no-index", "--"]
        generated = subprocess.run(
            [*command, ".tf2bd-sync-review.tmp"],
            cwd=self.ROOT,
            timeout=30,
        )
        unrelated = subprocess.run(
            [*command, ".release-notes.tmp"],
            cwd=self.ROOT,
            timeout=30,
        )
        self.assertEqual(generated.returncode, 0, "atomic-write leftovers must stay out of commits")
        self.assertEqual(unrelated.returncode, 1, "the temporary-file rule must not hide unrelated dotfiles")

    @unittest.skipUnless(_GIT_CHECKOUT, _NEEDS_GIT)
    def test_git_does_not_apply_line_ending_conversion_to_json_data(self):
        """The snapshot must remain the exact upstream byte sequence.

        `git check-attr` returns an answer for nonexistent paths as well. Require
        each name to identify a file present in the checkout.
        """
        for name in (
            "playerlist.garou3299.json",
            "snapshot/playerlist.vorobey-hackerpolice.json",
        ):
            with self.subTest(path=name):
                self.assertTrue((self.ROOT / name).is_file(), f"{name} is named here but no longer shipped")
                result = subprocess.run(
                    ["git", "check-attr", "text", "--", name],
                    cwd=self.ROOT,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    check=True,
                    timeout=30,
                )
                self.assertIn(f"{name}: text: unset", result.stdout)

    @staticmethod
    def job_block(text, name):
        """The lines of one job, without needing a YAML parser in CI."""
        lines = text.splitlines()
        start = next(index for index, line in enumerate(lines) if line.rstrip() == f"  {name}:")
        end = len(lines)
        for index in range(start + 1, len(lines)):
            line = lines[index]
            if line.strip() and not line.startswith("    "):
                end = index
                break
        return "\n".join(lines[start:end])

    def test_a_running_sync_is_never_canceled_and_cannot_hang_forever(self):
        workflow = (self.ROOT / ".github/workflows/sync-vorobey-hackerpolice.yml").read_text(encoding="utf-8")
        sync_settings = self.job_block(workflow, "sync").split("\n    steps:\n", 1)[0]
        self.assertRegex(
            sync_settings,
            r"(?m)^    concurrency:\n      group: sync-vorobey-hackerpolice\n      cancel-in-progress: false$",
        )
        # Require a positive job-level timeout, not a step setting or comment.
        self.assertRegex(sync_settings, r"(?m)^    timeout-minutes: [1-9][0-9]*$")

    def test_every_unverifiable_push_answer_names_its_reason(self):
        """An unattributed change must say which proof was missing.

        The guard used to answer ``unverifiable`` and leave the reason in the run
        log, which a maintainer reading the review issue never sees. Every exit
        from ``push_origin`` that prints ``unverifiable`` must first write a
        sentence to the reason file.
        """
        workflow = (self.ROOT / ".github/workflows/sync-vorobey-hackerpolice.yml").read_text(encoding="utf-8")
        start = workflow.index("          push_origin() {")
        end = workflow.index("\n          }\n", start)
        body = workflow[start:end].splitlines()
        wrote_reason = False
        answers = 0
        for line in body:
            stripped = line.strip()
            if stripped.startswith("printf") and '"$push_reason_file"' in stripped and ">" in stripped:
                wrote_reason = True
            if stripped == "return":
                wrote_reason = False
            if "printf 'unverifiable" in stripped:
                answers += 1
                self.assertTrue(wrote_reason, f"unverifiable answer without a recorded reason: {stripped}")
        self.assertGreaterEqual(answers, 4)

    def test_the_push_path_asks_git_for_every_commit_not_the_payload(self):
        """Who changed the snapshot in a push comes from git's history, not the payload.

        The payload's commit list is cut at GitHub's 2048-commit limit and its file
        lists can be missing, so the push path must not read it. It fetches the full
        history of both ends, lists the push's commits with ``git-evidence``, and
        classifies that answer. If the payload came back into this path, a long or
        incomplete push could again be judged by the commits the payload happened to
        keep.
        """
        workflow = (self.ROOT / ".github/workflows/sync-vorobey-hackerpolice.yml").read_text(encoding="utf-8")
        ancestry = workflow[workflow.index("snapshot_ancestry_state() {") : workflow.index("push_origin() {")]
        self.assertIn("git log --topo-order --full-history --max-count=101 --format='%H %P'", ancestry)
        self.assertIn("github_commit_identity", ancestry)
        self.assertNotIn("--event-file", ancestry)
        self.assertNotIn("EVENT_PATH", workflow)
        self.assertNotIn("--snapshot-in-push", workflow)
        self.assertNotIn("snapshot_in_push", workflow)
        # The history fetch runs before the push path needs it, and it is a full
        # history (blobless, unshallowed when the checkout is shallow), not depth 1.
        self.assertIn(
            'git fetch --no-tags --filter=blob:none "${unshallow[@]}" origin "$PUSH_BEFORE" "$PUSH_AFTER"', workflow
        )
        self.assertIn("unshallow=(--unshallow)", workflow)
        self.assertLess(
            workflow.index('git fetch --no-tags --filter=blob:none "${unshallow[@]}"'),
            workflow.index("if ! history=$(snapshot_history_state)"),
        )
        # The answer about the whole push's snapshot diff still decides whether the
        # push path runs at all.
        self.assertIn('git diff --quiet "$PUSH_BEFORE" "$PUSH_AFTER" -- "$SNAPSHOT"', workflow)

    def test_the_origin_reason_reaches_the_issue_body(self):
        """The ancestry refusal reason must reach the review body renderer."""
        workflow = (self.ROOT / ".github/workflows/sync-vorobey-hackerpolice.yml").read_text(encoding="utf-8")
        self.assertIn(
            'origin_reason="snapshot ancestry contains a change not accounted for by a verified bot update or review"',
            workflow,
        )
        self.assertIn('--origin-reason "$origin_reason" ' + "\\", workflow)

    def test_publishing_steps_stage_only_the_two_data_files(self):
        """Broad adds could publish unrelated files left in the worktree.

        Both outputs are tracked, so the explicit pathspec is sufficient even
        if a maintainer adds an ignore rule. Keep the option separator and only
        the database/snapshot paths at each publishing site.
        """
        workflow = (self.ROOT / ".github/workflows/sync-vorobey-hackerpolice.yml").read_text(encoding="utf-8")
        self.assertNotIn("git add -A", workflow)
        self.assertNotIn("git add .", workflow)
        self.assertEqual(workflow.count('git add -- "$DATABASE" "$SNAPSHOT"'), 1)
        self.assertEqual(workflow.count('git -C "$fallback_dir" add -- "$DATABASE" "$SNAPSHOT"'), 1)
        self.assertNotIn("git add --force", workflow)
        self.assertIn("compare/$BASE_BRANCH...$BOT_BRANCH?expand=1", workflow)

    def test_fallback_fetch_populates_the_remote_tracking_ref_before_a_leased_push(self):
        """A branch-only fetch otherwise updates FETCH_HEAD, not the lease ref.

        Reproduce actions/checkout's narrow default-branch refspec in a local
        repository, then execute the fetch-and-push block from the workflow.
        The existing remote branch is deliberately unknown to the initial
        checkout and the local fallback branch has no upstream configured, so
        only an explicit lease expectation can push it safely.
        """
        workflow = (self.ROOT / ".github/workflows/sync-vorobey-hackerpolice.yml").read_text(encoding="utf-8")
        sync_block = self.job_block(workflow, "sync")
        fallback = next(
            block for block in sync_block.split("\n      - ") if block.startswith("name: Push branch and link")
        )
        fallback_lines = fallback.splitlines()
        lease_start = next(index for index, line in enumerate(fallback_lines) if line.strip() == "expected=''")
        lease_end = next(
            index
            for index in range(lease_start, len(fallback_lines))
            if fallback_lines[index].strip().startswith("git push --force-with-lease")
        )
        lease_script = "\n".join(line.strip() for line in fallback_lines[lease_start : lease_end + 1])
        fetch = next(line for line in lease_script.splitlines() if line.startswith("if git fetch --quiet origin"))
        branch_match = re.search(r"^\s*BOT_BRANCH:\s*(\S+)", workflow, re.MULTILINE)
        self.assertIsNotNone(branch_match)
        branch = branch_match.group(1)
        self.assertIn("+refs/heads/$BOT_BRANCH:refs/remotes/origin/$BOT_BRANCH", fetch)
        self.assertIn('git push --force-with-lease="refs/heads/$BOT_BRANCH:$expected"', lease_script)

        def git(directory: Path, *arguments: str) -> str:
            result = subprocess.run(
                ["git", *arguments],
                cwd=directory,
                capture_output=True,
                text=True,
                encoding="utf-8",
                check=True,
                timeout=30,
            )
            return result.stdout.strip()

        def run_lease_script(directory: Path, branch_name: str) -> None:
            """Execute the workflow's push block, quietly.

            Without capture, git writes its push and fetch progress straight to
            the test runner's console, so a passing suite prints remote URLs and
            branch names. Capturing it also puts the real output in the failure
            message, which ``check=True`` alone does not do.
            """
            result = subprocess.run(
                ["bash", "-c", lease_script],
                cwd=directory,
                env={**os.environ, "BOT_BRANCH": branch_name, "fallback_dir": str(directory)},
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=30,
            )
            self.assertEqual(result.returncode, 0, f"{result.stdout}\n{result.stderr}")

        def set_identity(directory: Path) -> None:
            git(directory, "config", "user.name", "test")
            git(directory, "config", "user.email", "test@example.invalid")

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            remote = root / "remote.git"
            source = root / "source"
            checkout = root / "checkout"

            def clone_from_remote(directory: Path) -> None:
                """Set up a checkout with the workflow's fetch refspec.

                Only ``main`` is fetched initially. The bot branch has no
                remote-tracking ref until the script explicitly fetches it;
                this test verifies that lease derivation path.
                """
                git(root, "init", str(directory))
                git(directory, "remote", "add", "origin", str(remote))
                git(directory, "config", "remote.origin.fetch", "+refs/heads/main:refs/remotes/origin/main")
                git(directory, "fetch", "origin", "main")
                set_identity(directory)
                git(directory, "checkout", "-B", "main", "origin/main")
                git(directory, "checkout", "-B", branch)

            git(root, "init", "--bare", str(remote))
            git(root, "init", str(source))
            set_identity(source)
            (source / "file.txt").write_text("base\n", encoding="utf-8")
            git(source, "add", "file.txt")
            git(source, "commit", "-m", "base")
            git(source, "remote", "add", "origin", str(remote))
            git(source, "push", "origin", f"HEAD:refs/heads/{branch}")
            git(source, "push", "origin", "HEAD:refs/heads/main")

            # The local fallback branch has no configured upstream.
            clone_from_remote(checkout)
            upstream = subprocess.run(
                ["git", "rev-parse", "--verify", "--abbrev-ref", "@{upstream}"],
                cwd=checkout,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=30,
            )
            self.assertNotEqual(upstream.returncode, 0)
            (checkout / "file.txt").write_text("bot update\n", encoding="utf-8")
            git(checkout, "add", "file.txt")
            git(checkout, "commit", "-m", "bot update")
            run_lease_script(checkout, branch)
            self.assertEqual(
                git(root, "--git-dir", str(remote), "rev-parse", f"refs/heads/{branch}"),
                git(checkout, "rev-parse", "HEAD"),
            )

            # On the first run, the remote bot branch is absent. A failed fetch must
            # leave an empty lease expectation that allows creation but never
            # authorizes overwriting an existing remote ref.
            git(source, "push", "origin", "--delete", branch)
            fresh = root / "fresh-checkout"
            clone_from_remote(fresh)
            (fresh / "file.txt").write_text("first bot run\n", encoding="utf-8")
            git(fresh, "add", "file.txt")
            git(fresh, "commit", "-m", "first bot run")
            run_lease_script(fresh, branch)
            self.assertEqual(
                git(root, "--git-dir", str(remote), "rev-parse", f"refs/heads/{branch}"),
                git(fresh, "rev-parse", "HEAD"),
            )

    @unittest.skipUnless(_HAS_CHECKER, _NEEDS_CHECKER)
    def test_the_shell_and_checker_require_one_quoted_PYTHON_VERSION_line(self):
        """Both readers require one two-space-indented, quoted version line.

        Neither reader verifies the containing YAML mapping. The shell step
        counts declarations before extracting a major.minor value, preventing
        malformed duplicates from hiding beside a valid line or corrupting
        ``GITHUB_OUTPUT``. The checker also rejects leading zeros and components
        longer than its digit limit; the shell extraction does not check those.
        """
        two = 'on:\n  schedule: []\n\nenv:\n  PYTHON_VERSION: "3.14"\n  PYTHON_VERSION: "3.15"\n\njobs: {}\n'
        malformed_duplicate = two.replace('  PYTHON_VERSION: "3.15"', '  PYTHON_VERSION: "3.15" # ignored suffix')
        malformed_single = two.replace('  PYTHON_VERSION: "3.15"\n', "").replace(
            'PYTHON_VERSION: "3.14"', 'PYTHON_VERSION: "3.14" # ignored suffix'
        )
        for invalid in (two, malformed_duplicate, malformed_single):
            with self.subTest(workflow=invalid), self.assertRaises(sync_module.SyncError):
                checker.current_series(invalid)
        with self.assertRaises(sync_module.SyncError):
            checker.current_series("on:\n  schedule: []\n\njobs: {}\n")

        check = (self.ROOT / ".github/workflows/python-version-check.yml").read_text(encoding="utf-8")
        step = next(
            (s for s in check.split("\n      - ") if s.startswith("name: Read the pinned version")),
            None,
        )
        self.assertIsNotNone(step, "the step that reads the pinned version is gone")
        body = step or ""
        guard = body.index("grep -cP")
        emit = body.index('echo "current=')
        self.assertLess(guard, emit, "the count must be checked before the output is written")
        self.assertIn('!= "1" ', body, "the step must accept exactly one PYTHON_VERSION line")
        self.assertIn("grep -cP '^  PYTHON_VERSION[[:blank:]]*:'", body)
        self.assertIn("grep -oP '^  PYTHON_VERSION: \"\\K[0-9]+\\.[0-9]+(?=\"$)'", body)

    def test_the_sync_inputs_cannot_silently_invert(self):
        """Keep the input types and event fallback that govern sync flags.

        ``dry_run`` and ``allow_mass_demotion`` must be booleans: the string
        ``"false"`` is truthy in a GitHub expression and would activate either
        flag. ``mode`` must be a choice and default to ``pull-request`` when an
        event has no manual mode input, so push and scheduled runs cannot commit.
        """
        workflow = (self.ROOT / ".github/workflows/sync-vorobey-hackerpolice.yml").read_text(encoding="utf-8")

        for name, declared in (("dry_run", "boolean"), ("allow_mass_demotion", "boolean")):
            self.assertRegex(
                workflow,
                rf"\n      {name}:\n(?:        [^\n]*\n)*?        type: {declared}\n",
                f"{name} must stay type: {declared} -- a string makes its flag always-on",
            )
            self.assertIn(
                f"${{{{ inputs.{name} && '--",
                workflow,
                f"{name}'s flag must stay conditional on the input",
            )

        self.assertRegex(
            workflow,
            r"\n      mode:\n(?:        [^\n]*\n)*?        type: choice\n",
            "mode must stay a choice so only the listed modes are reachable",
        )
        self.assertIn(
            "MODE: ${{ github.event_name == 'workflow_dispatch' && inputs.mode || 'pull-request' }}",
            workflow,
            "push and scheduled runs must default to pull-request mode",
        )

    def test_a_dry_run_of_the_version_check_publishes_nothing(self):
        """Keep both the pull-request and push fallback disabled for dry runs.

        The input must remain boolean because the string ``"false"`` is truthy
        in GitHub expressions. Each publishing step must check
        ``!inputs.dry_run`` and require an available upgrade; otherwise a dry
        run can publish, or a string input can suppress every real proposal.
        """
        check = (self.ROOT / ".github/workflows/python-version-check.yml").read_text(encoding="utf-8")

        self.assertRegex(
            check,
            r"\n      dry_run:\n(?:        [^\n]*\n)*?        type: boolean\n",
            "dry_run must be declared type: boolean -- a string inverts every guard below",
        )

        steps = [step for step in check.split("\n      - ") if step.startswith("name: ")]
        self.assertGreaterEqual(len(steps), 10, "the workflow stopped parsing into steps")
        writers = [
            step
            for step in steps
            if "peter-evans/create-pull-request@" in step or re.search(r"^\s*git push\b", step, re.MULTILINE)
        ]
        self.assertEqual(len(writers), 2, "expected exactly the pull request and its push fallback")

        for step in writers:
            title = step.split("\n", 1)[0]
            condition = next((line for line in step.split("\n") if line.strip().startswith("if:")), "")
            self.assertIn("!inputs.dry_run", condition, f"{title} can publish during a dry run")
            self.assertIn(
                "steps.check.outputs.upgrade == 'true'",
                condition,
                f"{title} would run without an upgrade to publish",
            )

    def test_python_upgrade_applies_the_exact_decision_without_refetching(self):
        """The pin tested and published must be the version the checker selected.

        Re-running the network-backed checker in a later step could observe
        different PyPI or runner-manifest data, producing a PR pin that was not
        the target used by setup-python and the evidence steps. The one check
        invocation therefore writes its own decision into the temporary
        checkout; that checkout is published only after the evidence runs.
        """
        check = (self.ROOT / ".github/workflows/python-version-check.yml").read_text(encoding="utf-8")
        steps = [step for step in check.split("\n      - ") if step.startswith("name: ")]
        decision = next((step for step in steps if step.startswith("name: Check each pinned tool")), None)
        self.assertIsNotNone(decision, "the version decision step is missing")
        assert decision is not None
        self.assertIn("id: check", decision)
        self.assertIn("scripts/python_version_check.py", decision)
        self.assertIn("--report", decision)
        self.assertIn("--write", decision, "the workflow must apply this invocation's own checked target")
        self.assertNotIn("name: Apply the upgrade", check, "a second network-backed decision can drift")
        self.assertLess(check.index(decision), check.index("name: Run the real sync on the CURRENT version"))

    def test_python_upgrade_avoids_version_specific_interpreter_apis(self):
        """The upgrade workflow must not depend on one interpreter's internals."""
        for name in ("sync-vorobey-hackerpolice.yml", "python-version-check.yml"):
            path = self.ROOT / ".github" / "workflows" / name
            with self.subTest(workflow=name):
                self.assertNotIn("sys.version_info", path.read_text(encoding="utf-8"))

    def test_python_upgrade_runs_the_full_ci_gate_on_the_proposed_version(self):
        """Do not rely on a PR event to test the interpreter that will be proposed.

        A pull request created with GITHUB_TOKEN may not start the normal
        pull_request checks. Run the exact pinned tools and gates here, on the
        proposed Python, before publishing the proposal.
        """
        check = (self.ROOT / ".github/workflows/python-version-check.yml").read_text(encoding="utf-8")
        steps = [step for step in check.split("\n      - ") if step.startswith("name: ")]
        setup = next(
            (step for step in steps if step.startswith("name: Verify the runner uses the proposed Python")), None
        )
        gate = next(
            (step for step in steps if step.startswith("name: Run the full CI checks on the proposed version")), None
        )
        self.assertIsNotNone(setup, "the proposed interpreter must be verified before its checks")
        self.assertIsNotNone(gate, "the upgrade workflow must run the full CI gate itself")
        assert setup is not None and gate is not None

        action_path = self.ROOT / ".github" / "actions" / "ci-checks" / "action.yml"
        self.assertTrue(action_path.is_file(), "the shared CI action is missing")
        action = action_path.read_text(encoding="utf-8")
        self.assertIn("uses: ./.github/actions/ci-checks", gate)
        for command in CI_CHECK_COMMANDS:
            self.assertIn(command, action)
        self.assertIn('TF2BD_TICKING_CLOCK: "1"', action)
        self.assertIn("continue-on-error: true", gate, "record failure evidence before the final gate")
        self.assertLess(check.index(setup), check.index(gate))
        self.assertLess(check.index(gate), check.index("name: Run the real sync on the PROPOSED version"))
        self.assertIn("timeout-minutes: 30", check.split("\n  check:\n", 1)[1].split("\n    steps:\n", 1)[0])

    def test_python_upgrade_pr_carries_failed_evidence_before_the_run_fails(self):
        """Evidence can fail without suppressing the proposal; the workflow run must still fail.

        The pull request body reports the suite and output-comparison outcomes.
        Opening the PR before the final failure step preserves that evidence for
        review instead of leaving it only in a run log.
        """
        check = (self.ROOT / ".github/workflows/python-version-check.yml").read_text(encoding="utf-8")
        steps = [step for step in check.split("\n      - ") if step.startswith("name: ")]

        def find_step(name):
            return next((step for step in steps if step.startswith(f"name: {name}")), None)

        describe = find_step("Describe the proposal")
        opener = find_step("Open a pull request")
        failure = find_step("Fail the run if the evidence did not hold")
        self.assertIsNotNone(describe)
        self.assertIsNotNone(opener)
        self.assertIsNotNone(failure)
        assert describe is not None and opener is not None and failure is not None

        self.assertIn('if [ "$SUITE" = "success" ]', describe)
        self.assertIn("The full CI check suite does NOT pass", describe)
        self.assertIn('if [ "$COMPARE" = "success" ]', describe)
        self.assertIn("did NOT pass the database/snapshot/report comparison", describe)
        self.assertIn("match after masking only their run-timestamp line", describe)
        self.assertIn("The full CI check suite did not pass", failure)

        compare = find_step("Compare the two sync outputs")
        self.assertIsNotNone(compare)
        assert compare is not None
        self.assertIn(
            "Database and snapshot bytes match; reports match after masking only their run-timestamp line.",
            compare,
        )

        condition = next((line for line in opener.splitlines() if line.strip().startswith("if:")), "")
        self.assertIn("steps.check.outputs.upgrade == 'true'", condition)
        self.assertIn("!inputs.dry_run", condition)
        self.assertNotIn("steps.suite", condition)
        self.assertNotIn("steps.sync_proposed", condition)
        self.assertNotIn("steps.compare", condition)
        self.assertLess(check.index(opener), check.index(failure), "evidence must reach the PR before the run fails")

        commit_message = opener.split("commit-message: |", 1)[1].split("\n          add-paths", 1)[0]
        self.assertIn("body records", commit_message)
        self.assertNotIn("The suite passes on it", commit_message)
        self.assertNotIn("byte-for-byte identical", commit_message)

    def test_python_pr_fallback_keeps_the_evidence_in_the_run_summary(self):
        """Preserve a copy-ready review body when the automatic PR action fails.

        The fallback does not create or update a PR body. It tries to push a
        branch and adds a compare link if that succeeds. Put the prepared evidence
        in the job summary before the push so it survives a publishing failure.
        """
        check = (self.ROOT / ".github/workflows/python-version-check.yml").read_text(encoding="utf-8")
        steps = [step for step in check.split("\n      - ") if step.startswith("name: ")]
        fallback = next(
            (step for step in steps if step.startswith("name: Push the branch and link a manual pull request")), None
        )
        self.assertIsNotNone(fallback, "the failed PR path must keep its manual recovery step")
        assert fallback is not None
        self.assertIn("steps.pr.outcome == 'failure'", fallback)
        self.assertIn('cat "$RUNNER_TEMP/pull-request-body.md"', fallback)
        self.assertIn('} >> "$GITHUB_STEP_SUMMARY"', fallback)
        self.assertLess(
            fallback.index('cat "$RUNNER_TEMP/pull-request-body.md"'),
            fallback.index("git push"),
            "record the evidence even if the fallback push fails",
        )

    def test_shipped_snapshot_is_a_usable_hackerpolice_list(self):
        snapshot = load_snapshot(self.ROOT / "snapshot" / "playerlist.vorobey-hackerpolice.json")
        self.assertIsNotNone(snapshot)
        index = snapshot[0] if snapshot is not None else None
        self.assertGreater(len(index.by_steamid), 1000)  # type: ignore[union-attr]
        # The byte-exact snapshot can include malformed rows, such as negative
        # account IDs. The index skips and reports them while retaining usable
        # entries. Keep the skipped share below 1% as a coarse guard against
        # broader upstream-format drift.
        self.assertLess(index.skipped * 100, index.total)  # type: ignore[union-attr]


class PublishingFallbackTests(unittest.TestCase):
    """Exercise the actual fallback shell after a PR action leaves a stale checkout."""

    ROOT = Path(__file__).resolve().parent.parent

    def test_fallback_publishes_the_captured_result_not_the_action_checkout(self):
        cases = (
            (
                "sync-vorobey-hackerpolice.yml",
                "Save the sync result for fallback publishing",
                "Push branch and link a manual pull request",
                "bot/sync",
                {"database.json": "new database\n", "snapshot/list.json": "new snapshot\n"},
                {"database.json": "sync-fallback/database.json", "snapshot/list.json": "sync-fallback/snapshot.json"},
            ),
            (
                "python-version-check.yml",
                "Save the upgrade for fallback publishing",
                "Push the branch and link a manual pull request",
                "bot/python",
                {".github/workflows/sync.yml": "new workflow\n"},
                {".github/workflows/sync.yml": "python-fallback/workflow.yml"},
            ),
        )

        def step(workflow: str, name: str) -> str:
            return next(part for part in workflow.split("\n      - ") if part.startswith(f"name: {name}\n"))

        def shell(block: str) -> str:
            return textwrap.dedent(block.split("        run: |\n", 1)[1])

        def run(command: list[str], cwd: Path, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                command, cwd=cwd, env=env, text=True, encoding="utf-8", capture_output=True, timeout=30
            )

        def git(cwd: Path, *args: str) -> str:
            result = run(["git", *args], cwd)
            self.assertEqual(result.returncode, 0, result.stderr)
            return result.stdout.strip()

        for workflow_name, capture_name, fallback_name, branch, outputs, saved in cases:
            with self.subTest(workflow=workflow_name), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                remote, checkout, runner = root / "remote.git", root / "checkout", root / "runner"
                runner.mkdir()
                git(root, "init", "--bare", str(remote))
                git(root, "init", str(checkout))
                git(checkout, "config", "user.name", "test")
                git(checkout, "config", "user.email", "test@example.invalid")
                git(checkout, "remote", "add", "origin", str(remote))
                for name in outputs:
                    path = checkout / name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text("base\n", encoding="utf-8")
                (checkout / "unrelated.txt").write_text("base unrelated\n", encoding="utf-8")
                git(checkout, "add", ".")
                git(checkout, "commit", "-m", "base")
                base = git(checkout, "rev-parse", "HEAD")
                git(checkout, "push", "origin", "HEAD:refs/heads/main")
                git(checkout, "push", "origin", f"HEAD:refs/heads/{branch}")

                workflow = (self.ROOT / ".github" / "workflows" / workflow_name).read_text(encoding="utf-8")
                capture, fallback = step(workflow, capture_name), step(workflow, fallback_name)
                self.assertLess(workflow.index(capture), workflow.index("      - name: Open "))
                self.assertIn("steps.pr.outcome == 'failure'", fallback)
                if workflow_name.startswith("sync-"):
                    self.assertIn("steps.sync.outcome == 'success'", capture)
                    self.assertIn("steps.sync.outputs.changed == 'true'", capture)
                    self.assertIn("env.MODE != 'commit'", capture)
                else:
                    self.assertIn("steps.check.outputs.upgrade == 'true'", capture)
                    self.assertIn("!inputs.dry_run", capture)
                for name, content in outputs.items():
                    (checkout / name).write_text(content, encoding="utf-8")

                binary = root / "bin"
                binary.mkdir()
                fake_gh = binary / "gh"
                fake_gh.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                fake_gh.chmod(0o755)
                github_output, summary = runner / "output", runner / "summary"
                env = {
                    **os.environ,
                    "PATH": f"{binary}{os.pathsep}{os.environ['PATH']}",
                    "RUNNER_TEMP": str(runner),
                    "GITHUB_WORKSPACE": str(checkout),
                    "GITHUB_OUTPUT": str(github_output),
                    "GITHUB_STEP_SUMMARY": str(summary),
                    "DATABASE": "database.json",
                    "SNAPSHOT": "snapshot/list.json",
                    "WORKFLOW": ".github/workflows/sync.yml",
                    "BOT_BRANCH": branch,
                    "BASE_BRANCH": "main",
                    "REPOSITORY": "example/project",
                    "CURRENT": "3.14",
                    "TARGET": "3.15",
                    "FALLBACK_BASE": base,
                }
                result = run(["bash", "-e", "-o", "pipefail", "-c", shell(capture)], checkout, env)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(github_output.read_text(encoding="utf-8"), f"base={base}\n")
                for name, captured in saved.items():
                    self.assertEqual((runner / captured).read_text(encoding="utf-8"), outputs[name])

                # Simulate an action that discarded the working files and left
                # a stale local bot branch checked out before reporting failure.
                git(checkout, "reset", "--hard", base)
                git(checkout, "checkout", "-B", branch)
                for name in outputs:
                    (checkout / name).write_text("stale\n", encoding="utf-8")
                (checkout / "unrelated.txt").write_text("stale unrelated\n", encoding="utf-8")
                git(checkout, "add", ".")
                git(checkout, "commit", "-m", "stale action output")
                (runner / "pull-request-body.md").write_text("review evidence\n", encoding="utf-8")

                # A missing captured file must not publish a stale branch.
                missing = runner / next(iter(saved.values()))
                saved_bytes = missing.read_bytes()
                missing.unlink()
                before = git(root, "--git-dir", str(remote), "rev-parse", f"refs/heads/{branch}")
                failed = run(["bash", "-e", "-o", "pipefail", "-c", shell(fallback)], checkout, env)
                self.assertNotEqual(failed.returncode, 0)
                self.assertEqual(git(root, "--git-dir", str(remote), "rev-parse", f"refs/heads/{branch}"), before)
                missing.write_bytes(saved_bytes)

                result = run(["bash", "-e", "-o", "pipefail", "-c", shell(fallback)], checkout, env)
                self.assertEqual(result.returncode, 0, result.stderr)
                head = git(root, "--git-dir", str(remote), "rev-parse", f"refs/heads/{branch}")
                self.assertEqual(git(root, "--git-dir", str(remote), "rev-parse", f"{head}^"), base)
                for name, content in outputs.items():
                    shown = run(["git", "--git-dir", str(remote), "show", f"{head}:{name}"], root)
                    self.assertEqual(shown.returncode, 0, shown.stderr)
                    self.assertEqual(shown.stdout, content)
                self.assertEqual(git(root, "--git-dir", str(remote), "show", f"{head}:unrelated.txt"), "base unrelated")
                self.assertIn("compare/main...", summary.read_text(encoding="utf-8"))
                self.assertEqual(git(checkout, "branch", "--show-current"), branch)
                self.assertEqual(git(checkout, "worktree", "list", "--porcelain").count("worktree "), 1)


class RestorePointShellTests(unittest.TestCase):
    """Distinguish an absent snapshot path from an unreadable Git object."""

    def test_missing_blob_is_not_verified_absence(self):
        workflow = (Path(__file__).resolve().parents[1] / ".github/workflows/sync-vorobey-hackerpolice.yml").read_text(
            encoding="utf-8"
        )
        guard = next(
            part for part in workflow.split("\n      - ") if part.startswith("name: Stop for review when the snapshot")
        )
        function = (
            "restore_snapshot_absent() {"
            + guard.split("restore_snapshot_absent() {", 1)[1].split("\n          }", 1)[0]
            + "\n          }"
        )
        with tempfile.TemporaryDirectory() as temporary:
            checkout = Path(temporary) / "checkout"
            checkout.mkdir()

            def run(command: list[str], cwd: Path, env: dict[str, str] | None = None):
                return subprocess.run(
                    command, cwd=cwd, env=env, capture_output=True, text=True, encoding="utf-8", timeout=30
                )

            def git(*args: str) -> str:
                result = run(["git", *args], checkout)
                self.assertEqual(result.returncode, 0, result.stderr)
                return result.stdout.strip()

            git("init", "-q")
            git("config", "user.name", "test")
            git("config", "user.email", "test@example.invalid")
            snapshot = checkout / "snapshot/playerlist.vorobey-hackerpolice.json"
            snapshot.parent.mkdir(parents=True)
            snapshot.write_text('{"players": []}\n', encoding="utf-8")
            git("add", ".")
            git("commit", "-m", "with snapshot")
            with_blob = git("rev-parse", "HEAD")
            blob = git("rev-parse", f"{with_blob}:snapshot/playerlist.vorobey-hackerpolice.json")
            git("rm", "snapshot/playerlist.vorobey-hackerpolice.json")
            git("commit", "-m", "without snapshot")
            without_path = git("rev-parse", "HEAD")

            # Keep the commit and tree, but remove only the referenced loose
            # blob. The path is still present in the commit tree.
            object_path = checkout / ".git/objects" / blob[:2] / blob[2:]
            self.assertTrue(object_path.is_file())
            object_path.unlink()
            self.assertNotEqual(
                run(
                    ["git", "cat-file", "-e", f"{with_blob}:snapshot/playerlist.vorobey-hackerpolice.json"], checkout
                ).returncode,
                0,
            )
            self.assertTrue(git("ls-tree", with_blob, "--", "snapshot/playerlist.vorobey-hackerpolice.json"))

            def absent(sha: str) -> int:
                env = {**os.environ, "SNAPSHOT": "snapshot/playerlist.vorobey-hackerpolice.json"}
                return run(
                    ["bash", "-c", function + '\nrestore_snapshot_absent "$1"\n', "bash", sha], checkout, env
                ).returncode

            self.assertNotEqual(absent(with_blob), 0, "an unreadable referenced blob was called a verified absence")
            self.assertEqual(absent(without_path), 0, "a genuinely absent path was not accepted")
            self.assertNotEqual(absent("0" * 40), 0, "a missing commit was called a verified absence")


class MergedPullRequestShellTests(unittest.TestCase):
    """Exercise merged-PR attribution with real Git objects and mocked API data."""

    def test_merged_pr_requires_the_recorded_merge_and_bot_head_history(self):
        workflow = (Path(__file__).resolve().parents[1] / ".github/workflows/sync-vorobey-hackerpolice.yml").read_text(
            encoding="utf-8"
        )
        guard = next(
            part for part in workflow.split("\n      - ") if part.startswith("name: Stop for review when the snapshot")
        )
        function = (
            "merged_bot_pull_matches_head() {"
            + guard.split("merged_bot_pull_matches_head() {", 1)[1].split("\n          }", 1)[0]
            + "\n          }"
        )

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            remote = root / "remote.git"
            checkout = root / "checkout"
            binary = root / "bin"
            runner = root / "runner"
            binary.mkdir()
            runner.mkdir()

            def run(command: list[str], cwd: Path, env: dict[str, str] | None = None):
                return subprocess.run(
                    command, cwd=cwd, env=env, capture_output=True, text=True, encoding="utf-8", timeout=30
                )

            def git(cwd: Path, *args: str) -> str:
                result = run(["git", *args], cwd)
                self.assertEqual(result.returncode, 0, result.stderr)
                return result.stdout.strip()

            git(root, "init", "--bare", str(remote))
            git(root, "init", str(checkout))
            git(checkout, "config", "user.name", "test")
            git(checkout, "config", "user.email", "test@example.invalid")
            git(checkout, "remote", "add", "origin", str(remote))
            snapshot = checkout / "snapshot/playerlist.vorobey-hackerpolice.json"
            snapshot.parent.mkdir(parents=True)
            snapshot.write_text('{"players": []}\n', encoding="utf-8")
            git(checkout, "add", ".")
            git(checkout, "commit", "-m", "base")
            base = git(checkout, "rev-parse", "HEAD")
            main_branch = git(checkout, "symbolic-ref", "--short", "HEAD")
            git(checkout, "push", "origin", f"HEAD:refs/heads/{main_branch}")

            # A bot-created branch changes the snapshot and is merged with a
            # separate merge commit. The head and merged trees have the same blob.
            git(checkout, "checkout", "-qb", "bot/vorobey-hackerpolice-sync")
            snapshot.write_text('{"players": [{"steamid": "[U:1:1]"}]}\n', encoding="utf-8")
            git(checkout, "add", ".")
            git(checkout, "commit", "-m", "bot update")
            first_head = git(checkout, "rev-parse", "HEAD")
            snapshot.write_text('{"players": [{"steamid": "[U:1:2]"}]}\n', encoding="utf-8")
            git(checkout, "add", ".")
            git(checkout, "commit", "-m", "second bot update")
            head = git(checkout, "rev-parse", "HEAD")
            git(checkout, "push", "origin", "HEAD:refs/heads/bot/vorobey-hackerpolice-sync")
            git(checkout, "checkout", "-q", main_branch)
            (checkout / "main.txt").write_text("main\n", encoding="utf-8")
            git(checkout, "add", "main.txt")
            git(checkout, "commit", "-m", "mainline")
            git(checkout, "merge", "--no-ff", "bot/vorobey-hackerpolice-sync", "-m", "merge bot PR")
            merge = git(checkout, "rev-parse", "HEAD")
            git(checkout, "push", "origin", f"HEAD:refs/heads/{main_branch}")

            # Keep a separate deletion commit for the missing-blob control.
            git(checkout, "checkout", "-qb", "deleted", base)
            git(checkout, "rm", "snapshot/playerlist.vorobey-hackerpolice.json")
            git(checkout, "commit", "-m", "delete snapshot")
            deleted = git(checkout, "rev-parse", "HEAD")
            git(checkout, "push", "origin", "HEAD:refs/heads/deleted")
            git(checkout, "checkout", "-q", main_branch)

            fake_gh = binary / "gh"
            fake_gh.write_text(
                "#!/bin/sh\n"
                'case " $* " in\n'
                "  *base.sha*)\n"
                # The extended query carries the base SHA, author type, PR
                # number, and recorded merge commit after the original fields.
                '    printf \'true\\tclosed\\tmain\\tbot/vorobey-hackerpolice-sync\\t%s\\t%s\\t%s\\t%s\\t%s\\t42\\t%s\\n\' "$FAKE_HEAD_SHA" "$FAKE_PR_AUTHOR" "$FAKE_HEAD_REPO" "$FAKE_BASE_SHA" "$FAKE_PR_AUTHOR_TYPE" "$FAKE_MERGE_SHA"\n'
                "    ;;\n"
                "  *user.login*)\n"
                '    printf \'true\\tclosed\\tmain\\tbot/vorobey-hackerpolice-sync\\t%s\\t%s\\t%s\\n\' "$FAKE_HEAD_SHA" "$FAKE_PR_AUTHOR" "$FAKE_HEAD_REPO"\n'
                "    ;;\n"
                "  *) exit 1 ;;\n"
                "esac\n",
                encoding="utf-8",
            )
            fake_gh.chmod(0o755)
            env = {
                **os.environ,
                "PATH": f"{binary}{os.pathsep}{os.environ['PATH']}",
                "REPOSITORY": "example/project",
                "BASE_BRANCH": "main",
                "BOT_BRANCH": "bot/vorobey-hackerpolice-sync",
                "SNAPSHOT": "snapshot/playerlist.vorobey-hackerpolice.json",
                "RUNNER_TEMP": str(runner),
                "FAKE_BASE_SHA": base,
                "FAKE_HEAD_SHA": head,
                "FAKE_MERGE_SHA": merge,
                "FAKE_PR_AUTHOR": "github-actions[bot]",
                "FAKE_PR_AUTHOR_TYPE": "Bot",
                "FAKE_HEAD_REPO": "example/project",
                "FAKE_HEAD_IDENTITY": "bot",
                "FAKE_HUMAN_SHA": "",
            }
            script = f"""
set -euo pipefail
sha_pattern='^([0-9a-f]{{40}}|[0-9a-f]{{64}})$'
github_commit_identity() {{
  if [[ "$1" == "$FAKE_HUMAN_SHA" ]]; then printf 'human\\n';
  elif [[ "$1" == "$FAKE_HEAD_SHA" ]]; then printf '%s\\n' "$FAKE_HEAD_IDENTITY";
  else printf 'bot\\n'; fi
}}
{function}
merged_bot_pull_matches_head "$1"
"""

            def matches(sha: str, cwd: Path = checkout) -> int:
                result = run(["bash", "-c", script, "bash", sha], cwd, env)
                return result.returncode

            # A genuine bot PR remains a valid control.
            self.assertEqual(matches(merge), 0)

            # A later human commit on the bot branch must not be laundered by
            # the PR's original bot authorship or by equal final blobs.
            env["FAKE_HEAD_IDENTITY"] = "human"
            self.assertNotEqual(matches(merge), 0, "a human head commit was accepted")
            env["FAKE_HEAD_IDENTITY"] = "bot"
            env["FAKE_HUMAN_SHA"] = first_head
            self.assertNotEqual(matches(merge), 0, "a human non-head commit was accepted")
            env["FAKE_HUMAN_SHA"] = ""

            # The requested commit must be the PR's recorded merge result, not
            # merely the branch head with matching snapshot bytes.
            self.assertNotEqual(matches(head), 0, "a direct head commit was accepted as the merge")

            # PR authorship, its type, and source repository are server-provided
            # identity, not information that a branch name can supply.
            env["FAKE_PR_AUTHOR"] = "human"
            self.assertNotEqual(matches(merge), 0, "a human-authored PR was accepted")
            env["FAKE_PR_AUTHOR"] = "github-actions[bot]"
            env["FAKE_PR_AUTHOR_TYPE"] = "User"
            self.assertNotEqual(matches(merge), 0, "a non-bot PR author type was accepted")
            env["FAKE_PR_AUTHOR_TYPE"] = "Bot"
            env["FAKE_HEAD_REPO"] = "fork/project"
            self.assertNotEqual(matches(merge), 0, "a fork-head PR was accepted")
            env["FAKE_HEAD_REPO"] = "example/project"

            # Empty failed blob lookups must never compare equal.
            env["FAKE_HEAD_SHA"] = deleted
            env["FAKE_MERGE_SHA"] = deleted
            self.assertNotEqual(matches(deleted), 0, "a missing snapshot blob was accepted")

            # The same proof must work after a shallow clone has fetched the
            # missing ancestry; a shallow checkout is not a reason to guess.
            env["FAKE_HEAD_SHA"] = head
            env["FAKE_MERGE_SHA"] = merge
            shallow = root / "shallow"
            git(root, "clone", "--depth=1", f"file://{remote}", str(shallow))
            self.assertEqual(matches(merge, shallow), 0, "a shallow checkout could not verify the PR")

            # A range beyond the explicit bound must fail closed, even when all
            # commits have bot identities and the final blobs are readable.
            git(checkout, "checkout", "-qb", "oversized", base)
            for index in range(101):
                git(checkout, "commit", "--allow-empty", "-m", f"oversized {index}")
            oversized_head = git(checkout, "rev-parse", "HEAD")
            git(checkout, "push", "--force", "origin", "HEAD:refs/heads/bot/vorobey-hackerpolice-sync")
            git(checkout, "checkout", "-q", main_branch)
            git(checkout, "merge", "--no-ff", "oversized", "-m", "merge oversized PR")
            oversized_merge = git(checkout, "rev-parse", "HEAD")
            git(checkout, "push", "origin", f"HEAD:refs/heads/{main_branch}")
            env["FAKE_HEAD_SHA"] = oversized_head
            env["FAKE_MERGE_SHA"] = oversized_merge
            self.assertNotEqual(matches(oversized_merge), 0, "an oversized PR range was accepted")


if __name__ == "__main__":
    unittest.main(verbosity=2)
