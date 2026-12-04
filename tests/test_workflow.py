"""Tests for the workflows, CI configuration and repository invariants."""

from __future__ import annotations

import ast
import builtins
import fnmatch
import importlib
import inspect
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import ClassVar

from _support import (
    player,
    run_sync_and_read_outputs,
)

import playerlist
import policy
import sources
import sync_vorobey_hackerpolice as sync_module
from playerlist import (
    dumps,
    load,
    validate,
)
from policy import is_racist_proof
from sources import (
    load_snapshot,
)

# The monthly Python-version check is a separate tool: the daily sync never
# imports it, and a maintainer may reasonably keep the sync without it. A plain
# import made this whole module fail to load in that case, taking all of its
# tests -- the ones that guard the sync itself -- down with a feature the sync
# does not use. One test below needs it; everything else here does not.
try:
    import python_version_check as checker
except ImportError:
    checker = None

_HAS_CHECKER = checker is not None
_NEEDS_CHECKER = "needs scripts/python_version_check.py, which the daily sync never imports"


class WorkflowContractTests(unittest.TestCase):
    """The workflow is code too, and part of the bot's behavior and security.

    A renamed CLI flag, a step output nobody writes any more, a report path that
    drifted from the pull-request body, an unpinned action or a check that no
    longer gates publishing could break the bot silently. Pin the contract in
    the suite instead.
    """

    root = Path(__file__).resolve().parent.parent
    workflow_path = root / ".github" / "workflows" / "sync-vorobey-hackerpolice.yml"

    @classmethod
    def setUpClass(cls):
        cls.workflow = cls.workflow_path.read_text(encoding="utf-8")

    #: The workflows this bot owns. The rules below are ours -- SHA-pinned
    #: actions, no blanket permissions, nothing untrusted reaching a shell --
    #: and they apply to these two files.
    OWN_WORKFLOWS: ClassVar[tuple[str, ...]] = (
        "python-version-check.yml",
        "sync-vorobey-hackerpolice.yml",
    )

    #: A workflow that runs one of these is running this bot, whatever it is
    #: called, so it must be listed above and held to the same rules.
    OWN_ENTRY_POINTS: ClassVar[tuple[str, ...]] = (
        "scripts/sync_vorobey_hackerpolice.py",
        "scripts/python_version_check.py",
    )

    def workflow_files(self) -> list[Path]:
        """The bot's own workflows, by name, with the rules below applied to all.

        Deliberately NOT a glob of the directory. A glob applied this suite's
        security rules to every workflow in the repository, including any the
        maintainer adds for their own purposes -- and an ordinary one trips
        them at once: actions/checkout@v4 is not a SHA, permissions are
        not {}, a continue-on-error step has no handler, a commit message
        reaches a shell. The checks gate the scheduled sync, so adding a
        perfectly normal workflow of their own would have stopped the bot.

        That is the rule in
        ``test_a_change_to_any_file_the_suite_reads_runs_the_checks``,
        and the glob broke it in a self-reinforcing way: reading
        every workflow made every workflow a file the suite reads, which then
        required every workflow to sit in the sync's paths filter too.

        Naming the files cannot let one of OUR new workflows escape the rules
        either -- test_no_workflow_of_ours_escapes_these_rules fails if a
        workflow runs the bot without being listed here.
        """
        directory = self.root / ".github" / "workflows"
        paths = [directory / name for name in self.OWN_WORKFLOWS if (directory / name).is_file()]
        self.assertGreaterEqual(len(paths), 2, "expected the sync and the version check")
        return paths

    def test_no_workflow_of_ours_escapes_these_rules(self):
        """A workflow that runs the bot must be on the list above.

        The list is what keeps the rules off the maintainer's workflows; this
        is what keeps ours from slipping out of them. Ownership is decided by
        what a workflow RUNS, not by its name, so renaming one changes
        nothing. A file that merely sits in the directory is read here and
        nowhere else, and is never held to any rule -- undecodable bytes and
        unreadable files included, both of which are skipped rather than
        raised.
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
        """A checkbox wired to nothing is worse than no checkbox at all.

        Each optional flag travels in two halves: an ``env:`` entry that turns
        the input into a flag or an empty string, and a ``$VAR`` on the sync
        command line that spends it. Every existing check guards the first
        half -- the input stays boolean, the expression stays conditional, the
        flag names a real option -- and nothing guards the second.

        Delete either ``$VAR`` line and the whole suite still passes while the
        control silently stops working. For ``allow_mass_demotion`` that kills
        the one escape hatch every paused-demotion message tells a maintainer
        to use. For ``dry_run`` it is worse than silence: someone ticks "report
        the changes without updating the database" and the bot writes anyway.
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

    def test_it_always_demotes(self):
        """Without --demote the bot never applies a single demotion."""
        self.assertIn("--demote", set(re.findall(r"--[a-z][a-z-]*", self.sync_invocation())))

    def test_it_passes_the_files_from_the_environment(self):
        invocation = self.sync_invocation()
        self.assertIn('--database "$DATABASE"', invocation)
        self.assertIn('--snapshot "$SNAPSHOT"', invocation)

    def test_every_step_output_it_reads_is_one_the_run_writes(self):
        written = run_sync_and_read_outputs(
            database=dumps({"players": [player("[U:1:1]", ["cheater"])]}),
            snapshot=dumps({"players": []}),
            source=dumps({"players": [player("[U:1:1]", ["cheater"])]}),
        )
        read = set(re.findall(r"steps\.sync\.outputs\.([a-z_]+)", self.workflow))
        self.assertTrue(read, "the workflow reads no step output at all")
        self.assertEqual(read - set(written), set(), "the workflow reads an output nothing writes")

    def test_the_publish_steps_require_a_successful_sync(self):
        """Renaming a publishing step must not quietly exempt it from the gate.

        The scan finds steps by name, so a rename would match nothing and the
        gate loop would assert nothing. Find the publishing steps a second
        way -- by what they do rather than by their name: the
        create-pull-request action, or a git push of a branch -- and require
        the two sets to name the same steps before trusting the result.
        """
        steps = [step for step in self.workflow.split("\n      - ") if step.startswith("name: ")]

        def step_name(step: str) -> str:
            return step.split("\n", 1)[0].removeprefix("name: ").strip()

        by_name = [
            step
            for step in steps
            if re.match(r"name: (?:Open or update pull request|Push branch|Commit directly)", step)
        ]
        # Whatever a step is called, opening or updating the pull request
        # (the shared action) or pushing a branch (the fallback and the
        # direct commit) publishes. Finding the steps this way catches a
        # rename that would drop one from the name scan, and any publishing
        # step added later that nobody remembered to add to it.
        by_effect = [
            step
            for step in steps
            if "uses: peter-evans/create-pull-request@" in step
            or re.search(r"^\s*git push\b", step, re.MULTILINE) is not None
        ]
        self.assertEqual(
            {step_name(step) for step in by_name},
            {step_name(step) for step in by_effect},
            "a step publishes without being one of the three the gate expects, or a publisher was renamed",
        )
        self.assertEqual(
            {step_name(step) for step in by_effect},
            {
                "Open or update pull request",
                "Push branch and link a manual pull request",
                "Commit directly to the default branch",
            },
            "expected the pull request, the fallback push and the direct commit",
        )
        for block in by_effect:
            self.assertIn("steps.sync.outcome == 'success'", block, "publishing must not run after a failed sync")
            self.assertIn("steps.sync.outputs.changed == 'true'", block)

    def test_a_refused_removal_is_announced_above_the_report(self):
        """ "Nothing to do" is the one thing a blocked demotion does not mean.

        The brake keeps every player in place when too much of the upstream
        list vanishes at once. Promotions still run, so on most days a pull
        request carries the explanation. On a day with no promotions nothing
        is published at all, and the run then looks exactly like a quiet day
        while removals stay unapplied indefinitely -- a state that persists
        until a person decides, and that nothing else on the page announces.

        It stays green deliberately: the refusal is correct, it is the safe
        direction to fail in, and a daily red cross for a self-healing
        condition teaches a maintainer to ignore red. So the run says it in
        words instead, above the report, where someone checking whether they
        are needed will actually see it.
        """
        steps = [step for step in self.workflow.split("\n      - ") if step.startswith("name: ")]
        names = [step.split("\n", 1)[0].removeprefix("name: ").strip() for step in steps]
        flag = next((step for step in steps if step.startswith("name: Flag a demotion")), None)
        self.assertIsNotNone(flag, "no step announces a refused removal")
        self.assertLess(
            names.index("Flag a demotion the brake refused to apply"),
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
        # This box is written before anything is saved, so it cannot report a
        # save as done. It once opened "Promotions applied as normal", which a
        # failed commit turned into a lie in bold at the top of the page --
        # retracted only by the CAUTION box far below. Claims about the
        # database are only safe here when they are negative ("was demoted"),
        # because a refusal stays a refusal whether or not the run saves.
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
            names.index("Flag a demotion the brake refused to apply"),
            min(saving),
            "the box is written before any save, so it must not describe one",
        )
        self.assertNotRegex(
            box,
            r"\b(applied|saved|committed|published|written)\b",
            f"the box cannot claim a save it runs too early to know about: {box}",
        )

    def test_the_blocked_demotion_note_names_a_control_that_exists(self):
        """Advice that names a thing the reader cannot find is worse than none.

        When the brake stops a mass demotion, the note is the only guidance
        anyone gets, and it is read on a run page by someone who has never
        typed a command. It therefore names the checkbox on the Run workflow
        dialog -- where GitHub shows an input's description as its label. The
        quoted words and that description have to agree, or the instruction
        sends a maintainer looking for a control that is labeled something
        else entirely.
        """
        source = inspect.getsource(sync_module._plan_demotion)
        quoted = re.search(r'again with "([^"]+)" ', source)
        self.assertIsNotNone(quoted, "the skipped-demotion note must name the option to tick")
        label = quoted.group(1)
        description = re.search(r"allow_mass_demotion:\n(?:\s*#[^\n]*\n)*\s*description: \"([^\"]+)\"", self.workflow)
        self.assertIsNotNone(description, "the workflow must offer the override as an input")
        self.assertTrue(
            description.group(1).lower().startswith(label.lower()),
            f"the note says to tick {label!r}, the dialog shows {description.group(1)!r}",
        )
        self.assertIn("--allow-mass-demotion", source, "keep the flag for anyone running it by hand")

    def test_a_run_that_could_not_save_says_so_on_the_page_it_already_wrote(self):
        """A red cross is not an explanation; the page has to retract itself.

        The report is appended to the summary before anything publishes, and
        it states the outcome as fact -- "updated", "attributes are changed".
        Let the push fail afterward and that page survives unchanged as the
        only readable account of the run, describing work that was discarded
        with the runner. The maintainer this is written for has said they
        would not know where else to look, so the retraction has to land on
        the same page, and it has to be the last step in the job or failure()
        cannot have seen the publisher that failed.
        """
        steps = [step for step in self.workflow.split("\n      - ") if step.startswith("name: ")]
        self.assertGreaterEqual(len(steps), 8, "the workflow stopped parsing into steps")
        retraction = steps[-1]
        self.assertTrue(
            retraction.startswith("name: Correct the summary"),
            f"the retraction must be the last step, found: {retraction.splitlines()[0]}",
        )
        condition = next(line for line in retraction.splitlines() if line.strip().startswith("if:"))
        self.assertIn("failure()", condition)
        self.assertIn("steps.sync.outcome == 'success'", condition, "a failed sync writes its own caution")
        self.assertIn('>> "$GITHUB_STEP_SUMMARY"', retraction, "the retraction must reach the summary page")
        quoted = [
            line.split('echo "', 1)[1].rsplit('"', 1)[0]
            for line in retraction.splitlines()
            if line.strip().startswith('echo "')
        ]
        self.assertIn("> [!CAUTION]", quoted)
        self.assertTrue(
            all(line.startswith(">") for line in quoted if line),
            f"every line must stay inside the callout: {quoted}",
        )
        self.assertTrue(
            any("not" in line.lower() and "saved" in line.lower() for line in quoted),
            f"the retraction must say the changes were not saved: {quoted}",
        )
        # "the player list is unchanged" leaves a reader working out which file
        # on which branch that means, while they are already lost enough to be
        # reading a failure notice. Name all three.
        for named in ("$DATABASE", "$SNAPSHOT", "$BASE_BRANCH"):
            self.assertIn(named, retraction, f"say exactly what was left untouched: {named}")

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

    def test_every_action_is_pinned_to_a_commit_and_says_which_release_it_is(self):
        """Scans EVERY workflow, not just the sync.

        These rules were written for the sync because it was the only workflow.
        A second one arrived and inherited none of them -- an unpinned action in
        it would have been just as exploitable, and nothing would have said so.
        """
        workflows = self.workflow_files()
        total = 0
        for path in workflows:
            uses = re.findall(r"uses:\s*(\S+)\s*(#[^\n]*)?", path.read_text(encoding="utf-8"))
            total += len(uses)
            for reference, comment in uses:
                repository, _, sha = reference.partition("@")
                with self.subTest(workflow=path.name, action=reference):
                    self.assertRegex(repository, r"^[\w.-]+/[\w.-]+$")
                    self.assertRegex(sha, r"^[0-9a-f]{40}$", f"{reference} is not pinned to a commit SHA")
                    self.assertRegex(comment or "", r"#\s*v\d", f"{reference} needs its release tag in a comment")
        self.assertGreaterEqual(total, 3)

    def test_the_same_action_is_pinned_to_the_same_commit_everywhere(self):
        """Two workflows on two SHAs of one action is a half-finished update.

        Whichever is older keeps running, and an audit of one file says the
        repository is current while the other is not.
        """
        pins: dict[str, set[str]] = {}
        for path in self.workflow_files():
            for reference, _ in re.findall(r"uses:\s*(\S+)\s*(#[^\n]*)?", path.read_text(encoding="utf-8")):
                repository, _, sha = reference.partition("@")
                pins.setdefault(repository, set()).add(sha)
        for repository, shas in sorted(pins.items()):
            with self.subTest(action=repository):
                self.assertEqual(len(shas), 1, f"{repository} is pinned to {len(shas)} different commits")

    def test_no_workflow_grants_permissions_globally(self):
        """Least privilege is a property of the repository, not of one file."""
        for path in self.workflow_files():
            text = path.read_text(encoding="utf-8")
            with self.subTest(workflow=path.name):
                self.assertIn("\npermissions: {}\n", text, f"{path.name} must start from no permissions")

    def test_no_workflow_interpolates_untrusted_text_into_a_shell(self):
        """``${{ }}`` inside run: is how a workflow gets a shell injected.

        Values that an outside account can influence -- a title, a branch name,
        a body -- must reach the shell through env:, where they stay data.
        Static repository settings are fine, so the check lists what is allowed
        rather than trying to recognize what is dangerous.
        """
        safe = re.compile(
            r"^(env|inputs|vars|matrix|runner|job|strategy)\.[\w.-]+$"
            r"|^(github\.(repository|repository_owner|ref|ref_name|sha|run_id|run_number|workspace|token|event_name))$"
            r"|^steps\.[\w-]+\.(outcome|conclusion)$"
            r"|^secrets\.[\w]+ \|\| github\.token$"
        )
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
                for expression in re.findall(r"\$\{\{\s*([^}]+?)\s*\}\}", block):
                    with self.subTest(workflow=path.name, expression=expression):
                        self.assertRegex(expression, safe, f"{expression} reaches a shell; pass it through env:")
        self.assertGreaterEqual(scanned, 20, "the workflows run far more shell than this; the scan is not finding it")

    def test_a_step_allowed_to_fail_is_either_handled_or_declared_best_effort(self):
        """``continue-on-error`` turns a failure into silence. Silence needs a plan.

        The flag is right for two different reasons and the difference matters.
        Evidence steps use it so the run can keep going and attach the failure
        to a pull request a human reads -- their outcome must then be read back
        somewhere, or the job goes green with a broken result. Housekeeping
        steps use it because their failure genuinely does not matter, and that
        has to be said out loud rather than inferred from the absence of a
        reader.

        Without this test the two are indistinguishable in review: adding a
        fourth evidence step and forgetting to name it in the final gate looks
        exactly like deliberate best-effort cleanup, and the only symptom is a
        green tick on an upgrade nobody verified.

        Read with the same plain-text scan the other checks here use: PyYAML is
        not a dependency of this suite, and adding one so a test can read a
        workflow would put the bot's checks at the mercy of a package it does
        not otherwise need.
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
        """The test above reads the pairing one way. This reads it the other.

        A step guarded by ``steps.X.outcome == 'failure'`` can only ever run
        because X is marked ``continue-on-error``. Without it the job stops at
        X, so the fallback is skipped, and a recovery path written precisely
        for that failure never executes.

        Deleting that one line from the pull request step leaves the whole
        suite green while the manual-branch fallback becomes unreachable: an
        automatic pull request that fails on permissions would no longer push
        the branch for a human to open by hand, and the comment above it
        promising the failure is "handled by the fallback step below" would be
        false.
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
        """The summary step is the one place a red run explains itself.

        Default step conditions mean "only if everything so far worked", which
        is the opposite of what a report is for. Drop ``always()`` and a run
        that fails before it -- an unreachable list, an unreadable snapshot --
        shows a bare red cross with no report, exactly when someone needs to
        read one. The body already guards on the file existing, so running it
        on a failed run is safe.
        """
        lines = self.workflow.splitlines()
        index = next(
            (i for i, line in enumerate(lines) if line.strip() == "- name: Show report in the job summary"),
            None,
        )
        self.assertIsNotNone(index, "no step shows the report")
        assert index is not None
        self.assertIn(
            "if: always()",
            self._step_text(lines, index),
            "the report must be written even when an earlier step failed",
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

    # Files that belong to the maintainer and not to the sync. Spelled in halves
    # so this tuple does not match itself when the scan below reads this file.
    MAINTAINER_OWNED = (
        "READ" + "ME.md",
        "pyproj" + "ect.toml",
        "rules.garou" + "3299.json",
        "depend" + "abot.yml",
    )

    def test_no_test_reads_a_file_the_bot_does_not_need(self):
        """A check that can fail over the README is an off-switch for the sync.

        This is not hypothetical. A merge deleted a data file that one test
        still loaded, the checks went red, and because the scheduled run is
        gated on them the bot stopped publishing until someone noticed days
        later. Nothing the sync does not read may be allowed to fail a test.

        Prose is exempt, so the rule can be explained where it is enforced:
        unparsing the tree drops comments, and the docstrings come off first.
        Every function is scanned, not only the tests, because the read that
        caused that outage sat two helpers deep and a scan of test bodies
        alone would have missed it.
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
                    self.assertEqual(found, [], f"{path.name} reads {name}, which the bot never does")

    def test_a_change_to_any_file_the_suite_reads_runs_the_checks(self):
        """Every file these tests read must be able to trigger them.

        If one of these paths fell out of the workflow filter, a change to it
        could bypass the assertion that guards it.

        The list below is deliberately short: it holds only what the sync
        actually needs -- the database it edits, the snapshot it compares
        against, the code, and the two git settings that govern its own
        commits. Everything else in this repository belongs to the
        maintainer. README.md, rules.garou3299.json, pyproject.toml and the
        Dependabot config may be rewritten or deleted outright and no test
        here will object, because a test that fails over one of them would
        take the bot offline over a file the bot never reads.

        Both of OUR workflows are on the list, because the assertions above
        read them. A workflow the maintainer adds is not: nothing here reads
        it, so by the rule in this docstring it must not be able to fail a
        check. That is why workflow_files() names our two rather than globbing
        the directory -- globbing made every workflow a file the suite reads,
        which dragged the maintainer's into this list too.
        """
        block = self.workflow.split("  pull_request:\n", 1)[1].split("\npermissions:", 1)[0]
        patterns = re.findall(r'^\s+- "([^"]+)"', block, re.MULTILINE)
        self.assertTrue(patterns, "the pull_request trigger has no paths at all")

        def covered(name: str) -> bool:
            return any(fnmatch.fnmatchcase(name, pattern) for pattern in patterns)

        # Derived from OWN_WORKFLOWS, so a workflow of ours is covered as soon
        # as it is listed there -- and one the maintainer adds never is,
        # because no assertion here reads it.
        workflows = [f".github/workflows/{path.name}" for path in self.workflow_files()]
        self.assertGreaterEqual(len(workflows), 2)
        for name in (
            *workflows,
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
        """Third-party test tools must never run with credentials that can write."""
        jobs = self.jobs()
        self.assertEqual(set(jobs), {"checks", "sync"})
        checks, sync = jobs["checks"], jobs["sync"]
        self.assertIn("Lint and test the proposed change", checks)  # Preserve the existing pull-request check context.
        self.assertIn("Lint and test before publishing", checks)
        # The workflow grants nothing globally; each job opts in to exactly what it needs,
        # so a new job cannot inherit a write token by accident.
        self.assertRegex(self.workflow, r"(?m)^permissions: \{\}$")
        self.assertNotRegex(
            self.workflow.split("jobs:")[0],
            r"(?m)^\s+contents: write",
            "the default (workflow-level) permissions must never grant write access",
        )
        for command in (
            "python3 -m ruff check scripts tests",
            "python3 -m ruff format --check scripts tests",
            "python3 -m mypy scripts",
            "python3 -m bandit -q -r scripts",
            "python3 -X warn_default_encoding -W error::EncodingWarning -m coverage run -m unittest discover -s tests -v",
            "python3 -m coverage report",
            "python3 -m vulture scripts tests --min-confidence 60",
            "python3 -m unittest discover -s tests -q",
        ):
            self.assertIn(command, checks)
            self.assertNotIn(command, sync)
        self.assertIn("needs: checks", sync)
        self.assertIn("contents: read", checks)
        self.assertIn("persist-credentials: false", checks)
        self.assertNotIn("pull-requests: write", checks)
        self.assertIn("contents: write", sync)
        self.assertIn("pull-requests: write", sync)
        self.assertNotIn("pip install", sync)
        for name, block in jobs.items():
            self.assertIn("timeout-minutes:", block, f"the {name} job has no timeout")
            self.assertIn("concurrency:", block, f"the {name} job has no concurrency group")

    def test_the_second_test_pass_actually_ticks_the_clock(self):
        """Without the env var the clock step is just the suite run twice.

        The step re-runs the same discover command the coverage step already
        ran; TF2BD_TICKING_CLOCK is the only thing that makes it a different
        test. Dropping the variable would leave a green step that proves
        nothing, so assert the variable and the command travel together.
        """
        checks = self.jobs()["checks"]
        step = checks.split("No test may depend on the clock standing still", 1)[-1]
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

    def test_a_new_job_cannot_inherit_a_write_token(self):
        """Workflow-level permissions default to empty; jobs opt in individually.

        The previous workflow granted ``contents: read`` globally, which any
        future job would silently inherit (and which is the wrong reading of
        "read-only": it still exposes a token). ``permissions: {}`` makes every
        grant explicit, and the write-capable job is the only one that asks.
        """
        self.assertNotIn("permissions: write-all", self.workflow)
        jobs = self.jobs()
        self.assertNotIn("contents: write", jobs["checks"])
        self.assertIn("contents: write", jobs["sync"])
        self.assertIn("pull-requests: write", jobs["sync"])
        # Every job still declares its own permissions block.
        for name, block in jobs.items():
            self.assertIn("permissions:", block, f"the {name} job inherits the default token")

    def test_the_checks_job_does_not_download_history_it_never_reads(self):
        checks = self.jobs()["checks"]
        self.assertIn("fetch-depth: 1", checks)
        self.assertNotIn("fetch-depth: 0", checks)  # 0 means the entire history.

    def test_a_noop_or_direct_commit_closes_a_stale_bot_pull_request(self):
        """A no-op or direct commit makes any previously opened bot PR stale.

        Merging it later would undo a manual fix or newer upstream state. The
        cleanup must not fire on a dry run, and must not turn a clean sync red
        if the token cannot manage pull requests.
        """
        steps = self.workflow.split("\n      - ")
        block = next((step for step in steps if step.startswith("name: Close a stale bot pull request")), None)
        self.assertIsNotNone(block, "the workflow must close a stale bot pull request")
        assert block is not None  # Keep the narrowed value explicit for type checkers.
        self.assertIn("steps.sync.outcome == 'success'", block)
        self.assertIn("steps.sync.outputs.changed != 'true'", block)
        self.assertIn("env.MODE == 'commit'", block)
        self.assertIn("steps.direct_commit.outcome == 'success'", block)
        self.assertIn("||", block)
        self.assertIn("env.DRY_RUN_INPUT != 'true'", block)
        self.assertIn("continue-on-error: true", block)
        self.assertIn('gh pr list --repo "$REPOSITORY" --head "$BOT_BRANCH" --state open', block)

    def test_both_jobs_read_the_same_single_python_version(self):
        """One pinned Python version, declared once, used by both jobs.

        The checks job used to run a 3.10 leg beside the production 3.12 one,
        to catch a 3.11+ API reaching older code. The project now requires
        Python 3.14 or newer, so that leg tested an unsupported runtime while
        holding back tool pins that could not install on 3.10. The scripts may
        also be run locally, but the supported minimum is the same.

        What replaces it is this: the version lives in exactly ONE place, so
        the gate that tests the code and the job that writes to the database
        can never drift onto different runtimes.
        """
        version = self.python_version()
        # Two numbers only: a third would freeze the bot on one patch release
        # and silently skip every later security fix.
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

    # Deliberately NOT tested here: that ruff's target-version in pyproject.toml
    # equals PYTHON_VERSION above. Reading a maintainer-owned file would make a
    # lint setting able to fail the checks, and the sync job is gated on them --
    # see test_no_test_reads_a_file_the_bot_does_not_need for the outage that
    # rule came from. The coupling is a comment in both files instead.
    #
    # target-version is a floor, so the two drift safely in one direction only:
    # raising PYTHON_VERSION above it costs nothing, while dropping PYTHON_VERSION
    # below it leaves source the runtime cannot parse. The note in pyproject.toml
    # spells that out at the line itself, where anyone editing it will read it.

    def test_the_suite_does_not_inherit_the_runners_output_file(self):
        """GITHUB_OUTPUT is exported by every CI step, including the test step.

        Inheriting it made the suite append ~300 lines to the runner's real
        output file: the tests then depended on their environment, and a step
        reading its own outputs would be reading values produced by the tests.

        Checked in a CHILD interpreter, because that is the only place the
        import-time behavior can be observed -- and because asserting on this
        file's own text would match this test's own source and never fail.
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

    def test_the_check_job_is_read_only(self):
        jobs = self.jobs()
        self.assertIn("contents: read", jobs["checks"])
        self.assertNotIn("contents: write", jobs["checks"])
        self.assertNotIn("pull-requests: write", jobs["checks"])

    def test_the_workflow_installs_the_pinned_tools_and_pins_nothing_inline(self):
        """One source of truth: a second inline pin could silently disagree."""
        self.assertIn("--group ci", self.workflow)
        for tool in ("ruff", "mypy", "bandit", "coverage", "vulture"):
            self.assertNotRegex(self.workflow, rf'"{tool}==[^"]*"', f"{tool} is also pinned inline")

    def test_the_workflow_raises_pip_before_asking_for_a_dependency_group(self):
        """``--group`` arrives in pip 25.1; setup-python can ship an older pip.

        Without the upgrade the install dies with "no such option: --group" on
        whichever leg happens to have the older pip -- a failure that looks
        nothing like its cause.
        """
        install = self.workflow.split("--group ci", 1)[0]
        self.assertIn('--upgrade "pip>=25.1"', install)

    def test_checks_run_for_all_events_and_only_pull_requests_run_no_sync(self):
        jobs = self.jobs()
        self.assertNotIn("if: github.event_name == 'pull_request'", jobs["checks"])
        self.assertIn("if: github.event_name != 'pull_request'", jobs["sync"])
        self.assertIn("needs: checks", jobs["sync"])
        for watched in ("scripts/**", "tests/**", ".github/workflows/sync-vorobey-hackerpolice.yml"):
            self.assertIn(watched, self.workflow)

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

        for changed in patterns:
            with self.subTest(changed=changed):
                self.assertTrue(any(fnmatch.fnmatchcase(changed, pattern) for pattern in patterns))
        for unrelated in ("unrelated.txt", "scripts/other.py", "snapshot/other.json"):
            with self.subTest(unrelated=unrelated):
                self.assertFalse(any(fnmatch.fnmatchcase(unrelated, pattern) for pattern in patterns))

    def test_a_push_snapshot_change_stops_before_the_sync_and_requests_review(self):
        sync = self.jobs()["sync"]
        step = next(
            (
                part
                for part in sync.split("\n      - ")
                if part.startswith("name: Stop for review if this push changes the snapshot")
            ),
            None,
        )
        self.assertIsNotNone(step, "pushes need a guard against using a changed snapshot as the demotion baseline")
        assert step is not None
        self.assertIn("if: github.event_name == 'push'", step)
        self.assertIn("PUSH_BEFORE: ${{ github.event.before }}", step)
        self.assertIn("PUSH_AFTER: ${{ github.sha }}", step)
        self.assertIn('git fetch --no-tags --depth=1 origin "$PUSH_BEFORE" "$PUSH_AFTER"', step)
        self.assertIn('git diff --quiet "$PUSH_BEFORE" "$PUSH_AFTER" -- "$SNAPSHOT"', step)
        self.assertIn("The saved snapshot changed in this push; the sync stopped for maintainer review.", step)
        self.assertIn("Could not verify the snapshot change", step)
        self.assertIn('>> "$GITHUB_STEP_SUMMARY"', step)
        self.assertIn("exit 1", step, "an altered or unverifiable baseline must halt this sync")
        self.assertLess(
            sync.index("Stop for review if this push changes the snapshot"),
            sync.index("python3 scripts/sync_vorobey_hackerpolice.py"),
            "the guard must fail before the sync can use the changed baseline",
        )


# Two tests below ask git itself what it would do with the shipped files:
# whether a leftover temp file stays unstaged, and whether the JSON data keeps
# its exact bytes. Both are real checks in CI, which always checks the
# repository out, so this is True there and they always run. Unpacked from a
# source archive instead, or on a machine without git, they used to fail with a
# bare exit 128 -- which reads like the repository is broken rather than like
# the question cannot be asked. Skipping says that plainly and costs CI nothing.
#
# Deliberately not a ``git rev-parse`` call: that needs a handler for both a
# missing binary and a timeout, and at py314 the formatter writes such a
# handler as PEP 758's ``except A, B:``, which would stop this file parsing on
# the older interpreters the skip exists to accommodate.
_GIT_CHECKOUT = bool(shutil.which("git")) and (Path(__file__).resolve().parents[1] / ".git").exists()
_NEEDS_GIT = "needs a git checkout: this asks git what it would do with the shipped files"


class RepositoryDataTests(unittest.TestCase):
    """The data files this repository ships must be exactly what the bot expects."""

    ROOT = Path(__file__).resolve().parents[1]

    def test_shipped_proof_values_with_the_racist_marker_match_the_rule(self):
        """The stored marker spelling must remain compatible with the exact rule.

        This finds values that resemble the prefix even after trimming and
        case-folding, then checks that each actually uses the required case
        and spacing. It checks format, not authorship or evidence quality.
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

    #: British spellings this project writes the US way, mapped to the US form.
    #: Checked against every file this bot owns (see OWN_SOURCES), so a stray
    #: one in a docstring cannot drift back in unnoticed.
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
    }

    #: Where this bot's own prose lives: the code, and the workflows that run
    #: it. Read as a fixed list rather than by walking the repository, so that
    #: a file this tool does not own cannot reach the guard below.
    OWN_SOURCES: ClassVar[tuple[tuple[str, str], ...]] = (
        ("scripts", "*.py"),
        ("tests", "*.py"),
        (".github/workflows", "*.yml"),
        (".github/workflows", "*.yaml"),
    )

    def test_the_project_is_written_in_us_english(self):
        """Every file this bot owns uses US spellings.

        The owner asked for US English. Prose rots silently, so this reads the
        real files rather than trusting a note: comments and docstrings count,
        because they are what a contributor copies the next sentence from.

        Scoped to the paths above, NOT the whole repository, for the reason
        given at test_no_test_reads_a_file_the_bot_does_not_need: a check that
        can fail over a file the sync never reads is an off-switch for the
        sync. That rule is enforced by searching the tests for the names of
        maintainer-owned files, and a walk of the tree slipped past it by
        naming nothing -- it reached README.md, pyproject.toml and the
        Dependabot config anyway, the three the rule exists to exclude.

        So this repository can carry anything else: a vendored library, notes,
        an image, a game binary, a file that is not even UTF-8. None of it is
        opened here, none of it can turn the bot off, and none of it has to be
        present either -- every path below is matched only if it exists.
        """
        paths = sorted(
            path
            for directory, pattern in self.OWN_SOURCES
            for path in (self.ROOT / directory).glob(pattern)
            if path.is_file()
        )
        self.assertGreater(len(paths), 10, "the files this guards have disappeared")

        # The table above spells every British word once, by necessity. Skip
        # exactly those source lines so the guard cannot flag its own keys.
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

    def test_shipped_database_is_valid_and_canonically_formatted(self):
        database, original = load(self.ROOT / "playerlist.garou3299.json")
        self.assertEqual(validate(database).errors, [])
        # Canonical formatting prevents the bot from rewriting the full data file
        # after a manual formatting-only change.
        self.assertEqual(dumps(database), original)

    # rules.garou3299.json is deliberately not read here at all. It is TF2BD's
    # file, used by the detector and never by this bot, so holding it to this
    # tool's idea of valid or canonical would only fail CI over an edit that has
    # nothing to do with the sync -- and a failing check stops the scheduled run,
    # so that edit would silently take the bot offline. The same reasoning keeps
    # README.md, pyproject.toml and the Dependabot config out of this suite.

    # Text more than one place needs: redaction patterns, and the sentences the
    # bot publishes when it refuses to show a value. Each must appear exactly
    # ONCE in scripts/ -- in the named constant every user reads it from.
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
        # Counted in its quoted form: the bare name is an identifier every
        # substitution site reads, and only a re-typed literal is the bug.
        ("REDACTED", '"REDACTED"'),
    )

    def test_a_shared_literal_is_written_down_only_once(self):
        """A hand-copied regex or sentence is the bug, and runtime cannot see it.

        ``playerlist`` and ``sources`` redact the same hostile text from
        opposite ends, so these have to stay in lockstep. The patterns cannot
        be pinned by comparing the compiled objects: ``re.compile`` caches on
        (pattern, flags), so a second module spelling out the identical literal
        gets handed back the FIRST module's compiled object and every identity
        check passes while two copies sit in the source. Planted copies proved
        exactly that. Counting the literal in the text is what actually bites.

        The sentences are here for a plainer reason: they are published to a
        public Actions log and into the pull request body, and two copies can
        be reworded apart until the bot describes one refusal two ways.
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
        """The sentence, not the literal: a re-typed f-string is the bug here.

        ``cannot read X: Y`` was spelled out at seven call sites across three
        modules and ``cannot write X: Y`` at seven more in two modules, each
        free to drift into "Cannot read" or "could not write" on its own.
        They are published to a public Actions log and into the pull request
        body, so the drift is visible to anyone reading a failed run.

        The shared-literal table above cannot catch this: ``cannot read`` also
        appears in prose and in one genuinely different sentence about pin
        syntax, so a raw substring count would never equal one. This walks the
        syntax tree instead and counts only real string literals, skipping
        docstrings, which is what makes "exactly one builder each" checkable.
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
        """``except (JSONDecodeError, ValueError)`` is one thing written twice.

        JSONDecodeError IS a ValueError, so the first name catches nothing the
        second would miss. Four clauses read that way and the harm was not the
        extra word: a reader cannot tell which names are load-bearing, and the
        obvious tidy-up -- drop the vague ValueError, keep the specific one --
        silently stops catching Python's integer digit limit, which has its own
        test. One clause even argued the point in its own comment ("It is not a
        ValueError, so it needs naming here") while naming a ValueError.

        Every name is resolved to a real class, so this cannot pass by failing
        to look one up.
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

        `git check-attr` answers for any path, existing or not, so a name that
        leaves the repository would keep passing here forever. Each name is
        therefore required to be a file that is actually shipped.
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
        sync_block = self.job_block(workflow, "sync")
        self.assertIn("cancel-in-progress: false", workflow)
        self.assertIn("timeout-minutes:", sync_block)  # Bound the job so a stalled fetch cannot run indefinitely.

    def test_publishing_steps_stage_only_the_two_data_files(self):
        """`git add -A` would publish whatever else happens to be in the workspace.

        --force is required on both, and widens nothing: the pathspec is still
        these two files. It is there because an ignore rule the maintainer
        added for their own reasons -- "snapshot/" is enough -- makes the
        command exit non-zero even though both files are tracked and stage
        correctly. Under set -e that ends the publishing step, so an unrelated
        line in .gitignore would stop the bot publishing anything.
        """
        workflow = (self.ROOT / ".github/workflows/sync-vorobey-hackerpolice.yml").read_text(encoding="utf-8")
        self.assertNotIn("git add -A", workflow)
        self.assertNotIn("git add .", workflow)
        self.assertNotIn('git add -- "$DATABASE"', workflow)  # The unforced form; see above.
        self.assertEqual(workflow.count('git add --force -- "$DATABASE" "$SNAPSHOT"'), 2)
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
                env={**os.environ, "BOT_BRANCH": branch_name},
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
                """A checkout wired to the remote the way the workflow's is.

                Only ``main`` is in the fetch refspec, so the bot branch has no
                remote-tracking ref until the workflow fetches one -- which is
                the thing under test.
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

    def test_stale_bot_pr_is_closed_after_noop_or_a_successful_direct_commit(self):
        workflow = (self.ROOT / ".github/workflows/sync-vorobey-hackerpolice.yml").read_text(encoding="utf-8")
        sync_block = self.job_block(workflow, "sync")
        stale_step = next(
            block
            for block in sync_block.split("\n      - ")
            if block.startswith("name: Close a stale bot pull request")
        )
        condition = next(line.strip() for line in stale_step.splitlines() if line.strip().startswith("if:"))
        self.assertIn("steps.sync.outcome == 'success'", condition)
        self.assertIn("env.DRY_RUN_INPUT != 'true'", condition)
        self.assertIn(
            "(steps.sync.outputs.changed != 'true' || "
            "(env.MODE == 'commit' && steps.direct_commit.outcome == 'success'))",
            condition,
        )
        commit_step = next(
            block for block in sync_block.split("\n      - ") if block.startswith("name: Commit directly")
        )
        self.assertIn("id: direct_commit", commit_step)
        close_command = "\n".join(
            line for line in stale_step.splitlines() if "gh pr close" in line or "--comment" in line
        )
        self.assertIn("--repo", close_command)
        self.assertIn("--comment", close_command)
        self.assertIn("superseded", close_command)

    def test_every_publishing_step_requires_a_successful_sync(self):
        """A red run must never publish, and must never claim "nothing to do".

        GitHub runs a step with an explicit `if:` even when an earlier step
        failed or was skipped, so each of these five steps has to test the
        sync step's own outcome -- otherwise a failing lint/test step turns
        the job red while a later publishing or cleanup step still runs.
        """
        workflow = (self.ROOT / ".github/workflows/sync-vorobey-hackerpolice.yml").read_text(encoding="utf-8")
        steps = workflow.split("\n      - ")
        for name in (
            "Open or update pull request",
            "Push branch and link a manual pull request",
            "Commit directly to the default branch",
            "Nothing to do",
            "Close a stale bot pull request",
        ):
            block = next((step for step in steps if step.startswith(f"name: {name}")), None)
            self.assertIsNotNone(block, f"workflow step not found: {name}")
            condition = [line for line in block.splitlines() if line.strip().startswith("if:")]
            self.assertEqual(len(condition), 1, f"{name} must have exactly one condition")
            self.assertIn("steps.sync.outcome == 'success'", condition[0], f"{name} can run after a failed sync")

    @unittest.skipUnless(_HAS_CHECKER, _NEEDS_CHECKER)
    def test_the_shell_and_the_checker_are_equally_strict_about_PYTHON_VERSION(self):
        """Two parsers read the same line; the looser one runs first.

        ``current_series`` refuses a workflow with anything but exactly one
        PYTHON_VERSION line. The shell step that feeds setup-python reads it
        earlier with grep, and a plain grep happily returns two matches -- the
        step would then write a two-line ``current=`` into $GITHUB_OUTPUT and
        fail obscurely, before the checker could report the real problem.
        Same input, same verdict, whichever parser sees it first.
        """
        two = 'on:\n  schedule: []\n\nenv:\n  PYTHON_VERSION: "3.14"\n  PYTHON_VERSION: "3.15"\n\njobs: {}\n'
        with self.assertRaises(sync_module.SyncError):
            checker.current_series(two)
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

    def test_the_sync_inputs_cannot_silently_invert(self):
        """Three gates in the sync job rest entirely on an input's declared type.

        ``${{ inputs.dry_run && '--dry-run' || '' }}`` reads as "pass the flag
        when asked". That is only true while ``dry_run`` is a boolean. Declare
        it ``type: string`` and the value becomes the text ``"false"``, which is
        truthy in a GitHub expression, so ``--dry-run`` is passed on every run
        and the bot silently stops writing for good. Nothing turns red.

        ``allow_mass_demotion`` inverts the same way, and that direction is
        worse: the flag would always be present, disabling the guard that stops
        the bot deleting a large share of the database after an upstream
        hiccup.

        ``MODE`` is the third. Push and scheduled runs must resolve to
        pull-request so automatic runs propose rather than commit; the manual
        dropdown is the only way to reach commit mode. Without that fallback, a
        push event has no ``inputs.mode`` and could take an unintended path.

        All three are one-line expressions with no test of their own, and a
        wrong one produces a green run that does the opposite of what it says.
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
        """Every step that writes to GitHub must be gated on ``!inputs.dry_run``.

        This breaks silently in two opposite directions and neither is visible
        in a diff. Declaring the input as ``type: string`` makes
        ``inputs.dry_run`` the text ``"false"``; a non-empty string is truthy in
        a GitHub expression, so ``!inputs.dry_run`` is false and the pull
        request never opens -- every run looks clean and publishes nothing.
        Dropping the guard from one step is the mirror image: a dry run quietly
        opens a real pull request against the default branch.

        The checker's own tests never read this file -- they exercise the Python
        that decides, not the YAML that acts on the decision -- so without this
        the whole dry-run promise rests on a comment.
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

    def test_python_upgrade_pr_carries_failed_evidence_before_the_run_fails(self):
        """Evidence can fail without suppressing the proposal; the run then goes red.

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
        self.assertIn("The test suite does NOT pass", describe)
        self.assertIn('if [ "$COMPARE" = "success" ]', describe)
        self.assertIn("did NOT pass the database/snapshot/report comparison", describe)
        self.assertIn("match after masking only their run-timestamp line", describe)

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

    def test_shipped_snapshot_is_a_usable_hackerpolice_list(self):
        snapshot = load_snapshot(self.ROOT / "snapshot" / "playerlist.vorobey-hackerpolice.json")
        self.assertIsNotNone(snapshot)
        index = snapshot[0] if snapshot is not None else None
        self.assertGreater(len(index.by_steamid), 1000)  # type: ignore[union-attr]
        # The snapshot is a byte-exact copy of the upstream file, so it inherits
        # whatever upstream published -- including the occasional malformed row
        # (a negative account id, say). Those are skipped and reported, and one
        # of them must not fail the build. Still catch a wholesale format change
        # by requiring unusable rows to stay under 1% of the file.
        self.assertLess(index.skipped * 100, index.total)  # type: ignore[union-attr]


if __name__ == "__main__":
    unittest.main(verbosity=2)
