# Bot Code audit findings register

Audit branch: `arena/8a9bce34-tf2bd-database`  
Base: `2f2ed1ef823ff3f5bedec62c9b51ba4b7c8992a6`  
Scope: the 27 base tracked files excluding `README.md`, `LICENSE`, and `public/social-preview.png`; this report is an additional PR-only file.

The original findings pass was read-only. At the user's explicit direction, PR #52 now combines the audit report with the recovered local hardening: regression tests in `8ae52bc`, workflow/script fixes in `793f8d7`, and encoding regression tests/fixes in `bc1807e` and `b1c8e8e`. F-01/F-02/F-03/F-05 remain open; F-04's original human-author/fork-head reproduction is fixed, but later same-branch-commit and direct-push attribution remains residual risk under F-01/F-03/F-05. F-06 through F-13 have local fixes and current regression coverage. No merge, upstream mutation, generated-data edit, or live workflow mutation has been performed. Reproduction used temporary files, temporary Git repositories, archived commits, and mocked GitHub responses. PR #52: https://github.com/DaBurntNut/tf2bd-database/pull/52.

## Environment and current validation

- Validation head: `b1c8e8e`; this register-only reconciliation follows it. The original test-first commit `8ae52bc` contains only the three recovered regression-test files. Against the pre-fix implementation, its archived focused run produced 443 tests, 19 failures, 9 errors, and 2 skips; eight errors were Python 3.11 symlink-loop cases and the ninth was the F-11 closed-review failure path. This is test-first evidence, not a passing gate.
- A temporary CPython 3.14.11 runtime was built with OpenSSL 3.0.20, zlib 1.3.1, and SQLite 3.40.1. At `b1c8e8e`, the standard suite passed all 1,200 tests; the `-X warn_default_encoding -W error::EncodingWarning` suite passed all 1,200 tests under coverage; and the `TF2BD_TICKING_CLOCK=1` suite passed all 1,200 tests. Coverage reported 99% total, above the configured 95% floor.
- At the same head, Ruff check, Ruff format check, strict mypy over seven source files, Bandit, and Vulture all exited 0. Bandit emitted non-fatal “Test in comment” warnings. These are current local results, not live GitHub Actions results.
- The additional encoding regression first failed against the unfixed test file and identified six text-mode subprocesses without explicit encodings. Commit `bc1807e` preserved that test; commit `b1c8e8e` added explicit UTF-8 and the focused test plus all full gates passed.
- A targeted mutation harness rejected the F-04, F-06, F-07, F-08, F-09, F-10, F-11, F-12, and F-13 mutants with their targeted tests. This is targeted evidence, not a complete mutation suite.
- Earlier Python 3.11.2 runs retained eight interpreter-specific symlink-loop errors and are not acceptance evidence. Earlier Python 3.14 results at older commits are historical and are superseded by the current `b1c8e8e` runs above.

## Review coverage

The 27-file scope was covered through configuration/source inspection, workflow contract tests, the full executable suite, static checks, targeted mutations, and read-only data checks. This was not a live upstream workflow or GitHub mutation audit.

- Configuration/CI (7 files): `.gitattributes`, `.gitignore`, `.github/actions/ci-checks/action.yml`, `.github/dependabot.yml`, `.github/workflows/python-version-check.yml`, `.github/workflows/sync-vorobey-hackerpolice.yml`, and `pyproject.toml`.
- Runtime (7 files): `scripts/playerlist.py`, `scripts/policy.py`, `scripts/python_version_check.py`, `scripts/report.py`, `scripts/snapshot_review.py`, `scripts/sources.py`, and `scripts/sync_vorobey_hackerpolice.py`.
- Tests/helpers (10 files): `tests/_support.py`, `tests/test_playerlist.py`, `tests/test_policy.py`, `tests/test_push_evidence.py`, `tests/test_python_version_check.py`, `tests/test_report.py`, `tests/test_snapshot_review.py`, `tests/test_sources.py`, `tests/test_sync_cli.py`, and `tests/test_workflow.py`.
- Generated data (3 files): `playerlist.garou3299.json`, `rules.garou3299.json`, and `snapshot/playerlist.vorobey-hackerpolice.json`.

| Lane | Review scope and scenarios | Current result |
| --- | --- | --- |
| A — Git attribution | Scenarios 1, 3, 5: forged author metadata, later bot push hiding a human edit, and bot merge of a human side branch | F-01/F-03/F-05 remain open; no secure-attribution claim is made. |
| B — Review provenance | Scenario 2: forged same-title issue and edited resolved marker | F-02 remains open at the local trust-boundary level; no live forged issue was created. |
| C — Merged PR and Git objects | Scenarios 4, 7, 12: human/fork-head PR, failed blob equality, and missing blob versus absent path | Original regressions pass; F-04 residual later-commit/direct-push attribution remains under lane A. |
| D — Review listing and guard | Scenarios 6, 11: review beyond issue 500 and closed-review listing/selection/parse failure | Local pagination and fail-closed fixes pass their targeted and full-suite tests. |
| E — Filesystem boundary | Scenario 8: final-component and parent-directory repository symlinks | Write-capable workflow rejection passes; intentional operator CLI symlink behavior remains separately tested. |
| F — Upstream ingestion | Scenario 9: unusable row replacing a previous usable ID | Ambiguous-row demotion/snapshot hold passes its regression. |
| G — Review parser and renderer | Scenarios 10, 13: empty/all-malformed approval and invalid state markers | Nonempty-usable-index approval and valid-marker resolution checks pass. |
| H — Evidence and report output | Scenarios 14–16: credential/cross-host URL probes, Markdown newline injection, and regular-file check/use race | No new defect was reproduced; the race remains only an open hardening lead. |
| I — Runtime and upgrade automation | Scenario 17: Python pin, monthly upgrade flow, shared CI action, and Dependabot configuration | Current local CI-quality gates pass; no live monthly-upgrade or Dependabot run was performed. |
| J — Generated data | Scenario 18: parsing, serialization, ordering, and read-only identity | Data remains byte-identical to the base; checks are detailed below. |
| K — Test and static quality | Full discovery, encoding warnings, ticking clock, coverage, Ruff, mypy, Bandit, Vulture, and targeted mutants | Current gates pass; targeted mutation evidence is not exhaustive. |

### Generated-data read-only verification

- `playerlist.garou3299.json`: 126,280 bytes; blob `5cc57cd383f4853014a1ed12959dd74fd3233909`; SHA-256 `63dae05b9185e83e163150f18e74161dfbb041b668ad7501ec80a2fc64159d37`; 538 players/usable distinct IDs, zero skipped/errors/warnings; serializer output byte-identical and numerically sorted.
- `rules.garou3299.json`: 1,559 bytes; blob `772d2bcb283b6076e7a8b4b96ba8ebd1fd3f1137`; SHA-256 `a6df2a4cb42cd00beb6f85ffe29f53fea3f48e049ef9970fcc39ce9d0cc55038`; one rule with the expected top-level shape.
- `snapshot/playerlist.vorobey-hackerpolice.json`: 2,460,421 bytes; blob `ace132dfaf118fc5f0256463e5ad6759cbccf480`; SHA-256 `4aa7baa927b2dba0130d5dd6064ab7c00b705c1d439e505b5c31b0f4ef768ec2`; 7,347 players/usable distinct IDs, zero skipped/errors/warnings; canonical IDs but not numerically sorted because it is an upstream byte snapshot.
- All three files remain unchanged from base `2f2ed1ef823ff3f5bedec62c9b51ba4b7c8992a6` at validation head `b1c8e8e`.

## Findings register

This table is the required findings register from the original read-only pass. “Reproduced” means the stated local proof was run; it does not mean a live GitHub workflow or upstream mutation was performed. The table preserves the original proof and proposed fix. Each detailed section now has an explicit historical status and current status; those current-status lines, together with the validation results above, are authoritative for the recovered work.

| ID | Severity | File and line | Proof | Proposed fix | Risk of fixing |
| --- | --- | --- | --- | --- | --- |
| F-01 | Critical | `scripts/snapshot_review.py:537-598` | Forged Git author name/email produced `origin=bot`; Git author fields are mutable. | Use server-side GitHub commit identity and fail closed when it is unavailable. | Legitimate bot updates can pause if identity evidence is incomplete; require explicit migration tests. |
| F-02 | Critical | `.github/workflows/sync-vorobey-hackerpolice.yml:590-614`; `scripts/snapshot_review.py:601-647` | A same-title issue with a forged resolved marker was selected and accepted by the local history path. | Verify issue creation and every state change with server-side provenance; do not trust title/body alone. | Additional API checks can pause sync during outages; forged or edited records must remain paused. |
| F-03 | High | `.github/workflows/sync-vorobey-hackerpolice.yml:335-347, 624-650` | A later bot commit hid an earlier human snapshot edit in a real temporary Git range. | Carry review state through snapshot ancestry or a trusted accepted-state record. | A full ancestry check can be expensive and must not turn normal bot history into endless pauses. |
| F-04 | High | `.github/workflows/sync-vorobey-hackerpolice.yml:283-303` | A human-authored branch with the bot branch name was accepted by the mocked merged-PR shortcut. | Require verified PR authorship and same-repository head ownership, or remove the shortcut. | Removing the shortcut can make normal squash merges pause; verify the intended bot PR path first. |
| F-05 | High | `.github/workflows/sync-vorobey-hackerpolice.yml:380-450` | A bot-authored merge of a human side-branch edit was classified as bot; full Git evidence rejected it. | Use full merge/side-branch evidence or fail closed for snapshot-touching merges. | Fail-closed merge handling can pause valid bot merges; preserve verified bot-PR handling. |
| F-06 | High | `.github/workflows/sync-vorobey-hackerpolice.yml:593-597, 742-750` | A matching review at position 501 was absent from the capped synthetic list. | Query the exact review state without a bounded newest-first list, or paginate completely. | Pagination increases API load and can fail closed during rate limiting. |
| F-07 | High | `.github/workflows/sync-vorobey-hackerpolice.yml:283-303` | A fast-forward deletion made both blob lookups fail yet the helper returned success. | Require successful blob lookups or an explicit verified absence decision. | Missing snapshots may become harder to restore; absence must be proved separately. |
| F-08 | Critical | `scripts/playerlist.py:1050-1090`; `scripts/sync_vorobey_hackerpolice.py:350-405` | Real CLI runs followed final-component and parent-directory symlinks and changed outside files. | Confine repository-controlled inputs and outputs to the checkout while preserving intentional operator symlink support separately. | Stricter path checks can reject legitimate operator layouts; workflow and CLI contracts must be separated. |
| F-09 | High | `scripts/sources.py:327-350`; `scripts/sync_vorobey_hackerpolice.py:730-790` | A malformed row replaced a previous usable ID; the real CLI demoted that ID and advanced the snapshot. | Treat ambiguous rows as non-confirmation and hold affected demotions and the baseline. | Conservative holds reduce automation but prevent unsupported removals; report the reason clearly. |
| F-10 | High | `scripts/snapshot_review.py:1138-1156`; issue renderer | Empty and all-malformed player arrays produced `decision=approve` and an approve offer. | Require a nonempty usable index before offering or accepting approval. | Empty snapshots may need explicit recovery wording; restore must remain available. |
| F-11 | High | `.github/workflows/sync-vorobey-hackerpolice.yml:590-614` | The extracted guard ignored a failed closed-issue lookup and took the bot-update exit; no live workflow run was performed. | Distinguish an empty successful lookup from API/parse failure and pause on unknown state. | Failing closed can pause during GitHub outages; that is preferable to an unreviewed baseline. |
| F-12 | High | `.github/workflows/sync-vorobey-hackerpolice.yml:228-248, 661-676` | A present commit with a missing referenced blob was incorrectly treated as verified path absence; absent-path and missing-commit controls are separate. | Use `git ls-tree` to distinguish tree absence from object/read failure. | Changing absence semantics can hide real restore failures; reproduce each case independently first. |
| F-13 | High | `scripts/snapshot_review.py:601-647, 742-754` | `parse_marker` returned `(None, None)` for an invalid latest SHA, but `parse_resolved` returned `approved`; unresolved-only selection returned `None`. | Return no resolution unless the same trailing marker has a valid latest SHA and valid restore field. | This correctly makes damaged reviews reopen and pause; tests must preserve valid empty-restore approvals. |

## Reproduced findings

### F-01 — Snapshot safety can be bypassed by forging Git author metadata

**Evidence and reproduction.** A temporary Git repository was created with a human committer. The snapshot was changed and committed with `GIT_AUTHOR_NAME=github-actions[bot]` and `GIT_AUTHOR_EMAIL=41898282+github-actions[bot]@users.noreply.github.com`, while the committer remained human. `collect_git_evidence` read those author fields and `classify_push_from_evidence` returned `origin=bot`; the direct CLI reproduction printed `origin=bot`. The implementation uses `git log --format=%H%x1f%an%x1f%ae` and `_is_bot_author`/the evidence classifier compares only those mutable fields. Git author name and email are not authentication.

**Impact.** A manual snapshot edit can be presented as a verified bot update, causing the workflow to skip the review pause and continue syncing from the edited demotion baseline. This defeats the snapshot safety rail even though the owner-only command check remains separate.

**Required fix direction.** Attribute bot commits using server-side GitHub identity evidence (and fail closed when it is unavailable), or require an independently verified bot publication relationship. Do not treat `%an`/`%ae` as proof. Add a failing regression test with forged author metadata before changing the implementation, then mutation-check the test.

**Original status (historical):** reproduced; not fixed; no code-fix PR.

**Current status:** open; reproduced locally and not fixed.

### F-02 — Forged review issues can supply a resolution marker

**Evidence and reproduction.** The repository is public and issues are enabled. `gh issue list --json author` reports genuine review issues as `{"login":"app/github-actions","is_bot":true}`, and the REST API reports their user as `github-actions[bot]`. The workflow lists issues with only `number,title,body`, and `select_issue` selects by title without checking author identity. A synthetic issue with the exact review title and a body containing `render_marker(..., resolved="approved")` was selected as issue 999 and `parse_resolved` returned `approved`. The marker is ordinary issue-body text and can be supplied by another GitHub user creating an issue.

GitHub's [closing documentation](https://docs.github.com/en/issues/tracking-your-work-with-issues/administering-issues/closing-an-issue) states that anyone can close an issue they opened, and its [editing documentation](https://docs.github.com/en/issues/tracking-your-work-with-issues/using-issues/editing-an-issue) permits issue authors to edit their own titles and descriptions. Thus an unprivileged public user can create the exact-title issue with a forged marker, close it, and have it returned by the closed-issue query; repository write access is not required.

**Impact.** A forged closed review issue can make the workflow treat an unreviewed snapshot as approved/restored/undone, resume syncing, or alter which review is reopened. In the history path, a marker naming the current human-edit commit makes `snapshot_history_state` return `accounted`, so a later scheduled/dispatch run can continue without maintainer approval. A forged open issue can also pause syncing indefinitely and trigger stale-PR cleanup. This is a trust-boundary failure, not merely a formatting issue.

**Required fix direction.** Replace title/body-only review state with a server-verifiable, tamper-evident review record. Verify the creating app/actor and the provenance of every state-changing marker in every open/closed selection and command path; fail closed for missing or unverified provenance. Checking only the current issue author is insufficient because issue authors and writers can edit descriptions. Bind `/approve` and `/restore` to that verified record rather than to an arbitrary same-title issue. Add failing tests for forged authors, closed forged issues, open forged issues, and edited markers before implementation, then mutation-check them. Preserve the owner-only command rule.

**Original status (historical):** reproduced at the classifier/selector level and through the actual workflow `snapshot_history_state` helper; not fixed; no code-fix PR. The full local helper comparison used the same human-edit history with an empty closed-issue list versus a forged closed issue. It returned `human` with no issue and `accounted` with the forged issue naming the current human-edit commit. GitHub's documented permissions now establish the missing creation/closing prerequisite; no live issue or workflow run was created, so the complete event-to-publish chain was not executed upstream.

**Current status:** open; reproduced at the local classifier/selector/history-helper level; no live forged issue or upstream provenance fix.

**Additional evidence editing lead.** Appending a resolved marker to a simulated genuine bot-issue body made `parse_resolved` return `approved`. GitHub's issue-editing documentation permits issue authors and users with write access or higher to edit issue descriptions, so checking only issue authorship would not establish who wrote the current marker. No upstream issue was edited.

### F-03 — A later bot push can hide an earlier unreviewed human edit

**Evidence and reproduction.** In a temporary Git history, commit H changed the snapshot with a human author and commit B then changed it with the bot author. `collect_git_evidence(before=H, after=B)` saw only B and `classify_push_from_evidence` returned `bot`; the equivalent evidence spanning the original base through B contained H and returned `human`. The workflow's push path uses the event's immediate `before` bound, and `snapshot_history_state` asks only for the latest path commit. If H's own run failed or was canceled before filing its review, B can therefore be treated as a verified bot update without any review of H.

**Impact.** A missed or failed review run can be laundered by a subsequent bot commit, defeating the pause on the edited demotion baseline. This is independent of forging Git metadata: the history above used a genuine human author for H.

**Required fix direction.** Trace and verify the snapshot's ancestry back to a known accepted/reviewed state, or otherwise carry an unreviewed-edit marker forward across later bot commits. Do not treat the latest bot commit alone as proof that earlier snapshot changes were reviewed. Add a failing two-push regression test before implementation.

**Original status (historical):** reproduced with real temporary Git commits; not fixed; no code-fix PR.

**Current status:** open; reproduced with a real temporary Git history and not fixed.

### F-04 — The merged-PR shortcut trusts a predictable branch name, not PR authorship

**Evidence and reproduction.** `merged_bot_pull_matches_head` checks only that the associated PR is merged/closed, targets the default branch, has `head.ref == BOT_BRANCH`, and has a head snapshot blob equal to the merged commit. It does not check the PR author or any server-side bot identity. An exact copy of that shell function was run in a temporary repository with a human-authored branch named `bot/vorobey-hackerpolice-sync` and a simulated merged-PR response; it returned success (`merged-bot shortcut accepted human-authored branch content: yes`). The temporary commits were all human-authored.

**Impact.** A write-capable user can publish a manual snapshot edit from a branch with the bot's predictable name and have its merge skip the review pause. The same helper is used by push and history guards.

**Required fix direction.** Require server-verified authorship/ownership of the PR and its head branch, or remove the branch-name shortcut and use a trustworthy bot-publication record. Fail closed when that evidence is absent. Add a failing test with a human-authored PR on the bot branch name before implementation.

**Original status (historical):** reproduced with the exact workflow function in a temporary repository and mocked API metadata; not fixed; no code-fix PR. No upstream branch or PR was created. PR REST documentation shows `head.ref` omits the source owner, while `head.label` and `head.repo.full_name` are owner-qualified. A fork-head bypass remains unconfirmed: this helper fetches `head_sha` from `origin` and fails if that fetch fails.

**Current status:** partially fixed in `793f8d7`; human-authored PRs, fork heads, and failed blob lookups are rejected. Later same-branch commits and direct-push attribution remain residual risk under F-01/F-03/F-05.

### F-05 — The history path misclassifies merges that the push path rejects

**Evidence and reproduction.** A temporary history had a human side-branch snapshot edit merged by a bot-authored merge commit. The payload shape constructed by `snapshot_history_state` (one latest path commit, its first parent, and its author) classified as `bot`. In contrast, `collect_git_evidence` for the same range reported `merges_touching=1` and `classify_push_from_evidence` returned `unverifiable` with “a merge commit changed the snapshot file.”

**Impact.** A bot-authored merge can bypass the review even when the snapshot came from a human side branch. The history path synthesizes a non-merge payload and loses the merge/side-branch evidence that the push path explicitly treats as unverifiable.

**Required fix direction.** Use the full Git evidence (including merge parents and side-branch commits) for history attribution, or fail closed for any merge touching the snapshot unless an independently verified bot PR is established. Add a failing merge-history regression test before implementation.

**Original status (historical):** reproduced with real temporary Git merge commits; not fixed; no code-fix PR.

**Current status:** open; reproduced with a real temporary Git merge and not fixed.

### F-06 — The 500-issue caps can hide open and closed reviews

**Evidence and reproduction.** The workflow requests only 500 open issues and 500 closed issues with `gh issue list --limit 500 --json number,title,body`. In synthetic responses containing 500 ordinary issues followed by the matching review at position 501, the default open selector returned `None` for the truncated response and `(501, 'pending')` for the full response; the closed selector with `newest=True` likewise returned `None` versus issue 501. These are local trigger demonstrations, not repositories with 500 live issues.

**Impact.** An existing review can be absent from the guard's view. In the closed-history path this can prevent a recorded outcome from being recognized and produce duplicate bot activity. More importantly, on a changed push the hidden open review is treated as absent, so the code enters `push_origin`; a subsequent bot-classified update can exit successfully instead of pausing for that review. The forged-issue F-02 chain remains separate, and no live end-to-end cap exploit was run.

**Required fix direction.** Query the exact review title and explicit state for both open and closed lookups, paginate or otherwise guarantee discovery, and use an issue-specific identifier rather than bounded newest-first lists. Add regression tests with the target outside the first 500 entries before implementation.

**Original status (historical):** reproduced at the selector and mocked-list level for both open and closed lists; not fixed; no code-fix PR. No live issues were created.

**Current status:** fixed locally in `793f8d7`; complete pagination and the position-501 regression pass.

### F-07 — The merged-PR blob comparison accepts a missing snapshot for a fast-forward merge

**Evidence and reproduction.** `merged_bot_pull_matches_head` compares the output of `git rev-parse "$head_sha:$SNAPSHOT"` with `git rev-parse "$sha:$SNAPSHOT"` without requiring either lookup to succeed. In a temporary repository, a base commit contained the snapshot and a later commit deleted it. The PR head SHA and merged commit SHA were the same fast-forward commit; mocked merged-PR metadata supplied that SHA and the expected bot branch. The exact workflow helper returned success even though `git diff` reported the snapshot deletion (`diff_status=1`) and both blob lookups failed. A different-SHA missing-blob case did not accept because Git prints different `sha:path` strings on failure; the fast-forward identity is the important precondition.

**Impact.** A write-capable user can associate a fast-forward PR with the predictable bot branch and delete the snapshot. The helper can classify that deletion as a verified bot update, allowing the sync to continue with no baseline instead of opening the maintainer review. With no previous index, the sync treats current upstream IDs as additions and can recreate the snapshot without reviewing the deletion. This is independent of the missing-owner check in F-04; it is a fail-open in the blob comparison itself.

**Required fix direction.** Require two successful, nonempty blob lookups (or an explicit, verified absence decision) before comparing them; never let failed `rev-parse` output satisfy equality. Add a fast-forward deletion regression test and mutation-check it. Preserve fail-closed behavior for unreadable commits and missing objects.

**Original status (historical):** reproduced with the exact workflow helper, real temporary Git commits, and mocked PR metadata; not fixed; no code-fix PR or live merge.

**Current status:** fixed locally in `793f8d7`; successful nonempty blob lookups are required and the regression passes.

### F-08 — Repository data symlinks can read and overwrite files outside the checkout

**Evidence and reproduction.** `_open_regular_file_descriptor` checks `path.stat()` and the opened descriptor but follows symlinks. `_atomic_write_bytes` deliberately resolves a symlink and replaces its target. In a disposable directory, `checkout/snapshot.json` was a symlink to `outside-snapshot.json`; the outside file contained a valid snapshot. Running the real sync CLI with that link exited 0, preserved the symlink, and replaced the outside target with the upstream source bytes. A second fixture made `checkout/snapshot` a symlink to an outside directory: the CLI preserved that parent link and replaced the outside snapshot file. A third fixture made `checkout/database.json` a symlink to an outside database; promotion exited 0 and changed the outside database from `suspicious` to `cheater` while preserving the link. Thus final-component and parent-directory links both cross the checkout boundary for snapshot and database writes. The existing tests explicitly support symlinked operator paths, but they do not establish a boundary for repository-controlled links.

**Impact.** In the write-capable sync job, repository-controlled data symlinks can make the bot read files outside the checkout and replace writable targets with snapshot or database bytes. This can bypass the intended snapshot review boundary and affect files writable by the runner. The reproductions used only temporary files and did not test a live repository or runner.

**Required fix direction.** For workflow inputs, reject symlinks (including symlinked parent components) or confine resolved targets to the checkout with an explicit allowlist; do not silently follow repository-controlled links. Apply the boundary to both database and snapshot inputs/outputs, and keep the operator CLI's intentional symlink behavior separate if required. Add failing tests for final-component and parent-directory links before implementation.

**Original status (historical):** reproduced end-to-end with the real sync CLI in temporary directories for final-component snapshot links, parent-directory snapshot links, and database links; not fixed; no code-fix PR or live workflow experiment.

**Current status:** fixed for the write-capable workflow in `793f8d7`; repository symlink rejection passes, while the operator CLI intentionally retains and tests its separate symlink behavior.

### F-09 — An unusable upstream row is treated as proof that its previous player was removed

**Evidence and reproduction.** `HackerpoliceIndex.build` skips rows whose SteamID cannot be normalized, and `removed_steamids` defines removals as previous usable IDs absent from the **current usable** index. In a temporary real-CLI fixture, the previous snapshot contained `[U:1:400]`, the local database contained that ID with `cheater`, and the current source contained `[U:1:400:1048576]` (an out-of-range instance, therefore unusable) plus an unrelated valid ID. The run exited 0, removed the local `[U:1:400]` entry, reported one unusable row, and advanced the snapshot to the current source bytes. A second fixture using `not-a-steamid` produced the same result. Thus a malformed row that still names the previous account is interpreted as a confirmed removal; the snapshot advance then erases the baseline needed to reconsider it.

**Impact.** An upstream edit or corruption that makes a row unusable can cause erroneous demotion of a player who is still present in the source, without requiring the mass-demotion threshold to trip. This contradicts the workflow's snapshot-confirmed-removal safety property and can remove local records based on ambiguous data.

**Required fix direction.** Distinguish confirmed absence from an unreadable/ambiguous row. Do not demote a previous ID merely because it is absent from the usable index when the current document has skipped rows that could represent it; conservatively hold the affected candidates and snapshot for review, or otherwise prove absence from the raw current entries. Add a regression with the previous ID replaced by an unusable row naming that same account, and verify that neither the database nor snapshot advances.

**Original status (historical):** reproduced with the real sync CLI in temporary files; not fixed; no code-fix PR or live upstream change.

**Current status:** fixed locally in `793f8d7`; ambiguous rows hold candidate demotion and snapshot advancement, and the regression passes.

### F-10 — Review approval accepts snapshots with zero usable player IDs

**Evidence and reproduction.** `parse_snapshot_bytes` treats any object with a `players` array as readable when `HackerpoliceIndex.build` returns an index, even if that index is empty. The real `snapshot_review.py parse-command` CLI returned `decision=approve` for an owner `/approve` comment when both current and latest bytes were `{"players": []}`; it also returned `approve` for an all-malformed player list. `render_issue_body` likewise offers `/approve` for an all-malformed current snapshot. Thus structural JSON readability is being used as approval readiness even though the sync loader rejects an empty current upstream index.

**Impact.** A maintainer can approve a snapshot that contains no usable player IDs, and the workflow closes the review before the fresh sync. With a nonempty upstream source, the empty previous index makes all current IDs additions and no previous IDs removal candidates, so pending demotions can be skipped while the snapshot advances. With an empty upstream source, the fresh sync fails only after the review has been closed. This is a review-state and demotion-safety flaw, not merely a misleading diagnostic.

**Required fix direction.** Separate structural parsing from approval readiness: require a nonempty usable current index before offering or accepting `/approve`, while retaining whatever explicit missing/empty-baseline behavior the restore path needs. Add failing CLI and renderer tests for empty and all-malformed snapshots before implementation, then mutation-check them.

**Original status (historical):** reproduced with the real review CLI and renderer in temporary inputs; not fixed; no code-fix PR or live review.

**Current status:** fixed locally in `793f8d7`; approval and issue rendering require a nonempty usable index, and the regressions pass.

### F-11 — A failed closed-review lookup can be ignored on a bot-classified push

**Evidence and reproduction.** In `.github/workflows/sync-vorobey-hackerpolice.yml:590–614`, when no open review is found, the closed-issue `gh issue list`, `select-issue`, and `parse-marker` commands are combined in one `if` condition with no failure branch. A nonzero status skips the reopen attempt and leaves `issue_found=false`; it is not treated as an unknown review state. I extracted the actual guard `run` block into a temporary harness, used a real two-commit Git repository (a human base commit followed by a bot snapshot update), the real `snapshot_review.py`, and a mock `gh`. The control returned a hand-closed, unresolved review #42 whose marker named the current snapshot. The failure run changed only the mock closed-issue listing to exit 1.

The control reopened issue #42, exited 1, and paused. The failure run printed “The snapshot changed in a verified bot update; no review needed,” exited 0, and did not reopen or create a review. Thus the exact guard takes the successful bot-update path after the lookup failure.

**Impact.** A transient GitHub/API failure can bypass the intended reopen-and-pause behavior for a pre-existing hand-closed unresolved review when a changed push is classified as a bot update. The sync can then continue from an unreviewed snapshot baseline. This requires that review state and the bot-classified changed-push path; a successful empty closed-issue listing is a different, normal case and is not being reported as a failure.

**Required fix direction.** Distinguish a successful empty/no-match closed listing from command failures. On a failed closed listing, selection, or marker parse, pause rather than silently continuing when no open review was found; at minimum, do not allow the bot-update early exit to bypass that unknown state. Add an end-to-end guard regression with a failed closed listing and a bot-classified changed push, asserting a nonzero result and no sync, then mutation-check it.

**Original status (historical):** reproduced end-to-end with the exact guard, real temporary Git/Python code, and mocked GitHub responses; not fixed; no code-fix PR or live upstream mutation.

**Current status:** fixed locally in `793f8d7`; closed-review listing, selection, and marker-parse failures pause instead of taking the bot-update exit.

### F-12 — The restore-point absence check conflated a missing blob with an absent path

**Evidence and reproduction.** `snapshot_at` and the original `restore_snapshot_absent` in `.github/workflows/sync-vorobey-hackerpolice.yml` used `git cat-file -e "$sha:$SNAPSHOT"` as the absence test. In a temporary repository, a commit containing the snapshot had its referenced blob object removed while leaving the commit and tree present. The exact snapshot read failed with status 128, but the original absence helper returned 0. A control commit genuinely without the snapshot path produced the same `absent=0`; a missing commit produced `read=1, absent=1`. Those cases distinguish a present tree entry with an unreadable object from genuine path absence.

**Impact.** The caller could set `restore_unavailable=false` for the missing-object case, causing the review to describe the previous snapshot as missing rather than unreadable and omit restore guidance. This did not by itself demonstrate an independent approval bypass; the owner-only command check remains separate.

**Required fix direction.** Prove path absence separately from object/read failure by inspecting the commit tree with `git ls-tree`; set `restore_unavailable=true` for every other read failure. Preserve separate regression cases for a present commit with a missing referenced blob, a genuinely absent path, and a missing commit.

**Original status (historical):** reproduced with the exact shell helpers and real temporary Git objects; not fixed; no code-fix PR or live workflow mutation.

**Current status:** fixed locally in `793f8d7`. The helper now inspects `git ls-tree` without reading the blob. `RestorePointShellTests.test_missing_blob_is_not_verified_absence` passes at `b1c8e8e` for all three cases, and the targeted old-helper mutant was rejected. No independent approval bypass is claimed.

### F-13 — A malformed resolved marker can hide an unresolved review

**Evidence and reproduction.** A direct probe at the current HEAD used a marker with a valid restore SHA, `latest-sha=abc`, and `resolved=approved`. The real functions returned `parse_marker == (None, None)` and `parse_resolved == "approved"`. Passing that issue to `select_issue(..., unresolved_only=True)` returned `None`; a valid resolved control was also skipped, as intended. Thus the malformed marker is treated as a decision even though the state parser rejects it.

**Impact.** The closed-review path uses `select-issue --unresolved-only` before `parse-marker`. A damaged marker can therefore skip the reopen attempt and allow the later bot-update path to continue without a maintainer decision. This is independent of the forged-issue provenance problem in F-02: even a genuine bot issue with a damaged marker can be hidden.

**Required fix direction.** Make `parse_resolved` require a valid trailing state marker, including a valid latest SHA and no invalid nonempty restore SHA, before returning a resolution. Add failing tests for invalid latest, invalid restore, missing latest, and valid empty-restore approval; then mutation-check the selector test. Preserve the last-marker-wins rule.

**Original status (historical):** reproduced with the real Python functions at HEAD `cee60093b1cdfe14850ab69a0c279deb2b684efa`; not fixed; no code-fix PR or live workflow mutation.

**Current status:** fixed locally in `793f8d7`; resolution requires a valid trailing state marker, and invalid-marker plus valid-control regressions pass.

## Open audit items (not defects yet)

- The shell guard's `git show` snapshot reads have no explicit byte cap. This is a hardening/denial-of-service lead, not a demonstrated approval bypass; no oversized-blob reproduction was run.
- A newline in `render_comment(pr_url=...)` was reproduced to inject a Markdown line, but the workflow passes the URL returned by `gh pr create`, so this was not registered as exploitable without a source capable of controlling that response.
- Evidence-link probing found no userinfo/Markdown-link bypass: credential-bearing forms were redacted before becoming clickable. A bounded URL differential probe found no accepted cross-host download URL; rejected control-character forms fail in `http.client`. The regular-file check/use race remains only an open lead.
- The monthly-upgrade workflow, shared CI action, Dependabot configuration, and runtime/test review were inspected locally. No additional defect was reproduced in those lanes beyond the registered findings. No live workflow, Dependabot, or monthly-upgrade run was performed; current local gate results are recorded above.
- **Considered and rejected: synthetic truncated push payload.** A temporary real-Git probe supplied a payload containing only the final bot commit while the actual range also contained a human snapshot commit. The payload classifier returned `origin=bot`, while Git evidence returned `origin=human`. This is not a confirmed live webhook vulnerability: the push path uses Git evidence, and the history caller constructs a one-commit record from the path-filtered API response. GitHub's documented payload cap is the relevant truncation boundary; an arbitrarily inconsistent synthetic payload is not proof of reachability. Keep the helper as a hardening lead, not a registered exploit.
- **Considered and rejected: comment URL newline injection.** A newline in `render_comment(pr_url=...)` can inject Markdown, but the workflow supplies the URL returned by `gh pr create`; no controllable source for such a response was demonstrated. It is not registered as an exploit.
- **Considered and rejected: URL cross-host bypass.** Bounded URL/userinfo probes found no accepted cross-host download URL; rejected control-character forms fail in `http.client`. The regular-file check/use race remains an open hardening lead, not a reproduced finding.

**Publication scope:** at the user's explicit `combine` decision, the recovered tests and fixes are included in existing PR #52 rather than separate focused fix PRs. This PR is an audit plus partial hardening, not a claim that F-01/F-02/F-03/F-05 or F-04's residual attribution risk are fixed. It has not been merged.
