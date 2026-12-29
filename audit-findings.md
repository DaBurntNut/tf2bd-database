# Bot Code audit findings register

Audit branch: `arena/8a9bce34-tf2bd-database`  
Base: `2f2ed1ef823ff3f5bedec62c9b51ba4b7c8992a6`  
Scope: the 27 base tracked files excluding `README.md`, `LICENSE`, and `public/social-preview.png`; this report is an additional PR-only file.

This is a read-only findings pass. No runtime source, test, workflow, or generated data has been changed. PR #52 contains only this report; no code-fix PR has been opened. Reproduction used temporary files, temporary Git repositories, and mocked GitHub responses only.

## Environment and test baseline

- Python 3.11.2 repeated standard-runner result: 1,190 tests, 8 errors, 0 failures. The errors were symlink-loop `RuntimeError`s from `pathlib.Path.resolve()` in the sync tests.
- The counter discrepancy was explained: `/tmp/count_subtests.py` printed 2 top-level `addError` calls and omitted 6 subtest errors. An event-level full-discovery run recorded 1,190 tests, 4,554 subtest events, 2 top-level errors plus 6 subtest errors, and 8 result errors total; its printed 2 was an undercount. All 8 errors were identified in the sync CLI symlink-loop tests.
- Ruff, formatting, strict mypy, Bandit, and Vulture passed on Python 3.11. Coverage, ticking-clock, and encoding-warning runs did not clear that 3.11 suite. No generated output data was edited.
- A valid temporary CPython 3.14.11 runtime was subsequently built with matching OpenSSL 3.0.20, zlib 1.3.1, and SQLite 3.40.1 libraries. The project suite passed all 1,190 tests on 3.14 in standard, encoding-warning, ticking-clock, and coverage runs; the final coverage run reported 99% total coverage. Ruff, strict mypy (7 source files), Bandit, and Vulture also passed on the final 3.14 runtime. The Python 3.11 symlink-loop errors did not reproduce on the declared 3.14 runtime. A final Python 3.11.2 rerun during this pass again produced 1,190 tests with the same eight symlink-loop errors; the temporary 3.14 runtime is no longer present, so the 3.14 result is historical evidence rather than a new run.

## Reproduced findings

### F-01 — Snapshot safety can be bypassed by forging Git author metadata

**Evidence and reproduction.** A temporary Git repository was created with a human committer. The snapshot was changed and committed with `GIT_AUTHOR_NAME=github-actions[bot]` and `GIT_AUTHOR_EMAIL=41898282+github-actions[bot]@users.noreply.github.com`, while the committer remained human. `collect_git_evidence` read those author fields and `classify_push_from_evidence` returned `origin=bot`; the direct CLI reproduction printed `origin=bot`. The implementation uses `git log --format=%H%x1f%an%x1f%ae` and `_is_bot_author`/the evidence classifier compares only those mutable fields. Git author name and email are not authentication.

**Impact.** A manual snapshot edit can be presented as a verified bot update, causing the workflow to skip the review pause and continue syncing from the edited demotion baseline. This defeats the snapshot safety rail even though the owner-only command check remains separate.

**Required fix direction.** Attribute bot commits using server-side GitHub identity evidence (and fail closed when it is unavailable), or require an independently verified bot publication relationship. Do not treat `%an`/`%ae` as proof. Add a failing regression test with forged author metadata before changing the implementation, then mutation-check the test.

**Status:** reproduced; not fixed; no code-fix PR.

### F-02 — Forged review issues can supply a resolution marker

**Evidence and reproduction.** The repository is public and issues are enabled. `gh issue list --json author` reports genuine review issues as `{"login":"app/github-actions","is_bot":true}`, and the REST API reports their user as `github-actions[bot]`. The workflow lists issues with only `number,title,body`, and `select_issue` selects by title without checking author identity. A synthetic issue with the exact review title and a body containing `render_marker(..., resolved="approved")` was selected as issue 999 and `parse_resolved` returned `approved`. The marker is ordinary issue-body text and can be supplied by another GitHub user creating an issue.

GitHub's [closing documentation](https://docs.github.com/en/issues/tracking-your-work-with-issues/administering-issues/closing-an-issue) states that anyone can close an issue they opened, and its [editing documentation](https://docs.github.com/en/issues/tracking-your-work-with-issues/using-issues/editing-an-issue) permits issue authors to edit their own titles and descriptions. Thus an unprivileged public user can create the exact-title issue with a forged marker, close it, and have it returned by the closed-issue query; repository write access is not required.

**Impact.** A forged closed review issue can make the workflow treat an unreviewed snapshot as approved/restored/undone, resume syncing, or alter which review is reopened. In the history path, a marker naming the current human-edit commit makes `snapshot_history_state` return `accounted`, so a later scheduled/dispatch run can continue without maintainer approval. A forged open issue can also pause syncing indefinitely and trigger stale-PR cleanup. This is a trust-boundary failure, not merely a formatting issue.

**Required fix direction.** Replace title/body-only review state with a server-verifiable, tamper-evident review record. Verify the creating app/actor and the provenance of every state-changing marker in every open/closed selection and command path; fail closed for missing or unverified provenance. Checking only the current issue author is insufficient because issue authors and writers can edit descriptions. Bind `/approve` and `/restore` to that verified record rather than to an arbitrary same-title issue. Add failing tests for forged authors, closed forged issues, open forged issues, and edited markers before implementation, then mutation-check them. Preserve the owner-only command rule.

**Status:** reproduced at the classifier/selector level and through the actual workflow `snapshot_history_state` helper; not fixed; no code-fix PR. The full local helper comparison used the same human-edit history with an empty closed-issue list versus a forged closed issue. It returned `human` with no issue and `accounted` with the forged issue naming the current human-edit commit. GitHub's documented permissions now establish the missing creation/closing prerequisite; no live issue or workflow run was created, so the complete event-to-publish chain was not executed upstream.

**Additional evidence editing lead.** Appending a resolved marker to a simulated genuine bot-issue body made `parse_resolved` return `approved`. GitHub's issue-editing documentation permits issue authors and users with write access or higher to edit issue descriptions, so checking only issue authorship would not establish who wrote the current marker. No upstream issue was edited.

### F-03 — A later bot push can hide an earlier unreviewed human edit

**Evidence and reproduction.** In a temporary Git history, commit H changed the snapshot with a human author and commit B then changed it with the bot author. `collect_git_evidence(before=H, after=B)` saw only B and `classify_push_from_evidence` returned `bot`; the equivalent evidence spanning the original base through B contained H and returned `human`. The workflow's push path uses the event's immediate `before` bound, and `snapshot_history_state` asks only for the latest path commit. If H's own run failed or was canceled before filing its review, B can therefore be treated as a verified bot update without any review of H.

**Impact.** A missed or failed review run can be laundered by a subsequent bot commit, defeating the pause on the edited demotion baseline. This is independent of forging Git metadata: the history above used a genuine human author for H.

**Required fix direction.** Trace and verify the snapshot's ancestry back to a known accepted/reviewed state, or otherwise carry an unreviewed-edit marker forward across later bot commits. Do not treat the latest bot commit alone as proof that earlier snapshot changes were reviewed. Add a failing two-push regression test before implementation.

**Status:** reproduced with real temporary Git commits; not fixed; no code-fix PR.

### F-04 — The merged-PR shortcut trusts a predictable branch name, not PR authorship

**Evidence and reproduction.** `merged_bot_pull_matches_head` checks only that the associated PR is merged/closed, targets the default branch, has `head.ref == BOT_BRANCH`, and has a head snapshot blob equal to the merged commit. It does not check the PR author or any server-side bot identity. An exact copy of that shell function was run in a temporary repository with a human-authored branch named `bot/vorobey-hackerpolice-sync` and a simulated merged-PR response; it returned success (`merged-bot shortcut accepted human-authored branch content: yes`). The temporary commits were all human-authored.

**Impact.** A write-capable user can publish a manual snapshot edit from a branch with the bot's predictable name and have its merge skip the review pause. The same helper is used by push and history guards.

**Required fix direction.** Require server-verified authorship/ownership of the PR and its head branch, or remove the branch-name shortcut and use a trustworthy bot-publication record. Fail closed when that evidence is absent. Add a failing test with a human-authored PR on the bot branch name before implementation.

**Status:** reproduced with the exact workflow function in a temporary repository and mocked API metadata; not fixed; no code-fix PR. No upstream branch or PR was created. PR REST documentation shows `head.ref` omits the source owner, while `head.label` and `head.repo.full_name` are owner-qualified. A fork-head bypass remains unconfirmed: this helper fetches `head_sha` from `origin` and fails if that fetch fails.

### F-05 — The history path misclassifies merges that the push path rejects

**Evidence and reproduction.** A temporary history had a human side-branch snapshot edit merged by a bot-authored merge commit. The payload shape constructed by `snapshot_history_state` (one latest path commit, its first parent, and its author) classified as `bot`. In contrast, `collect_git_evidence` for the same range reported `merges_touching=1` and `classify_push_from_evidence` returned `unverifiable` with “a merge commit changed the snapshot file.”

**Impact.** A bot-authored merge can bypass the review even when the snapshot came from a human side branch. The history path synthesizes a non-merge payload and loses the merge/side-branch evidence that the push path explicitly treats as unverifiable.

**Required fix direction.** Use the full Git evidence (including merge parents and side-branch commits) for history attribution, or fail closed for any merge touching the snapshot unless an independently verified bot PR is established. Add a failing merge-history regression test before implementation.

**Status:** reproduced with real temporary Git merge commits; not fixed; no code-fix PR.

### F-06 — The 500-issue caps can hide open and closed reviews

**Evidence and reproduction.** The workflow requests only 500 open issues and 500 closed issues with `gh issue list --limit 500 --json number,title,body`. In synthetic responses containing 500 ordinary issues followed by the matching review at position 501, the default open selector returned `None` for the truncated response and `(501, 'pending')` for the full response; the closed selector with `newest=True` likewise returned `None` versus issue 501. These are local trigger demonstrations, not repositories with 500 live issues.

**Impact.** An existing review can be absent from the guard's view. In the closed-history path this can prevent a recorded outcome from being recognized and produce duplicate bot activity. More importantly, on a changed push the hidden open review is treated as absent, so the code enters `push_origin`; a subsequent bot-classified update can exit successfully instead of pausing for that review. The forged-issue F-02 chain remains separate, and no live end-to-end cap exploit was run.

**Required fix direction.** Query the exact review title and explicit state for both open and closed lookups, paginate or otherwise guarantee discovery, and use an issue-specific identifier rather than bounded newest-first lists. Add regression tests with the target outside the first 500 entries before implementation.

**Status:** reproduced at the selector and mocked-list level for both open and closed lists; not fixed; no code-fix PR. No live issues were created.

### F-07 — The merged-PR blob comparison accepts a missing snapshot for a fast-forward merge

**Evidence and reproduction.** `merged_bot_pull_matches_head` compares the output of `git rev-parse "$head_sha:$SNAPSHOT"` with `git rev-parse "$sha:$SNAPSHOT"` without requiring either lookup to succeed. In a temporary repository, a base commit contained the snapshot and a later commit deleted it. The PR head SHA and merged commit SHA were the same fast-forward commit; mocked merged-PR metadata supplied that SHA and the expected bot branch. The exact workflow helper returned success even though `git diff` reported the snapshot deletion (`diff_status=1`) and both blob lookups failed. A different-SHA missing-blob case did not accept because Git prints different `sha:path` strings on failure; the fast-forward identity is the important precondition.

**Impact.** A write-capable user can associate a fast-forward PR with the predictable bot branch and delete the snapshot. The helper can classify that deletion as a verified bot update, allowing the sync to continue with no baseline instead of opening the maintainer review. With no previous index, the sync treats current upstream IDs as additions and can recreate the snapshot without reviewing the deletion. This is independent of the missing-owner check in F-04; it is a fail-open in the blob comparison itself.

**Required fix direction.** Require two successful, nonempty blob lookups (or an explicit, verified absence decision) before comparing them; never let failed `rev-parse` output satisfy equality. Add a fast-forward deletion regression test and mutation-check it. Preserve fail-closed behavior for unreadable commits and missing objects.

**Status:** reproduced with the exact workflow helper, real temporary Git commits, and mocked PR metadata; not fixed; no code-fix PR or live merge.

### F-08 — Repository data symlinks can read and overwrite files outside the checkout

**Evidence and reproduction.** `_open_regular_file_descriptor` checks `path.stat()` and the opened descriptor but follows symlinks. `_atomic_write_bytes` deliberately resolves a symlink and replaces its target. In a disposable directory, `checkout/snapshot.json` was a symlink to `outside-snapshot.json`; the outside file contained a valid snapshot. Running the real sync CLI with that link exited 0, preserved the symlink, and replaced the outside target with the upstream source bytes. A second fixture made `checkout/snapshot` a symlink to an outside directory: the CLI preserved that parent link and replaced the outside snapshot file. A third fixture made `checkout/database.json` a symlink to an outside database; promotion exited 0 and changed the outside database from `suspicious` to `cheater` while preserving the link. Thus final-component and parent-directory links both cross the checkout boundary for snapshot and database writes. The existing tests explicitly support symlinked operator paths, but they do not establish a boundary for repository-controlled links.

**Impact.** In the write-capable sync job, repository-controlled data symlinks can make the bot read files outside the checkout and replace writable targets with snapshot or database bytes. This can bypass the intended snapshot review boundary and affect files writable by the runner. The reproductions used only temporary files and did not test a live repository or runner.

**Required fix direction.** For workflow inputs, reject symlinks (including symlinked parent components) or confine resolved targets to the checkout with an explicit allowlist; do not silently follow repository-controlled links. Apply the boundary to both database and snapshot inputs/outputs, and keep the operator CLI's intentional symlink behavior separate if required. Add failing tests for final-component and parent-directory links before implementation.

**Status:** reproduced end-to-end with the real sync CLI in temporary directories for final-component snapshot links, parent-directory snapshot links, and database links; not fixed; no code-fix PR or live workflow experiment.

### F-09 — An unusable upstream row is treated as proof that its previous player was removed

**Evidence and reproduction.** `HackerpoliceIndex.build` skips rows whose SteamID cannot be normalized, and `removed_steamids` defines removals as previous usable IDs absent from the **current usable** index. In a temporary real-CLI fixture, the previous snapshot contained `[U:1:400]`, the local database contained that ID with `cheater`, and the current source contained `[U:1:400:1048576]` (an out-of-range instance, therefore unusable) plus an unrelated valid ID. The run exited 0, removed the local `[U:1:400]` entry, reported one unusable row, and advanced the snapshot to the current source bytes. A second fixture using `not-a-steamid` produced the same result. Thus a malformed row that still names the previous account is interpreted as a confirmed removal; the snapshot advance then erases the baseline needed to reconsider it.

**Impact.** An upstream edit or corruption that makes a row unusable can cause erroneous demotion of a player who is still present in the source, without requiring the mass-demotion threshold to trip. This contradicts the workflow's snapshot-confirmed-removal safety property and can remove local records based on ambiguous data.

**Required fix direction.** Distinguish confirmed absence from an unreadable/ambiguous row. Do not demote a previous ID merely because it is absent from the usable index when the current document has skipped rows that could represent it; conservatively hold the affected candidates and snapshot for review, or otherwise prove absence from the raw current entries. Add a regression with the previous ID replaced by an unusable row naming that same account, and verify that neither the database nor snapshot advances.

**Status:** reproduced with the real sync CLI in temporary files; not fixed; no code-fix PR or live upstream change.

### F-10 — Review approval accepts snapshots with zero usable player IDs

**Evidence and reproduction.** `parse_snapshot_bytes` treats any object with a `players` array as readable when `HackerpoliceIndex.build` returns an index, even if that index is empty. The real `snapshot_review.py parse-command` CLI returned `decision=approve` for an owner `/approve` comment when both current and latest bytes were `{"players": []}`; it also returned `approve` for an all-malformed player list. `render_issue_body` likewise offers `/approve` for an all-malformed current snapshot. Thus structural JSON readability is being used as approval readiness even though the sync loader rejects an empty current upstream index.

**Impact.** A maintainer can approve a snapshot that contains no usable player IDs, and the workflow closes the review before the fresh sync. With a nonempty upstream source, the empty previous index makes all current IDs additions and no previous IDs removal candidates, so pending demotions can be skipped while the snapshot advances. With an empty upstream source, the fresh sync fails only after the review has been closed. This is a review-state and demotion-safety flaw, not merely a misleading diagnostic.

**Required fix direction.** Separate structural parsing from approval readiness: require a nonempty usable current index before offering or accepting `/approve`, while retaining whatever explicit missing/empty-baseline behavior the restore path needs. Add failing CLI and renderer tests for empty and all-malformed snapshots before implementation, then mutation-check them.

**Status:** reproduced with the real review CLI and renderer in temporary inputs; not fixed; no code-fix PR or live review.

### F-11 — A failed closed-review lookup can be ignored on a bot-classified push

**Evidence and reproduction.** In `.github/workflows/sync-vorobey-hackerpolice.yml:590–614`, when no open review is found, the closed-issue `gh issue list`, `select-issue`, and `parse-marker` commands are combined in one `if` condition with no failure branch. A nonzero status skips the reopen attempt and leaves `issue_found=false`; it is not treated as an unknown review state. I extracted the actual guard `run` block into a temporary harness, used a real two-commit Git repository (a human base commit followed by a bot snapshot update), the real `snapshot_review.py`, and a mock `gh`. The control returned a hand-closed, unresolved review #42 whose marker named the current snapshot. The failure run changed only the mock closed-issue listing to exit 1.

The control reopened issue #42, exited 1, and paused. The failure run printed “The snapshot changed in a verified bot update; no review needed,” exited 0, and did not reopen or create a review. Thus the exact guard takes the successful bot-update path after the lookup failure.

**Impact.** A transient GitHub/API failure can bypass the intended reopen-and-pause behavior for a pre-existing hand-closed unresolved review when a changed push is classified as a bot update. The sync can then continue from an unreviewed snapshot baseline. This requires that review state and the bot-classified changed-push path; a successful empty closed-issue listing is a different, normal case and is not being reported as a failure.

**Required fix direction.** Distinguish a successful empty/no-match closed listing from command failures. On a failed closed listing, selection, or marker parse, pause rather than silently continuing when no open review was found; at minimum, do not allow the bot-update early exit to bypass that unknown state. Add an end-to-end guard regression with a failed closed listing and a bot-classified changed push, asserting a nonzero result and no sync, then mutation-check it.

**Status:** reproduced end-to-end with the exact guard, real temporary Git/Python code, and mocked GitHub responses; not fixed; no code-fix PR or live upstream mutation.

### F-12 — The restore-point absence check conflates a missing blob with an absent path

**Evidence and reproduction.** `snapshot_at` and `restore_snapshot_absent` in `.github/workflows/sync-vorobey-hackerpolice.yml:226–247` use `git cat-file -e "$sha:$SNAPSHOT"` as the absence test. In a temporary repository, I created a commit containing the snapshot and then removed its referenced blob object while leaving the commit and tree present. The exact `snapshot_at` read failed with status 128, but the exact `restore_snapshot_absent` function returned 0. A control commit that genuinely had no snapshot path produced the same `absent=0`; a missing commit produced `read=1, absent=1`. Therefore a missing referenced object is reported as a verified absence even though the read failed.

**Impact.** The caller at lines 664–675 sets `restore_unavailable=false` for this case, so the review can describe the previous snapshot as missing rather than unreadable and omit the restore guidance. This can mislead the maintainer about the restore point. The reproduction does not by itself demonstrate an independent approval bypass; the owner-only command check remains separate.

**Required fix direction.** Prove path absence separately from object/read failure, for example by inspecting the commit tree with `git ls-tree` and distinguishing “no entry” from “entry present but blob unreadable.” Set `restore_unavailable=true` for every other read failure. Add regression cases for a present commit with a missing referenced blob, a genuinely absent path, and a missing commit.

**Status:** reproduced with the exact shell helpers and real temporary Git objects; not fixed; no code-fix PR or live workflow mutation.

## Open audit items (not defects yet)

- The shell guard's `git show` snapshot reads have no explicit byte cap. This is a hardening/denial-of-service lead, not a demonstrated approval bypass; no oversized-blob reproduction was run.
- A newline in `render_comment(pr_url=...)` was reproduced to inject a Markdown line, but the workflow passes the URL returned by `gh pr create`, so this was not registered as exploitable without a source capable of controlling that response.
- Evidence-link probing found no userinfo/Markdown-link bypass: credential-bearing forms were redacted before becoming clickable. A bounded URL differential probe found no accepted cross-host download URL; rejected control-character forms fail in `http.client`. The regular-file check/use race remains only an open lead.
- The monthly-upgrade workflow, shared CI action, Dependabot configuration, remaining runtime/test review, and final register consistency pass have been reviewed. No additional defect was reproduced in those lanes beyond F-11 and F-12; the reproduced findings above remain unfixed. The supported-runtime suite result is the historical Python 3.14 run documented above, while the final Python 3.11 baseline retains its eight symlink-loop errors.
- No source changes or PRs are authorized by this register itself. After the register is complete, fixes require a reproduced failing test and a focused PR; never merge.
