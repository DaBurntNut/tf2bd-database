![social-preview](https://raw.githubusercontent.com/Garou3299/tf2bd-database/refs/heads/master/public/social-preview.png)
# TF2BD Database

My database of cheaters and suspicious players in Team Fortress 2, kept in sync
with the [Vorobey hackerpolice list](https://github.com/Nocrex/Tom/blob/main/playerlist.vorobey-hackerpolice.json).

## Use it

Download `playerlist.garou3299.json`
([direct link](https://github.com/Garou3299/tf2bd-database/blob/master/playerlist.garou3299.json),
or `Code → Download ZIP`) and drop it into TF2BD's `cfg` folder. Built for
[this fork](https://github.com/surepy/tf2_bot_detector) of
[TF2BD](https://github.com/PazerOP/tf2_bot_detector).

## Contribute

Send a permanent Steam profile link or ID **with video evidence** to
[Discussions](https://github.com/Garou3299/tf2bd-database/discussions/1).

## What the bot does

The daily schedule compares this database with Vorobey's list. Pushes to the
default branch (`master`) that change the database or snapshot also trigger the
workflow; unrelated pushes do not. Comments on issues trigger it as well, so a
maintainer can reply to a snapshot review (see
[A snapshot edit pauses the bot](#a-snapshot-edit-pauses-the-bot)).
When an automatic sync has changes to publish, it tries to open or update a pull
request. If the automatic pull-request step fails, the fallback rebuilds the
bot branch from the original checkout and saved sync outputs in a separate
worktree. On a successful push, it adds a compare link to the job summary for
opening the PR manually. The schedule requests a daily run at **05:23 UTC**,
but GitHub may delay it. The bot's behavior does not depend on the precise run
time.
Scheduled syncs do not directly change the default branch; merge their pull
request to publish any changes. In pull-request mode, each sync with changes
to publish rebuilds the bot branch from the default branch, replacing commits
pushed onto that branch. Correct the entry on the default branch, or merge
first and then edit.

A manual run from the default branch (**Actions → Run workflow**) can instead
open a pull request, commit directly, or only report a dry run; a dispatch from
another branch runs read-only checks but never the write-capable sync.

### A snapshot edit pauses the bot

`snapshot/playerlist.vorobey-hackerpolice.json` is the demotion baseline, so the
bot may not use a version of it that it cannot account for. When a snapshot
change reaches the default branch and the bot cannot tie it to its own update,
the sync job stops **before** the sync script runs, opens an issue titled
**Snapshot changed — review required**, and tries to close any open bot sync pull
request, because that pull request may be built on the baseline the edit replaced.
If there is no open bot pull request, the run simply pauses and files the review.

That check is not limited to the commits arriving with the run. When a run's own
diff does not touch the snapshot, the guard still asks which commit last changed
the file, and accepts the content only if that commit was the bot's own write, the
merge of a bot pull request, or a snapshot a closed review already decided on. An
edit whose run never finished -- canceled, or stopped by a failing check -- is
caught by the next run instead of being synced over in silence, because every
later diff of that file looks clean.

The issue compares the previously accepted snapshot with the latest edited one and
records both commit SHAs in a hidden marker. That earlier snapshot stays the
restore point while the review is open: further edits update the same issue and
keep it. A reply chooses what happens next.

| Reply | Effect |
| --- | --- |
| `/restore` | Restore only the snapshot from the restore point, close the issue, and run a fresh sync. |
| `/approve` | Accept the edited snapshot as the new baseline, close the issue, and run a fresh sync. |

Both commands recheck the snapshot first. If the file changed again since the
issue was last updated, the command is refused and the issue asks for a review of
the newer version, so an outdated decision is never applied. `/restore` and
`/approve` are case-insensitive, only the repository owner (GitHub's `OWNER`
association) may use them, and a comment holding both commands does nothing
and asks for one choice. A command only counts when it is the **only text on its
line** of an unquoted comment, so writing "let's not /restore yet" cannot move the snapshot and
quoting the issue's own reply text back cannot either; a comment that mentions both
commands anywhere is treated as ambiguous and asks for one choice. Do not copy the bot's hidden marker
(`<!-- snapshot-review-bot-reply -->`) into a comment: a comment that contains it is
treated as the bot's own, so its commands are ignored. Separate comments are handled
one run at a time, so the first successfully processed choice wins; the run that resolves the review opens a
fresh bot pull request when the new baseline needs changes.

Approving accepts the edited snapshot as the starting point. If the edit removed
players who also disappeared upstream, the bot may no longer be able to tell that
they disappeared, so those earlier removals can be missed. A snapshot that cannot
be read, such as broken JSON, cannot be approved as-is; the issue reports the
parse error. `/restore` is offered only when the previous snapshot can be read.
If the previous snapshot is also unreadable, neither command is offered.

When the origin of a change cannot be established, the issue says **I can't verify
this change** instead of claiming a maintainer edited it, and it does not offer a
restore from a guessed baseline. The bot's own snapshot writes are recognized two
ways: every snapshot commit in the push is authored by `github-actions[bot]`, or
the new snapshot matches, byte for byte, the snapshot in a
merged pull request from the bot branch. A scheduled or manually dispatched run
also pauses while a review issue stays open.

An edited issue body can leave the bot unable to read a snapshot version the
review depends on. That never reads as approval. If the issue no longer records
a valid latest version, no command is applied: the bot asks for an investigation
and stays paused. If it records no valid restore point, `/approve` still works,
because accepting the file present on the default branch needs no restore point,
while `/restore` is refused with the same request to investigate instead of
guessing a baseline.

`/restore` writes the snapshot back to the default branch directly when it can.
Branch protection can refuse that write, so the same change is offered as a
restoration pull request instead, and the bot stays paused until it is merged.
Only the snapshot is restored; the database is left as the maintainer wrote it and
is recomputed by the fresh sync.

Restoring the file by hand works too. If the snapshot again matches the restore
point exactly, the bot recognizes the edit was undone: it comments on the review
issue, closes it, and resumes with a fresh sync. Anything short of an exact match
keeps the review open.

When the automation itself fails, the bot stays paused and says so: an issue that
cannot be created or updated, a pull request that cannot be closed (which may be
unsafe to merge), a restore that cannot be written, a previous snapshot it cannot
identify, or a fresh sync that fails after the review is resolved are each
reported in the Actions run rather than being papered over.

The pause closes that pull request **and deletes its branch**, which is what
makes the pause hard to step around: a pull request with no head branch has no
merge button, and reopening it does not bring one back. Merging it anyway takes
three deliberate actions — reopen, **Restore branch**, then merge. Nothing is
lost by the delete: GitHub keeps the commits on the closed pull request, and the
next successful sync re-pushes the branch and files a fresh pull request on its
own.

The gap this leaves is time, not permission. The guard closes the pull request
in the same run that pauses the sync, with one API call for each pull request,
so the window is as long as that run takes to reach the close. A merge clicked
inside that window still succeeds, and so does a deliberate branch restore.
Both stay revertible, because the review issue holds the restore point until a
decision is recorded. A hard block would need branch protection with a
required status check. Requiring pull requests there would also refuse the manual
`commit` mode, which pushes to the default branch directly.

Two more limits are worth knowing, both of which fail toward pausing rather
than toward publishing. Both review lookups read at most **500 issues**,
because `gh` returns 30 by default; if a repository ever accumulated more
matching issues than that, an older one could be missed, and the run still
would not sync, because the history check refuses to publish content it cannot
account for and files a review instead. And the review issue is recognized by
its **exact title**, so renaming it means the guard no longer sees that review:
it opens a fresh one and stays paused, while the renamed issue keeps its older
restore point. Neither case overwrites a snapshot, and both are visible as two
open review issues rather than a silent sync.

To confirm a pause after changing this automation: edit the snapshot on a
branch, merge it, then check that the review issue opens, the bot pull request
closes with its branch deleted, and `/restore` writes the earlier snapshot back.

When the bot cannot attribute a change to a person or to its own update, the issue
says so and names the proof that was missing. It still offers `/restore` whenever
the earlier snapshot could be read: an unattributed change is not an unrecoverable
one, and only who made it is unknown.

A push is attributed from git's own history of the push, not from the event payload.
The bot fetches the full history back to the push's starting commit and asks git which
commits changed the snapshot and who wrote them, so a push of any size is covered. The
payload is not the evidence, because its commit list is cut short at GitHub's 2,048-commit
limit and its file lists can be missing (on a live run they were). A push that rewrote
history, or a merge commit that changed the snapshot, cannot be pinned on one author, so
the issue reports it as unverifiable.

Four causes pause a push, and each one files the review issue with its reason in the
body. What you see is the same each time: the issue names the cause, and `/restore` or
`/approve` resolves it as usual.

- **Rewritten history** (a force-push or another non-fast-forward push). The issue says
  the push is unverifiable. Check the snapshot content, then choose `/restore` or `/approve`.
- **A merge that changed the snapshot.** No single author can be named, so the issue says
  it is unverifiable. The one exception is a merged pull request from the bot's own
  branch whose snapshot matches that branch's snapshot: the change is accepted.
- **A changed snapshot commit with no author name or email.** The issue says it is
  unverifiable, not human. Ask who made the commit before choosing.
- **History that git cannot read,** for example a commit the fetch did not bring. The issue
  says it is unverifiable.

A push whose history fetch fails or times out is different. Nothing is published, and the
run stops red with the summary *Could not fetch the history of this push*, but that run
files no review issue. The next daily run reads the snapshot's history and files the
review then, so the review arrives on that run rather than on this one.

Closing the review issue is **not** a decision. If the snapshot still matches the
version the issue described, the bot reopens the issue on the next run and stays
paused, because a hand-closed issue would otherwise accept the edit silently and
retire the restore point. Each real resolution records how it ended in the issue's
hidden marker: `/approve`, `/restore`, or an exact manual restore. A later edit
after a resolution opens a fresh review with that accepted snapshot as its new
restore point.

A manual edit to `playerlist.garou3299.json` does not open this review. The bot
uses the edited database when it calculates its next proposal.

| Existing local attributes for a matching SteamID | Result |
| --- | --- |
| `suspicious` without `racist` or `cheater` | replace `suspicious` with `cheater`; keep other attributes |
| `racist` without `cheater`, with or without `suspicious` | add `cheater`; remove `suspicious` if present; keep other attributes |
| `cheater` already | unchanged |
| neither `suspicious` nor `racist` | unchanged |

The sync matches by SteamID and does not inspect the upstream entry's
`attributes` field. It promotes only existing local entries that have
`suspicious` and/or `racist` and are not already tagged `cheater`. The upstream
entry supplies the match; selected `proof` values may be shown in promotion
rows' evidence column, subject to the display limits below. Neither its
attributes nor its proof text is copied into the database.

For demotion, an entry is eligible only when its SteamID was in the previous
snapshot, is absent from the current set of usable SteamIDs, `--demote` is
enabled, and the mass-removal guard allows the run (or `--allow-mass-demotion`
overrides it):

| Existing local attributes | Result |
| --- | --- |
| `cheater` without `racist` (alone or with other tags) | entire entry removed |
| `cheater` + `racist` (with any other tags) | remove `cheater`; keep `racist` and other attributes; filter `proof` values by the rule below |

The bot does not add a local entry just because its SteamID appears in
Vorobey's list. The baseline check is by SteamID, not by how a local entry was
created: an ID outside the previous snapshot is not a demotion candidate, while
an entry with a matching ID that was in the snapshot and is now absent from the
usable-ID set can be demoted if the safeguards above allow it.

When a `cheater` + `racist` entry survives demotion with `racist`, a `proof`
value is kept only if it is a single-line string that starts at character zero
with this exact, case-sensitive prefix (including the final space):
`[auto] automatically marked: Racist | reason: `. No leading padding is
allowed, and the sync rejects embedded line separators. This is a prefix rule,
not an authorship check: the sync does not inspect the reason text, require a
quote or closing quote, or verify who wrote the value. The prefix by itself
qualifies. Every other `proof` value is removed, whether it is a link, a note,
or another record; the sync does not decide what a value supports.

The checked-in TF2BD rule in [`rules.garou3299.json`](rules.garou3299.json)
marks matching chat text as `racist` (`chatmsg_text_match`, case-insensitive,
word mode). The database's stored examples use the form
`[auto] automatically marked: Racist | reason: "<chat text>"`; that example
format is not validated by the sync beyond the prefix-and-single-line rule
above.

The run report appears in the job summary and supplies the body for a pull
request the workflow automatically opens or updates. It summarizes promotions
and demotions in tables with the SteamID, last known name, tags before/after,
and Steam profile and SteamHistory links.
Promotion rows may also show upstream proof values. The report is a review
summary; the database and snapshot files committed in the pull request carry
the complete persisted state. Promotion-table proof values come from Vorobey's
list, never from this database's own `proof` fields. In a successful sync
report, the **proof removed** table is the only place the database's proof
text is shown: for a demoted `cheater` +
`racist` entry, it lists removed values in separate rows with their SteamID,
normally clipped to at most the first 200 characters plus an ellipsis when
needed. If redaction-aware inspection changes the preview or cannot confirm
that the cut is safe, the row uses a fixed omission marker instead. It shows
up to 100 rows; the renderer can lower that row limit and adds an overflow note
for values omitted by the table cap. If the smallest tables still exceed the
byte budget, a final line-boundary cut can omit later content; a report-level
truncation note marks that cut. The sync does not infer a removed value's
author or meaning. Values matching the retention rule survive and are not
reproduced in the report.

The report counts every ID in the difference between the previous snapshot and
the current set of usable SteamIDs. The removed-ID table lists up to 300 with
profile and [SteamHistory](https://steamhistory.net/) links; the renderer may
lower that cap to fit the body and includes an overflow count for rows omitted
by the table limit. If a final report-level cut is needed, it can omit later
content and is marked with a truncation note. `snapshot/playerlist.vorobey-hackerpolice.json`
is the last accepted byte-for-byte copy of Vorobey's list. When the baseline
can safely advance and `--no-update-snapshot` is not set, the sync creates a
missing snapshot or replaces an existing one only when its bytes differ from
the current upstream file. If upstream removals are present while demotion is
disabled, or the guard vetoes those candidates, the baseline stays put so the
IDs remain candidates. When refreshed, the snapshot is published with any
database changes from that run (in the same pull request or direct commit).
Selected upstream proof values may appear in the report as review evidence,
but none are written into the database.

For the promoted entry, the policy changes `attributes` and never writes
local `proof`. The policy orders attributes on entries it changes, and the sync
sorts the player list by SteamID. Each promotion row retains up to 10 nonempty
string values from the upstream `proof` list, after trimming and bounding each
to 501 characters for the change record; if redaction-aware inspection changes
the preview or cannot confirm that the cut is safe, it stores a fixed omission
marker instead. Blank and non-string values are skipped. A value whose bounded
prefix has already been selected for a display slot is skipped as a duplicate.
After the 10-value cap, each further value not already shown increments the
omitted count. The change record retains the shown values and that count, not
the remaining values. Clickable URLs use the label `proof` when there is one
shown value, or `proof N` for their position when several values are shown,
regardless of destination. A URL that passes the safety checks links to its
upstream address; a recognized YouTube video link is normalized to the
short-link form (`https://youtu.be/<id>`), with its video ID retained.
Oversized, malformed or credential-redacted values are shown as inert text or
code instead of clickable links, and may be shortened.

For YouTube URL forms the renderer recognizes—including watch links, `youtu.be`,
and `/shorts/`, `/embed/`, `/live/` or `/v/` paths—it keeps the video ID and the
first valid timestamp, if present. The renderer accepts `t` or `start` as the
timestamp key and writes a retained value with the `t` key. Other parameters
are dropped, including the `si=` share tag, so
`youtu.be/ID?si=abc` → `youtu.be/ID`,
`youtu.be/ID?si=abc&t=326` → `youtu.be/ID?t=326` and
`youtube.com/embed/ID?start=90` → `youtu.be/ID?t=90`. No timestamp is invented.
This is a pure text rewrite: it makes no network request and uses no
third-party shortener.

The renderer keeps its Markdown body within the configured 60,000-byte UTF-8
budget. The CLI appends a trailing newline when needed; if the last-resort cut
leaves a full-budget body without one, the output file can be one byte larger
than the budget. Change tables initially stop at 150 rows, and the removed-ID
table at 300; overflow notes count rows omitted by those caps. To fit the
budget, the renderer first steps the removed-ID table down in 50-row steps (250, 200, 150) to 100 rows, then
reduces change tables, and finally can reduce the removed-ID table further; the
removed-proof table stays at its 100-row cap until the change-table limit falls
below it, then shrinks with that limit. If the smallest tables still exceed the
budget, a last-resort 60,000-byte cap prefers a line-boundary cut, falls back
within a line if needed, and adds a truncation note; later report content can be
omitted. The tables aid
review; the committed database and snapshot still contain the complete
persisted state.

Entry totals in the header count the raw rows the upstream file contains, so a
duplicated row is visible; the added/removed counts and the `net` beside them
count distinct SteamIDs, and the `net` is derived from those two counts rather
than from the raw totals, so the line can never contradict itself.

## Safety rails

- **Demotion is opt-in** — promotion runs on every invocation and may replace
  `suspicious` with `cheater`; without `--demote`, upstream-removal demotions
  are not applied.
- **Frozen baseline** — if removals cannot be applied (demotion off, or the
  mass-removal guard vetoing it), the snapshot is not advanced, so they are
  not forgotten. `--no-update-snapshot` holds the baseline back on purpose;
  while that flag remains set and the upstream list is unchanged, later runs
  continue to report the same removal candidates against the held baseline.
  Other eligible changes can still be applied on those runs.
- **Mass-removal guard** — demotion is skipped when either count-and-fraction
  threshold is met; the guard does not determine whether the upstream list is wrong.
  It trips at more than 50 IDs and more than 20% of the snapshot, **or** at least
  5 local demotions and more than 25% of the snapshot-confirmed cheaters this
  database could lose. The second test exists because the upstream list is much
  larger than this database, so a drop affecting most tracked entries can still
  be a small share of the snapshot. The 5-entry floor keeps the guard from
  vetoing fewer than five local demotions under the database-relative test.
  `--allow-mass-demotion` overrides this guard.
- **Unusable rows are skipped and reported** — rows with no valid SteamID, as
  well as rows that are not objects, are counted and previewed in the report
  (up to five, listed under `- Unusable ID(s) in Vorobey hackerpolice: ...`).
  The preview cannot show which previous SteamID, if any, a skipped row referred
  to. Skipped rows do not independently veto demotion; the usual safeguards
  still apply to the resulting candidate set. A list with no usable SteamIDs
  at all is refused
  before the requested report, database, or snapshot is written.
- **Strict JSON** — non-standard `NaN`/`Infinity`, floats that overflow to
  infinity, integer tokens over 4,300 digits, and duplicate keys are rejected;
  duplicate keys are not silently resolved by keeping the last value. The
  database also rejects floating-point values that would change numerically
  when rewritten, including underflow to zero, and values whose decimal exponent
  is too large to verify. Upstream and snapshot parsing
  still uses normal Python float conversion; snapshot bytes are not rewritten
  from parsed values. A file that is not UTF-8 is reported as an encoding
  problem rather than as invalid JSON. A UTF-8 byte-order mark is accepted;
  when present in an upstream file, its bytes are preserved in the snapshot.
- **Bounded reads** — remote sources must use HTTPS, and URLs over 4,096
  characters are refused. An API-provided `download_url` is accepted only on
  the source's HTTPS origin, except for GitHub Contents API downloads from
  `api.github.com` to `raw.githubusercontent.com`. A fetched URL may redirect
  to another HTTPS host; downgrades are refused, and authorization/cookie
  headers are stripped on cross-origin redirects, including same-host hops to
  a different port. Responses are capped at 64 MiB; each blocking network
  operation uses a 30-second timeout, not an overall request deadline. Each
  HTTPS request gets up to 3 attempts for transient failures before the loader
  tries the next configured source or API endpoint fallback. Database,
  snapshot, and local-source files share the same 64 MiB cap. FIFOs and
  devices are refused before reading: a FIFO cannot block the run, and a device
  cannot stream without bound.
  Recognized URL credentials—userinfo and sensitive-named query or fragment
  parameters, including in nested proof links—are redacted in log/report output.
  If a URL cannot be inspected safely, it or its unsafe component is omitted;
  URLs over the 4,096-character inspection limit are omitted before parsing.
  The URL text shown in the report is escaped so `@handle` cannot trigger a
  mention. Truncation never publishes a partial recognized credential; an
  unsafe preview is replaced with an omission marker. A malformed `Content-Length`
  header cannot crash a fetch, and a recognized non-HTTP(S) URL scheme such as
  `ftp://` is reported as unsupported instead of as a missing local file.
- **Safe messages** — the sync's diagnostic and report renderers sanitize and
  bound input-derived values. Log previews escape controls so they cannot add
  lines or terminal control sequences. The report neutralizes bidirectional
  controls and most invisible format characters, preserving joiners used in
  scripts and emoji; Markdown escaping keeps names and paths from creating
  formatting, links, or active HTML entities. Per-value caps keep a bad entry
  from flooding the log or burying its diagnostic.
- **Atomic writes** — each destination is replaced only after a same-directory
  temporary file is written and synced, so a failed write does not leave a
  partially written destination. A crash or cleanup failure may leave a
  temporary file. These are separate atomic writes, not a multi-file transaction.
- **Step-output safety** — `$GITHUB_OUTPUT` cannot alias an input or output file,
  and its real append happens before the report, database or snapshot is written.
  Path-alias checks stop the run if they cannot verify a path; they cannot prevent
  another process from changing paths after the check.
  If the runner's output file fails during the append, the run cannot leave an
  unpublished database or snapshot change behind.
- **Checked changes** — the `pull_request` path filter selects ruff,
  `mypy --strict`, a bandit security scan, vulture (dead code), the tests under
  a branch-coverage gate whose floor is 95%, and a second pass of the suite
  with report timestamps advanced by at least a minute on each clock read (so
  tests cannot assume repeated renders stay within the same minute) for PRs
  changing `scripts/`, `tests/`,
  `playerlist.garou3299.json`, `rules.garou3299.json`,
  the hackerpolice snapshot, `pyproject.toml`, `.gitattributes`, `.gitignore`,
  `.github/dependabot.yml`, or any file under either `.github/workflows/` or
  `.github/actions/`. These run
  in a read-only job. Workflow YAML is scanned for bot ownership; full
  workflow-contract checks apply to the two bot-owned files. The sync and
  Python-version workflows can create PRs with `GITHUB_TOKEN` when repository
  settings allow it. GitHub's [workflow-trigger guidance](
  https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/trigger-a-workflow)
  says token-triggered events generally do not start follow-on workflows, with
  `workflow_dispatch` and `repository_dispatch` as exceptions; some automated
  `pull_request` runs may instead require approval, depending on configuration.
  The normal PR checks are triggered by `pull_request`, not either dispatch
  event, so use a separate `BOT_TOKEN` when they must run automatically for
  bot-created PRs. The Python-version workflow still runs the full CI check
  suite and real-sync comparison itself and records both results in the PR body
  when it opens one. Those checks gate every scheduled, data-push-triggered, and
  manual sync. Within the sync workflow, only its separate sync job gets write
  permissions. A README-only PR does not match the automatic path filter; no
  test reads the file, so prose edits do not start a check run automatically.
- **Pinned actions** — third-party actions use immutable commit SHAs rather
  than movable tags, so moving a release tag alone cannot change the revision
  this workflow runs. Dependabot proposes pin updates weekly.
- **Least-privilege workflow** — the workflow itself grants no permissions at
  all (`permissions: {}`); each job opts in to exactly what it needs, so a job
  added later cannot inherit a write token by accident. The checks job fetches
  a shallow checkout (one commit), not the full Git history.
- **Git credentials stay scoped** — both bot workflows disable checkout
  credential persistence. The sync parser and pinned check tools do not inherit
  Git write credentials from the checkout; steps that need authenticated Git
  access configure it only for their fetch or publish operation.

## If the daily run seems to have stopped

GitHub automatically disables scheduled workflows in public repositories
after 60 days without repository activity. Once disabled, the workflow no
longer receives scheduled runs. This can leave the daily sync paused during a
quiet period, even though the bot is still needed.

So if the syncs have gone missing, check **Actions** before reading any code:
open the workflow and use **Enable workflow**, or run
`gh workflow enable "Sync Vorobey hackerpolice"`. To check for recent automatic
runs, inspect the workflow's history for runs triggered by the `schedule` event.

A red sync run whose summary says *Maintainer review required* is not a broken
sync: someone changed the snapshot outside a bot update and the bot is waiting for
a decision. (The one exception is a summary that says *Could not fetch the history of
this push*: the review issue is filed by the next daily run, as described under
"A snapshot edit pauses the bot".) Open the linked **Snapshot changed — review required** issue and reply
`/restore` or `/approve` on a line of their own, or restore the exact previous
snapshot yourself. Only the repository owner's commands count. A comment from anyone
else that names a command gets a reply and nothing changes, and so does an owner's
comment that mentions a command without putting it alone on a line. A comment that
names no command gets no reply. Runs stay paused while that issue is open, and closing
the issue without one of those three outcomes only makes the bot reopen it.

## Run it yourself

```
python3 scripts/sync_vorobey_hackerpolice.py --dry-run
python3 scripts/sync_vorobey_hackerpolice.py --demote --report out.md
```

`scripts/snapshot_review.py` is the helper the review steps call. It renders the
issue body from two snapshots, reads the hidden marker back, classifies one
comment, and reports whether the snapshot was restored by hand:

```
python3 scripts/snapshot_review.py compare --previous old.json --current new.json \
  --restore-sha SHA --latest-sha SHA --repo owner/repo --origin human --output issue.md
python3 scripts/snapshot_review.py parse-command --comment-body-file reply.md \
  --association OWNER --author someone --current new.json --latest new.json
```

The scripts use only Python's standard library. To run the coverage gate locally,
install the same check tooling as CI first. CI installs the versions pinned in
pyproject.toml (pip 25.1+ is needed for `--group`):

```
python3 -m pip install --upgrade "pip>=25.1"
python3 -m pip install --group ci
python3 -X warn_default_encoding -W error::EncodingWarning -m coverage run -m unittest discover -s tests -v
python3 -m coverage report
```

Or without coverage, the suite alone:

```
python3 -X warn_default_encoding -W error::EncodingWarning -m unittest discover -s tests
```

The workflow pin is a CPython major.minor release with SSL support; see
`PYTHON_VERSION` in `.github/workflows/sync-vorobey-hackerpolice.yml`. CI runs
the sync script on that version (3.14); the script itself has no runtime version
check. The test
`test_malformed_url_errors_do_not_echo_raw_credentials` in
`tests/test_sources.py` relies on the standard-library HTTP client used by
urllib rejecting a newline in the HTTPS request target before connecting. A
Python build without SSL cannot use urllib's HTTPS support and reports a
generic network error instead, so the assertion fails; the same test is on the
unmodified default branch. With SSL support, the client rejects the request
target as malformed and the test passes.
Lint and formatting use the pinned `ruff` in the `ci` group; the commands are
`ruff check scripts tests` and `ruff format --check scripts tests`.

The sync workflow's `PYTHON_VERSION` setting controls both the checks and sync
jobs in `.github/workflows/sync-vorobey-hackerpolice.yml`. The sync script can
also be run locally as shown above. Nothing here is published as a library; the
file people download is `playerlist.garou3299.json`.

The monthly upgrade check is automated: `.github/workflows/python-version-check.yml`
reads the stable series available to the workflow's Python installer and checks
the PyPI classifiers for each exact tool version pinned in `pyproject.toml`. It
selects the highest newer series that every pinned tool declares support for;
if the newest available series is blocked, an earlier newer series can still be
selected. There is no fixed "newest minus one" rule or requirement to upgrade
one series at a time. Once every pinned tool declares support for a newer
target, the workflow tries to open a pull request (unless manually dispatched
in dry-run mode) with the full CI checks and real-sync comparison results. The
write-capable check job runs only when the workflow ref is the default branch;
a manual dispatch targeting another ref is skipped. If the automatic
pull-request step fails, the fallback rebuilds the upgrade branch from the
original checkout and saved workflow file in a separate worktree. It provides a
compare link if the push succeeds; the run summary retains the recorded
evidence for a manual pull request. The PR step is not gated on the
evidence checks: a pull request can still be opened when the full CI check
suite, proposed-version sync, or comparison fails; its body flags the failure,
and the workflow run ends red. Review and resolve that evidence before treating
the version change as ready.

The interface (`--help` prints the long version):

- `--database PATH` — the playerlist to update (default `playerlist.garou3299.json`)
- `--source URL_OR_PATH` — the hackerpolice list, an HTTPS URL or a local path;
  repeat it for fallbacks (default: the built-in GitHub URLs)
- `--snapshot PATH` — the previous list used as the demotion baseline; when it
  is safe to advance, create it if missing or replace it with the exact upstream
  bytes if they differ (unless `--no-update-snapshot`; default
  `snapshot/playerlist.vorobey-hackerpolice.json`)
- `--report PATH` — also write the Markdown summary to this file
- `--demote` — demote IDs in the snapshot but absent from the current usable-ID
  set, subject to the mass-demotion guard (remove `cheater`; if `racist` is
  absent, drop the whole entry)
- `--no-update-snapshot` — never refresh the baseline
- `--allow-mass-demotion` — override the mass-demotion veto
- `--dry-run` — report changes without updating the database or snapshot; a
  requested `--report` file is still written
- `--quiet` / `--verbose` — log level (`-q` / `-v`)
- `--help`

Exit `0` means success. Exit `130` means you interrupted it (Ctrl-C; atomic
replacement keeps destinations from being partially written, and the writer
attempts to remove its temporary file). Exit `2` means the run refused or failed:
bad input, two paths pointing at the same file, an invalid/unreadable source
(plain HTTP is refused), or an output that cannot be written. The CLI writes
the report first (if requested), then the database, then the snapshot. A later
failure does not roll back earlier atomic writes: the report may exist if a
database write fails, and the database may be updated if the snapshot write
fails. The snapshot never advances before the database.
A closed or broken stdout is suppressed so it cannot abort the file writes. In
CI, `--report` carries the same summary independently of stdout.
Keeping the old snapshot lets pending removals be re-evaluated on the next run;
advancing it before the database write could lose them.
