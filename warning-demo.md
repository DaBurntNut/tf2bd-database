# What the new warning looks like

These are real reports, produced by running the bot against a copy of your
actual database with mistakes typed into it on purpose. Nothing here touched
your real file.

---

## 1. One mistake, on a day the bot also had real work to do

This is the whole pull request body. The warning sits above the change table,
so you see it before you start reading the changes.

## Vorobey hackerpolice sync

- Database: `playerlist.garou3299.json`
- Vorobey hackerpolice list (6,226 entries): https://github.com/Nocrex/Tom/blob/main/playerlist.vorobey-hackerpolice.json
- Fetched from: `upstream_busy.json`
- Run at: 2026-11-28 21:02 UTC
- Previous snapshot: 6,223 entries; 0 SteamIDs removed upstream since then (only those are demotion candidates)
- Snapshot diff: **3 new SteamIDs added**, **0 SteamIDs removed** (6,223 → 6,226 SteamIDs; net +3 distinct SteamIDs)
- Snapshot: `snap_prev.json` updated to an exact copy of the current upstream file

> [!WARNING]
> **2 problems found in `Garou3299`.** The sync ran anyway; these need a human.
>
> - `players[2] ([U:1:34682269]) has both 'cheater' and 'suspicious'; an account is one or the other, so remove whichever is wrong`
> - `players[4] ([U:1:46003337]) has both 'cheater' and 'suspicious'; an account is one or the other, so remove whichever is wrong`

**3 entries promoted to `cheater` in the Garou3299 database:**

| SteamID | Last known name | Before | After | Hackerpolice proof | SteamHistory |
| --- | --- | --- | --- | --- | --- |
| `[U:1:114338353]` | [LOL ;)](https://steamcommunity.com/profiles/76561198074604081) | `suspicious` | `cheater` | - | [SteamHistory](https://steamhistory.net/id/76561198074604081) |
| `[U:1:128034940]` | [WolfdaleKen](https://steamcommunity.com/profiles/76561198088300668) | `suspicious` | `cheater` | - | [SteamHistory](https://steamhistory.net/id/76561198088300668) |
| `[U:1:168226274]` | [Piro](https://steamcommunity.com/profiles/76561198128492002) | `suspicious` | `cheater` | - | [SteamHistory](https://steamhistory.net/id/76561198128492002) |

In the Garou3299 database: attributes are changed for these SteamIDs: [U:1:114338353], [U:1:128034940], [U:1:168226274]; nothing else is modified.

---

## 2. Just the warning box, with two mistakes

> [!WARNING]
> **2 problems found in `Garou3299`.** The sync ran anyway; these need a human.
>
> - `players[2] ([U:1:34682269]) has both 'cheater' and 'suspicious'; an account is one or the other, so remove whichever is wrong`
> - `players[4] ([U:1:46003337]) has both 'cheater' and 'suspicious'; an account is one or the other, so remove whichever is wrong`


---

## 3. It catches more than the new rule

Here the database also has a tag typed wrong -- `susupicious` instead of
`suspicious`. That check already existed, but it was only ever written to the
Actions log, so nobody saw it either. It now rides along in the same box.

> [!WARNING]
> **4 problems found in `Garou3299`.** The sync ran anyway; these need a human.
>
> - `players[1] ([U:1:10510826]) has both 'cheater' and 'suspicious'; an account is one or the other, so remove whichever is wrong`
> - `players[2] ([U:1:34682269]) has both 'cheater' and 'suspicious'; an account is one or the other, so remove whichever is wrong`
> - `players[4] ([U:1:46003337]) has both 'cheater' and 'suspicious'; an account is one or the other, so remove whichever is wrong`
> - `players[17] ([U:1:114338353]) uses unknown attribute 'susupicious'`


---

## 4. Nothing wrong? Nothing shown.

A clean run has no warning box at all. The section only appears when there is
something to say.
