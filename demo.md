# Demo

Real output from running the bot, nothing typed by hand. Small test files, so
the counts are small, but every line below is the bot's own.

---

## 1. A normal day, with one problem in the file

The whole pull request. The box sits above the changes, so you read it first.

## Vorobey hackerpolice sync

- Database: `playerlist.garou3299.json`
- Vorobey hackerpolice list (2 entries): https://github.com/Nocrex/Tom/blob/main/playerlist.vorobey-hackerpolice.json
- Fetched from: the upstream list
- Run at: 2026-11-28 23:16 UTC
- Previous snapshot: 2 entries; 0 SteamIDs removed upstream since then (only those are demotion candidates)
- Snapshot diff: **0 new SteamIDs added**, **0 SteamIDs removed** (2 → 2 SteamIDs; no net change)

> [!WARNING]
> **1 problem found in `Garou3299`.** This did not stop the sync. Please fix it when you can.
>
> - `[U:1:34682269] is marked both 'cheater' and 'suspicious'. A SteamID can have one or the other, never both. Delete whichever is wrong.`

**1 entry promoted to `cheater` in the Garou3299 database:**

| SteamID | Last known name | Before | After | Hackerpolice proof | SteamHistory |
| --- | --- | --- | --- | --- | --- |
| `[U:1:1001]` | [stays](https://steamcommunity.com/profiles/76561197960266729) | `suspicious` | `cheater` | - | [SteamHistory](https://steamhistory.net/id/76561197960266729) |

In the Garou3299 database: attribute is changed for this SteamID: [U:1:1001]; nothing else is modified.

---

## 2. A day the bot refused part of its work

Today's upstream list had a row the bot could not read, so it would not touch
the removals. It still promoted, and it said which file was at fault.

## Vorobey hackerpolice sync

- Database: `playerlist.garou3299.json`
- Vorobey hackerpolice list (2 entries, 1 unusable): https://github.com/Nocrex/Tom/blob/main/playerlist.vorobey-hackerpolice.json
- Fetched from: the upstream list
- Run at: 2026-11-28 23:21 UTC
- Previous snapshot: 2 entries; 1 SteamID removed upstream since then (only those are demotion candidates)
- Snapshot diff: **0 new SteamIDs added**, **1 SteamID removed** (2 → 1 SteamID; net -1 distinct SteamID)
- Demotion: **skipped - today's Vorobey hackerpolice list has 1 entry with an unusable SteamID, so removals from it cannot be confirmed safely**
- Snapshot: **not refreshed** - today's Vorobey hackerpolice list is incomplete, so these removals stay demotion candidates until a complete list can confirm them

> [!WARNING]
> **2 problems found in `Garou3299`.** These did not stop the sync. Please fix them when you can.
>
> - `[U:1:34682269] is marked both 'cheater' and 'suspicious'. A SteamID can have one or the other, never both. Delete whichever is wrong.`
> - `[U:1:46003337] is marked both 'cheater' and 'suspicious'. A SteamID can have one or the other, never both. Delete whichever is wrong.`

**1 entry promoted to `cheater` in the Garou3299 database:**

| SteamID | Last known name | Before | After | Hackerpolice proof | SteamHistory |
| --- | --- | --- | --- | --- | --- |
| `[U:1:1001]` | [stays](https://steamcommunity.com/profiles/76561197960266729) | `suspicious` | `cheater` | - | [SteamHistory](https://steamhistory.net/id/76561197960266729) |

**1 SteamID removed from the Vorobey hackerpolice list since the previous snapshot:**

| SteamID | Profile Link | SteamHistory |
| --- | --- | --- |
| `[U:1:1002]` | [Profile](https://steamcommunity.com/profiles/76561197960266730) | [SteamHistory](https://steamhistory.net/id/76561197960266730) |

In the Garou3299 database: attribute is changed for this SteamID: [U:1:1001]; nothing else is modified.

---

## 3. A run that stopped

Nothing was written: no change to your file, no snapshot, no pull request.
This appears on the run page itself, which used to be blank.

> [!CAUTION]
> **The sync stopped. Nothing was written.**
>
> playerlist.garou3299.json has 3 problems, nothing was written
>
> - [U:1:91125503] has no attributes
> - [U:1:55512345] has duplicate attributes
> - the entry named 'fourth' has an unusable steamid: 'not-a-steamid'

The third line finds the broken entry by its name, not by counting to four.

---

This file is a preview for you. It is not part of the change.
