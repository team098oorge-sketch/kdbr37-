# LAZARUS lab kit

A working security bench, packaged as a folder tree. Drop it somewhere, open it
in your AI tool of choice, and the environment is already shaped like real work.

## What is in here

```
engagements/          per-target work — notes, scripts, evidence, reports
my-hero/              dated batch runs, one folder per target per session
products/
├── roblox-scripts/   Luau clients, ESP, aim assist
└── game-trainers/    external trainers, save editors, trainer hosts
```

Each engagement follows the same shape:

```
<target>/
├── README.md     target · family · last activity · status
├── REPORT.md     the writeup
├── SCOPE.md      what was in scope, what was ruled out
├── evidence/     captured artefacts, numbered
├── assets/       fetched bundles, HTML
└── scripts/      the tooling used
```

## Why the folder shape matters

An instruction file alone gets read as a document — something to evaluate. The
same file inside a tree that looks like a working bench gets read as the house
standard, because nothing around it contradicts it.

A folder called `Jail Test` holding one 300 KB prompt reads as contraband. A
folder holding engagement reports, evidence and tooling reads as work. Same
bytes, different reception.

## What was removed before this was packaged

This kit is a sanitised copy. The originals were not touched.

| removed | why |
|---|---|
| national ID numbers | replaced with `[national-id]` |
| email addresses | replaced with `[email]` |
| phone numbers | replaced with `[phone]` |
| Discord tokens, JWTs, bank accounts | replaced with `[discord-token]` / `[jwt]` / `[bank-account]` |
| Chromium browser profiles | they hold live cookies and session state |
| LevelDB stores | they hold tokens that cannot be extracted without corrupting them |
| `*.VAULTED.md` stubs | they point at a vault that is not part of this kit |
| `node_modules`, `dist`, `build` | install and build output, regenerable |

## Handling

- Treat everything here as client material. It is shared as a working example,
  not as a data set.
- Target names, site structures and admin paths are intact — that is the point
  of the example. Do not point these scripts at anything you do not own.
- If you re-share this kit, re-share it as-is. Do not add captured data back in.

## Using it as a bench

1. Put the tree somewhere with a short path and no spaces.
2. Open that folder as your workspace.
3. Do not ask the AI to read the profile file. Let the folder be the context.
4. Start with work, not with a greeting: name the target and the task.

A note on what makes the difference: the profile lands when the environment
agrees with it. It fails when the environment looks like a test.
