# cvecat-mcp

An MCP (Model Context Protocol) server that lets an AI assistant answer
"is this vulnerability being exploited, and what should I do about it?" from
cve.cat's public, static data: the signals index, reviewed summaries, full
records, change log, vendor feeds and Pulse metrics.

It is a read-only client of https://cve.cat. It has no access to cve.cat's
database, pipeline, review tools or keys, and must never need them.

## Source of truth

- **The published site** is the source of truth for every data format this
  server reads. The JSON Schemas are served at
  `https://cve.cat/v1/schema/<name>.json`; the Feeds page,
  https://cve.cat/feeds/, describes each file field by field; the usage
  terms for automated access are at https://cve.cat/terms/ (section
  "Automated access"). Read those, not copies, when in doubt: they change,
  and copies here go stale. Pulse metrics have no published schema: parse
  them defensively.
- **cve-cat/signals-action** (https://github.com/cve-cat/signals-action) is
  the sibling project, a GitHub Action that joins scanner findings to
  signals.json. It already solved several of the same problems (ID
  normalisation, fail-open behaviour, user agent); agree with it unless
  there is a reason not to.
- If something in this repository disagrees with the published site, the
  site wins; fix this one.

## Local notes

`docs-local/` is gitignored and never published. When present, it holds the
context for picking this work up in a fresh session: background, the data
surface with sizes and limits, agreed design decisions and working rules.
Start with `docs-local/README.md` and keep it current as decisions are made.
Anything that must not be public belongs there, not in tracked files.

## Rules for the code

- Read only the public, versioned paths (`/v1/...`, `/pulse/v1/...`), never
  the unversioned ones, and send a user agent that names this tool and links
  its repository.
- Respect the published terms: poll no more often than every few minutes,
  honour cache headers, prefer index and list files over per-record fetches.
- Never request a per-record file (`/v1/<ID>.json`) for an ID that is not
  known to exist: the site bans addresses that get many 404s in a short
  time. Resolve IDs against the index files first.
- Fail open and say so: when cve.cat cannot be reached, tools return a clear
  "unavailable" answer, never a guessed one.
- Report what the data says, with its timestamp and a link to the record
  page. Do not invent ratings, risk labels or exploitation claims, and do not
  link to exploit or proof-of-concept repositories.
- No network access other than to cve.cat, unless a recorded decision says
  otherwise.
- Characters in code, comments and docs: only what a 102-key keyboard types
  (`--` not em dashes, `...` not the ellipsis character, straight quotes, no
  emoji).
