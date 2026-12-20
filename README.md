# cvecat-mcp

Ask your AI assistant which vulnerabilities are being exploited right now,
by whose account, and what to do about them.

cvecat-mcp is an [MCP](https://modelcontextprotocol.io/) server that runs on
your machine and reads [cve.cat](https://cve.cat/)'s public data: exploitation
evidence from CISA KEV, ENISA's EU KEV, VulnCheck KEV, CISA SSVC and honeypot
sightings, EPSS, cve.cat's risk score and label, human-reviewed summaries,
and a change log of strong signals. It works with Claude Code, Claude Desktop
and any other MCP client.

It is read-only. It needs no account and no API key, and it talks only to
cve.cat.

## What you can ask

- "Here is our Snyk output. Which findings are exploited right now? Give me
  a CSV."
- "Which exploited vulnerabilities affect sudo 1.9.15? What do we upgrade
  to?"
- "Here is the SBOM for our image (or `rpm -qa`). Which packages have
  exploited vulnerabilities?"
- "List every CISA KEV entry for Cisco, of any age."
- "Is CVE-2024-3400 exploited? Who says so, since when, and what should we
  do?"
- "What was added to CISA KEV or started being actively exploited this
  week?"
- "Anything new for Fortinet?"
- "Which Microsoft vulnerabilities were first reported exploited in the last
  30 days?"
- "Find cve.cat's summaries about WebLogic."

## Install

You need [uv](https://docs.astral.sh/uv/) (or pipx). The server starts on
demand; there is nothing to keep running.

**Claude Code:**

```sh
claude mcp add cvecat -- uvx cvecat-mcp
```

**Claude Desktop** (`claude_desktop_config.json`), or any client that takes
the same shape:

```json
{
  "mcpServers": {
    "cvecat": {
      "command": "uvx",
      "args": ["cvecat-mcp"]
    }
  }
}
```

To check that it can reach cve.cat:

```sh
uvx cvecat-mcp --check
```

## Tools

| Tool | Answers | Reads |
|---|---|---|
| `check_vulnerabilities` | Which of these IDs, findings or packages carry exploitation signals, ranked, with the affected status and fixed version where a version is known | the signals, summaries and affected-products indexes, once |
| `find_by_product` | Which signalled vulnerabilities affect a product, package or vendor, and whether a given version is affected | the same three indexes |
| `get_vulnerability` | Everything on one vulnerability: the reviewed summary, who reports exploitation and since when, scores, affected products with version ranges, references | its full record |
| `recent_changes` | What moved in the last 1 to 30 days: CISA KEV additions, risk labels rising, EPSS and risk jumps | the change log |
| `exploited_now` | Vulnerabilities first reported exploited in the last 30, 90 or 180 days, optionally for one vendor | Pulse |
| `search_summaries` | Reviewed summaries by product, vendor or words | the summaries index |
| `vendor_activity` | One vendor's new records, summaries and changes, with where each stands now | the vendor's feed |
| `pulse_metric` | Any [Pulse](https://cve.cat/pulse/) metric: summary, method and rows | Pulse |

### Checking scanner output

`check_vulnerabilities` takes a list of IDs, pasted text, or the path of a
file. It reads **Snyk CLI JSON** finding by finding, so each row keeps the
package, version, Snyk ID and upgrade:

```sh
snyk test --all-projects --json > snyk.json
```

> Check snyk.json against cve.cat and give me the result as CSV.

It also reads, finding by finding: **Grype** (`grype -o json`), **Trivy**
(`trivy ... -f json`), **OSV-Scanner** (`osv-scanner --format json`) and the
`vulnerabilities` of a **CycloneDX** JSON SBOM.

It matches **packages** against cve.cat's affected-products index:
CycloneDX components, **SPDX** JSON packages, and the output of `rpm -qa`,
`dpkg -l` or `dpkg-query -W`. A package matches by package URL where cve.cat
has one, otherwise by exact name (case and punctuation ignored), and the row
says which (`matched_via`). Matches whose version is outside the stated
ranges are left out and counted; `include_out_of_range` lists them.

Distro subpackages (`openssh-server`, `openssl-libs`) do not match by
default, since the record names the upstream product. Set `strip_suffixes`
(on `check_vulnerabilities` or `find_by_product`) to also match names with a
subpackage suffix removed (`-server`, `-clients`, `-libs`, `-common`,
`-devel` and similar); those rows say so in `matched_via`. When it is off and
such names matched nothing, the result has a `suffix_hint`.

For any other scanner, paste or point at its output: every CVE and GHSA ID in
it is checked (including any that appear only in descriptions; you will be
told). GHSA IDs that cve.cat lists as aliases of a CVE are matched to that
CVE.

A row **meets the criteria** when its risk label is Active or above, or it is
in CISA KEV; you can lower the label, turn off KEV, or add a minimum cve.cat
rating. These match the [Signals by cve.cat](https://github.com/cve-cat/signals-action)
GitHub Action, so both give the same answer. With `output: csv` the result is
one flat table, ready for a spreadsheet or BI tool.

### Products and versions

`find_by_product` takes a product or package name (`sudo`, `Linux`,
`log4j-core`), a package URL (`pkg:pypi/django@4.2.1`) or a vendor, and
optionally a version. It lists the vulnerabilities with a cve.cat signal that
name the product, each with its affected status for that version, the fixed
version where the source states one, the ranges, the risk label and CISA KEV
date. With no version it lists them all, of any age; with a vendor and
`only_meeting_criteria` it lists, for example, every KEV entry for that
vendor.

Version ranges are the ones the CVE record's CNA states (for the Linux
kernel, the kernel project's own) and OSV's, not NVD's.

**Affected status**, where a version is known:

- `affected`: the version is in a range or list a source states. The fix is
  in `fixed_in` (`cvecat_fixed_in` in `check_vulnerabilities`), on the same
  release branch where one is stated.
- `unknown`: the version could not be compared, or the source's version
  text is not machine-readable; check by hand.
- `versions_not_stated`: the source names the product but no versions.
- `not_in_listed_ranges`: the version is outside the ranges cve.cat lists.
  The source does not say other versions are safe, so this is not "not
  affected".
- `unaffected_per_source`: a source states the version is not affected.

Only vulnerabilities with a cve.cat signal are covered (known exploitation,
a CISA KEV listing, a reviewed summary or a high risk score). A product with
no match is not shown to be free of vulnerabilities: cve.cat is not a full
vulnerability database.

**Distro packages** (rpm, dpkg, apk) are compared with upstream ranges.
Distros backport fixes without changing the upstream version, so an
`affected` result may already be fixed in the distro's build; the result
says so, and the distro's own advisory decides.

## Reading the answers

- **Risk label**: how much exploitation is known.
  **Widespread** and **Active**: going on now; act on these first.
  **Confirmed**: an official listing or several independent reports, but no
  sign of it now. **Reported**: public reports only, often from a single
  source; weak evidence. ([Method](https://cve.cat/about/#risk).)
- **cve.cat rating** (critical, high, medium, low): a reviewer's judgment in
  a published summary, not CVSS. It is often lower than CVSS.
- **No signal**: cve.cat knows of no exploitation, no KEV listing and no
  summary, and the risk score is low. That is not proof the vulnerability
  is harmless.
- Every answer says when the data was built and links each record's page on
  cve.cat, for records known to exist. An ID in neither of cve.cat's indexes
  is not looked up when checking a list, so it gets no link (`url` is null);
  most published CVEs still have a page, which `get_vulnerability` can
  confirm. Data older than 48 hours is flagged.
- If cve.cat cannot be reached, the tools say so and that nothing was
  checked. A cached copy up to 48 hours old may be used instead, and the
  answer says so.

Links to exploit code and proof-of-concept repositories are never returned.
Where public exploit code exists, you get counts and dates (for example "a
Metasploit module, ranked excellent, since 2018").

## Privacy and load

- Checking a list of findings, an SBOM or a package list downloads cve.cat's
  index files and matches them **on your machine**: the IDs, packages and
  versions in your input are not sent anywhere. The affected-products index
  is the largest (about 0.7 MB compressed).
  `get_vulnerability` fetches that one record's file, so cve.cat's server
  sees which ID was asked for, as it would for anyone opening the page.
- Requests carry the user agent
  `cvecat-mcp/<version> (+https://github.com/cve-cat/cvecat-mcp)` and nothing
  about you.
- Files are cached on disk and asked for again at most every five minutes,
  with conditional requests, as cve.cat's [terms](https://cve.cat/terms/)
  ask. The cache is in your user cache folder (`~/.cache/cvecat-mcp` on
  Linux, `~/Library/Caches/cvecat-mcp` on macOS,
  `%LOCALAPPDATA%\cvecat-mcp\Cache` on Windows); set `CVECAT_MCP_CACHE_DIR`
  or `--cache-dir` to move it.
- cve.cat blocks addresses that ask for many pages that do not exist. IDs
  that are in neither cve.cat index (most CVEs, which have no signal) are
  looked up at most 10 times per session, never twice when not found, and
  lookups pause if several recent ones were not found.

## Data and licence

The data is cve.cat's, under [CC BY 4.0](https://cve.cat/terms/#license):
credit cve.cat when you reuse it. Formats are documented on the
[Feeds page](https://cve.cat/feeds/). Summaries are drafted with an AI model
and reviewed by a person before publication; they can still be wrong, so
check the vendor's advisory before acting.

The code is MIT licensed; see [LICENSE](LICENSE).

## Development

```sh
uv sync
uv run pytest
```

The tests use a fake copy of the site in `tests/fixtures/site/` and make no
network requests. The `signals` workflow runs the
[Signals by cve.cat](https://github.com/cve-cat/signals-action) Action on
this repository's own dependencies, and checks that the Action and
cvecat-mcp pick the same IDs from the same input (`tests/agreement.py`). Report security problems as described in
[SECURITY.md](SECURITY.md).
