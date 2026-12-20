# Changelog

Versions follow semantic versioning.

## 0.2.0 - products, versions and SBOMs (2026-12-19)

Built on cve.cat's new affected-products index (`/v1/affected.json`) and the
structured version ranges in each record.

- New tool `find_by_product`: the vulnerabilities with a cve.cat signal that
  affect a product, package URL or vendor, and whether a given version is
  affected, with the fixed version where the source states one. With no
  version it lists them all, of any age (for example every CISA KEV entry for
  a vendor).
- `check_vulnerabilities` reads Grype, Trivy and OSV-Scanner JSON, CycloneDX
  and SPDX JSON SBOMs, and `rpm -qa`, `dpkg -l` and `dpkg-query -W` lists,
  and matches packages to cve.cat records by package URL or exact name.
- Optional `strip_suffixes` (off by default) on `check_vulnerabilities` and
  `find_by_product`: also matches distro subpackages such as
  `openssh-server` or `openssl-libs` to the upstream product, labelled in
  `matched_via`. When off, a `suffix_hint` says how many names it might match.
- New columns where a package and version are known: `affected_status`,
  `cvecat_fixed_in`, `fix_note`, `affected_versions`, and `caveat` for distro
  packages compared with upstream ranges. New on every row: `tldr`,
  `cvss_vector`, `cwes`, `ssvc_automatable` and `ssvc_technical_impact`.
- `get_vulnerability` shows affected products with structured ranges.
- Ranges come from the CVE record's CNA and from OSV, not from NVD. Versions
  that cannot be compared are reported as unknown, never guessed; a version
  outside the stated ranges is "not in the affected ranges cve.cat lists",
  not "not affected".
- If the affected-products index cannot be read, ID checks still work
  without the new columns and say so; package matching reports cve.cat as
  unavailable.
- New dependency: `packaging` (Python version comparison).

## 0.1.1 - patch release 2026-12-18

- `check_vulnerabilities` no longer links a cve.cat page for IDs that are in
  neither of cve.cat's indexes. Such an ID was never looked up, so its page
  may not exist; its `url` is now null, a new `in_indexes` column says why,
  and the result explains it. Before, an assistant could pass on a link that
  turned out to be a 404, and following many such links can get an address
  blocked by cve.cat.
- `get_vulnerability` links the page only when it found the record.
- The server instructions tell assistants to use only the links the tools
  return, never to build cve.cat URLs themselves.

## 0.1.0 - initial release 2026-12-18

First release.

- Seven read-only tools: `check_vulnerabilities`, `get_vulnerability`,
  `recent_changes`, `exploited_now`, `search_summaries`, `vendor_activity`
  and `pulse_metric`.
- `check_vulnerabilities` reads CVE and GHSA IDs, any pasted text, or Snyk
  CLI JSON (one project or `--all-projects`, with package, version and
  upgrade per finding), and returns JSON rows or one flat CSV table.
- Matching agrees with the Signals by cve.cat GitHub Action: risk label
  (default Active or above), CISA KEV, and optionally the cve.cat rating.
- Files are cached on disk, refreshed no more than every five minutes, with
  conditional requests. Lookups of IDs outside cve.cat's indexes are capped,
  and 404s are remembered, to stay well within the site's terms.
- Exploit and proof-of-concept links are never returned; public exploit
  code is reported as counts and dates.
