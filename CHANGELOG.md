# Changelog

Versions follow semantic versioning.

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
