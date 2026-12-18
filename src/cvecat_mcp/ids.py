"""Vulnerability IDs: finding them in text and normalising them.

Matching agrees with the Signals by cve.cat GitHub Action
(https://github.com/cve-cat/signals-action): CVE IDs upper case, GHSA IDs as
"GHSA-" plus a lower-case body.
"""

from __future__ import annotations

import re

# CVE and GHSA IDs anywhere in a piece of text (case-insensitive).
_FIND = re.compile(
    r"\b(CVE-[0-9]{4}-[0-9]{4,}|GHSA(?:-[23456789cfghjmpqrvwx]{4}){3})\b",
    re.IGNORECASE,
)
_CVE = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$", re.IGNORECASE)
_GHSA = re.compile(r"^GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}$", re.IGNORECASE)
# The shape of every record ID cve.cat publishes a page for: CVE IDs, plus
# OSV-style IDs from other schemes (PYSEC-..., GO-..., and so on).
_SITE_ID = re.compile(r"^[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9._:]+)+$")
_MAX_LEN = 64


def normalize(raw: str) -> str | None:
    """Return the ID as cve.cat writes it, or None if it is not a valid ID."""
    value = raw.strip()
    if not value or len(value) > _MAX_LEN:
        return None
    if _CVE.match(value):
        return value.upper()
    if _GHSA.match(value):
        return "GHSA" + value[4:].lower()
    if value[:4].upper() in ("CVE-", "GHSA"):
        return None  # looks like a CVE or GHSA ID but is malformed
    if _SITE_ID.match(value):
        return value
    return None


def is_cve_or_ghsa(vuln_id: str) -> bool:
    return bool(_CVE.match(vuln_id) or _GHSA.match(vuln_id))


def find_ids(text: str) -> list[str]:
    """Every CVE and GHSA ID in text, normalised, in order of first appearance."""
    seen: dict[str, None] = {}
    for match in _FIND.finditer(text):
        norm = normalize(match.group(1))
        if norm:
            seen.setdefault(norm, None)
    return list(seen)
